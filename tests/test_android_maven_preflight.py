import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit

import pytest

from emule_workspace import android_apk as apk
from emule_workspace import android_maven_preflight as subject


@pytest.fixture
def metadata(tmp_path):
    digest = hashlib.sha256(b"reviewed POM").hexdigest()
    components = "".join(
        f'<component group="{group}" name="{name}" version="{version}">'
        f'<artifact name="{name}-{version}.pom"><sha256 value="{digest}"/></artifact></component>'
        for group, name, version in subject.SENTINELS
    )
    path = tmp_path / "verification-metadata.xml"
    path.write_text(f'<verification-metadata xmlns="https://schema.gradle.org/dependency-verification">'
                    f"<components>{components}</components></verification-metadata>")
    return path


@pytest.mark.parametrize(("unavailable", "corrupt", "endpoint"), [
    (set(), None, "central"),
    ({subject.MAVEN_CENTRAL}, None, "mirror"),
    ({subject.MAVEN_CENTRAL, subject.MAVEN_MIRROR}, None, None),
    (set(), subject.MAVEN_CENTRAL, None),
    ({subject.MAVEN_CENTRAL}, subject.MAVEN_MIRROR, None),
])
def test_endpoint_selection_releases_only_verified_sentinels(metadata, monkeypatch, unavailable, corrupt, endpoint):
    hosts = []

    def read(url):
        parts = urlsplit(url)
        assert parts.scheme == "https"
        hosts.append(parts.netloc)
        if parts.netloc in unavailable:
            raise subject.Unavailable()
        return b"wrong bytes" if parts.netloc == corrupt else b"reviewed POM"

    monkeypatch.setattr(subject, "_read_pom", read)
    if endpoint:
        assert subject.select_endpoint(metadata) == endpoint
    else:
        with pytest.raises((ValueError, subject.Unavailable)):
            subject.select_endpoint(metadata)
    assert (subject.MAVEN_MIRROR in hosts) == (subject.MAVEN_CENTRAL in unavailable)


def test_selector_does_not_mask_primary_integrity_failure_with_mirror(metadata, monkeypatch):
    read = Mock(side_effect=[subject.Unavailable(), b"corrupt POM"])
    monkeypatch.setattr(subject, "_read_pom", read)
    with pytest.raises(ValueError, match="integrity"):
        subject.select_endpoint(metadata)
    assert read.call_count == 2
    assert all(subject.MAVEN_CENTRAL in args[0] for args, _ in read.call_args_list)


def test_diagnostics_expose_only_fixed_endpoint_and_failure_categories(metadata, monkeypatch, capsys):
    read = Mock(side_effect=[subject.Unavailable(429), b"reviewed POM", b"private changed POM"])
    monkeypatch.setattr(subject, "_read_pom", read)
    with pytest.raises(ValueError, match="integrity"):
        subject.select_endpoint(metadata)
    output = capsys.readouterr()
    assert output.out == ""
    assert [json.loads(line) for line in output.err.splitlines()] == [
        {"endpoint": "central", "category": "http-unavailable", "httpStatus": 429},
        {"endpoint": "mirror", "category": "integrity-mismatch"},
    ]


def test_missing_pins_stop_before_network(metadata, monkeypatch):
    metadata.write_text("<verification-metadata/>")
    read = Mock()
    monkeypatch.setattr(subject, "_read_pom", read)
    with pytest.raises(ValueError, match="unique reviewed"):
        subject.select_endpoint(metadata)
    read.assert_not_called()


@pytest.mark.parametrize(("failure", "expected"), [
    (HTTPError(None, 404, "", {}, None), subject.Unavailable),
    (HTTPError(None, 429, "", {}, None), subject.Unavailable),
    (HTTPError(None, 302, "", {}, None), ValueError),
    (HTTPError(None, 403, "", {}, None), ValueError),
    (URLError(TimeoutError()), subject.Unavailable),
    (URLError("unclassified TLS failure"), ValueError),
])
def test_transport_classification_fails_closed_on_redirect_and_unclassified_errors(monkeypatch, failure, expected):
    opener = Mock()
    opener.open.side_effect = failure
    build = Mock(return_value=opener)
    monkeypatch.setattr(subject, "build_opener", build)
    with pytest.raises(expected):
        subject._read_pom("https://repo.maven.apache.org/maven2/known")
    build.assert_called_once_with(subject.NoRedirect)


@pytest.mark.parametrize(("endpoint", "mirror"), [("central\n", False), ("mirror\n", True), ("private output", None)])
def test_hosted_probe_uses_image_bridge_and_only_read_only_verified_inputs(metadata, monkeypatch, endpoint, mirror):
    execute = Mock(return_value=endpoint)
    monkeypatch.setattr(apk, "run_owned_container", execute)
    args = (SimpleNamespace(path=str), "1000:1000", "known-toolchain", metadata, Path("private-log"))
    if mirror is None:
        with pytest.raises(RuntimeError, match="invalid endpoint"):
            apk._maven_mirror_preflight(*args)
    else:
        assert apk._maven_mirror_preflight(*args) is mirror
    _docker, command, _log = execute.call_args.args
    assert command[command.index("--network") + 1] == "bridge"
    assert "--read-only" in command and "--env" not in command and "known-toolchain" in command
    mounts = [command[i + 1] for i, item in enumerate(command) if item == "--mount"]
    assert len(mounts) == 2 and all(value.endswith(",readonly") for value in mounts)
    assert execute.call_args.kwargs == {"timeout": 120, "capture": True}
