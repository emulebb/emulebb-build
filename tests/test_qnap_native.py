import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
from types import SimpleNamespace

import pytest

from emule_workspace import qnap_native


def test_pinned_qdk_rejects_dirty_and_unselected_config(tmp_path, monkeypatch):
    checkout = tmp_path / "qdk"
    checkout.mkdir()
    git = ["git", "-C", str(checkout)]
    subprocess.run([*git, "init", "-q"], check=True)
    qbuild = checkout / "shared" / "bin" / "qbuild"
    qbuild.parent.mkdir(parents=True)
    qbuild.write_bytes(b"#!/bin/sh\nexit 0\n")
    qbuild.chmod(0o755)
    subprocess.run([*git, "add", "shared/bin/qbuild"], check=True)
    subprocess.run([*git, "-c", "user.name=Sample Builder", "-c", "user.email=builder@example.invalid",
                    "commit", "-qm", "fixture"], check=True)
    revision = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    with pytest.raises(RuntimeError, match="exact clean pinned"):
        qnap_native._verified_qdk(checkout)
    monkeypatch.setattr(qnap_native, "QDK_REVISION", revision)
    monkeypatch.setenv("QDK_INSTALL_SCRIPT", "unselected")
    monkeypatch.setenv("BASH_ENV", "unselected")
    selected, environment = qnap_native._verified_qdk(checkout)
    assert selected == qbuild.resolve()
    assert Path(environment["QDK_PATH"]) == checkout.resolve() / "shared"
    assert "QDK_INSTALL_SCRIPT" not in environment
    assert "BASH_ENV" not in environment
    (checkout / "local-script.sh").write_text("exit 1\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="exact clean pinned"):
        qnap_native._verified_qdk(checkout)


def test_qpkg_build_waits_for_tools_but_bounds_script_checks(tmp_path, monkeypatch):
    monkeypatch.setattr(qnap_native, "_verified_qdk", lambda root: (root / "qbuild", {}))
    monkeypatch.setattr(qnap_native, "_stage_qbuild", lambda source, destination: destination)
    monkeypatch.setattr(qnap_native.shutil, "copyfile", lambda *args: None)
    payload = tmp_path / "payload"
    payload.mkdir()
    calls = []

    def run(command, **options):
        assert options["check"]
        calls.append(Path(command[0]).name)
        if command[:2] == ["/bin/sh", "-n"]:
            assert options["timeout"] == 20
            return
        assert options.get("timeout") is None
        if "--build-arch" in command:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(qnap_native.subprocess, "run", run)
    with pytest.raises(subprocess.CalledProcessError):
        qnap_native._build_qpkg(tmp_path, payload, tmp_path / "sdk", "0.1.0", "x86_64")
    assert calls[0] == "cc" and "sh" in calls and calls[-1] == "qbuild"


def test_qpkg_payload_readback_rejects_changed_bytes_modes_and_links(tmp_path):
    data = b"static daemon"
    archive = tmp_path / "data.tar.gz"
    expected = {"emulebb-rust": (0o755, hashlib.sha256(data).hexdigest())}
    for content, mode, link in ((data, 0o755, False), (b"changed", 0o755, False), (data, 0o644, False),
                                (data, 0o755, True)):
        with tarfile.open(archive, "w:gz") as bundle:
            member = tarfile.TarInfo("./emulebb-rust")
            member.mode = mode
            if link:
                member.type = tarfile.SYMTYPE
                member.linkname = "elsewhere"
                bundle.addfile(member)
            else:
                member.size = len(content)
                bundle.addfile(member, io.BytesIO(content))
        if content == data and mode == 0o755 and not link:
            assert qnap_native._verify_payload_archive(archive, expected) == {"emulebb-rust": expected["emulebb-rust"][1]}
        else:
            with pytest.raises(RuntimeError, match="QTS package payload"):
                qnap_native._verify_payload_archive(archive, expected)


@pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux dd and shell")
@pytest.mark.parametrize("size", [1201, 24839 * 2, 24839 * 2 + 613])
def test_qdk_staged_extractor_reads_exact_payload_and_skips_footer(tmp_path, size):
    offset = 24839
    payload = hashlib.shake_256(b"QTS payload").digest(size)
    package = tmp_path / "package.qpkg"
    package.write_bytes(b"\0" * offset + payload + b"QDK footer" * 128)
    upstream = tmp_path / "upstream"
    upstream.write_bytes(
        b"#!/bin/bash\ndata_len=$1\nQDK_COMPRESS_FILE=data.tar.gz\ncat <<EOF\n"
        + qnap_native._QDK_DATA_EXTRACTOR + b"EOF\n"
    )
    staged = qnap_native._stage_qbuild(upstream, tmp_path / "qbuild")
    commands = subprocess.check_output([str(staged), str(size)], text=True)
    subprocess.run(
        ["/bin/sh", "-ec", f"offset={offset}\n_EXTRACT_DIR=.\n{commands}", str(package)],
        cwd=tmp_path, check=True,
    )
    assert (tmp_path / "data.tar.gz").read_bytes() == payload


def test_qpkg_requires_the_independently_admitted_source_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(qnap_native, "sys", SimpleNamespace(platform="linux"))
    archive = tmp_path / "emulebb-rust-v0.1.0-linux-amd64-musl.tar.zst"
    archive.write_bytes(b"replaced bytes")
    archive.with_name(archive.name + ".manifest.json").write_text("{}", encoding="utf-8")
    with pytest.raises(RuntimeError, match="SHA-256"):
        qnap_native.build_qnap_native(
            archive=archive, expected_manifest_sha256="a" * 64, expected_source_sha="b" * 40,
            qdk_repo=tmp_path / "qdk", version="0.1.0", architecture="x64", package_revision=1,
            output_root=tmp_path, destination=tmp_path / "package",
        )


@pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux filesystem modes and /bin/sh")
def test_qdk_hooks_disable_autostart_and_preserve_foreign_links(tmp_path):
    subprocess.run(["/bin/sh", "-eu", "-c", """
. "$1"
cd "$2"
SYS_QPKG_DIR=$PWD/package
SYS_INIT_DIR=$PWD/init.d
SYS_STARTUP_DIR=$PWD/rcS.d
SYS_SHUTDOWN_DIR=$PWD/rcK.d
QPKG_SERVICE_PROGRAM=emulebb-rust.sh
QPKG_NAME=emulebb-rust
QPKG_RC_NUM=101
SYS_QPKG_SERVICE_ENABLED=TRUE
err_log() { exit 1; }
mkdir package init.d rcS.d rcK.d
printf '#!/bin/sh\n[ "$1" = stop ]\n' >"$SYS_QPKG_DIR/$QPKG_SERVICE_PROGRAM"
chmod 755 "$SYS_QPKG_DIR/$QPKG_SERVICE_PROGRAM"
init="$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM"
ln -s "$SYS_QPKG_DIR/$QPKG_SERVICE_PROGRAM" "$init"
ln -s "$init" rcS.d/QS101emulebb-rust
ln -s /other/init rcK.d/QK899emulebb-rust
pkg_pre_install
[ "$SYS_QPKG_SERVICE_ENABLED" = FALSE ]
pkg_post_install
[ -x "$init" ]
[ ! -L rcS.d/QS101emulebb-rust ]
[ "$(readlink rcK.d/QK899emulebb-rust)" = /other/init ]
""", "sh", str(qnap_native._ASSETS / "package_routines"), str(tmp_path)], check=True)


@pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux filesystem modes and /bin/sh")
def test_bootstrap_creates_one_private_local_key_and_preserves_existing_bytes(tmp_path):
    script = qnap_native._ASSETS / "profile-bootstrap.sh"
    target = tmp_path / "emulebb-rust-settings.toml"
    args = ["/bin/sh", str(script), str(tmp_path)]
    subprocess.run(args, check=True)
    first = target.read_bytes()
    assert b'bind_addr = "127.0.0.1:20017"' in first
    assert len(first.split(b'api_key = "')[1].split(b'"')[0]) == 64
    assert target.stat().st_mode & 0o777 == 0o600
    subprocess.run(args, check=True)
    assert target.read_bytes() == first
    target.unlink()
    foreign = tmp_path / "foreign"
    foreign.write_bytes(b"preserved")
    target.symlink_to(foreign)
    assert subprocess.run(args).returncode != 0
    assert foreign.read_bytes() == b"preserved"
