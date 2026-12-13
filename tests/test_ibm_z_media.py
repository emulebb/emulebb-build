import json
from urllib.error import HTTPError

import pytest

from emule_workspace import ibm_z_media


BASE = "https://cloud-images.ubuntu.com/test-s390x.img"
SNAPSHOT = "https://snapshot.ubuntu.com/ubuntu/20261206T000000Z/"
PACKAGE = "pool/main/q/qemu/example_s390x.deb"
PORTS = "https://ports.ubuntu.com/ubuntu-ports/"


@pytest.fixture
def manifest(tmp_path):
    path = tmp_path / "tools.json"
    path.write_text(json.dumps({
        "baseImage": BASE,
        "baseSha256": "a" * 64,
        "snapshot": SNAPSHOT,
        "debs": {"example_s390x.deb": {"path": PACKAGE, "sha256": "b" * 64}},
    }), encoding="utf-8")
    return path


def test_media_prefers_ports_and_falls_back_to_the_pinned_snapshot(manifest, tmp_path, monkeypatch):
    calls = []

    def download(url, destination, digest):
        calls.append((url, destination.relative_to(tmp_path), digest))
        if url == PORTS + PACKAGE:
            raise HTTPError(url, 503, "unavailable", None, None)

    monkeypatch.setattr(ibm_z_media, "download_verified", download)
    ibm_z_media.prepare_media(manifest, tmp_path)
    assert [(url, path.as_posix(), digest) for url, path, digest in calls] == [
        (BASE, "base.qcow2", "a" * 64),
        (PORTS + PACKAGE, "debs/example_s390x.deb", "b" * 64),
        (SNAPSHOT + PACKAGE, "debs/example_s390x.deb", "b" * 64),
    ]


def test_media_never_falls_back_after_an_integrity_failure(manifest, tmp_path, monkeypatch):
    calls = []

    def download(url, destination, digest):
        calls.append(url)
        if url.startswith(PORTS):
            raise RuntimeError("Downloaded workspace tool checksum mismatch")

    monkeypatch.setattr(ibm_z_media, "download_verified", download)
    with pytest.raises(RuntimeError, match="checksum mismatch"):
        ibm_z_media.prepare_media(manifest, tmp_path)
    assert calls == [BASE, PORTS + PACKAGE]


def test_media_rejects_invalid_manifest_before_downloading(manifest, tmp_path, monkeypatch):
    pins = json.loads(manifest.read_text(encoding="utf-8"))
    pins["debs"]["example_s390x.deb"]["path"] = "pool/../example_s390x.deb"
    manifest.write_text(json.dumps(pins), encoding="utf-8")
    calls = []
    monkeypatch.setattr(ibm_z_media, "download_verified", lambda *args: calls.append(args))
    with pytest.raises(ValueError, match="Invalid IBM Z package path"):
        ibm_z_media.prepare_media(manifest, tmp_path)
    assert calls == []
