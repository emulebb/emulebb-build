"""Local ARM64 replay accepts exact retained inputs and emits local-only evidence."""

from argparse import Namespace
from contextlib import contextmanager
import hashlib
from io import BytesIO
import json
from pathlib import Path
import tarfile
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from emule_workspace import arm64_compose_replay as replay
from emule_workspace.release import _sha256


def _write_tar(path, files):
    with tarfile.open(path, "x") as archive:
        for name, body in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(body)
            archive.addfile(entry, BytesIO(body))


def _write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture
def media(tmp_path):
    root = tmp_path / "media"
    sources = root / replay.MEDIA
    sources.mkdir(parents=True)
    (root / "artifacts").mkdir()
    recipe = b"FROM debian"
    documents = {name: name.encode() for name in (*replay.TEMPLATES.values(), "SETUP.md")}
    compose = sources / "compose.tar"
    _write_tar(compose, {f"packaging/docker/{name}": data for name, data in {**documents, "Dockerfile": recipe}.items()})
    harness = sources / "harness.tar"
    arm64 = {"manifestDigest": "sha256:" + "a" * 64, "configDigest": "sha256:" + "b" * 64}
    _write_tar(harness, {"scripts/smoke-rust-container.py": (
        f"def oci_platform_identities(path):\n    return {{'linux/amd64': {{}}, 'linux/arm64': {arm64!r}}}\n"
    ).encode()})
    regctl = sources / "regctl-linux-arm64"
    regctl.write_bytes(b"regctl")
    version = "0.1.0-beta.2.nightly.20261206.g1111111"
    source = "1" * 40
    index = "sha256:" + "c" * 64
    archive = root / "artifacts" / f"{replay.image_prefix(version, 'debian')}-multiarch.oci.tar"
    manifest_path = archive.with_name(archive.name + ".manifest.json")
    _write_tar(archive, {"index.json": json.dumps({"schemaVersion": 2, "manifests": [{"digest": index}]}).encode()})
    inputs = []
    paths = [compose, harness, regctl, archive, manifest_path]
    for arch in replay.nas.ARCHITECTURES:
        directory = root / "packages" / "rust-linux" / version / f"gnu-{arch}"
        directory.mkdir(parents=True)
        asset = replay.image_package_name(version, arch, "debian")
        sbom = replay.package_sbom(asset)
        item = {"asset": asset, "sbom": sbom, "source": {"emulebbRust": {"commit": source}},
                "origin": "local-development", "workflow": None}
        for name, field in ((asset, "sha256"), (asset + ".manifest.json", "manifestSha256"), (sbom, "sbomSha256")):
            material = directory / name
            material.write_bytes(name.encode())
            item[field] = _sha256(material)
            paths.append(material)
        inputs.append(item)
    _write_json(manifest_path, {
        "schema": "emulebb.rust.image/2", "origin": "local-development", "workflow": None, "sourceDirty": False,
        "version": version, "variant": "debian", "sourceSha": source, "builderSha": "2" * 40,
        "architectures": list(replay.nas.ARCHITECTURES), "archive": archive.name, "archiveSha256": _sha256(archive),
        "ociManifestDigest": index, "inputs": inputs, "dockerfileSha256": hashlib.sha256(recipe).hexdigest(),
    })
    receipt = tmp_path / "runtime-inputs.json"
    _write_json(receipt, {"status": "verified-read-only-media", "fixture": {
        "version": version, "sourceSha": source, "builderSha": "2" * 40, "harnessSha": "3" * 40,
        "platform": "linux/arm64", "composeTarSha256": _sha256(compose), "harnessTarSha256": _sha256(harness),
    }, "artifactInputs": {path.relative_to(root).as_posix(): _sha256(path) for path in paths}})
    args = Namespace(input_root=root, inputs=receipt, inputs_sha256=_sha256(receipt), compose_tar=None,
                     harness_tar=None, regctl=None)
    return args, paths, documents, arm64


def test_preflight_commits_local_arm64_authority(media, tmp_path):
    args, paths, documents, arm64 = media
    authority, archive, compose, regctl = replay._verified_media(args, tmp_path / "scratch")
    assert authority["origin"] == "local-development"
    assert authority["publicationEligible"] is False
    assert authority["imageManifestDigest"] == arm64["manifestDigest"]
    assert authority["imageConfigDigest"] == arm64["configDigest"]
    assert authority["templateSha256"] == {name: hashlib.sha256(documents[name]).hexdigest()
                                           for name in replay.TEMPLATES.values()}
    assert (archive, compose, regctl) == (paths[3], documents, paths[2])


@pytest.mark.parametrize("offset", [0, 1, 2, 3, 4, -1])
def test_preflight_rejects_tampered_retained_material(media, tmp_path, offset):
    args, paths, _, _ = media
    paths[offset].write_bytes(b"changed")
    with pytest.raises(RuntimeError, match="differs from its SHA-256 pin"):
        replay._verified_media(args, tmp_path / "scratch")


@pytest.mark.parametrize("mismatch", [None, "imageConfigDigest", "composeSha256"])
@pytest.mark.parametrize("preloaded", [False, True])
def test_run_checks_harness_receipts_and_writes_local_replay_index(media, tmp_path, monkeypatch, mismatch, preloaded):
    args, _, _, _ = media
    scratch = tmp_path / "scratch"
    output = tmp_path / "output"
    output.mkdir()
    authority, archive, documents, regctl = replay._verified_media(args, scratch)
    public = f"{replay.nas.PUBLIC_REPOSITORY}@{authority['ociManifestDigest']}"
    address = "127.0.0.1:12345"
    mirror = f"{address}/{replay.nas.MIRROR_REPOSITORY}@{authority['ociManifestDigest']}"
    pin = ["helper-receipt.json", "e" * 64] if preloaded else None
    helpers = {"registry": {"reference": replay.nas.REGISTRY_IMAGE, "configDigest": "sha256:" + "a" * 64}}
    events = []

    def verify(images, inspect):
        assert images == helpers
        assert inspect(replay.nas.REGISTRY_IMAGE) == "expected image metadata"

    def docker(*flags, **_kwargs):
        events.append(flags[:3])
        if flags[1] == "version":
            return "linux/arm64"
        assert flags == ("docker", "image", "inspect", "--platform", "linux/arm64", replay.nas.REGISTRY_IMAGE)
        return "expected image metadata"

    @contextmanager
    def registry(**options):
        assert options == ({"preloaded_arm64": True} if preloaded else {})
        assert events == ([("docker", "version", "--format"), ("docker", "image", "inspect")] if preloaded else [])
        yield address

    def import_archive(selected_address, selected_archive, index, *, executable):
        assert (selected_address, selected_archive, index) == (address, archive, authority["ociManifestDigest"])
        assert (scratch / "regctl").read_bytes() == regctl.read_bytes()
        assert executable == str(scratch / "regctl")
        return mirror

    def run(command, **kwargs):
        assert kwargs.get("timeout") is None
        report = Path(command[command.index("--report-path") + 1])
        bundle = Path(command[4])
        with ZipFile(bundle) as zipped:
            hashes = {name: hashlib.sha256(zipped.read(name)).hexdigest() for name in zipped.namelist()}
        data = {"status": "passed", "platform": "linux/arm64", "runtimeExecution": "native", "runtimeImage": mirror,
                "image": public, "imageManifestDigest": authority["imageManifestDigest"],
                "imageConfigDigest": authority["imageConfigDigest"], "releaseVersion": authority["version"],
                "bundleSha256": _sha256(bundle), "cleanup": "passed", "composeSha256": hashes}
        if preloaded and report.name == "gluetun-smoke.json":
            assert command[-3:] == ["--preloaded-helpers", *pin]
            data.update(preloadedHelpers=helpers, preloadedHelpersSha256=pin[1])
        else:
            assert "--preloaded-helpers" not in command
        if mismatch:
            data[mismatch] = "changed"
        _write_json(report, data)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(replay.nas, "_registry", registry)
    monkeypatch.setattr(replay.nas, "_mirror", import_archive)
    monkeypatch.setattr(replay.subprocess, "run", run)
    monkeypatch.setattr(replay, "_helper_receipt", lambda *_args: (helpers, verify))
    monkeypatch.setattr(replay.nas, "_command", docker)
    if mismatch:
        with pytest.raises(RuntimeError, match="exact bound evidence|required release identity"):
            replay._run(archive, authority, documents, regctl, scratch, output, helper_pin=pin)
        return
    assert replay._run(archive, authority, documents, regctl, scratch, output, helper_pin=pin) == 0
    index = json.loads((output / "local-compose-index.json").read_text(encoding="utf-8"))
    assert index["publicationEligible"] is False and index["origin"] == "local-development"
    assert index["registryCleanup"] == "passed"
    if preloaded:
        assert index["preloadedHelpers"] == helpers and index["preloadedHelpersSha256"] == pin[1]
    else:
        assert "preloadedHelpers" not in index
    for lane in ("plain", "gluetun"):
        assert index["stages"][lane] == {"exitCode": 0, "bundleSha256": _sha256(output / f"{lane}-local.zip"),
                                         "reportSha256": _sha256(output / f"{lane}-smoke.json")}


def test_archived_harness_without_preloaded_support_fails_clearly(tmp_path):
    with pytest.raises(RuntimeError, match="exact Harness does not support"):
        replay._helper_receipt(tmp_path, ["helpers.json", "a" * 64])
