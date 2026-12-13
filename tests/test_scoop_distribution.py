"""Regression checks for the prepublication Scoop evidence boundary."""

from types import SimpleNamespace
from urllib.request import urlopen
from zipfile import ZipFile

import pytest

from emule_workspace import release, rust_distribution, scoop_distribution as scoop
from emule_workspace.release_candidate import _distribution_evidence


def _fixture(tmp_path, monkeypatch, *, channel="nightly"):
    core = tmp_path / "core"
    core.mkdir()
    root = tmp_path / "qualified"
    root.mkdir()
    version = "1.2.3"
    stem = f"emulebb-rust-v{version}"
    digest = "7" * 64
    source = {"emulebbRust": "a" * 40, "emulebbBuildTests": "b" * 40}
    workflow = {"repository": "emulebb/emulebb-rust", "runId": "10", "runAttempt": "2", "workflowSha": "c" * 40}
    context = SimpleNamespace(stem=stem, version=version, source=source, workflow=workflow, channel=channel)
    monkeypatch.setattr(release, "_assert_emulebb_rust_package_contents", lambda *_: None)
    payloads = {}
    for arch in scoop.SCOOP_ARCH:
        asset = core / f"{stem}-windows-{arch}.zip"
        with ZipFile(asset, "w") as archive:
            archive.writestr("emulebb-rust/emulebb-rust.exe", arch.encode())
            archive.writestr("emulebb-rust/webui/index.html", b"<html></html>")
        payloads[arch] = {
            "arch": arch, "asset": asset.name, "sha256": scoop._sha256(asset),
            "url": f"{rust_distribution.RELEASES}/download/rust-v{version}/{asset.name}",
            "source": source["emulebbRust"],
        }
        scoop._write_json(asset.with_suffix(".zip.manifest.json"), {
            "asset": asset.name, "version": version, "platform": arch,
            "sha256": payloads[arch]["sha256"],
            "source": {"emulebbRust": {"commit": source["emulebbRust"]}},
        })
    public = root / f"{stem}-scoop.json"
    scoop._public_manifest(public, context, payloads)
    scoop._write_json(root / f"{stem}-distribution-scoop.json", {
        "origin": "github-actions", "workflow": workflow, "baseCandidateManifestSha256": digest,
    })
    for arch, payload in payloads.items():
        scoop._write_json(root / scoop._distribution_smoke_name(context, "scoop", arch), {
            **scoop._identity(context, digest, arch), "workflow": workflow,
            **scoop._payload_proof(payload, core / payload["asset"], public),
            "appVersion": version, "appBuild": "release", "appPlatform": arch, "appChannel": channel,
            "appSourceRevision": source["emulebbRust"], "profile": "fresh-local-only",
            "unauthenticatedStatus": 401, "restStatus": True, "webuiAssets": 1, "gracefulShutdown": True,
            "externalProfile": {name: {"before": digest, "after": digest} for name in scoop.PROFILE_FILES},
        })
    return root, core, context, digest


@pytest.mark.parametrize("channel", ["nightly", "stable"])
def test_scoop_requires_both_verified_native_receipts(tmp_path, monkeypatch, channel):
    root, core, context, digest = _fixture(tmp_path, monkeypatch, channel=channel)
    assert scoop.verify_scoop_distribution(root, core, context, base_manifest_sha256=digest) is None
    if channel == "stable":
        proof = root / scoop._distribution_smoke_name(context, "scoop", "x64")
        data = scoop._read(proof)
        scoop._write_json(proof, {**data, "appChannel": "nightly"})
        with pytest.raises(RuntimeError, match="Scoop/x64 native proof"):
            scoop.verify_scoop_distribution(root, core, context, base_manifest_sha256=digest)
        scoop._write_json(proof, data)
    (root / scoop._distribution_smoke_name(context, "scoop", "arm64")).unlink()
    with pytest.raises(RuntimeError, match="arm64-smoke"):
        scoop.verify_scoop_distribution(root, core, context, base_manifest_sha256=digest)


@pytest.mark.parametrize(("field", "altered"), [
    ("inputSha256", "2" * 64),
    ("manifestSha256", "3" * 64),
    ("runnerMachine", "amd64"),
    ("workflow", {"repository": "emulebb/emulebb-rust", "runId": "10", "runAttempt": "1", "workflowSha": "c" * 40}),
    ("harnessSha", "d" * 40),
    ("checksumMismatchRejected", False),
    ("unauthenticatedStatus", 200),
    ("gracefulShutdown", False),
    ("externalProfile", {name: {"before": "2" * 64, "after": "3" * 64} for name in scoop.PROFILE_FILES}),
])
def test_scoop_refuses_mismatched_evidence(tmp_path, monkeypatch, field, altered):
    root, core, context, digest = _fixture(tmp_path, monkeypatch)
    native = root / scoop._distribution_smoke_name(context, "scoop", "arm64")
    data = scoop._read(native)
    data[field] = altered
    scoop._write_json(native, data)
    with pytest.raises(RuntimeError):
        scoop.verify_scoop_distribution(root, core, context, base_manifest_sha256=digest)


def test_public_urls_cannot_be_remapped(tmp_path, monkeypatch):
    root, core, context, digest = _fixture(tmp_path, monkeypatch)
    public = root / f"{context.stem}-scoop.json"
    data = scoop._read(public)
    data["architecture"]["arm64"]["url"] = "http://127.0.0.1/arm64.zip"
    scoop._write_json(public, data)
    with pytest.raises(RuntimeError, match="public manifest"):
        scoop.verify_scoop_distribution(root, core, context, base_manifest_sha256=digest)


@pytest.mark.parametrize("sealed", [False, True])
def test_scoop_revalidates_after_original_base_manifest_is_removed(tmp_path, monkeypatch, sealed):
    root, core, context, digest = _fixture(tmp_path, monkeypatch)
    base = core / f"{context.stem}-candidate-manifest.json"
    if sealed:
        scoop._write_json(base, {"optionalDistributions": {"scoop": {}}})
        assert scoop._sha256(base) != digest
    assert scoop.verify_scoop_distribution(root, core, context, base_manifest_sha256=digest) is None
    with pytest.raises(RuntimeError, match="does not match the exact base candidate"):
        _distribution_evidence(root, core, context, "scoop", base_manifest_sha256="8" * 64)


@pytest.mark.parametrize("suffix", [".zip", ".zip.manifest.json"])
def test_scoop_replay_rejects_tampered_retained_payload(tmp_path, monkeypatch, suffix):
    root, core, context, digest = _fixture(tmp_path, monkeypatch)
    artifact = core / f"{context.stem}-windows-arm64{suffix}"
    artifact.write_bytes(b"tampered")
    with pytest.raises(RuntimeError, match="Windows ZIPs failed exact package validation"):
        scoop.verify_scoop_distribution(root, core, context, base_manifest_sha256=digest)


def test_scoop_producer_requires_original_base_inventory(tmp_path, monkeypatch):
    _, core, context, digest = _fixture(tmp_path, monkeypatch)
    with pytest.raises(RuntimeError, match="candidate-manifest.json"):
        scoop._base_inputs(core, context, digest)

    records = [scoop._record(path) for path in sorted(core.iterdir())]
    monkeypatch.setattr(scoop, "_base_distribution_context", lambda *_, **_options: (context, {"artifacts": records}))
    assert set(scoop._base_inputs(core, context, digest)) == set(scoop.SCOOP_ARCH)
    sidecar = core / f"{context.stem}-windows-arm64.zip.manifest.json"
    sidecar.write_bytes(sidecar.read_bytes() + b" ")
    with pytest.raises(RuntimeError, match="Scoop input .*zip.manifest.json"):
        scoop._base_inputs(core, context, digest)


def test_checksum_probe_reuses_the_exact_release_route(tmp_path):
    asset = tmp_path / "current.zip"
    asset.write_bytes(b"real archive")
    payloads = {"x64": {"asset": asset.name}}
    with scoop._local_zip_server(tmp_path, payloads, asset.name) as (url, state):
        route = f"{url}/{asset.name}"
        with urlopen(route, timeout=2) as response:
            assert response.read() != asset.read_bytes()
        state["corrupt"] = False
        with urlopen(route, timeout=2) as response:
            assert response.read() == asset.read_bytes()
