from dataclasses import make_dataclass
import hashlib
import json
from pathlib import Path

import pytest

from emule_workspace import local_release_android as local


@pytest.fixture
def local_candidate(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    output = tmp_path / "output"
    output.mkdir()
    rust = workspace / "repos/emulebb-rust"
    source = "a" * 40
    executor = "f" * 40
    version = "0.1.0-beta.2.nightly.20000101.gaaaaaaa"
    pins = {"EMULEBB_BUILD_REF": "b" * 40, "EMULEBB_APK_BUILD_REF": "c" * 40,
            "EMULEBB_TOOLING_REF": "d" * 40, "MINIUPNP_REF": "e" * 40, "PCPNATPMP_REF": "1" * 40}
    paths = {}
    digests = {}

    def write(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    for kind, name in (("apk", "payload.apk"), ("manifest", "payload.apk.manifest.json"), ("sbom", "payload.spdx.json")):
        paths[kind] = name
        digests[kind + "Sha256"] = write(output / name, b"{}")
    names = local.android_package.names(version, "x86_64")
    native_manifest = output / names["manifest"]
    native_digest = write(native_manifest, json.dumps({
        "schema": "emulebb.rust.package/2",
        "sha256": write(output / names["archive"], b"peer archive"),
        "sbomSha256": write(output / names["sbom"], b"peer sbom"),
    }).encode())
    admission = {**paths, **digests, "source": local._release_materials(source, pins, "EMULEBB_APK_BUILD_REF"),
                 "harnessSha": "2" * 40, "version": version}
    contract = b"pinned contract"

    def checkout(repo, sha, target, *, portable):
        assert portable
        if target.name == "tooling":
            assert sha == pins["EMULEBB_TOOLING_REF"]
            write(target / local.OPENAPI, contract)
        else:
            assert sha == admission["harnessSha"]
            target.mkdir()

    def prepare(layout, **options):
        assert options["peer_build_ref"] == pins["EMULEBB_BUILD_REF"] and options["legacy_metadata"] is True
        assert options["local_materials"]["emulebbBuild"] == pins["EMULEBB_BUILD_REF"]
        target = options["local_directory"]
        peer_digest = write(target / "emulebb-rust", b"verified peer")
        write(target / "manifest.json", json.dumps({"files": {"emulebb-rust": {"sha256": peer_digest}}}).encode())
        return target

    monkeypatch.setattr(local, "_git", lambda *args: executor.encode())
    monkeypatch.setattr(local, "_checked_checkout", lambda path, sha, label: path)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {"pins": pins, "openapiSha256": hashlib.sha256(contract).hexdigest()})
    monkeypatch.setattr(local, "_checkout", checkout)
    monkeypatch.setattr(local, "admit_local_apk", lambda *args, **kwargs: admission)
    monkeypatch.setattr(local, "prepare_peer", prepare)
    monkeypatch.setattr(local, "_emulebb_rust_artifact_origin", lambda: {"origin": "local-development", "workflow": None})
    layout = make_dataclass("Layout", "emule_workspace_root output_root emulebb_rust_repo_root tests_repo_root tooling_repo_root".split())
    return layout(workspace, output, rust, None, None), {
        "rust_sha": source, "image": "apk36", "manifest": output / paths["manifest"],
        "manifest_sha256": digests["manifestSha256"], "apk_sha256": digests["apkSha256"], "version_code": 1,
        "peer_manifest": native_manifest, "peer_manifest_sha256": native_digest,
    }


def test_local_qualification_selects_exact_producer_and_rechecks_mounted_bytes(local_candidate, monkeypatch):
    layout, options = local_candidate
    marker = Path("retained-report.json")

    def probe(selected, *, image, local_apk_payload):
        assert image == "apk36" and selected.tests_repo_root.parent == selected.tooling_repo_root.parent
        assert local_apk_payload.executor_build_sha == "f" * 40
        assert local_apk_payload.producer_source["emulebbBuild"] == "c" * 40
        local_apk_payload.recheck()
        (local_apk_payload.peer / "emulebb-rust").write_bytes(b"changed")
        with pytest.raises(RuntimeError, match="input changed: emulebb-rust"):
            local_apk_payload.recheck()
        return marker

    monkeypatch.setattr(local, "probe_emulator_guest", probe)
    assert local.qualify_local_apk(layout, **options) == marker
    assert not list((layout.output_root / "tmp").iterdir())


def test_local_qualification_rejects_wrong_peer_manifest_before_boot(local_candidate):
    layout, options = local_candidate
    with pytest.raises(RuntimeError, match="independently hashed manifest"):
        local.qualify_local_apk(layout, **(options | {"peer_manifest_sha256": "0" * 64}))
