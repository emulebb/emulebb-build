"""An unpublished candidate joins all locally verified release evidence."""

import json
from pathlib import Path

import pytest

from emule_workspace import android_apk, android_package, local_release_assembly as assembly
from emule_workspace.platform_profiles import package_layout
from emule_workspace.release import _sha256
from emule_workspace.release_candidate import PROOF_SUFFIXES, package_sbom
from emule_workspace.rust_images import image_prefix


@pytest.fixture
def evidence(tmp_path):
    version = "1.2.3-beta.2.nightly.20000101.g" + "a" * 40
    stem = f"emulebb-rust-v{version}"

    def record(root, name):
        file = tmp_path / root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(str(file.relative_to(tmp_path)).encode())
        return {"path": file.relative_to(tmp_path).as_posix(), "sha256": _sha256(file)}

    native = {"version": version, "releaseDirs": {}, "platforms": {}, "localPreparedPackages": {}}
    for platform, names in package_layout(version).items():
        root = "native/" + platform
        native["releaseDirs"][platform] = root
        smoke = record(root, f"{stem}-package-smoke-{platform}.json")["sha256"]
        native["platforms"][platform] = [
            {"asset": name, "sha256": record(root, name)["sha256"], "smokeSha256": smoke,
             "packageManifestSha256": record(root, name + ".manifest.json")["sha256"],
             "sbomSha256": record(root, package_sbom(name))["sha256"]}
            for name in names
        ]
        if platform in {"linux-x64", "linux-arm64"}:
            execution = record(f"prepared/{platform}", "execution.json")
            native["localPreparedPackages"][platform] = {"execution": execution["path"],
                "executionSha256": execution["sha256"], "imageProof": record(f"prepared/{platform}", "image.json")}
    shells = {"version": version, "directories": {}, "packages": []}
    for abi in android_package.TARGETS:
        root = f"android/{abi}"
        shells["directories"][abi] = root
        artifacts = {name: record(root, name)["sha256"] for name in android_package.names(version, abi).values()}
        shells["packages"].append({"abi": abi, "artifacts": artifacts})

    apk = {"version": version}
    names = android_apk.public_names(version)
    for key in ("apk", "manifest", "sbom"):
        selected = record("apk", names[key])
        apk.update({key: selected["path"], key + "Sha256": selected["sha256"]})
    runtime = {"buildIdentity": {"version": version}, "apkSha256": apk["apkSha256"],
               "apkManifestSha256": apk["manifestSha256"],
               "reports": [{"api": api, **record(f"android/runtime/{api}", "validation.json")}
                           for api in range(31, 38)]}

    oci = {"version": version, "images": {}}
    for variant in ("alpine", "debian"):
        root = f"oci/{variant}"
        prefix = image_prefix(version, variant)
        archive = record(root, f"{prefix}-multiarch.oci.tar")
        oci["images"][variant] = {"archive": archive["path"], "archiveSha256": archive["sha256"],
                                  "manifest": record(root, f"{prefix}-multiarch.oci.tar.manifest.json"),
                                  "digest": record(root, f"{prefix}-multiarch.oci.digest"), "reports": {},
                                  "ociManifestDigest": "sha256:" + "a" * 64,
                                  "platforms": {"linux/amd64": {}, "linux/arm64": {}}}
        for cpu in ("amd64", "arm64"):
            reports = [record(f"{root}/{cpu}", f"{prefix}-image-{cpu}{suffix}") for suffix in PROOF_SUFFIXES]
            oci["images"][variant]["reports"][cpu] = {"artifacts": reports}
    return dict(version=version, native=native, shells=shells, apk=apk, runtime=runtime, oci=oci)


def test_inventory_joins_exact_bytes_without_copying_artifacts(tmp_path, evidence):
    actual = assembly.collect_candidate_artifacts(tmp_path, **evidence)
    original_files = {file.relative_to(tmp_path).as_posix() for file in tmp_path.rglob("*") if file.is_file()}
    assert {item["path"] for item in actual} == original_files
    assert [item["name"] for item in actual] == sorted({item["name"] for item in actual})
    assert all(item["sha256"] == _sha256(tmp_path / item["path"]) for item in actual)
    assert all(item["sizeBytes"] == (tmp_path / item["path"]).stat().st_size for item in actual)
    assert sum(Path(item["path"]).name == "validation.json" and item["name"].endswith("-runtime.json")
               for item in actual) == 7


def test_unpublished_inventory_binds_files_and_checksums(tmp_path, evidence):
    directory = tmp_path / "reports/candidate"
    directory.mkdir(parents=True)
    identity = {"rust_sha": "a" * 40, "inputs": {"pins": {"builder": "b" * 40}, "openapiSha256": "c" * 64}}
    evidence.pop("version")
    result = assembly.candidate_inventory(tmp_path, directory, **identity, **evidence)
    inventory = json.loads((tmp_path / result["inventory"]["path"]).read_bytes())
    assert inventory["publicationEligible"] is False and inventory["workflow"] is None
    assert len(inventory["artifacts"]) == result["artifactCount"]
    assert (directory / "SHA256SUMS").read_text().splitlines() == [
        f"{item['sha256']}  {item['path']}" for item in inventory["artifacts"]
    ]
    assert assembly.candidate_inventory(tmp_path, directory, **identity, **evidence, verify=True) == result
    (directory / "SHA256SUMS").write_bytes(b"replaced")
    with pytest.raises(RuntimeError, match="checksums differs"):
        assembly.candidate_inventory(tmp_path, directory, **identity, **evidence, verify=True)


def test_unpublished_notes_bind_every_local_artifact(tmp_path, evidence):
    directory = tmp_path / "reports/candidate"
    directory.mkdir(parents=True)
    identity = {"rust_sha": "a" * 40, "inputs": {"pins": {"builder": "b" * 40}, "openapiSha256": "c" * 64}}
    evidence.pop("version")
    inventory = assembly.candidate_inventory(tmp_path, directory, **identity, **evidence)

    def renderer(payload, _layout, manifest, *, local_asset_urls):
        assert payload["publicationEligible"] is False and payload["workflow"] is None
        assert "archiveName" in payload["images"]["debian"]
        assert local_asset_urls[manifest] == manifest
        return "\n".join(f"[{name}]({url})" for name, url in local_asset_urls.items())

    result = assembly.candidate_notes(tmp_path, directory, inventory, evidence["oci"], renderer)
    assert assembly.candidate_notes(tmp_path, directory, inventory, evidence["oci"], renderer, verify=True) == result
    path = tmp_path / result["notes"]["path"]
    assert "../../native/" in path.read_text(encoding="utf-8")
    path.write_bytes(b"changed")
    with pytest.raises(RuntimeError, match="notes differ"):
        assembly.candidate_notes(tmp_path, directory, inventory, evidence["oci"], renderer, verify=True)
    with pytest.raises(RuntimeError, match="do not link the exact verified candidate inventory"):
        assembly.candidate_notes(tmp_path, directory, inventory, evidence["oci"], lambda *args, **kwargs: "[Wrong](other.zip)")


@pytest.mark.parametrize("problem, message", [
    ("mutated-native", "artifact bytes changed"), ("missing-shell", "both Android native shell"),
    ("missing-guest", "one Android runtime report"), ("wrong-apk", "differs from the admitted APK"),
    ("missing-cpu", "both native CPUs"), ("missing-oci-report", "incomplete named artifact inventory"),
])
def test_inventory_rejects_incomplete_or_changed_evidence(tmp_path, evidence, problem, message):
    if problem == "mutated-native":
        package = evidence["native"]["platforms"]["windows-x64"][0]
        (tmp_path / "native/windows-x64" / package["asset"]).write_bytes(b"unqualified")
    elif problem == "missing-shell":
        evidence["shells"]["packages"].pop()
    elif problem == "missing-guest":
        evidence["runtime"]["reports"].pop()
    elif problem == "wrong-apk":
        evidence["runtime"]["apkSha256"] = "0" * 64
    elif problem == "missing-cpu":
        del evidence["oci"]["images"]["debian"]["reports"]["arm64"]
    else:
        evidence["oci"]["images"]["debian"]["reports"]["arm64"]["artifacts"].pop()
    with pytest.raises(RuntimeError, match=message):
        assembly.collect_candidate_artifacts(tmp_path, **evidence)
