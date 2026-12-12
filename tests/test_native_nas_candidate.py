"""Exercise the NAS asset set and independently bound package receipts."""

import json

import pytest

from emule_workspace.native_nas_candidate import QDK_REVISION, native_nas_names, verify_native_nas
from emule_workspace.release import _sha256
from emule_workspace.release_candidate import CandidateContext, public_names


@pytest.fixture
def nas_candidate(tmp_path):
    source = {"emulebbRust": "a" * 40}
    workflow = {"repository": "emulebb/emulebb-rust", "runId": "110", "runAttempt": "2", "workflowSha": "a" * 40}
    context = CandidateContext("0.1.0", "stable", source, workflow, release_validator_build_sha="b" * 40)
    portable_source = {"emulebbRust": {"commit": source["emulebbRust"]}}
    manifests = {}
    for cpu, architecture in (("amd64", "x64"), ("arm64", "arm64")):
        portable = tmp_path / f"{context.stem}-linux-{cpu}-musl.tar.zst"
        portable.write_bytes(f"portable {cpu}".encode())
        portable_manifest = portable.with_name(portable.name + ".manifest.json")
        portable_manifest.write_text(json.dumps({
            "asset": portable.name, "source": portable_source, "sha256": _sha256(portable),
        }), encoding="utf-8")
        for vendor, suffix, facts in (
            ("synology", f"synology-dsm-{cpu}.spk", {
                "platform": f"synology-dsm-{cpu}", "archiveSha256": _sha256(portable),
                "archiveManifestSha256": _sha256(portable_manifest),
            }),
            ("qnap", f"qnap-qts-{cpu}.qpkg", {
                "architecture": architecture, "qdkRevision": QDK_REVISION, "derivedFrom": {
                    "asset": portable.name, "sha256": _sha256(portable),
                    "manifestSha256": _sha256(portable_manifest),
                },
            }),
        ):
            package = tmp_path / f"{context.stem}-{suffix}"
            package.write_bytes(suffix.encode())
            manifest = package.with_name(package.name + ".manifest.json")
            manifest.write_text(json.dumps({
                "schema": f"emulebb.rust.{vendor}-native-package/1", "status": "passed", "version": context.version,
                "origin": "github-actions", "workflow": workflow, "sourceDirty": False, "source": portable_source,
                "asset": package.name, "sha256": _sha256(package), "nativeNasBuilder": context.release_validator_build_sha,
                "qualificationScope": "static-package", "nativeGuestExecution": "pending",
                "workflowJob": "native-nas-package", **facts,
            }), encoding="utf-8")
            manifests[vendor, cpu] = (package, manifest)
    return tmp_path, context, manifests


def test_stable_includes_exact_native_nas_inventory(nas_candidate):
    root, context, _ = nas_candidate
    names = native_nas_names(context.version)
    assert len(names) == 8 and names <= public_names(context)
    results = verify_native_nas(root, context)
    assert set(results) == {"synology-dsm-amd64", "synology-dsm-arm64", "qnap-qts-amd64", "qnap-qts-arm64"}
    assert {item["qualificationScope"] for item in results.values()} == {"static-package"}


@pytest.mark.parametrize("failure", ["missing", "source", "bytes", "base", "builder"])
def test_stable_rejects_incomplete_or_unbound_nas_evidence(nas_candidate, failure):
    root, context, manifests = nas_candidate
    package, proof = manifests["qnap", "arm64"]
    if failure == "missing":
        proof.unlink()
    elif failure == "bytes":
        package.write_bytes(b"substituted artifact")
    else:
        record = json.loads(proof.read_bytes())
        if failure == "source":
            record["source"]["emulebbRust"]["commit"] = "d" * 40
        elif failure == "base":
            record["derivedFrom"]["sha256"] = "d" * 64
        else:
            record["nativeNasBuilder"] = "d" * 40
        proof.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(RuntimeError, match="qnap-qts-arm64"):
        verify_native_nas(root, context)
