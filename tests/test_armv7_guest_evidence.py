import copy
import hashlib
import json
from zipfile import ZipFile

import pytest

from emule_workspace import armv7_guest_evidence as guest
from emule_workspace.release_candidate import CandidateContext


def _sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def exact_armv7_guest(tmp_path):
    source = {
        "emulebbRust": "1" * 40, "emulebbBuild": "2" * 40, "emulebbBuildTests": "3" * 40,
        "emulebbTooling": "4" * 40, "emulebbMiniupnp": "5" * 40, "emulebbLibpcpnatpmp": "6" * 40,
    }
    workflow = {"repository": "emulebb/emulebb-build", "runId": "15", "runAttempt": "2", "workflowSha": "2" * 40}
    context = CandidateContext("0.1.1-nightly.20261218.g11111111", "nightly", source, workflow)
    asset = f"{context.stem}-{guest.PLATFORM}.tar.zst"
    package = b"example compressed archive"
    sbom = b'{"spdxVersion":"SPDX-2.3"}\n'
    (tmp_path / asset).write_bytes(package)
    (tmp_path / guest.package_sbom(asset)).write_bytes(sbom)
    manifest = {
        "schema": "emulebb.rust.package/2", "package": "emulebb-rust", "version": context.version,
        "sourceDirty": False, "asset": asset, "sha256": _sha(package), "sbom": guest.package_sbom(asset),
        "sbomSha256": _sha(sbom), "source": {name: {"commit": sha} for name, sha in context.materials.items()},
        "origin": "github-actions", "workflow": workflow, "channel": context.channel,
        "platform": guest.PLATFORM, "target": guest.TARGET, "libc": "gnu",
        "cargoLockSha256": "7" * 64,
    }
    manifest_bytes = json.dumps(manifest).encode()
    (tmp_path / (asset + ".manifest.json")).write_bytes(manifest_bytes)
    pins = {"target": "armv7", "sourceSha": "1" * 40, "harnessSha": "3" * 40,
            "packageSha256": _sha(package), "manifestSha256": _sha(manifest_bytes)}
    payload = {"name": "test.bin", "sizeBytes": 12 * 1024**2, "sha256": "a" * 64}
    partial = {"state": "stopped", "intent": "stopped", "partsTotal": 2,
               "verifiedPartIndices": [0], "verifiedBytes": 1024}
    transfer = {
        "retainedCompletedJob": True, "sourceDiscovery": "ed2k-link-direct-source",
        "publicDiscoveryDisabled": True, "gracefulShutdowns": 3,
        "jobId": "1", "snapshotCounts": {"unfinished": 0, "completed": 1}, "payload": payload,
        "sharedFile": {"displayName": payload["name"], "sizeBytes": payload["sizeBytes"], "hash": "a" * 32},
        "delivery": {
            "id": "1", "hash": "a" * 32, "state": "completed", "completedBytes": payload["sizeBytes"],
            "sharedFileRegistered": True, "deliveredPathWithinIncoming": True, "deliveredSha256": payload["sha256"],
            "deliveryOwnership": "owned",
        },
        "partialRestart": {"sameProfile": True, "sameBinary": True, "startRequested": True,
                           "downloadLimitRestored": True, "before": partial, "after": partial},
    }
    elf = {"elfBits": 32, "elfMachine": 40, "interpreter": "/lib/ld-linux-armhf.so.3"}
    result = {
        "status": "passed", "asset": asset, "assetSha256": _sha(package), "packageManifestSha256": _sha(manifest_bytes),
        "sbomSha256": _sha(sbom), "sourceSha": pins["sourceSha"], "appSourceRevision": pins["sourceSha"],
        "appVersion": context.version, "appChannel": context.channel, "appBuild": "release", "appPlatform": "arm",
        "unauthenticatedStatus": 401, "restStatus": True, "gracefulShutdown": True, "webuiAssets": 3,
        "portableAbi": {
            "guestOS": "Linux", "guestMachine": "armv7l", "target": guest.TARGET,
            "executables": {name: elf for name in ("emulebb-profile-init", "emulebb-rust")},
            "sparseLargeFile": {"offsetBytes": 2**32 + 4096, "logicalSizeBytes": 2**32 + 4127, "allocatedBytes": 4096},
        },
        "localDownload": transfer,
        "parallelDownloads": {
            "status": "passed", "jobs": 16, "sourcePeers": 16, "payloadBytesEach": 4 * 1024**2,
            "snapshotCounts": {"completed": 17, "unfinished": 0}, "auxiliarySourceExitCodes": [0] * 15,
            "sampledPeaks": {"chargedActive": 4}, "resourceSamples": 18, "qualificationScope": {"realPayload": True},
            "deliveries": [{
                "id": str(index), "hash": f"{index:032x}", "deliveredSha256": f"{index:064x}",
                "state": "completed", "completedBytes": 4 * 1024**2,
                "deliveredPathWithinIncoming": True, "sharedFileRegistered": True, "deliveryOwnership": "owned",
            } for index in range(2, 18)],
        },
    }
    smoke = {
        "schema": "emulebb.rust.package-smoke/3", "status": "passed", "sourceSha": pins["sourceSha"],
        "harnessSha": pins["harnessSha"], "runtimeExecution": "native", "platform": guest.PLATFORM, "results": [result],
        "origin": "local-development", "workflow": None,
    }
    console = b"ARMv7 synthetic framed receipt\n"
    evidence = {
        "package-artifact.json": {
            "id": 777, "digest": "sha256:" + "c" * 64, "expired": False,
            "name": "armv7-diagnostic-package-2", "workflow_run": {"id": 15, "head_sha": workflow["workflowSha"]},
        },
        "media.json": {
            **pins, "schema": "emulebb.rust.portable-replay-media/1", "status": "verified",
            "packageOrigin": "github-actions", "publicationEligible": False, "packageWorkflow": workflow,
            "initramfsSha256": "d" * 64, "mode": "full-smoke", "runtimeExecuted": False, "openApiSha256": "8" * 64,
            "kernelSha256": "f" * 64, "artifactId": 777, "artifactSha256": "c" * 64,
        },
        "runtime/runtime-inputs.json": {
            **pins, "backingSha256": [], "mediaSha256": {"base": "e" * 64, "initrd": "d" * 64, "kernel": "f" * 64},
        },
        "runtime/runtime-exit.json": {
            "target": "armv7", "guestExit": 0, "qemuExit": 0, "serialSha256": _sha(console),
            "timeout": False, "baseUnchanged": True, "shutdownMarker": True, "publicationEligible": False,
            "evidenceError": None, "coldChecks": [{"commandExit": 0, "check-errors": 0}],
        },
        "runtime/package-smoke.json": smoke,
    }
    return context, console, evidence


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("older-attempt", "ARMv7 package artifact"),
    ("mismatched-source", "ARMv7 guest inputs"),
    ("mismatched-openapi", "ARMv7 replay media"),
    ("mismatched-kernel", "ARMv7 guest media"),
    ("cold-disk", "ARMv7 cold disk"),
    ("changed-serial-report", "reconstructed from the console"),
    ("preflight-only", "ARMv7 package smoke"),
    ("missing-sparse", "beyond 4 GiB"),
    ("missing-parallel", "sixteen delivered payloads"),
    ("unowned-parallel", "ownership of every delivered fixture"),
])
def test_armv7_verification_requires_the_same_attempt_and_full_native_report(tmp_path, exact_armv7_guest, fault, error):
    context, console, evidence = exact_armv7_guest
    smoke = evidence["runtime/package-smoke.json"]
    result = smoke["results"][0]
    if fault == "older-attempt":
        evidence["package-artifact.json"]["name"] = "armv7-diagnostic-package-1"
    elif fault == "mismatched-source":
        evidence["runtime/runtime-inputs.json"]["sourceSha"] = "9" * 40
    elif fault == "mismatched-openapi":
        evidence["media.json"]["openApiSha256"] = "9" * 64
    elif fault == "mismatched-kernel":
        evidence["runtime/runtime-inputs.json"]["mediaSha256"]["kernel"] = "9" * 64
    elif fault == "cold-disk":
        evidence["runtime/runtime-exit.json"]["coldChecks"][0]["check-errors"] = 3
    elif fault == "preflight-only":
        smoke["schema"] = "emulebb.rust.armv7-profile-preflight/1"
    elif fault == "missing-sparse":
        result["portableAbi"]["sparseLargeFile"]["offsetBytes"] = 2**32
    elif fault == "missing-parallel":
        result["parallelDownloads"]["deliveries"].pop()
    elif fault == "unowned-parallel":
        result["parallelDownloads"]["deliveries"][0]["deliveryOwnership"] = "unowned"
    serial_smoke = copy.deepcopy(smoke)
    if fault == "changed-serial-report":
        serial_smoke["status"] = "failed"
    archive = tmp_path / "guest.zip"
    with ZipFile(archive, "w") as entries:
        entries.writestr("runtime/guest-console.log", console)
        for name, value in evidence.items():
            entries.writestr(name, json.dumps(value))

    def read_serial(target, observed):
        assert target == "armv7"
        assert observed == console
        return {"target": target, "serialSha256": _sha(console), "shutdownMarker": True, "guestExit": 0,
                "guestReport": serial_smoke}

    def verify():
        return guest.verify_hosted_armv7_package(
            tmp_path, archive, context=context, package_artifact_id=777, package_artifact_sha256="c" * 64,
            guest_archive_sha256=_sha(archive.read_bytes()), base_sha256="e" * 64,
            cargo_lock_sha256="7" * 64, openapi_sha256="8" * 64, read_serial_evidence=read_serial,
        )

    if error is None:
        receipt = verify()
        assert receipt["publicationEligible"] is False
        assert receipt["workflow"] == context.workflow
        assert receipt["serialSha256"] == _sha(console)
    else:
        with pytest.raises(RuntimeError, match=error):
            verify()
