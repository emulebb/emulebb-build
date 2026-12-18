import copy
import hashlib
import json
from zipfile import ZipFile

import pytest

from emule_workspace import armv7_guest_evidence as guest
from emule_workspace.release_candidate import CandidateContext


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _exact_guest(tmp_path, name):
    port = guest._PORTS[name]
    source = {
        "emulebbRust": "1" * 40, "emulebbBuild": "2" * 40, "emulebbBuildTests": "3" * 40,
        "emulebbTooling": "4" * 40, "emulebbMiniupnp": "5" * 40, "emulebbLibpcpnatpmp": "6" * 40,
    }
    workflow = {"repository": "emulebb/emulebb-build", "runId": "15", "runAttempt": "2", "workflowSha": "2" * 40}
    context = CandidateContext("0.1.1-nightly.20261218.g11111111", "nightly", source, workflow)
    asset = f"{context.stem}-{port.platform}.tar.zst"
    package = b"example compressed archive"
    sbom = b'{"spdxVersion":"SPDX-2.3"}\n'
    (tmp_path / asset).write_bytes(package)
    (tmp_path / guest.package_sbom(asset)).write_bytes(sbom)
    manifest = {
        "schema": "emulebb.rust.package/2", "package": "emulebb-rust", "version": context.version,
        "sourceDirty": False, "asset": asset, "sha256": _sha(package), "sbom": guest.package_sbom(asset),
        "sbomSha256": _sha(sbom), "source": {name: {"commit": sha} for name, sha in context.materials.items()},
        "origin": "github-actions", "workflow": workflow, "channel": context.channel,
        "platform": port.platform, "target": port.target, "libc": "gnu",
        "cargoLockSha256": "7" * 64,
    }
    manifest_bytes = json.dumps(manifest).encode()
    (tmp_path / (asset + ".manifest.json")).write_bytes(manifest_bytes)
    pins = {"target": name, "sourceSha": "1" * 40, "harnessSha": "3" * 40,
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
    elf = {"elfBits": port.elf_bits, "elfMachine": port.elf_machine, "interpreter": port.interpreter}
    result = {
        "status": "passed", "asset": asset, "assetSha256": _sha(package), "packageManifestSha256": _sha(manifest_bytes),
        "sbomSha256": _sha(sbom), "sourceSha": pins["sourceSha"], "appSourceRevision": pins["sourceSha"],
        "appVersion": context.version, "appChannel": context.channel, "appBuild": "release", "appPlatform": port.app_platform,
        "unauthenticatedStatus": 401, "restStatus": True, "gracefulShutdown": True, "webuiAssets": 3,
        "portableAbi": {
            "guestOS": "Linux", "guestMachine": port.guest_machine, "target": port.target,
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
        "harnessSha": pins["harnessSha"], "runtimeExecution": "native", "platform": port.platform, "results": [result],
        "origin": "local-development", "workflow": None,
    }
    console = f"{name} synthetic framed receipt\n".encode("ascii")
    evidence = {
        "package-artifact.json": {
            "id": 777, "digest": "sha256:" + "c" * 64, "expired": False,
            "name": f"{name}-diagnostic-package-2", "workflow_run": {"id": 15, "head_sha": workflow["workflowSha"]},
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
            "target": name, "guestExit": 0, "qemuExit": 0, "serialSha256": _sha(console),
            "timeout": False, "baseUnchanged": True, "shutdownMarker": True, "publicationEligible": False,
            "evidenceError": None, "coldChecks": [{"commandExit": 0, "check-errors": 0}],
        },
        "runtime/package-smoke.json": smoke,
    }
    return context, console, evidence


@pytest.fixture
def exact_armv7_guest(tmp_path):
    return _exact_guest(tmp_path, "armv7")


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


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("prior-attempt", "sealed archive authority"),
    ("local-execution", "cannot stand in"),
    ("firmware", "guest firmware"),
    ("unsigned-stage", "signed storage kernel"),
    ("wrong-deb", "exact signed package rows"),
    ("local-storage", "hosted storage proof"),
    ("cold-storage", "storage cold disk"),
    ("storage-marker", "does not prove the signed ext4 remount"),
    ("unowned", "ownership of every delivered fixture"),
])
def test_riscv64_requires_signed_same_attempt_storage_and_the_full_lifecycle(tmp_path, fault, error):
    context, console, evidence = _exact_guest(tmp_path, "riscv64")
    smoke = evidence["runtime/package-smoke.json"]
    smoke["results"][0]["portableAbi"].pop("sparseLargeFile")
    if fault == "unowned":
        smoke["results"][0]["parallelDownloads"]["deliveries"][0]["deliveryOwnership"] = "unowned"
    media = evidence["media.json"]
    del media["artifactSha256"]
    kernel, firmware = guest.riscv64_media._KERNEL[1], guest.riscv64_media._FIRMWARE_SHA256
    release = guest.riscv64_media._KERNEL_RELEASE
    rows, lock_sha = guest.riscv64_media._load_runtime_lock()
    media.update(artifactDigest="sha256:" + "c" * 64, firmwareSha256=firmware, kernelSha256=kernel,
                 profileDiskSha256="e" * 64, rootfsLockSha256=lock_sha, packageSmokeExecuted=False,
                 version=context.version, channel="nightly", sbomSha256=smoke["results"][0]["sbomSha256"])
    inputs = evidence["runtime/runtime-inputs.json"]
    runtime_pins = inputs["mediaSha256"]
    runtime_pins.update(kernel=kernel, firmware="9" * 64 if fault == "firmware" else firmware,
                        qemu="a" * 64, qemu_img="b" * 64)
    if fault == "local-execution":
        inputs["executionOrigin"] = "local-development"

    def bind(file, value, field):
        evidence[file] = value
        media[field] = _sha(json.dumps(value).encode())

    bind("package-authority.json", {
        "scope": "archive and hosted producer provenance", "target": guest._PORTS["riscv64"].target, "status": "passed",
        "archiveSha256": media["packageSha256"], "manifestSha256": media["manifestSha256"], "rustSha": media["sourceSha"],
        "sbomSha256": media["sbomSha256"], "artifactId": 777, "artifactDigest": media["artifactDigest"],
        "workflow": context.workflow | ({"runAttempt": "1"} if fault == "prior-attempt" else {}),
        "sameRunGuestExecuted": False, "publicationEligible": False,
    }, "packageAuthoritySha256")
    evidence["base-profile.json"] = {
        "schema": "emulebb.riscv64-diagnostic-base/1", "filesystem": "ext4", "label": "emulebb-riscv64",
        "coldCheckErrors": 0, "pristine": True, "virtualBytes": 8 * 1024**3, "baseSha256": runtime_pins["base"],
        "qemuSha256": runtime_pins["qemu"], "qemuImgSha256": runtime_pins["qemu_img"], "publicationEligible": False,
    }
    debian, riscv = guest.debian_guest_media, guest.riscv64_media
    signed = {
        "workflow": context.workflow, "origin": "github-actions", "status": "passed", "snapshot": debian._SNAPSHOT,
        "signer": debian._STABLE_SIGNER, "inReleaseSha256": debian._INRELEASE[1],
        "archiveKeyringSha256": debian._KEYRING_SHA256, "packageIndexSha256": riscv._INDEX[1],
        "runtimeExecuted": False, "publicationEligible": False,
    }
    boot = {"kernelSha256": kernel, "kernelBytes": riscv._KERNEL[2], "installerChecksumsSha256": riscv._CHECKSUMS[1]}
    bind("riscv64-media-preflight.json",
         {**signed, **boot, "schema": "emulebb.riscv64.media-preflight/1", "firmwareSha256": firmware,
          "opensbiPackageSha256": riscv._OPENSBI[1]}, "signedBootReceiptSha256")
    bind("riscv64-storage-kernel.json", {
        **signed, **boot, "schema": "emulebb.riscv64.storage-kernel/1", "scope": "signed-storage-kernel",
        "origin": "local-development" if fault == "unsigned-stage" else "github-actions",
        "guestArchitecture": "riscv64", "kernelRelease": release,
        "kernelPackage": {"filename": riscv._KERNEL_PACKAGE[0], "sha256": riscv._KERNEL_PACKAGE[1],
                          "bytes": riscv._KERNEL_PACKAGE[2], "version": riscv._KERNEL_PACKAGE_VERSION,
                          "architecture": "riscv64"},
    }, "storageKernelReceiptSha256")
    packages = [{**row, "localFile": "debs/" + row["filename"].rsplit("/", 1)[1]} for row in rows]
    if fault == "wrong-deb":
        packages[0]["sha256"] = "0" * 64
    bind("riscv64-runtime-packages.json", {
        **signed, "schema": "emulebb.riscv64.runtime-packages/1", "scope": "signed-deb-inputs", "guestArchitecture": "riscv64",
        "rootfsAssembled": False, "packageLockSha256": lock_sha, "packageCount": len(rows),
        "roleCounts": riscv._RUNTIME_ROLES, "packages": packages,
    }, "smokeDependenciesReceiptSha256")
    storage_console = f"EMULEBB_RISCV64_STORAGE riscv64 {release} ext4 lo\n".encode("ascii")
    if fault == "storage-marker":
        storage_console = b"missing remount marker"
    bind("storage-proof/riscv64-storage-boot.json", {
        "schema": "emulebb.riscv64.storage-boot/1",
        "scope": "local-storage-boot" if fault == "local-storage" else "hosted-storage-boot", "status": "passed",
        "workflow": context.workflow, "origin": "github-actions", "guestMachine": "riscv64", "filesystem": "ext4",
        "kernelRelease": release, "interfaces": ["lo"], "guestExit": 0, "guestShutdown": True, "runtimeExecuted": True,
        "persistedAcrossRemount": True, "packageSmokeExecuted": False, "publicationEligible": False,
        "serialSha256": _sha(storage_console), "coldCheck": {"commandExit": 0, "check-errors": int(fault == "cold-storage")},
        "busyboxPackageSha256": next(row["sha256"] for row in rows if row["name"] == "busybox-static"),
        "inputsSha256": {**runtime_pins, "initrd": "1" * 64, "boot": media["signedBootReceiptSha256"],
                         "storage": media["storageKernelReceiptSha256"], "staged_packages": media["smokeDependenciesReceiptSha256"]},
    }, "storageProofSha256")
    archive = tmp_path / "guest.zip"
    with ZipFile(archive, "w") as entries:
        entries.writestr("runtime/guest-console.log", console)
        entries.writestr("storage-proof/guest-console.log", storage_console)
        for name, value in evidence.items():
            entries.writestr(name, json.dumps(value))

    def read_serial(target, observed):
        assert target == "riscv64" and observed in (storage_console, console)
        return {"target": target, "serialSha256": _sha(observed), "shutdownMarker": True, "guestExit": 0,
                "guestReport": smoke if observed == console else None}

    def verify():
        return guest.verify_hosted_gnu_package(
            "riscv64", tmp_path, archive, context=context, package_artifact_id=777, package_artifact_sha256="c" * 64,
            guest_archive_sha256=_sha(archive.read_bytes()), base_sha256="e" * 64,
            cargo_lock_sha256="7" * 64, openapi_sha256="8" * 64, read_serial_evidence=read_serial,
        )

    if error is None:
        receipt = verify()
        assert receipt["publicationEligible"] is False
        assert receipt["firmwareSha256"] == firmware and receipt["storageSerialSha256"] == _sha(storage_console)
    else:
        with pytest.raises((RuntimeError, ValueError), match=error):
            verify()
