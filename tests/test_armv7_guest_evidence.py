import copy
import hashlib
import json
from zipfile import ZipFile

import pytest

from emule_workspace import armv7_guest_evidence as guest
from emule_workspace.linux_port_preflight import PORTS
from emule_workspace.release_candidate import CandidateContext, GNU_PORTS


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def test_reviewed_guest_targets_match_producer_and_release_lanes():
    assert set(guest._PORTS) == {"armv7", "riscv64", "ppc64le", "i686"}
    for cpu, port in guest._PORTS.items():
        assert PORTS[port.target].asset_arch == cpu
        assert GNU_PORTS[f"gnu-{cpu}"] == (cpu, port.target, f"emulebb.rust.{cpu}-guest-verification/1")


def _exact_guest(tmp_path, name, channel):
    port = guest._PORTS[name]
    source = {
        "emulebbRust": "1" * 40, "emulebbBuild": "2" * 40, "emulebbBuildTests": "3" * 40,
        "emulebbTooling": "4" * 40, "emulebbMiniupnp": "5" * 40, "emulebbLibpcpnatpmp": "6" * 40,
    }
    stable = channel == "stable"
    mode = "stable" if stable else "diagnostic"
    workflow = {
        "repository": "emulebb/emulebb-rust" if stable else "emulebb/emulebb-build",
        "runId": "15", "runAttempt": "2", "workflowSha": source["emulebbRust" if stable else "emulebbBuild"],
    }
    context = CandidateContext("0.1.2" if stable else "0.1.1-nightly.20261218.g11111111", channel, source, workflow)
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
            "name": f"{name}-{mode}-package-2", "workflow_run": {"id": 15, "head_sha": workflow["workflowSha"]},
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


def _stable_armv7_media(context, evidence, fault):
    arm, debian = guest.armv7_media, guest.debian_guest_media
    index, packages, rootfs = arm._load_rootfs_lock()
    smoke = json.loads(arm._SMOKE_LOCK.read_bytes())
    smoke_sha = _sha(arm._SMOKE_LOCK.read_bytes())
    media = evidence["media.json"]
    media.update(kernelSha256=arm._KERNEL[1], rootfsLockSha256=rootfs, smokeDependencyLockSha256=smoke_sha,
                 sbomSha256=evidence["runtime/package-smoke.json"]["results"][0]["sbomSha256"],
                 version=context.version, channel=context.channel, packageSmokeExecuted=False)
    runtime = evidence["runtime/runtime-inputs.json"]["mediaSha256"]
    runtime.update(kernel=arm._KERNEL[1], qemu="a" * 64, qemu_img="b" * 64)
    evidence["base-profile.json"] = {
        "schema": "emulebb.armv7-diagnostic-base/1", "filesystem": "ext4", "label": "emulebb-armv7",
        "coldCheckErrors": 0, "pristine": True, "virtualBytes": 8 * 1024**3, "baseSha256": runtime["base"],
        "qemuSha256": runtime["qemu"], "qemuImgSha256": runtime["qemu_img"], "publicationEligible": False,
    }

    def bind(path, document, field):
        evidence[path] = document
        media[field] = _sha(json.dumps(document).encode())

    bind("package-authority.json", {
        "schema": "emulebb.armv7-gnu-package-authority/1", "workflow": context.workflow, "origin": "github-actions",
        "channel": "nightly" if fault == "builder-authority" else "stable", "version": context.version,
        "publicationEligible": False, **{field: media[field] for field in (
            "sourceSha", "packageSha256", "manifestSha256", "sbomSha256", "artifactId", "artifactSha256",
        )},
    }, "packageAuthoritySha256")
    common = {
        "workflow": context.workflow, "origin": "github-actions", "status": "passed", "guestArchitecture": "armhf",
        "snapshot": debian._SNAPSHOT, "signer": debian._STABLE_SIGNER,
        "inReleaseSha256": debian._INRELEASE[1], "archiveKeyringSha256": debian._KEYRING_SHA256,
        "runtimeExecuted": False, "publicationEligible": False,
    }
    kernel = {"kernelSha256": arm._KERNEL[1], "kernelBytes": arm._KERNEL[2]}
    bind("armv7-media-preflight.json", {
        **common, **kernel, "schema": "emulebb.armv7.media-preflight/1", "installerChecksumsSha256": arm._CHECKSUMS[1],
        "netbootInitrdSha256": arm._INITRD[1], "netbootInitrdBytes": arm._INITRD[2],
        "workflow": context.workflow | ({"runAttempt": "1"} if fault == "old-boot" else {}),
    }, "signedBootReceiptSha256")
    common["packageIndexSha256"] = index[1]
    filename, sha, size = arm._KERNEL_PACKAGE
    bind("armv7-storage-kernel.json", {
        **common, **kernel, "schema": "emulebb.armv7.storage-kernel/1", "scope": "signed-storage-kernel",
        "kernelRelease": arm._KERNEL_RELEASE, "kernelPackage": {
            "filename": filename, "sha256": sha, "bytes": size, "architecture": "armhf",
            "name": arm._KERNEL_PACKAGE_NAME, "version": arm._KERNEL_PACKAGE_VERSION,
        },
    }, "storageKernelReceiptSha256")
    for kind, field, lock, rows, extra in (
        ("rootfs-packages", "stagedPackageReceiptSha256", rootfs, packages,
         {"scope": "signed-deb-inputs", "rootfsAssembled": False, "roleCounts": arm._ROOTFS_ROLES}),
        ("smoke-dependencies", "smokeDependenciesReceiptSha256", smoke_sha, smoke["packages"],
         {"scope": "signed-smoke-dependencies", "basePackageLockSha256": rootfs}),
    ):
        staged = [{**row, "localFile": "debs/" + row["filename"].rsplit("/", 1)[1]} for row in rows]
        if fault == "other-dependency" and kind == "smoke-dependencies":
            staged[0]["sha256"] = "9" * 64
        bind(f"armv7-{kind}.json", {
            **common, **extra, "schema": f"emulebb.armv7.{kind}/1", "packageLockSha256": lock,
            "packageCount": len(staged), "packages": staged,
        }, field)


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
    ("stable", None), ("old-boot", "ARMv7 signed boot"),
    ("builder-authority", "ARMv7 sealed archive authority"),
    ("other-dependency", "ARMv7 exact smoke-dependencies package rows"),
])
def test_armv7_verification_requires_the_same_attempt_and_full_native_report(tmp_path, fault, error):
    stable = fault in {"stable", "old-boot", "builder-authority", "other-dependency"}
    context, console, evidence = _exact_guest(tmp_path, "armv7", "stable" if stable else "nightly")
    if stable:
        _stable_armv7_media(context, evidence, fault)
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
        if stable:
            assert receipt["channel"] == "stable" and receipt["version"] == context.version
            assert receipt["rootfsLockSha256"] == evidence["media.json"]["rootfsLockSha256"]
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
@pytest.mark.parametrize("channel", ["nightly", "stable"])
def test_riscv64_requires_signed_same_attempt_storage_and_the_full_lifecycle(tmp_path, channel, fault, error):
    context, console, evidence = _exact_guest(tmp_path, "riscv64", channel)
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
                 version=context.version, channel=context.channel, sbomSha256=smoke["results"][0]["sbomSha256"])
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


@pytest.mark.parametrize(("target", "fault", "error"), [
    ("i686", None, None), ("ppc64le", None, None),
    ("i686", "local-runtime", "hosted runtime inputs"),
    ("ppc64le", "other-firmware", "retained firmware differs"),
    ("i686", "old-firmware-proof", "signed platform firmware"),
    ("ppc64le", "old-storage-proof", "hosted storage proof"),
    ("i686", "wrong-storage-firmware", "storage inputs"),
    ("ppc64le", "wrong-storage-index", "signed storage kernel"),
    ("i686", "wrong-rootfs-exclusion", "signed package closure"),
    ("ppc64le", "wrong-package-inventory", "exact signed package rows"),
    ("ppc64le", "missing-pack", "exact raw source packs"),
    ("i686", "small-offset", "beyond 4 GiB"),
    ("ppc64le", "unowned", "ownership of every delivered fixture"),
])
@pytest.mark.parametrize("channel", ["nightly", "stable"])
def test_direct_gnu_ports_require_hosted_firmware_storage_and_native_smoke(tmp_path, monkeypatch, target, channel, fault, error):
    context, console, evidence = _exact_guest(tmp_path, target, channel)
    port = guest._PORTS[target]
    smoke = evidence["runtime/package-smoke.json"]
    result = smoke["results"][0]
    if fault == "small-offset":
        result["portableAbi"]["sparseLargeFile"]["offsetBytes"] = 2**32
    if fault == "unowned":
        result["parallelDownloads"]["deliveries"][0]["deliveryOwnership"] = "unowned"
    ubuntu = guest.ubuntu_qemu_firmware
    firmware_data = b"verified Ubuntu firmware fixture"
    pinned = ubuntu.firmware_identity(target)
    fw = {**pinned["firmware"], "bytes": len(firmware_data), "sha256": _sha(firmware_data)}
    monkeypatch.setitem(ubuntu._FIRMWARE, target, {"firmwarePackage": pinned["firmwarePackage"], "firmware": fw})
    debian = guest.debian_guest_media
    common = {
        "origin": "github-actions", "workflow": context.workflow, "status": "passed", "publicationEligible": False,
        "runtimeExecuted": False, "snapshot": debian._SNAPSHOT, "archiveKeyringSha256": debian._KEYRING_SHA256,
    }
    if target == "i686":
        builder = guest.i686_media
        authority, authority_sha = builder._load_lock()
        rows, lock_sha, excludes = builder._load_runtime_lock(authority)
        release, kernel, pin = builder._KERNEL_RELEASE, builder._KERNEL[1], builder._KERNEL_PACKAGE
        name, version = builder._KERNEL_NAME, builder._KERNEL_VERSION
        common.update({key: authority[key] for key in ("inReleaseSha256", "signer")})
        common.update(guestArchitecture="i386", packageIndexSha256=authority["indexSha256"],
                      indexAuthorityLockSha256=authority_sha, guestExecuted=False, packageSmokeExecuted=False)

        def member(pin, local_file):
            return {"member": pin[0], "sha256": pin[1], "bytes": pin[2], "localFile": local_file}

        storage_kind = "signed-storage-inputs"
        storage_fields = {
            "scope": "signed-bookworm-storage-and-static-busybox-inputs",
            "kernel": member(builder._KERNEL, "vmlinuz"), "kernelConfig": member(builder._CONFIG, "kernel.config"),
            "busybox": {**member(builder._BUSYBOX, "busybox"), "elfClass": "ELF32", "elfMachine": "EM_386", "static": True},
        }
        package_fields = {"rootfsExclusions": [] if fault == "wrong-rootfs-exclusion" else excludes}
    else:
        builder = guest.ppc64le_media
        rows, lock_sha = builder._load_runtime_lock()
        release, kernel, pin = builder._KERNEL_RELEASE, builder._KERNEL[1], builder._KERNEL_PACKAGE
        name, version = builder._KERNEL_PACKAGE_NAME, builder._KERNEL_PACKAGE_VERSION
        common.update(guestArchitecture="ppc64el", packageIndexSha256=builder._INDEX[1],
                      signer=debian._STABLE_SIGNER, inReleaseSha256=debian._INRELEASE[1])
        storage_kind = "storage-kernel"
        storage_fields = {
            "scope": "signed-storage-kernel", "kernelSha256": kernel, "kernelBytes": builder._KERNEL[2],
            "netbootInitrdSha256": builder._INITRD[1], "netbootInitrdBytes": builder._INITRD[2],
            "installerChecksumsSha256": builder._CHECKSUMS[1],
        }
        package_fields = {"roleCounts": builder._RUNTIME_ROLES}
    busybox, = (row for row in rows if row["name"] == "busybox-static")
    if target == "i686":
        storage_fields["busyboxPackage"] = busybox

    media = evidence["media.json"]
    del media["artifactSha256"]
    media.update(artifactDigest="sha256:" + "c" * 64, firmwareSha256=fw["sha256"], kernelSha256=kernel,
                 profileDiskSha256="e" * 64, rootfsLockSha256=lock_sha, packageSmokeExecuted=False,
                 version=context.version, channel=context.channel, sbomSha256=result["sbomSha256"],
                 members={"rust.pack": "1" * 64, "harness.pack": "2" * 64} if fault != "missing-pack" else {})
    inputs = evidence["runtime/runtime-inputs.json"]
    runtime = inputs["mediaSha256"]
    runtime.update(kernel=kernel, firmware=fw["sha256"], qemu="a" * 64, qemu_img="b" * 64)

    def bind(path, document, field):
        evidence[path] = document
        media[field] = _sha(json.dumps(document).encode())

    bind("package-authority.json", {
        "scope": "archive and hosted producer provenance", "target": port.target, "status": "passed",
        "archiveSha256": media["packageSha256"], "manifestSha256": media["manifestSha256"], "rustSha": media["sourceSha"],
        "sbomSha256": media["sbomSha256"], "artifactId": 777, "artifactDigest": media["artifactDigest"],
        "workflow": context.workflow, "sameRunGuestExecuted": False, "publicationEligible": False,
    }, "packageAuthoritySha256")
    bind("platform-firmware.json", {
        **ubuntu.firmware_identity(target), "origin": "github-actions",
        "workflow": context.workflow | ({"runAttempt": "1"} if fault == "old-firmware-proof" else {}),
    }, "firmwareReceiptSha256")
    evidence["base-profile.json"] = {
        "schema": f"emulebb.{target}-diagnostic-base/1", "filesystem": "ext4", "label": f"emulebb-{target}",
        "coldCheckErrors": 0, "pristine": True, "virtualBytes": 8 * 1024**3, "baseSha256": runtime["base"],
        "qemuSha256": runtime["qemu"], "qemuImgSha256": runtime["qemu_img"], "publicationEligible": False,
    }
    bind(f"{target}-{storage_kind}.json", {
        **common, **storage_fields, "schema": f"emulebb.{target}.{storage_kind}/1", "kernelRelease": release,
        "packageIndexSha256": "0" * 64 if fault == "wrong-storage-index" else common["packageIndexSha256"],
        "kernelPackage": {"name": name, "version": version, "architecture": common["guestArchitecture"],
                          "filename": pin[0], "sha256": pin[1], "bytes": pin[2]},
    }, "storageKernelReceiptSha256")
    media["signedBootReceiptSha256"] = media["storageKernelReceiptSha256"]
    staged = [{**row, "localFile": "debs/" + row["filename"].rsplit("/", 1)[1]} for row in rows]
    if fault == "wrong-package-inventory":
        staged[0]["sha256"] = "0" * 64
    bind(f"{target}-runtime-packages.json", {
        **common, **package_fields, "schema": f"emulebb.{target}.runtime-packages/1", "scope": "signed-deb-inputs",
        "rootfsAssembled": False, "packageLockSha256": lock_sha, "packageCount": len(rows), "packages": staged,
    }, "smokeDependenciesReceiptSha256")
    storage_console = f"EMULEBB_{target.upper()}_STORAGE {target} {release} ext4 lo\n".encode("ascii")
    bind(f"storage-proof/{target}-storage-boot.json", {
        "schema": f"emulebb.{target}.storage-boot/1", "scope": "hosted-storage-boot", "status": "passed",
        "workflow": context.workflow | ({"runAttempt": "1"} if fault == "old-storage-proof" else {}),
        "origin": "github-actions", "guestMachine": target, "filesystem": "ext4", "kernelRelease": release,
        "interfaces": ["lo"], "guestExit": 0, "guestShutdown": True, "runtimeExecuted": True,
        "persistedAcrossRemount": True, "packageSmokeExecuted": False, "publicationEligible": False,
        "serialSha256": _sha(storage_console), "coldCheck": {"commandExit": 0, "check-errors": 0},
        "busyboxPackageSha256": busybox["sha256"], "inputsSha256": {
            **runtime, "initrd": "1" * 64, "storage": media["storageKernelReceiptSha256"],
            "staged_packages": media["smokeDependenciesReceiptSha256"],
            "firmware_receipt": "2" * 64 if fault == "wrong-storage-firmware" else media["firmwareReceiptSha256"],
        },
    }, "storageProofSha256")
    inputs.update(executionOrigin="local-development" if fault == "local-runtime" else "github-actions",
                  mediaReceiptSha256=_sha(json.dumps(media).encode()))
    archive = tmp_path / "guest.zip"
    with ZipFile(archive, "w") as entries:
        entries.writestr("runtime/guest-console.log", console)
        entries.writestr("storage-proof/guest-console.log", storage_console)
        entries.writestr(fw["localFile"], b"changed Ubuntu firmware" if fault == "other-firmware" else firmware_data)
        for path, value in evidence.items():
            entries.writestr(path, json.dumps(value))

    def read_serial(name, observed):
        assert name == target and observed in (storage_console, console)
        return {"target": target, "serialSha256": _sha(observed), "shutdownMarker": True, "guestExit": 0,
                "guestReport": smoke if observed == console else None}

    def verify():
        return guest.verify_hosted_gnu_package(
            target, tmp_path, archive, context=context, package_artifact_id=777, package_artifact_sha256="c" * 64,
            guest_archive_sha256=_sha(archive.read_bytes()), base_sha256="e" * 64, cargo_lock_sha256="7" * 64,
            openapi_sha256="8" * 64, read_serial_evidence=read_serial,
        )

    if error is None:
        receipt = verify()
        assert receipt["publicationEligible"] is False and receipt["firmwareSha256"] == fw["sha256"]
        assert receipt["storageSerialSha256"] == _sha(storage_console)
    else:
        with pytest.raises((RuntimeError, ValueError), match=error):
            verify()
