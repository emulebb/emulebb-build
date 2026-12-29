"""Read back same-attempt GNU archives and offline full-system guest evidence."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

from . import armv7_media, debian_guest_media, i686_media, ppc64le_media, riscv64_media, ubuntu_qemu_firmware
from .release import _sha256
from .release_candidate import (
    CandidateContext, HASH, _fields, _hosted, _object, _positive, _read, _regular_artifact, _same,
    _smoke_results, _transfer, _validate_package, _verify_parallel_package_lifecycle, package_sbom,
)


PLATFORM = "linux-armv7-gnu"
TARGET = "armv7-unknown-linux-gnueabihf"
_BUILDER_REPOSITORY = "emulebb/emulebb-build"


@dataclass(frozen=True)
class _Port:
    name: str
    platform: str
    target: str
    app_platform: str
    guest_machine: str
    elf_bits: int
    elf_machine: int
    interpreter: str

    @property
    def label(self) -> str:
        return {"armv7": "ARMv7", "riscv64": "RISC-V64", "i686": "i686", "ppc64le": "PPC64LE"}[self.name]


_PORTS = {
    "armv7": _Port("armv7", PLATFORM, TARGET, "arm", "armv7l", 32, 40, "/lib/ld-linux-armhf.so.3"),
    "riscv64": _Port("riscv64", "linux-riscv64-gnu", "riscv64gc-unknown-linux-gnu", "riscv64", "riscv64", 64, 243,
                    "/lib/ld-linux-riscv64-lp64d.so.1"),
    "i686": _Port("i686", "linux-i686-gnu", "i686-unknown-linux-gnu", "x86", "i686", 32, 3, "/lib/ld-linux.so.2"),
    "ppc64le": _Port("ppc64le", "linux-ppc64le-gnu", "powerpc64le-unknown-linux-gnu", "powerpc64", "ppc64le", 64, 21,
                    "/lib64/ld64.so.2"),
}


def _bytes(archive: ZipFile, name: str, *, maximum: int = 4 * 1024**2) -> bytes:
    entry = archive.getinfo(name)
    if not 0 < entry.file_size <= maximum:
        raise ValueError(f"Unexpected guest evidence size: {name}")
    return archive.read(entry)


def _document(archive: ZipFile, name: str, *, digest: str | None = None) -> dict:
    raw = _bytes(archive, name)
    if digest is not None and hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"Guest evidence differs from its recorded SHA-256: {name}")
    return _object(json.loads(raw), name)


def _require_native_smoke(smoke: dict, context: CandidateContext, asset: str, pins: dict, sbom_sha: str,
                          port: _Port) -> None:
    label = port.label
    result, = _smoke_results(smoke, f"{label} package smoke", port.platform, (asset,), context.source)
    if smoke.get("origin") != "local-development" or "workflow" not in smoke or smoke["workflow"] is not None:
        raise RuntimeError(f"{label} smoke must originate inside the isolated guest")
    _fields(result, {
        "status": "passed", "assetSha256": pins["packageSha256"],
        "packageManifestSha256": pins["manifestSha256"], "sbomSha256": sbom_sha,
        "sourceSha": pins["sourceSha"], "appSourceRevision": pins["sourceSha"],
        "appVersion": context.version, "appChannel": context.channel, "appBuild": "release",
        "appPlatform": port.app_platform, "unauthenticatedStatus": 401, "restStatus": True, "gracefulShutdown": True,
    }, f"{label} native smoke")
    _positive(result.get("webuiAssets"), f"{label} WebUI assets")
    abi = _object(result.get("portableAbi"), f"{label} runtime ABI")
    _fields(abi, {"guestMachine": port.guest_machine, "guestOS": "Linux", "target": port.target}, f"{label} runtime ABI")
    executables = _object(abi.get("executables"), f"{label} executables")
    if set(executables) != {"emulebb-profile-init", "emulebb-rust"}:
        raise RuntimeError(f"{label} runtime requires both native executables")
    for name, elf in executables.items():
        _fields(_object(elf, name), {"elfBits": port.elf_bits, "elfMachine": port.elf_machine,
                                    "interpreter": port.interpreter}, name)
    if port.elf_bits == 32:
        sparse = _object(abi.get("sparseLargeFile"), f"{label} sparse offset proof")
        offset = _positive(sparse.get("offsetBytes"), f"{label} sparse offset")
        allocated = _positive(sparse.get("allocatedBytes"), f"{label} allocated bytes")
        logical = _positive(sparse.get("logicalSizeBytes"), f"{label} logical size")
        if offset <= 2**32 or logical <= offset or allocated >= 16 * 1024**2:
            raise RuntimeError(f"{label} runtime requires a sparse-file read and write beyond 4 GiB")
    _transfer(result.get("localDownload"), f"{label} direct transfer")
    _verify_parallel_package_lifecycle(result, f"{label} parallel lifecycle")
    if (result["localDownload"]["delivery"]["deliveryOwnership"] != "owned"
            or any(row.get("deliveryOwnership") != "owned" for row in result["parallelDownloads"]["deliveries"])):
        raise RuntimeError(f"{label} package smoke requires ownership of every delivered fixture")


def _pinned_document(archive: ZipFile, name: str, digest: object) -> dict:
    if not isinstance(digest, str) or not HASH.fullmatch(digest):
        raise ValueError(f"Missing exact guest evidence digest: {name}")
    return _document(archive, name, digest=digest)


def _verify_base_profile(archive: ZipFile, runtime: dict, port: _Port) -> None:
    base_profile = _document(archive, "base-profile.json")
    _fields(base_profile, {
        "schema": f"emulebb.{port.name}-diagnostic-base/1", "filesystem": "ext4", "label": f"emulebb-{port.name}",
        "coldCheckErrors": 0, "pristine": True, "virtualBytes": 8 * 1024**3, "baseSha256": runtime["base"],
        "qemuSha256": runtime["qemu"], "qemuImgSha256": runtime["qemu_img"], "publicationEligible": False,
    }, f"{port.label} pristine base")


def _verify_armv7_media(archive: ZipFile, media: dict, runtime: dict, context: CandidateContext) -> dict:
    """Bind the ARM hard-float guest to the signed kernel and both exact package closures."""
    _verify_base_profile(archive, runtime, _PORTS["armv7"])
    index, rows, rootfs_sha = armv7_media._load_rootfs_lock()
    smoke_sha = _sha256(armv7_media._SMOKE_LOCK)
    common = {
        "workflow": context.workflow, "origin": "github-actions", "status": "passed", "guestArchitecture": "armhf",
        "snapshot": debian_guest_media._SNAPSHOT, "signer": debian_guest_media._STABLE_SIGNER,
        "inReleaseSha256": debian_guest_media._INRELEASE[1], "archiveKeyringSha256": debian_guest_media._KEYRING_SHA256,
        "runtimeExecuted": False, "publicationEligible": False,
    }
    kernel = {"kernelSha256": armv7_media._KERNEL[1], "kernelBytes": armv7_media._KERNEL[2]}
    _fields(media, {"kernelSha256": kernel["kernelSha256"], "rootfsLockSha256": rootfs_sha,
                    "smokeDependencyLockSha256": smoke_sha}, "ARMv7 signed replay media")
    boot = _pinned_document(archive, "armv7-media-preflight.json", media.get("signedBootReceiptSha256"))
    _fields(boot, {**common, **kernel, "schema": "emulebb.armv7.media-preflight/1",
                   "installerChecksumsSha256": armv7_media._CHECKSUMS[1],
                   "netbootInitrdSha256": armv7_media._INITRD[1], "netbootInitrdBytes": armv7_media._INITRD[2]},
            "ARMv7 signed boot")
    common["packageIndexSha256"] = index[1]
    storage = _pinned_document(archive, "armv7-storage-kernel.json", media.get("storageKernelReceiptSha256"))
    _fields(storage, {**common, **kernel, "schema": "emulebb.armv7.storage-kernel/1",
                      "scope": "signed-storage-kernel", "kernelRelease": armv7_media._KERNEL_RELEASE},
            "ARMv7 signed storage kernel")
    package = _object(storage.get("kernelPackage"), "ARMv7 storage kernel package")
    filename, sha, size = armv7_media._KERNEL_PACKAGE
    _fields(package, {"filename": filename, "sha256": sha, "bytes": size, "architecture": "armhf",
                      "name": armv7_media._KERNEL_PACKAGE_NAME, "version": armv7_media._KERNEL_PACKAGE_VERSION},
            "ARMv7 storage kernel package")
    for kind, field, lock, packages, extra in (
        ("rootfs-packages", "stagedPackageReceiptSha256", rootfs_sha, rows,
         {"scope": "signed-deb-inputs", "rootfsAssembled": False, "roleCounts": armv7_media._ROOTFS_ROLES}),
        ("smoke-dependencies", "smokeDependenciesReceiptSha256", smoke_sha, _read(armv7_media._SMOKE_LOCK)["packages"],
         {"scope": "signed-smoke-dependencies", "basePackageLockSha256": rootfs_sha}),
    ):
        receipt = _pinned_document(archive, f"armv7-{kind}.json", media.get(field))
        _fields(receipt, {**common, **extra, "schema": f"emulebb.armv7.{kind}/1", "packageLockSha256": lock,
                          "packageCount": len(packages)}, f"ARMv7 signed {kind}")
        expected = [{**row, "localFile": "debs/" + row["filename"].rsplit("/", 1)[1]} for row in packages]
        _same(receipt.get("packages"), expected, f"ARMv7 exact {kind} package rows")
    return {"rootfsLockSha256": rootfs_sha, "smokeDependencyLockSha256": smoke_sha}


def _verify_storage_probe(
    archive: ZipFile, media: dict, runtime: dict, context: CandidateContext, port: _Port, kernel_release: str,
    busybox_sha: str, stage_inputs: dict, read_serial_evidence: Callable[[str, bytes], dict],
) -> dict:
    target, label = port.name, port.label
    proof_sha = media.get("storageProofSha256")
    proof = _pinned_document(archive, f"storage-proof/{target}-storage-boot.json", proof_sha)
    _fields(proof, {
        "schema": f"emulebb.{target}.storage-boot/1", "scope": "hosted-storage-boot", "status": "passed",
        "workflow": context.workflow, "origin": "github-actions", "guestMachine": port.guest_machine, "filesystem": "ext4",
        "kernelRelease": kernel_release, "interfaces": ["lo"], "guestExit": 0, "guestShutdown": True,
        "persistedAcrossRemount": True, "runtimeExecuted": True, "packageSmokeExecuted": False,
        "busyboxPackageSha256": busybox_sha, "publicationEligible": False,
    }, f"{label} hosted storage proof")
    selected = _object(proof.get("inputsSha256"), f"{label} storage inputs")
    _fields(selected, {**stage_inputs, **{key: runtime[key] for key in ("base", "kernel", "firmware", "qemu", "qemu_img")}},
            f"{label} storage inputs")
    storage_initrd = selected.get("initrd")
    if not isinstance(storage_initrd, str) or not HASH.fullmatch(storage_initrd) or storage_initrd == runtime["initrd"]:
        raise ValueError(f"{label} storage and package replays require separate initramfs inputs")
    _fields(_object(proof.get("coldCheck"), f"{label} storage cold disk"),
            {"commandExit": 0, "check-errors": 0}, f"{label} storage cold disk")
    serial = _bytes(archive, "storage-proof/guest-console.log", maximum=64 * 1024**2)
    serial_sha = hashlib.sha256(serial).hexdigest()
    marker = f"EMULEBB_{target.upper()}_STORAGE ".encode("ascii")
    expected = marker + f"{port.guest_machine} {kernel_release} ext4 lo".encode("ascii")
    if (proof.get("serialSha256") != serial_sha
            or [line for line in serial.splitlines() if line.startswith(marker)] != [expected]):
        raise RuntimeError(f"{label} storage console does not prove the signed ext4 remount")
    _fields(_object(read_serial_evidence(target, serial), f"{label} storage console"), {
        "target": target, "serialSha256": serial_sha, "guestExit": 0, "shutdownMarker": True,
    }, f"{label} storage console")
    return {"storageSerialSha256": serial_sha, "storageProofSha256": proof_sha,
            "firmwareSha256": runtime["firmware"], "rootfsLockSha256": media["rootfsLockSha256"]}


def _verify_riscv64_storage(archive: ZipFile, media: dict, runtime: dict, context: CandidateContext,
                            read_serial_evidence: Callable[[str, bytes], dict]) -> dict:
    kernel, firmware = riscv64_media._KERNEL[1], riscv64_media._FIRMWARE_SHA256
    lock_rows, lock_sha = riscv64_media._load_runtime_lock()
    base = runtime["base"]
    workflow = context.workflow
    _fields(media, {"firmwareSha256": firmware, "kernelSha256": kernel, "rootfsLockSha256": lock_sha,
                    "profileDiskSha256": base, "packageSmokeExecuted": False, "version": context.version,
                    "channel": context.channel}, "RISC-V64 signed replay media")
    _verify_base_profile(archive, runtime, _PORTS["riscv64"])
    common = {
        "workflow": workflow, "origin": "github-actions", "status": "passed",
        "snapshot": debian_guest_media._SNAPSHOT, "signer": debian_guest_media._STABLE_SIGNER,
        "inReleaseSha256": debian_guest_media._INRELEASE[1], "archiveKeyringSha256": debian_guest_media._KEYRING_SHA256,
        "packageIndexSha256": riscv64_media._INDEX[1], "runtimeExecuted": False, "publicationEligible": False,
    }
    boot_sha, storage_sha, packages_sha = (media.get(key) for key in (
        "signedBootReceiptSha256", "storageKernelReceiptSha256", "smokeDependenciesReceiptSha256",
    ))
    boot = _pinned_document(archive, "riscv64-media-preflight.json", boot_sha)
    _fields(boot, {**common, "schema": "emulebb.riscv64.media-preflight/1", "kernelSha256": kernel,
                   "kernelBytes": riscv64_media._KERNEL[2], "installerChecksumsSha256": riscv64_media._CHECKSUMS[1],
                   "opensbiPackageSha256": riscv64_media._OPENSBI[1], "firmwareSha256": firmware},
            "RISC-V64 signed boot")
    storage = _pinned_document(archive, "riscv64-storage-kernel.json", storage_sha)
    _fields(storage, {**common, "schema": "emulebb.riscv64.storage-kernel/1", "scope": "signed-storage-kernel",
                      "guestArchitecture": "riscv64", "kernelRelease": riscv64_media._KERNEL_RELEASE,
                      "kernelSha256": kernel, "kernelBytes": riscv64_media._KERNEL[2],
                      "installerChecksumsSha256": riscv64_media._CHECKSUMS[1]}, "RISC-V64 signed storage kernel")
    package = _object(storage.get("kernelPackage"), "RISC-V64 signed kernel package")
    _fields(package, {"filename": riscv64_media._KERNEL_PACKAGE[0], "sha256": riscv64_media._KERNEL_PACKAGE[1],
                      "bytes": riscv64_media._KERNEL_PACKAGE[2], "version": riscv64_media._KERNEL_PACKAGE_VERSION,
                      "architecture": "riscv64"}, "RISC-V64 signed kernel package")
    packages = _pinned_document(archive, "riscv64-runtime-packages.json", packages_sha)
    _fields(packages, {**common, "schema": "emulebb.riscv64.runtime-packages/1", "scope": "signed-deb-inputs",
                       "guestArchitecture": "riscv64", "rootfsAssembled": False, "packageLockSha256": lock_sha,
                       "packageCount": len(lock_rows), "roleCounts": riscv64_media._RUNTIME_ROLES},
            "RISC-V64 signed package closure")
    expected_rows = [{**row, "localFile": "debs/" + row["filename"].rsplit("/", 1)[1]} for row in lock_rows]
    _same(packages.get("packages"), expected_rows, "RISC-V64 exact signed package rows")
    busybox, = (row for row in lock_rows if row["name"] == "busybox-static")

    return _verify_storage_probe(
        archive, media, runtime, context, _PORTS["riscv64"], riscv64_media._KERNEL_RELEASE, busybox["sha256"],
        {"boot": boot_sha, "storage": storage_sha, "staged_packages": packages_sha}, read_serial_evidence,
    )


def _verify_platform_storage(archive: ZipFile, media: dict, runtime: dict, context: CandidateContext, port: _Port,
                             read_serial_evidence: Callable[[str, bytes], dict]) -> dict:
    target, label = port.name, port.label
    firmware = ubuntu_qemu_firmware.firmware_identity(target)
    firmware_sha = firmware["firmware"]["sha256"]
    firmware_receipt_sha = media.get("firmwareReceiptSha256")
    firmware_receipt = _pinned_document(archive, "platform-firmware.json", firmware_receipt_sha)
    _fields(firmware_receipt, {**firmware, "origin": "github-actions", "workflow": context.workflow},
            f"{label} signed platform firmware")
    blob = _bytes(archive, firmware["firmware"]["localFile"], maximum=firmware["firmware"]["bytes"])
    if len(blob) != firmware["firmware"]["bytes"] or hashlib.sha256(blob).hexdigest() != firmware_sha:
        raise ValueError(f"{label} retained firmware differs from the signed Ubuntu member")
    _fields(runtime, {"firmware": firmware_sha}, f"{label} guest firmware")
    _verify_base_profile(archive, runtime, port)

    common = {
        "workflow": context.workflow, "origin": "github-actions", "status": "passed",
        "snapshot": debian_guest_media._SNAPSHOT, "archiveKeyringSha256": debian_guest_media._KEYRING_SHA256,
        "runtimeExecuted": False, "publicationEligible": False,
    }
    if target == "i686":
        authority, authority_sha = i686_media._load_lock()
        rows, lock_sha, exclusions = i686_media._load_runtime_lock(authority)
        common.update({key: authority[key] for key in ("inReleaseSha256", "signer")})
        common.update(guestArchitecture="i386", packageIndexSha256=authority["indexSha256"],
                      indexAuthorityLockSha256=authority_sha, guestExecuted=False, packageSmokeExecuted=False)
        kernel, release, kernel_pin = i686_media._KERNEL[1], i686_media._KERNEL_RELEASE, i686_media._KERNEL_PACKAGE
        name, version = i686_media._KERNEL_NAME, i686_media._KERNEL_VERSION
        storage_kind = "signed-storage-inputs"
        storage_fields = {
            "scope": "signed-bookworm-storage-and-static-busybox-inputs",
            "kernel": _kernel_member(i686_media._KERNEL, "vmlinuz"),
            "kernelConfig": _kernel_member(i686_media._CONFIG, "kernel.config"),
            "busybox": {**_kernel_member(i686_media._BUSYBOX, "busybox"), "elfClass": "ELF32", "elfMachine": "EM_386",
                        "static": True},
        }
        package_fields = {"rootfsExclusions": exclusions}
    else:
        rows, lock_sha = ppc64le_media._load_runtime_lock()
        common.update(guestArchitecture="ppc64el", packageIndexSha256=ppc64le_media._INDEX[1],
                      signer=debian_guest_media._STABLE_SIGNER, inReleaseSha256=debian_guest_media._INRELEASE[1])
        kernel, release, kernel_pin = ppc64le_media._KERNEL[1], ppc64le_media._KERNEL_RELEASE, ppc64le_media._KERNEL_PACKAGE
        name, version = ppc64le_media._KERNEL_PACKAGE_NAME, ppc64le_media._KERNEL_PACKAGE_VERSION
        storage_kind = "storage-kernel"
        storage_fields = {
            "scope": "signed-storage-kernel", "kernelSha256": kernel, "kernelBytes": ppc64le_media._KERNEL[2],
            "netbootInitrdSha256": ppc64le_media._INITRD[1], "netbootInitrdBytes": ppc64le_media._INITRD[2],
            "installerChecksumsSha256": ppc64le_media._CHECKSUMS[1],
        }
        package_fields = {"roleCounts": ppc64le_media._RUNTIME_ROLES}

    storage_sha, packages_sha = (media.get(key) for key in ("storageKernelReceiptSha256", "smokeDependenciesReceiptSha256"))
    _fields(media, {
        "signedBootReceiptSha256": storage_sha, "firmwareSha256": firmware_sha, "kernelSha256": kernel,
        "rootfsLockSha256": lock_sha, "profileDiskSha256": runtime["base"], "packageSmokeExecuted": False,
        "version": context.version, "channel": context.channel,
    }, f"{label} signed replay media")
    members = _object(media.get("members"), f"{label} signed replay members")
    if any(not isinstance(members.get(pack), str) or not HASH.fullmatch(members[pack]) for pack in ("rust.pack", "harness.pack")):
        raise ValueError(f"{label} replay requires the exact raw source packs")
    _fields(runtime, {"kernel": kernel}, f"{label} guest kernel")
    storage = _pinned_document(archive, f"{target}-{storage_kind}.json", storage_sha)
    _fields(storage, {**common, **storage_fields, "schema": f"emulebb.{target}.{storage_kind}/1",
                      "kernelRelease": release}, f"{label} signed storage kernel")
    _fields(_object(storage.get("kernelPackage"), f"{label} signed kernel package"), {
        "name": name, "version": version, "architecture": common["guestArchitecture"],
        "filename": kernel_pin[0], "sha256": kernel_pin[1], "bytes": kernel_pin[2],
    }, f"{label} signed kernel package")
    packages = _pinned_document(archive, f"{target}-runtime-packages.json", packages_sha)
    _fields(packages, {**common, **package_fields, "schema": f"emulebb.{target}.runtime-packages/1",
                       "scope": "signed-deb-inputs", "rootfsAssembled": False, "packageLockSha256": lock_sha,
                       "packageCount": len(rows)}, f"{label} signed package closure")
    expected_rows = [{**row, "localFile": "debs/" + row["filename"].rsplit("/", 1)[1]} for row in rows]
    _same(packages.get("packages"), expected_rows, f"{label} exact signed package rows")
    busybox, = (row for row in rows if row["name"] == "busybox-static")
    if target == "i686":
        _fields(_object(storage.get("busyboxPackage"), "i686 signed BusyBox package"), busybox, "i686 signed BusyBox package")
    return {
        **_verify_storage_probe(archive, media, runtime, context, port, release, busybox["sha256"],
                                {"storage": storage_sha, "staged_packages": packages_sha,
                                 "firmware_receipt": firmware_receipt_sha}, read_serial_evidence),
        "firmwareReceiptSha256": firmware_receipt_sha,
    }


def _kernel_member(pin: tuple[str, str, int], filename: str) -> dict:
    return {"member": pin[0], "sha256": pin[1], "bytes": pin[2], "localFile": filename}


def verify_hosted_gnu_package(
    target: str, package_root: Path, guest_archive: Path, *, context: CandidateContext,
    package_artifact_id: int, package_artifact_sha256: str, guest_archive_sha256: str, base_sha256: str,
    cargo_lock_sha256: str, openapi_sha256: str, read_serial_evidence: Callable[[str, bytes], dict],
) -> dict:
    """Verify a Builder diagnostic or a fresh Rust Stable run without granting publication."""
    if target not in _PORTS:
        raise ValueError("Select a reviewed GNU runtime target")
    port = _PORTS[target]
    label = port.label
    context.checked()
    _positive(package_artifact_id, f"{label} package artifact ID")
    pins_available = all(isinstance(value, str) and HASH.fullmatch(value) for value in (
        package_artifact_sha256, guest_archive_sha256, base_sha256, cargo_lock_sha256, openapi_sha256,
    ))
    stable = context.channel == "stable"
    repository = "emulebb/emulebb-rust" if stable else _BUILDER_REPOSITORY
    revision = context.source["emulebbRust" if stable else "emulebbBuild"]
    if (context.channel not in {"nightly", "stable"} or context.workflow["repository"] != repository
            or context.workflow["workflowSha"] != revision or not pins_available
            or not guest_archive.is_file() or guest_archive.is_symlink() or _sha256(guest_archive) != guest_archive_sha256):
        raise ValueError(f"Select the exact {label} Builder diagnostic or Rust Stable guest run")
    mode = "stable" if stable else "diagnostic"
    asset = f"{context.stem}-{port.platform}.tar.zst"
    package = _regular_artifact(package_root, asset)
    manifest = _regular_artifact(package_root, asset + ".manifest.json")
    _regular_artifact(package_root, package_sbom(asset))
    metadata = _read(manifest)
    _hosted(metadata, context, asset)
    _same(metadata["workflow"], context.workflow, f"{asset} producer workflow")
    _fields(metadata, {"platform": port.platform, "target": port.target, "libc": "gnu", "channel": context.channel,
                       "cargoLockSha256": cargo_lock_sha256}, asset)
    _validate_package(package_root, asset, port.platform, context.version, context.materials, metadata)
    pins = {
        "target": target, "sourceSha": context.source["emulebbRust"],
        "harnessSha": context.source["emulebbBuildTests"], "packageSha256": metadata["sha256"],
        "manifestSha256": _sha256(manifest),
    }

    with ZipFile(guest_archive) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError(f"{label} guest evidence archive contains duplicate members")
        authority = _document(archive, "package-artifact.json")
        _fields(authority, {
            "id": package_artifact_id, "digest": "sha256:" + package_artifact_sha256, "expired": False,
            "name": f"{target}-{mode}-package-{context.workflow['runAttempt']}",
        }, f"{label} package artifact")
        _fields(_object(authority.get("workflow_run"), f"{label} package Actions run"), {
            "id": int(context.workflow["runId"]), "head_sha": context.workflow["workflowSha"],
        }, f"{label} package Actions run")
        media_raw = _bytes(archive, "media.json")
        media = _object(json.loads(media_raw), "media.json")
        transport = ({"artifactSha256": package_artifact_sha256} if target == "armv7"
                     else {"artifactDigest": "sha256:" + package_artifact_sha256})
        _fields(media, {
            **pins, "schema": "emulebb.rust.portable-replay-media/1", "status": "verified",
            "packageOrigin": "github-actions", "publicationEligible": False, "runtimeExecuted": False,
            "openApiSha256": openapi_sha256, "mode": "full-smoke",
            "artifactId": package_artifact_id, **transport,
        }, f"{label} replay media")
        _same(media.get("packageWorkflow"), context.workflow, f"{label} replay package workflow")
        initramfs, kernel = media.get("initramfsSha256"), media.get("kernelSha256")
        if any(not isinstance(value, str) or HASH.fullmatch(value) is None for value in (initramfs, kernel)):
            raise ValueError(f"{label} replay requires exact initramfs and kernel digests")
        inputs = _document(archive, "runtime/runtime-inputs.json")
        _fields(inputs, {**pins, "backingSha256": []}, f"{label} guest inputs")
        runtime = _object(inputs.get("mediaSha256"), f"{label} guest media")
        _fields(runtime, {"base": base_sha256, "initrd": initramfs, "kernel": kernel}, f"{label} guest media")
        storage = {}
        if stable or target != "armv7":
            if any(not isinstance(runtime.get(key), str) or not HASH.fullmatch(runtime[key]) for key in ("qemu", "qemu_img")):
                raise ValueError(f"{label} readback requires the pinned QEMU disk tools")
            if target in {"armv7", "riscv64"}:
                if "executionOrigin" in inputs or "mediaReceiptSha256" in inputs:
                    raise ValueError(f"A local {label} replay cannot stand in for hosted runtime evidence")
            else:
                _fields(inputs, {"executionOrigin": "github-actions",
                                 "mediaReceiptSha256": hashlib.sha256(media_raw).hexdigest()},
                        f"{label} hosted runtime inputs")
            package_authority = _pinned_document(archive, "package-authority.json", media.get("packageAuthoritySha256"))
            if target == "armv7":
                identity = {
                    "schema": "emulebb.armv7-gnu-package-authority/1", "origin": "github-actions",
                    "packageSha256": pins["packageSha256"], "sourceSha": pins["sourceSha"],
                    "version": context.version, "channel": context.channel,
                }
            else:
                identity = {
                    "scope": "archive and hosted producer provenance", "target": port.target, "status": "passed",
                    "archiveSha256": pins["packageSha256"], "rustSha": pins["sourceSha"], "sameRunGuestExecuted": False,
                }
            _fields(package_authority, {
                **identity, **transport, "manifestSha256": pins["manifestSha256"], "sbomSha256": metadata["sbomSha256"],
                "artifactId": package_artifact_id, "workflow": context.workflow, "publicationEligible": False,
            }, f"{label} sealed archive authority")
            _fields(media, {"sbomSha256": metadata["sbomSha256"], "version": context.version, "channel": context.channel,
                            "packageSmokeExecuted": False}, f"{label} replay SBOM and channel")
            if target == "armv7":
                storage = _verify_armv7_media(archive, media, runtime, context)
            elif target == "riscv64":
                _fields(runtime, {"firmware": riscv64_media._FIRMWARE_SHA256}, "RISC-V64 guest firmware")
                storage = _verify_riscv64_storage(archive, media, runtime, context, read_serial_evidence)
            else:
                storage = _verify_platform_storage(archive, media, runtime, context, port, read_serial_evidence)
        serial = _bytes(archive, "runtime/guest-console.log", maximum=64 * 1024**2)
        serial_sha256 = hashlib.sha256(serial).hexdigest()
        readback = _object(read_serial_evidence(target, serial), f"{label} console readback")
        _fields(readback, {"target": target, "serialSha256": serial_sha256, "guestExit": 0, "shutdownMarker": True},
                f"{label} console readback")
        exit_status = _document(archive, "runtime/runtime-exit.json")
        _fields(exit_status, {
            "target": target, "guestExit": 0, "qemuExit": 0, "serialSha256": serial_sha256,
            "timeout": False, "baseUnchanged": True, "shutdownMarker": True, "publicationEligible": False,
            "evidenceError": None,
        }, f"{label} guest shutdown")
        if "evidenceError" not in exit_status:
            raise RuntimeError(f"{label} guest shutdown requires the serial readback result")
        checks = exit_status.get("coldChecks")
        if not isinstance(checks, list) or len(checks) != 1:
            raise RuntimeError(f"{label} guest requires one cold disk check")
        _fields(_object(checks[0], f"{label} cold disk"), {"commandExit": 0, "check-errors": 0}, f"{label} cold disk")
        smoke = _document(archive, "runtime/package-smoke.json")
        _same(readback.get("guestReport"), smoke, f"{label} smoke report reconstructed from the console")
    _require_native_smoke(smoke, context, asset, pins, metadata["sbomSha256"], port)
    return {
        "schema": f"emulebb.rust.{target}-guest-verification/1", "status": "passed",
        "workflow": context.workflow, "asset": package.name, **pins,
        "sbomSha256": metadata["sbomSha256"], "guestArchiveSha256": guest_archive_sha256,
        "serialSha256": serial_sha256, "baseSha256": base_sha256, "cargoLockSha256": cargo_lock_sha256,
        "openApiSha256": openapi_sha256, "publicationEligible": False, **storage,
        **({"version": context.version, "channel": context.channel} if stable else {}),
    }


def verify_hosted_armv7_package(
    package_root: Path, guest_archive: Path, *, context: CandidateContext,
    package_artifact_id: int, package_artifact_sha256: str, guest_archive_sha256: str, base_sha256: str,
    cargo_lock_sha256: str, openapi_sha256: str, read_serial_evidence: Callable[[str, bytes], dict],
) -> dict:
    return verify_hosted_gnu_package(
        "armv7", package_root, guest_archive, context=context, package_artifact_id=package_artifact_id,
        package_artifact_sha256=package_artifact_sha256, guest_archive_sha256=guest_archive_sha256, base_sha256=base_sha256,
        cargo_lock_sha256=cargo_lock_sha256, openapi_sha256=openapi_sha256, read_serial_evidence=read_serial_evidence,
    )
