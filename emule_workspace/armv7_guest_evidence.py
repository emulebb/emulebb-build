"""Read back same-attempt GNU archives and offline guest diagnostic evidence."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

from . import debian_guest_media, riscv64_media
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
        return "ARMv7" if self.name == "armv7" else "RISC-V64"


_PORTS = {
    "armv7": _Port("armv7", PLATFORM, TARGET, "arm", "armv7l", 32, 40, "/lib/ld-linux-armhf.so.3"),
    "riscv64": _Port("riscv64", "linux-riscv64-gnu", "riscv64gc-unknown-linux-gnu", "riscv64", "riscv64", 64, 243,
                    "/lib/ld-linux-riscv64-lp64d.so.1"),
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
        sparse = _object(abi.get("sparseLargeFile"), "ARMv7 sparse offset proof")
        offset = _positive(sparse.get("offsetBytes"), "ARMv7 sparse offset")
        allocated = _positive(sparse.get("allocatedBytes"), "ARMv7 allocated bytes")
        logical = _positive(sparse.get("logicalSizeBytes"), "ARMv7 logical size")
        if offset <= 2**32 or logical <= offset or allocated >= 16 * 1024**2:
            raise RuntimeError("ARMv7 runtime requires a sparse-file read and write beyond 4 GiB")
    _transfer(result.get("localDownload"), f"{label} direct transfer")
    _verify_parallel_package_lifecycle(result, f"{label} parallel lifecycle")
    if (result["localDownload"]["delivery"]["deliveryOwnership"] != "owned"
            or any(row.get("deliveryOwnership") != "owned" for row in result["parallelDownloads"]["deliveries"])):
        raise RuntimeError(f"{label} package smoke requires ownership of every delivered fixture")


def _pinned_document(archive: ZipFile, name: str, digest: object) -> dict:
    if not isinstance(digest, str) or not HASH.fullmatch(digest):
        raise ValueError(f"Missing exact guest evidence digest: {name}")
    return _document(archive, name, digest=digest)


def _verify_riscv64_storage(archive: ZipFile, media: dict, runtime: dict, context: CandidateContext,
                            read_serial_evidence: Callable[[str, bytes], dict]) -> dict:
    kernel, firmware = riscv64_media._KERNEL[1], riscv64_media._FIRMWARE_SHA256
    lock_rows, lock_sha = riscv64_media._load_runtime_lock()
    base = runtime["base"]
    workflow = context.workflow
    _fields(media, {"firmwareSha256": firmware, "kernelSha256": kernel, "rootfsLockSha256": lock_sha,
                    "profileDiskSha256": base, "packageSmokeExecuted": False, "version": context.version,
                    "channel": context.channel}, "RISC-V64 signed replay media")
    base_profile = _document(archive, "base-profile.json")
    _fields(base_profile, {
        "schema": "emulebb.riscv64-diagnostic-base/1", "filesystem": "ext4", "label": "emulebb-riscv64",
        "coldCheckErrors": 0, "pristine": True, "virtualBytes": 8 * 1024**3, "baseSha256": base,
        "qemuSha256": runtime["qemu"], "qemuImgSha256": runtime["qemu_img"], "publicationEligible": False,
    }, "RISC-V64 pristine base")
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

    proof = _pinned_document(archive, "storage-proof/riscv64-storage-boot.json", media.get("storageProofSha256"))
    _fields(proof, {
        "schema": "emulebb.riscv64.storage-boot/1", "scope": "hosted-storage-boot", "status": "passed",
        "workflow": workflow, "origin": "github-actions", "guestMachine": "riscv64", "filesystem": "ext4",
        "kernelRelease": riscv64_media._KERNEL_RELEASE, "interfaces": ["lo"], "guestExit": 0, "guestShutdown": True,
        "persistedAcrossRemount": True, "runtimeExecuted": True, "packageSmokeExecuted": False,
        "busyboxPackageSha256": busybox["sha256"], "publicationEligible": False,
    }, "RISC-V64 hosted storage proof")
    _fields(_object(proof.get("inputsSha256"), "RISC-V64 storage inputs"), {
        "base": base, "boot": boot_sha, "storage": storage_sha, "staged_packages": packages_sha,
        "kernel": kernel, "firmware": firmware, "qemu": runtime["qemu"], "qemu_img": runtime["qemu_img"],
    }, "RISC-V64 storage inputs")
    storage_initrd = proof["inputsSha256"].get("initrd")
    if not isinstance(storage_initrd, str) or not HASH.fullmatch(storage_initrd) or storage_initrd == runtime["initrd"]:
        raise ValueError("RISC-V64 storage and package replays require separate initramfs inputs")
    _fields(_object(proof.get("coldCheck"), "RISC-V64 storage cold disk"),
            {"commandExit": 0, "check-errors": 0}, "RISC-V64 storage cold disk")
    serial = _bytes(archive, "storage-proof/guest-console.log", maximum=64 * 1024**2)
    serial_sha = hashlib.sha256(serial).hexdigest()
    marker = f"EMULEBB_RISCV64_STORAGE riscv64 {riscv64_media._KERNEL_RELEASE} ext4 lo".encode("ascii")
    if (proof.get("serialSha256") != serial_sha
            or [line for line in serial.splitlines() if line.startswith(b"EMULEBB_RISCV64_STORAGE ")] != [marker]):
        raise RuntimeError("RISC-V64 storage console does not prove the signed ext4 remount")
    _fields(_object(read_serial_evidence("riscv64", serial), "RISC-V64 storage console"), {
        "target": "riscv64", "serialSha256": serial_sha, "guestExit": 0, "shutdownMarker": True,
    }, "RISC-V64 storage console")
    return {"storageSerialSha256": serial_sha, "storageProofSha256": media["storageProofSha256"],
            "firmwareSha256": firmware, "rootfsLockSha256": lock_sha}


def verify_hosted_gnu_package(
    target: str, package_root: Path, guest_archive: Path, *, context: CandidateContext,
    package_artifact_id: int, package_artifact_sha256: str, guest_archive_sha256: str, base_sha256: str,
    cargo_lock_sha256: str, openapi_sha256: str, read_serial_evidence: Callable[[str, bytes], dict],
) -> dict:
    """Verify the exact hosted diagnostic without granting release intake."""
    if target not in _PORTS:
        raise ValueError("Select a reviewed GNU runtime target")
    port = _PORTS[target]
    label = port.label
    context.checked()
    _positive(package_artifact_id, f"{label} package artifact ID")
    pins_available = all(isinstance(value, str) and HASH.fullmatch(value) for value in (
        package_artifact_sha256, guest_archive_sha256, base_sha256, cargo_lock_sha256, openapi_sha256,
    ))
    if (context.channel != "nightly" or context.workflow["repository"] != _BUILDER_REPOSITORY
            or context.workflow["workflowSha"] != context.source["emulebbBuild"] or not pins_available
            or not guest_archive.is_file() or guest_archive.is_symlink() or _sha256(guest_archive) != guest_archive_sha256):
        raise ValueError(f"Select the exact nonpublishing Builder {label} guest diagnostic")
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
            "name": f"{target}-diagnostic-package-{context.workflow['runAttempt']}",
        }, f"{label} package artifact")
        _fields(_object(authority.get("workflow_run"), f"{label} package Actions run"), {
            "id": int(context.workflow["runId"]), "head_sha": context.workflow["workflowSha"],
        }, f"{label} package Actions run")
        media = _document(archive, "media.json")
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
        if target == "riscv64":
            if any(not isinstance(runtime.get(key), str) or not HASH.fullmatch(runtime[key]) for key in ("qemu", "qemu_img")):
                raise ValueError("RISC-V64 readback requires the pinned QEMU disk tools")
            if "executionOrigin" in inputs or "mediaReceiptSha256" in inputs:
                raise ValueError("A local RISC-V64 replay cannot stand in for hosted runtime evidence")
            package_authority = _pinned_document(archive, "package-authority.json", media.get("packageAuthoritySha256"))
            _fields(package_authority, {
                "scope": "archive and hosted producer provenance", "target": port.target, "status": "passed",
                "archiveSha256": pins["packageSha256"], "manifestSha256": pins["manifestSha256"],
                "rustSha": pins["sourceSha"], "sbomSha256": metadata["sbomSha256"], "artifactId": package_artifact_id,
                **transport, "workflow": context.workflow, "sameRunGuestExecuted": False, "publicationEligible": False,
            }, "RISC-V64 sealed archive authority")
            _fields(runtime, {"firmware": riscv64_media._FIRMWARE_SHA256}, "RISC-V64 guest firmware")
            _fields(media, {"sbomSha256": metadata["sbomSha256"]}, "RISC-V64 replay SBOM")
            storage = _verify_riscv64_storage(archive, media, runtime, context, read_serial_evidence)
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
