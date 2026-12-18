"""Read back same-attempt ARMv7 archive and offline guest diagnostic evidence."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

from .release import _sha256
from .release_candidate import (
    CandidateContext, HASH, _fields, _hosted, _object, _positive, _read, _regular_artifact, _same,
    _smoke_results, _transfer, _validate_package, _verify_parallel_package_lifecycle, package_sbom,
)


PLATFORM = "linux-armv7-gnu"
TARGET = "armv7-unknown-linux-gnueabihf"
_BUILDER_REPOSITORY = "emulebb/emulebb-build"


def _document(archive: ZipFile, name: str) -> dict:
    entry = archive.getinfo(name)
    if not 0 < entry.file_size <= 4 * 1024**2:
        raise ValueError(f"Unexpected ARMv7 guest evidence size: {name}")
    return _object(json.loads(archive.read(entry)), name)


def _require_native_smoke(smoke: dict, context: CandidateContext, asset: str, pins: dict, sbom_sha: str) -> None:
    result, = _smoke_results(smoke, "ARMv7 package smoke", PLATFORM, (asset,), context.source)
    if smoke.get("origin") != "local-development" or "workflow" not in smoke or smoke["workflow"] is not None:
        raise RuntimeError("ARMv7 smoke must originate inside the isolated guest")
    _fields(result, {
        "status": "passed", "assetSha256": pins["packageSha256"],
        "packageManifestSha256": pins["manifestSha256"], "sbomSha256": sbom_sha,
        "sourceSha": pins["sourceSha"], "appSourceRevision": pins["sourceSha"],
        "appVersion": context.version, "appChannel": context.channel, "appBuild": "release",
        "appPlatform": "arm", "unauthenticatedStatus": 401, "restStatus": True, "gracefulShutdown": True,
    }, "ARMv7 native smoke")
    _positive(result.get("webuiAssets"), "ARMv7 WebUI assets")
    abi = _object(result.get("portableAbi"), "ARMv7 runtime ABI")
    _fields(abi, {"guestMachine": "armv7l", "guestOS": "Linux", "target": TARGET}, "ARMv7 runtime ABI")
    executables = _object(abi.get("executables"), "ARMv7 executables")
    if set(executables) != {"emulebb-profile-init", "emulebb-rust"}:
        raise RuntimeError("ARMv7 runtime requires both native executables")
    for name, elf in executables.items():
        _fields(_object(elf, name), {"elfBits": 32, "elfMachine": 40, "interpreter": "/lib/ld-linux-armhf.so.3"}, name)
    sparse = _object(abi.get("sparseLargeFile"), "ARMv7 sparse offset proof")
    offset = _positive(sparse.get("offsetBytes"), "ARMv7 sparse offset")
    allocated = _positive(sparse.get("allocatedBytes"), "ARMv7 allocated bytes")
    logical = _positive(sparse.get("logicalSizeBytes"), "ARMv7 logical size")
    if offset <= 2**32 or logical <= offset or allocated >= 16 * 1024**2:
        raise RuntimeError("ARMv7 runtime requires a sparse-file read and write beyond 4 GiB")
    _transfer(result.get("localDownload"), "ARMv7 direct transfer")
    _verify_parallel_package_lifecycle(result, "ARMv7 parallel lifecycle")
    if (result["localDownload"]["delivery"]["deliveryOwnership"] != "owned"
            or any(row.get("deliveryOwnership") != "owned" for row in result["parallelDownloads"]["deliveries"])):
        raise RuntimeError("ARMv7 package smoke requires ownership of every delivered fixture")


def verify_hosted_armv7_package(
    package_root: Path, guest_archive: Path, *, context: CandidateContext,
    package_artifact_id: int, package_artifact_sha256: str, guest_archive_sha256: str, base_sha256: str,
    cargo_lock_sha256: str, openapi_sha256: str, read_serial_evidence: Callable[[str, bytes], dict],
) -> dict:
    """Verify the exact hosted ARMv7 diagnostic without granting release intake."""
    context.checked()
    _positive(package_artifact_id, "ARMv7 package artifact ID")
    pins_available = all(isinstance(value, str) and HASH.fullmatch(value) for value in (
        package_artifact_sha256, guest_archive_sha256, base_sha256, cargo_lock_sha256, openapi_sha256,
    ))
    if (context.channel != "nightly" or context.workflow["repository"] != _BUILDER_REPOSITORY
            or context.workflow["workflowSha"] != context.source["emulebbBuild"] or not pins_available
            or not guest_archive.is_file() or guest_archive.is_symlink() or _sha256(guest_archive) != guest_archive_sha256):
        raise ValueError("Select the exact nonpublishing Builder ARMv7 guest diagnostic")
    asset = f"{context.stem}-{PLATFORM}.tar.zst"
    package = _regular_artifact(package_root, asset)
    manifest = _regular_artifact(package_root, asset + ".manifest.json")
    _regular_artifact(package_root, package_sbom(asset))
    metadata = _read(manifest)
    _hosted(metadata, context, asset)
    _same(metadata["workflow"], context.workflow, f"{asset} producer workflow")
    _fields(metadata, {"platform": PLATFORM, "target": TARGET, "libc": "gnu", "channel": context.channel,
                       "cargoLockSha256": cargo_lock_sha256}, asset)
    _validate_package(package_root, asset, PLATFORM, context.version, context.materials, metadata)
    pins = {
        "target": "armv7", "sourceSha": context.source["emulebbRust"],
        "harnessSha": context.source["emulebbBuildTests"], "packageSha256": metadata["sha256"],
        "manifestSha256": _sha256(manifest),
    }

    with ZipFile(guest_archive) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("ARMv7 guest evidence archive contains duplicate members")
        authority = _document(archive, "package-artifact.json")
        _fields(authority, {
            "id": package_artifact_id, "digest": "sha256:" + package_artifact_sha256, "expired": False,
            "name": f"armv7-diagnostic-package-{context.workflow['runAttempt']}",
        }, "ARMv7 package artifact")
        _fields(_object(authority.get("workflow_run"), "ARMv7 package Actions run"), {
            "id": int(context.workflow["runId"]), "head_sha": context.workflow["workflowSha"],
        }, "ARMv7 package Actions run")
        media = _document(archive, "media.json")
        _fields(media, {
            **pins, "schema": "emulebb.rust.portable-replay-media/1", "status": "verified",
            "packageOrigin": "github-actions", "publicationEligible": False, "runtimeExecuted": False,
            "openApiSha256": openapi_sha256, "mode": "full-smoke",
            "artifactId": package_artifact_id, "artifactSha256": package_artifact_sha256,
        }, "ARMv7 replay media")
        _same(media.get("packageWorkflow"), context.workflow, "ARMv7 replay package workflow")
        initramfs, kernel = media.get("initramfsSha256"), media.get("kernelSha256")
        if any(not isinstance(value, str) or HASH.fullmatch(value) is None for value in (initramfs, kernel)):
            raise ValueError("ARMv7 replay requires exact initramfs and kernel digests")
        inputs = _document(archive, "runtime/runtime-inputs.json")
        _fields(inputs, {**pins, "backingSha256": []}, "ARMv7 guest inputs")
        _fields(_object(inputs.get("mediaSha256"), "ARMv7 guest media"),
                {"base": base_sha256, "initrd": initramfs, "kernel": kernel}, "ARMv7 guest media")
        console = archive.getinfo("runtime/guest-console.log")
        if not 0 < console.file_size <= 64 * 1024**2:
            raise ValueError("Unexpected ARMv7 guest console size")
        serial = archive.read(console)
        serial_sha256 = hashlib.sha256(serial).hexdigest()
        readback = _object(read_serial_evidence("armv7", serial), "ARMv7 console readback")
        _fields(readback, {"target": "armv7", "serialSha256": serial_sha256, "guestExit": 0, "shutdownMarker": True},
                "ARMv7 console readback")
        exit_status = _document(archive, "runtime/runtime-exit.json")
        _fields(exit_status, {
            "target": "armv7", "guestExit": 0, "qemuExit": 0, "serialSha256": serial_sha256,
            "timeout": False, "baseUnchanged": True, "shutdownMarker": True, "publicationEligible": False,
            "evidenceError": None,
        }, "ARMv7 guest shutdown")
        if "evidenceError" not in exit_status:
            raise RuntimeError("ARMv7 guest shutdown requires the serial readback result")
        checks = exit_status.get("coldChecks")
        if not isinstance(checks, list) or len(checks) != 1:
            raise RuntimeError("ARMv7 guest requires one cold disk check")
        _fields(_object(checks[0], "ARMv7 cold disk"), {"commandExit": 0, "check-errors": 0}, "ARMv7 cold disk")
        smoke = _document(archive, "runtime/package-smoke.json")
        _same(readback.get("guestReport"), smoke, "ARMv7 smoke report reconstructed from the console")
    _require_native_smoke(smoke, context, asset, pins, metadata["sbomSha256"])
    return {
        "schema": "emulebb.rust.armv7-guest-verification/1", "status": "passed",
        "workflow": context.workflow, "asset": package.name, **pins,
        "sbomSha256": metadata["sbomSha256"], "guestArchiveSha256": guest_archive_sha256,
        "serialSha256": serial_sha256, "baseSha256": base_sha256, "cargoLockSha256": cargo_lock_sha256,
        "openApiSha256": openapi_sha256, "publicationEligible": False,
    }
