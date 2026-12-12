"""Validate same-run IBM Z package and full-system guest evidence."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

from .release_candidate import (
    CandidateContext,
    HASH,
    _fields,
    _hosted,
    _object,
    _positive,
    _read,
    _regular_artifact,
    _same,
    _smoke_results,
    _transfer,
    _validate_package,
    _verify_parallel_package_lifecycle,
    package_sbom,
)
from .release import _sha256


PLATFORM = "linux-s390x-gnu"
TARGET = "s390x-unknown-linux-gnu"


def _document(archive: ZipFile, name: str) -> dict:
    entry = archive.getinfo(name)
    if not 0 < entry.file_size <= 1024**2:
        raise ValueError(f"Unexpected IBM Z guest evidence size: {name}")
    return _object(json.loads(archive.read(entry)), name)


def verify_hosted_s390x_package(
    package_root: Path, guest_archive: Path, *, context: CandidateContext,
    package_artifact_id: int, package_artifact_sha256: str, guest_archive_sha256: str, base_sha256: str,
    read_serial_evidence: Callable[[str, bytes], dict],
) -> dict:
    """Verify a hosted archive and its same-attempt guest without granting publication."""
    context.checked()
    _positive(package_artifact_id, "IBM Z package artifact ID")
    for digest in (package_artifact_sha256, guest_archive_sha256, base_sha256):
        if not isinstance(digest, str) or HASH.fullmatch(digest) is None:
            raise ValueError("IBM Z evidence requires independent SHA-256 pins")
    if (context.channel not in {"nightly", "stable"} or not guest_archive.is_file() or guest_archive.is_symlink()
            or _sha256(guest_archive) != guest_archive_sha256):
        raise ValueError("Select an exact hosted release guest evidence archive")
    if context.channel == "stable" and (context.workflow["repository"] != "emulebb/emulebb-rust"
                                       or context.workflow["workflowSha"] != context.source["emulebbRust"]):
        raise ValueError("Stable IBM Z evidence requires the exact Rust release workflow")
    asset = f"{context.stem}-{PLATFORM}.tar.zst"
    package = _regular_artifact(package_root, asset)
    manifest = _regular_artifact(package_root, asset + ".manifest.json")
    _regular_artifact(package_root, package_sbom(asset))
    metadata = _read(manifest)
    _hosted(metadata, context, asset)
    _same(metadata["workflow"], context.workflow, f"{asset} producer workflow")
    _fields(metadata, {"platform": PLATFORM, "target": TARGET, "libc": "gnu", "channel": context.channel}, asset)
    _validate_package(package_root, asset, PLATFORM, context.version, context.materials, metadata)
    package_pins = {
        "target": "s390x", "sourceSha": context.source["emulebbRust"],
        "harnessSha": context.source["emulebbBuildTests"], "packageSha256": metadata["sha256"],
        "manifestSha256": _sha256(manifest),
    }

    with ZipFile(guest_archive) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("IBM Z guest evidence archive contains duplicate members")
        authority = _document(archive, "package-artifact.json")
        lane = {"emulebb/emulebb-build": "diagnostic", "emulebb/emulebb-rust": context.channel}.get(context.workflow["repository"])
        if lane is None:
            raise ValueError("IBM Z verification requires a trusted eMuleBB producer repository")
        _fields(authority, {
            "id": package_artifact_id, "digest": "sha256:" + package_artifact_sha256, "expired": False,
            "name": f"ibm-z-{lane}-package-{context.workflow['runAttempt']}",
        }, "IBM Z package artifact")
        _fields(_object(authority.get("workflow_run"), "IBM Z package Actions run"),
                {"id": int(context.workflow["runId"])}, "IBM Z package Actions run")
        media = _document(archive, "media.json")
        _fields(media, {
            **package_pins, "schema": "emulebb.rust.portable-replay-media/1", "status": "verified",
            "packageOrigin": "github-actions", "publicationEligible": False,
        }, "IBM Z replay media")
        _same(media.get("packageWorkflow"), context.workflow, "IBM Z replay package workflow")
        inputs = _document(archive, "runtime/runtime-inputs.json")
        _fields(inputs, {**package_pins, "backingSha256": []}, "IBM Z guest inputs")
        if not isinstance(media.get("isoSha256"), str) or HASH.fullmatch(media["isoSha256"]) is None:
            raise ValueError("IBM Z replay media requires an exact ISO digest")
        _fields(_object(inputs.get("mediaSha256"), "IBM Z guest media"),
                {"base": base_sha256, "iso": media["isoSha256"]}, "IBM Z guest media")
        console = archive.getinfo("runtime/guest-console.log")
        if not 0 < console.file_size <= 64 * 1024**2:
            raise ValueError("Unexpected IBM Z guest console size")
        serial = archive.read(console)
        serial_sha256 = hashlib.sha256(serial).hexdigest()
        readback = _object(read_serial_evidence("s390x", serial), "IBM Z console readback")
        _fields(readback, {"target": "s390x", "serialSha256": serial_sha256, "guestExit": 0, "shutdownMarker": True},
                "IBM Z console readback")
        exit_status = _document(archive, "runtime/runtime-exit.json")
        _fields(exit_status, {
            "target": "s390x", "guestExit": 0, "qemuExit": 0, "serialSha256": serial_sha256,
            "timeout": False, "baseUnchanged": True, "shutdownMarker": True, "publicationEligible": False,
        }, "IBM Z guest shutdown")
        if "evidenceError" not in exit_status or exit_status["evidenceError"] is not None:
            raise RuntimeError("IBM Z guest reported a serial readback error")
        cold_checks = exit_status.get("coldChecks")
        if not isinstance(cold_checks, list) or len(cold_checks) != 1:
            raise RuntimeError("IBM Z guest requires one cold disk check")
        _fields(_object(cold_checks[0], "IBM Z cold disk"), {"commandExit": 0, "check-errors": 0}, "IBM Z cold disk")
        smoke = _document(archive, "runtime/package-smoke.json")
        _same(readback.get("guestReport"), smoke, "IBM Z package report reconstructed from the console")
    result, = _smoke_results(smoke, "IBM Z package smoke", PLATFORM, (asset,), context.source)
    _fields(result, {
        "status": "passed", "assetSha256": package_pins["packageSha256"],
        "packageManifestSha256": package_pins["manifestSha256"], "sbomSha256": metadata["sbomSha256"],
        "sourceSha": package_pins["sourceSha"], "appSourceRevision": package_pins["sourceSha"],
        "appVersion": context.version, "appChannel": context.channel, "appBuild": "release",
        "appPlatform": "s390x", "unauthenticatedStatus": 401, "restStatus": True, "gracefulShutdown": True,
    }, "IBM Z native smoke")
    _positive(result.get("webuiAssets"), "IBM Z WebUI assets")
    abi = _object(result.get("portableAbi"), "IBM Z runtime ABI")
    _fields(abi, {"guestMachine": "s390x", "guestOS": "Linux", "target": TARGET}, "IBM Z runtime ABI")
    executables = _object(abi.get("executables"), "IBM Z executables")
    if set(executables) != {"emulebb-profile-init", "emulebb-rust"}:
        raise RuntimeError("IBM Z runtime requires both native executables")
    for name, elf in executables.items():
        _fields(_object(elf, name), {"elfBits": 64, "elfMachine": 22, "interpreter": "/lib/ld64.so.1"}, name)
    _transfer(result.get("localDownload"), "IBM Z direct transfer")
    _verify_parallel_package_lifecycle(result, "IBM Z parallel lifecycle")
    return {
        "schema": "emulebb.rust.ibm-z-guest-verification/1", "status": "passed",
        "workflow": context.workflow, "asset": package.name, **package_pins,
        "sbomSha256": metadata["sbomSha256"], "guestArchiveSha256": guest_archive_sha256,
        "serialSha256": serial_sha256, "baseSha256": base_sha256, "publicationEligible": False,
    }
