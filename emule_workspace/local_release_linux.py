"""Validate retained portable Linux package and native runtime evidence locally."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re

from .linux_containers import validate_elf_audit
from .release import _is_release_version, _sha256
from .release_candidate import (
    SHA, SOURCE_NAMES, _fields, _read, _smoke_results, _validate_package,
    _validate_smoke_result, package_sbom,
)
from .workstreams import _safe_path


def verify_local_linux_archive(output: Path, archive: Path, smoke: Path, *, version: str,
                               source: dict[str, str], openapi_sha256: str, contract: bytes,
                               architecture: str, libc: str) -> dict:
    """Verify the local portable archive against independent source and contract pins."""
    if (architecture not in {"amd64", "arm64"} or libc not in {"gnu", "musl"}
            or not _is_release_version(version) or set(source) != SOURCE_NAMES
            or any(not isinstance(sha, str) or SHA.fullmatch(sha) is None for sha in source.values())):
        raise ValueError("Local Linux evidence requires its exact version, sources, CPU and libc")
    if hashlib.sha256(contract).hexdigest() != openapi_sha256:
        raise RuntimeError("Local Linux evidence requires the exact pinned OpenAPI contract bytes")

    output = output.resolve()
    archive = _safe_path(output, archive.absolute())
    smoke = _safe_path(output, smoke.absolute())
    native_platform = f"linux-{architecture}-{libc}"
    if archive.name != f"emulebb-rust-v{version}-{native_platform}.tar.zst" or smoke.name != "package-smoke.json":
        raise RuntimeError("Local Linux evidence requires the selected portable archive and its lifecycle report")
    manifest = _safe_path(output, archive.with_name(archive.name + ".manifest.json"))
    sbom = _safe_path(output, archive.with_name(package_sbom(archive.name)))
    runtime_inputs = _safe_path(output, smoke.with_name("runtime-inputs.json"))
    for file in (archive, manifest, sbom, smoke, runtime_inputs):
        if not file.is_file():
            raise RuntimeError(f"Local Linux evidence requires a regular file: {file.name}")
    metadata, report, runtime = (_read(path) for path in (manifest, smoke, runtime_inputs))
    for value, name in ((metadata, manifest.name), (report, smoke.name)):
        # WHY: workflow identity, even on an otherwise valid artifact, belongs to
        # a different qualification path and cannot become local receipt proof.
        if value.get("origin") != "local-development" or "workflow" not in value or value["workflow"] is not None:
            raise RuntimeError(f"{name} requires explicit local-development provenance")

    target_cpu = {"amd64": "x86_64", "arm64": "aarch64"}[architecture]
    platform = f"linux-{'x64' if architecture == 'amd64' else 'arm64'}-{libc}"
    _fields(metadata, {
        "platform": native_platform, "target": f"{target_cpu}-unknown-linux-{libc}", "libc": libc,
        "buildExecution": "native", "libraryTestExecution": "native",
    }, manifest.name)
    materials = {name: sha for name, sha in source.items() if name != "emulebbBuildTests"}
    _validate_package(archive.parent, archive.name, platform, version, materials, metadata)
    audits = ("elfAudit", "initializerElfAudit") if libc == "gnu" else ("initializerElfAudit",)
    for field in audits:
        audit = metadata.get(field)
        if not isinstance(audit, str):
            raise RuntimeError(f"Local Linux archive requires {field}")
        validate_elf_audit(audit, libc=libc, architecture=architecture)

    # A container's own reported CPU can match under emulation. The Builder
    # runtime input record compares the Docker engine CPU with the target.
    _fields(runtime, {
        "execution": "native", "filesystem": "tmpfs", "sourceSha": source["emulebbRust"],
        "archiveSha256": metadata["sha256"], "harnessSha": source["emulebbBuildTests"],
        "toolingSha": source["emulebbTooling"],
    }, runtime_inputs.name)
    if (not isinstance(runtime.get("user"), str) or re.fullmatch(r"[1-9][0-9]*:[0-9]+", runtime["user"]) is None
            or not isinstance(runtime.get("runtimeBase"), str)
            or re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", runtime["runtimeBase"]) is None):
        raise RuntimeError("Local Linux runtime requires a non-root user and a digest-pinned runtime image")
    result, = _smoke_results(report, smoke.name, platform, (archive.name,), source)
    _validate_smoke_result(archive.parent, result, smoke.name, platform, version,
                           source["emulebbRust"], metadata)

    return {
        "scope": "portable-linux-archive", "origin": "local-development", "publicationEligible": False,
        "version": version, "architecture": architecture, "libc": libc, "runtimeExecution": "native",
        "source": source.copy(), "openapiSha256": openapi_sha256,
        "archive": archive.relative_to(output).as_posix(), "archiveSha256": metadata["sha256"],
        "manifest": manifest.relative_to(output).as_posix(), "manifestSha256": result["packageManifestSha256"],
        "sbom": sbom.relative_to(output).as_posix(), "sbomSha256": metadata["sbomSha256"],
        "smoke": smoke.relative_to(output).as_posix(), "smokeSha256": _sha256(smoke),
        "runtimeInputs": runtime_inputs.relative_to(output).as_posix(), "runtimeInputsSha256": _sha256(runtime_inputs),
    }
