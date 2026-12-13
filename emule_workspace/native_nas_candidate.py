"""Seal the four static native NAS package receipts for Stable."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from .release import _emulebb_rust_artifact_origin, _git_value, _sha256
from .release_candidate import CandidateContext, _fields, _hosted, _object, _read, _regular_artifact, _same
from .qnap_native import QDK_REVISION, build_qnap_native
from .synology_native import build_synology_native
from .workstreams import _safe_path


NATIVE_NAS_SUFFIXES = {
    "synology-dsm": ("spk", "emulebb.rust.synology-native-package/1"),
    "qnap-qts": ("qpkg", "emulebb.rust.qnap-native-package/1"),
}
NAS_ARCHITECTURES = {"amd64": "x64", "arm64": "arm64"}
NATIVE_NAS_JOB = "native-nas-package"


def native_nas_names(version: str) -> set[str]:
    """Return the required files for both vendors and CPUs."""
    assets = {
        f"emulebb-rust-v{version}-{vendor}-{cpu}.{extension}"
        for vendor, (extension, _) in NATIVE_NAS_SUFFIXES.items() for cpu in NAS_ARCHITECTURES
    }
    return assets | {name + ".manifest.json" for name in assets}


def package_native_nas_assets(
    *, archive: Path, manifest_sha256: str, version: str, architecture: str,
    source_sha: str, rust_repo: Path, qdk_repo: Path, package_revision: int,
    output_root: Path, destination: Path,
) -> Path:
    """Stage and validate both vendor payloads together for one CPU."""
    destination = _safe_path(output_root.resolve(strict=True), destination)
    if destination.exists():
        raise RuntimeError("Select a fresh native NAS artifact directory")
    destination.parent.mkdir(parents=True, exist_ok=True)
    identity = _emulebb_rust_artifact_origin()
    builder_repo = Path(__file__).resolve().parents[1]
    builder = _git_value(builder_repo, "rev-parse", "HEAD")
    if identity["origin"] == "github-actions" and (
            os.environ.get("GITHUB_JOB") != NATIVE_NAS_JOB
            or _git_value(builder_repo, "status", "--porcelain", "--untracked-files=all")):
        raise RuntimeError("Native NAS assets require the clean pinned Builder in the trusted packaging job")
    with TemporaryDirectory(prefix=".native-nas-", dir=destination.parent) as temporary:
        stage = Path(temporary)
        common = {
            "archive": archive, "expected_manifest_sha256": manifest_sha256, "expected_source_sha": source_sha,
            "version": version, "architecture": architecture, "package_revision": package_revision,
            "output_root": output_root,
        }
        dsm = build_synology_native(**common, rust_repo=rust_repo, destination=stage / "dsm")
        qts = build_qnap_native(**common, qdk_repo=qdk_repo, destination=stage / "qts")
        result = stage / "artifacts"
        result.mkdir()
        for directory in (dsm, qts.parent):
            for path in directory.iterdir():
                if path.name.endswith(".manifest.json"):
                    report = _read(path)
                    _fields(report, identity, path.name)
                    report.update(nativeNasBuilder=builder, workflowJob=os.environ.get("GITHUB_JOB"))
                    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
                path.rename(result / path.name)
        if _safe_path(output_root.resolve(strict=True), destination).exists():
            raise RuntimeError("The native NAS artifact directory appeared during production")
        result.rename(destination)
    return destination


def verify_native_nas(root: Path, context: CandidateContext) -> dict:
    """Bind each vendor package to the same-run static musl source and artifact digest."""
    results = {}
    for cpu, architecture in NAS_ARCHITECTURES.items():
        portable = f"{context.stem}-linux-{cpu}-musl.tar.zst"
        portable_manifest = _regular_artifact(root, portable + ".manifest.json")
        portable_record = _read(portable_manifest)
        portable_sha256 = _sha256(_regular_artifact(root, portable))
        _fields(portable_record, {"asset": portable, "sha256": portable_sha256}, portable)
        manifest_digest = _sha256(portable_manifest)
        for vendor, (extension, schema) in NATIVE_NAS_SUFFIXES.items():
            lane = f"{vendor}-{cpu}"
            name = f"{context.stem}-{lane}.{extension}"
            package = _regular_artifact(root, name)
            report = _read(_regular_artifact(root, name + ".manifest.json"))
            digest = _sha256(package)
            _hosted(report, context, name)
            _fields(report, {
                "schema": schema, "status": "passed", "version": context.version, "asset": name,
                "sha256": digest, "sourceDirty": False, "qualificationScope": "static-package",
                "nativeGuestExecution": "pending", "nativeNasBuilder": context.release_validator_build_sha,
                "workflowJob": NATIVE_NAS_JOB,
            }, name)
            _same(report.get("source"), portable_record.get("source"), f"{name} portable source")
            source = _object(report.get("source"), f"{name} source")
            rust = _object(source.get("emulebbRust"), f"{name} Rust source")
            _fields(rust, {"commit": context.source["emulebbRust"]}, name)
            if vendor == "synology-dsm":
                _fields(report, {"platform": lane, "archiveSha256": portable_sha256,
                                 "archiveManifestSha256": manifest_digest}, name)
            else:
                _fields(report, {"architecture": architecture, "qdkRevision": QDK_REVISION, "derivedFrom": {
                    "asset": portable, "sha256": portable_sha256, "manifestSha256": manifest_digest,
                }}, name)
            results[lane] = {
                "asset": name, "sha256": digest, "portableAsset": portable, "portableSha256": portable_sha256,
                "qualificationScope": report["qualificationScope"], "nativeGuestExecution": report["nativeGuestExecution"],
            }
    return results
