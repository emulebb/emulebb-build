"""Standard-library release metadata and filesystem checks for offline packagers."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tomllib

from .rust_release_version import matches_rust_nightly


HASH = re.compile(r"[0-9a-f]{64}")
SHA = re.compile(r"[0-9a-f]{40}")


def _stage_emulebb_rust_bootstrap(rust_root: Path, destination: Path) -> Path:
    """@brief Copy the daemon's canonical ready bootstrap into an owned package stage."""
    target = destination / "emulebb-rust-settings.toml"
    shutil.copy2(rust_root / "emulebb-rust-settings.example.toml", target)
    target.chmod(0o600)
    return target


def _assert_emulebb_rust_version_matches(rust_root: Path, release_version: str) -> None:
    """Requires a promoted Rust version or a nightly derived from that version."""

    version = _emulebb_rust_workspace_version(rust_root)
    if version == release_version or matches_rust_nightly(release_version, base=version):
        return
    raise RuntimeError(
        f"package emulebb-rust version mismatch: --release-version is '{release_version}' "
        f"but Cargo.toml workspace.package.version is '{version}'. Nightly packages must use "
        "a source suffix derived from that Cargo version."
    )


def _emulebb_rust_workspace_version(rust_root: Path) -> str:
    """Returns the promoted Cargo workspace version used by a Rust package."""

    cargo_toml = rust_root / "Cargo.toml"
    if not cargo_toml.is_file():
        raise RuntimeError(f"Cannot package missing Rust workspace manifest: {cargo_toml}")
    with cargo_toml.open("rb") as stream:
        manifest = tomllib.load(stream)
    version = str(manifest.get("workspace", {}).get("package", {}).get("version", ""))
    if not version:
        raise RuntimeError(f"Rust workspace package version is missing from {cargo_toml}")
    return version


def _emulebb_rust_artifact_origin() -> dict[str, object]:
    """Identify local evidence separately from the exact hosted producer run."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return {"origin": "local-development", "workflow": None}
    names = {"repository": "GITHUB_REPOSITORY", "runId": "GITHUB_RUN_ID",
             "runAttempt": "GITHUB_RUN_ATTEMPT", "workflowSha": "GITHUB_WORKFLOW_SHA"}
    context = {key: os.environ.get(name, "") for key, name in names.items()}
    if (re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", context["repository"]) is None
            or any(re.fullmatch(r"[1-9][0-9]*", context[key]) is None for key in ("runId", "runAttempt"))
            or re.fullmatch(r"[0-9a-f]{40}", context["workflowSha"]) is None):
        raise RuntimeError("GitHub artifact production requires a repository, positive run ID/attempt, and full workflow SHA")
    return {"origin": "github-actions", "workflow": context}


def _sha256sums_text(root: Path, paths: tuple[Path, ...]) -> str:
    """Render the canonical inventory shared by writers and strict verifiers."""
    return "\n".join(f"{_sha256(path)}  {path.relative_to(root).as_posix()}" for path in paths) + "\n"


def _write_sha256sums(sums_path: Path, paths: tuple[Path, ...]) -> None:
    """Writes GNU-style SHA256SUMS for release assets."""
    sums_path.write_text(_sha256sums_text(sums_path.parent, paths), encoding="ascii", newline="\n")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _object(value: object, label: str) -> dict:
    if not isinstance(value, dict):
        raise RuntimeError(f"{label} must be an object")
    return value


def _fields(value: dict, expected: dict, label: str) -> None:
    if any(type(value.get(key)) is not type(item) or value[key] != item
           for key, item in expected.items()):
        raise RuntimeError(f"{label} does not match the required release identity or proof")


def _read(path: Path, *, expected_sha256: str | None = None) -> dict:
    try:
        if path.stat().st_size > 32 * 1024 * 1024:
            raise RuntimeError(f"Release JSON exceeds the evidence limit: {path.name}")
        raw = path.read_bytes()
        if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise RuntimeError(f"Release evidence SHA-256 differs from its trusted pin: {path.name}")
        return _object(json.loads(raw.decode("utf-8")), path.name)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Cannot read release evidence: {path.name}") from error


def _safe_path(root: Path, path: Path) -> Path:
    """Reject redirected ancestors before lifecycle operations touch source trees."""
    root = root.absolute()
    path = path.absolute()
    if not path.is_relative_to(root) or path == root:
        raise RuntimeError("Workstream path escapes its managed boundary")
    current = path
    while current != root.parent:
        if current.is_symlink() or getattr(current, "is_junction", lambda: False)():
            raise RuntimeError(f"Redirected workstream path is forbidden: {current}")
        current = current.parent
    if path.resolve() != path:
        raise RuntimeError("Workstream path must resolve inside its managed boundary")
    return path
