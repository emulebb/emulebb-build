"""Select workspace packages for opt-in Rust developer feedback."""

from __future__ import annotations

from collections.abc import Mapping
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess

from .git_environment import git_environment


def _report_fallback(base: str, reason: Exception) -> None:
    print(f"Partial Rust developer feedback since {base}. "
          f"Using the workspace Rust test set because {reason}.", flush=True)


def _changed_paths(repo: Path, base_ref: str) -> tuple[str, set[str] | None]:
    environment = git_environment()

    def git(*args: str) -> bytes:
        return subprocess.check_output(["git", *args], cwd=repo, env=environment, timeout=30)

    if Path(os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\r\n"))).resolve() != repo:
        raise ValueError("Affected Rust tests require the selected Git worktree root.")
    try:
        base = git("rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}").decode("ascii").strip()
    except subprocess.CalledProcessError as exc:
        raise ValueError(f"Cannot resolve Rust comparison ref {base_ref!r} to a commit.") from exc
    # WHY: Compare all three layers separately so a worktree edit cannot hide a
    # staged change. Disabling rename detection reports both paths as delete/add.
    diff = ("diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", "--ignore-submodules=none")
    try:
        listings = (
            git(*diff, base, "HEAD", "--"),
            git(*diff, "--cached", "HEAD", "--"),
            git(*diff, "--"),
            git("ls-files", "--others", "--exclude-standard", "-z"),
        )
    except (subprocess.SubprocessError, OSError) as exc:
        # WHY: Incomplete listings cannot prove a package is unaffected.
        # Keep worktree and base validation outside this fallback.
        _report_fallback(base, exc)
        return base, None
    return base, {os.fsdecode(name) for listing in listings for name in listing.split(b"\0") if name}


def _select_packages(repo: Path, metadata: dict, paths: set[str]) -> tuple[str, ...]:
    """Map changes to package roots and walk all declared reverse dependencies."""
    if Path(metadata["workspace_root"]).resolve() != repo:
        raise ValueError("Cargo metadata reports a different workspace root")
    packages = metadata["packages"]
    members = metadata["workspace_members"]
    if not packages or len(packages) != len(members) or {p["id"] for p in packages} != set(members):
        raise ValueError("Cargo workspace membership is ambiguous")

    owners: dict[Path, str] = {}
    dependants: dict[str, set[str]] = {}
    build_scripts = set()
    for package in packages:
        manifest = Path(package["manifest_path"])
        root = manifest.parent.resolve()
        name = package["name"]
        if (not manifest.is_absolute() or manifest.name != "Cargo.toml" or root == repo
                or not root.is_relative_to(repo) or root in owners or name in dependants
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", name)):
            raise ValueError("Cargo package ownership is ambiguous")
        owners[root] = name
        dependants[name] = set()
        for target in package["targets"]:
            source = Path(target["src_path"])
            if not source.is_absolute() or not source.resolve().is_relative_to(root):
                raise ValueError("Cargo target source crosses package boundaries")
            if "custom-build" in target["kind"]:
                build_scripts.add(source.resolve())

    for package in packages:
        for dependency in package["dependencies"]:
            path = dependency.get("path")
            if path is None:
                # A same-named source dependency could resolve to a patched
                # workspace member, which no-deps metadata cannot confirm.
                if dependency["name"] in dependants or dependency["source"] is None:
                    raise ValueError("Cargo dependency source is ambiguous")
                continue
            dependency_root = Path(path)
            owner = owners.get(dependency_root.resolve()) if dependency_root.is_absolute() else None
            if owner is None or owner != dependency["name"]:
                raise ValueError("Cargo path dependency has no matching workspace package")
            dependants[owner].add(package["name"])

    changed = set()
    for path in paths:
        source = repo / path
        matches = [name for root, name in owners.items() if source.is_relative_to(root)]
        if source in build_scripts:
            raise ValueError("a Cargo build script changed")
        if len(matches) != 1 or source.resolve() != source or source.is_dir():
            raise ValueError("a changed path has uncertain package ownership")
        changed.add(matches[0])

    pending = list(changed)
    while pending:
        for name in dependants[pending.pop()] - changed:
            changed.add(name)
            pending.append(name)
    return tuple(sorted(changed))


def affected_rust_packages(
    repo: Path, base_ref: str, environment: Mapping[str, str | Path], *, features: tuple[str, ...],
) -> tuple[str, ...] | None:
    """Return selected names, an empty tuple for no changes, or None for workspace fallback."""
    repo = repo.resolve()
    base, paths = _changed_paths(repo, base_ref)
    if paths is None:
        return None
    prefix = f"Partial Rust developer feedback since {base}"
    shared_files = {"cargo.toml", "cargo.lock", "rust-toolchain", "rust-toolchain.toml", "build.rs"}
    git_paths = (PurePosixPath(name.casefold()) for name in paths)
    try:
        if features:
            raise ValueError("explicit Cargo features were requested")
        if any(path.name in shared_files or ".cargo" in path.parts for path in git_paths):
            raise ValueError("a manifest, lockfile, toolchain, Cargo configuration, or build script changed")
        if not paths:
            print(f"{prefix}. No changed paths found. No tests run.", flush=True)
            return ()
        metadata = subprocess.check_output(
            ["cargo", "metadata", "--no-deps", "--locked", "--offline", "--format-version", "1"],
            cwd=repo, env={**os.environ, **{key: str(value) for key, value in environment.items()}}, timeout=60,
        )
        packages = _select_packages(repo, json.loads(metadata), paths)
    except (subprocess.SubprocessError, OSError, AttributeError, TypeError, KeyError, ValueError, RuntimeError) as exc:
        _report_fallback(base, exc)
        return None
    print(f"{prefix}. Testing {', '.join(packages)}.", flush=True)
    return packages
