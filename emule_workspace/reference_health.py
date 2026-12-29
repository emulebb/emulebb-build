"""Verify official sources and stage receipts without silently updating a checkout."""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess

from . import build
from .git_environment import git_environment
from .storage import _storage_path
from .workstreams import _git

STOCK = "ac3d52eafd88e9f6d9e0c2204c6dbead18db750b"


def _tip(repo: Path, origin: str, online: bool) -> str:
    if _git(repo, "remote", "get-url", "origin") != origin:
        raise ValueError(f"Unexpected origin for {repo.name}")
    if not online:
        return _git(repo, "rev-parse", "--verify", "refs/remotes/origin/HEAD^{commit}")
    result = subprocess.run(["git", "-C", str(repo), "ls-remote", "--exit-code", "origin", "HEAD"],
                            env={**git_environment(), "GIT_TERMINAL_PROMPT": "0"}, capture_output=True,
                            text=True, timeout=30, check=True)
    match = re.fullmatch(r"([a-f0-9]{40})\s+HEAD", result.stdout.strip())
    if not match:
        raise ValueError(f"Unverified upstream revision for {repo.name}")
    return match[1]


def variants(output: Path):
    """Keep a provisioned transport-specific reader at the same revision as the pair."""
    if os.name == "nt":
        yield "windows", False, None
    base = output / "tools/amule-linux"
    if os.name != "nt" or os.path.lexists(base):
        yield "linux", True, None
    for name in ("quic", "utp"):
        if os.path.lexists(base / f"{name}-only"):
            yield f"linux-{name}", True, name


def reference_status(layout, online: bool) -> tuple[dict, list[str]]:
    """Report checkout drift separately from staged binary integrity."""
    result, problems = {}, []
    for repo, url in ((layout.emule_workspace_root / "repos/emule-stock", None),
                      (layout.amule_repo_root, build.AMULE_UPSTREAM_URL),
                      (layout.ed2k_server_repo_root, build.ED2K_SERVER_UPSTREAM_URL)):
        _storage_path(layout.emule_workspace_root, repo)
        tip = _tip(repo, url, online) if url else STOCK
        head = _git(repo, "rev-parse", "HEAD")
        row = result[repo.name] = {"expected": tip, "checkout": head, "stages": {}}
        if head != tip or _git(repo, "--no-optional-locks", "status", "--porcelain"):
            problems.append(f"{repo.name} checkout diverges from its reference")
        if repo == layout.amule_repo_root:
            for name, linux, only in variants(layout.output_root):
                row["stages"][name] = build.amule_stage_matches(layout, tip, linux=linux, only=only)
        elif repo == layout.ed2k_server_repo_root:
            try:
                build.verify_managed_ed2k_server(build.staged_ed2k_server_root(layout) / build.ED2K_SERVER_BINARY,
                                                 upstream_tip=tip)
            except (ValueError, OSError, RuntimeError):
                row["stages"]["linux"] = False
            else:
                row["stages"]["linux"] = True
        for stage, valid in row["stages"].items():
            if not valid:
                problems.append(f"{repo.name} {stage} stage missing, stale or changed")
    return result, problems


def refresh(layout, options) -> None:
    """Under the Builder lock, rebuild each stale installed reader from a single verified revision."""
    from .test_runs import current_ed2k_server_input, _ensure_amule_stage
    current_ed2k_server_input(layout, options)
    revision = build.fetch_current_amule_revision(layout.amule_repo_root)
    for name, linux, only in variants(layout.output_root):
        print(f"Verifying aMule {name} at {revision}", flush=True)
        _ensure_amule_stage(layout, options, revision, linux=linux, only=only)
