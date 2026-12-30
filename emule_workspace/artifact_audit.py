"""Workspace generated-artifact audit."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .layout import WorkspaceLayout
from .release_support import _safe_path
from .storage_plan import INVENTORY
from .topology import (OPTIONAL_WORKSPACE_PROFILES, REPO_ROLE_MANIFEST_NAME, WORKSPACE_MANIFEST_NAME,
                       WORKSPACE_PROPS_FILE_NAME, canonical_topology)
from .workstreams import _git, _registry, resolve_workstream

CACHE_DIRECTORY_NAMES = {".pytest_cache", "__pycache__", ".mypy_cache", ".ruff_cache"}
GENERATED_DIRECTORY_NAMES = {
    "node_modules",
    "cmake-build-arm64",
    "cmake-build-ARM64",
    "cmake-build-x64",
    "VS2017-ARM64",
    "VS2017-x64",
}
GENERATED_FILE_SUFFIXES = {
    ".dll",
    ".exe",
    ".exp",
    ".idb",
    ".ilk",
    ".iobj",
    ".ipdb",
    ".lastbuildstate",
    ".lib",
    ".obj",
    ".pch",
    ".pdb",
    ".res",
    ".tlog",
}


@dataclass(frozen=True)
class ArtifactAuditFinding:
    """One generated artifact found outside the canonical output root."""

    path: Path
    kind: str
    reason: str


def audit_workspace_artifacts(layout: WorkspaceLayout) -> list[ArtifactAuditFinding]:
    """Check source boundaries and every present checkout without changing files."""
    root = layout.emule_workspace_root
    findings: dict[Path, ArtifactAuditFinding] = {}
    topology = canonical_topology(profiles=OPTIONAL_WORKSPACE_PROFILES)
    workspace = getattr(layout, "workspace_name", topology.default_workspace_name)
    sources = {root / repo.relative_path.replace("\\", "/") for repo in topology.all_repos()}
    app = root / "workspaces" / workspace / "app"
    owners = {source: source for source in sources}
    app_source = root / topology.app_repo.relative_path.replace("\\", "/")
    for tree in topology.app_repo.worktrees:
        owners[app / Path(tree.relative_path.replace("\\", "/")).name] = app_source
    files = {root / "AGENTS.md", root / WORKSPACE_PROPS_FILE_NAME, root / INVENTORY,
             app.parent / WORKSPACE_MANIFEST_NAME, app.parent / REPO_ROLE_MANIFEST_NAME}
    agents = root / "workspaces/agents"
    output = getattr(layout, "output_root", None)
    if output:
        registry = _registry(root, output)
        if registry.is_dir():
            for entry in registry.iterdir():
                if entry.suffix != ".json":
                    continue
                registration = resolve_workstream(root, output, workstream_id=entry.stem)
                for repo in registration["repositories"].values():
                    owners[Path(repo["path"])] = Path(repo["canonical_path"])

    # Only ancestors of generated contracts and managed sources are containers.
    # A former workstream ID, even an empty one, needs a live registration.
    containers = {root, agents, app}
    for path in owners.keys() | files:
        for parent in path.parents:
            if parent == root:
                break
            containers.add(parent)
    present: set[Path] = set()
    pending = [root]
    while pending:
        parent = pending.pop()
        for child in parent.iterdir():
            if child.is_symlink() or child.is_junction():
                findings[child] = ArtifactAuditFinding(child, "link", "redirected workspace path")
            elif child in files and child.is_file():
                continue
            elif child.is_dir() and child in containers:
                pending.append(child)
            elif child.is_dir() and child in owners:
                if (child / ".git").exists():
                    present.add(child)
                    for finding in _untracked(child, _OPERATOR_INPUTS.get(child.name, set())):
                        findings.setdefault(finding.path, finding)
                else:
                    findings[child] = ArtifactAuditFinding(child, "checkout", "missing Git checkout")
                for finding in _audit_tree(child, root):
                    findings.setdefault(finding.path, finding)
            else:
                findings[child] = ArtifactAuditFinding(child, "unexpected", "outside the managed layout")
    for finding in _audit_worktrees(owners, present):
        findings.setdefault(finding.path, finding)
    return sorted(findings.values(), key=lambda finding: str(finding.path).lower())


# Exact private inputs only. Git ignores also cover outputs and cannot be used
# as a blanket exemption. Never read the contents of these operator files.
_OPERATOR_INPUTS = {
    "emulebb-build": {"vm-lab.local.json", "scripts/host-network/Switch-EmuleBBHyperVNetworking.local.json"},
    "emulebb-build-tests": {
        ".env", ".env.local", ".tracked-file-privacy-identifiers.local.json",
        "live-wire-inputs.local.json", "live-wire.local.ed2k-links-fixtures.txt",
        "live-wire.local.ed2k-paths-fixtures.txt", "rust-consumer-pdf.local.json",
        "live-process-monitor.local.json", "vpn-guard-live.local.json", "live-wire-emulebb-rust-sharedroots.local.txt",
    },
}


def _audit_worktrees(owners: dict[Path, Path], present: set[Path]):
    """Compare both directions without following an external Git record or pruning it."""
    recorded: set[Path] = set()
    for repo in sorted(set(owners.values()) & present):
        inventory = _git(repo, "worktree", "list", "--porcelain", "-z", reject_warnings=True)
        for record in inventory.split("\0\0"):
            if not record:
                continue
            first, *fields = record.split("\0")
            if not first.startswith("worktree "):
                raise RuntimeError(f"Unrecognized Git worktree record for {repo}")
            tree = Path(first.removeprefix("worktree "))
            if (tree not in present or owners.get(tree) != repo or tree in recorded
                    or any(field.split(" ", 1)[0] == "prunable" for field in fields)):
                yield ArtifactAuditFinding(tree, "worktree", f"stale or unmanaged Git worktree of {repo.name}")
            else:
                recorded.add(tree)
    for tree in present - recorded:
        yield ArtifactAuditFinding(tree, "worktree", f"missing Git worktree record in {owners[tree].name}")


def _untracked(repo: Path, inputs: set[str]):
    # Without --exclude-standard Git includes ignored entries. --directory
    # groups whole scratch trees so large caches produce one actionable line.
    for name in _git(repo, "ls-files", "--others", "--directory", "-z", reject_warnings=True).split("\0"):
        if name and name not in inputs:
            yield ArtifactAuditFinding(repo / name, "untracked", "review ownership before handoff")
    if (repo / ".gitmodules").is_file():
        for entry in _git(repo, "ls-files", "--stage", "-z", reject_warnings=True).split("\0"):
            if entry.startswith("160000 "):
                submodule = _safe_path(repo, repo / entry.split("\t", 1)[1])
                if (submodule / ".git").exists():
                    yield from _untracked(submodule, set())


def print_artifact_audit(layout: WorkspaceLayout, findings: list[ArtifactAuditFinding]) -> None:
    """Prints a compact generated-artifact audit summary."""

    if not findings:
        print("Workspace artifact audit passed.")
        return

    print("Workspace artifact audit failed.")
    print(f"Workspace hygiene findings: {len(findings)}")
    for finding in findings[:80]:
        print(f"  {finding.kind}: {_relative_to_workspace(layout, finding.path)} ({finding.reason})")
    if len(findings) > 80:
        print(f"  ... {len(findings) - 80} more")


def _audit_tree(root: Path, workspace_root: Path) -> list[ArtifactAuditFinding]:
    findings: list[ArtifactAuditFinding] = []
    stack = [root]
    while stack:
        current = stack.pop()
        children = list(current.iterdir())
        if not children:
            findings.append(ArtifactAuditFinding(current, "empty", "empty source directory"))
        for child in children:
            if child.is_symlink() or child.is_junction():
                findings.append(ArtifactAuditFinding(child, "link", "redirected source path"))
            elif child.is_dir():
                if child.name == ".git":
                    continue
                if child.name in CACHE_DIRECTORY_NAMES or _is_generated_directory(child):
                    findings.append(ArtifactAuditFinding(child, "directory", "generated build/package directory"))
                    continue
                stack.append(child)
            elif _is_generated_file(child, workspace_root):
                findings.append(ArtifactAuditFinding(child, "file", "generated build/package file"))
    return findings


def _is_generated_directory(path: Path) -> bool:
    if path.name in GENERATED_DIRECTORY_NAMES:
        return True
    if path.name in {"x64", "ARM64"}:
        parts = set(path.parts)
        return bool({"srchybrid", "libprj", "ResizableLib", "cryptlib", "miniupnpc", "vc"} & parts)
    return False


def _is_generated_file(path: Path, workspace_root: Path) -> bool:
    # aMule ships LGPL texts with a .LIB extension. Untracked copies still
    # surface through Git, even when the filename matches a license.
    if path.name == "COPYING.LIB" and path.is_relative_to(workspace_root / "repos/amule/packaging/licenses"):
        return False
    if path.suffix.lower() in GENERATED_FILE_SUFFIXES or path.suffix.lower() in {".pyc", ".pyo"}:
        if _is_under_output_root(path, workspace_root):
            return False
        return True
    return path.name in {"adhoc.cpp", "adhoc.cpp.copied", "miniupnpcstrings.h", "rc_version.h"}


def _is_under_output_root(path: Path, workspace_root: Path) -> bool:
    # The audit roots are repos/workspaces, but keep this defensive check so
    # future layouts with output-root junctions do not report canonical output.
    try:
        path.relative_to(workspace_root / "output")
    except ValueError:
        return False
    return True


def _relative_to_workspace(layout: WorkspaceLayout, path: Path) -> str:
    try:
        return str(path.relative_to(layout.emule_workspace_root))
    except ValueError:
        return str(path)
