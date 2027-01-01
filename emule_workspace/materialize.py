"""Python-native workspace materialization and sync commands."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

from .config import WorkspaceOptions, resolve_required_workspace_roots
from .layout import build_ci_layout, build_repo_root
from .locks import WorkspaceLock
from .git_environment import git_environment
from .process import find_tool
from .topology import (
    AppRepo,
    SETUP_LOG_FILE_NAME,
    SHARED_HOOK_REPO_NAMES,
    WORKSPACE_MANIFEST_NAME,
    WORKSPACE_PROPS_FILE_NAME,
    WorkspaceTopology,
    WorkspaceManifestContract,
    OPTIONAL_WORKSPACE_PROFILES,
    MFC_HARNESS_PROFILE,
    RUST_ONLY_PROFILE,
    load_json,
    REPO_ROLE_MANIFEST_NAME,
    build_workspace_manifest,
    build_repo_role_manifest,
    canonical_topology,
    write_json,
)
from .topology import ManagedRepo


def _git_process(command, *, label: str, cwd: Path, capture: bool, allow_failure: bool = False):
    """Run setup Git against its explicit checkout, never a hook's foreign index."""
    if str(command[0]) != "git":
        raise ValueError("Setup Git runner accepts only Git commands")
    # WHY: overlaying a cleaned mapping onto os.environ restores the bindings
    # it removed. Pass the complete copied/sanitized environment at this boundary.
    result = subprocess.run([str(part) for part in command], cwd=cwd, env=git_environment(),
                            text=True, check=False, stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.PIPE if capture else None)
    if result.returncode and not allow_failure:
        detail = (result.stderr.strip() or result.stdout.strip()) if capture else ""
        raise RuntimeError(f"{label} failed with exit code {result.returncode}.\n{detail}")
    return result


def _run_git(command, *, label: str, cwd: Path, allow_failure: bool = False):
    return _git_process(command, label=label, cwd=cwd, capture=False, allow_failure=allow_failure)


def _capture_git(command, *, label: str, cwd: Path) -> str:
    return _git_process(command, label=label, cwd=cwd, capture=True).stdout

ROOT_AGENTS_CONTENT = """Read `EMULEBB_WORKSPACE_ROOT\\repos\\emulebb-tooling\\docs\\WORKSPACE-POLICY.md`
once before making workspace decisions. It is the compact core and routes to
task-specific policy annexes.

Use `repos` and `workspaces` as the workspace boundaries. Infer the active
project from explicit wording and paths; when product intent remains ambiguous,
default to `repos\\emulebb-rust`. Read the nearest repo-local `AGENTS.md` and only
the annexes triggered by the task. Do not sweep the workspace or load unrelated
MFC, live, release, or fork policy.

eMuleBB Rust is the universal eMule daemon. One headless eD2K/Kad client
serves the embedded WebUI and authenticated REST API. Follow Transmission's
daemon model for eD2K and Kad. Favor unattended reliability, low overhead
and broad hardware and platform support. Keep the WebUI an operations console.
Evolve REST and WebUI together. Upgrade saved profiles automatically and
keep bootstrap TOML unchanged.

Stock eMule v0.72a defines stock wire behavior. Follow official aMule as
the reference client for interoperability and shared extensions. Use the
upstream Rust `ed2k-server` for controlled eD2K tests. Consult njMule,
Ember P2P, eMule Qt, eNode-go and libtorrent for ideas without requiring
interoperability. Review their latest commits and issues alongside aMule
and the Rust server. Keep reference sources unmodified. For protocol work read
`docs/products/emulebb-rust/reference/PROTOCOL-POLICY.md`.

Use the registered checkout for assigned work and its Builder companion
when present. Read routed annexes from the registered Tooling checkout
when present, otherwise from `repos/emulebb-tooling`. For storage and
hygiene read `docs/reference/WORKSPACE-OPERATIONS-POLICY.md`.
Builder generates this file. Update its template and policy together.

Keep the source root limited to `repos`, `workspaces`, generated `AGENTS.md`
and `workspace.props`. Use only managed checkouts, generated contracts and
approved local inputs inside those boundaries. Never leave downloads, logs,
caches, scratch files or empty worktree folders, even in ignored paths.
Keep active output under `EMULEBB_WORKSPACE_OUTPUT_ROOT`. Use a unique
directory under its `tmp` for each run. Use Python `-B`, disable in-tree
tool caches, preserve required evidence and clean your own scratch on exit.
Cleanup of verified generated files and completed workstreams is authorized
across releases. Use Builder `cleanup --profile bytecode` for Python caches.
Pass `-B` to child interpreters too. Preserve active work and retained evidence.
Use only registered placements for archives, cold inputs and VM disks.
Before a storage handoff run `python -B -m emule_workspace health --online`
from the selected Builder. For sign-in or disk recovery follow the Tooling
guide `docs/reference/GUIDE-WORKSPACE-RECOVERY.md`.
The parent retires worktrees through Builder from outside the retiring
workstream. Preserve unexplained instruction drift before sync.
Check Git status separately. Before handoff run
`python -B -m emule_workspace audit-artifacts`
from the selected Builder. Before and after changing registered placement
run `python -B -m emule_workspace storage audit`.
Preserve and report unknown files, operator inputs and other agents' work.

Pull support repos into scope only when their current files or state are needed.
For Rust work, this normally means `repos\\emulebb-rust` plus
`repos\\emulebb-build-tests` for harness/live/profile work,
`repos\\emulebb-tooling` for product docs, or `repos\\emulebb-build` for
orchestration. Explicit `emulebb mfc` work uses
`workspaces\\workspace\\app\\emulebb-main` and only required support repos.

Environment variables are inherited operator state. Do not set or repair
`EMULEBB_WORKSPACE_ROOT`, `EMULEBB_WORKSPACE_OUTPUT_ROOT`, `CARGO_TARGET_DIR`, or
`X_LOCAL_IP` inline. If a selected operation requires a missing or invalid value,
stop and report the preflight failure.

For Rust live, soak, or profile work, read the routed harness/live annex and use
the persisted Python scripts in `repos\\emulebb-build-tests`. Do not recreate
launch or monitoring logic in PowerShell, inline Python, or ad-hoc shell code.
"""


def derive_workspace_root_from_build_repo() -> Path:
    """Returns EMULEBB_WORKSPACE_ROOT from the required repos/emulebb-build clone layout."""

    repo_root = build_repo_root().resolve()
    if repo_root.name != "emulebb-build" or repo_root.parent.name != "repos":
        raise RuntimeError(
            "emulebb-build must be cloned as <EMULEBB_WORKSPACE_ROOT>\\repos\\emulebb-build "
            f"for materialization. Current path: {repo_root}"
        )
    return repo_root.parent.parent.resolve()


def resolve_setup_workspace_root(workspace_root: str | None) -> Path:
    """Resolves setup commands to an explicit or layout-derived workspace root."""

    if workspace_root:
        root = Path(workspace_root).expanduser().resolve()
        _assert_build_repo_matches_root(root)
        return root
    return derive_workspace_root_from_build_repo()


def _assert_build_repo_matches_root(root: Path) -> None:
    repo_root = build_repo_root().resolve()
    expected = (root / "repos" / "emulebb-build").resolve()
    if repo_root != expected:
        raise RuntimeError(
            "emulebb-build must be the clone at <EMULEBB_WORKSPACE_ROOT>\\repos\\emulebb-build. "
            f"Expected {expected}, current package is {repo_root}."
        )


def materialize_workspace(
    *,
    workspace_root: str | None = None,
    workspace_name: str | None = None,
    artifacts_seed_root: str | None = None,
    profiles: tuple[str, ...] = (),
) -> None:
    """Materializes a new workspace around the required repos/emulebb-build clone."""

    root = resolve_setup_workspace_root(workspace_root)
    topology = canonical_topology(profiles=profiles)
    resolved_workspace_name = workspace_name or topology.default_workspace_name
    with _setup_guard(root, resolved_workspace_name, "materialize"):
        assert_materialize_bootstrap_root(root)
        _sync_workspace_unlocked(root=root, topology=topology, workspace_name=resolved_workspace_name,
                                 artifacts_seed_root=artifacts_seed_root, include_worktrees=True,
                                 persist_environment=True)
        legacy_status_path = root / "workspaces" / resolved_workspace_name / "state" / "EMULE-STATUS.md"
        legacy_status_path.unlink(missing_ok=True)
        log_line(root, resolved_workspace_name, "Materialize complete.")


def sync_workspace(
    *,
    workspace_root: str | None = None,
    workspace_name: str | None = None,
    artifacts_seed_root: str | None = None,
    include_worktrees: bool = True,
    persist_environment: bool = False,
    profiles: tuple[str, ...] = (),
    optional_only: bool = False,
) -> None:
    """Synchronizes setup-owned workspace state."""

    root = resolve_setup_workspace_root(workspace_root)
    resolved_workspace_name = workspace_name or canonical_topology().default_workspace_name
    with _setup_guard(root, resolved_workspace_name, "sync"):
        if optional_only:
            if artifacts_seed_root or persist_environment:
                raise ValueError("Optional-only sync cannot overlay artifacts or persist environment")
            _sync_optional_only(root, resolved_workspace_name, profiles)
        else:
            topology = _sync_topology(root, resolved_workspace_name, profiles)
            _sync_workspace_unlocked(root=root, topology=topology, workspace_name=resolved_workspace_name,
                                     artifacts_seed_root=artifacts_seed_root, include_worktrees=include_worktrees,
                                     persist_environment=persist_environment)


def _sync_topology(root: Path, workspace_name: str, profiles: tuple[str, ...]) -> WorkspaceTopology:
    """Retain the source profile on ordinary sync unless the caller changes it."""
    manifest_path = root / "workspaces" / workspace_name / WORKSPACE_MANIFEST_NAME
    source_profiles = {RUST_ONLY_PROFILE, MFC_HARNESS_PROFILE}
    if manifest_path.is_file() and not source_profiles.intersection(profiles):
        contract = WorkspaceManifestContract.model_validate(load_json(manifest_path))
        profiles = (*profiles, *(name for name in contract.workspace.profiles if name in source_profiles))
    return canonical_topology(profiles=profiles)


@contextmanager
def _setup_guard(root: Path, workspace_name: str, command: str):
    """Hold the heavy owner before the shared lifecycle/Git administration guard."""
    from .workstreams import workspace_lifecycle_guard, _safe_path

    inherited_root, output = resolve_required_workspace_roots()
    if inherited_root.resolve() != root.resolve():
        raise RuntimeError("Setup root must match inherited EMULEBB_WORKSPACE_ROOT")
    layout = replace(build_ci_layout(output_root=output), emule_workspace_root=root,
                     workspace_name=workspace_name)
    options = WorkspaceOptions(workspace_root=root, output_root=output, workspace_name=workspace_name)
    lock = WorkspaceLock(layout, command, options)
    if not lock.acquire():
        raise RuntimeError(f"Workspace busy: {lock.active_owner_text()}")
    try:
        topology = canonical_topology(profiles=OPTIONAL_WORKSPACE_PROFILES)
        anchors = []
        for repo in topology.all_repos():
            path = _safe_path(root, root / repo.relative_path.replace("\\", "/"))
            if (path / ".git").exists():
                anchors.append(path)
        with workspace_lifecycle_guard(root, output, anchors):
            yield
    finally:
        lock.release()


def _sync_workspace_unlocked(*, root: Path, topology: WorkspaceTopology, workspace_name: str,
                             artifacts_seed_root: str | None, include_worktrees: bool,
                             persist_environment: bool) -> None:
    """Apply full setup while the common setup/lifecycle guards are held."""
    resolved_workspace_name = workspace_name
    ensure_required_tools()
    ensure_root_layout(root, topology, resolved_workspace_name)
    for repo in topology.all_repos():
        repo_path = ensure_repo_clone(root, repo)
        log_line(root, resolved_workspace_name, f"Repo ready: {repo.name} [{repo_path}]")
    overlay_seed_artifacts(root, topology, artifacts_seed_root, resolved_workspace_name)
    write_workspace_props(root)
    write_workspace_manifest(root, topology, resolved_workspace_name)
    write_repo_role_manifest(root, topology, resolved_workspace_name)
    if include_worktrees and topology.includes_mfc:
        ensure_app_worktrees(root, topology)
        remove_legacy_app_dependency_links(root, topology)
    write_compare_launchers(root, topology, resolved_workspace_name)
    install_workspace_hooks(root, topology)
    if persist_environment:
        set_workspace_root_environment(root)
    log_line(root, resolved_workspace_name, "Sync complete.")


def _sync_optional_only(root: Path, workspace_name: str, profiles: tuple[str, ...]) -> None:
    """Admit explicit optional repositories without synchronizing core inputs."""
    from .workstreams import OPTIONAL_REPOSITORY_FIELDS, _git, _safe_path

    if not profiles or set(profiles).difference(OPTIONAL_WORKSPACE_PROFILES):
        raise ValueError("Optional-only sync requires an explicit optional profile")
    inherited_root, output = resolve_required_workspace_roots()
    if inherited_root.resolve() != root.resolve() or output.resolve().is_relative_to(root.resolve()):
        raise RuntimeError("Optional setup requires the inherited workspace and external OUTPUT")
    # WHY: this bounded setup path must not reuse the legacy source-root log.
    # Validate the OUTPUT destination before cloning, configuring or admitting.
    log_path = _safe_path(output, output / "logs/setup" / workspace_name / SETUP_LOG_FILE_NAME)
    manifest_path = _safe_path(root, root / "workspaces" / workspace_name / WORKSPACE_MANIFEST_NAME)
    payload = load_json(manifest_path)
    contract = WorkspaceManifestContract.model_validate(payload)
    if (manifest_path.parent / contract.emule_workspace_root.replace("\\", "/")).resolve() != root:
        raise RuntimeError("Existing workspace manifest belongs to another root")
    topology = canonical_topology(profiles=(*contract.workspace.profiles, *profiles))
    selected = [repo for repo in topology.repos if repo.name in OPTIONAL_REPOSITORY_FIELDS]
    role_path = _safe_path(root, manifest_path.parent / REPO_ROLE_MANIFEST_NAME)
    generated_roles = build_repo_role_manifest(topology, workspace_name)
    roles = load_json(role_path) if role_path.exists() else generated_roles
    if (not isinstance(roles.get("workspace"), dict) or not isinstance(roles.get("repos"), list)
            or any(not isinstance(repo, dict) for repo in roles["repos"])):
        raise RuntimeError("Existing repository role manifest is invalid")
    roles["workspace"]["profiles"] = list(topology.profiles)
    roles["repos"] = [repo for repo in roles["repos"] if repo.get("name") not in OPTIONAL_REPOSITORY_FIELDS]
    roles["repos"].extend(repo for repo in generated_roles["repos"] if repo["name"] in OPTIONAL_REPOSITORY_FIELDS)
    for repo in selected:
        path = _safe_path(root, root / repo.relative_path.replace("\\", "/"))
        if path.exists():
            if (Path(_git(path, "rev-parse", "--show-toplevel")).resolve() != path
                    or _git(path, "remote", "get-url", "origin") != repo.url
                    or _git(path, "branch", "--show-current") != repo.branch
                    or _git(path, "status", "--porcelain")):
                raise RuntimeError(f"Optional canonical repository has unexpected identity or local changes: {repo.name}")
    for repo in selected:
        ensure_repo_clone(root, repo)
    install_workspace_hooks(root, topology, only_repos=frozenset(repo.name for repo in selected))
    # Admission is last: interrupted clone/hook setup cannot make an unchecked
    # optional repository available to workstream creation.
    payload["workspace"]["profiles"] = list(topology.profiles)
    payload["workspace"]["optional_repos"] = build_workspace_manifest(topology, workspace_name)["workspace"]["optional_repos"]
    # Preserve unrelated role metadata, and publish admission atomically last.
    for target, value in ((role_path, roles), (manifest_path, payload)):
        temporary = _safe_path(root, target.with_name(f".{target.name}-{uuid4().hex}.tmp"))
        try:
            with temporary.open("x", encoding="utf-8", newline="\n") as stream:
                json.dump(value, stream, indent=2, ensure_ascii=False)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write("Optional repository sync complete; core sources unchanged.\n")


def assert_materialize_bootstrap_root(root: Path) -> None:
    """Allows an empty root or one containing only the required build clone."""

    if not root.exists():
        return
    build_repo = build_repo_root().resolve()
    repos_root = build_repo.parent
    unexpected: list[Path] = []
    for path in root.iterdir():
        if path.resolve() == repos_root:
            continue
        unexpected.append(path)
        if len(unexpected) >= 5:
            break
    if not unexpected and repos_root.exists():
        for path in repos_root.iterdir():
            if path.resolve() == build_repo:
                continue
            unexpected.append(path)
            if len(unexpected) >= 5:
                break
    if unexpected:
        details = "\n".join(str(path) for path in unexpected)
        raise RuntimeError(
            f"Materialize expects an empty workspace root containing only repos\\emulebb-build. "
            f"Refusing populated root '{root}'. Use sync for an existing workspace.\n{details}"
        )


def assert_clean_repo(repo_path: Path, repo_name: str, root: Path) -> None:
    """Fails before managed sync would overwrite local repository work."""

    status_output = _capture_git(["git", "-C", repo_path, "status", "--short"], label=f"status {repo_name}", cwd=root)
    if status_output.strip():
        raise RuntimeError(
            f"Managed repository '{repo_name}' has local changes and cannot be fast-forwarded safely: {repo_path}"
        )


def branch_ref_exists(repo_path: Path, ref: str, root: Path, repo_name: str) -> bool:
    """Returns whether a Git ref exists in a managed repository."""

    result = _run_git(
        ["git", "-C", repo_path, "show-ref", "--verify", "--quiet", ref],
        label=f"check {repo_name} ref {ref}",
        cwd=root,
        allow_failure=True,
    )
    return result.returncode == 0


def print_repo_provenance(root: Path, repo_path: Path, repo_name: str) -> None:
    """Prints the checked-out commit for CI materialization logs."""

    head = _capture_git(["git", "-C", repo_path, "rev-parse", "HEAD"], label=f"provenance {repo_name}", cwd=root)
    branch = _capture_git(
        ["git", "-C", repo_path, "branch", "--show-current"],
        label=f"provenance branch {repo_name}",
        cwd=root,
    )
    print(f"Managed repository '{repo_name}' at {head.strip()} ({branch.strip() or 'detached'}).")


def ensure_managed_repo_branch(root: Path, repo_path: Path, repo: ManagedRepo) -> None:
    """Checks out and fast-forwards a non-app managed repository branch."""

    local_ref = f"refs/heads/{repo.branch}"
    remote_ref = f"refs/remotes/origin/{repo.branch}"
    local_exists = branch_ref_exists(repo_path, local_ref, root, repo.name)
    remote_exists = branch_ref_exists(repo_path, remote_ref, root, repo.name)
    if not local_exists and not remote_exists and repo.branch_optional:
        print(f"WARNING: Optional branch '{repo.branch}' is unavailable for '{repo.name}'; leaving checkout unchanged.")
        return
    if not local_exists and not remote_exists:
        raise RuntimeError(f"Managed repository '{repo.name}' is missing required branch '{repo.branch}'.")
    assert_clean_repo(repo_path, repo.name, root)
    _run_git(["git", "-C", repo_path, "checkout", repo.branch], label=f"checkout {repo.name}", cwd=root)
    if remote_exists:
        _run_git(
            ["git", "-C", repo_path, "merge", "--ff-only", remote_ref],
            label=f"fast-forward {repo.name}",
            cwd=root,
        )


def ensure_managed_repo_tag(root: Path, repo_path: Path, repo: ManagedRepo) -> None:
    """Checks out one immutable tag and verifies its exact commit provenance."""

    tag_ref = f"refs/tags/{repo.branch}"
    if not branch_ref_exists(repo_path, tag_ref, root, repo.name):
        raise RuntimeError(f"Managed repository '{repo.name}' is missing required tag '{repo.branch}'.")
    assert_clean_repo(repo_path, repo.name, root)
    _run_git(
        ["git", "-C", repo_path, "checkout", "--detach", tag_ref],
        label=f"checkout {repo.name} tag {repo.branch}",
        cwd=root,
    )
    revision = _capture_git(
        ["git", "-C", repo_path, "rev-parse", "HEAD"],
        label=f"verify {repo.name} tag revision",
        cwd=root,
    ).strip()
    if revision.casefold() != str(repo.expected_revision).casefold():
        raise RuntimeError(
            f"Managed repository '{repo.name}' tag '{repo.branch}' resolved to {revision}, "
            f"expected {repo.expected_revision}."
        )


def ensure_managed_repo_checkout(root: Path, repo_path: Path, repo: ManagedRepo) -> None:
    """Converges one managed repository to its configured branch or immutable tag."""

    if repo.checkout_mode == "tag":
        ensure_managed_repo_tag(root, repo_path, repo)
        return
    ensure_managed_repo_branch(root, repo_path, repo)


def ensure_required_tools() -> None:
    """Checks command-line tools required by materialization."""

    for name in ("git",):
        if find_tool((f"{name}.exe", name)) is None:
            raise RuntimeError(f"Required tool '{name}' is not available on PATH.")


def ensure_root_layout(root: Path, topology: WorkspaceTopology, workspace_name: str) -> None:
    """Creates setup-owned root directories and root AGENTS.md."""

    root.mkdir(parents=True, exist_ok=True)
    for relative_path in topology.root_directories:
        (root / relative_path.replace("\\", "/")).mkdir(parents=True, exist_ok=True)
    (root / "AGENTS.md").write_text(ROOT_AGENTS_CONTENT, encoding="ascii", newline="\n")
    workspace_root = root / "workspaces" / workspace_name
    workspace_root.mkdir(parents=True, exist_ok=True)
    if topology.includes_mfc:
        (workspace_root / "app").mkdir(exist_ok=True)


def ensure_repo_clone(root: Path, repo: ManagedRepo) -> Path:
    """Clones or fast-forwards one managed repository."""

    repo_path = (root / repo.relative_path.replace("\\", "/")).resolve()
    repo_path.parent.mkdir(parents=True, exist_ok=True)
    if not repo_path.exists():
        clone_args = ["git", "clone"]
        if repo.has_submodules:
            clone_args.append("--recurse-submodules")
        if not repo.branch_optional:
            clone_args.extend(["--branch", repo.branch])
        clone_args.extend([repo.url, str(repo_path)])
        _run_git(clone_args, label=f"clone {repo.name}", cwd=root)
        ensure_repo_additional_remotes(repo_path, repo)
        if not isinstance(repo, AppRepo) and repo.checkout_mode == "tag":
            ensure_managed_repo_tag(root, repo_path, repo)
        print_repo_provenance(root, repo_path, repo.name)
        return repo_path

    if repo.name in {"amule", "ed2k-server"}:
        # WHY: older workspaces may still track a fork. Refuse to fetch or merge it.
        origin = _capture_git(["git", "-C", repo_path, "remote", "get-url", "origin"],
                              label=f"verify {repo.name} origin", cwd=root).strip()
        if origin != repo.url:
            raise RuntimeError(f"Configure {repo.name} origin as {repo.url} before synchronization.")
    fetch_args = ["git", "-C", repo_path, "fetch", "origin", "--prune"]
    if repo.checkout_mode == "tag":
        fetch_args.append("--tags")
    _run_git(fetch_args, label=f"fetch {repo.name}", cwd=root)
    ensure_repo_additional_remotes(repo_path, repo)
    if not isinstance(repo, AppRepo):
        ensure_managed_repo_checkout(root, repo_path, repo)
        print_repo_provenance(root, repo_path, repo.name)
    if repo.has_submodules:
        _run_git(
            ["git", "-C", repo_path, "submodule", "update", "--init", "--recursive"],
            label=f"submodules {repo.name}",
            cwd=root,
        )
    return repo_path


def ensure_repo_additional_remotes(repo_path: Path, repo: ManagedRepo) -> None:
    """Adds or updates configured secondary remotes."""

    existing = _capture_git(["git", "-C", repo_path, "remote"], label=f"list remotes {repo.name}", cwd=repo_path)
    existing_names = {line.strip() for line in existing.splitlines() if line.strip()}
    for remote in repo.additional_remotes:
        if remote.name in existing_names:
            _run_git(
                ["git", "-C", repo_path, "remote", "set-url", remote.name, remote.url],
                label=f"set remote {repo.name}/{remote.name}",
                cwd=repo_path,
            )
        else:
            _run_git(
                ["git", "-C", repo_path, "remote", "add", remote.name, remote.url],
                label=f"add remote {repo.name}/{remote.name}",
                cwd=repo_path,
            )


def ensure_app_worktrees(root: Path, topology: WorkspaceTopology) -> None:
    """Ensures all active app worktrees exist and match their managed branches."""

    repo_path = (root / topology.app_repo.relative_path).resolve()
    _run_git(["git", "-C", repo_path, "fetch", "origin", "--prune"], label="fetch app repo", cwd=root)
    for worktree in topology.app_repo.worktrees:
        if not worktree.active:
            continue
        branch_exists = _run_git(
            ["git", "-C", repo_path, "show-ref", "--verify", "--quiet", f"refs/heads/{worktree.branch}"],
            label=f"check app branch {worktree.branch}",
            cwd=root,
            allow_failure=True,
        )
        if branch_exists.returncode != 0:
            _run_git(
                [
                    "git",
                    "-C",
                    repo_path,
                    "fetch",
                    "origin",
                    f"refs/heads/{worktree.branch}:refs/remotes/origin/{worktree.branch}",
                ],
                label=f"fetch app branch {worktree.branch}",
                cwd=root,
            )
            _run_git(
                ["git", "-C", repo_path, "branch", "--track", worktree.branch, f"origin/{worktree.branch}"],
                label=f"track app branch {worktree.branch}",
                cwd=root,
            )
    current_branch = _capture_git(
        ["git", "-C", repo_path, "branch", "--show-current"],
        label="current app anchor branch",
        cwd=root,
    ).strip()
    if current_branch == topology.app_repo.branch:
        _run_git(
            ["git", "-C", repo_path, "checkout", "--detach", f"refs/remotes/origin/{topology.app_repo.branch}"],
            label="detach app anchor",
            cwd=root,
        )
    for worktree in topology.app_repo.worktrees:
        if worktree.active:
            ensure_app_worktree(root, repo_path, worktree.relative_path, worktree.branch)


def ensure_app_worktree(root: Path, repo_path: Path, relative_path: str, branch: str) -> None:
    """Ensures one managed app worktree exists and can fast-forward when clean."""

    target_path = (root / relative_path).resolve()
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if not target_path.exists():
        _run_git(
            ["git", "-C", repo_path, "worktree", "add", str(target_path), branch],
            label=f"add app worktree {branch}",
            cwd=root,
        )
        return
    _run_git(["git", "-C", target_path, "fetch", "origin", "--prune"], label=f"fetch worktree {branch}", cwd=root)
    _run_git(["git", "-C", target_path, "checkout", branch], label=f"checkout worktree {branch}", cwd=root)
    status = _capture_git(["git", "-C", target_path, "status", "--short"], label=f"status worktree {branch}", cwd=root)
    if status.strip():
        print(f"WARNING: Worktree '{target_path}' is dirty; skipping fast-forward for managed branch '{branch}'.")
        return
    remote_ref = f"refs/remotes/origin/{branch}"
    remote_exists = _run_git(
        ["git", "-C", target_path, "show-ref", "--verify", "--quiet", remote_ref],
        label=f"check remote {branch}",
        cwd=root,
        allow_failure=True,
    )
    if remote_exists.returncode == 0:
        _run_git(["git", "-C", target_path, "merge", "--ff-only", remote_ref], label=f"fast-forward {branch}", cwd=root)


def remove_legacy_app_dependency_links(root: Path, topology: WorkspaceTopology) -> None:
    """Removes old dependency reparse links from managed app worktrees."""

    for worktree in topology.app_repo.worktrees:
        if not worktree.active:
            continue
        worktree_root = root / worktree.relative_path
        for name in ("cryptopp", "id3lib", "mbedtls", "miniupnpc", "ResizableLib", "zlib"):
            candidate = worktree_root / name
            if candidate.exists() and is_reparse_link(candidate):
                if candidate.is_dir():
                    candidate.rmdir()
                else:
                    candidate.unlink()


def overlay_seed_artifacts(root: Path, topology: WorkspaceTopology, seed_root: str | None, workspace_name: str) -> None:
    """Stage optional third-party inputs separately from the dependency clones."""
    from .release_support import _safe_path

    if not seed_root:
        return
    resolved_seed_root = Path(seed_root).expanduser().resolve()
    if not resolved_seed_root.is_dir():
        raise RuntimeError(f"Artifacts seed root '{resolved_seed_root}' does not exist.")
    staging = _setup_output(root, "artifacts/materialize", workspace_name)
    # Old overlay receipts describe files in source checkouts. Never replay
    # that ownership against the external staging area.
    overlay_state_path = _safe_path(staging, staging / "staged-seeds.json")
    previous = load_seed_overlay_state(overlay_state_path)
    current = {name: list(files) for name, files in previous.items()}
    for repo in topology.third_party_repos:
        source = _safe_path(resolved_seed_root, resolved_seed_root / repo.name)
        if not source.is_dir():
            continue
        destination = _safe_path(staging, staging / "seeds" / repo.name)
        if destination.is_relative_to(source) or source.is_relative_to(destination):
            raise ValueError("Artifact seed input and staging directories overlap")
        copied = overlay_seed_directory(source, destination, previous.get(repo.name, ()))
        current[repo.name] = sorted(copied)
    write_seed_overlay_state(overlay_state_path, current)


def load_seed_overlay_state(path: Path) -> dict[str, tuple[str, ...]]:
    """Loads the previous artifact-seed overlay file list."""

    if not path.is_file():
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise RuntimeError(f"Artifact seed overlay state is not an object: {path}")
    result: dict[str, tuple[str, ...]] = {}
    for key, value in payload.items():
        if isinstance(key, str) and isinstance(value, list) and all(isinstance(item, str) for item in value):
            result[key] = tuple(value)
    return result


def write_seed_overlay_state(path: Path, payload: dict[str, list[str]]) -> None:
    """Writes tracked artifact-seed overlay state outside dependency repos."""

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def overlay_seed_directory(source: Path, destination: Path, previous_files: tuple[str, ...]) -> tuple[str, ...]:
    """Copies one seed directory and removes files from the previous seed overlay."""
    from .release_support import _safe_path

    destination.mkdir(parents=True, exist_ok=True)
    current_files = tuple(sorted(path.relative_to(source).as_posix() for path in source.rglob("*") if path.is_file()))
    current_set = set(current_files)
    copies = []
    for relative_file in current_files:
        original = _safe_path(source, source / relative_file)
        target = _safe_path(destination, destination / relative_file)
        if target.exists() and (relative_file not in previous_files or not target.is_file() or target.stat().st_nlink > 1):
            raise RuntimeError(f"Refusing to overwrite an unowned seed file: {target}")
        copies.append((original, target))
    for relative_file in previous_files:
        if relative_file in current_set:
            continue
        stale_path = _safe_path(destination, destination / relative_file)
        if stale_path.is_file():
            stale_path.unlink()
            prune_empty_seed_dirs(stale_path.parent, destination)
    for original, target in copies:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(original, target)
    return current_files


def prune_empty_seed_dirs(path: Path, stop: Path) -> None:
    """Removes empty directories left by stale seed files."""

    resolved_stop = stop.resolve()
    current = path.resolve()
    while current != resolved_stop and resolved_stop in current.parents:
        try:
            current.rmdir()
        except OSError:
            return
        current = current.parent


def is_reparse_link(path: Path) -> bool:
    """Returns true for symlinks and Windows junction-style reparse points."""

    if path.is_symlink():
        return True
    if sys.platform != "win32":
        return False
    try:
        attributes = path.lstat().st_file_attributes
    except OSError:
        return False
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def write_workspace_props(root: Path) -> None:
    """Writes the generated MSBuild workspace props file."""

    content = """<?xml version="1.0" encoding="utf-8"?>
<Project ToolsVersion="Current" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup>
    <WorkspaceRoot>$([MSBuild]::EnsureTrailingSlash('$(WorkspaceRoot)'))</WorkspaceRoot>
    <ReposRoot>$(WorkspaceRoot)repos\\</ReposRoot>
    <ThirdPartyRoot>$(ReposRoot)third_party\\</ThirdPartyRoot>
    <NlohmannJsonRoot>$(ThirdPartyRoot)emulebb-nlohmann-json\\single_include\\</NlohmannJsonRoot>
  </PropertyGroup>
  <ItemDefinitionGroup>
    <ClCompile>
      <AdditionalIncludeDirectories>$(NlohmannJsonRoot);$(ThirdPartyRoot)emulebb-cryptopp;$(ThirdPartyRoot)emulebb-resizablelib;$(ThirdPartyRoot)emulebb-zlib;$(ThirdPartyRoot)emulebb-miniupnp;%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories>
    </ClCompile>
  </ItemDefinitionGroup>
</Project>
"""
    (root / WORKSPACE_PROPS_FILE_NAME).write_text(content, encoding="utf-8", newline="\n")


def write_workspace_manifest(root: Path, topology: WorkspaceTopology, workspace_name: str) -> None:
    """Writes the generated JSON workspace manifest."""

    path = root / "workspaces" / workspace_name / WORKSPACE_MANIFEST_NAME
    write_json(path, build_workspace_manifest(topology, workspace_name))


def write_repo_role_manifest(root: Path, topology: WorkspaceTopology, workspace_name: str) -> None:
    """Writes the generated repository role manifest."""

    path = root / "workspaces" / workspace_name / REPO_ROLE_MANIFEST_NAME
    write_json(path, build_repo_role_manifest(topology, workspace_name))


def _setup_output(root: Path, category: str, workspace_name: str) -> Path:
    """Keep setup products outside sources, including when rerunning full sync."""
    from .release_support import _safe_path

    inherited, output = resolve_required_workspace_roots()
    if inherited != root or output.is_relative_to(root):
        raise RuntimeError("Setup requires the inherited workspace and external output")
    if not workspace_name or Path(workspace_name).name != workspace_name or workspace_name == "..":
        raise ValueError("Expected one workspace directory name")
    return _safe_path(output, output / category / workspace_name)


def write_compare_launchers(root: Path, topology: WorkspaceTopology, workspace_name: str) -> None:
    """Writes simple compare launchers that route back through the Python CLI."""

    from .setup_commands import compare_presets

    from .release_support import _safe_path

    compare_root = _setup_output(root, "tools/compare", workspace_name)
    compare_root.mkdir(parents=True, exist_ok=True)
    presets = compare_presets(root, topology)
    expected_launchers = {
        compare_root / "open-compare-menu.cmd",
        *(compare_root / f"{preset.key}.cmd" for preset in presets),
    }
    for launcher in compare_root.rglob("*.cmd"):
        if launcher not in expected_launchers:
            _safe_path(compare_root, launcher).unlink()
    for directory in sorted(
        (path for path in compare_root.rglob("*") if path.is_dir()),
        key=lambda path: len(path.parts),
        reverse=True,
    ):
        try:
            _safe_path(compare_root, directory).rmdir()
        except OSError:
            pass
    command = 'python -B -m emule_workspace compare'
    prefix = 'cd /d "%EMULEBB_WORKSPACE_ROOT%\\repos\\emulebb-build" || exit /b 1\n'
    _write_cmd(_safe_path(compare_root, compare_root / "open-compare-menu.cmd"), prefix + command + "\n")
    for preset in presets:
        _write_cmd(
            _safe_path(compare_root, compare_root / f"{preset.key}.cmd"),
            prefix + f'{command} "{preset.key}"\n',
        )


def install_workspace_hooks(root: Path, topology: WorkspaceTopology, *, only_repos: frozenset[str] | None = None) -> None:
    """Configures workspace repos and worktrees to use the shared hook path."""

    hooks_path = root / "repos" / "emulebb-tooling" / "hooks"
    for hook in ("pre-commit", "pre-push"):
        if not (hooks_path / hook).is_file():
            raise RuntimeError(f"Shared hook is missing: {hooks_path / hook}")
    targets = [root / repo.relative_path.replace("\\", "/") for repo in topology.repos
               if repo.name in SHARED_HOOK_REPO_NAMES and (only_repos is None or repo.name in only_repos)]
    if only_repos is None:
        targets.extend(root / worktree.relative_path.replace("\\", "/") for worktree in topology.app_repo.worktrees if worktree.active)
    for target in targets:
        if not target.is_dir():
            raise RuntimeError(f"Missing hook install target: {target}")
        configured = _run_git(
            ["git", "-C", target, "config", "--local", "--get", "core.hooksPath"],
            label=f"read hooks path {target}",
            cwd=root,
            allow_failure=True,
        )
        current = _capture_git(
            ["git", "-C", target, "config", "--local", "--get", "core.hooksPath"],
            label=f"hooks path {target}",
            cwd=root,
        ).strip() if configured.returncode == 0 else ""
        if current:
            current_path = (target / current).resolve() if not Path(current).is_absolute() else Path(current).resolve()
            if current_path != hooks_path.resolve():
                default_hooks = Path(_capture_git(
                    ["git", "-C", target, "rev-parse", "--path-format=absolute", "--git-path", "hooks"],
                    label=f"default hooks path {target}", cwd=root,
                ).strip()).resolve()
                if current_path != default_hooks or any(
                    path.is_file() and not path.name.endswith(".sample") for path in current_path.iterdir()
                ):
                    raise RuntimeError(f"Refusing to replace unmanaged core.hooksPath for '{target}'.")
        _run_git(["git", "-C", target, "config", "--local", "core.hooksPath", str(hooks_path)], label=f"install hooks {target}", cwd=root)
        _run_git(["git", "-C", target, "config", "--local", "core.autocrlf", "false"], label=f"configure autocrlf {target}", cwd=root)


def set_workspace_root_environment(root: Path) -> None:
    """Sets EMULEBB_WORKSPACE_ROOT for this process and the Windows user environment."""

    resolved = str(root.resolve())
    os.environ["EMULEBB_WORKSPACE_ROOT"] = resolved
    if sys.platform == "win32":
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "EMULEBB_WORKSPACE_ROOT", 0, winreg.REG_EXPAND_SZ, resolved)
    print(f"EMULEBB_WORKSPACE_ROOT={resolved}")
    print("Restart existing shells to pick up the persisted user environment value.")


def log_line(root: Path, workspace_name: str, message: str) -> None:
    """Append full setup logs beside the optional setup log."""
    from .release_support import _safe_path

    folder = _setup_output(root, "logs/setup", workspace_name)
    folder.mkdir(parents=True, exist_ok=True)
    log_path = _safe_path(folder, folder / SETUP_LOG_FILE_NAME)
    with log_path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(message + "\n")


def _write_cmd(path: Path, command: str) -> None:
    path.write_text("@ECHO OFF\n" + command.replace("\r\n", "\n"), encoding="ascii", newline="\n")
