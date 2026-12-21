"""Read-only preflight for a selected workstream and an overnight validation plan."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess

from .git_environment import git_environment
from .layout import load_layout
from .local_checks import git
from .locks import WorkspaceLock
from .network_context import LAN_IP_ENV, X_LOCAL_IP_ENV, query_ipv4_candidates, validate_lan_ip
from .rust_runtime_stage import inspect_stage
from .toolchain import rust_validation_tools
from .workstreams import CORE_REPOSITORY_FIELDS, apply_workstream_layout, resolve_workstream


_NATIVE_MATRIX = ("test", "live-e2e", "--suite", "multi-client-p2p-matrix", "--test-network", "lan")
_NATIVE_BROWSE = ("test", "rust-native-peer-browse")
_MATRIX_TASKS = {"native-lan", "native-sx2"}
RESOURCE_TASKS = {
    f"resource-{tier}-{policy}": (library_files, policy, tier == "larger")
    for tier, library_files, policies in (
        ("512m", "50000", ("fixed", "adaptive")),
        ("1g", "100000", ("fixed", "adaptive")),
        ("larger", "100000", ("fixed", "scaled-bytes", "candidate-eight", "adaptive")),
    )
    for policy in policies
}
TASKS = {
    "stage-regular": (("build", "clients", "--client", "emulebb-rust"), None),
    "stage-diagnostics": (("build", "clients", "--client", "emulebb-rust", "--diagnostics"), None),
    "stage-amule": (("build", "clients", "--client", "amule"), None),
    "stage-ed2k-server": (("build", "ed2k-server"), None),
    "rest-openapi": (("test", "rust-rest-openapi"), "regular"),
    "native-lan": (_NATIVE_MATRIX, "diagnostics"),
    "native-sx2": ((*_NATIVE_MATRIX, "--multi-client-native-sx2", "both"), "diagnostics"),
    "native-browse": (_NATIVE_BROWSE, "diagnostics"),
    "native-browse-automatic": ((*_NATIVE_BROWSE, "--automatic"), "diagnostics"),
    "native-browse-disconnected": ((*_NATIVE_BROWSE, "--disconnected"), "diagnostics"),
    **{name: (("test", "rust-library-container", "--library-files", files, "--persistence-policy", policy,
               *(("--larger-host",) if larger else ())), None)
       for name, (files, policy, larger) in RESOURCE_TASKS.items()},
}


def parse_queue(values: tuple[str, ...]) -> list[tuple[str, int]]:
    """Parse ordered supported tasks and their operator-supplied minute estimates."""
    tasks: list[tuple[str, int]] = []
    for value in values:
        name, separator, estimate = value.partition("=")
        if not separator or name not in TASKS or not re.fullmatch(r"[1-9][0-9]{0,2}", estimate):
            raise ValueError(f"Expected TASK=MINUTES, with a task from {', '.join(TASKS)}")
        tasks.append((name, int(estimate)))
    return tasks


def _lock_status(layout, options) -> dict:
    lock = WorkspaceLock(layout, "workstream readiness", options)
    if not lock.metadata_path.exists():
        return {"state": "no-owner-record"}
    try:
        stale = lock._metadata_is_stale()
    except (OSError, ValueError, TypeError, AttributeError) as error:
        return {"state": "unreadable-owner-record", "error": str(error)}
    if stale:
        return {"state": "stale-owner-record"}
    return {"state": "owner-observed", "owner": lock.active_owner_text()}


def _lan_problem(*, require_x_local_ip: bool = False) -> str | None:
    value = os.environ.get(X_LOCAL_IP_ENV, "").strip()
    if not require_x_local_ip:
        value = os.environ.get(LAN_IP_ENV, "").strip() or value
    if not value:
        if require_x_local_ip:
            return f"Native peer browse requires inherited {X_LOCAL_IP_ENV}."
        return f"An explicit LAN input is required: {LAN_IP_ENV} or {X_LOCAL_IP_ENV}."
    try:
        validate_lan_ip(value)
    except (ValueError, RuntimeError):
        return "The inherited LAN input must be a valid private non-loopback IPv4 address."
    if os.name == "nt":
        try:
            candidates = query_ipv4_candidates()
        except (OSError, ValueError, RuntimeError):
            return "Could not verify the inherited LAN address on Windows."
        # Windows PowerShell encodes the Preferred IPv4 CIM enum as the integer 4.
        if not any(candidate["ip_address"] == value and candidate["address_state"].casefold() in {"preferred", "4"}
                   for candidate in candidates):
            return "The inherited LAN address is absent from the preferred Windows interface addresses."
    return None


def _queue(tasks: list[tuple[str, int]], workstream: str, options, minutes: int,
           available: set[str], blockers: list[str], *, amule_problem: str | None = None,
           server: Path | None = None, archive: Path | None = None,
           server_problem: str | None = None, archive_problem: str | None = None,
           uses_managed_server_stage: bool = False, harness_registered: bool = True) -> list[dict]:
    """Preview dependencies and the time budget without invoking a campaign."""
    queue = []
    elapsed = 0
    staged_in_plan = set()
    lan_problem = _lan_problem() if any(task in _MATRIX_TASKS for task, _ in tasks) else None
    browse_lan_problem = (_lan_problem(require_x_local_ip=True)
                          if any(task.startswith("native-browse") for task, _ in tasks) else None)
    for task, estimate in tasks:
        command, required = TASKS[task]
        elapsed += estimate
        reasons = list(blockers)
        if task in _MATRIX_TASKS and lan_problem:
            reasons.append(lan_problem)
        if task.startswith("native-") and amule_problem:
            reasons.append("Wait for the earlier aMule staging task to pass."
                           if "amule" in staged_in_plan else amule_problem)
        if task.startswith("native-browse") and browse_lan_problem:
            reasons.append(browse_lan_problem)
        if task.startswith("native-"):
            if not harness_registered:
                reasons.append("Native tasks require Rust and Harness in the same registered workstream.")
            if server_problem:
                reasons.append("Wait for the earlier eD2K server staging task to pass."
                               if uses_managed_server_stage and "ed2k-server" in staged_in_plan else server_problem)
            if server is not None:
                command = (*command, "--ed2k-server-exe", str(server))
        if task in RESOURCE_TASKS:
            if archive_problem:
                reasons.append(archive_problem)
            if archive is not None:
                command = (*command, "--archive", str(archive))
        if task in {"stage-amule", "native-browse", "native-browse-automatic", "native-browse-disconnected"}:
            if os.name != "nt" or options.platform != "x64":
                reasons.append("This scenario requires native Windows x64.")
        if elapsed > minutes:
            reasons.append("Cumulative estimate exceeds the available time.")
        if required and required not in available:
            if required in staged_in_plan:
                reasons.append(f"Wait for the earlier {required} staging task to pass.")
            else:
                reasons.append(f"The {required} runtime needs to be staged first.")
        ready = not reasons
        build_options = () if task in RESOURCE_TASKS else ("--config", options.configuration, "--platform", options.platform)
        queue.append({"task": task, "estimatedMinutes": estimate, "cumulativeMinutes": elapsed, "ready": ready,
                      "blockers": reasons, "command": ["python", "-B", "-m", "emule_workspace", *command,
                                                       *build_options, "--workspace-name", options.workspace_name,
                                                       "--workstream", workstream]})
        if ready and task.startswith("stage-"):
            staged_in_plan.add(task.removeprefix("stage-"))
    return queue


def _amule_stage_problem(layout) -> str | None:
    from .build import staged_amule_root

    receipt = staged_amule_root(layout) / "bin/amule-build.json"
    try:
        staged = json.loads(receipt.read_text(encoding="utf-8"))
        upstream = git(layout.amule_repo_root, "rev-parse", "--verify", "refs/remotes/origin/HEAD^{commit}")
        if staged["revision"] == upstream:
            return None
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        pass
    return "Stage aMule for the locally recorded official upstream revision."


def _server_problem(layout, server: Path) -> str | None:
    from .build import verify_managed_ed2k_server

    output = layout.output_root.resolve()
    receipt = (server.parent.parent / "build-receipt.json").resolve()
    if not server.is_relative_to(output) or not receipt.is_relative_to(output):
        return "Select a staged managed ed2k-server under OUTPUT with a build receipt."
    repo = layout.ed2k_server_repo_root
    try:
        fork_revision = git(repo, "rev-parse", "--verify", "refs/remotes/origin/HEAD^{commit}")
        upstream_tip = git(repo, "rev-parse", "--verify", "refs/remotes/upstream/HEAD^{commit}")
        git(repo, "merge-base", "--is-ancestor", upstream_tip, fork_revision)
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return "The locally recorded eD2K fork and upstream revisions could not be verified."
    try:
        verify_managed_ed2k_server(server, fork_revision=fork_revision, upstream_tip=upstream_tip)
    except (OSError, RuntimeError, ValueError) as error:
        return str(error)
    return None


def _archive_problem(layout, archive: Path | None, *, dirty_sources: bool) -> str | None:
    if archive is None:
        return ("Supply --resource-archive with the current GNU amd64 persistence qualification archive "
                "from package-emulebb-rust-linux --libc gnu --architecture amd64 --persistence-qualification.")
    if (not archive.is_relative_to(layout.output_root.resolve()) or not archive.is_file()
            or not archive.with_name(archive.name + ".manifest.json").is_file()):
        return "Select a persistence qualification archive and its adjacent manifest under OUTPUT."
    if not dirty_sources:
        from .linux_containers import _library_inputs

        try:
            _library_inputs(layout, archive, persistence_qualification=True)
        except (OSError, RuntimeError, ValueError) as error:
            return str(error)
    return None


def readiness(layout, options, workstream_id: str, tasks: list[tuple[str, int]], minutes: int,
              *, server: Path | None = None, archive: Path | None = None) -> dict:
    """Describe local inputs and an opt-in queue without changing or executing them."""
    registration = resolve_workstream(layout.emule_workspace_root, layout.output_root, workstream_id=workstream_id)
    canonical = load_layout(layout.emule_workspace_root, options.workspace_name, output_root=layout.output_root)
    selected = apply_workstream_layout(canonical, registration)
    rust = selected.emulebb_rust_repo_root
    if "emulebb-rust" not in registration["repositories"] or rust is None:
        raise RuntimeError("Readiness requires a registered Rust worktree")
    sources = {}
    blockers = []
    for name, field in CORE_REPOSITORY_FIELDS.items():
        path = getattr(selected, field, None)
        if path is None or not path.is_dir():
            blockers.append(f"Missing selected repository: {name}.")
            continue
        dirty = bool(git(path, "status", "--porcelain"))
        sources[name] = {"path": str(path), "revision": git(path, "rev-parse", "HEAD"), "dirty": dirty,
                         "registered": name in registration["repositories"]}
        if dirty:
            blockers.append(f"Selected repository has uncommitted changes: {name}.")
    tools = rust_validation_tools(rust, selected.output_root, git_environment())
    # The Go/npm pins govern delivery checks. Do not claim that a runtime lane
    # requires either tool unless its own launch gate declares that dependency.
    from .build import RUST_CLIENT_TARGETS
    target = RUST_CLIENT_TARGETS["windows"][options.platform] if os.name == "nt" else None
    runtime = inspect_stage(selected, target=target)
    available = {name for name, item in runtime["files"].items() if item}
    amule_problem = _amule_stage_problem(selected) if any(task.startswith("native-") for task, _ in tasks) else None
    uses_managed_server_stage = False
    server_problem = None
    if any(task.startswith("native-") for task, _ in tasks):
        from .build import ED2K_SERVER_BINARY, staged_ed2k_server_root

        managed_stage = (staged_ed2k_server_root(selected) / ED2K_SERVER_BINARY).resolve()
        server = server.resolve() if server is not None else managed_stage
        uses_managed_server_stage = server == managed_stage
        server_problem = _server_problem(selected, server)
    archive = archive.resolve() if archive is not None else None
    archive_problem = (_archive_problem(selected, archive, dirty_sources=bool(blockers))
                       if any(task in RESOURCE_TASKS for task, _ in tasks) else None)
    lock = _lock_status(selected, options)
    if lock["state"] == "owner-observed":
        blockers.append("A workspace command owns the local validation lock.")
    elif lock["state"] == "unreadable-owner-record":
        blockers.append("The workspace lock owner could not be verified.")
    return {
        "workstream": workstream_id,
        "sources": sources,
        "runtime": {**runtime, "missingFlavors": sorted({"regular", "diagnostics"} - available)},
        "workspaceLock": lock,
        "availableMinutes": minutes,
        "blockers": blockers,
        "queue": _queue(tasks, workstream_id, options, minutes, available, blockers,
                        amule_problem=amule_problem, server=server, server_problem=server_problem,
                        archive=archive, archive_problem=archive_problem,
                        uses_managed_server_stage=uses_managed_server_stage,
                        harness_registered="emulebb-build-tests" in registration["repositories"]),
        "proofScope": "Local preview. The launch owners revalidate native clients, managed server and resource inputs.",
        "deliveryTools": {name: tool.report() for name, tool in tools.items()},
    }
