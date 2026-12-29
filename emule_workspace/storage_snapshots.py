"""Retire only completed, reproducible Linux runtime source clones. Keep their reports."""

from __future__ import annotations

from collections import defaultdict
import os
from pathlib import Path
import re
import time

from . import storage as s
from .workstreams import _git


AGE = 7 * 86400
FAMILIES = ("linux-source-snapshots", "linux-harness-snapshots")
KINDS = {"harness": "emulebb-build-tests", "rust": "emulebb-rust"}


def _directories(output, path):
    if not os.path.lexists(path):
        return
    for child in sorted(s._storage_path(output, path).iterdir()):
        if not s._redirected(child.lstat()) and child.is_dir():
            yield child


def _reports(output):
    """Index exact producer receipts. Duplicate ownership disqualifies a snapshot."""
    receipts = defaultdict(list)
    for family in ("linux-containers", "rust-linux"):
        for lane in _directories(output, output / "reports" / family):
            for run in _directories(output, lane):
                if not re.fullmatch("[0-9a-f]{32}", run.name):
                    continue
                for kind in KINDS:
                    marker = run / f"{kind}-snapshot.json"
                    row = s._json_object(marker)
                    if row and isinstance(row.get("snapshotPath"), str):
                        receipts[Path(row["snapshotPath"])].append((marker, kind))
    return receipts


def _completed(output, marker, kind, revision, cutoff):
    run = marker.parent
    if s._retained(output, marker) or marker.stat().st_mtime >= cutoff:
        return False
    smoke = run.parent.parent.name == "rust-linux"
    result = run / ("package-smoke.json" if smoke else "report.json")
    report = s._json_object(result)
    if not report or report.get("status") != "passed" or result.stat().st_mtime >= cutoff:
        return False
    if smoke:
        inputs = s._json_object(run / "runtime-inputs.json")
        return (kind == "harness" and report.get("schema") == "emulebb.rust.package-smoke/3"
                and report.get("harnessSha") == revision and inputs is not None
                and inputs.get("harnessSha") == revision)
    if not isinstance(report.get("container"), dict) or report["container"].get("absent") is not True:
        return False
    if run.parent.name == "budget":
        return (kind == "harness" and report.get("schema") == "emulebb.container-budget-preflight.v1"
                and report.get("harnessRevision") == revision)
    revisions = report.get("sourceRevisions")
    return (run.parent.name == "library" and report.get("schema") == "emulebb.rust-container-library-io.v1"
            and isinstance(revisions, dict) and revisions.get(kind) == revision)


def _inspect(output, path, marker, kind, reachable, cutoff):
    source = path / "source"
    row = s._json_object(marker) or {}
    revision = row.get("revision")
    origin = row.get("sourcePath")
    if path.parent.name == "linux-harness-snapshots":
        valid = kind == "harness" and row.get("schema") == "emulebb.runtime-harness-snapshot/1"
    else:
        valid = row.get("schema") == "emulebb.runtime-source-snapshot/1" and row.get("sourceKind") == kind
    if (not valid or not isinstance(origin, str) or not Path(origin).is_absolute()
            or Path(origin).name != KINDS[kind] or not isinstance(revision, str)
            or not re.fullmatch("[0-9a-f]{40}", revision) or revision not in reachable
            or Path(row.get("snapshotPath", "")) != source or s._retained(output, path)
            or not _completed(output, marker, kind, revision, cutoff)):
        return None
    if list(path.iterdir()) != [source] or path.stat().st_mtime >= cutoff:
        return None
    usage = s._scan(path)
    if usage.held or usage.links or usage.errors or usage.newest >= cutoff:
        return None
    git = s._storage_path(output, source / ".git")
    if not git.is_dir() or any(os.path.lexists(git / name) for name in (
            "worktrees", "modules", "index.lock", "objects/info/alternates", "shallow", "rebase-merge", "rebase-apply")):
        return None

    def read(*args):
        return _git(source, "--no-optional-locks", *args, reject_warnings=True)

    # WHY: success alone cannot prove a detached clone has remained disposable.
    # Check its origin, detached commit, every ref, ignored files and local edits.
    if (read("remote") != "origin" or Path(read("remote", "get-url", "origin")) != Path(origin)
            or read("rev-parse", "HEAD") != revision or read("branch", "--show-current")
            or set(read("for-each-ref", "--format=%(objectname)").splitlines()) != {revision}
            or set(read("reflog", "--all", "--format=%H").splitlines()) - {revision}
            or read("status", "--porcelain", "--ignored", "--untracked-files=all")):
        return None
    return usage, revision


def maintain(layout, *, apply, record, limit=None):
    """Run under the Builder lock. A failed proof always leaves the clone intact."""
    output = layout.output_root
    receipts = _reports(output)
    cutoff = time.time() - AGE
    reachable = {}
    count = total = 0
    for family in FAMILIES:
        for path in _directories(output, output / "tmp" / family):
            rel = path.relative_to(output).as_posix()
            matches = receipts.get(path / "source", [])
            if not re.fullmatch("[0-9a-f]{32}", path.name) or len(matches) != 1:
                record(skipped=rel, reason="missing or ambiguous snapshot ownership")
                continue
            marker, kind = matches[0]
            try:
                if kind not in reachable:
                    repo = layout.tests_repo_root if kind == "harness" else layout.emulebb_rust_repo_root
                    s._storage_path(layout.emule_workspace_root, repo)
                    # WHY: unrelated remote-tracking branches can outlive the
                    # batch. Require main or the selected checkout's upstream.
                    heads = ["refs/remotes/origin/main"]
                    upstream = _git(repo, "rev-parse", "--symbolic-full-name", "@{upstream}", check=False)
                    if upstream.startswith("refs/remotes/origin/"):
                        heads.append(upstream)
                    reachable[kind] = set(_git(repo, "rev-list", *heads, reject_warnings=True).splitlines())
                verified = _inspect(output, path, marker, kind, reachable[kind], cutoff)
            except (OSError, ValueError, RuntimeError, TypeError):
                verified = None
            if not verified:
                record(skipped=rel, reason="recent, held, incomplete, changed or unverified snapshot")
                continue
            usage, revision = verified
            record(candidate=rel, revision=revision, receipt=marker.relative_to(output).as_posix(), bytes=usage.bytes)
            if apply:
                if (_inspect(output, path, marker, kind, reachable[kind], cutoff) != verified
                        or not s._remove_unchanged(output, path, usage, tree=True)):
                    record(skipped=rel, reason="changed during snapshot retirement")
                    continue
                record(removed=rel)
            count += 1
            total += usage.bytes
            if limit and count >= limit:
                break
        if limit and count >= limit:
            break
    print(f"Eligible runtime snapshots {count}, {total / s.GIB:.2f} GiB logical", flush=True)
