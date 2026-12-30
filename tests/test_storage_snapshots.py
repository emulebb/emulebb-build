"""Exercise retirement against independent Git clones and synthetic runtime evidence."""
import json
import shutil
import subprocess
import time
from types import SimpleNamespace

import pytest

from emule_workspace import storage_snapshots as snapshots


def git(path, *args):
    return subprocess.check_output(["git", "-C", str(path), *args], text=True, stderr=subprocess.PIPE).strip()


@pytest.fixture
def run(tmp_path, monkeypatch):
    workspace, output = tmp_path / "workspace", tmp_path / "output"
    repo = workspace / "repos/emulebb-build-tests"
    repo.mkdir(parents=True)
    git(repo, "init", "-b", "main")
    git(repo, "config", "user.name", "Fixture")
    git(repo, "config", "user.email", "fixture@example.invalid")
    (repo / ".gitignore").write_text("private.log\n")
    git(repo, "add", ".gitignore")
    git(repo, "-c", "commit.gpgsign=false", "commit", "-m", "fixture")
    revision = git(repo, "rev-parse", "HEAD")
    git(repo, "update-ref", "refs/remotes/origin/main", revision)
    source = output / "tmp/linux-source-snapshots" / ("a" * 32) / "source"
    source.parent.mkdir(parents=True)
    git(repo, "clone", "--no-local", "--no-checkout", str(repo), str(source))
    git(source, "checkout", "--detach", revision)
    report = output / "reports/rust-linux/gnu-amd64" / ("b" * 32)
    report.mkdir(parents=True)
    marker = report / "harness-snapshot.json"
    marker.write_text(json.dumps(dict(schema="emulebb.runtime-source-snapshot/1", sourceKind="harness",
                                      revision=revision, snapshotPath=str(source), sourcePath=str(repo))))
    (report / "runtime-inputs.json").write_text(json.dumps(dict(harnessSha=revision)))
    (report / "package-smoke.json").write_text(json.dumps(
        dict(schema="emulebb.rust.package-smoke/3", harnessSha=revision, status="passed")))
    now = time.time()
    monkeypatch.setattr(snapshots.time, "time", lambda: now + snapshots.AGE + 3600)
    layout = SimpleNamespace(output_root=output, emule_workspace_root=workspace, tests_repo_root=repo)
    return layout, source, marker


def test_preview_then_retire_keeps_receipts_and_original(run):
    layout, source, marker = run
    events = []
    snapshots.maintain(layout, apply=False, record=lambda **event: events.append(event))
    assert "candidate" in events[-1] and source.is_dir()
    snapshots.maintain(layout, apply=True, record=lambda **event: events.append(event))
    assert "removed" in events[-1] and not source.parent.exists()
    assert marker.exists() and (layout.tests_repo_root / ".gitignore").exists()


@pytest.mark.parametrize("reason", ["edited", "ignored", "unpublished", "duplicate", "failure", "held", "late-hold"])
def test_preserve_ambiguous_or_held_clones(run, reason, request):
    layout, source, marker = run
    if reason == "edited":
        (source / ".gitignore").write_text("changed")
    if reason == "ignored":
        (source / "private.log").write_text("keep")
    if reason == "unpublished":
        git(layout.tests_repo_root, "update-ref", "-d", "refs/remotes/origin/main")
    if reason == "duplicate":
        shutil.copytree(marker.parent, marker.parent.with_name("c" * 32))
    if reason == "failure":
        (marker.parent / "package-smoke.json").write_text('{"status":"failed"}')
    if reason == "held":
        hold = marker.parent / ".retain"
        hold.touch()
        request.addfinalizer(hold.unlink)

    def record(**entry):
        if reason == "late-hold" and "candidate" in entry:
            hold = source.parent / ".retain"
            hold.touch()
            request.addfinalizer(hold.unlink)

    snapshots.maintain(layout, apply=True, record=record)
    assert source.is_dir() and marker.exists()
