from __future__ import annotations

from pathlib import Path
import runpy
import subprocess

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
SCOPE = runpy.run_path(str(ROOT / ".github/ci/android_guest_scope.py"))
CLI = SCOPE["CLI"]
MAIN = SCOPE["MAIN"]
REPO = {"full_name": SCOPE["REPOSITORY"]}
OLD_CLI = "from __future__ import annotations\n" + SCOPE["LEGACY_HEADER"] + "\nOTHER = 11\n"
NEW_CLI = OLD_CLI.replace(SCOPE["LEGACY_HEADER"], SCOPE["STAGED_HEADER"])


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def commit(repo: Path, changes: dict[str, str]) -> str:
    for path, content in changes.items():
        file = repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content, encoding="utf-8")
    git(repo, "add", "--", *changes)
    git(repo, "commit", "-qm", "fixture")
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repository(tmp_path: Path) -> tuple[Path, str]:
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "config", "user.name", "Scope test")
    git(tmp_path, "config", "user.email", "scope@example.test")
    return tmp_path, commit(tmp_path, {CLI: OLD_CLI})


def push_admission(repo: Path, base: str, tested: str) -> bool:
    return SCOPE["admits_freebsd_cli"](
        repo, "push", {"repository": REPO, "ref": MAIN, "before": base, "after": tested}, MAIN, tested,
    )


def test_only_reviewed_cli_command_and_independent_inputs_are_admitted(repository) -> None:
    repo, base = repository
    tested = commit(repo, {
        CLI: NEW_CLI,
        "manifests/freebsd-arm64-locked-pkg-closure.json": "{}\n",
        "emule_workspace/ubuntu_ci.py": "# Linux image helper\n",
    })
    assert push_admission(repo, base, tested)


@pytest.mark.parametrize("extra_path", [
    ".github/ci/android_guest_scope.py",
    ".github/workflows/android-guest.yml",
    "emule_workspace/android_toolchain.py",
    "emule_workspace/python_runtime.py",
    "emule_workspace/release_assets/android/pin.json",
    "tests/test_cli.py",
    "new-unclassified-file.py",
])
def test_any_unreviewed_extra_path_keeps_full_qualification(repository, extra_path: str) -> None:
    repo, base = repository
    assert not push_admission(repo, base, commit(repo, {CLI: NEW_CLI, extra_path: "# change\n"}))


@pytest.mark.parametrize(("before", "after"), [
    ("OTHER = 11", "OTHER = 12"),
    ("from __future__ import annotations", "from product_helper import boot"),
    ('@main.command("check-rust-freebsd-catalog")', '@main.command("probe-rust-android-guest-ci")'),
    ("file_okay=False", "file_okay=exec('raise RuntimeError')"),
    ("stage_dir: Path | None", "stage_dir: Path | None = change_registration()"),
])
def test_shared_cli_changes_and_eager_freebsd_code_keep_full_qualification(repository, before, after) -> None:
    repo, base = repository
    tested = commit(repo, {CLI: NEW_CLI.replace(before, after)})
    if before.startswith("OTHER") or before.startswith("from"):
        assert not push_admission(repo, base, tested)
    else:
        with pytest.raises(ValueError, match="unreviewed FreeBSD command registration"):
            push_admission(repo, base, tested)


def test_pull_request_checks_exact_merge_parents_and_main_base(repository) -> None:
    repo, base = repository
    git(repo, "switch", "-qc", "topic")
    head = commit(repo, {CLI: NEW_CLI})
    git(repo, "switch", "-q", "main")
    git(repo, "merge", "--no-ff", "--no-edit", "topic")
    tested = git(repo, "rev-parse", "HEAD")
    event = {"repository": REPO, "number": 123, "pull_request": {
        "base": {"ref": "main", "repo": REPO, "sha": base},
        "head": {"sha": head},
    }}
    classify = SCOPE["admits_freebsd_cli"]
    assert classify(repo, "pull_request", event, "refs/pull/123/merge", tested)
    assert not classify(repo, "pull_request", event, "refs/pull/123/merge", head)
    event["pull_request"]["head"]["sha"] = base
    with pytest.raises(ValueError, match="not bound"):
        classify(repo, "pull_request", event, "refs/pull/123/merge", tested)
    event["pull_request"]["head"]["sha"] = head
    event["pull_request"]["base"]["ref"] = "untrusted"
    with pytest.raises(ValueError, match="not bound"):
        classify(repo, "pull_request", event, "refs/pull/123/merge", tested)
    with pytest.raises(ValueError, match="not bound"):
        classify(repo, "workflow_dispatch", event, MAIN, tested)


def test_earlier_android_dependency_on_prepared_linux_keeps_full_qualification(repository) -> None:
    repo, _ = repository
    base = commit(repo, {"emule_workspace/android_toolchain.py": "from .ubuntu_ci import PROFILES\n"})
    assert not push_admission(repo, base, commit(repo, {CLI: NEW_CLI}))


def test_workflow_reads_classifier_from_base_and_keeps_both_independent_jobs() -> None:
    workflow = yaml.load((ROOT / ".github/workflows/android-guest.yml").read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    gate = workflow["jobs"]["change-scope"]
    assert "github.base_ref == 'main'" in gate["if"]
    assert "github.event.pull_request.base.repo.full_name == github.repository" in gate["if"]
    bootstrap = gate["steps"][-1]["run"]
    assert 'ls-tree "$BASE_SHA" -- "$classifier"' in bootstrap
    assert 'cat-file blob "${BASH_REMATCH[1]}"' in bootstrap
    assert 'python -I -B "$trusted_classifier"' in bootstrap
    assert workflow["permissions"] == {"contents": "read"}
    for job in ("boot", "tls-runtime"):
        assert workflow["jobs"][job]["needs"] == "change-scope"
        assert workflow["jobs"][job]["if"] == (
            "${{ !cancelled() && needs.change-scope.outputs.freebsd-only-sha != github.sha }}"
        )
    for event in ("push", "pull_request"):
        assert ".github/ci/android_guest_scope.py" in workflow["on"][event]["paths"]
