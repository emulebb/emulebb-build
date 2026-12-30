from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
import os
import subprocess

import pytest

from emule_workspace import rust_affected, test_runs
from emule_workspace.git_environment import git_environment


def _layout(tmp_path: Path) -> SimpleNamespace:
    repo = tmp_path / "repo"
    repo.mkdir()
    output = tmp_path / "output"
    output.mkdir()
    return SimpleNamespace(
        emulebb_rust_repo_root=repo,
        output_root=output,
        output_rust_target_root=output / "builds/rust/target",
    )


def test_rust_unit_passes_exact_target_to_existing_cargo_run(tmp_path, monkeypatch):
    layout = _layout(tmp_path)
    commands = []
    cache = []
    monkeypatch.setattr(test_runs, "_workspace_env", lambda _: {})
    monkeypatch.setattr(test_runs, "ensure_rust_source_cache", lambda selected, **kwargs: cache.append((selected, kwargs)))
    monkeypatch.setattr(test_runs, "run_native", lambda command, **_: commands.append(command))
    with pytest.raises(ValueError, match="exact Cargo integration target name"):
        test_runs.invoke_rust_unit_tests(layout, packages=("emulebb-core",), test_target="kad_*")
    assert not commands and not cache
    test_runs.invoke_rust_unit_tests(layout, packages=("emulebb-core",), test_target="kad_swarm",
                                    features=("packet-diagnostics",), nocapture=True)
    assert commands == [["cargo", "test", "--locked", "-p", "emulebb-core", "--test", "kad_swarm",
                         "--features=packet-diagnostics", "--", "--nocapture"]]
    assert cache == [(layout, {"prefetch": True})]


def test_batch_uses_one_cache_check_one_command_and_one_scratch(tmp_path, monkeypatch):
    layout = _layout(tmp_path)
    checks, calls = [], []
    monkeypatch.setattr(test_runs, "_workspace_env", lambda _: {})
    monkeypatch.setattr(test_runs, "ensure_rust_source_cache", lambda *a, **kw: checks.append(kw))

    def run(command, *, env, **kwargs):
        path = Path(env["EMULEBB_RUST_TEST_SCRATCH"])
        assert path.is_dir()
        calls.append((command, path))

    monkeypatch.setattr(test_runs, "run_native", run)
    test_runs.invoke_rust_unit_tests(layout, packages=("emulebb-core",),
                                    test_target=("profile_persistence", "search_persistence"))
    assert checks == [{"prefetch": True}]
    (command, scratch), = calls
    assert command == ["cargo", "test", "--locked", "-p", "emulebb-core",
                       "--test", "profile_persistence", "--test", "search_persistence"]
    assert not scratch.exists()


@pytest.mark.parametrize(("passed", "ignored"), [(1, 0), (0, 1), (0, 0)])
@pytest.mark.parametrize("library", [False, True])
@pytest.mark.parametrize("release", [False, True])
def test_ignored_rust_unit_selects_one_exact_test_and_requires_execution(
    tmp_path, monkeypatch, passed, ignored, library, release,
):
    layout = _layout(tmp_path)
    commands = []
    monkeypatch.setattr(test_runs, "_workspace_env", lambda _: {})
    monkeypatch.setattr(test_runs, "ensure_rust_source_cache", lambda *_args, **_kwargs: None)

    def run(command, *, stdout_line, **_kwargs):
        commands.append(command)
        stdout_line(f"test result: ok. {passed} passed; 0 failed; {ignored} ignored; 0 measured;")

    monkeypatch.setattr(test_runs, "run_native", run)

    def invoke():
        test_runs.invoke_rust_unit_tests(layout, packages=("emulebb-core",), library_only=library,
                                        test_target=None if library else "kad_swarm",
                                        test_filter="overlap_fixture", ignored_only=True, nocapture=True, release=release)

    if passed:
        invoke()
    else:
        with pytest.raises(RuntimeError, match="did not execute an ignored test"):
            invoke()
    selection = ["--lib", "-p", "emulebb-core"] if library else ["-p", "emulebb-core", "--test", "kad_swarm"]
    profile = ["--release"] if release else []
    assert commands == [["cargo", "test", "--locked", *profile, *selection,
                         "--", "--nocapture", "--ignored", "--exact", "--", "overlap_fixture"]]


@pytest.mark.parametrize("fail", (False, True))
@pytest.mark.parametrize("diagnostic", (False, True))
def test_rust_unit_prunes_runnable_cargo_artifacts_even_after_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fail: bool,
    diagnostic: bool,
) -> None:
    layout = _layout(tmp_path)
    executable = layout.output_rust_target_root / "debug" / "emulebb-rust.exe"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"test-runtime")
    calls: list[list[str]] = []
    parent_environment = os.environ.copy()
    protected = {"EMULEBB_WORKSPACE_ROOT": str(tmp_path / "workspace"),
                 "EMULEBB_WORKSPACE_OUTPUT_ROOT": str(layout.output_root),
                 "CARGO_TARGET_DIR": str(layout.output_rust_target_root), "X_LOCAL_IP": "127.0.0.1"}
    scratch_paths = []

    def fake_run_native(args, **_kwargs) -> None:
        calls.append(list(args))
        environment = _kwargs["env"]
        scratch = Path(environment["TEMP"])
        assert scratch.is_dir() and scratch.is_relative_to(layout.output_root / "tmp/rust-unit")
        assert environment["EMULEBB_RUST_TEST_SCRATCH"] == environment["TMP"] == environment["TMPDIR"] == str(scratch)
        assert json.loads((scratch / ".run.json").read_text(encoding="utf-8")) == {
            "status": "running", "pid": os.getpid(),
        }
        (scratch / "fixture").write_bytes(b"run payload")
        assert all(environment[key] == value for key, value in protected.items())
        scratch_paths.append(scratch)
        if fail:
            raise RuntimeError("test failure")
        observe = _kwargs["stdout_line"]
        assert (observe is not None) == diagnostic
        if observe:
            observe("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out\n")

    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    guarded = []
    monkeypatch.setattr(test_runs, "ensure_rust_source_cache", lambda selected, **kwargs: guarded.append((selected, kwargs)))
    monkeypatch.setattr(test_runs, "_workspace_env", lambda _layout: protected)

    options = {"features": ("packet-diagnostics", "persistence-qualification"),
               "test_filter": "tests::download_endgame", "nocapture": True,
               "library_only": True} if diagnostic else {}
    if fail:
        with pytest.raises(RuntimeError, match="test failure"):
            test_runs.invoke_rust_unit_tests(layout, packages=("emulebb-core",), **options)
    else:
        test_runs.invoke_rust_unit_tests(layout, packages=("emulebb-core",), **options)

    expected = ["cargo", "test", "--locked", "-p", "emulebb-core"]
    if diagnostic:
        expected.insert(3, "--lib")
        expected.extend(["--features=packet-diagnostics,persistence-qualification",
                         "--", "--nocapture", "--", "tests::download_endgame"])
    assert calls == [expected]
    assert guarded == [(layout, {"prefetch": True})]
    assert not executable.exists()
    scratch, = scratch_paths
    if fail:
        assert (scratch / "fixture").read_bytes() == b"run payload"
        assert json.loads((scratch / ".run.json").read_text(encoding="utf-8")) == {
            "status": "failed", "pid": os.getpid(),
        }
    else:
        assert not scratch.exists()
    assert set(os.environ) == set(parent_environment)
    assert all(os.environ[key] == value for key, value in parent_environment.items())


@pytest.mark.parametrize(("packages", "selection"), [
    ((), ["--workspace"]),
    (("emulebb-core", "emulebb-rest"), ["-p", "emulebb-core", "-p", "emulebb-rest"]),
])
@pytest.mark.parametrize(("target_counts", "matched"), [
    ([(0, 0), (0, 0)], False),
    ([(0, 0), (2, 0), (0, 0)], True),
    ([(0, 1), (0, 0)], True),
    ([], False),
])
def test_rust_unit_requires_explicit_filter_to_match_across_targets(
    tmp_path, monkeypatch, packages, selection, target_counts, matched,
):
    layout = _layout(tmp_path)
    monkeypatch.setattr(test_runs, "_workspace_env", lambda layout: {})
    cache_calls = []
    monkeypatch.setattr(test_runs, "ensure_rust_source_cache",
                        lambda selected, **kwargs: cache_calls.append((selected, kwargs)))
    calls = []

    def run(args, *, stdout_line, env, **_kwargs):
        calls.append(args)
        scratch = Path(env["EMULEBB_RUST_TEST_SCRATCH"])
        assert list(scratch.parent.iterdir()) == [scratch]
        stdout_line("diagnostic containing test result: ok. 9 passed; 0 failed; 0 ignored;\n")
        for passed, ignored in target_counts:
            stdout_line(f"test result: ok. {passed} passed; 0 failed; {ignored} ignored; 0 measured;\n")

    monkeypatch.setattr(test_runs, "run_native", run)
    if matched:
        test_runs.invoke_rust_unit_tests(layout, packages=packages, test_filter="route_fixture")
    else:
        with pytest.raises(RuntimeError, match="Rust test filter 'route_fixture' matched no tests"):
            test_runs.invoke_rust_unit_tests(layout, packages=packages, test_filter="route_fixture")
    assert calls == [["cargo", "test", "--locked", *selection, "--", "--", "route_fixture"]]
    assert cache_calls == [(layout, {"prefetch": True})]
    markers = list((layout.output_root / "tmp/rust-unit").glob("*/.run.json"))
    if matched:
        assert not markers
    else:
        marker, = markers
        assert json.loads(marker.read_text(encoding="utf-8"))["status"] == "failed"


def test_filtered_rust_unit_refuses_empty_affected_selection(tmp_path, monkeypatch):
    layout = _layout(tmp_path)
    monkeypatch.setattr(test_runs, "_workspace_env", lambda layout: {})
    monkeypatch.setattr(test_runs, "affected_rust_packages", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(test_runs, "run_native", lambda *_args, **_kwargs: pytest.fail("Cargo ran"))
    with pytest.raises(RuntimeError, match="No affected Rust packages.*'route_fixture'"):
        test_runs.invoke_rust_unit_tests(layout, affected_since="HEAD", test_filter="route_fixture")


@pytest.mark.parametrize("options", [
    {"packages": ("emulebb-core", "emulebb-rest")},
    {"refresh_workspace_lock": True},
])
def test_rust_unit_affected_selection_excludes_explicit_packages_and_lock_refresh(tmp_path, options):
    layout = _layout(tmp_path)
    with pytest.raises(ValueError, match="--affected-since cannot be combined"):
        test_runs.invoke_rust_unit_tests(layout, affected_since="HEAD", **options)
    assert not (layout.output_root / "tmp").exists()


@pytest.mark.parametrize("refresh_fails", [False, True])
def test_explicit_author_refresh_is_workspace_scoped_and_cannot_mask_a_failure(tmp_path, monkeypatch, refresh_fails):
    layout = _layout(tmp_path)
    executable = layout.output_rust_target_root / "debug/emulebb-rust.exe"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"test-runtime")
    calls = []
    child_environments = []
    parent_environment = os.environ.copy()
    def invoke(arguments, **kwargs):
        calls.append(arguments)
        child_environments.append(kwargs["env"])
        if refresh_fails:
            raise RuntimeError("workspace resolution failed")
    monkeypatch.setattr(test_runs, "run_native", invoke)
    monkeypatch.setattr(test_runs, "ensure_rust_source_cache", lambda selected, **kwargs: None)
    monkeypatch.setattr(test_runs, "_workspace_env", lambda layout: {})
    if refresh_fails:
        with pytest.raises(RuntimeError, match="workspace resolution failed"):
            test_runs.invoke_rust_unit_tests(layout, refresh_workspace_lock=True)
        assert len(calls) == 1
    else:
        test_runs.invoke_rust_unit_tests(layout, refresh_workspace_lock=True)
        assert calls[1] == ["cargo", "test", "--locked", "--workspace"]
    assert calls[0] == ["cargo", "update", "--workspace"]
    assert not executable.exists()
    assert all(item["TEMP"] == item["TMP"] == item["TMPDIR"] for item in child_environments)
    assert len({item["TEMP"] for item in child_environments}) == 1
    assert Path(child_environments[0]["TEMP"]).is_dir() == refresh_fails
    assert set(os.environ) == set(parent_environment)
    assert all(os.environ[key] == value for key, value in parent_environment.items())


def test_rust_unit_runs_have_distinct_owned_scratch_without_changing_parent_temp(tmp_path, monkeypatch):
    layout = _layout(tmp_path)
    parent_environment = os.environ.copy()
    observed = []
    monkeypatch.setattr(test_runs, "_workspace_env", lambda _layout: {})
    monkeypatch.setattr(test_runs, "ensure_rust_source_cache", lambda *args, **kwargs: None)
    def observe_scratch(_args, **kwargs):
        scratch = Path(kwargs["env"]["TEMP"])
        assert scratch.is_dir()
        observed.append(scratch)
    monkeypatch.setattr(test_runs, "run_native", observe_scratch)
    for _ in range(2):
        test_runs.invoke_rust_unit_tests(layout, packages=("emulebb-metadata",))
    assert len(set(observed)) == 2
    assert all(not path.exists() and path.is_relative_to(layout.output_root / "tmp/rust-unit") for path in observed)
    assert set(os.environ) == set(parent_environment)
    assert all(os.environ[key] == value for key, value in parent_environment.items())


def test_affected_paths_include_both_rename_ends_and_all_git_layers(tmp_path):
    repo = tmp_path.resolve()
    old = "crates/first/moved.rs"
    new = "crates/second/moved.rs"
    staged = "crates/first/staged.rs"
    unstaged = "crates/first/unstaged.rs"
    committed = "crates/first/committed.rs"
    untracked = "crates/second/new file.rs"
    environment = git_environment()
    environment.update(GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                       GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo, env=environment).decode().strip()

    git("init", "--quiet")
    for path in (old, new):
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
    for path in (old, staged, unstaged, committed):
        (repo / path).write_text("base", encoding="utf-8")
    git("add", "--all")
    base = git("commit-tree", git("write-tree"), "-m", "Fixture base")
    git("update-ref", "HEAD", base)
    (repo / committed).write_text("committed", encoding="utf-8")
    git("add", "--", committed)
    head = git("commit-tree", git("write-tree"), "-p", base, "-m", "Fixture change")
    git("update-ref", "HEAD", head)
    git("mv", old, new)
    (repo / staged).write_text("staged", encoding="utf-8")
    git("add", "--", staged)
    (repo / staged).write_text("base", encoding="utf-8")
    (repo / unstaged).write_text("unstaged", encoding="utf-8")
    (repo / untracked).write_text("untracked", encoding="utf-8")

    assert rust_affected._changed_paths(repo, "HEAD^") == (base, {old, new, staged, unstaged, committed, untracked})
    with pytest.raises(ValueError, match="Cannot resolve Rust comparison ref"):
        rust_affected._changed_paths(repo, "--help")


@pytest.mark.parametrize("failure", ["diff", "ls-files"])
def test_affected_listing_failure_runs_workspace_without_metadata(tmp_path, monkeypatch, capsys, failure):
    layout = _layout(tmp_path)
    repo = layout.emulebb_rust_repo_root.resolve()
    base = "a" * 40
    calls = []

    def git(args, **kwargs):
        assert args[0] == "git"
        calls.append(args[1])
        if args[1] == "rev-parse":
            return os.fsencode(repo) if "--show-toplevel" in args else base.encode()
        if args[1] == failure:
            if failure == "diff":
                raise subprocess.CalledProcessError(1, args)
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        return b"crates/leaf/src/lib.rs\0"

    monkeypatch.setattr(rust_affected.subprocess, "check_output", git)
    monkeypatch.setattr(test_runs, "_workspace_env", lambda _: {})
    monkeypatch.setattr(test_runs, "ensure_rust_source_cache", lambda *args, **kwargs: None)
    cargo_calls = []
    monkeypatch.setattr(test_runs, "run_native", lambda args, **kwargs: cargo_calls.append(args))
    test_runs.invoke_rust_unit_tests(layout, affected_since="HEAD")
    assert calls[-1] == failure and calls.count(failure) == 1
    assert cargo_calls == [["cargo", "test", "--locked", "--workspace"]]
    assert f"since {base}. Using the workspace Rust test set" in capsys.readouterr().out


def _cargo_metadata(repo):
    packages = []
    for name in ("leaf", "middle", "root", "unrelated"):
        path = repo / "crates" / name
        packages.append({
            "name": name,
            "id": f"{name} 0.1.0",
            "manifest_path": str(path / "Cargo.toml"),
            "dependencies": [],
            "targets": [{"kind": ["lib"], "src_path": str(path / "src/lib.rs")}],
        })
    packages[1]["dependencies"].append({
        "name": "leaf", "rename": "alias", "path": str(repo / "crates/leaf"), "optional": True,
    })
    packages[2]["dependencies"].append({
        "name": "middle", "path": str(repo / "crates/middle"), "kind": "dev", "target": "cfg(unix)",
    })
    packages[3]["targets"].append({
        "kind": ["custom-build"], "src_path": str(repo / "crates/unrelated/custom.rs"),
    })
    return {"workspace_root": str(repo), "packages": packages, "workspace_members": [p["id"] for p in packages]}


@pytest.mark.parametrize(("paths", "features", "expected", "reason"), [
    ({"crates/leaf/src/lib.rs"}, (), ["-p", "leaf", "-p", "middle", "-p", "root"], "Testing leaf, middle, root"),
    ({"crates/leaf/old.rs", "crates/unrelated/new.rs"}, (),
     ["-p", "leaf", "-p", "middle", "-p", "root", "-p", "unrelated"], "Testing leaf, middle, root, unrelated"),
    ({"crates/leaf/Cargo.toml"}, (), ["--workspace"], "a manifest"),
    ({"Cargo.lock"}, (), ["--workspace"], "a manifest"),
    ({"rust-toolchain.toml"}, (), ["--workspace"], "a manifest"),
    ({"crates/leaf/.cargo/config.toml"}, (), ["--workspace"], "a manifest"),
    ({"crates/leaf/build.rs"}, (), ["--workspace"], "a manifest"),
    ({"crates/unrelated/custom.rs"}, (), ["--workspace"], "a Cargo build script changed"),
    ({"shared/tool.py"}, (), ["--workspace"], "uncertain package ownership"),
    ({"crates/leaf/src/lib.rs"}, ("diagnostics",), ["--workspace", "--features=diagnostics"], "explicit Cargo features"),
    (set(), (), [], "No tests run"),
])
def test_affected_mode_selects_packages_under_scratch_or_falls_back(
    tmp_path, monkeypatch, capsys, paths, features, expected, reason,
):
    layout = _layout(tmp_path)
    repo = layout.emulebb_rust_repo_root
    monkeypatch.setattr(rust_affected, "_changed_paths", lambda *_: ("fixture-base", paths))
    monkeypatch.setattr(test_runs, "_workspace_env", lambda _: {})
    cache_calls, cargo_calls = [], []
    monkeypatch.setattr(test_runs, "ensure_rust_source_cache", lambda *_args, **_kwargs: cache_calls.append(True))

    def cargo_metadata(args, *, cwd, env, **_kwargs):
        assert args == ["cargo", "metadata", "--no-deps", "--locked", "--offline", "--format-version", "1"]
        assert cwd == repo
        scratch = Path(env["EMULEBB_RUST_TEST_SCRATCH"])
        assert scratch.is_dir() and env["TEMP"] == str(scratch)
        return json.dumps(_cargo_metadata(repo)).encode()

    def cargo_test(args, *, cwd, env, **_kwargs):
        assert cwd == repo
        scratch = Path(env["EMULEBB_RUST_TEST_SCRATCH"])
        assert scratch.is_dir() and env["TEMP"] == str(scratch)
        cargo_calls.append(args)

    monkeypatch.setattr(rust_affected.subprocess, "check_output", cargo_metadata)
    monkeypatch.setattr(test_runs, "run_native", cargo_test)
    test_runs.invoke_rust_unit_tests(layout, affected_since="HEAD", features=features)
    assert cargo_calls == ([["cargo", "test", "--locked", *expected]] if expected else [])
    assert cache_calls == ([True] if expected else [])
    assert not list((layout.output_root / "tmp/rust-unit").iterdir())
    output = capsys.readouterr().out
    assert "Partial Rust developer feedback since fixture-base" in output
    assert reason in output


def test_affected_graph_rejects_an_unmapped_path_dependency(tmp_path):
    repo = tmp_path.resolve()
    metadata = _cargo_metadata(repo)
    metadata["packages"][1]["dependencies"][0]["path"] = str(repo / "outside")
    with pytest.raises(ValueError, match="no matching workspace package"):
        rust_affected._select_packages(repo, metadata, {"crates/leaf/src/lib.rs"})
