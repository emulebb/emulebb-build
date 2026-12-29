"""Exercise the locked, source-only bytecode cleanup profile."""

import importlib.util
import marshal
from pathlib import Path
import py_compile
import stat
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from emule_workspace import cleanup, cli, workstreams
from emule_workspace.config import CleanupOptions


def _repo(path: Path) -> Path:
    path.mkdir(parents=True)
    workstreams._git(path, "init", "--initial-branch=main")
    return path


@pytest.fixture
def layout(tmp_path):
    root = tmp_path / "source"
    return SimpleNamespace(emule_workspace_root=root, output_root=tmp_path / "output",
                           build_repo_root=_repo(root / "repos/emulebb-build"))


def _cache(repo, name="sample", *, tracked=True, level=0, hashed=False):
    source = repo / "tools" / f"{name}.py"
    source.parent.mkdir(exist_ok=True)
    source.write_bytes(b"answer = 42\n")
    if tracked:
        workstreams._git(repo, "add", "--", source.relative_to(repo).as_posix())
    mode = py_compile.PycInvalidationMode
    filename = Path(importlib.util.cache_from_source(str(source), optimization=level or "")).name
    target = source.parent / "__pycache__" / filename
    py_compile.compile(str(source), cfile=str(target), doraise=True, optimize=level,
                       invalidation_mode=mode.CHECKED_HASH if hashed else mode.TIMESTAMP)
    return target


def _apply(layout, **options):
    return cleanup.cleanup_workspace(layout, CleanupOptions(profile="bytecode", apply=True, **options))


def test_dry_run_and_apply_only_matching_files_in_selected_sources(layout, monkeypatch):
    layout.emulebb_rust_repo_root = _repo(layout.emule_workspace_root / "repos/emulebb-rust")
    generated = [_cache(layout.build_repo_root), _cache(layout.build_repo_root, "other", level=2, hashed=True),
                 _cache(layout.emulebb_rust_repo_root)]
    keep = [layout.build_repo_root / ".pytest_cache/operator", layout.output_root / "reports/old/result.part",
            layout.build_repo_root / ".git/tools/__pycache__/sample.pyc"]
    for path in keep:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"preserved")
    monkeypatch.setattr(cleanup, "_path_anomaly_candidates", lambda *_: pytest.fail("unrelated planner"))
    monkeypatch.setattr(cleanup, "_delete_candidate", lambda *_: pytest.fail("generic deletion"))
    preview = cleanup.cleanup_workspace(layout, CleanupOptions(profile="bytecode"))
    assert preview.status == "planned" and preview.files == 3 and set(preview.categories) == {"bytecode"}
    assert all(path.exists() for path in generated)
    result = _apply(layout)
    assert result.status == "passed" and result.files == 3
    assert all(not path.parent.exists() for path in generated)
    assert all(path.read_bytes() == b"preserved" for path in keep)
    assert _apply(layout).files == 0


def test_importer_can_retain_a_second_reference_to_the_code_object(layout):
    repo = layout.build_repo_root
    path = _cache(repo)
    source = repo / "tools/sample.py"
    code = compile(source.read_bytes(), str(source), "exec", dont_inherit=True, optimize=0)
    # CPython's importer can hold an extra reference while writing a module.
    retained = [code]
    path.write_bytes(path.read_bytes()[:16] + marshal.dumps(retained[0]))
    assert _apply(layout).files == 1
    assert not path.parent.exists()


def test_mixed_cache_preserves_unknown_stale_tracked_and_forged_entries(layout, capsys):
    repo = layout.build_repo_root
    verified = _cache(repo)
    tracked = _cache(repo, "tracked")
    workstreams._git(repo, "add", "-f", "--", tracked.relative_to(repo).as_posix())
    orphan = _cache(repo, "untracked", tracked=False)
    stale = _cache(repo, "stale")
    (repo / "tools/stale.py").write_bytes(b"answer = 999\n")
    forged = _cache(repo, "forged")
    forged.write_bytes(forged.read_bytes()[:16] + b"operator payload")
    text = verified.parent / "notes.txt"
    text.write_text("keep", encoding="utf-8")
    nested = verified.parent / "nested"
    nested.mkdir()
    preserved = [tracked, orphan, stale, forged, text, nested]
    assert _apply(layout).files == 1
    output = capsys.readouterr().out
    assert not verified.exists()
    assert all(path.exists() and path.name in output for path in preserved)


@pytest.mark.parametrize("change", ["replace", "index", "source", "hold", "new"])
def test_intervening_changes_are_rechecked(layout, monkeypatch, change):
    path = _cache(layout.build_repo_root)
    hold = path.parent / ".retain"
    late = path.parent / "late.txt"

    def intervene(*_):
        if change == "replace":
            replacement = path.with_suffix(".tmp")
            replacement.write_bytes(path.read_bytes())
            replacement.replace(path)
        elif change == "index":
            workstreams._git(layout.build_repo_root, "add", "-f", "--",
                             path.relative_to(layout.build_repo_root).as_posix())
        elif change == "source":
            (path.parent.parent / "sample.py").write_bytes(b"new = 777\n")
        elif change == "hold":
            hold.touch()
        else:
            late.touch()

    monkeypatch.setattr(cleanup, "_print_cleanup_summary", intervene)
    try:
        assert _apply(layout).files == int(change == "new")
        assert path.exists() == (change != "new")
        assert late.exists() == (change == "new")
    finally:
        hold.unlink(missing_ok=True)


def test_rejects_multiple_links_to_either_file(layout, tmp_path):
    pyc = _cache(layout.build_repo_root)
    other = _cache(layout.build_repo_root, "other")
    (tmp_path / "copy").hardlink_to(pyc)
    (tmp_path / "source-link").hardlink_to(layout.build_repo_root / "tools/other.py")
    assert _apply(layout).files == 0
    assert pyc.exists() and other.exists()


@pytest.mark.parametrize("target", ["source", "file", "directory", "ancestor"])
def test_symlink_never_selects_external_data(layout, tmp_path, target):
    pyc = _cache(layout.build_repo_root)
    link = {"source": layout.build_repo_root / "tools/sample.py", "file": pyc,
            "directory": pyc.parent, "ancestor": pyc.parent.parent}[target]
    external = link.rename(tmp_path / "external")
    try:
        link.symlink_to(external, target_is_directory=external.is_dir())
    except OSError as exc:
        pytest.skip(f"Symbolic links unavailable: {exc}")
    try:
        assert _apply(layout).files == 0
        assert link.is_symlink() and pyc.exists()
    finally:
        link.unlink()


def test_reparse_point_blocks_even_inspection_of_descendants(layout, monkeypatch):
    cache = _cache(layout.build_repo_root)
    ancestor = cache.parent.parent
    original = Path.lstat

    def simulate_junction(path):
        if path == ancestor:
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        if path.is_relative_to(ancestor):
            pytest.fail("Visited a redirected descendant")
        return original(path)

    monkeypatch.setattr(Path, "lstat", simulate_junction)
    assert _apply(layout).files == 0


def test_external_roots_and_nested_git_trees_are_not_cleanup_sources(layout, tmp_path):
    cache = _cache(layout.build_repo_root)
    (cache.parent.parent / ".git").mkdir()
    assert _apply(layout).files == 0 and cache.exists()
    layout.build_repo_root = _repo(tmp_path / "elsewhere/emulebb-build")
    outside = _cache(layout.build_repo_root)
    with pytest.raises(ValueError, match="Unexpected source path"):
        _apply(layout)
    assert outside.exists()


def test_registered_cleanup_never_falls_back_to_unassigned_checkouts(layout, monkeypatch):
    root = layout.emule_workspace_root
    canonical = _cache(layout.build_repo_root)
    layout.tests_repo_root = _repo(root / "repos/emulebb-build-tests")
    unassigned = _cache(layout.tests_repo_root)
    layout.build_repo_root = root / "workspaces/agents/sample/emulebb-build"
    layout.build_repo_root.mkdir(parents=True)
    workstreams._git(layout.build_repo_root, "init", "--separate-git-dir", str(layout.output_root))
    selected = _cache(layout.build_repo_root)
    other = _cache(_repo(root / "workspaces/agents/other/emulebb-build"))

    def registration(workspace, output, *, workstream_id):
        assert (workspace, output, workstream_id) == (root, layout.output_root, "sample")
        return {"repositories": {"emulebb-build": {"path": str(layout.build_repo_root)}}}

    monkeypatch.setattr("emule_workspace.bytecode_cleanup.resolve_workstream", registration)
    assert _apply(layout, workstream_id="sample").files == 1
    assert not selected.exists() and all(path.exists() for path in (canonical, unassigned, other))
    layout.build_repo_root = root / "workspaces/agents/other/emulebb-build"
    with pytest.raises(ValueError, match="Unexpected source path"):
        _apply(layout, workstream_id="sample")


def test_cli_filters_default_controls_and_runs_with_workspace_lock(layout, monkeypatch):
    runner = CliRunner()
    options = SimpleNamespace(workspace_root=layout.emule_workspace_root, workspace_name="workspace",
                              output_root=layout.output_root)
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: layout)
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "sample"})
    monkeypatch.setattr(workstreams, "apply_workstream_layout", lambda original, selected: original)
    seen = []

    def locked(command, function):
        seen.append(command)
        return function

    monkeypatch.setattr(cli, "_locked", locked)
    monkeypatch.setattr(cli, "cleanup_workspace", lambda _, selection: seen.append(selection))
    args = ["cleanup", "--profile", "bytecode", "--workstream", "sample"]
    for flag in [["--include-build-outputs"], ["--include-profiling-artifacts"],
                 ["--include-legacy-test-reports"], ["--keep-build-log-runs", "0"]]:
        result = runner.invoke(cli.main, args + flag)
        assert result.exit_code == 2 and "broader cleanup flags" in result.output
    result = runner.invoke(cli.main, args)
    assert result.exit_code == 0, result.output
    assert seen == ["cleanup", CleanupOptions(profile="bytecode", workstream_id="sample")]
    with pytest.raises(ValueError, match="broader cleanup flags"):
        _apply(layout, include_release_state=True)
