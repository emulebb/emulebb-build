from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import materialize
from emule_workspace.setup_commands import ComparePreset
from emule_workspace.topology import AppRepo, ManagedRepo, WorkspaceTopology, canonical_topology


def test_setup_and_repeat_sync_keep_agent_guidance_current(tmp_path):
    root = tmp_path / "source"
    topology = canonical_topology()
    instructions = root / "AGENTS.md"
    materialize.ensure_root_layout(root, topology, "workspace")
    expected = materialize.ROOT_AGENTS_CONTENT.encode("ascii")
    assert instructions.read_bytes() == expected
    instructions.write_text("stale generated guidance\n", encoding="ascii")
    materialize.ensure_root_layout(root, topology, "workspace")
    assert instructions.read_bytes() == expected


def test_generated_guidance_names_the_daemon_and_protocol_references():
    guidance = " ".join(materialize.ROOT_AGENTS_CONTENT.split())
    for phrase in ("universal eMule daemon", "Stock eMule v0.72a", "official aMule",
                   "Transmission's daemon model", "operations console", "Upgrade saved profiles automatically",
                   "bootstrap TOML unchanged", "Rust `ed2k-server`", "njMule", "Ember P2P", "eMule Qt",
                   "eNode-go", "libtorrent", "latest commits and issues", "without requiring interoperability",
                   "PROTOCOL-POLICY.md"):
        assert phrase in guidance


def test_workspace_entrypoints_keep_generated_output_out_of_source():
    readme = (Path(materialize.__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    for text in (materialize.ROOT_AGENTS_CONTENT, readme):
        assert "python -B -m emule_workspace audit-artifacts" in text
        assert "cleanup --profile bytecode" in text
        assert "across releases" in text
        assert "python -m emule_workspace" not in text
        assert "WORKSPACE-OPERATIONS-POLICY.md" in text
        assert "EMULEBB_WORKSPACE_OUTPUT_ROOT" in text
        assert "workspaces/workspace/state/" not in text.replace("\\", "/")
        assert "workspaces/<workspace>/state/" not in text.replace("\\", "/")


def test_rust_only_setup_does_not_clone_mfc_or_prepare_its_worktrees(tmp_path, monkeypatch):
    cloned = []
    for name in ("ensure_required_tools", "ensure_root_layout", "overlay_seed_artifacts", "write_workspace_props",
                 "write_workspace_manifest", "write_repo_role_manifest", "write_compare_launchers",
                 "install_workspace_hooks", "log_line"):
        monkeypatch.setattr(materialize, name, lambda *args: None)
    monkeypatch.setattr(materialize, "ensure_repo_clone", lambda _root, repo: cloned.append(repo.name))
    monkeypatch.setattr(materialize, "ensure_app_worktrees", lambda *args: pytest.fail("MFC worktree created"))
    monkeypatch.setattr(materialize, "remove_legacy_app_dependency_links", lambda *args: pytest.fail("MFC worktree touched"))
    materialize._sync_workspace_unlocked(root=tmp_path, topology=canonical_topology(profiles=("rust-only",)),
                                         workspace_name="workspace", artifacts_seed_root=None,
                                         include_worktrees=True, persist_environment=False)
    assert set(cloned) == {"emulebb-rust", "emulebb-build", "emulebb-build-tests", "emulebb-tooling", "amule",
                           "ed2k-server", "emule-stock", "emulebb-miniupnp", "emulebb-libpcpnatpmp"}


def test_sync_retains_rust_only_until_mfc_harness_is_requested(tmp_path):
    manifest_dir = tmp_path / "workspaces" / "workspace"
    manifest_dir.mkdir(parents=True)
    topology = canonical_topology(profiles=("rust-only",))
    materialize.write_workspace_manifest(tmp_path, topology, "workspace")

    assert materialize._sync_topology(tmp_path, "workspace", ()).profiles == ("core", "rust-only")
    assert materialize._sync_topology(tmp_path, "workspace", ("public-presence",)).profiles == (
        "core", "public-presence", "rust-only",
    )
    restored = materialize._sync_topology(tmp_path, "workspace", ("mfc-harness",))
    assert restored.includes_mfc
    assert {entry.name for entry in restored.app_repo.worktrees} == {"main", "community"}
    assert {entry.name for entry in restored.third_party_repos} == {
        entry.name for entry in canonical_topology().third_party_repos
    }


def test_rust_only_and_mfc_harness_are_mutually_exclusive():
    with pytest.raises(ValueError, match="Select either rust-only or mfc-harness"):
        canonical_topology(profiles=("rust-only", "mfc-harness"))


def optional_setup_fixture(tmp_path, monkeypatch):
    import json
    from contextlib import contextmanager
    from emule_workspace import workstreams
    from emule_workspace.topology import build_repo_role_manifest, build_workspace_manifest, canonical_topology

    root = tmp_path / "source"
    workspace = root / "workspaces/workspace"
    workspace.mkdir(parents=True)
    manifest = workspace / "deps.json"
    payload = build_workspace_manifest(canonical_topology(), "workspace")
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    roles = build_repo_role_manifest(canonical_topology(), "workspace")
    roles["repos"][0]["operator_note"] = "preserve unrelated role information"
    (workspace / "repo-roles.json").write_text(json.dumps(roles), encoding="utf-8")
    topology = canonical_topology(profiles=("public-presence",))
    declared = {repo.name: repo for repo in topology.repos}
    for name in workstreams.OPTIONAL_REPOSITORY_FIELDS:
        (root / "repos" / name).mkdir(parents=True)
    core = root / "repos/emulebb-rust/.git"
    core.mkdir(parents=True)
    for leaf in ("HEAD", "index", "config", "FETCH_HEAD"):
        (core / leaf).write_text(f"unchanged {leaf}\n", encoding="utf-8")
    calls = []
    @contextmanager
    def guard(*args):
        calls.append("guard entered")
        try:
            yield
        finally:
            calls.append("guard released")
    def git(path, *args, **kwargs):
        assert path.name in workstreams.OPTIONAL_REPOSITORY_FIELDS
        if args == ("rev-parse", "--show-toplevel"):
            return str(path)
        if args == ("remote", "get-url", "origin"):
            return declared[path.name].url
        if args == ("branch", "--show-current"):
            return "main"
        return ""
    monkeypatch.setattr(materialize, "resolve_setup_workspace_root", lambda value: root)
    monkeypatch.setattr(materialize, "resolve_required_workspace_roots", lambda: (root, tmp_path / "output"))
    monkeypatch.setattr(materialize, "_setup_guard", guard)
    monkeypatch.setattr(workstreams, "_git", git)
    monkeypatch.setattr(materialize, "ensure_repo_clone", lambda root, repo: calls.append(repo.name))
    monkeypatch.setattr(materialize, "install_workspace_hooks", lambda root, topology, **kwargs: calls.append(kwargs["only_repos"]))
    monkeypatch.setattr(materialize, "log_line", lambda *args: pytest.fail("Optional setup must not use the legacy source logger"))
    monkeypatch.setattr(materialize, "_sync_workspace_unlocked", lambda **kwargs: pytest.fail("Core setup must not run"))
    return root, manifest, payload, calls, core


def test_optional_only_setup_is_guarded_idempotent_and_preserves_core(tmp_path, monkeypatch):
    import json
    import os
    root, manifest, before, calls, core = optional_setup_fixture(tmp_path, monkeypatch)
    core_bytes = {path.name: path.read_bytes() for path in core.iterdir()}
    legacy_log = root / materialize.SETUP_LOG_FILE_NAME
    legacy_log.write_bytes(b"preserve historical setup log\n")
    environment = os.environ.copy()
    for repeat in range(2):
        materialize.sync_workspace(workspace_root=str(root), profiles=("public-presence",), optional_only=True)
    after = json.loads(manifest.read_text())
    assert after["workspace"]["profiles"] == ["core", "public-presence"]
    assert set(after["workspace"]["optional_repos"]) == {"pages", "org_profile"}
    assert after["workspace"]["repos"] == before["workspace"]["repos"]
    assert after["workspace"]["app_repo"] == before["workspace"]["app_repo"]
    roles = json.loads((manifest.parent / "repo-roles.json").read_text())
    assert roles["repos"][0]["operator_note"] == "preserve unrelated role information"
    assert core_bytes == {path.name: path.read_bytes() for path in core.iterdir()}
    assert legacy_log.read_bytes() == b"preserve historical setup log\n"
    log = tmp_path / "output/logs/setup/workspace" / materialize.SETUP_LOG_FILE_NAME
    assert log.read_text().splitlines() == ["Optional repository sync complete; core sources unchanged."] * 2
    assert os.environ == environment
    assert calls.count("emulebb-pages") == calls.count("emulebb-org-profile") == 2
    assert calls[0] == "guard entered" and calls[-1] == "guard released"
    assert frozenset({"emulebb-pages", "emulebb-org-profile"}) in calls


def test_optional_hook_failure_cannot_publish_admission(tmp_path, monkeypatch):
    root, manifest, before, calls, core = optional_setup_fixture(tmp_path, monkeypatch)
    original = manifest.read_bytes()
    def reject(*args, **kwargs):
        raise RuntimeError("fixture hook conflict")
    monkeypatch.setattr(materialize, "install_workspace_hooks", reject)
    with pytest.raises(RuntimeError, match="hook conflict"):
        materialize.sync_workspace(workspace_root=str(root), profiles=("public-presence",), optional_only=True)
    assert manifest.read_bytes() == original
    assert calls[-1] == "guard released"


def test_optional_only_setup_refuses_dirty_identity_before_admission(tmp_path, monkeypatch):
    from emule_workspace import workstreams
    root, manifest, before, calls, core = optional_setup_fixture(tmp_path, monkeypatch)
    original = workstreams._git
    monkeypatch.setattr(workstreams, "_git", lambda path, *args, **kwargs:
                        " M public.txt" if args == ("status", "--porcelain") else original(path, *args, **kwargs))
    data = manifest.read_bytes()
    with pytest.raises(RuntimeError, match="unexpected identity or local changes"):
        materialize.sync_workspace(workspace_root=str(root), profiles=("public-presence",), optional_only=True)
    assert manifest.read_bytes() == data
    assert calls == ["guard entered", "guard released"]


def test_optional_only_setup_requires_profile_and_existing_workspace(tmp_path, monkeypatch):
    root = tmp_path / "source"
    monkeypatch.setattr(materialize, "resolve_required_workspace_roots", lambda: (root, tmp_path / "output"))
    with pytest.raises(ValueError, match="explicit optional profile"):
        materialize._sync_optional_only(root, "workspace", ())
    with pytest.raises(FileNotFoundError):
        materialize._sync_optional_only(root, "workspace", ("public-presence",))


def test_optional_setup_log_preflight_precedes_all_mutations(tmp_path, monkeypatch):
    root, manifest, before, calls, core = optional_setup_fixture(tmp_path, monkeypatch)
    data = manifest.read_bytes()
    monkeypatch.setattr(materialize, "resolve_required_workspace_roots", lambda: (root.parent, tmp_path / "output"))
    with pytest.raises(RuntimeError, match="inherited workspace and external OUTPUT"):
        materialize.sync_workspace(workspace_root=str(root), profiles=("public-presence",), optional_only=True)
    assert manifest.read_bytes() == data
    assert calls == ["guard entered", "guard released"]
    assert not (root / materialize.SETUP_LOG_FILE_NAME).exists()
    assert not (tmp_path / "output").exists()


def test_hook_target_filter_never_configures_core_or_app(tmp_path, monkeypatch):
    hooks = tmp_path / "repos/emulebb-tooling/hooks"
    hooks.mkdir(parents=True)
    for hook in ("pre-commit", "pre-push"):
        (hooks / hook).write_text("#!/bin/sh\n", encoding="utf-8")
    pages = tmp_path / "repos/emulebb-pages"
    pages.mkdir()
    topology = SimpleNamespace(repos=[
        SimpleNamespace(name="emulebb-pages", relative_path="repos\\emulebb-pages"),
        SimpleNamespace(name="emulebb-rust", relative_path="repos\\emulebb-rust"),
    ], app_repo=SimpleNamespace(worktrees=[SimpleNamespace(active=True, relative_path="app/untouched")]))
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=1 if "--get" in command else 0)
    monkeypatch.setattr(materialize, "_run_git", run)
    materialize.install_workspace_hooks(tmp_path, topology, only_repos=frozenset({"emulebb-pages"}))
    assert calls and all(command[2] == pages for command in calls)


def test_hook_install_adopts_empty_default_directory_but_preserves_custom_hooks(tmp_path, monkeypatch):
    shared = tmp_path / "repos" / "emulebb-tooling" / "hooks"
    shared.mkdir(parents=True)
    for hook in ("pre-commit", "pre-push"):
        (shared / hook).write_text("#!/bin/sh\n")
    repo = tmp_path / "repos" / "emulebb-rust"
    default = repo / ".git" / "hooks"
    default.mkdir(parents=True)
    topology = SimpleNamespace(repos=[SimpleNamespace(name="emulebb-rust", relative_path="repos/emulebb-rust")],
                               app_repo=SimpleNamespace(worktrees=[]))
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(materialize, "_run_git", run)
    monkeypatch.setattr(materialize, "_capture_git", lambda *args, **kwargs: str(default))
    materialize.install_workspace_hooks(tmp_path, topology)
    assert any(command[-2:] == ["core.hooksPath", str(shared)] for command in calls)
    (default / "pre-push").write_text("custom\n")
    with pytest.raises(RuntimeError, match="unmanaged"):
        materialize.install_workspace_hooks(tmp_path, topology)


def test_bootstrap_root_allows_only_required_build_clone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "workspace"
    build_repo = root / "repos" / "emulebb-build"
    build_repo.mkdir(parents=True)
    monkeypatch.setattr(materialize, "build_repo_root", lambda: build_repo)

    materialize.assert_materialize_bootstrap_root(root)

    unexpected_repo = root / "repos" / "emulebb-tooling"
    unexpected_repo.mkdir()
    with pytest.raises(RuntimeError, match="Refusing populated root"):
        materialize.assert_materialize_bootstrap_root(root)


def test_bootstrap_root_rejects_unexpected_top_level_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "workspace"
    build_repo = root / "repos" / "emulebb-build"
    build_repo.mkdir(parents=True)
    (root / "notes.txt").write_text("not part of bootstrap\n", encoding="utf-8")
    monkeypatch.setattr(materialize, "build_repo_root", lambda: build_repo)

    with pytest.raises(RuntimeError, match="notes.txt"):
        materialize.assert_materialize_bootstrap_root(root)


def test_assert_clean_repo_rejects_local_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(materialize, "_capture_git", lambda *args, **kwargs: " M README.md\n")

    with pytest.raises(RuntimeError, match="local changes"):
        materialize.assert_clean_repo(tmp_path / "repo", "demo", tmp_path)


def test_optional_missing_branch_leaves_checkout_unchanged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, ...]] = []
    repo = ManagedRepo(
        name="optional-reference",
        url="https://example.invalid/optional-reference.git",
        relative_path="repos\\optional-reference",
        branch="main",
        branch_optional=True,
    )
    monkeypatch.setattr(materialize, "branch_ref_exists", lambda *args, **kwargs: False)
    monkeypatch.setattr(materialize, "assert_clean_repo", lambda *args, **kwargs: calls.append(args))

    materialize.ensure_managed_repo_branch(tmp_path, tmp_path / "optional-reference", repo)

    assert calls == []


def test_tag_checkout_is_detached_and_revision_verified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    expected_revision = "02db0d7faecfc377694ff6242bc23346185990ed"
    repo = ManagedRepo(
        name="amule-stable",
        url="https://github.com/amule-org/amule.git",
        relative_path="repos\\amule-stable",
        branch="3.0.1",
        checkout_mode="tag",
        expected_revision=expected_revision,
    )
    repo_path = tmp_path / "repos" / "amule-stable"
    native_calls: list[tuple[str, ...]] = []
    clean_calls: list[tuple[Path, str, Path]] = []
    monkeypatch.setattr(materialize, "branch_ref_exists", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(materialize, "assert_clean_repo", lambda *args: clean_calls.append(args))
    monkeypatch.setattr(
        materialize,
        "_run_git",
        lambda command, **_kwargs: native_calls.append(tuple(str(part) for part in command)),
    )
    monkeypatch.setattr(materialize, "_capture_git", lambda *_args, **_kwargs: expected_revision)

    materialize.ensure_managed_repo_tag(tmp_path, repo_path, repo)

    assert clean_calls == [(repo_path, "amule-stable", tmp_path)]
    assert native_calls == [("git", "-C", str(repo_path), "checkout", "--detach", "refs/tags/3.0.1")]


def test_tag_checkout_rejects_unexpected_revision(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = ManagedRepo(
        name="amule-stable",
        url="https://github.com/amule-org/amule.git",
        relative_path="repos\\amule-stable",
        branch="3.0.1",
        checkout_mode="tag",
        expected_revision="02db0d7faecfc377694ff6242bc23346185990ed",
    )
    monkeypatch.setattr(materialize, "branch_ref_exists", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(materialize, "assert_clean_repo", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(materialize, "_run_git", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(materialize, "_capture_git", lambda *_args, **_kwargs: "0" * 40)

    with pytest.raises(RuntimeError, match="expected 02db0d7"):
        materialize.ensure_managed_repo_tag(tmp_path, tmp_path / "repos" / "amule-stable", repo)


def test_print_repo_provenance_reports_head_and_branch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    calls: list[tuple[str, ...]] = []

    def fake_run_captured(command, **_kwargs):
        calls.append(tuple(str(part) for part in command))
        return "abc123\n" if command[-1] == "HEAD" else "main\n"

    monkeypatch.setattr(materialize, "_capture_git", fake_run_captured)

    materialize.print_repo_provenance(tmp_path, repo, "emulebb-build-tests")

    assert calls == [
        ("git", "-C", str(repo), "rev-parse", "HEAD"),
        ("git", "-C", str(repo), "branch", "--show-current"),
    ]
    assert "Managed repository 'emulebb-build-tests' at abc123 (main)." in capsys.readouterr().out


def test_compare_launcher_sync_removes_stale_generated_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "workspace"
    output = tmp_path / "output"
    monkeypatch.setattr(materialize, "resolve_required_workspace_roots", lambda: (root, output))
    compare_root = output / "tools/compare/workspace"
    stale_directory = compare_root / "retired-source"
    stale_directory.mkdir(parents=True)
    (compare_root / "retired-source-vs-main.cmd").write_text("stale\n", encoding="utf-8")
    (stale_directory / "retired-source-vs-main.cmd").write_text("stale\n", encoding="utf-8")
    preserved_file = compare_root / "README.txt"
    preserved_file.write_text("operator notes\n", encoding="utf-8")
    topology = WorkspaceTopology(
        profiles=("core",),
        root_directories=(),
        app_repo=AppRepo(
            name="emulebb",
            url="https://example.invalid/emulebb.git",
            relative_path="repos\\emulebb",
            branch="main",
        ),
        repos=(),
        analysis_repos=(),
        third_party_repos=(),
    )
    presets = (
        ComparePreset(
            key="emule-stock-vs-local-072-main",
            label="Stock eMule 0.72 vs local-072-main",
            category="Stock eMule 0.72 vs local",
            left_name="emule-stock",
            right_name="local-072-main",
        ),
    )
    monkeypatch.setattr("emule_workspace.setup_commands.compare_presets", lambda _root, _topology: presets)

    materialize.ensure_root_layout(root, canonical_topology(), "workspace")
    materialize.write_compare_launchers(root, topology, "workspace")
    materialize.log_line(root, "workspace", "Setup complete")
    assert {p.name for p in root.iterdir()} == {"repos", "workspaces", "AGENTS.md"}
    assert {p.name for p in (root / "workspaces/workspace").iterdir()} == {"app"}
    assert (output / "logs/setup/workspace" / materialize.SETUP_LOG_FILE_NAME).is_file()
    assert "python -B" in (compare_root / "open-compare-menu.cmd").read_text()

    assert not (compare_root / "retired-source-vs-main.cmd").exists()
    assert not stale_directory.exists()
    assert preserved_file.read_text(encoding="utf-8") == "operator notes\n"
    assert (compare_root / "open-compare-menu.cmd").is_file()
    assert (compare_root / "emule-stock-vs-local-072-main.cmd").is_file()


def test_seed_overlay_tracks_and_removes_stale_seed_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    topology = WorkspaceTopology(
        profiles=("core",),
        root_directories=(),
        app_repo=AppRepo(name="emulebb", url="https://example.invalid/emulebb.git", relative_path="repos\\emulebb", branch="main"),
        repos=(),
        analysis_repos=(),
        third_party_repos=(
            ManagedRepo(
                name="eMule-demo-lib",
                url="https://example.invalid/demo.git",
                relative_path="repos\\third_party\\eMule-demo-lib",
                branch="main",
            ),
        ),
    )
    root = tmp_path / "workspace"
    output_root = tmp_path / "output"
    output_root.mkdir(parents=True)
    monkeypatch.setenv("EMULEBB_WORKSPACE_ROOT", str(root))
    monkeypatch.setenv("EMULEBB_WORKSPACE_OUTPUT_ROOT", str(output_root))
    seed_root = tmp_path / "seed"
    source = seed_root / "eMule-demo-lib"
    checkout = root / "repos" / "third_party" / "eMule-demo-lib"
    staging = output_root / "artifacts/materialize/workspace"
    destination = staging / "seeds/eMule-demo-lib"
    source_file = source / "bin" / "seed.dll"
    source_file.parent.mkdir(parents=True)
    source_file.write_text("one\n", encoding="utf-8")
    preserved_file = checkout / "src" / "preserved.cpp"
    preserved_file.parent.mkdir(parents=True)
    preserved_file.write_text("keep\n", encoding="utf-8")

    materialize.overlay_seed_artifacts(root, topology, str(seed_root), "workspace")

    assert (destination / "bin" / "seed.dll").read_text(encoding="utf-8") == "one\n"
    assert (staging / "staged-seeds.json").is_file()
    assert not (checkout / "bin").exists()
    assert not (root / "workspaces" / "workspace" / "state" / "artifact-seed-overlays.json").exists()
    source_file.unlink()
    replacement_file = source / "include" / "seed.h"
    replacement_file.parent.mkdir(parents=True)
    replacement_file.write_text("#pragma once\n", encoding="utf-8")

    materialize.overlay_seed_artifacts(root, topology, str(seed_root), "workspace")

    assert not (destination / "bin" / "seed.dll").exists()
    assert (destination / "include" / "seed.h").read_text(encoding="utf-8") == "#pragma once\n"
    assert not (checkout / "include").exists()
    foreign = destination / "keep.txt"
    foreign.write_text("operator input")
    (source / "keep.txt").write_text("seed")
    with pytest.raises(RuntimeError, match="unowned seed file"):
        materialize.overlay_seed_artifacts(root, topology, str(seed_root), "workspace")
    assert foreign.read_text() == "operator input"
    assert preserved_file.read_text(encoding="utf-8") == "keep\n"


@pytest.mark.parametrize("name", ["amule", "ed2k-server"])
def test_sync_refuses_old_reference_origin_before_fetch(tmp_path, monkeypatch, name):
    repo = ManagedRepo(name=name, url="https://example.invalid/official.git", relative_path=name, branch="master")
    (tmp_path / name).mkdir()
    monkeypatch.setattr(materialize, "_capture_git", lambda *_args, **_kwargs: "https://example.invalid/fork.git")
    monkeypatch.setattr(materialize, "_run_git", lambda *_args, **_kwargs: pytest.fail("unexpected fetch"))
    with pytest.raises(RuntimeError, match="before synchronization"):
        materialize.ensure_repo_clone(tmp_path, repo)
