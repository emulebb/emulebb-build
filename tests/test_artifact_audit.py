from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from click.testing import CliRunner

from emule_workspace import artifact_audit, cli


def test_artifact_audit_flags_repo_local_build_outputs(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    leak = write_file(layout.emule_workspace_root / "repos" / "third_party" / "emulebb-cryptopp" / "x64" / "Output" / "Release" / "cryptlib.lib")
    cache = write_file(layout.build_repo_root / "__pycache__" / "module.pyc")
    source = write_file(layout.emule_workspace_root / "repos" / "third_party" / "emulebb-zlib" / "README.md")

    findings = artifact_audit.audit_workspace_artifacts(layout)

    assert leak in {finding.path for finding in findings}
    assert cache.parent in {finding.path for finding in findings}
    assert source not in {finding.path for finding in findings}


def test_workspace_boundary_accepts_only_owned_paths(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    for path in ("AGENTS.md", "workspace.props", "workspaces/workspace/deps.json",
                 "workspaces/workspace/repo-roles.json", artifact_audit.INVENTORY):
        write_file(tmp_path / path)
    assert not artifact_audit.audit_workspace_artifacts(layout)
    loose = {write_file(tmp_path / name) for name in (
        "package.json", "repos/forgotten.log", "workspaces/.local/vm-lab/old.json",
        "workspaces/workspace/leftover", "workspaces/workspace/app/debug.txt")}
    for directory in ("workspaces/agents/retired", "repos/third_party/unknown", "archives"):
        (tmp_path / directory).mkdir(parents=True)
        loose.add(tmp_path / directory)
    assert {f.path for f in artifact_audit.audit_workspace_artifacts(layout)} == loose
    assert all(path.exists() for path in loose)


def test_license_extension_is_not_a_library(tmp_path: Path) -> None:
    license_file = tmp_path / "repos/amule/packaging/licenses/gettext/COPYING.LIB"
    assert not artifact_audit._is_generated_file(license_file, tmp_path)
    assert artifact_audit._is_generated_file(tmp_path / "COPYING.LIB", tmp_path)


def test_git_record_ownership_and_external_reporting(tmp_path: Path, monkeypatch, capsys) -> None:
    layout = make_layout(tmp_path / "source")
    builder, tooling = layout.build_repo_root, layout.tooling_repo_root
    for repo in (builder, tooling):
        (repo / ".git").mkdir(parents=True)
    external = tmp_path / "other checkout"
    stale = tmp_path / "old path"
    marker = write_file(external / "ignored.exe")

    def inventory(repo, *args, reject_warnings):
        assert reject_warnings
        assert repo in (builder, tooling)
        if args[0] == "ls-files":
            return ""
        assert args == ("worktree", "list", "--porcelain", "-z")
        records = f"worktree {repo}\0HEAD abc\0\0"
        if repo == builder:
            records += (f"worktree {tooling}\0HEAD abc\0\0worktree {external}\0HEAD abc\0\0"
                        f"worktree {stale}\0prunable gitdir missing\0\0")
        return records

    monkeypatch.setattr(artifact_audit, "_git", inventory)
    findings = artifact_audit.audit_workspace_artifacts(layout)
    assert {finding.path for finding in findings} == {external, stale, tooling}
    assert all(finding.kind == "worktree" and builder.name in finding.reason for finding in findings)
    artifact_audit.print_artifact_audit(layout, findings)
    assert str(external) in capsys.readouterr().out
    assert marker.exists() and not stale.exists()


def test_present_checkout_requires_live_record_in_its_owner(tmp_path: Path, monkeypatch) -> None:
    anchor, app = tmp_path / "seed", tmp_path / "app"
    owners = {anchor: anchor, app: anchor}
    records = f"worktree {anchor}\0HEAD abc\0\0"
    monkeypatch.setattr(artifact_audit, "_git", lambda *args, **kwargs: records)
    assert not list(artifact_audit._audit_worktrees(owners, {anchor}))
    assert [f.path for f in artifact_audit._audit_worktrees(owners, set(owners))] == [app]
    records += f"worktree {app}\0HEAD abc\0\0"
    assert [f.path for f in artifact_audit._audit_worktrees(owners, {anchor})] == [app]
    assert not list(artifact_audit._audit_worktrees(owners, set(owners)))


def test_audit_artifacts_command_fails_on_findings(tmp_path: Path, monkeypatch) -> None:
    layout = make_layout(tmp_path)
    write_file(layout.emule_workspace_root / "workspaces" / "workspace" / "app" / "emulebb-main" / "srchybrid" / "x64" / "Release" / "emulebb.exe")
    monkeypatch.setenv("EMULEBB_WORKSPACE_ROOT", str(layout.emule_workspace_root))
    layout.output_root.mkdir(parents=True)
    monkeypatch.setenv("EMULEBB_WORKSPACE_OUTPUT_ROOT", str(layout.output_root))
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: layout)

    result = CliRunner().invoke(cli.main, ["audit-artifacts"])

    assert result.exit_code != 0
    assert "Workspace artifact audit failed." in result.output


def write_file(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x")
    return path


def make_layout(tmp_path: Path):
    workspace_root = tmp_path / "workspaces" / "workspace"
    output_root = tmp_path.parent / f"{tmp_path.name}-output"
    return SimpleNamespace(
        emule_workspace_root=tmp_path,
        output_root=output_root,
        output_tmp_root=output_root / "tmp",
        workspace_root=workspace_root,
        build_repo_root=tmp_path / "repos" / "emulebb-build",
        tests_repo_root=tmp_path / "repos" / "emulebb-build-tests",
        tooling_repo_root=tmp_path / "repos" / "emulebb-tooling",
        output_third_party_build_root=output_root / "builds" / "third_party",
        dependencies=(),
        app_variants=(),
    )
