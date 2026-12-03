"""Validate a read-only qualification plan."""

from types import SimpleNamespace

import pytest

from emule_workspace import workstream_readiness as plan


OPTIONS = SimpleNamespace(workspace_name="workspace", configuration="Release", platform="x64")


def test_queue_budget_and_missing_runtime_are_separate():
    values = ("stage-regular=30", "rest-openapi=15", "stage-diagnostics=400")
    queue = plan._queue(plan.parse_queue(values), "fix-one", OPTIONS, 420, set(), [])
    assert queue[0]["ready"]
    assert queue[1]["blockers"] == ["Wait for the earlier regular staging task to pass."]
    assert queue[2]["blockers"] == ["Cumulative estimate exceeds the available time."]
    assert queue[1]["command"] == ["python", "-B", "-m", "emule_workspace", "test", "rust-rest-openapi",
                                    "--config", "Release", "--platform", "x64", "--workspace-name", "workspace",
                                    "--workstream", "fix-one"]
    with pytest.raises(ValueError, match="Expected TASK=MINUTES"):
        plan.parse_queue(("shell=12",))


def test_native_queue_requires_inherited_lan_input(monkeypatch):
    monkeypatch.delenv(plan.LAN_IP_ENV, raising=False)
    monkeypatch.delenv(plan.X_LOCAL_IP_ENV, raising=False)
    result, = plan._queue([("native-sx2", 15)], "fix-one", OPTIONS, 420, {"regular"}, [])
    assert not result["ready"] and "explicit LAN input" in result["blockers"][0]
    monkeypatch.setenv(plan.X_LOCAL_IP_ENV, "192.168.1.100")
    monkeypatch.setattr(plan, "query_ipv4_candidates",
                        lambda: [{"ip_address": "192.168.1.100", "address_state": "4"}])
    result, = plan._queue([("native-sx2", 15)], "fix-one", OPTIONS, 420, {"regular"}, [])
    assert result["ready"]


def test_readiness_reports_dirty_companion_without_changing_worktrees(tmp_path, monkeypatch):
    values = {field: tmp_path / name for name, field in plan.CORE_REPOSITORY_FIELDS.items()}
    for path in values.values():
        path.mkdir()
    layout = SimpleNamespace(emule_workspace_root=tmp_path, output_root=tmp_path / "output", **values)
    registration = {"id": "fix-one", "repositories": {name: {} for name in plan.CORE_REPOSITORY_FIELDS}}
    monkeypatch.setattr(plan, "resolve_workstream", lambda *args, **kwargs: registration)
    monkeypatch.setattr(plan, "load_layout", lambda *args, **kwargs: layout)
    monkeypatch.setattr(plan, "apply_workstream_layout", lambda base, selection: base)
    monkeypatch.setattr(plan, "git", lambda path, *args:
                        "a" * 40 if args[0] == "rev-parse" else (" M example" if path.name.endswith("-tests") else ""))
    monkeypatch.setattr(plan, "rust_validation_tools", lambda *args: {})
    monkeypatch.setattr(plan, "inspect_stage", lambda *args, **kwargs: {"state": "missing", "files": {}})
    monkeypatch.setattr(plan, "_lock_status", lambda *args: {"state": "no-owner-record"})
    result = plan.readiness(layout, OPTIONS, "fix-one", [("stage-regular", 30)], 420)
    assert result["sources"]["emulebb-build-tests"]["dirty"]
    assert result["queue"][0]["blockers"] == ["Selected repository has uncommitted changes: emulebb-build-tests."]
    assert result["runtime"]["missingFlavors"] == ["diagnostics", "regular"]
    assert not layout.output_root.exists()


def test_optional_overnight_tasks_show_required_inputs_and_exact_flags(tmp_path, monkeypatch):
    monkeypatch.setattr(plan, "_lan_problem", lambda **kwargs: None)
    monkeypatch.setenv(plan.X_LOCAL_IP_ENV, "192.168.1.100")
    tasks = plan.parse_queue((
        "stage-amule=45", "native-browse-automatic=15", "native-browse-disconnected=15",
        "resource-512m-fixed=90", "resource-larger-candidate-eight=150",
    ))
    server = tmp_path / "ed2k-server"
    archive = tmp_path / "qualification.tar.zst"
    queue = plan._queue(tasks, "fix-one", OPTIONS, 420, {"regular", "diagnostics"}, [],
                        server=server, server_problem="Managed fixture receipt missing.",
                        archive=archive, archive_problem="Qualification manifest missing.")
    _, automatic, disconnected, low, larger = queue
    assert automatic["command"][5:9] == ["rust-native-peer-browse", "--automatic", "--ed2k-server-exe", str(server)]
    assert "--disconnected" in disconnected["command"] and not disconnected["ready"]
    assert "Managed fixture receipt missing." in automatic["blockers"]
    assert low["command"][5:12] == ["rust-library-container", "--library-files", "50000", "--persistence-policy",
                                     "fixed", "--archive", str(archive)]
    assert larger["blockers"] == ["Qualification manifest missing."]
    assert "--larger-host" in larger["command"] and "--platform" not in larger["command"]
