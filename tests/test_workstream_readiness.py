"""Validate a read-only qualification plan."""

import hashlib
import json
from types import SimpleNamespace

import pytest

from emule_workspace import workstream_readiness as plan
from emule_workspace.build import (
    ED2K_SERVER_BINARY,
    ED2K_SERVER_FORK_URL,
    ED2K_SERVER_LINUX_TARGET,
    ED2K_SERVER_MANAGED_BUILD,
    ED2K_SERVER_UPSTREAM_URL,
)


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


@pytest.mark.parametrize("paired", [True, False])
def test_unpaired_harness_blocks_only_native_tasks(readiness_inputs, monkeypatch, paired):
    layout, registration = readiness_inputs
    if not paired:
        del registration["repositories"]["emulebb-build-tests"]
    monkeypatch.setattr(plan, "_lan_problem", lambda **kwargs: None)
    monkeypatch.setattr(plan, "_amule_stage_problem", lambda layout: None)
    monkeypatch.setattr(plan, "_server_problem", lambda layout, server: None)
    monkeypatch.setattr(plan, "git", lambda path, *args: "a" * 40 if args[0] == "rev-parse" else "")
    monkeypatch.setattr(plan, "inspect_stage", lambda *args, **kwargs: {"files": {"regular": True, "diagnostics": True}})
    tasks = [("stage-regular", 1), ("rest-openapi", 1), ("native-sx2", 1), ("native-browse", 1)]
    result = plan.readiness(layout, OPTIONS, "fix-one", tasks, 420)
    stage, rest, matrix, browse = result["queue"]
    assert not result["blockers"] and stage["ready"] and rest["ready"]
    assert matrix["ready"] is paired
    for row in (matrix, browse):
        assert any("same registered workstream" in reason for reason in row["blockers"]) is not paired


def test_native_queue_requires_inherited_lan_input(monkeypatch):
    monkeypatch.delenv(plan.LAN_IP_ENV, raising=False)
    monkeypatch.delenv(plan.X_LOCAL_IP_ENV, raising=False)
    result, = plan._queue([("native-sx2", 15)], "fix-one", OPTIONS, 420, {"diagnostics"}, [])
    assert not result["ready"] and "explicit LAN input" in result["blockers"][0]
    monkeypatch.setenv(plan.X_LOCAL_IP_ENV, "192.168.1.100")
    monkeypatch.setattr(plan, "query_ipv4_candidates",
                        lambda: [{"ip_address": "192.168.1.100", "address_state": "4"}])
    result, = plan._queue([("native-sx2", 15)], "fix-one", OPTIONS, 420, {"diagnostics"}, [])
    assert result["ready"]

def test_native_sx2_waits_for_diagnostics_and_current_managed_server(tmp_path, monkeypatch):
    monkeypatch.setattr(plan, "_lan_problem", lambda **kwargs: None)
    server = tmp_path / "tools" / "ed2k-server" / ED2K_SERVER_BINARY
    tasks = plan.parse_queue(("stage-ed2k-server=10", "stage-diagnostics=15", "native-sx2=15"))
    staged, _, sx2 = plan._queue(tasks, "fix-one", OPTIONS, 420, {"regular"}, [], server=server,
                                 server_problem="Stale server receipt.", uses_managed_server_stage=True)
    assert staged["ready"] and staged["command"][4:6] == ["build", "ed2k-server"]
    assert sx2["blockers"] == [
        "Wait for the earlier eD2K server staging task to pass.",
        "Wait for the earlier diagnostics staging task to pass.",
    ]
    server_argument = sx2["command"].index("--ed2k-server-exe")
    assert sx2["command"][server_argument + 1] == str(server)
    *_, external = plan._queue(tasks, "fix-one", OPTIONS, 420, {"diagnostics"}, [], server=server,
                               server_problem="Stale server receipt.")
    assert external["blockers"] == ["Stale server receipt."]


def test_managed_server_preview_checks_recorded_revisions_and_digest(tmp_path, monkeypatch):
    layout = SimpleNamespace(output_root=tmp_path / "output", ed2k_server_repo_root=tmp_path / "source")
    server = layout.output_root / "ed2k-server" / ED2K_SERVER_BINARY
    server.parent.mkdir(parents=True)
    server.write_bytes(b"staged-server")
    fork, upstream = "a" * 40, "b" * 40
    queries = {
        ("rev-parse", "--verify", "refs/remotes/origin/HEAD^{commit}"): fork,
        ("rev-parse", "--verify", "refs/remotes/upstream/HEAD^{commit}"): upstream,
        ("merge-base", "--is-ancestor", upstream, fork): "",
    }
    monkeypatch.setattr(plan, "git", lambda path, *args: queries[args])
    receipt = {
        "schema": ED2K_SERVER_MANAGED_BUILD,
        "sourceUrl": ED2K_SERVER_FORK_URL,
        "sourceRevision": "c" * 40,
        "upstreamUrl": ED2K_SERVER_UPSTREAM_URL,
        "upstreamTip": upstream,
        "target": ED2K_SERVER_LINUX_TARGET,
        "binary": ED2K_SERVER_BINARY,
        "builderRevision": "d" * 40,
        "sha256": hashlib.sha256(server.read_bytes()).hexdigest(),
    }
    receipt_path = server.parent.parent / "build-receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    assert "does not match current sources" in plan._server_problem(layout, server)
    receipt["sourceRevision"] = fork
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    assert plan._server_problem(layout, server) is None
    server.write_bytes(b"different")
    assert "binary digest differs" in plan._server_problem(layout, server)


@pytest.fixture
def readiness_inputs(tmp_path, monkeypatch):
    values = {field: tmp_path / name for name, field in plan.CORE_REPOSITORY_FIELDS.items()}
    for path in values.values():
        path.mkdir()
    layout = SimpleNamespace(emule_workspace_root=tmp_path, output_root=tmp_path / "output",
                             output_tools_root=tmp_path / "output/tools", **values)
    registration = {"id": "fix-one", "repositories": {name: {} for name in plan.CORE_REPOSITORY_FIELDS}}
    monkeypatch.setattr(plan, "resolve_workstream", lambda *args, **kwargs: registration)
    monkeypatch.setattr(plan, "load_layout", lambda *args, **kwargs: layout)
    monkeypatch.setattr(plan, "apply_workstream_layout", lambda base, selection: base)
    monkeypatch.setattr(plan, "git", lambda path, *args:
                        "a" * 40 if args[0] == "rev-parse" else (" M example" if path.name.endswith("-tests") else ""))
    monkeypatch.setattr(plan, "rust_validation_tools", lambda *args: {})
    monkeypatch.setattr(plan, "inspect_stage", lambda *args, **kwargs: {"state": "missing", "files": {}})
    monkeypatch.setattr(plan, "_lock_status", lambda *args: {"state": "no-owner-record"})
    return layout, registration


def test_readiness_reports_dirty_companion_without_changing_worktrees(readiness_inputs):
    layout, _ = readiness_inputs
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
