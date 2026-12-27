"""Prove REST command/source admission without launching a daemon."""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import test_runs, workstreams
from emule_workspace.process import PythonInvocation


def selected_layout(tmp_path):
    workspace, output = tmp_path / "workspace", tmp_path / "output"
    source = workspace / "workspaces/agents/sample"
    rust, harness, tooling = (source / name for name in ("emulebb-rust", "emulebb-build-tests", "emulebb-tooling"))
    rust.mkdir(parents=True)
    script = harness / "scripts/rust-rest-openapi-ci.py"
    contract = tooling / "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
    for path in (script, contract):
        path.parent.mkdir(parents=True)
        path.write_text("fixture", encoding="utf-8")
    return SimpleNamespace(emule_workspace_root=workspace, output_root=output,
                           emulebb_rust_repo_root=rust, tests_repo_root=harness,
                           tooling_repo_root=tooling), script, contract


@pytest.mark.parametrize("registered", [False, True])
def test_rest_adapter_preserves_selected_sources_and_environment(tmp_path, monkeypatch, registered):
    layout, script, contract = selected_layout(tmp_path)
    environment = {"EMULEBB_WORKSPACE_ROOT": str(layout.emule_workspace_root),
                   "EMULEBB_WORKSPACE_OUTPUT_ROOT": str(layout.output_root),
                   "CARGO_TARGET_DIR": str(layout.output_root / "builds/rust/target"),
                   "X_LOCAL_IP": "127.0.0.1", "lock-fixture": "delegated"}
    original = os.environ.copy()
    monkeypatch.setattr(test_runs, "_workspace_env", lambda selected: environment)
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: PythonInvocation(Path("selected-python")))
    selection = []
    def resolve(root, output, *, repo):
        selection.append((root, output, repo))
        return {"id": "sample"} if registered else None
    monkeypatch.setattr(workstreams, "resolve_workstream", resolve)
    calls = []
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kwargs: calls.append((command, kwargs)))
    test_runs.invoke_rust_rest_openapi(layout)
    expected = ["selected-python", "-B", str(script), "--rust-repo", str(layout.emulebb_rust_repo_root),
                "--openapi-contract", str(contract)] + (["--registered-stage"] if registered else [])
    assert calls == [(expected, {"label": "Rust REST/OpenAPI conformance", "cwd": layout.tests_repo_root,
                                "env": environment})]
    assert selection == [(layout.emule_workspace_root, layout.output_root, layout.emulebb_rust_repo_root)]
    assert os.environ == original


@pytest.mark.parametrize("missing", ["rust", "script", "contract", "outside"])
def test_rest_adapter_rejects_invalid_source_before_launch(tmp_path, monkeypatch, missing):
    layout, script, contract = selected_layout(tmp_path)
    if missing == "rust":
        layout.emulebb_rust_repo_root = None
    elif missing == "outside":
        layout.tests_repo_root = tmp_path / "unowned-harness"
    else:
        (script if missing == "script" else contract).unlink()
    monkeypatch.setattr(test_runs, "run_native", lambda *args, **kwargs:
                        pytest.fail("invalid source reached persisted campaign launch"))
    with pytest.raises(RuntimeError):
        test_runs.invoke_rust_rest_openapi(layout)


def test_rest_adapter_propagates_campaign_failure(tmp_path, monkeypatch):
    layout, _, _ = selected_layout(tmp_path)
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "sample"})
    monkeypatch.setattr(test_runs, "_workspace_env", lambda selected: {})
    def fail(*args, **kwargs):
        raise RuntimeError("persisted campaign failed")
    monkeypatch.setattr(test_runs, "run_native", fail)
    with pytest.raises(RuntimeError, match="persisted campaign failed"):
        test_runs.invoke_rust_rest_openapi(layout)


def test_registered_network_adapters_use_selected_harness_and_private_vpn_inputs(tmp_path, monkeypatch):
    from types import SimpleNamespace

    layout, _, _ = selected_layout(tmp_path)
    script = layout.tests_repo_root / "scripts/smoke-rust-windows-vpn.py"
    script.touch()
    nat_script = layout.tests_repo_root / "scripts/smoke-rust-nat-lease.py"
    nat_script.touch()
    inputs = tmp_path / "private.json"
    inputs.touch()
    in_workspace = layout.emule_workspace_root / "private.json"
    in_workspace.touch()
    monkeypatch.setattr(test_runs, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "sample"})
    monkeypatch.setattr(test_runs, "_workspace_env", lambda selected: {"X_LOCAL_IP": "192.0.2.10"})
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: PythonInvocation(Path("selected-python")))
    calls = []
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kwargs: calls.append((command, kwargs)))
    with pytest.raises(RuntimeError, match="outside the workspace"):
        test_runs.invoke_rust_windows_vpn(layout, inputs=in_workspace, transition_timeout=20)
    assert calls == []
    test_runs.invoke_rust_windows_vpn(layout, inputs=inputs, transition_timeout=20)
    assert calls == [([
        "selected-python", "-B", str(script), "--rust-repo", str(layout.emulebb_rust_repo_root),
        "--inputs", str(inputs), "--transition-timeout", "20",
    ], {
        "label": "Rust Windows VPN wire qualification", "cwd": layout.tests_repo_root,
        "env": {"X_LOCAL_IP": "192.0.2.10"},
    })]
    calls.clear()
    test_runs.invoke_rust_nat_lease(layout)
    assert calls == [([
        "selected-python", "-B", str(nat_script), "--rust-repo", str(layout.emulebb_rust_repo_root),
    ], {
        "label": "Rust NAT-PMP lease qualification", "cwd": layout.tests_repo_root,
        "env": {"X_LOCAL_IP": "192.0.2.10"},
    })]
    calls.clear()
    test_runs.invoke_rust_nat_lease(layout, gluetun_control=True)
    assert calls == [([
        "selected-python", "-B", str(nat_script), "--rust-repo", str(layout.emulebb_rust_repo_root),
        "--gluetun-control",
    ], {
        "label": "Rust Gluetun control qualification", "cwd": layout.tests_repo_root,
        "env": {"X_LOCAL_IP": "192.0.2.10"},
    })]


@pytest.mark.parametrize("case", ["preflight", "workload", "preflight-only", "changed", "unregistered", "wrong"])
def test_armv7_resource_distinguishes_media_from_workload(tmp_path, monkeypatch, case):
    import json

    from emule_workspace import local_checks

    layout, _, _ = selected_layout(tmp_path)
    layout.build_repo_root = layout.tests_repo_root.parent / "emulebb-build"
    layout.build_repo_root.mkdir()
    layout.output_root.mkdir(exist_ok=True)
    archive = layout.output_root / "armv7.tar.zst"
    inputs = layout.output_root / "armv7-inputs.json"
    archive.touch()
    inputs.touch()
    call_count = 0
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *a, **k: None if case == "unregistered" else {})
    monkeypatch.setattr(test_runs, "_workspace_env", lambda selected: {"held": "1"})
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: PythonInvocation(Path("selected-python")))

    def snapshot(sources, *, clean):
        assert clean and len(sources) == 4
        revision = "9" if case == "changed" and call_count else "3"
        return {name: {"revision": revision * 40} for name in sources}

    def run(command, *, cwd, env, **_):
        nonlocal call_count
        call_count += 1
        assert cwd == layout.tests_repo_root and env == {"held": "1"}
        assert "emule_test_harness.armv7_local_resource" in command
        assert command[command.index("--source-sha") + 1] == "3" * 40
        assert ("--preflight" in command) == (case == "preflight")
        report = layout.output_root / "reports/armv7-local" / command[command.index("--run-id") + 1]
        (report / "preflight.json").write_text(json.dumps({
            "status": "verified", "inputsSha256": "6" * 64, "mediaSha256": "4" * 64,
        }))
        if case not in ("preflight", "preflight-only"):
            (report / "runtime").mkdir()
            (report / "runtime/resource-regression.json").write_text(json.dumps({
                "status": "passed", "hostLifecycleVerified": True,
                "mediaReceiptSha256": ("0" if case == "wrong" else "4") * 64,
                "packageSha256": "7" * 64, "manifestSha256": "8" * 64,
            }))

    monkeypatch.setattr(local_checks, "_source_snapshot", snapshot)
    monkeypatch.setattr(test_runs, "run_native", run)

    def prove():
        return test_runs.invoke_rust_armv7_resource(
            layout, archive=archive, archive_sha256="7" * 64, manifest_sha256="8" * 64,
            inputs=inputs, inputs_sha256="6" * 64, preflight=case == "preflight",
        )

    if case in ("preflight", "workload"):
        result = json.loads((prove() / "sources.json").read_bytes())
        assert result["status"] == "passed" and result["preflightOnly"] == (case == "preflight")
        assert result["publicationEligible"] is False
    else:
        with pytest.raises((RuntimeError, FileNotFoundError)):
            prove()
    assert call_count == int(case != "unregistered")

@pytest.mark.parametrize("action,replay", [
    ("describe", None), ("prepare", None), ("run", None), ("run", "verified-run"), ("offerfiles-scale", None),
])
def test_shared_library_adapter_uses_selected_script_and_bounded_source_payload(tmp_path, monkeypatch, action, replay):
    from emule_workspace import local_checks

    layout, _, _ = selected_layout(tmp_path)
    layout.build_repo_root = layout.tests_repo_root.parent / "emulebb-build"
    script = layout.tests_repo_root / "scripts/rust-shared-library-io.py"
    script.write_text("fixture", encoding="utf-8")
    sources = []
    snapshot = {"emulebb-rust": {"revision": "selected-revision"}}

    def source_snapshot(selected, *, clean):
        assert clean
        sources.append(selected)
        return snapshot

    monkeypatch.setattr(local_checks, "_source_snapshot", source_snapshot)
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "sample"})
    environment = {"fixture-lock": "held", "X_LOCAL_IP": "192.0.2.10"}
    monkeypatch.setattr(test_runs, "_workspace_env", lambda *args: environment)
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: PythonInvocation(Path("selected-python")))
    calls = []
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kwargs: calls.append((command, kwargs)))
    options = SimpleNamespace(configuration="Release", platform="x64")
    server = layout.output_root / "tools/ed2k-server/bin/ed2k-server"
    verified = []
    monkeypatch.setattr(test_runs, "staged_ed2k_server_root", lambda _: server.parent.parent)
    monkeypatch.setattr(test_runs, "resolve_current_ed2k_server", lambda _: "e" * 40)
    monkeypatch.setattr(test_runs, "verify_managed_ed2k_server",
                        lambda path, *, upstream_tip: verified.append((path, upstream_tip)))
    resume = "20261224T004412Z-13248" if action == "offerfiles-scale" else None
    test_runs.invoke_rust_shared_library_io(layout, options, action=action, watcher_replay_from=replay,
                                            resume_run_id=resume)
    expected = ["selected-python", "-B", str(script), "--rust-repo", str(layout.emulebb_rust_repo_root),
                "--registered-stage", action]
    if action == "offerfiles-scale":
        assert verified == [(server, "e" * 40)]
        expected += ["--lan-bind-addr", "192.0.2.10", "--ed2k-server-exe", str(server)]
        expected += ["--resume-run-id", resume]
    else:
        assert not verified
    if action in {"run", "offerfiles-scale"}:
        expected += ["--timeout-seconds", "7200.0", "--poll-seconds", "2.0"]
        if replay is not None:
            expected += ["--watcher-replay-from", replay]
    assert calls == [(expected, {"label": "Rust shared-library I/O", "cwd": layout.tests_repo_root,
                                "env": environment})]
    assert len(sources) == 2
    assert all(source["emulebb-build"] == layout.build_repo_root for source in sources)
    reports = list(layout.output_root.rglob("sources.json"))
    assert len(reports) == (0 if action == "describe" else 1)
    if reports:
        import json
        receipt = json.loads(reports[0].read_text())
        assert receipt["sources"] == snapshot and receipt["status"] == "passed"
        assert receipt.get("resumeRunId") == resume


@pytest.mark.parametrize("action,run_id", [
    ("run", "20261224T004412Z-13248"), ("offerfiles-scale", "../profile"),
    ("prepare", "20261224T004412Z-13248"), ("offerfiles-scale", "offline"),
])
def test_only_an_owned_scale_identifier_can_select_a_checkpoint(action, run_id):
    with pytest.raises(ValueError, match="retained scale run ID"):
        test_runs.invoke_rust_shared_library_io(SimpleNamespace(), SimpleNamespace(),
                                               action=action, resume_run_id=run_id)


def test_shared_library_adapter_rejects_source_changes(tmp_path, monkeypatch):
    from emule_workspace import local_checks

    layout, _, _ = selected_layout(tmp_path)
    layout.build_repo_root = layout.tests_repo_root.parent / "emulebb-build"
    (layout.tests_repo_root / "scripts/rust-shared-library-io.py").write_text("fixture", encoding="utf-8")
    snapshots = iter(({"revision": "before"}, {"revision": "after"}))
    monkeypatch.setattr(local_checks, "_source_snapshot", lambda *args, **kwargs: next(snapshots))
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "sample"})
    monkeypatch.setattr(test_runs, "_workspace_env", lambda *args: {})
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: PythonInvocation(Path("selected-python")))
    monkeypatch.setattr(test_runs, "run_native", lambda *args, **kwargs: None)
    with pytest.raises(RuntimeError, match="sources changed"):
        test_runs.invoke_rust_shared_library_io(layout, SimpleNamespace(), action="run")
