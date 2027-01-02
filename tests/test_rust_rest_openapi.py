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


@pytest.mark.parametrize("drift", [False, True])
def test_clippy_uses_selected_locked_ci_gate_without_staging_runtime(tmp_path, monkeypatch, drift):
    from emule_workspace import build_capacity, local_checks

    layout, _, _ = selected_layout(tmp_path)
    layout.build_repo_root = layout.tests_repo_root.parent / "emulebb-build"
    layout.build_repo_root.mkdir()
    gate = layout.emulebb_rust_repo_root / "tools/rust_quality_gate.py"
    gate.parent.mkdir()
    gate.write_text("fixture", encoding="utf-8")
    events = []

    def snapshot(sources, *, clean):
        assert clean and sources == {"emulebb-build": layout.build_repo_root, "emulebb-tooling": layout.tooling_repo_root,
                                     "emulebb-rust": layout.emulebb_rust_repo_root, "emulebb-build-tests": layout.tests_repo_root}
        events.append("snapshot")
        return {"revision": "changed" if drift and len(events) > 1 else "initial"}

    monkeypatch.setattr(local_checks, "_source_snapshot", snapshot)
    monkeypatch.setattr(test_runs, "_workspace_env", lambda _: {"delegation": "owner"})
    monkeypatch.setattr(build_capacity, "limit_native_jobs", lambda env: env.update(CARGO_BUILD_JOBS="2"))
    monkeypatch.setattr(test_runs, "ensure_rust_source_cache",
                        lambda selected, *, prefetch: events.append((selected, prefetch)))
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: PythonInvocation(Path("selected-python")))
    monkeypatch.setattr(test_runs, "run_native", lambda command, **opts: events.append((command, opts)))
    if drift:
        with pytest.raises(RuntimeError, match="sources changed"):
            test_runs.invoke_rust_clippy(layout)
    else:
        test_runs.invoke_rust_clippy(layout)
    assert events == ["snapshot", (layout, True),
                      (["selected-python", "-B", str(gate), "clippy"],
                       {"cwd": layout.emulebb_rust_repo_root, "label": "Rust workspace Clippy",
                        "env": {"delegation": "owner", "CARGO_BUILD_JOBS": "2"}}), "snapshot"]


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


@pytest.mark.parametrize("failure", [None, "stage", "channel", "revision", "fixture", "pytest", "verify"])
def test_profile_imports_require_verified_stage_and_complete_windows_matrix(tmp_path, monkeypatch, failure):
    import json
    from emule_workspace import rust_runtime_stage

    layout, _, _ = selected_layout(tmp_path)
    rust, harness = layout.emulebb_rust_repo_root, layout.tests_repo_root
    verifier, suite = rust / "tools/nightly_release.py", harness / "tests/python/test_profile_import_job.py"
    for path in (verifier, suite):
        path.parent.mkdir(parents=True)
        path.touch()
    (rust / "Cargo.toml").write_text('[workspace.package]\nversion = "1.2.3"\n', encoding="utf-8")
    stage = {"workstream": "sample", "target": "x86_64-pc-windows-msvc",
             "source": {"revision": "a" * 40}, "executable": "selected-client.exe"}
    def version(command, **kwargs):
        assert command == [stage["executable"], "--version"]
        channel = "development" if failure == "channel" else "stable"
        revision = ("b" if failure == "revision" else "a") * 40
        return SimpleNamespace(stdout=f"emulebb-rust 1.2.3 ({channel}; x64; {revision})\n")
    monkeypatch.setattr(test_runs, "subprocess", SimpleNamespace(run=version))
    events = []
    def check(step):
        events.append(step)
        if failure == step:
            raise RuntimeError(f"{step} failed")

    def verify(selected):
        assert selected is layout
        check("stage")
        return stage
    monkeypatch.setattr(rust_runtime_stage, "verify_stage", verify)
    monkeypatch.setattr(test_runs, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(test_runs, "_workspace_env", lambda selected: {"lock-fixture": "delegated"})
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: PythonInvocation(Path("python")))
    monkeypatch.setenv("EMULEBB_IMPORT_TEST_WINDOWS_ZIP", "unrelated.zip")
    files = {}
    def run(command, *, cwd, env, **kwargs):
        assert env["lock-fixture"] == "delegated" and env["PYTHONDONTWRITEBYTECODE"] == "1"
        assert command[:2] == ["python", "-B"]
        if "profile-upgrade-fixture" in command:
            assert command[2:5] == [str(verifier), "profile-upgrade-fixture", "--output"] and cwd == rust
            files["zip"] = Path(command[-1])
            assert files["zip"].is_relative_to(layout.output_root / "tmp")
            files["zip"].touch()
            check("fixture")
        elif "pytest" in command:
            assert command[2:9] == ["-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", "native"]
            assert command[-1] == f"{suite}::test_operator_import_reuses_shareddir_hashes_with_existing_profile"
            assert cwd == harness and env["EMULEBB_IMPORT_TEST_BINARY"] == stage["executable"]
            assert env["EMULEBB_IMPORT_TEST_WINDOWS_ZIP"] == ""
            assert env["EMULEBB_IMPORT_TEST_PREVIOUS_WINDOWS_ZIP"] == files["zip"]
            files["report"] = Path(command[command.index("--junitxml") + 1])
            assert files["report"].is_relative_to(layout.output_root / "reports/local-check/emulebb-build")
            files["report"].touch()
            check("pytest")
        else:
            assert cwd == rust
            assert command[2:] == [str(verifier), "verify-windows-profile-imports",
                                   "--report", str(files["report"]), "--source-root", str(rust)]
            check("verify")

    monkeypatch.setattr(test_runs, "run_native", run)
    steps = ["stage", "fixture", "pytest", "verify"]
    if failure in {"channel", "revision"}:
        with pytest.raises(RuntimeError, match="--stable-rehearsal"):
            test_runs.invoke_rust_profile_imports(layout)
        assert not layout.output_root.exists()
        steps = ["stage"]
    elif failure:
        with pytest.raises(RuntimeError, match=f"{failure} failed"):
            test_runs.invoke_rust_profile_imports(layout)
        steps = steps[:steps.index(failure) + 1]
    else:
        test_runs.invoke_rust_profile_imports(layout)
    assert events == steps
    assert os.environ["EMULEBB_IMPORT_TEST_WINDOWS_ZIP"] == "unrelated.zip"
    if "zip" in files:
        assert not files["zip"].parent.exists()
        assert files["zip"].parent.parent.exists() is bool(failure)
    if "report" in files:
        assert files["report"].is_file()
        assert json.loads(files["report"].with_name("stage.json").read_text(encoding="utf-8")) == stage


@pytest.mark.parametrize("fault", [None, "pytest", "missing", "duplicate", "xml", "sourceSha",
                                   "target", "executableSha256", "publicationEligible"])
def test_packet_diagnostics_control_requires_stage_bound_evidence(tmp_path, monkeypatch, fault):
    import json
    from emule_workspace import rust_runtime_stage

    layout, _, _ = selected_layout(tmp_path)
    suite = layout.tests_repo_root / "tests/python/test_smoke_rust_release_package.py"
    suite.parent.mkdir(parents=True)
    suite.touch()
    stage = {"workstream": "sample", "target": "native", "source": {"revision": "a" * 40},
             "executable": "diagnostics", "files": [{"path": "bin/regular", "sha256": "b" * 64},
                                                    {"path": "bin/diagnostics", "sha256": "c" * 64}]}
    proof = {"publicationEligible": False, "sourceSha": "a" * 40, "target": "native", "executableSha256": "c" * 64}
    if fault in proof:
        proof[fault] = 0 if fault == "publicationEligible" else "wrong"

    def verify(selected, *, diagnostics):
        assert selected is layout and diagnostics is True
        return stage

    def run(command, *, cwd, env, **kwargs):
        assert cwd == layout.tests_repo_root and env["PYTHONDONTWRITEBYTECODE"] == "1"
        assert command[:10] == ["python", "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", "native", "-s"]
        assert command[-1] == f"{suite}::test_staged_packet_diagnostics_fails_public_package_check"
        base = Path(command[command.index("--basetemp") + 1])
        assert base.parent == env["TEMP"] == env["TMP"] == env["TMPDIR"]
        assert base.is_relative_to(layout.output_root / "tmp/local-check")
        if fault == "pytest":
            raise RuntimeError("pytest failed")
        if fault != "xml":
            Path(command[command.index("--junitxml") + 1]).write_text("<testsuite/>", encoding="utf-8")
        if fault != "missing":
            for index in range(2 if fault == "duplicate" else 1):
                folder = base / f"test_control{index}"
                folder.mkdir(parents=True)
                (folder / "diagnostics-control.json").write_text(json.dumps(proof), encoding="utf-8")

    monkeypatch.setattr(rust_runtime_stage, "verify_stage", verify)
    monkeypatch.setattr(test_runs, "_workspace_env", lambda selected: {})
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: PythonInvocation(Path("python")))
    monkeypatch.setattr(test_runs, "run_native", run)
    if fault:
        with pytest.raises(RuntimeError, match="pytest failed|[Dd]iagnostics control"):
            test_runs.invoke_rust_packet_diagnostics_control(layout)
    else:
        test_runs.invoke_rust_packet_diagnostics_control(layout)
    reports, = (layout.output_root / "reports/local-check/emulebb-build").iterdir()
    assert (layout.output_root / "tmp/local-check" / reports.name).exists() is bool(fault)
    receipt = reports / "diagnostics-control.json"
    if fault:
        assert not receipt.exists()
    else:
        assert json.loads(receipt.read_bytes()) == proof
        assert (reports / "diagnostics-control.xml").is_file()


def test_port_restart_selects_current_linux_reader_only_when_requested(tmp_path, monkeypatch):
    layout, _, _ = selected_layout(tmp_path)
    layout.amule_repo_root = tmp_path / "amule"
    options = object()
    revision = "a3" * 20
    events = []
    monkeypatch.setattr(test_runs, "_verify_live_rust_stage", lambda selected, *, linux:
                        events.append(("verify", selected, linux)))
    monkeypatch.setattr(test_runs, "fetch_current_amule_revision", lambda path:
                        events.append(("current", path)) or revision)
    monkeypatch.setattr(test_runs, "_ensure_amule_stage", lambda selected, opts, pin, *, linux:
                        events.append(("stage", selected, opts, pin, linux)))
    monkeypatch.setattr(test_runs, "_invoke_registered_rust_network", lambda selected, script, label, *args:
                        events.append(("run", selected, script, *args)))
    with pytest.raises(ValueError, match="requires port restart"):
        test_runs.invoke_rust_nat_lease(layout, cached_reader_options=options)
    with pytest.raises(ValueError, match="separate isolated guest"):
        test_runs.invoke_rust_nat_lease(layout, port_restart=True, cached_reader_options=options, gateway_restart="both")
    assert not events
    call = ("run", layout, "smoke-rust-nat-lease.py", "--port-restart")
    test_runs.invoke_rust_nat_lease(layout, port_restart=True)
    assert events == [call]
    events.clear()
    test_runs.invoke_rust_nat_lease(layout, port_restart=True, cached_reader_options=options)
    assert events == [
        ("verify", layout, True), ("current", layout.amule_repo_root),
        ("stage", layout, options, revision, True), (*call, "--amule-revision", revision),
    ]


def test_registered_network_adapters_use_selected_harness_and_private_vpn_inputs(tmp_path, monkeypatch):
    from types import SimpleNamespace

    layout, _, _ = selected_layout(tmp_path)
    script = layout.tests_repo_root / "scripts/smoke-rust-windows-vpn.py"
    script.touch()
    nat_script = layout.tests_repo_root / "scripts/smoke-rust-nat-lease.py"
    nat_script.touch()
    recheck = layout.tests_repo_root / "scripts/local-ed2k-server-state-campaign.py"
    recheck.touch()
    wait_script = layout.tests_repo_root / "scripts/rust-upload-wait-recovery.py"
    wait_script.touch()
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
    test_runs.invoke_rust_upload_wait_recovery(layout)
    assert calls == [([
        "selected-python", "-B", str(wait_script), "--rust-repo", str(layout.emulebb_rust_repo_root),
    ], {
        "label": "Rust upload wait recovery", "cwd": layout.tests_repo_root,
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
    with pytest.raises(ValueError, match="server commit"):
        test_runs.invoke_rust_server_admission(layout, server_revision="abcd0123")
    assert calls == []
    test_runs.invoke_rust_server_admission(layout, server_revision="d3" * 20)
    assert calls[0][0] == ["selected-python", "-B", str(recheck), "--rust-repo",
                           str(layout.emulebb_rust_repo_root), "--server-admission", "--server-revision", "d3" * 20]
    calls.clear()
    test_runs.invoke_rust_partial_source_exchange(layout)
    assert calls[0][0] == ["selected-python", "-B", str(nat_script), "--rust-repo",
                           str(layout.emulebb_rust_repo_root), "--partial-source-exchange"]
    calls.clear()
    test_runs.invoke_rust_buddy_keepalive(layout)
    assert calls[0][0] == ["selected-python", "-B", str(nat_script), "--rust-repo",
                           str(layout.emulebb_rust_repo_root), "--buddy-keepalive"]
    calls.clear()
    test_runs.invoke_rust_server_recheck(layout)
    assert calls[0][0] == ["selected-python", "-B", str(recheck), "--rust-repo",
                           str(layout.emulebb_rust_repo_root), "--firewall-recheck"]
    calls.clear()
    test_runs.invoke_rust_nat_lease(layout, port_restart=True)
    assert calls[0][0] == ["selected-python", "-B", str(nat_script), "--rust-repo",
                           str(layout.emulebb_rust_repo_root), "--port-restart"]
    calls.clear()
    for other in ({"gluetun_control": True}, {"gateway_restart": "both"}):
        with pytest.raises(ValueError, match="separate isolated guest"):
            test_runs.invoke_rust_nat_lease(layout, port_restart=True, **other)
    assert not calls
    for protocol in ("both", "pcp_v2", "nat_pmp_v0"):
        test_runs.invoke_rust_nat_lease(layout, gateway_restart=protocol)
        assert calls[0][0] == ["selected-python", "-B", str(nat_script), "--rust-repo",
                               str(layout.emulebb_rust_repo_root), "--gateway-restart", protocol]
        calls.clear()
    with pytest.raises(ValueError, match="gateway restart"):
        test_runs.invoke_rust_nat_lease(layout, gateway_restart="unknown")
    with pytest.raises(ValueError, match="gateway restart"):
        test_runs.invoke_rust_nat_lease(layout, gateway_restart="both", gluetun_control=True)
    assert calls == []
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

@pytest.mark.parametrize("action,replay,verify,extra", [
    ("describe", None, False, {}), ("prepare", None, False, {}), ("run", None, False, {}),
    ("run", "verified-run", False, {}), ("offerfiles-scale", None, False, {}), ("run", None, True, {}),
    ("mixed-transfer", None, False, {}), ("mixed-transfer", None, False, {"measure_webui": True}),
    ("lan-startup", None, False, {}),
    ("lan-startup", None, False, {"kad_observe_seconds": 300, "kad_sample_seed": 0,
                                  "timeout_seconds": 180.0, "poll_seconds": 0.5}),
    ("lan-startup", None, False, {"kad_observe_seconds": 604800, "kad_sample_seed": 2**32 - 1}),
])
def test_shared_library_adapter_uses_selected_script_and_bounded_source_payload(
    tmp_path, monkeypatch, action, replay, verify, extra,
):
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
    stages = []
    monkeypatch.setattr("emule_workspace.rust_runtime_stage.verify_stage", stages.append)
    environment = {"fixture-lock": "held", "X_LOCAL_IP": "192.0.2.10"}
    checked_addresses = []
    monkeypatch.setattr(test_runs, "validate_lan_ip", checked_addresses.append)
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
                                            resume_run_id=resume, verify_warm_reuse=verify, **extra)
    assert stages == ([layout] if action in {"offerfiles-scale", "lan-startup"} else [])
    expected = ["selected-python", "-B", str(script), "--rust-repo", str(layout.emulebb_rust_repo_root),
                "--registered-stage", action]
    if action in {"offerfiles-scale", "lan-startup"}:
        assert checked_addresses == ["192.0.2.10"]
        assert verified == [(server, "e" * 40)]
        expected += ["--lan-bind-addr", "192.0.2.10", "--ed2k-server-exe", str(server)]
        if resume is not None:
            expected += ["--resume-run-id", resume]
    else:
        assert not checked_addresses and not verified
    if extra.get("measure_webui"):
        expected.append("--measure-webui")
    if action == "lan-startup":
        timeout, poll = extra.get("timeout_seconds", 300.0), extra.get("poll_seconds", 1.0)
        seconds, seed = extra.get("kad_observe_seconds", 0), extra.get("kad_sample_seed", 720)
        expected += ["--timeout-seconds", str(timeout), "--poll-seconds", str(poll),
                     "--kad-observe-seconds", str(seconds), "--kad-sample-seed", str(seed)]
    elif action in {"run", "offerfiles-scale"}:
        expected += ["--timeout-seconds", "7200.0", "--poll-seconds", "2.0"]
        if replay is not None:
            expected += ["--watcher-replay-from", replay]
        if verify:
            expected.append("--verify-warm-reuse")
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
        assert receipt.get("verifyWarmReuse") is (True if verify else None)
        assert receipt.get("measureWebui") is extra.get("measure_webui")
        if action == "lan-startup":
            assert receipt["timeoutSeconds"] == timeout and receipt["pollSeconds"] == poll
            assert receipt["kadObserveSeconds"] == seconds and receipt["kadSampleSeed"] == seed
        else:
            assert "kadObserveSeconds" not in receipt and "kadSampleSeed" not in receipt


@pytest.mark.parametrize("action,extra,match", [
    ("run", {"kad_observe_seconds": 0}, "lan-startup"),
    ("run", {"measure_webui": True}, "requires mixed-transfer"),
    ("lan-startup", {"measure_webui": True}, "requires mixed-transfer"),
    ("mixed-transfer", {"measure_webui": 1}, "boolean"),
    ("offerfiles-scale", {"kad_sample_seed": 720}, "lan-startup"),
    ("lan-startup", {"kad_observe_seconds": 299}, "kad-observe-seconds"),
    ("lan-startup", {"kad_observe_seconds": 604801}, "kad-observe-seconds"),
    ("lan-startup", {"kad_observe_seconds": 300.5}, "kad-observe-seconds"),
    ("lan-startup", {"kad_sample_seed": -1}, "kad-sample-seed"),
    ("lan-startup", {"kad_sample_seed": 2**32}, "kad-sample-seed"),
    ("lan-startup", {"kad_sample_seed": False}, "kad-sample-seed"),
    ("lan-startup", {"poll_seconds": float("nan")}, "finite"),
    ("lan-startup", {"timeout_seconds": float("inf")}, "finite"),
    ("lan-startup", {"watcher_replay_from": "verified-run"}, "watcher replay"),
    ("lan-startup", {"resume_run_id": "20261224T004412Z-13248"}, "retained scale"),
    ("lan-startup", {"verify_warm_reuse": True}, "full library run"),
])
def test_shared_library_rejects_incompatible_sampling_before_staging(action, extra, match):
    with pytest.raises(ValueError, match=match):
        test_runs.invoke_rust_shared_library_io(SimpleNamespace(), SimpleNamespace(), action=action, **extra)


@pytest.mark.parametrize("action,replay", [("prepare", None), ("offerfiles-scale", None), ("run", "verified-run")])
def test_shared_library_warm_reuse_requires_full_run(action, replay):
    with pytest.raises(ValueError, match="full library run"):
        test_runs.invoke_rust_shared_library_io(SimpleNamespace(), SimpleNamespace(), action=action,
                                               watcher_replay_from=replay, verify_warm_reuse=True)


@pytest.mark.parametrize("action,run_id", [
    ("run", "20261224T004412Z-13248"), ("offerfiles-scale", "../profile"),
    ("prepare", "20261224T004412Z-13248"), ("offerfiles-scale", "offline"),
])
def test_only_an_owned_scale_identifier_can_select_a_checkpoint(action, run_id):
    with pytest.raises(ValueError, match="retained scale run ID"):
        test_runs.invoke_rust_shared_library_io(SimpleNamespace(), SimpleNamespace(),
                                               action=action, resume_run_id=run_id)


def test_shared_library_lan_startup_requires_an_inherited_address_before_staging(tmp_path, monkeypatch):
    from emule_workspace import local_checks

    layout, _, _ = selected_layout(tmp_path)
    layout.build_repo_root = layout.tests_repo_root.parent / "emulebb-build"
    (layout.tests_repo_root / "scripts/rust-shared-library-io.py").write_text("fixture", encoding="utf-8")
    monkeypatch.setattr(local_checks, "_source_snapshot", lambda *args, **kwargs: {})
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "sample"})
    monkeypatch.setattr(test_runs, "_workspace_env", lambda *args: {"X_LOCAL_IP": " "})
    monkeypatch.setattr(test_runs, "current_ed2k_server_input", lambda *args: pytest.fail("staged without address"))
    with pytest.raises(RuntimeError, match="requires inherited X_LOCAL_IP"):
        test_runs.invoke_rust_shared_library_io(layout, SimpleNamespace(), action="lan-startup")


@pytest.mark.parametrize("action", ["lan-startup", "offerfiles-scale"])
@pytest.mark.parametrize("error", [FileNotFoundError("missing receipt"), RuntimeError("missing executable flavor")])
def test_shared_library_rejects_invalid_regular_stage_before_server_refresh(tmp_path, monkeypatch, action, error):
    from emule_workspace import local_checks

    layout, _, _ = selected_layout(tmp_path)
    layout.build_repo_root = layout.tests_repo_root.parent / "emulebb-build"
    (layout.tests_repo_root / "scripts/rust-shared-library-io.py").write_text("fixture", encoding="utf-8")
    monkeypatch.setattr(local_checks, "_source_snapshot", lambda *args, **kwargs: {})
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "sample"})
    monkeypatch.setattr(test_runs, "_workspace_env", lambda *args: {"X_LOCAL_IP": "192.0.2.10"})
    monkeypatch.setattr(test_runs, "validate_lan_ip", lambda address: None)
    monkeypatch.setattr(test_runs, "current_ed2k_server_input", lambda *args: pytest.fail("refreshed server"))

    def reject(selected):
        assert selected is layout
        raise error

    monkeypatch.setattr("emule_workspace.rust_runtime_stage.verify_stage", reject)
    with pytest.raises(RuntimeError, match="regular Rust runtime") as exc:
        test_runs.invoke_rust_shared_library_io(layout, SimpleNamespace(), action=action)
    assert exc.value.__cause__ is error
    assert "python -B -m emule_workspace build clients --client emulebb-rust --workstream sample" in str(exc.value)


@pytest.mark.parametrize("action", ["run", "lan-startup"])
def test_shared_library_adapter_rejects_source_changes(tmp_path, monkeypatch, action):
    from emule_workspace import local_checks

    layout, _, _ = selected_layout(tmp_path)
    layout.build_repo_root = layout.tests_repo_root.parent / "emulebb-build"
    (layout.tests_repo_root / "scripts/rust-shared-library-io.py").write_text("fixture", encoding="utf-8")
    snapshots = iter(({"revision": "before"}, {"revision": "after"}))
    monkeypatch.setattr(local_checks, "_source_snapshot", lambda *args, **kwargs: next(snapshots))
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "sample"})
    monkeypatch.setattr(test_runs, "_workspace_env", lambda *args: {})
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: PythonInvocation(Path("selected-python")))
    if action == "lan-startup":
        monkeypatch.setattr(test_runs, "_workspace_env", lambda *args: {"X_LOCAL_IP": "192.0.2.10"})
        monkeypatch.setattr("emule_workspace.rust_runtime_stage.verify_stage", lambda selected: {})
        monkeypatch.setattr(test_runs, "current_ed2k_server_input", lambda *args: Path("fixture-server"))
    monkeypatch.setattr(test_runs, "run_native", lambda *args, **kwargs: None)
    with pytest.raises(RuntimeError, match="sources changed"):
        test_runs.invoke_rust_shared_library_io(layout, SimpleNamespace(), action=action)
    import json
    receipt, = layout.output_root.rglob("sources.json")
    evidence = json.loads(receipt.read_text())
    assert evidence["status"] == "failed" and evidence["sources"] == {"revision": "before"}
    if action == "lan-startup":
        assert evidence["kadObserveSeconds"] == 0 and evidence["kadSampleSeed"] == 720
