"""Exercise package proof admission/source fences without launching a daemon."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from emule_workspace import cli, local_checks, test_runs, workstreams
from emule_workspace.process import PythonInvocation


def mobile_proof():
    return {"status": "passed", "cases": [
        {"engine": engine, "width": width, "administration": True, "settingsRestored": True,
         "sessionInterrupted": True, "cleanup": True}
        for width in (390, 320) for engine in ("webkit", "chromium")
    ]}


@pytest.fixture
def package_context(tmp_path, monkeypatch):
    workspace, output = tmp_path / "workspace", tmp_path / "output"
    root = workspace / "workspaces/agents/sample"
    paths = {name: root / name for name in
             ("emulebb-build", "emulebb-rust", "emulebb-build-tests", "emulebb-tooling")}
    for path in paths.values():
        path.mkdir(parents=True)
    script = paths["emulebb-build-tests"] / "scripts/smoke-rust-release-package.py"
    script.parent.mkdir()
    script.write_text("fixture", encoding="utf-8")
    release = output / "release/candidate"
    release.mkdir(parents=True)
    layout = SimpleNamespace(emule_workspace_root=workspace, output_root=output,
                             build_repo_root=paths["emulebb-build"], emulebb_rust_repo_root=paths["emulebb-rust"],
                             tests_repo_root=paths["emulebb-build-tests"], tooling_repo_root=paths["emulebb-tooling"])
    snapshot = {name: {"path": str(path), "revision": "a" * 40, "dirty": ""} for name, path in paths.items()}
    monkeypatch.setattr(local_checks, "_source_snapshot", lambda selected, **kwargs: json.loads(json.dumps(snapshot)))
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "sample"})
    monkeypatch.setattr(test_runs, "_workspace_env", lambda selected: {"EMULEBB_WORKSPACE_OUTPUT_ROOT": str(output)})
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: PythonInvocation(Path("private-python")))
    calls = []

    def smoke(command, **kwargs):
        calls.append((command, kwargs))
        report = Path(command[command.index("--report-path") + 1])
        (Path(kwargs["env"]["TEMP"]) / "probe.tmp").touch()
        row = {"status": "passed", "sourceSha": snapshot["emulebb-rust"]["revision"]}
        if "--verify-mobile-webui" in command:
            row["webuiMobile"] = mobile_proof()
        report.write_text(json.dumps({
            "schema": "emulebb.rust.package-smoke/3", "status": "passed",
            "sourceSha": snapshot["emulebb-rust"]["revision"],
            "harnessSha": snapshot["emulebb-build-tests"]["revision"],
            "results": [row],
        }), encoding="utf-8")

    monkeypatch.setattr(test_runs, "run_native", smoke)
    return layout, release, snapshot, calls


def invoke(context, **kwargs):
    layout, release, _, _ = context
    return test_runs.invoke_rust_release_package(layout, SimpleNamespace(platform="x64"),
        release_dir=release, release_version="0.1.0-beta.2", target_os="windows", **kwargs)


def test_package_adapter_binds_current_sources_and_retains_both_proofs(package_context):
    layout, _, snapshot, calls = package_context
    report = invoke(package_context, verify_profile_ownership=True, render_webui=True,
                    expected_channel="nightly", capture_public_webui=True)
    command, context = calls[0]
    assert command[command.index("--expected-source-sha") + 1] == snapshot["emulebb-rust"]["revision"]
    assert command[command.index("--rust-repo") + 1] == str(layout.emulebb_rust_repo_root)
    assert command[2] == str(layout.tests_repo_root / "scripts/smoke-rust-release-package.py")
    assert "--verify-profile-ownership" in command and "--render-webui" in command
    assert command[command.index("--expected-channel") + 1] == "nightly"
    assert "--capture-public-webui" in command
    assert Path(command[command.index("--failure-report-path") + 1]) == report / "failure.json"
    assert context["cwd"] == layout.tests_repo_root
    scratch = Path(context["env"]["TEMP"])
    assert scratch == layout.output_root / "tmp/local-check" / report.name
    assert not scratch.exists()
    assert (report / "report.json").is_file()
    from emule_workspace.artifact_receipts import read_receipt
    run = read_receipt(layout.output_root, report)
    assert (run["stage"], run["workstream"], run["state"]) == ("rust-release-package", "sample", "passed")
    receipt = json.loads((report / "sources.json").read_text())
    assert receipt["sources"] == snapshot and receipt["status"] == "passed"


@pytest.mark.parametrize("fault", ["outside", "script", "dirty"])
def test_invalid_package_proof_source_is_rejected_before_any_launch(package_context, monkeypatch, tmp_path, fault):
    layout, _, _, calls = package_context
    if fault == "outside":
        outside = tmp_path / "unowned"
        outside.mkdir()
        package_context = (layout, outside, {}, calls)
    elif fault == "script":
        (layout.tests_repo_root / "scripts/smoke-rust-release-package.py").unlink()
    else:
        def dirty(*args, **kwargs):
            raise RuntimeError("source requires clean checkout")
        monkeypatch.setattr(local_checks, "_source_snapshot", dirty)
    with pytest.raises(RuntimeError):
        invoke(package_context)
    assert not calls and not (layout.output_root / "reports").exists()


def test_changed_clean_support_head_cannot_borrow_successful_package_result(package_context, monkeypatch):
    layout, _, snapshot, calls = package_context
    original = test_runs.run_native
    def changed(command, **kwargs):
        original(command, **kwargs)
        snapshot["emulebb-tooling"]["revision"] = "b" * 40
    monkeypatch.setattr(test_runs, "run_native", changed)
    with pytest.raises(RuntimeError, match="source set changed"):
        invoke(package_context)
    report = Path(calls[0][0][calls[0][0].index("--report-path") + 1])
    assert json.loads(report.with_name("sources.json").read_text())["status"] == "failed"
    assert json.loads(report.read_text())["status"] == "passed"


@pytest.mark.parametrize("fault", [
    {"schema": "wrong"}, {"status": "failed"}, {"sourceSha": "e" * 40}, {"harnessSha": "e" * 40},
    {"results": []}, {"results": [{"status": "passed", "sourceSha": "b" * 40}]},
    {"results": [{"status": "passed", "sourceSha": "a" * 40}, {"status": "failed", "sourceSha": "a" * 40}]},
])
def test_package_proof_rejects_wrong_result_and_keeps_reproducible_failure(package_context, monkeypatch, fault):
    from emule_workspace.artifact_receipts import local_check_receipt
    layout, _, _, calls = package_context
    original = test_runs.run_native
    def rewrite(command, **kwargs):
        original(command, **kwargs)
        result = Path(command[command.index("--report-path") + 1])
        result.write_text(json.dumps({**json.loads(result.read_text(encoding="utf-8")), **fault}), encoding="utf-8")
    monkeypatch.setattr(test_runs, "run_native", rewrite)
    with pytest.raises(RuntimeError, match="incomplete or belongs"):
        invoke(package_context)
    scratch = Path(calls[0][1]["env"]["TEMP"])
    assert (scratch / "probe.tmp").is_file()
    assert local_check_receipt(layout.output_root, scratch)["state"] == "failed"


def test_missing_persisted_result_cannot_count_as_success(package_context, monkeypatch):
    monkeypatch.setattr(test_runs, "run_native", lambda *args, **kwargs: None)
    with pytest.raises(RuntimeError, match="did not retain"):
        invoke(package_context)


def test_numbered_stable_package_runs_with_strict_channel_and_source(package_context):
    layout, release, snapshot, calls = package_context
    test_runs.invoke_rust_release_package(
        layout, SimpleNamespace(platform="x64"), release_dir=release, release_version="0.1.1",
        target_os="windows", expected_channel="stable", verify_profile_ownership=True, render_webui=True,
    )
    (command, _), = calls
    for flag, value in (("--release-version", "0.1.1"), ("--expected-channel", "stable"),
                        ("--expected-source-sha", snapshot["emulebb-rust"]["revision"])):
        assert command.count(flag) == 1
        assert command[command.index(flag) + 1] == value
    assert "--verify-profile-ownership" in command and "--render-webui" in command
    assert "--verify-mobile-webui" not in command


@pytest.mark.parametrize("target,platform,libc", [
    ("windows", "x64", None), ("linux", "ARM64", "gnu"), ("linux", "x64", "musl"),
])
def test_mobile_package_cli_requires_a_complete_browser_matrix(package_context, monkeypatch, target, platform, libc):
    layout, release, _, calls = package_context
    monkeypatch.chdir(layout.emule_workspace_root)
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **kw: SimpleNamespace(
        workspace_root=layout.emule_workspace_root, output_root=layout.output_root,
        workspace_name="workspace", platform=kw["platform"]))
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: layout)
    monkeypatch.setattr(cli, "_locked", lambda name, operation: operation)
    arguments = ["test", "rust-release-package", "--release-dir", str(release), "--release-version", "0.1.2",
                 "--target-os", target, "--platform", platform, "--expected-channel", "stable",
                 "--verify-profile-ownership", "--render-webui", "--verify-mobile-webui"]
    if libc:
        arguments.extend(["--linux-libc", libc])
    result = CliRunner().invoke(cli.main, arguments)
    assert result.exit_code == 0, result.output
    (command, _), = calls
    for flag in ("--verify-profile-ownership", "--render-webui", "--verify-mobile-webui"):
        assert command.count(flag) == 1
    for flag in ("--target-os", "--platform", "--expected-channel", "--linux-libc"):
        if flag in arguments:
            assert command[command.index(flag) + 1] == arguments[arguments.index(flag) + 1]
        else:
            assert flag not in command
    report = Path(command[command.index("--report-path") + 1])
    assert json.loads(report.with_name("sources.json").read_text())["status"] == "passed"


def invoke_mobile(context, *, platform="x64", **overrides):
    layout, release, _, _ = context
    options = dict(target_os="windows", expected_channel="stable", verify_profile_ownership=True, render_webui=True)
    return test_runs.invoke_rust_release_package(
        layout, SimpleNamespace(platform=platform), release_dir=release, release_version="0.1.2",
        verify_mobile_webui=True, **{**options, **overrides},
    )


@pytest.mark.parametrize("overrides", [
    {"expected_channel": None}, {"expected_channel": "nightly"}, {"render_webui": False},
    {"verify_profile_ownership": False}, {"capture_public_webui": True}, {"platform": "x86"},
    {"target_os": "macos"}, {"target_os": "linux"}, {"target_os": "linux", "linux_libc": "other"},
    {"target_os": "linux", "linux_libc": "gnu", "linux_install": "deb"},
    {"target_os": "linux", "linux_libc": "gnu", "linux_install": "rpm"},
])
def test_mobile_package_rejects_unsupported_modes_before_launch(package_context, overrides):
    layout, _, _, calls = package_context
    with pytest.raises(ValueError, match="--verify-mobile-webui"):
        invoke_mobile(package_context, **overrides)
    assert not calls and not (layout.output_root / "reports").exists()


@pytest.mark.parametrize("fault", [
    {"engine": []}, {"engine": "firefox"}, {"width": 390.0}, {"width": 360},
    {"administration": None}, {"settingsRestored": 1}, {"sessionInterrupted": "true"}, {"cleanup": False},
])
def test_mobile_package_rejects_invalid_case_fields(fault):
    proof = mobile_proof()
    proof["cases"][0].update(fault)
    assert not test_runs._complete_mobile_webui(proof)


@pytest.mark.parametrize("proof", [
    None, [], {"status": "passed"}, {"status": "passed", "cases": {}},
    {**mobile_proof(), "status": "failed"},
    {"status": "passed", "cases": [None] * 4},
    {"status": "passed", "cases": mobile_proof()["cases"][:3]},
    {"status": "passed", "cases": mobile_proof()["cases"] + mobile_proof()["cases"][:1]},
    {"status": "passed", "cases": mobile_proof()["cases"][:2] * 2},
])
def test_mobile_package_checks_every_result_before_passing_receipt(package_context, monkeypatch, proof):
    original = test_runs.run_native

    def rewrite(command, **kwargs):
        original(command, **kwargs)
        path = Path(command[command.index("--report-path") + 1])
        result = json.loads(path.read_text(encoding="utf-8"))
        row = dict(result["results"][0])
        if proof is None:
            del row["webuiMobile"]
        else:
            row["webuiMobile"] = proof
        result["results"].append(row)
        path.write_text(json.dumps(result), encoding="utf-8")

    monkeypatch.setattr(test_runs, "run_native", rewrite)
    with pytest.raises(RuntimeError, match="mobile WebUI evidence"):
        invoke_mobile(package_context)
    (command, _), = package_context[3]
    report = Path(command[command.index("--report-path") + 1])
    assert json.loads(report.with_name("sources.json").read_text())["status"] == "failed"


def test_invalid_identity_channel_is_rejected_before_launch(package_context):
    with pytest.raises(ValueError, match="supported expected channel"):
        invoke(package_context, expected_channel="invented")
    assert not package_context[3]


@pytest.mark.parametrize("arguments", [{}, {"render_webui": True}, {"expected_channel": "candidate"}])
def test_public_capture_without_strict_rendering_is_rejected_before_launch(package_context, arguments):
    with pytest.raises(ValueError, match="Public capture requires"):
        invoke(package_context, capture_public_webui=True, **arguments)
    assert not package_context[3]
