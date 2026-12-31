"""Hosted guest validation shares the local owner and exposes only public proof."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_workspace import android_toolchain as subject
from emule_workspace import config, linux_containers


def test_hosted_guest_boot_allows_cold_image_construction():
    import yaml

    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/android-guest.yml"
    boot = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["boot"]
    assert boot["timeout-minutes"] == 360


def test_kvm_absence_fails_before_downloading_or_building(monkeypatch):
    monkeypatch.setattr(subject.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1))
    inspect = Mock(side_effect=AssertionError("no further commands"))
    monkeypatch.setattr(subject.subprocess, "check_output", inspect)
    with pytest.raises(RuntimeError, match="requires /dev/kvm"):
        subject._kvm_group(SimpleNamespace(prefix=[]))
    inspect.assert_not_called()


@pytest.mark.parametrize("group", ["", "kvm", "-1", "100\n200"])
def test_kvm_group_must_be_numeric(monkeypatch, group):
    monkeypatch.setattr(subject.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0))
    monkeypatch.setattr(subject.subprocess, "check_output", lambda *a, **k: group)
    with pytest.raises(RuntimeError, match="numeric group"):
        subject._kvm_group(SimpleNamespace(prefix=[]))


@pytest.mark.parametrize("image_failure", [None, "emulator-tools", "browser-image", "receipt-unavailable"])
def test_apk_guest_mounts_only_the_pinned_openapi_contract(tmp_path, monkeypatch, image_failure):
    from emule_workspace import android_apk_candidate, release

    workspace, output = tmp_path / "workspace", tmp_path / "output"
    harness = workspace / "repos/emulebb-build-tests"
    (harness / "scripts").mkdir(parents=True)
    (harness / "scripts/probe-android-emulator.py").touch()
    tooling = workspace / "repos/emulebb-tooling"
    contract = tooling / "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
    layout = SimpleNamespace(output_root=output, tests_repo_root=harness, tooling_repo_root=tooling,
                             emulebb_rust_repo_root=workspace / "repos/emulebb-rust")
    payload = {"context": SimpleNamespace(apk_signer_sha256="a" * 64, apk_universal_api28=False),
               "metadata": {"apk": {"sha256": "b" * 64}, "signerSha256": "a" * 64,
                            "versionCode": 1, "buildIdentity": {"sourceRevision": "c" * 40, "channel": "stable",
                                                                "version": "0.1.0", "private": "omit-me"}},
               "payload": output / "apk-input", "peer": output / "peer-input",
               "manifestName": "apk.manifest.json", "manifestSha256": "d" * 64,
               "peerManifestSha256": "e" * 64, "soakSeconds": 60}
    monkeypatch.setattr(config, "resolve_required_workspace_roots", lambda: (workspace, output))
    with pytest.raises(RuntimeError, match="requires the pinned REST OpenAPI contract"):
        subject.probe_emulator_guest(layout, image="apk35", apk_payload=payload)

    contract.parent.mkdir(parents=True)
    contract.write_text("openapi: 3.1.0", encoding="utf-8")
    docker = Mock()
    docker.__enter__ = Mock(return_value=docker)
    docker.__exit__ = Mock(return_value=False)
    docker.path.side_effect = str
    docker.run.return_value = SimpleNamespace(stdout="amd64")
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda distro: docker)
    monkeypatch.setattr(subject, "_kvm_group", lambda docker: "108")
    monkeypatch.setattr(linux_containers, "_builder_user", lambda docker: "1000:1000")
    source = {"build": {"commit": "1" * 40}, "harness": {"commit": "2" * 40}}
    origin = {"origin": "github-actions", "workflow": {"repository": "emulebb/emulebb-rust",
              "runId": "3", "runAttempt": "1", "workflowSha": "c" * 40}}
    monkeypatch.setattr(subject, "_guest_sources", lambda layout: source)
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: origin)
    monkeypatch.setattr(android_apk_candidate, "apk_contract",
                        lambda context: {"required_apk_cases": lambda api: ()})
    report = tmp_path / "tools.json"
    report.write_text(json.dumps({"image": {"id": "sha256:" + "f" * 64},
        "inputs": subject.emulator_subset(subject.emulator_inputs(), ("apk35",)),
        "runtimeExecution": "not-run"}), encoding="utf-8")
    monkeypatch.setattr(subject, "prepare_apk_emulator_toolchain", lambda *a, **k: report)
    launch = Mock(side_effect=RuntimeError("stop before emulator launch"))
    monkeypatch.setattr(linux_containers, "run_owned_container", launch)

    if image_failure:
        phase = "browser-image" if image_failure == "receipt-unavailable" else image_failure
        failure = subject._AndroidImageBuildError("private Docker message", phase=phase, exit_code=1,
                                                  completed_stage=6, failed_stage=8)
        prepare = Mock(side_effect=failure)
        monkeypatch.setattr(subject, "prepare_apk_emulator_toolchain", prepare)
        if image_failure == "receipt-unavailable":
            monkeypatch.setattr(Path, "replace", Mock(side_effect=OSError("private-write-error")))
        with pytest.raises(subject._AndroidImageBuildError) as caught:
            subject.probe_emulator_guest(layout, image="apk35", apk_payload=payload)
        assert caught.value is failure
        prepare.assert_called_once()
        launch.assert_not_called()
        if image_failure == "receipt-unavailable":
            assert not list((output / "reports/android-emulator-boot").glob("*/validation.json"))
            return
        evidence, = (output / "reports/android-emulator-boot").glob("*/validation.json")
        assert json.loads(evidence.read_bytes()) == {
            "schema": "emulebb.android.guest-validation/1", "status": "failed",
            "scope": "apk-emulator-image-preparation", "applicationQualification": "not-run",
            "runtimeExecution": "not-run", "publicationEligible": False, "selectedGuest": "apk35",
            "source": source, "apkSha256": "b" * 64, "apkManifestSha256": "d" * 64, "signerSha256": "a" * 64,
            "versionCode": 1, "buildIdentity": {"sourceRevision": "c" * 40, "channel": "stable", "version": "0.1.0"},
            "failureDetails": {"phase": "image-build", "imagePhase": phase, "reason": "docker-build-failed",
                               "exitCode": 1, "lastCompletedStage": 6, "failedStage": 8},
            **origin,
        }
        return

    with pytest.raises(RuntimeError, match="stop before emulator launch"):
        subject.probe_emulator_guest(layout, image="apk35", apk_payload=payload)

    arguments = launch.call_args.args[1]
    assert f"type=bind,source={contract},target=/rest-api-openapi.yaml,readonly" in arguments
    assert "EMULEBB_REST_OPENAPI_CONTRACT_PATH=/rest-api-openapi.yaml" in arguments
    assert all(f"source={tooling}," not in argument for argument in arguments)


@pytest.fixture
def local_apk_guest(tmp_path, monkeypatch):
    from emule_workspace import android_apk_candidate, android_apk_qualification, release, release_candidate
    from emule_workspace.android_apk import public_names

    workspace, output = tmp_path / "workspace", tmp_path / "output"
    run = output / "tmp/local-apk-qualification-fixture"
    harness, tooling, rust = run / "harness", run / "tooling", workspace / "repos/emulebb-rust"
    (harness / "scripts").mkdir(parents=True)
    (harness / "scripts/probe-android-emulator.py").touch()
    openapi = tooling / "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
    openapi.parent.mkdir(parents=True)
    openapi.write_text("openapi: 3.1.0", encoding="utf-8")
    apk, peer = output / "packages/apk", output / "packages/android-apk-peer/peer"
    apk.mkdir(parents=True)
    peer.mkdir(parents=True)
    rust.mkdir(parents=True)
    layout = SimpleNamespace(output_root=output, tests_repo_root=harness, tooling_repo_root=tooling,
                             emulebb_rust_repo_root=rust)
    materials = dict(zip(("emulebbRust", "emulebbBuild", "emulebbTooling", "emulebbMiniupnp", "emulebbLibpcpnatpmp"),
                         (char * 40 for char in "abcde"), strict=True))
    executor, harness_sha = "1" * 40, "2" * 40
    source = {"build": {"commit": executor}, "harness": {"commit": harness_sha}}
    version = "0.1.0-beta.2.nightly.20000101.gaaaaaaa"
    names = public_names(version)
    identity = {"sourceRevision": materials["emulebbRust"], "version": version, "channel": "nightly"}
    metadata = {"apk": {"path": names["apk"], "sha256": "a" * 64}, "signerSha256": "b" * 64,
                "versionCode": 1, "buildIdentity": identity, "origin": "local-development", "workflow": None,
                "status": "passed", "debug": False, "sourceDirty": False, "runtimeExecution": "not-run",
                "source": {key: {"commit": sha} for key, sha in materials.items()}}
    recheck = Mock()
    payload = subject.LocalApkGuestPayload(
        metadata=metadata, payload=apk, manifest_name=names["manifest"], manifest_sha256="c" * 64,
        peer=peer, peer_manifest_sha256="d" * 64, producer_source=materials, executor_build_sha=executor,
        harness_sha=harness_sha, openapi_sha256=subject.sha256(openapi), recheck=recheck,
    )
    origin = Mock(return_value={"origin": "local-development", "workflow": None})
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", origin)
    monkeypatch.setattr(config, "resolve_required_workspace_roots", lambda: (workspace, output))
    monkeypatch.setattr(subject, "_guest_sources", lambda layout: source)
    monkeypatch.setattr(release_candidate, "_checked_checkout", Mock())
    hosted_gate = Mock(side_effect=AssertionError("local code must not invoke hosted authority"))
    monkeypatch.setattr(android_apk_candidate, "apk_contract", hosted_gate)
    monkeypatch.setattr(android_apk_candidate, "validate_guest", hosted_gate)
    monkeypatch.setattr(android_apk_qualification, "admitted_apk", hosted_gate)
    contract = Mock(return_value={"required_apk_cases": lambda api: {"lifecycle"},
        "APK_FILE_LINK_CASES": {"file-link"}, "FILE_LINK_BROWSER_REQUIRED_CHECKS": {"explicitPost"},
        "MIN_SCREEN_OFF_DWELL_SECONDS": 60, "MIN_SCREEN_OFF_SAMPLES": 3})
    monkeypatch.setattr(android_apk_candidate, "load_apk_contract", contract)

    docker = Mock()
    docker.__enter__ = Mock(return_value=docker)
    docker.__exit__ = Mock(return_value=False)
    docker.path.side_effect = str
    docker.run.return_value = SimpleNamespace(stdout="amd64")
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda distro: docker)
    monkeypatch.setattr(subject, "_kvm_group", lambda docker: "108")
    monkeypatch.setattr(linux_containers, "_builder_user", lambda docker: "1000:1000")
    tools = tmp_path / "tools.json"
    tools.write_text(json.dumps({"image": {"id": "sha256:" + "f" * 64},
        "inputs": android_apk_candidate.guest_inputs(36), "runtimeExecution": "not-run"}), encoding="utf-8")
    prepare = Mock(return_value=tools)
    monkeypatch.setattr(subject, "prepare_apk_emulator_toolchain", prepare)

    execution = {
        "schema": "emulebb.android.apk-lifecycle/1", "status": "passed",
        "apkSha256": metadata["apk"]["sha256"], "sourceRevision": identity["sourceRevision"],
        "signerSha256": metadata["signerSha256"], "versionCode": metadata["versionCode"],
        "androidApiLevel": 36, "runtimeExecution": "executed",
        "deviceQualification": "emulator-only", "physicalDevice": "not-run",
        "cases": [{"name": "lifecycle", "status": "passed"}],
        "localTransfer": {"status": "passed", "collisionPreserved": True, "deliveredInSharedStorage": True,
                          "completedDeliverySurvivesRestart": True, "peerSourceRevision": identity["sourceRevision"],
                          "sizeBytes": 1024, "sha256": "b" * 64},
        "fileLinks": {
            "schema": "emulebb.android.apk-file-links/1", "status": "passed",
            "cases": [{"name": "file-link", "status": "passed"}],
            "browser": {"schema": "emulebb-rust.webui-file-link-proof/1", "status": "passed", "buildIdentity": identity,
                        "confirmation": {"status": "passed", "sizeBytes": 1, "intent": "stopped",
                                         "downloadId": "1", "hash": "c" * 32, "explicitPost": True},
                        "cleanup": {"status": "passed"}},
        },
        "endurance": {"activityClosed": True, "minimumDwellSeconds": 60, "minimumSamples": 3,
                      "requestedSeconds": 0, "observedSeconds": 60.5, "samples": 3, "over24Hours": False},
    }

    def write_guest(docker, arguments, log, *, timeout):
        report = log.parent / "guest/report.json"
        report.parent.mkdir()
        report.write_text(json.dumps({
            "schema": "emulebb.android.emulator-boot/1", "status": "passed", "scope": "apk-lifecycle",
            "applicationQualification": "apk-lifecycle", "kvm": True, "apk": execution,
            "guest": {"sdk": 36, "codename": "REL", "machine": "x86_64", "pageSize": 4096,
                      "emulator": True, "supported64BitAbis": ["x86_64"]},
        }), encoding="utf-8")

    launch = Mock(side_effect=write_guest)
    monkeypatch.setattr(linux_containers, "run_owned_container", launch)
    return SimpleNamespace(layout=layout, payload=payload, origin=origin, hosted_gate=hosted_gate,
                           source=source, openapi=openapi, contract=contract, prepare=prepare,
                           launch=launch, execution=execution)


def test_local_apk_uses_same_isolated_qualifier_and_real_executor_authority(local_apk_guest):
    fixture = local_apk_guest
    path = subject.probe_emulator_guest(fixture.layout, image="apk36", local_apk_payload=fixture.payload)
    result = json.loads(path.read_bytes())
    assert result["status"] == "passed"
    assert result["source"] == fixture.source
    assert result["apkProducerSource"] == fixture.payload.producer_source
    assert result["source"]["build"]["commit"] != result["apkProducerSource"]["emulebbBuild"]
    assert (result["origin"], result["workflow"], result["publicationEligible"]) == ("local-development", None, False)
    fixture.contract.assert_called_once_with(fixture.layout.tests_repo_root, fixture.payload.harness_sha)
    fixture.payload.recheck.assert_called_once_with()
    fixture.hosted_gate.assert_not_called()
    args = fixture.launch.call_args.args[1]
    assert args[args.index("--device") + 1] == "/dev/kvm"
    assert args[args.index("--network") + 1] == "none"
    assert "--read-only" in args
    assert f"type=bind,source={fixture.payload.payload},target=/apk-payload,readonly" in args
    assert f"type=bind,source={fixture.payload.peer},target=/apk-peer-payload,readonly" in args
    assert f"type=bind,source={fixture.openapi},target=/rest-api-openapi.yaml,readonly" in args
    assert args[args.index("--expected-cert-sha256") + 1] == fixture.payload.metadata["signerSha256"]


@pytest.mark.parametrize(("fault", "error"), [
    ("hosted-executor", "requires a local-development executor"),
    ("hosted-producer", "Local APK producer"),
    ("missing-workflow", "explicit null workflow"),
    ("wrong-executor", "exact executor Build and Harness"),
    ("wrong-harness", "exact executor Build and Harness"),
    ("wrong-openapi", "exact pinned bytes"),
    ("both-modes", "one native or APK"),
    ("hosted-with-detached-checkout", "shared harness below the workspace root"),
])
def test_local_apk_preflight_separates_origins_and_binds_pins(local_apk_guest, fault, error):
    fixture = local_apk_guest
    keywords = {"local_apk_payload": fixture.payload}
    if fault == "hosted-executor":
        fixture.origin.return_value = {"origin": "github-actions", "workflow": {}}
    elif fault == "hosted-producer":
        fixture.payload.metadata["origin"] = "github-actions"
    elif fault == "missing-workflow":
        del fixture.payload.metadata["workflow"]
    elif fault == "wrong-executor":
        keywords["local_apk_payload"] = replace(fixture.payload, executor_build_sha="3" * 40)
    elif fault == "wrong-harness":
        keywords["local_apk_payload"] = replace(fixture.payload, harness_sha="3" * 40)
    elif fault == "wrong-openapi":
        fixture.openapi.write_text("changed", encoding="utf-8")
    elif fault == "both-modes":
        keywords["apk_payload"] = {}
    else:
        keywords = {"apk_payload": {}}
    with pytest.raises((ValueError, RuntimeError), match=error):
        subject.probe_emulator_guest(fixture.layout, image="apk36", **keywords)
    fixture.prepare.assert_not_called()
    fixture.launch.assert_not_called()


@pytest.mark.parametrize(("fault", "error"), [
    ("partial", "APK lifecycle"), ("input-changed", "mounted payload changed"),
])
def test_local_apk_cannot_pass_failed_runtime_or_final_recheck(local_apk_guest, fault, error):
    fixture = local_apk_guest
    if fault == "partial":
        fixture.execution["cases"] = []
    else:
        fixture.payload.recheck.side_effect = RuntimeError("mounted payload changed")
    with pytest.raises(RuntimeError, match=error):
        subject.probe_emulator_guest(fixture.layout, image="apk36", local_apk_payload=fixture.payload)
    path = fixture.launch.call_args.args[2].with_name("validation.json")
    result = json.loads(path.read_bytes())
    assert result["status"] == "failed" and result["publicationEligible"] is False


@pytest.mark.parametrize("outcome", ["success", "failure", "mismatch", "source-change", "private-extra",
                                     "tls-success", "tls-missing", "tls-names", "tls-ignored", "tls-source",
                                     "tls-bool", "tls-pre-source", "tls-post-source", "tls-manifest",
                                     "tls-startup-missing", "tls-startup-source", "tls-startup-auth", "tls-startup-shutdown", "tls-old-schema"])
@pytest.mark.parametrize("image,api,page", [("min", 28, 4096), ("current", 37, 16384),
    ("apk31", 31, 4096), ("apk32", 32, 4096), ("apk33", 33, 4096), ("apk34", 34, 4096), ("apk35", 35, 4096), ("apk36", 36, 4096), ("apk37", 37, 16384)])
def test_shared_boot_owner_enforces_identity_isolation_and_source_freeze(tmp_path, monkeypatch, capsys, outcome, image, api, page):
    from emule_workspace import release

    workspace, output = tmp_path / "workspace", tmp_path / "output"
    harness = workspace / "repos/emulebb-build-tests"
    (harness / "scripts").mkdir(parents=True)
    (harness / "scripts/probe-android-emulator.py").touch()
    output.mkdir()
    layout = SimpleNamespace(output_root=output, tests_repo_root=harness)
    tls = outcome.startswith("tls-")
    apk_role = image.startswith("apk")
    if tls and apk_role:
        with pytest.raises(ValueError, match="one native or APK"):
            subject.probe_emulator_guest(layout, image=image, tls_startup=True)
        return
    if tls:
        from emule_workspace import android_validation
        monkeypatch.setattr(subject.shutil, "disk_usage",
                            lambda path: SimpleNamespace(free=(30 if path == output else 17) * 1024**3))
        layout.emulebb_rust_repo_root = workspace / "repos/emulebb-rust"
        payload_root = output / "tls-payload"
        payload_root.mkdir()
        payload = {"schema": "emulebb.android.tls-payload/2", "status": "passed", "source": {"emulebbRust": {"commit": "5" * 40}},
                   "files": {"core-tests": {"sha256": "6" * 64}, "daemon-tests": {"sha256": "7" * 64}, "emulebb-rust": {"sha256": "8" * 64}},
                   "buildIdentity": {"version": "0.1.0-beta.2", "channel": "development", "sourceRevision": "5" * 40, "platform": "x64", "build": "release"}}
        manifest = payload_root / "manifest.json"
        manifest.write_text(json.dumps(payload))
        compiled = output / "compile.json"
        compiled.write_text(json.dumps({"status": "passed", "source": {},
            "tlsPayload": {"path": "tls-payload/manifest.json", "sha256": release._sha256(manifest)}}))
        compile_calls = Mock(return_value=compiled)
        monkeypatch.setattr(android_validation, "validate_android", compile_calls)
        source_check = Mock()
        if outcome == "tls-pre-source": source_check.side_effect = RuntimeError("source moved before guest")
        if outcome == "tls-post-source": source_check.side_effect = [None, RuntimeError("source moved after guest")]
        monkeypatch.setattr(release, "_assert_emulebb_rust_package_provenance", source_check)
    monkeypatch.setattr(config, "resolve_required_workspace_roots", lambda: (workspace, output))
    source = {"build": {"commit": "1" * 40}, "harness": {"commit": "2" * 40}}
    provenance = Mock(return_value=source)
    if outcome == "source-change":
        provenance.side_effect = [source, source, {**source, "harness": {"commit": "3" * 40}}]
    monkeypatch.setattr(subject, "_guest_sources", provenance)
    monkeypatch.setattr(subject, "_kvm_group", lambda docker: "108")
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: {"origin": "local-development", "workflow": None})
    docker = Mock()
    docker.__enter__ = Mock(return_value=docker)
    docker.__exit__ = Mock(return_value=False)
    docker.run.return_value = SimpleNamespace(stdout="amd64")
    docker.prefix = []
    docker.path.side_effect = lambda p: str(p)
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda distro: docker)
    monkeypatch.setattr(linux_containers, "_builder_user", lambda docker: "1000:1000")
    tool_report = output / "tool-report.json"
    image_id = "sha256:" + "4" * 64
    tool_report.write_text(json.dumps({"image": {"id": image_id}, "runtimeExecution": "not-run",
        "inputs": subject.emulator_subset(subject.emulator_inputs(), (image,))}))
    prepare = Mock(return_value=tool_report)
    unused_prepare = Mock(side_effect=AssertionError("wrong toolchain role"))
    monkeypatch.setattr(subject, "prepare_emulator_toolchain", unused_prepare if apk_role else prepare)
    monkeypatch.setattr(subject, "prepare_apk_emulator_toolchain", prepare if apk_role else unused_prepare)
    captured = []

    def run(docker, arguments, log, *, timeout):
        captured.extend(arguments)
        assert timeout == (900 if tls else 480)
        if outcome == "failure":
            raise RuntimeError("private command output")
        guest = log.parent / "guest"
        guest.mkdir()
        value = {"schema": "emulebb.android.emulator-boot/1", "status": "passed", "scope": "guest-boot",
                 "applicationQualification": "not-run", "kvm": True,
                 "guest": {"sdk": api, "pageSize": (16384 if page == 4096 else 4096) if outcome == "mismatch" else page,
                     "codename": "REL", "machine": "x86_64", "emulator": True,
                     "supported64BitAbis": ["x86_64"]}}
        if outcome == "private-extra":
            value["guest"]["localAuthentication"] = "synthetic-private-token"
        if tls and outcome != "tls-missing":
            value["tls"] = {"schema": "emulebb.android.tls-execution/2", "status": "passed",
                "source": payload["source"] if outcome != "tls-source" else {}, "files": payload["files"],
                "freshProfileRestReadiness": "passed", "apkQualification": "not-run",
                "startup": {"schema": "emulebb.android.first-launch/1", "status": "passed",
                    "app": {**payload["buildIdentity"], "name": "eMuleBB", "apiVersion": "v1", "lifecycleState": "running"},
                    "profilePlacement": "executable-directory", "callerCwdDifferent": True,
                    "bootstrapSnakeCase": True, "bootstrapOwnerOnly": True,
                    "unauthenticatedStatus": 401, "authenticatedStatus": 200,
                    "shutdown": {"signal": "SIGTERM", "identityVerified": True, "exitCode": 0, "graceful": True, "forwardRemoved": True},
                    "webuiReadiness": "not-run", "apkQualification": "not-run", "physicalDeviceQualification": "not-run"},
                "cases": [{"name": name, "passed": 1, "failed": 0, "ignored": 0} for name in sorted(subject.TLS_CASE_NAMES)]}
            if outcome == "tls-names": value["tls"]["cases"][0]["name"] = "other-test"
            if outcome == "tls-ignored": value["tls"]["cases"][0]["ignored"] = 1
            if outcome == "tls-bool": value["tls"]["cases"][0]["failed"] = False
            if outcome == "tls-manifest": manifest.write_text(manifest.read_text() + "\n")
            if outcome == "tls-old-schema": value["tls"]["schema"] = "emulebb.android.tls-execution/1"
            if outcome == "tls-startup-missing": del value["tls"]["startup"]
            if outcome == "tls-startup-source": value["tls"]["startup"]["app"]["sourceRevision"] = "9" * 40
            if outcome == "tls-startup-auth": value["tls"]["startup"]["authenticatedStatus"] = 401
            if outcome == "tls-startup-shutdown": value["tls"]["startup"]["shutdown"]["exitCode"] = 1
        (guest / "report.json").write_text(json.dumps(value))

    monkeypatch.setattr(linux_containers, "run_owned_container", run)
    before = os.environ.copy()
    extra = {"tls_startup": True} if tls else {}
    if outcome in {"success", "private-extra", "tls-success"}:
        subject.probe_emulator_guest(layout, image=image, **extra)
    else:
        with pytest.raises(RuntimeError):
            subject.probe_emulator_guest(layout, image=image, **extra)
    assert os.environ == before
    if outcome == "tls-pre-source":
        assert not captured
        result = json.loads(next((output / "reports/android-emulator-boot").rglob("validation.json")).read_text())
        assert result["status"] == "failed" and result["tls"]["status"] == "failed"
        return
    assert captured[captured.index("--device") + 1] == "/dev/kvm"
    assert captured[captured.index("--group-add") + 1] == "108"
    assert captured[captured.index("--user") + 1] == "1000:1000"
    assert captured[captured.index("--network") + 1] == "none"
    assert "--read-only" in captured and "ALL" in captured and "no-new-privileges" in captured
    assert image_id in captured and "--privileged" not in captured
    assert str(harness) + ",target=/harness,readonly" in " ".join(captured)
    reports = list(output.glob("reports/android-emulator-boot/*/validation.json"))
    assert len(reports) == 1
    public = reports[0].read_text()
    value = json.loads(public)
    assert value["status"] == ("passed" if outcome in {"success", "private-extra", "tls-success"} else "failed")
    assert value["applicationQualification"] == "not-run" and value["source"] == source
    assert value["scope"] == "guest-boot" and "apk" not in value
    assert "--apk-source-sha" not in captured and "--apk-manifest-sha256" not in captured
    assert "synthetic-private-token" not in public and "localAuthentication" not in public and str(tmp_path) not in public
    public_output = capsys.readouterr().out
    if outcome == "failure":
        assert json.loads(public_output) == {"failureDetails": {"phase": "unknown"}}
        assert "private command output" not in public_output
    if tls:
        compile_calls.assert_called_once_with(layout, abis=("x86_64",), wsl_distro="Ubuntu", tls_payload=True)
        assert "--tls-source-sha" in captured and "--tls-manifest-sha256" in captured
        assert str(payload_root) + ",target=/tls-payload,readonly" in " ".join(captured)
        assert value["tls"]["status"] == ("passed" if outcome == "tls-success" else "failed")
        assert value["tls"]["capacityBefore"]["freeBytes"] == 30 * 1024**3
        assert value["tls"]["freeBytesBeforeBoot"] == 17 * 1024**3
    prepare.assert_called_once_with(layout, **({"image": image} if apk_role else {"images": (image,)}), wsl_distro="Ubuntu")
    unused_prepare.assert_not_called()


def test_guest_sources_reject_dirty_or_changed_revisions(tmp_path, monkeypatch):
    from emule_workspace import git

    monkeypatch.setattr(git, "git_output", lambda path, *a: " M script.py" if a[0] == "status" else "1" * 40)
    with pytest.raises(RuntimeError, match="clean build and harness"):
        subject._guest_sources(SimpleNamespace(tests_repo_root=tmp_path))


def test_failure_evidence_publishes_only_bounded_os_facts(tmp_path):
    directory = tmp_path / "guest"
    directory.mkdir()
    (directory / "report.json").write_text(json.dumps({
        "schema": "emulebb.android.emulator-boot/1", "phase": "guest-validation", "property": "pageSize",
        "error": "synthetic-private-token", "emulatorExitCode": 1,
        "observedGuest": {"sdk": "28", "codename": "REL", "pageSize": "4096", "qemu": "1",
            "machine": "/private/operator/path", "abis64": "x" * 129, "authentication": "synthetic-private-token"},
    }))
    assert subject._guest_failure_details(tmp_path) == {
        "phase": "guest-validation", "property": "pageSize", "emulatorExitCode": 1,
        "observedGuest": {"sdk": "28", "codename": "REL", "pageSize": "4096", "qemu": "1"}}


@pytest.mark.parametrize(("diagnostic", "expected"), [
    (b"ERROR | Not enough disk space to create userdata partition", "insufficient-storage"),
    (b"qemu-system-x86_64: Cannot allocate memory", "insufficient-memory"),
    (b"Could not access KVM kernel module: Permission denied", "kvm-unavailable"),
    (b"PANIC: Broken AVD system path. Check ANDROID_SDK_ROOT", "system-image"),
    (b"error while loading shared libraries: libexample.so", "missing-library"),
    (b"FATAL: Cannot start emulator. Private path and credentials", "unclassified"),
])
def test_boot_exit_classifies_a_bounded_private_log_without_copying_it(tmp_path, diagnostic, expected):
    guest = tmp_path / "guest"
    guest.mkdir()
    report = {"schema": "emulebb.android.emulator-boot/1", "phase": "guest-boot",
              "error": "Owned Android emulator exited before boot; inspect the private emulator log",
              "emulatorExitCode": 1}
    (guest / "report.json").write_text(json.dumps(report))
    private = guest / "emulator.log"
    private.write_bytes(b"private-marker " * 18000 + diagnostic + b" private-marker")
    details = subject._guest_failure_details(tmp_path)
    assert details == {"phase": "guest-boot", "reason": "emulator-exited-before-boot",
                       "emulatorExitCode": 1, "emulatorDiagnostic": expected}
    report["phase"] = "apk-lifecycle"
    (guest / "report.json").write_text(json.dumps(report))
    assert "emulatorDiagnostic" not in subject._guest_failure_details(tmp_path)
    private.unlink()
    try:
        private.symlink_to(guest / "report.json")
    except OSError:
        return
    report["phase"] = "guest-boot"
    (guest / "report.json").write_text(json.dumps(report))
    assert "emulatorDiagnostic" not in subject._guest_failure_details(tmp_path)


@pytest.mark.parametrize("message,reason", [
    ("Owned Android emulator did not complete boot within its bound", "guest-boot-timeout"),
    ("Owned Android emulator exited before boot; inspect the private emulator log", "emulator-exited-before-boot"),
    ("Owned Android emulator cleanup failed", "owned-emulator-cleanup-failed")])
def test_boot_failure_diagnostics_use_only_fixed_reason_codes(tmp_path, message, reason):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({
        "schema": "emulebb.android.emulator-boot/1", "phase": "guest-boot", "error": message}))
    assert subject._guest_failure_details(tmp_path) == {"phase": "guest-boot", "reason": reason}


@pytest.mark.parametrize(("message", "reason"), [
    ("Owned Android emulator did not retain the interactive display timeout", "display-timeout-mismatch"),
    ("Owned Android ADB command failed", "owned-adb-command-failed"),
    ("private settings output", None),
])
def test_display_setup_failure_is_distinct_from_guest_validation(tmp_path, message, reason):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({
        "schema": "emulebb.android.emulator-boot/1", "phase": "apk-display-setup",
        "property": "pageSize", "error": message}))
    expected = {"phase": "apk-display-setup"}
    if reason:
        expected["reason"] = reason
    assert subject._guest_failure_details(tmp_path) == expected


@pytest.mark.parametrize(("message", "reason"), [
    ("Hosted Android network preparation requires a fresh debuggable guest", "guest-network-owner"),
    ("Hosted Android guest lacks stable IPv4 before APK installation", "guest-ipv4-unavailable"),
    ("Hosted Android guest lacks stable IPv4 before APK installation: private route", None),
])
def test_guest_network_preparation_keeps_only_public_reason_codes(tmp_path, message, reason):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({
        "schema": "emulebb.android.emulator-boot/1", "phase": "guest-validation", "error": message}))
    expected = {"phase": "guest-validation"}
    if reason:
        expected["reason"] = reason
    assert subject._guest_failure_details(tmp_path) == expected


def test_upgrade_failure_keeps_only_the_current_owned_stage_and_reason(tmp_path):
    (tmp_path / "guest").mkdir()
    report = tmp_path / "guest/report.json"
    report.write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1",
                                  "phase": "apk-upgrade-partial-admission", "error": "private tool output"}))
    assert subject._guest_failure_details(tmp_path) == {"phase": "apk-upgrade-partial-admission"}
    report.write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1",
                                  "phase": "apk-upgrade-baseline-profile-capture",
                                  "error": "Android baseline did not leave the selected pristine profile schema"}))
    assert subject._guest_failure_details(tmp_path) == {"phase": "apk-upgrade-baseline-profile-capture",
                                                      "reason": "upgrade-baseline-profile"}
    report.write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1",
                                  "phase": "apk-upgrade-resume-delivery",
                                  "error": "Android upgraded delivery substituted another download"}))
    assert subject._guest_failure_details(tmp_path) == {"phase": "apk-upgrade-resume-delivery",
                                                      "reason": "upgrade-delivery-identity"}


@pytest.mark.parametrize(("phase", "message", "reason"), [
    ("apk-upgrade-resume-delivery", "Rust download admission returned an invalid job identity",
     "upgrade-delivery-identity"),
    ("apk-upgrade-candidate-readback", "Android candidate did not preserve the selected schema, identity and settings",
     "upgrade-candidate-profile"),
    ("apk-upgrade-candidate-readback", "Same-schema Android update changed bootstrap settings or created migration state",
     "upgrade-candidate-bootstrap"),
    ("apk-upgrade-candidate-readback", "Android migration backup differs from the original profile",
     "upgrade-backup-profile"),
])
def test_signed_upgrade_reports_current_profile_and_delivery_checks(tmp_path, phase, message, reason):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({
        "schema": "emulebb.android.emulator-boot/1", "phase": phase, "error": message}))
    assert subject._guest_failure_details(tmp_path) == {"phase": phase, "reason": reason}


@pytest.mark.parametrize("fault", [None, "private-case", "duplicate", "private-enums", "oversize", "malformed", "schema"])
@pytest.mark.parametrize("phase", ["apk-basic", "apk-lifecycle", "apk-profile-upgrade"])
def test_apk_failure_progress_projects_only_source_owned_completed_cases(tmp_path, fault, phase):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1",
        "phase": phase, "error": "synthetic-private-key-and-ui"}))
    receipt = {"schema": "emulebb.android.apk-lifecycle/1", "status": "failed", "runtimeExecution": "executed",
        "cases": [{"name": "authenticated-rest", "status": "passed"}], "private": "synthetic-private-key-and-ui"}
    if fault == "private-case": receipt["cases"][0]["name"] = "synthetic-private-key-and-ui"
    if fault == "duplicate": receipt["cases"] *= 2
    if fault == "private-enums": receipt.update(status=["synthetic-private"], runtimeExecution="synthetic-private")
    if fault == "schema": receipt["schema"] = "unknown"
    text = " " * 65537 if fault == "oversize" else "not json" if fault == "malformed" else json.dumps(receipt)
    (tmp_path / "guest/apk-lifecycle.json").write_text(text)
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"authenticated-rest", "install"}))
    if fault in {"oversize", "malformed", "schema"}:
        assert result == {"phase": phase}
    else:
        expected = {} if fault == "private-enums" else {"status": "failed", "runtimeExecution": "executed"}
        if fault not in {"private-case", "duplicate"}: expected["completedCases"] = ["authenticated-rest"]
        assert result == {"phase": phase, "apkProgress": expected}
    assert "synthetic-private" not in json.dumps(result)


@pytest.mark.parametrize("phase, expected", [
    ("apk-basic", "apk-basic"), ("apk-basic-private", "unknown"),
    ("apk-upgrade-private", "unknown"), ("apk-display-setup", "apk-display-setup"),
])
def test_android_11_boot_keeps_only_the_fixed_phase_and_scoped_progress(tmp_path, phase, expected):
    guest = tmp_path / "guest"
    guest.mkdir()
    observed = {"sdk": "30", "machine": "x86_64", "pageSize": "4096", "qemu": "1"}
    (guest / "report.json").write_text(json.dumps({
        "schema": "emulebb.android.emulator-boot/1", "phase": phase,
        "observedGuest": {**observed, "ui": "private"}, "error": "private",
    }))
    details = {"phase": expected, "observedGuest": observed}
    names = frozenset({"install"})
    assert subject._guest_failure_details(tmp_path, apk_case_names=names) == details
    (guest / "apk-lifecycle.json").write_text(json.dumps({
        "schema": "emulebb.android.apk-lifecycle/1", "status": "failed",
        "cases": [{"name": "install", "status": "passed"}],
        "failure": {"stage": "initial-wait-running", "code": "private"},
    }))
    assert subject._guest_failure_details(tmp_path) == details
    if phase == "apk-basic":
        details["apkProgress"] = {"status": "failed", "completedCases": ["install"]}
    assert subject._guest_failure_details(tmp_path, apk_case_names=names) == details


def test_upgrade_install_failure_projects_its_closed_adb_reason(tmp_path):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({
        "schema": "emulebb.android.emulator-boot/1", "phase": "apk-upgrade-resume-install",
        "error": "Owned Android ADB command failed",
    }))
    (tmp_path / "guest/apk-lifecycle.json").write_text(json.dumps({
        "schema": "emulebb.android.apk-lifecycle/1", "status": "failed",
        "failure": {"stage": "signed-upgrade", "code": "adb-command-failed", "adb": {
            "operation": "install", "reason": "apk-update-incompatible", "exitCategory": "nonzero",
            "detail": "private APK path",
        }},
    }))
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({"signed-upgrade"}), apk_failure_codes=frozenset({"adb-command-failed"}))
    assert result["phase"] == "apk-upgrade-resume-install"
    assert result["apkProgress"]["failure"]["adb"] == {
        "operation": "install", "reason": "apk-update-incompatible", "exitCategory": "nonzero",
    }


@pytest.mark.parametrize("operation", [
    "shell-wm-size", "shell-ui-snapshot-cleanup", "shell-uiautomator-dump",
    "device-command", "shell-uiautomator-dump /synthetic-private",
])
def test_file_link_stop_evidence_keeps_only_closed_adb_operations(tmp_path, operation):
    guest = tmp_path / "guest"
    guest.mkdir()
    (guest / "report.json").write_text(json.dumps({
        "schema": "emulebb.android.emulator-boot/1", "phase": "apk-lifecycle",
    }))
    (guest / "apk-lifecycle.json").write_text(json.dumps({
        "schema": "emulebb.android.apk-lifecycle/1",
        "failure": {
            "stage": "file-link-stop-observe", "code": "adb-command-failed",
            "adb": {"operation": operation, "reason": "unclassified-command-failure",
                    "exitCategory": "nonzero", "stderr": "synthetic-private"},
        },
    }))
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"graceful-stop"}),
        apk_failure_stages=frozenset({"file-link-stop-observe"}), apk_failure_codes=frozenset({"adb-command-failed"}))
    expected = {"reason": "unclassified-command-failure", "exitCategory": "nonzero"}
    if "synthetic-private" not in operation:
        expected["operation"] = operation
    assert result["apkProgress"]["failure"]["adb"] == expected
    assert "synthetic-private" not in json.dumps(result)


@pytest.mark.parametrize("fault", [None, "stage", "code", "phase", "control-bool", "control-name"])
@pytest.mark.parametrize("phase", ["apk-basic", "apk-lifecycle"])
def test_apk_failure_substage_and_ui_facts_are_enum_and_bool_only(tmp_path, fault, phase):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1",
        "phase": phase, "property": "pageSize", "error": "synthetic-private-key-and-ui"}))
    failure = {"stage": "launch-main", "code": "required-control-missing", "servicePhase": "Stopped",
        "controls": {"api_key": {"present": False, "enabled": False, "text": "synthetic-private-key-and-ui"}},
        "message": "synthetic-private-key-and-ui"}
    if fault == "stage": failure["stage"] = ["synthetic-private"]
    if fault == "code": failure["code"] = "synthetic-private"
    if fault == "phase": failure["servicePhase"] = "synthetic-private"
    if fault == "control-bool": failure["controls"]["api_key"]["enabled"] = 1
    if fault == "control-name": failure["controls"] = {"synthetic-private": {"present": True, "enabled": True}}
    (tmp_path / "guest/apk-lifecycle.json").write_text(json.dumps({"schema": "emulebb.android.apk-lifecycle/1",
        "status": "failed", "runtimeExecution": "not-run", "cases": [], "failure": failure}))
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({"launch-main"}), apk_failure_codes=frozenset({"required-control-missing"}))
    expected = {"phase": phase, "apkProgress": {"status": "failed", "runtimeExecution": "not-run", "completedCases": []}}
    if fault not in {"stage", "code"}:
        safe = {"stage": "launch-main", "code": "required-control-missing", "controls": {}}
        if fault != "phase": safe["servicePhase"] = "Stopped"
        if fault not in {"control-bool", "control-name"}: safe["controls"] = {"api_key": {"present": False, "enabled": False}}
        expected["apkProgress"]["failure"] = safe
    assert result == expected
    assert "synthetic-private" not in json.dumps(result) and "property" not in result


@pytest.mark.parametrize("invalid", [False, True])
def test_navigation_facts_are_closed_bounded_and_not_raw_ui(tmp_path, invalid):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1", "phase": "apk-lifecycle"}))
    navigation = {"control": "start_service", "displayBounds": [0, 0, 1080, 1920],
        "scrollBounds": [0, 100, 1080, 1800], "lastGesture": [500, 1500, 500, 300],
        "forwardAttempts": 6, "backwardAttempts": 0, "forwardProgress": 5, "backwardProgress": 0,
        "imeVisible": True, "focusedControl": "api_key", "imeInputShown": "oversize",
        "scrollable": True, "rawUi": "synthetic-private-key-and-ui"}
    boot = {"userUnlocked": True, "packageStopped": False, "bootReceiverResolved": True,
        "servicePresent": True, "serviceForeground": False, "serviceStartRequested": True,
        "allFilesAllowed": True, "notificationsGranted": False, "localNetworkGranted": True,
        "dozeWhitelisted": False, "backgroundRestricted": False, "latestDaemonExitReason": 10,
        "restAttempts": 30, "restConnectionFailures": 29, "restHttpResponses": 1, "lastHttpStatus": 503,
        "rawLog": "synthetic-private-key-and-ui"}
    if invalid:
        navigation.update(displayBounds=[True, 0, 1080, 1920], scrollBounds=[0, 0, 1],
            lastGesture=[0, -1, 1, 32769], forwardAttempts=7, backwardAttempts=-1,
            forwardProgress=True, backwardProgress="synthetic-private", imeVisible=1,
            focusedControl="synthetic-private", imeInputShown="synthetic-private", scrollable=1)
        boot.update({name: "synthetic-private" for name, value in boot.items() if type(value) is bool})
        boot.update(latestDaemonExitReason=17, restAttempts=0, restConnectionFailures=True,
            restHttpResponses=1025, lastHttpStatus=600)
    (tmp_path / "guest/apk-lifecycle.json").write_text(json.dumps({"schema": "emulebb.android.apk-lifecycle/1",
        "failure": {"stage": "task-manager-stop", "code": "listener-still-running", "navigation": navigation, "boot": boot}}))
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({"task-manager-stop"}), apk_failure_codes=frozenset({"listener-still-running"}),
        apk_navigation_controls=frozenset({"start_service"}))
    facts = result["apkProgress"]["failure"]
    assert facts["navigation"] == ({"control": "start_service"} if invalid else {
        key: value for key, value in navigation.items() if key != "rawUi"})
    assert "boot" not in facts
    assert "synthetic-private" not in json.dumps(result)
    navigation["control"] = "synthetic-private"
    (tmp_path / "guest/apk-lifecycle.json").write_text(json.dumps({"schema": "emulebb.android.apk-lifecycle/1",
        "failure": {"stage": "task-manager-stop", "code": "listener-still-running", "navigation": navigation}}))
    assert "navigation" not in subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({"task-manager-stop"}), apk_failure_codes=frozenset({"listener-still-running"}),
        apk_navigation_controls=frozenset({"start_service"}))["apkProgress"]["failure"]


@pytest.mark.parametrize('invalid', [False, True])
def test_lifecycle_failure_details_are_independently_filtered(tmp_path, invalid):
    (tmp_path / 'guest').mkdir()
    (tmp_path / 'guest/report.json').write_text(json.dumps({'schema': 'emulebb.android.emulator-boot/1', 'phase': 'apk-lifecycle'}))
    failure = {'stage': 'local-transfer', 'code': 'other',
        'networkWait': {'state': 'waiting', 'phase': 'Starting', 'text': 'private'},
        'transfer': {'phase': 'await-completed-delivery', 'code': 'await-completed-delivery-failed',
            'adb': {'operation': 'push', 'reason': 'no-space', 'exitCategory': 'nonzero', 'raw': 'private'},
            'rest': {'httpStatus': 409, 'apiCode': 'DOWNLOAD_CONFLICT', 'coreContext': 'unrecognized', 'raw': 'private'},
            'ownedFixture': {'code': 'inventory-invalid', 'filesRemoved': 1, 'raw': 'private'}}}
    if invalid:
        failure['networkWait'] = {'state': 'private', 'phase': 'private'}
        failure['transfer']['phase'] = 'private'
    (tmp_path / 'guest/apk-lifecycle.json').write_text(json.dumps({'schema': 'emulebb.android.apk-lifecycle/1', 'failure': failure}))
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({'install'}),
        apk_failure_stages=frozenset({'local-transfer'}), apk_failure_codes=frozenset({'other'}))
    safe = result['apkProgress']['failure']
    if invalid:
        assert 'networkWait' not in safe and 'transfer' not in safe
    else:
        assert safe['networkWait'] == {'state': 'waiting', 'phase': 'Starting'}
        assert safe['transfer']['rest']['httpStatus'] == 409 and safe['transfer']['adb']['exitCategory'] == 'nonzero'
        assert safe['transfer']['ownedFixture'] == {'code': 'inventory-invalid', 'filesRemoved': 1}
    assert 'private' not in json.dumps(result)


@pytest.mark.parametrize(("phase", "transfer_phase", "fault"), [
    ("apk-upgrade-history-delivery", "await-completed-delivery", None),
    ("apk-upgrade-candidate-profile", "await-completed-delivery", None),
    ("apk-upgrade-resume-retention", "await-completed-delivery", None),
    ("apk-upgrade-resume-delivery", "await-completed-delivery", None),
    ("apk-upgrade-resume-settings", "await-completed-delivery", "unrelated-stage"),
    ("apk-lifecycle", "await-completed-delivery", "unrelated-stage"),
    ("apk-upgrade-resume-delivery", "enqueue-owned-transfer", "unrelated-transfer"),
    ("apk-upgrade-resume-delivery", "await-completed-delivery", "invalid-code"),
    ("apk-upgrade-resume-delivery", "await-completed-delivery", "invalid-sample"),
    ("apk-upgrade-resume-delivery", "await-completed-delivery", "not-timeout"),
])
def test_signed_upgrade_projects_only_verified_delivery_timeout(tmp_path, phase, transfer_phase, fault):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({
        "schema": "emulebb.android.emulator-boot/1", "phase": phase,
        "error": "APK transfer campaign failed: await-completed-delivery-failed"}))
    safe = {"sharedLookup": "missing", "transferPresence": "present", "state": "completed",
            "sizeBytes": 12582912, "payloadVerified": True, "deliveryState": "delivered",
            "deliveryOwnership": "owned", "deliveryPathPresent": True}
    sample = {**safe, "path": "private", "hash": "private", "apiKey": "private"}
    completion = {"reason": "deadline-exhausted", "samples": [sample]}
    transfer = {"phase": transfer_phase, "code": transfer_phase + "-failed", "completion": completion,
                "rest": {"httpStatus": 404}, "raw": "private"}
    if fault == "invalid-code":
        transfer["code"] = "private"
    if fault == "invalid-sample":
        sample["sharedLookup"] = "private"
    if fault == "not-timeout":
        completion["reason"] = "lookup-failed"
    failure = {"stage": "signed-upgrade", "code": "other", "transfer": transfer}
    (tmp_path / "guest/apk-lifecycle.json").write_text(json.dumps({
        "schema": "emulebb.android.apk-lifecycle/1", "failure": failure}))
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({"signed-upgrade"}), apk_failure_codes=frozenset({"other"}))
    output = result["apkProgress"]["failure"]
    if fault:
        assert "transfer" not in output and "reason" not in result
    else:
        assert result["reason"] == "upgrade-delivery-timeout"
        assert output["transfer"] == {"phase": transfer_phase, "code": transfer_phase + "-failed",
                                      "completion": {"reason": "deadline-exhausted", "samples": [safe]}}
    assert "private" not in json.dumps(result)


def test_completion_sample_omits_malformed_delivery_state_and_verification_fields():
    sample = {"sharedLookup": "unavailable", "transferPresence": "present"}
    invalid = {**sample, "deliveryState": ["delivered"], "deliveryOwnership": "private", "payloadVerified": 1}
    projected = subject._safe_transfer_completion({"reason": "deadline-exhausted", "samples": [invalid]})
    assert projected["samples"] == [sample]


@pytest.mark.parametrize("phase", ["await-completed-delivery", "enqueue-owned-transfer"])
def test_completion_failure_observations_are_independently_projected(tmp_path, phase):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1", "phase": "apk-lifecycle"}))
    sample = {"sharedLookup": "missing", "transferPresence": "present", "state": "completing", "progress": 1.0,
        "completedBytes": 262144, "sizeBytes": 262144, "partsObtained": 1, "partsTotal": 1,
        "deliveryPathPresent": False, "deliveryErrorCategory": "atomic-no-replace-unsupported"}
    untrusted = {**sample, "path": "private", "deliveryError": "private", "hash": "private", "apiKey": "private"}
    completion = {"reason": "deadline-exhausted", "samples": [untrusted, untrusted], "raw": "private"}
    failure = {"stage": "local-transfer", "code": "other", "transfer": {
        "phase": phase, "code": phase + "-failed", "completion": completion}}
    (tmp_path / "guest/apk-lifecycle.json").write_text(json.dumps({"schema": "emulebb.android.apk-lifecycle/1", "failure": failure}))
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({"local-transfer"}), apk_failure_codes=frozenset({"other"}))
    transfer = result["apkProgress"]["failure"]["transfer"]
    if phase == "await-completed-delivery":
        assert transfer["completion"] == {"reason": "deadline-exhausted", "samples": [sample, sample]}
    else:
        assert "completion" not in transfer
    assert "private" not in json.dumps(result)


@pytest.mark.parametrize("change", [
    {"reason": "private"}, {"reason": []}, {"samples": []}, {"samples": [None]},
    {"samples": [{"sharedLookup": [], "transferPresence": "present"}]},
    {"samples": [{"sharedLookup": "missing", "transferPresence": {}}]},
    {"samples": [{"sharedLookup": "missing", "transferPresence": "present"}] * 3},
])
def test_completion_failure_rejects_unknown_or_unbounded_samples(change):
    value = {"reason": "lookup-failed", "samples": [{"sharedLookup": "missing", "transferPresence": "absent"}]}
    value.update(change)
    assert subject._safe_transfer_completion(value) == {}


@pytest.mark.parametrize("progress", [True, -1, 1.01, float("nan"), float("inf"), "private", {}, []])
def test_completion_failure_excludes_invalid_numbers_and_arbitrary_categories(progress):
    sample = {"sharedLookup": "metadata-mismatch", "transferPresence": "present", "state": [], "progress": progress,
        "completedBytes": True, "sizeBytes": 2**64, "partsObtained": -1, "partsTotal": 2**32,
        "deliveryPathPresent": "private", "deliveryErrorCategory": {"raw": "private"}}
    assert subject._safe_transfer_completion({"reason": "lookup-failed", "samples": [sample]}) == {
        "reason": "lookup-failed", "samples": [{"sharedLookup": "metadata-mismatch", "transferPresence": "present"}]}


def test_completion_failure_preserves_zeroes_limits_and_omits_absent_transfer_fields():
    sample = {"sharedLookup": "missing", "transferPresence": "present", "state": "downloading", "progress": 0,
        "completedBytes": 0, "sizeBytes": 2**64 - 1, "partsObtained": 0, "partsTotal": 2**32 - 1,
        "deliveryPathPresent": False, "deliveryErrorCategory": "none"}
    absent = {**sample, "transferPresence": "absent"}
    assert subject._safe_transfer_completion({"reason": "deadline-exhausted", "samples": [sample, absent]}) == {
        "reason": "deadline-exhausted", "samples": [sample, {"sharedLookup": "missing", "transferPresence": "absent"}]}


@pytest.mark.parametrize("invalid", [False, True])
def test_new_failure_diagnostics_are_closed_and_never_publish_raw_values(tmp_path, invalid):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1", "phase": "apk-lifecycle"}))
    launch = {"result": "ok", "resumed": "other", "window": "absent", "process": "present", "keyguard": "showing", "raw": "private"}
    modes = {"uidMode": "deny", "packageMode": "allow", "defaultMode": "unavailable", "raw": "private"}
    boot = {"allFilesBeforeReboot": modes, "allFilesAfterReboot": modes,
            "serviceNotificationState": "waiting-for-network", "nativeRouteProbe": "unavailable", "raw": "private"}
    if invalid:
        launch = {key: "private" for key in launch}
        boot.update(allFilesBeforeReboot={"uidMode": "private"}, allFilesAfterReboot=[],
                    serviceNotificationState="private", nativeRouteProbe="private")
    (tmp_path / "guest/apk-lifecycle.json").write_text(json.dumps({"schema": "emulebb.android.apk-lifecycle/1",
        "failure": {"stage": "wait-stopped", "code": "app-not-visible", "initialLaunch": launch, "boot": boot}}))
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({'install'}),
        apk_failure_stages=frozenset({'wait-stopped'}), apk_failure_codes=frozenset({'app-not-visible'}))
    failure = result['apkProgress']['failure']
    if invalid:
        assert 'initialLaunch' not in failure and 'boot' not in failure
    else:
        assert failure['initialLaunch'] == {key: value for key, value in launch.items() if key != 'raw'}
        assert 'boot' not in failure
    assert 'private' not in json.dumps(result)


@pytest.mark.parametrize("stage, browser_phase, fields", [
    ("initial-wait-running", "confirm", {
        "networkWait": {"state": "waiting"},
        "startupRoutes": {"frameworkDefault": "present", "kernelIpv6MainDefault": "unavailable",
                          "uidIpv4RouteSources": "one-reported",
                          "uidIpv4RouteQueries": ["query-failed", "source-present"]},
    }),
    *(("file-link-webui-confirmation", phase, {"fileLinkBrowser": {"phase": phase}})
      for phase in ("handoff-navigation", "sign-in", "api-key-input", "connect-submit", "link-prefill", "confirm")),
    ("file-link-webui-confirmation", "synthetic-private", {}),
    ("wait-stopped", "link-prefill", {}),
])
def test_startup_and_browser_failure_evidence_is_stage_bound(tmp_path, stage, browser_phase, fields):
    guest = tmp_path / "guest"
    guest.mkdir()
    (guest / "report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1", "phase": "apk-lifecycle"}))
    (guest / "apk-lifecycle.json").write_text(json.dumps({
        "schema": "emulebb.android.apk-lifecycle/1", "failure": {
            "stage": stage, "code": "test", "networkWait": {"state": "waiting"},
            "startupRoutes": {"frameworkDefault": "present", "kernelIpv4MainDefault": "synthetic-private",
                              "kernelIpv6MainDefault": "unavailable", "uidIpv4RouteSources": "one-reported",
                              "uidIpv4RouteQueries": ["query-failed", "source-present"],
                              "raw": "synthetic-private"},
            "fileLinkBrowser": {"phase": browser_phase, "raw": "synthetic-private"},
        },
    }))
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({stage}), apk_failure_codes=frozenset({"test"}))
    failure = result["apkProgress"]["failure"]
    for key in ("startupRoutes", "fileLinkBrowser"):
        assert failure.get(key) == fields.get(key)
    assert "synthetic-private" not in json.dumps(result)


@pytest.mark.parametrize("queries", [
    None, ["source-absent"], ["query-failed", "source-absent", "source-present"],
    ["query-failed", "synthetic-private"], ["source-absent", {"command": "synthetic-private"}],
])
def test_android_startup_uid_query_sanitizer_rejects_unexpected_shapes_and_values(tmp_path, queries):
    guest = tmp_path / "guest"
    guest.mkdir()
    (guest / "report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1", "phase": "apk-lifecycle"}))
    (guest / "apk-lifecycle.json").write_text(json.dumps({
        "schema": "emulebb.android.apk-lifecycle/1", "failure": {
            "stage": "initial-wait-running", "code": "test", "networkWait": {"state": "waiting"},
            "startupRoutes": {"uidIpv4RouteQueries": queries, "uidIpv4RouteSources": "neither-reported"},
        },
    }))
    result = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({"initial-wait-running"}), apk_failure_codes=frozenset({"test"}))
    assert result["apkProgress"]["failure"]["startupRoutes"] == {"uidIpv4RouteSources": "neither-reported"}
    assert "synthetic-private" not in json.dumps(result)


@pytest.mark.parametrize("stage, code, details, expected", [
    ("notification-denial", "device-locked", {
        "guard": "before-start", "source": "window-policy", "hierarchyOwner": "mixed",
        "policySignal": "mShowingLockscreen", "wakefulness": "Dozing", "isPowered": "true",
        "stayOn": "false", "windowFocus": "unavailable", "keyguard": "showing", "resumed": "other",
        "raw": "synthetic-private",
    }, {
        "guard": "before-start", "source": "window-policy", "hierarchyOwner": "mixed",
        "policySignal": "mShowingLockscreen", "wakefulness": "Dozing", "isPowered": "true",
        "stayOn": "false", "windowFocus": "unavailable", "keyguard": "showing", "resumed": "other",
    }),
    ("notification-denial", "app-not-visible", {
        "source": "hierarchy", "guard": "synthetic-private", "isPowered": True, "stayOn": 1,
        "resumed": ["synthetic-private"], "windowFocus": {"raw": "synthetic-private"}, "keyguard": "owned",
    }, {"source": "hierarchy"}),
    ("notification-denial", "device-locked", {"wakefulness": "synthetic-private"}, None),
    ("notification-denial", "device-locked", {"policySignal": "mIsShowing"}, {"policySignal": "mIsShowing"}),
    ("notification-denial", "device-locked", {"policySignal": "mInputRestricted"}, {"policySignal": "mInputRestricted"}),
    ("notification-denial", "app-not-visible", {"policySignal": "monitor-unavailable"}, {"policySignal": "monitor-unavailable"}),
    ("notification-denial", "app-not-visible", {"policySignal": "synthetic-private"}, None),
    ("notification-denial", "device-locked", ["synthetic-private"], None),
    ("wait-stopped", "device-locked", {"source": "system-ui"}, None),
    ("notification-denial", "timeout", {"source": "system-ui"}, None),
])
def test_notification_visibility_is_closed_and_bound_to_failure(tmp_path, stage, code, details, expected):
    guest = tmp_path / "guest"
    guest.mkdir()
    (guest / "report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1", "phase": "apk-lifecycle"}))
    (guest / "apk-lifecycle.json").write_text(json.dumps({"schema": "emulebb.android.apk-lifecycle/1",
        "failure": {"stage": stage, "code": code, "notificationVisibility": details}}))
    report = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({stage}), apk_failure_codes=frozenset({code}))
    failure = {"stage": stage, "code": code}
    if expected is not None:
        failure["notificationVisibility"] = expected
    assert report["apkProgress"]["failure"] == failure
    assert "synthetic-private" not in json.dumps(report)


@pytest.mark.parametrize("stage, changes, allowed", [
    ("wait-stopped", {}, True),
    ("initial-wait-running", {}, False),
    ("wait-stopped", {"ran": 1}, False),
    ("wait-stopped", {"ran": False}, False),
    ("wait-stopped", {"decision": ["synthetic-private"]}, False),
    ("wait-stopped", {"result": "synthetic-private"}, False),
])
def test_initial_visibility_recovery_keeps_only_closed_stage_bound_facts(tmp_path, stage, changes, allowed):
    guest = tmp_path / "guest"
    guest.mkdir()
    (guest / "report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1", "phase": "apk-lifecycle"}))
    summary = {"ran": True, "decision": "relaunch-owned-activity", "result": "controls-wait-failed",
               "firstVisibility": {"resumed": "owned", "window": "present", "windowFocus": "other",
                                   "hierarchyOwner": "other", "process": "synthetic-private",
                                   "keyguard": ["synthetic-private"], "raw": "synthetic-private"},
               "focusedWindowFallback": {"selection": "focus-not-application", "defaultDisplayFocus": "other",
                                         "windowType": "input-method",
                                         "raw": "synthetic-private"},
               "postRelaunchHierarchyOwner": "empty", "raw": "synthetic-private"}
    (guest / "apk-lifecycle.json").write_text(json.dumps({"schema": "emulebb.android.apk-lifecycle/1",
        "failure": {"stage": stage, "code": "app-not-visible", "visibilityRecovery": {**summary, **changes}}}))
    report = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({stage}), apk_failure_codes=frozenset({"app-not-visible"}))
    actual = report["apkProgress"]["failure"].get("visibilityRecovery")
    if allowed:
        assert actual == {"ran": True, "decision": "relaunch-owned-activity", "result": "controls-wait-failed",
                          "firstVisibility": {"resumed": "owned", "window": "present", "windowFocus": "other",
                                              "hierarchyOwner": "other"}, "postRelaunchHierarchyOwner": "empty",
                          "focusedWindowFallback": {"selection": "focus-not-application", "defaultDisplayFocus": "other",
                                                    "windowType": "input-method"}}
    else:
        assert actual is None
    assert "synthetic-private" not in json.dumps(report)


@pytest.mark.parametrize("result, selection, focus", [
    ("controls-wait-failed", "synthetic-private", "other"),
    ("controls-wait-failed", ["synthetic-private"], "other"),
    ("controls-wait-failed", "accepted", "synthetic-private"),
    ("relaunch-failed", "accepted", "other"),
])
def test_focused_window_failure_projection_excludes_invalid_or_misplaced_facts(result, selection, focus):
    recovery = subject._safe_visibility_recovery({
        "ran": True, "decision": "relaunch-owned-activity", "result": result,
        "focusedWindowFallback": {"selection": selection, "defaultDisplayFocus": focus},
    })
    assert recovery == {"ran": True, "decision": "relaunch-owned-activity", "result": result}


@pytest.mark.parametrize(("selection", "window_type", "expected"), [
    ("focus-not-application", "system", "system"),
    ("focus-not-application", "unknown", "unknown"),
    ("focus-not-application", "system /synthetic-private", None),
    ("focus-not-application", {"title": "synthetic-private"}, None),
    ("focus-not-application", None, None),
    ("hierarchy-not-owned", "system", None),
    ("accepted", "system", None),
])
def test_focused_window_failure_projection_keeps_only_closed_rejected_window_types(selection, window_type, expected):
    recovery = subject._safe_visibility_recovery({
        "ran": True, "decision": "relaunch-owned-activity", "result": "controls-wait-failed",
        "focusedWindowFallback": {"selection": selection, "defaultDisplayFocus": "unavailable", "windowType": window_type,
                                  "title": "synthetic-private", "raw": "/synthetic-private"},
    })
    fallback = {"selection": selection, "defaultDisplayFocus": "unavailable"}
    if expected is not None:
        fallback["windowType"] = expected
    assert recovery["focusedWindowFallback"] == fallback
    assert "synthetic-private" not in json.dumps(recovery)


@pytest.mark.parametrize("invalid", [False, True])
def test_post_failure_ui_cannot_rewrite_stop_failure_or_expose_raw_error(tmp_path, invalid):
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1", "phase": "apk-lifecycle"}))
    post_ui = {"servicePhase": "Running", "resumeOnBoot": False, "errorCategory": "required-files-permission",
        "error": "synthetic-private-error-and-key", "text": "synthetic-private-error-and-key"}
    if invalid:
        post_ui.update(servicePhase=["synthetic-private"], resumeOnBoot=1, errorCategory="synthetic-private")
    (tmp_path / "guest/apk-lifecycle.json").write_text(json.dumps({"schema": "emulebb.android.apk-lifecycle/1",
        "status": "failed", "runtimeExecution": "executed", "failure": {
            "stage": "task-manager-stop", "code": "listener-still-running", "boot": {"servicePresent": False},
            "postFailureUi": post_ui}}))
    value = subject._guest_failure_details(tmp_path, apk_case_names=frozenset({"install"}),
        apk_failure_stages=frozenset({"task-manager-stop"}), apk_failure_codes=frozenset({"listener-still-running"}),
        apk_post_failure_error_categories=frozenset({"required-files-permission", "unknown"}))
    expected_failure = {"stage": "task-manager-stop", "code": "listener-still-running"}
    if not invalid:
        expected_failure["postFailureUi"] = {"servicePhase": "Running", "errorCategory": "required-files-permission"}
    assert value == {"phase": "apk-lifecycle", "apkProgress": {"status": "failed", "runtimeExecution": "executed", "failure": expected_failure}}
    assert "synthetic-private" not in json.dumps(value)


@pytest.mark.parametrize("payload", ["not JSON", "[]", '{"schema":"other"}', " " * 65537],
                         ids=["malformed", "array", "schema", "oversize"])
def test_missing_or_invalid_failure_receipt_cannot_claim_a_boot_phase(tmp_path, payload):
    assert subject._guest_failure_details(tmp_path) == {"phase": "unknown"}
    (tmp_path / "guest").mkdir()
    (tmp_path / "guest/report.json").write_text(payload)
    assert subject._guest_failure_details(tmp_path) == {"phase": "unknown"}


@pytest.mark.parametrize("step, file, expected", [
    ("sha256sum", "daemon-tests", {"uploadStep": "sha256sum", "uploadFile": "daemon-tests"}),
    ("mkdir", None, {"uploadStep": "mkdir"}),
    (["sha256sum"], "/private/path/core-tests", {}),
    ("private", {"private": True}, {}),
])
def test_tls_file_failure_exposes_only_fixed_names(tmp_path, step, file, expected):
    directory = tmp_path / "guest"
    directory.mkdir()
    progress = {"failureStage": "payload-upload", "uploadFile": file, "uploadStep": step}
    (directory / "report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1",
        "phase": "tls-execution", "tlsProgress": progress}))
    assert subject._guest_failure_details(tmp_path)["tlsProgress"] == {"failureStage": "payload-upload", **expected}


@pytest.mark.parametrize("private", [False, True])
def test_tls_failure_diagnostics_allow_only_fixed_owner_codes_and_stages(tmp_path, private):
    directory = tmp_path / "guest"
    directory.mkdir()
    case = sorted(subject.TLS_CASE_NAMES)[0]
    progress = {"stage": "cleanup-forward", "failureStage": "daemon-admission", "activeCase": case,
                "completedCases": sorted(subject.TLS_CASE_NAMES), "daemonExitCode": 101,
                "errorType": "RuntimeError",
                "failureMessage": "Android daemon executable path differs; refusing to signal it"}
    if private:
        progress = {"stage": "synthetic-private-token", "failureStage": "synthetic-private-token",
                    "activeCase": ["synthetic-private-token"], "completedCases": ["synthetic-private-token"],
                    "daemonExitCode": True, "failureMessage": "synthetic-private-token", "errorType": "synthetic-private-token"}
    (directory / "report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1",
        "phase": "tls-execution", "error": "synthetic-private-cleanup-error", "tlsProgress": progress}))
    value = subject._guest_failure_details(tmp_path)
    if private:
        assert value == {"phase": "tls-execution", "tlsProgress": {}}
    else:
        assert value["reason"] == "daemon-executable-path"
        assert value["tlsProgress"] == {key: progress[key] for key in ("stage", "failureStage", "activeCase", "completedCases", "daemonExitCode", "errorType")}
    assert "synthetic-private" not in json.dumps(value) and "failureMessage" not in json.dumps(value)


@pytest.mark.parametrize("message, expected_reason", [
    ("Android generated bootstrap must use the current snake_case bootstrap contract", "bootstrap-contract"),
    ("Android generated bootstrap must use the current loopback snake_case contract", None),
    ("Android generated bootstrap must use the current snake_case bootstrap contract: synthetic-private-token", None),
])
def test_bootstrap_contract_failure_requires_exact_current_owner_message(tmp_path, message, expected_reason):
    directory = tmp_path / "guest"
    directory.mkdir()
    (directory / "report.json").write_text(json.dumps({
        "schema": "emulebb.android.emulator-boot/1", "phase": "tls-execution",
        "error": "synthetic-private-token", "tlsProgress": {
            "failureStage": "bootstrap-check", "failureMessage": message},
    }))
    value = subject._guest_failure_details(tmp_path)
    expected = {"phase": "tls-execution", "tlsProgress": {"failureStage": "bootstrap-check"}}
    if expected_reason is not None:
        expected["reason"] = expected_reason
    assert value == expected
    assert "synthetic-private" not in json.dumps(value) and "failureMessage" not in json.dumps(value)


@pytest.mark.parametrize("invalid", [False, True])
def test_native_startup_failure_context_is_enum_and_bool_only(tmp_path, invalid):
    directory = tmp_path / "guest"
    directory.mkdir()
    startup = {"context": "interface-enumeration", "systemCondition": "operation-not-permitted",
               "bootstrapCreated": True, "runtimeEntered": True, "leaseExists": True, "metadataExists": False,
               "errorSource": "retained-jsonl", "fatalRecordStatus": "matched",
               "rawLog": "synthetic-private-key-and-profile"}
    if invalid:
        startup = {"context": ["synthetic-private"], "systemCondition": "synthetic-private",
                   "bootstrapCreated": 1, "metadataExists": "synthetic-private", "rawLog": "synthetic-private",
                   "errorSource": "synthetic-private", "fatalRecordStatus": {"private": "synthetic-private"}}
    (directory / "report.json").write_text(json.dumps({"schema": "emulebb.android.emulator-boot/1",
        "phase": "tls-execution", "tlsProgress": {"startupFailure": startup}}))
    value = subject._guest_failure_details(tmp_path)
    expected = {} if invalid else {key: item for key, item in startup.items() if key != "rawLog"}
    assert value["tlsProgress"]["startupFailure"] == expected
    assert "synthetic-private" not in json.dumps(value) and "rawLog" not in json.dumps(value)
