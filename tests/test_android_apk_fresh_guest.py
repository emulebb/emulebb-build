"""Hosted APK36 recovery keeps the same inputs across two isolated guests."""
from __future__ import annotations

from copy import deepcopy
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_workspace import android_apk_candidate, android_apk_qualification, android_toolchain, config, linux_containers
from emule_workspace import android_apk_fresh_guest as recovery
from emule_workspace import release


@pytest.fixture
def hosted_guest(tmp_path, monkeypatch):
    workspace, output = tmp_path / "source", tmp_path / "output"
    harness, tooling, rust = (workspace / name for name in ("harness", "tooling", "rust"))
    (harness / "scripts").mkdir(parents=True)
    (harness / "scripts/probe-android-emulator.py").touch()
    contract = tooling / "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
    contract.parent.mkdir(parents=True)
    contract.write_text("openapi: 3.1.0", encoding="utf-8")
    layout = SimpleNamespace(output_root=output, tests_repo_root=harness, tooling_repo_root=tooling,
                             emulebb_rust_repo_root=rust)
    origin = {"origin": "github-actions", "workflow": {"repository": "emulebb/emulebb-rust",
        "runId": "1", "runAttempt": "2", "workflowSha": "a" * 40}}
    source = {"build": {"commit": "b" * 40}, "harness": {"commit": "c" * 40}}
    peer = output / "peer"
    peer.mkdir(parents=True)
    peer_manifest = peer / "manifest.json"
    peer_binary = peer / "emulebb-rust"
    peer_binary.write_bytes(b"peer")
    _write_json(peer_manifest, {"files": {"emulebb-rust": {"sizeBytes": 4,
        "sha256": android_toolchain.sha256(peer_binary)}}})
    metadata = {"signerSha256": "d" * 64, "apk": {"sha256": "e" * 64}, "versionCode": 1,
                "buildIdentity": {"sourceRevision": "a" * 40, "channel": "stable", "version": "0.1.0"}}
    payload = {"metadata": metadata, "context": SimpleNamespace(apk_universal_api28=True,
        channel="stable", workflow=origin["workflow"], apk_signer_sha256=metadata["signerSha256"]),
        "payload": output / "apk", "manifestName": "app.manifest.json", "manifestSha256": "f" * 64,
        "peer": peer, "peerManifestSha256": android_toolchain.sha256(peer_manifest), "soakSeconds": 60,
        "provenance": {}}
    monkeypatch.setattr(config, "resolve_required_workspace_roots", lambda: (workspace, output))
    docker = Mock()
    docker.__enter__ = Mock(return_value=docker)
    docker.__exit__ = Mock(return_value=False)
    docker.path.side_effect = str
    docker.run.return_value = SimpleNamespace(stdout="amd64")
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda distro: docker)
    monkeypatch.setattr(linux_containers, "_builder_user", lambda docker: "1000:1000")
    monkeypatch.setattr(android_toolchain, "_kvm_group", lambda docker: "108")
    monkeypatch.setattr(android_toolchain, "_guest_sources", lambda layout: source)
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: origin)
    monkeypatch.setattr(release, "_assert_emulebb_rust_package_provenance", Mock())
    monkeypatch.setattr(android_apk_qualification, "admitted_apk", Mock(return_value=metadata))
    monkeypatch.setattr(android_apk_candidate, "apk_contract", lambda context: {
        "required_apk_cases": lambda api, **options: {"installed-apk-identity"},
        "APK_LIFECYCLE_STAGES": {"wait-stopped"}, "APK_LIFECYCLE_FAILURE_CODES": {"app-not-visible", "command-timeout"},
    })
    # The runtime validator runs unchanged on the pass. Its existing tests exercise the complete case set.
    validate = Mock(side_effect=lambda receipt, *, api, **kwargs:
        recovery.validate_recovery(receipt, api=api, universal_api28=True))
    monkeypatch.setattr(android_apk_candidate, "validate_guest", validate)
    tools = tmp_path / "tools.json"
    tools.write_text(json.dumps({"image": {"id": "sha256:" + "9" * 64}, "runtimeExecution": "not-run",
        "inputs": android_apk_candidate.guest_inputs(36)}), encoding="utf-8")
    prepare = Mock(return_value=tools)
    monkeypatch.setattr(android_toolchain, "prepare_apk_emulator_toolchain", prepare)
    return SimpleNamespace(layout=layout, payload=payload, peer_manifest=peer_manifest, peer_binary=peer_binary,
                           validate=validate, prepare=prepare)


def _write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def _project_failed_guest(directory, code, *, exact_api=True):
    guest = directory / "guest"
    guest.mkdir()
    observed = {**recovery.OBSERVED_API36, "sdk": "36" if exact_api else "35"}
    _write_json(guest / "report.json", {"schema": "emulebb.android.emulator-boot/1", "phase": "apk-lifecycle",
                                        "observedGuest": observed})
    failure = {**deepcopy(recovery.FAILURE), "code": code, "trace": "/synthetic/private"}
    _write_json(guest / "apk-lifecycle.json", {"schema": "emulebb.android.apk-lifecycle/1", "status": "failed",
        "runtimeExecution": "not-run", "cases": [{"name": "installed-apk-identity", "status": "passed"}],
        "failure": failure})


def _project_passed_guest(directory):
    guest = directory / "guest"
    guest.mkdir()
    _write_json(guest / "report.json", {"schema": "emulebb.android.emulator-boot/1", "status": "passed",
        "scope": "apk-lifecycle", "applicationQualification": "apk-lifecycle", "kvm": True,
        "guest": {"sdk": 36, "codename": "REL", "machine": "x86_64", "pageSize": 4096, "emulator": True,
                  "supported64BitAbis": ["x86_64"]}, "apk": {"status": "passed"}})


@pytest.mark.parametrize(("fault", "expected_runs", "passes"), [
    ("qualified", 2, True), ("unknown", 1, False), ("timeout", 1, False),
    ("no-cleanup", 1, False), ("peer-changed", 1, False), ("peer-binary-changed", 1, False), ("package-changed", 1, False),
    ("peer-binary-changed-during-retry", 2, False),
    ("second-failure", 2, False), ("generic", 1, False), ("wrong-guest-facts", 1, False),
])
def test_only_exact_pre_start_failure_runs_one_fresh_owned_guest(
        hosted_guest, monkeypatch, fault, expected_runs, passes):
    calls = []

    def run(docker, arguments, log, *, timeout, ownership):
        directory = log.parent
        assert list(directory.iterdir()) == []
        calls.append((directory, arguments))
        assert timeout is None
        assert arguments[arguments.index("--apk-soak-seconds") + 1] == "60"
        ownership["absent"] = fault != "no-cleanup"
        if len(calls) == 2 and (passes or fault == "peer-binary-changed-during-retry"):
            _project_passed_guest(directory)
            if not passes:
                hosted_guest.peer_binary.write_bytes(b"swap")
            return
        _project_failed_guest(directory, "command-timeout" if fault == "unknown" else "app-not-visible",
                              exact_api=fault != "wrong-guest-facts")
        if fault == "peer-changed":
            hosted_guest.peer_manifest.write_text("changed", encoding="utf-8")
        if fault == "peer-binary-changed":
            hosted_guest.peer_binary.write_bytes(b"swap")
        if fault == "package-changed":
            android_apk_qualification.admitted_apk.return_value = {}
        if fault == "generic":
            raise RuntimeError("unclassified container failure")
        if fault == "timeout":
            raise RuntimeError("command deadline") from subprocess.TimeoutExpired("probe", 30)
        raise RuntimeError("container exited") from subprocess.CalledProcessError(1, "docker")

    monkeypatch.setattr(linux_containers, "run_owned_container", run)
    arguments = {"image": "apk36", "apk_payload": hosted_guest.payload, "fresh_guest_recovery": True}
    if passes:
        path = android_toolchain.probe_emulator_guest(hosted_guest.layout, **arguments)
        receipt = json.loads(path.read_text(encoding="utf-8"))
        assert receipt["status"] == "passed"
        assert path.parent == calls[1][0]
        assert receipt["freshGuestRecovery"]["firstFailure"]["guestAttempt"] == 1
        assert receipt["freshGuestRecovery"]["guestAttempt"] == 2
        assert "/synthetic/private" not in path.read_text(encoding="utf-8")
        hosted_guest.validate.assert_called_once()
    else:
        with pytest.raises(RuntimeError):
            android_toolchain.probe_emulator_guest(hosted_guest.layout, **arguments)
        hosted_guest.validate.assert_not_called()
    hosted_guest.prepare.assert_called_once()
    assert len(calls) == expected_runs
    for directory, _ in calls:
        text = (directory / "validation.json").read_text(encoding="utf-8")
        assert "/synthetic/private" not in text
    if len(calls) == 2:
        (first, initial), (second, retry) = calls
        assert first != second
        assert initial == [argument.replace(str(second), str(first)) for argument in retry]
        assert "--network" in retry and "--read-only" in retry
        assert sum(argument.endswith(",readonly") for argument in retry) >= 4
        assert json.loads((first / "validation.json").read_text(encoding="utf-8"))["status"] == "failed"


@pytest.mark.parametrize("mode", ["other-api", "upgrade", "diagnostic", "other-repository", "legacy", "local"])
def test_probe_declines_recovery_outside_hosted_api36_full_lifecycle(hosted_guest, mode):
    image, payload = "apk36", hosted_guest.payload
    if mode == "other-api":
        image = "apk35"
    elif mode == "upgrade":
        payload["upgradeBaseline"] = {"status": "passed"}
    elif mode == "diagnostic":
        payload["diagnosticReplay"] = {}
    elif mode == "other-repository":
        payload["context"].workflow["repository"] = "other/repo"
    elif mode == "legacy":
        payload["context"].apk_universal_api28 = False
    elif mode == "local":
        payload = None
    with pytest.raises(ValueError, match="Fresh guest recovery|Select one"):
        android_toolchain.probe_emulator_guest(hosted_guest.layout, image=image, apk_payload=payload,
                                               fresh_guest_recovery=True)
    hosted_guest.prepare.assert_not_called()


@pytest.mark.parametrize("change", ["api", "workflow", "peer", "first-failure", "unknown-field", "ordinal"])
def test_recovery_receipt_fails_closed_if_bound_evidence_changes(hosted_guest, change):
    first = dict.fromkeys(recovery.IDENTITY_FIELDS, "pin")
    first.update(origin="github-actions", workflow=hosted_guest.payload["context"].workflow,
                 buildIdentity=hosted_guest.payload["metadata"]["buildIdentity"],
                 peerManifestSha256=hosted_guest.payload["peerManifestSha256"])
    recovery.validate_recovery(first, api=36, universal_api28=True)  # Earlier valid receipts lack recovery.
    receipt = {**deepcopy(first), "freshGuestRecovery": recovery.recovery_record(first, recovery.PROGRESS)}
    recovery.validate_recovery(receipt, api=36, universal_api28=True)
    api = 36
    if change == "api":
        api = 35
    elif change == "workflow":
        receipt["workflow"]["runAttempt"] = "3"
    elif change == "peer":
        receipt["peerManifestSha256"] = "f" * 64
    elif change == "first-failure":
        receipt["freshGuestRecovery"]["firstFailure"]["apkProgress"] = {}
    elif change == "unknown-field":
        receipt["freshGuestRecovery"]["firstFailure"]["path"] = "/synthetic/private"
    elif change == "ordinal":
        receipt["freshGuestRecovery"]["firstFailure"]["guestAttempt"] = True
    with pytest.raises(RuntimeError, match="does not match"):
        recovery.validate_recovery(receipt, api=api, universal_api28=True)


@pytest.mark.parametrize("window_type", [None, "input-method", "unknown", "/synthetic/private"])
def test_closed_recovery_record_keeps_only_allowlisted_focused_window_type(hosted_guest, window_type):
    first = dict.fromkeys(recovery.IDENTITY_FIELDS, "pin")
    first.update(origin="github-actions", workflow=hosted_guest.payload["context"].workflow,
                 buildIdentity=hosted_guest.payload["metadata"]["buildIdentity"],
                 peerManifestSha256=hosted_guest.payload["peerManifestSha256"])
    progress = deepcopy(recovery.PROGRESS)
    fallback = progress["failure"]["visibilityRecovery"]["focusedWindowFallback"]
    if window_type is not None:
        fallback["windowType"] = window_type
    fallback["title"] = "/synthetic/private"
    receipt = {**first, "freshGuestRecovery": recovery.recovery_record(first, progress)}
    recovery.validate_recovery(receipt, api=36, universal_api28=True)
    embedded = receipt["freshGuestRecovery"]["firstFailure"]["apkProgress"]["failure"]["visibilityRecovery"]
    assert embedded["focusedWindowFallback"].get("windowType") == (
        window_type if window_type in recovery.WINDOW_TYPES else None)
    assert "title" not in embedded["focusedWindowFallback"]
    embedded["focusedWindowFallback"]["title"] = "/synthetic/private"
    with pytest.raises(RuntimeError, match="does not match"):
        recovery.validate_recovery(receipt, api=36, universal_api28=True)
