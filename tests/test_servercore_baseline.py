"""Exercise the retained Windows diagnostic with a synthetic archive and no external processes."""

import base64
import hashlib
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
from zipfile import ZipFile

import pytest
import yaml


GITHUB = Path(__file__).resolve().parents[1] / ".github"
SCRIPT = GITHUB / "scripts/servercore-x64-baseline.py"
SPEC = importlib.util.spec_from_file_location("baseline", SCRIPT)
baseline = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(baseline)
CONTAINER = "a" * 64


def test_retained_windows_baseline_workflow_contract():
    workflow = yaml.safe_load((GITHUB / "workflows/rust-distribution-qualification.yml").read_bytes())
    job = workflow["jobs"]["servercore-x64-baseline"]
    assert job["runs-on"] == "windows-2025"
    assert job["permissions"] == {"actions": "read", "contents": "read"}
    assert "github.event_name == 'workflow_dispatch' && inputs.servercore_x64_baseline" in job["if"]
    assert "github.repository == 'emulebb/emulebb-build'" in job["if"]
    checkout, setup, probe, retain = job["steps"]
    assert checkout["with"]["persist-credentials"] is False
    assert setup["uses"] == "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
    assert setup["with"]["python-version"] == "3.15.3"
    assert probe["run"] == "python -B .github/scripts/servercore-x64-baseline.py"
    assert not SCRIPT.with_suffix(".ps1").exists()
    assert probe["env"]["REQUESTED_VERSION"] == "${{ inputs.release_version }}"
    assert probe["env"]["CONFLICTING_MODE"] == "${{ inputs.retained_linux_smoke || inputs.nas_image != '' }}"
    assert retain["if"] == "${{ !cancelled() }}"
    assert retain["with"]["path"] == "${{ runner.temp }}/servercore-x64-baseline/baseline.json"
    assert retain["with"]["if-no-files-found"] == "error"
    assert baseline.RUN_ID == "47302877981" and baseline.ARTIFACT_ID == "15826305390"
    assert baseline.SOURCE_SHA == "66932609fbe75b4f4cfb78c3f9e0d6ef8d60e06e"
    assert baseline.VERSION == "0.1.0-beta.2.nightly.20261204.g66932609"
    assert baseline.ARCHIVE_SHA == "a9f6feedf563afd94ee5c1515ed8afbf59e0c9e633e1375c0e84f09879fc4edc"
    assert baseline.ZIP_SHA == "aaa5381d344a3025950633695f3b973935a865e85e3e8311b11d361128152c16"
    assert baseline.IMAGE == (
        "mcr.microsoft.com/windows/servercore@sha256:e3945d74c66f90f05c156bf32ad22f6642f27166a090cbd45a2035aab054c83e")


@pytest.fixture
def runner(tmp_path, monkeypatch):
    """Intercept every host command, including Docker and GitHub CLI."""
    for key, value in {"RUNNER_TEMP": str(tmp_path), "GITHUB_REPOSITORY": "emulebb/emulebb-build",
                       "GITHUB_REF_TYPE": "branch", "REQUESTED_VERSION": baseline.VERSION,
                       "CONFLICTING_MODE": "false", "ImageVersion": "sample"}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(baseline, "_windows_build", lambda: ("26100", 1))
    monkeypatch.setattr(baseline.shutil, "disk_usage", lambda path: SimpleNamespace(free=10 * 1024**3))
    payload = b"synthetic retained ZIP"
    monkeypatch.setattr(baseline, "ZIP_SHA", hashlib.sha256(payload).hexdigest())
    asset = f"emulebb-rust-v{baseline.VERSION}-windows-x64.zip"
    manifest = {"asset": asset, "platform": "x64", "sha256": baseline.ZIP_SHA,
                "workflow": {"runId": baseline.RUN_ID, "runAttempt": 1, "workflowSha": baseline.SOURCE_SHA},
                "source": {"emulebbRust": {"commit": baseline.SOURCE_SHA}}}
    producer = {"id": int(baseline.RUN_ID), "run_attempt": 1, "workflow_id": 374105749,
                "path": ".github/workflows/nightly.yml", "head_branch": "main", "head_sha": baseline.SOURCE_SHA,
                "conclusion": "success", "repository": {"full_name": "emulebb/emulebb-rust"},
                "head_repository": {"full_name": "emulebb/emulebb-rust"}}
    image = {"Os": "windows", "Architecture": "amd64", "OsVersion": "10.0.26100.33828",
             "RepoDigests": [baseline.IMAGE]}
    config = {"HostConfig": {"Isolation": "process", "NetworkMode": "none"}, "Mounts": [{"RW": False}]}
    state = SimpleNamespace(calls=[], output=tmp_path / "servercore-x64-baseline", fault=None)

    def run(command, *, stdout=None, check=False):
        args = list(command)
        state.calls.append(args)
        code = 0
        data = b""
        fault = state.fault
        if args == ["sc.exe", "query", "docker"]:
            data = b"STATE : 1 STOPPED" if len(state.calls) == 1 else b"STATE : 4 RUNNING"
        elif args == ["sc.exe", "start", "docker"]:
            assert check
        elif args == ["docker", "info", "--format", "{{json .}}"]:
            data = {"OSType": "linux" if fault == "os" else "windows", "Architecture": "amd64",
                    "DockerRootDir": str(tmp_path), "ServerVersion": "sample"}
        elif args == ["gh", "api", f"{baseline.API}/runs/{baseline.RUN_ID}/attempts/1"]:
            if fault == "producer":
                producer["run_attempt"] = 2
            data = producer
        elif args == ["gh", "api", f"{baseline.API}/artifacts/{baseline.ARTIFACT_ID}"]:
            if fault == "manifest":
                manifest["source"]["emulebbRust"]["commit"] = "other"
            stream = BytesIO()
            with ZipFile(stream, "w") as archive:
                archive.writestr(asset, b"wrong" if fault == "package" else payload)
                if fault != "inventory":
                    archive.writestr(f"{asset}.manifest.json", json.dumps(manifest))
            state.archive = stream.getvalue()
            monkeypatch.setattr(baseline, "ARCHIVE_SHA", hashlib.sha256(state.archive).hexdigest())
            data = {"id": int(baseline.ARTIFACT_ID), "expired": fault == "expired",
                    "workflow_run": {"id": int(baseline.RUN_ID), "head_sha": baseline.SOURCE_SHA},
                    "name": "emulebb-rust-native-payload-windows-x64", "digest": f"sha256:{baseline.ARCHIVE_SHA}"}
        elif args == ["gh", "api", f"{baseline.API}/artifacts/{baseline.ARTIFACT_ID}/zip"]:
            assert check
            stdout.write(b"wrong" if fault == "archive" else state.archive)
        elif args == ["docker", "pull", baseline.IMAGE]:
            assert check
        elif args == ["docker", "image", "inspect", baseline.IMAGE]:
            if fault == "image":
                image["RepoDigests"] = []
            data = [image]
        elif args[:2] == ["docker", "create"]:
            assert args[2:7] == ["--isolation", "process", "--network", "none", "--mount"]
            prefix, suffix = "type=bind,source=", r",target=C:\input,readonly"
            assert args[7].startswith(prefix) and args[7].endswith(suffix)
            folder = Path(args[7][len(prefix):-len(suffix)])
            assert folder.is_relative_to(state.output)
            assert list(folder.iterdir()) == [folder / "retained.zip"]
            assert (folder / "retained.zip").read_bytes() == payload
            assert args[8:-1] == ["--env", f"EXPECTED_ZIP_SHA={baseline.ZIP_SHA}", baseline.IMAGE,
                                  "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand"]
            fixture = SCRIPT.with_name("servercore-x64-guest.ps1.in").read_text(encoding="utf-8")
            assert base64.b64decode(args[-1]).decode("utf-16-le") == fixture
            data = CONTAINER.encode("ascii")
        elif args == ["docker", "inspect", CONTAINER]:
            if fault == "network":
                config["HostConfig"]["NetworkMode"] = "default"
            if fault == "mount":
                config["Mounts"][0]["RW"] = True
            data = [config] if state.calls.count(args) == 1 else [{"State": {"ExitCode": int(fault == "exit")}}]
        elif args == ["docker", "start", "-a", CONTAINER]:
            data = {"status": "failed" if fault == "guest" else "passed", "daemonLaunched": False}
            code = int(fault == "start")
        elif args == ["docker", "rm", "--force", CONTAINER]:
            assert check
        else:
            pytest.fail(f"Unexpected host invocation {args[:3]}")
        return subprocess.CompletedProcess(args, code, data if isinstance(data, bytes) else json.dumps(data).encode())

    monkeypatch.setattr(baseline, "subprocess", SimpleNamespace(run=run, PIPE=subprocess.PIPE))
    return state


def receipt(runner):
    path = runner.output / "baseline.json"
    assert list(runner.output.iterdir()) == [path]
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["publishable"] is False and report["daemonLaunched"] is False
    return report


def test_baseline_retains_only_the_receipt(runner):
    baseline.main()
    report = receipt(runner)
    assert report["status"] == report["guest"]["status"] == "passed"
    assert report["host"]["build"] == "10.0.26100.1"
    assert report["dockerServiceInitialStatus"] == "Stopped"
    assert report["zip"]["sha256"] == baseline.ZIP_SHA and report["image"]["reference"] == baseline.IMAGE
    assert report["isolation"] == {"mode": "process", "network": "none", "readonlyPackageMount": True}
    assert runner.calls[-1] == ["docker", "rm", "--force", CONTAINER]


@pytest.mark.parametrize("key", ["GITHUB_REPOSITORY", "GITHUB_REF_TYPE", "REQUESTED_VERSION", "CONFLICTING_MODE"])
def test_dispatch_rejected_before_host_commands(runner, monkeypatch, key):
    monkeypatch.setenv(key, "invalid")
    with pytest.raises(RuntimeError, match="exact retained version"):
        baseline.main()
    assert not runner.calls
    assert receipt(runner)["phase"] == "host"


@pytest.mark.parametrize("fault,phase", [
    ("os", "host"), ("producer", "zip-provenance"), ("expired", "zip-provenance"),
    ("archive", "zip-provenance"), ("inventory", "zip-provenance"), ("manifest", "zip-provenance"),
    ("package", "zip-provenance"), ("image", "image"), ("network", "container"), ("mount", "container"),
    ("exit", "container"), ("start", "container"), ("guest", "container"),
])
def test_failed_phase_stops_progress_and_cleans_up(runner, fault, phase):
    runner.fault = fault
    with pytest.raises(RuntimeError):
        baseline.main()
    report = receipt(runner)
    assert report["phase"] == phase and report["status"] == "failed"
    if phase == "container":
        assert runner.calls[-1] == ["docker", "rm", "--force", CONTAINER]
    else:
        assert not any(args[:2] == ["docker", "create"] for args in runner.calls)
    if fault in ("network", "mount"):
        assert not any(args[:2] == ["docker", "start"] for args in runner.calls)
    if phase in ("host", "zip-provenance"):
        assert not any(args[:2] == ["docker", "pull"] for args in runner.calls)
