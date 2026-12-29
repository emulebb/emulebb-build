"""Inspect a stock Windows container without executing the retained daemon."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time
from zipfile import ZipFile


RUN_ID = "47302877981"
SOURCE_SHA = "66932609fbe75b4f4cfb78c3f9e0d6ef8d60e06e"
ARTIFACT_ID = "15826305390"
ARCHIVE_SHA = "a9f6feedf563afd94ee5c1515ed8afbf59e0c9e633e1375c0e84f09879fc4edc"
ZIP_SHA = "aaa5381d344a3025950633695f3b973935a865e85e3e8311b11d361128152c16"
VERSION = "0.1.0-beta.2.nightly.20261204.g66932609"
IMAGE = "mcr.microsoft.com/windows/servercore@sha256:e3945d74c66f90f05c156bf32ad22f6642f27166a090cbd45a2035aab054c83e"
REPOSITORY = "emulebb/emulebb-rust"
API = f"repos/{REPOSITORY}/actions"


def _json(*command: str):
    return json.loads(subprocess.run(command, stdout=subprocess.PIPE, check=True).stdout)


def _windows_build() -> tuple[str, int]:
    import winreg

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
        return winreg.QueryValueEx(key, "CurrentBuildNumber")[0], winreg.QueryValueEx(key, "UBR")[0]


def _docker_status() -> str:
    """Read the numeric Service Control Manager state on the Windows runner."""
    result = subprocess.run(["sc.exe", "query", "docker"], stdout=subprocess.PIPE)
    if result.returncode == 1060:  # ERROR_SERVICE_DOES_NOT_EXIST
        return "Unavailable"
    result.check_returncode()
    state = re.search(rb"\bSTATE\s*:\s*([1-7])\b", result.stdout)
    if not state:
        raise RuntimeError("Cannot determine Docker service state")
    return ("Stopped", "StartPending", "StopPending", "Running", "ContinuePending",
            "PausePending", "Paused")[int(state[1]) - 1]


def check_host(run: Path, report: dict) -> None:
    """Require the retained diagnostic's exact dispatch, host and storage prerequisites."""
    if (os.environ.get("GITHUB_REPOSITORY") != "emulebb/emulebb-build"
            or os.environ.get("GITHUB_REF_TYPE") != "branch"
            or os.environ.get("REQUESTED_VERSION") != VERSION
            or os.environ.get("CONFLICTING_MODE", "").lower() != "false"):
        raise RuntimeError("Select the exact retained version and no other diagnostic")
    build, revision = _windows_build()
    report["dockerServiceInitialStatus"] = _docker_status()
    if report["dockerServiceInitialStatus"] == "Stopped":
        subprocess.run(["sc.exe", "start", "docker"], check=True)
        deadline = time.monotonic() + 25
        while _docker_status() != "Running":
            if time.monotonic() >= deadline:
                raise RuntimeError("Docker service did not start within 25 seconds")
            time.sleep(0.5)
    engine = _json("docker", "info", "--format", "{{json .}}")
    if engine["OSType"] != "windows" or engine["Architecture"] not in ("x86_64", "amd64") or build != "26100":
        raise RuntimeError("Expected Windows x64 Docker and host build 26100")
    docker_free = shutil.disk_usage(engine["DockerRootDir"]).free
    output_free = shutil.disk_usage(run).free
    report["host"] = {"build": f"10.0.{build}.{revision}", "engine": engine["ServerVersion"],
                      "dockerFree": docker_free, "outputFree": output_free, "runnerImage": os.getenv("ImageVersion")}
    if min(docker_free, output_free) < 10 * 1024**3:
        raise RuntimeError("Pinned Server Core image requires 10 GiB free")


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage_package(scratch: Path, report: dict) -> Path:
    """Verify the original Nightly attempt, Actions archive and contained ZIP before mounting."""
    producer = _json("gh", "api", f"{API}/runs/{RUN_ID}/attempts/1")
    if (str(producer["id"]) != RUN_ID or producer["run_attempt"] != 1 or producer["workflow_id"] != 374105749
            or producer["path"] != ".github/workflows/nightly.yml" or producer["head_branch"] != "main"
            or producer["head_sha"] != SOURCE_SHA or producer["conclusion"] != "success"
            or producer["repository"]["full_name"] != REPOSITORY or producer["head_repository"]["full_name"] != REPOSITORY):
        raise RuntimeError("Unverified original Nightly attempt")
    artifact = _json("gh", "api", f"{API}/artifacts/{ARTIFACT_ID}")
    if (str(artifact["id"]) != ARTIFACT_ID or str(artifact["workflow_run"]["id"]) != RUN_ID
            or artifact["workflow_run"]["head_sha"] != SOURCE_SHA or artifact["expired"] is not False
            or artifact["name"] != "emulebb-rust-native-payload-windows-x64"
            or artifact["digest"] != f"sha256:{ARCHIVE_SHA}"):
        raise RuntimeError("Unexpected Actions archive identity")
    archive = scratch / "actions.zip"
    with archive.open("xb") as stream:
        subprocess.run(["gh", "api", f"{API}/artifacts/{ARTIFACT_ID}/zip"], stdout=stream, check=True)
    if _sha256(archive) != ARCHIVE_SHA:
        raise RuntimeError("Actions archive hash mismatch")
    asset = f"emulebb-rust-v{VERSION}-windows-x64.zip"
    input_dir = scratch / "input"
    input_dir.mkdir()
    package = input_dir / "retained.zip"
    with ZipFile(archive) as outer:
        members = [entry for entry in outer.infolist() if entry.filename == asset]
        manifests = [entry for entry in outer.infolist() if entry.filename == f"{asset}.manifest.json"]
        if len(members) != 1 or len(manifests) != 1 or manifests[0].file_size > 65536:
            raise RuntimeError("Unexpected retained ZIP inventory")
        manifest = json.loads(outer.read(manifests[0]))
        workflow = manifest["workflow"]
        if (manifest["asset"] != asset or manifest["platform"] != "x64" or manifest["sha256"] != ZIP_SHA
                or str(workflow["runId"]) != RUN_ID or str(workflow["runAttempt"]) != "1"
                or workflow["workflowSha"] != SOURCE_SHA or manifest["source"]["emulebbRust"]["commit"] != SOURCE_SHA):
            raise RuntimeError("Retained ZIP manifest identity mismatch")
        with outer.open(members[0]) as source, package.open("xb") as target:
            shutil.copyfileobj(source, target)
    if _sha256(package) != ZIP_SHA:
        raise RuntimeError("Retained ZIP hash mismatch")
    report["zip"] = {"sha256": ZIP_SHA, "source": SOURCE_SHA, "producerRun": RUN_ID,
                     "artifactId": ARTIFACT_ID, "archiveSha256": ARCHIVE_SHA}
    return input_dir


def check_image(report: dict) -> None:
    """Require the exact Microsoft image digest, architecture and OS revision."""
    subprocess.run(["docker", "pull", IMAGE], check=True)
    image, = _json("docker", "image", "inspect", IMAGE)
    if (image["Os"] != "windows" or image["Architecture"] != "amd64"
            or image["OsVersion"] != "10.0.26100.33828" or IMAGE not in image["RepoDigests"]):
        raise RuntimeError("Microsoft image identity mismatch")
    report["image"] = {"reference": IMAGE, "osVersion": image["OsVersion"], "architecture": image["Architecture"]}


def inspect_guest(input_dir: Path, report: dict) -> None:
    """Run the stock image's inbox fixture only after verifying isolation."""
    fixture = Path(__file__).with_name("servercore-x64-guest.ps1.in").read_text(encoding="utf-8")
    encoded = base64.b64encode(fixture.encode("utf-16-le")).decode("ascii")
    mount = rf"type=bind,source={input_dir},target=C:\input,readonly"
    command = ["docker", "create", "--isolation", "process", "--network", "none", "--mount", mount,
               "--env", f"EXPECTED_ZIP_SHA={ZIP_SHA}", IMAGE, "powershell.exe", "-NoLogo", "-NoProfile",
               "-NonInteractive", "-EncodedCommand", encoded]
    container = subprocess.run(command, stdout=subprocess.PIPE, check=True).stdout.decode("ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", container):
        raise RuntimeError("Could not create isolated container")
    try:
        config, = _json("docker", "inspect", container)
        host = config["HostConfig"]
        if (host["Isolation"] != "process" or host["NetworkMode"] != "none"
                or len(config["Mounts"]) != 1 or config["Mounts"][0]["RW"] is not False):
            raise RuntimeError("Container isolation or readonly mount differs")
        report["isolation"] = {"mode": "process", "network": "none", "readonlyPackageMount": True}
        result = subprocess.run(["docker", "start", "-a", container], stdout=subprocess.PIPE)
        stopped, = _json("docker", "inspect", container)
        records = [line for line in result.stdout.splitlines() if line.startswith(b"{") and line.endswith(b"}")]
        if len(records) == 1:
            report["guest"] = json.loads(records[0])
        if result.returncode or stopped["State"]["ExitCode"] or report.get("guest", {}).get("status") != "passed":
            raise RuntimeError("Container baseline failed")
    finally:
        subprocess.run(["docker", "rm", "--force", container], check=True)


def main() -> None:
    """Retain only the phase receipt, including on a failed diagnostic."""
    runner_temp = Path(os.environ["RUNNER_TEMP"])
    if not runner_temp.is_absolute() or not runner_temp.is_dir():
        raise RuntimeError("Expected a runner temporary directory")
    run = runner_temp / "servercore-x64-baseline"
    run.mkdir()
    report = {"status": "failed", "publishable": False, "daemonLaunched": False, "phase": "host"}
    try:
        check_host(run, report)
        report["phase"] = "zip-provenance"
        with TemporaryDirectory(dir=run) as scratch:
            input_dir = stage_package(Path(scratch), report)
            report["phase"] = "image"
            check_image(report)
            report["phase"] = "container"
            inspect_guest(input_dir, report)
        report["status"] = "passed"
    finally:
        (run / "baseline.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
