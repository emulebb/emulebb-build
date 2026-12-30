"""Check the installed Windows x86 release worker or supervise one approved job.

The operator verifies GitHub group restrictions and the selected main dispatch
before --once. Only the Actions job can admit its exact package and acquire
the guest disk lease. A successful listener exit does not prove a successful job.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

import click

from . import storage, storage_plan
from .cli import _common_options, _locked
from .layout import WorkspaceLayout
from .python_runtime import sha256

_RUNNER = Path("tools/github-actions-runner/2.339.0/windows-x86")
_GROUP = "rust-release-x86"
_WORKFLOW = "emulebb/emulebb-rust/.github/workflows/release.yml@refs/heads/main"
_INPUTS = Path("reports/distribution-phase-3/windows-x86-runner-inputs/operator-inputs.json")
_VOLUME = "EMULEBB_MECHANICAL_VOLUME_ROOT"
_KEYS = ("QEMU_DIR", "BASE", "BASE_RECEIPT", "TOOLS", "TOOLS_RECEIPT")
_TOOLS = ("python.zip", "git.zip", "deps.zip", "psutil.zip")

# The reviewed operator map binds the original input paths without publishing
# local paths. Recheck the pinned launchers, firmware and receipts after updates.
_PINS = {
    "inputs": "30a937527f8f681a4e5d9ae28314055b72039bca74e40b0e1aba36e5a610d545",
    "base receipt": "eb62efd4daa16906bf93b52a3424d467f02ca13c1c539a0963430ccdd1b569e8",
    "tools receipt": "8bd4ddd2d9a98e831051cb4e2f0aed254a17cef4d664fb1261ffe44013868588",
    "run.cmd": "a22ea8e61950d29d04101bdd48b8c7e9c38d23e7b8bdd92775236b3618ce2496",
    "run-helper.cmd.template": "1ea35797784e54eeb2ce0e61a88d71034ee7ff549e085e7300f91fabe429aa3f",
    "bin/Runner.Listener.exe": "3f73d91a3ec4c263ee4eca6d5021ba35ff8f9881a4207101fa0ebeaef41de93f",
    "bin/Runner.Listener.dll": "11a63415b7064fdcc86661e6207bce69006f55ec223b6e69550874a90de1d9cb",
    "bin/Runner.Worker.exe": "dc00ebb6ecb6ce0e12cb8fdeae398ad655e5b86aa4f14e5c1143b24ac3939e1a",
    "bin/Runner.Worker.dll": "d3e0f841749d7ace806dc9fcbaeb7c68fed382310b65bee8326e441eb81d9f8f",
    "qemu-img.exe": "9d930582d0d574bb106d89982c547688e10b8f356192d302cc3d0ae4e8674534",
    "qemu-system-i386.exe": "dbbf7242e5b0d295e54336c69034a266ee1cc117d7ac6e3060e38bb61651200b",
    "share/bios-256k.bin": "ae6f6aa973aaccc143f57aa960fb035fd9de4daee4ad0cd713322f8c259e7650",
    "share/vgabios-stdvga.bin": "e8fc9e55790dbe3cb31f019a3deb57206ba6c54f5e581adb2ab2677a9d391472",
}
# Pass through Windows runtime paths and inherited workspace settings only.
# In particular the listener must never inherit shell tokens or lock delegation.
_INHERITED = (
    "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "OS", "PATH", "PATHEXT", "PSMODULEPATH",
    "APPDATA", "LOCALAPPDATA", "ALLUSERSPROFILE", "PUBLIC", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMW6432", "USERPROFILE",
    "HOMEDRIVE", "HOMEPATH", "COMPUTERNAME", "USERNAME", "USERDOMAIN", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "EMULEBB_WORKSPACE_ROOT", "EMULEBB_WORKSPACE_OUTPUT_ROOT",
    "CARGO_TARGET_DIR", "X_LOCAL_IP",
)


def _file(root: Path, path: Path) -> Path:
    if not path.is_absolute():
        raise ValueError("Expected an absolute runner input path")
    path = storage._storage_path(root, path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Expected a direct, unshared runner input")
    return path


def _read(root: Path, path: Path, pin: str | None = None) -> dict:
    path = _file(root, path)
    with path.open("rb") as source:
        raw = source.read(65537)
    if len(raw) > 65536 or (pin and hashlib.sha256(raw).hexdigest() != _PINS[pin]):
        raise ValueError(f"Unreviewed {pin or 'runner registration'}")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Expected a runner input object")
    return data


def _runner(root: Path) -> Path:
    home = storage._storage_path(root, root / _RUNNER)
    settings = _read(home, home / ".runner")
    required = {"agentId": 1020, "poolId": 3, "poolName": _GROUP,
                "gitHubUrl": "https://github.com/emulebb", "workFolder": "_work"}
    if any(settings.get(key) != value for key, value in required.items()):
        raise ValueError("Unexpected Windows x86 runner registration or work folder")
    if any(os.path.lexists(home / name) for name in (".env", ".path", ".service")):
        raise ValueError("Unexpected runner environment or service override")
    for name in ("_work", "_diag"):
        if not storage._storage_path(home, home / name).is_dir():
            raise ValueError("Missing registered worker directory")
    for name in ("run.cmd", "run-helper.cmd.template", "bin/Runner.Listener.exe",
                 "bin/Runner.Listener.dll", "bin/Runner.Worker.exe", "bin/Runner.Worker.dll"):
        if sha256(_file(home, home / name)) != _PINS[name]:
            raise ValueError("Review changed Windows runner binaries before launch")
    # run.cmd refreshes this file from the template.
    if os.path.lexists(home / "run-helper.cmd"):
        _file(home, home / "run-helper.cmd")
    return home


def _inputs(root: Path, disk: Path, legacy: Path) -> dict[str, str]:
    evidence = _read(root, root / _INPUTS, "inputs")
    env = evidence.get("environment")
    if (evidence.get("scope") != "local-operator-inputs" or evidence.get("runnerGroup") != _GROUP
            or evidence.get("workflow") != _WORKFLOW or not isinstance(env, dict)
            or set(env) != {"EMULEBB_WINDOWS_X86_" + key for key in _KEYS}):
        raise ValueError("Unexpected Windows x86 release workflow or operator inputs")
    paths = {key: Path(env["EMULEBB_WINDOWS_X86_" + key]) for key in _KEYS}
    base = _file(disk, paths["BASE"])
    proof = _read(root, paths["BASE_RECEIPT"], "base receipt")
    if (base != legacy or base.stat().st_mode & stat.S_IWRITE or proof["newBase"] != base.name
            or proof["coldComparedEqual"] is not True or proof["integrity"]["check-errors"] != 0
            or base.stat().st_size != proof["integrity"]["image-end-offset"]):
        raise ValueError("Expected the cold-checked, read-only registered Windows x86 base")
    qemu = storage._storage_path(root, paths["QEMU_DIR"])
    for name in ("qemu-img.exe", "qemu-system-i386.exe", "share/bios-256k.bin", "share/vgabios-stdvga.bin"):
        if sha256(_file(qemu, qemu / name)) != _PINS[name]:
            raise ValueError("Unexpected Windows x86 emulator or firmware")
    tools = storage._storage_path(root, paths["TOOLS"])
    manifest = _read(root, paths["TOOLS_RECEIPT"], "tools receipt")["tools"]
    for name in _TOOLS:
        if sha256(_file(tools, tools / name)) != manifest[name]:
            raise ValueError("Guest tool archive differs from its receipt")
    return {**env, _VOLUME: str(disk)}


def _idle(home: Path) -> None:
    import psutil
    for process in psutil.process_iter(["name"]):
        name = (process.info["name"] or "").lower()
        if name.startswith("qemu-system-"):
            raise RuntimeError("A Windows QEMU guest is active")
        if name in {"runner.listener.exe", "runner.worker.exe"}:
            try:
                if Path(process.exe()).is_relative_to(home):
                    raise RuntimeError("The Windows x86 runner is already active")
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied as exc:
                raise RuntimeError("Cannot establish Windows runner ownership") from exc


def _prepare(layout: WorkspaceLayout) -> tuple[Path, dict[str, str]]:
    """Verify the configured default separately from the disk assigned to this job."""
    doc, volumes, guest = storage_plan.placement(layout)
    if guest.inherited_volume(required=True) != Path(doc["storage"]["environment"][_VOLUME]):
        raise ValueError("Unexpected inherited guest volume")
    disk = guest.configured_volume(required=True, workload="windows-x86", workspace=layout.emule_workspace_root)
    if disk != volumes[doc["workloads"]["windows-x86"]]:
        raise ValueError("Windows x86 workload changed during admission")
    home = _runner(layout.output_root)
    legacy = Path(doc["legacyProofs"]["windows-x86-unattended-base"]["path"])
    env = _inputs(layout.output_root, disk, legacy)
    _idle(home)
    # WHY: Acquiring the lease here would deadlock the same-run Harness job.
    # Its atomic acquisition before guest startup remains authoritative.
    if os.path.lexists(disk / guest.LEASE_NAME):
        raise RuntimeError("Assigned Windows x86 guest disk is leased or awaiting recovery")
    child = {key: os.environ[key] for key in _INHERITED if key in os.environ}
    command = Path(child["SYSTEMROOT"]) / "System32/cmd.exe"
    if Path(child["COMSPEC"]) != command or not command.is_file() or not command.is_absolute():
        raise ValueError("Unexpected Windows command interpreter")
    if not storage._storage_path(layout.output_root, layout.output_tmp_root).is_dir():
        raise ValueError("Missing registered scratch directory")
    return home, {**child, **env}


def _once(*, layout: WorkspaceLayout, workspace_options) -> None:
    """Run the registered listener synchronously, without exposing its diagnostics."""
    home, env = _prepare(layout)
    command = env["COMSPEC"]
    temporary = layout.output_tmp_root
    with tempfile.TemporaryDirectory(dir=temporary, prefix="windows-x86-runner-") as scratch:
        click.echo("Supervising Windows x86 runner 1020 for one job", err=True)
        result = subprocess.run(
            [str(command), "/d", "/c", r".\run.cmd", "--once"], cwd=home,
            env={**env, "TMP": scratch, "TEMP": scratch, "ACTIONS_RUNNER_RETURN_VERSION_DEPRECATED_EXIT_CODE": "1"},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if result.returncode:
            raise RuntimeError(f"Windows x86 listener exited with status {result.returncode}")
        click.echo("Listener exited. Verify the selected workflow job separately.")


@click.command()
@click.option("--check", is_flag=True, help="Check local readiness without reserving the runner (default).")
@click.option("--once", is_flag=True, help="Supervise one job after verifying the protected main workflow group.")
@_common_options
def main(*, check: bool, once: bool, layout: WorkspaceLayout, workspace_options) -> None:
    """Inspect or start the existing Windows x86 release worker."""
    if check and once:
        raise click.UsageError("Choose --check or --once")
    if os.name != "nt" or os.environ.get("GITHUB_ACTIONS") or Path.cwd().resolve() != layout.build_repo_root:
        raise click.ClickException("Run from the selected local Windows Builder checkout")
    try:
        if once:
            _locked("windows-x86-runner", _once)(layout=layout, workspace_options=workspace_options)
        else:
            _prepare(layout)
            click.echo("Windows x86 runner 1020 local inputs ready. Verify group access and idle status on GitHub.")
    except (KeyError, OSError, TypeError, ValueError, RuntimeError) as exc:
        raise click.ClickException(str(exc)) from exc


if __name__ == "__main__":
    main()
