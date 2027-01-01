"""Shared native-Linux and Windows-to-WSL Docker execution for Rust packaging."""
from __future__ import annotations

import errno
import json
import hashlib
import importlib
import inspect
import os
import platform
import re
import runpy
from pathlib import Path
from typing import Callable
import subprocess
import shlex
import shutil
import sys
import tomllib
import time
from .git import git_output
from contextlib import ExitStack
from dataclasses import dataclass
from uuid import UUID, uuid4
from .ci_image_sources import UPSTREAM_ALPINE, UPSTREAM_RUST, UPSTREAM_RUNTIME, select_image


BINFMT_IMAGE = "docker.io/tonistiigi/binfmt@sha256:400a4873b838d1b89194d982c45e5fb3cda4593fbfd7e08a02e76b03b21166f0"
ALPINE_IMAGE = UPSTREAM_ALPINE
RUST_IMAGES = dict(UPSTREAM_RUST)
MUSL_CROSS_IMAGE = "ghcr.io/rust-cross/rust-musl-cross:aarch64-musl@sha256:02e790506c5f15a533bc05b3af8719b16a8a2314480f6f0fdc0166432035d9b4"
RUNTIME_IMAGES = dict(UPSTREAM_RUNTIME)
RUNTIME_OPENAPI_ENV = "EMULEBB_REST_OPENAPI_CONTRACT_PATH=/workspace/repos/emulebb-tooling/docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
_WSL_STOP_TIMEOUT = 10


def _hosted_linux_environment(architecture: str, engine_arch: str) -> list[str]:
    """Require native hosted execution and forward only public run identity."""
    from .release import _emulebb_rust_artifact_origin

    origin = _emulebb_rust_artifact_origin()
    if origin["origin"] != "github-actions":
        return []
    native = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine().lower())
    if platform.system() != "Linux" or native is None or not architecture == engine_arch == native:
        raise RuntimeError("Hosted Linux builds and runtime checks require matching native runner, Docker, and target CPUs")
    context = origin["workflow"]
    values = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": context["repository"],
              "GITHUB_RUN_ID": context["runId"], "GITHUB_RUN_ATTEMPT": context["runAttempt"],
              "GITHUB_WORKFLOW_SHA": context["workflowSha"]}
    # WHY: copying the host environment would expose credentials to containers.
    # Runtime receipts need only the validated public identity of this run.
    return [argument for name, value in values.items() for argument in ("--env", f"{name}={value}")]


def build_configuration(libc: str, architecture: str, host: str, *, use_ci_image_mirrors: bool = False) -> tuple[str, str, bool]:
    """@brief Select native CI builds or x64-hosted ARM64 cross compilation."""
    if libc not in RUST_IMAGES or architecture not in {"amd64", "arm64"} or host not in {"amd64", "arm64"}:
        raise ValueError("Expected GNU/musl and supported Linux CPU architectures")
    cross = architecture != host
    if cross and host != "amd64":
        raise RuntimeError("Cross compilation currently requires an AMD64 host")
    base = MUSL_CROSS_IMAGE if cross and libc == "musl" else select_image("rust-" + libc, RUST_IMAGES[libc], use_ci_image_mirrors)
    return base, host, cross


def linux_test_plan(scope: str, *, cross: bool, rust_root: Path | None = None) -> list[tuple[str, list[str]]]:
    """Select executable coverage separately from cross-target compilation."""
    if scope not in {"portable", "full"}:
        raise ValueError("Linux test scope must be portable or full")
    plan = []
    if scope == "full":
        if rust_root is None:
            raise ValueError("Full Linux tests require the candidate Rust quality definitions")
        definitions = runpy.run_path(str(rust_root / "tools/rust_quality_gate.py"))
        for label, factory in (("workspace-tests", "test_workspace_step"), ("vpn-egress-tests", "test_vpn_leak_step")):
            _description, command = definitions[factory]()
            if command[:2] != ["cargo", "test"] or "--locked" not in command:
                raise RuntimeError(f"Canonical {factory} must remain a locked Cargo test command")
            arguments = [value for value in command[2:] if value != "--locked"]
            if cross:
                arguments.insert(arguments.index("--") if "--" in arguments else len(arguments), "--no-run")
            plan.append((label + ("-build" if cross else ""), arguments))
        if not cross:
            return plan
    plan.extend([
        ("native-library-tests", ["--lib", *[argument for package in (
            "emulebb-metadata", "emulebb-miniupnpc", "emulebb-pcpnatpmp", "emulebb-kad-proto",
            "emulebb-kad-routing", "emulebb-index", "emulebb-settings", "emulebb-diagnostics", "emulebb-tools",
        ) for argument in ("-p", package)]]),
        ("tracker-tests", ["--lib", "-p", "emulebb-kad-net", "tracker::tests"]),
        ("durability-tests", ["--lib", "-p", "emulebb-ed2k", "fs_durability::tests"]),
        ("container-profile-tests", ["--lib", "-p", "emulebb-daemon", "container_profile::tests"]),
    ])
    return plan


def linux_quality_plan(rust_root: Path, target: str, *, diagnostics_only: bool = False) -> list[tuple[str, list[str]]]:
    """Compile target-specific lint and diagnostics from the candidate CI gate."""
    definitions = runpy.run_path(str(rust_root / "tools/rust_quality_gate.py"))
    plan = []
    steps = (("clippy-diagnostics", "clippy_step", "clippy"),) if diagnostics_only else (
        ("clippy", "clippy_step", "clippy"), ("packet-diagnostics", "diagnostics_step", "check"))
    for label, factory, subcommand in steps:
        _description, command = definitions[factory]()
        if command[:2] != ["cargo", subcommand] or "--locked" not in command:
            raise RuntimeError(f"Canonical {factory} must remain a locked Cargo {subcommand} command")
        arguments = list(command[1:])
        # WHY: target selection belongs to Cargo, before the rustc/Clippy flags
        # separator. Passing it after -- would change the compiler invocation.
        index = arguments.index("--") if "--" in arguments else len(arguments)
        arguments[index:index] = ["--target", target]
        if diagnostics_only:
            # WHY: collect dependent crates in one non-gating pass; strict
            # package checks retain their canonical -D warnings invocation.
            arguments[arguments.index("--"):arguments.index("--")] = ["--message-format", "json"]
            arguments.extend(["--cap-lints", "warn"])
        plan.append((label, arguments))
    return plan


def docker_server_field(docker: LinuxDocker, template: str = "{{.Server.Arch}}") -> str:
    """Read a Docker server field, allowing for a cold WSL distribution and socket activation."""
    # WHY: the first read may boot both WSL and dockerd. Allow that work once
    # per probe without replaying a command or changing package execution limits.
    timeout = 120 if docker.prefix else 30
    return docker.run("version", "--format", template, capture=True, timeout=timeout).stdout.strip()


def _builder_user(docker) -> str:
    """Use the actual Linux operator identity without inheriting host credentials."""
    values = [subprocess.check_output([*docker.prefix, "id", option], text=True, timeout=30).strip()
              for option in ("-u", "-g")]
    if any(re.fullmatch(r"0|[1-9][0-9]*", value) is None for value in values):
        raise RuntimeError("Linux builder requires numeric operator UID and GID")
    return ":".join(values)


def _read_owned_container_state(docker, name: str) -> dict | None:
    """Read only Docker's safe terminal fields for this exact owned container."""
    fields = "{{.State.Status}} {{.State.Running}} {{.State.OOMKilled}} {{.State.Dead}} {{.State.ExitCode}}"
    try:
        result = subprocess.run([*docker.prefix, "docker", "inspect", "--type=container", "--format", fields, name],
                                capture_output=True, encoding="ascii", errors="replace", timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode:
        return None
    state = re.fullmatch(
        r"(created|running|paused|restarting|removing|exited|dead) (true|false) (true|false) (true|false) ([0-9]{1,3})",
        result.stdout.strip(),
    )
    if state is None or int(state[5]) > 255:
        return None
    return {"Status": state[1], "Running": state[2] == "true", "OOMKilled": state[3] == "true",
            "Dead": state[4] == "true", "ExitCode": int(state[5])}


def run_owned_container(docker, arguments: list[str], log: Path, *, timeout: int | float | None, append: bool = False,
                        capture: bool = False, ownership: dict | None = None,
                        inspect_state: bool = False,
                        environment: dict[str, str] | None = None, observe: Callable[[str], None] | None = None) -> str:
    """@brief Retain failure output and stop only this invocation's container on interruption."""
    name = f"emulebb-linux-{uuid4().hex}"
    command = [*docker.prefix, "docker", "run", "--name", name, *arguments]
    if observe is not None and (capture or timeout is not None):
        raise ValueError("Observed containers use the caller's job deadline and a retained log")
    if inspect_state and (ownership is None or "--rm" in arguments):
        raise ValueError("Docker state readback requires a retained container and an ownership receipt")
    try:
        with log.open("a" if append else "w", encoding="utf-8", buffering=1 if observe is not None else -1) as stream:
            if observe is not None:
                from .process import run_logged_progress

                run_logged_progress(command, stream, observe=observe, env=environment)
                return ""
            result = subprocess.run(command, stdout=subprocess.PIPE if capture else stream,
                                    stderr=stream if capture else subprocess.STDOUT,
                                    text=True, check=True, timeout=timeout,
                                    **({"env": environment} if environment is not None else {}))
            if capture:
                stream.write(result.stdout)
            return result.stdout if capture else ""
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        failure = {"error": type(exc).__name__}
        if isinstance(exc, subprocess.TimeoutExpired):
            failure["timeoutSeconds"] = exc.timeout
        else:
            failure["exitCode"] = exc.returncode
        with log.open("a", encoding="utf-8") as stream:
            stream.write("\ncontainerFailure: " + json.dumps(failure, sort_keys=True) + "\n")
        raise RuntimeError(f"Linux container check failed; inspect {log}") from exc
    finally:
        try:
            if inspect_state:
                state = _read_owned_container_state(docker, name)
                if state is None:
                    ownership["stateReadback"] = "unavailable"
                else:
                    ownership["state"] = state
        finally:
            # WHY: terminating wsl.exe does not reliably terminate its Docker job.
            subprocess.run([*docker.prefix, "docker", "rm", "--force", name], capture_output=True, timeout=60)
            if ownership is not None:
                remaining = subprocess.run([*docker.prefix, "docker", "ps", "--all", "--filter", f"name={name}",
                                            "--format", "{{.Names}}"], check=True, capture_output=True, text=True, timeout=30)
                ownership.update(name=name, absent=not remaining.stdout.strip())
                if not ownership["absent"]:
                    raise RuntimeError("Owned proof container survived cleanup")


def report_linux_cargo_progress(line: str, label: str, *, fetching: bool = False) -> None:
    """Report crate and test progress without exposing the full build log."""
    action = "Downloaded" if fetching else "Compiling|Checking"
    crate = re.match(rf"^\s*({action}) ([a-zA-Z0-9_-]{{1,64}}) v[0-9]", line)
    if crate:
        print(f"{label} {crate[1].lower()} {crate[2]}", flush=True)
        return
    result = re.match(r"^test result: (ok|FAILED)\. ([0-9]{1,6}) passed; ([0-9]{1,6}) failed;", line)
    if result:
        print(f"{label} test suite {result[1].lower()}: {result[2]} passed, {result[3]} failed", flush=True)


def _observe_linux_test_failure(line: str, failures: dict[str, str]) -> None:
    """@brief Keep up to eight distinct libtest failures and their first matching source locations."""
    if len(line) > 1024 or not line.startswith(("test ", "thread '")):
        return
    # WHY: Captured output may contain credentials, private paths and arbitrary panic messages.
    if re.search(r"gh[pousr]_|github_pat_|glpat[-_]|npm_", line, re.IGNORECASE):
        return
    failed = re.fullmatch(r"test ([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*) \.\.\. FAILED(?:\r?\n)?", line)
    if failed and len(failed[1]) <= 192 and len(failures) < 8:
        failures.setdefault(failed[1], "")
    elif failures and line.startswith("thread '"):
        panic = re.fullmatch(
            r"thread '([A-Za-z0-9_:]{1,192})' (?:\([0-9]{1,10}\) )?panicked at "
            r"crates/[A-Za-z0-9_-]+/(?:src|tests)/(?:[A-Za-z0-9_-]+/)*"
            r"([A-Za-z0-9_-]{1,96}\.rs):([1-9][0-9]{0,5}):[1-9][0-9]{0,5}:(?:\r?\n)?", line,
        )
        if panic and failures.get(panic[1]) == "":
            failures[panic[1]] = f" at {panic[2]}:{panic[3]}"


def run_linux_cargo_stage(docker, arguments: list[str], log: Path, *, lane: str, fetching: bool = False) -> None:
    """Expose Cargo progress and let the caller manage cancellation."""
    label = f"{lane} {log.stem}"
    test_stage = log.stem in {"workspace-tests", "vpn-egress-tests"}
    failures: dict[str, str] = {}

    def observe(line: str) -> None:
        report_linux_cargo_progress(line, label, fetching=fetching)
        if test_stage:
            _observe_linux_test_failure(line, failures)

    try:
        # WHY: Cold Cargo stages can still make progress beyond a fixed wall-clock limit.
        run_owned_container(docker, arguments, log, timeout=None, observe=observe)
    except RuntimeError:
        for name, location in failures.items():
            print(f"error: {label} test {name} failed{location}", flush=True)
        raise


def verify_linux_package_webui_tools(rust: Path) -> None:
    """Check the selected Rust checkout's host WebUI tools before native compilation."""
    pins = json.loads((rust / "tools/ci-toolchain.json").read_text(encoding="utf-8"))
    for name, prefix in (("node", "v"), ("npm", "")):
        version = pins.get(name)
        if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise RuntimeError(f"Linux packaging requires an exact {name} version in the Rust toolchain pins")
        executable = shutil.which(name)
        if executable is None:
            raise RuntimeError(f"Linux packaging requires {name} {version} on PATH")
        actual = subprocess.check_output([executable, "--version"], text=True, timeout=30).strip()
        if actual != prefix + version:
            raise RuntimeError(f"Linux packaging requires {name} {version}, found {actual}")
        print(f"Linux package WebUI tool {name} {version} verified", flush=True)


def _report_persistence_progress(line: str) -> None:
    """Expose selected campaign counters without forwarding the workload log."""
    if len(line) > 2048:
        return
    line = line.strip()
    scan = re.fullmatch(
        r"(bestEffortInitial|noChangeReload|onePercentMutation|emptyLibraryPreflight): "
        r"scanned=([0-9]{1,19}) hashed=([0-9]{1,19}) active=([0-9]{1,19}) readBytes=([0-9]{1,19})",
        line,
    )
    if scan is not None:
        label = scan[1]
        counters = dict(zip(("scanned", "hashed", "active", "readBytes"), map(int, scan.groups()[1:]), strict=True))
    else:
        label, separator, payload = line.partition(": ")
        if not separator or label not in {"coupledTransfer", "fixtureMemory"}:
            return
        try:
            record = json.loads(payload)
        except (json.JSONDecodeError, RecursionError):
            return
        if not isinstance(record, dict):
            return
        if label == "coupledTransfer":
            counters = {key: record.get(key) for key in ("presentBytes", "verifiedBytes", "activeHashCount", "active",
                                                        "preparing")}
        else:
            phase = record.get("phase")
            if phase not in ("writing", "before-campaign"):
                return
            label = f"fixtureMemory {phase}"
            counters = {"preparedFiles": record.get("preparedFiles")}
            memory = record.get("counters")
            if isinstance(memory, dict):
                counters.update({"memoryCurrentBytes": memory.get("memory.current"),
                                 "memoryPeakBytes": memory.get("memory.peak")})
                events = memory.get("memory.events")
                if isinstance(events, dict):
                    counters.update({"oomEvents": events.get("oom"), "oomKills": events.get("oom_kill"),
                                     "oomGroupKills": events.get("oom_group_kill")})
    verified = {key: value for key, value in counters.items() if type(value) is int and 0 <= value < 2**64}
    if verified:
        print(f"Persistence {label} " + json.dumps(verified, sort_keys=True, separators=(",", ":")), flush=True)


class LinuxDocker:
    """@brief Execute Docker on Linux or inside the explicitly selected WSL distro."""

    def __init__(self, distro: str = "Ubuntu") -> None:
        if not distro.strip():
            raise ValueError("WSL distribution must be non-empty")
        self.distro = distro
        self.prefix = ["wsl.exe", "-d", distro, "--"] if os.name == "nt" else []
        self.cleanup = ExitStack()
        self.aliases: list[tuple[Path, str]] = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return self.cleanup.__exit__(*args)

    def path(self, path: Path) -> str:
        """@brief Translate an existing operator path without changing its environment."""
        if not self.prefix:
            return str(path.resolve())
        resolved = path.resolve()
        for host, mount in self.aliases:
            if resolved.is_relative_to(host):
                return mount + "/" + resolved.relative_to(host).as_posix()
        translated = subprocess.check_output(
            [*self.prefix, "wslpath", "-a", "-u", path.resolve().as_posix()], text=True,
        ).strip()
        if subprocess.run([*self.prefix, "test", "-d", translated], capture_output=True).returncode == 0:
            return translated
        # WHY: DrvFS cannot traverse every Windows volume mount point. Mount the
        # exact existing directory, as the profile-import harness does; keep the
        # operator root unchanged and remove only this invocation's mount alias.
        mount = f"/mnt/emulebb-build-{uuid4().hex}"
        root = ["wsl.exe", "-d", self.distro, "-u", "root", "--"]
        subprocess.run([*root, "mkdir", mount], check=True)
        self.cleanup.callback(subprocess.run, [*root, "rmdir", mount], check=True)
        subprocess.run([*root, "mount", "-t", "drvfs", "-o", "metadata,uid=1000,gid=1000,umask=022",
                        resolved.as_posix(), mount], check=True)
        self.cleanup.callback(subprocess.run, [*root, "umount", mount], check=True)
        self.aliases.append((resolved, mount))
        print("Mounted an existing operator directory through a temporary WSL alias")
        return mount

    def run(self, *arguments: str, capture: bool = False, timeout: int | None = None):
        """@brief Run a Docker command, propagating missing tools and failed checks."""
        return subprocess.run(
            [*self.prefix, "docker", *arguments], check=True, text=True,
            capture_output=capture, timeout=timeout,
        )

    def require_arm64_execution(self) -> str:
        """Run an actual ARM64 binary on this Docker kernel."""
        try:
            machine = self.run("run", "--rm", "--network", "none", "--platform", "linux/arm64",
                               ALPINE_IMAGE, "uname", "-m", capture=True, timeout=180).stdout.strip()
        except subprocess.CalledProcessError as error:
            raise RuntimeError(
                "Docker could not execute the ARM64 probe. If emulation is missing, "
                "run linux-containers --setup-arm64 and retry."
            ) from error
        if machine != "aarch64":
            raise RuntimeError(f"ARM64 execution probe returned {machine!r}")
        return machine

    def preflight(self, output: Path, *, setup_arm64: bool = False) -> dict:
        """@brief Verify both Linux architectures; optionally register pinned ARM64 QEMU."""
        versions = json.loads(self.run("version", "--format", "{{json .}}", capture=True, timeout=30).stdout)
        if setup_arm64 and versions["Server"]["Arch"] != "arm64":
            self.run("run", "--privileged", "--rm", BINFMT_IMAGE, "--install", "arm64", timeout=180)
        builder = self.run("buildx", "inspect", capture=True, timeout=30).stdout
        platforms = []
        for line in builder.splitlines():
            if line.strip().startswith("Platforms:"):
                platforms.extend(value.strip().rstrip("*") for value in line.split(":", 1)[1].split(","))
        missing = {"linux/amd64", "linux/arm64"} - set(platforms)
        if missing:
            raise RuntimeError(f"Docker builder lacks {sorted(missing)}; run linux-containers --setup-arm64")
        machine = self.require_arm64_execution()
        report = {"docker": versions["Server"]["Version"], "host_arch": versions["Server"]["Arch"],
                  "platforms": platforms, "arm64_execution": machine, "binfmt_image": BINFMT_IMAGE,
                  "alpine_image": ALPINE_IMAGE, "rust_images": RUST_IMAGES}
        path = output / "reports" / "linux-containers" / "preflight.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Linux container preflight passed: {path}")
        return report


def _harness_module_path(name: str, module, harness: Path) -> Path | None:
    """Identify selected package modules and the script helper used by its WSL API."""
    filename = getattr(module, "__file__", None)
    path = Path(filename).resolve() if filename else None
    relevant = (name == "emule_test_harness" or name.startswith("emule_test_harness.")
                or name == "emule_live_profile_common_rust_ed2k"
                or (path is not None and (path.is_relative_to(harness)
                    or "emule_test_harness" in path.parts
                    or "emulebb-build-tests" in path.parts
                    or path.name == "emule-live-profile-common.py")))
    if not relevant:
        return None
    if path is None or not path.is_relative_to(harness) or path.suffix != ".py":
        raise RuntimeError(f"WSL lifecycle helper has a foreign or missing source: {name}")
    for package_path in getattr(module, "__path__", ()):
        if not Path(package_path).resolve().is_relative_to(harness):
            raise RuntimeError(f"WSL lifecycle package has a foreign search path: {name}")
    return path


def _load_wsl_process_api(harness: Path):
    """Load fresh selected Harness code without repairing a foreign module cache."""
    harness = harness.resolve()
    for name, module in tuple(sys.modules.items()):
        if _harness_module_path(name, module, harness) is not None:
            # WHY: a cached module can retain older function objects even when
            # its current filename and Git revision match the selected source.
            raise RuntimeError("WSL lifecycle requires a fresh process without cached Harness modules")
    original_path = list(sys.path)
    try:
        sys.path.insert(0, str(harness))
        module = importlib.import_module("emule_test_harness.rust_ed2k")
    finally:
        # Harness script imports may themselves insert the selected repo root.
        sys.path[:] = original_path
    material = {path for name, loaded in tuple(sys.modules.items())
                if (path := _harness_module_path(name, loaded, harness)) is not None}
    material.add(harness / "emule_test_harness/wsl_managed_process.sh")
    if not all(path.is_file() and path.resolve().is_relative_to(harness) for path in material):
        raise RuntimeError("WSL lifecycle helper sources must belong to the selected Harness")
    for name in ("start_wsl_managed_executable", "stop_process"):
        function = getattr(module, name, None)
        code = getattr(function, "__code__", None)
        if code is None or not Path(code.co_filename).resolve().is_relative_to(harness):
            raise RuntimeError(f"Selected Harness is missing its WSL lifecycle API: {name}")
    stdin_parameter = inspect.signature(module.start_wsl_managed_executable).parameters.get("stdin")
    if stdin_parameter is None or stdin_parameter.kind not in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY):
        raise RuntimeError("Selected Harness lacks owned-stdin WSL lifecycle support; qualify the matching Harness first")
    return module, tuple(sorted(material))


class WslValidationSession:
    """Keep WSL alive through an owned input pipe across a Windows check plan.

    The selected Harness owns launch and process-group teardown. Boot identity
    and Linux start time fence its PID file so a restarted kernel or reused PID
    cannot authorize signalling an unrelated Linux process.
    """

    def __init__(self, harness: Path, evidence: Path, *, distro: str = "Ubuntu") -> None:
        if not distro.strip() or any(character in distro for character in "\\/\0"):
            raise ValueError("WSL distribution must be a non-empty distribution name")
        self.harness, self.evidence = harness.resolve(), evidence
        self.docker = LinuxDocker(distro)
        self.process = self.api = None
        self.sources: dict[Path, str] = {}
        self.boot_id = self.birth = None
        self.pid = None
        self.receipt = {"schema": "emulebb.wsl-validation-session/1", "status": "starting",
                        "distribution": distro, "lifetimeSeconds": None}

    def _read_linux(self, path: str) -> str:
        return subprocess.check_output([*self.docker.prefix, "cat", path], text=True,
                                       stderr=subprocess.STDOUT, timeout=15).strip()

    def _boot(self) -> str:
        return str(UUID(self._read_linux("/proc/sys/kernel/random/boot_id")))

    def _pid_birth(self, pid: int) -> str:
        # Linux proc_pid_stat(5): comm is parenthesized and may contain spaces.
        fields = self._read_linux(f"/proc/{pid}/stat").rpartition(")")[2].split()
        if len(fields) < 20 or not fields[19].isdigit():
            raise RuntimeError("WSL owned process has an invalid Linux start-time identity")
        return fields[19]

    def _pid_exists(self, pid: int) -> bool:
        result = subprocess.run([*self.docker.prefix, "test", "-d", f"/proc/{pid}"],
                                capture_output=True, timeout=15)
        if result.returncode not in (0, 1):
            raise RuntimeError("Cannot establish whether the owned WSL process still exists")
        return result.returncode == 0

    def _write_receipt(self) -> None:
        self.evidence.mkdir(parents=True, exist_ok=True)
        (self.evidence / "wsl-session.json").write_text(json.dumps(self.receipt, indent=2) + "\n", encoding="utf-8")

    def _shared_pid_path(self) -> Path:
        """Give the existing Harness translator access through an owned DrvFS alias."""
        pid_path = self.evidence / "wsl-session.pid"
        if not self.docker.prefix:
            return pid_path
        mapped = self.docker.path(self.evidence)
        self.receipt["pathMapping"] = {"evidence": mapped}
        if any(self.evidence.resolve().is_relative_to(host) for host, _mount in self.docker.aliases):
            # WHY: wslpath alone cannot traverse every Windows volume mount.
            # A UNC view preserves both Windows PID reads and the Linux alias.
            return Path(f"//wsl.localhost/{self.docker.distro}{mapped}/wsl-session.pid")
        return pid_path

    def __enter__(self):
        self.evidence.mkdir(parents=True, exist_ok=True)
        try:
            self.api, material = _load_wsl_process_api(self.harness)
            self.sources = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in material}
            self.receipt["helperSources"] = {path.relative_to(self.harness).as_posix(): digest
                                             for path, digest in self.sources.items()}
            self.boot_id = self._boot()
            # WHY: An elapsed limit can expire between successful checks. The
            # owned pipe closes on teardown or parent exit, ending cat on EOF.
            executable = Path(f"//wsl.localhost/{self.docker.distro}/usr/bin/cat")
            self.process = self.api.start_wsl_managed_executable(
                executable, [],
                self.evidence / "wsl-session.log", self._shared_pid_path(),
                distribution=self.docker.distro, stdin=subprocess.PIPE)
            if self.process.proxy.stdin is None:
                raise RuntimeError("Selected Harness did not provide the required owned WSL input pipe")
            self._wait_for_pid()
            self.pid = self._read_pid()
            self.birth = self._pid_birth(self.pid)
            self.receipt.update(status="running", bootId=self.boot_id, linuxPid=self.pid,
                                linuxStartTime=self.birth, proxyPid=self.process.proxy.pid)
            self.check("session-start")
            version = json.loads(self.docker.run("version", "--format", "{{json .}}",
                                                capture=True, timeout=30).stdout)
            self.receipt["docker"] = {key: version["Server"][key] for key in ("Arch", "Version")}
            self._write_receipt()
            print(f"Owned WSL validation session started. Evidence in {self.evidence}", flush=True)
            return self
        except BaseException as error:
            self.receipt["planOutcome"] = "interrupted" if isinstance(error, KeyboardInterrupt) else "startup-failed"
            self.receipt["startupError"] = str(error)
            self._stop()
            raise

    def _wait_for_pid(self) -> None:
        ready_deadline = time.monotonic() + 30
        while not self.process.pid_path.is_file():
            if self.process.poll() is not None or time.monotonic() >= ready_deadline:
                raise RuntimeError("WSL lifetime process failed before its PID was ready")
            time.sleep(0.05)

    def _read_pid(self) -> int:
        with self.process.pid_path.open(encoding="ascii") as source:
            text = source.read(25)
        if len(text) > 24 or not text.strip().isdigit() or int(text) <= 1:
            raise RuntimeError("WSL lifetime PID file must identify an owned non-init process")
        return int(text)

    def check(self, stage: str) -> None:
        """Fail closed before/after a stage if lifetime, kernel or sources changed."""
        if self.process.poll() is not None:
            raise RuntimeError("WSL validation lifetime ended unexpectedly")
        if self._boot() != self.boot_id:
            raise RuntimeError("WSL kernel restarted during the validation plan")
        if self._read_pid() != self.pid or self._pid_birth(self.pid) != self.birth:
            raise RuntimeError("WSL lifetime process identity changed")
        if any(hashlib.sha256(path.read_bytes()).hexdigest() != digest for path, digest in self.sources.items()):
            raise RuntimeError("Selected WSL lifecycle helper sources changed during validation")
        self.receipt["lastVerifiedStage"] = stage
        self._write_receipt()

    def _stop(self) -> None:
        if self.process is None:
            try:
                self.docker.cleanup.close()
                self.receipt.update(status="stopped", linuxCleanup="not-started")
            except BaseException as error:
                self.receipt.update(status="cleanup-failed", cleanupError=str(error))
                raise
            finally:
                self._write_receipt()
            return
        failure = None
        try:
            proxy = self.process.proxy
            if proxy.stdin is None:
                raise RuntimeError("Owned WSL input pipe is missing; Linux teardown cannot be verified")
            # WHY: EOF is an owned control channel even before the PID file and
            # start-time identity are ready. Killing wsl.exe alone can orphan Linux.
            try:
                proxy.stdin.close()
            except BrokenPipeError:
                pass
            try:
                completed = proxy.wait(timeout=_WSL_STOP_TIMEOUT)
            except subprocess.TimeoutExpired:
                completed = None
            if completed == 0:
                self.receipt["linuxCleanup"] = "stdin-eof-stopped"
            elif self._boot() != self.boot_id:
                self.receipt["linuxCleanup"] = "previous-kernel-ended-no-linux-signals"
            elif self.pid is None or self.birth is None:
                raise RuntimeError("Owned WSL startup identity is incomplete; Linux teardown cannot be verified")
            elif not self._pid_exists(self.pid) or self._pid_birth(self.pid) != self.birth:
                self.receipt["linuxCleanup"] = "owned-identity-ended-no-linux-signals"
            else:
                self._stop_verified_pid()
        except BaseException as error:
            failure = error
        finally:
            proxy = self.process.proxy
            try:
                if proxy.poll() is None:
                    proxy.terminate()
                    try:
                        proxy.wait(timeout=_WSL_STOP_TIMEOUT)
                    except subprocess.TimeoutExpired:
                        proxy.kill()
                        proxy.wait(timeout=_WSL_STOP_TIMEOUT)
            except BaseException as error:
                failure = failure or error
            try:
                # The PID file remains reachable until the owned Linux process
                # and Windows proxy have finished. Never unmount it sooner.
                self.docker.cleanup.close()
            except BaseException as error:
                failure = failure or error
            self.receipt["status"] = "cleanup-failed" if failure else "stopped"
            if failure:
                self.receipt["cleanupError"] = str(failure)
            self._write_receipt()
        if failure:
            raise RuntimeError("WSL lifetime cleanup failed; inspect its session receipt") from failure

    def _stop_verified_pid(self) -> None:
        """Use the existing group teardown only after same-boot birth verification."""
        stop_pid = self.evidence / "wsl-owned-stop.pid"
        with stop_pid.open("x", encoding="ascii") as target:
            target.write(f"{self.pid}\n")
        original_pid = self.process.pid_path
        try:
            self.process.pid_path = stop_pid
            self.api.stop_process(self.process)
        finally:
            self.process.pid_path = original_pid
        if self._boot() == self.boot_id and self._pid_exists(self.pid):
            if self._pid_birth(self.pid) == self.birth:
                raise RuntimeError("Owned WSL lifetime process survived teardown")
        self.receipt["linuxCleanup"] = "verified-owned-process-stopped"

    def __exit__(self, exc_type, exc, traceback):
        self.receipt["planOutcome"] = ("completed" if exc_type is None else
                                       "interrupted" if issubclass(exc_type, KeyboardInterrupt) else "failed")
        self._stop()
        return False


def verify_linux_profile_scratch(layout) -> Path:
    """@brief Prove two fixed GNU/AMD64 profile cases without claiming full validation."""
    from .local_checks import _source_snapshot
    from .release import _emulebb_rust_native_source_roots
    from .workstreams import _safe_path

    mini, pcp = _emulebb_rust_native_source_roots(layout)
    sources = {"emulebb-build": layout.build_repo_root, "emulebb-rust": layout.emulebb_rust_repo_root,
               "emulebb-tooling": layout.tooling_repo_root, "emulebb-build-tests": layout.tests_repo_root,
               "emulebb-miniupnp": mini, "emulebb-libpcpnatpmp": pcp}
    before = _source_snapshot(sources, clean=True)
    output = layout.output_root.resolve()
    if output.is_relative_to(layout.emule_workspace_root.resolve()):
        raise RuntimeError("Profile scratch proof requires output outside source")
    report = _safe_path(output, output / "reports/linux-profile-scratch" / uuid4().hex / "results.json")
    report.parent.mkdir(parents=True)
    value = {"schema": "emulebb.linux-profile-scratch-proof/1", "qualification": "focused-profile-scratch-only",
             "sources": before, "status": "failed", "tests": [], "containers": []}
    try:
        with LinuxDocker() as docker:
            _build_linux_artifacts(layout, docker, libc="gnu", architecture="amd64", webui_dist=None,
                                   release_version=None, test_scope="portable", profile_scratch_proof=(report, value))
        if (len(value["tests"]) != 2 or len(value["containers"]) != 3
                or any(owner.get("absent") is not True for owner in value["containers"])
                or value.get("hostScratchUnchanged") is not True):
            raise RuntimeError("Profile scratch proof is incomplete")
        after = _source_snapshot(sources, clean=True)
        if after != before:
            raise RuntimeError("Selected sources changed during profile scratch proof")
        value.update(status="passed", sourcesAfter=after)
        return report
    except BaseException as error:
        value["error"] = str(error)
        raise
    finally:
        report.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
        print(f"Focused profile scratch proof {value['status']}: {report}", flush=True)


def _prove_profile_test_scratch(docker, test_cargo: list[str], target: str, target_root: str,
                                scratch: Path, user: str, logs: Path, proof: tuple[Path, dict]) -> Path:
    """Exercise the production test mount and exactly two fixed daemon library cases."""
    report, value = proof
    def entries():
        return sorted((entry.name, entry.lstat().st_mode, entry.lstat().st_size, entry.lstat().st_mtime_ns)
                      for entry in scratch.iterdir())
    before = entries()
    marker = "proof-" + uuid4().hex
    container_scratch = target_root + "/tmp/profile-ownership-tests"
    probe = (
        "import json,os,stat,subprocess,sys\nfrom pathlib import Path\n"
        "root=Path(sys.argv[1]); uid,gid=map(int,sys.argv[3].split(':'))\n"
        "kind=subprocess.check_output(['stat','-f','-c','%T',str(root)],text=True).strip()\n"
        "info=root.stat(); assert kind=='tmpfs'; assert (os.getuid(),os.getgid())==(uid,gid)\n"
        "assert (info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))==(uid,gid,0o700)\n"
        "fd=os.open(root/sys.argv[2],os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)\n"
        "try:\n os.write(fd,b'synthetic proof'); file=os.fstat(fd); assert stat.S_IMODE(file.st_mode)==0o600; "
        "assert (file.st_uid,file.st_gid)==(uid,gid)\n"
        "finally:\n os.close(fd)\n"
        "print(json.dumps(dict(filesystem=kind,uid=info.st_uid,gid=info.st_gid,"
        "directoryMode=format(stat.S_IMODE(info.st_mode),'04o'),fileMode=format(stat.S_IMODE(file.st_mode),'04o'),"
        "fileUid=file.st_uid,fileGid=file.st_gid)))\n"
    )
    value.update(user=user, scratch=container_scratch, cargoTarget=target_root, logs=str(logs), hostScratchEntries=len(before))
    ownership = {}
    value["containers"].append(ownership)
    try:
        output = run_owned_container(docker, [*test_cargo[:-1], "python3", "-B", "-c", probe,
                                              container_scratch, marker, user], logs / "profile-scratch-mode.log",
                                     timeout=120, capture=True, ownership=ownership)
        value["filesystem"] = json.loads(output)
        for case in ("tests::retargeted_profile_alias_keeps_io_in_the_leased_directory",
                     "tests::load_rejects_group_or_world_readable_bootstrap_settings"):
            log = logs / (case.removeprefix("tests::") + ".log")
            ownership = {}
            value["containers"].append(ownership)
            run_owned_container(docker, [*test_cargo, "test", "--locked", "--target", target,
                                         "-p", "emulebb-daemon", "--lib", case, "--", "--exact"],
                                log, timeout=None, ownership=ownership)
            text = log.read_text(encoding="utf-8")
            if (f"test {case} ... ok" not in text
                    or re.findall(r"(?m)^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text)
                    != [("1", "0", "0")]):
                raise RuntimeError(f"Profile proof did not execute exactly one passing case: {case}; inspect {log}")
            value["tests"].append({"name": case, "passed": 1, "log": str(log)})
    finally:
        value["hostScratchUnchanged"] = entries() == before and not (scratch / marker).exists()
        if not value["hostScratchUnchanged"]:
            raise RuntimeError("Profile test scratch leaked into the host output directory")
    return report


def collect_linux_quality_diagnostics(layout, *, libc: str, architecture: str) -> Path:
    """@brief Collect workspace lints without producing or qualifying a package."""
    with LinuxDocker() as docker:
        return _build_linux_artifacts(layout, docker, libc=libc, architecture=architecture,
                                      webui_dist=None, release_version=None, test_scope="full",
                                      quality_diagnostics_only=True)


def build_linux_artifacts(layout, *, libc: str, architecture: str, webui_dist: Path | None = None,
                          release_version: str | None = None, smoke: bool = False, test_scope: str = "portable",
                          use_ci_image_mirrors: bool = False, release_channel: str | None = None,
                          persistence_qualification: bool = False) -> Path:
    """@brief Build and inventory one GNU/musl package using pinned Docker inputs.

    Container paths translate valid operator roots; only generated output is
    writable. ARM64 cross-compiles on x64 and runs selected tests under QEMU;
    native CI can execute the full workspace suite with the same recipe.
    """
    if persistence_qualification and (smoke or release_version is not None or test_scope != "portable"):
        raise ValueError("Persistence qualification requires a private development archive build")
    with LinuxDocker() as docker:
        archive = _build_linux_artifacts(layout, docker, libc=libc, architecture=architecture,
                                         webui_dist=webui_dist, release_version=release_version, test_scope=test_scope,
                                         use_ci_image_mirrors=use_ci_image_mirrors, release_channel=release_channel,
                                         persistence_qualification=persistence_qualification)
    if smoke:
        smoke_linux_archive(layout, archive=archive, libc=libc, architecture=architecture,
                            use_ci_image_mirrors=use_ci_image_mirrors, expected_channel=release_channel)
    return archive


def _runtime_source_snapshot(layout, reports: Path, *, source: Path | None = None,
                             name: str = "harness") -> Path:
    """Provide exact, independent Git metadata for a read-only runtime source."""
    if name not in {"harness", "rust"}:
        raise ValueError("Expected a named runtime source")
    source = (source if source is not None else layout.tests_repo_root).resolve()
    if not (source / ".git").is_file():
        return source
    output = layout.output_root.resolve()
    if output.is_relative_to(layout.emule_workspace_root.resolve()):
        raise RuntimeError("Runtime harness snapshots require the external output root")
    revision = git_output(source, "rev-parse", "HEAD").strip()
    if git_output(source, "status", "--porcelain").strip():
        raise RuntimeError("Runtime harness snapshot requires clean selected source")
    branch = git_output(source, "branch", "--show-current").strip()
    if not branch:
        raise RuntimeError("Runtime harness worktree snapshot requires an assigned branch")
    snapshot = output / "tmp" / "linux-source-snapshots" / uuid4().hex / "source"
    if not snapshot.resolve().is_relative_to(output) or snapshot.exists():
        raise RuntimeError("Invalid runtime harness snapshot destination")
    snapshot.parent.mkdir(parents=True)
    # WHY: a linked worktree's .git file contains a host-only absolute pointer.
    # An independent clone carries the exact commit and inspectable Git metadata
    # into the read-only container mount without exposing the canonical repo.
    subprocess.run(["git", "clone", "--no-local", "--no-checkout", "--single-branch",
                    "--branch", branch, "--config", "core.autocrlf=false", str(source), str(snapshot)],
                   check=True, capture_output=True, text=True)
    subprocess.run(["git", "-C", str(snapshot), "checkout", "--detach", revision],
                   check=True, capture_output=True, text=True)
    if (not (snapshot / ".git").is_dir()
            or (snapshot / ".git/objects/info/alternates").exists()
            or git_output(snapshot, "rev-parse", "HEAD").strip() != revision
            or git_output(snapshot, "status", "--porcelain").strip()
            or git_output(source, "rev-parse", "HEAD").strip() != revision
            or git_output(source, "status", "--porcelain").strip()):
        raise RuntimeError("Runtime harness source changed or snapshot is not independent")
    (reports / f"{name}-snapshot.json").write_text(json.dumps({
        "schema": "emulebb.runtime-source-snapshot/1", "sourceKind": name, "sourcePath": str(source),
        "snapshotPath": str(snapshot), "revision": revision,
    }, indent=2) + "\n", encoding="utf-8")
    return snapshot


def verify_resource_budget(layout, docker: LinuxDocker) -> Path:
    """@brief Verify the shared campaign's kernel observer in an owned capped container."""
    source = layout.tests_repo_root.resolve()
    if git_output(source, "status", "--porcelain").strip():
        raise RuntimeError("Budget preflight requires clean selected Harness source")
    revision = git_output(source, "rev-parse", "HEAD").strip()
    reports = layout.output_root / "reports/linux-containers/budget" / uuid4().hex
    reports.mkdir(parents=True)
    snapshot = _runtime_source_snapshot(layout, reports)
    report = {"schema": "emulebb.container-budget-preflight.v1", "status": "running",
              "workloadQualified": False, "harnessRevision": revision, "container": {}}
    path = reports / "report.json"
    try:
        architecture = docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip()
        if architecture not in {"amd64", "arm64"}:
            raise RuntimeError("Budget preflight requires a supported native Linux architecture")
        runtime = f"local/emulebb-rust-runtime:gnu-{architecture}"
        context = Path(__file__).parent / "release_assets/rust_linux"
        report.update(architecture=architecture, runtimeBase=RUNTIME_IMAGES["gnu"])
        build = docker.run("build", "--platform", f"linux/{architecture}", "--build-arg",
                           f"BASE_IMAGE={RUNTIME_IMAGES['gnu']}", "--file",
                           docker.path(context) + "/Dockerfile.runtime", "--tag", runtime,
                           docker.path(context), capture=True)
        (reports / "image.log").write_text((build.stdout or "") + (build.stderr or ""), encoding="utf-8")
        probe = "\n".join((
            "import json",
            "from emule_test_harness.rust_cgroup_budget import sample_budget, matches_target, finish_report",
            "before = sample_budget()",
            "if before is None or not matches_target(before): raise RuntimeError('Kernel budget differs from the required envelope')",
            "report = {'status': 'passed', 'qualificationScope': {'containerLimitsEnforced': False}, 'acceptance': {'ok': True}}",
            "finish_report(report, before)",
            "if report['status'] != 'passed' or not report['qualificationScope']['containerLimitsEnforced']: raise RuntimeError('Kernel budget proof failed')",
            "print(json.dumps(report))",
        ))
        raw = run_owned_container(docker, [
            "--rm", "--platform", f"linux/{architecture}", "--user", "65534:65534",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--network", "none",
            "--memory", str(512 * 1024 * 1024), "--memory-swap", str(512 * 1024 * 1024),
            "--cpus", "1", "--cgroupns", "private", "--workdir", "/harness",
            "--mount", f"type=bind,source={docker.path(snapshot)},target=/harness,readonly",
            runtime, "python3", "-B", "-c", probe,
        ], reports / "budget.log", timeout=120, capture=True, ownership=report["container"])
        value = json.loads(raw)
        if (value.get("status") != "passed" or value.get("qualificationScope", {}).get("containerLimitsEnforced") is not True
                or report["container"].get("absent") is not True):
            raise RuntimeError("Container budget or owned cleanup was not proved")
        if (git_output(source, "rev-parse", "HEAD").strip() != revision
                or git_output(source, "status", "--porcelain").strip()):
            raise RuntimeError("Harness source changed during the budget preflight")
        report.update(status="passed", kernelResourceBudget=value["kernelResourceBudget"])
    except Exception as error:
        if isinstance(error, (subprocess.CalledProcessError, subprocess.TimeoutExpired)):
            parts = (error.stdout, error.stderr)
            (reports / "image.log").write_text("".join(
                part.decode("utf-8", errors="replace") if isinstance(part, bytes) else part or ""
                for part in parts), encoding="utf-8")
        report.update(status="failed", error=type(error).__name__)
        raise
    finally:
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Container budget preflight passed (no scale workload): {path}")
    return path


@dataclass(frozen=True)
class _PreparedSmokeRuntime:
    """Bind a native smoke image to its pinned base and Docker image ID."""

    base: str
    architecture: str
    image_id: str

    def __post_init__(self) -> None:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", self.image_id):
            raise RuntimeError("Mirrored CI runtime requires an immutable local image ID")


def _smoke_runtime_base(libc: str, mirrors: bool) -> str:
    role = "alpine-runtime" if libc == "musl" else "ubuntu-runtime"
    return select_image(role, RUNTIME_IMAGES[libc], mirrors)


def _build_smoke_runtime(docker: LinuxDocker, architecture: str, base: str, tag: str) -> None:
    context = docker.path(Path(__file__).parent / "release_assets/rust_linux")
    docker.run("build", "--platform", f"linux/{architecture}", "--build-arg", f"BASE_IMAGE={base}",
               "--file", context + "/Dockerfile.runtime", "--tag", tag, context)


def prepare_ci_smoke_runtime(*, libc: str, architecture: str) -> _PreparedSmokeRuntime:
    """Resolve the mirrored base and install the runtime tools before compiling the package."""
    with LinuxDocker() as docker:
        engine = docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip()
        if not _hosted_linux_environment(architecture, engine):
            raise RuntimeError("Mirrored CI runtime preparation requires GitHub Actions")
        base = _smoke_runtime_base(libc, True)
        # WHY: A successful registry probe cannot guarantee a later BuildKit
        # lookup. Build once, then use only the local image ID for both launches.
        tag = f"local/emulebb-rust-runtime:ci-{uuid4().hex}"
        _build_smoke_runtime(docker, architecture, base, tag)
        identity = docker.run("image", "inspect", "--format", "{{.Id}} {{.Os}}/{{.Architecture}}",
                              tag, capture=True, timeout=30).stdout.strip()
        image_id, _, platform_name = identity.partition(" ")
        if platform_name != f"linux/{architecture}":
            raise RuntimeError("Mirrored CI runtime does not match the selected Linux CPU")
        return _PreparedSmokeRuntime(base, architecture, image_id)


def smoke_linux_archive(layout, *, archive: Path, libc: str, architecture: str, use_ci_image_mirrors: bool = False,
                        expected_channel: str | None = None, prepared_runtime: _PreparedSmokeRuntime | None = None) -> Path:
    """@brief Run the shared two-peer lifecycle harness as a non-root container user."""
    from .release import _emulebb_rust_artifact_origin, _assert_emulebb_rust_hosted_artifact
    from .workstreams import _safe_path

    if libc not in RUNTIME_IMAGES or architecture not in {"amd64", "arm64"}:
        raise ValueError("Expected GNU/musl and AMD64/ARM64")
    output = layout.output_root.resolve()
    archive = archive.resolve()
    if not archive.is_relative_to(output) or not archive.is_file():
        raise RuntimeError("Runtime tests require an archive below the operator output root")
    manifest = json.loads(archive.with_name(archive.name + ".manifest.json").read_text(encoding="utf-8"))
    if expected_channel is not None and (expected_channel != "nightly" or libc != "musl"
            or manifest.get("channel") != expected_channel or manifest.get("origin") != "local-development"
            or "workflow" not in manifest or manifest["workflow"] is not None
            or _emulebb_rust_artifact_origin()["origin"] != "local-development"):
        raise RuntimeError("Release smoke requires an explicit local nightly musl package")
    prefix = "emulebb-rust-v"
    suffix = f"-linux-{architecture}-{libc}.tar.zst"
    if not archive.name.startswith(prefix) or not archive.name.endswith(suffix):
        raise RuntimeError("Runtime archive name does not match the selected architecture/libc")
    version = archive.name[len(prefix):-len(suffix)]
    source_sha = git_output(layout.emulebb_rust_repo_root, "rev-parse", "HEAD").strip()
    if (git_output(layout.emulebb_rust_repo_root, "status", "--porcelain").strip()
            or git_output(layout.tests_repo_root, "status", "--porcelain").strip()
            or git_output(layout.tooling_repo_root, "status", "--porcelain").strip()):
        raise RuntimeError("Runtime validation requires clean Rust, harness and contract sources")
    tooling_revision = git_output(layout.tooling_repo_root, "rev-parse", "HEAD").strip()
    if manifest.get("sourceDirty") is not False or manifest.get("source", {}).get("emulebbRust", {}).get("commit") != source_sha:
        raise RuntimeError("Runtime archive must match the clean current Rust revision")
    if _emulebb_rust_artifact_origin()["origin"] == "github-actions":
        _assert_emulebb_rust_hosted_artifact(manifest)
    reports = output / "reports/rust-linux" / f"{libc}-{architecture}" / uuid4().hex
    reports.mkdir(parents=True)
    (reports / "tmp").mkdir()
    harness_source = _runtime_source_snapshot(layout, reports)
    with LinuxDocker() as docker:
        host_arch = docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip()
        if expected_channel is not None and host_arch != architecture:
            raise RuntimeError("Local musl release smoke requires a matching native Docker CPU")
        hosted_environment = _hosted_linux_environment(architecture, host_arch)
        runtime_base = _smoke_runtime_base(libc, use_ci_image_mirrors)
        launch = ["--rm", "--platform", f"linux/{architecture}"]
        if prepared_runtime is None:
            runtime = f"local/emulebb-rust-runtime:{libc}-{architecture}"
            _build_smoke_runtime(docker, architecture, runtime_base, runtime)
        else:
            if (not hosted_environment or not use_ci_image_mirrors or prepared_runtime.base != runtime_base
                    or prepared_runtime.architecture != architecture):
                raise RuntimeError("Prepared runtime does not match this native CI smoke")
            runtime = prepared_runtime.image_id
            launch.append("--pull=never")
        mounts = ["--mount", f"type=bind,source={docker.path(output)},target=/output",
                  "--mount", f"type=bind,source={docker.path(layout.emulebb_rust_repo_root)},target=/workspace/repos/emulebb-rust,readonly",
                  "--mount", f"type=bind,source={docker.path(harness_source)},target=/workspace/repos/emulebb-build-tests,readonly",
                  "--mount", f"type=bind,source={docker.path(layout.tooling_repo_root)},target=/workspace/repos/emulebb-tooling,readonly"]
        relative = reports.relative_to(output).as_posix()
        docker.run("run", *launch, *mounts, runtime,
                   "chmod", "0777", f"/output/{relative}", f"/output/{relative}/tmp")
        uid = subprocess.check_output([*docker.prefix, "id", "-u"], text=True).strip()
        gid = subprocess.check_output([*docker.prefix, "id", "-g"], text=True).strip()
        user = f"{uid}:{gid}" if uid != "0" else "65534:65534"
        runtime_uid, runtime_gid = user.split(":")
        # WHY: DrvFS rejects RENAME_NOREPLACE, while native Linux filesystems
        # support the publication invariant. Keep disposable profiles on Linux
        # tmpfs inside the output namespace and retain receipts outside it.
        scratch_mount = f"/output/{relative}/tmp:rw,exec,nosuid,nodev,size=8g,uid={runtime_uid},gid={runtime_gid},mode=0700"
        command = [*launch, "--user", user,
                   "--tmpfs", scratch_mount,
                   "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--network", "bridge", *mounts,
                   "--env", "EMULEBB_WORKSPACE_ROOT=/workspace", "--env", "EMULEBB_WORKSPACE_OUTPUT_ROOT=/output",
                   "--env", RUNTIME_OPENAPI_ENV,
                   # WHY: Git must inspect this exact read-only source mount even
                   # when a root host runs the smoke as the unprivileged UID.
                   "--env", "GIT_CONFIG_COUNT=1", "--env", "GIT_CONFIG_KEY_0=safe.directory",
                   "--env", "GIT_CONFIG_VALUE_0=/workspace/repos/emulebb-build-tests",
                   "--env", f"TMPDIR=/output/{relative}/tmp", *hosted_environment, runtime,
                   "python3", "-B", "/workspace/repos/emulebb-build-tests/scripts/smoke-rust-release-package.py",
                   "--release-dir", "/output/" + archive.parent.relative_to(output).as_posix(),
                   "--release-version", version, "--target-os", "linux", "--platform", "x64" if architecture == "amd64" else "ARM64",
                   "--linux-libc", libc, "--expected-source-sha", source_sha,
                   *(["--expected-channel", expected_channel] if expected_channel is not None else []),
                   "--rust-repo", "/workspace/repos/emulebb-rust", "--report-path", f"/output/{relative}/package-smoke.json"]
        # WHY: A slow earlier scenario can exhaust a shared timer before the paced
        # transfer reaches its own guard. Let the harness time each scenario.
        run_owned_container(docker, command, reports / "runtime.log", timeout=None)
        if (git_output(layout.tooling_repo_root, "rev-parse", "HEAD").strip() != tooling_revision
                or git_output(layout.tooling_repo_root, "status", "--porcelain").strip()):
            raise RuntimeError("Selected OpenAPI contract changed during runtime validation")
        if harness_source != layout.tests_repo_root.resolve() and (
                git_output(layout.tests_repo_root, "rev-parse", "HEAD").strip()
                != git_output(harness_source, "rev-parse", "HEAD").strip()
                or git_output(layout.tests_repo_root, "status", "--porcelain").strip()):
            raise RuntimeError("Selected runtime harness changed while validating its snapshot")
        (reports / "runtime-inputs.json").write_text(json.dumps({
            "runtimeBase": runtime_base, "filesystem": "tmpfs", "user": user,
            **({"preparedImageId": prepared_runtime.image_id} if prepared_runtime else {}),
            "execution": "native" if host_arch == architecture else "qemu",
            "sourceSha": source_sha, "archiveSha256": manifest["sha256"],
            "harnessSha": git_output(layout.tests_repo_root, "rev-parse", "HEAD").strip(),
            "toolingSha": tooling_revision,
        }, indent=2) + "\n", encoding="utf-8")
    print(f"Non-root Linux {architecture}/{libc} lifecycle passed: {reports / 'package-smoke.json'}")
    if expected_channel is not None:
        slug = f"linux-{'x64' if architecture == 'amd64' else 'arm64'}-musl"
        destination = _safe_path(output, archive.parent / f"emulebb-rust-v{version}-package-smoke-{slug}.json")
        staged = destination.with_name(f".{destination.name}.{uuid4().hex}.pending")
        try:
            shutil.copyfile(reports / "package-smoke.json", staged)
            staged.replace(destination)
        finally:
            staged.unlink(missing_ok=True)
    return reports / "package-smoke.json"


LIBRARY_CONTAINER_SCHEMA = "emulebb.rust-container-library-io.v1"
PERSISTENCE_ARCHIVE_SCHEMA = "emulebb.rust-persistence-qualification-package.v1"
LOW_LIBRARY_PROFILES = {
    "regression-256": (256, 1000, 20, 1800),
    "advisory-128": (128, 100, 2, 600),
}


def _inspect_library_volume(docker, volume: str, labels: dict[str, str]) -> None:
    """Prove the labelled allocation uses Docker's local filesystem without remote mount options."""
    values = json.loads(docker.run("volume", "inspect", volume, capture=True, timeout=30).stdout)
    if (not isinstance(values, list) or len(values) != 1 or values[0].get("Name") != volume
            or values[0].get("Driver") != "local" or values[0].get("Options") not in (None, {})
            or any((values[0].get("Labels") or {}).get(key) != value for key, value in labels.items())):
        raise RuntimeError("Native volume labels or local filesystem authority differ from the campaign receipt")


def _library_inputs(layout, archive: Path, *, persistence_qualification: bool = False,
                    hosted: bool = False, allow_arm64: bool = False):
    """Admit the current clean archive and all participating source identities."""
    output = layout.output_root.resolve()
    archive = archive.resolve()
    if not archive.is_relative_to(output) or not archive.is_file():
        raise RuntimeError("Library campaign archive must be below the operator output root")
    sources = {"rust": layout.emulebb_rust_repo_root, "harness": layout.tests_repo_root,
               "tooling": layout.tooling_repo_root, "builder": layout.build_repo_root}
    revisions = {}
    for name, source in sources.items():
        if git_output(source, "status", "--porcelain").strip():
            raise RuntimeError(f"Library campaign requires clean {name} source")
        revisions[name] = git_output(source, "rev-parse", "HEAD").strip()
    manifest = json.loads(archive.with_name(archive.name + ".manifest.json").read_text(encoding="utf-8"))
    expected_schema = PERSISTENCE_ARCHIVE_SCHEMA if persistence_qualification else "emulebb.rust.package/2"
    if manifest.get("schema") != expected_schema:
        raise RuntimeError("Archive qualification flavor does not match the selected persistence policy")
    version = manifest.get("version")
    target = manifest.get("target")
    architecture = "arm64" if allow_arm64 and target == "aarch64-unknown-linux-gnu" else "amd64"
    expected_target = "aarch64-unknown-linux-gnu" if architecture == "arm64" else "x86_64-unknown-linux-gnu"
    with archive.open("rb") as stream:
        archive_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    if (not isinstance(version, str) or not version
            or archive.name != f"emulebb-rust-v{version}-linux-{architecture}-gnu.tar.zst"
            or manifest.get("asset") != archive.name or target != expected_target
            or manifest.get("sha256") != archive_sha or manifest.get("sourceDirty") is not False
            or manifest.get("source", {}).get("emulebbRust", {}).get("commit") != revisions["rust"]):
        raise RuntimeError(f"Library campaign requires the exact current clean GNU/{architecture.upper()} archive")
    if hosted:
        from .release import _assert_emulebb_rust_hosted_artifact, _emulebb_rust_artifact_origin

        _assert_emulebb_rust_hosted_artifact(manifest)
        if allow_arm64 and (architecture != "arm64" or manifest.get("channel") != "development"
                            or manifest["workflow"] != _emulebb_rust_artifact_origin()["workflow"]):
            raise RuntimeError("Hosted 256 MiB qualification requires the development GNU/ARM64 archive from this exact run attempt")
        for name, key in (("builder", "emulebbBuild"), ("tooling", "emulebbTooling")):
            if manifest.get("source", {}).get(key, {}).get("commit") != revisions[name]:
                raise RuntimeError(f"Hosted library archive used a different {name} checkout")
    return output, archive, sources, revisions, version, architecture, archive_sha


def _library_runtime(docker, reports: Path, *, architecture: str = "amd64",
                     heap_profile: bool = False, stream_build: bool = False):
    context = Path(__file__).parent / "release_assets/rust_linux"
    runtime = f"local/emulebb-rust-runtime:gnu-{architecture}" + ("-heaptrack" if heap_profile else "")
    extra = ["--build-arg", "HEAP_PROFILE=1"] if heap_profile else []
    arguments = ["--platform", f"linux/{architecture}", "--build-arg", f"BASE_IMAGE={RUNTIME_IMAGES['gnu']}",
                 *extra, "--file", docker.path(context) + "/Dockerfile.runtime", "--tag", runtime, docker.path(context)]
    log = reports / "image.log"
    if stream_build:
        from .process import run_logged_progress

        phase = None

        def observe(line: str) -> None:
            nonlocal phase
            if re.match(r"^#\d+ \[internal\] load (?:build definition|metadata|build context)", line):
                observed = "loading image inputs"
            elif re.match(r"^#\d+ (?:\[[^\]]+\] RUN |\d+(?:\.\d+)? (?:Get:|Unpacking |Setting up ))", line):
                observed = "installing runtime packages"
            elif re.match(r"^#\d+ exporting ", line):
                observed = "exporting the runtime image"
            else:
                return
            if observed != phase:
                print(f"Linux library runtime image: {observed}", flush=True)
                phase = observed

        # BuildKit may productively install packages for longer than a fixed
        # deadline on a cold worker. Keep every line accessible while it runs.
        with log.open("w", encoding="utf-8", buffering=1) as stream:
            try:
                run_logged_progress([*docker.prefix, "docker", "build", "--progress=plain", *arguments],
                                    stream, observe=observe)
            except subprocess.CalledProcessError as error:
                raise RuntimeError(f"Linux library runtime image build failed; inspect {log}") from error
    else:
        image = docker.run("build", *arguments, capture=True)
        log.write_text((image.stdout or "") + (image.stderr or ""), encoding="utf-8")
    identity = docker.run("image", "inspect", runtime, "--format", "{{.Id}}", capture=True, timeout=30).stdout.strip()
    return runtime, identity


def _library_controller_oom(
    reports: Path, report: dict, error: RuntimeError,
) -> dict | None:
    """Recover only an admitted advisory lane with Engine-confirmed controller OOM."""
    ownership = report["container"]
    state = ownership.get("state", {})
    failure = error.__cause__
    final = reports / "container-result.json"
    if (report.get("profile") != "advisory-128" or final.exists() or final.is_symlink()
            or not isinstance(failure, subprocess.CalledProcessError) or failure.returncode != 137
            or ownership.get("absent") is not True or state.get("ExitCode") != 137
            or state.get("Status") != "exited" or state.get("Running") is not False
            or state.get("Dead") is not False or state.get("OOMKilled") is not True):
        return None
    path = reports / "container-admission.json"
    if path.is_symlink() or not path.is_file():
        return None
    try:
        admitted = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(admitted, dict):
        return None
    budget = admitted.get("kernelBudget")
    capacity = report["capacityTarget"]
    source_sha, archive_sha = report["sourceRevisions"]["rust"], report["archiveSha256"]
    if (admitted.get("schema") != "emulebb.rust-low-resource-admission.v1"
            or admitted.get("profile") != "advisory-128" or admitted.get("capacityTarget") != capacity
            or admitted.get("sourceSha") != source_sha or admitted.get("archiveSha256") != archive_sha
            or not isinstance(budget, dict) or budget.get("scope") != "campaign-process-tree"
            or budget.get("memoryMaxBytes") != capacity["memoryBytes"] or budget.get("swapMaxBytes") != 0):
        return None
    period = budget.get("cpuPeriodMicros")
    scope = budget.get("scopeIdentity")
    if (type(period) is not int or period <= 0 or budget.get("cpuQuotaMicros") != period
            or not isinstance(scope, list) or len(scope) != 2 or any(type(value) is not int for value in scope)):
        return None
    return {
        "schema": "emulebb.rust-container-campaign.v1", "status": "advisoryFailed", "gate": False,
        "profile": "advisory-128", "capacityTarget": capacity, "sourceSha": source_sha, "archiveSha256": archive_sha,
        "firstBlocker": report.get("lastObservedPhase", "after-admission"), "failureKind": "controller-cgroup-oom",
        "qualificationScope": {"containerLimitsEnforced": False, "containerLimitsObservedAtAdmission": True},
        "kernelResourceBudget": {"before": budget, "after": None, "ok": False,
                                 "afterUnavailableReason": "controller-cgroup-oom"},
        "acceptance": {"ok": False},
    }


def run_library_resource_campaign(layout, *, archive: Path, library_files: int = 100_000,
                                  wsl_distro: str = "Ubuntu", persistence_policy: str | None = None,
                                  larger_host: bool = False, hosted: bool = False,
                                  resource_profile: str | None = None, verify_warm_reuse: bool = False) -> Path:
    """Run an approved physical-library/history tier in its measured native budget."""
    if verify_warm_reuse and resource_profile is not None:
        raise ValueError("--verify-warm-reuse requires a full library campaign")
    if library_files not in (50_000, 100_000):
        raise ValueError("library capacity must be 50000 or 100000 files")
    if persistence_policy not in (None, "adaptive", "fixed", "scaled-bytes", "candidate-eight"):
        raise ValueError("Unknown persistence qualification policy")
    if larger_host and (persistence_policy is None or library_files != 100_000):
        raise ValueError("The larger host comparison requires a policy and the 100000-file fixture")
    hosted_low_resource = hosted and resource_profile == "regression-256"
    if hosted and not hosted_low_resource and (larger_host or persistence_policy not in ("adaptive", "fixed")):
        raise ValueError("Hosted library qualification requires a one-CPU comparison policy or the 256 MiB regression")
    memory_bytes = (512 if library_files == 50_000 else 1024) * 1024 * 1024
    cpus = 1
    if larger_host:
        memory_bytes = 4 * 1024 * 1024 * 1024
        cpus = 8
    capacity = {"libraryFiles": library_files, "memoryBytes": memory_bytes, "retainedJobs": 100_000}
    if resource_profile is not None:
        if resource_profile not in LOW_LIBRARY_PROFILES:
            raise ValueError("Unknown low-resource library profile")
        if (hosted and not hosted_low_resource) or larger_host or persistence_policy is not None or library_files != 100_000:
            raise ValueError("Low-resource profiles have a fixed workload and require a standard package")
        memory_mib, files, unfinished, seconds = LOW_LIBRARY_PROFILES[resource_profile]
        memory_bytes = memory_mib * 1024 * 1024
        capacity = {"libraryFiles": files, "memoryBytes": memory_bytes, "retainedJobs": files,
                    "incompleteJobs": unfinished, "observationSeconds": seconds}
    output, archive, sources, revisions, version, architecture, archive_sha = _library_inputs(
        layout, archive, persistence_qualification=persistence_policy is not None,
        hosted=hosted, allow_arm64=resource_profile == "regression-256")
    run_id = uuid4().hex
    reports = output / "reports/linux-containers/library" / run_id
    reports.mkdir(parents=True)
    (reports / "campaign").mkdir()
    receipt = reports / "report.json"
    volume = f"emulebb-library-{run_id}"
    labels = {"emulebb.scope": "shared-library-io", "emulebb.run": run_id}
    report = {"schema": LIBRARY_CONTAINER_SCHEMA, "status": "running", "runId": run_id,
              "capacityTarget": capacity,
              "sourceRevisions": revisions, "archiveSha256": archive_sha,
              "volume": {"name": volume, "labels": labels, "retained": False},
              "container": {}, "initializationContainer": {}, "inputCheckContainer": {}, "workloadQualified": False}
    if verify_warm_reuse:
        report["verifyWarmReuse"] = True
    if resource_profile is not None:
        report.update(profile=resource_profile, gate=resource_profile == "regression-256", architecture=architecture)
    if persistence_policy is not None:
        report["persistencePolicy"] = persistence_policy
        report["cpuBudget"] = cpus
    receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    try:
        harness = _runtime_source_snapshot(layout, reports)
        rust = _runtime_source_snapshot(layout, reports, source=layout.emulebb_rust_repo_root, name="rust")
        with LinuxDocker(wsl_distro) as docker:
            engine_arch = docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip()
            if hosted_low_resource:
                _hosted_linux_environment(architecture, engine_arch)
            if engine_arch != architecture:
                raise RuntimeError(f"Library resource qualification requires native GNU/{architecture.upper()} Docker")
            runtime, image_id = _library_runtime(
                docker, reports, architecture=architecture,
                stream_build=resource_profile is not None or persistence_policy is not None,
            )
            report.update(runtimeBase=RUNTIME_IMAGES["gnu"], runtimeImageId=image_id)
            source_mounts = [
                "--mount", f"type=bind,source={docker.path(harness)},target=/workspace/repos/emulebb-build-tests,readonly",
                "--mount", f"type=bind,source={docker.path(rust)},target=/workspace/repos/emulebb-rust,readonly",
                "--mount", f"type=bind,source={docker.path(layout.tooling_repo_root)},target=/workspace/repos/emulebb-tooling,readonly",
            ]
            # Validate real runtime imports before allocating the tier's fixture volume.
            run_owned_container(docker, ["--rm", "--platform", f"linux/{architecture}", "--user", "65534:65534",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--network", "none", *source_mounts,
                "--env", "EMULEBB_WORKSPACE_ROOT=/workspace", "--env", "EMULEBB_WORKSPACE_OUTPUT_ROOT=/output",
                "--env", RUNTIME_OPENAPI_ENV, "--workdir", "/workspace/repos/emulebb-build-tests",
                runtime, "python3", "-B", "scripts/rust-shared-library-io.py", "--help"],
                reports / "runtime-inputs.log", timeout=120, ownership=report["inputCheckContainer"])
            report["volume"]["retained"] = True
            report["volume"]["created"] = False
            receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            docker.run("volume", "create", "--driver", "local", *[argument for key, value in labels.items()
                       for argument in ("--label", f"{key}={value}")], volume, capture=True, timeout=30)
            report["volume"]["created"] = True
            _inspect_library_volume(docker, volume, labels)
            receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            relative = reports.relative_to(output).as_posix()
            report_root = f"/output/{relative}"
            native = report_root + "/native"
            mounts = ["--mount", f"type=bind,source={docker.path(output)},target=/output",
                      "--mount", f"type=volume,source={volume},target={native}"]
            if resource_profile == "regression-256":
                mounts.extend(("--tmpfs", "/emulebb-low-disk:rw,noexec,nosuid,nodev,size=4m,nr_inodes=64,mode=1777"))
            # WHY: WSL can expand nested shell variables before Docker receives
            # them. The persisted initializer uses Python argv and filesystem APIs.
            initialization = "\n".join((
                "import os, sys", "native, reports = sys.argv[1:]",
                "os.mkdir(native + '/tmp')",
                "os.chown(native, 65534, 65534)", "os.chown(native + '/tmp', 65534, 65534)",
                "os.chmod(reports, 0o777)", "os.chmod(reports + '/campaign', 0o777)",
            ))
            run_owned_container(docker, ["--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN",
                "--cap-add", "FOWNER", *mounts, runtime, "python3", "-B", "-c", initialization,
                native, report_root], reports / "initialize.log", timeout=60,
                ownership=report["initializationContainer"])
            mounts.extend(source_mounts)
            command = ["--platform", f"linux/{architecture}", "--user", "65534:65534", "--cap-drop", "ALL",
                       "--security-opt", "no-new-privileges", "--network", "none", "--cgroupns", "private",
                       "--memory", str(memory_bytes), "--memory-swap", str(memory_bytes), "--cpus", str(cpus), *mounts,
                       "--env", "EMULEBB_WORKSPACE_ROOT=/workspace", "--env", "EMULEBB_WORKSPACE_OUTPUT_ROOT=/output",
                       "--env", RUNTIME_OPENAPI_ENV,
                       "--env", f"TMPDIR={native}/tmp", "--env", "GIT_CONFIG_COUNT=2",
                       "--env", "GIT_CONFIG_KEY_0=safe.directory", "--env", "GIT_CONFIG_VALUE_0=/workspace/repos/emulebb-rust",
                       "--env", "GIT_CONFIG_KEY_1=safe.directory", "--env", "GIT_CONFIG_VALUE_1=/workspace/repos/emulebb-build-tests",
                       "--workdir", "/workspace/repos/emulebb-build-tests", runtime, "python3", "-B",
                       "scripts/rust-shared-library-io.py", "--rust-repo", "/workspace/repos/emulebb-rust",
                       "container-run", "--archive", "/output/" + archive.relative_to(output).as_posix(),
                       "--source-sha", revisions["rust"], "--version", version,
                       "--native-root", native, "--report-root", report_root]
            if resource_profile is None:
                command.extend(("--library-files", str(library_files)))
                if verify_warm_reuse:
                    command.append("--verify-warm-reuse")
            else:
                command.extend(("--resource-profile", resource_profile))
            if architecture == "arm64":
                command.extend(("--target", "aarch64-unknown-linux-gnu"))
            if persistence_policy is not None:
                command.extend(("--persistence-policy", persistence_policy))
            elif resource_profile is None:
                command.insert(0, "--rm")
            if larger_host:
                command.append("--larger-host")
            if hosted:
                command.append("--hosted-disk-preflight")

            def observe_low_resource(line: str) -> None:
                prefix = f"{resource_profile}: "
                if line.startswith(prefix):
                    print(line.rstrip(), flush=True)
                    phase = line.removeprefix(prefix).strip()
                    if re.fullmatch(r"[a-z]+(?:-[a-z]+)*", phase):
                        report["lastObservedPhase"] = phase

            observe = None
            if persistence_policy is not None:
                observe = _report_persistence_progress
            elif resource_profile is not None:
                observe = observe_low_resource

            # The Harness owns workload timing and acceptance checks.
            controller_oom = False
            try:
                run_owned_container(
                    docker, command, reports / "campaign.log",
                    timeout=None, ownership=report["container"],
                    inspect_state=persistence_policy is not None or resource_profile is not None,
                    observe=observe,
                )
            except RuntimeError as error:
                result = _library_controller_oom(reports, report, error)
                if result is None:
                    raise
                controller_oom = True
            else:
                result = json.loads((reports / "container-result.json").read_text(encoding="utf-8"))
            report["campaign"] = result
            if hosted and result.get("hostedDiskPreflight", {}).get("admitted") is not True:
                raise RuntimeError("Hosted campaign did not prove disk admission")
            if architecture == "arm64" and result.get("target") != "aarch64-unknown-linux-gnu":
                raise RuntimeError("ARM64 campaign did not report the admitted native target")
            if resource_profile is not None and not controller_oom:
                if (result.get("profile") != resource_profile or result.get("gate") != report["gate"]
                        or result.get("capacityTarget") != capacity or result.get("sourceSha") != revisions["rust"]
                        or result.get("archiveSha256") != archive_sha or report["container"].get("absent") is not True
                        or result.get("qualificationScope", {}).get("containerLimitsEnforced") is not True):
                    raise RuntimeError("Small library campaign provenance, budget or cleanup was not proved")
                if result.get("status") == "passed" and result.get("acceptance", {}).get("ok") is True:
                    transfer = result.get("transfer", {})
                    if (result.get("observationSeconds", 0) < capacity["observationSeconds"]
                            or not transfer.get("delivery", {}).get("verifiedSha256")
                            or not transfer.get("partialAfterRestart")
                            or not result.get("rest", {}).get("getCount")
                            or result.get("kernelResourceBudget", {}).get("ok") is not True):
                        raise RuntimeError("Small library campaign did not prove the full workload")
                    disk = result.get("boundedFilesystem", {})
                    failure, recovered = disk.get("daemonFailure", {}), disk.get("delivery", {})
                    if report["gate"] and (
                        transfer.get("watcherDuringPayload", {}).get("watcherRemovalVerified") is not True
                        or transfer.get("libraryPaging", {}).get("completedTraversals", 0) <= 0
                        or disk.get("schema") != "emulebb.rust-low-disk-delivery.v1"
                        or disk.get("recovered") is not True or failure.get("errno") != errno.ENOSPC
                        or failure.get("code") != "DELIVERY_FAILED" or failure.get("payloadVerified") is not True
                        or recovered.get("reusedJob") is not True or not recovered.get("sha256")
                        or not failure.get("jobId") or failure.get("jobId") != recovered.get("jobId")
                        or not failure.get("hash") or failure.get("hash") != recovered.get("hash")
                        or disk.get("expectedSha256") != recovered.get("sha256")
                        or result.get("retainedAfterLowDisk", {}).get("ok") is not True
                    ):
                        raise RuntimeError("Regression profile did not prove watch/paging overlap and daemon disk recovery")
                elif (resource_profile != "advisory-128" or result.get("status") != "advisoryFailed"
                      or not result.get("firstBlocker")):
                    raise RuntimeError("Small library campaign acceptance was not proved")
            elif resource_profile is None:
                _verify_full_library_campaign(
                    output, reports, report_root, result, report, capacity, library_files,
                    revisions, archive_sha, persistence_policy, verify_warm_reuse=verify_warm_reuse,
                )
        for name, source in sources.items():
            if (git_output(source, "rev-parse", "HEAD").strip() != revisions[name]
                    or git_output(source, "status", "--porcelain").strip()):
                raise RuntimeError(f"Library campaign {name} source changed during execution")
        report.update(status=result["status"], workloadQualified=resource_profile != "advisory-128")
    except BaseException as error:
        report.update(status="failed", error=type(error).__name__)
        if resource_profile is not None:
            try:
                report["campaign"] = json.loads((reports / "container-result.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                report["campaignReceipt"] = "unavailable"
        raise
    finally:
        receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Constrained library campaign {report['status']}; native volume retained: {receipt}")
    return receipt


def _verify_full_library_campaign(
    output: Path, reports: Path, report_root: str, result: dict, report: dict, capacity: dict,
    library_files: int, revisions: dict, archive_sha: str, persistence_policy: str | None,
    *, verify_warm_reuse: bool = False,
) -> None:
    """Validate the full library campaign with the established acceptance contract."""
    campaign_path = result.get("campaignReport")
    if not isinstance(campaign_path, str) or not campaign_path.startswith(report_root + "/campaign/"):
        raise RuntimeError("Library campaign report escaped its managed report directory")
    campaign_host = (output / campaign_path.removeprefix("/output/")).resolve()
    if not campaign_host.is_relative_to(reports / "campaign"):
        raise RuntimeError("Library campaign report escaped its managed report directory")
    campaign = json.loads(campaign_host.read_text(encoding="utf-8"))
    scope = campaign.get("qualificationScope", {})
    if (campaign.get("schema") != "emulebb.rust-shared-library-io.v8"
            or campaign.get("capacityTarget") != capacity
            or result.get("capacityTarget") != capacity
            or campaign.get("fixture", {}).get("fileCount") != library_files
            or campaign.get("retainedDownloadFixture", {}).get("downloadJobs") != 100_000
            or campaign.get("status") != "passed" or campaign.get("acceptance", {}).get("ok") is not True
            or any(scope.get(key) is not True for key in
                   ("fullCampaign", "physicalLibrary", "initialPayloadHashing", "containerLimitsEnforced"))
            or scope.get("downloadHistory") != "metadata-only"):
        raise RuntimeError("Full physical-library/history campaign acceptance was not proved")
    if verify_warm_reuse:
        witness = campaign.get("warmReuseWitness", {})
        progress = witness.get("progress", {})
        execution = progress.get("reloadExecution", {})
        if (campaign["acceptance"].get("globalChecks", {}).get("warmCatalogReuse") is not True
                or witness.get("acceptance", {}).get("ok") is not True
                or witness.get("completionSource") != "structuredLog"
                or progress.get("scannedCount") != library_files
                or execution.get("catalogReused") is not True or execution.get("inventoryStaged") is not True):
            raise RuntimeError("Warm catalog reuse with bounded staging was not proved")
    if (result.get("status") != "passed" or result.get("sourceSha") != revisions["rust"]
            or result.get("archiveSha256") != archive_sha or result.get("acceptance", {}).get("ok") is not True
            or result.get("qualificationScope", {}).get("containerLimitsEnforced") is not True
            or report["container"].get("absent") is not True):
        raise RuntimeError("Library workload, kernel budget or owned container cleanup was not proved")
    if persistence_policy is not None:
        selection = result.get("persistencePolicy", {})
        observed = selection.get("observed", {})
        if (selection.get("requested") != persistence_policy or selection.get("verified") is not True
                or observed.get("policy") != persistence_policy
                or not isinstance(selection.get("usage"), dict)):
            raise RuntimeError("The receiver did not prove the selected persistence policy and usage")


def _library_volume_receipt(output: Path, receipt: Path):
    """Read the existing labelled volume authority without changing its receipt."""
    receipt = receipt.resolve()
    boundary = output.resolve() / "reports/linux-containers/library"
    if receipt.parent.parent != boundary or receipt.name != "report.json":
        raise RuntimeError("Campaign volume cleanup requires its managed receipt")
    report = json.loads(receipt.read_text(encoding="utf-8"))
    run_id = report.get("runId")
    if (report.get("schema") != LIBRARY_CONTAINER_SCHEMA
            or report.get("status") not in {"running", "passed", "failed", "advisoryFailed"}
            or not isinstance(run_id, str) or re.fullmatch(r"[0-9a-f]{32}", run_id) is None
            or receipt.parent.name != run_id or report.get("volume", {}).get("retained") is not True):
        raise RuntimeError("Campaign volume receipt is not an owned allocation")
    volume = f"emulebb-library-{run_id}"
    expected = {"emulebb.scope": "shared-library-io", "emulebb.run": run_id}
    if report["volume"].get("name") != volume or report["volume"].get("labels") != expected:
        raise RuntimeError("Campaign volume receipt identity differs")
    return receipt, report, volume, expected


def run_library_heap_profile(layout, *, archive: Path, receipt: Path, wsl_distro: str = "Ubuntu") -> Path:
    """Collect allocation stacks from a copied retained profile; never qualify workload."""
    output, archive, sources, revisions, version, _, archive_sha = _library_inputs(layout, archive)
    receipt, source, volume, labels = _library_volume_receipt(output, receipt)
    if (source["status"] not in {"passed", "failed"} or source.get("container", {}).get("absent") is not True
            or source.get("sourceRevisions", {}).get("rust") != revisions["rust"]
            or source.get("archiveSha256") != archive_sha):
        raise RuntimeError("Heap replay requires the exact retained inactive source/archive")
    reports = output / "reports/linux-containers/library-heap" / uuid4().hex
    (reports / "campaign").mkdir(parents=True)
    report = {"schema": "emulebb.rust-library-heap.v1", "status": "running", "workloadQualified": False,
        "sourceReceipt": str(receipt), "sourceVolume": {"name": volume, "labels": labels},
        "sourceRevisions": revisions, "archiveSha256": archive_sha, "container": {}, "initializationContainer": {}}
    try:
        harness = _runtime_source_snapshot(layout, reports)
        rust = _runtime_source_snapshot(layout, reports, source=layout.emulebb_rust_repo_root, name="rust")
        with LinuxDocker(wsl_distro) as docker:
            if docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip() != "amd64":
                raise RuntimeError("Heap replay requires native GNU/AMD64 Docker")
            _inspect_library_volume(docker, volume, labels)
            if docker.run("ps", "--all", "--filter", f"volume={volume}", "--format", "{{.ID}}", capture=True, timeout=30).stdout.strip():
                raise RuntimeError("Heap replay source volume is still attached")
            runtime, image_id = _library_runtime(docker, reports, heap_profile=True)
            report.update(runtimeBase=RUNTIME_IMAGES["gnu"], runtimeImageId=image_id)
            report_root = "/output/" + reports.relative_to(output).as_posix()
            native = "/output/" + receipt.parent.relative_to(output).as_posix() + "/native"
            mounts = ["--mount", f"type=bind,source={docker.path(output)},target=/output",
                "--mount", f"type=volume,source={volume},target={native}",
                "--mount", f"type=bind,source={docker.path(harness)},target=/workspace/repos/emulebb-build-tests,readonly",
                "--mount", f"type=bind,source={docker.path(rust)},target=/workspace/repos/emulebb-rust,readonly",
                "--mount", f"type=bind,source={docker.path(layout.tooling_repo_root)},target=/workspace/repos/emulebb-tooling,readonly"]
            initialization = "import os,sys; os.chmod(sys.argv[1],0o777); os.chmod(sys.argv[1]+'/campaign',0o777)"
            run_owned_container(docker, ["--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "FOWNER",
                *mounts, runtime, "python3", "-B", "-c", initialization, report_root], reports / "initialize.log",
                timeout=60, ownership=report["initializationContainer"])
            command = ["--rm", "--platform", "linux/amd64", "--user", "65534:65534", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--network", "none", "--cgroupns", "private",
                "--memory", "1073741824", "--memory-swap", "1073741824", "--cpus", "1", *mounts,
                "--env", "EMULEBB_WORKSPACE_ROOT=/workspace", "--env", "EMULEBB_WORKSPACE_OUTPUT_ROOT=/output",
                "--env", RUNTIME_OPENAPI_ENV,
                "--env", f"TMPDIR={native}/tmp", "--env", "GIT_CONFIG_COUNT=2",
                "--env", "GIT_CONFIG_KEY_0=safe.directory", "--env", "GIT_CONFIG_VALUE_0=/workspace/repos/emulebb-rust",
                "--env", "GIT_CONFIG_KEY_1=safe.directory", "--env", "GIT_CONFIG_VALUE_1=/workspace/repos/emulebb-build-tests",
                "--workdir", "/workspace/repos/emulebb-build-tests", runtime, "python3", "-B", "scripts/rust-shared-library-io.py",
                "--rust-repo", "/workspace/repos/emulebb-rust", "container-heap-profile",
                "--archive", "/output/" + archive.relative_to(output).as_posix(), "--source-sha", revisions["rust"],
                "--version", version, "--source-receipt", "/output/" + receipt.relative_to(output).as_posix(),
                "--report-root", report_root]
            run_owned_container(docker, command, reports / "campaign.log", timeout=None, ownership=report["container"])
            result = json.loads((reports / "heap-result.json").read_text(encoding="utf-8"))
            report["diagnostic"] = result
            if (result.get("schema") != report["schema"] or result.get("status") != "diagnosticComplete"
                    or result.get("workloadQualified") is not False or not result.get("traces")
                    or result.get("acceptance", {}).get("ok") is not False
                    or result.get("qualificationScope", {}).get("containerLimitsEnforced") is not False
                    or result.get("kernelResourceBudget", {}).get("ok") is not True
                    or result.get("sourceSha") != revisions["rust"] or result.get("archiveSha256") != archive_sha
                    or report["container"].get("absent") is not True):
                raise RuntimeError("Heap trace collection or owned cleanup was not proved")
        for name, path in sources.items():
            if (git_output(path, "rev-parse", "HEAD").strip() != revisions[name]
                    or git_output(path, "status", "--porcelain").strip()):
                raise RuntimeError(f"Heap replay {name} source changed during execution")
        report["status"] = "diagnosticComplete"
    except BaseException as error:
        report.update(status="failed", error=type(error).__name__)
        raise
    finally:
        (reports / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Heap diagnostic collected; workload not qualified: {reports / 'report.json'}")
    return reports / "report.json"


def remove_library_campaign_volume(layout, *, receipt: Path, wsl_distro: str = "Ubuntu") -> None:
    """Remove only a receipt-matched, unused labelled native volume under the workspace lock."""
    receipt, report, volume, expected = _library_volume_receipt(layout.output_root, receipt)
    with LinuxDocker(wsl_distro) as docker:
        _inspect_library_volume(docker, volume, expected)
        attached = docker.run("ps", "--all", "--filter", f"volume={volume}", "--format", "{{.ID}}",
                              capture=True, timeout=30).stdout.strip()
        if attached:
            raise RuntimeError("Native campaign volume is still attached to a container")
        docker.run("volume", "rm", volume, capture=True, timeout=60)
        names = docker.run("volume", "ls", "--filter", f"name={volume}", "--format", "{{.Name}}",
                           capture=True, timeout=30).stdout.splitlines()
        if volume in names:
            raise RuntimeError("Native campaign volume survived cleanup")
    report["volume"]["retained"] = False
    if report["status"] == "running":
        report["status"] = "interrupted"
    receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def _linux_release_channel(*, libc: str, version: str, source: str, requested: str | None) -> str:
    from .release import matches_rust_nightly

    if requested is None:
        return os.environ.get("RELEASE_CHANNEL", "candidate") if os.environ.get("GITHUB_ACTIONS") == "true" else "development"
    if (os.environ.get("GITHUB_ACTIONS") == "true" or libc != "musl" or requested != "nightly"
            or not matches_rust_nightly(version, source=source)):
        raise RuntimeError("A local musl release requires a nightly version bound to the exact Rust source")
    return requested


def _build_linux_artifacts(layout, docker: LinuxDocker, *, libc: str, architecture: str,
                           webui_dist: Path | None, release_version: str | None, test_scope: str,
                           use_ci_image_mirrors: bool = False,
                           release_channel: str | None = None,
                           quality_diagnostics_only: bool = False,
                           profile_scratch_proof: tuple[Path, dict] | None = None,
                           persistence_qualification: bool = False) -> Path:
    from . import release
    from .workstreams import _safe_path
    if libc not in RUST_IMAGES or architecture not in {"amd64", "arm64"}:
        raise ValueError("Expected gnu/musl and amd64/arm64")
    rust = layout.emulebb_rust_repo_root
    output = layout.output_root.resolve()
    if output.is_relative_to(layout.emule_workspace_root.resolve()):
        raise RuntimeError("Linux output must be outside the source workspace")
    with (rust / "Cargo.toml").open("rb") as stream:
        version = tomllib.load(stream)["workspace"]["package"]["version"]
    if release_version is not None:
        release._assert_emulebb_rust_version_matches(rust, release_version)
        version = release_version
    if not release._is_release_version(version):
        raise RuntimeError("Linux packaging requires a valid release version")
    provenance = release._emulebb_rust_package_provenance(layout, rust)
    source_revision = provenance["source"]["emulebbRust"]["commit"]
    channel = ("development" if persistence_qualification else
               _linux_release_channel(libc=libc, version=version, source=source_revision, requested=release_channel))
    with (rust / "rust-toolchain.toml").open("rb") as stream:
        if tomllib.load(stream)["toolchain"]["channel"] != "1.101.0":
            raise RuntimeError("Update the pinned Linux builder images with the Rust toolchain")
    target = f"{'x86_64' if architecture == 'amd64' else 'aarch64'}-unknown-linux-{libc}"
    engine_arch = docker.run("version", "--format", "{{.Server.Arch}}", capture=True).stdout.strip()
    if persistence_qualification and (
        (libc, architecture, engine_arch) != ("gnu", "amd64", "amd64")
        or release_channel is not None or use_ci_image_mirrors
    ):
        raise RuntimeError("Persistence qualification requires native GNU AMD64 development packaging")
    if release_channel is not None and (architecture != engine_arch or test_scope != "full"):
        raise RuntimeError("A local musl release requires native Docker and the full workspace test scope")
    if profile_scratch_proof is not None and (libc, architecture, engine_arch) != ("gnu", "amd64", "amd64"):
        raise RuntimeError("Profile scratch proof requires native GNU AMD64")
    hosted_environment = _hosted_linux_environment(architecture, engine_arch)
    base, build_arch, cross = build_configuration(libc, architecture, engine_arch, use_ci_image_mirrors=use_ci_image_mirrors)
    if cross:
        docker.require_arm64_execution()
    if webui_dist is None:
        verify_linux_package_webui_tools(rust)
    test_plan = linux_test_plan(test_scope, cross=cross, rust_root=rust)
    if persistence_qualification:
        test_plan.append(("persistence-qualification-tests", [
            "-p", "emulebb-core", "--features", "persistence-qualification", "--lib", "download_admission::tests",
        ]))
    quality_plan = linux_quality_plan(rust, target, diagnostics_only=quality_diagnostics_only) if test_scope == "full" else []
    user = _builder_user(docker)
    uid, gid = user.split(":")
    if profile_scratch_proof is not None and uid == "0":
        raise RuntimeError("Profile scratch proof requires the selected non-root builder user")
    owner = f"{uid}-{gid}"
    target_directory = output / "builds/rust" / f"target-linux-{libc}-{architecture}-uid-{uid}-gid-{gid}"
    profile_test_scratch = _safe_path(output, target_directory / "tmp/profile-ownership-tests")
    cache = output / "cache/cargo-linux-registry" / owner
    home = output / "cache/rust-linux-home" / owner
    # WHY: Docker must not create parent directories as root. Separate stable
    # user namespaces also avoid changing permissions on older root-owned caches.
    for directory in (target_directory, profile_test_scratch, cache, home):
        if not directory.resolve().is_relative_to(output):
            raise RuntimeError("Linux builder directories must remain below the operator output root")
        directory.mkdir(parents=True, exist_ok=True)
    _safe_path(output, profile_test_scratch)
    builder = f"local/emulebb-rust-builder:{libc}-{architecture}-{owner}"
    context = Path(__file__).parent / "release_assets" / "rust_linux"
    docker.run("build", "--platform", f"linux/{build_arch}", "--build-arg", f"BASE_IMAGE={base}",
               "--build-arg", f"CROSS_TARGET={target if cross else ''}",
               "--build-arg", f"BUILD_UID={uid}", "--build-arg", f"BUILD_GID={gid}",
               "--tag", builder, docker.path(context))
    if persistence_qualification:
        root = output / "packages/rust-linux-persistence-qualification" / source_revision
    elif release_channel is None:
        root = output / "packages/rust-linux" / version / f"{libc}-{architecture}"
    else:
        root = output / "packages/rust-linux-release" / f"{libc}-{architecture}" / f"rust-v{version}"
    root.mkdir(parents=True, exist_ok=True)
    log_root = output / "reports" / "rust-linux" / f"{libc}-{architecture}" / uuid4().hex
    log_root.mkdir(parents=True, exist_ok=True)
    miniupnp, pcpnatpmp = release._emulebb_rust_native_source_roots(layout)
    mounts = [
        "--mount", f"type=bind,source={docker.path(rust)},target=/source,readonly",
        "--mount", f"type=bind,source={docker.path(miniupnp)},target=/native/miniupnp,readonly",
        "--mount", f"type=bind,source={docker.path(pcpnatpmp)},target=/native/pcpnatpmp,readonly",
        "--mount", f"type=bind,source={docker.path(output)},target=/output",
        "--mount", f"type=bind,source={docker.path(cache)},target=/usr/local/cargo/registry",
    ]
    target_root = "/output/" + target_directory.relative_to(output).as_posix()
    from .rust_source_cache import container_cargo_jobs, ensure_rust_source_cache
    cargo_jobs = container_cargo_jobs(docker=docker)
    print(f"Cargo jobs (Linux {architecture}/{libc}): {cargo_jobs}", flush=True)
    environment = [*hosted_environment, "--env", f"CARGO_TARGET_DIR={target_root}", "--env", "MINIUPNP_ROOT=/native/miniupnp",
                   "--env", "PCPNATPMP_ROOT=/native/pcpnatpmp", "--env", f"CARGO_BUILD_JOBS={cargo_jobs}",
                   "--env", "HOME=/output/" + home.relative_to(output).as_posix()]
    environment.extend(["--env", f"EMULEBB_RELEASE_VERSION={version}",
                        "--env", f"EMULEBB_SOURCE_REVISION={source_revision}",
                        "--env", f"EMULEBB_RELEASE_CHANNEL={channel}"])
    if cross:
        compiler = "aarch64-linux-gnu" if libc == "gnu" else "aarch64-unknown-linux-musl"
        environment.extend(["--env", f"CARGO_TARGET_{target.upper().replace('-', '_')}_LINKER={compiler}-gcc",
                            "--env", f"CC_{target.replace('-', '_')}={compiler}-gcc",
                            "--env", f"AR_{target.replace('-', '_')}={compiler}-ar"])
        if libc == "gnu":
            environment.extend(["--env", "QEMU_LD_PREFIX=/usr/aarch64-linux-gnu"])
    user_options = ["--user", user, "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    cargo = ["--rm", "--platform", f"linux/{build_arch}", *user_options, *mounts, *environment,
             "--workdir", "/source", builder, "cargo"]
    # WHY: DrvFS cannot preserve the 0600 bootstrap mode checked by Unix profile
    # tests. Only disposable fixtures use native tmpfs; Cargo caches stay on disk.
    profile_test_mount = (f"{target_root}/tmp/profile-ownership-tests:rw,exec,nosuid,nodev,"
                          f"size=8g,uid={uid},gid={gid},mode=0700")
    test_cargo = ["--tmpfs", profile_test_mount, *cargo]
    lane = f"Linux {architecture}/{libc}"
    cache_invocation = 0
    def cache_cargo(arguments):
        nonlocal cache_invocation
        cache_invocation += 1
        log = log_root / f"source-cache-{cache_invocation}.log"
        if arguments[0] == "fetch":
            run_linux_cargo_stage(docker, [*cargo, *arguments], log, lane=lane, fetching=True)
            return ""
        return run_owned_container(docker, [*cargo, *arguments], log, timeout=120, capture=True)
    ensure_rust_source_cache(layout, target=target_directory, runner=cache_cargo,
                             execution_source="/source", execution_target=target_root,
                             native_roots=(miniupnp, pcpnatpmp),
                             execution_identity={"base": base, "target": target, "buildArchitecture": build_arch},
                             prefetch=True)
    if profile_scratch_proof is not None:
        profile_scratch_proof[1].update(builderImage=builder, hostArchitecture=engine_arch,
                                       imageId=docker.run("image", "inspect", builder, "--format", "{{.Id}}",
                                                          capture=True, timeout=30).stdout.strip())
        return _prove_profile_test_scratch(docker, test_cargo, target, target_root,
                                          profile_test_scratch, user, log_root, profile_scratch_proof)
    for label, arguments in quality_plan:
        print(f"Checking Linux {architecture}/{libc}: {label}; log: {log_root / (label + '.log')}", flush=True)
        run_linux_cargo_stage(docker, [*cargo, *arguments], log_root / f"{label}.log", lane=lane)
    if quality_diagnostics_only:
        path = log_root / "diagnostic-collection.json"
        path.write_text(json.dumps({
            "schema": "emulebb.linux-quality-diagnostics.v1", "status": "collected",
            "qualityGatePassed": False, "packageProduced": False,
            "diagnosticFormat": "cargo-json",
            "sourceRevision": source_revision, "target": target,
            "plan": quality_plan, "log": str(log_root / "clippy-diagnostics.log"),
        }, indent=2) + "\n", encoding="utf-8")
        print(f"Linux quality diagnostics collected; strict gate remains required: {path}", flush=True)
        return path
    command = ["run", *cargo, "build", "--locked", "--release",
               "--target", target, "-p", "emulebb-daemon", "--bin", "emulebb-rust",
               "--bin", "emulebb-profile-init"]
    if persistence_qualification:
        command.extend(("--features", "persistence-qualification"))
    log = log_root / "build.log"
    print(f"Building Linux {architecture}/{libc}; log: {log}", flush=True)
    run_linux_cargo_stage(docker, command[1:], log, lane=lane)
    tests = ["run", *test_cargo, "test", "--locked", "--target", target]
    for label, arguments in test_plan:
        print(f"Checking Linux {architecture}/{libc}: {label}; log: {log_root / (label + '.log')}", flush=True)
        run_linux_cargo_stage(docker, [*tests[1:], *arguments], log_root / f"{label}.log", lane=lane)
    binary = target_directory / target / "release" / "emulebb-rust"
    audit = docker.run("run", "--rm", "--network", "none", "--platform", f"linux/{build_arch}", *mounts,
                       *user_options, *environment, builder, "readelf", "-h", "-l", "-d", f"{target_root}/{target}/release/emulebb-rust", capture=True).stdout
    (log_root / "elf.txt").write_text(audit, encoding="utf-8")
    validate_elf_audit(audit, libc=libc, architecture=architecture)
    initializer_audit = docker.run("run", "--rm", "--network", "none", "--platform", f"linux/{build_arch}",
                                   *mounts, *user_options, *environment, builder, "readelf", "-h", "-l", "-d",
                                   f"{target_root}/{target}/release/emulebb-profile-init", capture=True).stdout
    (log_root / "initializer-elf.txt").write_text(initializer_audit, encoding="utf-8")
    validate_elf_audit(initializer_audit, libc=libc, architecture=architecture)
    tools = docker.run("run", "--rm", "--network", "none", "--platform", f"linux/{build_arch}",
                       *user_options, *mounts, *environment, builder, "sh", "-ec", "rustc --version; cargo --version; cc --version; "
                       "if command -v apk >/dev/null; then apk info -v; else dpkg-query -W; fi", capture=True).stdout
    (log_root / "toolchain.txt").write_text(tools, encoding="utf-8")
    stage = root / "staging" / "emulebb-rust"
    if not stage.resolve().is_relative_to(output):
        raise RuntimeError("Linux staging must remain below the operator output root")
    if stage.exists():
        shutil.rmtree(stage)
    if webui_dist is None:
        webui_dist = root / "webui-built"
        subprocess.run([sys.executable, "-B", str(rust / "tools/build_webui.py"), "--stage-dir", str(webui_dist)], check=True)
    if not webui_dist.resolve().is_relative_to(output) or not (webui_dist / "index.html").is_file():
        raise RuntimeError("--webui-dist must contain index.html below the output root")
    release._stage_emulebb_rust_linux_portable(layout, rust_root=rust, stage=stage, executable=binary,
                                               webui=webui_dist, version=version, architecture=architecture, libc=libc)
    stem = f"emulebb-rust-v{version}-linux-{architecture}-{libc}"
    archive = root / f"{stem}.tar.zst"
    release._write_emulebb_rust_linux_sbom(layout=layout, rust_root=rust, package_root=stage, release_root=root,
                                         asset_name=archive.name, version=version, arch=f"{architecture}-{libc}")
    relative = root.relative_to(output).as_posix()
    docker.run("run", "--rm", "--network", "none", "--platform", f"linux/{build_arch}", *mounts,
               *user_options, builder, "chmod", "755", f"/output/{relative}/staging/emulebb-rust/emulebb-rust",
               f"/output/{relative}/staging/emulebb-rust/emulebb-profile-init")
    # Replace through the host owner: an earlier root-run Docker build may have
    # left an archive that the operator UID cannot truncate through DrvFS.
    if archive.is_symlink() or not archive.resolve().is_relative_to(output):
        raise RuntimeError("Linux archive must be a regular output path")
    archive.unlink(missing_ok=True)
    release._write_emulebb_rust_portable_archive(stage, archive)
    sbom = root / f"{stem}.sbom.spdx.json"
    shutil.copy2(stage / "SBOM.spdx.json", sbom)
    release._assert_emulebb_rust_package_provenance(layout, rust, provenance)
    manifest = {**provenance, "package": "emulebb-rust", "version": version,
                "baseVersion": release._emulebb_rust_workspace_version(rust),
                "platform": f"linux-{architecture}-{libc}",
                "asset": archive.name, "sha256": release._sha256(archive), "sbom": sbom.name,
                "sbomSha256": release._sha256(sbom), "target": target, "libc": libc,
                "builderBase": base, "buildUser": user, "elfAudit": audit,
                "initializerElfAudit": initializer_audit,
                "channel": channel,
                "buildExecution": "cross" if cross else "native", "libraryTestExecution": "qemu" if cross else "native",
                "testCompilation": "workspace" if test_scope == "full" else "selected-libraries",
                "testExecution": "workspace" if test_scope == "full" and not cross else "selected-libraries",
                "testProfile": "test", "testPlan": test_plan, "qualityPlan": quality_plan,
                "resolvedToolchain": tools,
                "builderRecipeSha256": release._sha256(context / "Dockerfile"),
                "cargoLockSha256": release._sha256(rust / "Cargo.lock"),
                "files": release._staged_package_file_hashes(stage),
                "pathMapping": {"source": "/source", "output": "/output", "cargoTarget": target_root}}
    manifest_path = root / f"{archive.name}.manifest.json"
    if persistence_qualification:
        manifest["schema"] = PERSISTENCE_ARCHIVE_SCHEMA
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    deb_files = ()
    if libc == "gnu" and not persistence_qualification:
        deb_files = _package_gnu_deb(layout, docker, root=root, stage=stage, version=version,
                                     architecture=architecture, build_arch=build_arch,
                                     builder=builder, base=base, user=user, mounts=mounts, manifest=manifest,
                                     log_root=log_root)
    release._assert_emulebb_rust_package_provenance(layout, rust, provenance)
    release._write_sha256sums(root / "SHA256SUMS", (archive, manifest_path, sbom, *deb_files))
    print(f"Linux {architecture}/{libc} package: {archive}")
    return archive


def _package_gnu_deb(layout, docker, *, root: Path, stage: Path, version: str, architecture: str,
                     build_arch: str, builder: str, base: str, user: str, mounts: list[str],
                     manifest: dict, log_root: Path) -> tuple[Path, ...]:
    """Package the exact GNU payload without touching the canonical Windows stage."""
    from . import release
    deb_root = root / "deb"
    if not deb_root.resolve().is_relative_to(layout.output_root.resolve()):
        raise RuntimeError("GNU DEB staging must remain below the operator output root")
    if deb_root.exists():
        shutil.rmtree(deb_root)
    release._stage_emulebb_rust_linux_tree(
        destination=deb_root / "usr", executable=stage / "emulebb-rust", webui=stage / "webui",
        rust_root=layout.emulebb_rust_repo_root, tooling_root=layout.tooling_repo_root,
        version=version, arch=architecture)
    # Use the target's package database, including for ARM64 on an AMD64 builder.
    # Cross builds have already admitted ARM64 execution before compiling.
    resolver = builder if architecture == build_arch else base
    payload = docker.path(deb_root / "usr/lib/emulebb-rust")
    # sh -ec takes one command argument before $0 and its positional parameters.
    resolve_dependencies = (
        'test "$(dpkg --print-architecture)" = "$1"\nmkdir debian\nprintf "%s" "$2" > debian/control\n'
        'shift 2\nexec "$@"'
    )
    dependency_output = run_owned_container(docker, [
        "--rm", "--platform", f"linux/{architecture}", "--user", user, "--network", "none",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
        "--mount", f"type=bind,source={payload},target=/payload,readonly",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777", "--workdir", "/tmp",
        resolver, "sh", "-ec", resolve_dependencies,
        "deb-dependencies", architecture, release._DEB_SHLIBS_CONTROL,
        *release._deb_shlibdeps_command("/payload/emulebb-rust", "/payload/emulebb-profile-init"),
    ], log_root / "deb-dependencies.log", timeout=None, capture=True)
    dependencies = release._parse_deb_dependencies(dependency_output)
    release._write_emulebb_rust_deb_control(deb_root, version=version, arch=architecture, dependencies=dependencies)
    docs = deb_root / "usr/share/doc/emulebb-rust"
    shutil.copytree(stage / "licenses", docs / "licenses")
    deb = root / f"emulebb-rust-v{version}-linux-{architecture}.deb"
    release._write_emulebb_rust_linux_sbom(layout=layout, rust_root=layout.emulebb_rust_repo_root,
                                         package_root=deb_root, release_root=root,
                                         asset_name=deb.name, version=version, arch=architecture)
    sbom = deb.with_name(deb.name + ".sbom.spdx.json")
    shutil.copy2(deb_root / "SBOM.spdx.json", sbom)
    (deb_root / "SBOM.spdx.json").replace(docs / "SBOM.spdx.json")
    scratch = root / "native-deb"
    scratch.mkdir(exist_ok=True)
    relative = root.relative_to(layout.output_root.resolve()).as_posix()
    native = f"/output/{relative}/native-deb"
    source = f"/output/{relative}/deb"
    destination = f"/output/{relative}/{deb.name}"
    q = shlex.quote
    script = "\n".join([
        "set -eu", f"cp -a {q(source)}/. {q(native)}/",
        f"find {q(native)} -type d -exec chmod 0755 {{}} +",
        f"find {q(native)} -type f -exec chmod 0644 {{}} +",
        "chmod 0600 " + q(native + "/usr/lib/emulebb-rust/emulebb-rust-settings.toml"),
        "chmod 0755 " + " ".join(q(native + path) for path in
            ("/usr/bin/emulebb-rust", "/usr/bin/emulebb-rust-launch",
             "/usr/lib/emulebb-rust/emulebb-rust", "/usr/lib/emulebb-rust/emulebb-profile-init",
             "/usr/lib/emulebb-rust/launch")),
        "desktop-file-validate " + q(native + "/usr/share/applications/io.github.emulebb.emulebb-rust.desktop"),
        "appstreamcli validate-tree --no-net " + q(native),
        f"dpkg-deb --build --root-owner-group {q(native)} {q(destination)}",
    ])
    # DrvFS modes must not enter an installable Linux artifact.
    if deb.is_symlink() or not deb.resolve().is_relative_to(layout.output_root.resolve()):
        raise RuntimeError("GNU DEB must be a regular output path")
    deb.unlink(missing_ok=True)
    uid, gid = user.split(":")
    run_owned_container(docker, ["--rm", "--platform", f"linux/{build_arch}", "--user", user,
                                 "--cap-drop", "ALL", "--security-opt", "no-new-privileges", *mounts,
                                 "--tmpfs", f"{native}:rw,exec,nosuid,nodev,size=256m,uid={uid},gid={gid},mode=0700",
                                 builder, "sh", "-ec", script], log_root / "deb.log", timeout=None)
    deb_manifest = {**manifest, "asset": deb.name, "sha256": release._sha256(deb),
                    "sbom": sbom.name, "sbomSha256": release._sha256(sbom),
                    "executable": "/usr/lib/emulebb-rust/emulebb-rust",
                    "webuiRoot": "/usr/lib/emulebb-rust/webui", "runtimeDependencies": dependencies,
                    "files": release._staged_package_file_hashes(deb_root)}
    manifest_path = deb.with_name(deb.name + ".manifest.json")
    manifest_path.write_text(json.dumps(deb_manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Linux {architecture} GNU DEB: {deb}")
    return deb, manifest_path, sbom


def validate_elf_audit(audit: str, *, libc: str, architecture: str) -> None:
    """@brief Reject wrong-architecture payloads and non-static musl artifacts."""
    machine = "Advanced Micro Devices X86-64" if architecture == "amd64" else "AArch64"
    if machine not in audit:
        raise RuntimeError(f"ELF architecture does not match {architecture}")
    if libc == "musl" and ("INTERP" in audit or "NEEDED" in audit):
        raise RuntimeError("musl portability requires a static binary with no interpreter or shared dependencies")
