"""Prepare frozen BSD build inputs and compile their native package payload."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from contextlib import suppress
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import posixpath
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time
import tomllib

from . import bsd_native_payload as bsd, release_support as release
from .dragonfly_native import DRAGONFLY_TARGET, DRAGONFLY_VERSION, audit_dragonfly_elf
from .netbsd_native import NETBSD_PORTS, NETBSD_VERSION, audit_netbsd_elf
from .openbsd_native import OPENBSD_PORTS, OPENBSD_VERSION, _base_libraries as openbsd_libraries
from .release_support import HASH, SHA, _fields, _object, _read, _safe_path


BUNDLE_SCHEMA = "emulebb.rust.bsd-source-bundle/1"
TOOLCHAIN_SCHEMA = "emulebb.rust.bsd-native-toolchain/1"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
PORTS = {
    **{f"openbsd-{cpu}": (OPENBSD_VERSION, target, machine, tuple(arches.split(",")))
       for cpu, (target, arches, machine) in OPENBSD_PORTS.items()},
    **{f"netbsd-{cpu}": (NETBSD_VERSION, target, machine, (arch,))
       for cpu, (target, arch, machine) in NETBSD_PORTS.items()},
    "dragonfly-x64": (DRAGONFLY_VERSION, DRAGONFLY_TARGET, 62, ("x86_64",)),
}
COMPANION_PINS = {
    "emulebbTooling": "emulebb-tooling", "emulebbMiniupnp": "emulebb-miniupnp",
    "emulebbLibpcpnatpmp": "emulebb-libpcpnatpmp",
}
TOOLS = ("rustc", "cargo", "cc", "ar")
PRODUCER_PATH = "emule_workspace/bsd_native_source.py"
MAX_INPUT_BYTES = 8 * 1024**3
MAX_INPUT_MEMBERS = 150_000


def _identity(path: Path) -> dict:
    return {"sizeBytes": path.stat().st_size, "sha256": release._sha256(path)}


def _write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def _safe_tar_name(name: str) -> PurePosixPath:
    if (any(part in {"", ".", ".."} for part in name.split("/")) or ":" in name or "\\" in name
            or any(ord(character) < 32 for character in name)):
        raise RuntimeError("BSD source archive contains an unsafe member path")
    return PurePosixPath(name)


def _extract(archive: Path, root: Path, inventory: dict | None = None, *, internal_file_links: bool = False) -> None:
    """Verify pinned archive bytes and materialize only regular files in the destination."""
    seen = set()
    regular = set()
    links = {}
    total = 0
    with tarfile.open(archive, "r|*") as bundle:
        for member in bundle:
            _safe_tar_name(member.name)
            if member.name in seen or len(seen) >= MAX_INPUT_MEMBERS:
                raise RuntimeError("BSD source archive has repeated or excessive members")
            seen.add(member.name)
            if member.isdir() and inventory is None:
                continue
            if member.issym() and inventory is None and internal_file_links:
                if not member.linkname or member.linkname.startswith("/"):
                    raise RuntimeError("BSD material file link must have a relative target")
                target = posixpath.normpath(posixpath.join(posixpath.dirname(member.name), member.linkname))
                links[member.name] = _safe_tar_name(target)
                continue
            if not member.isfile():
                raise RuntimeError("BSD source archive requires regular files")
            regular.add(PurePosixPath(member.name))
            total += member.size
            if total > MAX_INPUT_BYTES:
                raise RuntimeError("BSD source archive exceeds the staging limit")
            expected = None if inventory is None else _object(inventory.get(member.name), "BSD source member")
            if expected is not None:
                _fields(expected, {"sizeBytes": member.size}, "BSD source member")
            destination = root.joinpath(*PurePosixPath(member.name).parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            with bundle.extractfile(member) as source, destination.open("xb") as target:
                shutil.copyfileobj(source, target)
            if expected is not None:
                bsd.checked_hash(destination, expected.get("sha256"), "BSD source member")
            destination.chmod(0o755 if member.mode & 0o111 else 0o644)
    for name, target in links.items():
        if target not in regular:
            raise RuntimeError("BSD material file link must identify an archived regular file")
        source = root.joinpath(*target.parts)
        total += source.stat().st_size
        if total > MAX_INPUT_BYTES:
            raise RuntimeError("BSD source archive exceeds the staging limit")
        destination = root.joinpath(*PurePosixPath(name).parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as contents, destination.open("xb") as copy:
            shutil.copyfileobj(contents, copy)
        shutil.copymode(source, destination)
    if inventory is not None and seen != inventory.keys():
        raise RuntimeError("BSD source archive omits members from its input manifest")


def _files(root: Path) -> list[Path]:
    files = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or getattr(path, "is_junction", lambda: False)() or not (path.is_file() or path.is_dir()):
            raise RuntimeError("BSD source bundle cannot contain links or special paths")
        if path.is_file():
            _safe_tar_name(path.relative_to(root).as_posix())
            files.append(path)
    if len(files) > MAX_INPUT_MEMBERS or sum(path.stat().st_size for path in files) > MAX_INPUT_BYTES:
        raise RuntimeError("BSD source archive exceeds the staging limit")
    return files


def _inventory(root: Path) -> dict:
    return {path.relative_to(root).as_posix(): _identity(path) for path in _files(root)}


def _pack(root: Path, archive: Path) -> dict:
    files = _files(root)
    inventory = {}
    with archive.open("xb") as output, gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0) as packed:
        with tarfile.open(fileobj=packed, mode="w|", format=tarfile.PAX_FORMAT) as bundle:
            for path in files:
                name = path.relative_to(root).as_posix()
                inventory[name] = _identity(path)
                info = tarfile.TarInfo(name)
                info.size = inventory[name]["sizeBytes"]
                info.mode = 0o644
                with path.open("rb") as source:
                    bundle.addfile(info, source)
    return inventory


def _check_sources(repositories: dict[str, Path], expected: dict[str, str]) -> dict:
    from .git import git_output

    if set(repositories) != set(bsd.SOURCES) or set(expected) != set(bsd.SOURCES):
        raise ValueError("BSD source preparation requires exactly the five named material repositories")
    sources = {}
    for name in bsd.SOURCES:
        repo = repositories[name].resolve(strict=True)
        if SHA.fullmatch(expected[name]) is None or git_output(repo, "rev-parse", "HEAD").strip() != expected[name]:
            raise RuntimeError(f"BSD material differs from its approved revision: {name}")
        if git_output(repo, "status", "--porcelain", "--untracked-files=all").strip():
            raise RuntimeError(f"BSD material worktree must be clean: {name}")
        entries = git_output(repo, "ls-tree", "-r", expected[name])
        if any(row.startswith("160000 ") or (name != "emulebbMiniupnp" and row.startswith("120000 "))
               for row in entries.splitlines()):
            raise RuntimeError(f"BSD material requires a self-contained revision: {name}")
        sources[name] = {"commit": expected[name]}
    return sources


def _producer_digest(builder: Path) -> str:
    producer = builder / PRODUCER_PATH
    sha = release._sha256(Path(__file__))
    bsd.checked_hash(producer, sha, "BSD Builder producer")
    return sha


def _frozen_inputs(rust: Path) -> tuple[dict, dict]:
    settings = _read(rust / "tools/ci-toolchain.json")
    with (rust / "rust-toolchain.toml").open("rb") as stream:
        toolchain = tomllib.load(stream).get("toolchain", {}).get("channel")
    pins = {name: settings.get(name) for name in ("python", "node", "npm")}
    if any(not isinstance(pin, str) or not re.fullmatch(r"\d+\.\d+\.\d+", pin)
           for pin in (*pins.values(), toolchain)):
        raise RuntimeError("BSD input preparation requires exact Python, Node, npm and Rust versions")
    # Cargo vendors on the host. OpenBSD, DragonFly and NetBSD ARM64 use
    # independently pinned package compilers in the offline guest.
    package = settings.get("bsd_package_rust")
    if "bsd_package_rust" not in settings and toolchain == "1.98.1":
        # The previous source predates the split and used one exact compiler.
        package = toolchain
    with (rust / "Cargo.toml").open("rb") as stream:
        minimum = tomllib.load(stream)["workspace"]["package"].get("rust-version")
    if (package != "1.98.1" or minimum != package.rsplit(".", 1)[0]
            or tuple(map(int, toolchain.split("."))) < tuple(map(int, package.split(".")))):
        raise RuntimeError("BSD package compiler differs from the reviewed native pin or workspace minimum")
    return {**pins, "rust": toolchain, "bsdPackageRust": package}, settings


def _vendor_lockfiles(rust: Path, vendor: Path) -> str:
    """Match Cargo's immutable package checksums to the vendored registry set."""
    lockfile = rust / "Cargo.lock"
    with lockfile.open("rb") as stream:
        packages = tomllib.load(stream)["package"]
    expected = {}
    for package in packages:
        if "source" not in package:
            continue
        checksum = package.get("checksum")
        if (package["source"] != REGISTRY or not isinstance(checksum, str) or HASH.fullmatch(checksum) is None):
            raise RuntimeError("BSD source bundling currently requires checksum-pinned crates.io dependencies")
        expected[f"{package['name']}-{package['version']}"] = checksum
    if not expected or set(expected) != {path.name for path in vendor.iterdir()}:
        raise RuntimeError("The vendored Cargo set differs from Cargo.lock")
    for name, checksum in expected.items():
        record = _read(vendor / name / ".cargo-checksum.json")
        _fields(record, {"package": checksum}, "Vendored Cargo crate")
    return release._sha256(lockfile)


def _openbsd_cargo_workers(group: int) -> list[str]:
    """Summarize only compiler tools in Cargo's process group, without paths or raw arguments."""
    try:
        snapshot = subprocess.check_output(
            ["/bin/ps", "-axww", "-o", "pgid=", "-o", "state=", "-o", "time=", "-o", "command="],
            text=True, errors="replace", stderr=subprocess.DEVNULL, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    workers = []
    for line in snapshot.splitlines():
        columns = line.split(None, 3)
        if len(columns) != 4 or columns[0] != str(group):
            continue
        _, state, cpu, command = columns
        state = state[:1]
        if not re.fullmatch(r"[A-Z]", state) or not re.fullmatch(r"[0-9:.]{1,20}", cpu):
            continue
        tool = posixpath.basename(command.split(None, 1)[0])
        crate = "unknown"
        if tool == "rustc":
            name = re.search(r"(?:^|\s)--crate-name\s+([A-Za-z0-9_]{1,72})(?=\s|$)", command)
            if name:
                crate = name[1]
        elif tool not in {"as", "build-script-build", "cc", "c++", "clang", "clang++", "ld", "ld.lld", "rust-lld"}:
            continue
        workers.append(f"EMULEBB_BSD_CARGO_WORKER {tool} {crate} {state} {cpu}")
        if len(workers) == 16:
            break
    return workers


def _openbsd_rustc_cpu_times(group: int) -> dict[tuple[str, str], int] | None:
    """Observe cumulative centiseconds for identified rustc workers in the owned group."""
    try:
        snapshot = subprocess.check_output(
            ["/bin/ps", "-ax", "-o", "pgid=", "-o", "pid=", "-o", "lstart=", "-o", "time=", "-o", "ucomm="],
            text=True, errors="replace", stderr=subprocess.DEVNULL, timeout=10,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    owned = False
    workers = {}
    for line in snapshot.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] != str(group):
            continue
        pid = fields[1]
        owned |= pid == str(group)
        if fields[-1] != "rustc":
            continue
        if len(fields) != 9 or re.fullmatch(r"[1-9][0-9]{0,9}", pid) is None:
            return None
        cpu = re.fullmatch(r"([0-9]{1,10}):([0-5][0-9])[.]([0-9]{2})", fields[-2])
        identity = (pid, " ".join(fields[2:7]))
        if cpu is None or identity in workers or len(workers) == 16:
            return None
        minutes, seconds, centiseconds = map(int, cpu.groups())
        workers[identity] = (minutes * 60 + seconds) * 100 + centiseconds
    return workers if owned else None


def _openbsd_cargo_log_activity(log: Path) -> tuple[int, int] | None:
    """Count complete Cargo artifact events from a bounded private log snapshot."""
    try:
        with log.open("rb") as stream:
            status = os.fstat(stream.fileno())
            if status.st_size > 16 * 1024**2:
                return None
            data = stream.read(status.st_size)
    except OSError:
        return None
    if len(data) != status.st_size:
        return None
    last_line = data.rfind(b"\n") + 1
    pattern = re.compile(rb'^\{"reason":"compiler-artifact",', re.M)
    completed = sum(1 for _ in pattern.finditer(data, 0, last_line))
    return min(99999, completed), min(99999, max(0, int(time.time() - status.st_mtime)))


def _sample_openbsd_cargo(group: int, log: Path, done: Event) -> None:
    """Emit closed progress records while the unbounded guest Cargo build runs."""
    previous = _openbsd_rustc_cpu_times(group)
    while not done.wait(300):
        current = _openbsd_rustc_cpu_times(group)
        if previous is not None and current is not None:
            activity = _openbsd_cargo_log_activity(log)
            if activity is not None and not done.is_set():
                artifacts, idle = activity
                advancing = sum(cpu > previous[worker] for worker, cpu in current.items() if worker in previous)
                with suppress(OSError):
                    print(f"EMULEBB_BSD_CARGO_SAMPLE {artifacts} {idle} {len(current)} {advancing}", flush=True)
        previous = current


def _run_openbsd_cargo(command: list[str], *, cwd: Path, timeout: int | None, stream, env: dict | None) -> None:
    with subprocess.Popen(command, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT,
                          start_new_session=True) as cargo:
        done = Event()
        if timeout is None:
            # Do not delay a finished Cargo process to collect or join diagnostics.
            with suppress(RuntimeError):
                Thread(target=_sample_openbsd_cargo, args=(cargo.pid, Path(stream.name), done), daemon=True).start()
        try:
            result = cargo.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                for worker in _openbsd_cargo_workers(cargo.pid):
                    print(worker, flush=True)
            finally:
                with suppress(ProcessLookupError):
                    os.killpg(cargo.pid, signal.SIGKILL)
            raise
        finally:
            done.set()
        if result:
            raise subprocess.CalledProcessError(result, command)


def _run(command: list[str], *, cwd: Path, timeout: int | None, log: Path | None = None, env: dict | None = None,
         openbsd_cargo: bool = False) -> None:
    """Keep raw command output private and identify a failed stage without dumping paths."""
    try:
        if log is None:
            subprocess.run(command, cwd=cwd, env=env, check=True, timeout=timeout,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            with log.open("xb") as stream:
                if openbsd_cargo:
                    _run_openbsd_cargo(command, cwd=cwd, timeout=timeout, stream=stream, env=env)
                else:
                    subprocess.run(command, cwd=cwd, env=env, check=True, timeout=timeout,
                                   stdout=stream, stderr=subprocess.STDOUT)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"BSD source operation failed in {Path(command[0]).name}") from error


def _cargo_timeout_progress(log: Path) -> str:
    """Report completed Cargo events and recent progress without retaining raw output."""
    completed, last_started, idle = 0, "unknown", 0
    if log.is_file():
        idle = min(99999, max(0, int(time.time() - log.stat().st_mtime)))
        with log.open("rb") as stream:
            for line in stream:
                if line.startswith(b'{"reason":"compiler-artifact",'):
                    completed += 1
                match = re.match(rb"^\s+Compiling ([A-Za-z0-9_-]{1,72}) v[0-9]", line)
                if match:
                    last_started = match[1].decode("ascii")
    return f"EMULEBB_BSD_CARGO_PROGRESS {min(completed, 99999)} {idle} {last_started}"


def _linker_failure_identity(message: dict, target: str) -> str:
    """Extract only known linker failure classes and bounded identifiers."""
    notes = "\n".join(child["message"] for child in message.get("children", ())
                      if child.get("level") == "note" and isinstance(child.get("message"), str))
    for reason, pattern in (
        ("missing-library", r"(?:cannot find -l|unable to find library -l)([a-zA-Z0-9_.+-]{1,72})(?=[:\s]|$)"),
        ("undefined-symbol", r"(?:undefined reference to|undefined symbol:)\s+[\x60\x27\x22]?([a-zA-Z_][a-zA-Z0-9_.$]{0,71})(?=[\x60\x27\x22\s]|$)"),
        ("undefined-symbol", r"undefined (?:reference to|symbol:)"),
        ("unsupported-option", r"(?:unrecognized option|unknown argument|unknown option)"),
        ("relocation", r"(?:relocation truncated|unsupported relocation|relocation .* cannot be used)"),
        ("wrong-format", r"(?:file format not recognized|incompatible with .* output|wrong ELF class)"),
        ("memory", r"(?:out of memory|cannot allocate memory|memory exhausted)"),
        ("signal", r"(?:signal [0-9]+|SIGSEGV|SIGBUS|SIGABRT|SIGKILL|segmentation fault)"),
    ):
        match = re.search(pattern, notes, re.IGNORECASE)
        if match:
            fields = ["cargo", "linker", reason, target, *match.groups()]
            return " ".join(fields)
    return f"cargo linker unknown {target}"


def _cargo_failure_identity(log: Path) -> str:
    """Report bounded compiler, build-script or Cargo error evidence."""
    if not log.is_file():
        return "cargo"
    classes = {
        b"no space left on device": "diskfull", b"permission denied": "permissions",
        b"failed to parse manifest": "manifest", b"failed to load source": "source",
        b"no matching package named": "dependency", b"attempting to make an http request": "offline",
        b"could not execute process": "execute", b"failed to run `rustc`": "rustprobe",
        b"sigkill": "killed", b"exec format error": "execformat",
        b"linker command failed": "linker",
    }
    compiler_reasons = {
        b"no such file or directory": "missing-include", b"file not found": "missing-include",
        b"unknown pseudo-op": "directive", b"unknown directive": "directive",
        b"unknown mnemonic": "instruction", b"unknown instruction": "instruction",
        b"selected processor does not support": "instruction", b"not supported on this processor": "instruction",
        b"unrecognized option": "option", b"unknown option": "option",
        b"permission denied": "permissions", b"no space left on device": "diskfull",
        b"out of memory": "memory", b"cannot allocate memory": "memory",
        b"unterminated": "syntax", b"bad expression": "syntax", b"missing expression": "syntax",
        b"junk at end": "syntax", b"operand": "operand", b"register": "register",
        b"too many memory references": "operand",
    }
    category = script = compiler = crate = signal = panic = script_exit = None
    with log.open("rb") as stream:
        for line in stream:
            if line.startswith(b"{"):
                try:
                    record = json.loads(line)
                    if record.get("reason") != "compiler-message":
                        continue
                    message, target = record["message"], record["target"]["name"]
                except (ValueError, KeyError, TypeError):
                    continue
                if message.get("level") != "error" or re.fullmatch(r"[a-zA-Z0-9_-]{1,72}", target) is None:
                    continue
                if message.get("message", "").startswith("linking with "):
                    return _linker_failure_identity(message, target)
                code = (message.get("code") or {}).get("code", "")
                code = code if re.fullmatch(r"E[0-9]{4}", code) else "none"
                crate = target
                for span in message.get("spans", ()):
                    name = PurePosixPath(span.get("file_name", "")).name
                    number = span.get("line_start")
                    if (span.get("is_primary")
                            and re.fullmatch(r"[a-zA-Z0-9_-]{1,72}\.rs", name)
                            and type(number) is int and 1 <= number <= 999999):
                        return f"rust {code} {target} {name} {number}"
                continue
            match = re.search(rb"failed to run custom build command for `([a-zA-Z0-9_-]{1,72}) v[0-9]", line)
            if match:
                script = match[1].decode("ascii")
            match = re.search(rb"^error: could not compile `([a-zA-Z0-9_-]{1,72})`", line)
            if match and crate is None:
                crate = match[1].decode("ascii")
            match = re.search(
                rb"(?:^|[/ \\])([a-zA-Z0-9_-]{1,72}\.[chSs]):([0-9]{1,6})(?::[0-9]{1,6})?: (?:fatal )?[Ee]rror:([^\r\n]{0,512})",
                line,
            )
            # AWS-LC intentionally falls back when a compiler feature probe fails.
            if match and compiler is None and b"/compiler_features_tests/" not in line.replace(b"\\", b"/"):
                compiler = (match[1].decode("ascii"), match[2].decode("ascii"))
                description = match[3].lower()
                reason = next((category for phrase, category in compiler_reasons.items() if phrase in description), None)
                if reason is not None:
                    compiler += (reason,)
            if script and panic is None:
                match = re.search(
                    rb"\bpanicked at (?:[^\r\n]*[/\\])?([a-zA-Z0-9_-]{1,72}\.rs):([0-9]{1,6}):[0-9]{1,6}:?\s*$",
                    line,
                )
                if match:
                    panic = (match[1].decode("ascii"), match[2].decode("ascii"))
            if script and script_exit is None and b"process didn't exit successfully:" in line:
                match = re.search(
                    rb"\((?:exit status: ([1-9][0-9]{0,2})|signal: [1-9][0-9]{0,2}"
                    rb"(?:, | \()(SIGSEGV|SIGBUS|SIGABRT|SIGKILL)\)?)\)\s*$",
                    line,
                )
                if match:
                    kind, value = ("exit", match[1]) if match[1] else ("signal", match[2].lower())
                    script_exit = f"{kind} {value.decode('ascii')}"
            if signal is None:
                match = re.search(rb"\b(SIGSEGV|SIGBUS|SIGABRT)\b", line)
                if match:
                    signal = match[1].decode("ascii").lower()
            if category is None:
                category = next((name for phrase, name in classes.items() if phrase in line.lower()), None)
    if script and compiler:
        return f"native {script} {' '.join(compiler)}"
    if script and panic:
        return f"rust none {script} {' '.join(panic)}"
    if script:
        return " ".join(part for part in ("buildscript", script, script_exit) if part)
    if signal:
        return " ".join(part for part in ("cargo", "signal", signal, crate) if part)
    if category:
        return f"cargo {category}"
    return f"cargo crate {crate}" if crate else "cargo"


def prepare_bsd_source_bundle(
    *, repositories: dict[str, Path], expected_materials: dict[str, str], version: str, channel: str,
    output_root: Path, destination: Path,
) -> Path:
    """Freeze exact clean material trees, built WebUI and locked Cargo dependencies."""
    sources = _check_sources(repositories, expected_materials)
    producer_digest = _producer_digest(repositories["emulebbBuild"])
    bsd.package_version(version, channel, expected_materials["emulebbRust"])
    destination = bsd.fresh_destination(output_root, destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".bsd-bundle-", dir=destination.parent) as temporary:
        scratch = Path(temporary)
        content, archived_sources, result = scratch / "content", scratch / "content/sources", scratch / "result"
        archived_sources.mkdir(parents=True)
        result.mkdir()
        for name in bsd.SOURCES:
            _run(["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive",
                  "--format=tar", "--output", str(archived_sources / f"{name}.tar"),
                  expected_materials[name]], cwd=repositories[name], timeout=None)
        rust = scratch / "rust"
        rust.mkdir()
        _extract(archived_sources / "emulebbRust.tar", rust)
        # The pinned MiniUPnP tree uses relative aliases for licenses and sources.
        _extract(archived_sources / "emulebbMiniupnp.tar", scratch / "miniupnp", internal_file_links=True)
        release._assert_emulebb_rust_version_matches(rust, version)
        pins, ci = _frozen_inputs(rust)
        for material, name in COMPANION_PINS.items():
            if ci["inputs"].get(name) != expected_materials[material]:
                raise RuntimeError(f"BSD material differs from its Rust source pin: {material}")
        actual = {"python": platform.python_version()}
        for tool in ("node", "npm"):
            executable = shutil.which(tool)
            if executable is None:
                raise RuntimeError(f"BSD source preparation requires the pinned {tool}")
            actual[tool] = subprocess.check_output([executable, "--version"], text=True, timeout=30).strip().removeprefix("v")
        if any(actual[tool] != pins[tool] for tool in actual):
            raise RuntimeError("BSD WebUI preparation requires the exact source-pinned Python, Node and npm")
        frozen_cargo_lock = release._sha256(rust / "Cargo.lock")
        frozen_webui_lock = release._sha256(rust / "webui/package-lock.json")
        webui_output = scratch / "webui-output"
        webui_stage = webui_output / "stage"
        _run([sys.executable, "-B", str(rust / "tools/build_webui.py"), "--stage-dir", str(webui_stage),
              "--output-root", str(webui_output)], cwd=rust, timeout=None, log=scratch / "webui.log")
        webui_stage.rename(content / "webui")
        webui = _inventory(content / "webui")
        if "index.html" not in webui or not any(name.startswith("assets/") for name in webui):
            raise RuntimeError("BSD source bundle requires a complete built WebUI")
        vendor = content / "vendor"
        _run(["cargo", f"+{pins['rust']}", "vendor", "--locked", "--versioned-dirs", str(vendor)],
             cwd=rust, timeout=None, log=scratch / "cargo-vendor.log")
        cargo_lock = _vendor_lockfiles(rust, vendor)
        if cargo_lock != frozen_cargo_lock or release._sha256(rust / "webui/package-lock.json") != frozen_webui_lock:
            raise RuntimeError("The frozen Rust or WebUI lockfile changed during preparation")
        archive = result / "source-bundle.tar.gz"
        files = _pack(content, archive)
        readback = scratch / "readback"
        _extract(archive, readback, files)
        _check_sources(repositories, expected_materials)
        _write_json(result / "source-bundle.json", {
            "schema": BUNDLE_SCHEMA, "status": "passed", "sourceDirty": False, "source": sources,
            "version": version, "channel": channel, "toolchain": pins, "files": files, "producerSha256": producer_digest,
            "cargoLockSha256": cargo_lock, "webuiLockSha256": frozen_webui_lock,
            "bundle": {"asset": archive.name, **_identity(archive)},
            **release._emulebb_rust_artifact_origin(),
        })
        if destination.exists():
            raise RuntimeError("BSD bundle destination appeared during preparation")
        result.rename(destination)
    return destination


def _check_native_host(slug: str) -> tuple[str, str, int]:
    os_version, target, machine, names = PORTS[slug]
    family = slug.rsplit("-", 1)[0]
    if not sys.platform.startswith(family):
        raise RuntimeError("BSD native payload must build inside its matching guest")
    release_version = platform.release()
    architecture = platform.machine()
    if family == "dragonfly":
        if (release_version != "6.4-RELEASE"
                or re.search(r"\bv?6\.4\.2-RELEASE\b", platform.version()) is None):
            raise RuntimeError("Native payload requires the pinned DragonFly release")
    elif release_version != os_version:
        raise RuntimeError("Native payload requires the pinned BSD release")
    if family == "netbsd":
        architecture = subprocess.check_output(["/sbin/sysctl", "-n", "hw.machine_arch"],
                                               text=True, timeout=15).strip()
    if architecture not in names:
        raise RuntimeError("Native payload requires the selected BSD CPU")
    return os_version, target, machine


def _check_toolchain(authority: Path, digest: str, *, slug: str, target: str, rust_version: str,
                     tools: dict[str, Path]) -> tuple[dict, dict]:
    bsd.checked_hash(authority, digest, "BSD toolchain receipt")
    receipt = _read(authority, expected_sha256=digest)
    _fields(receipt, {"schema": TOOLCHAIN_SCHEMA, "status": "passed", "platform": slug,
                      "rustVersion": rust_version, "target": target}, "BSD native toolchain")
    binaries = _object(receipt.get("files"), "BSD toolchain executables")
    if set(binaries) != set(TOOLS) or set(tools) != set(TOOLS):
        raise RuntimeError("BSD native toolchain requires exactly Rust, Cargo, C compiler and archiver")
    materials = _object(receipt.get("materials"), "BSD toolchain input inventory")
    if not materials or any(
            not re.fullmatch(r"[a-zA-Z0-9_.-]+", name) or not isinstance(checksums, dict)
            or any(algorithm not in {"sha256", "sha512"} or not isinstance(value, str)
                   or re.fullmatch(r"[0-9a-f]+", value) is None or len(value) != int(algorithm[3:]) // 4
                   for algorithm, value in checksums.items())
            or not checksums for name, checksums in materials.items()):
        raise RuntimeError("BSD native toolchain requires embedded material digests")
    paths = {name: path.resolve(strict=True) for name, path in tools.items()}
    for name, path in paths.items():
        bsd.checked_hash(path, binaries[name], f"BSD native {name}")
    verbose = subprocess.check_output([str(paths["rustc"]), "--version", "--verbose"], text=True, timeout=30)
    version_fields = dict(line.split(": ", 1) for line in verbose.splitlines() if ": " in line)
    if (version_fields.get("release") != rust_version or version_fields.get("host") != target
            or SHA.fullmatch(version_fields.get("commit-hash", "")) is None):
        raise RuntimeError("Rust compiler differs from the exact native platform toolchain")
    # Native packages may build Cargo from a source tarball without Git metadata.
    cargo, _, details = subprocess.check_output(
        [str(paths["cargo"]), "--version", "--verbose"], text=True, timeout=30,
    ).strip().partition("\n")
    cargo_fields = dict(line.split(": ", 1) for line in details.splitlines() if ": " in line)
    if (cargo.split(" ", 2)[:2] != ["cargo", rust_version]
            or cargo_fields.get("release") != rust_version or cargo_fields.get("host") != target):
        raise RuntimeError("Cargo differs from the exact native compiler release")
    return paths, {"receiptSha256": digest, "materials": materials, "files": binaries,
                   "rustVersion": rust_version, "rustCommit": version_fields["commit-hash"], "cargo": cargo}


def admit_bsd_toolchain(*, slug: str, rust_version: str, tools: dict[str, Path],
                       materials: list[tuple[Path, str, str]], output_root: Path, destination: Path) -> Path:
    """Record verified installer or compiler inputs and the matching tools inside their native guest."""
    if slug not in PORTS or set(tools) != set(TOOLS) or not materials or re.fullmatch(r"\d+\.\d+\.\d+", rust_version) is None:
        raise ValueError("Select a supported BSD guest, the exact Rust version and toolchain materials")
    os_version, target, _ = _check_native_host(slug)
    destination = bsd.fresh_destination(output_root, destination)
    inventory: dict[str, dict[str, str]] = {}
    for file, algorithm, expected in materials:
        name = file.name
        if (re.fullmatch(r"[a-zA-Z0-9_.-]+", name) is None or not file.is_file() or file.is_symlink()
                or algorithm not in {"sha256", "sha512"}
                or re.fullmatch(r"[0-9a-f]+", expected) is None or len(expected) != int(algorithm[3:]) // 4
                or algorithm in inventory.get(name, {})):
            raise ValueError("Select unique regular BSD materials with independently verified SHA-256 or SHA-512")
        with file.open("rb") as stream:
            if hashlib.file_digest(stream, algorithm).hexdigest() != expected:
                raise RuntimeError(f"BSD toolchain material differs from its selected {algorithm}: {name}")
        inventory.setdefault(name, {})[algorithm] = expected

    paths = {name: path.resolve(strict=True) for name, path in tools.items()}
    if not all(path.is_file() for path in paths.values()):
        raise ValueError("The selected BSD tools must resolve to regular executables")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".bsd-native-toolchain-", dir=destination.parent) as temporary:
        pending = Path(temporary) / "toolchain.json"
        _write_json(pending, {
            "schema": TOOLCHAIN_SCHEMA, "status": "passed", "platform": slug, "osVersion": os_version,
            "target": target, "rustVersion": rust_version, "materials": inventory,
            "files": {name: release._sha256(path) for name, path in paths.items()},
        })
        _check_toolchain(pending, release._sha256(pending), slug=slug, target=target, rust_version=rust_version, tools=paths)
        os.link(pending, _safe_path(output_root.resolve(strict=True), destination))
    return destination


def _build_environment(*, tools: dict[str, Path], sources: dict[str, Path], cargo_home: Path,
                       version: str, channel: str, source: str, target: str) -> dict:
    # Use a fresh Cargo home and explicit pinned tools. Retain the operator's
    # inherited workspace variables and pass the owned target directory explicitly.
    discarded = {
        "RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_ENCODED_RUSTFLAGS", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS",
    }
    environment = {key: value for key, value in os.environ.items()
                   if key == "CARGO_TARGET_DIR" or (
                       key not in discarded and not key.startswith(("CARGO_BUILD_", "CARGO_TARGET_", "CC_", "AR_"))
                   )}
    linker = tools["cc"]
    if target == "aarch64-unknown-netbsd":
        # The pkgsrc bootstrap compiler injects both arguments for PowerPC's libatomic symlinks.
        linker = cargo_home / "netbsd-arm64-linker"
        linker.write_text(
            '#!/bin/sh\n'
            'for argument do\n'
            '    shift\n'
            '    case "$argument" in\n'
            '        -Wl,-R/usr/pkg/lib/libatomic|-Wl,-L/usr/pkg/lib/libatomic) ;;\n'
            '        *) set -- "$@" "$argument" ;;\n'
            '    esac\n'
            'done\n'
            f'exec {shlex.quote(tools["cc"].as_posix())} "$@"\n',
            encoding="utf-8", newline="\n",
        )
        linker.chmod(0o755)
    return {**environment, "CARGO_HOME": str(cargo_home), "CARGO_INCREMENTAL": "0",
            "RUSTC": str(tools["rustc"]), "CC": str(tools["cc"]), "AR": str(tools["ar"]),
            f"CARGO_TARGET_{target.upper().replace('-', '_')}_LINKER": str(linker),
            "MINIUPNP_ROOT": str(sources["emulebbMiniupnp"]), "PCPNATPMP_ROOT": str(sources["emulebbLibpcpnatpmp"]),
            "EMULEBB_RELEASE_VERSION": version, "EMULEBB_RELEASE_CHANNEL": channel, "EMULEBB_SOURCE_REVISION": source}


def _stage_payload(sources: dict[str, Path], webui: Path, executable: Path, payload: Path) -> dict:
    rust = sources["emulebbRust"]
    payload.mkdir(parents=True)
    shutil.copy2(executable, payload / "emulebb-rust")
    (payload / "emulebb-rust").chmod(0o755)
    shutil.copytree(webui, payload / "webui")
    release._stage_emulebb_rust_bootstrap(rust, payload)
    material_files = {
        "LICENSE": rust / "LICENSE",
        "RELEASE-SCOPE.md": sources["emulebbTooling"] / "docs/products/emulebb-rust/RELEASE-SCOPE.md",
        "licenses/MiniUPnPc-LICENSE": sources["emulebbMiniupnp"] / "miniupnpc/LICENSE",
        "licenses/libpcpnatpmp-COPYING": sources["emulebbLibpcpnatpmp"] / "COPYING",
    }
    if material_files.keys() != bsd.NOTICES:
        raise RuntimeError("BSD producer notice set differs from the native package contract")
    for name, source in material_files.items():
        path = payload / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, path)
    return _inventory(payload)


def build_bsd_payload(
    *, archive: Path, expected_archive_sha256: str, manifest: Path, expected_manifest_sha256: str,
    toolchain_receipt: Path, expected_toolchain_sha256: str, tools: dict[str, Path], slug: str,
    output_root: Path, scratch_root: Path, destination: Path, minimum_free_bytes: int, jobs: int = 2,
    progress: Callable[[str], None] = lambda _stage: None, compile_probe: bool = False,
) -> Path:
    """Produce a native daemon and the existing BSD package input receipt."""
    if slug not in PORTS or not 1 <= jobs <= 8 or minimum_free_bytes <= 0:
        raise ValueError("Select a supported BSD guest and a bounded build allocation")
    progress("authority")
    os_version, target, machine = _check_native_host(slug)
    bsd.checked_hash(archive, expected_archive_sha256, "BSD source bundle")
    bsd.checked_hash(manifest, expected_manifest_sha256, "BSD source bundle manifest")
    bundle = _read(manifest, expected_sha256=expected_manifest_sha256)
    _fields(bundle, {"schema": BUNDLE_SCHEMA, "status": "passed", "sourceDirty": False,
                    "bundle": {"asset": archive.name, **_identity(archive)}}, "BSD source bundle manifest")
    materials = _object(bundle.get("source"), "BSD source bundle material revisions")
    if set(materials) != set(bsd.SOURCES) or any(not isinstance(value, dict) or set(value) != {"commit"}
            or not isinstance(value["commit"], str) or SHA.fullmatch(value["commit"]) is None
            for value in materials.values()):
        raise RuntimeError("BSD bundle does not declare the required source revisions")
    source = materials["emulebbRust"]["commit"]
    version, channel = bundle["version"], bundle["channel"]
    bsd.package_version(version, channel, source)
    files = _object(bundle.get("files"), "BSD source bundle inventory")
    if (set(name for name in files if name.startswith("sources/")) != {f"sources/{name}.tar" for name in bsd.SOURCES}
            or any(not name.startswith(("vendor/", "webui/", "sources/")) for name in files)):
        raise RuntimeError("BSD source bundle archive layout differs from the admitted contract")
    destination = bsd.fresh_destination(output_root, destination)
    scratch_root = _safe_path(output_root.resolve(strict=True), scratch_root)
    if (not scratch_root.is_dir() or destination.is_relative_to(scratch_root)
            or shutil.disk_usage(scratch_root).free < minimum_free_bytes):
        raise RuntimeError("BSD native build requires its provisioned scratch capacity and separate output")
    destination.parent.mkdir(parents=True, exist_ok=True)
    progress("extract")
    with TemporaryDirectory(prefix=".bsd-native-source-", dir=scratch_root) as temporary:
        stage = Path(temporary)
        frozen = stage / "frozen"
        _extract(archive, frozen, files)
        sources = {}
        for name in bsd.SOURCES:
            directory = stage / "sources" / name
            directory.mkdir(parents=True)
            material = frozen / "sources" / f"{name}.tar"
            # Git embeds the archived commit in the global pax header.
            with tarfile.open(material, "r:") as git_archive:
                if git_archive.pax_headers.get("comment") != materials[name]["commit"]:
                    raise RuntimeError(f"BSD Git source bundle changes its declared commit: {name}")
            _extract(material, directory, internal_file_links=name == "emulebbMiniupnp")
            sources[name] = directory
        rust = sources["emulebbRust"]
        progress("pins")
        release._assert_emulebb_rust_version_matches(rust, version)
        if compile_probe and (slug != "openbsd-arm64" or channel != "nightly"):
            raise ValueError("The compile probe requires the unpublished OpenBSD ARM64 diagnostic")
        pins, ci = _frozen_inputs(rust)
        _fields(bundle, {"toolchain": pins, "producerSha256": _producer_digest(sources["emulebbBuild"])},
                "BSD source bundle manifest")
        for material, name in COMPANION_PINS.items():
            if ci["inputs"].get(name) != materials[material]["commit"]:
                raise RuntimeError(f"BSD material differs from its Rust source pin: {material}")
        guest_rust = pins["rust"] if slug == "netbsd-x64" else pins["bsdPackageRust"]
        native_tools, toolchain = _check_toolchain(toolchain_receipt, expected_toolchain_sha256,
                                                 slug=slug, target=target, rust_version=guest_rust, tools=tools)
        vendor, webui = frozen / "vendor", frozen / "webui"
        cargo_lock = _vendor_lockfiles(rust, vendor)
        _fields(bundle, {"cargoLockSha256": cargo_lock,
                         "webuiLockSha256": release._sha256(rust / "webui/package-lock.json")}, "BSD source bundle manifest")
        if not (webui / "index.html").is_file() or not (webui / "assets").is_dir():
            raise RuntimeError("BSD bundle has no complete frozen WebUI")
        cargo_home = stage / "cargo-home"
        cargo_home.mkdir()
        (cargo_home / "config.toml").write_text(
            '[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\n'
            f"directory = {json.dumps(str(vendor), ensure_ascii=False)}\n",
            encoding="utf-8", newline="\n",
        )
        target_dir = stage / "target"
        cargo_log = stage / "cargo-build.log"
        # Only the explicit nightly measurement is a timed sample.
        compile_timeout = 1_800 if compile_probe else None
        progress("cargo")
        try:
            _run([str(native_tools["cargo"]), "build", "--offline", "--locked", "--release",
                  "--target", target, "--target-dir", str(target_dir), "--jobs", str(jobs),
                  "-p", "emulebb-daemon", "--bin", "emulebb-rust", "--message-format=json"],
                 cwd=rust, timeout=compile_timeout, log=cargo_log, openbsd_cargo=slug == "openbsd-arm64",
                 env=_build_environment(tools=native_tools, sources=sources, cargo_home=cargo_home,
                                        version=version, channel=channel, source=source, target=target))
        except RuntimeError as error:
            if isinstance(error.__cause__, subprocess.TimeoutExpired):
                diagnostic = f"cargo timeout\n{_cargo_timeout_progress(cargo_log)}"
            else:
                diagnostic = _cargo_failure_identity(cargo_log)
            raise RuntimeError(f"EMULEBB_BSD_NATIVE_DIAGNOSTIC {diagnostic}") from error
        executable = target_dir / target / "release/emulebb-rust"
        progress("identity")
        arch = slug.rsplit("-", 1)[1]
        identity = subprocess.check_output([str(executable), "--version"], text=True, timeout=30).strip()
        if identity != f"emulebb-rust {version} ({channel}; {arch}; {source})":
            raise RuntimeError("Native BSD daemon does not identify the selected release and platform")
        family = slug.rsplit("-", 1)[0]
        progress("abi")
        if family == "openbsd":
            libraries = openbsd_libraries(executable, machine)
        elif family == "dragonfly":
            libraries = audit_dragonfly_elf(executable)
        else:
            libraries = audit_netbsd_elf(executable, machine)
        if release._sha256(rust / "Cargo.lock") != cargo_lock:
            raise RuntimeError("Cargo.lock changed during the native build")
        progress("payload")
        with TemporaryDirectory(prefix=".bsd-native-output-", dir=destination.parent) as publication:
            result = Path(publication) / "result"
            inventory = _stage_payload(sources, webui, executable, result / "payload")
            expected_webui = {name: digest for name, digest in files.items() if name.startswith("webui/")}
            if ({name: digest for name, digest in inventory.items() if name.startswith("webui/")} != expected_webui
                    or inventory["emulebb-rust"] != _identity(executable)):
                raise RuntimeError("The staged BSD runtime differs from the verified daemon or frozen WebUI")
            receipt = result / "native-build.json"
            _write_json(receipt, {
                "schema": f"emulebb.rust.{family}-native-build/1", "status": "passed", "sourceDirty": False,
                "qualificationScope": "native-build", "buildExecution": "native", "source": materials,
                "version": version, "channel": channel, "osVersion": os_version, "platform": slug, "target": target,
                "sourceBundleSha256": expected_archive_sha256, "sourceBundleManifestSha256": expected_manifest_sha256,
                "producerSha256": bundle["producerSha256"],
                "toolchain": toolchain, "cargoLockSha256": cargo_lock, "webuiLockSha256": bundle["webuiLockSha256"],
                "daemonLibraries": libraries, "buildJobs": jobs, "files": inventory,
                **release._emulebb_rust_artifact_origin(),
            })
            release._write_sha256sums(result / "SHA256SUMS", (receipt,))
            if destination.exists():
                raise RuntimeError("BSD native output appeared during production")
            result.rename(destination)
    return destination


def _mapping(values: list[str], names: tuple[str, ...], convert) -> dict:
    fields = {}
    for value in values:
        name, delimiter, datum = value.partition("=")
        if not delimiter or name not in names or name in fields or not datum:
            raise ValueError(f"Select exactly one named value for {', '.join(names)}")
        fields[name] = convert(datum)
    if fields.keys() != set(names):
        raise ValueError(f"Select exactly one named value for {', '.join(names)}")
    return fields


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare", help="Prepare exact-source offline guest inputs on the host.")
    prepare.add_argument("--repository", action="append", required=True, metavar="MATERIAL=PATH")
    prepare.add_argument("--material-sha", action="append", required=True, metavar="MATERIAL=SHA")
    prepare.add_argument("--version", required=True)
    prepare.add_argument("--channel", choices=("development", "nightly", "stable"), required=True)
    toolchain = commands.add_parser("admit-toolchain", help="Verify the compiler and provisioned toolchain inputs in a BSD guest.")
    toolchain.add_argument("--rust-version", required=True)
    toolchain.add_argument("--material", action="append", required=True, nargs=3, metavar=("PATH", "ALGORITHM", "DIGEST"))
    build = commands.add_parser("build", help="Compile and audit the selected BSD payload inside the native guest.")
    for option in ("archive", "manifest", "toolchain-receipt", "scratch-root"):
        build.add_argument(f"--{option}", type=Path, required=True)
    for option in ("expected-archive-sha256", "expected-manifest-sha256", "expected-toolchain-sha256"):
        build.add_argument(f"--{option}", required=True)
    for command in (toolchain, build):
        command.add_argument("--tool", action="append", required=True, metavar="TOOL=PATH")
        command.add_argument("--slug", required=True, choices=PORTS)
    build.add_argument("--minimum-free-bytes", type=int, required=True)
    build.add_argument("--jobs", type=int, default=2)
    build.add_argument("--diagnostics", action="store_true", help="Report bounded native build stages.")
    build.add_argument("--compile-probe", action="store_true", help="Limit the OpenBSD ARM64 diagnostic Cargo run to 30 minutes.")
    for command in (prepare, toolchain, build):
        command.add_argument("--output-root", type=Path, required=True)
        command.add_argument("--destination", type=Path, required=True)
    arguments = vars(parser.parse_args())
    try:
        command = arguments.pop("command")
        if command == "prepare":
            arguments["repositories"] = _mapping(arguments.pop("repository"), bsd.SOURCES, Path)
            arguments["expected_materials"] = _mapping(arguments.pop("material_sha"), bsd.SOURCES, str)
            result = prepare_bsd_source_bundle(**arguments)
        else:
            arguments["tools"] = _mapping(arguments.pop("tool"), TOOLS, Path)
            if command == "admit-toolchain":
                arguments["materials"] = [(Path(path), algorithm, digest) for path, algorithm, digest in arguments.pop("material")]
                result = admit_bsd_toolchain(**arguments)
            else:
                if arguments.pop("diagnostics"):
                    arguments["progress"] = lambda stage: print(f"EMULEBB_BSD_NATIVE_STAGE {stage}", flush=True)
                result = build_bsd_payload(**arguments)
    except bsd.ElfAuditError as error:
        parser.exit(1, f"EMULEBB_BSD_NATIVE_DIAGNOSTIC abi {error}\n")
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(result)


if __name__ == "__main__":
    main()
