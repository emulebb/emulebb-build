"""Report shared tool versions. Only a proven, superseded native uv pair may be retired."""
from __future__ import annotations

from contextlib import nullcontext
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

import psutil

from . import python_runtime as runtime, storage
from .workstream_storage import _registration
from .workstreams import _git, workspace_lifecycle_guard


_UV = "emule_workspace/release_assets/python/uv.json"
_VERSION = re.compile(r"\d+\.\d+\.\d+")
_FAMILIES = ("uv", "node", "npm", "cargo-deny", "shellcheck", "python")


def _children(root: Path, folder: Path) -> list[Path]:
    """Read one direct level without following a redirected parent."""
    try:
        return sorted(storage._storage_path(root, folder).iterdir())
    except FileNotFoundError:
        return []


def _pins(workspace: Path, output: Path) -> dict[str, list[str]]:
    """Account for both canonical sources and every registered companion checkout."""
    if output.is_relative_to(workspace) or workspace.is_relative_to(output):
        raise ValueError("Workspace and output must be separate")
    registry = _children(output, output / "tmp/workstreams")
    agents = _children(workspace, workspace / "workspaces/agents")
    receipts = {path.name for path in registry if path.name != ".lifecycle.lock"}
    if receipts != {f"{agent.name}.json" for agent in agents}:
        raise ValueError("Workstream directories and registrations disagree")
    sources = {name: {workspace / "repos" / name} for name in ("emulebb-build", "emulebb-rust")}
    for agent in agents:
        registration = _registration(output, workspace, agent.name)
        if not registration or storage._redirected(agent.lstat()):
            raise ValueError("Unverified workstream registration")
        for name, repos in sources.items():
            if entry := registration["repositories"].get(name):
                repos.add(Path(entry["path"]))
    pins = {family: set() for family in (*_FAMILIES, "go")}
    for builder in sources["emulebb-build"]:
        pins["uv"].add(storage._json_object(storage._storage_path(workspace, builder / _UV))["version"])
        pins["python"].add(storage._storage_path(workspace, builder / ".python-version").read_text().strip())
    for rust in sources["emulebb-rust"]:
        manifest = storage._json_object(storage._storage_path(workspace, rust / "tools/ci-toolchain.json"))
        for family in ("node", "npm", "cargo-deny", "python", "go"):
            pins[family].add(manifest[family.replace("-", "_")])
        pins["shellcheck"].add(manifest["shellcheck"]["version"])
    if any(not _VERSION.fullmatch(version) for versions in pins.values() for version in versions):
        raise ValueError("Invalid tool pin")
    return {name: sorted(versions) for name, versions in pins.items()}


def _consumers() -> set[str]:
    """Keep process details private. An incomplete snapshot cannot authorize retirement."""
    if os.name == "nt":
        # psutil can return an empty name for protected Windows processes.
        result = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, check=True,
                                text=True, timeout=20)
        rows = list(csv.reader(result.stdout.splitlines()))
        if any(len(row) < 2 or not row[1].isdigit() for row in rows):
            raise RuntimeError("Incomplete process snapshot")
        names = [row[0] for row in rows]
    else:
        names = [process.info["name"] for process in psutil.process_iter(["name"])]
    if not names or not all(names):
        raise RuntimeError("Incomplete process snapshot")
    return {name.lower().removesuffix(".exe") for name in names}


def _historical_digest(workspace: Path, version: str, host: str) -> str:
    """Use only locally reviewed Builder history, never a checksum beside a download."""
    builder = workspace / "repos/emulebb-build"
    commits = _git(builder, "log", "-32", "--format=%H", "HEAD", "--", _UV).splitlines()
    for commit in commits:
        pin = json.loads(_git(builder, "show", f"{commit}:{_UV}"))
        if pin["version"] == version:
            return pin["sha256"][host]
    raise ValueError("Missing historical uv pin")


def _verified_pair(workspace: Path, output: Path, install: Path) -> tuple[Path, Path]:
    """Require exactly the native executable and cached download produced by ensure_uv."""
    host = runtime.host_target()
    cache = output / "cache/workspace-python" / install.name
    binary = install / host / ("uv.exe" if os.name == "nt" else "uv")
    archive = cache / (f"uv-{host}." + ("zip" if os.name == "nt" else "tar.gz"))
    for path in (binary, archive):
        info = storage._storage_path(output, path).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 128 * 1024**2:
            raise ValueError("Not an owned uv file")
        for parent in path.parents:
            if storage._held(parent):
                raise ValueError("Retained uv path")
            if parent == output:
                break
    if (list(install.iterdir()) != [binary.parent] or list(binary.parent.iterdir()) != [binary]
            or list(cache.iterdir()) != [archive]):
        raise ValueError("Unexpected files in uv installation")
    if runtime.sha256(archive) != _historical_digest(workspace, install.name, host):
        raise ValueError("Unverified uv archive")
    if runtime.sha256(binary) != hashlib.sha256(runtime._uv_binary(archive, binary.name)).hexdigest():
        raise ValueError("Unverified uv executable")
    return binary, archive


def _uv_in_use(install: Path, consumers: set[str]) -> bool:
    if {"uv", "uvx"} & consumers:
        return True
    return any(path.resolve().is_relative_to(install) for path in (
        Path(sys.executable), Path.cwd(), *(Path(p) for p in os.get_exec_path() if p)
    ))


def _replacement(workspace: Path, output: Path, versions: list[str], retiring: Path) -> None:
    """Require a working verified replacement and no scheduled consumer of the old path."""
    if os.name == "nt":
        tasks = subprocess.run(["schtasks.exe", "/Query", "/FO", "CSV", "/V"],
                               capture_output=True, check=True, timeout=30)
        if not tasks.stdout.strip() or tasks.stderr.strip():
            raise ValueError("Incomplete task inventory")
        bindings = tasks.stdout.decode("oem").replace("/", "\\").casefold()
        if str(retiring.relative_to(output)).casefold() in bindings:
            raise ValueError("Scheduled uv consumer")
    for version in versions:
        binary, _ = _verified_pair(workspace, output, output / "tools/uv" / version)
        actual = subprocess.check_output([str(binary), "--version"], text=True, timeout=30)
        if actual.split()[:2] != ["uv", version]:
            raise ValueError("Replacement uv version mismatch")


def _installations(output: Path):
    """Leave all non-versioned families and opaque SDKs closed."""
    for folder in _children(output, output / "tools"):
        if folder.name not in _FAMILIES or storage._redirected(folder.lstat()) or not folder.is_dir():
            yield folder, folder.name, None
        elif folder.name == "python":
            for base in _children(output, folder / "managed"):
                match = re.fullmatch(r"cpython-(\d+\.\d+\.\d+)-.+", base.name)
                if match:
                    yield base, "python", match[1]
            for host in _children(output, folder / "workspace"):
                for version in _children(output, host):
                    yield version, "python", version.name
        else:
            for item in _children(output, folder):
                yield item, folder.name, item.name


def inspect_tools(layout, *, retire: str | None = None) -> dict:
    """Report by default. An exact apply request also needs the caller's workspace lock."""
    workspace, output = layout.emule_workspace_root, layout.output_root
    blockers, items = [], []
    guard = workspace_lifecycle_guard(workspace, output) if retire is not None else nullcontext()
    with guard:
        try:
            pins = _pins(workspace, output)
            installed = list(_installations(output))
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
            if retire is not None:
                raise ValueError("Tool inventory is incomplete. Retirement blocked.") from error
            return {"pins": {}, "items": [], "blockers": ["Incomplete pin, workstream or tool inventory"]}
        try:
            consumers = _consumers()
        except (OSError, RuntimeError, ValueError, psutil.Error, csv.Error, subprocess.SubprocessError):
            blockers.append("Incomplete process inventory")
            consumers = set()
        selected = None
        for path, family, version in installed:
            key = path.relative_to(output).as_posix()
            row = {"path": key, "status": "preserved", "reason": "opaque or separately managed"}
            items.append(row)
            if (not version or not _VERSION.fullmatch(version)
                    or storage._redirected(path.lstat()) or not path.is_dir()):
                continue
            if version in pins[family]:
                row.update(status="active", reason="current pin")
            elif not all(tuple(map(int, version.split("."))) < tuple(map(int, pin.split("."))) for pin in pins[family]):
                row.update(status="review", reason="unknown version")
            elif family != "uv":
                row.update(status="review", reason="superseded, producer-managed retirement required")
            elif blockers or _uv_in_use(path, consumers):
                row.update(reason="uv consumer or active path")
            else:
                try:
                    _verified_pair(workspace, output, path)
                    _replacement(workspace, output, pins[family], path)
                except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
                    row.update(reason="incomplete ownership proof or retention marker")
                    continue
                row.update(status="eligible", reason="verified superseded uv and cached archive")
                if key == retire:
                    selected = (path, row)
        if retire is not None:
            if not selected:
                raise ValueError("Select one eligible tools/uv/<version> installation")
            path, row = selected
            if _pins(workspace, output) != pins:
                raise ValueError("Tool pins changed")
            binary, archive = _verified_pair(workspace, output, path)
            _replacement(workspace, output, pins["uv"], path)
            if _uv_in_use(path, _consumers()):
                raise ValueError("Tool pins or consumers changed")
            binary.unlink()
            binary.parent.rmdir()
            path.rmdir()
            archive.unlink()
            archive.parent.rmdir()
            row.update(status="retired", reason="verified installation and cached archive removed")
    return {"pins": pins, "items": items, "blockers": blockers}
