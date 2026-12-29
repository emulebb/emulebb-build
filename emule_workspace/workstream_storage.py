"""Read-only placement checks for lifecycle registrations and Rust stages."""

from __future__ import annotations

from pathlib import Path
import re
import stat

from . import storage
from . import rust_runtime_stage as stages
from .workstreams import _id, resolve_workstream


def _registration(root: Path, workspace: Path | str | None, name: str) -> dict | None:
    """Trust the configured workspace only, never a path supplied by a stale receipt."""
    if not workspace:
        return None
    try:
        receipt = storage._storage_path(root, root / "tmp/workstreams" / f"{_id(name)}.json")
        data = storage._json_object(receipt)
        if (not data or type(data.get("schema")) is not int or data.get("state") != "ready"
                or not isinstance(data.get("owner"), str) or not data["owner"].strip()):
            return None
        verified = resolve_workstream(Path(workspace), root, workstream_id=name)
        if verified == data and all(entry["branch"] == data["branch"] for entry in data["repositories"].values()):
            return data
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        pass
    return None


def _matches_stage(target: Path, owner: str, source: str) -> bool:
    """Verify the receipt and exact tree shape. Only the producer verifies bytes for retirement."""
    stages._target(target.name)
    if storage._redirected(target.lstat()) or not target.is_dir():
        return False
    data = storage._json_object(target / stages.RECEIPT)
    if (not data or data.get("schema") != stages.SCHEMA or data.get("workstream") != owner
            or not isinstance(data.get("stageRoot"), str) or Path(data["stageRoot"]) != target
            or data.get("target") != target.name
            or data.get("producerFlavor") not in ("fresh", "regular", "diagnostics")
            or not isinstance(data.get("source"), dict) or data["source"].get("path") != source
            or not isinstance(data["source"].get("revision"), str)
            or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", data["source"]["revision"])
            or not isinstance(data.get("files"), list)):
        return False

    # Never follow paths from the receipt. Walk the actual stage and compare names and sizes.
    suffix = ".exe" if "windows" in target.name else ""
    binaries = [f"bin/{name}{suffix}" for name in stages.BINARIES]
    required = {"fresh": binaries, "regular": binaries[:1], "diagnostics": binaries[1:2]}[data["producerFlavor"]]
    allowed = {*binaries, *(f"bin/{name}.pdb" for name in stages.BINARIES),
               *(f"bin/{name.replace('-', '_')}.pdb" for name in stages.BINARIES)}
    if "linux" in target.name:
        required = [*required, "bin/emulebb-profile-init"]
        allowed.add("bin/emulebb-profile-init")
    files = {}
    folders = set()
    pending = [target]
    while pending:
        for child in pending.pop().iterdir():
            info = child.lstat()
            if storage._redirected(info):
                return False
            relative = child.relative_to(target).as_posix()
            if stat.S_ISDIR(info.st_mode):
                if relative not in {"bin", "bin/webui"} and not relative.startswith("bin/webui/"):
                    return False
                folders.add(child)
                pending.append(child)
            elif not stat.S_ISREG(info.st_mode):
                return False
            elif relative != stages.RECEIPT:
                if relative not in allowed and not relative.startswith("bin/webui/"):
                    return False
                files[relative] = info.st_size
    if len(files) != len(data["files"]) or not {*required, "bin/webui/index.html"} <= files.keys():
        return False
    for row in data["files"]:
        if (not isinstance(row, dict) or not isinstance(row.get("path"), str)
                or type(row.get("size")) is not int or files.pop(row["path"], None) != row["size"]
                or not isinstance(row.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])):
            return False
        folders.difference_update((target / row["path"]).parents)
    return not folders


def workstream_drift(root: Path, family: Path, *, workspace: Path | str | None = None):
    """Report each unexpected path without adopting or removing any source or runtime."""
    directory = family / "workstreams"
    try:
        storage._storage_path(root, directory)
    except FileNotFoundError:
        return
    except (OSError, RuntimeError):
        yield str(directory)
        return
    if not directory.is_dir():
        yield str(directory)
        return
    for child in sorted(directory.iterdir()):
        if storage._redirected(child.lstat()):
            yield str(child)
            continue
        if family.name == "tmp":
            if child.name == ".lifecycle.lock" and child.is_file():
                continue
            if (child.suffix != ".json" or not child.is_file()
                    or not _registration(root, workspace, child.stem)):
                yield str(child)
            continue
        registration = _registration(root, workspace, child.name)
        entry = registration and registration["repositories"].get("emulebb-rust")
        runtime = child / "emulebb-rust"
        if (not entry or not child.is_dir() or set(child.iterdir()) != {runtime}
                or storage._redirected(runtime.lstat()) or not runtime.is_dir()):
            yield str(child)
            continue
        targets = sorted(runtime.iterdir())
        if not targets:
            yield str(runtime)
        for target in targets:
            try:
                if _matches_stage(target, child.name, entry["path"]):
                    continue
            except (OSError, RuntimeError, ValueError):
                pass
            yield str(target)
