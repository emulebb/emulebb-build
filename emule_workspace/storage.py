"""Bound workspace storage using only generated, disposable scratch."""

from __future__ import annotations

import csv
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import time
from uuid import uuid4

from .cleanup import CleanupFailedError, CleanupRunSummary
from .topology import write_json

GIB = 1024 ** 3
OUTPUT_CAP = 250 * GIB
FREE_FLOOR = 150 * GIB
SCRATCH_AGE = 72 * 3600
REPORT_AGE = 7 * 86400
HOLD = ".retain"
LEGACY_SCRATCH = re.compile(r"emulebb-(?:core|ed2k|rest|rust)-[\w-]+-(?P<pid>[1-9]\d{0,9})-(?P<stamp>\d{18,20})(?:-\d+)?")
RUN_ID = re.compile(r"\d{8}T\d{6}Z-[\w.-]+")
REPORT_SUITES = ("deterministic-two-client-transfer", "multi-client-p2p-matrix", "live-e2e-suite")
SHARED_TOOLS = {
    "node": "validation toolchain",
    "cargo-deny": "validation toolchain",
    "npm": "validation toolchain",
    "python": "workspace interpreter",
    "uv": "workspace interpreter manager",
    "shellcheck": "validation toolchain",
    "github-actions-runner": "runner service",
    "signing": "signing material",
}


@dataclass
class Usage:
    """Logical file sizes and scan coverage for one generated tree."""

    bytes: int = 0
    files: int = 0
    links: int = 0
    errors: int = 0
    newest: float = 0
    held: bool = False
    identity: tuple[int, int, int] | None = None


def _identity(info: os.stat_result) -> tuple[int, int, int]:
    return info.st_dev, info.st_ino, info.st_mtime_ns


def _retained(root: Path, path: Path) -> bool:
    """Honor holds on every managed parent, including the output root."""
    for parent in path.parents:
        if _held(parent):
            return True
        if parent == root:
            return False
    return True


def _redirected(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _native_tree(path: Path) -> str:
    """Preserve exact Windows names under a checked absolute root without resolving links."""
    target = str(path.absolute())
    if os.name == "nt" and not target.startswith("\\\\?\\"):
        target = "\\\\?\\UNC\\" + target[2:] if target.startswith("\\\\") else "\\\\?\\" + target
    return target


def _scan(path: Path, *, redirects: list[Path] | None = None, inventory: bool = False) -> Usage:
    """Measure logical bytes without following links or resolving every file."""

    try:
        info = path.lstat()
    except OSError:
        return Usage(errors=1)
    if _redirected(info) or not stat.S_ISDIR(info.st_mode):
        return Usage(errors=1)
    usage = Usage(identity=_identity(info))
    pending = [path]
    while pending:
        current = pending.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        # Ordinary Win32 paths could select a different sibling. Keep
                        # ambiguous names out of every cleanup admission and recheck.
                        if os.name == "nt" and not inventory and entry.name.endswith((" ", ".")):
                            usage.errors += 1
                            continue
                        info = entry.stat(follow_symlinks=False)
                        usage.newest = max(usage.newest, info.st_mtime)
                        usage.held |= entry.name.lower() == HOLD
                        if _redirected(info):
                            usage.links += 1
                            if redirects is not None:
                                redirects.append(Path(entry.path))
                        elif stat.S_ISDIR(info.st_mode):
                            pending.append(entry.path)
                        elif stat.S_ISREG(info.st_mode):
                            usage.bytes += info.st_size
                            usage.files += 1
                        else:
                            usage.errors += 1
                    except OSError:
                        usage.errors += 1
        except OSError:
            usage.errors += 1
    return usage


def _directory_usage(children: dict[str, Usage]) -> Usage:
    return Usage(
        bytes=sum(item.bytes for item in children.values()),
        files=sum(item.files for item in children.values()),
        links=sum(item.links for item in children.values()),
        errors=sum(item.errors for item in children.values()),
        newest=max((item.newest for item in children.values()), default=0),
        held=any(name.lower() == HOLD or item.held for name, item in children.items()),
    )


def _inventory(root: Path, *, measured: dict[str, dict[str, Usage] | None] | None = None) -> dict[str, Usage]:
    result = {}
    # Only the read-only inventory can account for an exact trailing dot or space.
    for child in Path(_native_tree(root)).iterdir():
        try:
            info = child.lstat()
            if _redirected(info):
                result[child.name] = Usage(links=1)
            elif stat.S_ISDIR(info.st_mode):
                children = measured.get(child.name) if measured else None
                result[child.name] = _directory_usage(children) if children is not None else _scan(child, inventory=True)
            elif stat.S_ISREG(info.st_mode):
                result[child.name] = Usage(bytes=info.st_size, files=1)
            else:
                result[child.name] = Usage(errors=1)
        except OSError:
            result[child.name] = Usage(errors=1)
    return result


def _subtree_usage(root: Path, name: str) -> dict[str, Usage] | None:
    try:
        directory = _storage_path(root, root / name)
        return _inventory(directory) if directory.is_dir() else None
    except (OSError, RuntimeError):
        return None


def _runtime_registration(root: Path, owner: str) -> str:
    try:
        directory = _storage_path(root, root / "tmp" / "workstreams")
        receipt = _storage_path(root, directory / f"{owner}.json")
    except FileNotFoundError:
        return "absent"
    except (OSError, RuntimeError):
        return "unverified"
    record = _json_object(receipt)
    if (record is not None and type(record.get("schema")) is int and record["schema"] == 1
            and record.get("id") == owner and isinstance(record.get("repositories"), dict)
            and "emulebb-rust" in record["repositories"]):
        return "registered"
    return "unverified"


def _runtime_tool_row(root: Path, owner: str, target: Path, registration: str) -> dict:
    from .rust_runtime_stage import RECEIPT, _owned_stage, _target

    row = {"path": target.relative_to(root).as_posix(), "disposition": "preserved",
           "registration": registration,
           "reason": "unverified-runtime-stage"}
    try:
        _storage_path(root, target)
        _target(target.name)
        receipt = _storage_path(root, target / RECEIPT)
        recorded = _json_object(receipt)
        if recorded is None or _owned_stage(target, workstream=owner, target=target.name) != recorded:
            return row
        raw = receipt.read_bytes()
        source = recorded.get("source")
        revision = source.get("revision") if isinstance(source, dict) else None
        if (len(raw) > 16 * 1024**2 or json.loads(raw) != recorded or not isinstance(revision, str)
                or re.fullmatch(r"[0-9a-f]{40}", revision) is None):
            return row
    except (OSError, RuntimeError, ValueError):
        return row
    # WHY: a receipt proves payload ownership, not that a detached process or
    # old qualification no longer needs the bundle. Only explicit workstream
    # retirement may invalidate that ownership under its existing checks.
    return {**row, "reason": "explicit-runtime-retirement-required", "revision": revision,
            "receiptSha256": hashlib.sha256(raw).hexdigest(),
            "payloadBytes": sum(member["size"] for member in recorded["files"])}


def _tool_inventory(root: Path, usage: dict[str, Usage] | None) -> dict:
    """Describe retained tools without treating timestamps as ownership."""
    if usage is None:
        return {"state": "unavailable", "families": {}, "managedRuntimeStages": []}
    families = {}
    for name, item in sorted(usage.items()):
        reason = "unclassified-ownership"
        if item.links or item.errors:
            reason = "redirected-or-unreadable"
        elif item.held:
            reason = "retention-marker"
        elif name in SHARED_TOOLS:
            reason = SHARED_TOOLS[name]
        elif name == "workstreams":
            reason = "workstream-owned-runtime"
        families[name] = {**asdict(item), "disposition": "preserved", "reason": reason}
    stages = []
    try:
        runtime = _storage_path(root, root / "tools" / "workstreams")
    except (OSError, RuntimeError):
        return {"state": "observed", "families": families, "managedRuntimeStages": stages}
    for owner, _ in sorted(_directories(runtime)):
        try:
            namespace = _storage_path(root, owner / "emulebb-rust")
            targets = sorted(namespace.iterdir())
        except (OSError, RuntimeError):
            continue
        registration = _runtime_registration(root, owner.name)
        for target in targets:
            stages.append(_runtime_tool_row(root, owner.name, target, registration))
    return {"state": "observed", "families": families, "managedRuntimeStages": stages}


def _storage_path(root: Path, path: Path) -> Path:
    root = root.absolute()
    path = path.absolute()
    if not path.is_relative_to(root) or path == root or ".." in path.relative_to(root).parts:
        raise RuntimeError("Storage path escapes its managed boundary")
    for parent in (path, *path.parents):
        if _redirected(parent.lstat()):
            raise RuntimeError(f"Redirected storage path: {parent}")
        if parent == root:
            if path.resolve(strict=True) != path:
                raise RuntimeError(f"Storage path resolves through a redirect: {path}")
            return path
    raise RuntimeError("Storage path escapes its managed boundary")


def _fixture_links(path: Path) -> dict[tuple[int, int], int]:
    """Count identities inside one owned check tree without following reparse points."""
    found = {}
    pending = [Path(_native_tree(path))]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
                if _redirected(info):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    pending.append(entry.path)
                elif stat.S_ISREG(info.st_mode):
                    native = os.lstat(entry.path)
                    if native.st_nlink > 1:
                        key = (native.st_dev, native.st_ino)
                        found[key] = found.get(key, 0) + 1
    return found


def remove_storage_tree(root: Path, path: Path) -> None:
    """Remove an owned tree with verified boundaries and no link traversal."""

    safe = _storage_path(root, path)
    if not safe.is_dir():
        raise RuntimeError(f"Storage tree is not a directory: {safe}")
    # WHY: modern shutil.rmtree unlinks a nested Windows junction without traversing its target.
    target = _native_tree(safe)
    links = None

    def retry_fixture_unlink(function, name, error):
        nonlocal links
        # WHY: git clones used by one check share read-only objects. Never alter
        # attributes unless every link belongs to that exact disposable run.
        if (os.name != "nt" or function is not os.unlink or not isinstance(error, PermissionError)
                or not safe.is_relative_to(root / "tmp")):
            raise error
        info = os.lstat(name)
        if (_redirected(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink < 1
                or not info.st_file_attributes & stat.FILE_ATTRIBUTE_READONLY):
            raise error
        if info.st_nlink > 1:
            if safe.parent != root / "tmp/local-check" or not info.st_ino:
                raise error
            if links is None:
                links = _fixture_links(Path(target))
            if links.get((info.st_dev, info.st_ino)) != info.st_nlink:
                raise error
        os.chmod(name, stat.S_IWRITE)
        os.unlink(name)

    shutil.rmtree(target, onexc=retry_fixture_unlink)


def _directories(path: Path):
    try:
        with os.scandir(path) as entries:
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISDIR(info.st_mode) and not _redirected(info):
                    yield Path(entry.path), info
    except OSError:
        return


def _running_pids() -> set[int]:
    if os.name == "nt":
        snapshot = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], check=True, capture_output=True, text=True, timeout=20)
        return {int(row[1]) for row in csv.reader(snapshot.stdout.splitlines()) if len(row) >= 2 and row[1].isdigit()}
    snapshot = subprocess.run(["ps", "-e", "-o", "pid="], check=True, capture_output=True, text=True, timeout=20)
    return {int(line.strip()) for line in snapshot.stdout.splitlines() if line.strip().isdigit()}


def _json_object(path: Path) -> dict | None:
    try:
        info = path.lstat()
        if _redirected(info) or not stat.S_ISREG(info.st_mode) or info.st_size > 16 * 1024**2:
            return None
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else None
    except (OSError, ValueError):
        return None


def _held(path: Path) -> bool:
    try:
        (path / HOLD).lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _scratch_roots(root: Path, cutoff: float, pids: set[int]):
    for parent_name in ("emulebb-rust-tests", "rust-unit"):
        parent = root / "tmp" / parent_name
        try:
            _storage_path(root, parent)
        except (OSError, RuntimeError):
            continue
        if _held(parent) or _retained(root, parent):
            continue
        for path, info in _directories(parent):
            if info.st_mtime >= cutoff:
                continue
            if parent_name == "emulebb-rust-tests":
                match = LEGACY_SCRATCH.fullmatch(path.name)
                if match is None or int(match["pid"]) in pids or int(match["stamp"]) / 1e9 >= cutoff:
                    continue
            else:
                if re.fullmatch(r"[0-9a-f]{32}", path.name) is None:
                    continue
                marker = path / ".run.json"
                # WHY: an interrupted setup can leave a UUID directory before
                # the producer records ownership. A name alone proves nothing.
                record = _json_object(marker)
                if record is None or record.get("status") not in {"running", "failed"}:
                    continue
                pid = record.get("pid")
                if type(pid) is not int or pid < 1 or (record["status"] == "running" and pid in pids):
                    continue
            usage = _scan(path)
            yield path, usage, usage.newest < cutoff and not (usage.errors or usage.links or usage.held)


def _fixture_junction(parent: Path, link: Path) -> bool:
    """Recognize only test-owned sibling aliases. Read the substitution path without following it."""
    if os.name != "nt" or not link.is_junction() or not link.is_relative_to(parent):
        return False
    target = Path(str(link.readlink()).removeprefix("\\\\?\\"))
    parts = link.relative_to(parent).parts
    if not parts or not parts[0].startswith("test_"):
        return False
    if (parts[0].startswith("test_ancestor_redirected_after") and len(parts) == 8
            and parts[1:6] == ("output", "tools", "workstreams", "sample", "emulebb-rust")
            and parts[-1] == "bin"):
        # Workstream retirement deliberately replaces bin with a link to
        # output/foreign under the very same synthetic output directory.
        if target != parent / parts[0] / "output/foreign":
            return False
    elif len(parts) != 2 or target.parent != link.parent or (link.name, target.name) not in {
        ("alias", "actual media"), ("alias", "replacement"), ("canonical", "vanished-target")
    }:
        return False
    if not os.path.lexists(target):
        return True
    info = target.lstat()
    return stat.S_ISDIR(info.st_mode) and not _redirected(info)


def _pytest_current(link: Path, target: Path, *, allow_missing: bool) -> bool:
    """Match pytest's current link only to a numbered physical sibling."""
    prefix = link.name.removesuffix("current")
    if (not link.name.endswith("current") or target.parent != link.parent
            or not target.name.startswith(prefix) or not target.name[len(prefix):].isdigit()):
        return False
    try:
        info = target.lstat()
    except FileNotFoundError:
        return allow_missing
    return stat.S_ISDIR(info.st_mode) and not _redirected(info)


def _schema_preflight_current(run: Path, link: Path, target: Path) -> bool:
    # The Harness runs the schema test separately before its regular suites.
    # Its second pytest root needs no nested links or fixture junctions.
    from .artifact_receipts import local_check_receipt

    if (run.parent.name != "local-check" or run.parent.parent.name != "tmp"
            or not link.name.startswith("test_") or _redirected(link.parent.lstat())
            or not _pytest_current(link, target, allow_missing=False)):
        return False
    try:
        row = local_check_receipt(run.parents[2], run)
    except ValueError:
        return False
    return row["repo"] == "emulebb-build-tests" and row["state"] != "running"


def _check_usage(path: Path, *, direct_pytest=False) -> Usage | None:
    redirects = []
    usage = _scan(path, redirects=redirects)
    if usage.errors or usage.held:
        return None
    if usage.links:
        # Some tests deliberately create symlinks to other synthetic inputs.
        # Only admit those inside a receipt-owned pytest run. Never resolve
        # through a link. Restrict junctions to documented sibling fixtures.
        parent = path if direct_pytest else path / "pytest"
        if not parent.exists() or _redirected(parent.lstat()):
            return None
        links = 0
        for link in redirects:
            if not direct_pytest and _fixture_junction(parent, link):
                links += 1
                continue
            schema = not direct_pytest and link.parent == path / "pytest-schema"
            if not link.is_symlink() or (not schema and not link.is_relative_to(parent)):
                return None
            target = link.readlink()
            if os.name == "nt" and target.is_absolute():
                # WHY: readlink returns the Win32 substitution path even when pytest
                # created the sibling using a normal drive-qualified path.
                target = Path(str(target).removeprefix("\\\\?\\"))
            if not target.is_absolute():
                target = link.parent / target
            if schema:
                if not _schema_preflight_current(path, link, target):
                    return None
                links += 1
                continue
            if not target.is_relative_to(parent) or target == parent:
                return None
            if link.parent != parent:
                if direct_pytest or not link.relative_to(parent).parts[0].startswith("test_"):
                    return None
                current = parent
                parts = target.relative_to(parent).parts
                for index, part in enumerate(parts):
                    # Native source fixtures use sibling-relative file links.
                    # Check every hop before folding a parent component.
                    if part == "..":
                        if current == parent:
                            return None
                        current = current.parent
                        continue
                    current /= part
                    if not os.path.lexists(current) or not _redirected(current.lstat()):
                        continue
                    if current not in redirects or not current.is_symlink():
                        return None
                    # Terminal links (including deliberate cycles) have their own
                    # check. An intermediate link must name a direct physical
                    # directory inside the same fixture. Never fold .. over it.
                    if index + 1 == len(parts):
                        continue
                    physical = Path(str(current.readlink()).removeprefix("\\\\?\\"))
                    if not physical.is_absolute():
                        physical = current.parent / physical
                    fixture = parent / link.relative_to(parent).parts[0]
                    if not physical.is_relative_to(fixture) or ".." in physical.parts:
                        return None
                    current = fixture
                    for name in physical.relative_to(fixture).parts:
                        current /= name
                        if not os.path.lexists(current):
                            return None
                        info = current.lstat()
                        if not stat.S_ISDIR(info.st_mode) or _redirected(info):
                            return None
                if current == parent:
                    return None
                links += 1
            elif _pytest_current(link, target, allow_missing=True):
                links += 1
        if links != usage.links:
            return None
    return usage


def discard_check_scratch(root: Path, path: Path, *, owner: str | None = None) -> None:
    """Discard only this process's successful local check after its receipts are durable."""
    from .artifact_receipts import RECEIPT, local_check_receipt

    if path.parent != root / "tmp/local-check" or not re.fullmatch(r"\d{8}T\d{6}Z-[a-f0-9]{8}", path.name):
        raise ValueError("Unexpected check scratch identity")
    _storage_path(root, path)
    if any(_held(p) for p in (root, path.parent.parent, path.parent)) or not _check_usage(path):
        return
    if owner is not None or os.path.lexists(path / RECEIPT):
        row = local_check_receipt(root, path)
        if row["owner"] != owner or row["pid"] != os.getpid() or row["state"] != "passed":
            raise ValueError(f"Local check scratch has no matching successful owner: {path}")
        if _held(root / row["reports"]):
            return
    remove_storage_tree(root, path)


def _passed_result(path: Path, suite: str) -> dict | None:
    result = _json_object(path / f"{suite}-result.json")
    if result and result.get("suite") == suite and result.get("status") == "passed" and not _held(path):
        return result
    return None


def _transfer_runs(path: Path, suite: str):
    if suite == "deterministic-two-client-transfer":
        yield path
    elif suite == "multi-client-p2p-matrix":
        for child, _info in _directories(path):
            if child.name in {"a7", "e4", "h2"}:
                yield child
    else:
        for child, _info in _directories(path):
            if child.name in REPORT_SUITES[:2] and _passed_result(child, child.name):
                yield from _transfer_runs(child, child.name)


def _report_payloads(root: Path, cutoff: float):
    for suite in REPORT_SUITES:
        family = root / "reports" / suite
        try:
            _storage_path(root, family)
        except (OSError, RuntimeError):
            continue
        if _held(family) or _retained(root, family):
            continue
        runs = sorted(((path, info) for path, info in _directories(family)
                       if RUN_ID.fullmatch(path.name)), key=lambda item: item[0].name, reverse=True)
        # Count held runs among the newest completed runs without making them eligible.
        completed = 0
        for path, info in runs:
            receipt = path / f"{suite}-result.json"
            result = _json_object(receipt)
            if not result or result.get("suite") != suite or result.get("status") not in {"passed", "failed"}:
                continue
            completed += 1
            if completed <= 2 or result["status"] != "passed" or info.st_mtime >= cutoff or _held(path):
                continue
            try:
                if receipt.lstat().st_mtime >= cutoff:
                    continue
            except OSError:
                continue
            run_usage = None
            for transfer in _transfer_runs(path, suite):
                result = _passed_result(transfer, REPORT_SUITES[0])
                fixture = result.get("fixture") if result else None
                name = fixture.get("name") if isinstance(fixture, dict) else None
                if not isinstance(name, str) or re.fullmatch(r"deterministic[\w.-]*\.bin", name) is None:
                    continue
                parent = transfer / "client2-shared"
                target = parent / name
                try:
                    _storage_path(root, target)
                    payload = target.lstat()
                except (OSError, RuntimeError):
                    continue
                if (not _held(parent) and stat.S_ISREG(payload.st_mode)
                        and payload.st_size == fixture.get("size") and payload.st_mtime < cutoff):
                    if run_usage is None:
                        run_usage = _scan(path)
                    if run_usage.held or run_usage.errors or run_usage.links or run_usage.newest >= cutoff:
                        break
                    digest = fixture.get("sha256")
                    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None:
                        continue
                    try:
                        with target.open("rb") as stream:
                            if hashlib.file_digest(stream, "sha256").hexdigest() != digest.lower():
                                continue
                    except OSError:
                        continue
                    yield target, Usage(bytes=payload.st_size, files=1, identity=_identity(payload)), True


def _remove_unchanged(root: Path, path: Path, usage: Usage, *, tree: bool) -> bool:
    """Recheck identity and retention at the destructive boundary."""
    checked = _storage_path(root, path)
    info = checked.lstat()
    if (not info.st_ino or usage.identity != _identity(info) or _retained(root, checked)
            or usage.errors or usage.held or usage.links):
        return False
    if tree:
        if usage != _scan(checked):
            return False
        remove_storage_tree(root, checked)
    else:
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or usage.bytes != info.st_size:
            return False
        checked.unlink()
    return True


def _over_budget(usage: dict[str, Usage], free: int) -> bool:
    return sum(item.bytes for item in usage.values()) > OUTPUT_CAP or free < FREE_FLOOR


def maintain_storage(root: Path, *, apply: bool) -> CleanupRunSummary:
    """Inventory output and optionally remove stale scratch under the caller's lock."""

    root = root.absolute()
    if root.resolve(strict=True) != root or _redirected(root.lstat()):
        raise RuntimeError("Storage output root must be a direct filesystem path.")
    measured = {name: _subtree_usage(root, name) for name in ("reports", "tools")}
    before = _inventory(root, measured=measured)
    retained_tools = _tool_inventory(root, measured["tools"])
    free_before = shutil.disk_usage(root).free
    required = _over_budget(before, free_before)
    print(f"Storage baseline: {sum(item.bytes for item in before.values())/GIB:.2f} GiB logical, "
          f"{free_before/GIB:.2f} GiB free", flush=True)
    reports = root / "reports"
    for directory in (reports, reports / "storage"):
        try:
            _storage_path(root, directory)
        except FileNotFoundError:
            directory.mkdir()
    receipt = reports / "storage" / f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid4().hex[:8]}"
    receipt.mkdir()
    counts = {name: {"items": 0, "bytes": 0, "files": 0, "removed": 0, "skipped": 0, "failed": 0}
              for name in ("rust-test-scratch", "harness-fixtures")}
    now = time.time()
    pid_error = ""
    with gzip.open(receipt / "candidates.jsonl.gz", "wt", encoding="utf-8", newline="\n") as log:
        if required:
            try:
                pids = _running_pids()
                if not pids:
                    raise RuntimeError("process inventory was empty")
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                # Without process information legacy test scratch may still be in use.
                pids = None
                pid_error = str(exc)
            categories = (
                ("rust-test-scratch", () if pids is None else _scratch_roots(root, now - SCRATCH_AGE, pids)),
                ("harness-fixtures", _report_payloads(root, now - REPORT_AGE)),
            )
            for name, candidates in categories:
                category = counts[name]
                for path, usage, eligible in candidates:
                    row = {"path": str(path.relative_to(root)), "bytes": usage.bytes, "category": name}
                    if not eligible:
                        status = "skipped"
                        row.update(links=usage.links, errors=usage.errors, retained=usage.held)
                    else:
                        category["items"] += 1
                        category["bytes"] += usage.bytes
                        category["files"] += usage.files
                        status = "planned"
                        if apply:
                            try:
                                if _remove_unchanged(root, path, usage, tree=name == "rust-test-scratch"):
                                    status = "removed"
                                else:
                                    status = "skipped"
                                    row["reason"] = "changed or retained since inspection"
                            except (OSError, RuntimeError) as exc:
                                status = "failed"
                                row["error"] = str(exc)
                    if status != "planned":
                        category[status] += 1
                    if status == "removed" and category["removed"] % 25_000 == 0:
                        print(f"  {name}: {category['removed']} removed so far", flush=True)
                    log.write(json.dumps({**row, "status": status}) + "\n")
    changed = any(item["removed"] or item["failed"] for item in counts.values())
    after = _inventory(root, measured={"tools": measured["tools"]}) if changed else before
    free_after = shutil.disk_usage(root).free
    failures = sum(item["failed"] for item in counts.values())
    total = sum(item.bytes for item in after.values())
    remaining = _over_budget(after, free_after)
    report_families = {
        name: {**asdict(item), "classification": ("verified-fixtures-only" if name in REPORT_SUITES
                                                   else "evidence-or-unclassified")}
        for name, item in sorted((measured["reports"] or {}).items())
    }
    write_json(receipt / "results.json", {
        "profile": "storage", "apply": apply, "outputCapBytes": OUTPUT_CAP, "freeFloorBytes": FREE_FLOOR,
        "before": {name: asdict(item) for name, item in before.items()},
        "after": {name: asdict(item) for name, item in after.items()},
        "freeBeforeBytes": free_before, "freeAfterBytes": free_after, "overBudget": remaining,
        "categories": counts, "processInventoryError": pid_error, "retainedTools": retained_tools,
        "reportInventory": {"families": report_families,
                            "verifiedRepeatablePayloadBytes": counts["harness-fixtures"]["bytes"]},
    })
    print(f"Storage {'apply' if apply else 'preview'} · {total/GIB:.2f} GiB logical · {free_after/GIB:.2f} GiB free")
    print(f"Free space change: {(free_after-free_before)/GIB:+.2f} GiB")
    print(f"Inventory skipped {sum(item.links for item in after.values())} redirects "
          f"and encountered {sum(item.errors for item in after.values())} read errors.")
    for name, values in counts.items():
        print(f"  {name}: {values['items']} eligible ({values['bytes']/GIB:.2f} GiB), "
              f"{values['removed']} removed, {values['skipped']} skipped, {values['failed']} failed")
    if remaining:
        print(f"Storage remains over budget ({OUTPUT_CAP/GIB:g} GiB cap or {FREE_FLOOR/GIB:g} GiB free floor).")
        for name, values in sorted(after.items(), key=lambda entry: entry[1].bytes, reverse=True)[:5]:
            print(f"  {name}: {values.bytes/GIB:.2f} GiB")
        if report_families:
            print("Largest baseline report families:")
            for name, values in sorted(report_families.items(),
                                       key=lambda entry: entry[1]["bytes"], reverse=True)[:5]:
                print(f"  reports/{name}: {values['bytes']/GIB:.2f} GiB ({values['classification']})")
    print(f"Storage report: {receipt / 'results.json'}")
    status = "failed" if failures or pid_error else ("passed" if apply else "planned")
    summary = CleanupRunSummary("storage", apply, status, sum(item["items"] for item in counts.values()),
                                sum(item["bytes"] for item in counts.values()),
                                sum(item["files"] for item in counts.values()), counts,
                                pid_error or (f"{failures} storage deletions failed" if failures else ""))
    if status == "failed":
        raise CleanupFailedError(summary)
    return summary
