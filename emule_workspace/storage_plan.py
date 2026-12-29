"""Local output placement, explicit cold cache retirement and daily maintenance."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import time
from uuid import uuid4

from . import storage as s
from . import storage_review
from .config import canonical_cargo_target
from .workstream_storage import workstream_drift as _workstream_drift
from .rust_source_cache import RECEIPT, SCHEMA

INVENTORY = Path("workspaces/.local/vm-lab/vm-io-volumes.local.json")
PIN_FOLDERS = {"android-tool-inputs", "android-emulator-inputs", "android-emulator-authoring"}
VOLUME_FOLDERS = {
    "emulebb-lab": {"media", "bases", "runs"},
    "emulebb-cache": PIN_FOLDERS,
    "emulebb-archive": {"archives", "reports", "tmp", "tools"},
}

DAY = 86400
CROSS = re.compile(r"target-(?:android(?:-apk)?|linux-(?:gnu|musl)-(?:amd64|arm64))-uid-\d+-gid-\d+")
ROLE = {"archiveVolume": ("EMULEBB_ARCHIVE_ROOT", "emulebb-archive"),
        "cacheVolume": ("EMULEBB_COLD_CACHE_ROOT", "emulebb-cache")}


def _direct(path: Path) -> Path:
    if not path.is_absolute() or not path.is_dir() or path.resolve(strict=True) != path or s._redirected(path.lstat()):
        raise ValueError(f"Expected an existing direct directory: {path}")
    return path


def _configured_role() -> bool:
    if any(name in os.environ for name, _ in ROLE.values()):
        return True
    if os.name == "nt":
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            for name, _ in ROLE.values():
                try:
                    winreg.QueryValueEx(key, name)
                except FileNotFoundError:
                    continue
                return True
    return False


def managed_storage(workspace: Path | None) -> bool:
    """A stale process or missing inventory must never silently select local SSD pins."""
    if workspace is not None:
        path = workspace / INVENTORY
        if os.path.lexists(path):
            if not s._storage_path(workspace, path).is_file():
                raise ValueError("Invalid local placement inventory")
            inventory = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(inventory, dict):
                raise ValueError("Invalid local placement inventory")
            if "storage" in inventory:
                return True
    if _configured_role():
        raise ValueError("Storage variables require a local placement inventory")
    return False


def placement(layout):
    """Bind inherited paths, VM roots and volume GUIDs before any writes."""
    harness = _direct(layout.tests_repo_root)
    sys.path.insert(0, str(harness))
    try:
        from emule_test_harness import vm_lab_inventory as lab
        from emule_test_harness import mechanical_guest_volume as guest
        from emule_test_harness import rust_shared_library_storage as disks
        for module in (lab, guest, disks):
            if not Path(module.__file__).resolve().is_relative_to(harness):
                raise ValueError("Wrong Harness checkout for storage placement")
    finally:
        sys.path.pop(0)
    workspace = _direct(layout.emule_workspace_root)
    root = _direct(layout.output_root)
    doc = lab.load_inventory(workspace)
    plan = doc["storage"]
    if (plan["schema"] != "emulebb.storage/1" or doc["maxIoHeavyOperationsPerPhysicalDisk"] != 1
            or doc["crossDiskCopiesReserveBoth"] is not True or not 10 <= plan["reservePercent"] < 100):
        raise ValueError("Unsupported local storage inventory")
    limits = plan["limitsGiB"]
    if not 150 <= limits["critical"] < limits["aggressive"] < limits["maintenance"] < limits["target"]:
        raise ValueError("Invalid storage thresholds")
    env = plan["environment"]
    for name, value in env.items():
        if name in os.environ and Path(os.environ[name]) != Path(value):
            raise ValueError(f"Local storage inventory conflicts with {name}")
    if os.name == "nt":
        import winreg
        # WHY: already-running terminals may predate user variable registration.
        # Verify the persistent values too, without shadowing inherited settings.
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            for name, expected in env.items():
                if Path(winreg.QueryValueEx(key, name)[0]) != Path(expected):
                    raise ValueError(f"Persisted storage variable conflicts with {name}")
        if plan.get("registeredWSL"):
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Lxss") as key:
                installed = {}
                for index in range(winreg.QueryInfoKey(key)[0]):
                    with winreg.OpenKey(key, winreg.EnumKey(key, index)) as distro:
                        try:
                            name = winreg.QueryValueEx(distro, "DistributionName")[0]
                        except FileNotFoundError:
                            continue
                        installed[name] = Path(winreg.QueryValueEx(distro, "BasePath")[0])
            for name, expected in plan["registeredWSL"].items():
                if installed.get(name) != Path(expected) or not (Path(expected) / "ext4.vhdx").is_file():
                    raise ValueError(f"Registered WSL location changed or is missing: {name}")
    if (Path(env["EMULEBB_WORKSPACE_ROOT"]) != workspace or Path(env["EMULEBB_WORKSPACE_OUTPUT_ROOT"]) != root
            or Path(os.environ["CARGO_TARGET_DIR"]) != canonical_cargo_target(root)
            or root.is_relative_to(workspace) or workspace.is_relative_to(root)):
        raise ValueError("Unexpected source, output or target root")
    volumes = {k: _direct(Path(v["root"])) for k, v in doc["volumes"].items()}
    if (not set(doc["workloads"].values()) <= set(volumes)
            or Path(env["EMULEBB_MECHANICAL_VOLUME_ROOT"]) not in volumes.values()):
        raise ValueError("Unregistered workload or mechanical root")
    seen = set()
    if "ssd" in volumes or set(plan["identities"]) != {*volumes, "ssd"}:
        raise ValueError("Unexpected volume inventory")
    for name, path in {"ssd": root, **volumes}.items():
        mount, uid, number = disks._windows_volume_identity(path, require_single_disk=True)
        pin = plan["identities"][name]
        if (not uid or number is None or uid != pin["volumeId"] or Path(mount) != Path(pin["mount"])
                or number in seen or path.is_relative_to(workspace) or workspace.is_relative_to(path)):
            raise ValueError(f"Unverified or shared physical disk for {name}")
        seen.add(number)
    for key, (name, leaf) in ROLE.items():
        path = volumes[plan[key]] / leaf
        if path != Path(env[name]):
            raise ValueError(f"Unexpected {name} placement")
        _direct(path)
    for key in doc["legacyProofs"]:
        lab.legacy_proof(doc, key)
    return doc, volumes, guest


def _idle():
    import psutil
    for proc in psutil.process_iter(["name"]):
        name = (proc.info["name"] or "").lower().removesuffix(".exe")
        if name in {"rustc", "cargo", "rustdoc", "cross", "rust-analyzer", "sccache", "docker", "podman"}:
            raise RuntimeError(f"Cache retirement deferred while {name} is running")


def _caches(root, cold, now):
    base = s._storage_path(root, root / "builds/rust")
    if s._held(base) or s._held(base.parent):
        return
    for path, info in s._directories(base):
        if not CROSS.fullmatch(path.name) or s._held(path):
            continue
        receipt = s._json_object(path / RECEIPT)
        if not receipt or receipt.get("schema") != SCHEMA or Path(receipt.get("target", "")) != path:
            continue
        usage = s._scan(path)
        if usage.errors or usage.links or usage.held:
            continue
        if any(p.name not in {RECEIPT, ".rustc_info.json", "debug", "release", "tmp", "CACHEDIR.TAG"}
               and not re.fullmatch(r"(?:x86_64|i686|aarch64|armv7)-(?:unknown-linux-(?:gnu|musl)|linux-android(?:eabi)?)",
                                    p.name) for p in path.iterdir()):
            continue
        age = now - max(info.st_mtime, usage.newest)
        if age >= 14 * DAY or (cold and age >= 3600):
            yield path, usage
        elif age >= 7 * DAY:
            for child, _ in s._directories(path):
                inc = child / "debug/incremental"
                if inc.is_dir() and "-" in child.name:
                    yield s._storage_path(root, inc), s._scan(inc)


def _completed_check(root, path, now):
    from .artifact_receipts import RECEIPT as RUN_RECEIPT, local_check_retention
    if os.path.lexists(path / RUN_RECEIPT):
        return local_check_retention(root, path, now)
    if not re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{8}", path.name):
        return None
    markers = list(path.glob("*-paths.json"))
    if len(markers) != 1:
        return None
    match = re.fullmatch(r"([\w-]+)-(commit|push|dev|full)-paths.json", markers[0].name)
    if not match:
        return None
    report = s._storage_path(root, root / "reports/local-check" / match[1] / path.name)
    if s._held(report) or s._redirected(markers[0].lstat()) or not markers[0].is_file():
        return None
    identity = s._json_object(report / "sources.json")
    if not identity or identity.get("stage") != match[2] or not isinstance(identity.get("plan"), list):
        return None
    results = report / "results.json"
    if not identity["plan"] and not os.path.lexists(results):
        return DAY
    s._storage_path(root, results)
    if results.stat().st_size > 16 * 1024**2 or results.stat().st_mtime > now - DAY:
        return None
    rows = json.loads(results.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or not rows or not all(isinstance(row, dict) for row in rows):
        return None
    if any(type(row.get("returncode")) is int and row["returncode"] != 0 for row in rows):
        return 7 * DAY if results.stat().st_mtime < now - 7 * DAY else None
    if len(rows) == len(identity["plan"]) and all(type(row.get("returncode")) is int and row["returncode"] == 0
                                                 for row in rows):
        return DAY
    return None


def _legacy_pytest(root, now, registered):
    """Admit only old, explicitly inventoried former pytest base directories."""
    for name, owner in registered.items():
        if owner != "review" or not re.fullmatch(r"fp-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", name):
            continue
        path = root / name
        if not path.exists():
            continue
        s._storage_path(root, path)
        if not path.is_dir() or path.stat().st_mtime > now - 7*DAY:
            continue
        if not all(child.name.startswith("test_") for child in path.iterdir()):
            continue
        usage = s._check_usage(path, direct_pytest=True)
        if usage and usage.links and usage.newest < now - 7*DAY:
            yield path, usage


def _scratch(root, now, record):
    tmp = s._storage_path(root, root / "tmp")
    if s._held(tmp):
        return
    pids = s._running_pids()
    if not pids:
        raise RuntimeError("No process inventory")
    for path, usage, ok in s._scratch_roots(root, now - s.SCRATCH_AGE, pids):
        if ok:
            yield path, usage
    for path, info in s._directories(tmp):
        match = s.LEGACY_SCRATCH.fullmatch(path.name)
        if (match and path.name.startswith("emulebb-core-") and int(match["pid"]) not in pids
                and max(info.st_mtime, int(match["stamp"]) / 1e9) < now - 7*DAY):
            usage = s._scan(path)
            if not (usage.held or usage.errors or usage.links) and usage.newest < now - 7*DAY:
                yield path, usage
    parent = tmp / "local-check"
    if not parent.exists() or s._held(s._storage_path(root, parent)):
        return
    for path, info in s._directories(parent):
        if info.st_mtime > now - DAY:
            continue
        try:
            age = _completed_check(root, path, now)
            usage = s._check_usage(path) if age else None
        except (OSError, RuntimeError, ValueError):
            usage = None
        if usage and usage.newest < now - age:
            yield path, usage
        else:
            record(skipped=path.relative_to(root).as_posix(), reason="held, ambiguous or recent check")


def _retry_checks(root, journal, now):
    """Resume an interrupted check deletion only with matching failure and completion receipts."""
    if not re.fullmatch(r"\d{8}T\d{6}-[0-9a-f]{8}\.jsonl", journal):
        raise ValueError("Expected a scratch journal filename")
    receipt = s._storage_path(root, root / "reports/storage-maintenance" / journal)
    parent = s._storage_path(root, root / "tmp/local-check")
    if s._held(parent) or s._held(parent.parent):
        raise ValueError("Retained scratch root")
    with receipt.open(encoding="utf-8") as stream:
        header = json.loads(next(stream))
        if header.get("action") != "scratch" or header.get("apply") is not True:
            raise ValueError("Expected a scratch application journal")
        planned = {}
        for line in stream:
            row = json.loads(line)
            if "candidate" in row:
                planned[row["candidate"]] = row["bytes"]
            if "failed" not in row:
                continue
            key = row["failed"]
            if not re.fullmatch(r"tmp/local-check/\d{8}T\d{6}Z-[0-9a-f]{8}", key) or key not in planned:
                raise ValueError("Unexpected recovery candidate")
            path = root / key
            if not os.path.lexists(path):
                continue
            usage = s._check_usage(s._storage_path(root, path))
            age = _completed_check(root, path, now)
            if (not usage or not age or usage.bytes > planned[key]
                    or path.name[:15] >= time.strftime("%Y%m%dT%H%M%S", time.gmtime(now-age))):
                raise ValueError("Changed, held or unresolved check")
            # WHY: deleting part of a tree updates directory timestamps. File
            # freshness and retained proof still have to pass the original cutoff.
            pending = [path]
            while pending:
                with os.scandir(pending.pop()) as entries:
                    for entry in entries:
                        info = entry.stat(follow_symlinks=False)
                        if s._redirected(info):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(entry.path)
                        elif info.st_mtime >= now - age:
                            raise ValueError("Check contains recent files")
            yield path, usage


def _retire(root, candidates, apply, record, *, builds=False):
    count = total = failed = 0
    for path, usage in candidates:
        rel = path.relative_to(root).as_posix()
        if builds:
            print(f"{rel} {usage.bytes/s.GIB:.2f} GiB", flush=True)
        record(candidate=rel, bytes=usage.bytes)
        if apply:
            if builds:
                _idle()
            checked = s._storage_path(root, path)
            if rel.startswith("tmp/local-check/"):
                current = s._check_usage(checked) if _completed_check(root, checked, time.time()) else None
            else:
                current = s._scan(checked)
            if (usage != current or not usage.identity or not usage.identity[1] or usage.errors
                    or usage.held or s._retained(root, checked)):
                record(skipped=rel, reason="changed or retained since inspection")
                continue
            try:
                s.remove_storage_tree(root, path)
            except OSError as error:
                record(failed=rel, reason=str(error))
                failed += 1
                continue
            record(removed=rel)
        total += usage.bytes
        count += 1
        if count % 1000 == 0:
            print(f"{count} trees, {total/s.GIB:.2f} GiB", flush=True)
    print(f"Eligible {count} trees, {total/s.GIB:.2f} GiB logical", flush=True)
    if failed:
        raise RuntimeError(f"{failed} removals incomplete. See journal.")


@contextmanager
def _journal(root, action, apply):
    folder = root / "reports/storage-maintenance"
    s._storage_path(root, folder.parent)
    folder.mkdir(exist_ok=True)
    s._storage_path(root, folder)
    dest = folder / f"{time.strftime('%Y%m%dT%H%M%S')}-{uuid4().hex[:8]}.jsonl"
    with dest.open("x", encoding="utf-8") as stream:
        def record(**row):
            stream.write(json.dumps(row) + "\n")
            stream.flush()
        before = shutil.disk_usage(root).free
        print(f"Storage {action} apply={apply}, {before/s.GIB:.2f} GiB free. Journal {dest}", flush=True)
        record(action=action, apply=apply, freeBefore=before, producer="Builder storage",
               schema="emulebb.storage-run/1", startedAt=time.time(), pid=os.getpid())
        try:
            yield record
            record(completed=True, finishedAt=time.time())
        except BaseException as exc:
            record(error=str(exc))
            raise
        finally:
            after = shutil.disk_usage(root).free
            record(freeAfter=after)
            print(f"Free {after/s.GIB:.2f} GiB ({(after-before)/s.GIB:+.2f} GiB)", flush=True)


BSD_STORAGE = {"bsd-installed": "bases/bsd", "bsd-release-media": "media/bsd",
               "bsd-provisioning": "runs/bsd-provisioning"}


def _destination(volume, source):
    """Derive a collision-resistant, short, stable legacy lab location."""
    if source.name in BSD_STORAGE:
        return volume / "emulebb-lab" / BSD_STORAGE[source.name]
    suffix = hashlib.sha256(source.name.encode()).hexdigest()[:16]
    if source.suffix.lower() in {".iso", ".cpio"}:
        return volume / "emulebb-lab/media" / source.name
    return volume / "emulebb-lab/runs" / f"legacy-{suffix}" / source.name


def _validate_move(volume, source, doc):
    if (source.parent != volume or source.name.endswith(".") or s._held(volume)
            or (source.name not in BSD_STORAGE and not re.fullmatch(
                r"(?:loong64|loongarch|s390x|next-cycle|goal3|kad-arm64|openbsd-arm64|windows-x86-failed-lease|"
                r"emulebb-(?:gluetun|phase3|arm64))-[\w.-]+", source.name))):
        raise ValueError("Unapproved legacy path")
    if any(Path(proof["path"]).is_relative_to(source) for proof in doc["legacyProofs"].values()):
        raise ValueError("Pinned legacy proof")
    return _destination(volume, source)


def _consolidate(doc, volumes, guest, apply, record):
    """Perform only registered same-volume renames and verify original NTFS file identities."""
    for raw, row in doc["storage"]["legacy"].items():
        if row["disposition"] != "relocate":
            continue
        volume = volumes[row["volume"]]
        source = Path(raw)
        dest = _validate_move(volume, source, doc)
        if str(dest) != row["destination"]:
            raise ValueError("Legacy destination drift")
        with guest.mechanical_volume_lease(volume, read_only=True):
            if not os.path.lexists(source):
                if str(s._storage_path(volume, dest).stat().st_ino) != row["fileId"]:
                    raise ValueError("Relocated identity mismatch")
                continue
            info = s._storage_path(volume, source).stat()
            if (str(info.st_ino) != row["fileId"] or not info.st_ino or os.path.lexists(dest)
                    or int(info.st_mtime_ns) != row["modifiedNs"]):
                raise ValueError("Changed legacy input or occupied destination")
            if source.is_dir():
                usage = s._scan(source)
                if usage.held or usage.links or usage.errors or usage.newest > time.time() - 3*DAY:
                    record(skipped=raw, reason="held, redirected, recent or unreadable")
                    continue
            record(source=raw, destination=str(dest))
            if apply:
                from .storage_archive import _bundle
                _bundle(volume, dest.parent.relative_to(volume), True)
                source.rename(dest)
                if not os.path.samestat(info, s._storage_path(volume, dest).stat()):
                    raise RuntimeError("Relocation identity mismatch")
                record(relocated=raw)


def _tool_owner(name: str, config: dict) -> str | None:
    """Recognize standard tool families and named host-specific assignments only."""
    if name in s.SHARED_TOOLS:
        return s.SHARED_TOOLS[name]
    if name in {"compare", "workstreams", "amule", "amule-linux", "ed2k-server", "emulebb-rust"}:
        return "Builder runtime"
    owner = config.get("toolOwners", {}).get(name)
    return owner.strip() if isinstance(owner, str) and owner.strip() else None


def _output_owner(area, path, info, config):
    """Classify direct children without following redirects or opening live locks."""
    if s._redirected(info):
        return None
    if stat.S_ISDIR(info.st_mode):
        if path.name.lower() == s.HOLD or (area == "tmp" and path.name == "active-command-lock.json"):
            return None
        return _tool_owner(path.name, config) if area == "tools" else area
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return None
    if path.name.lower() == s.HOLD:
        return "retention"
    if area == "tmp":
        if path.name == "active-command-lock.json":
            return "Builder workspace lock"
        # WHY: release finalization deliberately preserves its one-byte lock
        # inode between contenders. Never open, replace or unlink it here.
        if info.st_size == 1 and re.fullmatch(r"\.tmp[a-z0-9_]{8}-finalization\.lock", path.name):
            return "release finalization"
    return None


def _audit(root, doc, volumes, record, *, strict=False):
    """Inventory storage owners, including exceptions, without entering private profile data."""
    config = doc["storage"]
    drift = []
    known = {"emulebb-lab", ".emulebb-guest-volume.lease"}
    for name, volume in volumes.items():
        disk = shutil.disk_usage(volume)
        # WHY: a nearly full disk may still hold required replay inputs. Keep
        # it visible without blocking cleanup on independent healthy disks.
        reserve = config.get("reservePercent", 10)
        headroom = max(0, int(disk.free - disk.total * reserve / 100))
        roles = sorted([key for key in ROLE if config[key] == name]
                       + [workload for workload, target in doc.get("workloads", {}).items() if target == name])
        record(volume=name, path=str(volume), free=disk.free, capacity=disk.total,
               reservePercent=reserve, aboveReserveBytes=headroom, assigned=roles)
        if not strict:
            print(f"{name}: {headroom/s.GIB:.1f} GiB above {reserve}% reserve, "
                  f"{', '.join(roles) or 'no assigned workloads'}", flush=True)
        if roles and not headroom:
            print(f"Warning: {name} has no space above reserve for assigned writes", flush=True)
        allowed = known | {label for key, (_, label) in ROLE.items() if config[key] == name}
        for child in volume.iterdir():
            entry = config["legacy"].get(str(child))
            if child.name not in allowed and (not entry or entry["volume"] != name):
                drift.append(str(child))
            record(path=str(child), owner=entry["disposition"] if entry else "volume")
        for label in allowed - {".emulebb-guest-volume.lease"}:
            parent = volume / label
            if label != "emulebb-lab" and not os.path.lexists(parent):
                drift.append(str(parent))
            elif os.path.lexists(parent):
                if s._redirected(parent.lstat()) or not parent.is_dir():
                    drift.append(str(parent))
                    continue
                s._storage_path(volume, parent)
                for folder in parent.iterdir():
                    record(path=str(folder), owner=label)
                    if (folder.name not in VOLUME_FOLDERS[label]
                            or s._redirected(folder.lstat()) or not folder.is_dir()):
                        drift.append(str(folder))
    for raw, row in config["legacy"].items():
        source = Path(raw)
        if row["disposition"] == "relocate":
            dest = _validate_move(volumes[row["volume"]], source, doc)
            if (os.path.lexists(source) or not dest.exists() or str(dest) != row["destination"]
                    or str(s._storage_path(volumes[row["volume"]], dest).stat().st_ino) != row["fileId"]):
                drift.append(raw)
        elif not source.exists():
            drift.append(raw)
    identities, listings = {}, {}
    for child in root.iterdir():
        owner = config["outputChildren"].get(child.name, "unregistered")
        record(path=str(child), owner=owner)
        if owner not in {"managed", "service", "review"} or s._redirected(child.lstat()):
            drift.append(child.name)
            continue
        if owner != "managed":
            continue
        if not child.is_dir():
            drift.append(str(child))
            continue
        if child.name in {"tools", "tmp"}:
            workspace = config.get("environment", {}).get("EMULEBB_WORKSPACE_ROOT")
            drift.extend(_workstream_drift(root, child, workspace=workspace))
            retired = (("playwright-browsers",) if child.name == "tools"
                       else ("local-check-pytest", "local-check-harness-pytest"))
            for name in retired:
                if os.path.lexists(child / name):
                    drift.append(f"Retired shared path: {child / name}")
        if child.name == "cache":
            for name in PIN_FOLDERS:
                if os.path.lexists(child / name):
                    drift.append(f"SSD copy of registered pinned inputs: {name}")
        if child.name in {"tools", "cache", "tmp", "logs"}:
            for path in child.iterdir():
                info = path.lstat()
                owner = _output_owner(child.name, path, info, config)
                if not owner:
                    drift.append(str(path))
                elif stat.S_ISDIR(info.st_mode) and storage_review.track(child.name, path):
                    identities[path.relative_to(root).as_posix()] = storage_review.identity(path, info, listings)
                if not strict:
                    record(path=str(path), owner=owner or "unregistered", redirected=s._redirected(info))
        elif not strict:
            for path in child.iterdir():
                record(path=str(path), owner=child.name, redirected=s._redirected(path.lstat()))
    print(f"Audited SSD and {len(volumes)} mechanical volumes, {len(drift)} placement exceptions", flush=True)
    if drift:
        record(drift=drift)
        examples = ", ".join(sorted(drift)[:3])
        raise ValueError(f"Unregistered storage paths or missing placements ({len(drift)}): {examples}. "
                         "Run storage audit for the full inventory.")
    storage_review.compare(root, config, identities, record, strict=strict)


def validate_placement(layout):
    """Require local placement consistency when a host has enabled managed storage."""
    if managed_storage(layout.emule_workspace_root):
        doc, volumes, _ = placement(layout)
        _audit(layout.output_root, doc, volumes, lambda **_: None, strict=True)


def run(layout, action, *, apply, cold, item):
    """Preview or execute a scoped maintenance operation under the Builder lock."""
    doc, volumes, guest = placement(layout)
    root = layout.output_root
    if s._held(root):
        raise ValueError("Storage root is retained")
    with _journal(root, action, apply) as record:
        if action in {"audit", "daily"}:
            _audit(root, doc, volumes, record, strict=action == "daily")
        if action == "consolidate":
            _consolidate(doc, volumes, guest, apply, record)
        if action in {"build-cache", "daily"}:
            if action != "daily" or shutil.disk_usage(root).free < doc["storage"]["limitsGiB"]["maintenance"] * s.GIB:
                _idle()
                _retire(root, _caches(root, cold, time.time()), apply, record, builds=True)
        if action in {"scratch", "daily"}:
            if action == "scratch" and not item:
                _retire(root, _legacy_pytest(root, time.time(), doc["storage"]["outputChildren"]), apply, record)
            checks = _retry_checks(root, item, time.time()) if item else _scratch(root, time.time(), record)
            _retire(root, checks, apply, record)
        if action in {"snapshots", "daily"}:
            from .storage_snapshots import maintain as maintain_snapshots
            maintain_snapshots(layout, apply=apply, record=record, limit=20 if action == "daily" else None)
        if action in {"archive", "restore", "daily"}:
            from .storage_archive import maintain
            maintain(root, doc, volumes, guest, apply, record, item, restoring=action == "restore",
                     limit=20 if action == "daily" else None)
        if action == "daily":
            from .tool_retirement import inspect_tools
            inventory = inspect_tools(layout)
            record(toolInventory=inventory)
            for tool in inventory["items"]:
                if tool["status"] == "eligible":
                    record(retiringTool=tool["path"])
                    if apply:
                        inspect_tools(layout, retire=tool["path"])
                        record(retiredTool=tool["path"])
            # Source findings can be another agent's work in progress. Report
            # them after output maintenance and never remove source paths.
            from .artifact_audit import _relative_to_workspace, audit_workspace_artifacts, print_artifact_audit
            findings = audit_workspace_artifacts(layout)
            print_artifact_audit(layout, findings)
            record(workspaceFindings=len(findings))
            for finding in findings:
                record(path=_relative_to_workspace(layout, finding.path), reason=finding.reason)
