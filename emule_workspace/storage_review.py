"""Compare direct output directories with a locally reviewed storage audit."""

from __future__ import annotations

import hashlib
import json
import os
import re

from . import storage as s


# These recurring scratch families have separate owners and cleanup rules.
_SCRATCH = frozenset({
    "local-check", "workstreams", "workspace-python", "linux-source-snapshots",
    "linux-harness-snapshots", "emulebb-rust-tests", "rust-unit",
})


def track(area, path):
    if area == "tmp":
        owned = path.name.startswith("emulebb-core-") and s.LEGACY_SCRATCH.fullmatch(path.name)
        return path.name not in _SCRATCH and not owned
    return area == "cache" or (area == "logs" and path.name != "builds")


def _windows_ids(parent):
    """Enumerate identities through the parent without opening private children."""
    import ntsecuritycon
    import pywintypes
    import win32file as win

    share = win.FILE_SHARE_READ | win.FILE_SHARE_WRITE | win.FILE_SHARE_DELETE
    flags = win.FILE_FLAG_BACKUP_SEMANTICS | win.FILE_FLAG_OPEN_REPARSE_POINT
    result = {}
    try:
        handle = win.CreateFile(str(parent), ntsecuritycon.FILE_LIST_DIRECTORY, share,
                                None, win.OPEN_EXISTING, flags, None)
        try:
            while entries := win.GetFileInformationByHandleEx(handle, win.FileIdBothDirectoryInfo):
                for entry in entries:
                    result[entry["FileName"]] = entry["FileId"] & ((1 << 64) - 1)
        finally:
            handle.Close()
    except pywintypes.error as exc:
        raise OSError(f"Cannot enumerate directory identities under {parent}") from exc
    return result


def identity(path, info, listings):
    # WHY: lstat can fall back to FindFirstFile for ACL-protected pytest
    # scratch. The limited task then sees zero IDs while the owner sees real IDs.
    device, inode = info.st_dev, info.st_ino
    if os.name == "nt" and not (device and inode):
        parent = path.parent
        if parent not in listings:
            listings[parent] = _windows_ids(parent)
        device, inode = parent.stat().st_dev, listings[parent].get(path.name)
    if not inode:
        raise ValueError(f"Missing directory identity for {path}")
    return [device, inode]


def _baseline(root, pin):
    if not isinstance(pin, dict) or not re.fullmatch(
            r"[0-9]{8}T[0-9]{6}-[a-f0-9]{8}\.jsonl", str(pin.get("journal", ""))):
        raise ValueError("Invalid storage.directoryReview journal")
    path = s._storage_path(root, root / "reports/storage-maintenance" / pin["journal"])
    if not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError("Expected a direct, unshared directory review journal")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != pin.get("sha256"):
        raise ValueError("Directory review journal digest mismatch")
    rows = [json.loads(line) for line in data.splitlines()]
    if not rows or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Invalid directory review journal")
    inventories = [row for row in rows if "directoryIdentities" in row]
    if (rows[0].get("schema") != "emulebb.storage-run/1" or rows[0].get("action") != "audit"
            or not any(row.get("completed") is True for row in rows)
            or any("error" in row or "drift" in row for row in rows)
            or len(inventories) != 1 or inventories[0].get("outputRoot") != str(root)
            or not isinstance(inventories[0]["directoryIdentities"], dict)):
        raise ValueError("Expected a completed placement audit for this output root")
    return inventories[0]["directoryIdentities"]


def compare(root, config, current, record, *, strict):
    """A preview can produce a replacement inventory. Never adopt it automatically."""
    if not strict:
        record(outputRoot=str(root), directoryIdentities=current)
    if "directoryReview" not in config:
        return
    try:
        previous = _baseline(root, config["directoryReview"])
    except (OSError, ValueError, RuntimeError) as exc:
        if strict:
            raise
        # WHY: the operator needs a fresh inventory even if an old pin was lost.
        record(reviewUnavailable=str(exc))
        print(f"Directory review unavailable: {exc}", flush=True)
        return
    # Removal is normal cleanup. Reusing a name must not inherit its old identity.
    changes = sorted(key for key, identity in current.items() if previous.get(key) != identity)
    if changes:
        record(directoryChanges=changes)
        print(f"Review {len(changes)} new or replaced output directories: {', '.join(changes[:3])}", flush=True)
