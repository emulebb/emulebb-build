"""Verified offline archives of closed output trees. No arbitrary source paths."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tarfile
import time
from typing import NamedTuple

from . import storage as s

DAY = 86400
HISTORICAL = {"distribution-phase-1", "distribution-phase-1b-delivery", "linux-port-preflight"}
RETIRED_GUESTS = {"tmp/distribution-phase-2-windows-x86", "tools/android-x86-phase2"}
FORMAT = "emulebb.report-archive/1"


def _relative(item):
    if item in RETIRED_GUESTS or re.fullmatch(r"archives/retired-[0-9]{8}(?:-[0-9a-f]{8})?", item):
        return Path(item)
    parts = item.split("/")
    if (len(parts) == 2 and parts[0] == "reports" and parts[1] in HISTORICAL
            or len(parts) == 3 and parts[0] == "reports" and parts[1] in s.REPORT_SUITES
            and s.RUN_ID.fullmatch(parts[2]) and not parts[2].endswith(".")):
        return Path(*parts)
    raise ValueError("Expected an approved historical family, retirement batch, guest or timestamped report run")


if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    class _StreamData(ctypes.Structure):
        _fields_ = [("size", ctypes.c_longlong), ("name", wintypes.WCHAR * (260 + 36))]

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _first = _kernel.FindFirstStreamW
    _first.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(_StreamData), wintypes.DWORD)
    _first.restype = wintypes.HANDLE
    _next = _kernel.FindNextStreamW
    _next.argtypes = (wintypes.HANDLE, ctypes.POINTER(_StreamData))
    _next.restype = wintypes.BOOL
    _close = _kernel.FindClose
    _close.argtypes = (wintypes.HANDLE,)
    _close.restype = wintypes.BOOL


def _check_streams(path):
    """Tar stores only the unnamed data stream, even on the source directory."""
    if os.name != "nt":
        return
    data = _StreamData()
    handle = _first(str(path), 0, ctypes.byref(data), 0)
    if handle == wintypes.HANDLE(-1).value:
        error = ctypes.get_last_error()
        if error == 38:  # ERROR_HANDLE_EOF on directories without streams
            return
        raise ctypes.WinError(error)
    try:
        if data.name != "::$DATA" or _next(handle, ctypes.byref(data)):
            raise ValueError(f"Archive would discard a named data stream: {path}")
        error = ctypes.get_last_error()
        if error != 38:
            raise ctypes.WinError(error)
    finally:
        _close(handle)


class _Member(NamedTuple):
    size: int
    modified_ns: int
    directory: bool
    device: int
    inode: int


def _members(source):
    """Snapshot names and change metadata, excluding special files, holds and ambiguous Windows names."""
    result = {}
    info = source.lstat()
    if (s._redirected(info) or not stat.S_ISDIR(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_ENCRYPTED):
        raise ValueError("Archive source must be a direct, unencrypted directory")
    _check_streams(source)
    stack = [source]
    while stack:
        parent = stack.pop()
        with os.scandir(parent) as entries:
            for e in entries:
                # WHY: cached Win32 enumeration data can predate a just-closed writer.
                st = os.stat(e.path, follow_symlinks=False)
                if (s._redirected(st) or e.name.lower() == s.HOLD or e.name.endswith((" ", "."))
                        or ":" in e.name or "\\" in e.name or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode))):
                    raise ValueError("Archive tree includes retained or ambiguous content")
                p = Path(e.path)
                if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
                    raise ValueError(f"Archive would break a hard link: {p}")
                if getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_ENCRYPTED:
                    raise ValueError(f"Archive would remove file encryption: {p}")
                _check_streams(p)
                # A replacement can have the same length and preserved timestamp.
                result[p.relative_to(source).as_posix()] = _Member(
                    st.st_size, st.st_mtime_ns, stat.S_ISDIR(st.st_mode), st.st_dev, st.st_ino)
                if stat.S_ISDIR(st.st_mode):
                    stack.append(p)
    return result


class _Reader:
    def __init__(self, stream):
        self.stream = stream
        self.sha = hashlib.sha256()

    def read(self, size):
        data = self.stream.read(size)
        self.sha.update(data)
        return data


def _feed(digest, name, sha):
    digest.update(json.dumps([name, sha], separators=(",", ":")).encode() + b"\n")


def _pack(source, dest, snapshot):
    from compression.zstd import CompressionParameter
    digest = hashlib.sha256()
    # WHY: a guest image may be sparse. Stream compressed data without staging an expanded SSD copy.
    with tarfile.open(dest, "x:zst", options={CompressionParameter.compression_level: 1,
                                              CompressionParameter.nb_workers: 2},
                      copybufsize=1024*1024) as tar:
        for name, member in sorted(snapshot.items()):
            info = tarfile.TarInfo(name)
            info.mtime = member.modified_ns / 1e9
            if member.directory:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
                _feed(digest, name, None)
            else:
                info.size = member.size
                with (source / name).open("rb") as stream:
                    reader = _Reader(stream)
                    tar.addfile(info, reader)
                    _feed(digest, name, reader.sha.hexdigest())
    return digest.hexdigest()


def _verify(path, remaining=None):
    digest = hashlib.sha256()
    with tarfile.open(path, "r:zst", stream=True) as tar:
        for entry in tar:
            sha = None
            if entry.isdir():
                _feed(digest, entry.name, None)
            elif entry.isreg():
                with tar.extractfile(entry) as stream:
                    sha = hashlib.file_digest(stream, "sha256").hexdigest()
                    _feed(digest, entry.name, sha)
            else:
                raise ValueError("Unexpected archive member")
            if remaining is not None and entry.name in remaining:
                if remaining.pop(entry.name) != sha:
                    raise ValueError("Existing archive differs from source, preserving both")
    if remaining:
        raise ValueError("Unarchived files remain, preserving both")
    return digest.hexdigest()


def _tree_hash(source, snapshot):
    digest = hashlib.sha256()
    for name, member in sorted(snapshot.items()):
        if member.directory:
            _feed(digest, name, None)
        else:
            with (source / name).open("rb") as stream:
                _feed(digest, name, hashlib.file_digest(stream, "sha256").hexdigest())
    return digest.hexdigest()


def _bundle(root, rel, create):
    path = root
    for part in rel.parts:
        path = path / part
        if create:
            path.mkdir(exist_ok=True)
        s._storage_path(root, path)
    return path


def _receipt(base, bundle, rel, remaining=None):
    path = s._storage_path(base, bundle / "data.tar.zst")
    record = s._json_object(s._storage_path(base, bundle / "manifest.json"))
    if (not record or record.get("schema") != FORMAT or record.get("source") != rel.as_posix()
            or not path.is_file() or record.get("packedBytes") != path.stat().st_size
            or record.get("sha256") != _verify(path, remaining)):
        raise ValueError(f"Invalid archive for {rel}")
    return record


def archive(root, base, rel, snapshot, reserve):
    """Publish only after decoding and hashing every archived member, then recheck the source."""
    source = s._storage_path(root, root / rel)
    parent = _bundle(base, rel.parent, True)
    bundle = base / rel
    size = sum(row.size for row in snapshot.values())
    if os.path.lexists(bundle):
        # WHY: a power interruption can leave an incomplete source after publication.
        # Recheck every remaining byte and the entire independent archive before retrying.
        remaining = {}
        for name, member in snapshot.items():
            if member.directory:
                remaining[name] = None
            else:
                with (source / name).open("rb") as stream:
                    remaining[name] = hashlib.file_digest(stream, "sha256").hexdigest()
        record = _receipt(base, s._storage_path(base, bundle), rel, remaining)
    else:
        disk = shutil.disk_usage(parent)
        if disk.free - size - len(snapshot)*4096 < disk.total * reserve / 100:
            raise ValueError("Insufficient archive volume reserve")
        staging = parent / (rel.name + ".partial")
        staging.mkdir()
        try:
            data = staging / "data.tar.zst"
            digest = _pack(source, data, snapshot)
            with data.open("r+b") as stream:
                os.fsync(stream.fileno())
            record = dict(schema=FORMAT, source=rel.as_posix(), sha256=digest, bytes=size,
                          packedBytes=data.stat().st_size, entries=len(snapshot), created=time.time())
            with (staging / "manifest.json").open("x", encoding="utf-8") as stream:
                json.dump(record, stream, indent=2)
                stream.flush()
                os.fsync(stream.fileno())
            _receipt(base, staging, rel)
            staging.rename(bundle)
        finally:
            if staging.exists():
                s.remove_storage_tree(base, staging)
    if (_members(s._storage_path(root, source)) != snapshot or s._held(source)
            or s._retained(root, source) or s._held(root / "reports")):
        raise RuntimeError("Report changed while archiving, preserving both copies")
    # WHY: Windows SDK inputs include read-only binaries. Do not modify
    # attributes shared with any other hard-linked path.
    if os.name == "nt":
        for name, member in snapshot.items():
            if member.directory:
                continue
            path = source / name
            st = path.lstat()
            if st.st_file_attributes & stat.FILE_ATTRIBUTE_READONLY:
                if st.st_nlink != 1 or s._redirected(st):
                    raise ValueError("Read-only shared file, preserving both copies")
                path.chmod(stat.S_IWRITE)
    s.remove_storage_tree(root, source)
    return record


def restore(root, base, rel):
    """Restore through a fresh sibling and refuse overwrites, member escapes and links."""
    bundle = _bundle(base, rel, False)
    record = _receipt(base, bundle, rel)
    if os.path.lexists(root / rel) or shutil.disk_usage(root).free < record["bytes"] + s.FREE_FLOOR:
        raise ValueError("Restore target occupied or insufficient SSD reserve")
    parent = _bundle(root, rel.parent, True)
    temp = parent / (rel.name + ".restoring")
    temp.mkdir()
    try:
        with tarfile.open(bundle / "data.tar.zst", "r:zst", stream=True) as tar:
            tar.extractall(temp, filter="data")
        if _tree_hash(temp, _members(temp)) != record["sha256"]:
            raise RuntimeError("Restore hash mismatch")
        temp.rename(root / rel)
    finally:
        if temp.exists():
            s.remove_storage_tree(root, temp)


def _runs(root, now):
    for suite in s.REPORT_SUITES:
        directory = root / "reports" / suite
        if not directory.exists():
            continue
        s._storage_path(root, directory)
        if s._held(directory):
            continue
        completed = 0
        for path, info in sorted(s._directories(directory), key=lambda row: row[0].name, reverse=True):
            if not s.RUN_ID.fullmatch(path.name):
                continue
            result = s._json_object(path / f"{suite}-result.json")
            if not result or result.get("suite") != suite or result.get("status") not in ("passed", "failed"):
                continue
            completed += 1
            age = 7 if result["status"] == "passed" else 30
            if completed > 2 and info.st_mtime < now - age * DAY and not s._held(path):
                yield path.relative_to(root), now - age * DAY


def maintain(root, doc, volumes, guest, apply, record, item, restoring=False, limit=None):
    """Archive aged completed runs, or one explicitly named historical family."""
    plan = doc["storage"]
    base = Path(plan["environment"]["EMULEBB_ARCHIVE_ROOT"])
    volume = volumes[plan["archiveVolume"]]
    selected = _relative(item) if item else None
    if item in RETIRED_GUESTS:
        # Retired lanes require explicit selection, even during daily maintenance.
        import psutil
        for process in psutil.process_iter(["name"]):
            name = (process.info["name"] or "").lower().removesuffix(".exe")
            if name.startswith("qemu-") or name in {"emulator", "emulator64-x86", "emulator64-arm"}:
                raise ValueError("Wait for guest processes to exit before handling retired VM data")
    if restoring:
        if apply:
            with guest.mechanical_volume_lease(volume, read_only=True):
                restore(root, base, selected)
                record(restored=item)
        else:
            print(f"Restore {item} to its original location")
        return
    now = time.time()
    pinned = [Path(v["path"]) for v in doc["legacyProofs"].values()]
    candidates = ([(selected, now - 7 * DAY)] if selected and len(selected.parts) == 2 else _runs(root, now))
    count = total = 0
    for rel, cutoff in candidates:
        if selected and selected != rel:
            continue
        if limit and count >= limit:
            break
        source = s._storage_path(root, root / rel)
        if (any(p.is_relative_to(source) or source.is_relative_to(p) for p in pinned)
                or s._retained(root, source) or s._held(source) or s._held(root / "reports")):
            record(skipped=rel.as_posix(), reason="retained")
            continue
        try:
            snapshot = _members(source)
        except (OSError, ValueError) as exc:
            record(skipped=rel.as_posix(), reason=str(exc))
            continue
        retry = selected == rel and os.path.lexists(base / rel / "manifest.json")
        if not snapshot or (not retry and any(row.modified_ns >= cutoff * 1e9 for row in snapshot.values())):
            record(skipped=rel.as_posix(), reason="empty or recent")
            continue
        size = sum(row.size for row in snapshot.values())
        total += size
        count += 1
        record(candidate=rel.as_posix(), bytes=size)
        if apply:
            with guest.mechanical_volume_lease(volume, read_only=True):
                base.mkdir(exist_ok=True)
                s._storage_path(volume, base)
                result = archive(root, base, rel, snapshot, max(10, plan["reservePercent"]))
                record(archived=rel.as_posix(), manifest=result)
        if count % 20 == 0 or selected:
            print(f"{count} archive items, {total / s.GIB:.2f} GiB logical", flush=True)
    print(f"Archive eligible {count}, {total / s.GIB:.2f} GiB logical", flush=True)
    if selected and not count:
        raise ValueError("Report is not eligible for archival")
