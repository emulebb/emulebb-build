"""Single-owner workspace lock used by orchestration commands."""

from __future__ import annotations

import errno
import json
import os
import secrets
import socket
import stat
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from .config import WorkspaceOptions
from .layout import WorkspaceLayout

WORKSPACE_LOCK_TOKEN_ENV = "EMULEBB_WORKSPACE_LOCK_TOKEN"


def process_birth() -> float:
    """Return the OS creation time of this producer, independent of PID reuse."""
    import psutil
    return psutil.Process(os.getpid()).create_time()


def owner_alive(pid, birth=None) -> bool | None:
    """Return None when the owner cannot be verified. Never infer exit from access denial."""
    import psutil
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
        return None
    if birth is not None and (type(birth) not in (int, float) or not 0 < birth < float("inf")):
        return None
    try:
        process = psutil.Process(pid)
        return birth is None or process.create_time() == birth
    except psutil.NoSuchProcess:
        return False
    except (OSError, OverflowError, ValueError, psutil.Error):
        return None


@contextmanager
def lifecycle_file_lock(path: Path):
    """Hold a nonblocking, crash-released lifecycle guard on an existing parent.

    Keep the file after release: unlinking it could let another process lock a
    replacement inode while a previous holder still owns the original file.
    This guard neither acquires nor delegates the heavyweight workspace lock.
    """
    with path.open("a+b") as stream:
        if os.fstat(stream.fileno()).st_size == 0:
            stream.write(b"\0")
            stream.flush()
        stream.seek(0)
        if os.name == "nt":
            import msvcrt

            def acquire():
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)

            def release():
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            def acquire():
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

            def release():
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        try:
            acquire()
        except OSError as exc:
            if exc.errno not in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                raise
            raise RuntimeError("Workstream lifecycle busy; retry after the other lifecycle operation finishes") from exc
        try:
            yield
        finally:
            stream.seek(0)
            release()


@dataclass
class WorkspaceLock:
    """Single-owner workspace command lock with delegated child support."""

    layout: WorkspaceLayout
    command: str
    options: WorkspaceOptions
    acquired: bool = False
    _mutex_handle: int | None = None
    _delegation_token: str | None = None
    _reentrant: bool = False

    @property
    def metadata_path(self) -> Path:
        """Returns the active lock metadata path."""

        return self.layout.output_tmp_root / "active-command-lock.json"

    def acquire(self) -> bool:
        """Attempts to acquire the workspace lock without waiting."""

        if self.acquired:
            raise RuntimeError("Workspace lock already acquired by this instance")
        if self.metadata_path.parent.resolve() != self.metadata_path.parent.absolute():
            raise RuntimeError("Redirected workspace lock directory")
        inherited_token = os.environ.get(WORKSPACE_LOCK_TOKEN_ENV, "")
        if inherited_token and self._can_reenter(inherited_token):
            self.acquired = True
            self._delegation_token = inherited_token
            self._reentrant = True
            return True

        if not self._acquire_named_mutex():
            return False

        try:
            return self._claim()
        finally:
            if not self.acquired:
                self._release_named_mutex()

    def _claim(self) -> bool:
        self.metadata_path.parent.mkdir(parents=True, exist_ok=True)
        delegation_token = secrets.token_urlsafe(32)
        metadata = {
            "command": self.command,
            "pid": os.getpid(),
            "process_birth": process_birth(),
            "host_platform": sys.platform,
            "machine_name": socket.gethostname(),
            "started_utc": datetime.now(timezone.utc).isoformat(),
            "workspace_root": str(self.layout.emule_workspace_root),
            "workspace_name": self.options.workspace_name,
            "config": self.options.configuration,
            "platform": self.options.platform,
            "delegation_token": delegation_token,
        }
        if os.path.lexists(self.metadata_path):
            if not self._metadata_is_stale():
                return False
            self.metadata_path.unlink()
        try:
            stream = self.metadata_path.open("x", encoding="utf-8", newline="\n")
        except FileExistsError:
            return False
        owned = None
        try:
            with stream:
                owned = os.fstat(stream.fileno())
                json.dump(metadata, stream, indent=2)
                stream.write("\n")
        except BaseException:
            if owned is not None and os.path.lexists(self.metadata_path) and os.path.samestat(owned, self.metadata_path.lstat()):
                self.metadata_path.unlink()
            raise
        self.acquired = True
        self._delegation_token = delegation_token
        return True

    def release(self) -> None:
        """Releases this lock if it is currently held by this process."""

        if not self.acquired:
            return
        if self._reentrant:
            self.acquired = False
            self._delegation_token = None
            self._reentrant = False
            return
        try:
            metadata = self._owner()
            if (metadata.get("pid") == os.getpid()
                    and metadata.get("delegation_token") == self._delegation_token):
                self.metadata_path.unlink(missing_ok=True)
        finally:
            self.acquired = False
            self._delegation_token = None
            self._release_named_mutex()

    def _owner(self) -> dict:
        try:
            info = self.metadata_path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 65536
                    or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError("Unverified workspace lock metadata")
            record = json.loads(self.metadata_path.read_text(encoding="utf-8"))
            return record if isinstance(record, dict) else {}
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    @property
    def delegation_token(self) -> str | None:
        """Returns the token inherited by orchestrated child commands."""

        return self._delegation_token

    def active_owner_text(self) -> str:
        """Returns a human-readable description of the current lock owner."""

        metadata = self._owner()
        if not metadata:
            return "unreadable or incomplete workspace owner record"
        return (
            f"'{metadata.get('command')}' "
            f"(PID {metadata.get('pid')} on {metadata.get('machine_name')}, "
            f"started {metadata.get('started_utc')})"
        )

    def _mutex_name(self) -> str:
        """Returns the Windows named mutex for this workspace root."""

        normalized_root = str(self.layout.emule_workspace_root).rstrip("\\").lower()
        digest = sha256(normalized_root.encode("utf-8")).hexdigest().upper()
        return f"Global\\eMuleBuild-{digest}"

    def _acquire_named_mutex(self) -> bool:
        """Serialize ownership changes even when two commands observe a stale owner."""

        if sys.platform != "win32":
            import fcntl
            # WHY: concurrent stale-record removal can otherwise unlink the
            # replacement owner's metadata. Lock the stable directory inode.
            self.metadata_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.metadata_path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                return False
            except BaseException:
                os.close(fd)
                raise
            self._mutex_handle = fd
            return True

        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_mutex = kernel32.CreateMutexW
        create_mutex.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        create_mutex.restype = ctypes.c_void_p
        wait_for_single_object = kernel32.WaitForSingleObject
        wait_for_single_object.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        wait_for_single_object.restype = ctypes.c_uint32

        handle = create_mutex(None, False, self._mutex_name())
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())

        wait_result = wait_for_single_object(handle, 0)
        if wait_result not in (0x00000000, 0x00000080):
            kernel32.CloseHandle(ctypes.c_void_p(handle))
            return False
        self._mutex_handle = int(handle)
        return True

    def _release_named_mutex(self) -> None:
        """Release the OS guard even when metadata publication failed."""

        if self._mutex_handle is None:
            return
        if sys.platform != "win32":
            os.close(self._mutex_handle)
            self._mutex_handle = None
            return

        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = ctypes.c_void_p(self._mutex_handle)
        kernel32.ReleaseMutex(handle)
        kernel32.CloseHandle(handle)
        self._mutex_handle = None

    def _metadata_is_stale(self) -> bool:
        """Returns whether lock metadata belongs to a missing local process."""

        record = self._owner()
        if not record:
            raise ValueError("Incomplete workspace owner record. Inspect the active command lock before retrying.")
        return self._owner_alive(record) is False

    def _owner_alive(self, metadata):
        if (str(metadata.get("machine_name", "")).casefold() != socket.gethostname().casefold()
                or metadata.get("host_platform", sys.platform) != sys.platform
                or Path(str(metadata.get("workspace_root", ""))) != self.layout.emule_workspace_root):
            return None
        return owner_alive(metadata.get("pid"), metadata.get("process_birth"))

    def _can_reenter(self, inherited_token: str) -> bool:
        """Returns whether this command is a delegated child of the active owner."""

        metadata = self._owner()
        return (
            bool(inherited_token) and secrets.compare_digest(str(metadata.get("delegation_token") or ""), inherited_token)
            and self._owner_alive(metadata) is True
        )
