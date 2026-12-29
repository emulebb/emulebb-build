from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import psutil
import pytest

from emule_workspace.config import WorkspaceOptions
from emule_workspace.locks import WORKSPACE_LOCK_TOKEN_ENV, WorkspaceLock
from emule_workspace import locks


def make_lock(tmp_path: Path, command: str = "validate") -> WorkspaceLock:
    """Builds a lock with the filesystem fields used by lock metadata."""

    root = (tmp_path / "WorkspaceRoot").resolve()
    layout = SimpleNamespace(
        emule_workspace_root=root,
        workspace_root=root / "workspaces" / "workspace",
        output_tmp_root=(tmp_path / "output" / "tmp").resolve(),
    )
    options = WorkspaceOptions(workspace_root=root)
    return WorkspaceLock(layout=layout, command=command, options=options)


def test_mutex_name_uses_workspace_prefix(tmp_path: Path) -> None:
    layout = SimpleNamespace(
        emule_workspace_root=(tmp_path / "WorkspaceRoot").resolve(),
        workspace_root=tmp_path / "WorkspaceRoot" / "workspaces" / "workspace",
    )
    options = WorkspaceOptions(workspace_root=layout.emule_workspace_root)

    lock = WorkspaceLock(layout=layout, command="validate", options=options)
    digest = lock._mutex_name().removeprefix("Global\\eMuleBuild-")

    assert lock._mutex_name().startswith("Global\\eMuleBuild-")
    assert digest == digest.upper()
    assert len(digest) == 64


def test_acquire_records_delegation_token(tmp_path: Path, monkeypatch) -> None:
    lock = make_lock(tmp_path)
    monkeypatch.delenv(WORKSPACE_LOCK_TOKEN_ENV, raising=False)
    monkeypatch.setattr(lock, "_acquire_named_mutex", lambda: True)
    monkeypatch.setattr(lock, "_release_named_mutex", lambda: None)

    assert lock.acquire() is True
    metadata = json.loads(lock.metadata_path.read_text(encoding="utf-8"))

    assert lock.delegation_token
    assert metadata["delegation_token"] == lock.delegation_token
    lock.release()
    assert not lock.metadata_path.exists()


def test_delegated_child_reenters_without_releasing_parent_metadata(tmp_path: Path, monkeypatch) -> None:
    parent = make_lock(tmp_path, "test release-campaign")
    monkeypatch.delenv(WORKSPACE_LOCK_TOKEN_ENV, raising=False)
    monkeypatch.setattr(parent, "_acquire_named_mutex", lambda: True)
    monkeypatch.setattr(parent, "_release_named_mutex", lambda: None)
    assert parent.acquire() is True
    assert parent.delegation_token

    child = make_lock(tmp_path, "test rust-unit")
    monkeypatch.setenv(WORKSPACE_LOCK_TOKEN_ENV, parent.delegation_token)
    monkeypatch.setattr(child, "_acquire_named_mutex", lambda: (_ for _ in ()).throw(AssertionError("mutex used")))

    assert child.acquire() is True
    assert child.delegation_token == parent.delegation_token
    child.release()
    assert parent.metadata_path.is_file()

    parent.release()
    assert not parent.metadata_path.exists()


def test_reused_pid_cannot_keep_old_owner_or_delegate(tmp_path, monkeypatch):
    monkeypatch.delenv(WORKSPACE_LOCK_TOKEN_ENV, raising=False)
    lock = make_lock(tmp_path)
    assert lock.acquire()
    owner = json.loads(lock.metadata_path.read_text())
    lock.release()
    owner["process_birth"] -= 3600
    lock.metadata_path.write_text(json.dumps(owner))
    assert not lock._can_reenter(owner["delegation_token"])
    assert lock.acquire()
    assert lock.delegation_token != owner["delegation_token"]
    lock.release()


def test_unknown_owner_keeps_metadata_and_does_not_delegate(tmp_path, monkeypatch):
    monkeypatch.delenv(WORKSPACE_LOCK_TOKEN_ENV, raising=False)
    lock = make_lock(tmp_path)
    assert lock.acquire()
    original = lock.metadata_path.read_bytes()
    token = lock.delegation_token
    lock.release()
    lock.metadata_path.write_bytes(original)

    def denied(pid):
        raise psutil.AccessDenied(pid)

    monkeypatch.setattr(psutil, "Process", denied)
    assert locks.owner_alive(os.getpid()) is None
    assert not lock._metadata_is_stale()
    assert not lock._can_reenter(token)
    assert lock.metadata_path.read_bytes() == original


def test_publish_failure_releases_guard_and_only_removes_own_record(tmp_path, monkeypatch):
    monkeypatch.delenv(WORKSPACE_LOCK_TOKEN_ENV, raising=False)
    lock = make_lock(tmp_path)
    with monkeypatch.context() as scoped:
        def fail(*args, **kwargs):
            raise OSError("disk full")
        scoped.setattr(json, "dump", fail)
        with pytest.raises(OSError, match="disk full"):
            lock.acquire()
    assert lock._mutex_handle is None and not lock.metadata_path.exists()
    assert lock.acquire()
    replacement = json.loads(lock.metadata_path.read_text())
    replacement["delegation_token"] = "other-owner"
    lock.metadata_path.write_text(json.dumps(replacement))
    lock.release()
    assert lock._mutex_handle is None and lock.metadata_path.exists()


def test_wrong_delegation_token_does_not_bypass_active_owner(tmp_path: Path, monkeypatch) -> None:
    parent = make_lock(tmp_path, "test release-campaign")
    monkeypatch.delenv(WORKSPACE_LOCK_TOKEN_ENV, raising=False)
    monkeypatch.setattr(parent, "_acquire_named_mutex", lambda: True)
    monkeypatch.setattr(parent, "_release_named_mutex", lambda: None)
    assert parent.acquire() is True

    child = make_lock(tmp_path, "test rust-unit")
    monkeypatch.setenv(WORKSPACE_LOCK_TOKEN_ENV, "not-the-parent-token")
    monkeypatch.setattr(child, "_acquire_named_mutex", lambda: False)

    assert child.acquire() is False
    assert child.delegation_token is None
    parent.release()
