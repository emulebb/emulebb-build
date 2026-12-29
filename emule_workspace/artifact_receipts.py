"""Pair a producer's disposable run with durable evidence under the output root."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import time
from uuid import uuid4

from .release_support import _safe_path
from .locks import process_birth
from . import storage

RECEIPT = ".artifact.json"
SCHEMA = "emulebb.artifact-run/1"
DAY = 86400


def _layout(row: dict) -> tuple[str, str]:
    """Derive both paths from validated names. Never follow an arbitrary JSON path."""
    for key in ("producer", "repo", "stage", "workstream", "runId"):
        if key == "workstream" and row[key] is None:
            continue
        if not isinstance(row[key], str) or not re.fullmatch(r"[\w-][\w.-]*", row[key]):
            raise ValueError(f"Invalid artifact {key}")
    producer, repo, run = row["producer"], row["repo"], row["runId"]
    return f"tmp/{producer}/{run}", f"reports/{producer}/{repo}/{run}"


def _identity(directory: Path) -> str:
    info = directory.lstat()
    if storage._redirected(info) or not stat.S_ISDIR(info.st_mode) or not info.st_ino:
        raise ValueError(f"Unverified artifact directory {directory}")
    return f"{info.st_dev}:{info.st_ino}"


def read_receipt(root: Path, directory: Path) -> dict | None:
    """Read one local marker, returning None only for a directory without a marker."""
    try:
        path = _safe_path(root, directory / RECEIPT)
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        if (storage._redirected(info) or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_size > 16384):
            raise ValueError("Invalid receipt file")
        row = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(row, dict) or row.get("schema") != SCHEMA:
            raise ValueError("Invalid schema")
        if _layout(row) != (row["scratch"], row["reports"]):
            raise ValueError("Unexpected receipt paths")
        relative = directory.relative_to(root).as_posix()
        if relative not in (row["scratch"], row["reports"]) or row["directories"][relative] != _identity(directory):
            raise ValueError("Receipt belongs to another directory")
        if (not isinstance(row["owner"], str) or not re.fullmatch(r"[a-f0-9]{32}", row["owner"])
                or type(row["pid"]) is not int or row["pid"] <= 0
                or type(row["startedAt"]) is not int or row["startedAt"] <= 0):
            raise ValueError("Incomplete run identity")
        if row["state"] == "running":
            if row["finishedAt"] is not None:
                raise ValueError("Inconsistent running state")
        elif (row["state"] not in ("passed", "failed", "cancelled")
              or type(row["finishedAt"]) is not int or row["finishedAt"] < row["startedAt"]):
            raise ValueError("Incomplete terminal state")
        return row
    except (KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
        raise ValueError(f"Unverified artifact receipt at {directory}: {error}") from error


def _write(directory: Path, row: dict) -> None:
    temporary = directory / f".{uuid4().hex}.tmp"
    stream = temporary.open("x", encoding="utf-8")
    try:
        with stream:
            json.dump(row, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, directory / RECEIPT)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def owned_run(root: Path, *, producer: str, repo: str, stage: str, run_id: str, workstream: str | None = None):
    """Exclusively create both directories and commit the evidence before releasing scratch."""
    running = {"schema": SCHEMA, "producer": producer, "repo": repo, "stage": stage,
               "workstream": workstream, "runId": run_id, "owner": uuid4().hex,
               "pid": os.getpid(), "processBirth": process_birth(), "startedAt": int(time.time()),
               "finishedAt": None, "state": "running"}
    running["scratch"], running["reports"] = _layout(running)
    scratch = _safe_path(root, root / running["scratch"])
    reports = _safe_path(root, root / running["reports"])
    identities = running["directories"] = {}
    try:
        for directory in (reports, scratch):
            directory.mkdir(parents=True)
            identities[directory.relative_to(root).as_posix()] = _identity(directory)
        for directory in (reports, scratch):
            _write(directory, running)
    except BaseException as error:
        # Setup admitted no payload. Reclaim only our own markers and empty directories.
        for relative, identity in identities.items():
            directory = root / relative
            try:
                if _identity(_safe_path(root, directory)) != identity:
                    raise ValueError("Directory replaced during setup")
                if read_receipt(root, directory) == running:
                    (directory / RECEIPT).unlink()
                directory.rmdir()
            except (OSError, RuntimeError, ValueError) as failure:
                error.add_note(f"Preserved incomplete run directory {directory}: {failure}")
        raise

    def finish(state: str) -> None:
        terminal = {**running, "state": state, "finishedAt": int(time.time())}
        for directory in (reports, scratch):
            if read_receipt(root, directory) != running:
                raise ValueError(f"Artifact ownership changed in {directory}")
            _write(directory, terminal)

    try:
        yield running["owner"]
    except BaseException as error:
        try:
            finish("failed" if isinstance(error, Exception) else "cancelled")
        except (OSError, RuntimeError, ValueError) as failure:
            error.add_note(f"Artifact finalization failed, preserve {scratch}: {failure}")
        raise
    else:
        finish("passed")


@contextmanager
def local_check_run(root: Path, *, repo: str, stage: str, run_id: str, workstream: str | None = None):
    """Keep failures for review and discard only this producer's successful scratch."""
    scratch = root / "tmp/local-check" / run_id
    with owned_run(root, producer="local-check", repo=repo, stage=stage, run_id=run_id,
                   workstream=workstream) as owner:
        yield
    try:
        storage.discard_check_scratch(root, scratch, owner=owner)
        if scratch.exists():
            print(f"Preserved validation scratch for review: {scratch}")
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Preserved validation scratch: {exc}")


BUILDER_STAGES = frozenset({"builder-unit", "rust-profile-imports", "rust-release-package"})


@contextmanager
def builder_check_run(root: Path, *, stage: str, workstream: str | None):
    """Pair a selected Builder test with the normal local-check storage lifecycle."""
    if stage not in BUILDER_STAGES:
        raise ValueError("Unexpected Builder test stage")
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    with local_check_run(root, repo="emulebb-build", stage=stage, workstream=workstream, run_id=run_id):
        yield root / "tmp/local-check" / run_id, root / "reports/local-check/emulebb-build" / run_id


def local_check_receipt(root: Path, path: Path) -> dict:
    """Require matching scratch and evidence before any local-check retirement."""
    row = read_receipt(root, path)
    if (not row or row["producer"] != "local-check"
            or (row["stage"] not in {"commit", "push", "dev", "full"}
                and not (row["repo"] == "emulebb-build" and row["stage"] in BUILDER_STAGES))
            or not re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{8}", row["runId"])
            or root / row["scratch"] != path or read_receipt(root, root / row["reports"]) != row):
        raise ValueError(f"Missing or mismatched local-check receipts for {path}")
    return row


def local_check_retention(root: Path, path: Path, now: float) -> int | None:
    """Return the existing age floor. Incomplete, held and ambiguous runs remain for review."""
    row = local_check_receipt(root, path)
    if row["state"] == "running" or storage._held(root / row["reports"]):
        return None
    age = DAY if row["state"] == "passed" else 7 * DAY
    return age if row["finishedAt"] < now - age else None
