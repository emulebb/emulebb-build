"""Consolidate read-only workspace checks. Save a private snapshot only on request."""
from __future__ import annotations

from collections import Counter
from contextlib import redirect_stdout
from datetime import datetime
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
from uuid import uuid4
import xml.etree.ElementTree as ET

from . import storage as s
from . import storage_plan as plan
from .artifact_audit import audit_workspace_artifacts
from .artifact_receipts import RECEIPT, local_check_receipt
from .materialize import ROOT_AGENTS_CONTENT
from .reference_health import reference_status
from .tool_retirement import inspect_tools
from .topology import canonical_topology, OPTIONAL_WORKSPACE_PROFILES
from .workstreams import _git

SCHEMA = "emulebb.workspace-health/1"


def _directories(output, relative):
    folder = output / relative
    if not os.path.lexists(folder):
        return []
    return sorted(s._storage_path(output, folder).iterdir())


def _source_status(layout):
    root = layout.emule_workspace_root
    findings = audit_workspace_artifacts(layout)
    issues = [f"{item.path}: {item.reason}" for item in findings]
    if (root / "AGENTS.md").read_text(encoding="ascii") != ROOT_AGENTS_CONTENT:
        issues.append("Generated instructions differ from this Builder")
    checkouts = {}

    def inspect(tree):
        if tree in checkouts or any(item.path == tree for item in findings):
            return
        s._storage_path(root, tree)
        dirty = bool(_git(tree, "--no-optional-locks", "status", "--porcelain", reject_warnings=True))
        checkouts[tree] = {"revision": _git(tree, "rev-parse", "HEAD"), "dirty": dirty}
        if dirty:
            issues.append(f"Pending changes: {tree.relative_to(root)}")
        if (tree / ".gitmodules").is_file():
            for entry in _git(tree, "ls-files", "--stage", "-z").split("\0"):
                if entry.startswith("160000 "):
                    child = tree / entry.split("\t", 1)[1]
                    s._storage_path(root, child)
                    if (child / ".git").exists():
                        inspect(child)

    for repo in canonical_topology(profiles=OPTIONAL_WORKSPACE_PROFILES).all_repos():
        path = root / repo.relative_path.replace("\\", "/")
        if not path.exists():
            continue
        s._storage_path(root, path)
        records = _git(path, "worktree", "list", "--porcelain", "-z", reject_warnings=True)
        for row in records.split("\0\0"):
            if not row:
                continue
            tree = Path(row.split("\0")[0].removeprefix("worktree "))
            if not tree.is_relative_to(root) or tree in checkouts or not tree.exists():
                continue
            inspect(tree)
    return {str(k.relative_to(root)): v for k, v in checkouts.items()}, issues


def _last_daily(output):
    """Only a completed apply journal is evidence of actual maintenance."""
    for path in reversed(_directories(output, "reports/storage-maintenance")):
        if path.suffix != ".jsonl":
            continue
        with s._storage_path(output, path).open(encoding="utf-8") as stream:
            header = json.loads(next(stream, "{}"))
            if header.get("action") != "daily" or header.get("apply") is not True:
                continue
            finished = None
            for line in stream:
                row = json.loads(line)
                if "error" in row or "failed" in row:
                    return {"journal": path.name, "state": "failed"}
                if row.get("completed") is True:
                    finished = row.get("finishedAt")
            if not finished:
                return {"journal": path.name, "state": "incomplete"}
            return {"journal": path.name, "state": "passed", "finishedAt": finished}
    return {"state": "pending"}


def _task_matches(xml: bytes, spec: dict) -> bool:
    """Validate the actual scheduled action, including the bound working directory."""
    # schtasks emits console text with an XML declaration claiming UTF-16.
    if xml.startswith(b"<?xml") and os.name == "nt":
        xml = xml.decode("oem")
    task = ET.fromstring(xml)
    triggers = task.findall("./{*}Triggers/*")
    if len(triggers) != 1 or triggers[0].findtext("{*}Enabled", "true") != "true":
        return False
    trigger = triggers[0]
    if spec.get("atLogon"):
        if (not trigger.tag.endswith("LogonTrigger") or trigger.findtext("{*}UserId") != spec["logonUser"]
                or trigger.findtext("{*}Delay") != spec["delay"]):
            return False
    elif (not trigger.tag.endswith("CalendarTrigger")
          or trigger.findtext("{*}ScheduleByDay/{*}DaysInterval") != "1"
          or trigger.findtext("{*}StartBoundary", "")[11:16] != spec["timeLocal"]):
        return False
    principal = task.find("./{*}Principals/{*}Principal")
    if (principal is None or principal.findtext("{*}UserId") != spec["account"]
            or principal.findtext("{*}LogonType") != "InteractiveToken"
            or principal.findtext("{*}RunLevel", "LeastPrivilege") != "LeastPrivilege"):
        return False
    actions = task.findall("./{*}Actions/*")
    if len(actions) != 1 or not actions[0].tag.endswith("Exec"):
        return False
    action = actions[0]
    folder = Path(spec["workingDirectory"])
    executable = Path(action.findtext("{*}Command", ""))
    return (task.findtext("./{*}Settings/{*}Enabled", "true") == "true"
            and folder.is_absolute() and folder.is_dir() and folder.resolve() == folder
            and folder == Path(action.findtext("{*}WorkingDirectory", ""))
            and action.findtext("{*}Arguments") == spec["argument"]
            and executable.is_absolute() and executable.is_file()
            and executable == Path(spec["executable"]))


def _maintenance(output, config):
    issues = []
    data = {"daily": _last_daily(output), "tasks": {}}
    if data["daily"]["state"] in {"failed", "incomplete"}:
        issues.append("Last daily maintenance run did not complete")
    if config.get("dailyTask") and not 0 <= time.time() - data["daily"].get("finishedAt", 0) <= 2 * plan.DAY:
        issues.append("No completed daily maintenance within 48 hours")
    if os.name == "nt":
        for key in ("dailyTask", "healthTask", "upstreamTask"):
            spec = config.get(key)
            if spec:
                query = subprocess.run(["schtasks.exe", "/Query", "/TN", spec["name"], "/XML"],
                                       capture_output=True, timeout=20)
                ok = query.returncode == 0 and _task_matches(query.stdout, spec)
                data["tasks"][key] = ok
                if not ok:
                    issues.append(f"Missing, disabled or changed scheduled action: {key}")
    review = output / "reports/upstream-review/review.json"
    if os.path.lexists(review):
        info = s._json_object(s._storage_path(output, review))
        if (not info or info.get("schema") != "emulebb.upstream-review/1"
                or not isinstance(info.get("pending"), list)):
            issues.append("Invalid upstream review report")
        else:
            data["upstream"] = {"pending": len(info["pending"]), "observedAt": info.get("observedAt")}
            if not 0 <= time.time() - datetime.fromisoformat(info["observedAt"]).timestamp() <= 2 * plan.DAY:
                issues.append("Upstream review timestamp outside the last 48 hours")
    elif config.get("upstreamTask"):
        issues.append("No upstream review report")
    return data, issues


def _runs(output):
    counts = Counter()
    problems = []
    for path in _directories(output, "tmp/local-check"):
        s._storage_path(output, path)
        if not os.path.lexists(path / RECEIPT):
            counts["prior"] += 1
            continue
        row = local_check_receipt(output, path)
        counts[row["state"]] += 1
        if row["state"] == "running" and row["pid"] not in s._running_pids():
            problems.append(f"Interrupted check: {path.name}")
    return dict(counts), problems


def health(layout, *, online=False, after_login=False):
    """Collect independent failures so one unavailable disk cannot mask source drift."""
    output = layout.output_root
    errors, warnings = [], []
    data = {"schema": SCHEMA, "producer": "Builder health", "checkedAt": time.time(),
            "online": online, "afterLogin": after_login, "errors": errors, "warnings": warnings}

    def check(name, function):
        try:
            result, issues = function()
            data[name] = result
            errors.extend(issues)
        except (AttributeError, KeyError, TypeError, ValueError, RuntimeError, OSError,
                subprocess.SubprocessError, ET.ParseError) as exc:
            errors.append(f"{name}: {exc}")

    def disks():
        if not plan.managed_storage(layout.emule_workspace_root):
            return {"managed": False}, []
        doc, volumes, _ = plan.placement(layout)
        config = doc["storage"]
        rows = []
        if after_login:
            if not os.environ.get("X_LOCAL_IP"):
                errors.append("Login environment missing X_LOCAL_IP")
            for key, path in config["environment"].items():
                if key not in os.environ or Path(os.environ[key]) != Path(path):
                    errors.append(f"Login environment mismatch: {key}")
        with redirect_stdout(io.StringIO()):
            plan._audit(output, doc, volumes, lambda **row: rows.append(row), strict=True)
        for row in rows:
            if "volume" in row and not row["aboveReserveBytes"] and row["assigned"]:
                errors.append(f"Disk below reserve: {row['volume']}")
        free = shutil.disk_usage(output).free
        if free < config["limitsGiB"]["maintenance"] * s.GIB:
            warnings.append("SSD below maintenance threshold")
        check("maintenance", lambda: _maintenance(output, config))
        return {"managed": True, "ssdFree": free, "volumes": [row for row in rows if "volume" in row]}, []

    def tools():
        result = inspect_tools(layout)
        for item in result["items"]:
            if item["status"] in {"review", "eligible"}:
                warnings.append(f"{item['path']}: {item['reason']}")
        return result, result["blockers"]

    check("sources", lambda: _source_status(layout))
    check("storage", disks)
    check("checks", lambda: _runs(output))
    check("references", lambda: reference_status(layout, online))
    check("tools", tools)
    data["ok"] = not errors
    return data


def save_health(output: Path, data: dict, *, after_login=False):
    """Keep a single snapshot per mode, without following redirected report directories."""
    parent = s._storage_path(output, output / "reports")
    folder = parent / "workspace-health"
    folder.mkdir(exist_ok=True)
    s._storage_path(output, folder)
    path = folder / ("login.json" if after_login else "latest.json")
    if os.path.lexists(path) and (s._storage_path(output, path).stat().st_nlink != 1
                                 or (s._json_object(path) or {}).get("schema") != SCHEMA):
        raise ValueError(f"Unrecognized health report: {path}")
    temp = folder / f".{uuid4().hex}.tmp"
    try:
        with temp.open("x", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2)
            stream.write("\n")
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)
    return path
