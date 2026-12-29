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

import psutil

from . import storage as s
from . import storage_plan as plan
from .artifact_audit import audit_workspace_artifacts
from .artifact_receipts import RECEIPT, local_check_receipt
from .build_capacity import host_capacity
from .materialize import ROOT_AGENTS_CONTENT
from .locks import owner_alive
from .reference_health import reference_status
from .tool_retirement import inspect_tools
from .topology import canonical_topology, OPTIONAL_WORKSPACE_PROFILES
from .workstreams import _git

SCHEMA = "emulebb.workspace-health/1"
TASK_KEYS = ("dailyTask", "healthTask", "upstreamTask")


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


def _scheduled_task(name):
    """Read the registered action and the actual result from Windows Task Scheduler."""
    import pythoncom as com

    # WHY: COM returns the XML and result without localized console parsing.
    # Use IDispatch directly so a read-only check creates no gen_py cache.
    def invoke(obj, member, *args, prop=False):
        flags = com.DISPATCH_PROPERTYGET if prop else com.DISPATCH_METHOD
        return obj.Invoke(obj.GetIDsOfNames(member), 0, flags, True, *args)

    try:
        service = com.CoCreateInstance("Schedule.Service", None, com.CLSCTX_INPROC_SERVER, com.IID_IDispatch)
        invoke(service, "Connect")
        task = invoke(invoke(service, "GetFolder", "\\"), "GetTask", name)
        # Scheduler DATE is local wall time. pywin32 attaches a UTC label without converting it.
        last = invoke(task, "LastRunTime", prop=True).replace(tzinfo=None)
        return invoke(task, "Xml", prop=True), {
            "result": invoke(task, "LastTaskResult", prop=True),
            "running": invoke(task, "State", prop=True) == 4,
            "lastRun": last.timestamp() if last.year >= 1970 else None,
        }
    except com.com_error as exc:
        raise RuntimeError("Task Scheduler could not read the registered job") from exc


def _task_matches(xml: str | bytes, spec: dict, *, daily=False) -> bool:
    """Validate the actual scheduled action, including the bound working directory."""
    task = ET.fromstring(xml)
    if task.findtext("./{*}Settings/{*}MultipleInstancesPolicy", "IgnoreNew") != "IgnoreNew":
        return False
    if daily and (task.findtext("./{*}Settings/{*}StartWhenAvailable", "false") != "false"
                  or task.find("./{*}Settings/{*}RestartOnFailure") is not None):
        return False
    triggers = task.findall("./{*}Triggers/*")
    if len(triggers) != 1 or triggers[0].findtext("{*}Enabled", "true") != "true":
        return False
    trigger = triggers[0]
    if any(trigger.find("{*}" + tag) is not None for tag in ("Repetition", "EndBoundary", "RandomDelay")):
        return False
    if spec.get("atLogon"):
        if (not trigger.tag.endswith("LogonTrigger") or trigger.findtext("{*}UserId") != spec["logonUser"]
                or trigger.findtext("{*}Delay") != spec["delay"]):
            return False
    elif (not trigger.tag.endswith("CalendarTrigger")
          or trigger.findtext("{*}ScheduleByDay/{*}DaysInterval") != "1"
          or trigger.findtext("{*}StartBoundary", "")[11:19] != spec["timeLocal"] + ":00"):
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


def _task_status(config):
    """Check all bindings independently so one missing job cannot hide a second failure."""
    matched, runs, issues = {}, {}, []
    for key in TASK_KEYS:
        matched[key] = False
        try:
            spec = config[key]
            xml, run = _scheduled_task(spec["name"])
            runs[key] = run
            matched[key] = _task_matches(xml, spec, daily=key == "dailyTask")
            if not matched[key]:
                issues.append(f"Missing, disabled or changed scheduled action: {key}")
            if not run["running"] and (run["result"] != 0 or run["lastRun"] is None):
                issues.append(f"Scheduled task has no successful last run: {key} (result {run['result']})")
            elif key != "healthTask" and not run["running"] and not 0 <= time.time() - run["lastRun"] <= 2 * plan.DAY:
                issues.append(f"Scheduled task has not run in the last 48 hours: {key}")
        except (ImportError, KeyError, OSError, RuntimeError, ValueError, TypeError, ET.ParseError) as exc:
            issues.append(f"Unable to verify scheduled task {key}: {exc}")
    return matched, runs, issues


def _maintenance(output, config, *, after_login=False):
    issues = []
    data = {"daily": _last_daily(output), "tasks": {}}
    if data["daily"]["state"] in {"failed", "incomplete"}:
        issues.append("Last daily maintenance run did not complete")
    if config.get("dailyTask") and not 0 <= time.time() - data["daily"].get("finishedAt", 0) <= 2 * plan.DAY:
        issues.append("No completed daily maintenance within 48 hours")
    if os.name == "nt" and (after_login or any(key in config for key in TASK_KEYS)):
        data["tasks"], data["runs"], failures = _task_status(config)
        issues.extend(failures)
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
    for key, stamp in (("dailyTask", data["daily"].get("finishedAt")),
                       ("upstreamTask", data.get("upstream", {}).get("observedAt"))):
        run = data.get("runs", {}).get(key)
        if not run or run["running"] or not stamp or not run["lastRun"]:
            continue
        observed = datetime.fromisoformat(stamp).timestamp() if key == "upstreamTask" else stamp
        # WHY: a healthy-looking older snapshot may predate a newer launch.
        # Scheduler records start times at lower precision than producer clocks.
        if observed + 60 < run["lastRun"]:
            issues.append(f"Evidence predates the latest scheduled run: {key}")
    return data, issues


def _profile_ok(config):
    """Check only the operator profile directory and ancestors, never its contents."""
    key = "EMULEBB_LOCAL_TEST_PROFILE_PATH"
    profile = config.get("operatorProfile")
    if profile is None and key not in config["environment"]:
        return True
    if (not isinstance(profile, dict) or profile.get("environment") != key
            or profile.get("owner") != "operator" or profile.get("cleanup") is not False):
        return False
    try:
        path = Path(config["environment"][key])
        mount = Path(config["identities"][profile["volume"]]["mount"])
        if not mount.is_absolute() or not path.is_relative_to(mount) or path == mount:
            return False
        # WHY: the registered disk mount itself can be a reparse point.
        # Reject any further redirect between that mount and the private profile.
        current = mount
        for part in path.relative_to(mount).parts:
            current /= part
            if part == ".." or s._redirected(current.lstat()):
                return False
        return path.is_dir()
    except (OSError, KeyError, TypeError, ValueError):
        return False


def _login_address_ok():
    """Verify the inherited bind address without recording operator network data."""
    import socket

    address = os.environ.get("X_LOCAL_IP")
    if not address:
        return False
    if os.name == "nt":
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            if winreg.QueryValueEx(key, "X_LOCAL_IP")[0] != address:
                return False
    interfaces = psutil.net_if_stats()
    return any(entry.family == socket.AF_INET and entry.address == address
               for name, entries in psutil.net_if_addrs().items()
               if name in interfaces and interfaces[name].isup for entry in entries)


def _runs(output):
    counts = Counter()
    problems = []
    for path in _directories(output, "tmp/local-check"):
        s._storage_path(output, path)
        if not os.path.lexists(path / RECEIPT):
            counts["prior"] += 1
            continue
        try:
            row = local_check_receipt(output, path)
        except (OSError, RuntimeError, ValueError):
            counts["invalid"] += 1
            problems.append(f"Unverified check receipts: {path.name}")
            continue
        counts[row["state"]] += 1
        if row["state"] == "running":
            active = owner_alive(row["pid"], row.get("processBirth"))
            if active is not True:
                detail = "Interrupted check" if active is False else "Unverified check owner"
                problems.append(f"{detail}: {path.name}")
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
        if not _profile_ok(config):
            errors.append("Operator profile missing, redirected or outside its registered volume")
        if after_login:
            try:
                valid = _login_address_ok()
            except (OSError, psutil.Error):
                valid = False
            if not valid:
                errors.append("Login X_LOCAL_IP missing, changed or unavailable on active interfaces")
            for key, path in config["environment"].items():
                if key not in os.environ or Path(os.environ[key]) != Path(path):
                    errors.append(f"Login environment mismatch: {key}")
        check("maintenance", lambda: _maintenance(output, config, after_login=after_login))
        with redirect_stdout(io.StringIO()):
            plan._audit(output, doc, volumes, lambda **row: rows.append(row), strict=True)
        for row in rows:
            if changes := row.get("directoryChanges"):
                errors.append(f"Review {len(changes)} new or replaced output directories: "
                              f"{', '.join(changes[:3])}. Run storage audit before updating directoryReview.")
            if "volume" in row and not row["aboveReserveBytes"] and row["assigned"]:
                errors.append(f"Disk below reserve: {row['volume']}")
        free = shutil.disk_usage(output).free
        if free < config["limitsGiB"]["maintenance"] * s.GIB:
            warnings.append("SSD below maintenance threshold")
        return {"managed": True, "ssdFree": free, "volumes": [row for row in rows if "volume" in row],
                "directoryChanges": [name for row in rows for name in row.get("directoryChanges", [])]}, []

    def tools():
        result = inspect_tools(layout)
        for item in result["items"]:
            if item["status"] in {"review", "eligible"}:
                warnings.append(f"{item['path']}: {item['reason']}")
        return result, result["blockers"]

    check("sources", lambda: _source_status(layout))
    check("capacity", lambda: (host_capacity(), []))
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
