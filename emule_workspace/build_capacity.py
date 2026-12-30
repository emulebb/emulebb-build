"""Size local Cargo concurrency without changing the operator's environment."""

from __future__ import annotations

import os
import re
import subprocess

import psutil


GIB = 1 << 30
# Leave room for the desktop, container services, native build tools and linkers.
RESERVE = 6 * GIB
PER_JOB = 4 * GIB


def _jobs(cpus: int, available: int) -> int:
    return max(1, min(cpus, (available - RESERVE) // PER_JOB))


def host_capacity():
    memory = psutil.virtual_memory()
    cpus = getattr(os, "process_cpu_count", os.cpu_count)() or 1
    try:
        affinity = psutil.Process().cpu_affinity()
        if affinity:
            cpus = min(cpus, len(affinity))
    except (AttributeError, OSError, psutil.Error):
        pass
    return {"cpus": cpus, "totalBytes": memory.total, "availableBytes": memory.available,
            "nativeJobLimit": _jobs(cpus, memory.available)}


def limit_native_jobs(environment):
    """Only lower native parallelism under pressure. Leave Cargo's default otherwise."""
    if os.name != "nt" or environment.get("GITHUB_ACTIONS") == "true" or "CARGO_BUILD_JOBS" in environment:
        return
    capacity = host_capacity()
    jobs = capacity["nativeJobLimit"]
    if jobs < capacity["cpus"]:
        environment["CARGO_BUILD_JOBS"] = str(jobs)
        print(f"Reducing local Cargo jobs to {jobs} for available memory", flush=True)


def wsl_cargo_jobs(docker) -> int:
    """Use the selected running engine and WSL guest, never start a separate distro."""
    host = host_capacity()
    fallback = min(4, host["nativeJobLimit"])
    try:
        engine = docker.run("info", "--format", "{{.NCPU}} {{.MemTotal}}", capture=True, timeout=10)
        cores, total = map(int, engine.stdout.split())
        if cores < 1 or total < 1:
            raise ValueError("Unexpected Docker capacity")
        cores = min(8, max(1, min(cores, host["cpus"]) - 1))
        fallback = min(fallback, _jobs(cores, total))
        memory = subprocess.run([*docker.prefix, "cat", "/proc/meminfo"], check=True,
                                capture_output=True, text=True, timeout=10)
        match = re.search(r"^MemAvailable:\s+(\d+) kB$", memory.stdout, re.MULTILINE)
        if not match:
            raise ValueError("Unexpected WSL capacity")
        available = int(match[1]) * 1024
    except (OSError, ValueError, subprocess.SubprocessError):
        print(f"WSL capacity unavailable, using {fallback} Cargo jobs", flush=True)
        return fallback
    # Guest RAM is backed by Windows. Count the smaller budget, never the sum.
    return _jobs(cores, min(available, total, host["availableBytes"]))
