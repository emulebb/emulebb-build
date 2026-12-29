"""Local resource budgets must respect the execution host and explicit selections."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_workspace import build_capacity as capacity
from emule_workspace.rust_source_cache import container_cargo_jobs


@pytest.mark.parametrize(("cores", "host", "guest", "limit", "expected"), [
    (8, 47, 37, 40, 7),
    (8, 15, 37, 40, 2),
    (8, 47, 19, 40, 3),
    (8, 47, 37, 14, 2),
    (4, 47, 37, 40, 3),
    (1, 2, 2, 2, 1),
    (64, 256, 256, 256, 8),
])
def test_local_wsl_budget(monkeypatch, cores, host, guest, limit, expected):
    monkeypatch.delenv("CARGO_BUILD_JOBS", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(capacity, "host_capacity", lambda: {
        "cpus": 16, "nativeJobLimit": 16, "availableBytes": host * capacity.GIB})
    docker = SimpleNamespace(prefix=["wsl.exe", "-d", "selected", "--"],
                             run=Mock(return_value=SimpleNamespace(stdout=f"{cores} {limit * capacity.GIB}")))
    probe = Mock(return_value=SimpleNamespace(stdout=f"MemAvailable:   {guest * 1024**2} kB\n"))
    monkeypatch.setattr(capacity.subprocess, "run", probe)
    assert container_cargo_jobs(docker=docker) == expected
    assert probe.call_args.args[0] == [*docker.prefix, "cat", "/proc/meminfo"]


def test_budget_precedence_and_fallback(monkeypatch):
    docker = SimpleNamespace(prefix=["wsl.exe"], run=Mock(side_effect=OSError("unavailable")))
    monkeypatch.setattr(capacity, "host_capacity", lambda: {"nativeJobLimit": 2})
    monkeypatch.setenv("CARGO_BUILD_JOBS", "6")
    assert container_cargo_jobs(3, docker=docker) == 3
    assert container_cargo_jobs(docker=docker) == 6
    monkeypatch.setenv("CARGO_BUILD_JOBS", "0")
    with pytest.raises(ValueError, match="positive integer"):
        container_cargo_jobs(docker=docker)
    monkeypatch.delenv("CARGO_BUILD_JOBS")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert container_cargo_jobs(docker=docker) == 4
    monkeypatch.delenv("GITHUB_ACTIONS")
    assert container_cargo_jobs() == 4
    docker.run.assert_not_called()
    assert container_cargo_jobs(docker=docker) == 2


def test_missing_guest_memory_respects_known_engine_limits(monkeypatch):
    monkeypatch.setattr(capacity, "host_capacity", lambda: {"cpus": 8, "nativeJobLimit": 8})
    docker = SimpleNamespace(prefix=["wsl.exe"], run=Mock(return_value=SimpleNamespace(
        stdout=f"3 {40 * capacity.GIB}")))
    monkeypatch.setattr(capacity.subprocess, "run", Mock(return_value=SimpleNamespace(stdout="")))
    assert capacity.wsl_cargo_jobs(docker) == 2


def test_native_memory_pressure_changes_only_unconfigured_windows_children(monkeypatch):
    monkeypatch.setattr(capacity, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(capacity, "host_capacity", lambda: {"cpus": 8, "nativeJobLimit": 2})
    environment = {}
    capacity.limit_native_jobs(environment)
    assert environment == {"CARGO_BUILD_JOBS": "2"}
    for original in ({"CARGO_BUILD_JOBS": "5"}, {"GITHUB_ACTIONS": "true"}):
        child = original.copy()
        capacity.limit_native_jobs(child)
        assert child == original
    monkeypatch.setattr(capacity, "host_capacity", lambda: {"cpus": 8, "nativeJobLimit": 8})
    child = {}
    capacity.limit_native_jobs(child)
    assert not child
