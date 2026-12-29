"""Offline tests for the locally supervised Windows x86 Actions listener."""

import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
from unittest.mock import Mock

import click
import psutil
import pytest

from emule_workspace import windows_x86_runner as worker


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.fixture
def local(tmp_path, monkeypatch):
    root, disk = tmp_path / "output", tmp_path / "assigned"
    layout = SimpleNamespace(emule_workspace_root=tmp_path / "source", output_root=root, output_tmp_root=root / "tmp",
                             build_repo_root=Path.cwd().resolve())
    home = root / worker._RUNNER
    for folder in (disk, layout.output_tmp_root, home / "_work", home / "_diag"):
        folder.mkdir(parents=True)
    registration = _write(home / ".runner", {
        "agentId": 1020, "poolId": 3, "poolName": worker._GROUP,
        "gitHubUrl": "https://github.com/emulebb", "workFolder": "_work",
    })
    qemu = root / "tools/emulator"
    for name in set(worker._PINS) - {"inputs", "base receipt", "tools receipt"}:
        parent = home if name.startswith(("run", "bin")) else qemu
        artifact = parent / name
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_bytes(name.encode())
        monkeypatch.setitem(worker._PINS, name, worker.sha256(artifact))
    tools = root / "reports/kit"
    tools.mkdir(parents=True)
    hashes = {}
    for name in worker._TOOLS:
        (tools / name).write_bytes(name.encode())
        hashes[name] = worker.sha256(tools / name)
    receipt = _write(root / "reports/tools.json", {"tools": hashes})
    base = disk / "base.qcow2"
    base.write_bytes(b"sample")
    proof = _write(root / "reports/base.json", {
        "newBase": base.name, "coldComparedEqual": True, "integrity": {"check-errors": 0, "image-end-offset": 6},
    })
    env = {"EMULEBB_WINDOWS_X86_" + key: str(path)
           for key, path in zip(worker._KEYS, (qemu, base, proof, tools, receipt), strict=True)}
    inputs = _write(root / worker._INPUTS, {
        "scope": "local-operator-inputs", "runnerGroup": worker._GROUP,
        "workflow": worker._WORKFLOW, "environment": env,
    })
    for key, path in (("inputs", inputs), ("tools receipt", receipt), ("base receipt", proof)):
        monkeypatch.setitem(worker._PINS, key, worker.sha256(path))
    default = tmp_path / "default"
    doc = {"storage": {"environment": {worker._VOLUME: str(default)}}, "workloads": {"windows-x86": "selected"},
           "legacyProofs": {"windows-x86-unattended-base": {"path": str(base)}}}
    guest = SimpleNamespace(inherited_volume=Mock(return_value=default), configured_volume=Mock(return_value=disk),
                            LEASE_NAME=".lease")
    monkeypatch.setattr(worker.storage_plan, "placement", lambda layout: (doc, {"selected": disk}, guest))
    monkeypatch.setattr(psutil, "process_iter", lambda attrs: [])
    system = tmp_path / "system"
    command = system / "System32/cmd.exe"
    command.parent.mkdir(parents=True)
    command.touch()
    inherited = {key: "inherited" for key in worker._INHERITED}
    inherited.update({"SYSTEMROOT": str(system), "COMSPEC": str(command), worker._VOLUME: str(default),
                      "EMULEBB_WORKSPACE_LOCK_TOKEN": "private", "GH_TOKEN": "private"})
    monkeypatch.setattr(worker, "os", SimpleNamespace(environ=inherited, path=os.path, name="nt"))
    # All subprocesses are forbidden unless the test substitutes a local observer.
    monkeypatch.setattr(worker, "subprocess", SimpleNamespace(run=Mock(side_effect=AssertionError), DEVNULL=-3))
    base.chmod(stat.S_IREAD)
    try:
        yield SimpleNamespace(layout=layout, guest=guest, disk=disk, default=default, inherited=inherited, env=env,
                              home=home, registration=registration, command=command, base=base, proof=proof,
                              qemu=qemu, tools=tools, receipt=receipt, inputs=inputs)
    finally:
        base.chmod(stat.S_IREAD | stat.S_IWRITE)


@pytest.mark.parametrize("explicit", [True, False])
def test_check_is_read_only(local, explicit, monkeypatch):
    lock = Mock(side_effect=AssertionError)
    monkeypatch.setattr(worker, "_locked", lock)
    before = dict(local.inherited)
    worker.main.callback.__wrapped__(check=explicit, once=False, layout=local.layout, workspace_options=None)
    local.guest.configured_volume.assert_called_once_with(
        required=True, workload="windows-x86", workspace=local.layout.emule_workspace_root,
    )
    assert not list(local.layout.output_tmp_root.iterdir())
    assert not (local.disk / local.guest.LEASE_NAME).exists()
    assert local.inherited == before


@pytest.mark.parametrize("field,value", [
    ("agentId", 7), ("poolId", 4), ("poolName", "default"), ("workFolder", "../elsewhere"),
    ("gitHubUrl", "https://github.com/example"),
])
def test_refuse_other_registration(local, field, value):
    registration = json.loads(local.registration.read_bytes())
    _write(local.registration, {**registration, field: value})
    with pytest.raises(ValueError, match="registration"):
        worker._prepare(local.layout)


@pytest.mark.parametrize("name", ["inputs", "receipt", "proof", "firmware", "tool", "helper", "override", "writable"])
def test_refuse_drift(local, name):
    if name == "writable":
        local.base.chmod(stat.S_IWRITE | stat.S_IREAD)
    else:
        target = {"inputs": local.inputs, "receipt": local.receipt, "proof": local.proof,
                  "firmware": local.qemu / "share/bios-256k.bin", "tool": local.tools / "git.zip",
                  "helper": local.home / "run.cmd", "override": local.home / ".env"}[name]
        target.write_bytes(b"changed")
    with pytest.raises(ValueError):
        worker._prepare(local.layout)


def test_reject_unexpected_environment_key_even_with_refreshed_hash(local, monkeypatch):
    inputs = json.loads(local.inputs.read_bytes())
    inputs["environment"]["PATH"] = "unexpected"
    _write(local.inputs, inputs)
    monkeypatch.setitem(worker._PINS, "inputs", worker.sha256(local.inputs))
    with pytest.raises(ValueError, match="operator inputs"):
        worker._prepare(local.layout)


def test_refuse_busy_or_changed_disk(local):
    lease = local.disk / local.guest.LEASE_NAME
    lease.mkdir()
    with pytest.raises(RuntimeError, match="leased"):
        worker._prepare(local.layout)
    assert lease.exists()
    local.guest.configured_volume.return_value = local.default
    with pytest.raises(ValueError, match="workload"):
        worker._prepare(local.layout)


def test_refuse_active_worker(local, monkeypatch):
    proc = SimpleNamespace(info={"name": "Runner.Listener.exe"},
                           exe=lambda: str(local.home / "bin/Runner.Listener.exe"))
    monkeypatch.setattr(psutil, "process_iter", lambda attrs: [proc])
    with pytest.raises(RuntimeError, match="already active"):
        worker._prepare(local.layout)


def test_check_and_start_are_exclusive(local):
    with pytest.raises(click.UsageError):
        worker.main.callback.__wrapped__(check=True, once=True, layout=local.layout, workspace_options=None)


@pytest.mark.parametrize("status", [0, 7])
def test_only_supervised_child_gets_guest_inputs(local, monkeypatch, status):
    before = dict(local.inherited)

    def launch(argv, *, cwd, env, stdin, stdout, stderr):
        assert argv == [str(local.command), "/d", "/c", r".\run.cmd", "--once"]
        assert cwd == local.home and stdin == stdout == stderr == worker.subprocess.DEVNULL
        assert env[worker._VOLUME] == str(local.disk)
        assert env.items() >= local.env.items()
        assert all(env[key] == before[key] for key in worker._INHERITED)
        assert "GH_TOKEN" not in env and "EMULEBB_WORKSPACE_LOCK_TOKEN" not in env
        assert Path(env["TEMP"]).parent == local.layout.output_tmp_root and Path(env["TEMP"]).is_dir()
        return SimpleNamespace(returncode=status)

    lock = Mock(return_value=worker._once)
    monkeypatch.setattr(worker, "_locked", lock)
    observe = Mock(side_effect=launch)
    monkeypatch.setattr(worker.subprocess, "run", observe)

    def invoke():
        worker.main.callback.__wrapped__(check=False, once=True, layout=local.layout, workspace_options=None)

    if status:
        with pytest.raises(click.ClickException, match="status 7"):
            invoke()
    else:
        invoke()
    lock.assert_called_once_with("windows-x86-runner", worker._once)
    observe.assert_called_once()
    assert local.inherited == before
    assert not list(local.layout.output_tmp_root.iterdir())
