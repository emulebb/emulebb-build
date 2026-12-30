"""Safety boundaries for reporting and retiring versioned workspace tools."""
from contextlib import nullcontext
import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from emule_workspace import tool_retirement as tools


def _pin(root, uv):
    builder = root / "emulebb-build"
    pin = builder / tools._UV
    pin.parent.mkdir(parents=True)
    pin.write_text(json.dumps({"version": uv}))
    (builder / ".python-version").write_text("3.15.3")
    rust = root / "emulebb-rust/tools/ci-toolchain.json"
    rust.parent.mkdir(parents=True)
    rust.write_text(json.dumps({"go": "1.27.5", "node": "22.0.1", "npm": "11.0.0", "cargo_deny": "1.2.3",
                                "python": "3.15.3", "shellcheck": {"version": "0.12.0"}}))


@pytest.fixture
def installation(tmp_path, monkeypatch):
    workspace, output = tmp_path / "workspace", tmp_path / "out"
    _pin(workspace / "repos", "0.9.2")
    install = output / "tools/uv/0.9.1"
    binary = install / "native" / ("uv.exe" if os.name == "nt" else "uv")
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"fixture uv")
    archive = output / "cache/workspace-python/0.9.1" / ("uv-native.zip" if os.name == "nt" else "uv-native.tar.gz")
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"fixture archive")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    monkeypatch.setattr(tools.runtime, "host_target", lambda: "native")
    monkeypatch.setattr(tools.runtime, "_uv_binary", lambda *_: b"fixture uv")
    monkeypatch.setattr(tools, "_git", lambda _, action, *args: "commit" if action == "log" else
                        json.dumps({"version": "0.9.1", "sha256": {"native": digest}}))
    monkeypatch.setattr(tools, "_consumers", lambda: set())
    monkeypatch.setattr(tools, "_replacement", lambda *_: None)
    monkeypatch.setattr(tools, "workspace_lifecycle_guard", lambda *_: nullcontext())
    layout = SimpleNamespace(emule_workspace_root=workspace, output_root=output)
    return layout, binary, archive


def test_preview_preserves_opaque_families_and_only_exact_apply_retires_the_verified_pair(installation):
    layout, binary, archive = installation
    output = layout.output_root
    protected = ("tools/python/managed/cpython-3.15.2-linux-x86_64-gnu", "tools/node/22.0.1",
                 "tools/python/workspace/native/3.15.2", "tools/npm/10.5.1", "tools/signing",
                 "tools/unknown", "tools/android-sdk", "tools/github-actions-runner")
    for folder in protected:
        (output / folder).mkdir(parents=True)
    rows = {row["path"]: row["status"] for row in tools.inspect_tools(layout)["items"]}
    assert rows["tools/node/22.0.1"] == "active"
    assert rows["tools/npm/10.5.1"] == "review"
    assert [path for path, status in rows.items() if status == "eligible"] == ["tools/uv/0.9.1"]
    assert binary.exists() and archive.exists()
    for path in ("tools/uv", "tools/npm/10.5.1", "tools/uv/../unknown"):
        with pytest.raises(ValueError, match="eligible"):
            tools.inspect_tools(layout, retire=path)
    tools.inspect_tools(layout, retire="tools/uv/0.9.1")
    assert not binary.parent.parent.exists() and not archive.parent.exists()
    assert all((output / folder).exists() for folder in protected)


def test_workstream_pin_and_incomplete_registration_block_retirement(installation, monkeypatch):
    layout, binary, archive = installation
    agent = layout.emule_workspace_root / "workspaces/agents/other"
    _pin(agent, "0.9.1")
    assert tools.inspect_tools(layout)["blockers"]
    receipt = layout.output_root / "tmp/workstreams/other.json"
    receipt.parent.mkdir(parents=True)
    receipt.touch()
    monkeypatch.setattr(tools, "_registration", lambda *_: {"repositories": {
        "emulebb-build": {"path": str(agent / "emulebb-build")},
    }})
    assert tools.inspect_tools(layout)["pins"]["uv"] == ["0.9.1", "0.9.2"]
    with pytest.raises(ValueError, match="eligible"):
        tools.inspect_tools(layout, retire="tools/uv/0.9.1")
    assert binary.exists() and archive.exists()


@pytest.mark.parametrize("fault", ["hold", "unexpected", "archive", "binary", "consumer", "path", "changed", "link"])
def test_retirement_requires_complete_evidence_and_idle_consumers(installation, monkeypatch, fault, request):
    layout, binary, archive = installation
    if fault == "hold":
        hold = layout.output_root / "tools/.retain"
        hold.touch(exist_ok=False)
        request.addfinalizer(hold.unlink)
    if fault == "unexpected":
        (binary.parent / "operator-input").touch()
    if fault == "link":
        (layout.output_root / "shared").hardlink_to(binary)
    if fault in ("archive", "binary"):
        (binary if fault == "binary" else archive).write_bytes(b"changed")
    if fault == "consumer":
        monkeypatch.setattr(tools, "_consumers", lambda: {"uv"})
    if fault == "path":
        monkeypatch.setenv("PATH", str(binary.parent))
    if fault == "changed":
        snapshots = iter([set(), {"uv"}])
        monkeypatch.setattr(tools, "_consumers", lambda: next(snapshots))
    with pytest.raises(ValueError):
        tools.inspect_tools(layout, retire="tools/uv/0.9.1")
    assert binary.exists() and archive.exists()


def test_missing_replacement_prevents_retirement(installation, monkeypatch):
    layout, binary, archive = installation

    def missing(*args):
        raise FileNotFoundError("replacement")

    monkeypatch.setattr(tools, "_replacement", missing)
    with pytest.raises(ValueError, match="eligible"):
        tools.inspect_tools(layout, retire="tools/uv/0.9.1")
    assert binary.exists() and archive.exists()


def test_unavailable_process_snapshot_preserves_tools_and_reports_pins(installation, monkeypatch):
    layout, binary, archive = installation

    def unavailable():
        raise RuntimeError("no process inventory")

    monkeypatch.setattr(tools, "_consumers", unavailable)
    report = tools.inspect_tools(layout)
    assert report["blockers"] and report["pins"]["uv"] == ["0.9.2"]
    with pytest.raises(ValueError, match="eligible"):
        tools.inspect_tools(layout, retire="tools/uv/0.9.1")
    assert binary.exists() and archive.exists()
