"""Storage placement checks never repair or retire stale lifecycle records."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import workstream_storage as audit


@pytest.fixture
def lane(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    output = tmp_path / "output"
    receipt = output / "tmp/workstreams/topic.json"
    receipt.parent.mkdir(parents=True)
    (receipt.parent / ".lifecycle.lock").touch()
    source = workspace / "workspaces/agents/topic/emulebb-rust"
    source.mkdir(parents=True)
    registration = {"schema": 1, "id": "topic", "state": "ready", "owner": "parent",
                    "workspace_root": str(workspace), "branch": "feature/topic",
                    "repositories": {"emulebb-rust": {"path": str(source), "branch": "feature/topic"}}}
    receipt.write_text(json.dumps(registration), encoding="utf-8")

    def resolve(selected, root, *, workstream_id):
        assert selected == workspace and root == output and workstream_id == "topic"
        if not source.is_dir():
            raise RuntimeError("Missing workstream checkout")
        return registration

    monkeypatch.setattr(audit, "resolve_workstream", resolve)
    target = output / "tools/workstreams/topic/emulebb-rust/x86_64-pc-windows-msvc"
    (target / "bin/webui").mkdir(parents=True)
    (target / "bin/webui/index.html").write_bytes(b"html")
    (target / "bin/emulebb-rust.exe").write_bytes(b"binary")
    stage = target / audit.stages.RECEIPT
    metadata = {"schema": audit.stages.SCHEMA, "workstream": "topic", "stageRoot": str(target),
                "target": target.name, "producerFlavor": "regular", "files": audit.stages._inventory(target, target.name),
                "source": {"path": str(source), "revision": "a" * 40}}
    stage.write_text(json.dumps(metadata), encoding="utf-8")

    def drift():
        return [Path(item) for family in ("tmp", "tools")
                for item in audit.workstream_drift(output, output / family, workspace=workspace)]

    return SimpleNamespace(drift=drift, output=output, receipt=receipt, source=source,
                           target=target, stage=stage, metadata=metadata)


def test_valid_stage_uses_metadata_only(lane, monkeypatch):
    monkeypatch.setattr(audit.stages, "_inventory", lambda *_: pytest.fail("placement rehashed binary payloads"))
    assert not lane.drift()
    assert list(audit.workstream_drift(lane.output, lane.output / "tmp")) == [str(lane.receipt)]


@pytest.mark.parametrize("case", ["missing", "malformed", "incomplete", "unregistered", "removed"])
def test_unverified_workstream_preserves_runtime_and_journal(lane, case):
    if case == "missing":
        lane.receipt.unlink()
    elif case == "malformed":
        lane.receipt.write_text("{")
    elif case == "incomplete":
        lane.receipt.write_text('{"schema":1,"state":"retiring-repository"}')
    elif case == "unregistered":
        lane.receipt.write_text('{"schema":1,"state":"ready","owner":"parent","repositories":{}}')
    else:
        lane.source.rmdir()
    expected = [lane.target.parent.parent]
    if lane.receipt.exists():
        expected.insert(0, lane.receipt)
    assert lane.drift() == expected
    assert lane.stage.exists()
    assert lane.receipt.exists() == (case != "missing")


@pytest.mark.parametrize("case", ["malformed", "missing", "wrong-owner", "source", "size", "duplicate",
                                  "extra", "empty", "unsupported", "unsupported-receipted", "redirect"])
def test_unowned_payload_is_reported_and_preserved(lane, case):
    target = lane.target
    if case == "malformed":
        lane.stage.write_text("{")
    elif case == "missing":
        lane.stage.unlink()
    elif case == "wrong-owner":
        lane.metadata["workstream"] = "other"
    elif case == "source":
        lane.metadata["source"]["path"] = "other"
    elif case == "size":
        (target / "bin/emulebb-rust.exe").write_bytes(b"changed")
    elif case == "duplicate":
        lane.metadata["files"][0] = lane.metadata["files"][1]
    elif case == "extra":
        (target / "bin/webui/ignored.txt").touch()
    elif case == "empty":
        (target / "bin/webui/unknown").mkdir()
    elif case == "unsupported":
        (target / "loose").touch()
    elif case == "unsupported-receipted":
        (target / "loose").touch()
        lane.metadata["files"].append({"path": "loose", "size": 0, "sha256": "a" * 64})
    elif case == "redirect":
        try:
            (target / "bin/webui/external").symlink_to(lane.source, target_is_directory=True)
        except OSError:
            pytest.skip("Cannot create symlinks on this host")
    if case in {"wrong-owner", "source", "duplicate", "unsupported-receipted"}:
        lane.stage.write_text(json.dumps(lane.metadata), encoding="utf-8")
    before = set(target.rglob("*"))
    assert lane.drift() == [target]
    assert set(target.rglob("*")) == before


def test_unpublished_and_abandoned_runtime_directories(lane):
    parent = lane.target.parent
    extras = [parent / name for name in (".old.previous", ".run.pending", "junk")]
    for child in extras:
        child.mkdir()
    assert set(lane.drift()) == set(extras)
    assert all(path.is_dir() for path in extras)
