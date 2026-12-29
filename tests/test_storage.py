from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from emule_workspace import storage
from emule_workspace.cleanup import CleanupFailedError


NOW = 1_800_000_000
OLD = NOW - 8 * 86400


def old_file(path: Path, data: bytes = b"scratch") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (OLD, OLD))
    for ancestor in path.parents:
        os.utime(ancestor, (OLD, OLD))
        if ancestor.name == "output":
            break
    return path


def managed(root: Path, name: str) -> Path:
    return root / "tmp" / "rust-unit" / (name * 32)


def legacy(root: Path, pid: int) -> Path:
    return root / "tmp" / "emulebb-rust-tests" / f"emulebb-rust-transfer-{pid}-{OLD * 10**9}"


def completed(report_root: Path) -> Path:
    name = "deterministic-transfer-fixture.bin"
    result = {"suite": "deterministic-two-client-transfer", "status": "passed",
              "fixture": {"name": name, "size": 7, "sha256": hashlib.sha256(b"scratch").hexdigest()}}
    old_file(report_root / "deterministic-two-client-transfer-result.json", json.dumps(result).encode())
    return old_file(report_root / "client2-shared" / name)


@pytest.fixture
def output(tmp_path, monkeypatch):
    root = tmp_path / "output"
    root.mkdir()
    monkeypatch.setattr(storage.time, "time", lambda: NOW)
    monkeypatch.setattr(storage, "_running_pids", lambda: {41})
    monkeypatch.setattr(storage.shutil, "disk_usage", lambda _path: SimpleNamespace(free=storage.FREE_FLOOR - 1))
    return root


def test_preview_keeps_files_and_apply_removes_only_stale_generated_scratch(output):
    eligible = old_file(legacy(output, 42) / "payload")
    active = old_file(legacy(output, 41) / "payload")
    held = old_file(managed(output, "a") / ".retain")
    failed = old_file(managed(output, "b") / ".run.json", b'{"status":"failed","pid":41}')
    running = old_file(managed(output, "c") / ".run.json", b'{"status":"running","pid":41}')
    fresh = old_file(managed(output, "e") / "payload")
    os.utime(fresh, (NOW, NOW))
    protected = old_file(output / "profiles" / "workstreams" / "library.db")
    ambiguous = old_file(output / "tmp" / "emulebb-rust-tests" / "manual-evidence" / "proof")

    preview = storage.maintain_storage(output, apply=False)
    assert preview.candidates == 2
    assert eligible.exists() and failed.exists()
    receipt, = (output / "reports" / "storage").glob("*/candidates.jsonl.gz")
    with gzip.open(receipt, "rt", encoding="utf-8") as log:
        assert {record["path"] for line in log if (record := json.loads(line))["status"] == "planned"} == {
            str(path.parent.relative_to(output)) for path in (eligible, failed)
        }

    applied = storage.maintain_storage(output, apply=True)
    assert applied.categories["rust-test-scratch"]["removed"] == 2
    assert not eligible.exists() and not failed.exists()
    assert all(path.exists() for path in (active, held, running, fresh, protected, ambiguous))
    # A synthetic hold must not retain the entire successful validation run.
    held.unlink()


@pytest.mark.skipif(os.name != "nt", reason="requires Win32 name normalization")
def test_inventory_measures_exact_windows_fixtures_without_admitting_cleanup(tmp_path):
    tree = tmp_path / "tree"
    normal = tree / "fixture"
    normal.mkdir(parents=True)
    (normal / "data").write_bytes(b"normal")
    # Create via the native namespace independently of the helper under test.
    exact = Path("\\\\?\\" + str(tree)) / "fixture. "
    exact.mkdir()
    try:
        payload = exact / "data. "
        payload.write_bytes(b"exact")
        try:
            inventory = storage._inventory(tmp_path)["tree"]
            assert (inventory.files, inventory.bytes, inventory.errors) == (2, 11, 0)
            assert storage._scan(tree).errors == 1
            assert storage._check_usage(tree) is None
            assert (normal / "data").read_bytes() == b"normal"
            assert payload.read_bytes() == b"exact"
        finally:
            payload.unlink(missing_ok=True)
    finally:
        exact.rmdir()


def test_uuid_alone_never_authorizes_rust_cleanup(output):
    unknown = old_file(managed(output, "a") / "operator-data")
    assert not list(storage._scratch_roots(output, NOW - storage.SCRATCH_AGE, {41}))
    assert storage.maintain_storage(output, apply=True).candidates == 0
    assert unknown.is_file()


def test_parent_hold_added_after_planning_blocks_both_cleanup_paths(output):
    from emule_workspace import storage_plan
    tree = managed(output, "c")
    marker = old_file(tree / ".run.json", b'{"status":"failed","pid":42}')
    usage = storage._scan(tree)
    hold = output / "tmp/.retain"
    hold.touch()
    try:
        events = []
        assert not storage._remove_unchanged(output, tree, usage, tree=True)
        storage_plan._retire(output, [(tree, usage)], True, lambda **row: events.append(row))
        assert "skipped" in events[-1]
        assert marker.exists()
    finally:
        hold.unlink()


def test_replaced_tree_with_matching_sizes_and_dates_survives(output):
    from emule_workspace import storage_plan
    tree = managed(output, "b")
    old_file(tree / "data")
    usage = storage._scan(tree)
    tree.rename(tree.with_name("original"))
    replacement = old_file(tree / "data")
    assert usage.bytes == storage._scan(tree).bytes
    assert not storage._remove_unchanged(output, tree, usage, tree=True)
    storage_plan._retire(output, [(tree, usage)], True, lambda **_: None)
    assert replacement.is_file()


def test_replaced_fixture_survives_even_with_matching_timestamp(output):
    family = output / "reports/deterministic-two-client-transfer"
    for day in (1, 2, 3):
        completed(family / f"2026010{day}T120000Z-test")
    (target, usage, eligible), = storage._report_payloads(output, NOW - storage.REPORT_AGE)
    assert eligible
    target.rename(target.with_name("original"))
    old_file(target, b"changed")
    assert not storage._remove_unchanged(output, target, usage, tree=False)
    assert target.read_bytes() == b"changed"


def test_completed_harness_keeps_two_newest_latest_and_held_runs(output):
    family = output / "reports" / "deterministic-two-client-transfer"
    newest = [completed(family / f"2026010{day}T120000Z-test") for day in (4, 5)]
    held_run = family / "20260103T120000Z-test"
    held = completed(held_run)
    marker = old_file(held_run / "diagnostics" / ".retain")
    eligible = completed(family / "20260102T120000Z-test")
    replaced = completed(family / "20260101T120000Z-test")
    old_file(replaced, b"replace")
    latest = completed(family / "latest")
    manual = completed(family / "accepted-parity-evidence")
    release_evidence = old_file(output / "reports/stable-release/qualification.json")

    summary = storage.maintain_storage(output, apply=True)

    assert summary.categories["harness-fixtures"]["removed"] == 1
    assert not eligible.exists()
    assert (eligible.parent.parent / "deterministic-two-client-transfer-result.json").is_file()
    assert all(path.exists() for path in (*newest, held, latest, manual, replaced, release_evidence))
    receipt, = (output / "reports/storage").glob("*/results.json")
    inventory = json.loads(receipt.read_text(encoding="utf-8"))["reportInventory"]
    assert inventory["verifiedRepeatablePayloadBytes"] == 7
    assert inventory["families"][family.name]["classification"] == "verified-fixtures-only"
    assert inventory["families"]["stable-release"]["classification"] == "evidence-or-unclassified"
    marker.unlink()


def test_under_budget_does_not_plan_removal(output, monkeypatch):
    payload = old_file(legacy(output, 42) / "payload")
    monkeypatch.setattr(storage.shutil, "disk_usage", lambda _path: SimpleNamespace(free=storage.FREE_FLOOR))
    assert storage.maintain_storage(output, apply=True).candidates == 0
    assert payload.exists()
    monkeypatch.setattr(storage, "OUTPUT_CAP", 1)
    assert storage.maintain_storage(output, apply=False).candidates == 1


def test_reparse_point_and_out_of_root_paths_are_safe(output, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    payload = outside / "data"
    payload.write_bytes(b"outside")
    candidate = legacy(output, 42)
    old_file(candidate / "payload")
    junction = candidate / "redirect"
    if os.name == "nt":
        result = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(outside)],
                                capture_output=True, check=False)
        if result.returncode != 0:
            pytest.skip("junction creation unavailable")
    else:
        junction.symlink_to(outside, target_is_directory=True)
    os.utime(candidate, (OLD, OLD))

    assert storage.maintain_storage(output, apply=True).candidates == 0
    for path in (outside, junction, junction / "data", output / ".." / "outside"):
        with pytest.raises((RuntimeError, OSError)):
            storage.remove_storage_tree(output, path)
    assert payload.read_bytes() == b"outside"
    if os.name == "nt":
        junction.rmdir()
    else:
        junction.unlink()


def test_partial_failure_is_reported_and_leaves_other_candidates_reclaimable(output, monkeypatch):
    blocked = old_file(legacy(output, 42) / "payload")
    eligible = old_file(legacy(output, 43) / "payload")
    remove = storage.remove_storage_tree

    def remove_with_failure(root, path):
        if path == blocked.parent:
            raise PermissionError("in use")
        remove(root, path)

    monkeypatch.setattr(storage, "remove_storage_tree", remove_with_failure)
    with pytest.raises(CleanupFailedError) as error:
        storage.maintain_storage(output, apply=True)
    counts = error.value.summary.categories["rust-test-scratch"]
    assert counts["failed"] == counts["removed"] == 1
    assert blocked.exists() and not eligible.exists()


def test_storage_reports_exact_runtime_receipts_but_preserves_tools_on_apply(output):
    from emule_workspace import rust_runtime_stage

    def stage(owner):
        target = "x86_64-pc-windows-msvc"
        path = output / "tools" / "workstreams" / owner / "emulebb-rust" / target
        old_file(path / "bin" / "emulebb-rust.exe")
        old_file(path / "bin" / "webui" / "index.html")
        receipt = old_file(path / rust_runtime_stage.RECEIPT, json.dumps({
            "schema": rust_runtime_stage.SCHEMA, "workstream": owner, "target": target,
            "stageRoot": str(path), "source": {"revision": "a" * 40},
            "producerFlavor": "regular", "files": rust_runtime_stage._inventory(path, target),
        }).encode())
        return path, receipt

    old_file(output / "tmp/workstreams/active.json",
             b'{"schema":1,"id":"active","repositories":{"emulebb-rust":{}}}')
    active, active_receipt = stage("active")
    orphan, _ = stage("orphan")
    invalid, _ = stage("invalid")
    old_file(invalid / "bin" / "emulebb-rust.exe", b"changed")
    pinned = old_file(output / "tools/npm/11.20.0/npm.cmd")
    signing = old_file(output / "tools/signing/protected")
    unknown = old_file(output / "tools/unknown-data/profile.db")
    scratch = old_file(legacy(output, 42) / "payload")

    assert storage.maintain_storage(output, apply=False).candidates == 1
    preview, = (output / "reports/storage").glob("*/results.json")
    assert scratch.exists()
    result = json.loads(preview.read_text(encoding="utf-8"))
    families = result["retainedTools"]["families"]
    assert families["npm"]["reason"] == "validation toolchain"
    assert families["signing"]["reason"] == "signing material"
    assert families["unknown-data"]["reason"] == "unclassified-ownership"
    assert sum(row["bytes"] for row in families.values()) == result["before"]["tools"]["bytes"]
    rows = {row["path"].split("/")[2]: row for row in result["retainedTools"]["managedRuntimeStages"]}
    assert rows["active"]["registration"] == "registered"
    assert rows["active"]["revision"] == "a" * 40
    assert rows["active"]["receiptSha256"] == hashlib.sha256(active_receipt.read_bytes()).hexdigest()
    assert rows["orphan"]["registration"] == "absent"
    assert rows["orphan"]["reason"] == "explicit-runtime-retirement-required"
    assert rows["invalid"]["reason"] == "unverified-runtime-stage"
    assert "receiptSha256" not in rows["invalid"]
    assert all(row["disposition"] == "preserved" for row in rows.values())

    applied = storage.maintain_storage(output, apply=True)
    assert applied.categories["rust-test-scratch"]["removed"] == 1
    assert not scratch.exists()
    assert all(path.exists() for path in (active, orphan, invalid, pinned, signing, unknown))


def test_storage_does_not_inventory_through_tools_redirect(output, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    file = outside / "private"
    file.write_bytes(b"private")
    tools = output / "tools"
    if os.name == "nt":
        result = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(tools), str(outside)],
                                capture_output=True, check=False)
        if result.returncode != 0:
            pytest.skip("junction creation unavailable")
    else:
        tools.symlink_to(outside, target_is_directory=True)

    assert storage.maintain_storage(output, apply=True).candidates == 0
    receipt, = (output / "reports/storage").glob("*/results.json")
    result = json.loads(receipt.read_text(encoding="utf-8"))
    assert result["before"]["tools"]["links"] == 1
    assert result["retainedTools"] == {"state": "unavailable", "families": {}, "managedRuntimeStages": []}
    assert file.read_bytes() == b"private"
    if os.name == "nt":
        tools.rmdir()
    else:
        tools.unlink()
