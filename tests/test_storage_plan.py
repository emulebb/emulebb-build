"""Regression coverage for local placement, retirement and verified report custody."""
import json
import os
import time

import pytest

from emule_workspace import storage_archive as a
from emule_workspace import storage_plan as p


def test_cache_receipt_boundaries(tmp_path):
    base = tmp_path / "builds/rust"
    owned = base / "target-linux-gnu-amd64-uid-1-gid-1"
    for path in (owned, base / "target", base / "target-android-uid-1-gid-1"):
        path.mkdir(parents=True)
        (path / p.RECEIPT).write_text(json.dumps({"schema": p.SCHEMA, "target": str(owned)}))
    now = time.time()
    assert not list(p._caches(tmp_path, True, now))
    assert not list(p._caches(tmp_path, False, now + 2*p.DAY))
    assert [x for x, _ in p._caches(tmp_path, True, now + 7200)] == [owned]
    (owned / ".retain").touch()
    assert not list(p._caches(tmp_path, True, now + 20*p.DAY))


@pytest.mark.parametrize("item", ["../other", "reports/..", "reports/storage", "reports/distribution-phase-4",
                                  "reports/live-e2e-suite/latest", "reports/live-e2e-suite/20261110T083000Z-a/.."])
def test_reject_unowned(item):
    with pytest.raises(ValueError):
        a._relative(item)


def test_archive_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(a.s, "FREE_FLOOR", 0)
    root, base = tmp_path / "output", tmp_path / "vault"
    base.mkdir()
    rel = a._relative("reports/distribution-phase-1")
    source = root / rel
    (source / "empty").mkdir(parents=True)
    sample = source / "nested" / "sample.dat"
    sample.parent.mkdir()
    payload = os.urandom(2000000)
    sample.write_bytes(payload)
    snapshot = a._members(source)
    a.archive(root, base, rel, snapshot, 0)
    assert not source.exists()
    a.restore(root, base, rel)
    assert sample.read_bytes() == payload and (source / "empty").is_dir()
    with pytest.raises(ValueError):
        a.restore(root, base, rel)
    sample.write_bytes(b"changed")
    with pytest.raises(ValueError):
        a.archive(root, base, rel, a._members(source), 0)
    assert sample.exists()
    sample.write_bytes(payload)
    (source / "empty").rmdir()
    a.archive(root, base, rel, a._members(source), 0)
    assert not source.exists()
    a.restore(root, base, rel)
    (base / rel / "data.tar.zst").write_bytes(b"corrupt")
    with pytest.raises(ValueError):
        a.archive(root, base, rel, a._members(source), 0)
    assert sample.exists()
    (source / ".retain").touch()
    with pytest.raises(ValueError):
        a._members(source)


def test_legacy_move_is_pinned_to_one_volume_and_file(tmp_path):
    source = tmp_path / "next-cycle-test"
    with pytest.raises(ValueError):
        p._validate_move(tmp_path, source, {"legacyProofs": {"base": {"path": str(source / "base")}}})
    with pytest.raises(ValueError):
        p._validate_move(tmp_path, tmp_path / "other", {"legacyProofs": {}})
    dest = p._validate_move(tmp_path, source, {"legacyProofs": {}})
    assert dest.is_relative_to(tmp_path / "emulebb-lab/runs") and dest.name == source.name


def test_audit_refuses_unknown_placements(tmp_path):
    disk = tmp_path / "disk"
    root = tmp_path / "output"
    disk.mkdir()
    root.mkdir()
    config = {"outputChildren": {}, "legacy": {}, "archiveVolume": "one", "cacheVolume": "two"}
    doc = {"storage": config}
    p._audit(root, doc, {"one": disk}, lambda **_: None)
    for parent in (disk, root):
        path = parent / "accidental"
        path.mkdir()
        with pytest.raises(ValueError, match="Unregistered"):
            p._audit(root, doc, {"one": disk}, lambda **_: None)
        path.rmdir()


def test_local_check_receipts_and_holds(tmp_path):
    root = tmp_path / "output"
    name = "20261001T122343Z-abcde012"
    folder = root / "tmp/local-check" / name
    folder.mkdir(parents=True)
    (folder / "emulebb-build-push-paths.json").write_text("[]")
    report = root / "reports/local-check/emulebb-build" / name
    report.mkdir(parents=True)
    (report / "sources.json").write_text(json.dumps(dict(stage="push", plan=[{}])))
    results = report / "results.json"
    now = time.time() + 4*p.DAY
    for code, days in ((1, 7), (0, 1)):
        results.write_text(json.dumps([dict(returncode=code)]))
        assert p._completed_check(root, folder, now) == days*p.DAY
    hold = folder / ".retain"
    hold.touch()
    p.s.discard_check_scratch(root, folder)
    assert hold.exists()
    hold.unlink()
    p.s.discard_check_scratch(root, folder)
    assert results.exists() and not folder.exists()


def test_archive_selects_only_completed_expired_unheld_runs(tmp_path):
    family = tmp_path / "reports/live-e2e-suite"
    for i in range(6):
        path = family / f"20261001T12234{i}Z-run"
        path.mkdir(parents=True)
        status = "failed" if i == 0 else "passed"
        (path / "live-e2e-suite-result.json").write_text(json.dumps(dict(suite=family.name, status=status)))
        if i == 1:
            (path / ".retain").touch()
    eligible = list(pth.name for pth, _ in a._runs(tmp_path, time.time()+10*p.DAY))
    assert eligible == ["20261001T122343Z-run", "20261001T122342Z-run"]


def test_check_cleanup_accepts_only_owned_pytest_siblings(tmp_path):
    base = tmp_path / "fp-12345678-1234-1234-1234-0123456789ab"
    fixture = base / "test_example0"
    fixture.mkdir(parents=True)
    link = base / "test_examplecurrent"
    try:
        link.symlink_to(fixture, target_is_directory=True)
    except OSError:
        pytest.skip("Directory symlinks unavailable")
    future = time.time() + 10*p.DAY
    registered = {base.name: "review"}
    assert not list(p._legacy_pytest(tmp_path, future, {}))
    assert [path for path, usage in p._legacy_pytest(tmp_path, future, registered)] == [base]
    link.unlink()
    outside = tmp_path / "test_example0"
    outside.mkdir()
    link.symlink_to(outside, target_is_directory=True)
    assert not list(p._legacy_pytest(tmp_path, future, registered))
    assert outside.exists()
