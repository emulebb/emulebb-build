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
    (owned / ".retain").unlink()


@pytest.mark.parametrize("item", ["../other", "reports/..", "reports/storage", "reports/distribution-phase-4",
                                  "reports/live-e2e-suite/latest", "reports/live-e2e-suite/20261110T083000Z-a/.."])
def test_reject_unowned(item):
    with pytest.raises(ValueError):
        a._relative(item)


@pytest.mark.parametrize("name", ["reports/distribution-phase-1", "archives/retired-20261110",
                                  "archives/retired-20261110-12cdef90"])
def test_archive_roundtrip(tmp_path, monkeypatch, name):
    monkeypatch.setattr(a.s, "FREE_FLOOR", 0)
    root, base = tmp_path / "output", tmp_path / "vault"
    base.mkdir()
    rel = a._relative(name)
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
    (source / ".retain").unlink()


def test_case_variant_hold_survives_inventory(tmp_path):
    marker = tmp_path / ".RETAIN"
    marker.touch()
    try:
        assert a.s._scan(tmp_path).held
        assert a.s._directory_usage({marker.name: a.s.Usage()}).held
        with pytest.raises(ValueError, match="retained"):
            a._members(tmp_path)
    finally:
        marker.unlink()


def test_archive_preserves_replacement_with_same_length_and_timestamp(tmp_path, monkeypatch):
    root, base = tmp_path / "output", tmp_path / "vault"
    base.mkdir()
    rel = a._relative("archives/retired-20261110")
    source = root / rel
    source.mkdir(parents=True)
    sample = source / "evidence"
    sample.write_bytes(b"before")
    original = a._receipt

    def replace_after_verification(*args):
        result = original(*args)
        stamp = sample.stat().st_mtime_ns
        replacement = tmp_path / "new"
        replacement.write_bytes(b"after!")
        os.utime(replacement, ns=(stamp, stamp))
        replacement.replace(sample)
        return result

    monkeypatch.setattr(a, "_receipt", replace_after_verification)
    with pytest.raises(RuntimeError, match="preserving both"):
        a.archive(root, base, rel, a._members(source), 0)
    assert sample.read_bytes() == b"after!"
    assert (base / rel / "data.tar.zst").is_file()


def test_archive_preserves_shared_files(tmp_path):
    source = tmp_path / "batch"
    source.mkdir()
    sample = source / "shared"
    sample.write_text("owned")
    (tmp_path / "outside").hardlink_to(sample)
    with pytest.raises(ValueError, match="hard link"):
        a._members(source)
    assert sample.read_text() == "owned"


@pytest.mark.skipif(os.name != "nt", reason="NTFS streams")
@pytest.mark.parametrize("member", ["", "nested", "nested/file"])
def test_archive_rejects_unrepresentable_streams(tmp_path, member):
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested/file").touch()
    with open(f"{tmp_path / member}:review", "wb") as stream:
        stream.write(b"evidence")
    with pytest.raises(ValueError, match="named data stream"):
        a._members(tmp_path)


def test_task_working_directory_requires_rebinding_before_retirement(tmp_path):
    from emule_workspace.workstreams import _check_storage_task
    root = tmp_path / "source"
    target = root / "workspaces/agents/active/emulebb-build"
    inventory = root / p.INVENTORY
    inventory.parent.mkdir(parents=True)
    inventory.write_text(json.dumps({"storage": {"dailyTask": {"workingDirectory": str(target)}}}))
    with pytest.raises(RuntimeError, match="Rebind"):
        _check_storage_task(root, target)
    _check_storage_task(root, target.parent / "emulebb-rust")


def test_retirement_batch_requires_explicit_selection(tmp_path):
    batch = tmp_path / "archives/retired-20261110"
    batch.mkdir(parents=True)
    (batch / "log").touch()
    assert not list(a._runs(tmp_path, time.time() + 100*a.DAY))
    for name in ("archives/retired-20261110/..", "archives/retired-20261110/log",
                 "archives/retired-2026111", "archives/retired-repos", "tmp/retired-20261110",
                 "archives/retired-20261110-abcd", "archives/retired-20261110-12cdef90/sub"):
        with pytest.raises(ValueError):
            a._relative(name)


def test_guest_archives_require_exact_retired_names():
    for name in ("tmp/distribution-phase-2-windows-x86", "tools/android-x86-phase2"):
        assert a._relative(name).as_posix() == name
    for name in ("tools/android-signed-guests", "tools/android-x86-phase2/..",
                 "tmp/other", "tools/wsl-runners", "tools/android-x86-phase2/"):
        with pytest.raises(ValueError):
            a._relative(name)


def test_legacy_move_is_pinned_to_one_volume_and_file(tmp_path):
    source = tmp_path / "next-cycle-test"
    with pytest.raises(ValueError):
        p._validate_move(tmp_path, source, {"legacyProofs": {"base": {"path": str(source / "base")}}})
    with pytest.raises(ValueError):
        p._validate_move(tmp_path, tmp_path / "other", {"legacyProofs": {}})
    dest = p._validate_move(tmp_path, source, {"legacyProofs": {}})
    assert dest.is_relative_to(tmp_path / "emulebb-lab/runs") and dest.name == source.name


@pytest.mark.parametrize("source, destination", [
    ("bsd-installed", "bases/bsd"), ("bsd-release-media", "media/bsd"),
    ("bsd-provisioning", "runs/bsd-provisioning"),
])
def test_bsd_lanes_preserve_the_owning_volume(tmp_path, source, destination):
    assert p._validate_move(tmp_path, tmp_path / source, {"legacyProofs": {}}) == tmp_path / "emulebb-lab" / destination


def test_audit_rejects_duplicate_ssd_pins_and_unknown_cold_cache(tmp_path):
    disk, output = tmp_path / "disk", tmp_path / "output"
    cache = disk / "emulebb-cache"
    cache.mkdir(parents=True)
    (output / "cache").mkdir(parents=True)
    config = {"outputChildren": {"cache": "managed"}, "legacy": {}, "archiveVolume": "other", "cacheVolume": "one"}
    for path in (output / "cache/android-tool-inputs", cache / "unknown"):
        path.mkdir()
        with pytest.raises(ValueError, match="Unregistered"):
            p._audit(output, {"storage": config}, {"one": disk}, lambda **_: None)
        path.rmdir()


@pytest.mark.parametrize("strict", [True, False])
def test_audit_refuses_redirected_or_malformed_managed_directories(tmp_path, strict):
    disk, root = tmp_path / "disk", tmp_path / "output"
    root.mkdir()
    lab, vault = disk / "emulebb-lab", disk / "emulebb-archive"
    lab.mkdir(parents=True)
    vault.mkdir()
    config = {"outputChildren": {"tools": "managed"}, "legacy": {}, "archiveVolume": "one", "cacheVolume": "two"}

    def audit():
        p._audit(root, {"storage": config}, {"one": disk}, lambda **_: None, strict=strict)

    for path in (root / "tools", lab / "media", vault / "reports"):
        path.touch()
        with pytest.raises(ValueError, match="Unregistered"):
            audit()
        path.unlink()
    retired = root / "tools/playwright-browsers"
    retired.mkdir(parents=True)
    with pytest.raises(ValueError, match="Unregistered"):
        audit()
    retired.rmdir()
    retired.parent.rmdir()
    (vault / "unexpected").mkdir()
    with pytest.raises(ValueError, match="Unregistered"):
        audit()
    (vault / "unexpected").rmdir()
    audit()
    try:
        (root / "tools").symlink_to(tmp_path / "absent", target_is_directory=True)
    except OSError:
        pytest.skip("Cannot create symlinks on this host")
    with pytest.raises(ValueError, match="Unregistered"):
        audit()


def test_workstream_output_requires_live_registration_and_owned_names(tmp_path):
    receipts = tmp_path / "tmp/workstreams"
    runtime = tmp_path / "tools/workstreams/topic/emulebb-rust"
    receipts.mkdir(parents=True)
    runtime.mkdir(parents=True)
    (receipts / ".lifecycle.lock").touch()

    def drift():
        return [item for family in ("tmp", "tools") for item in p._workstream_drift(tmp_path, tmp_path / family)]

    assert drift() == [str(runtime.parent)]
    (receipts / "topic.json").write_text('{"schema":1,"id":"topic","repositories":{"emulebb-rust":{}}}')
    assert drift() == [str(receipts / "topic.json"), str(runtime.parent)]
    (runtime.parent / "stray").touch()
    (receipts / "stale.tmp").touch()
    assert drift() == [str(receipts / "stale.tmp"), str(receipts / "topic.json"), str(runtime.parent)]


@pytest.mark.skipif(os.name != "nt", reason="Windows directory enumeration")
def test_limited_task_uses_real_directory_ids_across_enumeration_pages(tmp_path):
    from types import SimpleNamespace
    from emule_workspace import storage_review

    listings = {}
    limited = SimpleNamespace(st_dev=0, st_ino=0)
    paths = [tmp_path / f"restricted-fixture-{index}" for index in range(40)]
    for path in paths:
        path.mkdir()
    for path in paths:
        expected = storage_review.identity(path, path.lstat(), {})
        assert storage_review.identity(path, limited, listings) == expected
    assert list(listings) == [tmp_path]
    with pytest.raises(ValueError, match="Missing directory identity"):
        storage_review.identity(tmp_path / "missing", limited, listings)


@pytest.mark.parametrize("strict", [True, False])
def test_output_loose_files_are_reported_without_touching_guards(tmp_path, strict):
    config = {"outputChildren": dict.fromkeys(("tmp", "logs", "cache", "tools"), "managed"), "legacy": {}}
    rows = []

    def audit():
        p._audit(tmp_path, {"storage": config}, {}, lambda **row: rows.append(row), strict=strict)

    for area in config["outputChildren"]:
        (tmp_path / area).mkdir()
    (tmp_path / "logs/builds").mkdir()
    (tmp_path / "tmp/active-command-lock.json").touch()
    lock = tmp_path / "tmp/.tmp04a_b123-finalization.lock"
    lock.write_bytes(b"\0")
    marker = tmp_path / "logs/.retain"
    marker.touch()
    try:
        audit()
        for path in (tmp_path / "tmp/stray.py", tmp_path / "logs/job.log",
                     tmp_path / "logs/active-command-lock.json", tmp_path / "tmp/.tmp-finalization.lock"):
            path.touch()
            with pytest.raises(ValueError, match="Unregistered") as failure:
                audit()
            assert str(path) in str(failure.value)
            assert rows[-1]["drift"] == [str(path)]
            path.unlink()
        assert lock.read_bytes() == b"\0"
        lock.write_bytes(b"unrelated")
        with pytest.raises(ValueError, match="finalization"):
            audit()
    finally:
        marker.unlink()


@pytest.mark.parametrize("strict", [True, False])
def test_tool_families_require_explicit_ownership_and_direct_paths(tmp_path, strict):
    tools = tmp_path / "tools"
    (tools / "node").mkdir(parents=True)
    config = {"outputChildren": {"tools": "managed", "cache": "managed"}, "legacy": {}}

    def audit():
        p._audit(tmp_path, {"storage": config}, {}, lambda **_: None, strict=strict)

    audit()
    (tools / "local-sdk").mkdir()
    with pytest.raises(ValueError, match="Unregistered"):
        audit()
    config["toolOwners"] = {"local-sdk": "test lab"}
    audit()
    (tools / "uv").touch()
    with pytest.raises(ValueError, match="Unregistered"):
        audit()
    (tools / "uv").unlink()
    cache = tmp_path / "cache"
    cache.mkdir()
    try:
        (cache / "redirect").symlink_to(tools, target_is_directory=True)
    except OSError:
        pytest.skip("Directory symlinks unavailable")
    with pytest.raises(ValueError, match="Unregistered"):
        audit()


def test_stale_session_cannot_fall_back_to_ssd(tmp_path, monkeypatch):
    path = tmp_path / p.INVENTORY
    path.parent.mkdir(parents=True)
    monkeypatch.setattr(p, "_configured_role", lambda: True)
    with pytest.raises(ValueError, match="require a local"):
        p.managed_storage(tmp_path)
    path.write_text("{}")
    with pytest.raises(ValueError, match="require a local"):
        p.managed_storage(tmp_path)
    monkeypatch.setattr(p, "_configured_role", lambda: False)
    assert not p.managed_storage(tmp_path)
    path.write_text("[]")
    with pytest.raises(ValueError, match="Invalid local"):
        p.managed_storage(tmp_path)


def test_audit_distinguishes_headroom_from_free_space(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace
    root, disk, other = (tmp_path / name for name in ("output", "disk", "other"))
    for path in (root, disk, other):
        path.mkdir()
    (disk / "emulebb-archive").mkdir()
    (disk / "emulebb-cache").mkdir()
    config = {"outputChildren": {}, "legacy": {}, "archiveVolume": "one", "cacheVolume": "one",
              "reservePercent": 15}
    doc = {"storage": config, "workloads": {"openbsd": "one"}}
    rows = []
    monkeypatch.setattr(p.shutil, "disk_usage", lambda path: SimpleNamespace(
        total=1000, free=175 if path == disk else 100))
    p._audit(root, doc, {"one": disk, "two": other}, lambda **row: rows.append(row))
    rows = [row for row in rows if "volume" in row]
    assert rows[0]["assigned"] == ["archiveVolume", "cacheVolume", "openbsd"]
    assert rows[0]["aboveReserveBytes"] == 25
    assert rows[1]["assigned"] == [] and rows[1]["aboveReserveBytes"] == 0
    assert "Warning" not in capsys.readouterr().out
    doc["workloads"]["netbsd"] = "two"
    p._audit(root, doc, {"one": disk, "two": other}, lambda **_: None, strict=True)
    assert "two has no space above reserve" in capsys.readouterr().out


def test_audit_refuses_unknown_placements(tmp_path):
    disk = tmp_path / "disk"
    root = tmp_path / "output"
    disk.mkdir()
    root.mkdir()
    config = {"outputChildren": {}, "legacy": {}, "archiveVolume": "one", "cacheVolume": "two"}
    doc = {"storage": config}
    with pytest.raises(ValueError, match="Unregistered"):
        p._audit(root, doc, {"one": disk}, lambda **_: None)
    (disk / "emulebb-archive").mkdir()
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
    now = time.time() + 8*p.DAY
    for code, days in ((1, 7), (0, 1)):
        results.write_text(json.dumps([dict(returncode=code)]))
        assert p._completed_check(root, folder, now) == days*p.DAY
        if code:
            assert p._completed_check(root, folder, now - 4*p.DAY) is None
        (report / ".retain").touch()
        assert p._completed_check(root, folder, now) is None
        (report / ".retain").unlink()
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
            marker = path / ".retain"
            marker.touch()
    eligible = list(pth.name for pth, _ in a._runs(tmp_path, time.time()+10*p.DAY))
    assert eligible == ["20261001T122343Z-run", "20261001T122342Z-run"]
    marker.unlink()


def test_discard_check_limits_fixture_links_to_the_owned_run(tmp_path):
    from emule_workspace import storage
    run = tmp_path / "tmp/local-check/20261001T120000Z-1234abcd"
    fixture = run / "pytest/test_symlink0"
    fixture.mkdir(parents=True)
    outside = tmp_path / "other-input"
    outside.write_text("keep")
    link = fixture / "entry"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("File symlinks unavailable")
    storage.discard_check_scratch(tmp_path, run)
    assert link.is_symlink()
    link.unlink()
    target = fixture / "fixture"
    target.write_text("synthetic")
    link.symlink_to(target)
    assert storage._check_usage(run / "pytest", direct_pytest=True) is None
    assert storage._check_usage(run)
    nested = fixture / "native"
    nested.mkdir()
    sibling = nested / "entry"
    sibling.symlink_to("../fixture")
    assert storage._check_usage(run)
    sibling.unlink()
    sibling.symlink_to("../../../pytest/test_symlink0/fixture")
    assert storage._check_usage(run) is None
    sibling.unlink()
    sibling.symlink_to("../entry/../fixture")
    assert storage._check_usage(run) is None
    sibling.unlink()
    (fixture / ".retain").touch()
    assert storage._check_usage(run) is None
    (fixture / ".retain").unlink()
    storage.discard_check_scratch(tmp_path, run)
    assert not run.exists()
    assert outside.read_text() == "keep"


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


def test_resume_checks_requires_old_owned_files_and_failure_receipt(tmp_path):
    root = tmp_path / "output"
    name = "20261001T122343Z-abcde012"
    key = f"tmp/local-check/{name}"
    folder = root / key
    folder.mkdir(parents=True)
    marker = folder / "emulebb-build-push-paths.json"
    marker.write_text("[]")
    report = root / "reports/local-check/emulebb-build" / name
    report.mkdir(parents=True)
    (report / "sources.json").write_text(json.dumps(dict(stage="push", plan=[])))
    journal = root / "reports/storage-maintenance/20261212T121212-00112233.jsonl"
    journal.parent.mkdir()
    journal.write_text("\n".join(json.dumps(row) for row in (
        dict(action="scratch", apply=True), dict(candidate=key, bytes=2), dict(failed=key))))
    now = max(time.time(), 1_800_000_000) + 8*p.DAY
    assert [d for d, _ in p._retry_checks(root, journal.name, now)] == [folder]
    os.utime(marker, (now, now))
    with pytest.raises(ValueError, match="recent"):
        list(p._retry_checks(root, journal.name, now))
    with pytest.raises(ValueError, match="filename"):
        list(p._retry_checks(root, "../bad", now))


@pytest.mark.skipif(os.name != "nt", reason="Windows read-only unlink behavior")
def test_check_fixture_hardlinks_never_change_an_external_link(tmp_path):
    import stat
    for external in (True, False):
        run = tmp_path / "tmp/local-check" / str(external)
        run.mkdir(parents=True)
        original = run / "first"
        original.write_bytes(b"object")
        alias = (tmp_path if external else run) / "second"
        alias.hardlink_to(original)
        original.chmod(stat.S_IREAD)
        if external:
            with pytest.raises(PermissionError):
                p.s.remove_storage_tree(tmp_path, run)
            assert alias.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY
            alias.chmod(stat.S_IWRITE)
        else:
            p.s.remove_storage_tree(tmp_path, run)
            assert not run.exists()
