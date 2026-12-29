import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from emule_workspace import workspace_health as h, reference_health as refs, storage


def test_task_requires_exact_action_account_and_trigger(tmp_path):
    spec = dict(workingDirectory=str(tmp_path), executable=sys.executable, argument="-B health",
                timeLocal="04:45", account="test-owner")
    xml = f"""<Task xmlns="urn:task">
    <Triggers><CalendarTrigger><StartBoundary>2026-12-29T04:45:00</StartBoundary>
    <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>
    <Principals><Principal><UserId>test-owner</UserId><LogonType>InteractiveToken</LogonType></Principal></Principals>
    <Actions><Exec><Command>{sys.executable}</Command><WorkingDirectory>{tmp_path}</WorkingDirectory>
    <Arguments>-B health</Arguments></Exec></Actions></Task>""".encode()
    assert h._task_matches(xml, spec)
    for before, after in ((b"test-owner", b"other"), (b"04:45", b"05:45"), (b"health", b"daily"),
                          (b"</Task>", b"<Settings><Enabled>false</Enabled></Settings></Task>"),
                          (b"</Actions>", b"<Exec/></Actions>")):
        assert not h._task_matches(xml.replace(before, after), spec)


def test_daily_needs_completed_apply(tmp_path):
    folder = tmp_path / "reports/storage-maintenance"
    folder.mkdir(parents=True)
    path = folder / "01.jsonl"
    head = '{"action":"daily","apply":true}\n'
    path.write_text(head)
    assert h._last_daily(tmp_path)["state"] == "incomplete"
    path.write_text(head + '{"completed":true,"finishedAt":1}\n')
    (folder / "02.jsonl").write_text('{"action":"daily","apply":false}\n')
    assert h._last_daily(tmp_path)["state"] == "passed"
    assert h._maintenance(tmp_path, {})[0]["daily"]["journal"] == path.name
    path.write_text(head + '{"failed":"tmp/a"}\n')
    assert h._last_daily(tmp_path)["state"] == "failed"


def test_reports_failures_independently_and_preserves_unknown_snapshots(tmp_path, monkeypatch):
    layout = SimpleNamespace(output_root=tmp_path, emule_workspace_root=tmp_path)
    monkeypatch.setattr(h.plan, "managed_storage", lambda _: False)
    monkeypatch.setattr(h, "_source_status", lambda layout: ({}, ["dirty"]))
    monkeypatch.setattr(h, "inspect_tools", lambda layout: {"items": [], "blockers": ["pin drift"]})
    monkeypatch.setattr(h, "reference_status", lambda layout, online: ({}, ["stale"] if online else []))
    report = h.health(layout, online=True)
    assert not report["ok"] and report["errors"] == ["dirty", "stale", "pin drift"]
    (tmp_path / "reports").mkdir()
    path = h.save_health(tmp_path, report)
    assert json.loads(path.read_text()) == report
    assert h.save_health(tmp_path, report, after_login=True) != path
    path.write_text("{}")
    with pytest.raises(ValueError, match="Unrecognized"):
        h.save_health(tmp_path, report)
    assert path.read_text() == "{}"


def test_installed_transport_stages_must_be_checked(tmp_path):
    (tmp_path / "tools/amule-linux/quic-only").mkdir(parents=True)
    rows = list(refs.variants(tmp_path))
    assert ("linux", True, None) in rows
    assert ("linux-quic", True, "quic") in rows
    assert ("linux-utp", True, "utp") not in rows


def test_reference_tip_rejects_origin_drift_and_offline_does_not_fetch(monkeypatch):
    monkeypatch.setattr(refs, "_git", lambda repo, *args: "official" if args[0] == "remote" else "a" * 40)
    assert refs._tip(Path("local"), "official", False) == "a" * 40
    with pytest.raises(ValueError, match="origin"):
        refs._tip(Path("local"), "other", True)


def test_intermediate_link_requires_direct_directory_in_same_fixture(tmp_path):
    fixture = tmp_path / "pytest/test_paths0"
    child = fixture / "child"
    child.mkdir(parents=True)
    alias = fixture / "alias"
    try:
        alias.symlink_to("child", target_is_directory=True)
        (fixture / "input").symlink_to("alias/../README")
    except OSError:
        pytest.skip("symlinks unavailable")
    assert storage._check_usage(tmp_path)
    alias.unlink()
    sibling = tmp_path / "pytest/test_other0"
    sibling.mkdir()
    alias.symlink_to(sibling, target_is_directory=True)
    try:
        assert storage._check_usage(tmp_path) is None
    finally:
        alias.unlink()


def test_fixture_cycle_cannot_mask_an_external_destination(tmp_path):
    fixture = tmp_path / "pytest/test_cycle0"
    fixture.mkdir(parents=True)
    a, b = fixture / "LICENSE", fixture / "loop"
    try:
        a.symlink_to("loop")
        b.symlink_to("LICENSE")
    except OSError:
        pytest.skip("symlinks unavailable")
    assert storage._check_usage(tmp_path)
    b.unlink()
    b.symlink_to(tmp_path / "outside")
    assert storage._check_usage(tmp_path) is None


@pytest.mark.skipif(os.name != "nt", reason="Windows directory junction")
def test_only_recognized_sibling_junctions_in_receipted_pytest(tmp_path):
    run = tmp_path / "run"
    fixture = run / "pytest/test_media0"
    target = fixture / "actual media"
    target.mkdir(parents=True)
    outside = tmp_path / "actual media"
    outside.mkdir()
    alias = fixture / "alias"
    for destination in (target, outside):
        subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(alias), str(destination)], check=True)
        try:
            assert bool(storage._check_usage(run)) == (destination == target)
        finally:
            alias.rmdir()
    assert outside.exists()
