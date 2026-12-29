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
                          (b"<CalendarTrigger>", b"<CalendarTrigger><Repetition/>"),
                          (b"</Task>", b"<Settings><MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy></Settings></Task>"),
                          (b"</Task>", b"<Settings><Enabled>false</Enabled></Settings></Task>"),
                          (b"</Actions>", b"<Exec/></Actions>")):
        assert not h._task_matches(xml.replace(before, after), spec)
    for unsafe in (b"<StartWhenAvailable>true</StartWhenAvailable>", b"<RestartOnFailure/>"):
        changed = xml.replace(b"</Task>", b"<Settings>" + unsafe + b"</Settings></Task>")
        assert not h._task_matches(changed, spec, daily=True)


def test_schedule_checks_report_missing_binding_and_failed_launch_together(monkeypatch):
    monkeypatch.setattr(h, "_task_matches", lambda *_a, **_kw: True)
    runs = {
        "storage": {"running": False, "result": 1, "lastRun": h.time.time()},
        "login": {"running": True, "result": 267009, "lastRun": h.time.time()},
    }
    monkeypatch.setattr(h, "_scheduled_task", lambda name: ("xml", runs[name]))
    config = {"dailyTask": {"name": "storage"}, "healthTask": {"name": "login"}}
    matched, _, issues = h._task_status(config)
    assert matched == {"dailyTask": True, "healthTask": True, "upstreamTask": False}
    assert len(issues) == 2 and "dailyTask" in issues[0] and "upstreamTask" in issues[1]
    runs["storage"].update(result=0, lastRun=h.time.time() - 3 * h.plan.DAY)
    assert "48 hours" in h._task_status(config)[2][0]


@pytest.mark.skipif(os.name != "nt", reason="Windows task results")
def test_manual_success_cannot_mask_missing_scheduled_evidence(tmp_path, monkeypatch):
    now = h.time.time()
    monkeypatch.setattr(h, "_last_daily", lambda _: {"state": "passed", "finishedAt": now - 3600})
    runs = {"dailyTask": {"running": False, "lastRun": now, "result": 0}}
    monkeypatch.setattr(h, "_task_status", lambda _: ({}, runs, []))
    assert "predates" in h._maintenance(tmp_path, {"dailyTask": {"name": "storage"}})[1][0]


def test_profile_requires_an_existing_protected_directory_on_registered_volume(tmp_path):
    key = "EMULEBB_LOCAL_TEST_PROFILE_PATH"
    mount = tmp_path / "mount"
    path = mount / "operator"
    config = {"environment": {key: str(path)}, "identities": {"disk": {"mount": str(mount)}},
              "operatorProfile": dict(volume="disk", owner="operator", cleanup=False, environment=key)}
    assert not h._profile_ok(config)
    path.mkdir(parents=True)
    assert h._profile_ok(config)
    config["operatorProfile"]["cleanup"] = True
    assert not h._profile_ok(config)
    config["operatorProfile"]["cleanup"] = False
    config["environment"][key] = str(tmp_path)
    assert not h._profile_ok(config)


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


def test_review_uses_pinned_identities_and_never_auto_accepts_new_outputs(tmp_path, monkeypatch):
    import hashlib

    layout = SimpleNamespace(output_root=tmp_path, emule_workspace_root=tmp_path)
    config = {"outputChildren": dict.fromkeys(("reports", "cache", "logs", "tmp"), "managed"),
              "legacy": {}, "limitsGiB": {"maintenance": 0}}
    doc = {"storage": config}
    for path in ("reports", "tmp/old", "tmp/removed", "cache/one", "logs/builds"):
        (tmp_path / path).mkdir(parents=True)
    with h.plan._journal(tmp_path, "audit", False) as record:
        h.plan._audit(tmp_path, doc, {}, record)
    journal, = (tmp_path / "reports/storage-maintenance").iterdir()
    config["directoryReview"] = {"journal": journal.name, "sha256": hashlib.sha256(journal.read_bytes()).hexdigest()}
    monkeypatch.setattr(h.plan, "managed_storage", lambda _: True)
    monkeypatch.setattr(h.plan, "placement", lambda _: (doc, {}, None))
    monkeypatch.setattr(h, "_profile_ok", lambda _: True)
    monkeypatch.setattr(h, "_source_status", lambda _: ({}, []))
    monkeypatch.setattr(h, "inspect_tools", lambda _: {"items": [], "blockers": []})
    monkeypatch.setattr(h, "reference_status", lambda *args: ({}, []))
    monkeypatch.setattr(h, "_maintenance", lambda *args, **kwargs: ({}, []))
    (tmp_path / "tmp/removed").rmdir()
    (tmp_path / "tmp/emulebb-rust-tests/emulebb-core-test-101-1798509474982000000").mkdir(parents=True)
    (tmp_path / "tmp/rust-unit").mkdir()
    assert h.health(layout)["ok"]
    h.plan.validate_placement(layout)
    former = tmp_path / "tmp/emulebb-core-test-101-1798509474982000000"
    former.mkdir()
    with pytest.raises(ValueError, match="New or replaced"):
        h.plan.validate_placement(layout)
    assert former.is_dir()
    former.rmdir()
    shared = tmp_path / "cache/tmp"
    shared.mkdir()
    with pytest.raises(ValueError, match="Retired shared path"):
        h.plan.validate_placement(layout)
    shared.rmdir()
    (tmp_path / "tmp/old").rename(tmp_path / "reports/evidence")
    for path in ("tmp/old", "cache/two", "logs/run"):
        (tmp_path / path).mkdir()
    for _ in range(2):
        result = h.health(layout)
        assert not result["ok"]
        assert result["storage"]["directoryChanges"] == ["cache/two", "logs/run", "tmp/old"]
        h.save_health(tmp_path, result)
    journal.write_text("{}")
    assert "digest mismatch" in h.health(layout)["errors"][0]
    config["directoryReview"]["journal"] = "../" + journal.name
    assert "Invalid storage.directoryReview" in h.health(layout)["errors"][0]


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
