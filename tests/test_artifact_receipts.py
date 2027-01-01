"""Prove local-check lifetime and cleanup ownership using disposable test data."""

from contextlib import nullcontext
import json
import os

import pytest

from emule_workspace import artifact_receipts as receipts, storage


RUN = "20261221T140000Z-1234abcd"


def check(root):
    return receipts.owned_run(root, producer="local-check", repo="emulebb-build", stage="full",
                              workstream="topic", run_id=RUN)


@pytest.mark.parametrize("error, state, days", [
    (None, "passed", 1),
    (RuntimeError("child failed"), "failed", 7),
    (KeyboardInterrupt(), "cancelled", 7),
])
def test_report_survives_scratch_and_uses_terminal_state(tmp_path, error, state, days):
    scratch = tmp_path / "tmp/local-check" / RUN
    reports = tmp_path / "reports/local-check/emulebb-build" / RUN
    assert receipts.read_receipt(tmp_path, scratch) is None
    with pytest.raises(type(error)) if error else nullcontext():
        with check(tmp_path) as owner:
            running = receipts.local_check_receipt(tmp_path, scratch)
            assert running["state"] == "running" and running["finishedAt"] is None
            assert running["pid"] == os.getpid() and running["owner"] == owner
            assert running["workstream"] == "topic"
            assert receipts.local_check_retention(tmp_path, scratch, 10**10) is None
            if error:
                raise error
    row = receipts.local_check_receipt(tmp_path, scratch)
    assert row["state"] == state
    deadline = row["finishedAt"] + days * receipts.DAY
    assert receipts.local_check_retention(tmp_path, scratch, deadline - 1) is None
    assert receipts.local_check_retention(tmp_path, scratch, deadline + 1) == days * receipts.DAY
    with pytest.raises(ValueError):
        storage.discard_check_scratch(tmp_path, scratch, owner="unrelated")
    if error:
        with pytest.raises(ValueError):
            storage.discard_check_scratch(tmp_path, scratch, owner=owner)
        assert scratch.exists()
    else:
        storage.discard_check_scratch(tmp_path, scratch, owner=owner)
        assert not scratch.exists()
    assert receipts.read_receipt(tmp_path, reports) == row


def schema_current_link(directory, target, request):
    link = directory / "test_upgrade_fixture_tracks_securrent"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("Directory symlinks unavailable")
    request.addfinalizer(lambda: link.unlink(missing_ok=True))
    return link


@pytest.mark.parametrize("relative", [False, True])
def test_schema_preflight_and_suite_release_their_scratch_together(tmp_path, request, relative):
    scratch = tmp_path / "tmp/local-check" / RUN
    reports = tmp_path / "reports/local-check/emulebb-build-tests" / RUN
    with receipts.local_check_run(tmp_path, repo="emulebb-build-tests", stage="push", run_id=RUN):
        for directory in ("pytest-schema", "pytest"):
            base = scratch / directory
            fixture = base / "test_upgrade_fixture_tracks_se10"
            fixture.mkdir(parents=True)
            (fixture / "input.db").write_bytes(b"fixture")
            schema_current_link(base, fixture.name if relative else fixture, request)
    assert receipts.read_receipt(tmp_path, reports)["state"] == "passed"
    assert not scratch.exists()


@pytest.mark.parametrize("case", ["unowned", "other-repo", "cross-suite", "elsewhere", "wrong-name",
                                  "nested", "missing", "redirect", "held", "failed"])
def test_schema_preflight_preserves_unverified_or_held_runs(tmp_path, request, case):
    scratch = tmp_path / "tmp/local-check" / RUN
    schema = scratch / "pytest-schema"
    suite = scratch / "pytest"
    outside = tmp_path / "operator" / "test_upgrade_fixture_tracks_se10"
    outside.mkdir(parents=True)
    repo = "emulebb-build" if case == "other-repo" else "emulebb-build-tests"
    run = receipts.local_check_run(tmp_path, repo=repo, stage="push", run_id=RUN)
    with pytest.raises(RuntimeError, match="schema failure") if case == "failed" else nullcontext():
        with nullcontext() if case == "unowned" else run:
            suite.mkdir(parents=True)
            schema.mkdir()
            base = schema / "nested" if case == "nested" else schema
            base.mkdir(exist_ok=True)
            target = base / outside.name
            if case == "cross-suite":
                target = suite / outside.name
            elif case == "elsewhere":
                target = outside
            elif case == "wrong-name":
                target = base / "test_another0"
            if case == "redirect":
                try:
                    target.symlink_to(outside, target_is_directory=True)
                except OSError:
                    pytest.skip("Directory symlinks unavailable")
                request.addfinalizer(lambda: target.unlink(missing_ok=True))
            elif case != "missing":
                target.mkdir(exist_ok=True)
            link = schema_current_link(base, target, request)
            if case == "held":
                hold = schema / ".retain"
                hold.touch()
                request.addfinalizer(lambda: hold.unlink(missing_ok=True))
            if case == "failed":
                raise RuntimeError("schema failure")
    if case == "unowned":
        storage.discard_check_scratch(tmp_path, scratch)
    elif case == "failed":
        row = receipts.local_check_receipt(tmp_path, scratch)
        assert row["state"] == "failed"
        assert receipts.local_check_retention(tmp_path, scratch, row["finishedAt"] + receipts.DAY * 6) is None
    assert link.is_symlink()
    assert outside.is_dir()


def test_health_distinguishes_reused_process_ids_and_keeps_unverified_scratch(tmp_path, monkeypatch):
    from emule_workspace import workspace_health

    scratch = tmp_path / "tmp/local-check" / RUN
    with check(tmp_path):
        row = receipts.local_check_receipt(tmp_path, scratch)
        assert row["processBirth"] > 0
        assert workspace_health._runs(tmp_path) == ({"running": 1}, [])
        for active, expected in ((False, "Interrupted check"), (None, "Unverified check owner")):
            monkeypatch.setattr(workspace_health, "owner_alive", lambda pid, birth: active)
            counts, errors = workspace_health._runs(tmp_path)
            assert counts["running"] == 1 and expected in errors[0]
            assert receipts.local_check_retention(tmp_path, scratch, 10**10) is None
    assert workspace_health._runs(tmp_path) == ({"passed": 1}, [])


@pytest.mark.parametrize("damage", ["scratch", "report", "tamper", "traversal", "relocated", "redirect", "held"])
def test_preserve_ambiguous_or_held_scratch(tmp_path, damage, request):
    with check(tmp_path) as owner:
        pass
    scratch = tmp_path / "tmp/local-check" / RUN
    reports = tmp_path / "reports/local-check/emulebb-build" / RUN
    marker = scratch / receipts.RECEIPT
    record = receipts.read_receipt(tmp_path, scratch)
    if damage == "held":
        hold = reports / ".retain"
        hold.touch(exist_ok=False)
        request.addfinalizer(hold.unlink)
        assert receipts.local_check_retention(tmp_path, scratch, 10**10) is None
        storage.discard_check_scratch(tmp_path, scratch, owner=owner)
        assert scratch.exists()
        return
    if damage == "scratch":
        marker.unlink()
    elif damage == "report":
        (reports / receipts.RECEIPT).unlink()
    elif damage == "tamper":
        marker.write_text(json.dumps({**record, "state": "failed"}))
    elif damage == "traversal":
        marker.write_text(json.dumps({**record, "reports": "../foreign"}))
    elif damage == "relocated":
        scratch.rename(scratch.with_name("original"))
        scratch.mkdir()
        marker.write_text(json.dumps(record))
    else:
        marker.unlink()
        try:
            marker.symlink_to(reports / receipts.RECEIPT)
        except OSError:
            pytest.skip("Cannot create file symlinks on this host")
    with pytest.raises(ValueError):
        receipts.local_check_retention(tmp_path, scratch, 10**10)
    if damage == "redirect":
        storage.discard_check_scratch(tmp_path, scratch, owner=owner)
    else:
        with pytest.raises(ValueError):
            storage.discard_check_scratch(tmp_path, scratch, owner=owner)
    assert scratch.exists() and reports.exists()


def test_never_adopt_an_existing_run_or_replace_a_changed_receipt(tmp_path):
    scratch = tmp_path / "tmp/local-check" / RUN
    scratch.mkdir(parents=True)
    with pytest.raises(FileExistsError), check(tmp_path):
        pytest.fail("existing directory adopted")
    assert not list(scratch.iterdir())
    scratch.rmdir()
    with pytest.raises(RuntimeError, match="original error") as caught:
        with check(tmp_path):
            (scratch / receipts.RECEIPT).write_text("keep")
            raise RuntimeError("original error")
    assert "Artifact finalization failed" in caught.value.__notes__[0]
    assert (scratch / receipts.RECEIPT).read_text() == "keep"


@pytest.mark.parametrize("operator_file", [False, True])
def test_setup_failure_cleans_only_empty_directories(tmp_path, monkeypatch, operator_file):
    scratch = tmp_path / "tmp/local-check" / RUN
    reports = tmp_path / "reports/local-check/emulebb-build" / RUN
    write = receipts._write

    def interrupted(directory, row):
        if directory == scratch:
            if operator_file:
                (directory / "other").write_text("keep")
            raise OSError("disk full")
        write(directory, row)

    monkeypatch.setattr(receipts, "_write", interrupted)
    with pytest.raises(OSError, match="disk full"), check(tmp_path):
        pytest.fail("check started with incomplete receipts")
    assert not reports.exists()
    if operator_file:
        assert (scratch / "other").read_text() == "keep"
    else:
        assert not scratch.exists()
