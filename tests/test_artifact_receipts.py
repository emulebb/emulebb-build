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
