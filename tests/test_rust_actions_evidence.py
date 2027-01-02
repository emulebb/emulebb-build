import hashlib
import json
from types import SimpleNamespace

import pytest

from emule_workspace import rust_actions_evidence as evidence


def test_artifact_inventory_checks_all_pages_for_duplicate_rows(monkeypatch):
    first = [{"id": n} for n in range(1, 101)]
    second = [{"id": 101}]

    def github(resource, *, repository):
        assert repository == evidence.REPOSITORY
        return {"total_count": 101, "artifacts": list(second if resource.endswith("&page=2") else first)}

    monkeypatch.setattr(evidence, "github", github)
    assert evidence.artifact_inventory(42)["artifacts"] == first + second
    second[0] = {"id": 99}
    with pytest.raises(RuntimeError, match="inventory is incomplete"):
        evidence.artifact_inventory(42)
    second[0] = {"id": None}
    with pytest.raises(RuntimeError, match="inventory is incomplete"):
        evidence.artifact_inventory(42)


@pytest.mark.parametrize("download", [b"complete", b"trunc", b"modified"])
def test_archive_waits_for_transfer_and_only_caches_matching_bytes(tmp_path, monkeypatch, download):
    digest = hashlib.sha256(b"complete").hexdigest()
    artifact = {"name": "payload", "id": 1, "digest": "sha256:" + digest, "size_in_bytes": 8}

    def stream(command, **options):
        assert command[-1].endswith("/artifacts/1/zip")
        assert options["check"] and options.get("timeout") is None
        options["stdout"].write(download)

    monkeypatch.setattr(evidence.subprocess, "run", stream)
    if download == b"complete":
        assert evidence.archive(artifact, tmp_path).read_bytes() == download
    else:
        with pytest.raises(RuntimeError, match="GitHub SHA-256 or size"):
            evidence.archive(artifact, tmp_path)
        assert not list(tmp_path.iterdir())


def test_cached_artifact_must_match_github_digest(tmp_path):
    blob = b"original"
    digest = hashlib.sha256(blob).hexdigest()
    path = tmp_path / f"1-{digest}.zip"
    path.write_bytes(blob)
    artifact = {"name": "payload", "id": 1, "digest": "sha256:" + digest, "size_in_bytes": len(blob)}
    assert evidence.archive(artifact, tmp_path) == path
    path.write_bytes(b"modified")
    with pytest.raises(RuntimeError, match="GitHub SHA-256 or size"):
        evidence.archive(artifact, tmp_path)


@pytest.fixture
def hosted(tmp_path, monkeypatch):
    run = {"repository": {"full_name": evidence.REPOSITORY}, "head_repository": {"full_name": evidence.REPOSITORY},
           "id": 9, "run_attempt": 2, "head_sha": "a" * 40, "status": "in_progress",
           "path": ".github/workflows/release.yml"}
    digest = "sha256:" + hashlib.sha256(b"verified").hexdigest()
    rows = [{"id": i, "name": "same-name", "workflow_run": {"id": 9, "head_sha": "a" * 40}, "expired": False,
             "size_in_bytes": 8, "digest": digest} for i in (17, 21)]
    options = {"output": tmp_path, "run_id": 9, "attempt": 2, "source_sha": "a" * 40,
               "workflow": "release.yml", "artifact_ids": (21,)}
    calls = []

    def github(endpoint, *, repository):
        assert repository == evidence.REPOSITORY
        if endpoint == "runs/9":
            return run.copy()
        assert endpoint == "runs/9/artifacts?per_page=100"
        return {"artifacts": rows, "total_count": len(rows)}

    def transfer(command, **kwargs):
        assert command == ["gh", "api", "repos/emulebb/emulebb-rust/actions/artifacts/21/zip"]
        calls.append(command)
        kwargs["stdout"].write(b"verified")

    monkeypatch.setattr(evidence, "github", github)
    monkeypatch.setattr(evidence.subprocess, "run", transfer)
    return options, run, rows, calls


def test_index_only_then_retain_one_id_and_rehash_on_reuse(hosted):
    options, _, rows, calls = hosted
    rows[1]["name"] = "../../outside"
    index = evidence.retain(**(options | {"artifact_ids": ()}))
    assert not calls and len(json.loads(index.read_bytes())["artifacts"]) == 2
    receipt = evidence.retain(**options)
    data = json.loads(receipt.read_bytes())
    assert data["sourceSha"] == options["source_sha"] and "builderSha" not in data
    assert data["repository"] == evidence.REPOSITORY
    assert data["observedAttempt"] == 2 and not data["publishable"] and data["status"] == "in_progress"
    assert data["artifacts"][0]["archive"] is None
    file = data["artifacts"][1]["archive"]
    assert file == f"21-{hashlib.sha256(b'verified').hexdigest()}.zip"
    cached = receipt.parent.parent / "archives" / file
    assert cached.read_bytes() == b"verified"
    assert evidence.retain(**options) != receipt
    assert len(calls) == 1
    cached.write_bytes(b"modified")
    with pytest.raises(RuntimeError, match="SHA-256"):
        evidence.retain(**options)
    assert len(calls) == 1


@pytest.mark.parametrize("target, fields", [
    ("run", {"run_attempt": 3}), ("run", {"head_repository": {"full_name": "other/fork"}}),
    ("run", {"path": ".github/workflows/nightly.yml"}), ("run", {"head_sha": "b" * 40}),
    ("options", {"artifact_ids": (21, 21)}), ("options", {"artifact_ids": (21, 10)}),
    ("options", {"source_sha": "main"}), ("options", {"workflow": "../release.yml"}),
    ("row", {"workflow_run": {"id": 42, "head_sha": "a" * 40}}), ("row", {"expired": True}),
    ("row", {"workflow_run": {"id": 9, "head_sha": "f" * 40}}), ("row", {"digest": None}),
    ("row", {"size_in_bytes": 0}), ("row", {"digest": "sha256:../bad"}),
])
def test_inconsistent_inputs_fail_before_downloading_any_archive(hosted, target, fields):
    options, run, rows, calls = hosted
    options["artifact_ids"] = (21, 17)
    {"options": options, "run": run, "row": rows[0]}[target].update(fields)
    with pytest.raises((ValueError, RuntimeError)):
        evidence.retain(**options)
    assert not calls


def test_disk_shortage_stops_before_transfer(hosted, monkeypatch):
    options, _, _, calls = hosted
    monkeypatch.setattr(evidence.shutil, "disk_usage", lambda _: SimpleNamespace(free=7))
    with pytest.raises(RuntimeError, match="disk space"):
        evidence.retain(**options)
    assert not calls


def test_new_attempt_during_download_does_not_get_an_observation_receipt(hosted, monkeypatch):
    options, run, _, _ = hosted
    transfer = evidence.subprocess.run

    def move(*args, **kwargs):
        transfer(*args, **kwargs)
        run["run_attempt"] += 1

    monkeypatch.setattr(evidence.subprocess, "run", move)
    with pytest.raises(RuntimeError, match="attempt"):
        evidence.retain(**options)
    assert not list(options["output"].rglob("inventory.json"))


@pytest.mark.parametrize("workflow", ["rust-distribution-candidates.yml", "rust-loongarch-media-intake.yml"])
def test_builder_diagnostics_bind_every_read_and_never_claim_a_rust_revision(hosted, monkeypatch, workflow):
    options, run, rows, _ = hosted
    options["workflow"] = workflow
    run.update(path=f".github/workflows/{workflow}", repository={"full_name": evidence.BUILDER},
               head_repository={"full_name": evidence.BUILDER})
    reads = []

    def github(endpoint, *, repository):
        assert repository == evidence.BUILDER
        reads.append(endpoint)
        if endpoint == "runs/9":
            return run.copy()
        assert endpoint == "runs/9/artifacts?per_page=100"
        return {"artifacts": rows, "total_count": len(rows)}

    def transfer(command, **kwargs):
        assert command == ["gh", "api", "repos/emulebb/emulebb-build/actions/artifacts/21/zip"]
        kwargs["stdout"].write(b"verified")
        run.update(status="completed", conclusion="success")

    monkeypatch.setattr(evidence, "github", github)
    monkeypatch.setattr(evidence.subprocess, "run", transfer)
    receipt = evidence.retain(**options)
    assert reads == ["runs/9", "runs/9/artifacts?per_page=100", "runs/9"]
    assert receipt.parents[2].name == "emulebb-build"
    data = json.loads(receipt.read_bytes())
    assert data["repository"] == evidence.BUILDER and data["workflow"] == workflow
    assert data["builderSha"] == options["source_sha"] and "sourceSha" not in data
    assert data["url"] == "https://github.com/emulebb/emulebb-build/actions/runs/9/attempts/2"
    assert data["status"] == "completed" and data["conclusion"] == "success" and not data["publishable"]
    assert data["inventoryAt"] <= data["observedAt"]
    run["head_repository"]["full_name"] = evidence.REPOSITORY
    with pytest.raises(RuntimeError, match="same-repository"):
        evidence.retain(**options)


@pytest.mark.parametrize("split", [False, True])
def test_required_case_in_complete_suite(split):
    row = "test tests::mapping ... ok"
    if split:
        row = "test tests::mapping ...   0s 002ms 515us INFO   : Added new flow\nok"
    lines = [
        "2026-12-31T20:00:44.0757351Z running 2 tests", "test udp::expiry ... ok",
        row, "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.75s",
    ]
    report = evidence._workspace_cases("\n".join(lines).encode(), ("mapping", "expiry"))
    assert report == {"mapping": "split" if split else "ok", "expiry": "ok"}


@pytest.mark.parametrize("fault", [
    "missing", "ignored", "failure", "pending", "duplicate", "also_ignored", "bad_summary",
    "split_missing_ok", "split_failed", "split_other", "split_duplicate", "split_ignored", "split_filtered",
    "split_missing_peer", "split_repeat_peer", "split_late", "missing_start", "missing_peer",
])
def test_incomplete_or_ambiguous_required_case_never_passes(fault):
    summary = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
    first, second = "test tests::mapping ... ok", "test other::expiry ... ok"
    split = "test tests::mapping ...   0s 002ms 515us INFO   : Added new flow"
    cases = {
        "missing": [second, summary],
        "ignored": [first[:-2] + "ignored", second, summary],
        "failure": [first[:-2] + "FAILED", second, summary],
        "pending": [first, second],
        "duplicate": [first, second, summary, "running 2 tests", first, second, summary],
        "also_ignored": [first, "test other::mapping ... ignored", summary],
        "bad_summary": [first, second, summary.replace("0 failed", "1 failed")],
        "split_missing_ok": [split, second, summary],
        "split_failed": [split, "FAILED", second, summary],
        "split_other": ["test tests::mapping ... unexpected", "ok", second, summary],
        "split_duplicate": [split, "ok", first, summary],
        "split_ignored": [split, "ok", second.replace("ok", "ignored"), summary.replace(
            "2 passed; 0 failed; 0 ignored", "1 passed; 0 failed; 1 ignored")],
        "split_filtered": [split, "ok", second, summary.replace("0 filtered", "1 filtered")],
        "split_missing_peer": [split, "ok", summary],
        "split_repeat_peer": [split, "ok", second, second, summary.replace("2 passed", "3 passed")],
        "split_late": [split, second, "ok", summary],
        "missing_start": [first, second, summary],
        "missing_peer": [first, summary],
    }
    lines = cases[fault]
    if fault != "missing_start":
        lines.insert(0, "running 3 tests" if fault == "split_repeat_peer" else "running 2 tests")
    with pytest.raises(RuntimeError, match="case|suite"):
        evidence._workspace_cases("\n".join(lines).encode(), ("mapping",))


@pytest.mark.parametrize(("peer", "summary", "verdict"), [
    ("ok", (2, 0), "ok"),
    ("ignored", (1, 1), "ok"),
    ("ignored, unsupported host", (1, 1), "ok"),
    ("ok", (1, 1), None),
    ("ignored", (2, 0), None),
    ("ignored, unsupported host", (2, 0), None),
    ("FAILED", (2, 0), None),
    ("split", (2, 0), None),
    ("unknown", (2, 0), None),
    ("ok\ntest other::peer ... ok", (2, 0), None),
    ("ok\ntest other::peer ... FAILED", (2, 0), None),
])
def test_selected_suite_accounts_for_each_distinct_verdict(peer, summary, verdict):
    passed, ignored = summary
    lines = [
        "running 2 tests", "test tests::required ... ok", f"test other::peer ... {peer}",
        f"test result: ok. {passed} passed; 0 failed; {ignored} ignored; 0 measured; 0 filtered out;",
    ]
    data = "\n".join(lines).encode()
    if verdict is None:
        with pytest.raises(RuntimeError, match="suite"):
            evidence._workspace_cases(data, ("required",))
    else:
        assert evidence._workspace_cases(data, ("required",)) == {"required": verdict}


@pytest.mark.parametrize("verdict", ["ok", "FAILED", "missing", "late", "duplicate"])
def test_native_diagnostics_in_unselected_peer_require_immediate_ok(verdict):
    info = "   0s 002ms 515us INFO   : Added new flow"
    peer = "test other::peer ..." + info
    lines = ["running 2 tests", peer]
    if verdict in {"ok", "FAILED", "duplicate"}:
        lines.append("FAILED" if verdict == "FAILED" else "ok")
    if verdict == "duplicate":
        lines.extend([peer, "ok"])
    lines.extend(["test tests::required ..." + info, "ok"])
    if verdict == "late":
        lines.append("ok")
    lines.append("test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;")
    data = "\n".join(lines).encode()
    if verdict == "ok":
        assert evidence._workspace_cases(data, ("required",)) == {"required": "split"}
    else:
        with pytest.raises(RuntimeError, match="suite"):
            evidence._workspace_cases(data, ("required",))


@pytest.mark.parametrize("fault", [
    None, "foreign", "other_message", "space", "suffix", "failed", "ignored", "missing_ok",
    "no_terminator", "delayed_terminator", "missing_peer", "duplicate", "filtered", "ignored_peer",
])
@pytest.mark.parametrize("selected", ["mapping", "expiry"])
def test_joined_loopback_pcp_result_requires_both_newlines_and_a_complete_suite(selected, fault):
    # A native write lost the race for its newline to libtest on musl.
    prefix = "0s 002ms 515us INFO   : Received PCP packet from server at 127.0.0.1, size 12, result_code 0, epoch 1"
    peer = "test tests::expiry ... ok"
    summary = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
    row = prefix + "test tests::mapping ... ok"
    lines = [row, "", peer, summary]
    if fault == "foreign":
        lines[0] = row.replace("127.0.0.1", "192.0.2.1")
    elif fault == "other_message":
        lines[0] = row.replace("Received PCP packet", "Unexpected")
    elif fault == "space":
        lines[0] = row.replace("1test", "1 test")
    elif fault == "suffix":
        lines[0] += " extra"
    elif fault in ("failed", "ignored", "missing_ok"):
        lines[0] = row.removesuffix("ok") + {"failed": "FAILED", "ignored": "ignored", "missing_ok": ""}[fault]
    elif fault == "no_terminator":
        lines.pop(1)
    elif fault == "delayed_terminator":
        lines.insert(1, "unexpected")
    elif fault == "missing_peer":
        lines.remove(peer)
    elif fault == "duplicate":
        lines.insert(2, "test tests::mapping ... ok")
    elif fault == "filtered":
        lines[-1] = summary.replace("0 filtered", "1 filtered")
    elif fault == "ignored_peer":
        lines[2:] = [peer.replace("ok", "ignored"), summary.replace("2 passed", "1 passed").replace(
            "0 ignored", "1 ignored")]
    log = "\n".join(["running 2 tests", *lines]).encode()
    if fault:
        with pytest.raises(RuntimeError):
            evidence._workspace_cases(log, (selected,))
    else:
        assert evidence._workspace_cases(log, (selected,)) == {selected: "split" if selected == "mapping" else "ok"}


@pytest.mark.parametrize("selected", ["mapping", "expiry"])
@pytest.mark.parametrize("joined", [False, True])
@pytest.mark.parametrize("fault", [
    None, "immediate", "foreign", "foreign_flow", "port", "bucket", "unknown", "extra",
    "missing", "late", "duplicate", "failed", "filtered", "ignored_peer", "suffix",
])
def test_windows_pcp_writes_cannot_hide_another_verdict(selected, joined, fault):
    info = "  0s 781ms 472us INFO   : "
    flow = ("Added new flow(PCP server: ::ffff:127.0.0.1; Int. addr: [::ffff:127.0.0.1]:41000; "
            "ScopeId: 0; Dest. addr: [::]:0; Key bucket: 23)")
    row = "test tests::mapping ... " + info
    peer = "test other::expiry ... ok"
    summary = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
    if joined:
        lines = [row + "Sent PCP MSG (flow bucket:23)", info + "Added PCP server 127.0.0.1", "ok" + info + flow, ""]
        address, details, verdict = 1, 2, 2
    else:
        lines = [row + flow, info + "Initialized wait for result of flow: 23, wait timeout 300 ms",
                 info + "Pinging PCP server at address 127.0.0.1", "ok"]
        address, details, verdict = 2, 0, 3
    if fault == "immediate":
        lines[1:] = ["ok"]
    elif fault == "foreign":
        lines[address] = lines[address].replace("127.0.0.1", "192.0.2.4")
    elif fault == "foreign_flow":
        lines[details] = lines[details].replace("127.0.0.1", "192.0.2.4")
    elif fault == "port":
        lines[details] = lines[details].replace("41000", "41001")
    elif fault == "bucket":
        lines[details] = lines[details].replace("bucket: 23", "bucket: 4")
    elif fault == "unknown":
        lines[1] = info + "unrelated"
    elif fault == "extra":
        lines.insert(2, lines[1])
    elif fault == "missing":
        lines.pop()
    elif fault == "late":
        lines.insert(verdict, peer)
        peer = ""
    elif fault == "duplicate":
        lines.append("test tests::mapping ... ok")
    elif fault == "failed":
        lines[verdict] = lines[verdict].replace("ok", "FAILED")
    elif fault == "filtered":
        summary = summary.replace("0 filtered", "1 filtered")
    elif fault == "ignored_peer":
        peer = peer.replace("ok", "ignored")
        summary = summary.replace("2 passed", "1 passed").replace("0 ignored", "1 ignored")
    elif fault == "suffix":
        lines[verdict] += " trailing"
    log = "\r\n".join(["running 2 tests", *lines, peer, summary]).encode()
    if fault in (None, "immediate"):
        expected = "split" if selected == "mapping" else "ok"
        assert evidence._workspace_cases(log, (selected,)) == {selected: expected}
    else:
        with pytest.raises(RuntimeError):
            evidence._workspace_cases(log, (selected,))


def test_unrelated_native_diagnostic_does_not_own_the_next_suite():
    data = (
        "running 1 test\ntest unrelated::other ...   0s 002ms 515us INFO   : Added new flow\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        "running 1 test\ntest tests::required ... ok\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 8 filtered out;\n"
    )
    assert evidence._workspace_cases(data.encode(), ("required",)) == {"required": "ok"}


@pytest.mark.parametrize("lane", ["musl-arm64", "windows-latest"])
@pytest.mark.parametrize("fault", [None, "old_attempt", "wrong_head", "wrong_lane", "failed_job", "other_digest",
                                   "old_zip", "other_upload", "missing_checkout", "no_tests", "changed_attempt",
                                   "early_digest", "early_suite", "late_suite", "after_digest", "duplicate_checkout",
                                   "duplicate_upload"])
def test_require_named_test_binds_the_job_to_the_retained_bytes(tmp_path, monkeypatch, lane, fault):
    import io
    import zipfile

    head = "a" * 40
    target = "Windows-X64-build-test" if lane == "windows-latest" else lane
    name = f"ci-evidence-{target}-{head}-{1 if fault == 'old_zip' else 2}"
    run = {"repository": {"full_name": evidence.REPOSITORY}, "head_repository": {"full_name": evidence.REPOSITORY},
           "id": 9, "run_attempt": 2, "head_sha": head, "status": "completed", "conclusion": "success",
           "event": "push", "path": ".github/workflows/ci.yml"}
    data = b"running 1 test\ntest tests::mapping ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
    if fault == "no_tests":
        data = b""
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as z:
        if lane.startswith("musl-"):
            z.writestr(f"{lane}/{'9' * 32}/workspace-tests.log", data)
    blob = payload.getvalue()
    digest = hashlib.sha256(blob).hexdigest()
    artifact = {"id": 17, "name": name, "workflow_run": {"id": 9, "head_sha": head}, "expired": False,
                "size_in_bytes": len(blob), "digest": "sha256:" + digest}
    job = {"id": 22, "run_id": 9, "head_sha": "f" * 40 if fault == "wrong_head" else head,
           "run_attempt": 1 if fault == "old_attempt" else 2, "status": "completed",
           "name": f"build+test ({'macos-26' if fault == 'wrong_lane' else lane})",
           "conclusion": "failure" if fault == "failed_job" else "success"}

    def github(endpoint, *, repository):
        assert repository == evidence.REPOSITORY
        result = {"runs/9": run, "runs/9/artifacts?per_page=100": {"total_count": 1, "artifacts": [artifact]},
                  "jobs/22": job}
        return result[endpoint].copy()

    def transfer(command, **kwargs):
        assert command[-1] == "repos/emulebb/emulebb-rust/actions/artifacts/17/zip"
        kwargs["stdout"].write(blob)

    def log(job_id):
        assert job_id == 22
        if fault == "changed_attempt":
            run["run_attempt"] = 3
        checkout = "" if fault == "missing_checkout" else f"HEAD is now at {head[:8]} changes\n"
        upload = (f"SHA256 digest of uploaded artifact is {digest if fault != 'other_digest' else 'c' * 64}\n"
                  f"Artifact {name} successfully finalized. Artifact ID {19 if fault == 'other_upload' else 17}\n")
        first, last = upload.encode().splitlines(keepends=True)
        prefix = checkout.encode()
        before = prefix + b"HEAD is now at bbbbbbb provider\n"
        prior = (b"SHA256 digest of uploaded artifact is " + b"d" * 64 + b"\n"
                 b"Artifact notes successfully finalized. Artifact ID 10\n")
        if fault == "early_digest":
            return first + prefix + data + last
        if fault == "duplicate_checkout":
            return prefix * 2 + data + first + last
        if fault == "duplicate_upload":
            return prefix + data + (first + last) * 2
        if fault == "early_suite":
            return data + prefix + first + last
        if fault == "late_suite":
            return prefix + first + last + data
        if fault == "after_digest":
            return prefix + first + data + last
        return before + prior + (b"" if lane.startswith("musl-") else data) + first + last

    monkeypatch.setattr(evidence, "github", github)
    monkeypatch.setattr(evidence, "_job_log", log)
    monkeypatch.setattr(evidence.subprocess, "run", transfer)
    options = dict(output=tmp_path, workflow="ci.yml", run_id=9, attempt=2, source_sha=head,
                   artifact_ids=(17,), test_job=22, required_tests=("mapping",))
    archive_only = lane.startswith("musl-") and fault in {"early_suite", "late_suite", "after_digest"}
    if fault and not archive_only:
        with pytest.raises(RuntimeError):
            evidence.retain(**options)
        assert not list(tmp_path.rglob("inventory.json"))
    else:
        receipt = json.loads(evidence.retain(**options).read_bytes())
        assert receipt["publishable"] is False
        assert receipt["workspaceTests"] == {"jobId": 22, "artifactId": 17, "target": lane, "testedSha": head,
                                             "cases": {"mapping": "ok"}}
        assert "HEAD is now" not in json.dumps(receipt)


@pytest.mark.parametrize("args", [
    {"required_tests": ()}, {"test_job": None}, {"artifact_ids": ()}, {"artifact_ids": (3, 4)},
    {"workflow": "nightly.yml"}, {"required_tests": ("a", "a")}, {"required_tests": ("a::b",)},
    {"test_job": 0}, {"required_tests": ("in\nvalid",)},
])
def test_invalid_workspace_test_selection_never_contacts_github(hosted, args):
    options, _, _, calls = hosted
    with pytest.raises(ValueError, match="test"):
        evidence.retain(**(options | {"test_job": 1, "workflow": "ci.yml", "required_tests": ("single",)} | args))
    assert not calls


def test_checkout_requires_a_single_pr_and_both_parents_in_git_order(monkeypatch):
    base, head, merge = "a" * 40, "b" * 40, "c" * 40
    pull = {"head": {"sha": head}, "base": {"sha": base}}
    run = {"head_sha": head, "event": "pull_request", "pull_requests": [pull]}
    commit = {"sha": merge, "parents": [{"sha": base}, {"sha": head}]}

    def read(endpoint):
        assert endpoint == f"repos/{evidence.REPOSITORY}/git/commits/{merge}"
        return commit

    monkeypatch.setattr(evidence, "_github_object", read)
    pattern = evidence._checkout_pattern(run, merge)
    assert pattern.fullmatch(f"HEAD is now at {merge[:7]} Merge {head} into {base}")
    assert not pattern.fullmatch(f"HEAD is now at {merge[:7]} Merge {base} into {head}")
    for bad in ([], [pull, pull], [{}], [dict(pull, head={"sha": base})]):
        with pytest.raises(RuntimeError):
            evidence._checkout_pattern(dict(run, pull_requests=bad), merge)
    commit["parents"].reverse()
    with pytest.raises(RuntimeError, match="merge"):
        evidence._checkout_pattern(run, merge)
    with pytest.raises(RuntimeError, match="checkout"):
        evidence._checkout_pattern(dict(run, event="push"), merge)


@pytest.mark.parametrize("fault", ["other_target", "ambiguous", "empty", "oversize", "not_zip"])
def test_musl_reader_never_selects_an_ambiguous_or_oversized_log(tmp_path, monkeypatch, fault):
    import zipfile

    path = tmp_path / "evidence.zip"
    monkeypatch.setattr(evidence, "_LOG_LIMIT", 16)
    lane = "musl-arm64" if fault == "other_target" else "musl-amd64"
    if fault == "not_zip":
        path.write_bytes(b"not a ZIP")
    else:
        with zipfile.ZipFile(path, "w") as z:
            payload = b"" if fault == "empty" else b"t" * (17 if fault == "oversize" else 8)
            z.writestr(f"{lane}/{'1' * 32}/workspace-tests.log", payload)
            if fault == "ambiguous":
                z.writestr(f"{lane}/{'2' * 32}/workspace-tests.log", b"second log")
    with pytest.raises(RuntimeError, match="musl|ZIP"):
        evidence._musl_log(path, "musl-amd64")
    assert list(tmp_path.iterdir()) == [path]
