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
