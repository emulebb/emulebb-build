import hashlib
import zipfile

import pytest

from emule_workspace import nightly_replay as replay


def test_asset_assembly_waits_for_the_command_and_reports_its_failure(tmp_path, monkeypatch):
    def run(command, **options):
        assert options.get("timeout") is None
        assert options["cwd"] == tmp_path
        return replay.subprocess.CompletedProcess(command, 1, stdout="manifest rejected")

    monkeypatch.setattr(replay.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="Assemble native assets failed:\nmanifest rejected"):
        replay._invoke(tmp_path, {}, "Assemble native assets", "assemble.py")


@pytest.mark.parametrize("variant,first_api", [("ubuntu", 31), ("ubuntu", 28), ("debian", 28)])
def test_replay_reads_image_and_apk_artifacts_from_the_exact_workflow(variant, first_api):
    image_matrix = {"variant": [variant, "alpine"]}
    release = {"jobs": {
        "image-candidate": {"strategy": {"matrix": image_matrix}},
        "image-native-validation": {"strategy": {"matrix": image_matrix}},
        "android-apk-qualification": {"strategy": {"matrix": {
            "image": [f"apk{api}" for api in range(first_api, 38)]}}},
    }}
    variants, apks = replay._workflow_matrices(release)
    names = replay._destinations(variants, apks)
    assert names[f"emulebb-rust-image-archive-{variant}"] == "archives"
    assert names[f"emulebb-rust-image-native-proof-{variant}-arm64"] == f"image-evidence/{variant}"
    assert ("emulebb-rust-android-apk-proof-apk28" in names) == (first_api == 28)
    assert len([name for name in names if "-image-archive-" in name]) == 2


def test_selects_only_artifacts_available_by_the_completed_attempt():
    run = {"id": 42, "head_sha": "a" * 40, "updated_at": "2026-11-24T20:51:16Z"}
    artifact = {"name": "payload", "id": 1, "expired": False, "size_in_bytes": 100,
                "created_at": "2026-11-24T19:30:00Z", "digest": "sha256:" + "b" * 64,
                "workflow_run": {"id": run["id"], "head_sha": run["head_sha"]}}
    later = {**artifact, "id": 2, "created_at": "2026-11-24T20:52:00Z"}
    assert replay._select_artifacts(run, {"artifacts": [artifact, later], "total_count": 2}, {"payload"}) == {
        "payload": artifact,
    }
    foreign = {**artifact, "workflow_run": {"id": 41, "head_sha": run["head_sha"]}}
    with pytest.raises(RuntimeError, match="expected run, source and digest"):
        replay._select_artifacts(run, {"artifacts": [foreign], "total_count": 1}, {"payload"})
    with pytest.raises(RuntimeError, match="Missing retained inputs"):
        replay._select_artifacts(run, {"artifacts": [later], "total_count": 1}, {"payload"})


def test_artifact_inventory_checks_all_pages_for_duplicate_rows(monkeypatch):
    first = [{"id": n} for n in range(100)]
    second = [{"id": 100}]

    def github(resource):
        return {"total_count": 101, "artifacts": list(second if resource.endswith("&page=2") else first)}

    monkeypatch.setattr(replay, "_github", github)
    assert replay._artifact_inventory(42)["artifacts"] == first + second
    second[0] = {"id": 99}
    with pytest.raises(RuntimeError, match="inventory is incomplete"):
        replay._artifact_inventory(42)


@pytest.mark.parametrize("download", [b"complete", b"trunc", b"modified"])
def test_archive_waits_for_transfer_and_only_caches_matching_bytes(tmp_path, monkeypatch, download):
    digest = hashlib.sha256(b"complete").hexdigest()
    artifact = {"name": "payload", "id": 1, "digest": "sha256:" + digest, "size_in_bytes": 8}

    def stream(command, **options):
        assert command[-1].endswith("/artifacts/1/zip")
        assert options["check"] and options.get("timeout") is None
        options["stdout"].write(download)

    monkeypatch.setattr(replay.subprocess, "run", stream)
    if download == b"complete":
        assert replay._archive(artifact, tmp_path).read_bytes() == download
    else:
        with pytest.raises(RuntimeError, match="GitHub SHA-256 or size"):
            replay._archive(artifact, tmp_path)
        assert not list(tmp_path.iterdir())


def test_cached_artifact_must_match_github_digest(tmp_path):
    blob = b"original"
    digest = hashlib.sha256(blob).hexdigest()
    path = tmp_path / f"1-{digest}.zip"
    path.write_bytes(blob)
    artifact = {"name": "payload", "id": 1, "digest": "sha256:" + digest, "size_in_bytes": len(blob)}
    assert replay._archive(artifact, tmp_path) == path
    path.write_bytes(b"modified")
    with pytest.raises(RuntimeError, match="GitHub SHA-256 or size"):
        replay._archive(artifact, tmp_path)


def test_extract_rejects_collisions_between_retained_artifacts(tmp_path):
    first, second = tmp_path / "first.zip", tmp_path / "second.zip"
    with zipfile.ZipFile(first, "w") as archive:
        archive.writestr("package.zip", b"first")
    with zipfile.ZipFile(second, "w") as archive:
        archive.writestr("PACKAGE.zip", b"second")
    destination = tmp_path / "release"
    replay._extract(first, destination)
    with pytest.raises(RuntimeError, match="duplicate flat"):
        replay._extract(second, destination)
    assert (destination / "package.zip").read_bytes() == b"first"
