import json
from pathlib import Path

import pytest

from emule_workspace import local_release_inputs as local


@pytest.mark.parametrize("expression, declaration", [
    ('"emulebb.android.apk-package/1"', ""),
    ("APK_PACKAGE_SCHEMA", 'APK_PACKAGE_SCHEMA = "emulebb.android.apk-package/1"'),
])
def test_apk_schema_follows_signed_producer_and_harness(expression, declaration):
    producer = f'{declaration}\ndef package():\n    return {{"schema": {expression}}}\n'
    harness = '''
def admit_payload():
    return _admit_payload()

def _admit_payload():
    return receipt.get("schema") == "emulebb.android.apk-package/1"

def other():
    return "emulebb.android.apk-package/2"
'''
    assert local._producer_schemas(producer.encode()) == {"emulebb.android.apk-package/1"}
    assert local._harness_schema(harness.encode()) == "emulebb.android.apk-package/1"


def test_download_renderer_exercises_the_pinned_format(monkeypatch):
    files = {
        "emule_workspace/release_candidate.py": b'def candidate_manifest():\n    return {"formatVersion": 4}\n',
        "Cargo.toml": b'[workspace.package]\nversion = "0.1.0-beta.2"\n',
        "emule_workspace/platform_profiles.py": b'def package_layout(version):\n    return {"windows-x64": ("test.zip",)}\n',
        "tools/release_publish.py": b'''
def release_download_guidance(data, layout, name):
    if data["formatVersion"] != 5:
        raise RuntimeError("Release download guidance requires candidate format 5")
''',
    }

    def git_show(repo, command, object_path):
        assert command == "show"
        _, path = object_path.split(":", 1)
        return files[path]

    monkeypatch.setattr(local, "_git", git_show)
    with pytest.raises(RuntimeError, match="pinned validator's format 4"):
        local._check_download_renderer(Path("rust"), "a" * 40, Path("builder"), "b" * 40)


@pytest.mark.parametrize("error, status", [
    (RuntimeError("smoke failed"), "failed"),
    (KeyboardInterrupt(), "interrupted"),
])
def test_release_receipt_never_passes_when_requested_runtime_did_not_pass(tmp_path, monkeypatch, error, status):
    monkeypatch.setattr(local, "_git", lambda *args: b"b" * 40)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {"pins": {"selected": "c" * 40}})

    def windows(report, inputs):
        saved = json.loads(report.read_bytes())
        assert saved["status"] == "running"
        assert saved["stages"]["inputs"]["evidence"] == inputs
        raise error

    with pytest.raises(type(error)):
        local.check_inputs(tmp_path, tmp_path, "a" * 40, windows=windows)
    report, = tmp_path.glob("reports/local-release-inputs/*/report.json")
    saved = json.loads(report.read_bytes())
    assert saved["status"] == status
    assert saved["stages"]["windows-x64"]["status"] == status
    assert saved["publicationEligible"] is False


def test_receipt_requires_requested_proof_and_rejects_stale_policy_or_bytes(tmp_path, monkeypatch):
    monkeypatch.setattr(local, "_git", lambda *args: b"b" * 40)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {"pins": {"selected": "c" * 40}})
    policy = tmp_path / "policy.md"
    policy.write_text("Current policy")
    sha = "a" * 40
    static = local.check_inputs(tmp_path, tmp_path, sha, policy=policy)
    with pytest.raises(RuntimeError, match="Windows x64 package evidence"):
        local.verify_receipt(tmp_path, tmp_path, sha, static, policy, require_windows=True)

    asset = tmp_path / "release/fixture.zip"
    asset.parent.mkdir()
    asset.write_bytes(b"package")
    manifest = asset.with_name(asset.name + ".manifest.json")
    manifest.write_bytes(b"manifest")
    sbom = asset.with_name(local.package_sbom(asset.name))
    sbom.write_bytes(b"SBOM")

    def windows(report, inputs):
        smoke = report.with_name("windows-x64-smoke.json")
        smoke.write_bytes(b"processor smoke")
        return {"package": "release/fixture.zip", "sha256": local._file_sha256(asset),
                "smoke": smoke.name, "smokeSha256": local._file_sha256(smoke),
                "packageManifestSha256": local._file_sha256(manifest), "sbomSha256": local._file_sha256(sbom)}

    report = local.check_inputs(tmp_path, tmp_path, sha, policy=policy, windows=windows)
    local.verify_receipt(tmp_path, tmp_path, sha, report, policy, require_windows=True)
    for artifact in (asset, manifest, sbom, report.with_name("windows-x64-smoke.json")):
        original = artifact.read_bytes()
        artifact.write_bytes(b"changed bytes")
        with pytest.raises(RuntimeError, match="receipt bytes changed"):
            local.verify_receipt(tmp_path, tmp_path, sha, report, policy)
        artifact.write_bytes(original)
    policy.write_text("Revised policy")
    with pytest.raises(RuntimeError, match="receipt is stale"):
        local.verify_receipt(tmp_path, tmp_path, sha, report, policy)


def test_release_workflow_changes_require_real_artifact_evidence_at_pr_intake(tmp_path, monkeypatch):
    def git(repo, command, *args):
        if command == "diff":
            return b".github/workflows/release.yml\0webui/package-lock.json\0"
        return b"b" * 40

    monkeypatch.setattr(local, "_git", git)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {})
    policy = tmp_path / "policy.md"
    policy.write_text("Current policy")
    sha = "a" * 40
    plan = local.plan_release_checks(tmp_path, sha)
    assert plan["requiredEvidence"] == ["android-apk", "candidate-assembly", "inputs", "linux-native", "windows-x64"]
    receipt = local.check_inputs(tmp_path, tmp_path, sha, policy=policy)
    with pytest.raises(RuntimeError, match="android-apk, candidate-assembly, linux-native, windows-x64"):
        local.verify_receipt(tmp_path, tmp_path, sha, receipt, policy, for_pr=True)
