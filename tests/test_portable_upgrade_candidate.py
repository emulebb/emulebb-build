"""Verify the exact package and profile migration bindings in the Stable seal."""

import json

import pytest

from emule_workspace.portable_upgrade_candidate import _ROUTES, verify_portable_upgrades
from emule_workspace.release import _sha256
from emule_workspace.release_candidate import CandidateContext, public_names


BASELINE = {
    "version": "0.1.0",
    "sourceSha": "9604c770b010a95cebc90a3b7a083ab62f69fb23",
    "schema": 150,
    "desktop": {
        "windows-x64": "22389c04ef2c783fd601595a2a3df55540d2002172c409a0390a6bc527661fd2",
        "linux-amd64-musl": "1cfd7e5571d0f36a54a401604e7d57ade06369ec683ffdea7faba367dafe0ecc",
    },
}


def _write_migration_receipts(tmp_path, fault=None, *, version="0.1.2", target=151):
    context = CandidateContext(version, "stable", {"emulebbRust": "a" * 40, "emulebbBuildTests": "b" * 40},
                               {"repository": "emulebb/emulebb-rust", "runId": "123", "runAttempt": "1",
                                "workflowSha": "a" * 40}, stable_profile_baseline=BASELINE,
                               profile_target_schema=target)
    for system, (name, suffix, platform, _, _) in _ROUTES.items():
        asset = tmp_path / f"{context.stem}-{suffix}"
        asset.write_bytes(b"portable package")
        job = {"windows": "native-package-smoke", "linux": "linux-profile-upgrade"}[system]
        report = {
            "schema": f"emulebb.rust.{system}-profile-upgrade/1", "status": "passed",
            "sourceSha": context.source["emulebbRust"], "harnessSha": context.source["emulebbBuildTests"],
            "workflow": context.workflow, "origin": "github-actions",
            "runtimeExecution": "native", "platform": platform, "job": job, "guestClass": f"{system}-x64",
        }
        partial = {"state": "stopped", "intent": "stopped", "verifiedBytes": 200}
        result = {
            "asset": asset.name, "assetSha256": _sha256(asset), "sourceSha": context.source["emulebbRust"],
            "appVersion": context.version, "appChannel": context.channel, "appSourceRevision": context.source["emulebbRust"],
            "status": "passed", "upgrade": {
                "baseline": {"version": BASELINE["version"], "sourceRevision": BASELINE["sourceSha"],
                             "assetSha256": BASELINE["desktop"][{"windows": "windows-x64", "linux": "linux-amd64-musl"}[system]],
                             "schema": 150, "channel": "stable", "build": "release", "platform": "x64"},
                "targetSchema": target, "sameProfile": True, "backupBeforeMigration": True, "bootstrapBytesPreserved": True,
                "savedOverridesPreserved": True, "gracefulShutdown": True,
                "targetDefaults": ["transfers.maxConcurrentDownloads", "transfers.maxSourcesPerFile"],
                "automaticConcurrency": {"mode": "automatic", "configuredLimit": None, "target": 4},
                "profileOwnership": [{"profileBusy": True, "exitCode": 1} for _ in range(4)],
                "completedHistory": {"state": "completed", "sharedFileRegistered": True},
                "partialDownload": {
                    "payloadBytesPreserved": True, "before": partial, "after": partial.copy(),
                    "delivery": {"state": "completed", "completedBytes": 1000, "deliveredSha256": "f" * 64,
                                 "sharedFileRegistered": True, "deliveredPathWithinIncoming": True},
                },
            },
        }
        if system == "linux":
            if fault == "missing":
                continue
            if fault == "package":
                asset.write_bytes(b"wrong package")
            if fault == "harness":
                report["harnessSha"] = "d" * 40
            if fault == "before":
                result["upgrade"]["partialDownload"]["after"]["verifiedBytes"] = 201
            if fault == "backup":
                result["upgrade"]["backupBeforeMigration"] = False
            if fault == "producer-job":
                report["job"] = "musl-package"
        report["results"] = [result]
        (tmp_path / name).write_text(json.dumps(report), encoding="utf-8")
        assert name in public_names(context)
    return context


@pytest.mark.parametrize("fault", [None, "missing", "package", "harness", "before", "backup", "producer-job"])
def test_stable_requires_both_exact_upgrade_receipts(tmp_path, fault):
    context = _write_migration_receipts(tmp_path, fault)
    if fault:
        with pytest.raises(RuntimeError, match="linux-amd64-partial-upgrade"):
            verify_portable_upgrades(tmp_path, context)
    else:
        assert set(verify_portable_upgrades(tmp_path, context)) == {"windows-x64", "linux-x64-musl"}


@pytest.fixture
def stable_continuity(tmp_path):
    context = _write_migration_receipts(tmp_path, version="0.1.1", target=150)
    for system, (name, *_rest) in _ROUTES.items():
        path = tmp_path / name
        report = json.loads(path.read_bytes())
        report["schema"] = f"emulebb.rust.{system}-profile-continuity/1"
        result = report["results"][0]
        proof = result.pop("upgrade")
        result["continuity"] = proof
        proof.pop("backupBeforeMigration")
        proof["migrationBackupAbsent"] = True
        proof["baseline"] = {
            "version": "0.1.0",
            "build": "release",
            "platform": "x64",
            "channel": "stable",
            "sourceRevision": "9604c770b010a95cebc90a3b7a083ab62f69fb23",
            "assetSha256": {
                "windows": "22389c04ef2c783fd601595a2a3df55540d2002172c409a0390a6bc527661fd2",
                "linux": "1cfd7e5571d0f36a54a401604e7d57ade06369ec683ffdea7faba367dafe0ecc",
            }[system],
            "schema": 150,
        }
        path.write_text(json.dumps(report), encoding="utf-8")
    return context


def test_stable_011_seals_same_schema_continuity_against_both_published_packages(tmp_path, stable_continuity):
    sealed = verify_portable_upgrades(tmp_path, stable_continuity)
    assert set(sealed) == {"windows-x64", "linux-x64-musl"}
    for witness in sealed.values():
        path = tmp_path / witness["receipt"]
        report = json.loads(path.read_bytes())
        assert witness["receiptSha256"] == _sha256(path)
        assert witness["targetSchema"] == 150
        assert witness["baselineSha256"] == report["results"][0]["continuity"]["baseline"]["assetSha256"]


@pytest.mark.parametrize(("section", "field", "value"), [
    ("report", "schema", "emulebb.rust.linux-profile-upgrade/1"),
    ("report", "sourceSha", "c" * 40),
    ("report", "harnessSha", "c" * 40),
    ("result", "assetSha256", "d" * 64),
    ("result", "upgrade", {}),
    ("proof", "manualRestore", False),
    ("proof", "backupBeforeMigration", True),
    ("proof", "migrationBackupAbsent", False),
    ("proof", "targetSchema", 151),
    ("baseline", "schema", 147),
    ("baseline", "channel", "nightly"),
    ("baseline", "sourceRevision", "c" * 40),
    ("baseline", "assetSha256", "d" * 64),
    ("baseline", "assetSha256", "22389c04ef2c783fd601595a2a3df55540d2002172c409a0390a6bc527661fd2"),
    ("delivery", "deliveredSha256", None),
])
def test_stable_011_rejects_mismatched_continuity_receipts(tmp_path, stable_continuity, section, field, value):
    receipt = tmp_path / "linux-amd64-partial-upgrade.json"
    report = json.loads(receipt.read_bytes())
    result = report["results"][0]
    proof = result["continuity"]
    sections = {"report": report, "result": result, "proof": proof, "baseline": proof["baseline"],
                "delivery": proof["partialDownload"]["delivery"]}
    sections[section][field] = value
    receipt.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(RuntimeError, match=receipt.name):
        verify_portable_upgrades(tmp_path, stable_continuity)


def test_stable_011_rejects_legacy_migration_report(tmp_path):
    context = _write_migration_receipts(tmp_path, version="0.1.1", target=150)
    with pytest.raises(RuntimeError, match="windows-x64-partial-upgrade"):
        verify_portable_upgrades(tmp_path, context)
