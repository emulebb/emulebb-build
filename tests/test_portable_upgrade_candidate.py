"""Verify the exact package and profile migration bindings in the Stable seal."""

import json

import pytest

from emule_workspace.portable_upgrade_candidate import _BASELINE_SOURCE, _BASELINE_VERSION, _ROUTES, verify_portable_upgrades
from emule_workspace.release import _sha256
from emule_workspace.release_candidate import CandidateContext, public_names


@pytest.mark.parametrize("fault", [None, "missing", "package", "harness", "before", "restore", "producer-job"])
def test_stable_requires_both_exact_upgrade_receipts(tmp_path, fault):
    context = CandidateContext("0.1.0", "stable", {"emulebbRust": "a" * 40, "emulebbBuildTests": "b" * 40},
                               {"repository": "emulebb/emulebb-rust", "runId": "123", "runAttempt": "1",
                                "workflowSha": "a" * 40})
    for system, (name, suffix, platform, _, baseline_digest) in _ROUTES.items():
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
                "baseline": {"version": _BASELINE_VERSION, "sourceRevision": _BASELINE_SOURCE,
                             "assetSha256": baseline_digest, "schema": 147},
                "targetSchema": 150, "sameProfile": True, "backupBeforeMigration": True, "bootstrapBytesPreserved": True,
                "savedOverridesPreserved": True, "manualRestore": True, "gracefulShutdown": True,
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
            if fault == "restore":
                result["upgrade"]["manualRestore"] = False
            if fault == "producer-job":
                report["job"] = "musl-package"
        report["results"] = [result]
        (tmp_path / name).write_text(json.dumps(report), encoding="utf-8")
        assert name in public_names(context)
    if fault:
        with pytest.raises(RuntimeError, match="linux-amd64-partial-upgrade"):
            verify_portable_upgrades(tmp_path, context)
    else:
        assert set(verify_portable_upgrades(tmp_path, context)) == {"windows-x64", "linux-x64-musl"}
