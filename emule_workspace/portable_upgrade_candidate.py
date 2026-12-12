"""Admit the exact Windows and Linux portable upgrade witnesses for Stable."""

from pathlib import Path

from .release import _sha256
from .release_candidate import CandidateContext, HASH, _fields, _hosted, _object, _positive, _read, _regular_artifact, _same


_BASELINE_SOURCE = "808e0c0191e73ca32bcb9abedbdd37c747152968"
_BASELINE_VERSION = "0.1.0-beta.2.nightly.20261210.g808e0c01"
_ROUTES = {
    "windows": ("windows-x64-partial-upgrade.json", "windows-x64.zip", "windows-x64", "native-package-smoke",
                "6f18e29887bf850e260698fdddba3da4c7c01977f119ed95e37490b0ae234b8c"),
    "linux": ("linux-amd64-partial-upgrade.json", "linux-amd64-musl.tar.zst", "linux-x64-musl", "musl-package",
              "aa06c3d81d91d29f7eeee7812cdc8006016b9cfe4c2db4b68063b3fc8cf6f2c6"),
}
UPGRADE_REPORTS = frozenset(route[0] for route in _ROUTES.values())


def verify_portable_upgrades(root: Path, context: CandidateContext) -> dict:
    """Verify each retained witness against its workflow, old package and selected release asset."""
    verified = {}
    for system, (report_name, suffix, platform, job, old_digest) in _ROUTES.items():
        receipt = _regular_artifact(root, report_name)
        report = _read(receipt)
        _hosted(report, context, report_name)
        _fields(report, {
            "schema": f"emulebb.rust.{system}-profile-upgrade/1", "status": "passed",
            "sourceSha": context.source["emulebbRust"], "harnessSha": context.source["emulebbBuildTests"],
            "runtimeExecution": "native", "platform": platform, "guestClass": f"{system}-x64", "job": job,
        }, report_name)
        results = report.get("results")
        if not isinstance(results, list) or len(results) != 1:
            raise RuntimeError(f"{report_name} requires one exact package result")
        result = _object(results[0], report_name)
        asset = f"{context.stem}-{suffix}"
        package = _regular_artifact(root, asset)
        _fields(result, {"asset": asset, "assetSha256": _sha256(package), "sourceSha": context.source["emulebbRust"],
                         "appVersion": context.version, "appChannel": context.channel,
                         "appSourceRevision": context.source["emulebbRust"], "status": "passed"}, report_name)
        upgrade = _object(result.get("upgrade"), report_name)
        baseline = _object(upgrade.get("baseline"), report_name)
        _fields(baseline, {
            "version": _BASELINE_VERSION, "sourceRevision": _BASELINE_SOURCE, "assetSha256": old_digest, "schema": 147,
        }, report_name)
        _fields(upgrade, {name: True for name in (
            "sameProfile", "backupBeforeMigration", "bootstrapBytesPreserved", "savedOverridesPreserved",
            "manualRestore", "gracefulShutdown",
        )}, report_name)
        _same(upgrade.get("targetDefaults"),
              ["transfers.maxConcurrentDownloads", "transfers.maxSourcesPerFile"], report_name)
        concurrency = _object(upgrade.get("automaticConcurrency"), report_name)
        _fields(concurrency, {"mode": "automatic", "configuredLimit": None}, report_name)
        _positive(concurrency.get("target"), report_name)
        ownership = upgrade.get("profileOwnership")
        if (not isinstance(ownership, list) or len(ownership) != 4
                or any(not isinstance(probe, dict) or probe.get("profileBusy") is not True
                       or type(probe.get("exitCode")) is not int or probe["exitCode"] == 0 for probe in ownership)):
            raise RuntimeError(f"{report_name} lacks successful exclusive profile ownership checks")
        _fields(_object(upgrade.get("completedHistory"), report_name),
                {"state": "completed", "sharedFileRegistered": True}, report_name)
        target_schema = _positive(upgrade.get("targetSchema"), report_name)
        if target_schema <= baseline["schema"]:
            raise RuntimeError(f"{report_name} did not advance the baseline schema")
        partial = _object(upgrade.get("partialDownload"), report_name)
        _fields(partial, {"payloadBytesPreserved": True}, report_name)
        before = _object(partial.get("before"), report_name)
        _same(partial.get("after"), before, report_name)
        _fields(before, {"state": "stopped", "intent": "stopped"}, report_name)
        partial_bytes = _positive(before.get("verifiedBytes"), report_name)
        delivery = _object(partial.get("delivery"), report_name)
        final_bytes = _positive(delivery.get("completedBytes"), report_name)
        digest = delivery.get("deliveredSha256")
        _fields(delivery, {"state": "completed", "sharedFileRegistered": True, "deliveredPathWithinIncoming": True},
                report_name)
        if partial_bytes >= final_bytes or not isinstance(digest, str) or HASH.fullmatch(digest) is None:
            raise RuntimeError(f"{report_name} lacks a verified partial download and its completed payload digest")
        verified[platform] = {"asset": asset, "assetSha256": result["assetSha256"],
                              "receipt": report_name, "receiptSha256": _sha256(receipt),
                              "baselineSha256": old_digest, "targetSchema": target_schema}
    return verified
