"""Admit the exact Windows and Linux portable upgrade witnesses for Stable."""

from pathlib import Path

from .release import _sha256
from .release_candidate import CandidateContext, HASH, _fields, _hosted, _object, _positive, _read, _regular_artifact, _same


_BASELINE_SOURCE = "808e0c0191e73ca32bcb9abedbdd37c747152968"
_BASELINE_VERSION = "0.1.0-beta.2.nightly.20261210.g808e0c01"
_ROUTES = {
    "windows": ("windows-x64-partial-upgrade.json", "windows-x64.zip", "windows-x64", "native-package-smoke",
                "6f18e29887bf850e260698fdddba3da4c7c01977f119ed95e37490b0ae234b8c"),
    "linux": ("linux-amd64-partial-upgrade.json", "linux-amd64-musl.tar.zst", "linux-x64-musl", "linux-profile-upgrade",
              "aa06c3d81d91d29f7eeee7812cdc8006016b9cfe4c2db4b68063b3fc8cf6f2c6"),
}
UPGRADE_REPORTS = frozenset(route[0] for route in _ROUTES.values())


def verify_profile_upgrade(upgrade: dict, label: str, *,
                           baseline_source: str, baseline_version: str, baseline_digest: str) -> int:
    """Require the full schema migration, exclusive profile and durable transfer witness."""
    baseline = _object(upgrade.get("baseline"), label)
    _fields(baseline, {
        "version": baseline_version, "sourceRevision": baseline_source, "assetSha256": baseline_digest, "schema": 147,
    }, label)
    _fields(upgrade, {"backupBeforeMigration": True, "manualRestore": True}, label)
    target_schema = _positive(upgrade.get("targetSchema"), label)
    if target_schema <= baseline["schema"]:
        raise RuntimeError(f"{label} did not advance the baseline schema")
    _verify_profile_preservation(upgrade, label)
    return target_schema


def _verify_stable_profile(proof: dict, label: str, *, baseline: dict, digest: str,
                           target_schema: int, continuity: bool) -> None:
    """Bind the witness to the preceding numbered package and target schema."""
    _fields(_object(proof.get("baseline"), label), {
        "version": baseline["version"], "sourceRevision": baseline["sourceSha"],
        "assetSha256": digest, "schema": baseline["schema"],
        "build": "release", "platform": "x64", "channel": "stable",
    }, label)
    _fields(proof, {"targetSchema": target_schema}, label)
    if continuity:
        _fields(proof, {"migrationBackupAbsent": True}, label)
        if "backupBeforeMigration" in proof or "manualRestore" in proof:
            raise RuntimeError(f"{label} mixes continuity and migration evidence")
    else:
        _fields(proof, {"backupBeforeMigration": True}, label)
    _verify_profile_preservation(proof, label)


def _verify_profile_preservation(proof: dict, label: str) -> None:
    _fields(proof, {name: True for name in (
        "sameProfile", "bootstrapBytesPreserved", "savedOverridesPreserved", "gracefulShutdown",
    )}, label)
    _same(proof.get("targetDefaults"),
          ["transfers.maxConcurrentDownloads", "transfers.maxSourcesPerFile"], label)
    concurrency = _object(proof.get("automaticConcurrency"), label)
    _fields(concurrency, {"mode": "automatic", "configuredLimit": None}, label)
    _positive(concurrency.get("target"), label)
    ownership = proof.get("profileOwnership")
    if (not isinstance(ownership, list) or len(ownership) != 4
            or any(not isinstance(probe, dict) or probe.get("profileBusy") is not True
                   or type(probe.get("exitCode")) is not int or probe["exitCode"] == 0 for probe in ownership)):
        raise RuntimeError(f"{label} lacks successful exclusive profile ownership checks")
    _fields(_object(proof.get("completedHistory"), label),
            {"state": "completed", "sharedFileRegistered": True}, label)
    partial = _object(proof.get("partialDownload"), label)
    _fields(partial, {"payloadBytesPreserved": True}, label)
    before = _object(partial.get("before"), label)
    _same(partial.get("after"), before, label)
    _fields(before, {"state": "stopped", "intent": "stopped"}, label)
    partial_bytes = _positive(before.get("verifiedBytes"), label)
    delivery = _object(partial.get("delivery"), label)
    final_bytes = _positive(delivery.get("completedBytes"), label)
    digest = delivery.get("deliveredSha256")
    _fields(delivery, {"state": "completed", "sharedFileRegistered": True, "deliveredPathWithinIncoming": True},
            label)
    if partial_bytes >= final_bytes or not isinstance(digest, str) or HASH.fullmatch(digest) is None:
        raise RuntimeError(f"{label} lacks a verified partial download and its completed payload digest")


def verify_portable_upgrades(root: Path, context: CandidateContext) -> dict:
    """Verify each retained witness against its workflow, old package and selected release asset."""
    baseline = context.stable_profile_baseline
    if not isinstance(baseline, dict) or type(context.profile_target_schema) is not int:
        raise RuntimeError("Stable portable upgrades require the pinned profile baseline and target schema")
    target_schema = context.profile_target_schema
    source_schema = _positive(baseline.get("schema"), "Stable baseline schema")
    if target_schema < source_schema:
        raise RuntimeError("Stable portable upgrades cannot downgrade profile schemas")
    continuity = target_schema == source_schema
    proof_type = "continuity" if continuity else "upgrade"
    verified = {}
    for system, (report_name, suffix, platform, job, old_digest) in _ROUTES.items():
        receipt = _regular_artifact(root, report_name)
        report = _read(receipt)
        _hosted(report, context, report_name)
        _fields(report, {
            "schema": f"emulebb.rust.{system}-profile-{proof_type}/1", "status": "passed",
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
        proof = _object(result.get(proof_type), report_name)
        if ("upgrade" if continuity else "continuity") in result:
            raise RuntimeError(f"{report_name} mixes continuity and migration evidence")
        key = {"windows": "windows-x64", "linux": "linux-amd64-musl"}[system]
        old_digest = baseline["desktop"][key]
        _verify_stable_profile(proof, report_name, baseline=baseline, digest=old_digest,
                               target_schema=target_schema, continuity=continuity)
        verified[platform] = {"asset": asset, "assetSha256": result["assetSha256"],
                              "receipt": report_name, "receiptSha256": _sha256(receipt),
                              "baselineSha256": old_digest, "targetSchema": target_schema}
    return verified
