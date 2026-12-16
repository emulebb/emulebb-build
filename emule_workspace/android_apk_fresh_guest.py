"""One fresh hosted APK36 guest after an exact pre-Start visibility failure."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import re
import subprocess


WINDOW_TYPES = frozenset({
    "input-method", "system", "accessibility-overlay", "split-screen-divider",
    "magnification-overlay", "window-control", "unknown",
})
IDENTITY_FIELDS = (
    "origin", "workflow", "selectedGuest", "source", "inputs", "imageId", "apkSha256",
    "apkManifestSha256", "peerManifestSha256", "signerSha256", "versionCode", "buildIdentity",
)
FAILURE = {
    "stage": "wait-stopped",
    "code": "app-not-visible",
    "initialLaunch": {"result": "ok", "resumed": "owned", "window": "present", "process": "present"},
    "visibilityRecovery": {
        "ran": True,
        "decision": "relaunch-owned-activity",
        "result": "controls-wait-failed",
        "firstVisibility": {"hierarchyOwner": "other", "resumed": "owned", "window": "present", "process": "present"},
        "postRelaunchHierarchyOwner": "other",
        "focusedWindowFallback": {"defaultDisplayFocus": "unavailable", "selection": "focus-not-application"},
    },
}
OBSERVED_API36 = {"sdk": "36", "codename": "REL", "machine": "x86_64", "pageSize": "4096", "qemu": "1"}
PROGRESS = {
    "status": "failed", "runtimeExecution": "not-run", "completedCases": ["installed-apk-identity"],
    "failure": FAILURE,
}


def enabled(context, image, *, profile_upgrade: bool) -> bool:
    return (image == "apk36" and not profile_upgrade and context.apk_universal_api28 is True
            and context.channel in {"nightly", "stable"}
            and context.workflow.get("repository") == "emulebb/emulebb-rust")


def _contains(value, expected):
    if isinstance(expected, dict):
        return isinstance(value, dict) and all(_contains(value.get(key), item) for key, item in expected.items())
    return type(value) is type(expected) and value == expected


def _digest(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def recoverable_failure(error: RuntimeError, ownership: dict, details: dict) -> bool:
    cause = error.__cause__
    return (type(cause) is subprocess.CalledProcessError and cause.returncode == 1
            and ownership.get("absent") is True
            and details.get("phase") == "apk-lifecycle" and "reason" not in details
            and _contains(details.get("observedGuest"), OBSERVED_API36)
            and _contains(details.get("apkProgress"), PROGRESS))


def recovery_record(receipt: dict, progress: object) -> dict:
    window_type = progress
    for field in ("failure", "visibilityRecovery", "focusedWindowFallback", "windowType"):
        window_type = window_type.get(field) if isinstance(window_type, dict) else None
    first_progress = deepcopy(PROGRESS)
    if isinstance(window_type, str) and window_type in WINDOW_TYPES:
        first_progress["failure"]["visibilityRecovery"]["focusedWindowFallback"]["windowType"] = window_type
    first = {key: receipt[key] for key in IDENTITY_FIELDS}
    first.update(status="failed", guestAttempt=1, phase="apk-lifecycle", observedGuest=OBSERVED_API36,
                 apkProgress=first_progress, containerAbsent=True)
    return {"schema": "emulebb.android.fresh-guest-recovery/1", "guestAttempt": 2,
            "firstFailure": first, "firstFailureSha256": _digest(first)}


def validate_recovery(receipt: dict, *, api: int, universal_api28: bool) -> None:
    if "freshGuestRecovery" not in receipt:
        return
    peer = receipt.get("peerManifestSha256")
    workflow = receipt.get("workflow")
    recovery = receipt["freshGuestRecovery"]
    first = recovery.get("firstFailure") if isinstance(recovery, dict) else None
    if (api != 36 or universal_api28 is not True or receipt.get("origin") != "github-actions"
            or not isinstance(workflow, dict) or workflow.get("repository") != "emulebb/emulebb-rust"
            or receipt.get("buildIdentity", {}).get("channel") not in {"nightly", "stable"}
            or not isinstance(peer, str) or re.fullmatch(r"[0-9a-f]{64}", peer) is None
            or not all(key in receipt for key in IDENTITY_FIELDS) or not isinstance(first, dict)
            or _digest(recovery) != _digest(recovery_record(receipt, first.get("apkProgress")))):
        raise RuntimeError("APK fresh guest recovery does not match its exact pre-Start failure and guest identities")
