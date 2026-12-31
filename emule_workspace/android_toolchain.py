"""Reviewed Android build inputs shared by local WSL/Docker and hosted CI.

This preparation step downloads data only. SDK installation, license handling,
compilation and release signing belong to subsequent explicit operations.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass
import json
import hashlib
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit
import urllib.request
from uuid import uuid4
import zipfile

from .python_runtime import download_verified, sha256

from .android_inputs import APK_IMAGES, ROLES, emulator_inputs, emulator_subset, tool_inputs

APK_GUEST_AUTHORING = Path(__file__).parent / "release_assets/android/apk-guest-authoring.json"


@dataclass(frozen=True)
class LocalApkGuestPayload:
    """Previously admitted local bytes and independently selected runtime authorities."""

    metadata: dict
    payload: Path
    manifest_name: str
    manifest_sha256: str
    peer: Path
    peer_manifest_sha256: str
    producer_source: dict[str, str]
    executor_build_sha: str
    harness_sha: str
    openapi_sha256: str
    recheck: Callable[[], None]
    soak_seconds: int = 0


def _local_apk_checkout_paths(layout, workspace: Path, output: Path) -> tuple[Path, Path]:
    from .workstreams import _safe_path

    harness = layout.tests_repo_root.absolute()
    tooling = layout.tooling_repo_root.absolute()
    root = workspace
    scratch = output / "tmp"
    if harness.is_relative_to(scratch) or tooling.is_relative_to(scratch):
        run = harness.parent
        if (tooling.parent != run or run.parent != scratch
                or not run.name.startswith("local-apk-qualification-")):
            raise RuntimeError("Local APK Harness and Tooling require one managed qualification directory")
        root = output
    return _safe_path(root, harness), _safe_path(root, tooling)


def _local_apk_inputs(local: LocalApkGuestPayload, output: Path) -> dict:
    from .android_apk import public_names
    from .android_package import identity as validate_identity
    from .image_security import _material_commits
    from .release_candidate import HASH, _fields, _object, _same
    from .workstreams import _safe_path

    metadata = local.metadata
    _fields(metadata, {"origin": "local-development", "status": "passed", "debug": False,
                       "sourceDirty": False, "runtimeExecution": "not-run"}, "Local APK producer")
    if "workflow" not in metadata or metadata["workflow"] is not None:
        raise RuntimeError("Local APK producer requires an explicit null workflow")
    _same(_material_commits(metadata.get("source")), local.producer_source, "Local APK producer sources")
    identity = _object(metadata.get("buildIdentity"), "Local APK build identity")
    version = identity.get("version")
    if not isinstance(version, str):
        raise RuntimeError("Local APK producer requires its exact release version")
    rust_sha = local.producer_source["emulebbRust"]
    validate_identity(version, "nightly", rust_sha)
    _same(identity, {"channel": "nightly", "version": version, "sourceRevision": rust_sha}, "Local APK build identity")
    apk = _object(metadata.get("apk"), "Local APK payload identity")
    version_code = metadata.get("versionCode")
    names = public_names(version)
    if (local.manifest_name != names["manifest"] or apk.get("path") != names["apk"]
            or type(version_code) is not int or not 1 <= version_code <= 2_100_000_000
            or type(local.soak_seconds) is not int or not 0 <= local.soak_seconds <= 7 * 86400
            or not callable(local.recheck)
            or any(not isinstance(digest, str) or HASH.fullmatch(digest) is None for digest in (
                local.manifest_sha256, local.peer_manifest_sha256, local.openapi_sha256,
                apk.get("sha256"), metadata.get("signerSha256")))):
        raise RuntimeError("Local APK guest requires previously admitted signed APK and peer identities")
    payload, peer = (_safe_path(output, path) for path in (local.payload, local.peer))
    if not payload.is_dir() or not peer.is_dir():
        raise RuntimeError("Local APK and peer payloads must use their managed input directories")
    return {"metadata": metadata, "payload": payload, "manifestName": local.manifest_name,
            "manifestSha256": local.manifest_sha256, "peer": peer,
            "peerManifestSha256": local.peer_manifest_sha256, "soakSeconds": local.soak_seconds}


# Independent closed receipt allowlists; never trust harness-provided text.
TRANSFER_FAILURE_PHASES = frozenset({
    "admit-original-settings", "admit-prior-downloads-and-roots", "admit-network-binding", "fixture-directory-create",
    "fixture-occupant-push", "persist-fixture-settings", "restart-fixture-destination", "verify-fixture-destination",
    "peer-profile-seed", "peer-home-create", "peer-profile-push", "peer-binary-push-and-hash", "peer-process-spawn",
    "peer-process-admission", "peer-rest-forward", "peer-source-bound-readiness", "peer-ready", "peer-graceful-shutdown",
    "peer-shared-fixture-push", "peer-shared-file-hash", "directed-local-listener-start", "enqueue-owned-transfer",
    "await-completed-delivery", "verify-delivered-path-and-size", "verify-delivered-bytes", "verify-collision-preserved",
    "restart-completed-delivery", "verify-completed-delivery-metadata", "verify-completed-download-evidence",
    "verify-completed-delivery-bytes", "cleanup-remove-owned-transfer", "cleanup-restore-original-settings", "cleanup-remove-owned-fixture",
} | {role + "-listener-" + step for role in ("app", "peer") for step in (
    "server-inventory", "allocate-owned-loopback-endpoint", "server-create", "created-configuration-admission",
    "directed-connect", "connect-acknowledgement", "ready", "owned-server-disable-precondition", "owned-server-disable",
    "owned-disabled-row-verification", "preexisting-server-configuration-preservation")})
ADB_OPERATIONS = frozenset({
    "shell-mkdir", "shell-chmod", "shell-sha256", "shell-cat", "shell-script", "shell-input", "shell-dumpsys",
    "shell-wm-size", "shell-ui-snapshot-cleanup", "shell-uiautomator-dump", "binary-read", "push", "forward",
    "install", "device-command",
})
ADB_REASONS = frozenset({
    "unclassified-command-failure", "output-bound-exceeded", "command-timeout", "permission-denied",
    "operation-not-permitted", "missing-file", "already-exists", "no-space", "connection-reset",
    "unclassified-os-error", "unsupported-option", "device-offline", "device-not-found", "transport-closed",
    "apk-update-incompatible", "apk-version-downgrade", "apk-insufficient-storage", "apk-invalid",
    "apk-no-matching-abis", "apk-user-restricted", "apk-uid-changed", "apk-inconsistent-certificates",
})
REST_CODES = frozenset({"BAD_REQUEST", "INVALID_ARGUMENT", "NOT_FOUND", "EMULE_ERROR", "INTERNAL_SERVER_ERROR", "UNAUTHORIZED", "FORBIDDEN", "DOWNLOAD_CONFLICT", "unrecognized"})
REST_CONTEXTS = frozenset({"ed2k-not-configured", "ed2k-disabled", "ed2k-no-server", "vpn-guard-blocked", "client-udp-version", "kad-listener-initialization", "ed2k-listener-bind", "nat-initial-reconcile", "nat-initial-timeout", "local-bind-interface-missing", "server-not-found", "unrecognized"})
FIXTURE_CODES = frozenset({"inventory-invalid", "inventory-limit", "nonce-invalid", "payload-authority-invalid", "protected-root", "unsafe-directory-type", "directory-redirected", "unknown-contents", "unsafe-entry-type", "entry-changed-before-delete", "entry-delete-failed", "directory-remove-failed"})


def _safe_transfer_completion(value: object) -> dict:
    """Independently project two closed observations, excluding paths and errors."""
    if (not isinstance(value, dict) or not isinstance(value.get("reason"), str)
            or value["reason"] not in {"deadline-exhausted", "lookup-failed"}
            or not isinstance(value.get("samples"), list) or not 1 <= len(value["samples"]) <= 2):
        return {}
    samples = []
    for sample in value["samples"]:
        if (not isinstance(sample, dict)
                or not isinstance(sample.get("sharedLookup"), str)
                or sample["sharedLookup"] not in {"missing", "metadata-mismatch", "unavailable"}
                or not isinstance(sample.get("transferPresence"), str)
                or sample["transferPresence"] not in {"present", "absent", "unavailable", "ambiguous"}):
            return {}
        safe = {name: sample[name] for name in ("sharedLookup", "transferPresence")}
        if sample["transferPresence"] == "present":
            if isinstance(sample.get("state"), str) and sample["state"] in {"downloading", "paused", "queued", "checking", "completing", "completed", "error", "missingfiles"}:
                safe["state"] = sample["state"]
            progress = sample.get("progress")
            if type(progress) in (int, float) and 0 <= progress <= 1 and math.isfinite(progress):
                safe["progress"] = progress
            for name, maximum in (("completedBytes", 2**64 - 1), ("sizeBytes", 2**64 - 1),
                                  ("partsObtained", 2**32 - 1), ("partsTotal", 2**32 - 1)):
                if type(sample.get(name)) is int and 0 <= sample[name] <= maximum:
                    safe[name] = sample[name]
            for name in ("deliveryPathPresent", "payloadVerified"):
                if type(sample.get(name)) is bool:
                    safe[name] = sample[name]
            for name, allowed in (("deliveryState", {"pending", "delivered"}),
                                  ("deliveryOwnership", {"none", "owned", "unowned"})):
                if isinstance(sample.get(name), str) and sample[name] in allowed:
                    safe[name] = sample[name]
            if isinstance(sample.get("deliveryErrorCategory"), str) and sample["deliveryErrorCategory"] in {"none", "atomic-no-replace-unsupported", "stage-create",
                    "stage-open-payload", "stage-copy", "install", "verification", "other-present"}:
                safe["deliveryErrorCategory"] = sample["deliveryErrorCategory"]
        samples.append(safe)
    return {"reason": value["reason"], "samples": samples}


def _upgrade_delivery_timeout(phase: str, transfer: object) -> dict:
    """Keep only the completion sample from a signed upgrade delivery check."""
    # The candidate and resume retention phases check the completed history
    # download again before the stopped partial is started.
    if (phase not in {"apk-upgrade-history-delivery", "apk-upgrade-candidate-profile",
                      "apk-upgrade-resume-retention", "apk-upgrade-resume-delivery"}
            or not isinstance(transfer, dict) or transfer.get("phase") != "await-completed-delivery"
            or transfer.get("code") != "await-completed-delivery-failed"):
        return {}
    completion = _safe_transfer_completion(transfer.get("completion"))
    if completion.get("reason") != "deadline-exhausted":
        return {}
    return {"phase": transfer["phase"], "code": transfer["code"], "completion": completion}


def _safe_notification_visibility(value: object) -> dict[str, str]:
    """Keep only closed visibility facts, excluding raw window and hierarchy data."""
    if not isinstance(value, dict):
        return {}
    allowed = {
        "guard": {"wait-stopped", "navigate-start", "before-start", "recheck-start", "wait-running"},
        "source": {"window-policy", "system-ui", "hierarchy"},
        "hierarchyOwner": {"owned", "mixed", "other", "empty"},
        "policySignal": {"mShowingLockscreen", "mKeyguardShowing", "showingAndNotOccluded", "multiple",
                         "mIsShowing", "mInputRestricted", "monitor-unavailable"},
        "wakefulness": {"Awake", "Asleep", "Dreaming", "Dozing"},
        "isPowered": {"true", "false"},
        "stayOn": {"true", "false"},
        "windowFocus": {"owned", "other", "absent", "unavailable"},
        "keyguard": {"showing", "hidden", "unavailable"},
        "resumed": {"owned", "other", "unavailable"},
    }
    return {key: value[key] for key, choices in allowed.items()
            if isinstance(value.get(key), str) and value[key] in choices}


def _safe_visibility_recovery(value: object) -> dict:
    """Project the bounded fresh-activity recovery without retaining raw UI data."""
    if not isinstance(value, dict):
        return {}
    ran, decision, result = (value.get(key) for key in ("ran", "decision", "result"))
    if type(ran) is not bool or not isinstance(decision, str) or not isinstance(result, str):
        return {}
    allowed_results = {
        (False, "not-visibility-failure"): {"not-run"},
        (False, "visibility-not-qualified"): {"not-run"},
        (True, "relaunch-owned-activity"): {"relaunch-failed", "controls-wait-failed"},
    }
    if result not in allowed_results.get((ran, decision), ()):
        return {}
    safe = {"ran": ran, "decision": decision, "result": result}
    ownership = {"owned", "other", "mixed", "empty"}
    first = value.get("firstVisibility")
    if isinstance(first, dict) and decision != "not-visibility-failure":
        allowed = {"resumed": {"owned", "other", "unavailable"},
                   "window": {"present", "absent", "unavailable"},
                   "process": {"present", "unavailable"},
                   "keyguard": {"showing", "hidden", "unavailable"},
                   "windowFocus": {"owned", "other", "absent"}, "hierarchyOwner": ownership}
        facts = {key: first[key] for key, selected in allowed.items()
                 if isinstance(first.get(key), str) and first[key] in selected}
        if facts:
            safe["firstVisibility"] = facts
    after = value.get("postRelaunchHierarchyOwner")
    if result == "controls-wait-failed" and isinstance(after, str) and after in ownership:
        safe["postRelaunchHierarchyOwner"] = after
    fallback = value.get("focusedWindowFallback")
    if result == "controls-wait-failed" and isinstance(fallback, dict):
        selection = fallback.get("selection")
        focus = fallback.get("defaultDisplayFocus")
        if (isinstance(selection, str) and selection in {
                "not-observed", "dump-unavailable", "dump-invalid", "display-missing", "display-ambiguous",
                "focus-invalid", "focus-missing", "focus-ambiguous", "focus-not-application",
                "hierarchy-invalid", "hierarchy-not-owned", "controls-missing", "controls-ambiguous",
                "service-status-missing", "accepted",
        } and isinstance(focus, str) and focus in {"owned", "other", "absent", "unavailable"}):
            safe_fallback = {"selection": selection, "defaultDisplayFocus": focus}
            window_type = fallback.get("windowType")
            if selection == "focus-not-application" and isinstance(window_type, str) and window_type in {
                    "input-method", "system", "accessibility-overlay", "split-screen-divider",
                    "magnification-overlay", "window-control", "unknown",
            }:
                safe_fallback["windowType"] = window_type
            safe["focusedWindowFallback"] = safe_fallback
    return safe


def _guest_package_revision(archive: Path, *, api: str) -> str:
    """Read bounded package metadata from an already checksum-verified archive."""
    try:
        with zipfile.ZipFile(archive) as guest:
            entries = [entry for entry in guest.infolist() if entry.filename == "x86_64/source.properties"]
            if len(entries) != 1 or entries[0].file_size > 65536:
                raise RuntimeError("Android guest requires one bounded source.properties")
            lines = guest.read(entries[0]).decode("utf-8").splitlines()
    except (OSError, UnicodeError, zipfile.BadZipFile) as error:
        raise RuntimeError("Android guest archive metadata is invalid") from error
    values = {}
    for line in lines:
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key in {"Pkg.Revision", "AndroidVersion.ApiLevel"}:
            if key in values:
                raise RuntimeError("Android guest package metadata is ambiguous")
            values[key] = value
    revision = values.get("Pkg.Revision", "")
    if re.fullmatch(r"[1-9][0-9]*", revision) is None or values.get("AndroidVersion.ApiLevel") != api:
        raise RuntimeError("Android guest package revision or API metadata is invalid")
    return revision


def author_apk_guest_inputs(layout, *, images: tuple[str, ...] = ()) -> Path:
    """Bootstrap SHA-256 pins from immutable official archives and catalog SHA-1s.

    Only this explicit authoring command uses Google's published SHA-1 checksum;
    normal guest preparation continues to require reviewed SHA-256 source pins.
    """
    from .config import resolve_required_workspace_roots
    from .git import git_output
    _workspace, output = resolve_required_workspace_roots()
    if layout.output_root.resolve() != output:
        raise RuntimeError("Android guest authoring requires the inherited output root")
    from .pinned_cache import input_directory
    inputs = input_directory(output)
    declaration = json.loads(APK_GUEST_AUTHORING.read_text(encoding="utf-8"))
    if len(set(images)) != len(images) or any("system-image-" + image not in declaration["assets"] for image in images):
        raise ValueError("Select unique authorable APK guest images")
    author = {"emulebbBuild": {"commit": git_output(Path(__file__).resolve().parents[1], "rev-parse", "HEAD").strip()},
              "declarationSha256": sha256(APK_GUEST_AUTHORING), "catalog": declaration["source"]}
    records = {}
    for role, item in declaration["assets"].items():
        if images and role not in {"system-image-" + image for image in images}:
            continue
        folder = inputs / "android-emulator-authoring" / item["sha1"]
        if not folder.resolve().is_relative_to(inputs):
            raise RuntimeError("Android guest authoring cache must remain under its cache root")
        folder.mkdir(parents=True, exist_ok=True)
        index = folder / "pin.json"
        temporary = None
        try:
            if index.is_symlink():
                raise RuntimeError("Android authoring index cannot redirect outside its owned cache")
            if index.is_file() and not index.is_symlink():
                prior = json.loads(index.read_text(encoding="utf-8"))
                if not isinstance(prior.get("sha256"), str) or re.fullmatch(r"[0-9a-f]{64}", prior["sha256"]) is None:
                    raise RuntimeError("Android authoring index requires a SHA-256 cache identity")
                source = inputs / "android-emulator-inputs" / prior["sha256"] / urlsplit(item["url"]).path.rsplit("/", 1)[-1]
                if source.is_symlink() or not source.resolve().is_relative_to(inputs):
                    raise RuntimeError("Android authoring requires an owned regular cached archive")
                stream = source.open("rb")
            else:
                temporary = folder / (uuid4().hex + ".part")
                stream = urllib.request.urlopen(urllib.request.Request(item["url"], headers={"User-Agent": "emulebb-workspace-bootstrap"}), timeout=120)
            sha1, archive_digest, size = hashlib.sha1(), hashlib.sha256(), 0
            target = temporary.open("xb") if temporary is not None else None
            try:
                with stream:
                    while block := stream.read(1024 * 1024):
                        size += len(block)
                        if size > item["size"]:
                            raise RuntimeError("Android authoring archive exceeds its official size")
                        sha1.update(block)
                        archive_digest.update(block)
                        if target is not None:
                            target.write(block)
            finally:
                if target is not None:
                    target.close()
            if size != item["size"] or sha1.hexdigest() != item["sha1"]:
                raise RuntimeError("Android authoring archive differs from its official catalog checksum")
            # WHY: official publication revisions need not match the verified
            # archive's installed Pkg.Revision (notably API 31 and 32).
            archive = temporary if temporary is not None else source
            api = item["version"].split("-r", 1)[0]
            if role != "system-image-apk" + api.split(".", 1)[0]:
                raise RuntimeError("Android authored guest role differs from its API")
            package_revision = _guest_package_revision(archive, api=api)
            record = {"version": item["version"], "url": item["url"], "sha256": archive_digest.hexdigest(),
                      "kind": "zip", "packageRevision": package_revision}
            cache = inputs / "android-emulator-inputs" / record["sha256"] / urlsplit(item["url"]).path.rsplit("/", 1)[-1]
            if cache.is_symlink() or not cache.resolve().is_relative_to(inputs):
                raise RuntimeError("Android authored archive requires an owned cache path")
            if temporary is not None:
                cache.parent.mkdir(parents=True, exist_ok=True)
                if cache.exists():
                    if not cache.is_file() or sha256(cache) != record["sha256"]:
                        raise RuntimeError("Android authored cache already contains different bytes")
                else:
                    temporary.replace(cache)
            index.write_text(json.dumps(record, sort_keys=True) + "\n", encoding="utf-8")
            records[role] = record
            print("Verified Android guest archive: " + role, flush=True)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    directory = output / "reports/android-guest-authoring" / uuid4().hex
    directory.mkdir(parents=True)
    report = directory / "reviewed-pins.json"
    report.write_text(json.dumps({"schema": "emulebb.android.guest-pin-authoring/1", "source": author,
                                 "assets": records}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def fetch_tool_inputs(*, external_output: Path | None = None) -> Path:
    """Cache exact archives and record verified bytes without running SDK tools."""
    if external_output is not None:
        from .pinned_cache import require_standalone
        require_standalone()
        # WHY: Catalog buildservers have a scratch volume without a managed
        # workspace. Keep the same verified cache without editing host state.
        external_output = external_output.expanduser().resolve(strict=True)
        if not external_output.is_dir():
            raise ValueError("Choose an existing directory for the Android tool cache")
        protected = [Path(__file__).resolve().parents[1]]
        if workspace := os.environ.get("EMULEBB_WORKSPACE_ROOT"):
            protected.append(Path(workspace).expanduser().resolve(strict=True))
        if any(external_output.is_relative_to(path) for path in protected):
            raise ValueError("Android tool cache output must be outside source directories")
    return _fetch_inputs(tool_inputs(), "android-tool-inputs", "emulebb.android-tool-cache/1", external_output)


def fetch_emulator_inputs(*, images: tuple[str, ...] = ()) -> Path:
    """Fetch pinned emulator/ADB and only explicitly requested qualification images."""
    selected = emulator_subset(emulator_inputs(), images)
    return _fetch_inputs(selected, "android-emulator-inputs", "emulebb.android-emulator-cache/1")


def _fetch_inputs(inputs: dict, cache_name: str, schema: str, output: Path | None = None) -> Path:
    from .config import resolve_required_workspace_roots

    if output is None:
        from .pinned_cache import input_directory
        _workspace, output = resolve_required_workspace_roots()
        parent = input_directory(output)
    else:
        parent = output / "cache"
    cache = parent / cache_name
    cold = parent != output / "cache"
    boundary = parent if cold else output
    if not cache.resolve().is_relative_to(boundary):
        raise RuntimeError("Android tool cache must remain within the selected output root")
    records = {}
    for role, item in sorted(inputs["assets"].items()):
        filename = urlsplit(item["url"]).path.rsplit("/", 1)[-1]
        target = cache / item["sha256"] / filename
        if target.is_symlink() or not target.resolve().is_relative_to(cache.resolve()):
            raise RuntimeError("Android input cache cannot use external paths or symlink archives")
        try:
            download_verified(item["url"], target, item["sha256"])
        except (OSError, RuntimeError) as error:
            # WHY: hosted CDN failures otherwise lose the selected asset behind
            # a generic HTTP status. Keep the reviewed role and host diagnosable.
            raise RuntimeError(f"Android input {role} from {urlsplit(item['url']).hostname} failed: {error}") from error
        # WHY: the receipt describes actual cache bytes, including cache hits;
        # it is never an SDK installation or release-provenance claim.
        if not target.is_file() or sha256(target) != item["sha256"]:
            raise RuntimeError(f"Android input checksum mismatch: {role}")
        records[role] = {**item, "path": target.relative_to(boundary).as_posix(), "size": target.stat().st_size}
    receipt = cache / "verified-inputs.json"
    if receipt.is_symlink():
        raise RuntimeError("Android input receipt cannot replace a symlink")
    value = {"schema": schema, "host": inputs["host"], "assets": records}
    if cold:
        value.update(schema=schema.removesuffix("/1") + "/2", root="EMULEBB_COLD_CACHE_ROOT")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=cache, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(json.dumps(value, indent=2, sort_keys=True) + "\n")
        os.replace(temporary, receipt)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return receipt


APK_TOOLCHAIN_IMAGE = "local/emulebb-android-apk-toolchain:reviewed"
APK_X86_TOOLCHAIN_IMAGE = "local/emulebb-android-apk-toolchain:x86-diagnostic"


def prepare_apk_toolchain(layout, *, wsl_distro: str = "Ubuntu", x86_diagnostic: bool = False,
                          hosted: bool = False) -> Path:
    """Layer SDKmanager's registered metadata/licenses without changing CLI tools."""
    from .linux_containers import LinuxDocker, _builder_user, run_owned_container
    prepare_toolchain(layout, wsl_distro=wsl_distro, hosted=hosted)
    root = Path(__file__).resolve().parents[1]
    from .pinned_cache import input_directory
    cache = input_directory(layout.output_root.resolve()) / "android-tool-inputs"
    report = layout.output_root.resolve() / "reports/android-apk-toolchain" / uuid4().hex / "toolchain-probe.json"
    report.parent.mkdir(parents=True)
    log = report.with_suffix(".log")
    image = APK_X86_TOOLCHAIN_IMAGE if x86_diagnostic else APK_TOOLCHAIN_IMAGE
    stage = ("--target", "x86-diagnostic") if x86_diagnostic else ()
    with LinuxDocker(wsl_distro) as docker:
        context = docker.path(root)
        arguments = ["--platform", "linux/amd64", "--build-context", f"android-inputs={docker.path(cache)}",
            "--file", context + "/emule_workspace/release_assets/android/Dockerfile.apk",
            *stage, "--tag", image, context]
        _build_compiler_image(docker, arguments, report, "Android APK toolchain", hosted=hosted)
        user = _builder_user(docker)
        if user.split(":")[0] == "0":
            raise RuntimeError("Run APK tool validation as a non-root Linux/WSL operator")
        run_owned_container(docker, ["--rm", "--platform", "linux/amd64", "--user", user,
            "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777",
            "--env", "HOME=/tmp/home", "--env", "GRADLE_USER_HOME=/tmp/gradle",
            image, "python3", "-B", "-m", "emule_workspace.android_probe", "--apk"], log, timeout=300)
    probe = json.loads(log.read_text(encoding="utf-8"))
    if probe.get("schema") != "emulebb.android-apk-toolchain-probe/1" or probe.get("inputs") != tool_inputs():
        raise RuntimeError("APK toolchain probe returned inconsistent input identity")
    report.write_text(json.dumps(probe, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def prepare_toolchain(layout, *, wsl_distro: str = "Ubuntu", hosted: bool = False,
                      use_ci_image_mirrors: bool = False) -> Path:
    """Build and probe one reviewed native Android toolchain through Linux/WSL Docker."""
    from .ci_image_sources import UPSTREAM_RUST, select_image
    from .config import resolve_required_workspace_roots
    from .linux_containers import LinuxDocker, _builder_user, run_owned_container

    if use_ci_image_mirrors and not hosted:
        raise ValueError("Android CI image mirror selection requires hosted provenance")
    output = layout.output_root.resolve()
    _workspace, inherited_output = resolve_required_workspace_roots()
    if output != inherited_output:
        raise RuntimeError("Android toolchain output must match the inherited operator root")
    cache = fetch_tool_inputs().parent
    root = Path(__file__).resolve().parents[1]
    image = "local/emulebb-android-toolchain:reviewed"
    report = output / "reports/android-toolchain" / uuid4().hex / "toolchain-probe.json"
    report.parent.mkdir(parents=True)
    log = report.with_suffix(".log")
    with LinuxDocker(wsl_distro) as docker:
        arch = docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip()
        if arch != "amd64":
            raise RuntimeError("The reviewed Android SDK/NDK archives require native AMD64 Docker")
        user = _builder_user(docker)
        if user.split(":")[0] == "0":
            raise RuntimeError("Run Android validation as a non-root Linux/WSL operator")
        context = docker.path(root)
        arguments = ["--platform", "linux/amd64", "--build-context", f"android-inputs={docker.path(cache)}"]
        if use_ci_image_mirrors:
            base = select_image("rust-gnu", UPSTREAM_RUST["gnu"], True)
            arguments.extend(("--build-arg", f"RUST_IMAGE={base}"))
        arguments.extend(("--file", context + "/emule_workspace/release_assets/android/Dockerfile",
                          "--tag", image, context))
        _build_compiler_image(docker, arguments, report, "Android native toolchain", hosted=hosted)
        run_owned_container(docker, ["--rm", "--platform", "linux/amd64", "--user", user,
                             "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                             # The pinned CLI unpacks its embedded JVM here;
                             # its shared libraries require executable mappings.
                             "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777",
                             "--env", "HOME=/tmp/home", "--env", "GRADLE_USER_HOME=/tmp/gradle",
                             image, "python3", "-B", "-m", "emule_workspace.android_probe"], log, timeout=300)
    probe = json.loads(log.read_text(encoding="utf-8"))
    if probe.get("schema") != "emulebb.android-toolchain-probe/1" or probe.get("inputs") != tool_inputs():
        raise RuntimeError("Android toolchain probe returned inconsistent input identity")
    report.write_text(json.dumps(probe, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def _build_compiler_image(docker, arguments: list[str], report: Path, label: str, *, hosted: bool) -> None:
    if hosted:
        log = report.with_name("build.log")
        print(f"Building {label}; log: {log}", flush=True)
        _build_android_image([*docker.prefix, "docker", "build", "--progress=plain", *arguments], log, label=label)
    else:
        docker.run("build", *arguments)


class _AndroidImageBuildError(RuntimeError):
    """Keep the private failure message separate from publishable Docker facts."""

    def __init__(self, message: str, *, phase: str | None, exit_code: int,
                 completed_stage: int | None, failed_stage: int | None):
        super().__init__(message)
        self.phase = phase
        self.exit_code = exit_code
        self.completed_stage = completed_stage
        self.failed_stage = failed_stage

    def public_details(self) -> dict:
        if self.phase not in ("emulator-tools", "browser-image"):
            return {}
        details = {"phase": "image-build", "imagePhase": self.phase, "reason": "docker-build-failed"}
        for field, value, limit in (("exitCode", self.exit_code, 255),
                                    ("lastCompletedStage", self.completed_stage, 9999),
                                    ("failedStage", self.failed_stage, 9999)):
            if type(value) is int and 1 <= value <= limit:
                details[field] = value
        return details


def _build_android_image(command: list[str], log: Path, *, label: str = "Android emulator image",
                         phase: str | None = None) -> None:
    """Report completed Docker stages while retaining the detailed build log locally."""
    from .process import run_logged_progress

    completed_stage = None
    failed_stages = set()

    def report_stage(line: str) -> None:
        nonlocal completed_stage
        stage = re.fullmatch(r"#([0-9]{1,4}) (DONE|CACHED)(?: [0-9.]+s)?\s*", line)
        if stage:
            print(f"Docker stage {stage[1]} {stage[2].lower()}", flush=True)
            completed_stage = int(stage[1])
        elif phase and (failed := re.match(r"#([1-9][0-9]{0,3}) ERROR:", line)):
            failed_stages.add(int(failed[1]))

    try:
        with log.open("w", encoding="utf-8", buffering=1) as stream:
            run_logged_progress(command, stream, observe=report_stage)
    except subprocess.CalledProcessError as error:
        message = f"{label} build exited with code {error.returncode}; inspect {log}"
        if phase is None:
            raise RuntimeError(message) from error
        failed_stage = next(iter(failed_stages)) if len(failed_stages) == 1 else None
        raise _AndroidImageBuildError(message, phase=phase, exit_code=error.returncode,
                                      completed_stage=completed_stage, failed_stage=failed_stage) from error


def prepare_emulator_toolchain(layout, *, images: tuple[str, ...] = (), wsl_distro: str = "Ubuntu") -> Path:
    """Install and execute pinned emulator tools offline; guest boot remains separate."""
    from .config import resolve_required_workspace_roots
    from .linux_containers import LinuxDocker, _builder_user, run_owned_container

    inputs = emulator_subset(emulator_inputs(), images)
    _workspace, output = resolve_required_workspace_roots()
    if layout.output_root.resolve() != output:
        raise RuntimeError("Android emulator output must match the inherited operator root")
    cache = fetch_emulator_inputs(images=images).parent
    report = output / "reports/android-emulator" / uuid4().hex / "toolchain-probe.json"
    report.parent.mkdir(parents=True)
    build_log = report.parent / "build.log"
    log = report.with_suffix(".log")
    image = "local/emulebb-android-emulator:" + ("-".join(sorted(images)) or "tools")
    root = Path(__file__).resolve().parents[1]
    with LinuxDocker(wsl_distro) as docker:
        arch = docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip()
        if arch != "amd64":
            raise RuntimeError("Reviewed Android emulator tools require native AMD64 Docker")
        user = _builder_user(docker)
        if user.split(":")[0] == "0":
            raise RuntimeError("Run Android emulator probes as a non-root Linux/WSL operator")
        context = docker.path(root)
        command = [*docker.prefix, "docker", "build", "--progress=plain", "--platform", "linux/amd64",
                   "--build-context", f"android-emulator-inputs={docker.path(cache)}",
                   "--build-arg", "ANDROID_SYSTEM_IMAGES=" + ",".join(sorted(images)),
                   "--file", context + "/emule_workspace/release_assets/android/Dockerfile.emulator",
                   "--tag", image, context]
        print(f"Building Android emulator tools; log: {build_log}", flush=True)
        _build_android_image(command, build_log, phase="emulator-tools")
        image_id = docker.run("image", "inspect", "--format", "{{.Id}}", image, capture=True, timeout=30).stdout.strip()
        if re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None:
            raise RuntimeError("Android emulator image requires a content identity")
        run_owned_container(docker, ["--rm", "--platform", "linux/amd64", "--user", user,
                             "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                             "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777",
                             "--env", "HOME=/tmp/home", image_id,
                             "python3", "-B", "-m", "emule_workspace.android_probe", "--emulator"], log, timeout=120)
    probe = json.loads(log.read_text(encoding="utf-8"))
    if (probe.get("schema") != "emulebb.android-emulator-toolchain-probe/1" or probe.get("inputs") != inputs
            or probe.get("runtimeExecution") != "not-run"):
        raise RuntimeError("Android emulator probe returned inconsistent input identity")
    value = {**probe, "image": {"tag": image, "id": image_id}}
    report.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def prepare_apk_emulator_toolchain(layout, *, image: str, wsl_distro: str = "Ubuntu") -> Path:
    """Add pinned offline Playwright/Chromium only to the selected APK test image."""
    from .linux_containers import LinuxDocker, _builder_user, run_owned_container
    base = json.loads(prepare_emulator_toolchain(layout, images=(image,), wsl_distro=wsl_distro).read_text())
    root = Path(__file__).resolve().parents[1]
    directory = layout.output_root / "reports/android-apk-emulator" / uuid4().hex
    directory.mkdir(parents=True)
    tag = "local/emulebb-android-apk-emulator:" + image
    with LinuxDocker(wsl_distro) as docker:
        context = docker.path(root)
        print(f"Building Android APK emulator browser image for {image}", flush=True)
        _build_android_image([*docker.prefix, "docker", "build", "--progress=plain", "--platform", "linux/amd64",
            "--build-arg", "EMULATOR_IMAGE=" + base["image"]["tag"],
            "--file", context + "/emule_workspace/release_assets/android/Dockerfile.apk-emulator",
            "--tag", tag, context], directory / "build.log", phase="browser-image")
        if docker.run("image", "inspect", "--format", "{{.Id}}", base["image"]["tag"], capture=True, timeout=30).stdout.strip() != base["image"]["id"]:
            raise RuntimeError("Selected emulator SDK image changed during browser layering")
        identity = docker.run("image", "inspect", "--format", "{{.Id}}", tag, capture=True, timeout=30).stdout.strip()
        if re.fullmatch(r"sha256:[0-9a-f]{64}", identity) is None:
            raise RuntimeError("APK emulator/browser image requires its actual content identity")
        run_owned_container(docker, ["--rm", "--platform", "linux/amd64", "--user", _builder_user(docker),
            "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777", "--env", "HOME=/tmp/home",
            identity, "python3", "-B", "-m", "emule_workspace.android_probe", "--emulator", "--browser"],
            directory / "probe.log", timeout=180)
    value = json.loads((directory / "probe.log").read_text(encoding="utf-8"))
    expected_browser = json.loads((root / "emule_workspace/release_assets/android/apk-browser.json").read_text())
    if (value.get("inputs") != base["inputs"] or value.get("runtimeExecution") != "not-run"
            or value.get("browser", {}).get("status") != "passed"
            or value["browser"].get("inputs") != expected_browser or value["browser"].get("runtimeExecution") != "executed"):
        raise RuntimeError("APK emulator/browser image did not prove its pinned offline tools")
    value["image"] = {"tag": tag, "id": identity}
    report = directory / "toolchain-probe.json"
    report.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def _guest_sources(layout) -> dict:
    """Record only clean contributing revisions, without private remotes or paths."""
    from .git import git_output

    result = {}
    for name, path in (("build", Path(__file__).resolve().parents[1]), ("harness", layout.tests_repo_root)):
        if git_output(path, "status", "--porcelain", "--untracked-files=all").strip():
            raise RuntimeError("Android guest boot requires clean build and harness checkouts")
        commit = git_output(path, "rev-parse", "HEAD").strip()
        if re.fullmatch(r"[0-9a-f]{40}", commit) is None:
            raise RuntimeError("Android guest boot requires full contributing source revisions")
        result[name] = {"commit": commit}
    return result


def _kvm_group(docker) -> str:
    """Preflight the selected Linux host before fetching or building guest inputs."""
    available = subprocess.run([*docker.prefix, "test", "-c", "/dev/kvm"], capture_output=True, timeout=30)
    if available.returncode:
        raise RuntimeError("Android guest boot requires /dev/kvm on the selected Linux/WSL host; use GitHub KVM runners")
    group = subprocess.check_output([*docker.prefix, "stat", "--format=%g", "/dev/kvm"], text=True, timeout=30).strip()
    if re.fullmatch(r"0|[1-9][0-9]*", group) is None:
        raise RuntimeError("Android KVM device requires a numeric group identity")
    return group


def _emulator_exit_diagnostic(directory: Path) -> str | None:
    """Classify common pre-boot failures without retaining any private bytes."""
    path = directory / "guest/emulator.log"
    try:
        if (path.is_symlink() or path.parent.is_symlink() or not path.is_file()
                or not path.resolve().is_relative_to(directory.resolve()) or path.stat().st_nlink != 1):
            return None
        with path.open("rb") as stream:
            # The emulator is stopped. Limit inspection to the tail of its final segment.
            stream.seek(max(stream.seek(0, 2) - 65536, 0))
            tail = stream.read(65536).lower()
    except (OSError, ValueError):
        return None
    signatures = {
        "insufficient-storage": (b"not enough disk space", b"no space left on device",
                                 b"insufficient disk space", b"not enough space"),
        "insufficient-memory": (b"cannot allocate memory", b"out of memory"),
        "kvm-unavailable": (b"could not access kvm", b"failed to initialize kvm",
                            b"kvm is not installed", b"kvm permission denied"),
        "system-image": (b"broken avd system path", b"cannot find system image",
                         b"missing emulator engine program"),
        "missing-library": (b"error while loading shared libraries",),
    }
    return next((name for name, patterns in signatures.items() if any(token in tail for token in patterns)),
                "unclassified")


def _guest_failure_details(directory: Path, *, apk_case_names: frozenset[str] = frozenset(),
                           apk_failure_stages: frozenset[str] = frozenset(),
                           apk_failure_codes: frozenset[str] = frozenset(),
                           apk_navigation_controls: frozenset[str] = frozenset(),
                           apk_post_failure_error_categories: frozenset[str] = frozenset()) -> dict:
    """Allowlist guest phases and OS facts; never publish private log text."""
    path = directory / "guest/report.json"
    try:
        if (path.is_symlink() or not path.resolve().is_relative_to(directory.resolve())
                or not path.is_file() or path.stat().st_size > 65536):
            return {"phase": "unknown"}
        guest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"phase": "unknown"}
    if not isinstance(guest, dict) or guest.get("schema") != "emulebb.android.emulator-boot/1":
        return {"phase": "unknown"}
    # Keep lifecycle admission and progress projection aligned with the three
    # scopes recorded by the guest. API 28–30 use the basic lifecycle.
    apk_phases = {"apk-basic", "apk-lifecycle", "apk-profile-upgrade"}
    phases = apk_phases | {"adb-start", "emulator-start", "guest-boot", "guest-properties", "guest-validation",
                           "tls-execution", "apk-display-setup", "complete"}
    phases.update("apk-rollback-" + stage for stage in (
        "guest", "adb-root", "install", "private-data", "save", "remove", "load", "readback", "cleanup",
        "restore-adbd", "restore-adbd-after-timeout", "restore-adbd-reconnect", "restore-root", "restore-apk",
    ))
    phases.update("apk-upgrade-" + stage for stage in (
        "guest", "adb-root", "baseline", "profile", "partial", "baseline-peer", "history-admission", "history-delivery",
        "partial-admission", "partial-verification", "partial-stop", "baseline-peer-shutdown",
        "baseline-profile-capture", "save", "install", "candidate-start", "candidate-identity", "candidate-profile",
        "candidate-owner-peer", "candidate-defaults", "candidate-ownership", "candidate-readback", "backup", "backup-readback",
        "backup-bootstrap", "load", "restore-adbd", "restore-adbd-after-timeout", "restore-adbd-reconnect",
        "restore-root", "restore-apk",
        "restore-forward", "restore-profile",
        "restore-start", "restore-readback",
        "resume-install", "resume-start", "resume", "resume-identity", "resume-retention", "resume-settings",
        "resume-peer", "resume-share", "resume-action", "resume-delivery", "resume-peer-shutdown", "resume-shutdown",
        "cleanup",
    ))
    properties = {"sdk", "codename", "abis64", "qemu", "machine", "pageSize"}
    phase = guest.get("phase")
    value = {"phase": phase if isinstance(phase, str) and phase in phases else "unknown"}
    # Only fixed owner messages become public reason codes. Raw tracebacks,
    # bootstrap contents, keys and daemon output remain private to the guest.
    reasons = {
        "Owned Android emulator did not complete boot within its bound": "guest-boot-timeout",
        "Owned Android emulator exited before boot; inspect the private emulator log": "emulator-exited-before-boot",
        "Owned Android emulator cleanup failed": "owned-emulator-cleanup-failed",
        "Hosted Android network preparation requires a fresh debuggable guest": "guest-network-owner",
        "Hosted Android guest lacks stable IPv4 before APK installation": "guest-ipv4-unavailable",
        "Owned Android ADB command failed": "owned-adb-command-failed",
        "Owned Android emulator did not retain the interactive display timeout": "display-timeout-mismatch",
        "Rollback snapshot preflight requires a fresh debuggable API 34 emulator": "rollback-guest-not-debuggable",
        "Owned Android adbd did not grant private app-data access": "rollback-adb-root-failed",
        "Owned Android baseline APK could not be installed for snapshot restore": "rollback-install-failed",
        "Owned Android APK replacement did not report success": "upgrade-install-not-successful",
        "Owned Android snapshot requires one installed APK": "upgrade-installed-apk-path",
        "Owned Android installed APK differs from the signed fixture": "upgrade-installed-apk-hash",
        "Android update did not create a migration backup": "upgrade-backup-missing",
        "Android migration backup differs from the original profile": "upgrade-backup-profile",
        "Android candidate did not preserve the selected schema, identity and settings": "upgrade-candidate-profile",
        "Same-schema Android update changed bootstrap settings or created migration state": "upgrade-candidate-bootstrap",
        "Android migration backup did not preserve the original bootstrap bytes": "upgrade-backup-bootstrap",
        "Android candidate changed bootstrap settings outside its bundled WebUI path": "upgrade-candidate-bootstrap",
        "Android migrated profile does not use the target defaults": "upgrade-defaults-mismatch",
        "Android settings writer did not prove exclusive live profile ownership": "upgrade-profile-not-exclusive",
        "Owned Android snapshot did not recover app-private data and its permissions": "rollback-private-data-not-restored",
        "Android TLS proof did not execute exactly one successful required test": "tls-case-incomplete",
        "Android guest TLS payload hash differs from its source-bound bytes": "guest-payload-hash-mismatch",
        "Android production daemon exited before fresh-profile REST readiness": "daemon-exited-before-rest",
        "Android REST forward did not allocate a private loopback port": "rest-forward-invalid",
        "Android fresh-profile REST did not become ready within its bound": "rest-startup-timeout",
        "Android unauthenticated REST must reject access with HTTP 401": "rest-unauthenticated-status",
        "Android authenticated REST must accept the generated API key": "rest-authentication-rejected",
        "Android authenticated REST does not identify the requested running production daemon": "app-identity-mismatch",
        "Android daemon PID is invalid": "daemon-pid-invalid",
        "Android daemon executable path differs; refusing to signal it": "daemon-executable-path",
        "Android daemon working directory differs; refusing to signal it": "daemon-working-directory",
        "Android daemon executable hash differs; refusing to signal it": "daemon-executable-hash",
        "Android daemon invocation differs; refusing to signal it": "daemon-invocation",
        "Android daemon has no verifiable kernel process identity": "daemon-kernel-identity",
        "Android daemon PID was reused before graceful shutdown": "daemon-pid-reused",
        "Android generated bootstrap is not owner-only": "bootstrap-permissions",
        "Android generated bootstrap must use the current snake_case bootstrap contract": "bootstrap-contract",
        "Android generated bootstrap must provide a valid private API key": "bootstrap-key-contract",
        "Android generated bootstrap is not valid TOML": "bootstrap-toml",
        "Android production daemon did not exit gracefully after SIGTERM": "daemon-ungraceful-exit",
        "Android upgrade destination did not survive service restart": "upgrade-destination-restart",
        "Android upgrade fixture requires its private guest IPv4 binding": "upgrade-guest-bind",
        "Android upgrade fixture has a different admitted size": "upgrade-transfer-size",
        "Android upgrade stop or resume did not change the captured job": "upgrade-transfer-intent",
        "Android upgraded delivery does not match the seeded bytes": "upgrade-delivery-bytes",
        "Android upgraded delivery substituted another download": "upgrade-delivery-identity",
        "The resumed Android peer does not own the same payload": "upgrade-resume-peer-payload",
        "Android baseline did not leave the selected pristine profile schema": "upgrade-baseline-profile",
        "Android upgrade changed the profile API authentication": "upgrade-api-authentication",
        "Android update changed the stopped partial download or its bytes": "upgrade-partial-preservation",
        "Android update changed completed transfer history": "upgrade-history-preservation",
        "The old Android APK could not reopen the restored profile": "upgrade-restored-profile",
    }
    progress = guest.get("tlsProgress")
    message = progress.get("failureMessage") if isinstance(progress, dict) else None
    if not isinstance(message, str):
        message = guest.get("error")
    reason = reasons.get(message) if isinstance(message, str) else None
    if value["phase"].startswith("apk-upgrade-") and message == "Rust download admission returned an invalid job identity":
        reason = "upgrade-delivery-identity"
    if reason is not None:
        value["reason"] = reason
    if isinstance(progress, dict):
        stages = {"payload-upload", "tls-test", "daemon-prepare", "daemon-launch", "rest-forward",
                  "rest-wait-unauthenticated", "daemon-admission", "bootstrap-check", "rest-authenticated",
                  "app-identity", "shutdown-identity", "shutdown-term", "shutdown-wait", "cleanup-forward"}
        public_progress = {key: progress[key] for key in ("stage", "failureStage")
                           if isinstance(progress.get(key), str) and progress[key] in stages}
        if isinstance(progress.get("errorType"), str) and progress["errorType"] in {"RuntimeError", "ValueError", "TypeError", "KeyError", "NameError",
                                          "AttributeError", "AssertionError", "OSError", "PermissionError",
                                          "FileNotFoundError", "TimeoutExpired", "TimeoutError", "JSONDecodeError"}:
            public_progress["errorType"] = progress["errorType"]
        if value["phase"] == "tls-execution" and public_progress.get("failureStage") == "payload-upload":
            for key, allowed in (
                ("uploadStep", {"mkdir", "push", "sha256sum", "chmod"}),
                ("uploadFile", {"core-tests", "daemon-tests", "emulebb-rust", "libc++_shared.so"}),
            ):
                if isinstance(progress.get(key), str) and progress[key] in allowed:
                    public_progress[key] = progress[key]
        if isinstance(progress.get("activeCase"), str) and progress["activeCase"] in TLS_CASE_NAMES:
            public_progress["activeCase"] = progress["activeCase"]
        completed = progress.get("completedCases")
        if (isinstance(completed, list) and len(completed) <= 6
                and all(isinstance(item, str) and item in TLS_CASE_NAMES for item in completed)
                and len(set(completed)) == len(completed)):
            public_progress["completedCases"] = completed
        if type(progress.get("daemonExitCode")) is int and -255 <= progress["daemonExitCode"] <= 255:
            public_progress["daemonExitCode"] = progress["daemonExitCode"]
        startup = progress.get("startupFailure")
        if isinstance(startup, dict):
            safe_startup = {}
            contexts = {"unknown", "dynamic-linker", "shell-launch", "platform-verifier-uninitialized",
                        "interface-enumeration", "profile-lock", "profile-in-use", "profile-lock-open",
                        "profile-resolution", "profile-directory", "executable-location", "metadata-open",
                        "bootstrap-parse", "bootstrap-permissions", "bootstrap-key-validation", "bootstrap-template",
                        "bootstrap-read", "bootstrap-file-error", "logging-initialization", "settings-load", "secure-ident-state",
                        "nat-settings", "incoming-directory", "bootstrap-http-client", "daemon-run-error",
                        "p2p-default-route-missing", "p2p-default-route-ambiguous", "p2p-vpn-binding-required", "rest-listener-bind",
                        "kad-listener-required", "ed2k-listener-required", "secure-ident-generation", "secure-ident-decode",
                        "secure-ident-encode", "secure-ident-size", "ip-filter-read", "transfer-root-create", "core-settings-missing",
                        "settings-snapshot-missing", "transfer-root-scan-task", "transfer-root-inventory", "transfer-root-recheck-task", "web-root-invalid",
                        "sqlite-fts-unavailable", "sqlite-schema-table", "sqlite-schema-column", "sqlite-busy", "sqlite-corrupt",
                        "sqlite-open", "sqlite-read-only", "sqlite-constraint"}
            conditions = {"unknown", "permission-denied", "operation-not-permitted", "operation-not-supported",
                          "not-implemented", "read-only-filesystem", "address-in-use", "missing-file",
                          "out-of-memory", "no-space", "file-limit", "invalid-argument", "temporarily-unavailable",
                          "missing-device", "network-unreachable", "address-unavailable"}
            for key, allowed in (("context", contexts), ("systemCondition", conditions)):
                if isinstance(startup.get(key), str) and startup[key] in allowed:
                    safe_startup[key] = startup[key]
            for key, allowed in (("errorSource", {"retained-jsonl", "private-console"}),
                                 ("fatalRecordStatus", {"matched", "missing", "unbounded", "changed", "malformed", "ambiguous", "unavailable"})):
                if isinstance(startup.get(key), str) and startup[key] in allowed:
                    safe_startup[key] = startup[key]
            for key in ("privateOutputAvailable", "bootstrapCreated", "runtimeEntered", "daemonRunErrorReported", "bootstrapExists", "leaseExists", "metadataExists"):
                if type(startup.get(key)) is bool:
                    safe_startup[key] = startup[key]
            public_progress["startupFailure"] = safe_startup
        value["tlsProgress"] = public_progress
    if value["phase"] in {"guest-properties", "guest-validation"} and isinstance(guest.get("property"), str) and guest["property"] in properties:
        value["property"] = guest["property"]
    observed = guest.get("observedGuest")
    if isinstance(observed, dict):
        value["observedGuest"] = {key: item for key, item in observed.items() if key in properties
            and isinstance(item, str) and len(item) <= 128 and re.fullmatch(r"[A-Za-z0-9_.+,\-]*", item)}
    code = guest.get("emulatorExitCode")
    if type(code) is int and -255 <= code <= 255:
        value["emulatorExitCode"] = code
        if value["phase"] == "guest-boot" and value.get("reason") == "emulator-exited-before-boot":
            diagnostic = _emulator_exit_diagnostic(directory)
            if diagnostic is not None:
                value["emulatorDiagnostic"] = diagnostic
    if apk_case_names and (value["phase"] in apk_phases or value["phase"].startswith("apk-upgrade-")):
        # WHY: exercise() retains its receipt even when it raises, before the
        # outer guest can assign its successful result. Publish only contract
        # case names and closed facts, never raw UI, REST or exception contents.
        lifecycle = directory / "guest/apk-lifecycle.json"
        try:
            if (lifecycle.is_symlink() or not lifecycle.resolve().is_relative_to(directory.resolve())
                    or not lifecycle.is_file() or lifecycle.stat().st_size > 65536):
                return value
            result = json.loads(lifecycle.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return value
        if isinstance(result, dict) and result.get("schema") == "emulebb.android.apk-lifecycle/1":
            public = {key: result[key] for key, allowed in (
                ("status", {"passed", "failed"}), ("runtimeExecution", {"executed", "not-run"}))
                if isinstance(result.get(key), str) and result[key] in allowed}
            cases = result.get("cases")
            if (isinstance(cases, list) and len(cases) <= len(apk_case_names)
                    and all(isinstance(item, dict) and isinstance(item.get("name"), str)
                            and item["name"] in apk_case_names and item.get("status") == "passed" for item in cases)
                    and len({item["name"] for item in cases}) == len(cases)):
                public["completedCases"] = [item["name"] for item in cases]
            failure = result.get("failure")
            if (isinstance(failure, dict) and isinstance(failure.get("stage"), str)
                    and failure["stage"] in apk_failure_stages and isinstance(failure.get("code"), str)
                    and failure["code"] in apk_failure_codes):
                safe_failure = {key: failure[key] for key in ("stage", "code")}
                if failure["stage"] == "notification-denial" and failure["code"] in {"device-locked", "app-not-visible"}:
                    visibility = _safe_notification_visibility(failure.get("notificationVisibility"))
                    if visibility:
                        safe_failure["notificationVisibility"] = visibility
                network = failure.get("networkWait")
                if isinstance(network, dict):
                    safe_network = {}
                    if isinstance(network.get("state"), str) and network["state"] in {"waiting", "not-waiting", "unavailable"}:
                        safe_network["state"] = network["state"]
                    if isinstance(network.get("phase"), str) and network["phase"] in {"Stopped", "Starting", "Running", "Stopping", "Failed"}:
                        safe_network["phase"] = network["phase"]
                    if safe_network:
                        safe_failure["networkWait"] = safe_network
                routes = failure.get("startupRoutes")
                if (failure["stage"] == "initial-wait-running"
                        and safe_failure.get("networkWait", {}).get("state") == "waiting"
                        and isinstance(routes, dict)):
                    safe_routes = {
                        key: routes[key] for key in (
                            "frameworkDefault", "kernelIpv4MainDefault", "kernelIpv6MainDefault",
                        ) if isinstance(routes.get(key), str)
                        and routes[key] in {"present", "absent", "unavailable"}
                    }
                    uid_route_sources = routes.get("uidIpv4RouteSources")
                    if (isinstance(uid_route_sources, str)
                            and uid_route_sources in {"same", "different", "one-reported", "neither-reported"}):
                        safe_routes["uidIpv4RouteSources"] = uid_route_sources
                    uid_queries = routes.get("uidIpv4RouteQueries")
                    if (isinstance(uid_queries, list) and len(uid_queries) == 2 and all(
                            isinstance(outcome, str) and outcome in {"query-failed", "source-absent", "source-present"}
                            for outcome in uid_queries)):
                        safe_routes["uidIpv4RouteQueries"] = uid_queries
                    if safe_routes:
                        safe_failure["startupRoutes"] = safe_routes
                browser = failure.get("fileLinkBrowser")
                if (failure["stage"] == "file-link-webui-confirmation" and isinstance(browser, dict)
                        and isinstance(browser.get("phase"), str) and browser["phase"] in {
                            "identity", "browser-launch", "browser-context", "baseline", "handoff-navigation",
                            "sign-in", "api-key-input", "connect-submit", "link-prefill", "cancel",
                            "confirm", "verify-persistence", "repeat-navigation", "cleanup",
                        }):
                    safe_failure["fileLinkBrowser"] = {"phase": browser["phase"]}
                if (failure["stage"] == "screen-off-doze" and isinstance(failure.get("substage"), str)
                        and failure["substage"] in {"home", "home-check", "home-authentication", "sleep", "unplug", "force-idle", "check-idle", "check-power", "sample-authentication"}):
                    safe_failure["substage"] = failure["substage"]
                def safe_adb(value):
                    if not isinstance(value, dict):
                        return {}
                    allowed = {"operation": ADB_OPERATIONS, "reason": ADB_REASONS,
                               "exitCategory": {"success", "nonzero", "signal", "unavailable"}}
                    return {name: value[name] for name, choices in allowed.items()
                            if isinstance(value.get(name), str) and value[name] in choices}
                adb = safe_adb(failure.get("adb"))
                if adb:
                    safe_failure["adb"] = adb
                transfer = failure.get("transfer")
                if failure["stage"] == "signed-upgrade":
                    if timeout := _upgrade_delivery_timeout(value["phase"], transfer):
                        safe_failure["transfer"] = timeout
                        value.setdefault("reason", "upgrade-delivery-timeout")
                elif (failure["stage"] == "local-transfer" and isinstance(transfer, dict)
                        and isinstance(transfer.get("phase"), str) and transfer["phase"] in TRANSFER_FAILURE_PHASES
                        and transfer.get("code") == transfer["phase"] + "-failed"):
                    safe_transfer = {"phase": transfer["phase"], "code": transfer["code"]}
                    adb = safe_adb(transfer.get("adb"))
                    if adb:
                        safe_transfer["adb"] = adb
                    rest = transfer.get("rest")
                    if isinstance(rest, dict):
                        safe_rest = {}
                        if type(rest.get("httpStatus")) is int and 100 <= rest["httpStatus"] <= 599:
                            safe_rest["httpStatus"] = rest["httpStatus"]
                        for name, allowed in (("apiCode", REST_CODES), ("coreContext", REST_CONTEXTS)):
                            if isinstance(rest.get(name), str) and rest[name] in allowed:
                                safe_rest[name] = rest[name]
                        if safe_rest:
                            safe_transfer["rest"] = safe_rest
                    fixture = transfer.get("ownedFixture")
                    if isinstance(fixture, dict) and isinstance(fixture.get("code"), str) and fixture["code"] in FIXTURE_CODES:
                        safe_transfer["ownedFixture"] = {"code": fixture["code"]}
                        if type(fixture.get("filesRemoved")) is int and 0 <= fixture["filesRemoved"] <= 2:
                            safe_transfer["ownedFixture"]["filesRemoved"] = fixture["filesRemoved"]
                    if transfer["phase"] == "await-completed-delivery":
                        completion = _safe_transfer_completion(transfer.get("completion"))
                        if completion:
                            safe_transfer["completion"] = completion
                    safe_failure["transfer"] = safe_transfer
                launch = failure.get("initialLaunch")
                if isinstance(launch, dict):
                    allowed = {"result": {"ok", "timeout", "error", "unavailable"},
                               "resumed": {"owned", "other", "unavailable"},
                               "window": {"present", "absent", "unavailable"},
                               "process": {"present", "unavailable"},
                               "keyguard": {"showing", "hidden", "unavailable"}}
                    safe_launch = {key: launch[key] for key, values in allowed.items()
                                   if isinstance(launch.get(key), str) and launch[key] in values}
                    if safe_launch:
                        safe_failure["initialLaunch"] = safe_launch
                if failure["stage"] == "wait-stopped":
                    recovery = _safe_visibility_recovery(failure.get("visibilityRecovery"))
                    if recovery:
                        safe_failure["visibilityRecovery"] = recovery
                if isinstance(failure.get("servicePhase"), str) and failure["servicePhase"] in {
                        "Stopped", "Starting", "Running", "Stopping", "Failed"}:
                    safe_failure["servicePhase"] = failure["servicePhase"]
                controls = failure.get("controls")
                if isinstance(controls, dict):
                    safe_failure["controls"] = {name: {key: control[key] for key in ("present", "enabled")}
                        for name in ("service_status", "api_key")
                        if isinstance(control := controls.get(name), dict)
                        and all(type(control.get(key)) is bool for key in ("present", "enabled"))}
                navigation = failure.get("navigation")
                if (isinstance(navigation, dict) and isinstance(navigation.get("control"), str)
                        and navigation["control"] in apk_navigation_controls):
                    safe_navigation = {"control": navigation["control"]}
                    for name in ("displayBounds", "scrollBounds", "lastGesture"):
                        rectangle = navigation.get(name)
                        if (isinstance(rectangle, list) and len(rectangle) == 4
                                and all(type(coordinate) is int and 0 <= coordinate <= 32768 for coordinate in rectangle)):
                            safe_navigation[name] = rectangle
                    for name in ("forwardAttempts", "backwardAttempts", "forwardProgress", "backwardProgress"):
                        if type(navigation.get(name)) is int and 0 <= navigation[name] <= 6:
                            safe_navigation[name] = navigation[name]
                    if type(navigation.get("imeVisible")) is bool:
                        safe_navigation["imeVisible"] = navigation["imeVisible"]
                    for name, allowed in (("focusedControl", {"bind_addr", "api_key", "other-owned", "none", "ambiguous", "unavailable"}),
                                          ("imeInputShown", {"shown", "hidden", "ambiguous", "oversize", "unavailable"})):
                        if isinstance(navigation.get(name), str) and navigation[name] in allowed:
                            safe_navigation[name] = navigation[name]
                    if type(navigation.get("scrollable")) is bool:
                        safe_navigation["scrollable"] = navigation["scrollable"]
                    safe_failure["navigation"] = safe_navigation
                post_ui = failure.get("postFailureUi")
                if isinstance(post_ui, dict):
                    safe_ui = {}
                    if isinstance(post_ui.get("servicePhase"), str) and post_ui["servicePhase"] in {
                            "Stopped", "Starting", "Running", "Stopping", "Failed"}:
                        safe_ui["servicePhase"] = post_ui["servicePhase"]
                    if (isinstance(post_ui.get("errorCategory"), str)
                            and post_ui["errorCategory"] in apk_post_failure_error_categories):
                        safe_ui["errorCategory"] = post_ui["errorCategory"]
                    if safe_ui:
                        safe_failure["postFailureUi"] = safe_ui
                public["failure"] = safe_failure
            value["apkProgress"] = public
    return value


TLS_CASE_NAMES = frozenset({
    "http_client::tests::packaged_android_roots_are_nonempty_and_build_without_platform_initialization",
    "http_client::tests::missing_or_malformed_roots_fail_without_platform_fallback",
    "http_client::tests::controlled_ca_accepts_valid_tls_but_rejects_wrong_hostname_and_expiry",
    "http_client::tests::packaged_android_roots_do_not_trust_private_fixture_ca",
    "ed2k_net_drivers::http_client_tests::url_import_builder_rejects_private_fixture_ca",
    "discovery_bootstrap::tests::discovery_https_uses_verified_client_and_rejects_private_ca",
})


def probe_emulator_guest(layout, *, image: str, wsl_distro: str = "Ubuntu", tls_startup: bool = False,
                         apk_payload: dict | None = None,
                         local_apk_payload: LocalApkGuestPayload | None = None,
                         fresh_guest_recovery: bool = False) -> Path:
    """Run the shared owned guest harness; APK mode adds its existing production UI proof."""
    from .android_apk_fresh_guest import enabled, recoverable_failure, recovery_record
    from .android_install import emulator_layout
    from .config import resolve_required_workspace_roots
    from .linux_containers import LinuxDocker, _builder_user, run_owned_container
    from .release import _emulebb_rust_artifact_origin

    from .android_apk_candidate import OLDER_APIS

    hosted_context = apk_payload.get("context") if apk_payload is not None else None
    universal_api28 = hosted_context is not None and hosted_context.apk_universal_api28
    older_basic = universal_api28 and image in {f"apk{api}" for api in OLDER_APIS}
    apk_role = image in APK_IMAGES or older_basic
    has_apk = apk_payload is not None or local_apk_payload is not None
    upgrade_baseline = apk_payload.get("upgradeBaseline") if apk_payload is not None else None
    apk_scope = "apk-profile-upgrade" if upgrade_baseline is not None else "apk-basic" if older_basic else "apk-lifecycle"
    if (image not in {"min", "current", *APK_IMAGES} and not older_basic
            or tls_startup and (has_apk or apk_role) or has_apk and not apk_role
            or apk_payload is not None and local_apk_payload is not None
            or upgrade_baseline is not None and (image != "apk34" or not universal_api28 or "diagnosticReplay" in apk_payload)):
        raise ValueError("Select one native or APK guest qualification mode")
    if fresh_guest_recovery and (apk_payload is None or "diagnosticReplay" in apk_payload
            or upgrade_baseline is not None or not enabled(hosted_context, image, profile_upgrade=False)):
        raise ValueError("Fresh guest recovery requires ordinary hosted APK36 qualification")
    inputs = emulator_subset(emulator_inputs(), (image,))
    workspace, output = resolve_required_workspace_roots()
    if layout.output_root.resolve() != output:
        raise RuntimeError("Android guest output must match the inherited operator root")
    if local_apk_payload is not None:
        origin = _emulebb_rust_artifact_origin()
        if origin != {"origin": "local-development", "workflow": None}:
            raise RuntimeError("Local APK guest qualification requires a local-development executor")
        harness, tooling = _local_apk_checkout_paths(layout, workspace, output)
        apk_inputs = _local_apk_inputs(local_apk_payload, output)
    else:
        harness = layout.tests_repo_root.resolve()
        apk_inputs = apk_payload
    if ((local_apk_payload is None and not harness.is_relative_to(workspace))
            or not (harness / "scripts/probe-android-emulator.py").is_file()):
        raise RuntimeError("Android guest boot requires the shared harness below the workspace root")
    openapi_contract = None
    if has_apk and not older_basic:
        rust_root = (apk_payload["replayProfile"] if apk_payload is not None and "diagnosticReplay" in apk_payload
                     else layout.emulebb_rust_repo_root)
        if local_apk_payload is None:
            tooling = layout.tooling_repo_root.resolve()
        contract = tooling / "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
        if ((local_apk_payload is None and not tooling.is_relative_to(workspace)) or not contract.is_file()
                or not contract.resolve().is_relative_to(tooling)):
            raise RuntimeError("Android APK qualification requires the pinned REST OpenAPI contract")
        openapi_contract = contract.resolve()
        if local_apk_payload is not None and (openapi_contract != contract or sha256(contract) != local_apk_payload.openapi_sha256):
            raise RuntimeError("Local APK guest OpenAPI contract differs from the exact pinned bytes")
    with LinuxDocker(wsl_distro) as docker:
        group = _kvm_group(docker)
        if docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip() != "amd64":
            raise RuntimeError("Android guest boot requires native AMD64 Docker")
        user = _builder_user(docker)
        if user.split(":")[0] == "0":
            raise RuntimeError("Android guest boot requires a non-root operator")
    source = _guest_sources(layout)
    if local_apk_payload is not None:
        from .android_apk_candidate import load_apk_contract
        from .release_candidate import ApkSourceContext, _checked_checkout
        from .workstreams import _safe_path

        local_executor = ApkSourceContext(local_apk_payload.executor_build_sha, local_apk_payload.harness_sha).checked()
        if source != {"build": {"commit": local_executor.build_sha}, "harness": {"commit": local_executor.harness_sha}}:
            raise RuntimeError("Local APK guest requires its exact executor Build and Harness revisions")
        _checked_checkout(tooling, local_apk_payload.producer_source["emulebbTooling"], "Local APK Tooling")
        rust_root = _safe_path(workspace, rust_root)
        _checked_checkout(rust_root, local_apk_payload.producer_source["emulebbRust"], "Local APK Rust")
        local_contract = load_apk_contract(harness, local_executor.harness_sha)
    payload_manifest = None
    payload_value = None
    payload_identity = None
    capacity = None
    if tls_startup:
        from .android_validation import validate_android
        from .release import _sha256

        # Budget for both pinned images, compilation and one fresh AVD.
        # Hosted TLS runs release their private Cargo tree before boot.
        capacity = {"freeBytes": shutil.disk_usage(output).free, "requiredFreeBytes": 20 * 1024**3}
        if capacity["freeBytes"] < capacity["requiredFreeBytes"]:
            raise RuntimeError("Android TLS runtime requires at least 20 GiB free before compiling and booting")
        # Reuse the complete supported Android validator. Its default compile
        # graph is retained; this mode only exports the two fixed test artifacts.
        compilation = validate_android(layout, abis=("x86_64",), wsl_distro=wsl_distro, tls_payload=True)
        compiled = json.loads(compilation.read_text(encoding="utf-8"))
        exported = compiled.get("tlsPayload", {})
        relative = exported.get("path")
        if not isinstance(relative, str):
            raise RuntimeError("Android TLS runtime requires the successful owned payload export")
        payload_manifest = output / relative
        if (compiled.get("status") != "passed" or payload_manifest.is_symlink()
                or not payload_manifest.is_file() or not payload_manifest.resolve().is_relative_to(output)
                or _sha256(payload_manifest) != exported.get("sha256")):
            raise RuntimeError("Android TLS runtime payload export identity differs")
        payload_value = json.loads(payload_manifest.read_text(encoding="utf-8"))
        if (payload_value.get("schema") != "emulebb.android.tls-payload/2"
                or payload_value.get("status") != "passed"
                or not {"core-tests", "daemon-tests", "emulebb-rust"} <= set(payload_value.get("files", {}))):
            raise RuntimeError("Android first-launch requires the current production-daemon TLS payload schema")
        payload_identity = exported["sha256"]
        if _guest_sources(layout) != source:
            raise RuntimeError("Android TLS guest sources changed during compilation")
    def new_guest_directory() -> Path:
        directory = output / "reports/android-emulator-boot" / uuid4().hex
        if not directory.resolve().is_relative_to(output):
            raise RuntimeError("Android boot evidence must remain below the output root")
        directory.mkdir(parents=True, mode=0o700)
        return directory

    try:
        tool_report = (prepare_apk_emulator_toolchain(layout, image=image, wsl_distro=wsl_distro)
                       if apk_role and not older_basic
                       else prepare_emulator_toolchain(layout, images=(image,), wsl_distro=wsl_distro))
    except _AndroidImageBuildError as error:
        details = error.public_details()
        if apk_payload is not None and details:
            try:
                metadata = apk_payload["metadata"]
                identity = metadata["buildIdentity"]
                value = {"schema": "emulebb.android.guest-validation/1", "status": "failed",
                         "scope": "apk-emulator-image-preparation", "applicationQualification": "not-run",
                         "runtimeExecution": "not-run", "publicationEligible": False,
                         "selectedGuest": image, "source": source, "failureDetails": details,
                         "apkSha256": metadata["apk"]["sha256"], "apkManifestSha256": apk_payload["manifestSha256"],
                         "signerSha256": metadata["signerSha256"], "versionCode": metadata["versionCode"],
                         "buildIdentity": {key: identity[key] for key in ("channel", "sourceRevision", "version")},
                         **_emulebb_rust_artifact_origin()}
                directory = new_guest_directory()
                pending = directory / "validation.tmp"
                pending.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                pending.replace(directory / "validation.json")
            except (KeyError, OSError, RuntimeError, TypeError, ValueError):
                # WHY: a missing receipt must not mask the original build failure.
                print("Could not retain sanitized Android image build failure evidence", flush=True)
        raise
    tools = json.loads(tool_report.read_text(encoding="utf-8"))
    image_id = tools.get("image", {}).get("id", "")
    if (re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None or tools.get("inputs") != inputs
            or tools.get("runtimeExecution") != "not-run"):
        raise RuntimeError("Android guest boot requires the exact verified emulator tool image")
    role = "system-image-" + image
    image_path = emulator_layout(inputs)[role][1]
    api = int(inputs["assets"][role]["version"].split(".")[0].split("-")[0])
    page_size = 16384 if image in {"current", "apk37"} else 4096

    directory = new_guest_directory()
    report = directory / "validation.json"
    value = {"schema": "emulebb.android.guest-validation/1", "status": "failed", "scope": "guest-boot",
             "applicationQualification": "not-run", "source": source, "inputs": inputs,
             "imageId": image_id, "selectedGuest": image,
             **(origin if local_apk_payload is not None else _emulebb_rust_artifact_origin())}
    if tls_startup:
        value["tls"] = {"status": "failed", "payloadManifestSha256": payload_identity, "capacityBefore": capacity,
                        "freeBytesBeforeBoot": shutil.disk_usage(directory).free}
    apk_case_names = frozenset()
    apk_failure_stages, apk_failure_codes, apk_navigation_controls = frozenset(), frozenset(), frozenset()
    apk_post_failure_error_categories = frozenset()
    if apk_inputs is not None:
        if local_apk_payload is not None:
            contract = local_contract
            value.update(publicationEligible=False, apkProducerSource=dict(local_apk_payload.producer_source))
        else:
            from .android_apk_candidate import apk_contract
            contract = apk_contract(apk_payload["context"])
        case_options = {"universal_api28": True} if universal_api28 else {}
        apk_case_names = frozenset(contract["required_apk_cases"](api, **case_options))
        apk_failure_stages = contract.get("APK_LIFECYCLE_STAGES", frozenset())
        apk_failure_codes = contract.get("APK_LIFECYCLE_FAILURE_CODES", frozenset())
        apk_navigation_controls = contract.get("APK_NAVIGATION_CONTROLS", frozenset())
        apk_post_failure_error_categories = contract.get("APK_POST_FAILURE_ERROR_CATEGORIES", frozenset())
        metadata = apk_inputs["metadata"]
        signer_sha256 = metadata["signerSha256"] if local_apk_payload is not None else apk_payload["context"].apk_signer_sha256
        value.update(scope=apk_scope, applicationQualification=apk_scope, apkSha256=metadata["apk"]["sha256"],
            apkManifestSha256=apk_inputs["manifestSha256"], signerSha256=metadata["signerSha256"],
            versionCode=metadata["versionCode"], buildIdentity=metadata["buildIdentity"])
        if apk_payload is not None and "diagnosticReplay" in apk_payload:
            value.update(scope="apk-diagnostic-replay", applicationQualification="not-run", publicationEligible=False,
                diagnosticReplay=apk_payload["diagnosticReplay"])
        if upgrade_baseline is not None:
            value["baseline"] = {key: item for key, item in upgrade_baseline.items() if key != "payload"}
    rollback_preflight = value.get("diagnosticReplay", {}).get("apk34RollbackPreflight") is True

    def failure_details(directory):
        return _guest_failure_details(directory, apk_case_names=apk_case_names,
            apk_failure_stages=apk_failure_stages, apk_failure_codes=apk_failure_codes,
            apk_navigation_controls=apk_navigation_controls,
            apk_post_failure_error_categories=apk_post_failure_error_categories)

    def run_guest(directory, ownership=None):
        with LinuxDocker(wsl_distro) as docker:
            # WHY: only this fresh run directory is writable. ADB has no host
            # ports, USB access, Docker socket, credentials or shared server.
            run_owned_container(docker, ["--rm", "--platform", "linux/amd64", "--user", user,
                "--device", "/dev/kvm", "--group-add", group, "--network", "none", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777",
                "--env", "HOME=/tmp/home", "--mount", f"type=bind,source={docker.path(directory)},target=/output",
                "--mount", f"type=bind,source={docker.path(harness)},target=/harness,readonly",
                *(["--mount", f"type=bind,source={docker.path(payload_manifest.parent)},target=/tls-payload,readonly"]
                  if tls_startup else []),
                *(["--mount", f"type=bind,source={docker.path(apk_inputs['payload'])},target=/apk-payload,readonly"]
                  if has_apk else []),
                *(["--mount", f"type=bind,source={docker.path(upgrade_baseline['payload'])},target=/apk-baseline,readonly"]
                  if upgrade_baseline is not None else []),
                *(["--mount", f"type=bind,source={docker.path(apk_inputs['peer'])},target=/apk-peer-payload,readonly",
                   "--mount", f"type=bind,source={docker.path(rust_root)},target=/rust-source,readonly",
                   "--env", "EMULEBB_RUST_REPO=/rust-source",
                   "--mount", f"type=bind,source={docker.path(openapi_contract)},target=/rest-api-openapi.yaml,readonly",
                   "--env", "EMULEBB_REST_OPENAPI_CONTRACT_PATH=/rest-api-openapi.yaml"] if has_apk and not older_basic else []),
                image_id, "python3", "-B", "/harness/scripts/probe-android-emulator.py",
                "--sdk-root", "/opt/android-emulator", "--image-dir", "/opt/android-emulator/" + image_path,
                "--api", str(api), "--page-size", str(page_size), "--output-root", "/output",
                "--report-dir", "/output/guest",
                *(["--tls-source-sha", payload_value["source"]["emulebbRust"]["commit"],
                   "--tls-manifest-sha256", payload_identity] if tls_startup else []),
                *(["--apk-source-sha", metadata["buildIdentity"]["sourceRevision"],
                   "--apk-manifest-sha256", apk_inputs["manifestSha256"], "--apk-manifest-name", apk_inputs["manifestName"],
                   "--expected-cert-sha256", signer_sha256] if has_apk else []),
                *(["--universal-api28"] if universal_api28 else []),
                *(["--exercise-apk36-recovery"] if apk_payload is not None
                  and apk_payload.get("diagnosticReplay", {}).get("exerciseApk36Recovery") is True else []),
                *(["--apk34-rollback-preflight"] if rollback_preflight else []),
                *(["--upgrade-baseline-source-sha", upgrade_baseline["sourceSha"],
                   "--upgrade-baseline-manifest-sha256", upgrade_baseline["manifestSha256"],
                   "--upgrade-baseline-manifest-name", upgrade_baseline["manifestName"],
                   "--upgrade-baseline-schema", str(upgrade_baseline["schema"]),
                   "--upgrade-target-schema", str(apk_payload["upgradeTargetSchema"])] if upgrade_baseline is not None else []),
                *(["--apk-peer-manifest-sha256", apk_inputs["peerManifestSha256"], "--apk-rust-source", "/rust-source",
                   "--apk-soak-seconds", str(apk_inputs["soakSeconds"])] if has_apk and not older_basic else [])],
                directory / "container.log", timeout=None if has_apk else 900 if tls_startup else 480,
                **({"ownership": ownership} if ownership is not None else {}))

    try:
        contract_sha256 = sha256(openapi_contract) if fresh_guest_recovery else None
        if _guest_sources(layout) != source:
            raise RuntimeError("Android guest boot sources changed during tool preparation")
        if local_apk_payload is not None and sha256(openapi_contract) != local_apk_payload.openapi_sha256:
            raise RuntimeError("Local APK guest OpenAPI contract changed during tool preparation")
        if tls_startup:
            from .release import _assert_emulebb_rust_package_provenance

            _assert_emulebb_rust_package_provenance(layout, layout.emulebb_rust_repo_root, compiled["source"])
        ownership = {} if fresh_guest_recovery else None
        try:
            run_guest(directory, ownership)
        except RuntimeError as error:
            if not fresh_guest_recovery:
                raise
            details = failure_details(directory)
            if not recoverable_failure(error, ownership, details):
                raise
            value["peerManifestSha256"] = apk_payload["peerManifestSha256"]
            first_failure = {**value, "failureType": type(error).__name__, "failureDetails": details}
            report.write_text(json.dumps(first_failure, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            from .android_apk_qualification import admitted_apk, recheck_prepared_peer
            from .release import _assert_emulebb_rust_package_provenance

            if (_guest_sources(layout) != source or sha256(openapi_contract) != contract_sha256
                    or admitted_apk(apk_payload["payload"], manifest_name=apk_payload["manifestName"],
                        manifest_sha256=apk_payload["manifestSha256"], context=hosted_context) != metadata):
                raise RuntimeError("Android fresh guest inputs changed after the first failure") from error
            _assert_emulebb_rust_package_provenance(layout, layout.emulebb_rust_repo_root, apk_payload["provenance"])
            recheck_prepared_peer(apk_payload["peer"], apk_payload["peerManifestSha256"])
            directory = new_guest_directory()
            report = directory / "validation.json"
            value["freshGuestRecovery"] = recovery_record(first_failure, details["apkProgress"])
            print("Android API 36 pre-Start visibility recovery is running one fresh isolated guest", flush=True)
            run_guest(directory, {})
            if sha256(openapi_contract) != contract_sha256:
                raise RuntimeError("Android fresh guest inputs changed during recovery")
            recheck_prepared_peer(apk_payload["peer"], apk_payload["peerManifestSha256"])
        guest = json.loads((directory / "guest/report.json").read_text(encoding="utf-8"))
        expected = {"sdk": api, "codename": "REL", "machine": "x86_64", "pageSize": page_size, "emulator": True}
        facts = guest.get("guest")
        if (guest.get("schema") != "emulebb.android.emulator-boot/1" or guest.get("status") != "passed"
                or guest.get("scope") != (apk_scope if has_apk else "guest-boot")
                or guest.get("applicationQualification") != (apk_scope if has_apk else "not-run")
                or guest.get("kvm") is not True or not isinstance(facts, dict)
                or any(facts.get(key) != item for key, item in expected.items())
                or not isinstance(facts.get("supported64BitAbis"), list)
                or "x86_64" not in facts["supported64BitAbis"]):
            raise RuntimeError("Android boot harness did not prove the requested stable guest")
        if _guest_sources(layout) != source:
            raise RuntimeError("Android guest boot sources changed during qualification")
        if rollback_preflight:
            preflight = {"schema": "emulebb.android.apk-rollback-preflight/1", "status": "passed",
                "apkSha256": metadata["apk"]["sha256"], "guestApi": 34, "privateDataAccess": True,
                "snapshotRestoredAppData": True, "snapshotRestoredExactApk": True}
            if guest.get("rollbackPreflight") != preflight:
                raise RuntimeError("Android rollback preflight did not restore the exact signed APK and its private data")
            value["rollbackPreflight"] = preflight
        if local_apk_payload is not None:
            from .android_apk_candidate import validate_guest_execution

            value.update(status="passed", guest=expected, kvm=True, apk=guest.get("apk"))
            validate_guest_execution(value, identity=metadata["buildIdentity"], apk_sha256=metadata["apk"]["sha256"],
                manifest_sha256=local_apk_payload.manifest_sha256, api=api, contract=local_contract,
                source=local_executor, signer_sha256=signer_sha256, version_code=metadata["versionCode"])
            if (openapi_contract.resolve() != openapi_contract
                    or sha256(openapi_contract) != local_apk_payload.openapi_sha256):
                raise RuntimeError("Local APK guest OpenAPI contract changed during qualification")
            _checked_checkout(tooling, local_apk_payload.producer_source["emulebbTooling"], "Local APK Tooling")
            _checked_checkout(rust_root, local_apk_payload.producer_source["emulebbRust"], "Local APK Rust")
            local_apk_payload.recheck()
        elif apk_payload is not None:
            from .android_apk_candidate import apk_contract, validate_guest, validate_runtime
            from .android_apk_qualification import admitted_apk
            from .release import _assert_emulebb_rust_package_provenance
            value.update(status="passed", guest=expected, kvm=True, apk=guest.get("apk"))
            if upgrade_baseline is not None:
                from .android_apk_qualification import profile_upgrade_baseline, validate_profile_upgrade

                proof = (guest.get("apk") or {}).get("profileUpgrade")
                validate_profile_upgrade(proof, metadata, upgrade_baseline, apk_payload["upgradeTargetSchema"])
                pins = {key: item for key, item in upgrade_baseline.items() if key not in {"payload", "manifestName"}}
                if profile_upgrade_baseline(output, signer_sha256, pins, payload=upgrade_baseline["payload"]) != upgrade_baseline:
                    raise RuntimeError("Android profile baseline changed during qualification")
                value.pop("apk")
                value["profileUpgrade"] = proof
            elif "diagnosticReplay" in apk_payload:
                # WHY: new executor diagnostics may replay old verified bytes,
                # but their different run/provider authority cannot qualify a
                # release. Run every unchanged runtime gate without relabeling
                # this deliberately ineligible receipt as publication proof.
                validate_runtime(guest.get("apk"), api=api, identity=metadata["buildIdentity"],
                    apk_sha256=metadata["apk"]["sha256"], expected_cert_sha256=apk_payload["context"].apk_signer_sha256,
                    version_code=metadata["versionCode"], contract=apk_contract(apk_payload["context"]),
                    universal_api28=universal_api28)
            else:
                validate_guest(value, context=apk_payload["context"], identity=metadata["buildIdentity"],
                    apk_sha256=metadata["apk"]["sha256"], manifest_sha256=apk_payload["manifestSha256"], api=api,
                    contract=apk_contract(apk_payload["context"]))
            admitted_apk(apk_payload["payload"], manifest_name=apk_payload["manifestName"],
                manifest_sha256=apk_payload["manifestSha256"], context=apk_payload.get("producerContext", apk_payload["context"]),
                legacy_metadata=apk_payload.get("legacyPackageMetadata", False))
            if "diagnosticReplay" in apk_payload:
                from .android_apk_qualification import _check_replay_checkouts
                _check_replay_checkouts(layout, apk_payload["context"].source, source["harness"]["commit"])
                if any(sha256(rust_root / name) != digest for name, digest in apk_payload["replayProfileHashes"].items()):
                    raise RuntimeError("Diagnostic producer profile data changed during guest replay")
            else:
                _assert_emulebb_rust_package_provenance(layout, layout.emulebb_rust_repo_root, apk_payload["provenance"])
        if tls_startup:
            from .release import _assert_emulebb_rust_package_provenance, _sha256

            _assert_emulebb_rust_package_provenance(layout, layout.emulebb_rust_repo_root, compiled["source"])
            execution = guest.get("tls", {})
            cases = execution.get("cases")
            if (execution.get("schema") != "emulebb.android.tls-execution/2"
                    or execution.get("status") != "passed"
                    or execution.get("source") != payload_value["source"]
                    or execution.get("files") != payload_value["files"]
                    or _sha256(payload_manifest) != payload_identity
                    or not isinstance(cases, list) or len(cases) != 6
                    or {item.get("name") for item in cases if isinstance(item, dict)} != TLS_CASE_NAMES
                    or any(not isinstance(item, dict) or type(item.get("passed")) is not int or item.get("passed") != 1
                           or type(item.get("failed")) is not int or item.get("failed") != 0
                           or type(item.get("ignored")) is not int or item.get("ignored") != 0 for item in cases)
                    or execution.get("freshProfileRestReadiness") != "passed"
                    or execution.get("apkQualification") != "not-run"):
                raise RuntimeError("Android TLS guest did not execute every source-bound required case")
            startup = execution.get("startup", {})
            if (not isinstance(startup, dict) or startup.get("schema") != "emulebb.android.first-launch/1"
                    or startup.get("status") != "passed"
                    or startup.get("app") != {**payload_value["buildIdentity"], "name": "eMuleBB", "apiVersion": "v1", "lifecycleState": "running"}
                    or startup.get("profilePlacement") != "executable-directory"
                    or startup.get("callerCwdDifferent") is not True
                    or startup.get("bootstrapSnakeCase") is not True or startup.get("bootstrapOwnerOnly") is not True
                    or type(startup.get("unauthenticatedStatus")) is not int or startup.get("unauthenticatedStatus") != 401
                    or type(startup.get("authenticatedStatus")) is not int or startup.get("authenticatedStatus") != 200
                    or startup.get("shutdown") != {"signal": "SIGTERM", "identityVerified": True, "exitCode": 0, "graceful": True, "forwardRemoved": True}
                    or type(startup["shutdown"].get("exitCode")) is not int
                    or any(startup["shutdown"].get(key) is not True for key in ("identityVerified", "graceful", "forwardRemoved"))
                    or any(startup.get(key) != "not-run" for key in ("webuiReadiness", "apkQualification", "physicalDeviceQualification"))):
                raise RuntimeError("Android guest did not prove fresh-profile authenticated production REST and graceful shutdown")
            value["tls"] = {**execution, "payloadManifestSha256": payload_identity, "capacityBefore": capacity,
                            "freeBytesBeforeBoot": value["tls"]["freeBytesBeforeBoot"]}
        # Publish an allowlisted result only; private AVDs and emulator logs can
        # contain local authentication material and must never be uploaded.
        value.update(status="passed", guest=expected, kvm=True)
    except BaseException as error:
        value.update(status="failed", failureType=type(error).__name__,
                     failureDetails=failure_details(directory))
        print(json.dumps({"failureDetails": value["failureDetails"]}, sort_keys=True))
        raise
    finally:
        report.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Stage verified Android SDK inputs outside the source checkout.")
    parser.add_argument("--output-root", type=Path, required=True)
    print(fetch_tool_inputs(external_output=parser.parse_args().output_root))
