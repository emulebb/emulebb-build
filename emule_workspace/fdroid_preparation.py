"""Stage disabled F-Droid metadata from independently pinned release inputs."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from .android_apk import APK_PACKAGE_SCHEMA, APPLICATION_ID, MIN_SDK, UNIVERSAL_API28_ABIS, public_names
from .android_validation import MIN_API, TARGETS
from .image_security import _material_commits
from .release import _sha256
from .release_candidate import HASH, _fields, _object, _positive, _read, _regular_artifact
from .rust_distribution import PRODUCT_HOMEPAGE, RELEASES, _candidate_directory


class _FdroidMetadataDumper(yaml.SafeDumper):
    """Indent sequence entries to match the F-Droid metadata linter."""

    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, indentless=False)


def prepare_fdroid_candidate(output: Path, manifest: Path, version: str, *, manifest_sha256: str,
                             apk_sha256: str, signer_sha256: str, apk: Path | None = None) -> Path:
    """Record a production APK identity and leave its exact F-Droid build disabled."""
    if any(HASH.fullmatch(pin) is None for pin in (manifest_sha256, apk_sha256, signer_sha256)):
        raise ValueError("F-Droid preparation requires independently selected manifest, APK, and signer SHA-256 pins.")
    names = public_names(version)
    if manifest.name != names["manifest"]:
        raise ValueError("Select the public APK manifest for the requested release version.")
    manifest = _regular_artifact(manifest.parent, manifest.name)
    record = _read(manifest, expected_sha256=manifest_sha256)
    _fields(record, {"schema": APK_PACKAGE_SCHEMA, "status": "passed", "applicationId": APPLICATION_ID,
                     "debug": False, "signerSha256": signer_sha256, "origin": "github-actions"}, "Production APK manifest")
    _fields(_object(record.get("workflow"), "APK production workflow"), {"repository": "emulebb/emulebb-rust"},
            "APK production workflow")
    source = _material_commits(record.get("source"))
    identity = _object(record.get("buildIdentity"), "APK build identity")
    _fields(identity, {"version": version, "sourceRevision": source["emulebbRust"]}, "APK build identity")
    code = _positive(record.get("versionCode"), "Android version code")
    min_sdk = _positive(record.get("minSdk"), "Android minimum SDK")
    target_sdk = _positive(record.get("targetSdk"), "Android target SDK")
    abis = list(UNIVERSAL_API28_ABIS if min_sdk == MIN_API else TARGETS)
    if code > 2_100_000_000 or min_sdk not in {MIN_API, MIN_SDK} or target_sdk < min_sdk:
        raise ValueError("F-Droid metadata requires an Android release version code and supported SDK range.")
    _fields(record, {"abis": abis}, "Production APK ABI inventory")
    tool_inputs = _object(record.get("toolInputs"), "APK tool inputs")
    _fields(tool_inputs, {"schema": "emulebb.android-tool-inputs/1"}, "APK tool inputs")
    if not _object(tool_inputs.get("assets"), "APK tool inputs"):
        raise ValueError("APK tool inputs require a populated source toolchain inventory.")

    asset = _object(record.get("apk"), "Production APK asset")
    _fields(asset, {"path": names["apk"], "sha256": apk_sha256}, "Production APK asset")
    size = _positive(asset.get("sizeBytes"), "Production APK size")
    if apk is not None:
        if apk.name != names["apk"]:
            raise ValueError("Select the exact published APK for the manifest.")
        apk = _regular_artifact(apk.parent, apk.name)
        if apk.stat().st_size != size or _sha256(apk) != apk_sha256:
            raise ValueError("Local APK differs from the selected publication digest or size.")

    binary = f"{RELEASES}/download/rust-v{version}/{names['apk']}"
    folder = _candidate_directory(output, version, "fdroid")
    metadata_name = f"{APPLICATION_ID}.yml"
    metadata = {
        "Categories": ["File Transfer"], "License": "GPL-2.0-only", "WebSite": PRODUCT_HOMEPAGE,
        "Name": "eMuleBB",
        "Summary": "Open-source eD2K and Kad file sharing with a browser interface",
        "Description": (
            "Run the eMuleBB Rust daemon on Android to find, download and share files over eD2K and Kad. "
            "Start the daemon from the app, then use the WebUI in a browser to manage transfers and sharing.\n\n"
            "The Android app provides a foreground service and a launcher for phones and Android TV. "
            "It can use app-managed storage. On devices that grant all-files access, it can also use shared folders."
        ),
        "SourceCode": "https://github.com/emulebb/emulebb-rust", "IssueTracker": "https://github.com/emulebb/emulebb-rust/issues",
        "RepoType": "git", "Repo": "https://github.com/emulebb/emulebb-rust.git",
        "AllowedAPKSigningKeys": [signer_sha256],
        "Builds": [{"versionName": version, "versionCode": code, "commit": source["emulebbRust"], "subdir": "android",
                    "binary": binary, "disable": "Pending F-Droid source build and upstream signer reproduction"}],
        "AutoUpdateMode": "None", "UpdateCheckMode": "None",
    }
    (folder / metadata_name).write_text(
        yaml.dump(metadata, Dumper=_FdroidMetadataDumper, sort_keys=False), encoding="utf-8", newline="\n",
    )
    (folder / "candidate.json").write_text(json.dumps({
        "schema": "emulebb.android.fdroid-candidate/1", "status": "disabled-draft", "origin": "local-development",
        "publicationEligible": False,
        "applicationId": APPLICATION_ID, "buildIdentity": identity, "sourceCommits": source, "toolInputs": tool_inputs,
        "versionCode": code, "minSdk": min_sdk, "targetSdk": target_sdk, "abis": abis, "signerSha256": signer_sha256,
        "apk": {"name": names["apk"], "url": binary, "sha256": apk_sha256, "sizeBytes": size,
                "localBytesVerified": apk is not None},
        "manifest": {"name": manifest.name, "sha256": manifest_sha256},
        "metadata": {"name": metadata_name, "sha256": _sha256(folder / metadata_name)},
        "remainingChecks": [
            *([] if apk is not None else ["Verify the downloaded production APK against its pinned digest."]),
            "Review source dependencies and author the F-Droid build recipe using the pinned source and tools.",
            "Lint the recipe with fdroid lint and build the unsigned APK on the F-Droid buildserver.",
            "Verify upstream signature reuse and exact APK bytes with verify-rust-android-reproduction.",
            "Qualify an upgrade from a compatible build using the same production signer and a retained profile.",
        ],
    }, indent=2) + "\n", encoding="utf-8", newline="\n")
    return folder
