"""Stage F-Droid metadata from independently pinned release inputs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import yaml

from .android_apk import APK_PACKAGE_SCHEMA, APPLICATION_ID, MIN_SDK, UNIVERSAL_API28_ABIS, public_names
from .android_fdroid import FDROID_ABIS, RECIPE_APK, SOURCE_LIBRARIES, recipe_inputs
from .android_inputs import tool_inputs as android_tool_inputs
from .android_validation import MIN_API, TARGETS
from .fdroid_provision import provisioning_inputs
from .image_security import _material_commits
from .release import _sha256
from .release_candidate import HASH, _fields, _object, _positive, _read, _regular_artifact
from .rust_distribution import PRODUCT_HOMEPAGE, RELEASES, _candidate_directory


class _FdroidMetadataDumper(yaml.SafeDumper):
    """Indent sequence entries to match the F-Droid metadata linter."""

    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, indentless=False)


def _app_metadata() -> dict:
    return {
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
    }


def _write_metadata(path: Path, metadata: dict) -> dict:
    path.write_text(yaml.dump(metadata, Dumper=_FdroidMetadataDumper, sort_keys=False), encoding="utf-8", newline="\n")
    return {"name": path.name, "sha256": _sha256(path)}


def _source_build(pins: dict, version: str, version_code: int) -> dict:
    return {
        "versionName": version, "versionCode": version_code, "commit": pins["emulebbRust"], "subdir": "android",
        "srclibs": [f"{library}@{pins[name]}" for library, (name, _) in SOURCE_LIBRARIES.items()],
        # WHY: Cargo links host build scripts and procedural macros with cc;
        # the Android NDK compilers only cover the target libraries.
        "sudo": ["apt-get update", "apt-get install -y --no-install-recommends build-essential"],
        # WHY: fdroidserver adds these files before prebuild. Remove them
        # so the native assembler can verify the tree and stage its SDK.
        "prebuild": ["rm -f ../local.properties local.properties"],
        "build": [
            'PYTHONPATH="$$EmulebbBuild$$" "${FDROID_EMULEBB_PYTHON:-python3}" -B -m emule_workspace.android_fdroid'
            f' --source .. --rust-sha "$$COMMIT$$" --builder-sha {pins["emulebbBuild"]}'
            ' --miniupnp "$$EmulebbMiniupnp$$" --pcpnatpmp "$$EmulebbLibpcpnatpmp$$"'
            ' --version "$$VERSION$$" --version-code "$$VERCODE$$"'
            ' --tool-cache "${FDROID_EMULEBB_ANDROID_CACHE:?Supply the verified Android archive cache}"'
            ' --rust-toolchain "${FDROID_EMULEBB_RUST_TOOLCHAIN:?Supply the pinned Rust toolchain and Android target libraries}"'
        ],
        "output": RECIPE_APK,
    }


def _fdroid_metadata(pins: dict, version: str, code: int) -> dict:
    """Enabled source build, with the listing in upstream Fastlane and signing at F-Droid."""
    app = _app_metadata()
    build = _source_build(pins, version, code)
    return {
        "Categories": app["Categories"], "License": app["License"], "AuthorName": "eMuleBB",
        **{name: app[name] for name in ("WebSite", "SourceCode", "IssueTracker", "RepoType", "Repo")},
        "Builds": [{
            **{key: build[key] for key in ("versionName", "versionCode", "commit", "subdir")},
            "sudo": [
                "apt-get update",
                "apt-get install -y --no-install-recommends build-essential ca-certificates "
                "git python3 rustup unzip xz-utils",
            ],
            "output": RECIPE_APK, "srclibs": build["srclibs"], "prebuild": build["prebuild"][0],
            "build": (
                'PYTHONPATH="$$EmulebbBuild$$" /usr/bin/python3 -B -m emule_workspace.fdroid_provision'
                f' --source .. --rust-sha "$$COMMIT$$" --builder-sha {pins["emulebbBuild"]}'
                ' --miniupnp "$$EmulebbMiniupnp$$" --pcpnatpmp "$$EmulebbLibpcpnatpmp$$"'
                ' --version "$$VERSION$$" --version-code "$$VERCODE$$"'
            ),
        }],
        # All four immutable source pins must be reviewed together on every update.
        "AutoUpdateMode": "None", "UpdateCheckMode": "None",
        "CurrentVersion": version, "CurrentVersionCode": code,
    }


def _write_source_libraries(folder: Path) -> dict:
    library_dir = folder / "srclibs"
    library_dir.mkdir()
    return {
        library: _write_metadata(library_dir / f"{library}.yml", {
            "RepoType": "git", "Repo": f"https://github.com/emulebb/{repo}.git",
        })
        for library, (_, repo) in SOURCE_LIBRARIES.items()
    }


def prepare_fdroid_candidate(output: Path, manifest: Path, version: str, *, manifest_sha256: str,
                             apk_sha256: str, signer_sha256: str, apk: Path | None = None,
                             source_checkout: Path | None = None) -> Path:
    """Stage the signed APK identity and optionally its exact disabled source recipe."""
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
    build = {"versionName": version, "versionCode": code, "commit": source["emulebbRust"], "subdir": "android"}
    if source_checkout is not None:
        if apk is None:
            raise ValueError("The complete F-Droid draft requires the verified local production APK.")
        pins, tools = recipe_inputs(source_checkout.resolve(strict=True), source["emulebbRust"],
                                   source["emulebbBuild"], version, code)
        _fields(source, pins, "Production APK source pins")
        if tool_inputs != android_tool_inputs():
            raise ValueError("F-Droid recipe Android tool inputs differ from the published APK.")
        build = _source_build(pins, version, code)
    build.update(binary=binary, disable="Pending F-Droid source build and upstream signer reproduction")
    folder = _candidate_directory(output, version, "fdroid")
    metadata_name = f"{APPLICATION_ID}.yml"
    metadata_path = folder / metadata_name
    recipe_receipt = {}
    if source_checkout is not None:
        metadata_path = folder / "metadata" / metadata_name
        metadata_path.parent.mkdir()
        recipe_receipt = {"tools": tools, "sourceLibraries": _write_source_libraries(folder)}
    metadata = _app_metadata() | {
        "AllowedAPKSigningKeys": [signer_sha256],
        "Builds": [build],
        "AutoUpdateMode": "None", "UpdateCheckMode": "None",
    }
    metadata_receipt = _write_metadata(metadata_path, metadata)
    if source_checkout is not None:
        metadata_receipt["path"] = metadata_path.relative_to(folder).as_posix()
    (folder / "candidate.json").write_text(json.dumps({
        "schema": "emulebb.android.fdroid-candidate/1", "status": "disabled-draft", "origin": "local-development",
        "publicationEligible": False,
        "applicationId": APPLICATION_ID, "buildIdentity": identity, "sourceCommits": source, "toolInputs": tool_inputs,
        "versionCode": code, "minSdk": min_sdk, "targetSdk": target_sdk, "abis": abis, "signerSha256": signer_sha256,
        "apk": {"name": names["apk"], "url": binary, "sha256": apk_sha256, "sizeBytes": size,
                "localBytesVerified": apk is not None},
        "manifest": {"name": manifest.name, "sha256": manifest_sha256},
        "metadata": metadata_receipt, **recipe_receipt,
        "remainingChecks": [
            *([] if apk is not None else ["Verify the downloaded production APK against its pinned digest."]),
            *([] if source_checkout is not None else [
                "Stage the F-Droid source build recipe from the exact published source and tools.",
            ]),
            "Lint the recipe with fdroid lint and build the unsigned APK on the F-Droid buildserver.",
            "Verify upstream signature reuse and exact APK bytes with verify-rust-android-reproduction.",
            "Qualify an upgrade from a compatible build using the same production signer and a retained profile.",
        ],
    }, indent=2) + "\n", encoding="utf-8", newline="\n")
    return folder


def prepare_fdroid_source_recipe(
    output: Path, source: Path, version: str, *, version_code: int, rust_sha: str, builder_sha: str,
    fdroid_signing: bool = False,
) -> Path:
    """Stage a pinned source recipe independently of any signed APK."""
    pins, tools = recipe_inputs(
        source.resolve(strict=True), rust_sha, builder_sha, version, version_code, fdroid_signing=fdroid_signing,
    )
    if fdroid_signing:
        inputs = provisioning_inputs(tools)
        app = _fdroid_metadata(pins, version, version_code)
    else:
        inputs = {
            "FDROID_EMULEBB_PYTHON": "Pinned Python interpreter with Builder dependencies",
            "FDROID_EMULEBB_ANDROID_CACHE": "Checksum-keyed cache staged by the maintained Android input downloader",
            "FDROID_EMULEBB_RUST_TOOLCHAIN": "Exact rustup sysroot with the maintained Android targets installed",
            "PATH": "Exact Node and npm versions from the selected source",
        }
        app = _app_metadata() | {
            "Builds": [_source_build(pins, version, version_code) | {
                "disable": "Unsigned buildserver rehearsal. Pending verified upstream signer reproduction.",
            }],
            "AutoUpdateMode": "None", "UpdateCheckMode": "None",
        }
    folder = _candidate_directory(output, version, "fdroid-source-build")
    metadata_dir = folder / "metadata"
    metadata_dir.mkdir()
    libraries = _write_source_libraries(folder)
    metadata = _write_metadata(metadata_dir / f"{APPLICATION_ID}.yml", app)
    (folder / "recipe.json").write_text(json.dumps({
        "schema": "emulebb.android.fdroid-source-recipe/1", "publicationEligible": False,
        "status": "source-rehearsal" if fdroid_signing else "disabled-draft",
        "applicationId": APPLICATION_ID, "version": version, "versionCode": version_code,
        "sourceCommits": pins, "sourceLibraries": libraries, "metadata": metadata, "tools": tools,
        "androidToolInputs": android_tool_inputs(), "buildserverInputs": inputs,
        **({"signing": "fdroid", "abis": list(FDROID_ABIS)} if fdroid_signing else {}),
    }, indent=2) + "\n", encoding="utf-8", newline="\n")
    return folder


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage a pinned F-Droid source-build recipe for rehearsal.")
    parser.add_argument("--fdroid-signing", action="store_true",
                        help="Prepare the unsigned ARM64 recipe for F-Droid signing")
    for path in ("output", "source"):
        parser.add_argument(f"--{path}", type=Path, required=True)
    for value in ("version", "rust-sha", "builder-sha"):
        parser.add_argument(f"--{value}", required=True)
    parser.add_argument("--version-code", type=int, required=True)
    print(prepare_fdroid_source_recipe(**vars(parser.parse_args())))


if __name__ == "__main__":
    main()
