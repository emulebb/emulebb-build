"""Prepare and qualify an exact local OpenBSD ARM64 build through the shared Harness."""

import json
import os
from pathlib import Path
import re

from . import release_support as release
from .bsd_native_payload import checked_hash, fresh_destination
from .bsd_native_source import COMPANION_PINS, prepare_bsd_source_bundle
from .layout import WorkspaceLayout
from .process import get_python_invocation, run_native
from .release import _emulebb_rust_native_source_roots
from .release_candidate import _checked_checkout


def _selected(layout: WorkspaceLayout, *, builder_sha: str, rust_sha: str, harness_sha: str) -> dict[str, Path]:
    if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
        raise RuntimeError("OpenBSD ARM64 local qualification is unavailable in GitHub Actions")
    if not os.environ.get("EMULEBB_MECHANICAL_VOLUME_ROOT", "").strip():
        raise RuntimeError("Select the local guest volume with EMULEBB_MECHANICAL_VOLUME_ROOT")
    builder, rust, harness = layout.build_repo_root, layout.emulebb_rust_repo_root, layout.tests_repo_root
    workstreams = layout.emule_workspace_root / "workspaces" / "agents"
    if rust is None or not all(path.is_relative_to(workstreams) for path in (builder, rust, harness)):
        raise RuntimeError("Select a registered Builder, Rust and Harness workstream")
    if builder.resolve() != Path(__file__).resolve().parents[1]:
        raise RuntimeError("Run this command from the selected Builder checkout")
    return {
        "emulebbBuild": _checked_checkout(builder, builder_sha, "Local BSD Builder"),
        "emulebbRust": _checked_checkout(rust, rust_sha, "Local BSD Rust source"),
        "harness": _checked_checkout(harness, harness_sha, "Local BSD Harness"),
    }


def _harness(module: str, arguments: list[str | Path], root: Path) -> None:
    run_native(get_python_invocation().command(["-B", "-m", f"emule_test_harness.{module}", *arguments]),
               label="local OpenBSD ARM64 Harness", cwd=root)


def prepare_local_openbsd(
    layout: WorkspaceLayout, *, builder_sha: str, rust_sha: str, harness_sha: str, tooling_repo: Path,
    toolchain_inputs: tuple[Path, str], prepared_dir: Path, toolchain_iso: Path,
) -> None:
    assert layout.output_root is not None
    repositories = _selected(layout, builder_sha=builder_sha, rust_sha=rust_sha, harness_sha=harness_sha)
    harness = repositories.pop("harness")
    rust = repositories["emulebbRust"]
    authority, authority_sha = toolchain_inputs
    checked_hash(authority, authority_sha, "OpenBSD toolchain inputs")
    inputs = release._read(authority, expected_sha256=authority_sha)
    release._fields(inputs, {"schema": "emulebb.openbsd.native-toolchain-inputs/1", "status": "verified",
                             "platform": "openbsd-arm64"}, "OpenBSD local toolchain input receipt")
    if not inputs.get("buildPackages"):
        raise RuntimeError("OpenBSD ARM64 source qualification requires the signed build dependencies")
    prepared_dir = fresh_destination(layout.output_root, prepared_dir)
    volume = Path(os.environ["EMULEBB_MECHANICAL_VOLUME_ROOT"]).resolve(strict=True)
    toolchain_iso = toolchain_iso.absolute()
    if (not toolchain_iso.is_relative_to(volume) or toolchain_iso.exists()
            or toolchain_iso.resolve() != toolchain_iso):
        raise RuntimeError("Select a fresh OpenBSD ISO path on the selected mechanical volume")

    miniupnp, pcpnatpmp = _emulebb_rust_native_source_roots(layout)
    repositories.update(emulebbTooling=release._safe_path(layout.emule_workspace_root, tooling_repo),
                        emulebbMiniupnp=miniupnp, emulebbLibpcpnatpmp=pcpnatpmp)
    pins = release._read(rust / "tools/ci-toolchain.json")["inputs"]
    materials = {**{name: pins[key] for name, key in COMPANION_PINS.items()},
                 "emulebbBuild": builder_sha, "emulebbRust": rust_sha}
    source = prepare_bsd_source_bundle(
        repositories=repositories, expected_materials=materials, version=release._emulebb_rust_workspace_version(rust),
        channel="development", output_root=layout.output_root, destination=prepared_dir / "source",
    )
    archive = prepared_dir / "builder.tar"
    run_native(["git", "archive", "--format=tar", f"--output={archive}", builder_sha],
               label="archive exact local OpenBSD Builder", cwd=repositories["emulebbBuild"])
    bundle, manifest = source / "source-bundle.tar.gz", source / "source-bundle.json"
    receipt = prepared_dir / "toolchain-media.json"
    _harness("openbsd_toolchain_media", ["--inputs", authority, authority_sha,
        "--builder", archive, release._sha256(archive), "--source-bundle", bundle, release._sha256(bundle),
        "--source-manifest", manifest, release._sha256(manifest), "--output", toolchain_iso,
        "--receipt", receipt], harness)
    identity = prepared_dir / "local-inputs.json"
    with identity.open("x", encoding="utf-8") as stream:
        json.dump({"schema": "emulebb.openbsd.local-inputs/1", "builderSha": builder_sha,
                   "rustSha": rust_sha, "harnessSha": harness_sha, "mediaReceiptSha256": release._sha256(receipt)},
                  stream, indent=2)
        stream.write("\n")
    print(f"Prepared OpenBSD ARM64 inputs SHA-256: {release._sha256(identity)}")


def qualify_local_openbsd(
    layout: WorkspaceLayout, *, builder_sha: str, rust_sha: str, harness_sha: str, prepared_dir: Path,
    prepared_sha: str, toolchain_iso: Path, installed: tuple[Path, str],
    qemu: tuple[Path, str], qemu_img: tuple[Path, str], firmware_code: tuple[Path, str],
    firmware_vars: tuple[Path, str], report_dir: Path, package_cpus: int,
) -> None:
    assert layout.output_root is not None
    repositories = _selected(layout, builder_sha=builder_sha, rust_sha=rust_sha, harness_sha=harness_sha)
    prepared_dir = release._safe_path(layout.output_root, prepared_dir)
    identity = release._read(prepared_dir / "local-inputs.json", expected_sha256=prepared_sha)
    release._fields(identity, {"schema": "emulebb.openbsd.local-inputs/1", "builderSha": builder_sha,
                              "rustSha": rust_sha, "harnessSha": harness_sha}, "OpenBSD prepared inputs")
    receipt_path = prepared_dir / "toolchain-media.json"
    receipt_sha = checked_hash(receipt_path, identity.get("mediaReceiptSha256"), "Sealed OpenBSD toolchain receipt")
    receipt = release._read(receipt_path, expected_sha256=receipt_sha)
    release._fields(receipt, {"schema": "emulebb.openbsd.toolchain-media/1", "status": "sealed",
                             "platform": "openbsd-arm64", "sourceSha": rust_sha}, "OpenBSD local media receipt")
    volume = Path(os.environ["EMULEBB_MECHANICAL_VOLUME_ROOT"]).resolve(strict=True)
    if not toolchain_iso.resolve(strict=True).is_relative_to(volume):
        raise RuntimeError("Use the staged OpenBSD ISO on the selected mechanical volume")
    _harness("openbsd_installer", ["--architecture", "arm64", "--accelerator", "tcg", "--installed", *installed,
        "--qemu", *qemu, "--qemu-img", *qemu_img, "--firmware-code", *firmware_code, "--firmware-vars", *firmware_vars,
        "--with-toolchain", toolchain_iso, receipt["isoSha256"], receipt_path, receipt_sha,
        # Only the first boot prompt is timed. The native build waits for a guest result.
        "--report-dir", report_dir, "--package-cpus", str(package_cpus), "--deadline-seconds", "900",
        "--local-compile-progress"], repositories["harness"])


def _prebuilt_replay_inputs(output: Path, prepared_dir: Path, prepared_sha: str, *,
                            build_validation: tuple[Path, str], package_manifest_sha: str,
                            rust_sha: str, toolchain_sha: str) -> tuple[dict, list[str | Path]]:
    """Bind the original local native result and its retained sources for a prebuilt replay."""
    prepared = release._safe_path(output, prepared_dir)
    identity = release._read(prepared / "local-inputs.json", expected_sha256=prepared_sha)
    release._fields(identity, {"schema": "emulebb.openbsd.local-inputs/1", "rustSha": rust_sha}, "Original OpenBSD inputs")
    media = release._read(prepared / "toolchain-media.json", expected_sha256=identity["mediaReceiptSha256"])
    release._fields(media, {"schema": "emulebb.openbsd.toolchain-media/1", "status": "sealed", "platform": "openbsd-arm64",
                            "sourceSha": rust_sha, "inputsSha256": toolchain_sha}, "Original OpenBSD media")
    validation_path = release._safe_path(output, build_validation[0])
    checked_hash(validation_path, build_validation[1], "Original OpenBSD qualification")
    validation = release._read(validation_path, expected_sha256=build_validation[1])
    release._fields(validation, {"schema": "emulebb.openbsd.installed-first-boot/1", "status": "passed", "osVersion": "8.0",
                                  "architecture": "arm64", "accelerator": "tcg", "rootFilesystem": "ffs",
                                  "guestPowerDown": True, "publicationEligible": False}, "Original OpenBSD qualification")
    toolchain = release._object(validation.get("nativeToolchain"), "Original OpenBSD toolchain")
    release._fields(toolchain, {"inputsSha256": toolchain_sha, "mediaSha256": media["isoSha256"]}, "Original OpenBSD toolchain")
    build = release._object(validation.get("nativeBuild"), "Original OpenBSD build")
    release._fields(build, {"status": "passed", "sourceInputsSha256": media["sourceInputsSha256"],
                            "sourceBundleSha256": media["sourceBundleSha256"]}, "Original OpenBSD build")
    package = release._object(validation.get("nativePackage"), "Original OpenBSD package")
    version = media.get("version")
    if not isinstance(version, str) or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) is None:
        raise RuntimeError("Select a numbered OpenBSD development package")
    asset = f"emulebb-rust-v{version}-openbsd-arm64.tgz"
    release._fields(package, {"asset": asset, "packageInstalled": True, "installedVersionVerified": True,
                              "packageRemoved": True, "runtimeProfileRetained": True}, "Original OpenBSD package")

    package_path = validation_path.with_name(asset)
    package_sha = checked_hash(package_path, package["sha256"], "Exact OpenBSD package")
    manifest_path = package_path.with_name(asset + ".manifest.json")
    checked_hash(manifest_path, package_manifest_sha, "Exact OpenBSD package manifest")
    manifest = release._read(manifest_path, expected_sha256=package_manifest_sha)
    build_path = validation_path.with_name("native-build.json")
    build_sha = checked_hash(build_path, build["nativeBuildReceiptSha256"], "Original OpenBSD native build receipt")
    native = release._read(build_path, expected_sha256=build_sha)
    source_manifest = release._safe_path(output, prepared / "source/source-bundle.json")
    source_manifest_sha = checked_hash(source_manifest, native["sourceBundleManifestSha256"], "Retained OpenBSD source manifest")
    sources = release._read(source_manifest, expected_sha256=source_manifest_sha)
    source_bundle = release._safe_path(output, prepared / "source/source-bundle.tar.gz")
    bundle_sha = checked_hash(source_bundle, media["sourceBundleSha256"], "Retained OpenBSD source archive")

    common = {"platform": "openbsd-arm64", "channel": "development", "version": version,
              "target": "aarch64-unknown-openbsd", "sourceDirty": False, "osVersion": "8.0"}
    release._fields(native, dict(common, schema="emulebb.rust.openbsd-native-build/1", status="passed",
                                 sourceBundleSha256=bundle_sha), "Original OpenBSD native build receipt")
    release._fields(manifest, dict(common, schema="emulebb.rust.openbsd-native-package/1", asset=asset, sha256=package_sha,
                                   buildReceiptSha256=build_sha, source=native["source"]), "Exact OpenBSD package manifest")
    release._fields(sources, {"schema": "emulebb.rust.bsd-source-bundle/1", "status": "passed", "channel": "development",
                              "version": version, "sourceDirty": False, "source": native["source"]}, "Retained OpenBSD sources")
    if (native["source"]["emulebbRust"]["commit"] != rust_sha
            or native["source"]["emulebbBuild"]["commit"] != identity["builderSha"]
            or sources["bundle"]["sha256"] != bundle_sha
            or manifest["files"]["libexec/emulebb-rust/emulebb-rust"] != build["daemonSha256"]):
        raise RuntimeError("OpenBSD package, daemon and retained source provenance disagree")
    return validation, ["--replay-package", package_path, package_sha, "--replay-manifest", manifest_path, package_manifest_sha,
                        "--replay-build", build_path, build_sha, "--source-bundle", source_bundle, bundle_sha,
                        "--source-manifest", source_manifest, source_manifest_sha]


def replay_local_openbsd(
    layout: WorkspaceLayout, *, builder_sha: str, rust_sha: str, harness_sha: str, prepared_dir: Path,
    prepared_sha: str, toolchain_inputs: tuple[Path, str], toolchain_iso: Path,
    build_validation: tuple[Path, str], package_manifest_sha: str, installed: tuple[Path, str],
    qemu: tuple[Path, str], qemu_img: tuple[Path, str], firmware_code: tuple[Path, str],
    firmware_vars: tuple[Path, str], report_dir: Path,
) -> None:
    """Replay the exact OpenBSD ARM64 development package without recompiling it."""
    assert layout.output_root is not None
    repositories = _selected(layout, builder_sha=builder_sha, rust_sha=rust_sha, harness_sha=harness_sha)
    output = layout.output_root
    authority, authority_sha = toolchain_inputs
    checked_hash(release._safe_path(output, authority), authority_sha, "OpenBSD signed toolchain inputs")
    validation, replay_inputs = _prebuilt_replay_inputs(output, prepared_dir, prepared_sha,
        build_validation=build_validation, package_manifest_sha=package_manifest_sha, rust_sha=rust_sha, toolchain_sha=authority_sha)
    installed_path = release._safe_path(output, installed[0])
    checked_hash(installed_path, installed[1], "OpenBSD installed disk receipt")
    installed_proof = release._read(installed_path, expected_sha256=installed[1])
    release._fields(installed_proof, {"schema": "emulebb.openbsd.installed-disk/1", "status": "passed", "osVersion": "8.0",
                                      "architecture": "arm64", "diskSha256": validation["baseDiskSha256"],
                                      "qemuImgSha256": validation["qemuImgSha256"]}, "OpenBSD installed disk receipt")
    for key, pin in (("qemuSha256", qemu), ("qemuImgSha256", qemu_img), ("firmwareCodeSha256", firmware_code),
                     ("firmwareVarsSha256", firmware_vars)):
        release._fields(validation, {key: pin[1]}, "Original OpenBSD runner inputs")
        checked_hash(pin[0], pin[1], f"OpenBSD {key}")

    volume = Path(os.environ["EMULEBB_MECHANICAL_VOLUME_ROOT"]).resolve(strict=True)
    toolchain_iso = release._safe_path(volume, toolchain_iso)
    report_dir = fresh_destination(output, report_dir)
    receipt = fresh_destination(output, report_dir.with_name(report_dir.name + "-media.json"))
    if toolchain_iso.exists():
        raise RuntimeError("Select a fresh OpenBSD replay ISO path")
    harness = repositories["harness"]
    _harness("openbsd_toolchain_media", ["--inputs", authority, authority_sha, "--output", toolchain_iso,
                                         "--receipt", receipt, *replay_inputs], harness)
    media = release._read(receipt)
    release._fields(media, {"schema": "emulebb.openbsd.toolchain-media/1", "status": "sealed", "platform": "openbsd-arm64",
                            "inputsSha256": authority_sha}, "OpenBSD replay media")
    _harness("openbsd_installer", ["--architecture", "arm64", "--accelerator", "tcg", "--installed", *installed,
        "--qemu", *qemu, "--qemu-img", *qemu_img, "--firmware-code", *firmware_code, "--firmware-vars", *firmware_vars,
        "--with-toolchain", toolchain_iso, media["isoSha256"], receipt, release._sha256(receipt), "--report-dir", report_dir,
        "--deadline-seconds", "900"], harness)
    replay = release._read(report_dir / "validation.json")
    release._fields(replay, {"status": "passed", "guestPowerDown": True, "baseDiskSha256": validation["baseDiskSha256"],
                              "publicationEligible": False}, "Prebuilt OpenBSD replay")
    evidence = release._object(replay.get("nativePackageReplay"), "Prebuilt OpenBSD package")
    release._fields(evidence, {"sha256": validation["nativePackage"]["sha256"]}, "Prebuilt OpenBSD package")
