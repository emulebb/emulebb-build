"""Prepare and qualify an exact local OpenBSD ARM64 build through the shared Harness."""

import json
import os
from pathlib import Path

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
        "--report-dir", report_dir, "--package-cpus", str(package_cpus), "--deadline-seconds", "20700",
        "--local-compile-progress"], repositories["harness"])
