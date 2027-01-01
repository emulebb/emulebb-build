"""Release package orchestration."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .build import (
    APP_EXE_NAME,
    DIAGNOSTICS_APP_EXE_NAME,
    app_property_overrides,
    build_emulebb_rust_client,
    ensure_app_dependency_artifacts,
    rust_client_target,
    staged_emulebb_rust_root,
    verify_app_control_flow_guard,
    wsl_path,
    with_trailing_separator,
)
from .artifact_names import utc_run_id
from .build_state import BuildSession
from .config import (
    EmulebbRustPackageOptions,
    ReleasePackageOptions,
    WorkspaceOptions,
)
from .git import git_output, repo_branch, repo_head, repo_status_lines
from .layout import AppVariant, WorkspaceLayout
from .msbuild import env_override, invoke_msbuild_project
from .python_runtime import download_verified
from .release_support import (
    _assert_emulebb_rust_version_matches as _assert_emulebb_rust_version_matches,
    _emulebb_rust_artifact_origin as _emulebb_rust_artifact_origin,
    _emulebb_rust_workspace_version as _emulebb_rust_workspace_version,
    _sha256 as _sha256,
    _sha256sums_text as _sha256sums_text,
    _stage_emulebb_rust_bootstrap as _stage_emulebb_rust_bootstrap,
    _write_sha256sums as _write_sha256sums,
)
from .rust_release_version import (
    RUST_NIGHTLY_VERSION_PATTERN,
    STABLE_VERSION_PATTERN,
    matches_rust_nightly as matches_rust_nightly,
    rust_nightly_version as rust_nightly_version,
)

PE_MACHINES = {"x64": 0x8664, "ARM64": 0xAA64, "x86": 0x014C}
APPIMAGE_RUNTIME_CONFIG = Path(__file__).parent / "release_assets/appimage/type2-runtime.json"
STARTUP_DIAGNOSTICS_BINARY_MARKERS = (
    b"emulebb-diagnostics-startup.trace.json",
    "emulebb-diagnostics-startup.trace.json".encode("utf-16le"),
)
PACKET_DIAGNOSTICS_BINARY_MARKERS = (
    b"ed2k_client_udp",
    "ed2k_client_udp".encode("utf-16le"),
)
UPLOAD_SLOT_DIAGNOSTICS_BINARY_MARKERS = (
    b"emulebb-diagnostics-upload-slot.log",
    "emulebb-diagnostics-upload-slot.log".encode("utf-16le"),
)
DOWNLOAD_SLOT_DIAGNOSTICS_BINARY_MARKERS = (
    b"emulebb-diagnostics-download-slot.log",
    "emulebb-diagnostics-download-slot.log".encode("utf-16le"),
)
BAD_PEER_DIAGNOSTICS_BINARY_MARKERS = (
    b"emulebb-diagnostics-bad-peer.log",
    "emulebb-diagnostics-bad-peer.log".encode("utf-16le"),
)
KAD_DIAGNOSTICS_BINARY_MARKERS = (
    b"emulebb-diagnostics-kad.log",
    "emulebb-diagnostics-kad.log".encode("utf-16le"),
)
RELEASE_THIRD_PARTY_COMPONENTS = (
    ("Crypto++", "Boost-1.0"),
    ("id3lib", "LGPL-2.0-only"),
    ("miniupnpc", "BSD-3-Clause"),
    ("libpcpnatpmp", "NOASSERTION"),
    ("ResizableLib", "Artistic-2.0"),
    ("zlib", "Zlib"),
    ("Mbed TLS / TF-PSA-Crypto", "Apache-2.0 OR GPL-2.0-or-later"),
    ("nlohmann/json", "MIT"),
)
RELEASE_VERSION_PATTERN = re.compile(r"\d+\.\d+\.\d+(?:-(?:(?:rc|beta)\.\d+|nightly\.\d{8}\.[0-9a-f]{7,40}))?")
RELEASE_VERSION_FORMAT = (
    "MAJOR.MINOR.PATCH[-rc.N|-beta.N|-nightly.YYYYMMDD.gSHA"
    "|-beta.N.nightly.YYYYMMDD.gSHA]"
)
SIGNING_CERT_SHA1_ENV = "EMULEBB_RELEASE_SIGN_CERT_SHA1"
SIGNING_CERT_PATH_ENV = "EMULEBB_RELEASE_SIGN_CERT_PATH"
SIGNING_CERT_PASSWORD_ENV = "EMULEBB_RELEASE_SIGN_CERT_PASSWORD"
SIGNING_TIMESTAMP_URL_ENV = "EMULEBB_RELEASE_SIGN_TIMESTAMP_URL"
SIGNTOOL_PATH_ENV = "EMULEBB_SIGNTOOL"
DEFAULT_SIGNING_TIMESTAMP_URL = "http://timestamp.digicert.com"
EMULEBB_RUNTIME_SCRIPT_PATHS = (
    "scripts/Bootstrap-eMuleBBSuite.ps1",
    "scripts/Import-SuiteAppManifest.ps1",
    "scripts/Install-eMuleBBSuite.ps1",
    "scripts/Repair-Firewall.ps1",
    "scripts/Set-DefenderExclusions.ps1",
    "scripts/Enable-LongPaths.ps1",
    "scripts/Register-Prowlarr.ps1",
    "scripts/Register-ArrStack.ps1",
    "scripts/Initialize-Suite.ps1",
    "scripts/Start-eMuleBB.ps1",
    "scripts/Start-Suite.ps1",
    "scripts/Stop-Suite.ps1",
    "scripts/Get-SuiteStatus.ps1",
    "scripts/Get-SuiteInfo.ps1",
    "scripts/Repair-Suite.ps1",
)
EMULEBB_CONFIG_ASSET_PATHS = (
    "config/suite-apps.json",
    "config/suite-languages.json",
)
EMULEBB_AUTOMATION_EXAMPLE_PATHS = (
    "automation/README.md",
    "automation/Import-eMuleBBRestExample.ps1",
    "automation/Get-eMuleBBStatus.ps1",
    "automation/Set-eMuleBBLimits.ps1",
    "automation/Search-eMuleBB.ps1",
    "automation/Download-ReleaseGroup.ps1",
)
EMULEBB_SKIN_ASSET_PATHS = (
    "skins/emulebb-slate.eMuleSkin.ini",
    "skins/emulebb-graphite.eMuleSkin.ini",
    "skins/emulebb-midnight.eMuleSkin.ini",
    "skins/emulebb-steel.eMuleSkin.ini",
    "skins/emulebb-moss.eMuleSkin.ini",
    "skins/emulebb-daylight-soft.eMuleSkin.ini",
    "skins/emulebb-retro-teal.eMuleSkin.ini",
    "skins/emulebb-phosphor-green.eMuleSkin.ini",
    "skins/emulebb-slate.eMuleToolbar.kad02.bmp",
    "skins/emulebb-graphite.eMuleToolbar.kad02.bmp",
    "skins/emulebb-midnight.eMuleToolbar.kad02.bmp",
    "skins/emulebb-steel.eMuleToolbar.kad02.bmp",
    "skins/emulebb-moss.eMuleToolbar.kad02.bmp",
    "skins/emulebb-daylight-soft.eMuleToolbar.kad02.bmp",
    "skins/emulebb-retro-teal.eMuleToolbar.kad02.bmp",
    "skins/emulebb-phosphor-green.eMuleToolbar.kad02.bmp",
)
EMULEBB_RUNTIME_ASSET_PATHS = (*EMULEBB_RUNTIME_SCRIPT_PATHS, *EMULEBB_CONFIG_ASSET_PATHS, *EMULEBB_SKIN_ASSET_PATHS)
EMULEBB_AUTOMATION_EXAMPLE_ASSET_ROOT_NAME = "emulebb_automation_examples"
EMULEBB_RUST_PACKAGE_ROOT_NAME = "emulebb-rust"
EMULEBB_RUST_PACKAGE_REQUIRED_WEBUI_ENTRY = f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/webui/index.html"


@dataclass(frozen=True)
class ReleasePackageFlavorSpec:
    """Build and artifact naming policy for one eMuleBB package flavor."""

    name: str
    asset_suffix: str
    enable_startup_diagnostics: bool
    enable_packet_diagnostics: bool
    enable_upload_slot_diagnostics: bool
    enable_download_slot_diagnostics: bool
    enable_bad_peer_diagnostics: bool
    enable_kad_diagnostics: bool
    executable_name: str
    diagnostic_features: tuple[str, ...] = ()


RELEASE_PACKAGE_FLAVORS = (
    ReleasePackageFlavorSpec(
        name="standard",
        asset_suffix="",
        enable_startup_diagnostics=False,
        enable_packet_diagnostics=False,
        enable_upload_slot_diagnostics=False,
        enable_download_slot_diagnostics=False,
        enable_bad_peer_diagnostics=False,
        enable_kad_diagnostics=False,
        executable_name=APP_EXE_NAME,
    ),
    ReleasePackageFlavorSpec(
        name="diagnostics",
        asset_suffix="-diagnostics",
        enable_startup_diagnostics=True,
        enable_packet_diagnostics=True,
        enable_upload_slot_diagnostics=True,
        enable_download_slot_diagnostics=True,
        enable_bad_peer_diagnostics=True,
        enable_kad_diagnostics=True,
        executable_name=DIAGNOSTICS_APP_EXE_NAME,
        diagnostic_features=(
            "bad-peer-diagnostics",
            "download-slot-diagnostics",
            "kad-diagnostics",
            "packet-diagnostics",
            "startup-diagnostics",
            "upload-slot-diagnostics",
        ),
    ),
)
EMULEBB_PACKAGE_ROOT_NAME = "eMuleBB"
EMULEBB_RELEASE_ASSET_ROOT_NAME = "emulebb"




def create_emulebb_rust_package(
    layout: WorkspaceLayout,
    workspace_options: WorkspaceOptions,
    package_options: EmulebbRustPackageOptions,
) -> None:
    """Builds or reuses the staged Rust runtime and creates native release assets."""

    if workspace_options.configuration != "Release":
        raise RuntimeError("package emulebb-rust requires --config Release.")
    target = rust_client_target(workspace_options.platform, target_os=package_options.target_os)
    if os.environ.get("GITHUB_ACTIONS") == "true" and package_options.skip_build:
        raise RuntimeError("GitHub Rust packages require a fresh build; staged local binaries cannot be promoted")
    if not _is_release_version(package_options.release_version):
        raise RuntimeError(
            f"Rust release version must use {RELEASE_VERSION_FORMAT} format: {package_options.release_version}"
        )
    rust_root = layout.emulebb_rust_repo_root
    if rust_root is None or not rust_root.is_dir():
        raise RuntimeError("package emulebb-rust requires repos/emulebb-rust in the workspace manifest.")
    _assert_emulebb_rust_version_matches(rust_root, package_options.release_version)
    if package_options.stable_rehearsal and (
        package_options.skip_build or package_options.target_os != "windows"
        or os.environ.get("GITHUB_ACTIONS") == "true"
        or not STABLE_VERSION_PATTERN.fullmatch(package_options.release_version)
    ):
        raise RuntimeError("Stable rehearsal requires a fresh local Windows build at a numbered Cargo version")
    provenance = _emulebb_rust_package_provenance(layout, rust_root,
        **({"prepared_image_receipt": package_options.prepared_image_receipt} if package_options.prepared_image_receipt else {}))

    if not package_options.skip_build:
        release_environment = None
        nightly = RUST_NIGHTLY_VERSION_PATTERN.fullmatch(package_options.release_version)
        if package_options.target_os == "windows" and (nightly is not None or package_options.stable_rehearsal):
            source = provenance["source"]["emulebbRust"]["commit"]
            if nightly is not None and not source.startswith(nightly["source"]):
                raise RuntimeError("Windows Nightly version does not identify the current Rust source")
            release_environment = {
                "EMULEBB_RELEASE_VERSION": package_options.release_version,
                "EMULEBB_RELEASE_CHANNEL": "nightly" if nightly else "stable",
                "EMULEBB_SOURCE_REVISION": source,
            }
        session = BuildSession(
            layout=layout,
            options=workspace_options,
            command_name="package emulebb-rust",
            clean=package_options.clean,
            stamp=utc_run_id(),
        )
        try:
            build_emulebb_rust_client(
                session,
                clean=package_options.clean,
                diagnostics=False,
                target_os=package_options.target_os,
                release_environment=release_environment,
            )
        finally:
            session.write_recap()

    if package_options.target_os == "linux":
        _create_emulebb_rust_linux_packages(layout, workspace_options, package_options, rust_root, provenance)
        return
    if package_options.target_os == "macos":
        _create_emulebb_rust_macos_package(layout, workspace_options, package_options, rust_root, provenance)
        return

    release_root = _emulebb_rust_release_root(layout, package_options.release_version)
    arch = workspace_options.platform.lower()
    staging_root = release_root / "staging" / f"windows-{arch}"
    package_root = staging_root / EMULEBB_RUST_PACKAGE_ROOT_NAME
    zip_path = release_root / f"emulebb-rust-v{package_options.release_version}-windows-{arch}.zip"
    manifest_path = zip_path.with_name(f"{zip_path.name}.manifest.json")
    sbom_path = release_root / f"emulebb-rust-v{package_options.release_version}-windows-{arch}.sbom.spdx.json"
    sums_path = release_root / "SHA256SUMS"
    for path_to_check in (release_root, staging_root, package_root, zip_path, manifest_path, sbom_path, sums_path):
        _assert_path_under_root(path_to_check, release_root, "emulebb-rust package path")

    if staging_root.exists():
        shutil.rmtree(staging_root)
    package_root.mkdir(parents=True, exist_ok=True)
    staged_bin = staged_emulebb_rust_root(layout, target) / "bin"
    from .rust_runtime_stage import stage_root as registered_stage_root, verify_stage
    if registered_stage_root(layout, target) is not None:
        verify_stage(layout, target=target)
    exe_source = staged_bin / "emulebb-rust.exe"
    webui_source = staged_bin / "webui"
    if not exe_source.is_file():
        raise RuntimeError(f"Cannot package missing staged emulebb-rust executable: {exe_source}")
    if not (webui_source / "index.html").is_file():
        raise RuntimeError(f"Cannot package missing staged emulebb-rust WebUI: {webui_source / 'index.html'}")
    _assert_pe_machine(exe_source, workspace_options.platform)
    shutil.copy2(exe_source, package_root / "emulebb-rust.exe")
    shutil.copytree(webui_source, package_root / "webui")
    _stage_emulebb_rust_bootstrap(rust_root, package_root)
    _copy_package_file(rust_root / "LICENSE", package_root, Path("LICENSE"))
    _copy_package_file(
        layout.tooling_repo_root / "docs" / "products" / "emulebb-rust" / "RELEASE-SCOPE.md",
        package_root,
        Path("RELEASE-SCOPE.md"),
    )
    _write_emulebb_rust_readme(package_root, package_options.release_version, arch)
    _write_emulebb_rust_sbom(
        layout=layout,
        rust_root=rust_root,
        package_root=package_root,
        release_root=release_root,
        asset_name=zip_path.name,
        version=package_options.release_version,
        arch=arch,
    )

    if zip_path.exists():
        zip_path.unlink()
    release_root.mkdir(parents=True, exist_ok=True)
    _write_zip(staging_root, package_root, zip_path)
    _assert_emulebb_rust_package_contents(zip_path, workspace_options.platform)

    zip_hash = _sha256(zip_path)
    exe_hash = _sha256(package_root / "emulebb-rust.exe")
    package_file_hashes = _zip_entry_hashes(zip_path)
    shutil.copy2(package_root / "SBOM.spdx.json", sbom_path)
    sbom_hash = _sha256(sbom_path)
    _assert_emulebb_rust_package_provenance(layout, rust_root, provenance,
        **({"prepared_image_receipt": package_options.prepared_image_receipt} if package_options.prepared_image_receipt else {}))
    manifest = _build_emulebb_rust_manifest(
        layout=layout,
        rust_root=rust_root,
        workspace_options=workspace_options,
        package_options=package_options,
        zip_path=zip_path,
        release_root=release_root,
        zip_hash=zip_hash,
        sbom_path=sbom_path,
        sbom_hash=sbom_hash,
        exe_hash=exe_hash,
        package_file_hashes=package_file_hashes,
        provenance=provenance,
    )
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    _write_sha256sums(sums_path, (zip_path, manifest_path, sbom_path))
    print(f"eMuleBB Rust package: {zip_path}")
    print(f"eMuleBB Rust manifest: {manifest_path}")
    print(f"eMuleBB Rust SBOM: {sbom_path}")
    print(f"SHA256: {zip_hash}")


def _create_emulebb_rust_linux_packages(
    layout: WorkspaceLayout,
    workspace_options: WorkspaceOptions,
    package_options: EmulebbRustPackageOptions,
    rust_root: Path,
    provenance: dict[str, object],
) -> None:
    """Creates selected unsigned native-architecture Linux beta assets."""

    requested_formats = set(package_options.linux_formats)
    if not requested_formats:
        raise RuntimeError("Linux packaging requires at least one package format.")
    want_deb = "deb" in requested_formats
    want_appimage = "appimage" in requested_formats
    want_rpm = "rpm" in requested_formats

    release_root = _emulebb_rust_release_root(layout, package_options.release_version)
    deb_arch, image_arch = ("amd64", "x86_64") if workspace_options.platform == "x64" else ("arm64", "aarch64")
    staging_root = release_root / "staging" / f"linux-{image_arch}"
    deb_root = staging_root / "deb"
    appdir = staging_root / "AppDir"
    deb_path = release_root / f"emulebb-rust-v{package_options.release_version}-linux-{deb_arch}.deb"
    appimage_path = release_root / f"emulebb-rust-v{package_options.release_version}-linux-{image_arch}.AppImage"
    rpm_path = release_root / f"emulebb-rust-v{package_options.release_version}-linux-{image_arch}.rpm"
    sboms = {asset: asset.with_name(asset.name + ".sbom.spdx.json")
             for selected, asset in ((want_deb, deb_path), (want_appimage, appimage_path), (want_rpm, rpm_path)) if selected}
    sums_path = release_root / "SHA256SUMS"
    for path in (release_root, staging_root, deb_root, appdir, deb_path, appimage_path, rpm_path, *sboms.values(), sums_path):
        _assert_path_under_root(path, release_root, "emulebb-rust Linux package path")

    if staging_root.exists():
        shutil.rmtree(staging_root)
    release_root.mkdir(parents=True, exist_ok=True)
    target = rust_client_target(workspace_options.platform, target_os="linux")
    staged_bin = staged_emulebb_rust_root(layout, target) / "bin"
    from .rust_runtime_stage import stage_root as registered_stage_root, verify_stage
    if registered_stage_root(layout, target) is not None:
        verify_stage(layout, target=target)
    executable = staged_bin / "emulebb-rust"
    webui = staged_bin / "webui"
    if not executable.is_file():
        raise RuntimeError(f"Cannot package missing staged Linux emulebb-rust executable: {executable}")
    if not (webui / "index.html").is_file():
        raise RuntimeError(f"Cannot package missing staged emulebb-rust WebUI: {webui / 'index.html'}")

    _stage_emulebb_rust_linux_tree(
        destination=deb_root / "usr",
        executable=executable,
        webui=webui,
        rust_root=rust_root,
        tooling_root=layout.tooling_repo_root,
        version=package_options.release_version,
        arch=image_arch,
    )
    dependencies = (
        _emulebb_rust_deb_dependencies(executable, staging_root / "shlibdeps")
        if want_deb else None
    )
    if want_deb:
        _write_emulebb_rust_deb_control(
            deb_root, version=package_options.release_version, arch=deb_arch, dependencies=dependencies
        )

    shutil.copytree(deb_root / "usr", appdir / "usr")
    (appdir / "AppRun").write_text(
        "#!/bin/sh\nHERE=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\n"
        "exec \"$HERE/usr/lib/emulebb-rust/launch\" \"$HERE/usr/lib/emulebb-rust/emulebb-rust\" \"$@\"\n",
        encoding="utf-8",
        newline="\n",
    )
    desktop_name = "io.github.emulebb.emulebb-rust.desktop"
    shutil.copy2(appdir / "usr/share/applications" / desktop_name, appdir / desktop_name)
    # appimagetool 1.9.1 derives this suffix from the root desktop filename.
    # Rename, rather than duplicate, the component in the AppImage tree.
    metainfo = appdir / "usr/share/metainfo/io.github.emulebb.emulebb-rust.metainfo.xml"
    metainfo.rename(metainfo.with_name("io.github.emulebb.emulebb-rust.appdata.xml"))
    shutil.copy2(appdir / "usr/share/icons/hicolor/256x256/apps/emulebb-rust.png", appdir / "emulebb-rust.png")
    for executable_path in (
        deb_root / "usr" / "bin" / "emulebb-rust",
        deb_root / "usr" / "bin" / "emulebb-rust-launch",
        deb_root / "usr" / "lib" / "emulebb-rust" / "emulebb-rust",
        deb_root / "usr" / "lib" / "emulebb-rust" / "launch",
        appdir / "AppRun",
        appdir / "usr" / "bin" / "emulebb-rust",
        appdir / "usr" / "bin" / "emulebb-rust-launch",
        appdir / "usr" / "lib" / "emulebb-rust" / "emulebb-rust",
        appdir / "usr" / "lib" / "emulebb-rust" / "launch",
    ):
        executable_path.chmod(0o755)

    runtime_path, runtime_info = (None, None)
    if want_appimage:
        runtime_path, runtime_info = _emulebb_rust_appimage_runtime(layout.output_root, image_arch)
        notices = appdir / "usr/share/doc/emulebb-rust/licenses"
        notices.mkdir(parents=True, exist_ok=True)
        shutil.copy2(Path(__file__).parent / "release_assets/appimage/type2-runtime-LICENSE",
                     notices / "appimage-type2-runtime-LICENSE")
    if want_rpm:
        rpm_root = staging_root / "rpm"
        shutil.copytree(deb_root / "usr", rpm_root / "usr")
    for selected, asset, tree in (
        (want_deb, deb_path, deb_root), (want_appimage, appimage_path, appdir),
        (want_rpm, rpm_path, staging_root / "rpm"),
    ):
        if not selected:
            continue
        components = () if asset != appimage_path else (_component_spdx_package(
            name="AppImage type2-runtime", declared_license="NOASSERTION",
            version=runtime_info["version"], download_location=runtime_info["url"],
            checksums=[{"algorithm": "SHA256", "checksumValue": runtime_info["sha256"]}],
            comment=f"Official runtime binary; source commit {runtime_info['sourceRevision']}. "
                    "MIT runtime with statically linked third-party libraries; see appimage-type2-runtime-LICENSE. "
                    "Upstream does not publish versions of all bundled libraries.",
        ),)
        _write_emulebb_rust_linux_sbom(
            layout=layout, rust_root=rust_root, package_root=tree, release_root=release_root,
            asset_name=asset.name, version=package_options.release_version, arch=image_arch,
            extra_components=components,
        )
        shutil.copy2(tree / "SBOM.spdx.json", sboms[asset])
        if asset != appimage_path:
            (tree / "SBOM.spdx.json").replace(tree / "usr/share/doc/emulebb-rust/SBOM.spdx.json")

    appimagetool = (
        shutil.which("appimagetool") or os.environ.get("APPIMAGETOOL", "").strip()
        if want_appimage
        else ""
    )
    if want_appimage and not appimagetool:
        raise RuntimeError("Linux AppImage packaging requires appimagetool on PATH or APPIMAGETOOL.")
    # Package from the host's native temporary filesystem. WSL DrvFS mounts can
    # report every path as 0777 and ignore chmod, which would otherwise leak
    # writable/executable modes into both Linux artifacts.
    with tempfile.TemporaryDirectory(prefix="emulebb-rust-linux-package-") as native_temp:
        native_root = Path(native_temp)
        native_deb_root = native_root / "deb"
        if want_deb:
            shutil.copytree(deb_root, native_deb_root)
            _normalize_emulebb_rust_linux_modes(native_deb_root, is_appdir=False)
            _validate_emulebb_rust_linux_metadata(native_deb_root)
            _build_emulebb_rust_deb(native_deb_root, deb_path)
        if want_rpm:
            from .rust_distribution import build_rpm

            native_rpm_root = native_root / "rpm"
            shutil.copytree(rpm_root, native_rpm_root)
            _normalize_emulebb_rust_linux_modes(native_rpm_root, is_appdir=False)
            _validate_emulebb_rust_linux_metadata(native_rpm_root)
            rpm_dependencies = build_rpm(
                native_rpm_root, rpm_path, version=package_options.release_version, arch=image_arch,
            )
        if want_appimage:
            native_appdir = native_root / "AppDir"
            shutil.copytree(appdir, native_appdir)
            _normalize_emulebb_rust_linux_modes(native_appdir, is_appdir=True)
            _validate_emulebb_rust_linux_metadata(native_appdir)
            _run_packaging_tool(
                (appimagetool, "--runtime-file", str(runtime_path), str(native_appdir), str(appimage_path)),
                "appimagetool",
            )
            _verify_appimage_launcher(appimage_path, runtime_path, runtime_info["sha256"])

    assets = tuple(
        path
        for selected, path in ((want_deb, deb_path), (want_appimage, appimage_path), (want_rpm, rpm_path))
        if selected
    )
    _assert_emulebb_rust_package_provenance(layout, rust_root, provenance,
        **({"prepared_image_receipt": package_options.prepared_image_receipt} if package_options.prepared_image_receipt else {}))
    manifests: list[Path] = []
    for asset in assets:
        sbom_path = sboms[asset]
        manifest_path = asset.with_name(f"{asset.name}.manifest.json")
        manifest = {
            **provenance,
            "package": "emulebb-rust",
            "version": package_options.release_version,
            "baseVersion": _emulebb_rust_workspace_version(rust_root),
            "tag": f"rust-v{package_options.release_version}",
            "platform": f"linux-{image_arch}",
            "configuration": workspace_options.configuration,
            "signed": False,
            "builtUtc": datetime.now(timezone.utc).isoformat(),
            "asset": asset.name,
            "sha256": _sha256(asset),
            "executable": "/usr/lib/emulebb-rust/emulebb-rust",
            "webuiRoot": "/usr/lib/emulebb-rust/webui",
            "sbom": sbom_path.name,
            "sbomSha256": _sha256(sbom_path),
        }
        if asset == deb_path:
            manifest["runtimeDependencies"] = dependencies
        elif asset == rpm_path:
            manifest["runtimeDependencies"] = rpm_dependencies
        else:
            manifest["appImageRuntime"] = runtime_info
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
        manifests.append(manifest_path)
    _write_sha256sums(sums_path, (*assets, *manifests, *sboms.values()))
    if want_deb:
        print(f"eMuleBB Rust DEB: {deb_path}")
    if want_appimage:
        print(f"eMuleBB Rust AppImage: {appimage_path}")
    if want_rpm:
        print(f"eMuleBB Rust RPM: {rpm_path}")
    for sbom_path in sboms.values():
        print(f"eMuleBB Rust SBOM: {sbom_path}")


def _desktop_profile_arguments(*, macos: bool) -> str:
    """Select the documented launcher profile independently of the shell cwd."""
    # WHY: installations may be read-only. Never turn a relative environment
    # setting into a different implicit identity for each working directory.
    if macos:
        selection = (
            '  case "$HOME" in\n'
            '    /*) config_home="$HOME/Library/Application Support" ;;\n'
            '    *) echo "An absolute HOME or --profile is required" >&2; exit 2 ;;\n'
            '  esac\n'
        )
    else:
        selection = (
            '  case "$XDG_CONFIG_HOME" in\n'
            '    /*) config_home="$XDG_CONFIG_HOME" ;;\n'
            '    *)\n'
            '      if [ -n "$XDG_CONFIG_HOME" ]; then echo "Ignoring relative XDG_CONFIG_HOME" >&2; fi\n'
            '      case "$HOME" in\n'
            '        /*) config_home="$HOME/.config" ;;\n'
            '        *) echo "An absolute XDG_CONFIG_HOME, HOME or --profile is required" >&2; exit 2 ;;\n'
            '      esac ;;\n'
            '  esac\n'
        )
    return (
        'profile_set=0\nfor arg in "$@"; do\n'
        '  case "$arg" in --profile|--profile=*) profile_set=1;; esac\ndone\n'
        'if [ "$profile_set" = 0 ]; then\n'
        + selection
        + '  set -- --profile "$config_home/emulebb-rust" "$@"\nfi\n'
    )


def _create_emulebb_rust_macos_package(
    layout: WorkspaceLayout,
    workspace_options: WorkspaceOptions,
    package_options: EmulebbRustPackageOptions,
    rust_root: Path,
    provenance: dict[str, object],
) -> None:
    """Creates an unsigned app-in-DMG from the staged native macOS runtime."""

    if sys.platform != "darwin":
        raise RuntimeError("macOS DMG packaging requires a native macOS runner.")
    arch = workspace_options.platform.lower()
    version = package_options.release_version
    release_root = _emulebb_rust_release_root(layout, version)
    stage_root = release_root / "staging" / f"macos-{arch}"
    app_root = stage_root / "eMuleBB Rust.app"
    contents = app_root / "Contents"
    macos_root = contents / "MacOS"
    resources = contents / "Resources"
    dmg = release_root / f"emulebb-rust-v{version}-macos-{arch}.dmg"
    manifest_path = release_root / f"{dmg.name}.manifest.json"
    sbom_path = release_root / f"{dmg.name}.sbom.spdx.json"
    sums_path = release_root / "SHA256SUMS"
    for path in (stage_root, app_root, dmg, manifest_path, sbom_path, sums_path):
        _assert_path_under_root(path, release_root, "emulebb-rust macOS package path")
    target = rust_client_target(workspace_options.platform, target_os="macos")
    staged_bin = staged_emulebb_rust_root(layout, target) / "bin"
    from .rust_runtime_stage import stage_root as registered_stage_root, verify_stage
    if registered_stage_root(layout, target) is not None:
        verify_stage(layout, target=target)
    executable = staged_bin / "emulebb-rust"
    webui = staged_bin / "webui"
    if not executable.is_file() or not (webui / "index.html").is_file():
        raise RuntimeError("macOS package requires the staged daemon and WebUI.")
    if stage_root.exists():
        shutil.rmtree(stage_root)
    macos_root.mkdir(parents=True)
    resources.mkdir(parents=True)
    shutil.copy2(executable, macos_root / "emulebb-rust")
    shutil.copytree(webui, macos_root / "webui")
    _stage_emulebb_rust_bootstrap(rust_root, macos_root)
    shutil.copy2(rust_root / "LICENSE", resources / "LICENSE")
    shutil.copy2(layout.tooling_repo_root / "docs" / "products" / "emulebb-rust" / "RELEASE-SCOPE.md", resources)
    (resources / "README.md").write_text(
        f"# eMuleBB Rust {version}\n\nUnsigned macOS {arch} package. Open the app to start the daemon and browser WebUI. "
        "The app is not notarized; approve its first launch in macOS Privacy & Security. "
        "Open http://127.0.0.1:20017/ and enter change_me_123change_me_123change_me_123. "
        "The app launcher explicitly passes --profile ~/Library/Application Support/emulebb-rust/; direct daemon execution defaults to the executable directory. "
        "Replace the shared starter key before exposing the API outside this computer. "
        "Quit the app to stop its daemon.\n",
        encoding="utf-8",
        newline="\n",
    )
    (macos_root / "launch").write_text(
        '#!/bin/sh\nHERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
        + _desktop_profile_arguments(macos=True)
        + '"$HERE/emulebb-rust" "$@" &\nPID=$!\n'
        'trap \'kill -TERM "$PID" 2>/dev/null || true\' INT TERM HUP\n'
        'if command -v open >/dev/null 2>&1; then\n'
        '  (for i in 1 2 3 4 5 6 7 8 9 10; do\n'
        '    kill -0 "$PID" 2>/dev/null || exit 0\n'
        '    if /usr/bin/curl --silent --max-time 1 --output /dev/null http://127.0.0.1:20017/; then\n'
        '      /usr/bin/open http://127.0.0.1:20017/\n'
        '      exit 0\n'
        '    fi\n'
        '    sleep 1\n'
        '  done) &\n'
        'fi\n'
        'wait "$PID"\n',
        encoding="utf-8",
        newline="\n",
    )
    (macos_root / "launch").chmod(0o755)
    (macos_root / "emulebb-rust").chmod(0o755)
    with (contents / "Info.plist").open("wb") as stream:
        plistlib.dump({
            "CFBundleName": "eMuleBB Rust",
            "CFBundleDisplayName": "eMuleBB Rust",
            "CFBundleIdentifier": "org.emulebb.rust",
            "CFBundleVersion": version.split("-", 1)[0],
            "CFBundleShortVersionString": version.split("-", 1)[0],
            "CFBundleExecutable": "launch",
            "CFBundlePackageType": "APPL",
            "LSMinimumSystemVersion": "12.0",
        }, stream)
    document = _build_spdx_sbom(
        name=f"eMuleBB Rust {version} macOS {arch} package",
        namespace=f"https://github.com/emulebb/emulebb-rust/releases/download/rust-v{version}/{dmg.name}.sbom",
        package_name=f"emulebb-rust-{version}-macos-{arch}",
        package_version=version,
        package_license="GPL-2.0-only",
        package_comment=f"Unsigned macOS {arch} beta app and embedded WebUI.",
        package_root=app_root,
        release_root=release_root,
        components=_emulebb_rust_sbom_components(layout, rust_root),
    )
    sbom_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
    _write_emulebb_rust_dmg(app_root, dmg)
    _assert_emulebb_rust_package_provenance(layout, rust_root, provenance,
        **({"prepared_image_receipt": package_options.prepared_image_receipt} if package_options.prepared_image_receipt else {}))
    manifest_path.write_text(json.dumps({
        **provenance,
        "package": "emulebb-rust",
        "version": version,
        "baseVersion": _emulebb_rust_workspace_version(rust_root),
        "tag": f"rust-v{version}",
        "platform": f"macos-{arch}",
        "signed": False,
        "notarized": False,
        "asset": dmg.name,
        "sha256": _sha256(dmg),
        "sbom": sbom_path.name,
        "sbomSha256": _sha256(sbom_path),
    }, indent=2) + "\n", encoding="utf-8", newline="\n")
    _write_sha256sums(sums_path, (dmg, manifest_path, sbom_path))
    print(f"eMuleBB Rust DMG: {dmg}")


def _write_emulebb_rust_dmg(app_root: Path, dmg: Path) -> None:
    """Create a compressed native or Universal2 disk image from the finished app."""
    # WHY: hdiutil can underestimate the writable image even with ample host
    # space. Budget filesystem overhead before compression for every architecture.
    mib = 1024 * 1024
    payload_bytes = sum(path.stat().st_size for path in app_root.rglob("*") if path.is_file())
    image_mib = (payload_bytes + mib - 1) // mib + 64
    print(f"DMG payload={payload_bytes} bytes, image={image_mib} MiB, "
          f"output volume free={shutil.disk_usage(dmg.parent).free} bytes", file=sys.stderr, flush=True)
    command = ("hdiutil", "create", "-volname", "eMuleBB Rust", "-srcfolder", str(app_root),
               "-ov", "-format", "UDZO", "-size", f"{image_mib}m", str(dmg))
    for delay in (2, 5, 0):
        try:
            _run_packaging_tool(command, "hdiutil")
            return
        except RuntimeError as error:
            if not delay or not str(error).endswith("hdiutil: create failed - Resource busy"):
                raise
            print(f"hdiutil create reported Resource busy; retrying in {delay}s", file=sys.stderr, flush=True)
            time.sleep(delay)


def _write_emulebb_rust_portable_archive(stage: Path, archive: Path) -> None:
    """@brief Write portable bundle modes explicitly, independent of DrvFS permissions."""
    with tarfile.open(archive, "w:zst") as bundle:
        for path in [stage, *sorted(stage.rglob("*"))]:
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise RuntimeError("Portable packages cannot contain links or special files")
            info = bundle.gettarinfo(str(path), path.relative_to(stage.parent).as_posix())
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if path.is_dir() or path.name in {
                "emulebb-rust", "emulebb-profile-init", "run-developer.sh",
            } else 0o644
            # WHY: --profile . also writes identities and metadata beside the
            # executable; private TOML mode alone cannot protect those files.
            if path == stage:
                info.mode = 0o700
            if path.name == "emulebb-rust-settings.toml":
                info.mode = 0o600
            if path.is_file():
                with path.open("rb") as source:
                    bundle.addfile(info, source)
            else:
                bundle.addfile(info)


def _stage_portable_payload(
    layout: WorkspaceLayout, *, rust_root: Path, stage: Path, executable: Path, webui: Path,
) -> None:
    """Stage the daemon, WebUI, bootstrap, and notices shared by portable archives."""
    stage.mkdir(parents=True)
    shutil.copy2(executable, stage / "emulebb-rust")
    shutil.copytree(webui, stage / "webui")
    shutil.copy2(rust_root / "LICENSE", stage / "LICENSE")
    _stage_emulebb_rust_bootstrap(rust_root, stage)
    miniupnp, pcpnatpmp = _emulebb_rust_native_source_roots(layout)
    notices = stage / "licenses"
    notices.mkdir()
    shutil.copy2(miniupnp / "miniupnpc/LICENSE", notices / "MiniUPnPc-LICENSE")
    shutil.copy2(pcpnatpmp / "COPYING", notices / "libpcpnatpmp-COPYING")
    shutil.copy2(layout.tooling_repo_root / "docs/products/emulebb-rust/RELEASE-SCOPE.md", stage / "RELEASE-SCOPE.md")


def _stage_emulebb_rust_linux_portable(
    layout: WorkspaceLayout, *, rust_root: Path, stage: Path, executable: Path,
    webui: Path, version: str, architecture: str, libc: str,
) -> None:
    """Stage the Linux portable archive layout, including its profile initializer."""
    if not (webui / "index.html").is_file():
        raise RuntimeError("Linux portable packaging requires built WebUI assets")
    _stage_portable_payload(layout, rust_root=rust_root, stage=stage, executable=executable, webui=webui)
    shutil.copy2(executable.with_name("emulebb-profile-init"), stage / "emulebb-profile-init")
    (stage / "README.txt").write_text(
        f"eMuleBB Rust {version}, Linux {architecture} {libc}.\n"
        "Run ./emulebb-rust: its executable directory is the default profile, independent of the shell working directory.\n"
        "Use --profile <writable-directory> to select another profile; relative paths use the shell working directory.\n"
        "Open http://127.0.0.1:20017/ and enter change_me_123change_me_123change_me_123.\n"
        "Replace the shared starter key before exposing the API outside this computer.\n"
        "The adjacent webui directory is required.\n"
        "Linux kernel and CPU requirements still apply; TLS requires system CA certificates.\n", encoding="utf-8")


def _stage_emulebb_rust_linux_tree(
    *,
    destination: Path,
    executable: Path,
    webui: Path,
    rust_root: Path,
    tooling_root: Path,
    version: str,
    arch: str,
) -> None:
    """Stages the common Linux filesystem tree used by DEB and AppImage."""

    lib_root = destination / "lib" / "emulebb-rust"
    doc_root = destination / "share" / "doc" / "emulebb-rust"
    bin_root = destination / "bin"
    lib_root.mkdir(parents=True)
    doc_root.mkdir(parents=True)
    bin_root.mkdir(parents=True)
    shutil.copy2(executable, lib_root / "emulebb-rust")
    initializer = lib_root / "emulebb-profile-init"
    shutil.copy2(executable.with_name("emulebb-profile-init"), initializer)
    initializer.chmod(0o755)
    shutil.copytree(webui, lib_root / "webui")
    _stage_emulebb_rust_bootstrap(rust_root, lib_root)
    shutil.copy2(rust_root / "LICENSE", doc_root)
    shutil.copy2(tooling_root / "docs" / "products" / "emulebb-rust" / "RELEASE-SCOPE.md", doc_root)
    (doc_root / "README.md").write_text(
        f"# eMuleBB Rust {version}\n\nUnsigned Linux {arch} package.\n"
        "The command-line daemon defaults to its executable directory; installed CLI users must pass a writable `--profile <profile-dir>`. "
        "The daemon serves the packaged WebUI beside its binary. "
        "Open http://127.0.0.1:20017/ and enter change_me_123change_me_123change_me_123. "
        "The desktop launcher uses the emulebb-rust directory under an absolute $XDG_CONFIG_HOME or ~/.config. Pass --profile to override it. "
        "Replace the shared starter key before exposing the API outside this computer.\n",
        encoding="utf-8",
        newline="\n",
    )
    (bin_root / "emulebb-rust").write_text(
        '#!/bin/sh\nexec /usr/lib/emulebb-rust/emulebb-rust "$@"\n',
        encoding="utf-8",
        newline="\n",
    )
    (bin_root / "emulebb-rust-launch").write_text(
        '#!/bin/sh\nexec /usr/lib/emulebb-rust/launch /usr/lib/emulebb-rust/emulebb-rust "$@"\n',
        encoding="utf-8",
        newline="\n",
    )
    stage_linux_appstream(destination, rust_root, version)
    # WHY: install the same approved raster set for desktop lookup and AppImage
    # extraction; a desktop Icon name alone leaves Debian launchers unbranded.
    for size in (16, 24, 32, 48, 64, 128, 256, 512):
        icon_root = destination / "share" / "icons" / "hicolor" / f"{size}x{size}" / "apps"
        icon_root.mkdir(parents=True)
        shutil.copy2(rust_root / "resources" / "icons" / f"donkey-{size}.png", icon_root / "emulebb-rust.png")
    (lib_root / "launch").write_text(
        '#!/bin/sh\nBIN="$1"\nshift\n'
        + _desktop_profile_arguments(macos=False)
        + '"$BIN" "$@" &\nPID=$!\n'
        'trap \'kill -TERM "$PID" 2>/dev/null || true\' INT TERM HUP\n'
        'if command -v xdg-open >/dev/null 2>&1; then\n'
        '  (for i in 1 2 3 4 5 6 7 8 9 10; do\n'
        '    kill -0 "$PID" 2>/dev/null || exit 0\n'
        '    if command -v curl >/dev/null 2>&1 && curl --silent --max-time 1 --output /dev/null http://127.0.0.1:20017/; then\n'
        '      xdg-open http://127.0.0.1:20017/ >/dev/null 2>&1\n'
        '      exit 0\n'
        '    fi\n'
        '    sleep 1\n'
        '  done) &\n'
        'fi\n'
        'wait "$PID"\n',
        encoding="utf-8",
        newline="\n",
    )


def stage_linux_appstream(destination: Path, rust_root: Path, version: str) -> None:
    """Stage the desktop entry and exact release metainfo under a package's usr directory."""
    assets = Path(__file__).parent / "release_assets" / "rust_linux"
    applications = destination / "share" / "applications"
    metainfo = destination / "share" / "metainfo"
    applications.mkdir(parents=True)
    metainfo.mkdir(parents=True)
    desktop = assets / "io.github.emulebb.emulebb-rust.desktop"
    template = assets / "io.github.emulebb.emulebb-rust.metainfo.xml"
    shutil.copy2(desktop, applications)
    _write_emulebb_rust_metainfo(template, metainfo / template.name, rust_root, version)


def _write_emulebb_rust_metainfo(template: Path, destination: Path, rust_root: Path, version: str) -> None:
    """Include the packaged version in AppStream alongside existing release history."""
    document = ET.parse(template)
    history = document.find("releases")
    if history is None:
        raise RuntimeError("Linux metadata template is missing AppStream release history")
    if any(entry.get("version") == version for entry in history):
        shutil.copy2(template, destination)
        return
    source_time = int(git_output(rust_root, "show", "-s", "--format=%ct", "HEAD"))
    source_date = datetime.fromtimestamp(source_time, timezone.utc).date().isoformat()
    release_type = "stable" if STABLE_VERSION_PATTERN.fullmatch(version) else "development"
    if release_type == "stable":
        # WHY: AppStream ranks a hyphen suffix above the bare version.
        # Preserve the prior release and its tag URL using AppStream's prerelease sort marker.
        for previous in history:
            core, separator, suffix = previous.get("version", "").partition("-")
            if previous.get("type") == "development" and separator and core == version:
                previous.set("version", f"{core}~{suffix}")
    entry = ET.Element("release", {"type": release_type, "version": version, "date": source_date})
    ET.SubElement(entry, "url", {"type": "details"}).text = (
        f"https://github.com/emulebb/emulebb-rust/releases/tag/rust-v{version}"
    )
    history.insert(0, entry)
    history[:] = sorted(history, key=lambda item: item.get("date", ""), reverse=True)
    ET.indent(document, space="  ")
    document.write(destination, encoding="UTF-8", xml_declaration=True)


def _normalize_emulebb_rust_linux_modes(root: Path, *, is_appdir: bool) -> None:
    """Applies release-safe modes on a native Linux package staging tree."""

    root.chmod(0o755)
    for path in root.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    (root / "usr/lib/emulebb-rust/emulebb-rust-settings.toml").chmod(0o600)
    executable_paths = [
        root / "usr" / "bin" / "emulebb-rust",
        root / "usr" / "bin" / "emulebb-rust-launch",
        root / "usr" / "lib" / "emulebb-rust" / "emulebb-rust",
        root / "usr" / "lib" / "emulebb-rust" / "emulebb-profile-init",
        root / "usr" / "lib" / "emulebb-rust" / "launch",
    ]
    if is_appdir:
        executable_paths.append(root / "AppRun")
    for path in executable_paths:
        path.chmod(0o755)


def _write_emulebb_rust_linux_sbom(
    *,
    layout: WorkspaceLayout,
    rust_root: Path,
    package_root: Path,
    release_root: Path,
    asset_name: str,
    version: str,
    arch: str,
    extra_components: tuple[dict[str, object], ...] = (),
) -> None:
    sbom_path = package_root / "SBOM.spdx.json"
    document = _build_spdx_sbom(
        name=f"eMuleBB Rust {version} Linux {arch} package",
        namespace=f"https://github.com/emulebb/emulebb-rust/releases/download/rust-v{version}/{asset_name}.sbom",
        package_name=f"emulebb-rust-{version}-linux-{arch}",
        package_version=version,
        package_license="GPL-2.0-only",
        package_comment=f"Unsigned Linux {arch} package for the headless Rust daemon and embedded WebUI.",
        package_root=package_root,
        release_root=release_root,
        components=[*_emulebb_rust_sbom_components(layout, rust_root), *extra_components],
    )
    sbom_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")


def _emulebb_rust_appimage_runtime(output: Path, arch: str) -> tuple[Path, dict[str, str]]:
    """Select an explicit official runtime instead of appimagetool's latest download."""
    config = json.loads(APPIMAGE_RUNTIME_CONFIG.read_text(encoding="utf-8"))
    version, revision = config["version"], config["sourceRevision"]
    if arch not in {"x86_64", "aarch64"}:
        raise RuntimeError(f"Unsupported AppImage runtime architecture: {arch}")
    expected = config["sha256"][arch]
    if (re.fullmatch(r"[0-9]{8}", version) is None
            or re.fullmatch(r"[0-9a-f]{40}", revision) is None
            or re.fullmatch(r"[0-9a-f]{64}", expected) is None):
        raise RuntimeError("AppImage runtime requires reviewed release, source and SHA-256 pins")
    destination = output / "tools/appimage/type2-runtime" / version / f"runtime-{arch}"
    _assert_path_under_root(destination, output, "AppImage runtime")
    if destination.is_symlink():
        raise RuntimeError("AppImage runtime must be a regular owned tool file")
    url = f"https://github.com/AppImage/type2-runtime/releases/download/{version}/runtime-{arch}"
    download_verified(url, destination, expected)
    with destination.open("rb") as stream:
        header = stream.read(20)
    machine = 62 if arch == "x86_64" else 183
    if len(header) != 20 or header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != machine:
        raise RuntimeError("AppImage runtime must be a 64-bit ELF for the selected architecture")
    return destination, {"version": version, "sourceRevision": revision, "architecture": arch,
                         "sha256": expected, "url": url}


def _verify_appimage_launcher(image: Path, runtime: Path, expected_sha256: str) -> None:
    """Bind the launcher actually packaged to the runtime declared in the SBOM."""
    if _sha256(runtime) != expected_sha256:
        raise RuntimeError("AppImage runtime changed during packaging")
    try:
        sections = subprocess.check_output(
            ("readelf", "--wide", "--section-headers", str(runtime)), text=True, stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise RuntimeError("AppImage launcher verification requires readelf on the pinned runtime") from error

    # appimagetool writes the image digest into this one section. Derive its
    # position from the verified input, never from the output under test.
    fields = re.findall(
        r"^\s*\[\s*\d+\]\s+\.digest_md5\s+PROGBITS\s+[\da-fA-F]+\s+([\da-fA-F]+)\s+([\da-fA-F]+)\s",
        sections, re.MULTILINE,
    )
    if len(fields) != 1:
        raise RuntimeError("AppImage runtime must have one .digest_md5 section")
    offset, size = (int(value, 16) for value in fields[0])
    length = runtime.stat().st_size
    if size != 16 or offset + size > length:
        raise RuntimeError("AppImage runtime has an invalid .digest_md5 section")
    with image.open("rb") as stream:
        launcher = bytearray(stream.read(length))
        if len(launcher) != length or stream.read(4) != b"hsqs":
            raise RuntimeError("AppImage launcher must be followed by a SquashFS payload")
    launcher[offset:offset + size] = bytes(size)
    if hashlib.sha256(launcher).hexdigest() != expected_sha256:
        raise RuntimeError("AppImage launcher does not match the pinned runtime")


def _validate_emulebb_rust_linux_metadata(root: Path) -> None:
    """Require real validators for the installed desktop entry and one component."""
    component = "io.github.emulebb.emulebb-rust"
    desktop = root / "usr/share/applications" / f"{component}.desktop"
    metainfo = root / "usr/share/metainfo"
    if not desktop.is_file() or sum((metainfo / f"{component}.{suffix}.xml").is_file()
                                    for suffix in ("metainfo", "appdata")) != 1:
        raise RuntimeError("Linux packaging requires one coherent desktop/AppStream component")
    if sys.platform == "win32":
        wsl = shutil.which("wsl.exe")
        if not wsl:
            raise RuntimeError("Linux metadata validation requires WSL with desktop-file-utils and appstream")
        _run_packaging_tool((wsl, "--", "desktop-file-validate", wsl_path(desktop)), "desktop-file-validate")
        _run_packaging_tool((wsl, "--", "appstreamcli", "validate-tree", "--no-net", wsl_path(root)),
                            "AppStream tree validation")
        return
    validator = shutil.which("desktop-file-validate")
    appstream = shutil.which("appstreamcli")
    if not validator or not appstream:
        raise RuntimeError("Linux metadata validation requires desktop-file-utils and appstream")
    _run_packaging_tool((validator, str(desktop)), "desktop-file-validate")
    _run_packaging_tool((appstream, "validate-tree", "--no-net", str(root)), "AppStream tree validation")


def _run_packaging_tool(command: tuple[str, ...], label: str) -> None:
    completed = subprocess.run(command, check=False, text=True, capture_output=True)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(f"{label} failed with exit code {completed.returncode}: {detail}")


_DEB_SHLIBS_CONTROL = (
    "Source: emulebb-rust\nSection: net\nPriority: optional\n"
    "Maintainer: eMuleBB project <noreply@github.com>\n\n"
    "Package: emulebb-rust\nArchitecture: any\nDescription: Headless eMuleBB Rust daemon\n"
)


def _deb_shlibdeps_command(daemon: str, initializer: str) -> tuple[str, ...]:
    # Resolve both ELFs together so Debian combines symbol versions and deduplicates packages.
    return ("dpkg-shlibdeps", "-O", f"-e{daemon}", f"-e{initializer}")


def _emulebb_rust_deb_dependencies(executable: Path, scratch: Path) -> str:
    """Read actual ELF dependencies from Debian's symbol database, failing closed."""
    control = scratch / "debian/control"
    control.parent.mkdir(parents=True, exist_ok=True)
    control.write_text(_DEB_SHLIBS_CONTROL, encoding="ascii", newline="\n")
    initializer = executable.with_name("emulebb-profile-init")
    if os.name == "nt":
        command = ("wsl.exe", "--cd", wsl_path(scratch), "--",
                   *_deb_shlibdeps_command(wsl_path(executable), wsl_path(initializer)))
    else:
        command = _deb_shlibdeps_command(str(executable.resolve()), str(initializer.resolve()))
    completed = subprocess.run(command, cwd=scratch, check=False, capture_output=True, text=True)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(f"dpkg-shlibdeps failed with exit code {completed.returncode}: {detail}")
    return _parse_deb_dependencies(completed.stdout)


def _parse_deb_dependencies(output: str) -> str:
    lines = output.splitlines()
    if len(lines) != 1 or not lines[0].startswith("shlibs:Depends="):
        raise RuntimeError("dpkg-shlibdeps must emit exactly one shlibs:Depends field")
    dependencies = lines[0].removeprefix("shlibs:Depends=")
    # WHY: Debian owns dependency resolution; only validate the single control field
    # here so unexpected tool output cannot introduce additional control fields.
    if not dependencies.strip() or re.fullmatch(r"[a-zA-Z0-9.+:()<> =,|~\-]+", dependencies) is None:
        raise RuntimeError("dpkg-shlibdeps emitted an invalid dependency control field")
    return dependencies if _has_deb_ca_dependency(dependencies) else f"{dependencies}, ca-certificates"


def _has_deb_ca_dependency(dependencies: str) -> bool:
    # A fallback alternative would allow installation without the system trust bundle.
    return any(clause.strip() == "ca-certificates" for clause in dependencies.split(","))


def _write_emulebb_rust_deb_control(root: Path, *, version: str, arch: str, dependencies: str) -> None:
    """Stage the common DEB identity for native and container-based packaging."""
    if not isinstance(dependencies, str) or not dependencies or "\n" in dependencies or "\r" in dependencies:
        raise RuntimeError("DEB packaging requires a nonempty runtime dependency control field")
    if not _has_deb_ca_dependency(dependencies):
        raise RuntimeError("DEB packaging requires a direct ca-certificates dependency")
    control = root / "DEBIAN"
    control.mkdir(parents=True)
    lines = ["Package: emulebb-rust", f"Version: {version}", "Section: net", "Priority: optional",
             f"Architecture: {arch}", "Maintainer: eMuleBB project <noreply@github.com>"]
    lines.append(f"Depends: {dependencies}")
    lines.extend(("Description: Headless eMuleBB Rust daemon with embedded WebUI", ""))
    (control / "control").write_text("\n".join(lines), encoding="utf-8", newline="\n")


def _build_emulebb_rust_deb(source: Path, destination: Path) -> None:
    if os.name == "nt":
        wsl_source = wsl_path(source)
        wsl_destination = wsl_path(destination)
        package_root = f"/tmp/emulebb-rust-deb-{uuid.uuid4().hex}"
        quoted_root = shlex.quote(package_root)
        script = "\n".join(
            (
                "set -eu",
                f"rm -rf {quoted_root}",
                f"mkdir -m 0755 {quoted_root}",
                f"trap 'rm -rf {quoted_root}' EXIT",
                f"cp -a {shlex.quote(wsl_source)}/. {quoted_root}/",
                f"find {quoted_root} -type d -exec chmod 0755 {{}} +",
                f"find {quoted_root} -type f -exec chmod 0644 {{}} +",
                f"chmod 0600 {quoted_root}/usr/lib/emulebb-rust/emulebb-rust-settings.toml",
                f"chmod 0755 {quoted_root}/usr/bin/emulebb-rust",
                f"chmod 0755 {quoted_root}/usr/bin/emulebb-rust-launch",
                f"chmod 0755 {quoted_root}/usr/lib/emulebb-rust/emulebb-rust",
                f"chmod 0755 {quoted_root}/usr/lib/emulebb-rust/emulebb-profile-init",
                f"chmod 0755 {quoted_root}/usr/lib/emulebb-rust/launch",
                "dpkg-deb --build --root-owner-group "
                f"{quoted_root} {shlex.quote(wsl_destination)}",
            )
        )
        command = (
            "wsl.exe",
            "--",
            "bash",
            "-lc",
            script,
        )
    else:
        command = (
            "dpkg-deb",
            "--build",
            "--root-owner-group",
            str(source),
            str(destination),
        )
    _run_packaging_tool(command, "dpkg-deb")



def _package_repo_provenance(repo_path: Path) -> dict[str, str]:
    """Returns compact git provenance (commit, branch, remote) for a fork checkout."""

    try:
        branch = repo_branch(repo_path)
    except Exception:
        branch = ""
    return {
        "commit": _git_value(repo_path, "rev-parse", "HEAD"),
        "branch": branch,
        "remote": _git_value(repo_path, "config", "--get", "remote.origin.url"),
    }


def _emulebb_rust_release_root(layout: WorkspaceLayout, release_version: str) -> Path:
    """Returns the Rust release artifact root for one version."""

    return layout.output_release_root / f"rust-v{release_version}"


def release_asset_manifest_schemas(version: str, platform_profile: str, *,
                                   channel: str | None = None) -> dict[str, str]:
    """Select the required manifest schema by its canonical release asset name."""
    from .platform_profiles import package_layout

    schemas = {name: "emulebb.rust.package/2"
               for names in package_layout(version, platform_profile).values() for name in names}
    nightly = RUST_NIGHTLY_VERSION_PATTERN.fullmatch(version) is not None
    if channel == "stable" and (STABLE_VERSION_PATTERN.fullmatch(version) is None or platform_profile != "full"):
        raise RuntimeError("Stable release assembly requires a numbered version and the full platform profile")
    if channel == "nightly" and not nightly:
        raise RuntimeError("Nightly release assembly requires a source-bound Rust Nightly version")
    if nightly or channel == "stable":
        from . import android_package

        if platform_profile != "full":
            raise RuntimeError("Nightly release assembly requires the full platform profile")
        schemas.update({android_package.names(version, abi)["archive"]: android_package.NATIVE_PACKAGE_SCHEMA
                        for abi in android_package.TARGETS})
    return schemas


def assemble_emulebb_rust_release_assets(assets_dir: Path, version: str, *,
                                       platform_profile: str = "full", channel: str | None = None) -> Path:
    """Verify packaged assets and checksum the final flat public evidence set."""

    if not _is_release_version(version):
        raise RuntimeError(f"Invalid Rust release version: {version}")
    assets_dir = assets_dir.resolve()
    if not assets_dir.is_dir():
        raise RuntimeError(f"Rust release assets directory does not exist: {assets_dir}")
    entries = tuple(assets_dir.iterdir())
    if any(path.is_symlink() or not path.is_file() for path in entries):
        raise RuntimeError("Rust release assembly requires only regular files in a flat evidence directory")
    if any(path.name.endswith("-candidate-manifest.json") for path in entries):
        raise RuntimeError("Rust release assembly requires a fresh evidence directory without candidate manifests")
    hosted = _emulebb_rust_artifact_origin()["origin"] == "github-actions"
    for name, schema in release_asset_manifest_schemas(version, platform_profile, channel=channel).items():
        payload = assets_dir / name
        manifest = assets_dir / f"{name}.manifest.json"
        if not payload.is_file() or not manifest.is_file():
            raise RuntimeError(f"Rust release asset or manifest is missing: {name}")
        data = json.loads(manifest.read_text(encoding="utf-8"))
        if (data.get("schema") != schema or data.get("sourceDirty") is not False
                or data.get("version") != version or data.get("asset") != name or data.get("sha256") != _sha256(payload)):
            raise RuntimeError(f"Rust release asset provenance mismatch: {name}")
        if hosted:
            _assert_emulebb_rust_hosted_artifact(data)
        sbom_name = data.get("sbom")
        if not isinstance(sbom_name, str) or Path(sbom_name).name != sbom_name:
            raise RuntimeError(f"Rust release SBOM path is invalid: {name}")
        sbom = assets_dir / sbom_name
        if not sbom.is_file() or data.get("sbomSha256") != _sha256(sbom):
            raise RuntimeError(f"Rust release SBOM mismatch: {name}")
    sums = assets_dir / "SHA256SUMS"
    # WHY: computing this before smoke/image evidence arrives leaves publication
    # inputs outside the inventory. Call only after assembling all public files.
    _write_sha256sums(sums, tuple(sorted((path for path in entries if path != sums), key=lambda path: path.name)))
    return sums


def build_emulebb_rust_image_ci(
    *,
    rust_root: Path,
    output_root: Path,
    assets_dir: Path,
    version: str,
    package_builder_sha: str,
    control_rust_root: Path | None = None,
    variant: str = "debian",
    use_ci_image_mirrors: bool = False,
) -> Path:
    """Build the verified candidate archive; GitHub owns all publication."""
    from .rust_images import build_image

    return build_image(rust_root=rust_root, output_root=output_root, assets_dir=assets_dir,
                       version=version, image=f"ghcr.io/emulebb/emulebb-rust:{version}-{variant}",
                       control_rust_root=control_rust_root, variant=variant, package_builder_sha=package_builder_sha,
                       **({"use_ci_image_mirrors": True} if use_ci_image_mirrors else {}))


def build_emulebb_rust_image_local(
    *,
    rust_root: Path,
    output_root: Path,
    assets_dir: Path,
    version: str,
    image: str,
    wsl_distro: str,
    architectures: tuple[str, ...] = ("amd64", "arm64"),
    variant: str = "debian",
) -> Path:
    """Build an inventoried local OCI archive through Linux or WSL Docker."""
    from .rust_images import build_image

    _assert_emulebb_rust_version_matches(rust_root, version)
    if not re.fullmatch(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?", image):
        raise RuntimeError(f"Invalid local Rust image tag: {image}")
    if not wsl_distro.strip():
        raise RuntimeError("WSL distribution must be non-empty")
    return build_image(rust_root=rust_root, output_root=output_root, assets_dir=assets_dir,
                       version=version, image=image, architectures=architectures, wsl_distro=wsl_distro, variant=variant)


def _emulebb_rust_native_source_roots(layout: WorkspaceLayout) -> tuple[Path, Path]:
    """Returns the two native NAT source checkouts linked into Rust packages."""

    miniupnp_root = Path(
        os.environ.get(
            "MINIUPNP_ROOT",
            layout.emule_workspace_root / "repos" / "third_party" / "emulebb-miniupnp",
        )
    ).resolve()
    pcpnatpmp_root = Path(
        os.environ.get(
            "PCPNATPMP_ROOT",
            layout.emule_workspace_root / "repos" / "third_party" / "emulebb-libpcpnatpmp",
        )
    ).resolve()
    return miniupnp_root, pcpnatpmp_root


def _emulebb_rust_sbom_components(layout: WorkspaceLayout, rust_root: Path) -> list[dict[str, object]]:
    """Returns source and native-library packages for the Rust SPDX document."""

    miniupnp_root, pcpnatpmp_root = _emulebb_rust_native_source_roots(layout)
    return [
        _repo_spdx_package("emulebb-rust source", rust_root, declared_license="GPL-2.0-only"),
        _repo_spdx_package("eMule build orchestration", layout.build_repo_root),
        _repo_spdx_package("eMule tooling docs", layout.tooling_repo_root),
        _repo_spdx_package("eMuleBB MiniUPnP fork", miniupnp_root, declared_license="BSD-3-Clause"),
        _repo_spdx_package(
            "eMuleBB libpcpnatpmp fork",
            pcpnatpmp_root,
            declared_license="BSD-2-Clause",
        ),
    ]


def _emulebb_rust_source_provenance(layout: WorkspaceLayout, rust_root: Path) -> dict[str, object]:
    """Returns all source repositories that materially contribute to a Rust asset."""

    miniupnp_root, pcpnatpmp_root = _emulebb_rust_native_source_roots(layout)
    return {
        "emulebbRust": _package_repo_provenance(rust_root),
        "emulebbBuild": _package_repo_provenance(layout.build_repo_root),
        "emulebbTooling": _package_repo_provenance(layout.tooling_repo_root),
        "emulebbMiniupnp": _package_repo_provenance(miniupnp_root),
        "emulebbLibpcpnatpmp": _package_repo_provenance(pcpnatpmp_root),
    }


def _assert_clean_emulebb_rust_package_inputs(layout: WorkspaceLayout, rust_root: Path) -> None:
    """Requires clean source/provenance inputs before writing Rust release assets."""

    dirty: list[str] = []
    miniupnp_root, pcpnatpmp_root = _emulebb_rust_native_source_roots(layout)
    for label, repo in (
        ("emulebb-rust", rust_root),
        ("emulebb-build", layout.build_repo_root),
        ("emulebb-tooling", layout.tooling_repo_root),
        ("emulebb-miniupnp", miniupnp_root),
        ("emulebb-libpcpnatpmp", pcpnatpmp_root),
    ):
        lines = [line for line in repo_status_lines(repo) if not line.startswith("## ")]
        if lines:
            dirty.append(f"{label} ({repo}):\n" + "\n".join(f"  {line}" for line in lines))
    if dirty:
        raise RuntimeError(
            "package emulebb-rust requires clean provenance inputs before writing assets:\n"
            + "\n\n".join(dirty)
        )


def _assert_emulebb_rust_hosted_artifact(data: dict) -> None:
    """Accept earlier successful attempts only within this exact hosted run."""
    expected = _emulebb_rust_artifact_origin()
    actual = data.get("workflow")
    context = expected["workflow"]
    if expected["origin"] != "github-actions":
        raise RuntimeError("Hosted artifact verification requires GitHub Actions")
    if (data.get("origin") != "github-actions" or not isinstance(actual, dict)
            or set(actual) != set(context)
            or any(actual.get(key) != context[key] for key in ("repository", "runId", "workflowSha"))
            or not isinstance(actual.get("runAttempt"), str)
            or re.fullmatch(r"[1-9][0-9]*", actual["runAttempt"]) is None
            or int(actual["runAttempt"]) > int(context["runAttempt"])):
        raise RuntimeError("Artifact must originate from this GitHub run and workflow, at the current or an earlier attempt")


def _emulebb_rust_package_provenance(layout: WorkspaceLayout, rust_root: Path,
                                   *, prepared_image_receipt: Path | None = None) -> dict[str, object]:
    """Capture the clean repositories that actually contribute package bytes."""
    _assert_clean_emulebb_rust_package_inputs(layout, rust_root)
    source = _emulebb_rust_source_provenance(layout, rust_root)
    if any(re.fullmatch(r"[0-9a-f]{40}", item.get("commit", "")) is None for item in source.values()):
        raise RuntimeError("Rust package provenance requires full source and support commit SHAs")
    result = {"schema": "emulebb.rust.package/2", "sourceDirty": False, "source": source,
              **_emulebb_rust_artifact_origin()}
    if prepared_image_receipt is not None:
        from .prepared_native_ci import load_environment
        result["buildEnvironment"] = load_environment(prepared_image_receipt, layout.output_root)
    return result


def _assert_emulebb_rust_package_provenance(layout: WorkspaceLayout, rust_root: Path,
                                          expected: dict[str, object], *, prepared_image_receipt: Path | None = None) -> None:
    # WHY: a checkout can move to another clean HEAD while a build is running;
    # cleanliness alone must not attribute old bytes to the new revision.
    if _emulebb_rust_package_provenance(layout, rust_root,
            **({"prepared_image_receipt": prepared_image_receipt} if prepared_image_receipt else {})) != expected:
        raise RuntimeError("Rust package source or workflow identity changed during production")


def _write_emulebb_rust_readme(package_root: Path, version: str, arch: str) -> None:
    """Writes the package-facing README for emulebb-rust."""

    readme_path = package_root / "README.md"
    _assert_path_under_root(readme_path, package_root, "emulebb-rust package README")
    readme = (
        f"eMuleBB Rust {version}\n"
        "====================\n\n"
        f"This is the unsigned Windows {arch} package for the headless emulebb-rust daemon.\n\n"
        "Run `emulebb-rust.exe`; its executable directory contains the default TOML and database, regardless of the shell working directory.\n"
        "Use `--profile <profile-dir>` for a different writable profile; relative paths use the shell working directory. Missing profiles are created.\n"
        "`--profile .` selects the shell working directory, and equals the default only when run from the executable directory.\n"
        "Open http://127.0.0.1:20017/ and enter `change_me_123change_me_123change_me_123`.\n"
        "Replace this shared starter key before exposing the API outside this computer.\n"
        "The daemon serves the embedded browser WebUI from the packaged `webui` directory beside the executable.\n\n"
        "Package contents:\n\n"
        "- `emulebb-rust.exe` - regular headless daemon executable.\n"
        "- `webui/` - packaged embedded SPA WebUI static assets.\n"
        "- `emulebb-rust-settings.toml` - ready local bootstrap settings.\n"
        "- `RELEASE-SCOPE.md` - release scope and platform support.\n"
        "- `SBOM.spdx.json` - package file inventory and provenance.\n"
    )
    readme_path.write_text(readme, encoding="utf-8", newline="\n")


def _write_emulebb_rust_sbom(
    *,
    layout: WorkspaceLayout,
    rust_root: Path,
    package_root: Path,
    release_root: Path,
    asset_name: str,
    version: str,
    arch: str,
) -> None:
    """Writes a package-local SPDX SBOM for the Rust release asset."""

    sbom_path = package_root / "SBOM.spdx.json"
    _assert_path_under_root(sbom_path, package_root, "emulebb-rust package SBOM")
    components = _emulebb_rust_sbom_components(layout, rust_root)
    document = _build_spdx_sbom(
        name=f"eMuleBB Rust {version} Windows {arch} package",
        namespace=f"https://github.com/emulebb/emulebb-rust/releases/download/rust-v{version}/{asset_name}.sbom",
        package_name=f"emulebb-rust-{version}-windows-{arch}",
        package_version=version,
        package_license="GPL-2.0-only",
        package_comment=f"Unsigned Windows {arch} package for the headless Rust daemon and embedded WebUI.",
        package_root=package_root,
        release_root=release_root,
        components=components,
    )
    sbom_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")


def _build_emulebb_rust_manifest(
    *,
    layout: WorkspaceLayout,
    rust_root: Path,
    workspace_options: WorkspaceOptions,
    package_options: EmulebbRustPackageOptions,
    zip_path: Path,
    release_root: Path,
    zip_hash: str,
    sbom_path: Path,
    sbom_hash: str,
    exe_hash: str,
    package_file_hashes: dict[str, str],
    provenance: dict[str, object],
) -> dict[str, object]:
    """Builds the machine-readable manifest for the Rust package ZIP."""

    return {
        **provenance,
        "package": "emulebb-rust",
        "version": package_options.release_version,
        "baseVersion": _emulebb_rust_workspace_version(rust_root),
        "tag": f"rust-v{package_options.release_version}",
        "platform": workspace_options.platform,
        **({"target": rust_client_target("x86")} if workspace_options.platform == "x86" else {}),
        "configuration": workspace_options.configuration,
        "signed": False,
        "builtUtc": datetime.now(timezone.utc).isoformat(),
        "asset": zip_path.name,
        "sha256": zip_hash,
        "executable": f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/emulebb-rust.exe",
        "executableSha256": exe_hash,
        "webuiRoot": f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/webui",
        "releaseScope": f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/RELEASE-SCOPE.md",
        "settingsFile": f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/emulebb-rust-settings.toml",
        "sbom": sbom_path.relative_to(release_root).as_posix(),
        "sbomSha256": sbom_hash,
        "perFileSha256": package_file_hashes,
    }


def create_release_package(
    layout: WorkspaceLayout,
    workspace_options: WorkspaceOptions,
    package_options: ReleasePackageOptions,
) -> None:
    """Builds the main app and creates a release ZIP plus manifest."""

    if workspace_options.configuration != "Release":
        raise RuntimeError("package release requires --config Release.")
    if not _is_release_version(package_options.release_version):
        raise RuntimeError(
            f"Release version must use {RELEASE_VERSION_FORMAT} format: {package_options.release_version}"
        )

    ensure_canonical_app_anchor(layout)
    app_variant = layout.get_app_variant("main")
    app_root = app_variant.path
    _assert_release_source_branch(app_variant)
    _assert_clean_release_inputs(layout, app_root)
    _assert_package_version_matches_app(app_root, package_options.release_version)

    asset_arch = _release_asset_arch(workspace_options.platform)
    release_root = _release_root(layout, package_options)
    package_build_arch_root = layout.output_packages_root / "build" / f"emulebb-v{package_options.release_version}" / asset_arch
    _assert_path_under_root(package_build_arch_root, layout.output_packages_root, "release package build path")
    if package_options.clean and package_build_arch_root.exists():
        shutil.rmtree(package_build_arch_root)

    session = BuildSession(
        layout=layout,
        options=workspace_options,
        command_name="package release",
        clean=package_options.clean,
        stamp=utc_run_id(),
    )
    try:
        for flavor in RELEASE_PACKAGE_FLAVORS:
            package_build_root = _package_build_root(layout, package_options, workspace_options.platform, flavor.name)
            _build_package_app(
                session,
                app_root,
                flavor=flavor,
                package_app_output_root=package_build_root / "app",
                package_app_intermediate_root=package_build_root / "app-obj",
                clean=package_options.clean,
            )
        language_build_root = _package_language_build_root(layout, package_options, workspace_options.platform)
        _build_language_resources(session, app_root, package_options.clean, language_build_root)
    finally:
        session.write_recap()

    expected_language_dlls = _expected_language_dlls(layout.tooling_repo_root)
    lang_path = _package_language_path(language_build_root / "bin", workspace_options.platform, expected_language_dlls)
    if not lang_path.exists():
        raise RuntimeError(f"Cannot package missing release runtime path: {lang_path}")

    for flavor in RELEASE_PACKAGE_FLAVORS:
        package_build_root = _package_build_root(layout, package_options, workspace_options.platform, flavor.name)
        exe_path = package_build_root / "app" / flavor.executable_name
        if not exe_path.exists():
            raise RuntimeError(f"Cannot package missing release runtime path: {exe_path}")
        _assert_pe_machine(exe_path, workspace_options.platform)
        _assert_release_binary_diagnostics(exe_path, flavor)

        asset_stem = _release_asset_stem(package_options.release_version, asset_arch, flavor)
        staging_root = release_root / "staging" / asset_arch / flavor.name
        package_root = staging_root / EMULEBB_PACKAGE_ROOT_NAME
        zip_path = release_root / f"{asset_stem}.zip"
        manifest_path = release_root / f"{asset_stem}.manifest.json"
        sbom_path = release_root / f"{asset_stem}.sbom.spdx.json"
        for path_to_check in (staging_root, package_root, zip_path, manifest_path, sbom_path):
            _assert_path_under_root(path_to_check, release_root, "release package path")

        if staging_root.exists():
            shutil.rmtree(staging_root)
        package_root.mkdir(parents=True, exist_ok=True)
        shutil.copy2(exe_path, package_root / flavor.executable_name)
        _copy_language_dlls(lang_path, package_root / "lang", expected_language_dlls)
        _write_package_readme(package_root, package_options.release_version, workspace_options.platform, flavor=flavor)
        _write_package_release_notes(package_root, package_options.release_version)
        _write_package_license_notice(package_root)
        _write_package_third_party_notices(package_root)
        _write_package_gpl_text(layout, package_root)
        _copy_package_file(
            layout.tooling_repo_root / "docs" / "rest" / "REST-API-CONTRACT.md",
            package_root,
            Path("docs/REST-API-CONTRACT.md"),
        )
        _copy_package_file(
            layout.tooling_repo_root / "docs" / "rest" / "REST-API-OPENAPI.yaml",
            package_root,
            Path("docs/REST-API-OPENAPI.yaml"),
        )
        _copy_package_file(
            layout.tooling_repo_root / "docs" / "rest" / "REST-API-PARITY-INVENTORY.md",
            package_root,
            Path("docs/REST-API-PARITY-INVENTORY.md"),
        )
        _copy_emule_runtime_assets(layout.build_repo_root, package_root)
        signature_policy = _sign_release_package_files(package_root, require_signing=package_options.require_signing)
        _write_release_sbom(
            layout=layout,
            workspace_options=workspace_options,
            package_options=package_options,
            app_variant=app_variant,
            app_root=app_root,
            package_root=package_root,
            release_root=release_root,
            asset_name=zip_path.name,
            flavor=flavor,
        )
        bootstrapper_asset_path, bootstrapper_hash_path, bootstrapper_hash = _write_standalone_bootstrapper_asset(
            package_root=package_root,
            release_root=release_root,
            release_version=package_options.release_version,
        )
        suite_scripts_asset_path, suite_scripts_manifest_path, suite_scripts_hash = _write_suite_scripts_bundle_asset(
            package_root=package_root,
            release_root=release_root,
            release_version=package_options.release_version,
        )
        automation_examples_asset_path, automation_examples_manifest_path, automation_examples_hash = (
            _write_automation_examples_asset(
                build_repo_root=layout.build_repo_root,
                release_root=release_root,
                release_version=package_options.release_version,
            )
        )

        if zip_path.exists():
            zip_path.unlink()
        release_root.mkdir(parents=True, exist_ok=True)
        _write_zip(staging_root, package_root, zip_path)
        _assert_release_package_contents(zip_path, expected_language_dlls, workspace_options.platform, flavor=flavor)

        zip_hash = _sha256(zip_path)
        exe_hash = _sha256(exe_path)
        package_file_hashes = _zip_entry_hashes(zip_path)
        shutil.copy2(package_root / "SBOM.spdx.json", sbom_path)
        sbom_hash = _sha256(sbom_path)
        manifest = _build_release_manifest(
            layout=layout,
            workspace_options=workspace_options,
            package_options=package_options,
            app_variant=app_variant,
            app_root=app_root,
            zip_path=zip_path,
            release_root=release_root,
            zip_hash=zip_hash,
            sbom_path=sbom_path,
            sbom_hash=sbom_hash,
            exe_hash=exe_hash,
            expected_language_dlls=expected_language_dlls,
            package_file_hashes=package_file_hashes,
            bootstrapper_asset_path=bootstrapper_asset_path,
            bootstrapper_hash_path=bootstrapper_hash_path,
            bootstrapper_hash=bootstrapper_hash,
            suite_scripts_asset_path=suite_scripts_asset_path,
            suite_scripts_manifest_path=suite_scripts_manifest_path,
            suite_scripts_hash=suite_scripts_hash,
            suite_scripts_manifest_hash=_sha256(suite_scripts_manifest_path),
            automation_examples_asset_path=automation_examples_asset_path,
            automation_examples_manifest_path=automation_examples_manifest_path,
            automation_examples_hash=automation_examples_hash,
            automation_examples_manifest_hash=_sha256(automation_examples_manifest_path),
            signature_policy=signature_policy,
            flavor=flavor,
        )
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"Release package ({flavor.name}): {zip_path}")
        print(f"Release manifest ({flavor.name}): {manifest_path}")
        print(f"Release SBOM ({flavor.name}): {sbom_path}")
        print(f"SHA256 ({flavor.name}): {zip_hash}")


def _build_release_manifest(
    *,
    layout: WorkspaceLayout,
    workspace_options: WorkspaceOptions,
    package_options: ReleasePackageOptions,
    app_variant: AppVariant,
    app_root: Path,
    zip_path: Path,
    release_root: Path,
    zip_hash: str,
    sbom_path: Path,
    sbom_hash: str,
    exe_hash: str,
    expected_language_dlls: tuple[str, ...],
    package_file_hashes: dict[str, str],
    bootstrapper_asset_path: Path,
    bootstrapper_hash_path: Path,
    bootstrapper_hash: str,
    suite_scripts_asset_path: Path,
    suite_scripts_manifest_path: Path,
    suite_scripts_hash: str,
    suite_scripts_manifest_hash: str,
    automation_examples_asset_path: Path,
    automation_examples_manifest_path: Path,
    automation_examples_hash: str,
    automation_examples_manifest_hash: str,
    signature_policy: dict[str, object],
    flavor: ReleasePackageFlavorSpec = RELEASE_PACKAGE_FLAVORS[0],
) -> dict[str, object]:
    """Builds the provenance manifest written next to one release asset."""

    return {
        "product": "eMule broadband edition",
        "compactName": "eMuleBB",
        "version": package_options.release_version,
        "tag": f"emulebb-v{package_options.release_version}",
        "configuration": workspace_options.configuration,
        "platform": workspace_options.platform,
        "packageFlavor": flavor.name,
        "diagnosticFeatures": list(flavor.diagnostic_features),
        "executableName": flavor.executable_name,
        "executablePath": f"{EMULEBB_PACKAGE_ROOT_NAME}/{flavor.executable_name}",
        "asset": zip_path.name,
        "assetPath": zip_path.relative_to(release_root).as_posix(),
        "sha256": zip_hash,
        "sbomFormat": "SPDX-2.3 JSON",
        "sbomPath": sbom_path.relative_to(release_root).as_posix(),
        "sbomSha256": sbom_hash,
        "bootstrapperAsset": bootstrapper_asset_path.relative_to(release_root).as_posix(),
        "bootstrapperSha256": bootstrapper_hash,
        "bootstrapperSha256Path": bootstrapper_hash_path.relative_to(release_root).as_posix(),
        "suiteScriptsAsset": suite_scripts_asset_path.relative_to(release_root).as_posix(),
        "suiteScriptsSha256": suite_scripts_hash,
        "suiteScriptsManifest": suite_scripts_manifest_path.relative_to(release_root).as_posix(),
        "suiteScriptsManifestSha256": suite_scripts_manifest_hash,
        "automationExamplesAsset": automation_examples_asset_path.relative_to(release_root).as_posix(),
        "automationExamplesSha256": automation_examples_hash,
        "automationExamplesManifest": automation_examples_manifest_path.relative_to(release_root).as_posix(),
        "automationExamplesManifestSha256": automation_examples_manifest_hash,
        "signaturePolicy": signature_policy,
        "emulebbExeSha256": exe_hash,
        "languageDllCount": len(expected_language_dlls),
        "languageDlls": list(expected_language_dlls),
        "packageFileSha256": package_file_hashes,
        "appVariant": app_variant.name,
        "appBranch": repo_branch(app_root),
        "appCommit": repo_head(app_root),
        "buildBranch": repo_branch(layout.build_repo_root),
        "buildCommit": repo_head(layout.build_repo_root),
        "buildTestsBranch": repo_branch(layout.tests_repo_root),
        "buildTestsCommit": repo_head(layout.tests_repo_root),
        "toolingBranch": repo_branch(layout.tooling_repo_root),
        "toolingCommit": repo_head(layout.tooling_repo_root),
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "includedPaths": [
            f"{EMULEBB_PACKAGE_ROOT_NAME}/{flavor.executable_name}",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/lang",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/README.md",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/RELEASE-NOTES.md",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/LICENSE-NOTICE.txt",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/GPL-2.0-or-later.txt",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/THIRD-PARTY-NOTICES.txt",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/SBOM.spdx.json",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/scripts",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/skins",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/docs/REST-API-CONTRACT.md",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/docs/REST-API-OPENAPI.yaml",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/docs/REST-API-PARITY-INVENTORY.md",
        ],
    }






def _write_release_sbom(
    *,
    layout: WorkspaceLayout,
    workspace_options: WorkspaceOptions,
    package_options: ReleasePackageOptions,
    app_variant: AppVariant,
    app_root: Path,
    package_root: Path,
    release_root: Path,
    asset_name: str,
    flavor: ReleasePackageFlavorSpec = RELEASE_PACKAGE_FLAVORS[0],
) -> None:
    """Writes a package-local SPDX SBOM for the main release asset."""

    sbom_path = package_root / "SBOM.spdx.json"
    _assert_path_under_root(sbom_path, package_root, "release package SBOM")
    components = [
        _repo_spdx_package("eMuleBB app source", app_root, declared_license="GPL-2.0-or-later"),
        _repo_spdx_package("eMule build orchestration", layout.build_repo_root),
        _repo_spdx_package("eMule build tests", layout.tests_repo_root),
        _repo_spdx_package("eMule tooling docs", layout.tooling_repo_root),
    ]
    components.extend(_third_party_spdx_packages())
    document = _build_spdx_sbom(
        name=f"eMuleBB {package_options.release_version} {workspace_options.platform} {flavor.name} release package",
        namespace=f"https://github.com/emulebb/emulebb/releases/download/emulebb-v{package_options.release_version}/{asset_name}.sbom",
        package_name=f"emulebb-{package_options.release_version}{flavor.asset_suffix}-{workspace_options.platform}",
        package_version=package_options.release_version,
        package_license="GPL-2.0-or-later",
        package_comment=(
            f"Main app {flavor.name} release package built from app variant {app_variant.name}. "
            f"Diagnostic features: {', '.join(flavor.diagnostic_features) or 'none'}."
        ),
        package_root=package_root,
        release_root=release_root,
        components=components,
    )
    sbom_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")




def _build_spdx_sbom(
    *,
    name: str,
    namespace: str,
    package_name: str,
    package_version: str,
    package_license: str,
    package_comment: str,
    package_root: Path,
    release_root: Path,
    components: list[dict[str, object]],
) -> dict[str, object]:
    """Builds a compact SPDX 2.3 JSON document for one staged package."""

    root_package = _component_spdx_package(
        name=package_name,
        declared_license=package_license,
        version=package_version,
        comment=package_comment,
    )
    root_package["SPDXID"] = "SPDXRef-Package"
    root_package["filesAnalyzed"] = True

    files = []
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": root_package["SPDXID"],
        }
    ]
    file_sha1s = []
    for relative_name, digest in _staged_package_file_hashes(package_root).items():
        file_id = _spdx_ref("File", relative_name)
        sha1_digest = _sha1(package_root.parent / relative_name)
        file_sha1s.append(sha1_digest)
        files.append(
            {
                "SPDXID": file_id,
                "fileName": relative_name,
                "checksums": [
                    {"algorithm": "SHA1", "checksumValue": sha1_digest},
                    {"algorithm": "SHA256", "checksumValue": digest},
                ],
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
        )
        relationships.append(
            {
                "spdxElementId": root_package["SPDXID"],
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": file_id,
            }
        )

    root_package["packageVerificationCode"] = {
        "packageVerificationCodeValue": hashlib.sha1("".join(sorted(file_sha1s)).encode("ascii")).hexdigest()
    }
    packages = [root_package, *components]
    for component in components:
        relationships.append(
            {
                "spdxElementId": root_package["SPDXID"],
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": component["SPDXID"],
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": namespace,
        "creationInfo": {
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: emule_workspace.release"],
        },
        "packages": packages,
        "files": files,
        "relationships": relationships,
        "documentDescribes": [root_package["SPDXID"]],
        "comment": f"Generated from staged package files under {release_root.name}.",
    }


def _staged_package_file_hashes(package_root: Path) -> dict[str, str]:
    """Returns SHA-256 hashes for staged package files, excluding the SBOM itself."""

    hashes: dict[str, str] = {}
    staging_root = package_root.parent
    for path in sorted(package_root.rglob("*")):
        if not path.is_file() or path.name == "SBOM.spdx.json":
            continue
        hashes[path.relative_to(staging_root).as_posix()] = _sha256(path)
    return hashes


def _repo_spdx_package(name: str, repo_path: Path, *, declared_license: str = "NOASSERTION") -> dict[str, object]:
    package = _component_spdx_package(
        name=name,
        declared_license=declared_license,
        version=_git_value(repo_path, "rev-parse", "HEAD"),
        download_location=_git_value(repo_path, "config", "--get", "remote.origin.url") or "NOASSERTION",
    )
    try:
        branch = repo_branch(repo_path)
    except Exception:
        branch = ""
    if branch:
        package["comment"] = f"Git branch: {branch}"
    return package


def _third_party_spdx_packages() -> list[dict[str, object]]:
    return [
        _component_spdx_package(name=name, declared_license=declared_license)
        for name, declared_license in RELEASE_THIRD_PARTY_COMPONENTS
    ]


def _component_spdx_package(
    *,
    name: str,
    declared_license: str,
    version: str | None = None,
    download_location: str = "NOASSERTION",
    checksums: list[dict[str, str]] | None = None,
    comment: str | None = None,
) -> dict[str, object]:
    package: dict[str, object] = {
        "name": name,
        "SPDXID": _spdx_ref("Package", name),
        "downloadLocation": download_location,
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": declared_license,
        "copyrightText": "NOASSERTION",
    }
    if version:
        package["versionInfo"] = version
    if checksums:
        package["checksums"] = checksums
    if comment:
        package["comment"] = comment
    return package


def _git_value(repo_path: Path, *args: str) -> str:
    try:
        return git_output(repo_path, *args).strip()
    except Exception:
        return ""


def _spdx_ref(prefix: str, value: str) -> str:
    suffix = re.sub(r"[^A-Za-z0-9.-]+", "-", value).strip(".-")
    return f"SPDXRef-{prefix}-{suffix or 'unknown'}"


def _assert_release_source_branch(app_variant: AppVariant) -> None:
    """Requires release packages to come from the configured source branch."""

    current_branch = repo_branch(app_variant.path)
    if current_branch != app_variant.branch:
        raise RuntimeError(
            "package release requires app variant "
            f"'{app_variant.name}' at {app_variant.path} to be on branch "
            f"'{app_variant.branch}', not '{current_branch}'."
        )


def _assert_clean_release_inputs(layout: WorkspaceLayout, app_root: Path) -> None:
    """Rejects dirty inputs whose exact commits are recorded in the manifest."""

    repos = (
        ("app source", app_root),
        ("build orchestration", layout.build_repo_root),
        ("build tests", layout.tests_repo_root),
        ("tooling docs", layout.tooling_repo_root),
    )
    dirty_inputs: list[str] = []
    for label, repo_path in repos:
        changes = [line for line in repo_status_lines(repo_path) if not line.startswith("## ")]
        if changes:
            sample = "\n    ".join(changes[:20])
            dirty_inputs.append(f"- {label}: {repo_path}\n    {sample}")
    if dirty_inputs:
        raise RuntimeError(
            "package release requires clean provenance inputs before writing assets:\n"
            + "\n".join(dirty_inputs)
        )




def ensure_canonical_app_anchor(layout: WorkspaceLayout) -> None:
    """Ensures the canonical app repo is clean and detached at origin/main."""

    canonical_repo_path = layout.seed_repo_path
    if not canonical_repo_path.is_dir():
        raise RuntimeError(f"Canonical app repo is missing: {canonical_repo_path}")
    status_lines = repo_status_lines(canonical_repo_path)
    if len(status_lines) > 1:
        raise RuntimeError(f"Canonical app repo has local changes and cannot be re-anchored automatically: {canonical_repo_path}")
    expected_revision = f"refs/remotes/origin/{layout.seed_repo_branch}"
    expected_head = git_output(canonical_repo_path, "rev-parse", expected_revision).strip()
    current_branch = repo_branch(canonical_repo_path)
    current_head = git_output(canonical_repo_path, "rev-parse", "HEAD").strip()
    if current_branch == "HEAD" and current_head == expected_head:
        return
    print(f"Reanchoring canonical app repo to detached origin/{layout.seed_repo_branch} at {expected_head}")
    git_output(canonical_repo_path, "checkout", "--detach", expected_revision)


def _release_asset_arch(platform: str) -> str:
    """Returns the release asset architecture token for one build platform."""

    return "arm64" if platform == "ARM64" else "x64"


def _release_root(layout: WorkspaceLayout, package_options: ReleasePackageOptions) -> Path:
    """Returns the release artifact root for one package version."""

    return _release_root_for_version(layout, package_options.release_version)


def _release_root_for_version(layout: WorkspaceLayout, release_version: str) -> Path:
    """Returns the release artifact root for one release version."""

    return layout.output_release_root / f"emulebb-v{release_version}"


def _package_build_root(
    layout: WorkspaceLayout,
    package_options: ReleasePackageOptions,
    platform: str,
    flavor: str,
) -> Path:
    """Returns the package-only app build output root for one release asset."""

    return (
        layout.output_packages_root
        / "build"
        / f"emulebb-v{package_options.release_version}"
        / _release_asset_arch(platform)
        / flavor
    )


def _package_language_build_root(
    layout: WorkspaceLayout,
    package_options: ReleasePackageOptions,
    platform: str,
) -> Path:
    """Returns the package-only language DLL build output root."""

    return (
        layout.output_packages_root
        / "build"
        / f"emulebb-v{package_options.release_version}"
        / _release_asset_arch(platform)
        / "language"
    )


def _release_asset_stem(release_version: str, asset_arch: str, flavor: ReleasePackageFlavorSpec) -> str:
    """Returns the file stem for one eMuleBB release package flavor."""

    return f"emulebb-{release_version}{flavor.asset_suffix}-{asset_arch}"


def _build_package_app(
    session: BuildSession,
    app_root: Path,
    *,
    flavor: ReleasePackageFlavorSpec = RELEASE_PACKAGE_FLAVORS[0],
    package_app_output_root: Path,
    package_app_intermediate_root: Path,
    clean: bool,
) -> None:
    target = "Rebuild" if clean else "Build"
    ensure_app_dependency_artifacts(session.layout, session.options, clean=clean)
    extra_properties = [*app_property_overrides(session.layout, session.options.platform)]
    extra_properties.append(f"/p:EnableStartupDiagnostics={'true' if flavor.enable_startup_diagnostics else 'false'}")
    extra_properties.append(f"/p:EnablePacketDiagnostics={'true' if flavor.enable_packet_diagnostics else 'false'}")
    extra_properties.append(
        f"/p:EnableUploadSlotDiagnostics={'true' if flavor.enable_upload_slot_diagnostics else 'false'}"
    )
    extra_properties.append(
        f"/p:EnableDownloadSlotDiagnostics={'true' if flavor.enable_download_slot_diagnostics else 'false'}"
    )
    extra_properties.append(
        f"/p:EnableBadPeerDiagnostics={'true' if flavor.enable_bad_peer_diagnostics else 'false'}"
    )
    extra_properties.append(f"/p:EnableKadDiagnostics={'true' if flavor.enable_kad_diagnostics else 'false'}")
    if flavor.executable_name != APP_EXE_NAME:
        extra_properties.append(f"/p:TargetName={Path(flavor.executable_name).stem}")
    extra_properties.append(f"/p:OutDir={with_trailing_separator(package_app_output_root)}")
    extra_properties.append(f"/p:IntDir={with_trailing_separator(package_app_intermediate_root)}")
    override = env_override(session.layout.toolset_override_variable)
    if override:
        extra_properties.append(f"/p:PlatformToolset={override}")
    invoke_msbuild_project(
        session,
        project_path=app_root / "srchybrid" / "emule.vcxproj",
        extra_properties=extra_properties,
        max_cpu_count=1 if session.options.platform == "ARM64" else None,
        target=target,
        step_name=f"APP main {flavor.name} package binary",
    )
    verify_app_control_flow_guard(
        session,
        binary_path=package_app_output_root / flavor.executable_name,
        step_name=f"APP main {flavor.name} package binary CFG",
    )


def _build_language_resources(session: BuildSession, app_root: Path, clean: bool, language_build_root: Path) -> None:
    language_solution = app_root / "srchybrid" / "lang" / "lang.sln"
    if not language_solution.is_file():
        raise RuntimeError(f"Cannot build missing language solution: {language_solution}")
    target = "Rebuild" if clean else "Build"
    if clean and language_build_root.exists():
        shutil.rmtree(language_build_root)
    output_root = language_build_root / "bin"
    intermediate_root = language_build_root / "obj"
    language_projects = sorted(language_solution.parent.glob("*.vcxproj"))
    if not language_projects:
        raise RuntimeError(f"Cannot build release languages without project files under: {language_solution.parent}")
    output_root.mkdir(parents=True, exist_ok=True)
    for project_path in language_projects:
        project_intermediate_root = intermediate_root / project_path.stem
        project_intermediate_root.mkdir(parents=True, exist_ok=True)
        invoke_msbuild_project(
            session,
            project_path=project_path,
            configuration="Dynamic",
            platform=session.options.platform,
            extra_properties=(
                _default_platform_toolset_property(session.layout),
                f"/p:OutDir={with_trailing_separator(output_root)}",
                f"/p:IntDir={with_trailing_separator(project_intermediate_root)}",
                "/p:PostBuildEventUseInBuild=false",
            ),
            max_cpu_count=1,
            target=target,
            step_name=f"APP main language {project_path.stem}",
        )


def _default_platform_toolset_property(layout: WorkspaceLayout) -> str:
    override = env_override(layout.toolset_override_variable)
    return f"/p:PlatformToolset={override}" if override else "/p:PlatformToolset=v143"


















def _expected_language_dlls(tooling_repo_root: Path) -> tuple[str, ...]:
    """Returns the release language DLL names from the stock language manifest."""

    manifest_path = tooling_repo_root / "helpers" / "rc-release-languages.json"
    if not manifest_path.is_file():
        raise RuntimeError(f"Cannot package without release language manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    languages = manifest.get("languages")
    if not isinstance(languages, list) or not languages:
        raise RuntimeError(f"Release language manifest has no languages: {manifest_path}")
    dlls: list[str] = []
    for entry in languages:
        rc_name = entry.get("rc") if isinstance(entry, dict) else None
        if not isinstance(rc_name, str) or not rc_name.endswith(".rc"):
            raise RuntimeError(f"Release language manifest entry is missing an .rc file name: {entry!r}")
        dlls.append(Path(rc_name).with_suffix(".dll").name)
    return tuple(sorted(dlls))


def _package_language_path(lang_path: Path, platform: str, expected_language_dlls: tuple[str, ...]) -> Path:
    if not lang_path.is_dir():
        raise RuntimeError(f"Cannot package missing built language DLLs: {lang_path}")
    missing = [dll for dll in expected_language_dlls if not (lang_path / dll).is_file()]
    if missing:
        raise RuntimeError(f"Cannot package missing built language DLLs in {lang_path}:\n" + "\n".join(missing))
    extra = sorted(path.name for path in lang_path.glob("*.dll") if path.name not in expected_language_dlls)
    if extra:
        raise RuntimeError(f"Cannot package unexpected language DLLs in {lang_path}:\n" + "\n".join(extra))
    for dll in expected_language_dlls:
        _assert_pe_machine(lang_path / dll, platform)
    return lang_path


def _copy_language_dlls(lang_path: Path, destination_path: Path, expected_language_dlls: tuple[str, ...]) -> None:
    """Copies only release-manifest language DLLs from a build output directory."""

    destination_path.mkdir(parents=True, exist_ok=True)
    for dll in expected_language_dlls:
        shutil.copy2(lang_path / dll, destination_path / dll)


def _copy_package_file(source_path: Path, package_root: Path, relative_destination_path: Path) -> None:
    if not source_path.is_file():
        raise RuntimeError(f"Cannot package missing file: {source_path}")
    destination_path = package_root / relative_destination_path
    _assert_path_under_root(destination_path, package_root, "release package file")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_path, destination_path)


def _sign_release_package_files(package_root: Path, *, require_signing: bool) -> dict[str, object]:
    """Authenticode-signs staged release files when a signing identity is configured."""

    config = _release_signing_config(require_signing=require_signing)
    if config is None:
        return {
            "mode": "unsigned",
            "required": False,
            "signedFiles": [],
            "reason": "No Authenticode signing identity configured.",
        }

    signed_files: list[str] = []
    staging_root = package_root.parent
    for path in _release_signing_targets(package_root):
        command = [
            str(config["signtool"]),
            "sign",
            "/fd",
            "SHA256",
            "/tr",
            str(config["timestamp_url"]),
            "/td",
            "SHA256",
            *config["identity_args"],
            str(path),
        ]
        subprocess.run(command, check=True)
        signed_files.append(path.relative_to(staging_root).as_posix())

    return {
        "mode": "authenticode",
        "required": require_signing,
        "timestampUrl": config["timestamp_url"],
        "signedFiles": signed_files,
    }


def _release_signing_config(*, require_signing: bool) -> dict[str, object] | None:
    signtool = os.environ.get(SIGNTOOL_PATH_ENV) or shutil.which("signtool.exe") or shutil.which("signtool")
    cert_sha1 = os.environ.get(SIGNING_CERT_SHA1_ENV, "").strip()
    cert_path = os.environ.get(SIGNING_CERT_PATH_ENV, "").strip()
    cert_password = os.environ.get(SIGNING_CERT_PASSWORD_ENV, "")
    timestamp_url = os.environ.get(SIGNING_TIMESTAMP_URL_ENV, DEFAULT_SIGNING_TIMESTAMP_URL).strip()

    if cert_sha1 and cert_path:
        raise RuntimeError(f"Set only one of {SIGNING_CERT_SHA1_ENV} or {SIGNING_CERT_PATH_ENV}.")
    if not cert_sha1 and not cert_path:
        if require_signing:
            raise RuntimeError(
                "Release package signing is required but no signing identity is configured. "
                f"Set {SIGNING_CERT_SHA1_ENV} or {SIGNING_CERT_PATH_ENV}."
            )
        return None
    if not signtool:
        raise RuntimeError(f"Release package signing requires signtool.exe on PATH or {SIGNTOOL_PATH_ENV}.")
    if not timestamp_url:
        raise RuntimeError(f"Release package signing requires {SIGNING_TIMESTAMP_URL_ENV} or the default timestamp URL.")

    if cert_path:
        resolved_cert_path = Path(cert_path).expanduser().resolve()
        if not resolved_cert_path.is_file():
            raise RuntimeError(f"Release signing certificate file is missing: {resolved_cert_path}")
        identity_args: tuple[str, ...] = ("/f", str(resolved_cert_path))
        if cert_password:
            identity_args = (*identity_args, "/p", cert_password)
    else:
        identity_args = ("/sha1", cert_sha1)

    return {
        "signtool": Path(signtool),
        "timestamp_url": timestamp_url,
        "identity_args": identity_args,
    }


def _release_signing_targets(package_root: Path) -> tuple[Path, ...]:
    return tuple(
        path
        for path in sorted(package_root.rglob("*"))
        if path.is_file() and path.suffix.lower() in {".exe", ".dll", ".ps1"}
    )


def _copy_emule_runtime_assets(build_repo_root: Path, package_root: Path) -> None:
    """Copies package-owned eMuleBB runtime assets."""

    source_root = build_repo_root / "emule_workspace" / "release_assets" / EMULEBB_RELEASE_ASSET_ROOT_NAME
    for relative_path in EMULEBB_RUNTIME_ASSET_PATHS:
        _copy_package_file(source_root / relative_path, package_root, Path(relative_path))


def _write_standalone_bootstrapper_asset(
    *,
    package_root: Path,
    release_root: Path,
    release_version: str,
) -> tuple[Path, Path, str]:
    """Copies the web bootstrapper next to the ZIP so public setup does not depend on a branch."""

    source_path = package_root / "scripts" / "Bootstrap-eMuleBBSuite.ps1"
    if not source_path.is_file():
        raise RuntimeError(f"Cannot publish missing suite bootstrapper: {source_path}")
    asset_path = release_root / "Bootstrap-eMuleBBSuite.ps1"
    hash_path = release_root / "Bootstrap-eMuleBBSuite.ps1.sha256"
    _assert_path_under_root(asset_path, release_root, "suite bootstrapper asset")
    _assert_path_under_root(hash_path, release_root, "suite bootstrapper hash")
    source_text = source_path.read_text(encoding="utf-8")
    asset_text = _bake_bootstrapper_release_version(source_text, release_version)
    asset_path.write_text(asset_text, encoding="utf-8", newline="\n")
    digest = _sha256(asset_path)
    hash_path.write_text(f"{digest}  {asset_path.name}\n", encoding="ascii", newline="\n")
    return asset_path, hash_path, digest


def _write_suite_scripts_bundle_asset(
    *,
    package_root: Path,
    release_root: Path,
    release_version: str,
) -> tuple[Path, Path, str]:
    """Writes the suite control scripts and config as a separate hashed release asset."""

    asset_path = release_root / f"suite-scripts-{release_version}.zip"
    manifest_path = release_root / f"suite-scripts-{release_version}.manifest.json"
    _assert_path_under_root(asset_path, release_root, "suite scripts asset")
    _assert_path_under_root(manifest_path, release_root, "suite scripts manifest")
    release_root.mkdir(parents=True, exist_ok=True)
    manifest_entries = []
    with zipfile.ZipFile(asset_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for relative_path in (*EMULEBB_RUNTIME_SCRIPT_PATHS, *EMULEBB_CONFIG_ASSET_PATHS):
            source_path = package_root / relative_path
            if not source_path.is_file():
                raise RuntimeError(f"Cannot publish missing suite bundle asset: {source_path}")
            entry_name = f"{EMULEBB_PACKAGE_ROOT_NAME}/{relative_path}"
            archive.write(source_path, entry_name)
            manifest_entries.append(
                {
                    "path": entry_name,
                    "sha256": _sha256(source_path),
                    "bytes": source_path.stat().st_size,
                }
            )
    digest = _sha256(asset_path)
    manifest = {
        "schema": "emulebb.suite-scripts-manifest.v1",
        "version": release_version,
        "asset": asset_path.name,
        "sha256": digest,
        "entries": manifest_entries,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return asset_path, manifest_path, digest


def _write_automation_examples_asset(
    *,
    build_repo_root: Path,
    release_root: Path,
    release_version: str,
) -> tuple[Path, Path, str]:
    """Writes the REST automation examples as a separate hashed release asset."""

    source_root = build_repo_root / "emule_workspace" / "release_assets" / EMULEBB_AUTOMATION_EXAMPLE_ASSET_ROOT_NAME
    asset_path = release_root / f"automation-examples-{release_version}.zip"
    manifest_path = release_root / f"automation-examples-{release_version}.manifest.json"
    _assert_path_under_root(asset_path, release_root, "automation examples asset")
    _assert_path_under_root(manifest_path, release_root, "automation examples manifest")
    release_root.mkdir(parents=True, exist_ok=True)
    manifest_entries = []
    with zipfile.ZipFile(asset_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for relative_path in EMULEBB_AUTOMATION_EXAMPLE_PATHS:
            source_path = source_root / relative_path
            if not source_path.is_file():
                raise RuntimeError(f"Cannot publish missing automation example asset: {source_path}")
            entry_name = f"{EMULEBB_PACKAGE_ROOT_NAME}/examples/{relative_path}"
            archive.write(source_path, entry_name)
            manifest_entries.append(
                {
                    "path": entry_name,
                    "sha256": _sha256(source_path),
                    "bytes": source_path.stat().st_size,
                }
            )
    digest = _sha256(asset_path)
    manifest = {
        "schema": "emulebb.automation-examples-manifest.v1",
        "version": release_version,
        "asset": asset_path.name,
        "sha256": digest,
        "entries": manifest_entries,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return asset_path, manifest_path, digest


def _bake_bootstrapper_release_version(source_text: str, release_version: str) -> str:
    """Returns the standalone bootstrapper with its release version default pinned."""

    escaped_version = release_version.replace("'", "''")
    pattern = re.compile(r"(?m)^(\s*\[string\]\$Version)(?:\s*=\s*'[^']*')?,\s*$")
    updated, count = pattern.subn(rf"\1 = '{escaped_version}',", source_text, count=1)
    if count != 1:
        raise RuntimeError("Cannot bake release version into suite bootstrapper: Version parameter not found.")
    return updated


def _copy_directory_contents(source_path: Path, destination_path: Path) -> None:
    destination_path.mkdir(parents=True, exist_ok=True)
    for child in source_path.iterdir():
        target = destination_path / child.name
        if child.is_dir():
            shutil.copytree(child, target, dirs_exist_ok=True)
        else:
            shutil.copy2(child, target)


def _copy_tree_filtered(source_path: Path, destination_path: Path, exclude) -> None:
    """Copies a tree while allowing package-specific runtime exclusions."""

    destination_path.mkdir(parents=True, exist_ok=True)
    for source_child in sorted(source_path.rglob("*")):
        relative_path = source_child.relative_to(source_path)
        if exclude(relative_path, source_child):
            continue
        target = destination_path / relative_path
        _assert_path_under_root(target, destination_path, "filtered package file")
        if source_child.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif source_child.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source_child, target)


def _write_package_readme(
    package_root: Path,
    release_version: str,
    platform: str,
    *,
    flavor: ReleasePackageFlavorSpec = RELEASE_PACKAGE_FLAVORS[0],
) -> None:
    """Writes the package-facing README."""

    readme_path = package_root / "README.md"
    _assert_path_under_root(readme_path, package_root, "release package README")
    asset_arch = "arm64" if platform == "ARM64" else "x64"
    readme_path.write_text(
        "\n".join(
            (
                "# eMule broadband edition",
                "",
                f"Version: {release_version}",
                f"Architecture: {asset_arch}",
                f"Package flavor: {flavor.name}",
                "",
                f"Run `{flavor.executable_name}` from this directory. The package is portable and keeps the",
                "stock eMule language DLLs under `lang/`.",
                "",
                (
                    "Diagnostics enabled: " + ", ".join(flavor.diagnostic_features)
                    if flavor.diagnostic_features
                    else "Diagnostics enabled: none"
                ),
                "",
                "REST API documentation is included under `docs/`. Language DLLs are built",
                "from the stock eMule language resource set and are architecture-specific.",
                "`SBOM.spdx.json` records the package files and source/dependency",
                "components in SPDX 2.3 JSON format.",
                "",
                "Windows setup and Prowlarr/Radarr/Sonarr integration helpers are included",
                "under `scripts/` and are launched from the app Tools menu. Bundled skin profiles and",
                "toolbar bitmap strips are included under `skins/`.",
                "",
                "MediaInfo integration remains optional. To enable audio/video metadata,",
                f"install a compatible external `MediaInfo.dll` next to `{flavor.executable_name}`; it is not",
                "bundled in this ZIP.",
                "",
                "This ZIP does not include debug symbols.",
            )
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _write_package_release_notes(package_root: Path, release_version: str) -> None:
    """Writes concise release notes for the binary package."""

    notes_path = package_root / "RELEASE-NOTES.md"
    _assert_path_under_root(notes_path, package_root, "release package notes")
    notes_path.write_text(
        "\n".join(
            (
                "# Release Notes",
                "",
                f"eMule broadband edition {release_version} is the first public release-candidate line",
                "for eMuleBB.",
                "",
                "- Preserves stock eD2K/Kad protocol compatibility.",
                "- Ships x64 and ARM64 portable ZIP assets.",
                "- Bundles the full stock language DLL set for the selected architecture.",
                "- Includes the in-process REST API documentation used by controller integrations.",
                "- Includes an SPDX 2.3 JSON SBOM in the package root.",
                "- Does not bundle optional external MediaInfo runtime DLLs.",
            )
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _write_package_license_notice(package_root: Path) -> None:
    notice_path = package_root / "LICENSE-NOTICE.txt"
    _assert_path_under_root(notice_path, package_root, "release package license notice")
    notice_path.write_text(
        "\n".join(
            (
                "eMule broadband edition contains eMule-derived application code licensed under GPL-2.0-or-later.",
                "The source tree retains the per-file GPL notices from the original eMule project and eMuleBB changes.",
                "Third-party libraries are linked from the canonical workspace dependency pins and retain their upstream licenses.",
                "See GPL-2.0-or-later.txt and THIRD-PARTY-NOTICES.txt in this package.",
                "For complete corresponding source, use the eMuleBB source repositories "
                "at the app commit recorded in the package manifest.",
            )
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _write_package_third_party_notices(package_root: Path) -> None:
    """Writes third-party dependency notices for the bundled binary."""

    notice_path = package_root / "THIRD-PARTY-NOTICES.txt"
    _assert_path_under_root(notice_path, package_root, "release package third-party notices")
    notice_path.write_text(
        "\n".join(
            (
                "Third-party notices for eMule broadband edition",
                "",
                "The binary is built from the canonical workspace dependency pins recorded",
                "in the release manifest. The package does not redistribute separate",
                "third-party DLLs except stock eMule language resource DLLs.",
                "",
                "Linked dependencies and license families:",
                "- Crypto++: Boost Software License 1.0",
                "- id3lib: GNU Library General Public License 2.0",
                "- miniupnpc: BSD-style license from the MiniUPnP project",
                "- libpcpnatpmp: PCP/NAT-PMP client library license from the pinned fork",
                "- ResizableLib: Artistic License 2.0",
                "- zlib: zlib license",
                "- Mbed TLS / TF-PSA-Crypto: Apache-2.0 OR GPL-2.0-or-later",
                "- nlohmann/json: MIT license",
                "",
                "Complete corresponding source and full upstream license files are available",
                "from the eMuleBB source repositories at the commits recorded in the",
                "release manifest.",
            )
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _write_package_gpl_text(layout: WorkspaceLayout, package_root: Path) -> None:
    """Writes the GPL-2.0-or-later license text from a pinned local dependency."""

    license_path = layout.resolve_workspace_path("repos/third_party/emulebb-mbedtls/LICENSE")
    if not license_path.is_file():
        raise RuntimeError(f"Cannot package missing GPL license source: {license_path}")
    text = license_path.read_text(encoding="utf-8", errors="replace")
    start = text.find("                    GNU GENERAL PUBLIC LICENSE")
    if start < 0:
        raise RuntimeError(f"Cannot find GPL text in license source: {license_path}")
    gpl_text = text[start:].strip() + "\n"
    destination_path = package_root / "GPL-2.0-or-later.txt"
    _assert_path_under_root(destination_path, package_root, "release package GPL text")
    destination_path.write_text(gpl_text, encoding="utf-8", newline="\n")




def _write_zip(staging_root: Path, package_root: Path, zip_path: Path) -> None:
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(package_root.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(staging_root).as_posix())


def _assert_release_package_contents(
    zip_path: Path,
    expected_language_dlls: tuple[str, ...],
    platform: str,
    *,
    flavor: ReleasePackageFlavorSpec = RELEASE_PACKAGE_FLAVORS[0],
) -> None:
    with zipfile.ZipFile(zip_path, "r") as archive:
        entry_names = [name.replace("\\", "/") for name in archive.namelist()]
        entry_set = set(entry_names)
        stale_root_entries = [name for name in entry_names if name.startswith("eMule/")]
        if stale_root_entries:
            sample = "\n".join(stale_root_entries[:20])
            raise RuntimeError(f"Release package contains retired eMule root entries; use {EMULEBB_PACKAGE_ROOT_NAME}/:\n{sample}")
        required_entries = (
            f"{EMULEBB_PACKAGE_ROOT_NAME}/{flavor.executable_name}",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/README.md",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/RELEASE-NOTES.md",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/LICENSE-NOTICE.txt",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/GPL-2.0-or-later.txt",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/THIRD-PARTY-NOTICES.txt",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/SBOM.spdx.json",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/docs/REST-API-CONTRACT.md",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/docs/REST-API-OPENAPI.yaml",
            f"{EMULEBB_PACKAGE_ROOT_NAME}/docs/REST-API-PARITY-INVENTORY.md",
            *(f"{EMULEBB_PACKAGE_ROOT_NAME}/{relative_path}" for relative_path in EMULEBB_RUNTIME_ASSET_PATHS),
        )
        for required_entry in required_entries:
            if required_entry not in entry_set:
                raise RuntimeError(f"Release package is missing required entry '{required_entry}': {zip_path}")
        if flavor.executable_name != APP_EXE_NAME and f"{EMULEBB_PACKAGE_ROOT_NAME}/{APP_EXE_NAME}" in entry_set:
            raise RuntimeError(
                "Diagnostics release package must not include an emulebb.exe compatibility alias; "
                f"use {flavor.executable_name} only."
            )
        for relative_path in EMULEBB_RUNTIME_SCRIPT_PATHS:
            entry_name = f"{EMULEBB_PACKAGE_ROOT_NAME}/{relative_path}"
            script = archive.read(entry_name).decode("utf-8-sig")
            first_non_empty = next((line.strip() for line in script.splitlines() if line.strip()), "")
            if first_non_empty != "#Requires -Version 5.1":
                raise RuntimeError(f"Release package script '{entry_name}' must declare Windows PowerShell 5.1 compatibility.")
        language_dlls = sorted(name for name in entry_names if re.fullmatch(rf"{EMULEBB_PACKAGE_ROOT_NAME}/lang/[^/]+\.dll", name))
        expected_language_entries = tuple(f"{EMULEBB_PACKAGE_ROOT_NAME}/lang/{dll}" for dll in expected_language_dlls)
        missing_language_entries = [name for name in expected_language_entries if name not in entry_set]
        extra_language_entries = [name for name in language_dlls if name not in expected_language_entries]
        if missing_language_entries:
            raise RuntimeError("Release package is missing language DLLs:\n" + "\n".join(missing_language_entries))
        if extra_language_entries:
            raise RuntimeError("Release package contains unexpected language DLLs:\n" + "\n".join(extra_language_entries))
        for entry_name in (f"{EMULEBB_PACKAGE_ROOT_NAME}/{flavor.executable_name}", *language_dlls):
            _assert_pe_machine_bytes(archive.read(entry_name), platform, entry_name)
        webserver_files = [name for name in entry_names if re.fullmatch(rf"{EMULEBB_PACKAGE_ROOT_NAME}/webserver/.+[^/]", name)]
        if webserver_files:
            raise RuntimeError(
                "Release package contains legacy webserver payload that is not shipped in RC assets:\n"
                + "\n".join(webserver_files[:20])
            )
        forbidden_entries = [
            name
            for name in entry_names
            if re.search(r"(^|/)(Win32|x86)(/|$)", name)
            or re.search(r"\.(pdb|obj|ilk|idb|iobj|ipdb|tlog|lastbuildstate|vcxproj|filters|sln|aps|res|rc|rc2|cpp|c|h|hpp)$", name)
        ]
        if forbidden_entries:
            sample = "\n".join(forbidden_entries[:20])
            raise RuntimeError(f"Release package contains build/source artifacts:\n{sample}")
    print(f"Package content check: {zip_path} ({len(entry_names)} entries, {len(language_dlls)} language DLLs)")


def _assert_emulebb_rust_package_contents(zip_path: Path, platform: str = "x64", *, announce: bool = True) -> None:
    """Checks the Rust package for required runtime files and forbidden UI artifacts."""

    with zipfile.ZipFile(zip_path, "r") as archive:
        entry_names = [name.replace("\\", "/") for name in archive.namelist()]
        entry_set = set(entry_names)
        required_entries = {
            f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/emulebb-rust.exe",
            EMULEBB_RUST_PACKAGE_REQUIRED_WEBUI_ENTRY,
            f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/emulebb-rust-settings.toml",
            f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/LICENSE",
            f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/README.md",
            f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/RELEASE-SCOPE.md",
            f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/SBOM.spdx.json",
        }
        for required_entry in required_entries:
            if required_entry not in entry_set:
                raise RuntimeError(f"eMuleBB Rust package is missing required entry '{required_entry}': {zip_path}")
        forbidden_entries = sorted(
            name
            for name in entry_names
            if "emulebb-rust-ui" in Path(name).name or "emulebb-rust-diagnostics" in Path(name).name
        )
        if forbidden_entries:
            sample = "\n".join(forbidden_entries[:20])
            raise RuntimeError(f"eMuleBB Rust package contains forbidden UI/diagnostics artifacts:\n{sample}")
        root_prefix = f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/"
        outside_root = sorted(name for name in entry_names if not name.startswith(root_prefix))
        if outside_root:
            sample = "\n".join(outside_root[:20])
            raise RuntimeError(f"eMuleBB Rust package contains entries outside {EMULEBB_RUST_PACKAGE_ROOT_NAME}/:\n{sample}")
        _assert_pe_machine_bytes(
            archive.read(f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/emulebb-rust.exe"),
            platform,
            f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/emulebb-rust.exe",
        )
    if announce:
        print(f"eMuleBB Rust package content check: {zip_path} ({len(entry_names)} entries)")




def _assert_pe_machine(path: Path, platform: str) -> None:
    """Checks that one PE file matches the selected package platform."""

    _assert_pe_machine_bytes(path.read_bytes(), platform, str(path))


def _assert_release_binary_diagnostics(path: Path, flavor: ReleasePackageFlavorSpec) -> None:
    """Checks that one package binary has exactly the diagnostics expected for its flavor."""

    _assert_binary_marker_state(
        path,
        markers=STARTUP_DIAGNOSTICS_BINARY_MARKERS,
        expected=flavor.enable_startup_diagnostics,
        description="startup diagnostics support",
        enable_property="/p:EnableStartupDiagnostics=true",
        disable_property="/p:EnableStartupDiagnostics=false",
    )
    _assert_binary_marker_state(
        path,
        markers=PACKET_DIAGNOSTICS_BINARY_MARKERS,
        expected=flavor.enable_packet_diagnostics,
        description="packet diagnostics support",
        enable_property="/p:EnablePacketDiagnostics=true",
        disable_property="/p:EnablePacketDiagnostics=false",
    )
    _assert_binary_marker_state(
        path,
        markers=UPLOAD_SLOT_DIAGNOSTICS_BINARY_MARKERS,
        expected=flavor.enable_upload_slot_diagnostics,
        description="upload slot diagnostics support",
        enable_property="/p:EnableUploadSlotDiagnostics=true",
        disable_property="/p:EnableUploadSlotDiagnostics=false",
    )
    _assert_binary_marker_state(
        path,
        markers=DOWNLOAD_SLOT_DIAGNOSTICS_BINARY_MARKERS,
        expected=flavor.enable_download_slot_diagnostics,
        description="download slot diagnostics support",
        enable_property="/p:EnableDownloadSlotDiagnostics=true",
        disable_property="/p:EnableDownloadSlotDiagnostics=false",
    )
    _assert_binary_marker_state(
        path,
        markers=BAD_PEER_DIAGNOSTICS_BINARY_MARKERS,
        expected=flavor.enable_bad_peer_diagnostics,
        description="bad-peer diagnostics support",
        enable_property="/p:EnableBadPeerDiagnostics=true",
        disable_property="/p:EnableBadPeerDiagnostics=false",
    )
    _assert_binary_marker_state(
        path,
        markers=KAD_DIAGNOSTICS_BINARY_MARKERS,
        expected=flavor.enable_kad_diagnostics,
        description="Kad diagnostics support",
        enable_property="/p:EnableKadDiagnostics=true",
        disable_property="/p:EnableKadDiagnostics=false",
    )


def _assert_binary_marker_state(
    path: Path,
    *,
    markers: tuple[bytes, ...],
    expected: bool,
    description: str,
    enable_property: str,
    disable_property: str,
) -> None:
    """Checks marker presence or absence in a compiled binary."""

    payload = path.read_bytes()
    found = any(marker in payload for marker in markers)
    if expected and not found:
        raise RuntimeError(
            f"Release diagnostics package binary is missing {description}; "
            f"rebuild {path} with {enable_property}."
        )
    if not expected and found:
        raise RuntimeError(
            f"Release standard package binary still contains {description}; "
            f"rebuild {path} with {disable_property}."
        )


def _assert_startup_diagnostics_not_compiled(path: Path) -> None:
    """Rejects standard release package binaries that still include startup diagnostics support."""

    _assert_binary_marker_state(
        path,
        markers=STARTUP_DIAGNOSTICS_BINARY_MARKERS,
        expected=False,
        description="startup diagnostics support",
        enable_property="/p:EnableStartupDiagnostics=true",
        disable_property="/p:EnableStartupDiagnostics=false",
    )


def _assert_pe_machine_bytes(payload: bytes, platform: str, label: str) -> None:
    """Checks that one PE payload from a ZIP matches the selected package platform."""

    machine = _pe_machine(payload, label)
    expected = PE_MACHINES[platform]
    if machine != expected:
        raise RuntimeError(f"PE architecture mismatch for {label}: got 0x{machine:04X}, expected {platform}.")
    if platform == "x86":
        pe_offset = struct.unpack_from("<I", payload, 0x3C)[0]
        optional_header = pe_offset + 24
        if pe_offset < 0x40 or len(payload) < optional_header:
            raise RuntimeError(f"Invalid PE32 optional header for {label}.")
        optional_size = struct.unpack_from("<H", payload, pe_offset + 20)[0]
        # PE32 has 96 fixed bytes before the variable data directories.
        if (optional_size < 96 or len(payload) < optional_header + optional_size
                or struct.unpack_from("<H", payload, optional_header)[0] != 0x10B):
            raise RuntimeError(f"Invalid PE32 optional header for {label}.")


def _pe_machine(payload: bytes, label: str) -> int:
    """Returns the COFF machine type from a PE payload."""

    if len(payload) < 0x40 or payload[:2] != b"MZ":
        raise RuntimeError(f"Not a PE file: {label}")
    pe_offset = struct.unpack_from("<I", payload, 0x3C)[0]
    if pe_offset < 0 or pe_offset + 6 > len(payload):
        raise RuntimeError(f"Invalid PE header offset in {label}")
    if payload[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise RuntimeError(f"Invalid PE signature in {label}")
    return struct.unpack_from("<H", payload, pe_offset + 4)[0]


def _app_mod_release_version(app_root: Path) -> str:
    version_header_path = app_root / "srchybrid" / "Version.h"
    if not version_header_path.is_file():
        raise RuntimeError(f"Cannot read missing app version header: {version_header_path}")
    parts: dict[str, int] = {}
    pattern = re.compile(r"^\s*#define\s+MOD_RELEASE_VERSION_(MAJOR|MINOR|PATCH)\s+(\d+)\s*$")
    for line in version_header_path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = pattern.match(line)
        if match:
            parts[match.group(1)] = int(match.group(2))
    for required_part in ("MAJOR", "MINOR", "PATCH"):
        if required_part not in parts:
            raise RuntimeError(f"Cannot find MOD_RELEASE_VERSION_{required_part} in {version_header_path}")
    return f"{parts['MAJOR']}.{parts['MINOR']}.{parts['PATCH']}"


def _assert_package_version_matches_app(app_root: Path, release_version: str) -> None:
    app_release_version = _app_mod_release_version(app_root)
    if _base_release_version(release_version) != app_release_version:
        raise RuntimeError(
            f"package release version mismatch: --release-version is '{release_version}' "
            f"but app MOD_RELEASE_VERSION is '{app_release_version}'."
        )


def _is_release_version(release_version: str) -> bool:
    return any(pattern.fullmatch(release_version)
               for pattern in (RELEASE_VERSION_PATTERN, RUST_NIGHTLY_VERSION_PATTERN))


def _base_release_version(release_version: str) -> str:
    return release_version.split("-", 1)[0]


def _assert_path_under_root(path: Path, root: Path, label: str) -> None:
    resolved_path = path.resolve()
    resolved_root = root.resolve()
    try:
        resolved_path.relative_to(resolved_root)
    except ValueError as exc:
        raise RuntimeError(f"{label} resolved outside expected root: {resolved_path}") from exc


def _sha1(path: Path) -> str:
    digest = hashlib.sha1()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _zip_entry_hashes(zip_path: Path) -> dict[str, str]:
    """Returns SHA-256 hashes for every file entry in a release ZIP."""

    hashes: dict[str, str] = {}
    with zipfile.ZipFile(zip_path, "r") as archive:
        for name in sorted(archive.namelist()):
            if name.endswith("/"):
                continue
            hashes[name.replace("\\", "/")] = hashlib.sha256(archive.read(name)).hexdigest()
    return hashes
