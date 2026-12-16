"""Build source-bound FreeBSD portable archives using an official sysroot."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib

from . import release
from .layout import WorkspaceLayout
from .python_runtime import download_verified
from .workstreams import _safe_path


FREEBSD_VERSION = "15.1"
FREEBSD_PORTS = {
    "x64": ("x86_64-unknown-freebsd", 62, "amd64/amd64",
            "3768988b151c20f965679062b065c63a977d6bbb9f47fd83695ec2c40790c18f"),
    "arm64": ("aarch64-unknown-freebsd", 183, "arm64/aarch64",
              "5b7a46a0abfbe23a1d4454b5600e2efcfce16b705bc7e9c851c37470c035ef98"),
}


def _verify_freebsd_daemon(executable: Path, machine: int) -> str:
    """Audit the native FreeBSD ABI before the executable enters the archive."""
    if executable.is_symlink() or not executable.is_file():
        raise RuntimeError("FreeBSD packaging requires the exact regular executable")
    with executable.open("rb") as daemon:
        header = daemon.read(64)
    if (len(header) != 64 or header[:8] != b"\x7fELF\x02\x01\x01\x09"
            or struct.unpack_from("<H", header, 18)[0] != machine):
        raise RuntimeError("The FreeBSD executable has the wrong ELF ABI")
    elf = subprocess.check_output(
        ["readelf", "--wide", "--program-headers", "--dynamic", str(executable)],
        env={**os.environ, "LC_ALL": "C"}, text=True, timeout=30,
    )
    if (re.findall(r"Requesting program interpreter:\s*([^\]\s]+)", elf) != ["/libexec/ld-elf.so.1"]
            or "libc.so.7" not in re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", elf)):
        raise RuntimeError("The FreeBSD executable has the wrong runtime loader or libc")
    return release._sha256(executable)


def _write_package(layout: WorkspaceLayout, *, scratch: Path, rust: Path,
                   daemon: Path, webui: Path, architecture: str, version: str,
                   channel: str, provenance: dict, toolchain: str) -> Path:
    target, machine, _, sysroot_sha256 = FREEBSD_PORTS[architecture]
    executable_sha256 = _verify_freebsd_daemon(daemon, machine)
    if (webui.is_symlink() or not (webui / "index.html").is_file()
            or any(path.is_symlink() for path in webui.rglob("*"))):
        raise RuntimeError("FreeBSD portable packaging requires built, link-free WebUI assets")

    platform = f"freebsd-{architecture}"
    name = f"emulebb-rust-v{version}-{platform}.tar.zst"
    package = scratch / "package"
    package.mkdir()
    stage = scratch / "stage/emulebb-rust"
    # WHY: emulebb-profile-init is a Linux-only container helper.
    release._stage_portable_payload(layout, rust_root=rust, stage=stage, executable=daemon, webui=webui)
    (stage / "README.txt").write_text(
        f"eMuleBB Rust {version} for FreeBSD {FREEBSD_VERSION} and newer, {architecture}.\n"
        "Extract the archive and run ./emulebb-rust as an unprivileged user.\n"
        "Use --profile <writable-directory> to select another profile. Keep the WebUI beside the daemon.\n"
        "Open http://127.0.0.1:20017/ and enter the credential from the profile settings.\n"
        "Replace the shared starter credential before exposing the API.\n"
        "Use FreeBSD system routing and firewall rules for VPN-only operation.\n",
        encoding="utf-8", newline="\n",
    )
    document = release._build_spdx_sbom(
        name=f"eMuleBB Rust {version} FreeBSD {architecture} package",
        namespace=f"https://github.com/emulebb/emulebb-rust/releases/download/rust-v{version}/{name}.sbom",
        package_name=f"emulebb-rust-{version}-{platform}", package_version=version,
        package_license="GPL-2.0-only", package_comment="Portable FreeBSD daemon and packaged WebUI.",
        package_root=stage, release_root=package, components=release._emulebb_rust_sbom_components(layout, rust),
    )
    embedded = stage / "SBOM.spdx.json"
    embedded.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
    sbom = package / (name.removesuffix(".tar.zst") + ".sbom.spdx.json")
    shutil.copyfile(embedded, sbom)
    archive = package / name
    release._write_emulebb_rust_portable_archive(stage, archive)
    manifest = package / (name + ".manifest.json")
    manifest.write_text(json.dumps({
        **provenance, "package": "emulebb-rust", "version": version, "channel": channel,
        "baseVersion": release._emulebb_rust_workspace_version(rust), "target": target, "platform": platform,
        "asset": name, "sha256": release._sha256(archive), "sbom": sbom.name, "sbomSha256": release._sha256(sbom),
        "files": release._staged_package_file_hashes(stage), "minimumFreeBSD": FREEBSD_VERSION,
        "daemonSha256": executable_sha256, "sysrootSha256": sysroot_sha256,
        "rustToolchain": toolchain, "cargoLockSha256": release._sha256(rust / "Cargo.lock"),
        "buildExecution": "cross",
    }, indent=2) + "\n", encoding="utf-8", newline="\n")
    release._write_sha256sums(package / "SHA256SUMS", (archive, manifest, sbom))
    if release._sha256(stage / "emulebb-rust") != executable_sha256:
        raise RuntimeError("The FreeBSD executable changed during staging")
    return archive


def build_freebsd_port(layout: WorkspaceLayout, *, architecture: str, version: str,
                       expected_source_sha: str, destination: Path, hosted_job: bool = False) -> Path:
    """Cross-build and stage a FreeBSD archive below the inherited output root."""
    if sys.platform != "linux" or architecture not in FREEBSD_PORTS:
        raise RuntimeError("FreeBSD cross-build requires a Linux host and a supported target")
    rust = layout.emulebb_rust_repo_root.resolve()
    output = layout.output_root.resolve()
    if output.is_relative_to(layout.emule_workspace_root.resolve()):
        raise RuntimeError("FreeBSD packaging output must be outside the source workspace")
    destination = _safe_path(output, destination.expanduser())
    if destination.exists():
        raise RuntimeError("Select a fresh FreeBSD output directory")
    release._assert_emulebb_rust_version_matches(rust, version)
    provenance = release._emulebb_rust_package_provenance(layout, rust)
    if provenance["source"]["emulebbRust"]["commit"] != expected_source_sha:
        raise RuntimeError("FreeBSD cross-build source differs from the selected revision")
    channel = "development"
    if provenance["origin"] == "github-actions":
        channel = "stable" if os.environ.get("RELEASE_CHANNEL") == "stable" else "nightly"
    toolchain = tomllib.loads((rust / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", toolchain) is None:
        raise RuntimeError("The FreeBSD cross-build requires a pinned stable Rust toolchain")
    required_tools = ("clang", "llvm-ar", "ld.lld", "readelf", "tar", "rustup", "cargo", "npm")
    missing = [name for name in required_tools if shutil.which(name) is None]
    if missing:
        raise RuntimeError(f"FreeBSD cross-build requires host tools: {', '.join(missing)}")
    clang, llvm_ar = shutil.which("clang"), shutil.which("llvm-ar")
    assert clang is not None and llvm_ar is not None
    target, _, directory, pinned_digest = FREEBSD_PORTS[architecture]
    miniupnp, pcpnatpmp = release._emulebb_rust_native_source_roots(layout)
    base = _safe_path(output, output / "cache/freebsd-sysroots" / (pinned_digest + ".txz"))
    download_verified(f"https://download.freebsd.org/releases/{directory}/{FREEBSD_VERSION}-RELEASE/base.txz",
                      base, pinned_digest, progress_label="FreeBSD sysroot")
    destination.parent.mkdir(parents=True, exist_ok=True)

    def build_timeout(local_seconds: int) -> int | None:
        # The reusable Actions job bounds extraction, compilation and packaging together.
        return None if hosted_job else local_seconds

    with TemporaryDirectory(prefix=".freebsd-port-", dir=destination.parent) as temporary:
        scratch = Path(temporary)
        sysroot = scratch / "sysroot"
        sysroot.mkdir()
        subprocess.run(["tar", "-xJf", str(base), "-C", str(sysroot), "--no-same-owner", "--no-same-permissions"],
                       check=True, timeout=build_timeout(180))
        linker = scratch / "freebsd-clang"
        command = shlex.join([clang, f"--target={target}{FREEBSD_VERSION}", f"--sysroot={sysroot}", "-fuse-ld=lld"])
        linker.write_text(f'#!/bin/sh\nexec {command} "$@"\n', encoding="utf-8", newline="\n")
        linker.chmod(0o700)
        normalized = target.replace("-", "_")
        environment = {**os.environ, f"CC_{normalized}": str(linker), f"AR_{normalized}": llvm_ar,
                       f"CARGO_TARGET_{normalized.upper()}_LINKER": str(linker),
                       "MINIUPNP_ROOT": str(miniupnp), "PCPNATPMP_ROOT": str(pcpnatpmp),
                       "EMULEBB_RELEASE_VERSION": version, "EMULEBB_RELEASE_CHANNEL": channel,
                       "EMULEBB_SOURCE_REVISION": expected_source_sha}
        subprocess.run(["rustup", "toolchain", "install", toolchain, "--profile", "minimal", "--target", target],
                       check=True, timeout=build_timeout(600))
        cargo = ["cargo", f"+{toolchain}"]
        # Cross-compilation also builds host-side scripts and proc macros.
        subprocess.run([*cargo, "fetch", "--locked"],
                       cwd=rust, env=environment, check=True, timeout=build_timeout(900))
        build_target = scratch / "cargo-target"
        subprocess.run([*cargo, "build", "--offline", "--locked", "--release", "--jobs", "2",
                        "--target", target, "--target-dir", str(build_target), "-p", "emulebb-daemon",
                        "--bin", "emulebb-rust"], cwd=rust, env=environment, check=True, timeout=build_timeout(5400))
        webui = scratch / "webui"
        subprocess.run([sys.executable, "-B", str(rust / "tools/build_webui.py"), "--stage-dir", str(webui),
                        "--output-root", str(scratch)],
                       cwd=rust, check=True, timeout=build_timeout(900))
        archive = _write_package(
            layout, scratch=scratch, rust=rust, daemon=build_target / target / "release/emulebb-rust",
            webui=webui, architecture=architecture, version=version, channel=channel,
            provenance=provenance, toolchain=toolchain,
        )
        release._assert_emulebb_rust_package_provenance(layout, rust, provenance)
        if destination.exists():
            raise RuntimeError("FreeBSD output appeared during packaging")
        _safe_path(output, destination)
        archive.parent.rename(destination)
    return destination / archive.name
