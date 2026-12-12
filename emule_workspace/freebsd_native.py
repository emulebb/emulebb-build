"""Convert an audited FreeBSD archive into a native, manually launched package."""

from __future__ import annotations

import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from . import release
from .freebsd_portable import FREEBSD_PORTS, FREEBSD_VERSION
from .release_candidate import HASH, SHA, _fields, _object, _read
from .workstreams import _safe_path


_ARCHITECTURES = {"x64": ("amd64",), "arm64": ("aarch64", "arm64")}
_PREFIX = "usr/local"
_APP = f"{_PREFIX}/libexec/emulebb-rust"
_DOCS = f"{_PREFIX}/share/doc/emulebb-rust"
_DAEMON = "emulebb-rust/emulebb-rust"
_PORTABLE_DOCS = {
    "LICENSE", "RELEASE-SCOPE.md", "licenses/MiniUPnPc-LICENSE", "licenses/libpcpnatpmp-COPYING",
}
_PORTABLE_ONLY = {"README.txt", "emulebb-rust-settings.toml"}


def _input_hash(path: Path, expected: object, description: str) -> None:
    if (not isinstance(expected, str) or HASH.fullmatch(expected) is None
            or path.is_symlink() or not path.is_file() or release._sha256(path) != expected):
        raise RuntimeError(f"The {description} differs from its required SHA-256")


def _stage_archive(archive: Path, metadata: dict, root: Path, sbom: Path) -> None:
    """Copy only audited regular files into their package-owned destinations."""
    hashes = _object(metadata.get("files"), "FreeBSD archive file inventory")
    expected = {"emulebb-rust/" + name for name in _PORTABLE_DOCS | _PORTABLE_ONLY}
    if not (expected | {_DAEMON, "emulebb-rust/webui/index.html"}) <= hashes.keys():
        raise RuntimeError("The FreeBSD archive lacks required runtime or license files")
    if hashes[_DAEMON] != metadata.get("daemonSha256"):
        raise RuntimeError("The FreeBSD archive daemon differs from its ABI audit")
    pending = {**hashes, "emulebb-rust/SBOM.spdx.json": metadata["sbomSha256"]}
    with tarfile.open(archive, "r|zst") as bundle:
        for member in bundle:
            if member.isdir():
                continue
            name = member.name.removeprefix("emulebb-rust/")
            if (not member.isfile() or member.name not in pending or name == member.name
                    or not all(re.fullmatch(r"[A-Za-z0-9_.-]+", part) and part not in {".", ".."}
                               for part in name.split("/"))):
                raise RuntimeError("The FreeBSD archive contains an invalid or duplicate file")
            if name == "SBOM.spdx.json" or name in _PORTABLE_ONLY:
                destination = root.parent / name
            elif name in _PORTABLE_DOCS:
                destination = root / _DOCS / name
            elif name == "emulebb-rust" or name.startswith("webui/"):
                destination = root / _APP / name
            else:
                raise RuntimeError("The FreeBSD archive contains an unexpected payload file")
            destination.parent.mkdir(parents=True, exist_ok=True)
            with bundle.extractfile(member) as source, destination.open("xb") as target:
                shutil.copyfileobj(source, target)
            _input_hash(destination, pending.pop(member.name), "staged FreeBSD payload")
    if pending:
        raise RuntimeError("The FreeBSD archive omits files from its manifest")

    # WHY: the ready configuration is a template; the running daemon must own
    # an independent profile that pkg upgrades and uninstalls never touch.
    shutil.move(root.parent / "emulebb-rust-settings.toml", root / _DOCS / "settings.example.toml")
    (root / _DOCS / "README.txt").write_text(
        "Launch eMuleBB Rust manually as an unprivileged user:\n\n"
        '    install -d -m 700 "$HOME/.emulebb-rust"\n'
        '    emulebb-rust --profile "$HOME/.emulebb-rust"\n\n'
        "The profile contains the live configuration and persistent data.\n"
        "Use a fresh writable profile for the first launch. Stop the daemon and back up the\n"
        "profile before upgrading. Use the same profile when starting the new package.\n"
        "Open http://127.0.0.1:20017/ and use the credential saved in the profile.\n"
        "Replace a shared starter credential before exposing the API.\n",
        encoding="utf-8", newline="\n",
    )
    launcher = root / _PREFIX / "bin/emulebb-rust"
    launcher.parent.mkdir(parents=True)
    launcher.write_text(f'#!/bin/sh\nexec /{_APP}/emulebb-rust "$@"\n', encoding="utf-8", newline="\n")
    for executable in (launcher, root / _APP / "emulebb-rust"):
        executable.chmod(0o755)
    _input_hash(sbom, metadata["sbomSha256"], "portable FreeBSD SBOM")


def build_freebsd_native(*, archive: Path, expected_manifest_sha256: str, expected_source_sha: str,
                         version: str, channel: str, architecture: str, pkg: Path, pkg_sha256: str,
                         output_root: Path, destination: Path) -> Path:
    """Build and identify a native package on FreeBSD using a pinned pkg executable."""
    machine_names = _ARCHITECTURES[architecture]
    native_cpu = machine_names[0]
    os_version = platform.release()
    if (not sys.platform.startswith("freebsd") or platform.machine() not in machine_names
            or re.fullmatch(re.escape(FREEBSD_VERSION) + r"-RELEASE(?:-p[0-9]+)?", os_version) is None):
        raise RuntimeError(f"Native packaging requires FreeBSD {FREEBSD_VERSION}-RELEASE on {native_cpu}")
    if SHA.fullmatch(expected_source_sha) is None or HASH.fullmatch(expected_manifest_sha256) is None:
        raise RuntimeError("FreeBSD native packaging requires a full source revision and pinned archive manifest")
    if (not release._is_release_version(version)
            or channel == "stable" and release.STABLE_VERSION_PATTERN.fullmatch(version) is None
            or channel == "nightly" and not release.matches_rust_nightly(version, source=expected_source_sha)):
        raise RuntimeError("The selected FreeBSD version does not match its release channel and source")
    pkg = pkg.absolute()
    _input_hash(pkg, pkg_sha256, "native pkg tool")
    destination = _safe_path(output_root.resolve(strict=True), destination.expanduser())
    if destination.exists():
        raise RuntimeError("Select a fresh FreeBSD native package output directory")
    slug = f"freebsd-{architecture}"
    stem = f"emulebb-rust-v{version}-{slug}"
    target, _, _, sysroot_sha256 = FREEBSD_PORTS[architecture]
    manifest = archive.with_name(archive.name + ".manifest.json")
    if manifest.is_symlink():
        raise RuntimeError("The portable FreeBSD manifest must be a regular file")
    metadata = _read(manifest, expected_sha256=expected_manifest_sha256)
    _fields(metadata, {
        "schema": "emulebb.rust.package/2", "package": "emulebb-rust", "sourceDirty": False,
        "asset": stem + ".tar.zst", "sbom": stem + ".sbom.spdx.json", "version": version, "channel": channel,
        "target": target, "platform": slug, "minimumFreeBSD": FREEBSD_VERSION, "sysrootSha256": sysroot_sha256,
    }, "Portable FreeBSD manifest")
    source = _object(metadata.get("source"), "FreeBSD source repositories")
    rust = _object(source.get("emulebbRust"), "FreeBSD Rust source")
    _fields(rust, {"commit": expected_source_sha}, "FreeBSD Rust source")
    _input_hash(archive, metadata.get("sha256"), "portable FreeBSD archive")

    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".freebsd-native-", dir=destination.parent) as temporary:
        scratch = Path(temporary)
        stage, output = scratch / "stage", scratch / "package"
        output.mkdir()
        _stage_archive(archive, metadata, stage, archive.with_name(metadata["sbom"]))
        files = {
            "/" + path.relative_to(stage).as_posix(): {
                "uname": "root", "gname": "wheel",
                "perm": "0755" if path.name == "emulebb-rust" else "0644",
            }
            for path in sorted(stage.rglob("*")) if path.is_file()
        }
        native_version = version.replace("-", ".")
        abi = f"FreeBSD:{FREEBSD_VERSION.split('.')[0]}:{native_cpu}"
        pkg_manifest = scratch / "+MANIFEST"
        pkg_manifest.write_text(json.dumps({
            "name": "emulebb-rust", "version": native_version, "origin": "net-p2p/emulebb-rust",
            "comment": "eMuleBB Rust eD2K and Kad daemon", "desc": "Headless eMuleBB daemon and browser WebUI.",
            "maintainer": "emulebb@users.noreply.github.com", "www": "https://github.com/emulebb/emulebb-rust",
            "prefix": "/" + _PREFIX, "abi": abi, "licenses": ["GPLv2"], "licenselogic": "single", "files": files,
        }, indent=2) + "\n", encoding="utf-8", newline="\n")
        subprocess.run([str(pkg), "create", "-n", "-f", "tzst", "-M", str(pkg_manifest),
                        "-r", str(stage), "-o", str(output)], check=True, timeout=300)
        native_pkg = output / f"emulebb-rust-{native_version}.pkg"
        if native_pkg.is_symlink() or not native_pkg.is_file() or native_pkg.stat().st_size == 0:
            raise RuntimeError("pkg create did not produce the expected native package")
        asset = native_pkg.rename(output / (stem + ".pkg"))
        receipt = output / (asset.name + ".manifest.json")
        receipt.write_text(json.dumps({
            "schema": "emulebb.rust.freebsd-native-package/1", "source": source, "sourceDirty": False,
            **release._emulebb_rust_artifact_origin(),
            "version": version, "pkgVersion": native_version, "channel": channel, "target": target,
            "platform": slug, "osVersion": os_version, "abi": abi, "pkgToolSha256": pkg_sha256,
            "asset": asset.name, "sha256": release._sha256(asset),
            "archiveSha256": metadata["sha256"], "archiveManifestSha256": expected_manifest_sha256,
            "archiveSbomSha256": metadata["sbomSha256"],
            "daemonSha256": metadata["daemonSha256"],
            "files": {name: release._sha256(stage / name.lstrip("/")) for name in files},
        }, indent=2) + "\n", encoding="utf-8", newline="\n")
        release._write_sha256sums(output / "SHA256SUMS", (asset, receipt))
        _safe_path(output_root.resolve(strict=True), destination)
        if destination.exists():
            raise RuntimeError("FreeBSD native package output appeared during production")
        output.rename(destination)
    return destination / asset.name
