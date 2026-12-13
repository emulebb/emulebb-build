"""Convert an audited FreeBSD archive into a native, manually launched package."""

from __future__ import annotations

import hashlib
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


def _write_json(path: Path, record: dict) -> None:
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n")


def _fresh_destination(output_root: Path, destination: Path) -> Path:
    destination = _safe_path(output_root.resolve(strict=True), destination.expanduser())
    if destination.exists():
        raise RuntimeError("Select a fresh FreeBSD native package output directory")
    return destination


def stage_freebsd_native(*, archive: Path, expected_manifest_sha256: str, expected_source_sha: str,
                         version: str, channel: str, architecture: str, output_root: Path,
                         destination: Path) -> Path:
    """Stage the exact portable input for pkg create and return the host authority path."""
    if SHA.fullmatch(expected_source_sha) is None or HASH.fullmatch(expected_manifest_sha256) is None:
        raise RuntimeError("FreeBSD native packaging requires a full source revision and pinned archive manifest")
    if (channel not in {"development", "stable", "nightly"} or not release._is_release_version(version)
            or channel == "stable" and release.STABLE_VERSION_PATTERN.fullmatch(version) is None
            or channel == "nightly" and not release.matches_rust_nightly(version, source=expected_source_sha)):
        raise RuntimeError("The selected FreeBSD version does not match its release channel and source")

    destination = _fresh_destination(output_root, destination)
    slug = f"freebsd-{architecture}"
    stem = f"emulebb-rust-v{version}-{slug}"
    target, _, _, sysroot_sha256 = FREEBSD_PORTS[architecture]
    manifest = archive.with_name(archive.name + ".manifest.json")
    _input_hash(manifest, expected_manifest_sha256, "portable FreeBSD manifest")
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
    with TemporaryDirectory(prefix=".freebsd-native-stage-", dir=destination.parent) as temporary:
        scratch = Path(temporary)
        staged = scratch / "native"
        stage = staged / "stage"
        _stage_archive(archive, metadata, stage, archive.with_name(metadata["sbom"]))
        (staged / "README.txt").unlink()
        (staged / "SBOM.spdx.json").unlink()

        native_version = version.replace("-", ".")
        cpu = _ARCHITECTURES[architecture][0]
        abi = f"FreeBSD:{FREEBSD_VERSION.split('.')[0]}:{cpu}"
        package_identity = {
            "name": "emulebb-rust", "version": native_version, "origin": "net-p2p/emulebb-rust",
            "comment": "eMuleBB Rust eD2K and Kad daemon", "desc": "Headless eMuleBB daemon and browser WebUI.",
            "maintainer": "emulebb@users.noreply.github.com", "www": "https://github.com/emulebb/emulebb-rust",
            "prefix": "/" + _PREFIX, "abi": abi, "licenses": ["GPLv2"], "licenselogic": "single",
        }
        files, native_files = {}, {}
        for path in sorted(stage.rglob("*")):
            if path.is_file():
                name = "/" + path.relative_to(stage).as_posix()
                mode = "0755" if name in {f"/{_APP}/emulebb-rust", f"/{_PREFIX}/bin/emulebb-rust"} else "0644"
                files[name] = {"sha256": release._sha256(path), "sizeBytes": path.stat().st_size, "perm": mode}
                native_files[name] = {"uname": "root", "gname": "wheel", "perm": mode}
        pkg_manifest = staged / "+MANIFEST"
        _write_json(pkg_manifest, {**package_identity, "files": native_files})
        _write_json(staged / "stage.json", {
            "schema": "emulebb.rust.freebsd-native-stage/1", "source": source, "sourceDirty": False,
            "version": version, "channel": channel, "target": target, "platform": slug, "cpu": cpu,
            "asset": stem + ".pkg", "nativeFilename": f"emulebb-rust-{native_version}.pkg",
            "pkgManifestSha256": release._sha256(pkg_manifest), "package": package_identity, "files": files,
            "archiveSha256": metadata["sha256"], "archiveManifestSha256": expected_manifest_sha256,
            "archiveSbomSha256": metadata["sbomSha256"], "daemonSha256": metadata["daemonSha256"],
        })
        _input_hash(archive, metadata["sha256"], "portable FreeBSD archive")
        staged.rename(_fresh_destination(output_root, destination))
    return destination / "stage.json"


def _verify_native_pkg(path: Path, expected: dict) -> None:
    """Read back pkg's install metadata and compare regular member bytes without extracting."""
    manifest_names = {"+MANIFEST", "+COMPACT_MANIFEST"}
    seen = set()
    files = expected["files"]
    with tarfile.open(path, "r|zst") as bundle:
        for member in bundle:
            name = member.name
            if member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE} or name in seen or name not in manifest_names | files.keys():
                raise RuntimeError("Native FreeBSD package contains an unexpected, duplicate or non-regular member")
            seen.add(name)
            with bundle.extractfile(member) as stream:
                if name in manifest_names:
                    if member.size > 1024 * 1024:
                        raise RuntimeError("Native FreeBSD install manifest exceeds the size limit")
                    document = json.load(stream, object_pairs_hook=_unique_json_fields)
                    _verify_install_manifest(_object(document, name), expected, full=name == "+MANIFEST")
                else:
                    record = files[name]
                    if (member.size != record["sizeBytes"] or member.mode != int(record["perm"], 8)
                            or (member.uname, member.gname) != ("root", "wheel")
                            or hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]):
                        raise RuntimeError(f"Native FreeBSD package member differs from the approved stage: {name}")
    if seen != manifest_names | files.keys():
        raise RuntimeError("Native FreeBSD package is missing approved members")


def _unique_json_fields(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise RuntimeError("Native FreeBSD install manifest contains duplicate fields")
    return result


def _verify_install_manifest(document: dict, expected: dict, *, full: bool) -> None:
    # WHY: pkg acts on the embedded install manifest. Matching payload bytes
    # alone does not prove which files it registers or what it runs on install.
    fields = {**expected["package"], "flatsize": sum(row["sizeBytes"] for row in expected["files"].values())}
    _fields(document, fields, "Native FreeBSD install manifest")
    extra = document.keys() - fields.keys() - {"files", "arch", "shlibs_required", "shlibs_provided", "annotations"}
    if extra or ("files" in document) != full:
        raise RuntimeError("Native FreeBSD install manifest has unapproved package metadata")
    annotations = _object(document.get("annotations", {}), "Native FreeBSD package annotations")
    if annotations.keys() - {"FreeBSD_version"}:
        raise RuntimeError("Native FreeBSD install manifest has unapproved package annotations")
    if full:
        files = _object(document["files"], "Native FreeBSD installed files")
        if files.keys() != expected["files"].keys():
            raise RuntimeError("Native FreeBSD install manifest registers different files")
        for name, record in files.items():
            record = _object(record, name)
            attributes = {
                "uname": "root", "gname": "wheel", "perm": expected["files"][name]["perm"],
            }
            _fields(record, attributes, "Native FreeBSD installed file attributes")
            if record.keys() - attributes.keys() - {"sum", "mtime"}:
                raise RuntimeError("Native FreeBSD install manifest has unapproved file attributes")


def _valid_guest_os(version: str) -> bool:
    return re.fullmatch(re.escape(FREEBSD_VERSION) + r"-RELEASE(?:-p[0-9]+)?", version) is not None


def admit_freebsd_native(*, stage_manifest: Path, expected_stage_sha256: str, package: Path,
                         guest_receipt: Path, expected_receipt_sha256: str, expected_pkg_tool_sha256: str,
                         output_root: Path, destination: Path) -> Path:
    """Admit guest pkg output against the host stage and independently selected guest receipt pins."""
    _input_hash(stage_manifest, expected_stage_sha256, "FreeBSD host stage manifest")
    expected = _read(stage_manifest, expected_sha256=expected_stage_sha256)
    _fields(expected, {"schema": "emulebb.rust.freebsd-native-stage/1", "sourceDirty": False}, "FreeBSD host stage")
    version, slug = expected.get("version"), expected.get("platform")
    if (not isinstance(version, str) or not release._is_release_version(version)
            or not isinstance(slug, str) or slug.removeprefix("freebsd-") not in FREEBSD_PORTS
            or not slug.startswith("freebsd-") or expected.get("asset") != f"emulebb-rust-v{version}-{slug}.pkg"):
        raise RuntimeError("FreeBSD host stage has an invalid package asset name")
    _input_hash(guest_receipt, expected_receipt_sha256, "FreeBSD guest packaging receipt")
    guest = _read(guest_receipt, expected_sha256=expected_receipt_sha256)
    if HASH.fullmatch(expected_pkg_tool_sha256) is None:
        raise RuntimeError("Native FreeBSD packaging requires a pinned pkg executable")
    _fields(guest, {
        "schema": "emulebb.rust.freebsd-native-guest-package/1", "stageSha256": expected_stage_sha256,
        "pkgManifestSha256": expected["pkgManifestSha256"], "file": expected["nativeFilename"],
        "pkgToolSha256": expected_pkg_tool_sha256, "os": "FreeBSD", "cpu": expected["cpu"],
    }, "FreeBSD guest packaging receipt")
    if not isinstance(guest.get("osVersion"), str) or not _valid_guest_os(guest["osVersion"]):
        raise RuntimeError("FreeBSD guest packaging receipt has the wrong OS version")
    _input_hash(package, guest.get("sha256"), "guest-built FreeBSD package")

    destination = _fresh_destination(output_root, destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".freebsd-native-admit-", dir=destination.parent) as temporary:
        output = Path(temporary) / "package"
        output.mkdir()
        asset = output / expected["asset"]
        shutil.copyfile(package, asset)
        # WHY: validate and publish the same owned copy even if guest media changes after readback.
        _input_hash(asset, guest["sha256"], "copied FreeBSD package")
        _verify_native_pkg(asset, expected)
        receipt = output / (asset.name + ".manifest.json")
        _write_json(receipt, {
            "schema": "emulebb.rust.freebsd-native-package/1", "source": expected["source"], "sourceDirty": False,
            **release._emulebb_rust_artifact_origin(),
            **{key: expected[key] for key in (
                "version", "channel", "target", "platform", "asset", "archiveSha256", "archiveManifestSha256",
                "archiveSbomSha256", "daemonSha256",
            )},
            "pkgVersion": expected["package"]["version"], "abi": expected["package"]["abi"],
            "osVersion": guest["osVersion"], "pkgToolSha256": guest["pkgToolSha256"], "sha256": guest["sha256"],
            "stageManifestSha256": expected_stage_sha256, "guestPackagingReceiptSha256": expected_receipt_sha256,
            "files": {name: record["sha256"] for name, record in expected["files"].items()},
        })
        release._write_sha256sums(output / "SHA256SUMS", (asset, receipt))
        output.rename(_fresh_destination(output_root, destination))
    return destination / asset.name


def build_freebsd_native(*, archive: Path, expected_manifest_sha256: str, expected_source_sha: str,
                         version: str, channel: str, architecture: str, pkg: Path, pkg_sha256: str,
                         output_root: Path, destination: Path) -> Path:
    """Run staging, pkg create and admission together on a matching native guest."""
    machine_names = _ARCHITECTURES[architecture]
    os_version = platform.release()
    if (not sys.platform.startswith("freebsd") or platform.machine() not in machine_names
            or not _valid_guest_os(os_version)):
        raise RuntimeError(f"Native packaging requires FreeBSD {FREEBSD_VERSION}-RELEASE on {machine_names[0]}")
    pkg = pkg.absolute()
    _input_hash(pkg, pkg_sha256, "native pkg tool")
    destination = _fresh_destination(output_root, destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".freebsd-native-", dir=destination.parent) as temporary:
        scratch = Path(temporary)
        stage_manifest = stage_freebsd_native(
            archive=archive, expected_manifest_sha256=expected_manifest_sha256, expected_source_sha=expected_source_sha,
            version=version, channel=channel, architecture=architecture, output_root=output_root,
            destination=scratch / "native",
        )
        staged = _read(stage_manifest)
        stage_sha256 = release._sha256(stage_manifest)
        output = scratch / "package"
        output.mkdir()
        subprocess.run([str(pkg), "create", "-n", "-f", "tzst", "-M", str(stage_manifest.with_name("+MANIFEST")),
                        "-r", str(stage_manifest.with_name("stage")), "-o", str(output)], check=True, timeout=300)
        native_pkg = output / staged["nativeFilename"]
        if native_pkg.is_symlink() or not native_pkg.is_file():
            raise RuntimeError("pkg create did not produce the expected native package")
        _input_hash(pkg, pkg_sha256, "native pkg tool")
        guest_receipt = scratch / "guest.json"
        _write_json(guest_receipt, {
            "schema": "emulebb.rust.freebsd-native-guest-package/1", "stageSha256": stage_sha256,
            "pkgManifestSha256": staged["pkgManifestSha256"], "file": native_pkg.name,
            "pkgToolSha256": pkg_sha256, "os": "FreeBSD", "osVersion": os_version, "cpu": staged["cpu"],
            "sha256": release._sha256(native_pkg),
        })
        return admit_freebsd_native(
            stage_manifest=stage_manifest, expected_stage_sha256=stage_sha256, package=native_pkg,
            guest_receipt=guest_receipt, expected_receipt_sha256=release._sha256(guest_receipt),
            expected_pkg_tool_sha256=pkg_sha256, output_root=output_root, destination=destination,
        )
