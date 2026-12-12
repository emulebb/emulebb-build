"""Build exact-source native DragonFly BSD packages with the DPorts pkg tool."""

from __future__ import annotations

import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from . import bsd_native_payload as bsd
from .release_support import SHA, _fields, _object


DRAGONFLY_VERSION = "6.4.2"
DRAGONFLY_ABI = "dragonfly:6.4:x86:64"
DRAGONFLY_TARGET = "x86_64-unknown-dragonfly"
_PREFIX = "/usr/local"
_GCC_RUNTIME = "/usr/lib/gcc80"
_BASE_LIBRARIES = (Path("/lib"), Path("/usr/lib"), Path(_GCC_RUNTIME))
_METADATA = {"+COMPACT_MANIFEST", "+MANIFEST"}


def audit_dragonfly_elf(daemon: Path) -> list[str]:
    return bsd.audit_elf(daemon, machine=62, interpreters=("/libexec/ld-elf.so.2",),
                         library_roots=_BASE_LIBRARIES, allowed_runpath=_GCC_RUNTIME)


def _unique_fields(items: list[tuple[str, object]]) -> dict:
    record = dict(items)
    if len(items) != len(record):
        raise RuntimeError("DragonFly pkg manifest contains duplicate keys")
    return record


def _verify_package(path: Path, identity: dict, installed: dict) -> None:
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("pkg create did not produce the expected DragonFly package")
    with tarfile.open(path, "r:xz") as archive:
        bsd.verify_tar_payload(archive, installed, _METADATA, archive_prefix=_PREFIX + "/")
        for name in sorted(_METADATA):
            manifest = json.loads(bsd.read_tar_metadata(archive, name), object_pairs_hook=_unique_fields)
            manifest = _object(manifest, "DragonFly pkg manifest")
            wanted = {**identity, "flatsize": sum(item["sizeBytes"] for item in installed.values())}
            _fields(manifest, wanted, "DragonFly pkg manifest")
            extra = manifest.keys() - wanted.keys() - {"shlibs_required", "shlibs_provided", "files"}
            if extra or ("files" in manifest) != (name == "+MANIFEST"):
                raise RuntimeError("DragonFly pkg manifest contains unapproved package metadata")
            if name == "+MANIFEST":
                _verify_installed_files(manifest["files"], installed)


def _verify_installed_files(registry: object, installed: dict) -> None:
    # WHY: pkg reads its install manifest independently from extracting archive members.
    # Verify both sources agree and install metadata has no additional file actions.
    actual = _object(registry, "DragonFly pkg file registry")
    expected = {f"{_PREFIX}/{name}": {
        "uname": "root", "gname": "wheel", "perm": f"{record['mode']:04o}",
    } for name, record in installed.items()}
    if actual.keys() != expected.keys():
        raise RuntimeError("DragonFly pkg manifest registers a different set of files")
    for path, attributes in expected.items():
        record = _object(actual[path], "DragonFly pkg file attributes")
        _fields(record, attributes, "DragonFly pkg file attributes")
        if record.keys() - attributes.keys() - {"sum", "mtime"}:
            raise RuntimeError("DragonFly pkg manifest contains unapproved file attributes")


def build_dragonfly_native(*, payload: Path, build_receipt: Path, expected_receipt_sha256: str, expected_source_sha: str,
                           version: str, channel: str, pkg: Path, pkg_sha256: str,
                           output_root: Path, destination: Path) -> Path:
    """Verify and package a native DragonFly x86-64 build on the supported release."""
    if (not sys.platform.startswith("dragonfly") or platform.release() != "6.4-RELEASE"
            or re.search(r"\bv?6\.4\.2-RELEASE\b", platform.version()) is None
            or platform.machine() != "x86_64"):
        raise RuntimeError(f"Native packaging requires DragonFly {DRAGONFLY_VERSION} on x86-64")
    if SHA.fullmatch(expected_source_sha) is None:
        raise RuntimeError("DragonFly packaging requires a full source revision")
    native_version = bsd.package_version(version, channel, expected_source_sha)
    pkg = pkg.absolute()
    bsd.checked_hash(pkg, pkg_sha256, "DragonFly pkg tool")
    abi = subprocess.check_output(["/usr/bin/uname", "-P"], text=True, timeout=15).strip().lower()
    if abi != DRAGONFLY_ABI:
        raise RuntimeError("DragonFly guest does not have the expected package ABI")
    slug = "dragonfly-x64"
    sources, inventory = bsd.read_build_receipt(
        build_receipt, expected_receipt_sha256, platform=slug, target=DRAGONFLY_TARGET, os_version=DRAGONFLY_VERSION,
        version=version, channel=channel, expected_source=expected_source_sha,
    )
    destination = bsd.fresh_destination(output_root, destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".dragonfly-native-", dir=destination.parent) as temporary:
        scratch = Path(temporary)
        stage, output = scratch / "stage", scratch / "package"
        output.mkdir()
        installed = bsd.stage_payload(payload, inventory, stage / _PREFIX.lstrip("/"), prefix=_PREFIX)
        libraries = audit_dragonfly_elf(stage / _PREFIX.lstrip("/") / bsd.DAEMON)
        identity = {
            "name": "emulebb-rust", "origin": "net-p2p/emulebb-rust", "version": native_version,
            "comment": "eMuleBB Rust eD2K and Kad daemon", "maintainer": "emulebb@users.noreply.github.com",
            "www": "https://github.com/emulebb/emulebb-rust", "abi": abi, "arch": abi, "prefix": _PREFIX,
            "desc": "Headless eMuleBB Rust daemon with a browser WebUI.", "licenses": ["GPLv2"], "licenselogic": "single",
        }
        files = {f"{_PREFIX}/{name}": {"uname": "root", "gname": "wheel", "perm": f"{record['mode']:04o}"}
                 for name, record in installed.items()}
        manifest = scratch / "+MANIFEST"
        manifest.write_text(json.dumps({**identity, "files": files}, indent=2) + "\n", encoding="utf-8", newline="\n")
        subprocess.run([str(pkg), "create", "-n", "-f", "txz", "-M", str(manifest), "-r", str(stage), "-o", str(output)],
                       check=True, timeout=300)
        bsd.checked_hash(pkg, pkg_sha256, "DragonFly pkg tool")
        member = output / f"emulebb-rust-{native_version}.pkg"
        _verify_package(member, identity, installed)
        asset = member.rename(output / f"emulebb-rust-v{version}-{slug}.pkg")
        bsd.write_package_manifest(
            asset, schema="emulebb.rust.dragonfly-native-package/1", source=sources, version=version, pkgVersion=native_version,
            channel=channel, platform=slug, target=DRAGONFLY_TARGET, osVersion=DRAGONFLY_VERSION, abi=abi,
            pkgToolSha256=pkg_sha256, buildReceiptSha256=expected_receipt_sha256, baseLibraries=libraries,
            files={name: record["sha256"] for name, record in installed.items()},
        )
        output.rename(bsd.fresh_destination(output_root, destination))
    return destination / asset.name
