"""Build a DSM 7 SPK from an exact, audited static Linux package."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from . import release
from .linux_containers import validate_elf_audit
from .nas_native_payload import stage_payload
from .release_candidate import HASH, SHA, _fields, _object, _read, _regular_artifact
from .workstreams import _safe_path


_ARCHITECTURES = {"x64": ("amd64", "x86_64", "x86_64"), "arm64": ("arm64", "aarch64", "armv8")}
_PACKAGE = "emulebb-rust"
_DSM_MINIMUM = "7.2.2-72806"
_ASSETS = Path(__file__).parent / "release_assets" / "synology"
_EXECUTABLES = {_PACKAGE, "package-control", "scripts/start-stop-status"}


def _archive_inventory(root: Path) -> dict[str, tuple[int, str | None]]:
    return {
        relative: (
            0o755 if path.is_dir() or relative in _EXECUTABLES else 0o644,
            release._sha256(path) if path.is_file() else None,
        )
        for path in sorted(root.rglob("*"))
        for relative in (path.relative_to(root).as_posix(),)
    }


def _write_archive(root: Path, output: Path, *, compressed: bool = False) -> dict[str, str]:
    """Write deterministic tar members and verify their modes and bytes by reading them back."""
    inventory = _archive_inventory(root)
    with output.open("xb") as stream:
        if compressed:
            with gzip.GzipFile(fileobj=stream, mode="wb", filename="", mtime=0) as packed:
                _write_members(root, packed, inventory)
        else:
            _write_members(root, stream, inventory)
    observed = {}
    with tarfile.open(output, "r|*") as archive:
        for entry in archive:
            if entry.name in observed or entry.name not in inventory or not (entry.isdir() or entry.isfile()):
                raise RuntimeError("The SPK archive readback contains an invalid member")
            digest = None
            if entry.isfile():
                with archive.extractfile(entry) as source:
                    digest = hashlib.file_digest(source, "sha256").hexdigest()
            observed[entry.name] = (entry.mode, digest)
    if observed != inventory:
        raise RuntimeError("The SPK archive readback does not match the package stage")
    return {name: digest for name, (_, digest) in inventory.items() if digest is not None}


def _write_members(root: Path, stream, inventory: dict[str, tuple[int, str | None]]) -> None:
    with tarfile.open(fileobj=stream, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
        for name, (mode, digest) in inventory.items():
            path = root / name
            entry = tarfile.TarInfo(name)
            entry.mode = mode
            if digest is None:
                entry.type = tarfile.DIRTYPE
                archive.addfile(entry)
            else:
                entry.size = path.stat().st_size
                with path.open("rb") as source:
                    archive.addfile(entry, source)


def _package_icons(root: Path, rust_repo: Path, source_sha: str) -> None:
    for size, name in ((64, "PACKAGE_ICON.PNG"), (256, "PACKAGE_ICON_256.PNG")):
        data = subprocess.check_output(
            ["git", "-C", str(rust_repo), "show", f"{source_sha}:resources/icons/donkey-{size}.png"], timeout=30,
        )
        if (not data.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
                or len(data) < 24 or struct.unpack(">II", data[16:24]) != (size, size)):
            raise RuntimeError("The pinned Rust source does not contain the required DSM package icon")
        (root / name).write_bytes(data)


def build_synology_native(
    *, archive: Path, expected_manifest_sha256: str, expected_source_sha: str, rust_repo: Path,
    version: str, architecture: str, package_revision: int, output_root: Path, destination: Path,
) -> Path:
    """Produce an SPK and manifest scoped to static package checks."""
    if architecture not in _ARCHITECTURES:
        raise ValueError("Select the DSM x64 or ARM64 package")
    if (not release._is_release_version(version) or not 1 <= package_revision <= 2_147_483_647
            or SHA.fullmatch(expected_source_sha) is None or HASH.fullmatch(expected_manifest_sha256) is None):
        raise ValueError("An exact source, immutable version, DSM build number and archive manifest digest are required")
    major = version.split("-", 1)[0]
    if any(int(component) > 2_147_483_647 for component in major.split(".")):
        raise ValueError("The release version exceeds DSM's component range")
    package_version = f"{major}-{package_revision:04d}"
    linux_arch, elf_arch, dsm_arch = _ARCHITECTURES[architecture]
    target = f"{elf_arch}-unknown-linux-musl"
    asset = f"emulebb-rust-v{version}-linux-{linux_arch}-musl.tar.zst"
    sbom = asset.removesuffix(".tar.zst") + ".sbom.spdx.json"
    if archive.name != asset:
        raise RuntimeError("Select the matching static Linux archive")
    archive = _regular_artifact(archive.parent, asset)
    manifest = _read(_regular_artifact(archive.parent, asset + ".manifest.json"), expected_sha256=expected_manifest_sha256)
    _fields(manifest, {
        "schema": "emulebb.rust.package/2", "package": _PACKAGE, "sourceDirty": False,
        "version": version, "asset": asset, "target": target, "libc": "musl", "sbom": sbom,
        "sha256": release._sha256(archive), "sbomSha256": release._sha256(_regular_artifact(archive.parent, sbom)),
    }, "DSM source archive manifest")
    source = _object(manifest.get("source"), "DSM source repositories")
    _fields(_object(source.get("emulebbRust"), "DSM Rust source"), {"commit": expected_source_sha}, "DSM source archive")
    validate_elf_audit(manifest["elfAudit"], libc="musl", architecture=linux_arch)
    destination = _safe_path(output_root.resolve(strict=True), destination)
    if destination.exists():
        raise RuntimeError("Select a fresh DSM package output directory")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".synology-native-", dir=destination.parent) as temporary:
        work = Path(temporary)
        payload, outer, artifacts = (work / name for name in ("payload", "outer", "artifacts"))
        for folder in (payload, outer, artifacts):
            folder.mkdir()
        stage_payload(archive, manifest, payload)
        audit = subprocess.check_output(
            ["readelf", "--wide", "--file-header", "--program-headers", "--dynamic", str(payload / _PACKAGE)],
            text=True, timeout=30,
        )
        validate_elf_audit(audit, libc="musl", architecture=linux_arch)
        for name in ("package-control", "README.txt"):
            shutil.copyfile(_ASSETS / name, payload / name)
        payload_archive = outer / "package.tgz"
        payload_files = _write_archive(payload, payload_archive, compressed=True)
        _package_icons(outer, rust_repo, expected_source_sha)
        shutil.copyfile(payload / "LICENSE", outer / "LICENSE")
        for name in ("scripts/start-stop-status", "conf/privilege"):
            path = outer / name
            path.parent.mkdir()
            shutil.copyfile(_ASSETS / Path(name).name, path)
        # DSM's INFO checksum uses MD5. The external release manifest binds both
        # the source archive and the SPK with independent SHA-256 digests.
        with payload_archive.open("rb") as stream:
            vendor_checksum = hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
        (outer / "INFO").write_text("".join(f'{key}="{value}"\n' for key, value in {
            "package": _PACKAGE, "version": package_version, "os_min_ver": _DSM_MINIMUM,
            "arch": dsm_arch, "displayname": "eMuleBB Rust", "maintainer": "eMuleBB",
            "description": "Headless eD2K and Kad daemon with a browser console",
            "maintainer_url": "https://github.com/emulebb/emulebb-rust", "thirdparty": "yes",
            "ctl_stop": "yes", "checksum": vendor_checksum,
        }.items()), encoding="ascii", newline="\n")
        package = artifacts / f"emulebb-rust-v{version}-synology-dsm-{linux_arch}.spk"
        outer_files = _write_archive(outer, package)
        if release._sha256(archive) != manifest["sha256"]:
            raise RuntimeError("The portable source archive changed during SPK production")
        package.with_name(package.name + ".manifest.json").write_text(json.dumps({
            "schema": "emulebb.rust.synology-native-package/1", "status": "passed",
            "qualificationScope": "static-package", "nativeGuestExecution": "pending",
            **release._emulebb_rust_artifact_origin(),
            "source": source, "sourceDirty": False, "version": version, "packageVersion": package_version,
            "platform": f"synology-dsm-{linux_arch}", "minimumDsm": _DSM_MINIMUM, "dsmArchitecture": dsm_arch,
            "target": target, "asset": package.name, "sha256": release._sha256(package),
            "archiveSha256": manifest["sha256"], "archiveManifestSha256": expected_manifest_sha256,
            "archiveSbomSha256": manifest["sbomSha256"], "packageFiles": outer_files, "payloadFiles": payload_files,
        }, indent=2) + "\n", encoding="utf-8", newline="\n")
        artifacts.rename(destination)
    return destination


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "rust-repo", "output-root", "destination"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("expected-manifest-sha256", "expected-source-sha", "version"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--architecture", required=True, choices=_ARCHITECTURES)
    parser.add_argument("--package-revision", type=int, required=True)
    print(build_synology_native(**vars(parser.parse_args())))


if __name__ == "__main__":
    main()
