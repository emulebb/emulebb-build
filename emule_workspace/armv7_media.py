"""Verify Debian ARMv7 netboot, userspace, storage, and smoke dependencies."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from tempfile import TemporaryDirectory

from .debian_guest_media import (
    _INRELEASE, _SNAPSHOT, _deb_member, _fetch, _probe_qemu, _read_signed_release, _stage_installer_media,
    _verify_package_index, _verify_release, _write_receipt,
)


_INSTALLER = "main/installer-armhf/20250803+deb13u8/images/"
_CHECKSUMS = (_INSTALLER + "SHA256SUMS", "1fae6eb6a5aace62083fcb8d710af796df6734626eb50f06f597d4bb682d06b4", 117700)
_KERNEL = (_INSTALLER + "netboot/vmlinuz", "1a5b58e752f586291644154ac97cfab4b9aa8236721b68c7fc675d15f746a66d", 6074880)
_INITRD = (_INSTALLER + "netboot/initrd.gz", "7b6d29ad90a740a315591d43a30770f2beb4cf45076530f1da7454e4e39e5ec5", 26004088)
_KERNEL_RELEASE = "6.12.117+deb13-armmp"
_KERNEL_PACKAGE_NAME = f"linux-image-{_KERNEL_RELEASE}"
_KERNEL_PACKAGE_VERSION = "6.12.117-1"
_KERNEL_PACKAGE = (f"pool/main/l/linux/{_KERNEL_PACKAGE_NAME}_{_KERNEL_PACKAGE_VERSION}_armhf.deb",
                   "5eaa6e3941a84c91e9327fa28c63ce39b18834481d1247295e2715ad60fe70ea", 56780732)
_ROOTFS_LOCK = Path(__file__).with_name("release_assets") / "linux-ports" / "armv7-rootfs-package-lock.json"
_SMOKE_LOCK = _ROOTFS_LOCK.with_name("armv7-smoke-dependency-lock.json")
_ROOTFS_ROLES = {"base": 29, "native-tools": 49}
_ROOTFS_PACKAGES = 74
_SMOKE_PACKAGES = {
    "libyaml-0-2", "python3-attr", "python3-jsonschema", "python3-jsonschema-specifications",
    "python3-psutil", "python3-referencing", "python3-rpds-py", "python3-typing-extensions", "python3-yaml",
}
_SHA256 = r"[0-9a-f]{64}"


def prepare_media(output: Path) -> None:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    qemu = _probe_qemu("qemu-system-arm", "qemu-system-arm", cpu="cortex-a15")
    with TemporaryDirectory(prefix=".signed-armv7-", dir=output) as temporary:
        stage = Path(temporary)
        _verify_release(_read_signed_release(stage), _CHECKSUMS)
        _stage_installer_media(stage, _CHECKSUMS, _KERNEL, _INITRD)
        _write_receipt(output, "armv7", {
            "guestArchitecture": "armhf", "installerChecksumsSha256": _CHECKSUMS[1],
            "kernelSha256": _KERNEL[1], "kernelBytes": _KERNEL[2],
            "netbootInitrdSha256": _INITRD[1], "netbootInitrdBytes": _INITRD[2], "qemu": qemu,
        })


def _package_rows(packages: object, *, count: int, label: str) -> list[dict]:
    if not isinstance(packages, list) or len(packages) != count:
        raise ValueError(f"{label} lock has the wrong package count")
    names, assets = set(), set()
    for row in packages:
        if not isinstance(row, dict):
            raise ValueError(f"{label} lock has a malformed package row")
        name, arch, filename, version, digest = (
            row.get(key) for key in ("name", "architecture", "filename", "version", "sha256")
        )
        if not all(isinstance(value, str) for value in (name, arch, filename, version, digest)):
            raise ValueError(f"{label} lock has missing package identity")
        asset = PurePosixPath(filename).name
        if (re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name) is None or name in names or asset in assets
                or arch not in {"armhf", "all"}
                or re.fullmatch(r"[0-9][0-9A-Za-z.+:~_-]*", version) is None
                or not re.fullmatch(rf"pool/main/[a-z0-9+.-]+/[a-z0-9+.-]+/{re.escape(name)}_[0-9A-Za-z.+~_-]+_{arch}\.deb", filename)
                or ".." in PurePosixPath(filename).parts
                or re.fullmatch(_SHA256, digest) is None
                or type(row.get("bytes")) is not int or row["bytes"] <= 0):
            raise ValueError(f"{label} lock has an invalid or duplicate package row: {name}")
        names.add(name)
        assets.add(asset)
    return packages


def _load_rootfs_lock() -> tuple[tuple[str, str, int], list[dict], str]:
    raw = _ROOTFS_LOCK.read_bytes()
    lock = json.loads(raw)
    if (not isinstance(lock, dict) or lock.get("schema") != "emulebb.armv7-native-userspace-inputs/1"
            or lock.get("snapshot") != _SNAPSHOT or lock.get("inReleaseSha256") != _INRELEASE[1]
            or lock.get("indexPath") != "main/binary-armhf/Packages.xz"
            or re.fullmatch(_SHA256, str(lock.get("indexSha256"))) is None
            or type(lock.get("indexBytes")) is not int or lock["indexBytes"] <= 0):
        raise ValueError("ARMv7 userspace lock differs from the signed Debian snapshot")
    packages = _package_rows(lock.get("packages"), count=_ROOTFS_PACKAGES, label="ARMv7 userspace")
    roles = Counter()
    for row in packages:
        package_roles = row.get("roles")
        if (not isinstance(package_roles, list) or not package_roles
                or any(not isinstance(role, str) or role not in _ROOTFS_ROLES for role in package_roles)
                or len(set(package_roles)) != len(package_roles)):
            raise ValueError(f"ARMv7 userspace lock has invalid package roles: {row['name']}")
        roles.update(package_roles)
    if roles != _ROOTFS_ROLES:
        raise ValueError("ARMv7 userspace lock does not bind the reviewed package roles")
    return (lock["indexPath"], lock["indexSha256"], lock["indexBytes"]), packages, hashlib.sha256(raw).hexdigest()


def _stage_signed_debs(output: Path, index: tuple[str, str, int], packages: list[dict], *, label: str) -> list[dict]:
    output.mkdir()
    with TemporaryDirectory(prefix=".signed-armv7-debs-", dir=output) as temporary:
        stage = Path(temporary)
        _verify_release(_read_signed_release(stage), index)
        _fetch(index, stage / "Packages.xz", under_suite=True)
        _verify_package_index(stage / "Packages.xz", {
            row["name"]: (row["version"], row["architecture"], row["filename"], row["sha256"], row["bytes"])
            for row in packages
        }, label=label)

        debs = stage / "debs"
        debs.mkdir()
        staged_packages = []
        for row in packages:
            name = PurePosixPath(row["filename"]).name
            _fetch((row["filename"], row["sha256"], row["bytes"]), debs / name)
            staged_packages.append({**row, "localFile": f"debs/{name}"})
        debs.rename(output / "debs")
    return staged_packages


def stage_rootfs_packages(output: Path) -> None:
    """Stage only the exact published Debian inputs, with a receipt after all downloads verify."""
    index, packages, lock_sha = _load_rootfs_lock()
    output = output.resolve()
    staged_packages = _stage_signed_debs(output, index, packages, label="ARMv7")
    _write_receipt(output, "armv7", {
        "scope": "signed-deb-inputs", "guestArchitecture": "armhf", "rootfsAssembled": False,
        "packageIndexSha256": index[1], "packageLockSha256": lock_sha, "roleCounts": _ROOTFS_ROLES,
        "packageCount": len(staged_packages), "packages": staged_packages,
    }, kind="rootfs-packages")


def stage_smoke_dependencies(output: Path) -> None:
    """Stage the signed Python runtime supplement for the existing ARMv7 userspace closure."""
    index, base, base_sha = _load_rootfs_lock()
    raw = _SMOKE_LOCK.read_bytes()
    lock = json.loads(raw)
    if (not isinstance(lock, dict) or lock.get("schema") != "emulebb.armv7-smoke-dependency-inputs/1"
            or lock.get("snapshot") != _SNAPSHOT or lock.get("inReleaseSha256") != _INRELEASE[1]
            or lock.get("indexSha256") != index[1] or lock.get("basePackageLockSha256") != base_sha):
        raise ValueError("ARMv7 smoke dependency lock differs from the signed userspace authority")
    packages = _package_rows(lock.get("packages"), count=len(_SMOKE_PACKAGES), label="ARMv7 smoke dependencies")
    names = {row["name"] for row in packages}
    if names != _SMOKE_PACKAGES or names.intersection(row["name"] for row in base):
        raise ValueError("ARMv7 smoke dependency lock must name only the reviewed supplemental packages")
    output = output.resolve()
    staged_packages = _stage_signed_debs(output, index, packages, label="ARMv7 smoke dependencies")
    _write_receipt(output, "armv7", {
        "scope": "signed-smoke-dependencies", "guestArchitecture": "armhf",
        "packageIndexSha256": index[1], "packageLockSha256": hashlib.sha256(raw).hexdigest(),
        "basePackageLockSha256": base_sha, "packageCount": len(staged_packages), "packages": staged_packages,
    }, kind="smoke-dependencies")


def stage_storage_kernel(output: Path) -> None:
    """Stage the signed kernel DEB that supplies modules for the pinned netboot kernel."""
    index, _, _ = _load_rootfs_lock()
    output = output.resolve()
    output.mkdir()
    filename, package_sha, package_bytes = _KERNEL_PACKAGE
    name = PurePosixPath(filename).name
    _, kernel_sha, kernel_bytes = _KERNEL
    with TemporaryDirectory(prefix=".signed-armv7-kernel-", dir=output) as temporary:
        stage = Path(temporary)
        _verify_release(_read_signed_release(stage), index)
        _fetch(index, stage / "Packages.xz", under_suite=True)
        _verify_package_index(stage / "Packages.xz", {
            _KERNEL_PACKAGE_NAME: (_KERNEL_PACKAGE_VERSION, "armhf", *_KERNEL_PACKAGE),
        }, label="ARMv7 storage kernel")

        debs = stage / "debs"
        debs.mkdir()
        package = debs / name
        _fetch(_KERNEL_PACKAGE, package)
        payload = _deb_member(package, f"boot/vmlinuz-{_KERNEL_RELEASE}", limit=kernel_bytes)
        # WHY: Kernel modules from a different build cannot supply the pinned guest's storage drivers.
        if len(payload) != kernel_bytes or hashlib.sha256(payload).hexdigest() != kernel_sha:
            raise RuntimeError("ARMv7 storage kernel DEB differs from the pinned netboot kernel")
        (stage / "vmlinuz").write_bytes(payload)
        debs.rename(output / "debs")
        (stage / "vmlinuz").rename(output / "vmlinuz")
    _write_receipt(output, "armv7", {
        "scope": "signed-storage-kernel", "guestArchitecture": "armhf",
        "kernelRelease": _KERNEL_RELEASE, "kernelFile": "vmlinuz",
        "kernelSha256": kernel_sha, "kernelBytes": kernel_bytes, "packageIndexSha256": index[1],
        "kernelPackage": {
            "name": _KERNEL_PACKAGE_NAME, "architecture": "armhf", "version": _KERNEL_PACKAGE_VERSION,
            "filename": filename, "sha256": package_sha, "bytes": package_bytes, "localFile": f"debs/{name}",
        },
    }, kind="storage-kernel")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--stage-rootfs-packages", action="store_true",
                       help="Stage the exact signed ARMHF .debs into a fresh output directory")
    modes.add_argument("--stage-smoke-dependencies", action="store_true",
                       help="Stage the signed ARMHF Python runtime supplement into a fresh output directory")
    modes.add_argument("--stage-storage-kernel", action="store_true",
                       help="Stage the signed ARMHF kernel DEB and its matching pinned boot image")
    args = parser.parse_args()
    if args.stage_rootfs_packages:
        stage_rootfs_packages(args.output)
    elif args.stage_smoke_dependencies:
        stage_smoke_dependencies(args.output)
    elif args.stage_storage_kernel:
        stage_storage_kernel(args.output)
    else:
        prepare_media(args.output)


if __name__ == "__main__":
    main()
