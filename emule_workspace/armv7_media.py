"""Verify Debian ARMv7 hard-float netboot inputs or stage the signed userspace closure."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from tempfile import TemporaryDirectory

from .debian_guest_media import (
    _INRELEASE, _SNAPSHOT, _fetch, _probe_qemu, _read_signed_release, _stage_installer_media,
    _verify_package_index, _verify_release, _write_receipt,
)


_INSTALLER = "main/installer-armhf/20250803+deb13u8/images/"
_CHECKSUMS = (_INSTALLER + "SHA256SUMS", "1fae6eb6a5aace62083fcb8d710af796df6734626eb50f06f597d4bb682d06b4", 117700)
_KERNEL = (_INSTALLER + "netboot/vmlinuz", "1a5b58e752f586291644154ac97cfab4b9aa8236721b68c7fc675d15f746a66d", 6074880)
_INITRD = (_INSTALLER + "netboot/initrd.gz", "7b6d29ad90a740a315591d43a30770f2beb4cf45076530f1da7454e4e39e5ec5", 26004088)
_ROOTFS_LOCK = Path(__file__).with_name("release_assets") / "linux-ports" / "armv7-rootfs-package-lock.json"
_ROOTFS_ROLES = {"base": 29, "native-tools": 49}
_ROOTFS_PACKAGES = 74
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


def _load_rootfs_lock() -> tuple[tuple[str, str, int], list[dict], str]:
    raw = _ROOTFS_LOCK.read_bytes()
    lock = json.loads(raw)
    if (not isinstance(lock, dict) or lock.get("schema") != "emulebb.armv7-native-userspace-inputs/1"
            or lock.get("snapshot") != _SNAPSHOT or lock.get("inReleaseSha256") != _INRELEASE[1]
            or lock.get("indexPath") != "main/binary-armhf/Packages.xz"
            or re.fullmatch(_SHA256, str(lock.get("indexSha256"))) is None
            or type(lock.get("indexBytes")) is not int or lock["indexBytes"] <= 0):
        raise ValueError("ARMv7 userspace lock differs from the signed Debian snapshot")
    packages = lock.get("packages")
    if not isinstance(packages, list) or len(packages) != _ROOTFS_PACKAGES:
        raise ValueError("ARMv7 userspace lock has the wrong package count")
    names, assets, roles = set(), set(), Counter()
    for row in packages:
        if not isinstance(row, dict):
            raise ValueError("ARMv7 userspace lock has a malformed package row")
        name, arch, filename, version, digest = (
            row.get(key) for key in ("name", "architecture", "filename", "version", "sha256")
        )
        if not all(isinstance(value, str) for value in (name, arch, filename, version, digest)):
            raise ValueError("ARMv7 userspace lock has missing package identity")
        asset = PurePosixPath(filename).name
        package_roles = row.get("roles")
        if (re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name) is None or name in names or asset in assets
                or arch not in {"armhf", "all"}
                or re.fullmatch(r"[0-9][0-9A-Za-z.+:~_-]*", version) is None
                or not re.fullmatch(rf"pool/main/[a-z0-9+.-]+/[a-z0-9+.-]+/{re.escape(name)}_[0-9A-Za-z.+~_-]+_{arch}\.deb", filename)
                or ".." in PurePosixPath(filename).parts
                or re.fullmatch(_SHA256, digest) is None
                or type(row.get("bytes")) is not int or row["bytes"] <= 0
                or not isinstance(package_roles, list) or not package_roles
                or any(not isinstance(role, str) or role not in _ROOTFS_ROLES for role in package_roles)
                or len(set(package_roles)) != len(package_roles)):
            raise ValueError(f"ARMv7 userspace lock has an invalid or duplicate package row: {name}")
        names.add(name)
        assets.add(asset)
        roles.update(package_roles)
    if roles != _ROOTFS_ROLES:
        raise ValueError("ARMv7 userspace lock does not bind the reviewed package roles")
    return (lock["indexPath"], lock["indexSha256"], lock["indexBytes"]), packages, hashlib.sha256(raw).hexdigest()


def stage_rootfs_packages(output: Path) -> None:
    """Stage only the exact published Debian inputs, with a receipt after all downloads verify."""
    index, packages, lock_sha = _load_rootfs_lock()
    output = output.resolve()
    output.mkdir()
    with TemporaryDirectory(prefix=".signed-armv7-rootfs-", dir=output) as temporary:
        stage = Path(temporary)
        _verify_release(_read_signed_release(stage), index)
        _fetch(index, stage / "Packages.xz", under_suite=True)
        _verify_package_index(stage / "Packages.xz", {
            row["name"]: (row["version"], row["architecture"], row["filename"], row["sha256"], row["bytes"])
            for row in packages
        }, label="ARMv7")

        debs = stage / "debs"
        debs.mkdir()
        staged_packages = []
        for row in packages:
            name = PurePosixPath(row["filename"]).name
            _fetch((row["filename"], row["sha256"], row["bytes"]), debs / name)
            staged_packages.append({**row, "localFile": f"debs/{name}"})
        debs.rename(output / "debs")
    _write_receipt(output, "armv7", {
        "scope": "signed-deb-inputs", "guestArchitecture": "armhf", "rootfsAssembled": False,
        "packageIndexSha256": index[1], "packageLockSha256": lock_sha, "roleCounts": _ROOTFS_ROLES,
        "packageCount": len(staged_packages), "packages": staged_packages,
    }, kind="rootfs-packages")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--stage-rootfs-packages", action="store_true",
                        help="Stage the exact signed ARMHF .debs into a fresh output directory")
    args = parser.parse_args()
    if args.stage_rootfs_packages:
        stage_rootfs_packages(args.output)
    else:
        prepare_media(args.output)


if __name__ == "__main__":
    main()
