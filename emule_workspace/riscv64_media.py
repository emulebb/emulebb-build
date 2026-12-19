"""Verify immutable Debian RISC-V boot, storage and runtime inputs without starting a guest."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from .debian_guest_media import (
    _INRELEASE, _KEYRING, _SNAPSHOT, _deb_member, _fetch, _package_rows, _probe_qemu, _read_signed_release,
    _stage_installer_media, _stage_signed_debs, _verify_installer_member, _verify_package_index, _verify_release,
    _write_receipt,
)
from .python_runtime import sha256


_INDEX = ("main/binary-riscv64/Packages.xz", "f60294dc64d700afa90c1833cda096d8b8de1f033e99ab2969a99fb9ea4aff1b", 9387120)
_INSTALLER = "main/installer-riscv64/20250803+deb13u8/images/"
_CHECKSUMS = (_INSTALLER + "SHA256SUMS", "24a329b61ad9d654530a5060bc1641bfbb1e8af523d9b3081aeb9d94ae3f81fe", 33063)
_KERNEL = (_INSTALLER + "cdrom/vmlinux", "6666d20333fbc37f4ed797cbce0e790abb73abba0c9a6ca8734e676dbbc05127", 31167488)
_KERNEL_RELEASE = "6.12.117+deb13-riscv64"
_KERNEL_PACKAGE_NAME = f"linux-image-{_KERNEL_RELEASE}"
_KERNEL_PACKAGE_VERSION = "6.12.117-1"
_KERNEL_PACKAGE = (f"pool/main/l/linux/{_KERNEL_PACKAGE_NAME}_{_KERNEL_PACKAGE_VERSION}_riscv64.deb",
                   "f5d9424b6f6a4518197202effc7e8eeaa90f8d73466c2dba2470f6ea7fb4f55c", 112593968)
_OPENSBI = ("pool/main/o/opensbi/opensbi_1.6-1_all.deb",
            "dc4a43bd21a0ca11771ed8b19ee6fa8476d1d0f4976bd0b27c0357c699d27e1e", 204072)
_FIRMWARE_SHA256 = "8f34d231fde9554e1a3c511bb1efac489da310ab0462504c512994601e12d213"
_RUNTIME_LOCK = Path(__file__).with_name("release_assets") / "linux-ports" / "riscv64-runtime-package-lock.json"
_RUNTIME_ROLES = {"base": 29, "native-tools": 50, "smoke": 9}
_RUNTIME_PACKAGES = 84


def _verify_packages(index: Path) -> None:
    _verify_package_index(index, {
        "debian-archive-keyring": ("2025.1", "all", *_KEYRING),
        "opensbi": ("1.6-1", "all", *_OPENSBI),
    }, label="RISC-V")


def prepare_media(output: Path, *, retain_firmware: bool = False) -> None:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=not retain_firmware)
    qemu = _probe_qemu("qemu-system-riscv64", "qemu-system-misc")
    with TemporaryDirectory(prefix=".signed-riscv64-", dir=output) as temporary:
        stage = Path(temporary)
        release = _read_signed_release(stage)
        _verify_release(release, _INDEX, _CHECKSUMS)
        _fetch(_INDEX, stage / "Packages.xz", under_suite=True)
        _verify_packages(stage / "Packages.xz")
        _stage_installer_media(stage, _CHECKSUMS, _KERNEL)
        _fetch(_OPENSBI, stage / "opensbi.deb")
        firmware = stage / "fw_dynamic.bin"
        firmware.write_bytes(_deb_member(stage / "opensbi.deb",
                                         "usr/lib/riscv64-linux-gnu/opensbi/generic/fw_dynamic.bin",
                                         limit=1048576))
        if sha256(firmware) != _FIRMWARE_SHA256:
            raise RuntimeError("RISC-V OpenSBI firmware differs from the independently verified bytes")
        if retain_firmware:
            firmware.rename(output / firmware.name)
        _write_receipt(output, "riscv64", {
            "packageIndexSha256": _INDEX[1], "installerChecksumsSha256": _CHECKSUMS[1],
            "kernelSha256": _KERNEL[1], "kernelBytes": _KERNEL[2],
            "opensbiVersion": "1.6-1", "opensbiPackageSha256": _OPENSBI[1],
            "firmwareSha256": _FIRMWARE_SHA256, "qemu": qemu,
        })


def stage_storage_kernel(output: Path) -> None:
    """Stage the signed kernel DEB supplying modules for the exact installer boot image."""
    output = output.resolve()
    output.mkdir()
    filename, package_sha, package_bytes = _KERNEL_PACKAGE
    name = PurePosixPath(filename).name
    _, kernel_sha, kernel_bytes = _KERNEL
    with TemporaryDirectory(prefix=".signed-riscv64-kernel-", dir=output) as temporary:
        stage = Path(temporary)
        _verify_release(_read_signed_release(stage), _INDEX, _CHECKSUMS)
        index = stage / "Packages.xz"
        _fetch(_INDEX, index, under_suite=True)
        _verify_package_index(index, {
            _KERNEL_PACKAGE_NAME: (_KERNEL_PACKAGE_VERSION, "riscv64", *_KERNEL_PACKAGE),
        }, label="RISC-V storage kernel")
        checksums = stage / "SHA256SUMS"
        _fetch(_CHECKSUMS, checksums, under_suite=True)
        _verify_installer_member(checksums, "./cdrom/vmlinux", kernel_sha)

        debs = stage / "debs"
        debs.mkdir()
        package = debs / name
        _fetch(_KERNEL_PACKAGE, package)
        payload = _deb_member(package, f"boot/vmlinux-{_KERNEL_RELEASE}", limit=kernel_bytes)
        # WHY: The full guest can load these storage modules only on the matching kernel build.
        if len(payload) != kernel_bytes or hashlib.sha256(payload).hexdigest() != kernel_sha:
            raise RuntimeError("RISC-V storage kernel DEB differs from the pinned installer kernel")
        (stage / "vmlinux").write_bytes(payload)
        debs.rename(output / "debs")
        (stage / "vmlinux").rename(output / "vmlinux")
    _write_receipt(output, "riscv64", {
        "scope": "signed-storage-kernel", "guestArchitecture": "riscv64",
        "kernelRelease": _KERNEL_RELEASE, "kernelFile": "vmlinux",
        "kernelSha256": kernel_sha, "kernelBytes": kernel_bytes, "packageIndexSha256": _INDEX[1],
        "installerChecksumsSha256": _CHECKSUMS[1],
        "kernelPackage": {
            "name": _KERNEL_PACKAGE_NAME, "architecture": "riscv64", "version": _KERNEL_PACKAGE_VERSION,
            "filename": filename, "sha256": package_sha, "bytes": package_bytes, "localFile": f"debs/{name}",
        },
    }, kind="storage-kernel")


def _load_runtime_lock() -> tuple[list[dict], str]:
    raw = _RUNTIME_LOCK.read_bytes()
    lock = json.loads(raw)
    if (not isinstance(lock, dict) or lock.get("schema") != "emulebb.riscv64-native-userspace-inputs/1"
            or lock.get("snapshot") != _SNAPSHOT or lock.get("inReleaseSha256") != _INRELEASE[1]
            or (lock.get("indexPath"), lock.get("indexSha256"), lock.get("indexBytes")) != _INDEX):
        raise ValueError("RISC-V runtime lock differs from the signed Debian snapshot")
    packages = _package_rows(lock.get("packages"), architecture="riscv64", count=_RUNTIME_PACKAGES,
                             label="RISC-V runtime")
    roles = Counter()
    for row in packages:
        package_roles = row.get("roles")
        if (not isinstance(package_roles, list) or not package_roles
                or any(not isinstance(role, str) or role not in _RUNTIME_ROLES for role in package_roles)
                or len(set(package_roles)) != len(package_roles)):
            raise ValueError(f"RISC-V runtime lock has invalid package roles: {row['name']}")
        roles.update(package_roles)
    if roles != _RUNTIME_ROLES:
        raise ValueError("RISC-V runtime lock does not bind the reviewed package roles")
    return packages, hashlib.sha256(raw).hexdigest()


def stage_runtime_packages(output: Path) -> None:
    """Retain only the signed package inputs for the isolated native smoke fixture."""
    packages, lock_sha = _load_runtime_lock()
    output = output.resolve()
    staged_packages = _stage_signed_debs(output, _INDEX, packages, label="RISC-V runtime")
    _write_receipt(output, "riscv64", {
        "scope": "signed-deb-inputs", "guestArchitecture": "riscv64", "rootfsAssembled": False,
        "packageIndexSha256": _INDEX[1], "packageLockSha256": lock_sha, "roleCounts": _RUNTIME_ROLES,
        "packageCount": len(staged_packages), "packages": staged_packages,
    }, kind="runtime-packages")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--stage-storage-kernel", action="store_true",
                       help="Stage the signed RISC-V kernel DEB and matching installer boot image")
    modes.add_argument("--stage-runtime-packages", action="store_true",
                       help="Stage the signed RISC-V runtime packages for isolated native package smoke")
    modes.add_argument("--retain-boot-firmware", action="store_true",
                       help="Verify the signed RISC-V boot inputs and retain the exact OpenSBI firmware")
    args = parser.parse_args()
    if args.stage_storage_kernel:
        stage_storage_kernel(args.output)
    elif args.stage_runtime_packages:
        stage_runtime_packages(args.output)
    else:
        prepare_media(args.output, retain_firmware=args.retain_boot_firmware)


if __name__ == "__main__":
    main()
