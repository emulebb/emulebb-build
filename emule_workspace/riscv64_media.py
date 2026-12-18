"""Verify immutable Debian RISC-V boot and storage inputs without starting a guest."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from .debian_guest_media import (
    _KEYRING, _deb_member, _fetch, _probe_qemu, _read_signed_release, _stage_installer_media,
    _verify_installer_member, _verify_package_index, _verify_release, _write_receipt,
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


def _verify_packages(index: Path) -> None:
    _verify_package_index(index, {
        "debian-archive-keyring": ("2025.1", "all", *_KEYRING),
        "opensbi": ("1.6-1", "all", *_OPENSBI),
    }, label="RISC-V")


def prepare_media(output: Path) -> None:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--stage-storage-kernel", action="store_true",
                        help="Stage the signed RISC-V kernel DEB and matching installer boot image")
    args = parser.parse_args()
    if args.stage_storage_kernel:
        stage_storage_kernel(args.output)
    else:
        prepare_media(args.output)


if __name__ == "__main__":
    main()
