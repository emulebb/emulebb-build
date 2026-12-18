"""Stage signed Debian PPC64EL boot and storage inputs without starting a guest."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from .debian_guest_media import (
    _deb_member, _fetch, _read_signed_release, _stage_installer_media, _verify_package_index, _verify_release,
    _write_receipt,
)
from .python_runtime import sha256


_ARCHITECTURE = "ppc64el"
_INDEX = ("main/binary-ppc64el/Packages.xz", "eab1cee753bc585f62bcf2401817ef81d3398f0ffca7fadba30075d6f2fdea40", 9516256)
_INSTALLER = "main/installer-ppc64el/20250803+deb13u8/images/"
_CHECKSUMS = (_INSTALLER + "SHA256SUMS", "9a43f6aeb40d194537ccadf08859db064c3687fc917774f012de4fa0d5262672", 972)
_NETBOOT = _INSTALLER + "netboot/debian-installer/ppc64el/"
_KERNEL = (_NETBOOT + "vmlinux", "33fb98b2504ebd6b2856016afe443031314632c3bd1f29f71af211a3e8b5a9e6", 47030968)
_INITRD = (_NETBOOT + "initrd.gz", "4a1daa3f9359674ed4d2283ed11fd8c373714b5d0c617329aed1162d7647eea8", 26803487)
_KERNEL_RELEASE = "6.12.117+deb13-powerpc64le"
_KERNEL_PACKAGE_NAME = f"linux-image-{_KERNEL_RELEASE}"
_KERNEL_PACKAGE_VERSION = "6.12.117-1"
_KERNEL_PACKAGE = (
    f"pool/main/l/linux/{_KERNEL_PACKAGE_NAME}_{_KERNEL_PACKAGE_VERSION}_{_ARCHITECTURE}.deb",
    "cdb687bdc1d7eb67879d4032d48c1ff55235bc41ad7bb9102d0d7df84e6ad26f",
    79947548,
)


def stage_storage_kernel(output: Path) -> None:
    """Retain the signed installer kernel, initrd, and DEB for matching storage modules."""
    output = output.resolve()
    output.mkdir()
    filename, package_sha, package_bytes = _KERNEL_PACKAGE
    name = PurePosixPath(filename).name
    _, kernel_sha, kernel_bytes = _KERNEL
    with TemporaryDirectory(prefix=".signed-ppc64le-", dir=output) as temporary:
        stage = Path(temporary)
        _verify_release(_read_signed_release(stage), _INDEX, _CHECKSUMS)
        index = stage / "Packages.xz"
        _fetch(_INDEX, index, under_suite=True)
        _verify_package_index(index, {
            _KERNEL_PACKAGE_NAME: (_KERNEL_PACKAGE_VERSION, _ARCHITECTURE, *_KERNEL_PACKAGE),
        }, label="PPC64LE storage kernel")
        _stage_installer_media(stage, _CHECKSUMS, _KERNEL, _INITRD)

        debs = stage / "debs"
        debs.mkdir()
        package = debs / name
        _fetch(_KERNEL_PACKAGE, package)
        payload = _deb_member(package, f"boot/vmlinux-{_KERNEL_RELEASE}", limit=kernel_bytes)
        # Modules can accompany the netboot kernel only when both routes identify the same binary.
        if (len(payload) != kernel_bytes or hashlib.sha256(payload).hexdigest() != kernel_sha
                or sha256(stage / "vmlinux") != kernel_sha):
            raise RuntimeError("PPC64LE storage kernel DEB differs from the pinned installer kernel")
        for member in ("debs", "SHA256SUMS", "vmlinux", "initrd.gz"):
            (stage / member).rename(output / member)
    _write_receipt(output, "ppc64le", {
        "scope": "signed-storage-kernel", "guestArchitecture": _ARCHITECTURE,
        "kernelRelease": _KERNEL_RELEASE, "kernelFile": "vmlinux",
        "kernelSha256": kernel_sha, "kernelBytes": kernel_bytes,
        "netbootInitrdFile": "initrd.gz", "netbootInitrdSha256": _INITRD[1], "netbootInitrdBytes": _INITRD[2],
        "packageIndexSha256": _INDEX[1], "installerChecksumsSha256": _CHECKSUMS[1],
        "kernelPackage": {
            "name": _KERNEL_PACKAGE_NAME, "architecture": _ARCHITECTURE, "version": _KERNEL_PACKAGE_VERSION,
            "filename": filename, "sha256": package_sha, "bytes": package_bytes, "localFile": f"debs/{name}",
        },
    }, kind="storage-kernel")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Fresh directory for the signed PPC64LE inputs")
    args = parser.parse_args()
    stage_storage_kernel(args.output)


if __name__ == "__main__":
    main()
