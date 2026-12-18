"""Stage signed Debian PPC64EL boot, storage and runtime inputs without starting a guest."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from .debian_guest_media import (
    _INRELEASE, _SNAPSHOT, _deb_member, _fetch, _package_rows, _read_signed_release, _stage_installer_media,
    _stage_signed_debs, _verify_package_index, _verify_release, _write_receipt,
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
_RUNTIME_LOCK = Path(__file__).with_name("release_assets") / "linux-ports" / "ppc64le-runtime-package-lock.json"
_RUNTIME_ROLES = {"base": 29, "native-tools": 50, "smoke": 9}
_RUNTIME_PACKAGES = 84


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


def _load_runtime_lock() -> tuple[list[dict], str]:
    raw = _RUNTIME_LOCK.read_bytes()
    lock = json.loads(raw)
    if (not isinstance(lock, dict) or lock.get("schema") != "emulebb.ppc64le-native-userspace-inputs/1"
            or lock.get("snapshot") != _SNAPSHOT or lock.get("inReleaseSha256") != _INRELEASE[1]
            or (lock.get("indexPath"), lock.get("indexSha256"), lock.get("indexBytes")) != _INDEX):
        raise ValueError("PPC64LE runtime lock differs from the signed Debian snapshot")
    packages = _package_rows(lock.get("packages"), architecture=_ARCHITECTURE, count=_RUNTIME_PACKAGES,
                             label="PPC64LE runtime")
    roles = Counter()
    for row in packages:
        package_roles = row.get("roles")
        if (not isinstance(package_roles, list) or not package_roles
                or any(not isinstance(role, str) or role not in _RUNTIME_ROLES for role in package_roles)
                or len(set(package_roles)) != len(package_roles)):
            raise ValueError(f"PPC64LE runtime lock has invalid package roles: {row['name']}")
        roles.update(package_roles)
    if roles != _RUNTIME_ROLES:
        raise ValueError("PPC64LE runtime lock does not bind the reviewed package roles")
    return packages, hashlib.sha256(raw).hexdigest()


def stage_runtime_packages(output: Path) -> None:
    """Retain the exact signed package inputs for isolated native smoke."""
    packages, lock_sha = _load_runtime_lock()
    output = output.resolve()
    staged_packages = _stage_signed_debs(output, _INDEX, packages, label="PPC64LE runtime")
    _write_receipt(output, "ppc64le", {
        "scope": "signed-deb-inputs", "guestArchitecture": _ARCHITECTURE, "rootfsAssembled": False,
        "packageIndexSha256": _INDEX[1], "packageLockSha256": lock_sha, "roleCounts": _RUNTIME_ROLES,
        "packageCount": len(staged_packages), "packages": staged_packages,
    }, kind="runtime-packages")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Fresh directory for the signed PPC64LE inputs")
    parser.add_argument("--stage-runtime-packages", action="store_true",
                        help="Stage the signed PPC64LE runtime packages for isolated native package smoke")
    args = parser.parse_args()
    if args.stage_runtime_packages:
        stage_runtime_packages(args.output)
    else:
        stage_storage_kernel(args.output)


if __name__ == "__main__":
    main()
