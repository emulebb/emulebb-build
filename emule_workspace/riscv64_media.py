"""Verify immutable Debian RISC-V boot inputs without building or starting a guest."""

from __future__ import annotations

import argparse
import lzma
from pathlib import Path
from tempfile import TemporaryDirectory

from .debian_guest_media import (
    _KEYRING, _deb_member, _fetch, _probe_qemu, _read_signed_release, _stage_installer_media,
    _verify_release, _write_receipt,
)
from .python_runtime import sha256


_INDEX = ("main/binary-riscv64/Packages.xz", "f60294dc64d700afa90c1833cda096d8b8de1f033e99ab2969a99fb9ea4aff1b", 9387120)
_INSTALLER = "main/installer-riscv64/20250803+deb13u8/images/"
_CHECKSUMS = (_INSTALLER + "SHA256SUMS", "24a329b61ad9d654530a5060bc1641bfbb1e8af523d9b3081aeb9d94ae3f81fe", 33063)
_KERNEL = (_INSTALLER + "cdrom/vmlinux", "6666d20333fbc37f4ed797cbce0e790abb73abba0c9a6ca8734e676dbbc05127", 31167488)
_OPENSBI = ("pool/main/o/opensbi/opensbi_1.6-1_all.deb",
            "dc4a43bd21a0ca11771ed8b19ee6fa8476d1d0f4976bd0b27c0357c699d27e1e", 204072)
_FIRMWARE_SHA256 = "8f34d231fde9554e1a3c511bb1efac489da310ab0462504c512994601e12d213"


def _verify_packages(index: Path) -> None:
    expected = {"debian-archive-keyring": ("2025.1", _KEYRING), "opensbi": ("1.6-1", _OPENSBI)}
    counts = dict.fromkeys(expected, 0)
    with lzma.open(index, "rt", encoding="utf-8") as stream:
        for stanza in stream.read().split("\n\n"):
            fields = dict(line.split(": ", 1) for line in stanza.splitlines() if ": " in line and not line[0].isspace())
            name = fields.get("Package")
            if name not in expected:
                continue
            version, (path, digest, size) = expected[name]
            identity = tuple(fields.get(key) for key in ("Version", "Architecture", "Filename", "SHA256", "Size"))
            if identity != (version, "all", path, digest, str(size)):
                raise RuntimeError(f"RISC-V signed index does not bind {name}")
            counts[name] += 1
    if any(count != 1 for count in counts.values()):
        raise RuntimeError("RISC-V signed index lacks one exact record per package")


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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    prepare_media(parser.parse_args().output)


if __name__ == "__main__":
    main()
