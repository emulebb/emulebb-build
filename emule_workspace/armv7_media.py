"""Verify immutable Debian ARMv7 hard-float netboot inputs without starting a guest."""

from __future__ import annotations

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from .debian_guest_media import _probe_qemu, _read_signed_release, _stage_installer_media, _verify_release, _write_receipt


_INSTALLER = "main/installer-armhf/20250803+deb13u8/images/"
_CHECKSUMS = (_INSTALLER + "SHA256SUMS", "1fae6eb6a5aace62083fcb8d710af796df6734626eb50f06f597d4bb682d06b4", 117700)
_KERNEL = (_INSTALLER + "netboot/vmlinuz", "1a5b58e752f586291644154ac97cfab4b9aa8236721b68c7fc675d15f746a66d", 6074880)
_INITRD = (_INSTALLER + "netboot/initrd.gz", "7b6d29ad90a740a315591d43a30770f2beb4cf45076530f1da7454e4e39e5ec5", 26004088)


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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    prepare_media(parser.parse_args().output)


if __name__ == "__main__":
    main()
