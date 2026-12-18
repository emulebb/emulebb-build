"""Stage the exact Ubuntu Noble SeaBIOS or SLOF binary for an offline guest."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
from tempfile import TemporaryDirectory

from .debian_guest_media import _deb_member, _verify_package_index, _verify_release
from .python_runtime import download_verified
from .release_support import _emulebb_rust_artifact_origin


_ARCHIVE = "https://archive.ubuntu.com/ubuntu/"
_SUITE = "noble"
_KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
_SIGNER = "F6ECB3762474EDA9D21B7022871920D1991BC93C"
_INRELEASE = ("dists/noble/InRelease", "cdb2f31d809f589719a53c6ad15f255b27569c4059542ada282aaa21b8e164b0", 255850)
_INDEX = ("main/binary-amd64/Packages.xz", "2a6a199e1031a5c279cb346646d594993f35b1c03dd4a82aaa0323980dd92451", 1401160)
_FIRMWARE = {
    "i686": {
        "firmwarePackage": {
            "name": "seabios", "version": "1.16.3-2", "architecture": "all",
            "filename": "pool/main/s/seabios/seabios_1.16.3-2_all.deb", "bytes": 174648,
            "sha256": "cac4e59a66c834d19cae751c22ab3a0391c22f78010fd11aa2e3fe630e6bc0e0",
        },
        "firmware": {
            "member": "usr/share/seabios/bios-256k.bin", "localFile": "bios-256k.bin", "bytes": 262144,
            "sha256": "1a9ea4f17bcfb27bda5728e2c21d9fa074cf7947b9b4910bb28213a735c96735",
        },
    },
    "ppc64le": {
        "firmwarePackage": {
            "name": "qemu-system-data", "version": "1:8.2.2+ds-0ubuntu1", "architecture": "all",
            "filename": "pool/main/q/qemu/qemu-system-data_8.2.2+ds-0ubuntu1_all.deb", "bytes": 1788992,
            "sha256": "1d8753eb4d044449ff2ff37669aa0586d881c62964f8aacb48466a96e0ed991f",
        },
        "firmware": {
            "member": "usr/share/qemu/slof.bin", "localFile": "slof.bin", "bytes": 995496,
            "sha256": "1d0f1c82d6c29766b0a2389bae67754031c08da7253576a4e3f1b3796dbcff97",
        },
    },
}


def firmware_identity(target: str) -> dict:
    return {
        "schema": "emulebb.ubuntu.noble-qemu-firmware/1", "target": target, "status": "passed",
        "archive": _ARCHIVE, "suite": _SUITE, "signer": _SIGNER, "inReleaseSha256": _INRELEASE[1],
        "packageIndexSha256": _INDEX[1], "runtimeExecuted": False, "publicationEligible": False, **_FIRMWARE[target],
    }


def _fetch(pin: tuple[str, str, int], output: Path, *, prefix: str = "") -> None:
    path, digest, size = pin
    download_verified(_ARCHIVE + prefix + path, output, digest)
    if output.stat().st_size != size:
        raise RuntimeError(f"Ubuntu archive size differs from the pinned value for {path}")


def _signed_release(stage: Path, inrelease: Path) -> str:
    result = subprocess.run(
        ["gpgv", "--homedir", str(stage), "--keyring", _KEYRING, "--status-fd", "2", "--output", "-", str(inrelease)],
        capture_output=True, check=True, text=True, timeout=30,
    )
    if (not re.search(rf"(?m)^\[GNUPG:\] VALIDSIG {re.escape(_SIGNER)} ", result.stderr)
            or not re.search(rf"(?m)^Codename: {re.escape(_SUITE)}$", result.stdout)):
        raise RuntimeError("The Ubuntu Noble archive lacks the pinned signature or codename")
    return result.stdout


def stage_firmware(target: str, output: Path) -> None:
    identity = firmware_identity(target)
    package, firmware = identity["firmwarePackage"], identity["firmware"]
    output = output.resolve()
    output.mkdir()
    with TemporaryDirectory(prefix=".signed-ubuntu-firmware-", dir=output) as temporary:
        stage = Path(temporary)
        inrelease = stage / "InRelease"
        _fetch(_INRELEASE, inrelease)
        _verify_release(_signed_release(stage, inrelease), _INDEX)
        index = stage / "Packages.xz"
        _fetch(_INDEX, index, prefix=f"dists/{_SUITE}/")
        pin = (package["filename"], package["sha256"], package["bytes"])
        _verify_package_index(index, {package["name"]: (package["version"], package["architecture"], *pin)},
                              label=f"Ubuntu Noble {target} firmware")
        deb = stage / PurePosixPath(package["filename"]).name
        _fetch(pin, deb)
        blob = _deb_member(deb, firmware["member"], limit=firmware["bytes"])
        if len(blob) != firmware["bytes"] or hashlib.sha256(blob).hexdigest() != firmware["sha256"]:
            raise RuntimeError("The Ubuntu firmware member differs from its reviewed bytes")
        with (output / firmware["localFile"]).open("xb") as stream:
            stream.write(blob)
    with (output / "platform-firmware.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump({**identity, **_emulebb_rust_artifact_origin()}, stream, indent=2, sort_keys=True)
        stream.write("\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=_FIRMWARE)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    stage_firmware(args.target, args.output)


if __name__ == "__main__":
    main()
