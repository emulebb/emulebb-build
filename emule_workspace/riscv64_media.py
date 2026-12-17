"""Verify immutable Debian RISC-V boot inputs without building or starting a guest."""

from __future__ import annotations

import argparse
import io
import json
import lzma
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from .python_runtime import download_verified, sha256
from .release_support import _emulebb_rust_artifact_origin


_SNAPSHOT = "https://snapshot.debian.org/archive/debian/20261130T000000Z/"
_STABLE_SIGNER = "41587F7DB8C774BCCF131416762F67A0B2C39DE4"
_INRELEASE = ("dists/trixie/InRelease", "bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870", 140420)
_INDEX = ("main/binary-riscv64/Packages.xz", "f60294dc64d700afa90c1833cda096d8b8de1f033e99ab2969a99fb9ea4aff1b", 9387120)
_INSTALLER = "main/installer-riscv64/20250803+deb13u8/images/"
_CHECKSUMS = (_INSTALLER + "SHA256SUMS", "24a329b61ad9d654530a5060bc1641bfbb1e8af523d9b3081aeb9d94ae3f81fe", 33063)
_KERNEL = (_INSTALLER + "cdrom/vmlinux", "6666d20333fbc37f4ed797cbce0e790abb73abba0c9a6ca8734e676dbbc05127", 31167488)
_KEYRING = ("pool/main/d/debian-archive-keyring/debian-archive-keyring_2025.1_all.deb",
            "9ea7778e443144ca490668737a8ab22dd3e748bb99e805e22ec055abeb3c7fac", 179244)
_KEYRING_SHA256 = "506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017"
_OPENSBI = ("pool/main/o/opensbi/opensbi_1.6-1_all.deb",
            "dc4a43bd21a0ca11771ed8b19ee6fa8476d1d0f4976bd0b27c0357c699d27e1e", 204072)
_FIRMWARE_SHA256 = "8f34d231fde9554e1a3c511bb1efac489da310ab0462504c512994601e12d213"


def _fetch(pin: tuple[str, str, int], destination: Path, *, installer_metadata: bool = False) -> None:
    path, digest, size = pin
    prefix = "dists/trixie/" if installer_metadata else ""
    download_verified(_SNAPSHOT + prefix + path, destination, digest, progress_label=f"RISC-V {destination.name}".replace(".", " "))
    if destination.stat().st_size != size:
        raise RuntimeError(f"RISC-V snapshot has a mismatched {destination.name} size")


def _deb_member(package: Path, member: str, *, limit: int) -> bytes:
    payload = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(package)], timeout=30)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        items = [item for item in archive if item.name.removeprefix("./") == member]
        if len(items) != 1 or not items[0].isfile() or not 0 < items[0].size <= limit:
            raise RuntimeError(f"RISC-V snapshot does not contain one regular {member}")
        stream = archive.extractfile(items[0])
        if stream is None:
            raise RuntimeError(f"RISC-V snapshot could not read {member}")
        return stream.read()


def _verify_release(release: str) -> None:
    sections = re.split(r"(?m)^SHA256:\n", release)
    if len(sections) != 2:
        raise RuntimeError("RISC-V signed release has no unique SHA-256 section")
    hashes = re.split(r"(?m)^\S", sections[1], maxsplit=1)[0]
    rows = [line.split() for line in hashes.splitlines()]
    for path, digest, size in (_INDEX, _CHECKSUMS):
        selected = [row for row in rows if len(row) == 3 and row[-1] == path]
        if selected != [[digest, str(size), path]]:
            raise RuntimeError(f"RISC-V signed release does not bind {path}")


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


def _verify_kernel(checksums: Path) -> None:
    rows = [line.split() for line in checksums.read_text(encoding="utf-8").splitlines()]
    selected = [row for row in rows if len(row) == 2 and row[-1] == "./cdrom/vmlinux"]
    if selected != [[_KERNEL[1], "./cdrom/vmlinux"]]:
        raise RuntimeError("RISC-V signed installer list does not bind the selected vmlinux")


def _probe_qemu() -> dict:
    executable = shutil.which("qemu-system-riscv64")
    if executable is None:
        raise RuntimeError("RISC-V readiness requires the host qemu-system-riscv64 package")
    machines = subprocess.check_output([executable, "-machine", "help"], text=True, timeout=30)
    if not re.search(r"(?m)^virt\s", machines):
        raise RuntimeError("qemu-system-riscv64 does not offer the virt machine")
    version = subprocess.check_output([executable, "--version"], text=True, timeout=30).splitlines()[0]
    package = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Version}", "qemu-system-misc"], text=True, timeout=30,
    ).strip()
    return {"machine": "virt", "version": version, "packageVersion": package, "binarySha256": sha256(Path(executable))}


def prepare_media(output: Path) -> None:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    qemu = _probe_qemu()
    with TemporaryDirectory(prefix=".signed-riscv64-", dir=output) as temporary:
        stage = Path(temporary)
        _fetch(_INRELEASE, stage / "InRelease")
        _fetch(_KEYRING, stage / "keyring.deb")
        keyring = stage / "archive.gpg"
        keyring.write_bytes(_deb_member(stage / "keyring.deb", "usr/share/keyrings/debian-archive-keyring.pgp",
                                        limit=262144))
        if sha256(keyring) != _KEYRING_SHA256:
            raise RuntimeError("RISC-V Debian trust keyring differs from the independently verified bytes")
        status = subprocess.check_output(
            ["gpgv", "--homedir", ".", "--keyring", "archive.gpg", "--status-fd", "1",
             "--output", "Release", "InRelease"], cwd=stage, text=True, timeout=30,
        )
        if not re.search(rf"(?m)^\[GNUPG:\] VALIDSIG {_STABLE_SIGNER} ", status):
            raise RuntimeError("RISC-V snapshot lacks the pinned Debian stable release signer")
        _verify_release((stage / "Release").read_text(encoding="utf-8"))
        _fetch(_INDEX, stage / "Packages.xz", installer_metadata=True)
        _verify_packages(stage / "Packages.xz")
        _fetch(_CHECKSUMS, stage / "SHA256SUMS", installer_metadata=True)
        _verify_kernel(stage / "SHA256SUMS")
        _fetch(_KERNEL, stage / "vmlinux", installer_metadata=True)
        _fetch(_OPENSBI, stage / "opensbi.deb")
        firmware = stage / "fw_dynamic.bin"
        firmware.write_bytes(_deb_member(stage / "opensbi.deb",
                                         "usr/lib/riscv64-linux-gnu/opensbi/generic/fw_dynamic.bin",
                                         limit=1048576))
        if sha256(firmware) != _FIRMWARE_SHA256:
            raise RuntimeError("RISC-V OpenSBI firmware differs from the independently verified bytes")
        receipt = {"schema": "emulebb.riscv64.media-preflight/1", "status": "passed", "snapshot": _SNAPSHOT,
                   "signer": _STABLE_SIGNER, "inReleaseSha256": _INRELEASE[1], "packageIndexSha256": _INDEX[1],
                   "archiveKeyringSha256": _KEYRING_SHA256,
                   "installerChecksumsSha256": _CHECKSUMS[1], "kernelSha256": _KERNEL[1], "kernelBytes": _KERNEL[2],
                   "opensbiVersion": "1.6-1", "opensbiPackageSha256": _OPENSBI[1],
                   "firmwareSha256": _FIRMWARE_SHA256, "qemu": qemu, "runtimeExecuted": False,
                   "publicationEligible": False, **_emulebb_rust_artifact_origin()}
        with (output / "riscv64-media-preflight.json").open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(receipt, stream, indent=2, sort_keys=True)
            stream.write("\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    prepare_media(parser.parse_args().output)


if __name__ == "__main__":
    main()
