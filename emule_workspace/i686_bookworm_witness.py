"""Stage and optionally execute a minimal signed Debian Bookworm IA32 host witness."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from .debian_guest_media import (
    _SNAPSHOT, _deb_member, _fetch, _read_signed_release, _verify_package_index, _verify_release, _write_receipt,
)


_LOCK = Path(__file__).with_name("release_assets") / "linux-ports" / "i686-bookworm-ia32-witness-lock.json"
_SIGNER = "4D64FEC119C2029067D6E791F8D2585B8783D481"
_BINFMTS = Path("/proc/sys/fs/binfmt_misc")
_MEMBERS = {
    "hello": ("hello", "usr/bin/hello", 256 * 1024, 0o555),
    "ld-linux.so.2": ("libc6", "lib/i386-linux-gnu/ld-linux.so.2", 512 * 1024, 0o555),
    "libc.so.6": ("libc6", "lib/i386-linux-gnu/libc.so.6", 4 * 1024**2, 0o444),
}


def _load_lock() -> tuple[dict, str]:
    raw = _LOCK.read_bytes()
    lock = json.loads(raw)
    if (not isinstance(lock, dict) or lock.get("schema") != "emulebb.i686-bookworm-ia32-witness-inputs/1"
            or lock.get("snapshot") != _SNAPSHOT or lock.get("suite") != "bookworm" or lock.get("signer") != _SIGNER
            or any(re.fullmatch(r"[0-9a-f]{64}", str(lock.get(name))) is None
                   for name in ("inReleaseSha256", "indexSha256"))
            or any(type(lock.get(name)) is not int or not 0 < lock[name] <= 16 * 1024**2
                   for name in ("inReleaseBytes", "indexBytes"))):
        raise ValueError("The i686 witness requires a pinned signed Bookworm i386 package index")
    packages = lock.get("packages")
    if not isinstance(packages, list) or len(packages) != 2 or not all(isinstance(row, dict) for row in packages):
        raise ValueError("The i686 witness lock requires exactly hello and libc6")
    if sorted(str(row.get("name")) for row in packages) != ["hello", "libc6"]:
        raise ValueError("The i686 witness lock requires exactly hello and libc6")
    for row in packages:
        filename = str(row.get("filename"))
        if (row.get("architecture") != "i386" or not isinstance(row.get("version"), str)
                or re.fullmatch(r"[0-9][0-9A-Za-z.+~_-]*", row["version"]) is None
                or re.fullmatch(rf"pool/main/[a-z0-9]+/[a-z0-9]+/{row['name']}_[0-9A-Za-z.+~_-]+_i386\.deb", filename) is None
                or re.fullmatch(r"[0-9a-f]{64}", str(row.get("sha256"))) is None
                or type(row.get("bytes")) is not int or not 0 < row["bytes"] <= 8 * 1024**2):
            raise ValueError("The i686 witness lock contains an invalid i386 package identity")
    return lock, hashlib.sha256(raw).hexdigest()


def _require_i386_elf(payload: bytes) -> None:
    if len(payload) < 52 or payload[:7] != b"\x7fELF\x01\x01\x01":
        raise RuntimeError("The signed i686 witness must contain little-endian ELF32 files")
    kind, machine = struct.unpack_from("<HH", payload, 16)
    if kind not in {2, 3} or machine != 3:
        raise RuntimeError("The signed i686 witness must use the EM_386 executable ABI")


def _reject_matching_binfmt(entries: Path, executables: dict[str, bytes]) -> None:
    status = (entries / "status").read_text(encoding="ascii").strip()
    if status == "disabled":
        return
    if status != "enabled":
        raise RuntimeError("Cannot establish whether host binfmt_misc dispatch is enabled")
    for entry in sorted(entries.iterdir()):
        if entry.name in {"status", "register"}:
            continue
        enabled, *lines = entry.read_text(encoding="ascii").splitlines()
        if enabled == "disabled":
            continue
        fields = dict(line.split(" ", 1) for line in lines if " " in line)
        if enabled != "enabled":
            raise RuntimeError("Cannot inspect a host binfmt_misc entry")
        if "extension" in fields:
            extension = "." + fields["extension"].lstrip(".")
            matches = any(name.endswith(extension) for name in executables)
        else:
            try:
                magic = bytes.fromhex(fields["magic"])
                mask = bytes.fromhex(fields["mask"]) if "mask" in fields else b"\xff" * len(magic)
                offset = int(fields["offset"])
            except (KeyError, ValueError) as error:
                raise RuntimeError("Cannot inspect a host binfmt_misc magic entry") from error
            if not 0 < len(magic) == len(mask) <= 256 or not 0 <= offset < 256:
                raise RuntimeError("Invalid host binfmt_misc magic bounds")
            matches = any(
                len(probe) == len(magic) and all((actual ^ expected) & bits == 0
                                                for actual, expected, bits in zip(probe, magic, mask, strict=True))
                for payload in executables.values()
                if (probe := payload[offset:offset + len(magic)])
            )
        if matches:
            raise RuntimeError(f"An enabled host binfmt_misc handler matches the i686 witness: {entry.name}")


def _prove_native(root: Path, payloads: dict[str, bytes], libc: str) -> dict:
    if sys.platform != "linux" or os.uname().machine != "x86_64" or os.geteuid() == 0:
        raise RuntimeError("The native IA32 witness requires an unprivileged x86_64 Linux host")
    _reject_matching_binfmt(_BINFMTS, payloads)
    env = {"LC_ALL": "C", "PATH": os.defpath}

    def run(*command: str | Path) -> str:
        return subprocess.check_output(command, env=env, text=True, timeout=15)

    hello, loader = root / "hello", root / "ld-linux.so.2"
    interpreter = "/lib/ld-linux.so.2"
    if f"[Requesting program interpreter: {interpreter}]" not in run("readelf", "--wide", "--program-headers", hello):
        raise RuntimeError("The signed i686 witness does not request the native i386 loader")
    prefix = ("setarch", "linux32", loader)
    if f"Debian GLIBC {libc}" not in run(*prefix, "--version"):
        raise RuntimeError("The native i686 loader did not report the signed Bookworm glibc version")
    link_args = ("--inhibit-cache", "--library-path", root)
    binding = run(*prefix, *link_args, "--list", hello)
    if not any(line.strip().startswith(f"libc.so.6 => {root / 'libc.so.6'} (") for line in binding.splitlines()):
        raise RuntimeError("The i686 witness did not load the staged glibc")
    if run(*prefix, *link_args, hello) != "Hello, world!\n":
        raise RuntimeError("The i686 program did not complete its native host witness")
    return {
        "hostKernelArchitecture": "x86_64", "personalityMachineLabel": run("setarch", "linux32", "uname", "-m").strip(),
        "elfClass": 32, "elfMachine": 3, "elfInterpreter": interpreter, "glibcVersion": libc,
        "matchingBinfmtHandler": False, "signedUserlandExecuted": True,
    }


def _stage_bookworm_i386_index(stage: Path, inrelease: tuple[str, str, int], index: tuple[str, str, int]) -> Path:
    _verify_release(_read_signed_release(stage, inrelease=inrelease, signer=_SIGNER), index)
    destination = stage / "Packages.xz"
    _fetch(index, destination, under_suite=True, suite="bookworm")
    return destination


def stage_witness(output: Path, *, prove_native: bool = False) -> None:
    """Stage only signed witness binaries. Native execution is explicitly selected."""
    lock, lock_sha = _load_lock()
    inrelease = ("dists/bookworm/InRelease", lock["inReleaseSha256"], lock["inReleaseBytes"])
    index = ("main/binary-i386/Packages.xz", lock["indexSha256"], lock["indexBytes"])
    output = output.resolve()
    output.mkdir()
    packages = {row["name"]: row for row in lock["packages"]}
    payloads, staged_packages = {}, []
    with TemporaryDirectory(prefix=".signed-i686-", dir=output) as temp:
        stage = Path(temp)
        signed_index = _stage_bookworm_i386_index(stage, inrelease, index)
        _verify_package_index(signed_index, {
            name: tuple(row[key] for key in ("version", "architecture", "filename", "sha256", "bytes"))
            for name, row in packages.items()
        }, label="i686 IA32 witness")
        debs, witness = stage / "debs", stage / "witness"
        debs.mkdir()
        witness.mkdir()
        staged_paths = {}
        for name, row in packages.items():
            path = debs / PurePosixPath(row["filename"]).name
            _fetch((row["filename"], row["sha256"], row["bytes"]), path)
            staged_paths[name] = path
            staged_packages.append({**row, "localFile": f"debs/{path.name}"})
        for name, (package, member, limit, mode) in _MEMBERS.items():
            raw = _deb_member(staged_paths[package], member, limit=limit)
            _require_i386_elf(raw)
            payloads[name] = raw
            path = witness / name
            path.write_bytes(raw)
            path.chmod(mode)
        execution = _prove_native(witness, payloads, packages["libc6"]["version"]) if prove_native else None
        debs.rename(output / "debs")
        witness.rename(output / "witness")
    _write_receipt(output, "i686", {
        "scope": "signed-bookworm-ia32-host-witness" if prove_native else "signed-bookworm-ia32-inputs",
        "architecture": "i386", "packageIndexSha256": index[1], "packageLockSha256": lock_sha,
        "packages": staged_packages, "guestExecuted": False, "packageSmokeExecuted": False,
        "hostAbiWitnessExecuted": prove_native, "nativeHost": execution,
        "witnessMembers": {f"witness/{name}": hashlib.sha256(payload).hexdigest() for name, payload in payloads.items()},
    }, kind="ia32-witness", inrelease=inrelease, signer=_SIGNER)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prove-native", action="store_true", help="Run only the signed minimal host ABI witness")
    args = parser.parse_args()
    stage_witness(args.output, prove_native=args.prove_native)


if __name__ == "__main__":
    main()
