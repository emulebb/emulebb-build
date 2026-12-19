"""Stage signed Debian Bookworm i386 boot and runtime inputs without starting a guest."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from .debian_guest_media import _deb_member, _fetch, _package_rows, _stage_signed_debs, _verify_package_index, _write_receipt
from .i686_bookworm_witness import _SIGNER, _load_lock, _require_i386_elf, _stage_bookworm_i386_index


_KERNEL_RELEASE = "6.1.0-50-686-pae"
_KERNEL_NAME = f"linux-image-{_KERNEL_RELEASE}"
_KERNEL_VERSION = "6.1.176-1"
_KERNEL_PACKAGE = (f"pool/main/l/linux-signed-i386/{_KERNEL_NAME}_{_KERNEL_VERSION}_i386.deb",
                   "0d6241268f9344a998c3339c11e527ea8048d409d6c770f67c573707606a3f2e", 52136644)
_BUSYBOX_VERSION = "1:1.35.0-4+deb12u1+b1"
_BUSYBOX_PACKAGE = ("pool/main/b/busybox/busybox-static_1.35.0-4+deb12u1+b1_i386.deb",
                    "725ef9e6fbac4ab79b353165b05005e8c140d6e42177ebbc202ff1e13ded8b7c", 958344)
_KERNEL = (f"boot/vmlinuz-{_KERNEL_RELEASE}", "1189448de4dd23d05b18a5dff28d4a95c5bfd9f0088d553c5d16a68fa0bfe5a7", 5760960)
_CONFIG = (f"boot/config-{_KERNEL_RELEASE}", "3d892502dd82c30f0d9cc048549251eb9accfce41b1b76189b16013dcb15a461", 256965)
_BUSYBOX = ("bin/busybox", "67fc1f3acfd15646d3b055f7cd3657c6608f34f6dde9485e0c76722cb0e43800", 2063088)
_VERMAGIC = f"{_KERNEL_RELEASE} SMP preempt mod_unload modversions 686 "

# WHY: The i386 kernel uses virtio PCI, with modular virtio core and ring drivers.
_STORAGE_MODULES = (
    ("drivers/virtio", "virtio", "055a2555e2518e932b0bd48849bf347a75d89e8f882d205c058259b27e0f0603", 16193),
    ("drivers/virtio", "virtio_ring", "101d515c268d8c202933808d4fa5844f12e52f199013c071dcb374b12a9e5b8c", 37813),
    ("drivers/virtio", "virtio_pci_modern_dev", "7cde6e18bdf024aa77d609632ee1127f716c3dc0a3f68c9be3001c5c8c3cd859", 16973),
    ("drivers/virtio", "virtio_pci_legacy_dev", "17db6f3e7277888dac4365cc345b421cff5fcede38552a9e45d6f015c829d246", 9661),
    ("drivers/virtio", "virtio_pci", "e90fb3954032b328fa2e78da3f4d9d636b158825633475c65ff4cd86c23fc48b", 28749),
    ("drivers/block", "virtio_blk", "5288367ae5fa17668f7d4a4e51862c2b3e949dbe5383fbbee3112e184d1e760d", 30797),
    ("crypto", "crc32c_generic", "d315d971557d149d8c607a1c7e3aa3c1251dfdcb7b26a41c98de3d5ba2d12c71", 5781),
    ("lib", "crc16", "474a5b483e2a2aadb4dab5eb4a9ad726794e236acc434527015162946540f6df", 4169),
    ("fs", "mbcache", "c3a9580342b2596bc12dd9ebdf70f195601ddc39a74a9b0ec394995f87dc9a0d", 13845),
    ("fs/jbd2", "jbd2", "967d9618a647a91752242af2c4d01d017945d06bb39be03deeea07c5ec3f8b0f", 164869),
    ("fs/ext4", "ext4", "b35d9fa1afcf79929176ff75af8f782ad542316a17361d55ad5ef1c9baa6d51f", 957861),
)
_DUMMY = ("drivers/net", "dummy", "beba2173b35018fe8a67a808d6e3af5f61f6ba28eb582db4b826bc199c99855b", 10741)
_INDEX_PATH = "main/binary-i386/Packages.xz"
_RUNTIME_LOCK = Path(__file__).with_name("release_assets") / "linux-ports" / "i686-bookworm-runtime-package-lock.json"
_RUNTIME_PACKAGES = 89
_ROOTFS_EXCLUSIONS = [{
    "package": "base-files",
    "packageVersion": "12.4+deb12u15",
    "packageSha256": "95ab24c65cd128e5773bfa3d41b489dd5158f9081e6b757ac854d3820d721456",
    "member": "var/local", "type": "directory", "uid": 0, "gid": 50, "mode": 0o2775,
}]


def _member_receipt(pin: tuple[str, str, int], payload: bytes) -> dict:
    member, digest, size = pin
    if len(payload) != size or hashlib.sha256(payload).hexdigest() != digest:
        raise RuntimeError(f"Signed i686 package member differs from the reviewed bytes: {member}")
    return {"member": member, "sha256": digest, "bytes": size}


def _kernel_members(package: Path, required: dict[str, int]) -> dict[str, bytes]:
    """Read the required regular kernel members in one decompression pass."""
    members = {}
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", str(package)], stdout=subprocess.PIPE) as process:
        assert process.stdout is not None
        try:
            with tarfile.open(fileobj=process.stdout, mode="r|*") as archive:
                for member in archive:
                    name = member.name.removeprefix("./")
                    if name not in required:
                        continue
                    if name in members or not member.isfile() or member.size != required[name]:
                        raise RuntimeError(f"Expected one exact regular i686 kernel member: {name}")
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise RuntimeError(f"Could not read i686 kernel member: {name}")
                    with stream:
                        members[name] = stream.read()
            # dpkg-deb may still be writing tar record padding after the final member.
            while process.stdout.read(64 * 1024):
                pass
            if process.wait() or members.keys() != required.keys():
                raise RuntimeError("Signed i686 kernel package lacks the exact boot and storage module members")
        except BaseException:
            if process.poll() is None:
                process.kill()
            raise
    return members


def _module_evidence(payload: bytes, pin: tuple[str, str, int], name: str, loaded: set[str]) -> dict:
    receipt = _member_receipt(pin, payload)
    if payload[:7] != b"\x7fELF\x01\x01\x01" or payload[16:20] != b"\x01\x00\x03\x00":
        raise RuntimeError(f"Expected an i386 ELF32 relocatable kernel module: {name}")
    if re.findall(rb"\x00vermagic=([^\x00]*)\x00", payload) != [_VERMAGIC.encode("ascii")]:
        raise RuntimeError(f"i686 storage module does not match the signed kernel release: {name}")
    depends = re.findall(rb"\x00depends=([^\x00]*)\x00", payload)
    if len(depends) != 1:
        raise RuntimeError(f"Missing exact i686 module dependency record: {name}")
    dependencies = depends[0].decode("ascii").split(",") if depends[0] else []
    soft = re.findall(rb"\x00softdep=([^\x00]*)\x00", payload)
    if not set(dependencies) <= loaded or (soft and (soft != [b"pre: crypto-crc32c"] or "crc32c_generic" not in loaded)):
        raise RuntimeError(f"i686 storage module load order does not satisfy dependencies: {name}")
    return {**receipt, "name": name, "elfClass": "ELF32", "elfMachine": "EM_386", "elfType": "ET_REL",
            "vermagic": _VERMAGIC, "dependencies": dependencies, "softDependencies": [item.decode("ascii") for item in soft]}


def _require_static_busybox(payload: bytes) -> None:
    _require_i386_elf(payload)
    table_offset = struct.unpack_from("<I", payload, 28)[0]
    entry_size, count = struct.unpack_from("<HH", payload, 42)
    if table_offset < 52 or entry_size != 32 or not count or table_offset + entry_size * count > len(payload):
        raise RuntimeError("Signed i686 BusyBox has an invalid program header table")
    kinds = {struct.unpack_from("<I", payload, table_offset + entry_size * index)[0] for index in range(count)}
    if 1 not in kinds or kinds & {2, 3}:  # PT_LOAD, PT_DYNAMIC, PT_INTERP
        raise RuntimeError("Signed i686 BusyBox must be independently loadable as a static ELF executable")


def stage_storage(output: Path) -> None:
    lock, lock_sha = _load_lock()
    inrelease = ("dists/bookworm/InRelease", lock["inReleaseSha256"], lock["inReleaseBytes"])
    index = (_INDEX_PATH, lock["indexSha256"], lock["indexBytes"])
    output = output.resolve()
    output.mkdir()
    with TemporaryDirectory(prefix=".signed-i686-storage-", dir=output) as temporary:
        stage = Path(temporary)
        signed_index = _stage_bookworm_i386_index(stage, inrelease, index)
        packages = {
            _KERNEL_NAME: (_KERNEL_VERSION, "i386", *_KERNEL_PACKAGE),
            "busybox-static": (_BUSYBOX_VERSION, "i386", *_BUSYBOX_PACKAGE),
        }
        _verify_package_index(signed_index, packages, label="Bookworm i686 storage inputs")
        debs = stage / "debs"
        debs.mkdir()
        paths, package_receipts = {}, {}
        for name, (version, architecture, filename, digest, size) in packages.items():
            path = debs / PurePosixPath(filename).name
            _fetch((filename, digest, size), path)
            paths[name] = path
            package_receipts[name] = {"name": name, "version": version, "architecture": architecture,
                                      "filename": filename, "sha256": digest, "bytes": size, "localFile": f"debs/{path.name}"}

        module_pins = {
            name: (f"lib/modules/{_KERNEL_RELEASE}/kernel/{directory}/{name}.ko", digest, size)
            for directory, name, digest, size in (*_STORAGE_MODULES, _DUMMY)
        }
        required = {member: size for member, _, size in (_KERNEL, _CONFIG, *module_pins.values())}
        payloads = _kernel_members(paths[_KERNEL_NAME], required)
        kernel = payloads[_KERNEL[0]]
        kernel_receipt = _member_receipt(_KERNEL, kernel)
        if kernel[0x1FE:0x200] != b"\x55\xaa" or kernel[0x202:0x206] != b"HdrS":
            raise RuntimeError("Signed i686 kernel does not contain the expected x86 boot header")
        config = payloads[_CONFIG[0]]
        config_receipt = _member_receipt(_CONFIG, config)

        modules, loaded = [], set()
        for _, name, _, _ in _STORAGE_MODULES:
            pin = module_pins[name]
            modules.append(_module_evidence(payloads[pin[0]], pin, name, loaded))
            loaded.add(name)
        dummy = module_pins["dummy"]
        optional_dummy = _module_evidence(payloads[dummy[0]], dummy, "dummy", loaded)

        busybox = _deb_member(paths["busybox-static"], _BUSYBOX[0], limit=_BUSYBOX[2])
        busybox_receipt = _member_receipt(_BUSYBOX, busybox)
        _require_static_busybox(busybox)
        for filename, payload in (("vmlinuz", kernel), ("kernel.config", config), ("busybox", busybox)):
            (stage / filename).write_bytes(payload)
        (stage / "busybox").chmod(0o555)
        for name in ("debs", "vmlinuz", "kernel.config", "busybox"):
            (stage / name).rename(output / name)
    _write_receipt(output, "i686", {
        "scope": "signed-bookworm-storage-and-static-busybox-inputs", "guestArchitecture": "i386",
        "guestExecuted": False, "packageSmokeExecuted": False, "packageIndexSha256": index[1],
        "indexAuthorityLockSha256": lock_sha, "kernelRelease": _KERNEL_RELEASE,
        "kernelPackage": package_receipts[_KERNEL_NAME], "busyboxPackage": package_receipts["busybox-static"],
        "kernel": {**kernel_receipt, "localFile": "vmlinuz"},
        "kernelConfig": {**config_receipt, "localFile": "kernel.config"},
        "busybox": {**busybox_receipt, "localFile": "busybox", "elfClass": "ELF32", "elfMachine": "EM_386", "static": True},
        "storageModuleOrder": modules, "optionalDummyModule": optional_dummy,
    }, kind="signed-storage-inputs", inrelease=inrelease, signer=_SIGNER)


def _load_runtime_lock(authority: dict) -> tuple[list[dict], str, list[dict]]:
    raw = _RUNTIME_LOCK.read_bytes()
    lock = json.loads(raw)
    authority_fields = ("snapshot", "suite", "signer", "inReleaseSha256", "inReleaseBytes", "indexSha256", "indexBytes")
    if (not isinstance(lock, dict) or lock.get("schema") != "emulebb.i686-native-userspace-inputs/1"
            or lock.get("indexPath") != _INDEX_PATH or any(lock.get(field) != authority[field] for field in authority_fields)):
        raise ValueError("i686 runtime lock differs from the signed Bookworm snapshot")
    packages = _package_rows(lock.get("packages"), architecture="i386", count=_RUNTIME_PACKAGES,
                             label="Bookworm i686 runtime")
    # WHY: Only the exact signed base-files directory can be skipped during private rootfs assembly.
    exclusion, = _ROOTFS_EXCLUSIONS
    base = next((row for row in packages if row["name"] == exclusion["package"]), {})
    if (lock.get("rootfsExclusions") != _ROOTFS_EXCLUSIONS
            or (base.get("version"), base.get("sha256")) != (exclusion["packageVersion"], exclusion["packageSha256"])):
        raise ValueError("i686 runtime lock does not bind the reviewed base-files exclusion")
    return packages, hashlib.sha256(raw).hexdigest(), lock["rootfsExclusions"]


def stage_runtime_packages(output: Path) -> None:
    """Stage the reviewed signed i386 and architecture-independent runtime DEBs."""
    authority, authority_sha = _load_lock()
    packages, lock_sha, exclusions = _load_runtime_lock(authority)
    inrelease = ("dists/bookworm/InRelease", authority["inReleaseSha256"], authority["inReleaseBytes"])
    index = (_INDEX_PATH, authority["indexSha256"], authority["indexBytes"])
    output = output.resolve()
    staged_packages = _stage_signed_debs(
        output, index, packages, label="Bookworm i686 runtime",
        prepare_index=lambda stage: _stage_bookworm_i386_index(stage, inrelease, index),
    )
    _write_receipt(output, "i686", {
        "scope": "signed-deb-inputs", "guestArchitecture": "i386", "rootfsAssembled": False,
        "guestExecuted": False, "packageSmokeExecuted": False, "packageIndexSha256": index[1],
        "indexAuthorityLockSha256": authority_sha, "packageLockSha256": lock_sha,
        "packageCount": len(staged_packages), "packages": staged_packages, "rootfsExclusions": exclusions,
    }, kind="runtime-packages", inrelease=inrelease, signer=_SIGNER)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--stage-runtime-packages", action="store_true",
                        help="Stage the signed Bookworm runtime packages for isolated i386 package smoke")
    args = parser.parse_args()
    if args.stage_runtime_packages:
        stage_runtime_packages(args.output)
    else:
        stage_storage(args.output)


if __name__ == "__main__":
    main()
