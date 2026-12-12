"""Build exact-source NetBSD pkgsrc binary packages on the selected native guest."""

from __future__ import annotations

from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from . import bsd_native_payload as bsd
from .release_support import SHA


NETBSD_VERSION = "11.1"
NETBSD_PORTS = {
    "x64": ("x86_64-unknown-netbsd", "x86_64", 62),
    "arm64": ("aarch64-unknown-netbsd", "aarch64", 183),
}
_PREFIX = "/usr/pkg"
_BASE_LIBRARIES = (Path("/lib"), Path("/usr/lib"))
_BASE_INTERPRETERS = ("/usr/libexec/ld.elf_so", "/libexec/ld.elf_so")
_METADATA = {"+CONTENTS", "+COMMENT", "+DESC", "+BUILD_INFO"}


def audit_netbsd_elf(daemon: Path, machine: int) -> list[str]:
    # NetBSD's compiler selects /usr/libexec; the base install also supplies /libexec.
    return bsd.audit_elf(daemon, machine=machine, interpreters=_BASE_INTERPRETERS, library_roots=_BASE_LIBRARIES)


def _check_contents(lines: list[str], package_name: str, installed: dict) -> None:
    paths = set()
    metadata = set()
    prefix = False
    identity = False
    ignore = False
    for line in lines:
        if ignore:
            if line in _METADATA - {"+CONTENTS"} - metadata:
                metadata.add(line)
                ignore = False
                continue
            raise RuntimeError("NetBSD packing list ignores an unexpected installed file")
        if line == f"@cwd {_PREFIX}":
            prefix = True
        elif line == f"@name {package_name}" and not identity:
            identity = True
        elif prefix and line in installed and line not in paths:
            paths.add(line)
        elif line == "@ignore":
            ignore = True
        elif not re.fullmatch(r"@comment MD5:[a-fA-F0-9]{32}", line):
            # WHY: pkg_add consumes +CONTENTS to choose paths and run hooks independently of the tar payload.
            raise RuntimeError("NetBSD packing list differs from the approved application inventory")
    if not prefix or not identity or ignore or paths != installed.keys() or metadata != _METADATA - {"+CONTENTS"}:
        raise RuntimeError("NetBSD packing list differs from the approved application inventory")


def _verify_package(archive_path: Path, name: str, build_info: str, installed: dict) -> None:
    if archive_path.is_symlink() or not archive_path.is_file():
        raise RuntimeError("pkg_create did not produce the expected NetBSD package")
    with tarfile.open(archive_path, "r:xz") as archive:
        bsd.verify_tar_payload(archive, installed, _METADATA)
        if bsd.read_tar_metadata(archive, "+BUILD_INFO") != build_info:
            raise RuntimeError("NetBSD package metadata changed from the approved OS and CPU")
        _check_contents(bsd.read_tar_metadata(archive, "+CONTENTS").splitlines(), name, installed)


def build_netbsd_native(*, payload: Path, build_receipt: Path, expected_receipt_sha256: str, expected_source_sha: str,
                        version: str, channel: str, architecture: str, pkg_create: Path, pkg_create_sha256: str,
                        output_root: Path, destination: Path) -> Path:
    """Produce and read back a native NetBSD .tgz using target guest package tools."""
    target, machine_arch, elf_machine = NETBSD_PORTS[architecture]
    if not sys.platform.startswith("netbsd") or platform.release() != NETBSD_VERSION:
        raise RuntimeError(f"Native packaging requires NetBSD {NETBSD_VERSION}")
    cpu = subprocess.check_output(["/sbin/sysctl", "-n", "hw.machine_arch"], text=True, timeout=15).strip()
    if cpu != machine_arch:
        raise RuntimeError(f"Native NetBSD packaging requires CPU {machine_arch}")
    if SHA.fullmatch(expected_source_sha) is None:
        raise RuntimeError("NetBSD packaging requires a full source revision")
    native_version = bsd.package_version(version, channel, expected_source_sha)
    pkg_create = pkg_create.absolute()
    bsd.checked_hash(pkg_create, pkg_create_sha256, "NetBSD pkg_create tool")
    tool_version = subprocess.check_output([str(pkg_create), "-V"], text=True, timeout=15).strip()
    if re.fullmatch(r"[0-9]{8}", tool_version) is None:
        raise RuntimeError("NetBSD pkg_create did not report its package tools version")
    slug = f"netbsd-{architecture}"
    sources, inventory = bsd.read_build_receipt(
        build_receipt, expected_receipt_sha256, platform=slug, target=target, os_version=NETBSD_VERSION,
        version=version, channel=channel, expected_source=expected_source_sha,
    )
    destination = bsd.fresh_destination(output_root, destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".netbsd-native-", dir=destination.parent) as temporary:
        scratch = Path(temporary)
        stage, output = scratch / "stage", scratch / "package"
        output.mkdir()
        installed = bsd.stage_payload(payload, inventory, stage, prefix=_PREFIX)
        libraries = audit_netbsd_elf(stage / bsd.DAEMON, elf_machine)
        build_info = (
            f"OPSYS=NetBSD\nOS_VERSION={NETBSD_VERSION}\nMACHINE_ARCH={machine_arch}\n"
            f"MACHINE_GNU_ARCH={machine_arch}\nPKGPATH=net/emulebb-rust\nPKGTOOLS_VERSION={tool_version}\n"
        )
        info, plist = scratch / "BUILD_INFO", scratch / "PLIST"
        info.write_text(build_info, encoding="ascii", newline="\n")
        plist.write_text("\n".join(sorted(installed)) + "\n", encoding="ascii", newline="\n")
        package_name = f"emulebb-rust-{native_version}"
        member = output / (package_name + ".tgz")
        subprocess.run([
            str(pkg_create), "-F", "xz", "-B", str(info), "-p", str(stage), "-I", _PREFIX, "-u", "root", "-g", "wheel",
            "-c", "-eMuleBB Rust eD2K and Kad daemon", "-d", "-Headless eMuleBB Rust daemon with a browser WebUI.",
            "-f", str(plist), member.name,
        ], cwd=output, check=True, timeout=300)
        bsd.checked_hash(pkg_create, pkg_create_sha256, "NetBSD pkg_create tool")
        _verify_package(member, package_name, build_info, installed)
        asset = member.rename(output / f"emulebb-rust-v{version}-{slug}.tgz")
        bsd.write_package_manifest(
            asset, schema="emulebb.rust.netbsd-native-package/1", source=sources, version=version, pkgVersion=native_version,
            platform=slug, channel=channel, target=target, osVersion=NETBSD_VERSION, cpu=machine_arch,
            pkgCreateSha256=pkg_create_sha256, pkgToolsVersion=tool_version, buildReceiptSha256=expected_receipt_sha256,
            baseLibraries=libraries, files={name: record["sha256"] for name, record in installed.items()},
        )
        output.rename(bsd.fresh_destination(output_root, destination))
    return destination / asset.name
