"""Build a native OpenBSD package from an independently pinned build receipt."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from . import release_support as release
from .release_support import HASH, SHA, _fields, _object, _read, _safe_path
from .rust_release_version import RUST_NIGHTLY_VERSION_PATTERN, STABLE_VERSION_PATTERN, matches_rust_nightly


OPENBSD_VERSION = "8.0"
OPENBSD_PORTS = {
    "x64": ("x86_64-unknown-openbsd", "amd64", 62),
    "arm64": ("aarch64-unknown-openbsd", "aarch64,arm64", 183),
}
_PREFIX = "usr/local"
_APP = "libexec/emulebb-rust"
_DOCS = "share/doc/emulebb-rust"
_DAEMON = f"{_APP}/emulebb-rust"
_LAUNCHER = "bin/emulebb-rust"
_TEMPLATE = "emulebb-rust-settings.toml"
_DOCUMENTS = {
    "LICENSE", "RELEASE-SCOPE.md", "licenses/MiniUPnPc-LICENSE", "licenses/libpcpnatpmp-COPYING",
}
_FILE_NAME = re.compile(r"[a-zA-Z0-9_.-]+")
_BASE_LIBRARIES = Path("/usr/lib")
_SOURCE_REPOSITORIES = ("emulebbRust", "emulebbBuild", "emulebbTooling", "emulebbMiniupnp", "emulebbLibpcpnatpmp")


def _match_file(path: Path, digest: object, label: str) -> None:
    if (not isinstance(digest, str) or HASH.fullmatch(digest) is None or path.is_symlink()
            or not path.is_file() or release._sha256(path) != digest):
        raise RuntimeError(f"OpenBSD {label} differs from its required SHA-256")


def _pkg_version(version: str, channel: str, source_sha: str) -> str:
    if STABLE_VERSION_PATTERN.fullmatch(version) is not None and channel in {"development", "stable"}:
        return version
    if channel == "nightly" and matches_rust_nightly(version, source=source_sha):
        nightly = RUST_NIGHTLY_VERSION_PATTERN.fullmatch(version)
        base = nightly["numbered"] or nightly["beta"].split("-", 1)[0]
        revision = nightly["source"]
        # OpenBSD orders pre releases before the numbered version. Numeric
        # components distinguish builds with the same date within that channel.
        suffix = ".".join(str(int(revision[index:index + 7], 16)) for index in range(0, len(revision), 7))
        return f"{base}pre{nightly['date']}.{suffix}"
    beta = re.fullmatch(r"([0-9]+\.[0-9]+\.[0-9]+)-(beta|rc)\.([0-9]+)", version)
    if channel == "development" and beta:
        return "".join(beta.groups())
    raise RuntimeError("OpenBSD package version does not match its release channel and source")


def _stage_payload(payload: Path, fingerprint: dict, localbase: Path) -> dict[str, dict]:
    documents = _DOCUMENTS | {_TEMPLATE}
    required = documents | {"emulebb-rust", "webui/index.html"}
    if not required <= fingerprint.keys() or not any(name.startswith("webui/assets/") for name in fingerprint):
        raise RuntimeError("OpenBSD payload lacks the daemon, built WebUI, settings template or notices")
    inventory = {}
    for name, declared in sorted(fingerprint.items()):
        if any(not _FILE_NAME.fullmatch(part) or part in {".", ".."} for part in name.split("/")):
            raise RuntimeError("OpenBSD payload declares an unsafe file path")
        if name in documents:
            installed = f"{_DOCS}/" + ("settings.example.toml" if name == _TEMPLATE else name)
        elif name == "emulebb-rust" or name.startswith("webui/"):
            installed = f"{_APP}/{name}"
        else:
            raise RuntimeError("OpenBSD payload declares an unexpected file")
        declared = _object(declared, "OpenBSD build file identity")
        digest, size = declared.get("sha256"), declared.get("sizeBytes")
        source = _safe_path(payload, payload / name)
        if type(size) is not int or size < 0 or not source.is_file() or source.stat().st_size != size:
            raise RuntimeError("OpenBSD payload file differs from its required size")
        _match_file(source, digest, "payload file")
        destination = localbase / installed
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        _match_file(destination, digest, "staged file")
        inventory[installed] = {"sha256": digest, "sizeBytes": size, "mode": 0o755 if installed == _DAEMON else 0o644}

    launcher = localbase / _LAUNCHER
    launcher.parent.mkdir(parents=True)
    launcher.write_text(f'#!/bin/sh\nexec /{_PREFIX}/{_DAEMON} "$@"\n', encoding="utf-8", newline="\n")
    guide_name = f"{_DOCS}/README.txt"
    guide = localbase / guide_name
    guide.write_text(
        "Run eMuleBB Rust manually as an unprivileged user.\n\n"
        '    install -d -m 700 "$HOME/.emulebb-rust"\n'
        '    emulebb-rust --profile "$HOME/.emulebb-rust"\n\n'
        "Use the same writable profile after stopping the daemon and updating the package.\n"
        "Back up the stopped profile before upgrading. Package removal leaves profile data intact.\n"
        "Open http://127.0.0.1:20017/ and use the credential saved in your profile.\n"
        "Replace a shared starter credential before exposing the API.\n",
        encoding="utf-8", newline="\n",
    )
    inventory[_LAUNCHER] = {"sha256": release._sha256(launcher), "sizeBytes": launcher.stat().st_size, "mode": 0o755}
    inventory[guide_name] = {"sha256": release._sha256(guide), "sizeBytes": guide.stat().st_size, "mode": 0o644}
    for name, record in inventory.items():
        (localbase / name).chmod(record["mode"])
    return inventory


def _base_libraries(daemon: Path, machine: int) -> list[str]:
    """Audit the target ELF and convert OpenBSD base libraries to pkg_create wantlibs."""
    with daemon.open("rb") as stream:
        header = stream.read(64)
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
            or struct.unpack_from("<H", header, 18)[0] != machine):
        raise RuntimeError("OpenBSD executable has the wrong ELF architecture")
    audit = subprocess.check_output(["/usr/bin/readelf", "-l", "-d", str(daemon)], text=True, timeout=30)
    interpreters = re.findall(r"Requesting program interpreter:\s*([^\]\s]+)", audit)
    needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", audit)
    names = [re.fullmatch(r"lib([a-zA-Z0-9_+]+)\.so\.(\d+\.\d+)", library) for library in needed]
    if (interpreters != ["/usr/libexec/ld.so"] or not names or any(name is None for name in names)
            or re.search(r"\((?:RPATH|RUNPATH)\)", audit) or not any(row.startswith("libc.so.") for row in needed)
            or any(not (_BASE_LIBRARIES / library).is_file() for library in needed)):
        raise RuntimeError("OpenBSD daemon must use the native loader and shared libraries from the base system")
    return sorted({f"{name[1]}.{name[2]}" for name in names})


def _owned_directories(inventory: dict[str, dict]) -> set[str]:
    directories = set()
    for name in inventory:
        parts = Path(name).parts
        for end in range(2, len(parts)):
            directory = "/".join(parts[:end])
            if directory.startswith((_APP, _DOCS)):
                directories.add(directory)
    return directories


def _packing_list(inventory: dict[str, dict]) -> str:
    lines = ["@owner root", "@group wheel", "@mode 0755", *(f"@dir {name}" for name in sorted(_owned_directories(inventory)))]
    for name, record in sorted(inventory.items()):
        lines.extend((f"@mode {record['mode']:04o}", f"@bin {name}" if name == _DAEMON else name))
    return "\n".join(lines) + "\n"


def _verify_package(package: Path, name: str, arches: str, wantlibs: list[str], inventory: dict[str, dict]) -> None:
    if package.is_symlink() or not package.is_file():
        raise RuntimeError("pkg_create did not produce the expected OpenBSD package")
    with tarfile.open(package, "r:gz") as archive:
        entries = archive.getmembers()
        expected = inventory.keys() | {"+CONTENTS", "+DESC"}
        if len(entries) != len(expected) or {entry.name for entry in entries} != expected:
            raise RuntimeError("OpenBSD package contains missing or unexpected members")
        for entry in entries:
            if entry.type not in {tarfile.REGTYPE, tarfile.AREGTYPE}:
                raise RuntimeError("OpenBSD package contains a non-regular member")
            if entry.name in inventory:
                record = inventory[entry.name]
                if stat.S_IMODE(entry.mode) != record["mode"] or entry.size != record["sizeBytes"]:
                    raise RuntimeError(f"OpenBSD package member differs from the staged payload: {entry.name}")
                with archive.extractfile(entry) as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                if digest != record["sha256"]:
                    raise RuntimeError(f"OpenBSD package member differs from the staged payload: {entry.name}")
        with archive.extractfile("+CONTENTS") as stream:
            contents = stream.read(1024 * 1024 + 1)
        if len(contents) > 1024 * 1024:
            raise RuntimeError("OpenBSD package contents exceed the metadata size limit")
        _verify_contents(contents.decode("utf-8").splitlines(), name, arches, wantlibs, inventory)


def _verify_contents(lines: list[str], name: str, arches: str, wantlibs: list[str], inventory: dict[str, dict]) -> None:
    pending = {f"@name {name}", f"@arch {arches}", f"@cwd /{_PREFIX}", *(f"@wantlib {lib}" for lib in wantlibs)}
    paths = inventory.keys() | {"+DESC"}
    directories = _owned_directories(inventory)
    # WHY: OpenBSD's archive payload and its install manifest are separate.
    # Check recorded paths and reject lifecycle directives before admitting it.
    installed = []
    for line in lines:
        if line in pending:
            pending.remove(line)
        elif line in paths or line.removeprefix("@bin ").removeprefix("@file ") in paths:
            installed.append(line.removeprefix("@bin ").removeprefix("@file "))
        elif (line.startswith("@dir ") or line.endswith("/")) and line.removeprefix("@dir ").removesuffix("/") in directories:
            continue
        elif (not re.fullmatch(r"@(?:version|size|ts) [0-9]+|@sha [A-Za-z0-9+/=]+|@comment .+", line)
              and line not in {"@mode 0755", "@mode 0644", "@owner root", "@group wheel"}):
            raise RuntimeError("OpenBSD package metadata differs from the approved packing list")
    if pending or set(installed) != paths or len(installed) != len(paths):
        raise RuntimeError("OpenBSD package metadata differs from the approved packing list")


def build_openbsd_native(*, payload: Path, build_receipt: Path, expected_receipt_sha256: str, expected_source_sha: str,
                         version: str, channel: str, architecture: str, pkg_create: Path, pkg_create_sha256: str,
                         output_root: Path, destination: Path) -> Path:
    """Verify exact build inputs, invoke native pkg_create and retain a package manifest."""
    target, arches, elf_machine = OPENBSD_PORTS[architecture]
    if (not sys.platform.startswith("openbsd") or platform.release() != OPENBSD_VERSION
            or platform.machine() not in arches.split(",")):
        raise RuntimeError(f"Native packaging requires OpenBSD {OPENBSD_VERSION} on {arches}")
    if SHA.fullmatch(expected_source_sha) is None:
        raise RuntimeError("OpenBSD packaging requires a full source revision")
    native_version = _pkg_version(version, channel, expected_source_sha)
    pkg_create = pkg_create.absolute()
    _match_file(pkg_create, pkg_create_sha256, "pkg_create tool")
    _match_file(build_receipt, expected_receipt_sha256, "native build receipt")
    receipt = _read(build_receipt, expected_sha256=expected_receipt_sha256)
    slug = f"openbsd-{architecture}"
    _fields(receipt, {
        "schema": "emulebb.rust.openbsd-native-build/1", "sourceDirty": False, "osVersion": OPENBSD_VERSION,
        "target": target, "platform": slug, "version": version, "channel": channel,
    }, "OpenBSD native build receipt")
    build_sources = _object(receipt.get("source"), "OpenBSD build source revisions")
    sources = {}
    for repository in _SOURCE_REPOSITORIES:
        commit = _object(build_sources.get(repository), f"OpenBSD {repository} source").get("commit")
        if not isinstance(commit, str) or SHA.fullmatch(commit) is None:
            raise RuntimeError("OpenBSD native build receipt requires full material source revisions")
        sources[repository] = {"commit": commit}
    _fields(sources["emulebbRust"], {"commit": expected_source_sha}, "OpenBSD Rust source")
    output_root = output_root.resolve(strict=True)
    destination = _safe_path(output_root, destination.expanduser())
    if destination.exists():
        raise RuntimeError("Select a fresh OpenBSD native package output directory")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".openbsd-native-", dir=destination.parent) as temporary:
        scratch = Path(temporary)
        stage, output = scratch / "stage", scratch / "package"
        output.mkdir()
        localbase = stage / _PREFIX
        inventory = _stage_payload(payload.resolve(strict=True), _object(receipt.get("files"), "OpenBSD build files"), localbase)
        libraries = _base_libraries(localbase / _DAEMON, elf_machine)
        plist = scratch / "PLIST"
        plist.write_text(_packing_list(inventory), encoding="utf-8", newline="\n")
        description = scratch / "DESCR"
        description.write_text("Headless eMuleBB Rust eD2K and Kad daemon with a browser WebUI.\n", encoding="utf-8", newline="\n")
        pkgname = f"emulebb-rust-{native_version}"
        member = output / f"{pkgname}.tgz"
        command = [str(pkg_create), "-A", arches, "-B", str(stage), "-p", f"/{_PREFIX}",
                   "-d", str(description), "-D", "COMMENT=eMuleBB Rust eD2K and Kad daemon",
                   "-D", "FULLPKGPATH=net/emulebb-rust", "-D", "PORTSDIR=/usr/ports", "-f", str(plist)]
        for library in libraries:
            command.extend(("-W", library))
        subprocess.run([*command, member.name], cwd=output, check=True, timeout=300)
        _match_file(pkg_create, pkg_create_sha256, "pkg_create tool")
        _verify_package(member, pkgname, arches, libraries, inventory)
        asset = member.rename(output / f"emulebb-rust-v{version}-{slug}.tgz")
        manifest = output / (asset.name + ".manifest.json")
        manifest.write_text(json.dumps({
            "schema": "emulebb.rust.openbsd-native-package/1", "source": sources, "sourceDirty": False,
            **release._emulebb_rust_artifact_origin(),
            "version": version, "pkgVersion": native_version, "platform": slug, "channel": channel,
            "target": target, "osVersion": OPENBSD_VERSION, "packageArchitectures": arches.split(","),
            "asset": asset.name, "sha256": release._sha256(asset), "pkgCreateSha256": pkg_create_sha256,
            "buildReceiptSha256": expected_receipt_sha256, "baseLibraries": libraries,
            "files": {name: record["sha256"] for name, record in inventory.items()},
        }, indent=2) + "\n", encoding="utf-8", newline="\n")
        release._write_sha256sums(output / "SHA256SUMS", (asset, manifest))
        _safe_path(output_root, destination)
        if destination.exists():
            raise RuntimeError("OpenBSD package output appeared during production")
        output.rename(destination)
    return destination / asset.name
