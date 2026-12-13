"""Verify and stage the common payload for BSD package managers."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tarfile

from . import release_support as release
from .release_support import HASH, SHA, _fields, _object, _read, _safe_path
from .rust_release_version import RUST_NIGHTLY_VERSION_PATTERN, STABLE_VERSION_PATTERN


APP = "libexec/emulebb-rust"
DAEMON = f"{APP}/emulebb-rust"
DOCS = "share/doc/emulebb-rust"
LAUNCHER = "bin/emulebb-rust"
TEMPLATE = "emulebb-rust-settings.toml"
NOTICES = {
    "LICENSE", "RELEASE-SCOPE.md", "licenses/MiniUPnPc-LICENSE", "licenses/libpcpnatpmp-COPYING",
}
SOURCES = ("emulebbRust", "emulebbBuild", "emulebbTooling", "emulebbMiniupnp", "emulebbLibpcpnatpmp")


def checked_hash(path: Path, digest: object, label: str) -> str:
    """Require the exact regular file named by the independently selected digest."""
    if (not isinstance(digest, str) or HASH.fullmatch(digest) is None or path.is_symlink()
            or not path.is_file() or release._sha256(path) != digest):
        raise RuntimeError(f"{label} differs from its required SHA-256")
    return digest


def package_version(version: str, channel: str, source: str) -> str:
    """Map source-bound release versions into BSD package manager version syntax."""
    if STABLE_VERSION_PATTERN.fullmatch(version) and channel in {"stable", "development"}:
        return version
    nightly = RUST_NIGHTLY_VERSION_PATTERN.fullmatch(version)
    if channel == "nightly" and nightly and source.startswith(nightly["source"]):
        base = nightly["numbered"] or nightly["beta"].split("-", 1)[0]
        revision = nightly["source"]
        # Numeric components distinguish same-day builds and pre sorts before the release.
        numbers = ".".join(str(int(revision[index:index + 7], 16)) for index in range(0, len(revision), 7))
        return f"{base}pre{nightly['date']}.{numbers}"
    beta = re.fullmatch(r"([0-9]+\.[0-9]+\.[0-9]+)-(beta|rc)\.([0-9]+)", version)
    if channel == "development" and beta:
        return "".join(beta.groups())
    raise RuntimeError("BSD package version does not match its release channel and source")


def read_build_receipt(path: Path, digest: str, *, platform: str, target: str, os_version: str,
                       version: str, channel: str, expected_source: str) -> tuple[dict, dict]:
    """Validate an exact build receipt and return clean material commits and file inventory."""
    checked_hash(path, digest, "BSD native build receipt")
    receipt = _read(path, expected_sha256=digest)
    family = platform.rsplit("-", 1)[0]
    _fields(receipt, {
        "schema": f"emulebb.rust.{family}-native-build/1", "sourceDirty": False, "osVersion": os_version,
        "platform": platform, "target": target, "version": version, "channel": channel,
    }, "BSD native build receipt")
    sources = _object(receipt.get("source"), "BSD material source repositories")
    materials = {}
    for name in SOURCES:
        commit = _object(sources.get(name), f"BSD material source {name}").get("commit")
        if not isinstance(commit, str) or SHA.fullmatch(commit) is None:
            raise RuntimeError("BSD build receipts require every full material source revision")
        materials[name] = {"commit": commit}
    _fields(materials["emulebbRust"], {"commit": expected_source}, "BSD Rust source")
    return materials, _object(receipt.get("files"), "BSD native build inventory")


def stage_payload(payload: Path, expected: dict, destination: Path, *, prefix: str) -> dict:
    """Stage package-owned application files for an explicitly writable user profile."""
    documents = NOTICES | {TEMPLATE}
    required = documents | {"emulebb-rust", "webui/index.html"}
    if not required <= expected.keys() or not any(name.startswith("webui/assets/") for name in expected):
        raise RuntimeError("BSD native payload lacks its daemon, built WebUI, settings template or notices")
    payload = payload.resolve(strict=True)
    installed = {}
    for name, identity in sorted(expected.items()):
        if any(not re.fullmatch(r"[a-zA-Z0-9_.-]+", part) or part in {".", ".."} for part in name.split("/")):
            raise RuntimeError("BSD native build declares an unsafe file path")
        if name in documents:
            relative = f"{DOCS}/" + ("settings.example.toml" if name == TEMPLATE else name)
        elif name == "emulebb-rust" or name.startswith("webui/"):
            relative = f"{APP}/{name}"
        else:
            raise RuntimeError("BSD native build declares an unexpected runtime file")
        identity = _object(identity, "BSD build file identity")
        size = identity.get("sizeBytes")
        source, target = _safe_path(payload, payload / name), destination / relative
        if type(size) is not int or size < 0 or not source.is_file() or source.stat().st_size != size:
            raise RuntimeError("BSD native build file differs from its required size")
        digest = checked_hash(source, identity.get("sha256"), "BSD native build file")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        checked_hash(target, digest, "BSD staged payload file")
        installed[relative] = {"sizeBytes": size, "sha256": digest, "mode": 0o755 if relative == DAEMON else 0o644}

    guide = f"{DOCS}/README.txt"
    text = {
        LAUNCHER: f'#!/bin/sh\nexec {prefix}/{DAEMON} "$@"\n',
        guide: (
            "Run eMuleBB Rust manually as an unprivileged user.\n\n"
            '    install -d -m 700 "$HOME/.emulebb-rust"\n'
            '    emulebb-rust --profile "$HOME/.emulebb-rust"\n\n'
            "Stop the daemon and back up the profile before upgrading. Use the same writable profile after updates.\n"
            "Package removal leaves the profile and transfer data intact.\n"
            "Open http://127.0.0.1:20017/ and use the credential saved in your profile.\n"
            "Replace a shared starter credential before exposing the API.\n"
        ),
    }
    for name, content in text.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        installed[name] = {"sizeBytes": path.stat().st_size, "sha256": release._sha256(path),
                           "mode": 0o755 if name == LAUNCHER else 0o644}
    for name, record in installed.items():
        (destination / name).chmod(record["mode"])
    return installed


class ElfAuditError(RuntimeError):
    """Report an ABI failure without including guest paths or raw tool output."""


def audit_elf(daemon: Path, *, machine: int, interpreters: tuple[str, ...], library_roots: tuple[Path, ...],
              allowed_runpath: str | None = None) -> list[str]:
    """Audit the installed binary and require every direct library to come from the base system."""
    with daemon.open("rb") as stream:
        header = stream.read(64)
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
            or struct.unpack_from("<H", header, 18)[0] != machine):
        raise ElfAuditError("architecture")
    try:
        audit = subprocess.check_output(["/usr/bin/readelf", "-l", "-d", str(daemon)], text=True, timeout=30)
    except (OSError, subprocess.SubprocessError, UnicodeError) as error:
        raise ElfAuditError("reader") from error
    actual = re.findall(r"Requesting program interpreter:\s*([^\]\s]+)", audit)
    needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", audit)
    if len(actual) != 1 or actual[0] not in interpreters:
        raise ElfAuditError("loader")
    runpaths = re.findall(r"\(RUNPATH\)[^\n]*", audit)
    if (re.search(r"\(RPATH\)", audit) or
            (runpaths and (allowed_runpath is None or len(runpaths) != 1
                           or re.findall(r"\[([^\]]*)\]", runpaths[0]) != [allowed_runpath]))):
        raise ElfAuditError("search-path")
    if not any(library.startswith("libc.so.") for library in needed):
        raise ElfAuditError("libc")
    for library in needed:
        if not re.fullmatch(r"lib[a-zA-Z0-9_+.-]{1,60}\.so(?:\.[0-9]+)+", library) or len(library) > 96:
            raise ElfAuditError("soname")
        if not any((root / library).is_file() for root in library_roots):
            raise ElfAuditError(f"library {library}")
    return sorted(set(needed))


def verify_tar_payload(archive: tarfile.TarFile, expected: dict, metadata: set[str], *, archive_prefix: str = "") -> None:
    """Compare package members with the verified stage without extracting or executing them."""
    files = {archive_prefix + name: record for name, record in expected.items()}
    allowed = files.keys() | metadata
    seen = set()
    for member in archive:
        name = member.name
        if name in seen or name not in allowed or member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE}:
            raise RuntimeError("BSD package contains a non-regular, duplicate or unexpected member")
        seen.add(name)
        if name not in files:
            continue
        record = files[name]
        if (member.size != record["sizeBytes"] or stat.S_IMODE(member.mode) != record["mode"]
                or (member.uname, member.gname) != ("root", "wheel")):
            raise RuntimeError(f"BSD package member differs from the verified stage: {name}")
        with archive.extractfile(member) as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
                raise RuntimeError(f"BSD package member differs from the verified stage: {name}")
    if seen != allowed:
        raise RuntimeError("BSD package is missing approved members")


def read_tar_metadata(archive: tarfile.TarFile, name: str) -> str:
    """Read bounded UTF-8 metadata from the verified archive."""
    with archive.extractfile(name) as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise RuntimeError("BSD package metadata exceeds the size limit")
    return raw.decode("utf-8")


def write_package_manifest(asset: Path, **fields) -> None:
    """Write the release manifest and digests after package readback passes."""
    manifest = asset.with_name(asset.name + ".manifest.json")
    manifest.write_text(json.dumps({
        **fields, **release._emulebb_rust_artifact_origin(), "sourceDirty": False,
        "asset": asset.name, "sha256": release._sha256(asset),
    }, indent=2) + "\n", encoding="utf-8", newline="\n")
    release._write_sha256sums(asset.parent / "SHA256SUMS", (asset, manifest))


def fresh_destination(root: Path, output: Path) -> Path:
    """Enforce the workspace output boundary and refuse to overwrite package evidence."""
    output = _safe_path(root.resolve(strict=True), output.expanduser())
    if output.exists():
        raise RuntimeError("Select a fresh BSD package output directory")
    return output
