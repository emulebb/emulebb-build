"""Prepare signed inputs for the hosted FreeBSD native package replay."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import lzma
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import urlopen
from zipfile import ZIP_STORED, ZipFile

from .config import resolve_required_workspace_roots
from .python_runtime import download_verified, sha256
from .workstreams import _safe_path


_CATALOG_PUBLIC_KEY_SHA256 = "b0170035af3acc5f3f3ae1859dc717101b4e6c1d0a794ad554928ca0cbb2f438"
# These receipts bind publisher-signed catalogues to independently verified package bytes.
_LOCKED_CLOSURES = {
    "arm64": "9abb9f4bf5fb2def07617a2ef892664884e31b18823eb74bcaa63d8af2b71075",
    "x64": "7f67da90d7770b634af57fccac8c0cbdaee8f3123b1210bc398c47cba584a043",
}
_MANIFESTS = Path(__file__).resolve().parents[1] / "manifests"
_ROOTS = ("pkg", "indexinfo", "python312", "py312-pyyaml", "py312-jsonschema", "py312-sqlite3", "py312-psutil")
_FIRMWARE_POOL = "https://deb.debian.org/debian/pool/main/e/edk2/"
_OPENAPI = "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
_SHA = re.compile(r"[0-9a-f]{40}")
_HASH = re.compile(r"[0-9a-f]{64}")
_SIZE = 64 * 1024**2
_PKG_STATIC_SIZE = 16 * 1024**2
_BUNDLE_SIZE = 2 * _SIZE + _PKG_STATIC_SIZE + 1024**2


@dataclass(frozen=True)
class GuestInputs:
    architecture: str
    cpu: str
    image: str
    image_xz_sha: str
    image_sha: str
    closure_sha: str
    pkg_static_sha: str
    firmware_package: str
    firmware_package_sha: str
    firmware_code: tuple[str, str]
    firmware_vars: tuple[str, str]

    @property
    def abi(self) -> str:
        return f"FreeBSD:15:{self.cpu}"

    @property
    def repository(self) -> str:
        return f"https://pkg.FreeBSD.org/{self.abi}/quarterly/"


GUEST_INPUTS = {
    "arm64": GuestInputs(
        "arm64", "aarch64", "FreeBSD-15.1-RELEASE-arm64-aarch64-BASIC-CLOUDINIT-ufs.qcow2",
        "9722aea499610802de9a14bb645707fc4f6df49ff765cd9ce372b783c4693963",
        "ae13edc018ad2d862020de3fdccc24581fae12b3323bfd800db73cb2b7fce23c",
        "7d6997ffaaec6aa6c392bdfbbe218cac651dad46b38e8689f1efa18ebfe20ee5",
        "297b89c1c9da44360cb3f8f9129f9620fb48ae9393171e788b32403165ec03c6",
        "qemu-efi-aarch64_2025.02-8+deb13u1_all.deb",
        "a00b2411a79c8aeafd95a7c868ac3cd1aab592f1af9fff965f02d81a625276ed",
        ("AAVMF/AAVMF_CODE.fd", "5d3147294c56ce8cb636c57c181776a89bc7ba254274c35698dc5795758052d3"),
        ("AAVMF/AAVMF_VARS.fd", "b3b855c5a80310168051164986855692d1bdb06e67619856177965cd87c6774f"),
    ),
    "x64": GuestInputs(
        "x64", "amd64", "FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2",
        "e4ca4db889f8559c9b9dfcacc70405c038476f4b6d41649b152d3809a2ed9e1f",
        "a5289152ea5b9145cc89e58ab83186173e43b5ba1ed4e9358b8f357241476229",
        "5838b485c977dab7ee28bceaad4a2ec9d7b9bcebe613308319fa106e5eba0955",
        "3415f873453d4c6b99daba0de328a30e0ce046fabe177938a9b09f742d87e761",
        "ovmf_2025.02-8+deb13u1_all.deb",
        "78e0d54df11fc77406cb7a0bc9a39e5bca6d1cbe06556b91d9a73491c52decdf",
        ("OVMF/OVMF_CODE_4M.fd", "624e06de18b4fa535e90db7160d00d3d07d206422b89999bf1e27d920264e4e0"),
        ("OVMF/OVMF_VARS_4M.fd", "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e"),
    ),
}


def _write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8", newline="\n")


def _download_bounded(url: str, limit: int) -> bytes:
    with urlopen(url, timeout=45) as response:
        if not response.geturl().startswith("https://"):
            raise RuntimeError("FreeBSD diagnostic input redirected outside HTTPS")
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise RuntimeError("FreeBSD diagnostic input exceeds its declared limit")
    return raw


def _download_catalogue_object(guest: GuestInputs, path: str, limit: int, *, fallback: str | None = None) -> bytes:
    try:
        return _download_bounded(guest.repository + path, limit)
    except HTTPError as error:
        if error.code == 503 and fallback is not None:
            # FreeBSD's CDN can reject large uncached objects under the hashed path.
            print(f"FreeBSD {guest.architecture} input {path} returned HTTP 503, trying {fallback}",
                  file=sys.stderr, flush=True)
            return _download_catalogue_object(guest, fallback, limit)
        raise RuntimeError(f"FreeBSD {guest.architecture} input {path} returned HTTP {error.code}") from error


def _read_staged(directory: Path, name: str, limit: int) -> bytes:
    path = _safe_path(directory, directory / name)
    if not path.is_file():
        raise RuntimeError(f"Missing staged FreeBSD input: {name}")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise RuntimeError(f"Staged FreeBSD input exceeds its declared limit: {name}")
    return raw


def _verified_catalog(scratch: Path, guest: GuestInputs, *,
                      staged: tuple[Path, str] | None = None) -> tuple[dict[str, list[dict]], str, str]:
    catalog = scratch / "packagesite.pkg"
    raw = (_read_staged(staged[0], catalog.name, _SIZE) if staged is not None
           else _download_catalogue_object(guest, catalog.name, _SIZE))
    archive_sha = hashlib.sha256(raw).hexdigest()
    if staged is not None and archive_sha != staged[1]:
        raise RuntimeError("Staged FreeBSD catalogue differs from the early verified archive")
    catalog.write_bytes(raw)
    with tarfile.open(catalog, "r:*") as archive:
        key, signature, payload = (archive.extractfile(name).read(limit + 1) for name, limit in (
            ("packagesite.yaml.pub", 4096), ("packagesite.yaml.sig", 4096), ("packagesite.yaml", 96 * 1024**2),
        ))
    if (len(payload) > 96 * 1024**2 or len(signature) > 4096
            or hashlib.sha256(key).hexdigest() != _CATALOG_PUBLIC_KEY_SHA256):
        raise RuntimeError("FreeBSD package catalog differs from the pinned signer or exceeds its bounds")
    payload_sha = hashlib.sha256(payload).hexdigest()
    key_path, signature_path = scratch / "catalog.pem", scratch / "catalog.sig"
    key_path.write_bytes(key)
    signature_path.write_bytes(signature)
    subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(key_path), "-signature", str(signature_path)],
                   input=payload_sha.encode("ascii"), stdout=subprocess.DEVNULL, check=True, timeout=30)
    records = {}
    for line in payload.splitlines():
        row = json.loads(line)
        records.setdefault(row["name"], []).append(row)
    return records, archive_sha, payload_sha


def _closure(catalog: dict[str, list[dict]], guest: GuestInputs) -> list[dict]:
    """Resolve the signed package catalog to dependency-first roots and pinned versions."""
    done, visiting = {}, set()

    def visit(name: str, requirement: dict | None = None) -> None:
        choices = catalog.get(name, [])
        if requirement is not None:
            choices = [row for row in choices if all(row[field] == requirement[field] for field in ("version", "origin"))]
        if len(choices) != 1:
            raise RuntimeError(f"FreeBSD package dependency identity is missing or ambiguous for {name}")
        row = choices[0]
        if name in done:
            if row != done[name]:
                raise RuntimeError(f"FreeBSD package closure selects conflicting versions of {name}")
            return
        if name in visiting:
            raise RuntimeError("The FreeBSD package catalog contains a dependency cycle")
        if row["abi"] not in {guest.abi, "FreeBSD:15:*"}:
            raise RuntimeError(f"FreeBSD package has the wrong ABI: {name}")
        visiting.add(name)
        for dependency, required in row.get("deps", {}).items():
            visit(dependency, required)
        visiting.remove(name)
        done[name] = row

    for root in _ROOTS:
        visit(root)
    return list(done.values())


def _catalog_checksum(raw: bytes) -> str:
    # FreeBSD pkg catalog checksum type 2 uses little-endian BLAKE2b with z-base-32.
    alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"
    value = int.from_bytes(hashlib.blake2b(raw).digest(), "little")
    return "2$" + "".join(alphabet[(value >> index) & 31] for index in range(0, 512, 5))


def _closure_sha(ordered: list[dict]) -> str:
    # Unrelated entries in the signed quarterly catalogue can change at any time.
    records = sorted(tuple(row[key] for key in ("name", "version", "path", "pkgsize", "sum")) for row in ordered)
    return hashlib.sha256(json.dumps(records, separators=(",", ":")).encode("ascii")).hexdigest()


def _locked_closure(guest: GuestInputs) -> tuple[list[dict], str, str]:
    receipt = (_MANIFESTS / f"freebsd-{guest.architecture}-locked-pkg-closure.json").read_bytes()
    if hashlib.sha256(receipt).hexdigest() != _LOCKED_CLOSURES[guest.architecture]:
        raise RuntimeError("FreeBSD locked closure differs from the previously authenticated receipt")
    value = json.loads(receipt)
    if (value["schema"], value["status"], value["abi"], value["source"], value["selectedClosureSha256"],
            value["trustedSignerFingerprint"], value["rootPackages"]) != (
            f"emulebb.freebsd-{guest.architecture}-pkg-closure/1", "passed", guest.abi, guest.repository, guest.closure_sha,
            _CATALOG_PUBLIC_KEY_SHA256, list(_ROOTS)):
        raise RuntimeError("FreeBSD locked closure differs from the selected guest identity")
    rows = []
    for item in value["installationOrder"]:
        if (not item["url"].startswith(guest.repository)
                or item["file"] != f"{item['name']}-{item['version']}.pkg"
                or _HASH.fullmatch(item["sha256"]) is None):
            raise RuntimeError("FreeBSD locked package differs from its authenticated identity")
        rows.append({"name": item["name"], "version": item["version"],
                     "path": item["url"].removeprefix(guest.repository),
                     "pkgsize": item["sizeBytes"], "sum": item["catalogDigest"], "retainedSha256": item["sha256"]})
    archive, payload = value["catalogArchiveSha256"], value["catalogPayloadSha256"]
    if (_closure_sha(rows) != guest.closure_sha or not rows or rows[0]["name"] != "pkg"
            or len({row["name"] for row in rows}) != len(rows)
            or not set(_ROOTS).issubset(row["name"] for row in rows)
            or not all(_HASH.fullmatch(value) for value in (archive, payload))):
        raise RuntimeError("FreeBSD locked package selection differs from the pinned closure")
    return rows, archive, payload


def _verified_closure(scratch: Path, guest: GuestInputs, *,
                      staged: tuple[Path, str] | None = None) -> tuple[list[dict], str, str]:
    catalog, archive_sha, payload_sha = _verified_catalog(scratch, guest, staged=staged)
    ordered = _closure(catalog, guest)
    selected = _closure_sha(ordered)
    if selected != guest.closure_sha:
        # Keep the previously authenticated inputs when the publisher rebuilds the quarterly selection.
        return _locked_closure(guest)
    return ordered, archive_sha, payload_sha


def check_catalog(*, architecture: str, stage_dir: Path | None = None) -> dict:
    guest = GUEST_INPUTS[architecture]
    if stage_dir is not None:
        _, root = resolve_required_workspace_roots()
        stage_dir = _safe_path(root, stage_dir)
        if stage_dir == root or stage_dir.exists():
            raise RuntimeError("Select a fresh FreeBSD catalogue staging directory below workspace output")
    with TemporaryDirectory(prefix=f".freebsd-{architecture}-catalog-",
                            dir=stage_dir.parent if stage_dir is not None else None) as temporary:
        scratch = Path(temporary)
        ordered, archive_sha, payload_sha = _verified_closure(scratch, guest)
        catalog = scratch / "packagesite.pkg"
        live_archive_sha = sha256(catalog)
        locked = live_archive_sha != archive_sha
        pending = scratch / "ready"
        pending.mkdir()
        _write_closure(pending, ordered, guest, archive_sha=archive_sha, payload_sha=payload_sha)
        if stage_dir is not None:
            catalog.rename(pending / "packagesite.pkg")
            pending.rename(stage_dir)
    return {"platform": f"freebsd-{architecture}", "catalogArchiveSha256": archive_sha,
            "catalogPayloadSha256": payload_sha, "selectedClosureSha256": guest.closure_sha,
            "packageCount": len(ordered), "verifiedLiveCatalogArchiveSha256": live_archive_sha,
            "lockedSelection": locked}


def _package_filename(row: dict) -> str:
    name = f"{row['name']}-{row['version']}.pkg"
    if (re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+,~-]*\.pkg", name) is None
            or re.fullmatch(r"All/Hashed/[a-zA-Z0-9_.+,~$-]+\.pkg", row["path"]) is None):
        raise RuntimeError("FreeBSD catalog contains an invalid package path")
    return name


def _write_closure(directory: Path, ordered: list[dict], guest: GuestInputs, *, archive_sha: str, payload_sha: str,
                   staged_dir: Path | None = None) -> None:
    if (any(type(row["pkgsize"]) is not int or row["pkgsize"] <= 0 for row in ordered)
            or sum(row["pkgsize"] for row in ordered) > _SIZE or ordered[0]["name"] != "pkg"):
        raise RuntimeError("FreeBSD package closure violates its size limit or bootstrap order")
    packages = directory / "packages"
    packages.mkdir()
    entries = []
    for row in ordered:
        name = _package_filename(row)
        url = guest.repository + row["path"]
        raw = (_read_staged(staged_dir, f"packages/{name}", row["pkgsize"]) if staged_dir is not None
               else _download_catalogue_object(guest, row["path"], row["pkgsize"], fallback=f"All/{name}"))
        raw_sha = hashlib.sha256(raw).hexdigest()
        if (len(raw) != row["pkgsize"] or _catalog_checksum(raw) != row["sum"]
                or row.get("retainedSha256", raw_sha) != raw_sha):
            raise RuntimeError(f"FreeBSD package differs from the signed catalog: {name}")
        path = packages / name
        path.write_bytes(raw)
        entries.append({"name": row["name"], "version": row["version"], "file": name, "url": url,
                        "catalogDigest": row["sum"], "sha256": raw_sha, "sizeBytes": len(raw)})
        if row["name"] == "pkg":
            with tarfile.open(path, "r:*") as archive, archive.extractfile("/usr/local/sbin/pkg-static") as stream:
                pkg_static = stream.read(_PKG_STATIC_SIZE + 1)
            if hashlib.sha256(pkg_static).hexdigest() != guest.pkg_static_sha:
                raise RuntimeError("FreeBSD pkg-static differs from the independently verified tool")
            if staged_dir is not None and _read_staged(staged_dir, "pkg-static", _PKG_STATIC_SIZE) != pkg_static:
                raise RuntimeError("Staged FreeBSD pkg-static differs from the signed package")
            (directory / "pkg-static").write_bytes(pkg_static)
    _write_json(directory / "closure.json", {
        "schema": f"emulebb.freebsd-{guest.architecture}-pkg-closure/1", "status": "passed", "abi": guest.abi,
        "source": guest.repository, "catalogArchiveSha256": archive_sha, "catalogPayloadSha256": payload_sha,
        "selectedClosureSha256": guest.closure_sha,
        "trustedSignerFingerprint": _CATALOG_PUBLIC_KEY_SHA256, "rootPackages": list(_ROOTS), "installationOrder": entries,
    })
    (directory / "install-order.txt").write_text("".join(f"{row['file']}\n" for row in entries), encoding="ascii", newline="\n")


def export_package_bundle(*, architecture: str, staged_dir: Path, catalog_sha256: str, destination: Path) -> str:
    """Export only reverified, source-independent FreeBSD package inputs."""
    _, root = resolve_required_workspace_roots()
    staged_dir = _safe_path(root, staged_dir)
    destination = _safe_path(root, destination)
    if destination.exists() or _HASH.fullmatch(catalog_sha256) is None:
        raise RuntimeError("Select a fresh FreeBSD package bundle and its verified catalogue SHA-256")
    guest = GUEST_INPUTS[architecture]
    with TemporaryDirectory(prefix=".freebsd-export-", dir=destination.parent) as temporary:
        scratch = Path(temporary)
        rows, archive_sha, payload_sha = _verified_closure(scratch, guest, staged=(staged_dir, catalog_sha256))
        _write_closure(scratch, rows, guest, archive_sha=archive_sha, payload_sha=payload_sha, staged_dir=staged_dir)
        bundle = scratch / "packages.zip"
        names = ["packagesite.pkg", "pkg-static", *(f"packages/{_package_filename(row)}" for row in rows)]
        with ZipFile(bundle, "x", compression=ZIP_STORED) as archive:
            for name in sorted(names):
                archive.write(scratch / name, name)
        digest = sha256(bundle)
        bundle.rename(destination)
    return digest


def import_package_bundle(*, architecture: str, bundle: Path, bundle_sha256: str, catalog_sha256: str,
                          destination: Path) -> None:
    """Admit exact offline bytes under digests supplied by the trusted caller."""
    _, root = resolve_required_workspace_roots()
    bundle = _safe_path(root, bundle)
    destination = _safe_path(root, destination)
    if (destination.exists() or not bundle.is_file() or not 0 < bundle.stat().st_size <= _BUNDLE_SIZE
            or any(_HASH.fullmatch(digest) is None for digest in (bundle_sha256, catalog_sha256))):
        raise RuntimeError("Select a bounded FreeBSD package bundle, independent SHA-256 pins and fresh output")
    guest = GUEST_INPUTS[architecture]
    with bundle.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != bundle_sha256:
            raise RuntimeError("FreeBSD package bundle differs from its expected SHA-256")
        stream.seek(0)
        with (TemporaryDirectory(prefix=".freebsd-import-", dir=destination.parent) as temporary,
              ZipFile(stream) as archive):
            scratch = Path(temporary)
            entries = archive.infolist()
            members = {entry.filename: entry for entry in entries}
            if (len(entries) != len(members) or "packagesite.pkg" not in members
                    or sum(entry.file_size for entry in entries) > _BUNDLE_SIZE
                    or any(entry.compress_type != ZIP_STORED or entry.file_size != entry.compress_size
                           or entry.file_size <= 0 or entry.flag_bits & 1
                           or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)
                           for entry in entries)):
                raise RuntimeError("FreeBSD package bundle has an invalid member inventory")
            incoming = scratch / "incoming"
            incoming.mkdir()
            if members["packagesite.pkg"].file_size > _SIZE:
                raise RuntimeError("FreeBSD package bundle catalogue exceeds its bound")
            (incoming / "packagesite.pkg").write_bytes(archive.read("packagesite.pkg"))
            rows, archive_sha, payload_sha = _verified_closure(scratch, guest, staged=(incoming, catalog_sha256))
            sizes = {f"packages/{_package_filename(row)}": row["pkgsize"] for row in rows}
            if (members.keys() != sizes.keys() | {"packagesite.pkg", "pkg-static"}
                    or sum(sizes.values()) > _SIZE or members["pkg-static"].file_size > _PKG_STATIC_SIZE
                    or any(members[name].file_size != size for name, size in sizes.items())):
                raise RuntimeError("FreeBSD package bundle differs from its signed closure inventory")
            (incoming / "packages").mkdir()
            for name in (*sizes, "pkg-static"):
                (incoming / name).write_bytes(archive.read(name))
            output = scratch / "ready"
            output.mkdir()
            _write_closure(output, rows, guest, archive_sha=archive_sha, payload_sha=payload_sha, staged_dir=incoming)
            (scratch / "packagesite.pkg").rename(output / "packagesite.pkg")
            output.rename(destination)


def _boot_media(media: Path, scratch: Path, guest: GuestInputs) -> None:
    compressed = scratch / (guest.image + ".xz")
    image_url = f"https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE/{guest.cpu}/Latest/{compressed.name}"
    download_verified(image_url, compressed, guest.image_xz_sha, progress_label="FreeBSD boot image")
    with lzma.open(compressed) as stream, (media / "base.qcow2").open("xb") as target:
        shutil.copyfileobj(stream, target)
    if sha256(media / "base.qcow2") != guest.image_sha:
        raise RuntimeError("FreeBSD boot image differs after decompression")
    firmware = scratch / "firmware.deb"
    raw_firmware = _download_bounded(_FIRMWARE_POOL + guest.firmware_package, 16 * 1024**2)
    # WHY: check Debian's published package digest before extracting its members.
    if hashlib.sha256(raw_firmware).hexdigest() != guest.firmware_package_sha:
        raise RuntimeError("FreeBSD firmware container differs from Debian's published SHA-256")
    firmware.write_bytes(raw_firmware)
    extracted = scratch / "firmware"
    subprocess.run(["dpkg-deb", "--extract", str(firmware), str(extracted)], check=True, timeout=60)
    for name, (member, digest) in (("firmware-code.fd", guest.firmware_code), ("firmware-vars.fd", guest.firmware_vars)):
        path = (extracted / "usr/share" / member).resolve(strict=True)
        if not path.is_relative_to(extracted) or not path.is_file() or sha256(path) != digest:
            raise RuntimeError("FreeBSD replay firmware differs from the verified release inputs")
        shutil.copyfile(path, media / name)


def _checkout(path: Path, expected: str) -> None:
    if (_SHA.fullmatch(expected) is None or subprocess.check_output(
        ["git", "-C", str(path), "rev-parse", "HEAD"], text=True, timeout=30,
    ).strip() != expected):
        raise RuntimeError("FreeBSD fixture checkout differs from the selected revision")


def stage_diagnostic(*, stage: Path, rust: Path, builder: Path, harness: Path, tooling: Path, source_sha: str,
                     builder_sha: str, harness_sha: str, tooling_sha: str, release_version: str, output: Path,
                     architecture: str = "arm64", channel: str = "nightly",
                     staged_packages: tuple[Path, str] | None = None) -> None:
    """Prepare fresh guest boot and CIDATA inputs under the configured output root."""
    guest = GUEST_INPUTS[architecture]
    workspace, root = resolve_required_workspace_roots()
    output = _safe_path(root, output)
    stage = _safe_path(root, stage)
    if staged_packages is not None:
        directory, archive_sha = staged_packages
        directory = _safe_path(root, directory)
        if directory == root or _HASH.fullmatch(archive_sha) is None:
            raise RuntimeError("Select staged FreeBSD packages below workspace output and their catalogue SHA-256")
        staged_packages = (directory, archive_sha)
    for path, expected in ((rust, source_sha), (builder, builder_sha), (harness, harness_sha), (tooling, tooling_sha)):
        _checkout(_safe_path(workspace, path), expected)
    selected = json.loads((stage / "stage.json").read_bytes())
    if (selected["schema"] != "emulebb.rust.freebsd-native-stage/1" or selected["sourceDirty"] is not False
            or selected["platform"] != f"freebsd-{architecture}" or selected["channel"] != channel
            or selected["version"] != release_version
            or any(selected["source"][repo]["commit"] != pin for repo, pin in (
                ("emulebbRust", source_sha), ("emulebbBuild", builder_sha), ("emulebbTooling", tooling_sha),
            ))):
        raise RuntimeError("FreeBSD diagnostic selected a different exact Builder package stage")
    openapi_pin = json.loads((rust / "tools/ci-toolchain.json").read_bytes())["openapi_sha256"]
    if _HASH.fullmatch(openapi_pin) is None or sha256(tooling / _OPENAPI) != openapi_pin:
        raise RuntimeError("FreeBSD diagnostic requires the selected Rust OpenAPI contract")
    if output.exists():
        raise RuntimeError("Select a fresh FreeBSD diagnostic output directory")
    with TemporaryDirectory(prefix=f".freebsd-{architecture}-diagnostic-", dir=output.parent) as temporary:
        scratch = Path(temporary)
        pending = scratch / "ready"
        files, media = pending / "input", pending / "boot"
        files.mkdir(parents=True)
        media.mkdir()
        ordered, archive_sha, payload_sha = _verified_closure(scratch, guest, staged=staged_packages)
        _write_closure(files, ordered, guest, archive_sha=archive_sha, payload_sha=payload_sha,
                       staged_dir=staged_packages[0] if staged_packages is not None else None)
        _boot_media(media, scratch, guest)
        shutil.copyfile(stage / "stage.json", files / "stage.json")
        shutil.copyfile(tooling / _OPENAPI, files / "contract.yaml")
        with tarfile.open(files / "native-stage.tar", "x:") as archive:
            archive.add(stage / "+MANIFEST", arcname="+MANIFEST")
            archive.add(stage / "stage", arcname="stage")
        for name, repo, pin in (("rust", rust, source_sha), ("harness", harness, harness_sha)):
            subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", f"--output={files / (name + '.tar')}", pin],
                           check=True, timeout=90)
        _write_json(files / "inputs.json", {
            "schema": f"emulebb.freebsd-{architecture}-native-runtime-inputs/1", "sourceSha": source_sha,
            "builderSha": builder_sha, "harnessSha": harness_sha, "toolingSha": tooling_sha, "bootImageSha256": guest.image_sha,
            **{key: selected[key] for key in ("version", "channel", "nativeFilename", "daemonSha256")},
            **{key: sha256(files / name) for name, key in {
                "contract.yaml": "openApiSha256", "closure.json": "nativePackageClosureSha256", "harness.tar": "harnessArchiveSha256",
                "rust.tar": "rustArchiveSha256", "stage.json": "stageSha256", "native-stage.tar": "nativeStageSha256",
                "pkg-static": "pkgToolSha256",
            }.items()},
        })
        (pending / "SHA256SUMS").write_text("".join(f"{sha256(path)}  {path.relative_to(files).as_posix()}\n"
                                                  for path in sorted(files.rglob("*")) if path.is_file()),
                                             encoding="ascii", newline="\n")
        pending.rename(_safe_path(root, output))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architecture", choices=GUEST_INPUTS, default="arm64")
    parser.add_argument("--channel", choices=("nightly", "stable"), default="nightly")
    for name in ("stage", "rust", "builder", "harness", "tooling", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("source-sha", "builder-sha", "harness-sha", "tooling-sha", "release-version"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--staged-packages", nargs=2, metavar=("DIR", "CATALOG_SHA256"))
    args = parser.parse_args()
    if args.staged_packages is not None:
        directory, digest = args.staged_packages
        args.staged_packages = (Path(directory), digest)
    try:
        stage_diagnostic(**vars(args))
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
