"""Prepare signed FreeBSD ARM64 inputs for the hosted native package replay."""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from .config import resolve_required_workspace_roots
from .python_runtime import download_verified, sha256
from .workstreams import _safe_path


_FTP = "https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE/aarch64/Latest"
_IMAGE = "FreeBSD-15.1-RELEASE-arm64-aarch64-BASIC-CLOUDINIT-ufs.qcow2"
_IMAGE_XZ_SHA = "9722aea499610802de9a14bb645707fc4f6df49ff765cd9ce372b783c4693963"
_IMAGE_SHA = "ae13edc018ad2d862020de3fdccc24581fae12b3323bfd800db73cb2b7fce23c"
_REPOSITORY = "https://pkg.FreeBSD.org/FreeBSD:15:aarch64/quarterly/"
_CATALOG_SHA = "211c0501a7303d1afe4e6d062660f2d9edb90baa709a5cf21016a99cd2e9c94c"
_CATALOG_PAYLOAD_SHA = "8634da71cbfa11c5acf9414a3d0c18ff80f0c4b9f27221477ac290ce16915e87"
_TRUSTED_SIGNER = "b0170035af3acc5f3f3ae1859dc717101b4e6c1d0a794ad554928ca0cbb2f438"
_PKG_STATIC_SHA = "297b89c1c9da44360cb3f8f9129f9620fb48ae9393171e788b32403165ec03c6"
_ROOTS = ("pkg", "indexinfo", "python312", "py312-pyyaml", "py312-jsonschema", "py312-sqlite3", "py312-psutil")
_FIRMWARE_URL = "https://deb.debian.org/debian/pool/main/e/edk2/qemu-efi-aarch64_2025.02-8+deb13u1_all.deb"
_FIRMWARE_SHA = "5d3147294c56ce8cb636c57c181776a89bc7ba254274c35698dc5795758052d3"
_FIRMWARE_VARS_SHA = "b3b855c5a80310168051164986855692d1bdb06e67619856177965cd87c6774f"
_OPENAPI = "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
_SHA = re.compile(r"[0-9a-f]{40}")
_HASH = re.compile(r"[0-9a-f]{64}")
_SIZE = 64 * 1024**2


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


def _verified_catalog(scratch: Path) -> dict[str, list[dict]]:
    catalog = scratch / "packagesite.pkg"
    download_verified(_REPOSITORY + catalog.name, catalog, _CATALOG_SHA)
    with tarfile.open(catalog, "r:*") as archive:
        key, signature, payload = (archive.extractfile(name).read(limit + 1) for name, limit in (
            ("packagesite.yaml.pub", 4096), ("packagesite.yaml.sig", 4096), ("packagesite.yaml", 96 * 1024**2),
        ))
    if (hashlib.sha256(key).hexdigest() != _TRUSTED_SIGNER
            or hashlib.sha256(payload).hexdigest() != _CATALOG_PAYLOAD_SHA):
        raise RuntimeError("FreeBSD package catalog differs from the pinned signer or payload")
    key_path, signature_path = scratch / "catalog.pem", scratch / "catalog.sig"
    key_path.write_bytes(key)
    signature_path.write_bytes(signature)
    subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(key_path), "-signature", str(signature_path)],
                   input=_CATALOG_PAYLOAD_SHA.encode("ascii"), check=True, timeout=30)
    records = {}
    for line in payload.splitlines():
        row = json.loads(line)
        records.setdefault(row["name"], []).append(row)
    return records


def _closure(catalog: dict[str, list[dict]]) -> list[dict]:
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
        if row["abi"] not in {"FreeBSD:15:aarch64", "FreeBSD:15:*"}:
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


def _write_closure(directory: Path, catalog: dict[str, dict]) -> None:
    ordered = _closure(catalog)
    if (any(type(row["pkgsize"]) is not int or row["pkgsize"] <= 0 for row in ordered)
            or sum(row["pkgsize"] for row in ordered) > _SIZE or ordered[0]["name"] != "pkg"):
        raise RuntimeError("FreeBSD package closure violates its size limit or bootstrap order")
    packages = directory / "packages"
    packages.mkdir()
    entries = []
    for row in ordered:
        name = f"{row['name']}-{row['version']}.pkg"
        if (re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+,~-]*\.pkg", name) is None
                or re.fullmatch(r"All/Hashed/[a-zA-Z0-9_.+,~$-]+\.pkg", row["path"]) is None):
            raise RuntimeError("FreeBSD catalog contains an invalid package path")
        url = _REPOSITORY + row["path"]
        raw = _download_bounded(url, row["pkgsize"])
        if len(raw) != row["pkgsize"] or _catalog_checksum(raw) != row["sum"]:
            raise RuntimeError(f"FreeBSD package differs from the signed catalog: {name}")
        path = packages / name
        path.write_bytes(raw)
        entries.append({"name": row["name"], "version": row["version"], "file": name, "url": url,
                        "catalogDigest": row["sum"], "sha256": hashlib.sha256(raw).hexdigest(), "sizeBytes": len(raw)})
        if row["name"] == "pkg":
            with tarfile.open(path, "r:*") as archive, archive.extractfile("/usr/local/sbin/pkg-static") as stream:
                pkg_static = stream.read(16 * 1024**2 + 1)
            if hashlib.sha256(pkg_static).hexdigest() != _PKG_STATIC_SHA:
                raise RuntimeError("FreeBSD pkg-static differs from the independently verified tool")
            (directory / "pkg-static").write_bytes(pkg_static)
    _write_json(directory / "closure.json", {
        "schema": "emulebb.freebsd-arm64-pkg-closure/1", "status": "passed", "abi": "FreeBSD:15:aarch64",
        "source": _REPOSITORY, "catalogArchiveSha256": _CATALOG_SHA, "catalogPayloadSha256": _CATALOG_PAYLOAD_SHA,
        "trustedSignerFingerprint": _TRUSTED_SIGNER, "rootPackages": list(_ROOTS), "installationOrder": entries,
    })
    (directory / "install-order.txt").write_text("".join(f"{row['file']}\n" for row in entries), encoding="ascii", newline="\n")


def _boot_media(media: Path, scratch: Path) -> None:
    compressed = scratch / (_IMAGE + ".xz")
    download_verified(f"{_FTP}/{compressed.name}", compressed, _IMAGE_XZ_SHA)
    with lzma.open(compressed) as stream, (media / "base.qcow2").open("xb") as target:
        shutil.copyfileobj(stream, target)
    if sha256(media / "base.qcow2") != _IMAGE_SHA:
        raise RuntimeError("FreeBSD boot image differs after decompression")
    firmware = scratch / "firmware.deb"
    # The retained release receipt pins both consumed blobs, independently of the Debian container metadata.
    firmware.write_bytes(_download_bounded(_FIRMWARE_URL, 16 * 1024**2))
    extracted = scratch / "firmware"
    subprocess.run(["dpkg-deb", "--extract", str(firmware), str(extracted)], check=True, timeout=60)
    for name, digest in (("AAVMF_CODE.fd", _FIRMWARE_SHA), ("AAVMF_VARS.fd", _FIRMWARE_VARS_SHA)):
        path = (extracted / "usr/share/AAVMF" / name).resolve(strict=True)
        if not path.is_relative_to(extracted) or not path.is_file() or sha256(path) != digest:
            raise RuntimeError("FreeBSD replay firmware differs from the verified release inputs")
        shutil.copyfile(path, media / name)


def _checkout(path: Path, expected: str) -> None:
    if (_SHA.fullmatch(expected) is None or subprocess.check_output(
        ["git", "-C", str(path), "rev-parse", "HEAD"], text=True, timeout=30,
    ).strip() != expected):
        raise RuntimeError("FreeBSD fixture checkout differs from the selected revision")


def stage_diagnostic(*, stage: Path, rust: Path, builder: Path, harness: Path, tooling: Path, source_sha: str,
                     builder_sha: str, harness_sha: str, tooling_sha: str, release_version: str, output: Path) -> None:
    """Prepare fresh guest boot and CIDATA inputs under the configured output root."""
    workspace, root = resolve_required_workspace_roots()
    output = _safe_path(root, output)
    stage = _safe_path(root, stage)
    for path, expected in ((rust, source_sha), (builder, builder_sha), (harness, harness_sha), (tooling, tooling_sha)):
        _checkout(_safe_path(workspace, path), expected)
    selected = json.loads((stage / "stage.json").read_bytes())
    if (selected["schema"] != "emulebb.rust.freebsd-native-stage/1" or selected["sourceDirty"] is not False
            or selected["platform"] != "freebsd-arm64" or selected["channel"] != "nightly"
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
    with TemporaryDirectory(prefix=".freebsd-arm64-diagnostic-", dir=output.parent) as temporary:
        scratch = Path(temporary)
        pending = scratch / "ready"
        files, media = pending / "input", pending / "boot"
        files.mkdir(parents=True)
        media.mkdir()
        _write_closure(files, _verified_catalog(scratch))
        _boot_media(media, scratch)
        shutil.copyfile(stage / "stage.json", files / "stage.json")
        shutil.copyfile(tooling / _OPENAPI, files / "contract.yaml")
        with tarfile.open(files / "native-stage.tar", "x:") as archive:
            archive.add(stage / "+MANIFEST", arcname="+MANIFEST")
            archive.add(stage / "stage", arcname="stage")
        for name, repo, pin in (("rust", rust, source_sha), ("harness", harness, harness_sha)):
            subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", f"--output={files / (name + '.tar')}", pin],
                           check=True, timeout=90)
        _write_json(files / "inputs.json", {
            "schema": "emulebb.freebsd-arm64-native-runtime-inputs/1", "sourceSha": source_sha,
            "builderSha": builder_sha, "harnessSha": harness_sha, "toolingSha": tooling_sha, "bootImageSha256": _IMAGE_SHA,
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
    for name in ("stage", "rust", "builder", "harness", "tooling", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("source-sha", "builder-sha", "harness-sha", "tooling-sha", "release-version"):
        parser.add_argument(f"--{name}", required=True)
    try:
        stage_diagnostic(**vars(parser.parse_args()))
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
