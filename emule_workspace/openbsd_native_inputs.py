"""Prepare the vendor-signed OpenBSD toolchain for an offline native build."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from urllib.request import urlopen

from .bsd_native_payload import checked_hash, fresh_destination
from .openbsd_native import OPENBSD_VERSION
from .release import _sha256


ARCHITECTURES = {"x64": "amd64", "arm64": "aarch64"}
PACKAGES = ("python-3.14.7p0.tgz", "rust-1.98.1.tgz")
BUILD_PACKAGES = ("py3-pydantic-2.12.5p0.tgz", "py3-yaml-6.0.3p0.tgz",
                  "py3-jsonschema-4.24.0p0.tgz", "py3-psutil-7.2.2p0.tgz")
KEY_REVISION = "48ea1ff8df9da911b8f4f7f984b1af31093772b6"
KEY_SHA256 = "804471d1d0888a9a5e5240db3816517943fafb6c926a6bd9397521e629c77d82"
KEY_URL = f"https://raw.githubusercontent.com/openbsd/src/{KEY_REVISION}/etc/signify/openbsd-80-pkg.pub"
SAFE_PACKAGE = re.compile(r"[A-Za-z0-9_.+,-]+\.tgz")
CHECKSUM = re.compile(r"SHA256 \(([^()]+)\) = ([A-Za-z0-9+/]+={0,2})")


def _read_index(path: Path) -> dict[str, str]:
    if not 0 < path.stat().st_size <= 4 * 1024**2:
        raise RuntimeError("OpenBSD package catalogue exceeds its bound")
    result = {}
    for line in path.read_text(encoding="ascii").splitlines():
        match = CHECKSUM.fullmatch(line)
        if match is None:
            raise RuntimeError("Invalid record in signed OpenBSD package catalogue")
        name, encoded = match.groups()
        digest = base64.b64decode(encoded, validate=True)
        if len(digest) != 32 or name in result:
            raise RuntimeError("Duplicate package or invalid SHA-256 in the signed catalogue")
        result[name] = digest.hex()
    return result


def _copy_asset(destination: Path, url: str, *, limit: int, cache: Path | None) -> None:
    cached = cache / destination.name if cache is not None else None
    if cached is not None and (not cached.is_file() or cached.is_symlink() or cached.resolve() != cached):
        raise RuntimeError(f"Missing regular cached OpenBSD input: {destination.name}")
    source = cached.open("rb") if cached is not None else urlopen(url, timeout=60)
    with source, destination.open("xb") as output:
        if cached is None:
            final = urlsplit(source.geturl())
            if final.scheme != "https" or final.netloc != urlsplit(url).netloc:
                raise RuntimeError("OpenBSD package input redirected outside its trusted HTTPS host")
        remaining = limit
        while block := source.read(min(remaining + 1, 1024**2)):
            remaining -= len(block)
            if remaining < 0:
                raise RuntimeError(f"OpenBSD input exceeds its size bound: {destination.name}")
            output.write(block)
        if remaining == limit:
            raise RuntimeError(f"OpenBSD input is empty: {destination.name}")


def _dependencies(archive: Path, architecture: str) -> list[str]:
    with tarfile.open(archive, "r|gz") as package:
        first = package.next()
        if (first is None or first.name not in {"+CONTENTS", "./+CONTENTS"} or not first.isfile()
                or not 0 < first.size <= 8 * 1024**2):
            raise RuntimeError(f"OpenBSD package lacks its bounded packing list: {archive.name}")
        with package.extractfile(first) as contents:
            lines = contents.read().decode("utf-8").splitlines()
    arch = [line.removeprefix("@arch ").split(",") for line in lines if line.startswith("@arch ")]
    names = [line.removeprefix("@name ") for line in lines if line.startswith("@name ")]
    valid_arch = {"aarch64", "arm64"} if architecture == "aarch64" else {"amd64"}
    if names != [archive.name.removesuffix(".tgz")] or (arch and (len(arch) != 1 or not set(arch[0]) & valid_arch)):
        raise RuntimeError(f"OpenBSD packing list describes a different package or CPU: {archive.name}")
    return [line.rsplit(":", 1)[-1] + ".tgz" for line in lines if line.startswith("@depend ")]


def stage_toolchain(*, platform: str, signify: Path, output_root: Path, destination: Path, cache: Path | None = None,
                    with_build_dependencies: bool = False) -> Path:
    """Verify the package catalogue and each dependency before exposing the closed install order."""
    if platform not in ARCHITECTURES:
        raise ValueError("Select one supported OpenBSD package CPU")
    if signify.resolve(strict=True).name not in {"signify-openbsd", "signify"}:
        raise ValueError("Select the installed OpenBSD signify executable")
    destination = fresh_destination(output_root, destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    architecture = ARCHITECTURES[platform]
    base_url = f"https://cdn.openbsd.org/pub/OpenBSD/{OPENBSD_VERSION}/packages/{architecture}/"
    if cache is not None:
        cache = cache.resolve(strict=True)
    with TemporaryDirectory(prefix=".openbsd-toolchain-", dir=destination.parent) as temporary:
        stage = Path(temporary) / "toolchain"
        stage.mkdir()
        key = stage / "openbsd-80-pkg.pub"
        signature = stage / "SHA256.sig"
        index = stage / "SHA256.verified"
        _copy_asset(key, KEY_URL, limit=4096, cache=cache.parent if cache is not None else None)
        checked_hash(key, KEY_SHA256, "OpenBSD 8.0 package signing key")
        _copy_asset(signature, base_url + signature.name, limit=4 * 1024**2, cache=cache)
        subprocess.run([str(signify), "-V", "-e", "-p", str(key), "-x", str(signature), "-m", str(index)],
                       check=True, timeout=30, capture_output=True)
        hashes = _read_index(index)
        visited, active = {}, set()

        def visit(name: str) -> None:
            if name in visited:
                return
            if SAFE_PACKAGE.fullmatch(name) is None or name not in hashes or name in active or len(active) + len(visited) >= 64:
                raise RuntimeError("OpenBSD dependencies exceed the signed, bounded package closure")
            active.add(name)
            archive = stage / name
            _copy_asset(archive, base_url + name, limit=512 * 1024**2, cache=cache)
            checked_hash(archive, hashes[name], "OpenBSD signed package")
            for dependency in _dependencies(archive, architecture):
                visit(dependency)
            active.remove(name)
            visited[name] = {"file": name, "sha256": hashes[name], "sizeBytes": archive.stat().st_size}

        requested = PACKAGES + BUILD_PACKAGES if with_build_dependencies else PACKAGES
        for name in requested:
            visit(name)
        if destination.exists():
            raise RuntimeError("OpenBSD toolchain output appeared during staging")
        receipt = {"schema": "emulebb.openbsd.native-toolchain-inputs/1", "status": "verified",
                   "osVersion": OPENBSD_VERSION, "platform": f"openbsd-{platform}", "packageArchitecture": architecture,
                   "rustVersion": "1.98.1", "pythonVersion": "3.14.7", "catalogueUrl": base_url + signature.name,
                   "catalogueSha256": _sha256(signature), "signingKeySha256": KEY_SHA256,
                   "signifySha256": _sha256(signify), "packagesInInstallOrder": list(visited.values())}
        if with_build_dependencies:
            receipt["buildPackages"] = list(BUILD_PACKAGES)
        (stage / "toolchain-inputs.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        stage.rename(destination)
    return destination / "toolchain-inputs.json"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=ARCHITECTURES, required=True)
    parser.add_argument("--signify", type=Path, required=True)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--with-build-dependencies", action="store_true",
                        help="Include the signed Python modules required by Builder and package smoke.")
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(stage_toolchain(**vars(args)))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
