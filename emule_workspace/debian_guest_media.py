"""Verify shared Debian inputs for source-free GNU guest diagnostics."""

from __future__ import annotations

from collections.abc import Callable
import io
import json
import lzma
from itertools import chain
from pathlib import Path, PurePosixPath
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
_KEYRING = ("pool/main/d/debian-archive-keyring/debian-archive-keyring_2025.1_all.deb",
            "9ea7778e443144ca490668737a8ab22dd3e748bb99e805e22ec055abeb3c7fac", 179244)
_KEYRING_SHA256 = "506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017"


def _fetch(pin: tuple[str, str, int], destination: Path, *, under_suite: bool = False, suite: str = "trixie") -> None:
    path, digest, size = pin
    prefix = f"dists/{suite}/" if under_suite else ""
    # WHY: Debian filenames contain underscores and version punctuation, while
    # the downloader's progress label accepts only short plain-text names.
    progress = re.sub(r"[^A-Za-z0-9 -]", " ", f"Debian {destination.name}")[:48]
    download_verified(_SNAPSHOT + prefix + path, destination, digest, progress_label=progress)
    if destination.stat().st_size != size:
        raise RuntimeError(f"Debian snapshot has a mismatched {destination.name} size")


def _deb_member(package: Path, member: str, *, limit: int) -> bytes:
    payload = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(package)], timeout=30)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        items = [item for item in archive if item.name.removeprefix("./") == member]
        if len(items) != 1 or not items[0].isfile() or not 0 < items[0].size <= limit:
            raise RuntimeError(f"Debian snapshot does not contain one regular {member}")
        stream = archive.extractfile(items[0])
        if stream is None:
            raise RuntimeError(f"Debian snapshot could not read {member}")
        return stream.read()


def _verify_release(release: str, *pins: tuple[str, str, int]) -> None:
    sections = re.split(r"(?m)^SHA256:\n", release)
    if len(sections) != 2:
        raise RuntimeError("Debian signed release has no unique SHA-256 section")
    hashes = re.split(r"(?m)^\S", sections[1], maxsplit=1)[0]
    rows = [line.split() for line in hashes.splitlines()]
    for path, digest, size in pins:
        selected = [row for row in rows if len(row) == 3 and row[-1] == path]
        if selected != [[digest, str(size), path]]:
            raise RuntimeError(f"Debian signed release does not bind {path}")


def _verify_package_index(index: Path, packages: dict[str, tuple[str, str, str, str, int]], *, label: str) -> None:
    """Check one signed index stanza per pinned name, version, CPU, and asset."""
    pending = set(packages)
    identity = ("Version", "Architecture", "Filename", "SHA256", "Size")
    stanza: dict[str, str] = {}
    with lzma.open(index, "rt", encoding="utf-8") as stream:
        for line in chain(stream, ("\n",)):
            if line.strip():
                if not line[0].isspace() and ": " in line:
                    key, _, value = line.rstrip("\n").partition(": ")
                    if key == "Package" or key in identity:
                        if key in stanza:
                            raise RuntimeError(f"{label} signed index has a duplicate package field")
                        stanza[key] = value
                continue
            name = stanza.get("Package")
            if name in packages:
                version, architecture, path, digest, size = packages[name]
                if name not in pending or tuple(stanza.get(key) for key in identity) != (
                    version, architecture, path, digest, str(size),
                ):
                    raise RuntimeError(f"{label} signed index does not bind {name}")
                pending.remove(name)
            stanza = {}
    if pending:
        raise RuntimeError(f"{label} signed index lacks one exact record per package")


def _package_rows(packages: object, *, architecture: str, count: int, label: str) -> list[dict]:
    if not isinstance(packages, list) or len(packages) != count:
        raise ValueError(f"{label} lock has the wrong package count")
    names, assets = set(), set()
    for row in packages:
        if not isinstance(row, dict):
            raise ValueError(f"{label} lock has a malformed package row")
        name, arch, filename, version, digest = (
            row.get(key) for key in ("name", "architecture", "filename", "version", "sha256")
        )
        if not all(isinstance(value, str) for value in (name, arch, filename, version, digest)):
            raise ValueError(f"{label} lock has missing package identity")
        asset = PurePosixPath(filename).name
        if (re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name) is None or name in names or asset in assets
                or arch not in {architecture, "all"}
                or re.fullmatch(r"[0-9][0-9A-Za-z.+:~_-]*", version) is None
                or not re.fullmatch(rf"pool/main/[a-z0-9+.-]+/[a-z0-9+.-]+/{re.escape(name)}_[0-9A-Za-z.+~_-]+_{arch}\.deb", filename)
                or ".." in PurePosixPath(filename).parts
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or type(row.get("bytes")) is not int or row["bytes"] <= 0):
            raise ValueError(f"{label} lock has an invalid or duplicate package row: {name}")
        names.add(name)
        assets.add(asset)
    return packages


def _stage_signed_debs(output: Path, index: tuple[str, str, int], packages: list[dict], *, label: str,
                       prepare_index: Callable[[Path], Path] | None = None) -> list[dict]:
    output.mkdir()
    with TemporaryDirectory(prefix=".signed-debs-", dir=output) as temporary:
        stage = Path(temporary)
        if prepare_index is None:
            signed_index = stage / "Packages.xz"
            _verify_release(_read_signed_release(stage), index)
            _fetch(index, signed_index, under_suite=True)
        else:
            signed_index = prepare_index(stage)
        _verify_package_index(signed_index, {
            row["name"]: (row["version"], row["architecture"], row["filename"], row["sha256"], row["bytes"])
            for row in packages
        }, label=label)

        debs = stage / "debs"
        debs.mkdir()
        staged_packages = []
        for row in packages:
            name = PurePosixPath(row["filename"]).name
            _fetch((row["filename"], row["sha256"], row["bytes"]), debs / name)
            staged_packages.append({**row, "localFile": f"debs/{name}"})
        debs.rename(output / "debs")
    return staged_packages


def _verify_installer_member(checksums: Path, path: str, digest: str) -> None:
    rows = [line.split() for line in checksums.read_text(encoding="utf-8").splitlines()]
    selected = [row for row in rows if len(row) == 2 and row[-1] == path]
    if selected != [[digest, path]]:
        raise RuntimeError(f"Debian signed installer list does not bind {path}")


def _stage_installer_media(stage: Path, checksums: tuple[str, str, int], *members: tuple[str, str, int]) -> None:
    index = stage / "SHA256SUMS"
    _fetch(checksums, index, under_suite=True)
    image_root = PurePosixPath(checksums[0]).parent
    for pin in members:
        path = PurePosixPath(pin[0])
        _verify_installer_member(index, f"./{path.relative_to(image_root).as_posix()}", pin[1])
        _fetch(pin, stage / path.name, under_suite=True)


def _probe_qemu(command: str, package: str, *, cpu: str | None = None) -> dict:
    executable = shutil.which(command)
    if executable is None:
        raise RuntimeError(f"Debian guest readiness requires the host {command} package")
    machines = subprocess.check_output([executable, "-machine", "help"], text=True, timeout=30)
    if not re.search(r"(?m)^virt\s", machines):
        raise RuntimeError(f"{command} does not offer the virt machine")
    if cpu is not None:
        cpus = subprocess.check_output([executable, "-cpu", "help"], text=True, timeout=30)
        if not re.search(rf"(?m)^\s*{re.escape(cpu)}\s*$", cpus):
            raise RuntimeError(f"{command} does not offer the {cpu} CPU")
    version = subprocess.check_output([executable, "--version"], text=True, timeout=30).splitlines()[0]
    package_version = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Version}", package], text=True, timeout=30,
    ).strip()
    return {"machine": "virt", "version": version, "packageVersion": package_version,
            "binarySha256": sha256(Path(executable)), **({"cpu": cpu} if cpu else {})}


def _read_signed_release(stage: Path, *, inrelease: tuple[str, str, int] = _INRELEASE,
                         signer: str = _STABLE_SIGNER) -> str:
    _fetch(inrelease, stage / "InRelease")
    _fetch(_KEYRING, stage / "keyring.deb")
    keyring = stage / "archive.gpg"
    keyring.write_bytes(_deb_member(stage / "keyring.deb", "usr/share/keyrings/debian-archive-keyring.pgp",
                                    limit=262144))
    if sha256(keyring) != _KEYRING_SHA256:
        raise RuntimeError("Debian trust keyring differs from the independently verified bytes")
    status = subprocess.check_output(
        ["gpgv", "--homedir", ".", "--keyring", "archive.gpg", "--status-fd", "1",
         "--output", "Release", "InRelease"], cwd=stage, text=True, timeout=30,
    )
    if not re.search(rf"(?m)^\[GNUPG:\] VALIDSIG {re.escape(signer)} ", status):
        raise RuntimeError("Debian snapshot lacks the pinned Debian stable release signer")
    return (stage / "Release").read_text(encoding="utf-8")


def _write_receipt(output: Path, target: str, evidence: dict, *, kind: str = "media-preflight",
                   inrelease: tuple[str, str, int] = _INRELEASE, signer: str = _STABLE_SIGNER) -> None:
    receipt = {**evidence, "schema": f"emulebb.{target}.{kind}/1", "status": "passed", "snapshot": _SNAPSHOT,
               "signer": signer, "inReleaseSha256": inrelease[1], "archiveKeyringSha256": _KEYRING_SHA256,
               "runtimeExecuted": False, "publicationEligible": False, **_emulebb_rust_artifact_origin()}
    with (output / f"{target}-{kind}.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(receipt, stream, indent=2, sort_keys=True)
        stream.write("\n")
