"""Fetch and verify the pinned IBM Z runner and guest inputs before packaging finishes."""

from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
from urllib.error import URLError
from urllib.parse import urlsplit

from .python_runtime import download_verified


def _official_url(url: str, host: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc != host or parsed.query or parsed.fragment:
        raise ValueError(f"Expected a pinned HTTPS URL on {host}")
    return url


def _digest(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("Expected a lowercase SHA-256 pin for every IBM Z media input")
    return value


def _media_inputs(manifest: Path):
    pins = json.loads(manifest.read_text(encoding="utf-8"))
    base = _official_url(pins["baseImage"], "cloud-images.ubuntu.com")
    snapshot = _official_url(pins["snapshot"], "snapshot.ubuntu.com")
    if not snapshot.endswith("/") or not pins["debs"]:
        raise ValueError("Expected a pinned Ubuntu snapshot and offline guest packages")
    yield Path("base.qcow2"), _digest(pins["baseSha256"]), (base,)
    for name, package in sorted(pins["debs"].items()):
        path = PurePosixPath(package["path"])
        if (not re.fullmatch(r"[A-Za-z0-9.+~_-]+\.deb", name) or path.name != name
                or not path.parts or path.parts[0] != "pool" or ".." in path.parts
                or any(not re.fullmatch(r"[A-Za-z0-9.+~_-]+", part) for part in path.parts)):
            raise ValueError("Invalid IBM Z package path in the pinned manifest")
        yield Path("debs") / name, _digest(package["sha256"]), (
            "https://ports.ubuntu.com/ubuntu-ports/" + path.as_posix(),
            snapshot + path.as_posix(),
        )


def prepare_media(manifest: Path, output: Path) -> None:
    """Download official inputs with a digest check and a pinned mirror fallback."""
    for relative, expected, urls in tuple(_media_inputs(manifest)):
        print(f"Verifying pinned IBM Z input {relative.as_posix()}", flush=True)
        destination = output / relative
        try:
            download_verified(urls[0], destination, expected)
        except (URLError, TimeoutError, ConnectionResetError):
            if len(urls) == 1:
                raise
            print(f"Using the pinned Ubuntu snapshot for {relative.name}", flush=True)
            download_verified(urls[1], destination, expected)


def check_qemu() -> None:
    """Confirm the installed system emulator offers the IBM Z machine."""
    machines = subprocess.run(
        ["qemu-system-s390x", "-machine", "help"],
        check=True, capture_output=True, text=True, timeout=30,
    ).stdout
    if not re.search(r"^s390-ccw-virtio\s", machines, flags=re.MULTILINE):
        raise RuntimeError("qemu-system-s390x does not offer the s390-ccw-virtio machine")
    for executable in ("qemu-system-s390x", "qemu-img"):
        subprocess.run([executable, "--version"], check=True, timeout=30)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    check_qemu()
    prepare_media(args.manifest, args.output)


if __name__ == "__main__":
    main()
