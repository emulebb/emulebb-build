"""Load an exact portable Linux archive for native NAS packages."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import shutil
import tarfile

from . import release
from .release_candidate import HASH, _object


_PACKAGE = "emulebb-rust"
_PREFIX = f"{_PACKAGE}/"
_LICENSES = {"LICENSE", "RELEASE-SCOPE.md", "licenses/MiniUPnPc-LICENSE", "licenses/libpcpnatpmp-COPYING"}
_PORTABLE_ONLY = {"README.txt", "emulebb-rust-settings.toml", "emulebb-profile-init"}


def stage_payload(archive: Path, manifest: dict, destination: Path) -> None:
    """Copy the exact daemon, WebUI and notices, and check every source member."""
    hashes = _object(manifest.get("files"), "NAS source archive inventory")
    required = {_PREFIX + name for name in _LICENSES | _PORTABLE_ONLY | {_PACKAGE, "webui/index.html"}}
    if not required <= hashes.keys() or not any(name.startswith(_PREFIX + "webui/assets/") for name in hashes):
        raise RuntimeError("The NAS source archive lacks its daemon, WebUI, or portable inventory")
    if "emulebb-rust/SBOM.spdx.json" in hashes:
        raise RuntimeError("The portable SBOM must be declared separately")
    pending = {**hashes, _PREFIX + "SBOM.spdx.json": manifest["sbomSha256"]}
    if any(not isinstance(digest, str) or HASH.fullmatch(digest) is None for digest in pending.values()):
        raise RuntimeError("The portable archive has an invalid file digest")
    with tarfile.open(archive, "r|zst") as bundle:
        for member in bundle:
            if member.isdir():
                continue
            name = member.name.removeprefix(_PREFIX)
            if (not member.isfile() or member.name not in pending or name == member.name
                    or any(not re.fullmatch(r"[A-Za-z0-9_.-]+", part) or part in {".", ".."}
                           for part in name.split("/"))):
                raise RuntimeError("The NAS source archive contains an unsafe or undeclared member")
            with bundle.extractfile(member) as source:
                if name in _PORTABLE_ONLY:
                    digest = hashlib.file_digest(source, "sha256").hexdigest()
                else:
                    if name not in _LICENSES | {_PACKAGE, "SBOM.spdx.json"} and not name.startswith("webui/"):
                        raise RuntimeError("The NAS source archive contains an unexpected runtime member")
                    target = destination / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as stream:
                        shutil.copyfileobj(source, stream)
                    digest = release._sha256(target)
            if digest != pending.pop(member.name):
                raise RuntimeError("The NAS source archive differs from a declared file digest")
    if pending:
        raise RuntimeError("The NAS source archive omits files from its manifest")
