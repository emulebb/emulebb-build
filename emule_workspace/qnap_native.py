"""Build and inspect QTS packages with the pinned QNAP Development Kit."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from . import release
from .linux_containers import validate_elf_audit
from .nas_native_payload import stage_payload
from .release_candidate import HASH, SHA, _fields, _object, _read, _regular_artifact
from .workstreams import _safe_path


QDK_REVISION = "b4defae2a49fb61a1d2eb8705114e65694281ef5"
_ARCHITECTURES = {"x64": ("amd64", "x86_64", "x86_64"), "arm64": ("arm64", "aarch64", "arm_64")}
_PACKAGE = "emulebb-rust"
_ASSETS = Path(__file__).parent / "release_assets" / "qnap"
_SCRIPTS = ("emulebb-rust.sh", "profile-bootstrap.sh")
_QDK_DATA_EXTRACTOR = br'''	/bin/dd if="\${0}" bs=\$offset skip=1 | /bin/cat | /bin/dd bs=1024 count=$((($data_len + 1023) / 1024)) of=\$_EXTRACT_DIR/$QDK_COMPRESS_FILE || exit 1
	[ -f /usr/local/bin/python ] && /usr/local/bin/python -c "with open('\$_EXTRACT_DIR/$QDK_COMPRESS_FILE', 'rw+') as f: f.seek($data_len); f.truncate()"
'''
_QDK_EXACT_DATA_EXTRACTOR = br'''	/bin/dd if="\${0}" bs=\$offset skip=1 count=\$(($data_len/offset)) of=\$_EXTRACT_DIR/$QDK_COMPRESS_FILE || exit 1
	/bin/dd if="\${0}" bs=1 skip=\$((offset+$data_len-$data_len%offset)) count=\$(($data_len%offset)) seek=\$(($data_len-$data_len%offset)) conv=notrunc of=\$_EXTRACT_DIR/$QDK_COMPRESS_FILE || exit 1
'''


def _verified_qdk(repo: Path) -> tuple[Path, dict[str, str]]:
    """Select the complete clean upstream QDK checkout and ignore external QDK overrides."""
    if any(path.exists() for path in (Path("/etc/config/qdk.conf"), Path("/etc/default_config/uLinux.conf"),
                                      Path("/sbin/qpkg"))):
        raise RuntimeError("Use a Linux package runner without system QDK or QTS overrides")
    repo = repo.resolve(strict=True)
    git = ["git", "-C", str(repo)]
    git_environment = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}

    def query(*arguments: str) -> str:
        return subprocess.check_output([*git, *arguments], env=git_environment, text=True, timeout=30).strip()

    if (Path(query("rev-parse", "--show-toplevel")).resolve() != repo
            or query("rev-parse", "HEAD") != QDK_REVISION
            or query("status", "--porcelain", "--untracked-files=all", "--ignored")
            or any(not line.startswith("H ") for line in query("ls-files", "-v").splitlines())):
        raise RuntimeError("QTS packaging requires the exact clean pinned QDK checkout")
    shared = repo / "shared"
    qbuild = _regular_artifact(shared / "bin", "qbuild")
    if not os.access(qbuild, os.X_OK):
        raise RuntimeError("The pinned QDK qbuild must be executable")
    environment = {
        name: value for name, value in os.environ.items()
        if not name.startswith(("QDK_", "QPKG_", "QNAP_CODE_SIGNING", "BASH_FUNC_", "CMD_"))
        and name not in {"BASH_ENV", "ENV", "CDPATH", "GZIP", "TAR_OPTIONS"}
    }
    # WHY: the shipped qdk.conf resets QDK_PATH based on the caller's cwd.
    # Select the pinned closure explicitly and ignore user qdkrc files.
    environment.update({
        "QDK_PATH": str(shared),
        "QDK_SCRIPTS_DIR": str(shared / "scripts"),
        "QDK_TEMPLATE_DIR": str(shared / "template"),
        "QDK_USER_CONFIG_FILE": "/dev/null",
    })
    return qbuild, environment


def _stage_qbuild(qbuild: Path, destination: Path) -> Path:
    # Pipe reads can be short, and dd counts each short read against its block limit.
    # Read the full blocks and the remaining bytes directly from the regular QPKG file.
    script = qbuild.read_bytes()
    if script.count(_QDK_DATA_EXTRACTOR) != 1:
        raise RuntimeError("The pinned QDK data extraction template changed")
    destination.write_bytes(script.replace(_QDK_DATA_EXTRACTOR, _QDK_EXACT_DATA_EXTRACTOR))
    destination.chmod(0o700)
    return destination


def _payload_inventory(root: Path) -> dict[str, tuple[int, str | None]]:
    return {
        file.relative_to(root).as_posix(): (file.stat().st_mode & 0o777, None if file.is_dir() else release._sha256(file))
        for file in sorted(root.rglob("*"))
    }


def _verify_payload_archive(archive: Path, expected: dict[str, tuple[int, str | None]]) -> dict[str, str]:
    """Verify the regular payload and modes without writing extracted tar members."""
    observed = {}
    with tarfile.open(archive, "r|gz") as bundle:
        for member in bundle:
            name = member.name.removeprefix("./")
            if name == "." and member.isdir():
                continue
            if name in observed or name not in expected or not (member.isfile() or member.isdir()):
                raise RuntimeError("The QTS package payload contains an unexpected member")
            digest = None
            if member.isfile():
                with bundle.extractfile(member) as source:
                    digest = hashlib.file_digest(source, "sha256").hexdigest()
            observed[name] = (member.mode, digest)
    if observed != expected:
        raise RuntimeError("The QTS package payload does not match the staged bytes and modes")
    return {name: digest for name, (_, digest) in observed.items() if digest is not None}


def _build_qpkg(work: Path, payload: Path, qdk_repo: Path, version: str, architecture: str) -> tuple[Path, dict]:
    qbuild, environment = _verified_qdk(qdk_repo)
    qbuild = _stage_qbuild(qbuild, work / "qbuild")
    sdk_bin = work / "sdk-bin"
    sdk_bin.mkdir()
    checksum_tool = sdk_bin / "qpkg_encrypt"
    subprocess.run(["cc", "-O2", "-o", str(checksum_tool), str(qdk_repo / "src" / "qpkg_encrypt.c")],
                   check=True, timeout=60)
    environment["PATH"] = os.pathsep.join((str(sdk_bin), environment.get("PATH", os.defpath)))
    for name in _SCRIPTS + ("README.txt",):
        shutil.copyfile(_ASSETS / name, payload / name)
    executables = {payload / name for name in (_PACKAGE, *_SCRIPTS)}
    for file in payload.rglob("*"):
        mode = 0o755 if file.is_dir() or file in executables else 0o644
        file.chmod(mode)
        if file.stat().st_mode & 0o777 != mode:
            raise RuntimeError("QDK packaging requires scratch that preserves POSIX file modes")
    (work / "qpkg.cfg").write_text(
        (_ASSETS / "qpkg.cfg").read_text(encoding="ascii").replace("@VERSION@", version),
        encoding="ascii", newline="\n",
    )
    shutil.copyfile(_ASSETS / "package_routines", work / "package_routines")
    for script in [work / "package_routines", *(payload / name for name in _SCRIPTS)]:
        subprocess.run(["/bin/sh", "-n", str(script)], check=True, timeout=20)
    expected = _payload_inventory(payload)
    subprocess.run([str(qbuild), "--build-arch", architecture, "--build-dir", "built"],
                   check=True, cwd=work, env=environment, timeout=300)
    name = f"{_PACKAGE}_{version}_{architecture}.qpkg"
    package = _regular_artifact(work / "built", name)
    package_digest = release._sha256(package)
    # WHY: qbuild may report success even if the QTS footer checksum generator
    # failed. Reapplying the pinned tool must leave a correctly sealed file unchanged.
    subprocess.run([str(checksum_tool), str(package)], check=True, timeout=30)
    if release._sha256(package) != package_digest:
        raise RuntimeError("The QDK package did not contain its expected QTS footer checksum")
    # QDK's --extract parses its own self-extractor rather than running the NAS
    # installer. Its shell parser expects the fresh, relative paths below.
    subprocess.run([str(qbuild), "--extract", f"built/{name}", "readback"],
                   check=True, cwd=work, env=environment, timeout=120)
    readback = work / "readback"
    controls = {"qpkg.cfg": work / "qpkg.cfg", "package_routines": work / "package_routines",
                "qinstall.sh": qdk_repo / "shared" / "scripts" / "qinstall.sh"}
    control_digests = {}
    for name, expected_file in controls.items():
        digest = release._sha256(_regular_artifact(readback, name))
        if digest != release._sha256(expected_file):
            raise RuntimeError("The packed QTS service controls differ from their selected inputs")
        control_digests[name] = digest
    return package, {
        "files": _verify_payload_archive(_regular_artifact(readback, "data.tar.gz"), expected),
        "controls": control_digests,
        "qdkFooter": "verified",
    }


def build_qnap_native(
    *, archive: Path, expected_manifest_sha256: str, expected_source_sha: str, qdk_repo: Path,
    version: str, architecture: str, package_revision: int, output_root: Path, destination: Path,
) -> Path:
    """Produce an independently source-bound QPKG and static package evidence."""
    if sys.platform != "linux":
        raise RuntimeError("Run the pinned QDK package producer on Linux")
    if architecture not in _ARCHITECTURES:
        raise ValueError("Select the QTS x64 or ARM64 package")
    if (not release._is_release_version(version) or not 1 <= package_revision <= 9999
            or SHA.fullmatch(expected_source_sha) is None or HASH.fullmatch(expected_manifest_sha256) is None):
        raise ValueError("Select an exact source, archive manifest digest, version, and QTS package revision")
    package_version = f"{version.split('-', 1)[0]}.{package_revision}"
    if len(package_version) > 10:
        raise ValueError("The QTS package version exceeds the QDK field size")
    linux_arch, elf_arch, qdk_arch = _ARCHITECTURES[architecture]
    target = f"{elf_arch}-unknown-linux-musl"
    asset = f"emulebb-rust-v{version}-linux-{linux_arch}-musl.tar.zst"
    sbom = asset.removesuffix(".tar.zst") + ".sbom.spdx.json"
    if archive.name != asset:
        raise RuntimeError("Select the matching static Linux archive")
    archive = _regular_artifact(archive.parent, asset)
    manifest = _read(_regular_artifact(archive.parent, asset + ".manifest.json"), expected_sha256=expected_manifest_sha256)
    _fields(manifest, {
        "schema": "emulebb.rust.package/2", "package": _PACKAGE, "sourceDirty": False,
        "version": version, "asset": asset, "target": target, "libc": "musl", "sbom": sbom,
        "sha256": release._sha256(archive), "sbomSha256": release._sha256(_regular_artifact(archive.parent, sbom)),
    }, "QTS source archive manifest")
    source = _object(manifest.get("source"), "QTS source repositories")
    _fields(_object(source.get("emulebbRust"), "QTS Rust source"), {"commit": expected_source_sha}, "QTS source archive")
    validate_elf_audit(manifest["elfAudit"], libc="musl", architecture=linux_arch)
    destination = _safe_path(output_root.resolve(strict=True), destination)
    if destination.exists():
        raise RuntimeError("Select a fresh QTS package output directory")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".qnap-native-", dir=destination.parent) as temporary:
        work = Path(temporary)
        payload, artifacts = work / qdk_arch, work / "artifacts"
        payload.mkdir()
        artifacts.mkdir()
        stage_payload(archive, manifest, payload)
        audit = subprocess.check_output(
            ["readelf", "--wide", "--file-header", "--program-headers", "--dynamic", str(payload / _PACKAGE)],
            text=True, timeout=30,
        )
        validate_elf_audit(audit, libc="musl", architecture=linux_arch)
        built, contents = _build_qpkg(work, payload, qdk_repo.resolve(strict=True), package_version, qdk_arch)
        package = artifacts / f"emulebb-rust-v{version}-qnap-qts-{linux_arch}.qpkg"
        built.rename(package)
        if release._sha256(archive) != manifest["sha256"]:
            raise RuntimeError("The portable source archive changed during QTS package production")
        package.with_name(package.name + ".manifest.json").write_text(json.dumps({
            "schema": "emulebb.rust.qnap-native-package/1", "status": "passed",
            "qualificationScope": "static-package", "nativeGuestExecution": "pending",
            **release._emulebb_rust_artifact_origin(),
            "source": source, "sourceDirty": False, "version": version, "packageVersion": package_version,
            "architecture": architecture, "qdkArchitecture": qdk_arch, "qdkRevision": QDK_REVISION,
            "minimumQtsVersion": "5.2.0", "asset": package.name, "sha256": release._sha256(package),
            "derivedFrom": {"asset": asset, "sha256": manifest["sha256"], "manifestSha256": expected_manifest_sha256},
            **contents,
        }, indent=2) + "\n", encoding="utf-8", newline="\n")
        artifacts.rename(destination)
    return destination / package.name
