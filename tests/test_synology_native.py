from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

import pytest

from emule_workspace import synology_native as dsm


_SOURCE = "a" * 40


@pytest.fixture
def portable_archive(tmp_path):
    def create(architecture: str, *, unexpected_member: str | None = None):
        cpu, elf, _ = dsm._ARCHITECTURES[architecture]
        target = f"{elf}-unknown-linux-musl"
        stage = tmp_path / "source"
        stage.mkdir()
        stem = f"emulebb-rust-v0.1.0-linux-{cpu}-musl"
        members = {
            "emulebb-rust": b"exact test daemon",
            "emulebb-profile-init": b"portable helper",
            "emulebb-rust-settings.toml": b"portable settings",
            "README.txt": b"portable instructions",
            "LICENSE": b"GPL",
            "RELEASE-SCOPE.md": b"scope",
            "licenses/MiniUPnPc-LICENSE": b"MiniUPnPc",
            "licenses/libpcpnatpmp-COPYING": b"libpcpnatpmp",
            "webui/index.html": b'<div id="app"></div>',
            "webui/assets/app.js": b"packaged WebUI",
        }
        sbom = stage / (stem + ".sbom.spdx.json")
        sbom.write_bytes(b"{}")
        manifest = {
            "schema": "emulebb.rust.package/2", "package": "emulebb-rust", "sourceDirty": False,
            "version": "0.1.0", "asset": stem + ".tar.zst", "libc": "musl", "target": target,
            "sbom": sbom.name, "sbomSha256": dsm.release._sha256(sbom),
            "source": {"emulebbRust": {"commit": _SOURCE}},
            "elfAudit": "Advanced Micro Devices X86-64" if cpu == "amd64" else "AArch64",
            "files": {f"emulebb-rust/{name}": hashlib.sha256(data).hexdigest() for name, data in members.items()},
        }
        members["SBOM.spdx.json"] = sbom.read_bytes()
        archive = stage / manifest["asset"]
        with tarfile.open(archive, "w:zst") as tar:
            for name, data in members.items():
                info = tarfile.TarInfo(f"emulebb-rust/{name}")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            if unexpected_member is not None:
                symlink = tarfile.TarInfo(unexpected_member)
                symlink.type = tarfile.SYMTYPE
                symlink.linkname = "/volume1/private"
                tar.addfile(symlink)
        manifest["sha256"] = dsm.release._sha256(archive)
        identity = archive.with_name(archive.name + ".manifest.json")
        identity.write_text(json.dumps(manifest), encoding="utf-8")
        return archive, manifest, dsm.release._sha256(identity)

    return create


def _use_fixture_tools(monkeypatch, architecture):
    cpu, _, _ = dsm._ARCHITECTURES[architecture]

    def check_output(command, **kwargs):
        if command[0] == "readelf":
            return "Advanced Micro Devices X86-64" if cpu == "amd64" else "AArch64"
        assert command[:2] == ["git", "-C"]
        assert command[4].startswith(_SOURCE + ":resources/icons/donkey-")
        size = int(command[4].removesuffix(".png").rsplit("-", 1)[1])
        return b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + size.to_bytes(4, "big") * 2

    monkeypatch.setattr(dsm.subprocess, "check_output", check_output)


@pytest.mark.parametrize(("architecture", "cpu", "dsm_arch"), [("x64", "amd64", "x86_64"), ("arm64", "arm64", "armv8")])
def test_synology_spk_is_reproducible_and_carries_only_package_files(
    tmp_path, monkeypatch, portable_archive, architecture, cpu, dsm_arch,
):
    _use_fixture_tools(monkeypatch, architecture)
    archive, source, digest = portable_archive(architecture)
    options = dict(archive=archive, expected_manifest_sha256=digest, expected_source_sha=_SOURCE,
                   rust_repo=tmp_path, version="0.1.0", architecture=architecture, package_revision=2,
                   output_root=tmp_path)
    package_name = f"emulebb-rust-v0.1.0-synology-dsm-{cpu}.spk"
    first = dsm.build_synology_native(**options, destination=tmp_path / "first") / package_name
    second = dsm.build_synology_native(**options, destination=tmp_path / "second") / package_name
    assert dsm.release._sha256(first) == dsm.release._sha256(second)
    receipt = dsm._read(first.with_name(first.name + ".manifest.json"))
    assert receipt["sha256"] == dsm.release._sha256(first)
    assert receipt["archiveSha256"] == source["sha256"] and receipt["archiveManifestSha256"] == digest
    assert receipt["source"]["emulebbRust"]["commit"] == _SOURCE
    assert receipt["qualificationScope"] == "static-package" and receipt["nativeGuestExecution"] == "pending"
    with tarfile.open(first) as package:
        assert {member.name for member in package if member.isfile()} == {
            "INFO", "LICENSE", "PACKAGE_ICON.PNG", "PACKAGE_ICON_256.PNG", "conf/privilege",
            "package.tgz", "scripts/start-stop-status",
        }
        assert package.getmember("scripts/start-stop-status").mode == 0o755
        assert json.load(package.extractfile("conf/privilege")) == {"defaults": {"run-as": "package"}}
        info = package.extractfile("INFO").read().decode("ascii")
        assert f'arch="{dsm_arch}"\n' in info and 'version="0.1.0-0002"\n' in info
        payload = package.extractfile("package.tgz").read()
        checksum = hashlib.md5(payload, usedforsecurity=False).hexdigest()
        assert f'checksum="{checksum}"\n' in info
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as packed:
        assert set(receipt["payloadFiles"]) == {name.name for name in packed if name.isfile()}
        assert packed.getmember("package-control").mode == packed.getmember("emulebb-rust").mode == 0o755
        assert packed.extractfile("emulebb-rust").read() == b"exact test daemon"
        assert packed.extractfile("webui/index.html").read() == b'<div id="app"></div>'
        assert "emulebb-rust-settings.toml" not in packed.getnames()
        assert "emulebb-profile-init" not in packed.getnames()


@pytest.mark.parametrize("fault", ["wrong-source", "wrong-manifest", "wrong-archive", "unexpected-member"])
def test_synology_spk_rejects_unbound_or_unsafe_payload(
    tmp_path, monkeypatch, portable_archive, fault,
):
    _use_fixture_tools(monkeypatch, "x64")
    archive, _, digest = portable_archive(
        "x64", unexpected_member="emulebb-rust/webui/symlink" if fault == "unexpected-member" else None,
    )
    if fault == "wrong-archive":
        with archive.open("ab") as stream:
            stream.write(b"changed")
    with pytest.raises(RuntimeError, match={
        "wrong-source": "source archive",
        "wrong-manifest": "trusted pin",
        "wrong-archive": "release identity",
        "unexpected-member": "unsafe or undeclared",
    }[fault]):
        dsm.build_synology_native(
            archive=archive, expected_manifest_sha256="b" * 64 if fault == "wrong-manifest" else digest,
            expected_source_sha="b" * 40 if fault == "wrong-source" else _SOURCE,
            rust_repo=tmp_path, version="0.1.0", architecture="x64", package_revision=1,
            output_root=tmp_path, destination=tmp_path / "blocked",
        )
    assert not (tmp_path / "blocked").exists()


def _shell():
    shell = shutil.which("sh")
    if not shell:
        git = shutil.which("git")
        if git is not None:
            git_shell = Path(git).resolve().parent.parent / "usr/bin/sh.exe"
            if git_shell.is_file():
                shell = str(git_shell)
    if not shell:
        pytest.skip("POSIX shell syntax check requires sh or Git for Windows")
    return shell


@pytest.mark.parametrize("name", ["package-control", "start-stop-status"])
def test_synology_scripts_are_valid_posix_shell(name):
    subprocess.run([_shell(), "-n", str(dsm._ASSETS / name)], check=True, timeout=15)


@pytest.mark.parametrize(("event", "user"), [("INSTALL", "admin"), ("UPGRADE", "admin"), ("", ""), ("START", "")])
def test_synology_package_stays_stopped_outside_explicit_user_start(tmp_path, event, user):
    shell = _shell()
    shutil.copyfile(dsm._ASSETS / "package-control", tmp_path / "package-control")
    state = tmp_path / "package-var"
    state.mkdir()
    # The fixture supplies the package account name without creating an OS user.
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_id = fake_bin / "id"
    fake_id.write_text("#!/bin/sh\nprintf '%s\\n' emulebb-rust\n", encoding="ascii", newline="\n")
    fake_id.chmod(0o755)
    invocation = 'cd -P "$1" && PATH="$(pwd -P)/bin:/usr/bin:/bin:$PATH" exec "$2" ./package-control start'
    subprocess.run([shell, "-c", invocation, "fixture", tmp_path.as_posix(), Path(shell).as_posix()],
                   env={**os.environ, "SYNOPKG_PKGVAR": state.as_posix(), "SYNOPKG_PKG_STATUS": event,
                        "SYNOPKG_USERNAME": user}, check=True, timeout=15)
    assert not list(state.iterdir())
