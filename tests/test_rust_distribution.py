from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from emule_workspace import release, rust_distribution

VERSION = "0.1.0-beta.3.nightly.20261129.gabcdef1"


def test_catalog_candidates_use_exact_asset_identity(tmp_path, monkeypatch):
    assets = tmp_path / "inputs"
    assets.mkdir()
    for arch, name in (("x64", "x64"), ("arm64", "ARM64")):
        asset = assets / f"emulebb-rust-v{VERSION}-windows-{arch}.zip"
        asset.write_bytes(arch.encode("ascii"))
        asset.with_suffix(".zip.manifest.json").write_text(json.dumps({
            "asset": asset.name, "platform": name, "version": VERSION,
            "sha256": hashlib.sha256(asset.read_bytes()).hexdigest(),
            "source": {"emulebbRust": {"commit": "a" * 40}},
        }), encoding="utf-8")
    monkeypatch.setattr(release, "_assert_emulebb_rust_package_contents", lambda *_: None)
    monkeypatch.setattr(rust_distribution.shutil, "which", lambda _: None)

    folder = rust_distribution.prepare_windows_catalogs(SimpleNamespace(output_root=tmp_path), assets, VERSION)

    installer = yaml.safe_load(next((folder / "winget").glob("*.installer.yaml")).read_text())
    assert [entry["Architecture"] for entry in installer["Installers"]] == ["x64", "arm64"]
    assert all(f"/rust-v{VERSION}/" in entry["InstallerUrl"] for entry in installer["Installers"])
    assert installer["Installers"][0]["NestedInstallerFiles"][0]["RelativeFilePath"] == (
        "emulebb-rust/emulebb-rust.exe"
    )
    assert (folder / "chocolatey/tools/chocolateyinstall.ps1").is_file()
    asset.write_bytes(b"changed")
    with pytest.raises(ValueError, match="manifest differs"):
        rust_distribution.prepare_windows_catalogs(SimpleNamespace(output_root=tmp_path), assets, VERSION)


def test_linux_candidate_versions_and_nas_digest(tmp_path):
    assert rust_distribution.rpm_version(VERSION) == "0.1.0~beta.3.nightly.20261129.gabcdef1"
    assert rust_distribution.rpm_version("0.1.0") == "0.1.0"
    with pytest.raises(ValueError, match="Invalid RPM"):
        rust_distribution.rpm_version("0.1.0-")
    with pytest.raises(ValueError, match="immutable"):
        rust_distribution.prepare_nas_template(tmp_path, VERSION, "ghcr.io/emulebb/emulebb-rust:nightly")
    image = "ghcr.io/emulebb/emulebb-rust@sha256:" + "a" * 64
    candidate = rust_distribution.prepare_nas_template(tmp_path, VERSION, image)
    config = yaml.safe_load((candidate / "compose.yaml").read_text())
    assert config["services"]["emulebb-rust"]["image"] == image
    assert config["services"]["emulebb-rust"]["ports"][0] == "127.0.0.1:20017:20017/tcp"


def test_apk_reproduction_requires_exact_signed_bytes(tmp_path, monkeypatch):
    unsigned = tmp_path / "unsigned.apk"
    upstream = tmp_path / "signed.apk"
    unsigned.write_bytes(b"unsigned")
    upstream.write_bytes(b"signed")
    digest = hashlib.sha256(b"signed").hexdigest()
    monkeypatch.setattr(rust_distribution.shutil, "which", lambda _: "apksigcopier")
    def copy(command, **kwargs):
        Path(command[-1]).write_bytes(upstream.read_bytes())
    monkeypatch.setattr(rust_distribution.subprocess, "run", copy)
    report = rust_distribution.verify_apk_reproduction(unsigned, upstream, tmp_path / "reports", expected_sha256=digest)
    assert json.loads(report.read_text())["signedSha256"] == digest
    with pytest.raises(ValueError, match="expected release"):
        rust_distribution.verify_apk_reproduction(unsigned, upstream, tmp_path / "other", expected_sha256="wrong")
