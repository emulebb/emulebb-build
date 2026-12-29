from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from emule_workspace import release, rust_distribution

VERSION = "0.1.0-beta.3.nightly.20261129.gabcdef1"


@pytest.fixture
def windows_assets(tmp_path, monkeypatch):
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
    return assets


def test_catalog_candidates_use_exact_asset_identity(tmp_path, monkeypatch, windows_assets):
    monkeypatch.setattr(rust_distribution.shutil, "which", lambda _: None)

    folder = rust_distribution.prepare_windows_catalogs(SimpleNamespace(output_root=tmp_path), windows_assets, VERSION)

    installer = yaml.safe_load(next((folder / "winget").glob("*.installer.yaml")).read_text())
    assert [entry["Architecture"] for entry in installer["Installers"]] == ["x64", "arm64"]
    assert all(f"/rust-v{VERSION}/" in entry["InstallerUrl"] for entry in installer["Installers"])
    assert installer["Installers"][0]["NestedInstallerFiles"][0]["RelativeFilePath"] == (
        "emulebb-rust/emulebb-rust.exe"
    )
    assert (folder / "chocolatey/tools/chocolateyinstall.ps1").is_file()
    winget_locale = yaml.safe_load(next((folder / "winget").glob("*.locale.en-US.yaml")).read_text())
    assert winget_locale["PackageUrl"] == "https://emulebb.org/"
    chocolatey = rust_distribution._chocolatey_metadata((folder / "chocolatey/emulebb-rust.nuspec").read_bytes())
    assert chocolatey["projectUrl"] == "https://emulebb.org/"
    assert chocolatey["iconUrl"] == "https://emulebb.org/assets/brand/emulebb-logo-256.png"
    assert chocolatey["projectSourceUrl"] == "https://github.com/emulebb/emulebb-rust"
    assert chocolatey["packageSourceUrl"].endswith("/blob/main/emule_workspace/rust_distribution.py")
    assert chocolatey["releaseNotes"].endswith(f"/releases/tag/rust-v{VERSION}")
    assert "ed2k" in chocolatey["tags"].split()
    scoop = json.loads((folder / "scoop/emulebb-rust.json").read_text())
    assert scoop["homepage"] == "https://emulebb.org/"
    assert scoop["version"] == VERSION
    assert set(scoop["architecture"]) == {"64bit", "arm64"}
    assert scoop["architecture"]["arm64"]["hash"] == hashlib.sha256(b"arm64").hexdigest()
    assert scoop["extract_dir"] == "emulebb-rust"
    assert "persist" not in scoop
    report = json.loads((folder / "candidate.json").read_text())
    assert report["sourceSha"] == "a" * 40 and report["chocolateyPacked"] is False and report["chocolatey"] is None
    asset = windows_assets / f"emulebb-rust-v{VERSION}-windows-arm64.zip"
    asset.write_bytes(b"changed")
    with pytest.raises(ValueError, match="manifest differs"):
        rust_distribution.prepare_windows_catalogs(SimpleNamespace(output_root=tmp_path), windows_assets, VERSION)


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("missing", "exact selected nupkg"),
    ("recipe", "install recipe differs"),
    ("nuspec", "nuspec differs"),
    ("duplicate", "unique recipe"),
    ("payload", "unexpected NuGet package layout"),
])
def test_chocolatey_pack_readback_locks_the_recipe_and_exact_candidate(
        tmp_path, monkeypatch, windows_assets, fault, error):
    monkeypatch.setattr(rust_distribution.shutil, "which", lambda _: "choco")
    name = f"emulebb-rust.{VERSION}.nupkg"

    def pack(command, **kwargs):
        assert kwargs["check"] and kwargs.get("timeout") is None
        folder = kwargs["cwd"]
        assert command == ["choco", "pack", "emulebb-rust.nuspec", "--output-directory", str(folder)]
        if fault == "missing":
            return
        nuspec = (folder / "emulebb-rust.nuspec").read_text()
        # Chocolatey pack rewrites the namespace and fills this unset default.
        nuspec = nuspec.replace("/2015/06/nuspec.xsd", "/2011/10/nuspec.xsd").replace(
            "  </metadata>", "    <requireLicenseAcceptance>false</requireLicenseAcceptance>\n  </metadata>",
        )
        recipe = (folder / "tools/chocolateyinstall.ps1").read_bytes()
        with zipfile.ZipFile(folder / name, "w") as package:
            package.writestr("_rels/.rels", "<Relationships/>")
            package.writestr("[Content_Types].xml", "<Types/>")
            package.writestr("package/services/metadata/core-properties/mock.psmdcp", "<coreProperties/>")
            package.writestr("emulebb-rust.nuspec", nuspec.replace(VERSION, "0.0.0") if fault == "nuspec" else nuspec)
            package.writestr("tools/chocolateyinstall.ps1", recipe + b"\n# changed" if fault == "recipe" else recipe)
            if fault == "duplicate":
                package.writestr("tools/ChocolateyInstall.ps1", recipe)
            if fault == "payload":
                package.writestr("tools/unexpected.exe", b"unexpected")

    monkeypatch.setattr(rust_distribution.subprocess, "run", pack)
    layout = SimpleNamespace(output_root=tmp_path)
    if error is not None:
        with pytest.raises(ValueError, match=error):
            rust_distribution.prepare_windows_catalogs(layout, windows_assets, VERSION)
        assert not list(tmp_path.rglob("candidate.json"))
    else:
        folder = rust_distribution.prepare_windows_catalogs(layout, windows_assets, VERSION)
        package = folder / "chocolatey" / name
        report = json.loads((folder / "candidate.json").read_text())
        assert report["status"] == "candidate" and report["chocolateyPacked"] is True
        assert report["chocolatey"] == {"name": name, "sizeBytes": package.stat().st_size,
                                        "sha256": hashlib.sha256(package.read_bytes()).hexdigest()}


def test_rpm_build_has_no_elapsed_limit_and_propagates_failure(tmp_path, monkeypatch):
    tree = tmp_path / "payload"
    (tree / "usr").mkdir(parents=True)
    (tree / "usr/example").write_bytes(b"payload")
    monkeypatch.setattr(rust_distribution.platform, "system", lambda: "Linux")
    monkeypatch.setattr(rust_distribution.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(rust_distribution.shutil, "which", lambda name: name)

    def build(command, **options):
        assert command[:2] == ["rpmbuild", "-bb"]
        assert options["check"] and options.get("timeout") is None
        raise rust_distribution.subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(rust_distribution.subprocess, "run", build)
    with pytest.raises(rust_distribution.subprocess.CalledProcessError):
        rust_distribution.build_rpm(tree, tmp_path / "candidate.rpm", version="0.1.0", arch="x86_64")


def test_linux_candidate_versions_and_nas_digest(tmp_path):
    assert rust_distribution.rpm_version(VERSION) == "0.1.0~beta.3.nightly.20261129.gabcdef1"
    assert rust_distribution.rpm_version("0.1.0") == "0.1.0"
    with pytest.raises(ValueError, match="Invalid RPM"):
        rust_distribution.rpm_version("0.1.0-")
    with pytest.raises(ValueError, match="immutable"):
        rust_distribution.prepare_nas_template(tmp_path, VERSION, "ghcr.io/emulebb/emulebb-rust:nightly")
    image = "ghcr.io/emulebb/emulebb-rust@sha256:" + "a" * 64
    candidate = rust_distribution.prepare_nas_template(tmp_path, VERSION, image)
    for name in ("compose.yaml", "compose.read-only-share.yaml"):
        assert b"\r" not in (candidate / name).read_bytes()
    config = yaml.safe_load((candidate / "compose.yaml").read_text())
    assert config["services"]["emulebb-rust"]["image"] == image
    assert config["services"]["emulebb-rust"]["ports"][0] == "127.0.0.1:20017:20017/tcp"


@pytest.mark.parametrize(("version", "channel"), [
    ("0.1.0-beta.3", "candidate"),
    ("0.1.0-beta.2.nightly.20261130.gaaaaaaaa", "nightly"),
    ("1.0.1-nightly.20261130.gaaaaaaaa", "nightly"),
    ("1.0.0", "stable"),
])
def test_distribution_uses_only_selected_assembly(tmp_path, monkeypatch, version, channel):
    from emule_workspace.release_candidate import CANDIDATE_FORMAT_VERSION

    release_dir = tmp_path / "assembled"
    release_dir.mkdir()
    stem = f"emulebb-rust-v{version}"
    source = "a" * 40
    for arch in ("x64", "arm64"):
        asset = release_dir / f"{stem}-windows-{arch}.zip"
        asset.write_bytes(arch.encode("ascii"))
        asset.with_suffix(".zip.manifest.json").write_text(json.dumps({
            "asset": asset.name, "platform": arch, "version": version,
            "sha256": hashlib.sha256(asset.read_bytes()).hexdigest(),
            "source": {"emulebbRust": {"commit": source}},
        }), encoding="utf-8")
    deb = release_dir / f"{stem}-linux-amd64.deb"
    deb.write_bytes(b"Fedora payload fixture")
    sbom = release_dir / f"{deb.name}.sbom.spdx.json"
    sbom.write_text("{}", encoding="utf-8")
    (release_dir / f"{deb.name}.manifest.json").write_text(json.dumps({
        "asset": deb.name, "version": version, "sha256": hashlib.sha256(deb.read_bytes()).hexdigest(),
        "source": {"emulebbRust": {"commit": source}}, "sbom": sbom.name,
        "sbomSha256": hashlib.sha256(sbom.read_bytes()).hexdigest(),
    }), encoding="utf-8")
    debian_index = "sha256:" + "d" * 64
    index_file = release_dir / f"{stem}-debian-multiarch.oci.digest"
    index_file.write_text(debian_index + "\n", encoding="ascii")
    selected = release_dir / f"{stem}-candidate-manifest.json"
    selected.write_text(json.dumps({
        "formatVersion": CANDIDATE_FORMAT_VERSION, "releaseVersion": version,
        "channel": channel, "platformProfile": "full", "source": {"emulebbRust": source},
        "artifacts": [
            {"name": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
             "sizeBytes": path.stat().st_size}
            for path in release_dir.iterdir()
        ],
        "images": {
            "alpine": {"platforms": {"linux/amd64": {}, "linux/arm64": {}},
                       "ociManifestDigest": "sha256:" + "b" * 64},
            "debian": {"platforms": {"linux/amd64": {}, "linux/arm64": {}},
                       "ociManifestDigest": debian_index},
        },
    }), encoding="utf-8")
    digest = hashlib.sha256(selected.read_bytes()).hexdigest()
    monkeypatch.setattr(release, "_assert_emulebb_rust_package_contents", lambda *_: None)

    with pytest.raises(ValueError, match="selected SHA-256"):
        rust_distribution.prepare_release_distribution(tmp_path, release_dir, "0" * 64, "nas", None)
    scoop = rust_distribution.prepare_release_distribution(tmp_path, release_dir, digest, "scoop", None)
    manifest = json.loads((scoop / f"{stem}-scoop.json").read_text())
    assert manifest["architecture"]["arm64"]["hash"] == hashlib.sha256(b"arm64").hexdigest()
    receipt = json.loads((scoop / "distribution.json").read_text())
    assert receipt["candidateSha256"] == digest
    assert receipt["sourceSha"] == source
    assert receipt["status"] == "candidate"
    assert [item["name"] for item in receipt["artifacts"]] == [f"{stem}-scoop.json"]

    nas = rust_distribution.prepare_release_distribution(tmp_path, release_dir, digest, "nas", None)
    with zipfile.ZipFile(nas / f"{stem}-nas-compose.zip") as bundle:
        compose = yaml.safe_load(bundle.read("compose.yaml"))
        assert compose["services"]["emulebb-rust"]["image"].endswith("@sha256:" + "b" * 64)
        overlay = yaml.safe_load(bundle.read("compose.read-only-share.yaml"))
        assert overlay["services"]["emulebb-rust"]["volumes"][0].endswith(":/shared:ro")

    from emule_workspace import release_candidate

    checkout = tmp_path / "rust"
    source_dir = checkout / "packaging/docker"
    source_dir.mkdir(parents=True)
    (source_dir / "SETUP.md").write_bytes(b"Setup instructions\n")

    def checked_checkout(path, revision, _label):
        assert (path, revision) == (checkout, source)
        return path

    monkeypatch.setattr(release_candidate, "_checked_checkout", checked_checkout)
    for lane, template, suffix in (
        ("compose", "compose.example.yaml", "compose"),
        ("gluetun", "compose.gluetun.example.yaml", "gluetun-compose"),
    ):
        (source_dir / template).write_bytes(b"services: {}\n")
        staged = rust_distribution.prepare_release_distribution(
            tmp_path, release_dir, digest, lane, None, rust_repo=checkout,
        )
        with zipfile.ZipFile(staged / f"{stem}-{suffix}.zip") as bundle:
            assert set(bundle.namelist()) == {template, "SETUP.md", ".env"}
            assert bundle.read(template) == (source_dir / template).read_bytes()
            assert bundle.read(".env").decode() == f"EMULEBB_IMAGE=ghcr.io/emulebb/emulebb-rust@{debian_index}\n"

    index_file.write_text("sha256:" + "e" * 64, encoding="ascii")
    with pytest.raises(ValueError, match="Candidate inventory"):
        rust_distribution.prepare_release_distribution(
            tmp_path, release_dir, digest, "compose", None, rust_repo=checkout,
        )

    def build_fixture(_tree, package, *, version, arch):
        assert arch == "x86_64"
        package.write_bytes(version.encode("ascii"))
        return []

    monkeypatch.setattr(rust_distribution.subprocess, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(release, "_validate_emulebb_rust_linux_metadata", lambda *_: None)
    monkeypatch.setattr(rust_distribution, "build_rpm", build_fixture)
    fedora = rust_distribution.prepare_release_distribution(tmp_path, release_dir, digest, "fedora", "x86_64")
    package = f"{stem}-linux-x86_64.rpm"
    metadata = json.loads((fedora / f"{package}.manifest.json").read_text())
    assert metadata["derivedFrom"]["asset"] == deb.name
    assert metadata["sbom"] == f"{package}.sbom.spdx.json"
    assert (fedora / metadata["sbom"]).read_bytes() == sbom.read_bytes()

    (release_dir / f"{stem}-windows-x64.zip").write_bytes(b"changed")
    with pytest.raises(ValueError, match="inventory does not match"):
        rust_distribution.prepare_release_distribution(tmp_path, release_dir, digest, "scoop", None)


@pytest.fixture
def catalog_assembly(tmp_path):
    directory = tmp_path / "catalog-inputs"
    directory.mkdir()
    return directory


def _write_catalog_assembly(directory, lane, fault=None):
    from emule_workspace.release_candidate import CANDIDATE_FORMAT_VERSION

    source = "abcdef1" + "0" * 33
    stem = f"emulebb-rust-v{VERSION}"
    platforms = ("macos-x64", "macos-arm64") if lane == "homebrew" else ("linux-amd64-musl", "linux-arm64-musl")
    for platform_name in platforms:
        asset = directory / (stem + "-" + platform_name + (".dmg" if lane == "homebrew" else ".tar.zst"))
        asset.write_bytes(platform_name.encode("ascii"))
        sbom = directory / (asset.name.removesuffix(".tar.zst") + ".sbom.spdx.json")
        sbom.write_bytes(b'{"spdxVersion":"SPDX-2.3"}')
        metadata = {
            "asset": asset.name, "sha256": rust_distribution._sha256(asset), "version": VERSION,
            "schema": "emulebb.rust.package/2", "sourceDirty": False, "platform": platform_name,
            "source": {"emulebbRust": {"commit": source}},
            "sbom": sbom.name, "sbomSha256": rust_distribution._sha256(sbom),
        }
        if lane == "homebrew":
            metadata.update(signed=False, notarized=False)
        else:
            cpu = "x86_64" if "-amd64-" in platform_name else "aarch64"
            metadata.update(libc="musl", target=f"{cpu}-unknown-linux-musl", files={
                f"emulebb-rust/{name}": "a" * 64 for name in (
                    "emulebb-rust", "LICENSE", "emulebb-rust-settings.toml", "webui/index.html",
                    "webui/assets/index.js", "licenses/native.txt",
                )
            })
        if platform_name == platforms[-1]:
            if fault == "source":
                metadata["source"]["emulebbRust"]["commit"] = "b" * 40
            elif fault == "platform":
                metadata["platform"] = platforms[0]
            elif fault == "sbom":
                metadata["sbomSha256"] = "b" * 64
            elif fault == "layout":
                del metadata["files"]["emulebb-rust/webui/assets/index.js"]
            elif fault == "target":
                metadata["target"] = "x86_64-unknown-linux-musl"
            elif fault == "signing":
                del metadata["notarized"]
        asset.with_name(asset.name + ".manifest.json").write_text(json.dumps(metadata), encoding="utf-8")

    manifest = directory / f"{stem}-candidate-manifest.json"
    manifest.write_text(json.dumps({
        "releaseVersion": VERSION, "source": {"emulebbRust": source}, "channel": "nightly",
        "formatVersion": CANDIDATE_FORMAT_VERSION,
        "artifacts": [
            {"name": path.name, "sha256": rust_distribution._sha256(path), "sizeBytes": path.stat().st_size}
            for path in sorted(directory.iterdir())
        ],
    }), encoding="utf-8")
    if fault == "bytes":
        asset.write_bytes(b"changed")
    elif fault == "missing":
        sbom.unlink()
    return rust_distribution._sha256(manifest)


@pytest.mark.parametrize("lane", ["homebrew", "aur"])
def test_catalog_stages_exact_deterministic_recipes(tmp_path, catalog_assembly, lane):
    candidate = _write_catalog_assembly(catalog_assembly, lane)
    folders = [rust_distribution.prepare_release_distribution(tmp_path, catalog_assembly, candidate, lane, None)
               for _ in range(2)]
    artifacts = [{path.name: path.read_bytes() for path in folder.iterdir()} for folder in folders]
    assert artifacts[0] == artifacts[1]
    receipt = json.loads(artifacts[0]["distribution.json"])
    assert receipt["candidateSha256"] == candidate and receipt["status"] == "candidate"
    for payload in receipt["payloads"]:
        assert payload["url"].endswith(f"/rust-v{VERSION}/{payload['asset']}")
        for path_key, digest_key in (("asset", "sha256"), ("manifest", "manifestSha256"), ("sbom", "sbomSha256")):
            assert payload[digest_key] == rust_distribution._sha256(catalog_assembly / payload[path_key])
    if lane == "homebrew":
        intel, arm = receipt["payloads"]
        cask = artifacts[0]["emulebb-rust-nightly.rb"].decode()
        assert 'homepage "https://emulebb.org/"' in cask
        assert 'app "eMuleBB Rust.app"' in cask
        assert f'sha256 arm: "{arm["sha256"]}"' in cask and f'intel: "{intel["sha256"]}"' in cask
        assert all(payload["notarized"] is False for payload in receipt["payloads"])
    else:
        recipe = artifacts[0]["PKGBUILD"].decode()
        srcinfo = artifacts[0][".SRCINFO"].decode()
        assert "url=https://emulebb.org/" in recipe.splitlines()
        assert "\turl = https://emulebb.org/" in srcinfo.splitlines()
        for payload in receipt["payloads"]:
            cpu = payload["architecture"]
            assert f"source_{cpu}=({payload['url']})" in recipe
            assert f"\tsha256sums_{cpu} = {payload['sha256']}" in srcinfo
        assert rust_distribution._MUSL_PACKAGE_RECIPE in recipe
        assert "systemctl" not in recipe


@pytest.mark.parametrize(("lane", "fault", "message"), [
    ("homebrew", "source", "wrong source or platform"),
    ("homebrew", "platform", "wrong source or platform"),
    ("homebrew", "signing", "explicit signing"),
    ("homebrew", "bytes", "inventory does not match"),
    ("aur", "sbom", "SBOM differs"),
    ("aur", "missing", "inventory does not match"),
    ("aur", "layout", "matching static daemon"),
    ("aur", "target", "matching static daemon"),
])
def test_catalog_rejects_unrelated_material_before_staging(tmp_path, catalog_assembly, lane, fault, message):
    candidate = _write_catalog_assembly(catalog_assembly, lane, fault)
    with pytest.raises(ValueError, match=message):
        rust_distribution.prepare_release_distribution(tmp_path, catalog_assembly, candidate, lane, None)
    assert not (tmp_path / "artifacts").exists()


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("draft", "immutable"), ("prerelease", "immutable"), ("mutable", "immutable"),
    ("unpublished", "immutable"), ("tag", "immutable"), ("nightly", "immutable"),
    ("manifest digest", "published SHA-256"), ("duplicate manifest", "exactly one"),
    ("format", "Stable candidate"), ("channel", "Stable candidate"),
    ("version", "Stable candidate"), ("source", "Stable candidate"),
    ("short harness", "Harness"), ("uppercase harness", "Harness"),
    ("missing image", "exactly one"), ("duplicate sums", "exactly one"),
    ("missing sidecar", "exactly one"), ("duplicate public image", "exactly one"),
    ("mismatched digest", "published SHA-256"), ("malformed digest", "published SHA-256"),
])
def test_published_macos_inputs(tmp_path, fault, error):
    from emule_workspace.release_candidate import CANDIDATE_FORMAT_VERSION

    version = VERSION if fault == "nightly" else "0.1.1"
    stem = f"emulebb-rust-v{version}"
    manifest = tmp_path / f"{stem}-candidate-manifest.json"
    names = ["SHA256SUMS", f"{stem}-macos-x64.dmg", f"{stem}-macos-x64.dmg.manifest.json",
             f"{stem}-macos-arm64.dmg", f"{stem}-macos-arm64.dmg.manifest.json"]
    records = [{"name": name, "sha256": hashlib.sha256(name.encode()).hexdigest()} for name in names]
    if fault == "malformed digest":
        records[1]["sha256"] = "bad"
    assets = [{"name": row["name"], "digest": "sha256:" + row["sha256"]} for row in records]
    if fault == "missing image":
        records.pop(3)
    elif fault == "duplicate sums":
        records.append(records[0])
    elif fault == "missing sidecar":
        assets.pop(2)
    elif fault == "duplicate public image":
        assets.append(assets[1])
    elif fault == "mismatched digest":
        assets[4]["digest"] = assets[3]["digest"]
    harness = {"short harness": "b" * 8, "uppercase harness": "B" * 40}.get(fault, "b" * 40)
    manifest.write_text(json.dumps({
        "formatVersion": 0 if fault == "format" else CANDIDATE_FORMAT_VERSION,
        "channel": "beta" if fault == "channel" else "stable",
        "releaseVersion": "0.1.2" if fault == "version" else version,
        "source": {"emulebbRust": "c" * 40 if fault == "source" else "a" * 40, "emulebbBuildTests": harness},
        "artifacts": records,
    }), encoding="utf-8")
    assets.append({"name": manifest.name, "digest": "sha256:" + hashlib.sha256(manifest.read_bytes()).hexdigest()})
    if fault == "duplicate manifest":
        assets.append(assets[-1])
    elif fault == "manifest digest":
        assets[-1]["digest"] = assets[0]["digest"]
    published = {
        "tag_name": "rust-v0.1.2" if fault == "tag" else f"rust-v{version}", "immutable": fault != "mutable",
        "draft": fault == "draft", "prerelease": fault == "prerelease", "assets": assets,
        "published_at": None if fault == "unpublished" else "2026-12-23T00:00:00Z",
    }
    if error:
        with pytest.raises(ValueError, match=error):
            rust_distribution.published_macos_inputs(published, manifest, version=version, source="a" * 40)
    else:
        assert rust_distribution.published_macos_inputs(published, manifest, version=version, source="a" * 40) == {
            "version": version, "source": "a" * 40, "channel": "stable", "macos_harness": "b" * 40,
            "sums_sha256": records[0]["sha256"],
        }


def test_macos_deployment_target_accepts_legacy_and_current_load_commands():
    legacy = "Load command 9\n      cmd LC_VERSION_MIN_MACOSX\n  cmdsize 16\n  version 10.12\n      sdk 15.5\n"
    current = "Load command 9\n      cmd LC_BUILD_VERSION\n platform MACOS\n    minos 11.0\n      sdk 15.5\n"
    assert rust_distribution._macos_slice_minimum(legacy) == "10.12"
    assert rust_distribution._macos_slice_minimum(current) == "11.0"
    assert rust_distribution._macos_version_tuple("12") == rust_distribution._macos_version_tuple("12.0.0")


@pytest.mark.parametrize(("lane", "machine", "cpu", "suffix", "version"), [
    ("arch", "x86_64", "amd64", "arch.pkg.tar.zst", VERSION),
    ("alpine", "x86_64", "amd64", "alpine.apk", VERSION),
    ("alpine", "aarch64", "arm64", "alpine.apk", VERSION),
    ("alpine", "x86_64", "amd64", "alpine.apk", "1.0.1-nightly.20261130.gaaaaaaaa"),
])
def test_musl_recipe_candidate_preserves_installed_file_identity(tmp_path, lane, machine, cpu, suffix, version):
    stem = f"emulebb-rust-v{version}-linux-{cpu}-musl"
    archive = tmp_path / f"{stem}.tar.zst"
    archive.write_bytes(b"archive")
    sbom = tmp_path / f"{stem}.sbom.spdx.json"
    sbom.write_bytes(b"sbom")
    files = dict.fromkeys(("emulebb-rust", "emulebb-rust-settings.toml", "LICENSE", "licenses/Library",
                          "webui/index.html", "webui/assets/index.js", "README.txt"), "a" * 64)
    upstream = archive.with_name(archive.name + ".manifest.json")
    upstream.write_text(json.dumps({
        "schema": "emulebb.rust.package/2", "asset": archive.name, "version": version, "sourceDirty": False,
        "source": {"emulebbRust": {"commit": "a" * 40}}, "libc": "musl", "target": f"{machine}-unknown-linux-musl",
        "sha256": hashlib.sha256(b"archive").hexdigest(), "workflow": {"runId": "123"},
        "sbom": sbom.name, "sbomSha256": hashlib.sha256(b"sbom").hexdigest(),
        "files": {f"emulebb-rust/{name}": digest for name, digest in files.items()},
    }), encoding="utf-8")
    folder = rust_distribution.prepare_musl_recipes(tmp_path, tmp_path, version, machine)
    recipe = folder / ("PKGBUILD" if lane == "arch" else "APKBUILD")
    assert "exec /usr/lib/emulebb-rust/emulebb-rust \"$@\"" in recipe.read_text(encoding="utf-8")
    if version == "1.0.1-nightly.20261130.gaaaaaaaa":
        assert "pkgver=1.0.1_pre20261130_p123\n" in recipe.read_text(encoding="utf-8")
    makefile = (folder / "openwrt/emulebb-rust/Makefile").read_text(encoding="utf-8")
    target = "x86_64" if machine == "x86_64" else "armsr_armv8"
    assert f"DEPENDS:=@TARGET_{target} +ca-bundle" in makefile
    assert f"PKG_SOURCE:={archive.name}" in makefile
    assert f"PKG_HASH:={hashlib.sha256(archive.read_bytes()).hexdigest()}" in makefile
    assert 'exec /usr/lib/emulebb-rust/emulebb-rust "$$$$@"' in makefile
    assert "chmod 0755 $(1)/usr/bin/emulebb-rust" in makefile
    if lane == "arch":
        source_manifest = json.loads(upstream.read_text(encoding="utf-8"))
        source_manifest["workflow"] = None
        upstream.write_text(json.dumps(source_manifest), encoding="utf-8")
        staged = rust_distribution.prepare_musl_recipes(tmp_path, tmp_path, version, machine, arch_only=True)
        assert {path.name for path in staged.iterdir()} == {"PKGBUILD"}
        assert (staged / "PKGBUILD").read_bytes() == recipe.read_bytes()
    candidate = folder / f"emulebb-rust-v{version}-linux-{machine}-{suffix}"
    candidate.write_bytes(b"native-package")
    manifest_path = rust_distribution.record_musl_recipe_package(candidate, tmp_path, version, machine, lane)
    result = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert result["sha256"] == hashlib.sha256(b"native-package").hexdigest()
    assert result["derivedFrom"]["manifestSha256"] == hashlib.sha256(upstream.read_bytes()).hexdigest()
    assert result["files"]["usr/lib/emulebb-rust/webui/assets/index.js"] == "a" * 64
    assert result["files"]["usr/share/licenses/emulebb-rust/Library"] == "a" * 64
    assert "usr/lib/emulebb-rust/README.txt" not in result["files"]
    assert (folder / sbom.name).read_bytes() == b"sbom"
    sbom.write_bytes(b"unrelated")
    with pytest.raises(ValueError, match="changed static musl payload SBOM"):
        rust_distribution.record_musl_recipe_package(candidate, tmp_path, version, machine, lane)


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


def _unsigned_apk_fixture(root, run_id, *, content=b"dex", moved_notice=False):
    apk = root / "packages" / run_id / "app-release-unsigned.apk"
    receipt = root / "reports" / run_id / "build.json"
    apk.parent.mkdir(parents=True)
    receipt.parent.mkdir(parents=True)
    abis = ("arm64-v8a", "armeabi-v7a", "x86_64")
    notice = zipfile.ZipInfo("assets/licenses/libpcpnatpmp-COPYING")
    if moved_notice:
        notice.date_time = (2001, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr(notice, b"license")
        archive.writestr(zipfile.ZipInfo("classes.dex"), content)
        for abi in abis:
            archive.writestr(zipfile.ZipInfo(f"lib/{abi}/libemulebb_android.so"), abi.encode())
    receipt.write_text(json.dumps({
        "schema": "emulebb.android.apk-build/1", "status": "passed", "scope": "unsigned-reproduction-input",
        "versionCode": 1234, "unsignedSha256": hashlib.sha256(apk.read_bytes()).hexdigest(),
        "source": {repo: {"branch": "main", "commit": "1" * 40, "remote": "https://example.com/" + repo}
                   for repo in ("emulebbBuild", "emulebbLibpcpnatpmp", "emulebbMiniupnp", "emulebbRust", "emulebbTooling")},
        "native": {abi: {"sha256": hashlib.sha256(abi.encode()).hexdigest()} for abi in abis},
        "reproducibility": {"toolchainImage": "toolchain:reviewed", "cargoTarget": "fresh", "cargoHome": "fresh",
                            "gradleUserHome": "fresh", "gradleBuildCache": "disabled"},
    }), encoding="utf-8")
    return apk, receipt


def test_unsigned_apk_reproduction_records_identical_independent_builds(tmp_path):
    first = _unsigned_apk_fixture(tmp_path, "a" * 32)
    second = _unsigned_apk_fixture(tmp_path, "b" * 32)
    report = rust_distribution.compare_unsigned_apk_reproduction(*first, *second, tmp_path / "comparison")
    record = json.loads(report.read_text(encoding="utf-8"))
    assert record["status"] == "passed"
    assert record["byteIdentical"] and record["sameEntryOrder"]
    assert record["firstDifferentByte"] is None
    assert record["isolatedRunIds"] == ["a" * 32, "b" * 32]
    assert record["apks"][0] == record["apks"][1]
    assert record["payloadDifferences"] == record["entryMetadataDifferences"] == []


def test_unsigned_apk_reproduction_retains_zip_differences(tmp_path):
    first = _unsigned_apk_fixture(tmp_path, "a" * 32)
    second = _unsigned_apk_fixture(tmp_path, "b" * 32, content=b"bad", moved_notice=True)
    output = tmp_path / "comparison"
    with pytest.raises(RuntimeError, match="unsigned APKs differ"):
        rust_distribution.compare_unsigned_apk_reproduction(*first, *second, output)
    record = json.loads((output / "unsigned-reproduction.json").read_text(encoding="utf-8"))
    assert record["status"] == "failed"
    assert not record["byteIdentical"]
    assert record["sameEntryOrder"]
    assert record["firstDifferentByte"] == next(i for i, (a, b) in enumerate(zip(
        first[0].read_bytes(), second[0].read_bytes())) if a != b)
    assert record["payloadDifferences"] == ["classes.dex"]
    assert record["entryMetadataDifferences"] == ["assets/licenses/libpcpnatpmp-COPYING"]


@pytest.mark.parametrize(("key", "value", "message"), [
    (("scope",), "debug", "unsigned reproduction input"),
    (("unsignedSha256",), "0" * 64, "Builder receipt SHA-256"),
    (("native", "armeabi-v7a", "sha256"), "0" * 64, "Packaged Rust JNI"),
    (("source", "emulebbBuild", "commit"), "0" * 40, "same complete source identity"),
    (("versionCode",), 321, "same complete source identity and version code"),
    (("reproducibility", "cargoHome"), "shared", "fresh Cargo and Gradle"),
    (("reproducibility", "toolchainImage"), "another:reviewed", "same recorded build environment"),
])
def test_unsigned_apk_reproduction_rejects_unqualified_inputs(tmp_path, key, value, message):
    first = _unsigned_apk_fixture(tmp_path, "a" * 32)
    second = _unsigned_apk_fixture(tmp_path, "b" * 32)
    record = json.loads(second[1].read_text(encoding="utf-8"))
    field = record
    for part in key[:-1]:
        field = field[part]
    field[key[-1]] = value
    second[1].write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        rust_distribution.compare_unsigned_apk_reproduction(*first, *second, tmp_path / "comparison")


def test_unsigned_apk_reproduction_rejects_reuse_and_mismatched_run(tmp_path):
    first = _unsigned_apk_fixture(tmp_path, "a" * 32)
    second = _unsigned_apk_fixture(tmp_path, "b" * 32)
    third = _unsigned_apk_fixture(tmp_path, "c" * 32)
    with pytest.raises(ValueError, match="distinct Builder runs"):
        rust_distribution.compare_unsigned_apk_reproduction(*first, *first, tmp_path / "comparison")
    with pytest.raises(ValueError, match="same Builder run"):
        rust_distribution.compare_unsigned_apk_reproduction(*first, second[0], third[1], tmp_path / "comparison")
