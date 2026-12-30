"""Prepare local release distribution artifacts from source-bound packages."""

from __future__ import annotations

import hashlib
import json
import platform
import plistlib
import re
import shlex
import shutil
import subprocess
import tempfile
import zipfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from xml.etree import ElementTree

import yaml

RELEASES = "https://github.com/emulebb/emulebb-rust/releases"
PRODUCT_HOMEPAGE = "https://emulebb.org/"
WINGET_ID = "eMuleBB.eMuleBBRust"
WINGET_SCHEMA = "1.10.0"
ARCHITECTURES = ("x64", "arm64")


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _windows_payloads(release_dir: Path, version: str) -> list[dict[str, str]]:
    from .release import _assert_emulebb_rust_package_contents, _is_release_version

    if not _is_release_version(version):
        raise ValueError("Select an exact immutable Rust release version.")
    payloads = []
    for arch in ARCHITECTURES:
        name = f"emulebb-rust-v{version}-windows-{arch}.zip"
        asset = release_dir / name
        manifest = json.loads(asset.with_suffix(".zip.manifest.json").read_text(encoding="utf-8"))
        digest = _sha256(asset)
        revision = manifest["source"]["emulebbRust"]["commit"]
        if (manifest["asset"] != name or manifest["version"] != version
                or manifest["platform"].lower() != arch or manifest["sha256"] != digest
                or not re.fullmatch(r"[0-9a-f]{40}", revision)):
            raise ValueError(f"Windows release manifest differs from the selected payload: {name}")
        _assert_emulebb_rust_package_contents(asset, "x64" if arch == "x64" else "ARM64")
        payloads.append({"arch": arch, "asset": name, "sha256": digest, "source": revision,
                         "url": f"{RELEASES}/download/rust-v{version}/{name}"})
    if len({row["source"] for row in payloads}) != 1:
        raise ValueError("Windows release packages must identify one Rust source revision.")
    return payloads


def _winget(directory: Path, version: str, payloads: list[dict[str, str]]) -> None:
    from .release import EMULEBB_RUST_PACKAGE_ROOT_NAME

    common = {"PackageIdentifier": WINGET_ID, "PackageVersion": version,
              "ManifestVersion": WINGET_SCHEMA}
    documents = {
        "": {"ManifestType": "version", "DefaultLocale": "en-US"},
        ".installer": {
            "ManifestType": "installer", "InstallerType": "zip", "NestedInstallerType": "portable",
            "Installers": [
                {"Architecture": row["arch"], "InstallerUrl": row["url"],
                 "InstallerSha256": row["sha256"].upper(),
                 "NestedInstallerFiles": [{"RelativeFilePath": f"{EMULEBB_RUST_PACKAGE_ROOT_NAME}/emulebb-rust.exe",
                                           "PortableCommandAlias": "emulebb-rust"}]}
                for row in payloads],
        },
        ".locale.en-US": {
            "ManifestType": "defaultLocale", "PackageLocale": "en-US", "Publisher": "eMuleBB",
            "PackageName": "eMuleBB Rust", "License": "GPL-2.0-only",
            "ShortDescription": "Headless eD2K and Kad client with a browser console.",
            "PackageUrl": PRODUCT_HOMEPAGE,
            "ReleaseNotesUrl": f"{RELEASES}/tag/rust-v{version}",
            "InstallationNotes": 'Launch with emulebb-rust --profile "$env:LOCALAPPDATA\\eMuleBB\\Rust".',
        },
    }
    directory.mkdir(parents=True)
    for suffix, fields in documents.items():
        schema = f"https://aka.ms/winget-manifest.{fields['ManifestType']}.{WINGET_SCHEMA}.schema.json"
        (directory / f"{WINGET_ID}{suffix}.yaml").write_text(
            f"# yaml-language-server: $schema={schema}\n\n" + yaml.safe_dump({**common, **fields}, sort_keys=False),
            encoding="utf-8", newline="\n",
        )


def _scoop(directory: Path, version: str, payloads: list[dict[str, str]]) -> None:
    from .release import EMULEBB_RUST_PACKAGE_ROOT_NAME

    manifest = {
        "version": version,
        "description": "Headless eD2K and Kad client with a browser console",
        "homepage": PRODUCT_HOMEPAGE,
        "license": "GPL-2.0-only",
        "architecture": {
            {"x64": "64bit", "arm64": "arm64"}[row["arch"]]: {
                "url": row["url"], "hash": row["sha256"],
            }
            for row in payloads
        },
        "extract_dir": EMULEBB_RUST_PACKAGE_ROOT_NAME,
        "bin": "emulebb-rust.exe",
        "notes": 'Start with emulebb-rust --profile "$env:LOCALAPPDATA\\eMuleBB\\Rust".',
    }
    directory.mkdir(parents=True)
    (directory / "emulebb-rust.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n",
    )


def _chocolatey(directory: Path, version: str, payloads: list[dict[str, str]]) -> None:
    tools = directory / "tools"
    tools.mkdir(parents=True)
    (directory / "emulebb-rust.nuspec").write_text(f"""<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>emulebb-rust</id><version>{version}</version><title>eMuleBB Rust</title>
    <authors>eMuleBB</authors>
    <summary>Open-source eD2K and Kad client with a browser-based interface</summary>
    <description>Run eMuleBB Rust as a headless file-sharing daemon and manage it from your browser. This package installs the published Windows x64 or ARM64 build for your processor. Keep your profile outside the package directory to retain your settings and library across updates.</description>
    <tags>ed2k kad emule p2p daemon webui</tags>
    <projectUrl>{PRODUCT_HOMEPAGE}</projectUrl>
    <iconUrl>{PRODUCT_HOMEPAGE}assets/brand/emulebb-logo-256.png</iconUrl>
    <projectSourceUrl>https://github.com/emulebb/emulebb-rust</projectSourceUrl>
    <packageSourceUrl>https://github.com/emulebb/emulebb-build/blob/main/emule_workspace/rust_distribution.py</packageSourceUrl>
    <bugTrackerUrl>https://github.com/emulebb/emulebb-rust/issues</bugTrackerUrl>
    <releaseNotes>{RELEASES}/tag/rust-v{version}</releaseNotes>
    <licenseUrl>https://www.gnu.org/licenses/old-licenses/gpl-2.0.html</licenseUrl>
  </metadata>
  <files><file src="tools/*" target="tools" /></files>
</package>
""", encoding="utf-8", newline="\n")
    choices = "\n".join(
        f"    '{row['arch']}' = @{{ Url = '{row['url']}'; Checksum = '{row['sha256']}' }}"
        for row in payloads
    )
    (tools / "chocolateyinstall.ps1").write_text(f"""$ErrorActionPreference = 'Stop'
$cpu = (Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1).Architecture
$architecture = @{{9 = 'x64'; 12 = 'arm64'}}[[int]$cpu]
$packages = @{{
{choices}
}}
if (-not $architecture) {{ throw "Unsupported Windows processor architecture: $cpu" }}
$package = $packages[$architecture]
Install-ChocolateyZipPackage -PackageName $env:ChocolateyPackageName -Url $package.Url `
    -Checksum $package.Checksum -ChecksumType 'sha256' -UnzipLocation $PSScriptRoot
Write-Host 'Start with emulebb-rust --profile "$env:LOCALAPPDATA\\eMuleBB\\Rust"'
""", encoding="utf-8", newline="\n")


def _chocolatey_metadata(document: bytes) -> dict[str, str]:
    metadata = ElementTree.fromstring(document).find("{*}metadata")
    if metadata is None:
        raise ValueError("Chocolatey nuspec metadata is missing.")
    entries = {entry.tag.rsplit("}", 1)[-1]: entry.text or "" for entry in metadata}
    if len(entries) != len(metadata) or any(len(entry) or entry.attrib for entry in metadata):
        raise ValueError("Chocolatey nuspec metadata differs from the generated recipe.")
    return entries


def _read_chocolatey_candidate(directory: Path, version: str) -> dict[str, str | int]:
    """Bind the packed NuGet archive to the generated, source-selected recipe."""
    package = directory / f"emulebb-rust.{version}.nupkg"
    if list(directory.glob("*.nupkg")) != [package] or package.is_symlink() or not package.is_file():
        raise ValueError("Chocolatey packing must produce the exact selected nupkg.")
    nuspec = "emulebb-rust.nuspec"
    recipe = "tools/chocolateyinstall.ps1"
    expected_recipe = (directory / recipe).read_bytes()
    expected_metadata = _chocolatey_metadata((directory / nuspec).read_bytes())
    # NuGet adds this false default and rewrites the namespace and element order.
    expected_metadata.setdefault("requireLicenseAcceptance", "false")
    with zipfile.ZipFile(package) as packed:
        members = packed.namelist()
        required = {recipe, nuspec, "_rels/.rels", "[Content_Types].xml"}
        if len({name.casefold() for name in members}) != len(members) or not required.issubset(members):
            raise ValueError("Chocolatey nupkg requires unique recipe and NuGet metadata entries.")
        extras = set(members) - required
        if len(extras) != 1 or re.fullmatch(
            r"package/services/metadata/core-properties/[A-Za-z0-9._-]+\.psmdcp", next(iter(extras)),
        ) is None:
            raise ValueError("Chocolatey nupkg has an unexpected NuGet package layout.")
        if packed.getinfo(recipe).file_size != len(expected_recipe) or packed.read(recipe) != expected_recipe:
            raise ValueError("Packed Chocolatey install recipe differs from the generated release recipe.")
        if (packed.getinfo(nuspec).file_size > 16384
                or _chocolatey_metadata(packed.read(nuspec)) != expected_metadata):
            raise ValueError("Packed Chocolatey nuspec differs from the generated package metadata.")
    return {"name": package.name, "sha256": _sha256(package), "sizeBytes": package.stat().st_size}


def prepare_windows_catalogs(layout, release_dir: Path, version: str) -> Path:
    """Write local manifests for a single exact release. Catalog publication is separate."""
    release_dir = release_dir.resolve(strict=True)
    payloads = _windows_payloads(release_dir, version)
    destination = _candidate_directory(layout.output_root, version, "windows")
    _scoop(destination / "scoop", version, payloads)
    _winget(destination / "winget", version, payloads)
    chocolatey = destination / "chocolatey"
    _chocolatey(chocolatey, version, payloads)
    chocolatey_candidate = None
    if packer := shutil.which("choco"):
        subprocess.run([packer, "pack", "emulebb-rust.nuspec", "--output-directory", str(chocolatey)],
                       cwd=chocolatey, check=True)
        chocolatey_candidate = _read_chocolatey_candidate(chocolatey, version)
    (destination / "candidate.json").write_text(json.dumps({
        "version": version, "status": "candidate", "sourceSha": payloads[0]["source"], "payloads": payloads,
        "chocolateyPacked": chocolatey_candidate is not None, "chocolatey": chocolatey_candidate,
    }, indent=2) + "\n", encoding="utf-8")
    return destination


def rpm_version(version: str) -> str:
    """Order beta and nightly packages below the corresponding final RPM."""
    base, separator, suffix = version.partition("-")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", base) or (
        separator and not re.fullmatch(r"[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*", suffix)
    ):
        raise ValueError("Invalid RPM release version.")
    return base + ("~" + suffix.replace("-", ".") if separator else "")


def build_rpm(tree: Path, destination: Path, *, version: str, arch: str) -> list[str]:
    """Build an RPM on a native target and return its generated runtime dependencies."""
    if platform.system() != "Linux" or platform.machine() != arch or not shutil.which("rpmbuild"):
        raise RuntimeError(f"RPM packaging requires native Linux {arch} and rpmbuild.")
    paths = ["/" + item.relative_to(tree).as_posix() for item in sorted((tree / "usr").rglob("*"))
             if item.is_file()]
    if not paths or any(not re.fullmatch(r"/[A-Za-z0-9_./+-]+", item) for item in paths):
        raise ValueError("RPM staging contains missing or unsupported package paths.")
    spec = f"""%global debug_package %{{nil}}
%global __strip /usr/bin/true
Name: emulebb-rust
Version: {rpm_version(version)}
Release: 1
Summary: Headless eD2K and Kad client with a browser console
License: GPL-2.0-only
URL: {PRODUCT_HOMEPAGE}
Requires: ca-certificates

%description
eMuleBB Rust daemon with its embedded WebUI.

%install
mkdir -p "%{{buildroot}}"
cp -a "%{{_sourcedir}}/payload/usr" "%{{buildroot}}/"

%files
%dir /usr/lib/emulebb-rust
%dir /usr/share/doc/emulebb-rust
""" + "\n".join(paths) + "\n"
    with tempfile.TemporaryDirectory(prefix="emulebb-rpm-", dir=tree.parent) as tmp:
        root = Path(tmp)
        shutil.copytree(tree, root / "payload")
        (root / "emulebb-rust.spec").write_text(spec, encoding="utf-8")
        subprocess.run(["rpmbuild", "-bb", "--target", arch,
                        "--define", f"_topdir {root}", "--define", f"_sourcedir {root}",
                        str(root / "emulebb-rust.spec")], check=True)
        package, = (root / "RPMS" / arch).glob("*.rpm")
        dependencies = subprocess.check_output(["rpm", "-qp", "--requires", str(package)],
                                               text=True, timeout=30).splitlines()
        shutil.copy2(package, destination)
    return dependencies


def _candidate_directory(output: Path, version: str, lane: str) -> Path:
    from .release import _is_release_version

    if not _is_release_version(version):
        raise ValueError("Select an exact immutable Rust release version.")
    output = output.resolve(strict=True)
    folder = output / "artifacts" / "rust-distribution"
    if not folder.resolve().is_relative_to(output):
        raise ValueError("Distribution output must stay below the workspace output root.")
    folder.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=f"{lane}-{version}-", dir=folder))


def _verified_asset(release_dir: Path, version: str, suffix: str) -> tuple[Path, dict]:
    from .release import _is_release_version

    if not _is_release_version(version):
        raise ValueError("Select an exact immutable Rust release version.")
    asset = release_dir / f"emulebb-rust-v{version}-{suffix}"
    manifest = json.loads(asset.with_name(asset.name + ".manifest.json").read_text(encoding="utf-8"))
    source = manifest["source"]["emulebbRust"]["commit"]
    if (manifest["asset"] != asset.name or manifest["version"] != version
            or _sha256(asset) != manifest["sha256"] or not re.fullmatch(r"[0-9a-f]{40}", source)):
        raise ValueError(f"Release manifest differs from the selected payload: {asset.name}")
    return asset, manifest


def prepare_fedora_candidate(output: Path, release_dir: Path, version: str, arch: str) -> Path:
    """Repackage the verified GNU payload on native Fedora for qualification."""
    from .release import _validate_emulebb_rust_linux_metadata

    deb_arch = {"x86_64": "amd64", "aarch64": "arm64"}[arch]
    asset, source = _verified_asset(release_dir, version, f"linux-{deb_arch}.deb")
    destination = _candidate_directory(output, version, f"fedora-{arch}")
    package = destination / f"emulebb-rust-v{version}-linux-{arch}.rpm"
    with tempfile.TemporaryDirectory(prefix="fedora-payload-") as temporary:
        tree = Path(temporary)
        subprocess.run(["dpkg-deb", "--extract", str(asset.resolve()), str(tree)], check=True, timeout=90)
        _validate_emulebb_rust_linux_metadata(tree)
        dependencies = build_rpm(tree, package, version=version, arch=arch)
    sbom_path = asset.with_name(source["sbom"])
    if sbom_path.parent != asset.parent or not sbom_path.is_file() or _sha256(sbom_path) != source["sbomSha256"]:
        raise ValueError("Missing or changed GNU payload SBOM.")
    sbom_name = f"{package.name}.sbom.spdx.json"
    shutil.copy2(sbom_path, destination / sbom_name)
    candidate = {**source, "asset": package.name, "sha256": _sha256(package),
                 "derivedFrom": {"asset": asset.name, "sha256": source["sha256"]},
                 "runtimeDependencies": dependencies, "status": "candidate",
                 "sbom": sbom_name}
    (destination / (package.name + ".manifest.json")).write_text(
        json.dumps(candidate, indent=2) + "\n", encoding="utf-8",
    )
    return destination


@contextmanager
def _mounted_dmg(asset: Path, mount: Path):
    mount.mkdir()
    subprocess.run(["hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", str(mount), str(asset)],
                   check=True, timeout=120)
    try:
        yield mount / "eMuleBB Rust.app"
    finally:
        subprocess.run(["hdiutil", "detach", str(mount)], check=True, timeout=120)


def _macos_version_tuple(version: str) -> tuple[int, ...]:
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", version):
        raise ValueError(f"Invalid macOS deployment version: {version}")
    parts = tuple(map(int, version.split(".")))
    return parts + (0,) * (3 - len(parts))


def _macos_slice_minimum(build: str) -> str:
    match = re.search(r"(?im)^\s*platform\s+(?:MACOS|1)\s*$\n\s*minos\s+([\d.]+)\s*$", build)
    if match is None:
        match = re.search(r"(?m)^\s*cmd LC_VERSION_MIN_MACOSX\s*$\n\s*cmdsize\s+\d+\s*$\n\s*version\s+([\d.]+)\s*$", build)
    if match is None:
        raise ValueError(f"Mach-O slice has no macOS deployment target:\n{build}")
    return match[1]


def published_macos_inputs(release: dict, manifest: Path, *, version: str, source: str) -> dict[str, str]:
    """Bind a manual Universal2 replay to the published thin images and their original Harness."""
    from .release import STABLE_VERSION_PATTERN
    from .release_candidate import CANDIDATE_FORMAT_VERSION

    stem = f"emulebb-rust-v{version}"
    if (not STABLE_VERSION_PATTERN.fullmatch(version) or not re.fullmatch(r"[0-9a-f]{40}", source)
            or release.get("tag_name") != f"rust-v{version}" or release.get("immutable") is not True
            or release.get("draft") is not False or release.get("prerelease") is not False
            or not release.get("published_at") or manifest.name != f"{stem}-candidate-manifest.json"):
        raise ValueError("Select an immutable published stable release and its exact candidate manifest.")

    def member(records: object, name: str) -> dict:
        if not isinstance(records, list):
            raise ValueError(f"Missing inventory for {name}.")
        matches = [row for row in records if isinstance(row, dict) and row.get("name") == name]
        if len(matches) != 1:
            raise ValueError(f"Expected exactly one inventory entry for {name}.")
        return matches[0]

    assets = release.get("assets")
    payload = manifest.read_bytes()
    if member(assets, manifest.name).get("digest") != f"sha256:{hashlib.sha256(payload).hexdigest()}":
        raise ValueError("Candidate manifest differs from the published SHA-256.")
    candidate = json.loads(payload)
    if (not isinstance(candidate, dict) or candidate.get("formatVersion") != CANDIDATE_FORMAT_VERSION
            or candidate.get("channel") != "stable" or candidate.get("releaseVersion") != version
            or not isinstance(candidate.get("source"), dict) or candidate["source"].get("emulebbRust") != source):
        raise ValueError("Stable candidate manifest differs from the selected release or tag commit.")
    harness = candidate["source"].get("emulebbBuildTests")
    if not isinstance(harness, str) or not re.fullmatch(r"[0-9a-f]{40}", harness):
        raise ValueError("Stable candidate manifest requires an exact Harness revision.")

    def verified_digest(name: str) -> str:
        digest = member(candidate.get("artifacts"), name).get("sha256")
        if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or member(assets, name).get("digest") != f"sha256:{digest}"):
            raise ValueError(f"Invalid or mismatched published SHA-256 for {name}.")
        return digest

    for arch in ARCHITECTURES:
        image = f"{stem}-macos-{arch}.dmg"
        verified_digest(image)
        verified_digest(image + ".manifest.json")
    return {"version": version, "source": source, "channel": "stable",
            "sums_sha256": verified_digest("SHA256SUMS"), "macos_harness": harness}


def prepare_universal_macos(output: Path, release_dir: Path, version: str) -> Path:
    """Combine source-matched thin DMG applications and verify both Mach-O slices."""
    from .release import _write_emulebb_rust_dmg

    if platform.system() != "Darwin":
        raise RuntimeError("Universal2 assembly requires macOS hdiutil, lipo, and codesign.")
    destination = _candidate_directory(output, version, "macos-universal2")
    assets = [_verified_asset(release_dir, version, f"macos-{arch}.dmg") for arch in ARCHITECTURES]
    if assets[0][1]["source"] != assets[1][1]["source"]:
        raise ValueError("Universal2 requires both native DMGs from the same source set.")
    relative_binary = Path("Contents/MacOS/emulebb-rust")
    relative_readme = Path("Contents/Resources/README.md")
    with tempfile.TemporaryDirectory(dir=destination) as temporary, ExitStack() as stack:
        root = Path(temporary)
        intel, arm = [stack.enter_context(_mounted_dmg(asset.resolve(), root / arch))
                      for (asset, _), arch in zip(assets, ARCHITECTURES)]
        def resource_hashes(app: Path) -> dict[Path, str]:
            files = list(app.rglob("*"))
            if any(path.is_symlink() for path in files):
                raise ValueError("Unexpected symlink in a thin macOS application.")
            return {path.relative_to(app): _sha256(path) for path in files
                    if path.is_file() and path.relative_to(app) not in {relative_binary, relative_readme}}
        if not intel.is_dir() or not arm.is_dir() or resource_hashes(intel) != resource_hashes(arm):
            raise ValueError("Universal2 requires identical WebUI, launchers, metadata and resources.")
        with (intel / "Contents/Info.plist").open("rb") as plist:
            bundle_minimum = plistlib.load(plist)["LSMinimumSystemVersion"]
        minimums = {}
        for app, expected in ((intel, "x86_64"), (arm, "arm64")):
            binary = app / relative_binary
            if subprocess.check_output(["lipo", "-archs", str(binary)], text=True, timeout=30).strip() != expected:
                raise ValueError(f"Expected exactly one {expected} Mach-O slice.")
            build = subprocess.check_output(["vtool", "-show-build", str(binary)], text=True, timeout=30)
            minimums[expected] = _macos_slice_minimum(build)
            if _macos_version_tuple(minimums[expected]) > _macos_version_tuple(bundle_minimum):
                raise ValueError(f"The {expected} slice requires macOS {minimums[expected]}, above {bundle_minimum}.")
        app = root / intel.name
        shutil.copytree(intel, app)
        binary = app / relative_binary
        subprocess.run(["lipo", "-create", str(intel / relative_binary), str(arm / relative_binary),
                        "-output", str(binary)], check=True)
        slices = subprocess.check_output(["lipo", "-archs", str(binary)], text=True, timeout=30).split()
        if sorted(slices) != ["arm64", "x86_64"]:
            raise ValueError(f"Expected exactly the arm64 and x86_64 slices, found: {slices}")
        binary.chmod(0o755)
        readme = app / relative_readme
        readme.write_text(readme.read_text(encoding="utf-8").replace("macOS x64", "macOS Universal2"), encoding="utf-8")
        subprocess.run(["codesign", "--force", "--sign", "-", str(binary)], check=True)
        subprocess.run(["codesign", "--verify", "--all-architectures", str(binary)], check=True)
        native_version = subprocess.check_output([str(binary), "--version"], text=True, timeout=30)
        if native_version.split()[:2] != ["emulebb-rust", version]:
            raise ValueError(f"Universal2 executable reported unexpected identity: {native_version.strip()}")
        dmg = destination / f"emulebb-rust-v{version}-macos-universal2.dmg"
        # WHY: hdiutil's sparse-image estimate can underallocate for the signed
        # universal bundle. Reserve explicit filesystem headroom before compression.
        mib = 1024 * 1024
        payload_bytes = sum(path.stat().st_size for path in app.rglob("*") if path.is_file())
        _write_emulebb_rust_dmg(app, dmg, image_size=f"{(payload_bytes + mib - 1) // mib + 64}m")
    (destination / "candidate.json").write_text(json.dumps({
        "version": version, "asset": dmg.name, "sha256": _sha256(dmg), "status": "candidate",
        "minimumDeploymentTarget": bundle_minimum, "sliceDeploymentTargets": minimums,
        "source": assets[0][1]["source"], "derivedFrom": [manifest["sha256"] for _, manifest in assets],
        "nativeVersionCheck": platform.machine(), "nativeSmoke": "pending",
    }, indent=2) + "\n", encoding="utf-8")
    return destination


_MUSL_RECIPE_LAUNCHER = '#!/bin/sh\nexec /usr/lib/emulebb-rust/emulebb-rust "$@"\n'
_MUSL_PACKAGE_RECIPE = """package() {
  install -Dm755 "$srcdir/emulebb-rust/emulebb-rust" "$pkgdir/usr/lib/emulebb-rust/emulebb-rust"
  install -Dm644 "$srcdir/emulebb-rust/emulebb-rust-settings.toml" "$pkgdir/usr/lib/emulebb-rust/emulebb-rust-settings.toml"
  cp -R "$srcdir/emulebb-rust/webui" "$pkgdir/usr/lib/emulebb-rust/webui"
  install -Dm644 "$srcdir/emulebb-rust/LICENSE" "$pkgdir/usr/share/licenses/emulebb-rust/LICENSE"
  cp -R "$srcdir/emulebb-rust/licenses/." "$pkgdir/usr/share/licenses/emulebb-rust"
  install -d "$pkgdir/usr/bin"
  printf '%s\\n' """ + " ".join(f"'{line}'" for line in _MUSL_RECIPE_LAUNCHER.splitlines()) + """ > "$pkgdir/usr/bin/emulebb-rust"
  chmod 0755 "$pkgdir/usr/bin/emulebb-rust"
}
"""


def prepare_musl_recipes(output: Path, release_dir: Path, version: str, arch: str, *,
                         arch_only: bool = False) -> Path:
    """Stage checksum-bound static Linux recipes, or only the Arch PKGBUILD."""
    from .release import RUST_NIGHTLY_VERSION_PATTERN, _is_release_version

    if not _is_release_version(version):
        raise ValueError("Select an exact immutable Rust release version.")
    asset_arch = {"x86_64": "amd64", "aarch64": "arm64"}[arch]
    asset, manifest = _verified_asset(release_dir, version, f"linux-{asset_arch}-musl.tar.zst")
    if (manifest["libc"] != "musl" or manifest["target"] != f"{arch}-unknown-linux-musl"
            or "emulebb-rust/webui/index.html" not in manifest["files"]):
        raise ValueError("The selected asset must contain the matching static daemon and WebUI.")
    folder = _candidate_directory(output, version, f"musl-recipes-{arch}")
    archive = f"{RELEASES}/download/rust-v{version}/{asset.name}"
    digest = manifest["sha256"]
    common = f"""pkgdesc='Headless eD2K and Kad client with a browser console'
url='{PRODUCT_HOMEPAGE}'
source=('{archive}')
sha256sums=('{digest}')
"""
    arch_recipe = f"""pkgname=emulebb-rust
pkgver={version.replace("-", ".")}
pkgrel=1
arch=('{arch}')
license=('GPL-2.0-only')
depends=('ca-certificates')
options=('!strip')
""" + common + _MUSL_PACKAGE_RECIPE
    (folder / "PKGBUILD").write_text(arch_recipe, encoding="utf-8", newline="\n")
    if arch_only:
        return folder
    base, _, suffix = version.partition("-")
    beta = re.fullmatch(r"(beta|rc)\.(\d+)(?:\.nightly\.(\d{8})\.g[0-9a-f]+)?", suffix)
    nightly = RUST_NIGHTLY_VERSION_PATTERN.fullmatch(version)
    if suffix and beta is None and nightly is None:
        raise ValueError("Unsupported Alpine candidate version.")
    apk_version = base
    if beta:
        apk_version += f"_{beta[1]}{beta[2]}"
        if beta[3]:
            apk_version += f"_p{beta[3]}"
    elif nightly is not None:
        apk_version += f"_pre{nightly['date']}"
    run_id = (manifest.get("workflow") or {}).get("runId")
    if nightly is not None or (beta and beta[3]):
        if not re.fullmatch(r"[1-9][0-9]{0,17}", str(run_id)):
            raise ValueError("An APK nightly recipe needs the exact producing workflow run ID.")
        apk_version += f"_p{run_id}"
    alpine_recipe = f"""pkgname=emulebb-rust
pkgver={apk_version}
pkgrel=0
arch="{arch}"
license="GPL-2.0-only"
depends="ca-certificates"
makedepends="zstd"
options="!check !strip"
builddir="$srcdir/emulebb-rust"
pkgdesc="Headless eD2K and Kad client with a browser console"
url="{PRODUCT_HOMEPAGE}"
source="{archive}"
sha512sums="{_sha512(asset)}  {asset.name}"
""" + _MUSL_PACKAGE_RECIPE
    (folder / "APKBUILD").write_text(alpine_recipe, encoding="utf-8", newline="\n")
    openwrt_target = {"x86_64": "x86_64", "aarch64": "armsr_armv8"}[arch]
    package_dir = folder / "openwrt" / "emulebb-rust"
    package_dir.mkdir(parents=True)
    (package_dir / "Makefile").write_text(f"""include $(TOPDIR)/rules.mk

PKG_NAME:=emulebb-rust
PKG_VERSION:={apk_version}
PKG_RELEASE:=1
PKG_SOURCE:={asset.name}
PKG_SOURCE_URL:={archive.rsplit("/", 1)[0]}
PKG_HASH:={digest}
PKG_BUILD_DIR:=$(BUILD_DIR)/emulebb-rust
PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=LICENSE
RSTRIP:=:

include $(INCLUDE_DIR)/package.mk

define Package/emulebb-rust
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Headless eD2K and Kad client
  URL:={PRODUCT_HOMEPAGE}
  DEPENDS:=@TARGET_{openwrt_target} +ca-bundle
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/emulebb-rust/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/lib/emulebb-rust $(1)/usr/share/licenses/emulebb-rust
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/emulebb-rust $(1)/usr/lib/emulebb-rust/
	printf '%s\\n' '#!/bin/sh' 'exec /usr/lib/emulebb-rust/emulebb-rust "$$$$@"' > $(1)/usr/bin/emulebb-rust
	chmod 0755 $(1)/usr/bin/emulebb-rust
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/emulebb-rust-settings.toml $(1)/usr/lib/emulebb-rust/
	$(CP) $(PKG_BUILD_DIR)/webui $(1)/usr/lib/emulebb-rust/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/LICENSE $(1)/usr/share/licenses/emulebb-rust/
	$(CP) $(PKG_BUILD_DIR)/licenses/. $(1)/usr/share/licenses/emulebb-rust/
endef

$(eval $(call BuildPackage,emulebb-rust))
""", encoding="utf-8", newline="\n")
    (folder / "candidate.json").write_text(json.dumps({
        "version": version, "status": "candidate", "architecture": arch,
        "source": manifest["source"], "inputAsset": asset.name, "inputSha256": digest,
    }, indent=2) + "\n", encoding="utf-8")
    return folder


def record_musl_recipe_package(package: Path, release_dir: Path, version: str, arch: str, lane: str) -> Path:
    """Record a native candidate and the source hashes required after installation."""
    suffix = {"arch": "arch.pkg.tar.zst", "alpine": "alpine.apk"}[lane]
    if package.name != f"emulebb-rust-v{version}-linux-{arch}-{suffix}" or not package.is_file():
        raise ValueError("Missing native package for the selected recipe, version, and architecture.")
    asset_arch = {"x86_64": "amd64", "aarch64": "arm64"}[arch]
    asset, source = _verified_asset(release_dir, version, f"linux-{asset_arch}-musl.tar.zst")
    if (source.get("schema") != "emulebb.rust.package/2" or source.get("sourceDirty") is not False
            or source.get("libc") != "musl" or source.get("target") != f"{arch}-unknown-linux-musl"):
        raise ValueError("Native recipe must derive from a clean, matching musl payload.")
    sbom = source.get("sbom")
    if (sbom != f"{asset.name.removesuffix('.tar.zst')}.sbom.spdx.json"
            or not (release_dir / sbom).is_file() or _sha256(release_dir / sbom) != source.get("sbomSha256")):
        raise ValueError("Missing or changed static musl payload SBOM.")

    files = {"usr/bin/emulebb-rust": hashlib.sha256(_MUSL_RECIPE_LAUNCHER.encode()).hexdigest()}
    for member, digest in source["files"].items():
        if not member.startswith("emulebb-rust/"):
            raise ValueError("Unexpected path in static musl payload manifest.")
        relative = member.removeprefix("emulebb-rust/")
        if relative in ("emulebb-rust", "emulebb-rust-settings.toml") or relative.startswith("webui/"):
            installed = f"usr/lib/emulebb-rust/{relative}"
        elif relative == "LICENSE" or relative.startswith("licenses/"):
            installed = f"usr/share/licenses/emulebb-rust/{relative.removeprefix('licenses/')}"
        else:
            continue
        if (any(part in {"", ".", ".."} for part in installed.split("/")) or "\\" in installed
                or installed in files or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
            raise ValueError("Invalid file inventory in static musl payload manifest.")
        files[installed] = digest
    required = {"usr/lib/emulebb-rust/emulebb-rust", "usr/lib/emulebb-rust/emulebb-rust-settings.toml",
                "usr/lib/emulebb-rust/webui/index.html", "usr/share/licenses/emulebb-rust/LICENSE"}
    if not required.issubset(files) or not any(name.startswith("usr/lib/emulebb-rust/webui/assets/") for name in files):
        raise ValueError("Static musl payload has an incomplete daemon, license, or WebUI inventory.")

    source_manifest = asset.with_name(asset.name + ".manifest.json")
    shutil.copy2(source_manifest, package.parent / source_manifest.name)
    shutil.copy2(release_dir / sbom, package.parent / sbom)
    candidate = {**source, "asset": package.name, "sha256": _sha256(package), "status": "candidate",
                 "format": lane, "files": files, "runtimeDependencies": ["ca-certificates"],
                 "derivedFrom": {"asset": asset.name, "sha256": source["sha256"],
                                 "manifestSha256": _sha256(source_manifest)}}
    destination = package.with_name(package.name + ".manifest.json")
    destination.write_text(json.dumps(candidate, indent=2) + "\n", encoding="utf-8")
    return destination


def _sha512(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha512").hexdigest()


def prepare_nas_template(output: Path, version: str, image: str) -> Path:
    """Stage a digest-pinned Compose template for appliance qualification."""
    if not re.fullmatch(r"ghcr\.io/emulebb/emulebb-rust@sha256:[0-9a-f]{64}", image):
        raise ValueError("NAS candidates require the immutable eMuleBB Rust OCI image digest.")
    folder = _candidate_directory(output, version, "nas")
    compose = {"services": {"emulebb-rust": {
        "image": image, "ports": ["127.0.0.1:20017:20017/tcp", "20019:20019/tcp", "20020:20020/udp"],
        "environment": {"PUID": "${EMULEBB_PUID:?set the NAS user ID}",
                        "PGID": "${EMULEBB_PGID:?set the NAS group ID}"},
        "volumes": ["${EMULEBB_CONFIG_DIR:?set the persistent configuration directory}:/config",
                    "${EMULEBB_DATA_DIR:?set the persistent transfer directory}:/data"],
    }}}
    (folder / "compose.yaml").write_text(
        yaml.safe_dump(compose, sort_keys=False), encoding="utf-8", newline="\n",
    )
    share = {"services": {"emulebb-rust": {"volumes": [
        "${EMULEBB_SHARED_DIR:?set the existing shared library directory}:/shared:ro",
    ]}}}
    (folder / "compose.read-only-share.yaml").write_text(
        yaml.safe_dump(share, sort_keys=False), encoding="utf-8", newline="\n",
    )
    (folder / "candidate.json").write_text(json.dumps({
        "version": version, "image": image, "status": "candidate", "applianceQualification": "pending",
    }, indent=2) + "\n", encoding="utf-8")
    return folder


def _homebrew_cask(folder: Path, version: str, payloads: list[dict]) -> None:
    from .release import matches_rust_nightly

    intel, arm = payloads
    token = "emulebb-rust-nightly" if matches_rust_nightly(version) else "emulebb-rust"
    (folder / f"{token}.rb").write_text(f'''cask "{token}" do
  arch arm: "arm64", intel: "x64"

  version "{version}"
  sha256 arm: "{arm["sha256"]}",
         intel: "{intel["sha256"]}"

  url "{RELEASES}/download/rust-v#{{version}}/emulebb-rust-v#{{version}}-macos-#{{arch}}.dmg"
  name "eMuleBB Rust"
  desc "Headless eD2K and Kad client with a browser console"
  homepage "{PRODUCT_HOMEPAGE}"

  app "eMuleBB Rust.app"
end
''', encoding="utf-8", newline="\n")


def _aur_recipe(folder: Path, version: str, payloads: list[dict]) -> None:
    package = "emulebb-rust-bin"
    fields = {
        "pkgdesc": "Headless eD2K and Kad client with a browser console",
        "pkgver": version.replace("-", "."),
        "pkgrel": "1",
        "url": PRODUCT_HOMEPAGE,
        "arch": tuple(row["architecture"] for row in payloads),
        "license": ("GPL-2.0-only",),
        "depends": ("ca-certificates",),
        "provides": ("emulebb-rust",),
        "conflicts": ("emulebb-rust",),
        "options": ("!strip",),
    }
    for row in payloads:
        fields[f"source_{row['architecture']}"] = (row["url"],)
        fields[f"sha256sums_{row['architecture']}"] = (row["sha256"],)

    recipe = [f"pkgname={package}"]
    srcinfo = [f"pkgbase = {package}"]
    for key, field in fields.items():
        if isinstance(field, str):
            recipe.append(f"{key}={shlex.quote(field)}")
            srcinfo.append(f"\t{key} = {field}")
        else:
            recipe.append(f"{key}=({' '.join(shlex.quote(value) for value in field)})")
            srcinfo.extend(f"\t{key} = {value}" for value in field)
    # One metadata table keeps the reviewable .SRCINFO and PKGBUILD in sync.
    (folder / "PKGBUILD").write_text("\n".join(recipe) + "\n\n" + _MUSL_PACKAGE_RECIPE,
                                    encoding="utf-8", newline="\n")
    (folder / ".SRCINFO").write_text("\n".join([*srcinfo, "", f"pkgname = {package}", ""]),
                                    encoding="utf-8", newline="\n")


def prepare_release_distribution(
    output: Path, release_dir: Path, candidate_sha256: str, lane: str, architecture: str | None,
    *, rust_repo: Path | None = None,
) -> Path:
    """Stage one optional lane from a verified Nightly or Beta 3 assembly."""
    from .release_candidate import CANDIDATE_FORMAT_VERSION
    from .release import STABLE_VERSION_PATTERN, _is_release_version, matches_rust_nightly

    release_dir = release_dir.resolve(strict=True)
    manifests = list(release_dir.glob("emulebb-rust-v*-candidate-manifest.json"))
    if len(manifests) != 1:
        raise ValueError("Select a release assembly with exactly one candidate manifest.")
    candidate_bytes = manifests[0].read_bytes()
    if hashlib.sha256(candidate_bytes).hexdigest() != candidate_sha256:
        raise ValueError("Candidate manifest differs from the selected SHA-256.")
    candidate = json.loads(candidate_bytes)
    version = candidate["releaseVersion"]
    source = candidate["source"]["emulebbRust"]
    channel = candidate["channel"]
    nightlies = channel == "nightly" and matches_rust_nightly(version, source=source)
    stable = (channel == "stable" and STABLE_VERSION_PATTERN.fullmatch(version) is not None
              and candidate.get("platformProfile") == "full")
    beta3 = channel == "candidate" and re.fullmatch(r"\d+\.\d+\.\d+-beta\.3", version) is not None
    if (
        candidate["formatVersion"] != CANDIDATE_FORMAT_VERSION
        or not (nightlies or stable or beta3)
        or not _is_release_version(version)
        or not re.fullmatch(r"[0-9a-f]{40}", source)
        or manifests[0].name != f"emulebb-rust-v{version}-candidate-manifest.json"
    ):
        raise ValueError("Select a source-bound Nightly, full stable release or unpublished Beta 3 candidate.")

    stem = f"emulebb-rust-v{version}"
    inventory = {record["name"]: record for record in candidate["artifacts"]}

    def verified_member(name: str) -> Path:
        path = release_dir / name
        record = inventory.get(name)
        if (
            Path(name).name != name or path.is_symlink() or not path.is_file() or record is None
            or record["sizeBytes"] != path.stat().st_size or record["sha256"] != _sha256(path)
        ):
            raise ValueError(f"Candidate inventory does not match {name}.")
        return path

    catalog_payloads = []
    if lane in {"homebrew", "aur"} and architecture is None:
        if len(inventory) != len(candidate["artifacts"]):
            raise ValueError("Catalog candidate inventory repeats an asset name.")
        targets = (("x64", "macos-x64", ".dmg"), ("arm64", "macos-arm64", ".dmg")) if lane == "homebrew" else (
            ("x86_64", "linux-amd64-musl", ".tar.zst"), ("aarch64", "linux-arm64-musl", ".tar.zst"),
        )
        for cpu, target_platform, extension in targets:
            suffix = target_platform + extension
            asset = verified_member(f"{stem}-{suffix}")
            manifest_path = verified_member(asset.name + ".manifest.json")
            _, metadata = _verified_asset(release_dir, version, suffix)
            sbom_name = f"{asset.name.removesuffix('.tar.zst')}.sbom.spdx.json"
            if (metadata.get("schema") != "emulebb.rust.package/2" or metadata.get("sourceDirty") is not False
                    or metadata.get("platform") != target_platform
                    or metadata["source"]["emulebbRust"]["commit"] != source):
                raise ValueError(f"Catalog payload has the wrong source or platform: {asset.name}.")
            if metadata.get("sbom") != sbom_name or _sha256(verified_member(sbom_name)) != metadata.get("sbomSha256"):
                raise ValueError(f"Catalog payload SBOM differs from its package manifest: {asset.name}.")
            row = {"architecture": cpu, "asset": asset.name, "sha256": metadata["sha256"],
                   "url": f"{RELEASES}/download/rust-v{version}/{asset.name}",
                   "manifest": manifest_path.name, "manifestSha256": _sha256(manifest_path),
                   "sbom": sbom_name, "sbomSha256": metadata["sbomSha256"]}
            if lane == "aur":
                files = metadata.get("files", {})
                required = {f"emulebb-rust/{name}" for name in (
                    "emulebb-rust", "LICENSE", "emulebb-rust-settings.toml", "webui/index.html",
                )}
                if (metadata.get("libc") != "musl" or metadata.get("target") != f"{cpu}-unknown-linux-musl"
                        or not isinstance(files, dict) or not required.issubset(files)
                        or not any(name.startswith("emulebb-rust/webui/assets/") for name in files)
                        or not any(name.startswith("emulebb-rust/licenses/") for name in files)):
                    raise ValueError(f"AUR needs the matching static daemon, WebUI and licenses: {asset.name}.")
            else:
                if any(type(metadata.get(key)) is not bool for key in ("signed", "notarized")):
                    raise ValueError(f"Homebrew needs explicit signing and notarization metadata: {asset.name}.")
                row.update(signed=metadata["signed"], notarized=metadata["notarized"])
            catalog_payloads.append(row)
        folder = _candidate_directory(output, version, lane)
        (_homebrew_cask if lane == "homebrew" else _aur_recipe)(folder, version, catalog_payloads)
    elif lane == "fedora" and architecture in {"x86_64", "aarch64"}:
        deb_arch = {"x86_64": "amd64", "aarch64": "arm64"}[architecture]
        suffix = f"linux-{deb_arch}.deb"
        verified_member(f"{stem}-{suffix}")
        verified_member(f"{stem}-{suffix}.manifest.json")
        _, metadata = _verified_asset(release_dir, version, suffix)
        verified_member(metadata["sbom"])
        if metadata["source"]["emulebbRust"]["commit"] != source:
            raise ValueError("Fedora payload belongs to another Rust source revision.")
        folder = prepare_fedora_candidate(output, release_dir, version, architecture)
    elif lane == "scoop" and architecture is None:
        for arch in ARCHITECTURES:
            verified_member(f"{stem}-windows-{arch}.zip")
            verified_member(f"{stem}-windows-{arch}.zip.manifest.json")
        payloads = _windows_payloads(release_dir, version)
        if any(payload["source"] != source for payload in payloads):
            raise ValueError("Scoop payload belongs to another Rust source revision.")
        folder = _candidate_directory(output, version, lane)
        _scoop(folder / "scoop", version, payloads)
        (folder / "scoop/emulebb-rust.json").rename(folder / f"{stem}-scoop.json")
        (folder / "scoop").rmdir()
    elif lane == "nas" and architecture is None:
        alpine = candidate["images"]["alpine"]
        if set(alpine["platforms"]) != {"linux/amd64", "linux/arm64"}:
            raise ValueError("NAS needs verified Alpine amd64 and arm64 image evidence.")
        image = f"ghcr.io/emulebb/emulebb-rust@{alpine['ociManifestDigest']}"
        folder = prepare_nas_template(output, version, image)
        with zipfile.ZipFile(folder / f"{stem}-nas-compose.zip", "x", zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr("compose.yaml", (folder / "compose.yaml").read_bytes())
            bundle.writestr("compose.read-only-share.yaml", (folder / "compose.read-only-share.yaml").read_bytes())
            bundle.writestr("README.md", """# eMuleBB Rust on a NAS

Use Docker with Compose on an amd64 or arm64 Linux host. Set
`EMULEBB_PUID` and `EMULEBB_PGID` to the non-root owner of your persistent
configuration and data directories. Set `EMULEBB_CONFIG_DIR` and
`EMULEBB_DATA_DIR` to those host paths and keep them across restarts.

Run `docker compose up -d` to start the pinned image. The authenticated
WebUI is published on localhost port 20017. Use an SSH tunnel for
remote access. TCP 20019 and UDP 20020 serve eD2K and Kad.

To share an existing read-only library, also set `EMULEBB_SHARED_DIR` and
run `docker compose -f compose.yaml -f compose.read-only-share.yaml up -d`.
Add `/shared` as a shared root in the WebUI.

Use the same Compose files for `docker compose down`. Back up configuration
and data before replacing the image. Use a matching binary and profile
for rollback.
""")
        (folder / "compose.yaml").unlink()
        (folder / "compose.read-only-share.yaml").unlink()
        (folder / "candidate.json").unlink()
    elif lane in {"compose", "gluetun"} and architecture is None:
        from .release_candidate import _checked_checkout

        if rust_repo is None:
            raise ValueError("Compose staging requires the exact Rust source checkout.")
        checkout = _checked_checkout(rust_repo, source, "Compose source")
        debian = candidate["images"]["debian"]
        index_file = verified_member(f"{stem}-debian-multiarch.oci.digest")
        index = index_file.read_text(encoding="ascii").strip()
        if (not re.fullmatch(r"sha256:[0-9a-f]{64}", index) or index != debian["ociManifestDigest"]
                or set(debian["platforms"]) != {"linux/amd64", "linux/arm64"}):
            raise ValueError("Compose staging needs the verified Debian index for amd64 and arm64.")
        source_dir = checkout / "packaging" / "docker"
        template_name = "compose.example.yaml" if lane == "compose" else "compose.gluetun.example.yaml"
        suffix = "compose" if lane == "compose" else "gluetun-compose"
        image = f"ghcr.io/emulebb/emulebb-rust@{index}"
        folder = _candidate_directory(output, version, lane)
        with zipfile.ZipFile(folder / f"{stem}-{suffix}.zip", "x") as bundle:
            for name, content in (
                (template_name, (source_dir / template_name).read_bytes()),
                ("SETUP.md", (source_dir / "SETUP.md").read_bytes()),
                (".env", f"EMULEBB_IMAGE={image}\n".encode("ascii")),
            ):
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                bundle.writestr(entry, content, compress_type=zipfile.ZIP_DEFLATED)
    else:
        raise ValueError("Select homebrew, aur, scoop, nas, compose, gluetun, or Fedora with its native architecture.")

    assets = [{"name": path.name, "sha256": _sha256(path), "sizeBytes": path.stat().st_size}
              for path in sorted(folder.iterdir())]
    (folder / "distribution.json").write_text(json.dumps({
        "version": version, "lane": lane, "architecture": architecture, "status": "candidate",
        "candidateSha256": candidate_sha256, "sourceSha": source, "artifacts": assets,
        **({"payloads": catalog_payloads} if catalog_payloads else {}),
    }, indent=2) + "\n", encoding="utf-8", newline="\n")
    return folder


def verify_apk_reproduction(unsigned: Path, upstream: Path, report_dir: Path,
                            *, expected_sha256: str) -> Path:
    """Copy the upstream signatures onto an unsigned rebuild and compare exact APK bytes."""
    digest = _sha256(upstream)
    if digest != expected_sha256:
        raise ValueError("The upstream APK does not match the expected release SHA-256.")
    copier = shutil.which("apksigcopier")
    if copier is None:
        raise RuntimeError("Install apksigcopier to verify the F-Droid build candidate.")
    report_dir.mkdir(parents=True, exist_ok=False)
    reconstructed = report_dir / "reconstructed.apk"
    subprocess.run([copier, "copy", str(upstream), str(unsigned), str(reconstructed)], check=True)
    if _sha256(reconstructed) != digest:
        raise RuntimeError("The rebuilt APK does not reproduce the upstream-signed APK byte for byte.")
    report = report_dir / "reproduction.json"
    report.write_text(json.dumps({"status": "passed", "signedSha256": digest,
                                  "unsignedSha256": _sha256(unsigned)}, indent=2) + "\n", encoding="utf-8")
    return report


_UNSIGNED_APK_SOURCES = {"emulebbBuild", "emulebbLibpcpnatpmp", "emulebbMiniupnp", "emulebbRust", "emulebbTooling"}
_UNSIGNED_APK_ISOLATION = {"cargoTarget": "fresh", "cargoHome": "fresh", "gradleUserHome": "fresh",
                           "gradleBuildCache": "disabled"}
_UNSIGNED_APK_NOTICE = "assets/licenses/libpcpnatpmp-COPYING"


def _unsigned_apk_receipt(apk: Path, receipt: Path) -> dict:
    from .android_apk import UNIVERSAL_API28_ABIS

    run_id = receipt.parent.name
    if receipt.name != "build.json" or apk.parent.name != run_id or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise ValueError("Each APK and its build.json must identify the same Builder run.")
    record = json.loads(receipt.read_text(encoding="utf-8"))
    if not isinstance(record, dict) or (record.get("schema"), record.get("status"), record.get("scope")) != (
            "emulebb.android.apk-build/1", "passed", "unsigned-reproduction-input"):
        raise ValueError("Expected a passed Builder receipt for an unsigned reproduction input.")
    source = record.get("source")
    if (not isinstance(source, dict) or set(source) != _UNSIGNED_APK_SOURCES
            or any(not isinstance(row, dict) or set(row) != {"branch", "commit", "remote"}
                   or not all(isinstance(value, str) and value for value in row.values())
                   or not re.fullmatch(r"[0-9a-f]{40}", row["commit"]) for row in source.values())):
        raise ValueError("Unsigned APK receipt is missing complete source identity.")
    version = record.get("versionCode")
    if type(version) is not int or version <= 0:
        raise ValueError("Unsigned APK receipt requires a positive integer version code.")
    isolation = record.get("reproducibility")
    if (not isinstance(isolation, dict) or set(isolation) != {"toolchainImage", *_UNSIGNED_APK_ISOLATION}
            or not isinstance(isolation["toolchainImage"], str) or not isolation["toolchainImage"]
            or any(isolation[key] != value for key, value in _UNSIGNED_APK_ISOLATION.items())):
        raise ValueError("Each unsigned APK requires a fresh Cargo and Gradle build receipt.")
    if record.get("unsignedSha256") != _sha256(apk):
        raise ValueError("Unsigned APK does not match its Builder receipt SHA-256.")
    native = record.get("native")
    if (not isinstance(native, dict) or set(native) != set(UNIVERSAL_API28_ABIS)
            or any(not isinstance(row, dict) or not isinstance(row.get("sha256"), str)
                   or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) for row in native.values())):
        raise ValueError("Unsigned APK receipt must identify all three universal JNI ABIs.")
    return record


def _unsigned_apk_inventory(apk: Path, record: dict) -> tuple[dict[str, str], dict[str, tuple]]:
    with zipfile.ZipFile(apk) as package:
        members = package.infolist()
        names = {entry.filename for entry in members}
        if len(names) != len(members):
            raise ValueError("Unsigned APK contains duplicate ZIP member names.")
        expected_jni = {f"lib/{abi}/libemulebb_android.so": evidence["sha256"]
                        for abi, evidence in record["native"].items()}
        actual_jni = {name for name in names if name.startswith("lib/") and name.endswith("/libemulebb_android.so")}
        if actual_jni != set(expected_jni) or _UNSIGNED_APK_NOTICE not in names:
            raise ValueError("Unsigned APK has a missing or unexpected Rust JNI slice or a missing dependency notice.")
        digests = {}
        metadata = {}
        for entry in members:
            name = entry.filename
            with package.open(entry) as stream:
                digests[name] = hashlib.file_digest(stream, "sha256").hexdigest()
            metadata[name] = (entry.file_size, entry.compress_type, entry.compress_size, entry.date_time,
                              entry.flag_bits, entry.extra, entry.header_offset, entry.external_attr,
                              entry.internal_attr, entry.create_system, entry.comment)
        for name, expected_digest in expected_jni.items():
            if digests[name] != expected_digest:
                raise ValueError(f"Packaged Rust JNI does not match the Builder receipt: {name}")
    return digests, metadata


def _first_different_byte(first: Path, second: Path) -> int | None:
    offset = 0
    with first.open("rb") as left, second.open("rb") as right:
        while True:
            previous, current = left.read(1024 * 1024), right.read(1024 * 1024)
            if previous != current:
                return offset + next((i for i, (a, b) in enumerate(zip(previous, current)) if a != b),
                                     min(len(previous), len(current)))
            if not previous:
                return None
            offset += len(previous)


def compare_unsigned_apk_reproduction(unsigned: Path, unsigned_receipt: Path, compared: Path,
                                      compared_receipt: Path, report_dir: Path) -> Path:
    """Verify two independently produced universal unsigned APKs and retain ZIP differences."""
    run_ids = [unsigned_receipt.parent.name, compared_receipt.parent.name]
    if run_ids[0] == run_ids[1] or unsigned.samefile(compared) or unsigned_receipt.samefile(compared_receipt):
        raise ValueError("Independent APK comparison requires two distinct Builder runs and files.")
    first = _unsigned_apk_receipt(unsigned, unsigned_receipt)
    second = _unsigned_apk_receipt(compared, compared_receipt)
    if first["source"] != second["source"] or first["versionCode"] != second["versionCode"]:
        raise ValueError("Unsigned APK comparison requires the same complete source identity and version code.")
    if first["reproducibility"] != second["reproducibility"]:
        raise ValueError("Unsigned APK comparison requires the same recorded build environment.")
    first_entries, first_metadata = _unsigned_apk_inventory(unsigned, first)
    second_entries, second_metadata = _unsigned_apk_inventory(compared, second)
    identical = first["unsignedSha256"] == second["unsignedSha256"]
    report_dir.mkdir(parents=True, exist_ok=False)
    report = report_dir / "unsigned-reproduction.json"
    report.write_text(json.dumps({
        "schema": "emulebb.android.unsigned-reproduction/1",
        "status": "passed" if identical else "failed",
        "isolatedRunIds": run_ids,
        "versionCode": first["versionCode"],
        "sourceCommits": {name: evidence["commit"] for name, evidence in first["source"].items()},
        "buildIsolation": first["reproducibility"],
        "apks": [{"sha256": receipt["unsignedSha256"], "sizeBytes": apk.stat().st_size, "entryCount": len(entries)}
                 for receipt, apk, entries in ((first, unsigned, first_entries), (second, compared, second_entries))],
        "byteIdentical": identical,
        "firstDifferentByte": None if identical else _first_different_byte(unsigned, compared),
        "sameEntryOrder": list(first_entries) == list(second_entries),
        "payloadDifferences": [name for name in sorted(first_entries.keys() | second_entries.keys())
                               if first_entries.get(name) != second_entries.get(name)],
        "entryMetadataDifferences": [name for name in sorted(first_metadata.keys() & second_metadata.keys())
                                     if first_metadata[name] != second_metadata[name]
                                     and first_entries[name] == second_entries[name]],
    }, indent=2) + "\n", encoding="utf-8", newline="\n")
    if not identical:
        raise RuntimeError(f"The independent unsigned APKs differ. See {report}.")
    return report
