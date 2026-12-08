"""Run the disabled APK recipe through fdroidserver in Debian 13 OCI."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from zipfile import ZipFile

import yaml

from .android_apk import APPLICATION_ID
from .android_fdroid import RECIPE_APK, SOURCE_LIBRARIES
from .android_inputs import tool_inputs
from .android_install import _install_inputs, installation_layout
from .android_native_apk import BUILDER, _source
from .fdroid_preparation import prepare_fdroid_source_recipe
from .release import _sha256

FDROID_VERSION = "2.4.2-1"
FDROID_BUILD = ("/usr/bin/fdroid", "build", "--test", "--scan-binary", "--no-refresh", "--stop")


def _activate_local_recipe(recipe: Path, run: Path, source: Path) -> None:
    """Activate a scratch copy referencing only the prepared Git repositories."""
    app_file = f"{APPLICATION_ID}.yml"
    metadata = yaml.safe_load((recipe / "metadata" / app_file).read_bytes())
    build, = metadata["Builds"]
    if not build.get("disable") or "binary" in build or "Binaries" in metadata or "AllowedAPKSigningKeys" in metadata:
        raise ValueError("Expected a disabled unsigned F-Droid source recipe")
    build.pop("disable")
    metadata["Repo"] = source.as_uri()
    (run / "metadata").mkdir(parents=True)
    (run / "metadata" / app_file).write_text(yaml.safe_dump(metadata), encoding="utf-8")
    (run / "srclibs").mkdir()
    for library, (_, checkout) in SOURCE_LIBRARIES.items():
        path = f"{library}.yml"
        definition = yaml.safe_load((recipe / "srclibs" / path).read_bytes())
        definition["Repo"] = BUILDER.with_name(checkout).as_uri()
        (run / "srclibs" / path).write_text(yaml.safe_dump(definition), encoding="utf-8")

    # fdroidserver 2.4.2 reads the metadata commit date before the first app checkout.
    timestamp = subprocess.check_output(
        ["git", "show", "-s", "--format=%cI", build["commit"]], cwd=source, text=True, timeout=30,
    ).strip()
    subprocess.run(["git", "init", "--quiet", str(run)], check=True, timeout=30)
    subprocess.run(["git", "add", "--", "metadata", "srclibs"], cwd=run, check=True, timeout=30)
    subprocess.run(
        ["git", "-c", "user.name=eMuleBB F-Droid rehearsal", "-c", "user.email=rehearsal@emulebb.org",
         "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Stage pinned F-Droid rehearsal metadata"],
        cwd=run, env={**os.environ, "GIT_AUTHOR_DATE": timestamp, "GIT_COMMITTER_DATE": timestamp},
        check=True, timeout=30,
    )


def _scanner_build_tools(cache: Path, destination: Path) -> Path:
    """Stage the same reviewed dexdump as the native APK toolchain."""
    reviewed = tool_inputs()
    role = "build-tools"
    selected = {**reviewed, "assets": {role: reviewed["assets"][role]}}
    layout = {role: installation_layout(reviewed)[role]}
    _install_inputs(selected, layout, cache, destination, "scanner-tool-inputs.json")
    return destination / layout[role][1]


def _verify_dex_reader(apk: Path, dexdump: Path, scratch: Path) -> None:
    # fdroidserver 2.4.2 parses dexdump output without checking its return code.
    with ZipFile(apk) as archive:
        dex = [name for name in archive.namelist() if re.fullmatch(r"classes\d*\.dex", name)]
        if not dex:
            raise RuntimeError("F-Droid APK has no root DEX files to scan")
        probe = scratch / "dexdump-probe.dex"
        for name in dex:
            with archive.open(name) as original, probe.open("wb") as selected:
                shutil.copyfileobj(original, selected)
            subprocess.run([str(dexdump), str(probe)], stdout=subprocess.DEVNULL, check=True, timeout=120)
        probe.unlink()


def rehearse(
    *, output: Path, source: Path, version: str, version_code: int,
    rust_sha: str, builder_sha: str, tool_cache: Path, rust_toolchain: Path,
) -> Path:
    os_release = platform.freedesktop_os_release()
    host = os_release.get("ID"), os_release.get("VERSION_ID"), platform.machine()
    if host != ("debian", "13", "x86_64") or os.getuid() == 0:
        raise RuntimeError("F-Droid OCI rehearsal requires unprivileged Debian 13 x86_64")
    fdroid_version = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Version}", "fdroidserver"], text=True, timeout=30,
    )
    if fdroid_version != FDROID_VERSION:
        raise RuntimeError(f"F-Droid OCI rehearsal requires Debian fdroidserver {FDROID_VERSION}")
    output, source, tool_cache, rust_toolchain = (path.resolve(strict=True) for path in (
        output, source, tool_cache, rust_toolchain,
    ))
    evidence = output / "fdroid-debian-evidence"
    evidence.mkdir()
    recipe = prepare_fdroid_source_recipe(
        evidence, source, version, version_code=version_code, rust_sha=rust_sha, builder_sha=builder_sha,
    )
    recipe_receipt = json.loads((recipe / "recipe.json").read_bytes())
    for material, checkout in SOURCE_LIBRARIES.values():
        _source(BUILDER.with_name(checkout), recipe_receipt["sourceCommits"][material])
    run = output / "fdroid-project"
    _activate_local_recipe(recipe, run, source)
    scanner_sdk = output / "fdroid-scanner-tools"
    tools = _scanner_build_tools(tool_cache, scanner_sdk)
    (run / "config.yml").write_text(
        yaml.safe_dump({"sdk_path": str(scanner_sdk / "sdk"), "apksigner": str(tools / "apksigner")}), encoding="utf-8",
    )
    env = {
        **os.environ, "LC_ALL": "C.UTF-8", "FDROID_EMULEBB_PYTHON": sys.executable,
        "FDROID_EMULEBB_ANDROID_CACHE": str(tool_cache), "FDROID_EMULEBB_RUST_TOOLCHAIN": str(rust_toolchain),
    }
    log = evidence / "fdroid-build.log"
    with log.open("xb") as stream:
        subprocess.run(
            [*FDROID_BUILD, f"{APPLICATION_ID}:{version_code}"], cwd=run, env=env, stdout=stream,
            stderr=subprocess.STDOUT, check=True, timeout=3600,
        )
    messages = log.read_text(encoding="utf-8", errors="replace")
    if any(marker not in messages for marker in ("Scanning source for common problems", "Scanning APK with dexdump")):
        raise RuntimeError("fdroidserver did not report both source and binary scans")
    apk = run / "tmp" / f"{APPLICATION_ID}_{version_code}.apk"
    digest = _sha256(apk)
    adapter_apk = run / "build" / APPLICATION_ID / "android" / RECIPE_APK
    if _sha256(adapter_apk) != digest:
        raise RuntimeError("fdroidserver APK differs from the verified adapter output")
    _verify_dex_reader(apk, tools / "dexdump", run)
    exported = evidence / apk.name
    shutil.copyfile(apk, exported)
    if _sha256(exported) != digest:
        raise RuntimeError("Retained F-Droid APK differs from the scanner output")
    (evidence / "rehearsal.json").write_text(json.dumps({
        "schema": "emulebb.android.fdroid-debian-rehearsal/1", "status": "passed",
        "scope": "debian-13-x86_64-oci", "fdroidBuildserver": "not-run", "publicationEligible": False,
        "fdroidDebianPackage": fdroid_version, "version": version, "versionCode": version_code,
        "sourceScan": "passed", "binaryScan": "passed", "unsignedSha256": digest,
        "recipeSha256": _sha256(recipe / "recipe.json"),
    }, indent=2) + "\n", encoding="utf-8")
    return exported


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for path in ("output", "source", "tool-cache", "rust-toolchain"):
        parser.add_argument(f"--{path}", type=Path, required=True)
    for name in ("version", "rust-sha", "builder-sha"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--version-code", type=int, required=True)
    print(rehearse(**vars(parser.parse_args())))


if __name__ == "__main__":
    main()
