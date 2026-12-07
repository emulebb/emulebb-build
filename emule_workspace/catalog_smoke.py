"""Bind a Homebrew-installed app to the public DMG and run the package lifecycle."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import re
import subprocess
import sys

from .rust_distribution import _mounted_dmg, _sha256


def smoke_homebrew_app(args: argparse.Namespace) -> dict:
    machine = {"x64": "x86_64", "arm64": "arm64"}[args.architecture]
    if (platform.system(), platform.machine()) != ("Darwin", machine):
        raise RuntimeError("Homebrew smoke requires native macOS on the selected CPU.")
    translated = subprocess.check_output(
        ["sysctl", "-in", "sysctl.proc_translated"], text=True, timeout=10,
    ).strip()
    if translated not in ("", "0"):
        raise RuntimeError("Homebrew smoke requires native execution outside Rosetta.")
    name = f"emulebb-rust-v{args.version}-macos-{args.architecture}.dmg"
    if (args.dmg.name != name or args.dmg.is_symlink() or not args.dmg.is_file()
            or _sha256(args.dmg) != args.dmg_sha256):
        raise ValueError("Homebrew smoke requires the exact selected thin DMG.")
    app = args.installed_app
    if app.name != "eMuleBB Rust.app" or app.is_symlink() or not app.is_dir():
        raise ValueError("Homebrew did not install the expected app bundle.")
    args.work.mkdir()
    with _mounted_dmg(args.dmg, args.work / "dmg") as original:
        # Compare content while preserving install-time metadata such as quarantine.
        subprocess.run(["diff", "-qr", str(original), str(app)], check=True, timeout=90)
    root = app / "Contents" / "MacOS"
    binary = root / "emulebb-rust"
    slices = subprocess.check_output(["lipo", "-archs", str(binary)], text=True, timeout=20).split()
    if slices != [machine]:
        raise RuntimeError("Homebrew app does not contain the exact expected native Mach-O slice.")

    sys.path.insert(0, str(args.harness.resolve(strict=True)))
    from emule_test_harness.build_provenance import require_clean_git_source
    from emule_test_harness.script_modules import load_script_module

    before = require_clean_git_source(args.harness, label="Homebrew smoke harness")
    if before.revision != args.harness_sha:
        raise RuntimeError("Homebrew smoke harness differs from the selected revision.")
    smoke = load_script_module("homebrew_package_smoke", "smoke-rust-release-package.py")
    identity = {"version": args.version, "channel": "nightly", "sourceRevision": args.source_sha,
                "platform": args.architecture, "build": "release"}
    lifecycle = smoke._smoke_basic_startup(binary, root / "webui", args.work, identity)
    if require_clean_git_source(args.harness, label="Homebrew smoke harness") != before:
        raise RuntimeError("Homebrew smoke harness changed during execution.")
    return {"asset": name, "assetSha256": args.dmg_sha256, "sourceSha": args.source_sha,
            "harnessSha": before.revision, "macOSVersion": platform.mac_ver()[0],
            "installedBundleMatchesDmg": True, "nativeSlice": machine, "lifecycle": lifecycle}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("harness", "dmg", "installed-app", "work"):
        parser.add_argument(f"--{option}", required=True, type=Path)
    parser.add_argument("--architecture", required=True, choices=("x64", "arm64"))
    for option in ("harness-sha", "source-sha", "dmg-sha256", "version"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    if (not re.fullmatch(r"[0-9a-f]{40}", args.source_sha)
            or not re.fullmatch(r"[0-9a-f]{40}", args.harness_sha)
            or not re.fullmatch(r"[0-9a-f]{64}", args.dmg_sha256)):
        parser.error("Select exact package, source and Harness digests.")
    print(json.dumps(smoke_homebrew_app(args), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
