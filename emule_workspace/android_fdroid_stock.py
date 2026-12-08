"""Rehearse the Android recipe with a real disposable stock F-Droid VM."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

import yaml

from .android_apk import APPLICATION_ID
from .android_fdroid_debian import _scanner_build_tools, _verify_dex_reader
from .android_inputs import tool_inputs
from .release import _sha256


VAGRANTFILE = """\
Vagrant.configure("2") do |config|
  config.vm.box = "buildserver"
  config.vm.synced_folder ".", "/vagrant", disabled: true
  config.vm.provider :libvirt do |libvirt|
    libvirt.driver = "kvm"
    libvirt.cpus = 4
    libvirt.memory = 8192
  end
  config.vm.provision "file", source: ENV.fetch("FDROID_RUNTIME_BUNDLE"),
    destination: "/var/tmp/emulebb-runtime.tar.gz"
  config.vm.provision "file", source: ENV.fetch("FDROID_RUNTIME_CACHE"),
    destination: "/var/tmp/emulebb-android-inputs"
  config.vm.provision "shell", path: File.join(__dir__, "provision-emulebb.sh"),
    env: ENV.select { |name, _| name.start_with?("FDROID_GUEST_") }
end
"""

PROVISION = r"""#!/bin/bash
set -euo pipefail
guest_home=$(getent passwd vagrant | cut -d: -f6)
runtime=/var/tmp/emulebb-runtime.tar.gz
tool_cache=/var/tmp/emulebb-android-inputs
test -d "$guest_home"
install -d -o vagrant -g vagrant -m 0700 /var/tmp/emulebb-fdroid
printf '%s  %s\n' "$FDROID_GUEST_BUNDLE_SHA" "$runtime" | sha256sum -c -
tar -xzf "$runtime" -C / --no-same-owner
rm "$runtime"
test -f "$tool_cache/verified-inputs.json"
printf 'sdk_path: "%s"\n' "$FDROID_GUEST_SCANNER_SDK" > "$guest_home/config.yml"
chown vagrant:vagrant "$guest_home/config.yml"
{
  printf 'export FDROID_EMULEBB_PYTHON=%q\n' "$FDROID_GUEST_PYTHON"
  printf 'export FDROID_EMULEBB_RUST_TOOLCHAIN=%q\n' "$FDROID_GUEST_RUST"
  printf 'export FDROID_EMULEBB_ANDROID_CACHE=%q\n' "$tool_cache"
  printf 'export PATH=%q:$PATH\n' "$FDROID_GUEST_NODE_BIN"
  printf 'export TMPDIR=/var/tmp/emulebb-fdroid\n'
} > /etc/profile.d/emulebb-fdroid.sh
chmod 0644 /etc/profile.d/emulebb-fdroid.sh
sudo -u vagrant -H bash --login -c '
  set -eu
  . /etc/os-release
  test "$ID:$VERSION_ID" = debian:13
  test "$(uname -m)" = x86_64
  test "$(command -v python3)" = /usr/bin/python3
  test "$("$FDROID_EMULEBB_PYTHON" -c "import click, platform, pydantic; print(platform.python_version())")" = "$1"
  test "$(node --version)" = "v$2"
  test "$(npm --version)" = "$3"
  test "$("$FDROID_EMULEBB_RUST_TOOLCHAIN/bin/rustc" --version | cut -d" " -f2)" = "$4"
  for target in aarch64-linux-android armv7-linux-androideabi x86_64-linux-android; do
    test -d "$FDROID_EMULEBB_RUST_TOOLCHAIN/lib/rustlib/$target/lib"
  done
  test -x "$5"
' verify "$FDROID_GUEST_PYTHON_VERSION" "$FDROID_GUEST_NODE_VERSION" "$FDROID_GUEST_NPM_VERSION" \
  "$FDROID_GUEST_RUST_VERSION" "$FDROID_GUEST_SCANNER_DEXDUMP"
test "$(cat "$guest_home/buildserverid")" = "$FDROID_GUEST_BUILD_SERVER_SHA"
printf 'Verified stock F-Droid buildserver %s\n' "$FDROID_GUEST_BUILD_SERVER_SHA"
"""


def _activate_recipe(recipe: Path, project: Path) -> None:
    app = f"{APPLICATION_ID}.yml"
    metadata = yaml.safe_load((recipe / "metadata" / app).read_bytes())
    build, = metadata["Builds"]
    if not build.get("disable") or "binary" in build or "Binaries" in metadata or "AllowedAPKSigningKeys" in metadata:
        raise ValueError("Expected the disabled unsigned F-Droid source recipe")
    del build["disable"]
    (project / "metadata").mkdir(parents=True)
    (project / "metadata" / app).write_text(yaml.safe_dump(metadata), encoding="utf-8")
    shutil.copytree(recipe / "srclibs", project / "srclibs")


def _stage_vm(project: Path, work: Path, cache: Path, rust: Path, scanner_sdk: Path, tools: dict) -> dict:
    builder = project / "builder"
    builder.mkdir()
    (builder / "Vagrantfile").write_text(VAGRANTFILE, encoding="utf-8")
    (builder / "provision-emulebb.sh").write_text(PROVISION, encoding="utf-8")
    python_prefix = Path(sys.base_prefix).resolve(strict=True)
    node = Path(subprocess.check_output(["node", "-p", "process.execPath"], text=True, timeout=30).strip())
    node_prefix = node.parent.parent.resolve(strict=True)
    if Path(shutil.which("npm") or "").parent != node.parent:
        raise ValueError("Stock F-Droid requires npm under the selected Node installation")
    bundle = work / "guest-runtime.tar.gz"
    # Preserving the installed prefix preserves Python and npm launchers and their links.
    roots = (python_prefix, node_prefix, rust, scanner_sdk)
    subprocess.run(["tar", "-czf", str(bundle), "-C", "/", *(str(path.relative_to("/")) for path in roots)],
                   check=True, timeout=1200)
    dexdump, = scanner_sdk.glob("sdk/build-tools/*/dexdump")
    return {
        "FDROID_RUNTIME_BUNDLE": str(bundle), "FDROID_RUNTIME_CACHE": str(cache),
        "FDROID_GUEST_BUNDLE_SHA": _sha256(bundle), "FDROID_GUEST_PYTHON": sys.executable,
        "FDROID_GUEST_NODE_BIN": str(node.parent), "FDROID_GUEST_RUST": str(rust),
        "FDROID_GUEST_SCANNER_SDK": str(scanner_sdk / "sdk"), "FDROID_GUEST_SCANNER_DEXDUMP": str(dexdump),
        **{f"FDROID_GUEST_{name.upper()}_VERSION": value for name, value in tools.items()},
    }


def rehearse(
    *, work: Path, source: Path, version: str, version_code: int, rust_sha: str,
    recipe_builder: Path, builder_sha: str, fdroid_sha: str, tool_cache: Path, rust_toolchain: Path,
) -> Path:
    work, source, tool_cache, rust_toolchain = (path.resolve(strict=True) for path in (
        work, source, tool_cache, rust_toolchain,
    ))
    upstream = work / "fdroidserver"
    checked = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=upstream, text=True, timeout=30).strip()
    if checked != fdroid_sha or not (work / "vagrant/boxes/buildserver/0/libvirt/box.img").is_file():
        raise RuntimeError("Stock unsigned rehearsal requires the exact verified stock box on this runner")
    sdk = Path(os.environ["ANDROID_HOME"]).resolve(strict=True)
    if not (sdk / "build-tools").is_dir():
        raise RuntimeError("Stock F-Droid controller requires its own installed Android SDK")
    evidence = work / "unsigned-evidence"
    evidence.mkdir(exist_ok=True)
    # WHY: Pin the metadata and APK source recipe independently of the stock
    # VM controller, which can change without changing the published APK build.
    path = subprocess.check_output([
        sys.executable, "-B", "-m", "emule_workspace.fdroid_preparation",
        "--output", str(evidence), "--source", str(source), "--version", version,
        "--version-code", str(version_code), "--rust-sha", rust_sha, "--builder-sha", builder_sha,
    ], cwd=recipe_builder.resolve(strict=True), text=True, timeout=120)
    recipe = Path(path.strip()).resolve(strict=True)
    if not recipe.is_relative_to(evidence):
        raise RuntimeError("The stock APK recipe must stay inside the evidence directory")
    receipt = recipe / "recipe.json"
    recipe_input = json.loads(receipt.read_bytes())
    if recipe_input["androidToolInputs"] != tool_inputs():
        raise RuntimeError("The stock scanner does not support the selected recipe's Android tool inputs")
    project = work / "fdroiddata"
    _activate_recipe(recipe, project)
    (project / "config.yml").write_text(yaml.safe_dump({"sdk_path": str(sdk)}), encoding="utf-8")
    scanner_sdk = work / "scanner-tools"
    scanner = _scanner_build_tools(tool_cache, scanner_sdk)
    guest = _stage_vm(project, work, tool_cache, rust_toolchain, scanner_sdk, recipe_input["tools"])
    guest["FDROID_GUEST_BUILD_SERVER_SHA"] = fdroid_sha
    command = [str(upstream / "fdroid"), "build", "--server", "--test", "--scan-binary", "--stop", "--verbose",
               f"{APPLICATION_ID}:{version_code}"]
    env = {
        **os.environ, **guest, "PATH": f"{work / 'venv/bin'}:/usr/bin:/bin", "LC_ALL": "C.UTF-8",
        "VAGRANT_DEFAULT_PROVIDER": "libvirt", "VAGRANT_HOME": str(work / "vagrant"),
    }
    log = evidence / "fdroid-build.log"
    with log.open("xb") as stream:
        subprocess.run(["sg", "libvirt", "-c", shlex.join(command)], cwd=project, env=env, stdout=stream,
                       stderr=subprocess.STDOUT, check=True, timeout=6600)
    messages = log.read_text(encoding="utf-8", errors="replace")
    if any(marker not in messages for marker in (
        "Scanning source for common problems", "Scanning APK with dexdump", "Retrieving build output",
    )):
        raise RuntimeError("Stock F-Droid did not report both scans and retrieve the guest output")
    name = f"{APPLICATION_ID}_{version_code}"
    apk = project / "tmp" / f"{name}.apk"
    source_archive = project / "tmp" / f"{name}_src.tar.gz"
    digest = _sha256(apk)
    source_digest = _sha256(source_archive)
    _verify_dex_reader(apk, scanner / "dexdump", work)
    retained = evidence / apk.name
    shutil.copyfile(apk, retained)
    if _sha256(retained) != digest:
        raise RuntimeError("Retained stock F-Droid APK differs from the verified guest output")
    (evidence / "rehearsal.json").write_text(json.dumps({
        "schema": "emulebb.android.fdroid-stock-unsigned/1", "status": "passed",
        "scope": "debian-13-stock-libvirt-buildserver", "upstreamCommit": fdroid_sha,
        "version": version, "versionCode": version_code, "recipeSha256": _sha256(receipt),
        "sourceCommits": recipe_input["sourceCommits"],
        "sourceSha": rust_sha, "builderSha": builder_sha,
        "sourceScan": "passed", "binaryScan": "passed", "unsignedSha256": digest,
        "sourceArchiveSha256": source_digest, "publicationEligible": False,
    }, indent=2) + "\n", encoding="utf-8")
    return retained


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "source", "recipe-builder", "tool-cache", "rust-toolchain"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("version", "rust-sha", "builder-sha", "fdroid-sha"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--version-code", type=int, required=True)
    print(rehearse(**vars(parser.parse_args())))


if __name__ == "__main__":
    main()
