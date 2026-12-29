"""Adapt the pinned unsigned APK build to F-Droid's raw APK output."""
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
import tempfile
import tomllib

from .android_install import install_inputs
from .android_native_apk import BUILDER, FDROID_ABIS, _source, build_native_apk, source_apk_channel
from .release import _sha256

RECIPE_APK = "fdroid-output/app-release-unsigned.apk"
SOURCE_LIBRARIES = {
    "EmulebbBuild": ("emulebbBuild", "emulebb-build"),
    "EmulebbMiniupnp": ("emulebbMiniupnp", "emulebb-miniupnp"),
    "EmulebbLibpcpnatpmp": ("emulebbLibpcpnatpmp", "emulebb-libpcpnatpmp"),
}


def fdroid_version_code(version: str) -> int:
    """F-Droid signs its own install lineage. Reserve three digits per minor and patch."""
    if re.fullmatch(r"(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,2})){2}", version, re.ASCII) is None:
        raise ValueError("F-Droid signing requires a stable X.Y.Z with minor and patch below 1000")
    major, minor, patch = map(int, version.split("."))
    code = major * 1_000_000 + minor * 1_000 + patch
    if not 1 <= code <= 2_100_000_000:
        raise ValueError("F-Droid versionCode must be between 1 and 2100000000")
    return code


def recipe_inputs(source: Path, rust_sha: str, builder_sha: str, version: str, version_code: int,
                  *, fdroid_signing: bool = False) -> tuple[dict, dict]:
    """Bind an exact recipe to the Android source and its reviewed build inputs."""
    if type(version_code) is not int or not 1 <= version_code <= 2_100_000_000:
        raise ValueError("F-Droid versionCode must be between 1 and 2100000000")
    if fdroid_signing and version_code != fdroid_version_code(version):
        raise ValueError("F-Droid versionCode must match its stable source version")
    _source(source, rust_sha)
    _source(BUILDER, builder_sha)
    source_apk_channel(source, version, rust_sha)
    webui_builder = source / "tools/build_webui.py"
    if not webui_builder.is_file() or '"--output-root"' not in webui_builder.read_text(encoding="utf-8"):
        raise ValueError("F-Droid requires Rust source with explicit external WebUI staging")
    ci = json.loads((source / "tools/ci-toolchain.json").read_bytes())
    rust_toolchain = tomllib.loads((source / "rust-toolchain.toml").read_text(encoding="utf-8"))
    tools = {name: ci[name] for name in ("python", "node", "npm")}
    tools["rust"] = rust_toolchain["toolchain"]["channel"]
    if any(not isinstance(value, str) or re.fullmatch(r"\d+\.\d+\.\d+", value) is None for value in tools.values()):
        raise ValueError("F-Droid requires exact toolchain versions")
    source_pins = {"emulebbRust": rust_sha, "emulebbBuild": builder_sha}
    for name, repo in SOURCE_LIBRARIES.values():
        if name == "emulebbBuild":
            continue
        pin = ci["inputs"][repo]
        if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{40}", pin) is None:
            raise ValueError(f"F-Droid requires an exact source pin for {repo}")
        source_pins[name] = pin
    return source_pins, tools


def build_recipe_apk(
    *, source: Path, rust_sha: str, miniupnp: Path, pcpnatpmp: Path, builder_sha: str,
    version: str, version_code: int, tool_cache: Path, rust_toolchain: Path, fdroid_signing: bool = False,
) -> Path:
    if platform.system() != "Linux" or platform.machine() != "x86_64" or os.getuid() == 0:
        raise RuntimeError("F-Droid APK production requires an unprivileged Linux x86_64 buildserver")
    source, miniupnp, pcpnatpmp = (path.resolve(strict=True) for path in (source, miniupnp, pcpnatpmp))
    tool_cache, rust_toolchain = (path.resolve(strict=True) for path in (tool_cache, rust_toolchain))
    pins, selected_tools = recipe_inputs(
        source, rust_sha, builder_sha, version, version_code, fdroid_signing=fdroid_signing,
    )
    if platform.python_version() != selected_tools["python"]:
        raise RuntimeError(f"F-Droid requires Python {selected_tools['python']} from the selected source")
    _source(miniupnp, pins["emulebbMiniupnp"])
    _source(pcpnatpmp, pins["emulebbLibpcpnatpmp"])
    apk = source / "android" / RECIPE_APK
    if (source / "android").resolve() != source / "android" or os.path.lexists(apk.parent):
        raise ValueError("F-Droid APK export requires a fresh output directory in the Android project")

    with tempfile.TemporaryDirectory(prefix="emulebb-fdroid-") as work:
        scratch = Path(work).resolve()
        protected = [source, miniupnp, pcpnatpmp, BUILDER.resolve(), tool_cache, rust_toolchain]
        managed = os.environ.get("EMULEBB_WORKSPACE_ROOT")
        if managed:
            protected.append(Path(managed).resolve(strict=True))
        if any(scratch.is_relative_to(path) for path in protected):
            raise ValueError("F-Droid temporary workspace must be outside source and tool directories")
        tools = scratch / "tools"
        install_inputs(tool_cache, tools)
        sdk, jdk = tools / "sdk", tools / "jdk"
        sdk_env = {
            **os.environ, "JAVA_HOME": str(jdk), "ANDROID_HOME": str(sdk), "ANDROID_SDK_ROOT": str(sdk),
            "ANDROID_USER_HOME": str(scratch / "android-home"),
            "PATH": f"{tools / 'bin'}:{jdk / 'bin'}:{os.environ.get('PATH', os.defpath)}",
        }
        subprocess.run([sys.executable, "-B", "-m", "emule_workspace.android_sdk", "--cache", str(tool_cache),
                        "--tools", str(tools)], cwd=BUILDER, env=sdk_env, check=True)
        build_output = scratch / "build"
        try:
            result = build_native_apk(
                rust=(source, rust_sha), builder_sha=builder_sha, miniupnp=(miniupnp, pins["emulebbMiniupnp"]),
                pcpnatpmp=(pcpnatpmp, pins["emulebbLibpcpnatpmp"]), tools=tools, tool_cache=tool_cache,
                rust_toolchain=rust_toolchain, release_version=version, version_code=version_code, output=build_output,
                fdroid_signing=fdroid_signing,
            )
        except subprocess.SubprocessError as error:
            # WHY: F-Droid only receives command output from its disposable guest.
            # Capture the last failed tool's output before removing the scratch directory.
            latest_log = max((build_output / "logs").glob("*.log"), key=lambda path: path.stat().st_mtime_ns,
                             default=None)
            if latest_log is not None:
                with latest_log.open("rb") as stream:
                    stream.seek(-min(latest_log.stat().st_size, 8192), os.SEEK_END)
                    tail = stream.read(8192).decode("utf-8", errors="replace").strip()
                if tail:
                    error.add_note(f"{latest_log.name} (last 8 KiB):\n{tail}")
            raise
        receipt = json.loads((result.parent / "build.json").read_bytes())
        digest = _sha256(result)
        if (receipt.get("schema") != "emulebb.android.native-source-build/1" or receipt.get("status") != "passed"
                or receipt.get("unsignedSha256") != digest or receipt.get("sourceCommits") != pins
                or receipt.get("version") != version or receipt.get("versionCode") != version_code
                or receipt.get("publicationEligible") is not False
                or (fdroid_signing and tuple(receipt.get("native", {})) != FDROID_ABIS)):
            raise RuntimeError("F-Droid unsigned APK differs from the exact native source build receipt")
        apk.parent.mkdir()
        shutil.copyfile(result, apk)
        if _sha256(apk) != digest:
            raise RuntimeError("F-Droid APK export changed the verified bytes")
    return apk


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for path in ("source", "miniupnp", "pcpnatpmp", "tool-cache", "rust-toolchain"):
        parser.add_argument(f"--{path}", required=True, type=Path)
    for name in ("rust-sha", "builder-sha", "version"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--version-code", required=True, type=int)
    parser.add_argument("--fdroid-signing", action="store_true")
    apk = build_recipe_apk(**vars(parser.parse_args()))
    print(f"{_sha256(apk)}  {apk}")


if __name__ == "__main__":
    main()
