"""Build an unsigned Android 9+ APK on an unprivileged Linux source buildserver."""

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
import tomllib

from . import release
from .android_apk import (
    MIN_API,
    SIGNING_ENV,
    UNIVERSAL_API28_ABIS,
    assemble_apk,
    audit_badging,
    gradle_apk_command,
    prepare_apk_notices,
    run_kotlin_preflight,
    strip_jni,
)
from .android_apk_notices import audit_packaged_notices, notice_inventory
from .android_inputs import tool_inputs
from .android_package import identity
from .android_sdk import verify_sdk_payloads
from .android_validation import AndroidSourcePaths, ELF_TARGETS, audit_android_runtime_dependencies

BUILDER = Path(__file__).resolve().parents[1]
MAX_DIAGNOSTIC_BYTES = 4 * 1024**2
FDROID_ABIS = ("arm64-v8a",)


def source_apk_channel(source: Path, version: str, source_sha: str) -> str:
    """Resolve the channel for an exact numbered release or source-bound Nightly."""
    channel = "stable" if release.STABLE_VERSION_PATTERN.fullmatch(version) else "nightly"
    identity(version, channel, source_sha)
    base = release._emulebb_rust_workspace_version(source)
    if channel == "stable" and version == base:
        return channel
    if channel == "nightly" and release.matches_rust_nightly(version, base=base):
        return channel
    raise ValueError("APK version differs from its Cargo source version")


def _source(root: Path, expected_sha: str) -> str:
    if re.fullmatch(r"[0-9a-f]{40}", expected_sha) is None:
        raise ValueError("Native APK source pins must be full Git commits")
    revision = release._git_value(root, "rev-parse", "HEAD")
    if revision != expected_sha or release._git_value(root, "status", "--porcelain", "--untracked-files=all"):
        raise RuntimeError(f"Native APK needs a clean exact checkout: {root.name}")
    return revision


def _tool_version(command: list[str], env: dict[str, str], expected: str, pattern: str) -> None:
    result = subprocess.run(command, env=env, check=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=60)
    if re.search(pattern.format(re.escape(expected)), result.stdout, re.M) is None:
        raise RuntimeError(f"Native APK requires {Path(command[0]).name} {expected}")


def _check_tools(source: Path, tools: Path, tool_cache: Path, rust_toolchain: Path,
                 env: dict[str, str], abis: tuple[str, ...]) -> dict:
    inputs = tool_inputs()
    if json.loads((tools / "tool-inputs.json").read_bytes()) != inputs:
        raise RuntimeError("Native APK requires the maintained installation of the pinned Android inputs")
    assets = inputs["assets"]
    sdk = verify_sdk_payloads(tool_cache, tools, inputs)
    _tool_version([str(tools / "jdk/bin/java"), "--version"], env, assets["jdk"]["version"], r"\b{}(?:-LTS)?\b")
    _tool_version([str(tools / "gradle/bin/gradle"), "--no-daemon", "--version"], env,
                  assets["gradle"]["version"], r"^Gradle {}\s*$")
    rust_version = tomllib.loads((source / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
    for component in ("rustc", "cargo"):
        _tool_version([str(rust_toolchain / "bin" / component), "--version"], env, rust_version,
                      r"^" + component + r" {}(?:\s|$)")
    for abi in abis:
        target = ELF_TARGETS[abi][0]
        if not (rust_toolchain / "lib/rustlib" / target / "lib").is_dir():
            raise RuntimeError(f"Native APK requires the pinned installed Rust standard library for {target}")
    js = json.loads((source / "tools/ci-toolchain.json").read_bytes())
    _tool_version(["node", "--version"], env, js["node"], r"^v{}\s*$")
    _tool_version(["npm", "--version"], env, js["npm"], r"^{}\s*$")
    return {"android": inputs, "sdk": sdk, "rust": rust_version, "node": js["node"], "npm": js["npm"]}


def build_native_apk(
    *, rust: tuple[Path, str], miniupnp: tuple[Path, str], pcpnatpmp: tuple[Path, str],
    builder_sha: str, tools: Path, tool_cache: Path, rust_toolchain: Path,
    release_version: str, version_code: int, output: Path, fdroid_signing: bool = False,
) -> Path:
    """Assemble a source-bound Android 9+ APK for local reproducibility verification."""
    if platform.system() != "Linux" or platform.machine() != "x86_64" or os.getuid() == 0:
        raise RuntimeError("Native APK production requires an unprivileged Linux x86_64 buildserver")
    if not 1 <= version_code <= 2_100_000_000:
        raise ValueError("APK versionCode must be between 1 and 2100000000")
    abis = FDROID_ABIS if fdroid_signing else UNIVERSAL_API28_ABIS
    sources = {name: (root.resolve(strict=True), sha) for name, (root, sha) in (
        ("emulebbRust", rust), ("emulebbMiniupnp", miniupnp), ("emulebbLibpcpnatpmp", pcpnatpmp),
        ("emulebbBuild", (BUILDER, builder_sha)),
    )}
    source, mini, pcp = (sources[name][0] for name in ("emulebbRust", "emulebbMiniupnp", "emulebbLibpcpnatpmp"))
    tools, tool_cache, rust_toolchain = (path.resolve(strict=True) for path in (tools, tool_cache, rust_toolchain))
    protected = [root for root, _ in sources.values()] + [tools, tool_cache, rust_toolchain]
    managed = os.environ.get("EMULEBB_WORKSPACE_ROOT")
    if managed:
        workspace = Path(managed)
        if not workspace.is_absolute() or not workspace.is_dir():
            raise ValueError("Inherited EMULEBB_WORKSPACE_ROOT is invalid in this Linux buildserver")
        protected.append(workspace.resolve())
    if output.is_symlink():
        raise ValueError("Native APK output must not be a symlink")
    output = output.resolve()
    if output.exists() or any(output.is_relative_to(path) or path.is_relative_to(output) for path in protected):
        raise ValueError("Native APK output must be fresh and outside the source and tool directories")
    pins = {name: _source(root, sha) for name, (root, sha) in sources.items()}
    channel = source_apk_channel(source, release_version, rust[1])
    if not (source / "android/gradle/verification-metadata.xml").is_file():
        raise RuntimeError("Native APK requires the reviewed Gradle dependency verification metadata")

    output.mkdir()
    paths = {name: output / name for name in ("logs", "home", "cargo-home", "target", "native", "notices")}
    for directory in paths.values():
        directory.mkdir()
    stage = output / "android"
    shutil.copytree(source / "android", stage, ignore=shutil.ignore_patterns(".gradle", "build", "local.properties"))
    tool_assets = tool_inputs()["assets"]
    ndk = tools / "sdk/ndk" / tool_assets["ndk"]["version"]
    build_tools = tools / "sdk/build-tools" / tool_assets["build-tools"]["version"]
    env = {name: value for name, value in os.environ.items()
           if name not in {*SIGNING_ENV, "EMULEBB_ANDROID_KEYSTORE_BASE64"}}
    env.update({
        "CARGO_HOME": str(paths["cargo-home"]), "ANDROID_USER_HOME": str(paths["home"] / "android"),
        "RUSTC": str(rust_toolchain / "bin/rustc"), "JAVA_HOME": str(tools / "jdk"),
        "GRADLE_USER_HOME": str(paths["home"] / "gradle"), "ANDROID_HOME": str(tools / "sdk"),
        "ANDROID_SDK_ROOT": str(tools / "sdk"), "ANDROID_NDK_HOME": str(ndk),
        "MINIUPNP_ROOT": str(mini), "PCPNATPMP_ROOT": str(pcp),
        "EMULEBB_SOURCE_REVISION": rust[1], "EMULEBB_RELEASE_VERSION": release_version,
        "EMULEBB_RELEASE_CHANNEL": channel,
    })
    report = {"schema": "emulebb.android.native-source-build/1", "status": "failed",
              "publicationEligible": False, "sourceCommits": pins, "version": release_version,
              "versionCode": version_code, "applicationQualification": "not-run", "checks": [], "native": {}}
    build_root = output / "gradle-build"
    webui_work = output / "webui-work"
    webui = webui_work / "webui"
    inventory = output / "runtime-inventory"

    def execute(command, log, *, environment=None, capture=False, timeout=3600):
        command = list(command)
        if command[0] == "cargo":
            command[0] = str(rust_toolchain / "bin/cargo")
            if command[1] == "build":
                command.extend(["--target-dir", str(paths["target"])])
        with log.open("xb") as stream:
            subprocess.run(command, cwd=source, env={**env, **(environment or {})},
                           stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=timeout)
        if capture:
            with log.open("rb") as stream:
                data = stream.read(MAX_DIAGNOSTIC_BYTES + 1)
            if len(data) > MAX_DIAGNOSTIC_BYTES:
                raise RuntimeError("Native APK compiler diagnostic exceeds its readback limit")
            return data.decode("utf-8")
        return ""

    def run(label, command, **options):
        result = execute(command, paths["logs"] / f"{label}.log", **options)
        report["checks"].append(label)
        return result

    def gradle(task, label):
        if fdroid_signing and task == "assembleRelease":
            report["symbols"] = strip_jni(
                paths["native"], report["native"], symbols_dir=output / "symbols", run=run, ndk_root=ndk,
            )
        command = gradle_apk_command(
            task, project_dir=str(stage), project_cache_dir=str(paths["home"] / "gradle-project-cache"),
            build_root=str(build_root), native_dir=str(paths["native"]), webui_dir=str(webui),
            notices_dir=str(paths["notices"]), runtime_inventory_dir=str(inventory),
            release_version=release_version, version_code=version_code, gradle_executable=str(tools / "gradle/bin/gradle"),
            reproducibility_input=True, universal_api28=True,
        )
        if label == "kotlin-preflight":
            run_kotlin_preflight(paths["logs"], lambda log_label: execute(
                command, paths["logs"] / f"{log_label}.log", timeout=None,
            ))
            report["checks"].append(label)
        else:
            run(label, command, timeout=None)

    try:
        report["toolchain"] = _check_tools(source, tools, tool_cache, rust_toolchain, env, abis)
        run("webui-source-build", [sys.executable, "-B", str(source / "tools/build_webui.py"),
                                  "--output-root", str(webui_work), "--stage-dir", str(webui)], timeout=None)
        gradle("compileReleaseKotlin", "kotlin-preflight")
        report["runtimeClasspath"] = prepare_apk_notices(
            source=source, miniupnp=mini, pcpnatpmp=pcp, notices=paths["notices"], runtime_inventory=inventory,
            cache=output / "notice-inputs", gradle=gradle, variant="release",
        )
        gradle("lintRelease", "gradle-lint")
        if not (build_root / "app/reports/lint-results-release.xml").is_file():
            raise RuntimeError("Native APK Gradle lint did not produce a release XML report")
        run("fetch-locked", ["cargo", "fetch", "--locked", "--manifest-path", str(source / "Cargo.toml")], timeout=None)
        unsigned = assemble_apk(
            abis, min_sdk=MIN_API, manifest_path=str(source / "Cargo.toml"), target_dir=paths["target"],
            native_dir=paths["native"], notices_dir=paths["notices"], build_root=build_root, output_root=output,
            native_report=report["native"], run=run, gradle=gradle, ndk_root=ndk,
            source_paths=AndroidSourcePaths(source, mini, pcp, paths["cargo-home"], paths["target"]),
            audit_runtime=lambda abi, library: audit_android_runtime_dependencies(
                output, paths["logs"], abi, library, run=execute, ndk_root=ndk,
            ),
        )
        run("zip-alignment", [str(build_tools / "zipalign"), "-c", "-P", "16", "4", str(unsigned)])
        badging = run("apk-manifest", [str(build_tools / "aapt2"), "dump", "badging", str(unsigned)], capture=True)
        audit_badging(badging, version=release_version, version_code=version_code,
                      abis=abis, min_sdk=MIN_API)
        audit_packaged_notices(unsigned, notice_inventory(paths["notices"]))
        for root, sha in sources.values():
            _source(root, sha)
        result = output / "app-release-unsigned.apk"
        shutil.copy2(unsigned, result)
        report.update(status="passed", unsignedSha256=release._sha256(result))
        return result
    finally:
        (output / "build.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for source in ("rust", "miniupnp", "pcpnatpmp"):
        parser.add_argument(f"--{source}", required=True, nargs=2, metavar=("PATH", "COMMIT"))
    parser.add_argument("--builder-sha", required=True)
    for path in ("tools", "tool-cache", "rust-toolchain", "output"):
        parser.add_argument(f"--{path}", required=True, type=Path)
    parser.add_argument("--release-version", required=True)
    parser.add_argument("--version-code", required=True, type=int)
    options = vars(parser.parse_args())
    for source in ("rust", "miniupnp", "pcpnatpmp"):
        path, sha = options[source]
        options[source] = (Path(path), sha)
    print(build_native_apk(**options))


if __name__ == "__main__":
    main()
