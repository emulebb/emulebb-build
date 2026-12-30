"""Provision the unsigned ARM64 recipe on an unprivileged F-Droid buildserver.

Run with Debian's python3. Keep this import path standard-library only until
the pinned Python and Builder lockfile have been installed outside all sources.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib

from .ci_linux_tools import check_frontend_versions, tool_inputs as ci_inputs
from .python_runtime import BUILD_ROOT, UV_CONFIG, download_verified, ensure_uv, python_version

# The Linux CI image pins Node by OCI digest. The buildserver has no Docker.
NODE_VERSION = "26.15.0"
NODE_X64_SHA256 = "8cca2e7a67e8e7d21ba7929638b18c5ad1c77a3229c1105b687dd1522b7c3fc6"
ARM64_TARGET = "aarch64-linux-android"
PRELOADED = ("FDROID_EMULEBB_PYTHON", "FDROID_EMULEBB_ANDROID_CACHE", "FDROID_EMULEBB_RUST_TOOLCHAIN")


def provisioning_inputs(tools: dict) -> dict:
    ci = ci_inputs()
    check_frontend_versions(tools, ci)
    if tools["node"] != NODE_VERSION or tools["python"] != python_version():
        raise ValueError("F-Droid Node and Python pins must match the reviewed source toolchains")
    if re.fullmatch(r"\d+\.\d+\.\d+", tools["rust"]) is None:
        raise ValueError("F-Droid requires an exact Rust toolchain")
    return {
        "node": {"url": f"https://nodejs.org/dist/v{NODE_VERSION}/node-v{NODE_VERSION}-linux-x64.tar.xz",
                 "sha256": NODE_X64_SHA256},
        "npm": ci["npm"], "python": tools["python"], "uv": json.loads(UV_CONFIG.read_bytes())["version"],
        "rust": tools["rust"], "rustTarget": ARM64_TARGET,
    }


def _install_frontend(root: Path, inputs: dict) -> Path:
    tools = root / "bin"
    tools.mkdir()
    for role in ("node", "npm"):
        item = inputs[role]
        archive = root / item["url"].rsplit("/", 1)[1]
        download_verified(item["url"], archive, item["sha256"])
        with tarfile.open(archive) as source:
            if role == "node":
                with source.extractfile(f"node-v{NODE_VERSION}-linux-x64/bin/node") as node:
                    with (tools / "node").open("xb") as output:
                        shutil.copyfileobj(node, output)
                (tools / "node").chmod(0o755)
            else:
                source.extractall(root / "npm", filter="data")
                script = root / "npm/package/bin/npm-cli.js"
                script.chmod(0o755)
                (tools / "npm").symlink_to(script)
    return tools


def _provision(root: Path, source: Path, env: dict[str, str]) -> tuple[Path, Path, Path]:
    ci = json.loads((source / "tools/ci-toolchain.json").read_bytes())
    rust = tomllib.loads((source / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
    inputs = provisioning_inputs({**ci, "rust": rust})
    frontend = _install_frontend(root, inputs)
    env.update({
        "PATH": f"{frontend}:{env['PATH']}", "NPM_CONFIG_CACHE": str(root / "npm-cache"),
        "UV_PYTHON_INSTALL_DIR": str(root / "python"), "UV_PYTHON_BIN_DIR": str(root / "python-bin"),
        "UV_CACHE_DIR": str(root / "uv-cache"), "UV_PROJECT_ENVIRONMENT": str(root / "venv"),
        "RUSTUP_HOME": str(root / "rustup"), "CARGO_HOME": str(root / "cargo"),
    })
    uv = str(ensure_uv(root))
    subprocess.run([uv, "python", "install", "--no-bin", inputs["python"]], cwd=BUILD_ROOT, env=env, check=True)
    subprocess.run([uv, "sync", "--locked", "--no-install-project", "--managed-python", "--python", inputs["python"]],
                   cwd=BUILD_ROOT, env=env, check=True)
    python = root / "venv/bin/python"
    subprocess.run(["rustup", "toolchain", "install", rust, "--profile", "minimal", "--no-self-update",
                    "--target", ARM64_TARGET], cwd=root, env=env, check=True)
    sysroot = subprocess.check_output(["rustup", "run", rust, "rustc", "--print", "sysroot"],
                                      cwd=root, env=env, text=True).strip()
    subprocess.run([str(python), "-B", "-m", "emule_workspace.android_toolchain", "--output-root", str(root)],
                   cwd=BUILD_ROOT, env=env, check=True)
    return python, root / "cache/android-tool-inputs", Path(sysroot)


def _preloaded(env: dict[str, str]) -> tuple[Path, Path, Path] | None:
    if not any(key in env for key in PRELOADED):
        return None
    if not all(env.get(key) and Path(env[key]).is_absolute() for key in PRELOADED):
        raise ValueError("Supply all three absolute preloaded F-Droid tool paths or none")
    return tuple(Path(env[key]) for key in PRELOADED)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "miniupnp", "pcpnatpmp"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("rust-sha", "builder-sha", "version", "version-code"):
        parser.add_argument(f"--{name}", required=True)
    args = vars(parser.parse_args())
    if platform.system() != "Linux" or platform.machine() != "x86_64" or os.getuid() == 0:
        raise RuntimeError("F-Droid provisioning requires an unprivileged Linux x86_64 buildserver")
    sources = {name: path.resolve(strict=True) for name, path in args.items() if isinstance(path, Path)}
    args.update(sources)
    env = {**os.environ, "PYTHONPATH": str(BUILD_ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    preloaded = _preloaded(env)
    print("F-Droid provisioning:", "preloaded" if preloaded else "public", flush=True)
    with tempfile.TemporaryDirectory(prefix="emulebb-fdroid-tools-") as work:
        root = Path(work).resolve()
        if any(root.is_relative_to(path) for path in (BUILD_ROOT, *sources.values())):
            raise ValueError("F-Droid provisioning must run outside source directories")
        python, cache, rust = preloaded or _provision(root, sources["source"], env)
        command = [str(python), "-B", "-m", "emule_workspace.android_fdroid", "--fdroid-signing",
                   "--tool-cache", str(cache), "--rust-toolchain", str(rust)]
        for name, value in args.items():
            command.extend(["--" + name.replace("_", "-"), str(value)])
        subprocess.run(command, cwd=BUILD_ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
