"""Cross-compile the private Kad overlap fixture for a local ARM64 Linux guest."""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path, PurePosixPath
from uuid import uuid4

import yaml

from . import release
from .git import git_output
from .linux_containers import (
    LinuxDocker,
    _builder_user,
    run_linux_cargo_stage,
    run_owned_container,
    validate_elf_audit,
)
from .python_runtime import sha256
from .rust_artifacts import matches_test_executable
from .rust_source_cache import ensure_rust_source_cache
from .workstreams import _safe_path


SCHEMA = "emulebb.arm64-kad-capsule.v1"
TARGET = "aarch64-unknown-linux-gnu"
TEST = "diagnose_overlapping_kad_downloads_from_one_seeder"
BUILD_ARGS = (
    "test", "--locked", "--offline", "--no-run", "--target", TARGET,
    "--package", "emulebb-core", "--test", "kad_swarm",
    "--features", "packet-diagnostics", "--message-format", "json",
)


def _native_pins(rust: Path, paths: tuple[Path, Path]) -> dict[str, str]:
    workflow = yaml.safe_load((rust / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    expected = workflow["env"]
    names = ("MINIUPNP_REF", "PCPNATPMP_REF")
    pins = {name: git_output(repo, "rev-parse", "HEAD").strip() for name, repo in zip(names, paths, strict=True)}
    for name, revision in pins.items():
        if re.fullmatch(r"[0-9a-f]{40}", revision) is None or expected[name] != revision:
            raise RuntimeError(f"{name} checkout must match the exact Rust release pin for this fixture")
    return pins


def _test_executable(log: Path, mapped_target: str) -> PurePosixPath:
    debug = PurePosixPath(mapped_target) / TARGET / "debug"
    matches = []
    with log.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.startswith("{"):
                continue
            message = json.loads(line)
            if message.get("reason") != "compiler-artifact" or not message.get("executable"):
                continue
            target = message["target"]
            if target.get("name") != "kad_swarm" or target.get("kind") != ["test"]:
                continue
            if message.get("manifest_path") != "/source/crates/emulebb-core/Cargo.toml":
                raise RuntimeError("Cargo selected an unexpected Kad fixture package")
            executable = message["executable"]
            if not isinstance(executable, str) or not matches_test_executable(
                    executable, debug, package="emulebb-core", target="kad_swarm"):
                raise RuntimeError("Cargo selected an unexpected Kad fixture output path")
            matches.append(PurePosixPath(executable))
    if len(matches) != 1:
        raise RuntimeError("Cargo must produce exactly one ARM64 Kad fixture executable")
    return matches[0]


def build_capsule(layout, *, rust_sha: str, image_id: str, wsl_distro: str, jobs: int) -> Path:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        raise RuntimeError("The private Kad fixture is local-only")
    if re.fullmatch(r"[0-9a-f]{40}", rust_sha) is None or re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None:
        raise ValueError("Select the full Rust revision and the exact local Docker image ID")
    rust = layout.emulebb_rust_repo_root
    if rust is None:
        raise RuntimeError("Select a registered Rust workstream")
    provenance = release._emulebb_rust_package_provenance(layout, rust)
    if provenance["source"]["emulebbRust"]["commit"] != rust_sha:
        raise RuntimeError("The Rust workstream HEAD does not match the requested revision")
    native = release._emulebb_rust_native_source_roots(layout)
    pins = _native_pins(rust, native)
    output = layout.output_root.resolve()
    report = _safe_path(output, output / "reports/arm64-kad-fixture" / rust_sha / uuid4().hex)
    with LinuxDocker(wsl_distro) as docker:
        image = docker.run("image", "inspect", image_id, "--format", "{{.Id}} {{.Os}}/{{.Architecture}}",
                           capture=True, timeout=30).stdout.strip()
        if image != f"{image_id} linux/amd64":
            raise RuntimeError("The retained cross-builder must match the exact Linux AMD64 image")
        user = _builder_user(docker)
        uid, gid = user.split(":")
        registry = _safe_path(output, output / "cache/cargo-linux-registry" / f"{uid}-{gid}")
        role = f"target-linux-port-arm64kad-uid-{uid}-gid-{gid}-image-{image_id.removeprefix('sha256:')}"
        target = _safe_path(output, output / "builds/rust" / role)
        if not registry.is_dir() or user.startswith("0:"):
            raise RuntimeError("The fixture requires the retained non-root Cargo registry cache")
        report.mkdir(parents=True)
        target.mkdir(parents=True, exist_ok=True)
        mapped_target = "/build"
        mounts = [
            "--mount", f"type=bind,source={docker.path(rust)},target=/source,readonly",
            "--mount", f"type=bind,source={docker.path(native[0])},target=/native/miniupnp,readonly",
            "--mount", f"type=bind,source={docker.path(native[1])},target=/native/pcpnatpmp,readonly",
            "--mount", f"type=bind,source={docker.path(target)},target={mapped_target}",
            "--mount", f"type=bind,source={docker.path(registry)},target=/usr/local/cargo/registry",
        ]
        environment = [
            "--env", f"CARGO_TARGET_DIR={mapped_target}",
            "--env", f"CARGO_BUILD_JOBS={jobs}",
            "--env", "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc",
            "--env", "CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc",
            "--env", "AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar",
            "--env", "MINIUPNP_ROOT=/native/miniupnp",
            "--env", "PCPNATPMP_ROOT=/native/pcpnatpmp",
        ]
        container = [
            "--rm", "--pull", "never", "--network", "none", "--platform", "linux/amd64",
            "--user", user, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            *mounts, *environment, "--workdir", "/source", image_id,
        ]

        def cache_cargo(arguments: list[str]) -> str:
            return run_owned_container(docker, [*container, "cargo", *arguments],
                                       report / "cache.log", timeout=None, append=True, capture=True)

        ensure_rust_source_cache(
            layout, target=target, runner=cache_cargo, execution_source="/source", execution_target=mapped_target,
            native_roots=native, execution_identity={"image": image_id, "target": TARGET, "fixture": TEST},
        )
        log = report / "cargo.log"
        print(f"Cross-compiling the private ARM64 Kad fixture; build progress: {log}", flush=True)
        run_linux_cargo_stage(docker, [*container, "cargo", *BUILD_ARGS], log, lane="ARM64 Kad fixture")
        artifact = _test_executable(log, mapped_target)
        audit = run_owned_container(docker, [*container, "readelf", "-h", "-l", "-d", str(artifact)],
                                    report / "elf.txt", timeout=30, capture=True)
        validate_elf_audit(audit, libc="gnu", architecture="arm64")
        if "Requesting program interpreter: /lib/ld-linux-aarch64.so.1]" not in audit:
            raise RuntimeError("The fixture requires the Debian ARM64 GNU loader")
    release._assert_emulebb_rust_package_provenance(layout, rust, provenance)
    source = _safe_path(output, target.joinpath(*artifact.relative_to(mapped_target).parts))
    binary = report / "kad_swarm"
    shutil.copyfile(source, binary)
    receipt = report / "capsule.json"
    receipt.write_text(json.dumps({
        "schema": SCHEMA, "source": rust_sha, "target": TARGET, "fixture": TEST,
        "binary": binary.name, "sha256": sha256(binary), "size": binary.stat().st_size,
        "image": image_id, "nativePins": pins, "build": list(BUILD_ARGS),
    }, indent=2) + "\n", encoding="utf-8")
    return receipt
