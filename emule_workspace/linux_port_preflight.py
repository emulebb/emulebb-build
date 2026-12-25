"""Compile and link diagnostics for Debian GNU Linux ports."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
from uuid import uuid4

from . import release
from .ci_image_sources import UPSTREAM_RUST
from .config import resolve_required_cargo_target_dir
from .git import git_output
from .linux_containers import (
    LinuxDocker, _builder_user, _linux_release_channel, run_linux_cargo_stage,
    run_owned_container, verify_linux_package_webui_tools,
)
from .release import _emulebb_rust_native_source_roots, _sha256
from .release_candidate import DIGEST, _fields, _object, _positive
from .rust_source_cache import container_cargo_jobs, ensure_rust_source_cache
from .workstreams import _safe_path


# Keep the original memory budget for small runners unless the operator selects more jobs.
PORT_CARGO_JOBS = 2


@dataclass(frozen=True)
class LinuxPort:
    asset_arch: str
    gnu_triple: str
    debian_architecture: str
    suite: str
    elf_class: str
    elf_machine: str
    interpreter: str
    abi_flag: str | None
    qemu_machine: str
    byte_order: str = "little"


PORTS = {
    "riscv64gc-unknown-linux-gnu": LinuxPort(
        "riscv64", "riscv64-linux-gnu", "riscv64", "trixie", "ELF64", "RISC-V",
        "/lib/ld-linux-riscv64-lp64d.so.1", "double-float ABI", "qemu-system-riscv64 -M virt"),
    "armv7-unknown-linux-gnueabihf": LinuxPort(
        "armv7", "arm-linux-gnueabihf", "armhf", "trixie", "ELF32", "ARM",
        "/lib/ld-linux-armhf.so.3", "hard-float ABI", "qemu-system-arm -M virt -cpu cortex-a15"),
    "i686-unknown-linux-gnu": LinuxPort(
        "i686", "i686-linux-gnu", "i386", "bookworm", "ELF32", "Intel 80386",
        "/lib/ld-linux.so.2", None, "qemu-system-i386 -M pc"),
    "powerpc64le-unknown-linux-gnu": LinuxPort(
        "ppc64le", "powerpc64le-linux-gnu", "ppc64el", "trixie", "ELF64", "PowerPC64",
        "/lib64/ld64.so.2", "abiv2", "qemu-system-ppc64 -M pseries"),
    "s390x-unknown-linux-gnu": LinuxPort(
        "s390x", "s390x-linux-gnu", "s390x", "trixie", "ELF64", "IBM S/390",
        "/lib/ld64.so.1", None, "qemu-system-s390x -M s390-ccw-virtio", byte_order="big"),
    "loongarch64-unknown-linux-gnu": LinuxPort(
        "loong64", "loongarch64-linux-gnu", "loong64", "forky", "ELF64", "LoongArch",
        "/lib64/ld-linux-loongarch-lp64d.so.1", "DOUBLE-FLOAT", "qemu-system-loongarch64 -M virt -cpu la464"),
}
TOOLCHAIN_BASES = {
    "trixie": "docker.io/library/rust:1.98.1-trixie@sha256:a8a5f0a1e5fe7dfe1d352591e4a1c7dd2c08fd70475cae872cf3458ba0df0546",
    "bookworm": UPSTREAM_RUST["gnu"],
    "forky": "docker.io/library/buildpack-deps:forky-curl@sha256:c38a09f3eded440f2196f21510de194e8806ae8d413041e2fae96d38749b7079",
}
DEBIAN_RELEASES = {"bookworm": "Debian 12", "trixie": "Debian 13", "forky": "Debian Forky (testing)"}
RECIPE = Path(__file__).parent / "release_assets/linux-ports/Dockerfile"
PORT_CACHE_TARGET = "/port-target"
PORT_IMAGE_PLATFORM = {"os": "linux", "architecture": "amd64"}
IMAGE_INDEX_MEDIA = {"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"}
IMAGE_MANIFEST_MEDIA = {"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"}
C_PROBE = """\
#define _FILE_OFFSET_BITS 64
#include <sys/types.h>

_Static_assert(sizeof(off_t) >= 8, "64-bit file offsets required");

int emulebb_c_off_t_size(void) {
    return sizeof(off_t);
}
"""
RUST_PROBE = """\
unsafe extern "C" {
    fn emulebb_c_off_t_size() -> i32;
}

fn main() {
    let bytes = unsafe { emulebb_c_off_t_size() };
    assert!(bytes >= 8);
    println!("C off_t bytes: {bytes}");
}
"""
PROBE = """\
set -eu
rustc -vV
cargo -V
rustup target list --toolchain 1.101.0 --installed | grep -Fx "$RUST_TARGET"
command -v "$CC"
"$CC" --version | head -1
"$CC" -print-sysroot
"$CC" -print-file-name=libc.so
dpkg-query -W "gcc-$GNU_TRIPLE" "libc6-$DEBIAN_ARCH-cross" "libc6-dev-$DEBIAN_ARCH-cross"
"$CC" -c /diagnostic/probe.c -o /diagnostic/probe.o
rustc --edition 2024 --target "$RUST_TARGET" -C "linker=$CC" -C link-arg=/diagnostic/probe.o \
    /diagnostic/probe.rs -o /diagnostic/abi-probe
readelf --wide --file-header --program-headers --version-info /diagnostic/abi-probe > /diagnostic/elf.txt
"""


def _audit_probe(audit: str, port: LinuxPort) -> str:
    # WHY: ELF machine IDs can be shared by big- and little-endian userspaces.
    for field, expected in (("Class", port.elf_class), ("Machine", port.elf_machine),
                            ("Data", f"2's complement, {port.byte_order} endian")):
        if re.search(rf"(?m)^\s*{field}:\s+{re.escape(expected)}\s*$", audit) is None:
            raise RuntimeError(f"Link probe lacks the expected ELF {field}: {expected}")
    if (f"[Requesting program interpreter: {port.interpreter}]" not in audit
            or port.abi_flag is not None and port.abi_flag not in audit):
        raise RuntimeError("Link probe has the wrong GNU loader or ABI flags")
    glibc_versions = re.findall(r"\bName: GLIBC_(\d+\.\d+(?:\.\d+)?)\b", audit)
    if not glibc_versions:
        raise RuntimeError("GNU link probe lacks glibc symbol requirements")
    minimum = max(glibc_versions, key=lambda value: tuple(map(int, value.split("."))))
    if port.suite == "bookworm" and tuple(map(int, minimum.split("."))) > (2, 36):
        raise RuntimeError(f"Bookworm port needs glibc {minimum}, above the selected 2.36 baseline")
    return minimum


def _build_toolchain(docker: LinuxDocker, target: str, port: LinuxPort, image: str, log: Path,
                     *, metadata: Path | None = None) -> str:
    if docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip() != "amd64":
        raise RuntimeError("The Linux port toolchain requires a native AMD64 Docker host")
    command = [*docker.prefix, "docker", "build", "--platform", "linux/amd64", "--tag", image,
               "--build-arg", f"BASE_IMAGE={TOOLCHAIN_BASES[port.suite]}", "--build-arg", f"RUST_TARGET={target}",
               "--build-arg", f"GNU_TRIPLE={port.gnu_triple}", "--build-arg", f"DEBIAN_ARCH={port.debian_architecture}",
               "--build-arg", f"DEBIAN_SUITE={port.suite}"]
    if port.suite == "forky":
        # Keep the Rust pin while installing the host and cross toolchains
        # together from one signed snapshot into a host without preloaded headers.
        command.extend(("--build-arg", f"RUST_IMAGE={TOOLCHAIN_BASES['trixie']}",
                        "--build-arg", "TOOLCHAIN_STAGE=with-pinned-rust"))
    if metadata is not None:
        # WHY: WSL maps existing directories. BuildKit creates the metadata file.
        metadata_path = PurePosixPath(docker.path(metadata.parent), metadata.name)
        command.extend(("--metadata-file", str(metadata_path)))
    command.append(docker.path(RECIPE.parent))
    with log.open("w", encoding="utf-8") as stream:
        subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, check=True)
    return docker.run("image", "inspect", "--format", "{{.Id}}", image, capture=True, timeout=30).stdout.strip()


def _locked_cargo_fetch(target: str) -> list[str]:
    """Include AMD64 build dependencies alongside the cross target."""
    return ["fetch", "--locked", "--target", target, "--target", "x86_64-unknown-linux-gnu"]


def _cargo_registry_mount(docker: LinuxDocker, output: Path, user: str) -> str:
    """Share the output-owned Cargo registry between preflight and packaging."""
    registry = _safe_path(output, output / "cache/cargo-linux-registry" / user.replace(":", "-"))
    registry.mkdir(parents=True, exist_ok=True)
    return f"type=bind,source={docker.path(registry)},target=/usr/local/cargo/registry"


def _inspect_port_image(docker: LinuxDocker, reference: str, *, native: bool = False) -> dict:
    platform = ("--platform", "linux/amd64") if native else ()
    raw = docker.run("image", "inspect", *platform, reference, capture=True, timeout=30).stdout
    if len(raw) > 1024 * 1024:
        raise ValueError("Loaded image inspection exceeds its size limit")
    images = json.loads(raw)
    if not isinstance(images, list) or len(images) != 1 or not isinstance(images[0], dict):
        raise ValueError("Expected one loaded toolchain image")
    return images[0]


def _toolchain_execution(docker: LinuxDocker, metadata: Path, image_id: str, tag: str) -> tuple[str, str]:
    """Return the verified native cache identity and the immutable local execution image."""
    with metadata.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("BuildKit image metadata exceeds its size limit")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("BuildKit image metadata must be a JSON object")
    config, result, described = (data.get(key) for key in (
        "containerimage.config.digest", "containerimage.digest", "containerimage.descriptor",
    ))
    if not isinstance(result, str) or DIGEST.fullmatch(result) is None:
        raise ValueError("BuildKit metadata does not identify the loaded toolchain")
    if data.get("image.name", tag) not in (tag, f"docker.io/{tag}"):
        raise ValueError("BuildKit output does not name the owned toolchain tag")
    media = _object(described, "BuildKit image descriptor").get("mediaType") if described is not None else None
    if described is not None and not isinstance(media, str):
        raise ValueError("BuildKit image descriptor does not declare its media type")
    is_index = media in IMAGE_INDEX_MEDIA
    if is_index or (media in IMAGE_MANIFEST_MEDIA and image_id == result):
        size = _positive(described.get("size"), "BuildKit image descriptor size")
        header = {"digest": result, "mediaType": media, "size": size}
        _fields(described, header, "BuildKit image descriptor")
        if image_id != result:
            raise ValueError("BuildKit index differs from the owned toolchain tag")
        loaded = _inspect_port_image(docker, result)
        _fields(loaded, {"Id": result}, "Loaded toolchain image")
        _fields(_object(loaded.get("Descriptor"), "Loaded toolchain descriptor"), header, "Loaded toolchain descriptor")
        repository = tag.rsplit(":", 1)[0]
        repo_digests = loaded.get("RepoDigests")
        if (not isinstance(repo_digests, list)
                or not any(isinstance(entry, str) and entry.removeprefix("docker.io/") == f"{repository}@{result}"
                           for entry in repo_digests)):
            raise ValueError("Loaded toolchain repository does not match the BuildKit result")
        # WHY: An index can include attestations. Select its native leaf by
        # immutable ID so attestation changes do not invalidate Cargo artifacts.
        native = _inspect_port_image(docker, result, native=True)
        leaf = native.get("Id")
        descriptor = _object(native.get("Descriptor"), "Native toolchain descriptor")
        leaf_media = descriptor.get("mediaType")
        _fields(native, {"Os": "linux", "Architecture": "amd64"}, "Native toolchain platform")
        if (not isinstance(leaf, str) or DIGEST.fullmatch(leaf) is None
                or not isinstance(leaf_media, str) or leaf_media not in IMAGE_MANIFEST_MEDIA):
            raise ValueError("Expected an exact native toolchain manifest")
        _fields(descriptor, {"digest": leaf}, "Native toolchain descriptor")
        platform = _object(descriptor.get("platform"), "Native toolchain descriptor platform")
        _fields(platform, PORT_IMAGE_PLATFORM, "Native toolchain descriptor platform")
        _positive(descriptor.get("size"), "Native toolchain manifest size")
        if (is_index and leaf == result) or (not is_index and leaf != result):
            raise ValueError("Loaded toolchain native manifest differs from the selected image graph")
        # WHY: Docker may expose the native manifest only through the loaded
        # index. The explicit run platform selects the same verified child.
        execution = result
    else:
        # A classic image store reports the proven config digest as its ID.
        if (not isinstance(config, str) or DIGEST.fullmatch(config) is None or image_id != config
                or (described is not None and media not in IMAGE_MANIFEST_MEDIA)):
            raise ValueError("BuildKit metadata does not identify the loaded toolchain")
        if described is not None:
            _fields(described, {"digest": result}, "BuildKit image descriptor")
            _positive(described.get("size"), "BuildKit image descriptor size")
        leaf = config
        execution = config
        loaded = _inspect_port_image(docker, leaf)
        _fields(loaded, {"Id": leaf, "Os": "linux", "Architecture": "amd64"}, "Loaded classic toolchain")
        if loaded.get("Descriptor") is not None:
            raise ValueError("Expected a classic config identity without a manifest descriptor")
    tags = loaded.get("RepoTags")
    if not isinstance(tags, list) or tag not in tags:
        raise ValueError("Loaded toolchain does not own the selected tag")
    return leaf, execution


def _guarded_port_target(layout, docker: LinuxDocker, port: LinuxPort, user: str, image_id: str, image: str,
                         command: list[str], report: Path, miniupnp: Path, pcpnatpmp: Path,
                         execution: dict[str, str]) -> tuple[Path, list[str], str]:
    output = layout.output_root.resolve()
    identity, execution_image = _toolchain_execution(docker, report / "toolchain-build.json", image_id, image)
    uid, gid = user.split(":")
    role = f"target-linux-port-{port.asset_arch}-uid-{uid}-gid-{gid}-image-{identity.removeprefix('sha256:')}"
    directory = _safe_path(output, output / "builds/rust" / role)
    directory.mkdir(parents=True, exist_ok=True)
    options = ["--pull", "never", "--mount", f"type=bind,source={docker.path(directory)},target={PORT_CACHE_TARGET}",
               "--env", f"CARGO_TARGET_DIR={PORT_CACHE_TARGET}"]
    cache_invocation = 0

    def cache_cargo(arguments: list[str]) -> str:
        nonlocal cache_invocation
        cache_invocation += 1
        return run_owned_container(
            docker, ["--network", "none", *command, *options, execution_image, "cargo", "+1.101.0", *arguments],
            report / f"source-cache-{cache_invocation}.log", timeout=120, capture=True,
        )

    ensure_rust_source_cache(
        layout, target=directory, runner=cache_cargo, execution_source="/source", execution_target=PORT_CACHE_TARGET,
        native_roots=(miniupnp, pcpnatpmp), execution_identity={**execution, "toolchainImage": identity},
    )
    return directory, options, execution_image


def _require_port_toolchain(rust: Path) -> None:
    with (rust / "rust-toolchain.toml").open("rb") as stream:
        channel = tomllib.load(stream).get("toolchain", {}).get("channel")
    if channel != "1.101.0":
        raise RuntimeError("The pinned Linux port image and Rust toolchain must match")


def preflight_linux_port(layout, *, target: str, build_dependencies: bool, check_dependencies: bool = False,
                         cargo_jobs: int = PORT_CARGO_JOBS) -> Path:
    """Record exact compiler and link diagnostics separately from runtime qualification."""
    jobs = container_cargo_jobs(cargo_jobs)
    port = PORTS[target]
    rust = layout.emulebb_rust_repo_root.resolve()
    _require_port_toolchain(rust)
    sources = {"rust": rust, **dict(zip(("miniupnp", "pcpnatpmp"), _emulebb_rust_native_source_roots(layout)))}
    def source_state():
        return {name: {"commit": git_output(root, "rev-parse", "HEAD").strip(),
                       "dirty": bool(git_output(root, "status", "--porcelain").strip())}
                for name, root in sources.items()}
    identity = source_state()
    run_id = uuid4().hex
    scratch = (layout.output_root / "reports/linux-port-preflight" / target / run_id).resolve()
    if not scratch.is_relative_to(layout.output_root.resolve()):
        raise RuntimeError("Linux-port evidence escaped the inherited output root")
    scratch.mkdir(parents=True)
    receipt = scratch / "preflight.json"
    report = {"schema": "emulebb.rust.linux-port-preflight/1", "status": "running",
              "target": target, "distribution": DEBIAN_RELEASES[port.suite], "cargoJobs": jobs,
              "sysrootSuite": port.suite, "sources": identity,
              "cargoLockSha256": _sha256(rust / "Cargo.lock"), "producerRecipeSha256": _sha256(RECIPE),
              "producerBase": TOOLCHAIN_BASES[port.suite],
              "rustToolchainBase": TOOLCHAIN_BASES["trixie" if port.suite == "forky" else port.suite],
              "sysrootSnapshot": "20261130T000000Z", "guestPlan": port.qemu_machine,
              "publicationEligible": False, "runtimeExecuted": False}
    print(f"Linux port diagnostics: {scratch}", flush=True)
    image = f"local/emulebb-linux-port-preflight:{run_id}"
    try:
        (scratch / "probe.c").write_text(C_PROBE, encoding="ascii", newline="\n")
        (scratch / "probe.rs").write_text(RUST_PROBE, encoding="ascii", newline="\n")
        (scratch / "probe.sh").write_text(PROBE, encoding="ascii", newline="\n")
        with LinuxDocker() as docker:
            try:
                report["toolchainImageId"] = _build_toolchain(docker, target, port, image, scratch / "toolchain.log")
                report["rustStdAvailable"] = True
                compiler = f"{port.gnu_triple}-gcc"
                output = f"type=bind,source={docker.path(scratch)},target=/diagnostic"
                user = _builder_user(docker)
                environment = ["--env", f"CC={compiler}", "--env", f"GNU_TRIPLE={port.gnu_triple}",
                               "--env", f"RUST_TARGET={target}", "--env", f"DEBIAN_ARCH={port.debian_architecture}",
                               "--env", "LC_ALL=C"]
                run_owned_container(docker, ["--rm", "--network", "none", "--user", user,
                                             "--mount", output, *environment, image, "sh", "/diagnostic/probe.sh"],
                                    scratch / "link.log", timeout=60)
                minimum_glibc = _audit_probe((scratch / "elf.txt").read_text(encoding="ascii"), port)
                report.update(linkProbeSha256=_sha256(scratch / "abi-probe"), linkProbeMinimumGlibc=minimum_glibc)
                if check_dependencies or build_dependencies:
                    names = target.replace("-", "_")
                    registry = _cargo_registry_mount(docker, layout.output_root.resolve(), user)
                    mounts = ["--mount", output, "--mount", registry,
                              "--mount", f"type=bind,source={docker.path(rust)},target=/rust,readonly"]
                    for name in ("miniupnp", "pcpnatpmp"):
                        mounts.extend(("--mount", f"type=bind,source={docker.path(sources[name])},target=/native/{name},readonly"))
                    dependency_environment = [
                        "--env", f"CARGO_TARGET_{names.upper()}_LINKER={compiler}",
                        "--env", f"CC_{names}={compiler}", "--env", f"AR_{names}={port.gnu_triple}-ar",
                        "--env", "CARGO_PROFILE_TEST_DEBUG=0",
                        "--env", "HOME=/diagnostic",
                        "--env", "MINIUPNP_ROOT=/native/miniupnp", "--env", "PCPNATPMP_ROOT=/native/pcpnatpmp",
                    ]
                    container = ["--rm", "--user", user, *mounts, *environment, *dependency_environment,
                                 "--workdir", "/rust", image, "cargo", "+1.101.0"]
                    fetch = _locked_cargo_fetch(target)
                    run_linux_cargo_stage(docker, [*container, *fetch], scratch / "cargo-fetch.log",
                                          lane=f"GNU {port.asset_arch}", fetching=True)
                    run_owned_container(docker, ["--network", "none", *container, *fetch, "--offline"],
                                        scratch / "cargo-fetch-offline.log", timeout=60)
                    report["lockedCargoTargets"] = [target, "x86_64-unknown-linux-gnu"]
                    if build_dependencies:
                        # Core links SQLite and AWS-LC TLS. Include both native NAT crates explicitly.
                        run_linux_cargo_stage(
                            docker, ["--network", "none", *container, "test", "--offline", "--locked", "--no-run",
                                     "--lib", "--jobs", str(jobs), "--target", target,
                                     "--target-dir", "/diagnostic/target",
                                     "-p", "emulebb-core", "-p", "emulebb-miniupnpc", "-p", "emulebb-pcpnatpmp"],
                            scratch / "dependencies.log", lane=f"GNU {port.asset_arch}",
                        )
                        report["dependenciesLinked"] = ["SQLite (bundled)", "AWS-LC TLS", "MiniUPnPc", "libpcpnatpmp"]
            finally:
                subprocess.run([*docker.prefix, "docker", "image", "rm", image], capture_output=True, timeout=60)
        if source_state() != identity or _sha256(rust / "Cargo.lock") != report["cargoLockSha256"]:
            raise RuntimeError("Linux-port source identity changed during preflight")
        report["status"] = "passed"
    except BaseException as error:
        report.update(status="failed", error=str(error))
        raise
    finally:
        receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    return receipt


def package_linux_port(layout, *, target: str, version: str, expected_source_sha: str,
                       destination: Path | None = None, reuse_cargo_target: bool = False,
                       cargo_jobs: int = PORT_CARGO_JOBS) -> Path:
    """Build the exact GNU port and produce a standard package manifest and SPDX SBOM."""
    jobs = container_cargo_jobs(cargo_jobs)
    port = PORTS[target]
    rust = layout.emulebb_rust_repo_root.resolve()
    output = layout.output_root.resolve()
    if output.is_relative_to(layout.emule_workspace_root.resolve()):
        raise RuntimeError("Linux port packaging output must be outside the source workspace")
    if not release._is_release_version(version):
        raise ValueError("Linux port packaging requires a valid release version")
    release._assert_emulebb_rust_version_matches(rust, version)
    _require_port_toolchain(rust)
    provenance = release._emulebb_rust_package_provenance(layout, rust)
    if reuse_cargo_target:
        if provenance["origin"] != "local-development":
            raise ValueError("GNU port target reuse is local-development only")
        resolve_required_cargo_target_dir(output)
    source = provenance["source"]["emulebbRust"]["commit"]
    if source != expected_source_sha:
        raise RuntimeError("Linux port packaging requires the independently selected Rust revision")
    channel = _linux_release_channel(libc="gnu", version=version, source=source, requested=None)
    verify_linux_package_webui_tools(rust)

    run_id = uuid4().hex
    report = _safe_path(output, output / "reports/rust-linux-port" / target / run_id)
    scratch_root = _safe_path(output, output / "tmp/rust-linux-port")
    final = _safe_path(output, destination.expanduser() if destination is not None else
                       output / "packages/rust-linux-port" / version / port.asset_arch / run_id)
    if final.exists():
        raise RuntimeError("Select a fresh GNU archive staging directory")
    report.mkdir(parents=True)
    scratch_root.mkdir(parents=True, exist_ok=True)
    final.parent.mkdir(parents=True, exist_ok=True)
    image = f"local/emulebb-linux-port:{run_id}"
    miniupnp, pcpnatpmp = _emulebb_rust_native_source_roots(layout)
    print(f"Linux GNU {port.asset_arch} build logs: {report}", flush=True)
    print(f"Cargo jobs (GNU {port.asset_arch}): {jobs}", flush=True)

    with TemporaryDirectory(prefix=f"{port.asset_arch}-", dir=scratch_root) as directory, LinuxDocker() as docker:
        scratch = _safe_path(output, Path(directory))
        user = _builder_user(docker)
        command = [
            "--rm", "--platform", "linux/amd64", "--user", user, "--cpus", "2",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=bind,source={docker.path(rust)},target=/source,readonly",
            "--mount", f"type=bind,source={docker.path(miniupnp)},target=/native/miniupnp,readonly",
            "--mount", f"type=bind,source={docker.path(pcpnatpmp)},target=/native/pcpnatpmp,readonly",
            "--mount", f"type=bind,source={docker.path(scratch)},target=/port",
            "--mount", _cargo_registry_mount(docker, output, user),
            "--workdir", "/source", "--env", "HOME=/port", "--env", "LC_ALL=C",
            "--env", "MINIUPNP_ROOT=/native/miniupnp", "--env", "PCPNATPMP_ROOT=/native/pcpnatpmp",
            "--env", f"CARGO_TARGET_{target.upper().replace('-', '_')}_LINKER={port.gnu_triple}-gcc",
            "--env", f"CC_{target.replace('-', '_')}={port.gnu_triple}-gcc",
            "--env", f"AR_{target.replace('-', '_')}={port.gnu_triple}-ar",
            "--env", f"EMULEBB_RELEASE_VERSION={version}", "--env", f"EMULEBB_SOURCE_REVISION={source}",
            "--env", f"EMULEBB_RELEASE_CHANNEL={channel}",
        ]
        try:
            image_id = _build_toolchain(docker, target, port, image, report / "toolchain.log",
                                        metadata=report / "toolchain-build.json" if reuse_cargo_target else None)
            # The image installs this exact toolchain. Select it explicitly so offline Cargo
            # does not try to download the source checkout's optional lint or format components.
            cargo = [image, "cargo", "+1.101.0"]
            # WHY: Target-only fetch misses host-only build dependencies. Fill the
            # AMD64 host cache here so the cross build can stay offline.
            run_linux_cargo_stage(docker, [*command, *cargo, *_locked_cargo_fetch(target)],
                                  report / "cargo-fetch.log", lane=f"GNU {port.asset_arch}", fetching=True)
            target_directory, container_target = scratch / "target", "/port/target"
            execution_image = image
            if reuse_cargo_target:
                try:
                    target_directory, options, execution_image = _guarded_port_target(
                        layout, docker, port, user, image_id, image, command, report, miniupnp, pcpnatpmp,
                        {"target": target, "source": source, "version": version, "channel": channel,
                         "recipeSha256": _sha256(RECIPE)},
                    )
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                    print(f"GNU {port.asset_arch} Cargo target could not be reused. Using fresh scratch. {error}",
                          flush=True)
                else:
                    command.extend(options)
                    container_target = PORT_CACHE_TARGET
                    cargo = [execution_image, "cargo", "+1.101.0"]
                    print(f"GNU {port.asset_arch} Cargo target verified for {execution_image}", flush=True)
            run_linux_cargo_stage(
                docker, ["--network", "none", *command, *cargo, "build", "--offline", "--locked",
                         "--release", "--target", target, "--target-dir", container_target, "--jobs", str(jobs),
                         "-p", "emulebb-daemon", "--bin", "emulebb-rust", "--bin", "emulebb-profile-init"],
                report / "cargo-build.log", lane=f"GNU {port.asset_arch}",
            )
            minimum_glibc = {}
            for executable in ("emulebb-rust", "emulebb-profile-init"):
                audit = run_owned_container(
                    docker, ["--network", "none", *command, execution_image, "readelf", "--wide", "--file-header",
                             "--program-headers", "--dynamic", "--version-info",
                             f"{container_target}/{target}/release/{executable}"],
                    report / f"{executable}.elf.txt", timeout=60, capture=True,
                )
                minimum_glibc[executable] = _audit_probe(audit, port)
            tools = run_owned_container(
                docker, ["--network", "none", *command, execution_image, "dpkg-query", "-W",
                         f"gcc-{port.gnu_triple}", f"libc6-dev-{port.debian_architecture}-cross", "binutils"],
                report / "toolchain-packages.txt", timeout=60, capture=True,
            )
        finally:
            subprocess.run([*docker.prefix, "docker", "image", "rm", image], capture_output=True, timeout=60)

        webui = scratch / "webui"
        with (report / "webui.log").open("w", encoding="utf-8") as log:
            subprocess.run([sys.executable, "-B", str(rust / "tools/build_webui.py"), "--stage-dir", str(webui)],
                           stdout=log, stderr=subprocess.STDOUT, check=True)
        stage = scratch / "staging" / "emulebb-rust"
        release._stage_emulebb_rust_linux_portable(
            layout, rust_root=rust, stage=stage, executable=target_directory / target / "release" / "emulebb-rust",
            webui=webui, version=version, architecture=port.asset_arch, libc="gnu",
        )
        bundle = scratch / "package"
        bundle.mkdir()
        asset = bundle / f"emulebb-rust-v{version}-linux-{port.asset_arch}-gnu.tar.zst"
        release._write_emulebb_rust_linux_sbom(layout=layout, rust_root=rust, package_root=stage, release_root=bundle,
                                             asset_name=asset.name, version=version, arch=f"{port.asset_arch}-gnu")
        release._write_emulebb_rust_portable_archive(stage, asset)
        sbom = asset.with_name(asset.name.removesuffix(".tar.zst") + ".sbom.spdx.json")
        shutil.copy2(stage / "SBOM.spdx.json", sbom)
        manifest = asset.with_name(asset.name + ".manifest.json")
        manifest.write_text(json.dumps({
            **provenance, "package": "emulebb-rust", "version": version, "channel": channel, "target": target,
            "baseVersion": release._emulebb_rust_workspace_version(rust),
            "platform": f"linux-{port.asset_arch}-gnu", "libc": "gnu",
            "asset": asset.name, "sha256": _sha256(asset), "sbom": sbom.name, "sbomSha256": _sha256(sbom),
            "files": release._staged_package_file_hashes(stage), "minimumGlibc": minimum_glibc,
            "builderBase": TOOLCHAIN_BASES[port.suite], "toolchainImageId": image_id,
            "builderRecipeSha256": _sha256(RECIPE), "resolvedToolchain": tools,
            "cargoLockSha256": _sha256(rust / "Cargo.lock"), "buildExecution": "cross",
        }, indent=2) + "\n", encoding="utf-8", newline="\n")
        release._write_sha256sums(bundle / "SHA256SUMS", (asset, manifest, sbom))
        release._assert_emulebb_rust_package_provenance(layout, rust, provenance)
        if final.exists():
            raise RuntimeError("GNU archive staging path appeared during packaging")
        _safe_path(output, final)
        bundle.rename(final)
    return final / asset.name
