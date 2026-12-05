"""Bounded compile and link diagnostics for Debian GNU Linux ports."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
from uuid import uuid4

from .git import git_output
from .linux_containers import LinuxDocker, _builder_user, run_owned_container
from .release import _emulebb_rust_native_source_roots, _sha256


@dataclass(frozen=True)
class LinuxPort:
    gnu_triple: str
    debian_architecture: str
    elf_class: str
    elf_machine: str
    interpreter: str
    float_abi: str
    qemu_machine: str


PORTS = {
    "riscv64gc-unknown-linux-gnu": LinuxPort("riscv64-linux-gnu", "riscv64", "ELF64", "RISC-V",
                                           "/lib/ld-linux-riscv64-lp64d.so.1", "double-float ABI", "qemu-system-riscv64 -M virt"),
    "armv7-unknown-linux-gnueabihf": LinuxPort("arm-linux-gnueabihf", "armhf", "ELF32", "ARM",
                                             "/lib/ld-linux-armhf.so.3", "hard-float ABI", "qemu-system-arm -M virt -cpu cortex-a15"),
}
RECIPE = Path(__file__).parent / "release_assets/linux-ports/Dockerfile"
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
rustup target list --toolchain 1.98.1 --installed | grep -Fx "$RUST_TARGET"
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
    for field, expected in (("Class", port.elf_class), ("Machine", port.elf_machine)):
        if re.search(rf"(?m)^\s*{field}:\s+{re.escape(expected)}\s*$", audit) is None:
            raise RuntimeError(f"Link probe lacks the expected ELF {field}: {expected}")
    if f"[Requesting program interpreter: {port.interpreter}]" not in audit or port.float_abi not in audit:
        raise RuntimeError("Link probe has the wrong GNU loader or floating-point ABI")
    glibc_versions = re.findall(r"\bName: GLIBC_(\d+\.\d+(?:\.\d+)?)\b", audit)
    if not glibc_versions:
        raise RuntimeError("GNU link probe lacks glibc symbol requirements")
    return max(glibc_versions, key=lambda value: tuple(map(int, value.split("."))))


def preflight_linux_port(layout, *, target: str, build_dependencies: bool) -> Path:
    """Record exact compiler and link diagnostics separately from runtime qualification."""
    port = PORTS[target]
    rust = layout.emulebb_rust_repo_root.resolve()
    if not re.search(r'(?m)^channel\s*=\s*"1\.98\.1"\s*$', (rust / "rust-toolchain.toml").read_text(encoding="utf-8")):
        raise RuntimeError("The Linux-port probe toolchain must match Rust's toolchain pin")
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
              "target": target, "distribution": "Debian 13", "sources": identity,
              "cargoLockSha256": _sha256(rust / "Cargo.lock"), "producerRecipeSha256": _sha256(RECIPE),
              "producerBase": RECIPE.read_text(encoding="utf-8").splitlines()[1].removeprefix("FROM "),
              "sysrootSnapshot": "20261130T000000Z", "guestPlan": port.qemu_machine,
              "publicationEligible": False, "runtimeExecuted": False}
    print(f"Linux port diagnostics: {scratch}", flush=True)
    image = f"local/emulebb-linux-port-preflight:{run_id}"
    try:
        (scratch / "probe.c").write_text(C_PROBE, encoding="ascii", newline="\n")
        (scratch / "probe.rs").write_text(RUST_PROBE, encoding="ascii", newline="\n")
        (scratch / "probe.sh").write_text(PROBE, encoding="ascii", newline="\n")
        with LinuxDocker() as docker:
            if docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip() != "amd64":
                raise RuntimeError("Linux-port preflight requires a native AMD64 cross-toolchain host")
            try:
                command = [*docker.prefix, "docker", "build", "--platform", "linux/amd64", "--tag", image,
                           "--build-arg", f"RUST_TARGET={target}", "--build-arg", f"GNU_TRIPLE={port.gnu_triple}",
                           "--build-arg", f"DEBIAN_ARCH={port.debian_architecture}", docker.path(RECIPE.parent)]
                with (scratch / "toolchain.log").open("w", encoding="utf-8") as log:
                    subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=420)
                report["toolchainImageId"] = docker.run("image", "inspect", "--format", "{{.Id}}", image,
                                                          capture=True, timeout=30).stdout.strip()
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
                if build_dependencies:
                    names = target.replace("-", "_")
                    mounts = ["--mount", output, "--mount", f"type=bind,source={docker.path(rust)},target=/rust,readonly"]
                    for name in ("miniupnp", "pcpnatpmp"):
                        mounts.extend(("--mount", f"type=bind,source={docker.path(sources[name])},target=/native/{name},readonly"))
                    dependency_environment = [
                        "--env", f"CARGO_TARGET_{names.upper()}_LINKER={compiler}",
                        "--env", f"CC_{names}={compiler}", "--env", f"AR_{names}={port.gnu_triple}-ar",
                        "--env", "CARGO_PROFILE_TEST_DEBUG=0",
                        "--env", "CARGO_HOME=/diagnostic/cargo-home", "--env", "HOME=/diagnostic",
                        "--env", "MINIUPNP_ROOT=/native/miniupnp", "--env", "PCPNATPMP_ROOT=/native/pcpnatpmp",
                    ]
                    # Core links SQLite and AWS-LC TLS. Include both native NAT crates explicitly.
                    run_owned_container(docker, ["--rm", "--user", user, *mounts, *environment, *dependency_environment,
                                                 "--workdir", "/rust", image, "cargo", "test", "--locked", "--no-run",
                                                 "--lib", "--jobs", "2", "--target", target, "--target-dir", "/diagnostic/target",
                                                 "-p", "emulebb-core", "-p", "emulebb-miniupnpc", "-p", "emulebb-pcpnatpmp"],
                                        scratch / "dependencies.log", timeout=900)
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
