"""Cross-target Rust validation shared by local WSL Docker and GitHub.

Compilation and ELF inspection do not qualify an Android device or an APK.
Runtime qualification belongs to the Android package/emulator harness.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import struct
from tempfile import TemporaryDirectory
import tomllib
from uuid import uuid4

from .android_inputs import tool_inputs
from .android_toolchain import prepare_toolchain
from .config import resolve_required_cargo_target_dir, resolve_required_workspace_roots
from .linux_containers import LinuxDocker, _builder_user, linux_quality_plan, run_owned_container
from .release_support import _safe_path
from .rust_artifacts import matches_test_executable

TARGETS = {"arm64-v8a": ("aarch64-linux-android", 183), "x86_64": ("x86_64-linux-android", 62)}
ARMV7_ABI = "armeabi-v7a"
ARMV7_RUST_TARGET = "armv7-linux-androideabi"
ARMV7_CLANG_TARGET = "armv7a-linux-androideabi"
ARMV7_SYSROOT_TARGET = "arm-linux-androideabi"
X86_ABI = "x86"
X86_RUST_TARGET = "i686-linux-android"
TARGETS_32 = {ARMV7_ABI: (ARMV7_RUST_TARGET, 40), X86_ABI: (X86_RUST_TARGET, 3)}
ELF_TARGETS = {**TARGETS, **TARGETS_32}
PAGE_SIZE_32 = 4096
ANDROID_RUST_CHANNEL = "1.101.0"
MIN_API = 28
PAGE_SIZE = 16384
SYSTEM_LIBRARIES = frozenset({"libc.so", "libm.so", "libdl.so", "liblog.so", "libandroid.so", "libz.so"})
NDK_LLVM_PATH = "toolchains/llvm/prebuilt/linux-x86_64"


@dataclass(frozen=True)
class AndroidSourcePaths:
    """Actual build roots for optional path normalization across Android builds."""
    source: str | PurePosixPath
    miniupnp: str | PurePosixPath
    pcpnatpmp: str | PurePosixPath
    cargo_home: str | PurePosixPath
    cargo_target: str | PurePosixPath


def _android_path_remaps(paths: AndroidSourcePaths, ndk: PurePosixPath, version: str) -> list[str]:
    mapping = {}
    for root, canonical in (
        (paths.source, "/source"),
        (paths.miniupnp, "/native/miniupnp"),
        (paths.pcpnatpmp, "/native/pcpnatpmp"),
        (paths.cargo_home, "/apk-cargo-home"),
        (paths.cargo_target, "/apk-cargo-target"),
        (ndk, str(_linux_ndk_root(version))),
    ):
        actual = PurePosixPath(root)
        if (not actual.is_absolute() or len(actual.parts) < 2 or ".." in actual.parts
                or any(character in str(actual) for character in "=\0\r\n\x1f")):
            raise ValueError("Android remap roots must be absolute Linux subdirectories without flag separators")
        if actual in mapping:
            raise ValueError("Android remap roots must be distinct")
        mapping[actual] = canonical
    # WHY: rustc uses the last matching prefix. Nested actual roots must override their ancestors.
    return [f"{root}={mapping[root]}" for root in sorted(mapping, key=lambda path: (len(path.parts), str(path)))]


def needed_libraries(readelf: str) -> list[str]:
    """Read llvm-readelf's dynamic dependency names; never implement another ELF parser."""
    if not isinstance(readelf, str) or "Dynamic section" not in readelf:
        raise RuntimeError("Android dependency proof requires llvm-readelf dynamic output")
    names = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", readelf)
    if len(names) != len(set(names)) or any("/" in name or "\\" in name for name in names):
        raise RuntimeError("Android dynamic dependencies contain invalid library names")
    return sorted(names)


def _linux_ndk_root(
    version: str, *, sdk_root: str | PurePosixPath | None = None, ndk_root: str | PurePosixPath | None = None,
) -> PurePosixPath:
    if sdk_root is not None and ndk_root is not None:
        raise ValueError("Specify either the Android SDK root or the Android NDK root")
    # WHY: the selected roots refer to Linux even when Windows drives the container build.
    if ndk_root is None:
        sdk = PurePosixPath("/opt/android-tools/sdk" if sdk_root is None else sdk_root)
        ndk = sdk / "ndk" / version
    else:
        ndk = PurePosixPath(ndk_root)
    if not ndk.is_absolute():
        raise ValueError("Android toolchain root must be an absolute Linux path")
    return ndk


def audit_android_runtime_dependencies(
    output: Path, report_root: Path, abi: str, binary: Path, *,
    run: Callable[[list[str], Path], None], execution_path: Callable[[Path], str] = str,
    ndk_root: str | PurePosixPath | None = None,
) -> dict:
    """Audit and retain runtime dependencies using the caller's verified Linux NDK and command logs."""
    from .release import _sha256
    inputs = tool_inputs()["assets"]["ndk"]
    ndk = _linux_ndk_root(inputs["version"], ndk_root=ndk_root)
    llvm = ndk / NDK_LLVM_PATH
    readelf = str(llvm / "bin/llvm-readelf")

    def dynamic(path: str, name: str) -> str:
        log = report_root / (abi + "-" + name + "-needed.txt")
        run([readelf, "--dynamic", "--wide", path], log)
        return log.read_text(encoding="utf-8")

    text = dynamic(execution_path(binary), "daemon")
    needed = needed_libraries(text)
    if set(needed) - SYSTEM_LIBRARIES - {"libc++_shared.so"}:
        raise RuntimeError("Android executable has unresolved non-system dependencies")
    result = {"needed": needed, "readelf": text, "bundled": []}
    if "libc++_shared.so" in needed:
        root = report_root / "runtime-libs" / abi
        root.mkdir(parents=True)
        sysroot_target = ARMV7_SYSROOT_TARGET if abi == ARMV7_ABI else ELF_TARGETS[abi][0]
        source = str(llvm / "sysroot/usr/lib" / sysroot_target / "libc++_shared.so")
        library, notice = root / "libc++_shared.so", root / "NOTICE.toolchain"
        for src, target in ((source, library), (str(ndk / "NOTICE.toolchain"), notice)):
            log = report_root / (abi + "-" + target.name + "-copy.log")
            run(["cp", src, execution_path(target)], log)
        library_text = dynamic(source, "libcxx")
        dependencies = needed_libraries(library_text)
        if set(dependencies) - SYSTEM_LIBRARIES:
            raise RuntimeError("Pinned Android C++ runtime has unresolved dependencies")
        result["bundled"].append({
            "name": library.name, "path": library.relative_to(output).as_posix(),
            "sha256": _sha256(library), "sizeBytes": library.stat().st_size,
            "elfAudit": audit_android_elf(library, abi, shared_library=True),
            "needed": dependencies, "readelf": library_text,
            "licensePath": notice.relative_to(output).as_posix(), "licenseSha256": _sha256(notice),
            "ndkVersion": inputs["version"], "ndkArchiveSha256": inputs["sha256"],
        })
    return result


def _runtime_dependencies(docker, base: list[str], image: str, output: Path,
                          report_root: Path, abi: str, binary: Path) -> dict:
    def run(command: list[str], log: Path) -> None:
        run_owned_container(docker, [*base, "--network", "none", image, *command], log, timeout=120)

    return audit_android_runtime_dependencies(
        output, report_root, abi, binary, run=run,
        execution_path=lambda path: "/output/" + path.relative_to(output).as_posix(),
    )


def compiler_environment(
    abi: str, *, min_api: int = MIN_API, sdk_root: str | PurePosixPath | None = None,
    ndk_root: str | PurePosixPath | None = None, source_paths: AndroidSourcePaths | None = None,
) -> dict[str, str]:
    """Select API-specific NDK drivers in the container or an explicit Linux toolchain."""
    if min_api not in {MIN_API, 31} or abi not in ELF_TARGETS or (abi == X86_ABI and min_api != MIN_API):
        raise ValueError("Unsupported Android ABI or minimum compiler API")
    version = tool_inputs()["assets"]["ndk"]["version"]
    ndk = _linux_ndk_root(version, sdk_root=sdk_root, ndk_root=ndk_root)
    target, _machine = ELF_TARGETS[abi]
    driver = ARMV7_CLANG_TARGET if abi == ARMV7_ABI else target
    page_size = PAGE_SIZE_32 if abi in TARGETS_32 else PAGE_SIZE
    compiler = ndk / NDK_LLVM_PATH / "bin"
    key = target.replace("-", "_")
    clang = str(compiler / f"{driver}{min_api}-clang")
    env = {f"CARGO_TARGET_{key.upper()}_LINKER": clang,
           f"CC_{key}": clang, f"CXX_{key}": clang + "++",
           f"AR_{key}": str(compiler / "llvm-ar"), f"RANLIB_{key}": str(compiler / "llvm-ranlib")}
    link = f"link-arg=-Wl,-z,max-page-size={page_size}"
    if source_paths is None:
        env["RUSTFLAGS"] = f"-C {link}"
    else:
        remaps = _android_path_remaps(source_paths, ndk, version)
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(["-C", link, *(f"--remap-path-prefix={entry}" for entry in remaps)])
        # WHY: cc-rs otherwise splits C flags on spaces in the actual source paths.
        cflags = shlex.join(f"-ffile-prefix-map={entry}" for entry in remaps)
        env.update({f"CFLAGS_{key}": cflags, f"CXXFLAGS_{key}": cflags, "CC_SHELL_ESCAPED_FLAGS": "1"})
    return env


def audit_android_elf(binary: Path, abi: str, *, shared_library: bool = False) -> dict:
    """Reject incorrect CPU, load alignment and Android loader layouts."""
    with binary.open("rb") as stream:
        return audit_android_elf_stream(stream, binary.stat().st_size, abi, shared_library=shared_library)


def audit_android_elf_stream(stream, size: int, abi: str, *, shared_library: bool = False) -> dict:
    """Apply the same bounded ELF audit to regular files and archived members."""
    if abi not in ELF_TARGETS:
        raise ValueError("Unknown Android ABI")
    is_32_bit = abi in TARGETS_32
    header_size = 52 if is_32_bit else 64
    elf_class = 1 if is_32_bit else 2
    page_size = PAGE_SIZE_32 if is_32_bit else PAGE_SIZE
    expected_machine = ELF_TARGETS[abi][1]
    program_header = struct.Struct("<IIIIIIII" if is_32_bit else "<IIQQQQQQ")
    header = stream.read(header_size)
    if len(header) != header_size or header[:6] != b"\x7fELF" + bytes((elf_class, 1)):
        raise RuntimeError("Android native payload does not match the expected little-endian ELF class")
    kind, machine = struct.unpack_from("<HH", header, 16)
    offset = struct.unpack_from("<I" if is_32_bit else "<Q", header, 28 if is_32_bit else 32)[0]
    entry_size, count = struct.unpack_from("<HH", header, 42 if is_32_bit else 54)
    if kind != 3 or machine != expected_machine or entry_size != program_header.size or not 1 <= count <= 128:
        raise RuntimeError("Android ELF type, CPU or program headers do not match the target")
    if offset < header_size or offset + count * entry_size > size:
        raise RuntimeError("Android ELF program headers are out of bounds")
    stream.seek(offset)
    program_headers = stream.read(count * entry_size)
    if len(program_headers) != count * entry_size:
        raise RuntimeError("Android ELF program headers are truncated")
    loads = []
    interpreters = []
    for segment in program_header.iter_unpack(program_headers):
        # WHY: ELF32 stores p_flags after p_memsz, while ELF64 stores it after p_type.
        if is_32_bit:
            segment_type, file_offset, address, _physical, file_size, memory_size, _flags, alignment = segment
        else:
            segment_type, _flags, file_offset, address, _physical, file_size, memory_size, alignment = segment
        if file_offset + file_size > size or file_size > memory_size:
            raise RuntimeError("Android ELF segment is out of bounds")
        if segment_type == 1:
            if alignment < page_size or alignment & (alignment - 1) or file_offset % page_size != address % page_size:
                raise RuntimeError(f"Android ELF load segments must support {page_size // 1024}KB pages")
            loads.append(alignment)
        elif segment_type == 3:
            if not 1 <= file_size <= 256:
                raise RuntimeError("Android ELF interpreter is invalid")
            stream.seek(file_offset)
            interpreters.append(stream.read(file_size))
    loader = b"/system/bin/linker\0" if is_32_bit else b"/system/bin/linker64\0"
    expected = [] if shared_library else [loader]
    if not loads or interpreters != expected:
        raise RuntimeError("Android ELF must use the expected Bionic loader and load segments")
    return {"abi": abi, "elfMachine": machine, "pageSize": page_size,
            "loadAlignments": loads, "sharedLibrary": shared_library}


def validation_plan(rust: Path, abi: str) -> list[tuple[str, list[str]]]:
    """Reuse the canonical Clippy/diagnostics definitions for each Android target."""
    target, _machine = TARGETS[abi]
    plan = linux_quality_plan(rust, target)
    for _label, command in plan:
        command.insert(1, "--offline")
    plan.extend([
        ("workspace-test-link", ["test", "--locked", "--offline", "--workspace", "--no-run", "--target", target]),
        ("release-link", ["build", "--locked", "--offline", "--release", "--target", target,
                          "-p", "emulebb-daemon", "--bin", "emulebb-rust"]),
    ])
    return plan


def _tls_test_executables(messages: str, output: Path, target_dir: Path) -> dict[str, Path]:
    """Select the two exact library test artifacts, never a guessed target glob."""
    selected = {}
    debug = PurePosixPath("/output", *target_dir.relative_to(output).parts, TARGETS["x86_64"][0], "debug")
    for line in messages.splitlines():
        item = json.loads(line)
        if item.get("reason") != "compiler-artifact" or not item.get("profile", {}).get("test"):
            continue
        target = item.get("target", {})
        for role in ("core", "daemon"):
            if (target.get("name") != "emulebb_" + role or target.get("kind") != ["lib"]
                    or target.get("src_path") != f"/source/crates/emulebb-{role}/src/lib.rs"):
                continue
            executable = item.get("executable")
            if not isinstance(executable, str) or not executable.startswith("/output/") or role in selected:
                raise RuntimeError("Android TLS proof requires exactly one executable per library")
            package = f"emulebb-{role}"
            if (item.get("manifest_path") != f"/source/crates/{package}/Cargo.toml"
                    or item.get("filenames") != [executable]
                    or not matches_test_executable(executable, debug, package=package, target=target["name"])):
                raise RuntimeError("Android TLS test artifact escaped its owned x86_64 target")
            path = _safe_path(output, output / executable.removeprefix("/output/"))
            if not path.is_file():
                raise RuntimeError("Android TLS test executable was not produced")
            selected[role] = path
    if set(selected) != {"core", "daemon"}:
        raise RuntimeError("Android TLS proof is missing a required library test executable")
    return selected


def _export_tls_payload(docker, base: list[str], image: str, output: Path, directory: Path,
                        provenance: dict, executables: dict[str, Path], *, version: str, channel: str) -> dict:
    """Freeze audited Android library test bytes for the fixed guest TLS proof."""
    from . import release

    root = directory / "tls-payload"
    root.mkdir(mode=0o700)
    files, dependencies = {}, {}
    names = {"core": "core-tests", "daemon": "daemon-tests", "runtime": "emulebb-rust"}
    if set(executables) != set(names):
        raise RuntimeError("Android first-launch proof requires both test libraries and the production daemon")
    for role, executable in executables.items():
        audit = audit_android_elf(executable, "x86_64")
        dependency_root = directory / ("tls-" + role)
        dependency_root.mkdir()
        closure = _runtime_dependencies(docker, base, image, output, dependency_root, "x86_64", executable)
        dependencies[role] = closure
        sources = [(names[role], executable, audit)]
        for library in closure["bundled"]:
            sources.append((library["name"], output / library["path"], library["elfAudit"]))
        for name, source, elf in sources:
            if name not in {*names.values(), "libc++_shared.so"}:
                raise RuntimeError("Unexpected Android TLS runtime dependency")
            if source.is_symlink() or not source.resolve().is_relative_to(output.resolve()):
                raise RuntimeError("Android TLS runtime dependency escaped its owned output")
            size = source.stat().st_size
            if not 0 < size <= 1024**3:
                raise RuntimeError("Android TLS test artifact exceeds its bounded payload size")
            identity = {"sha256": release._sha256(source), "sizeBytes": size, "elf": elf}
            if name in files:
                if files[name] != identity:
                    raise RuntimeError("Android TLS libraries require conflicting runtime dependency bytes")
                continue
            target = root / name
            shutil.copyfile(source, target)
            if release._sha256(target) != identity["sha256"]:
                raise RuntimeError("Android TLS payload changed during staging")
            files[name] = identity
    value = {"schema": "emulebb.android.tls-payload/2", "status": "passed", "abi": "x86_64",
             "sourceDirty": False, "source": provenance["source"], "files": files,
             "buildIdentity": {"version": version, "channel": channel, "platform": "x64", "build": "release",
                               "sourceRevision": provenance["source"]["emulebbRust"]["commit"]},
             "runtimeDependencies": dependencies, "runtimeExecution": "not-run",
             "origin": provenance["origin"], "workflow": provenance["workflow"]}
    manifest = root / "manifest.json"
    manifest.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"path": manifest.relative_to(output).as_posix(), "sha256": release._sha256(manifest)}


def require_rust_toolchain(source: Path) -> None:
    """Reject a stale client pin before fetching the NDK or compiling a single crate."""
    manifest = source / "rust-toolchain.toml"
    try:
        config = tomllib.loads(manifest.read_text(encoding="utf-8"))
        channel = config["toolchain"]["channel"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError("Android validation requires a readable Rust toolchain channel") from exc
    if channel != ANDROID_RUST_CHANNEL:
        raise ValueError(
            f"Android validation requires Rust {ANDROID_RUST_CHANNEL}, source selects {channel!r}. "
            "Update the reviewed Rust source pin and Android toolchain together."
        )


@contextmanager
def _compile_root(output: Path, *, hosted: bool, tls_payload: bool) -> Iterator[Path]:
    """Retain ordinary Cargo caches, isolating only the one-shot hosted TLS build."""
    if not (hosted and tls_payload):
        yield output
        return
    # WHY: the guest needs a fresh 12 GiB data partition after compilation.
    # Reclaim only our own throwaway targets and registry, never a shared cache.
    parent = _safe_path(output, output / "tmp")
    parent.mkdir(exist_ok=True)
    with TemporaryDirectory(prefix="android-tls-build-", dir=parent) as directory:
        yield Path(directory)


def validate_android(layout, *, abis: tuple[str, ...] = ("arm64-v8a", "x86_64"), wsl_distro: str = "Ubuntu",
                     release_version: str | None = None, channel: str = "development",
                     expected_source_sha: str | None = None, tls_payload: bool = False,
                     use_ci_image_mirrors: bool = False) -> Path:
    """Compile both Android CPUs without publishing any local build output."""
    from . import release

    if not abis or len(set(abis)) != len(abis) or any(abi not in TARGETS for abi in abis):
        raise ValueError("Select unique supported Android ABIs")
    if tls_payload and abis != ("x86_64",):
        raise ValueError("Android TLS guest payload requires only the native x86_64 guest ABI")
    _workspace, output = resolve_required_workspace_roots()
    resolve_required_cargo_target_dir(output)
    if output != layout.output_root.resolve():
        raise RuntimeError("Android validation requires the inherited output root")
    rust = layout.emulebb_rust_repo_root
    provenance = release._emulebb_rust_package_provenance(layout, rust)
    require_rust_toolchain(rust)
    version = release_version or release._emulebb_rust_workspace_version(rust)
    if channel not in {"development", "nightly", "stable"} or not release._is_release_version(version):
        raise ValueError("Android compilation requires a valid explicit distribution identity")
    if channel == "nightly" and release_version is None:
        raise ValueError("Android nightly compilation requires its release version")
    if channel == "stable":
        from .android_package import identity

        if release_version is None or expected_source_sha is None:
            raise ValueError("Android stable compilation requires its release version and source revision")
        identity(release_version, channel, expected_source_sha)
        release._assert_emulebb_rust_version_matches(rust, release_version)
    if expected_source_sha is not None and provenance["source"]["emulebbRust"]["commit"] != expected_source_sha:
        raise RuntimeError("Android compilation source differs from the expected source revision")
    toolchain_report = prepare_toolchain(layout, wsl_distro=wsl_distro, hosted=provenance["origin"] == "github-actions",
                                         use_ci_image_mirrors=use_ci_image_mirrors)
    report = output / "reports/rust-android" / uuid4().hex / "validation.json"
    report.parent.mkdir(parents=True)
    value = {"schema": "emulebb.rust.android-validation/1", "status": "running", "source": provenance,
             "minApi": MIN_API, "inputs": tool_inputs(), "toolchainReport": str(toolchain_report),
             "runtimeExecution": "not-run", "version": version, "channel": channel,
             "checks": [], "elf": {}, "binaries": {}, "runtimeDependencies": {}}
    try:
        hosted = provenance["origin"] == "github-actions"
        with (_compile_root(output, hosted=hosted, tls_payload=tls_payload) as build_root,
              LinuxDocker(wsl_distro) as docker):
            user = _builder_user(docker)
            uid, gid = user.split(":")
            if uid == "0":
                raise RuntimeError("Android compilation requires a non-root Linux/WSL operator")
            owner = f"uid-{uid}-gid-{gid}"
            home = build_root / "cache/rust-android-home" / owner
            cargo_home = build_root / "cache/cargo-android" / owner
            target_dir = build_root / "builds/rust" / ("target-android-" + owner)
            for path in (home, cargo_home, target_dir):
                if not path.resolve().is_relative_to(output):
                    raise RuntimeError("Android build paths must remain inside the operator output root")
                path.mkdir(parents=True, exist_ok=True)
            miniupnp, pcpnatpmp = release._emulebb_rust_native_source_roots(layout)
            mounts = ["--mount", f"type=bind,source={docker.path(output)},target=/output",
                      "--mount", f"type=bind,source={docker.path(rust)},target=/source,readonly",
                      "--mount", f"type=bind,source={docker.path(miniupnp)},target=/native/miniupnp,readonly",
                      "--mount", f"type=bind,source={docker.path(pcpnatpmp)},target=/native/pcpnatpmp,readonly"]
            from .rust_source_cache import container_cargo_jobs, ensure_rust_source_cache
            cargo_jobs = container_cargo_jobs(docker=docker)
            print(f"Cargo jobs (Android): {cargo_jobs}", flush=True)
            child = {"HOME": "/output/" + home.relative_to(output).as_posix(),
                     "CARGO_HOME": "/output/" + cargo_home.relative_to(output).as_posix(),
                     "CARGO_TARGET_DIR": "/output/" + target_dir.relative_to(output).as_posix(),
                     "MINIUPNP_ROOT": "/native/miniupnp", "PCPNATPMP_ROOT": "/native/pcpnatpmp",
                     "CARGO_BUILD_JOBS": str(cargo_jobs), "RUSTUP_TOOLCHAIN": ANDROID_RUST_CHANNEL,
                     "EMULEBB_SOURCE_REVISION": provenance["source"]["emulebbRust"]["commit"],
                     "EMULEBB_RELEASE_VERSION": version,
                     "EMULEBB_RELEASE_CHANNEL": channel}
            environment = [arg for name, item in child.items() for arg in ("--env", f"{name}={item}")]
            base = ["--rm", "--platform", "linux/amd64", "--user", user, "--read-only",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777", *mounts, *environment,
                    "--workdir", "/source"]
            image = "local/emulebb-android-toolchain:reviewed"

            cache_invocation = 0
            def cache_cargo(arguments):
                nonlocal cache_invocation
                cache_invocation += 1
                return run_owned_container(docker, [*base, image, "cargo", *arguments],
                                           report.parent / f"source-cache-{cache_invocation}.log",
                                           timeout=120, capture=True)

            def check(label: str, command: list[str], *, abi: str | None = None, capture: bool = False) -> str:
                log = report.parent / (label + ".log")
                check_value = {"label": label, "command": command, "status": "failed", "log": str(log)}
                value["checks"].append(check_value)
                extra = compiler_environment(abi) if abi else {}
                arguments = [*base, "--network", "none" if abi else "bridge",
                             *[arg for name, item in extra.items() for arg in ("--env", f"{name}={item}")],
                             image, "cargo", *command]
                print(f"Android {label}; log: {log}", flush=True)
                try:
                    result = run_owned_container(docker, arguments, log, timeout=None,
                                                 **({"capture": True} if capture else {}))
                    check_value["status"] = "passed"
                    return result
                finally:
                    report.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")

            # Cargo also compiles host build dependencies and procedural macros.
            # Fetch the complete lockfile before disabling network access.
            check("fetch-locked", ["fetch", "--locked"])
            ensure_rust_source_cache(layout, target=target_dir, runner=cache_cargo,
                                     execution_source="/source", execution_target=child["CARGO_TARGET_DIR"],
                                     native_roots=(miniupnp, pcpnatpmp),
                                     execution_identity={"image": image, "inputs": tool_inputs()})
            for abi in abis:
                binary = target_dir / TARGETS[abi][0] / "release/emulebb-rust"
                if release_version is not None:
                    if binary.is_symlink() or not binary.resolve().is_relative_to(target_dir.resolve()):
                        raise RuntimeError("Android final executable must remain inside its owned target")
                    # Do not export an old development executable if a producer
                    # fails to recreate the final link under the nightly identity.
                    binary.unlink(missing_ok=True)
                artifacts = None
                for label, command in validation_plan(rust, abi):
                    capture = tls_payload and label == "workspace-test-link"
                    if capture:
                        command = [*command, "--message-format=json"]
                    result = check(abi + "-" + label, command, abi=abi, capture=capture)
                    if capture:
                        artifacts = _tls_test_executables(result, output, target_dir)
                value["elf"][abi] = audit_android_elf(binary, abi)
                value["binaries"][abi] = {"path": binary.relative_to(output).as_posix(),
                                         "sha256": release._sha256(binary),
                                         "sizeBytes": binary.stat().st_size}
                if release_version is not None:
                    value["runtimeDependencies"][abi] = _runtime_dependencies(
                        docker, base, image, output, report.parent, abi, binary,
                    )
                if tls_payload:
                    if artifacts is None:
                        raise RuntimeError("Android TLS export requires the successful canonical workspace test-link")
                    value["tlsPayload"] = _export_tls_payload(
                        docker, base, image, output, report.parent, provenance, {**artifacts, "runtime": binary},
                        version=version, channel=channel)
                    if hosted:
                        # Retain the validated runtime path after releasing the compiler directory.
                        retained = output / value["tlsPayload"]["path"]
                        value["binaries"][abi]["path"] = retained.with_name("emulebb-rust").relative_to(output).as_posix()
        release._assert_emulebb_rust_package_provenance(layout, rust, provenance)
        value["status"] = "passed"
    except BaseException as error:
        value.update(status="failed", error=str(error))
        raise
    finally:
        report.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    return report
