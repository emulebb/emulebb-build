"""Dependency and app build orchestration."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import os
import re
import shutil
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

from .build_state import BuildSession
from .cmake import (
    count_warnings,
    invoke_cmake_dependency_build,
    remove_tree_if_present,
    static_msvc_runtime_cmake_arguments,
)
from .config import BuildClientsOptions, WorkspaceOptions
from .git import git_output, repo_branch, test_app_branch_allowed
from .layout import WorkspaceLayout, file_token
from .msbuild import env_override, invoke_msbuild_project
from .process import find_tool
from .python_runtime import download_verified
from .toolchain import get_cmake_path, get_dumpbin_path, get_perl_path
from .topology import AMULE_UPSTREAM_URL, ED2K_SERVER_UPSTREAM_URL, load_json, write_json

APP_EXE_NAME = "emulebb.exe"
DIAGNOSTICS_APP_EXE_NAME = "emulebb-diagnostics.exe"
DIAGNOSTIC_INSTRUMENTATION_ENV_FLAGS = (
    ("EMULEBB_ENABLE_STARTUP_DIAGNOSTICS", "EnableStartupDiagnostics"),
    ("EMULEBB_ENABLE_PACKET_DIAGNOSTICS", "EnablePacketDiagnostics"),
    ("EMULEBB_ENABLE_UPLOAD_SLOT_DIAGNOSTICS", "EnableUploadSlotDiagnostics"),
    ("EMULEBB_ENABLE_DOWNLOAD_SLOT_DIAGNOSTICS", "EnableDownloadSlotDiagnostics"),
    ("EMULEBB_ENABLE_BAD_PEER_DIAGNOSTICS", "EnableBadPeerDiagnostics"),
    ("EMULEBB_ENABLE_KAD_DIAGNOSTICS", "EnableKadDiagnostics"),
)


def package_app_exe_name(package_flavor: str = "standard") -> str:
    """Returns the eMuleBB executable name for a release package flavor."""

    if package_flavor == "standard":
        return APP_EXE_NAME
    if package_flavor == "diagnostics":
        return DIAGNOSTICS_APP_EXE_NAME
    raise RuntimeError(f"Unsupported eMuleBB package flavor: {package_flavor}")


def app_pdb_name_for_exe(executable_name: str) -> str:
    """Returns the PDB file name matching one executable name."""

    return Path(executable_name).with_suffix(".pdb").name


def enabled_from_env_value(value: str) -> bool:
    """Returns whether a workspace boolean environment override is enabled."""

    return value.strip().lower() not in {"0", "false", "no", "off"}


def build_libs(layout: WorkspaceLayout, options: WorkspaceOptions, *, clean: bool) -> None:
    """Builds the workspace-owned third-party dependency set."""

    layout.require_mfc_harness()
    session = BuildSession(layout=layout, options=options, command_name="build libs", clean=clean)
    try:
        third_party = layout.resolve_workspace_path("repos/third_party")
        target = "Rebuild" if clean else "Build"
        toolset_property = default_platform_toolset_property(layout)
        dependency_max_cpu_count = 1 if options.platform == "ARM64" else None
        if options.platform == "ARM64":
            ensure_arm64_override_targets(layout)

        invoke_msbuild_project(
            session,
            project_path=third_party / "emulebb-cryptopp" / "cryptlib.vcxproj",
            extra_properties=crypto_pp_properties(layout, options.platform),
            environment_overrides=crypto_pp_environment(options.platform),
            target=target,
            step_name="DEP cryptopp",
            max_cpu_count=dependency_max_cpu_count,
        )
        invoke_msbuild_project(
            session,
            project_path=third_party / "emulebb-id3lib" / "libprj" / "id3lib.vcxproj",
            extra_properties=(toolset_property, *id3lib_properties(options.configuration, options.platform)),
            target=target,
            step_name="DEP id3lib",
            max_cpu_count=dependency_max_cpu_count,
        )
        invoke_msbuild_project(
            session,
            project_path=third_party / "emulebb-miniupnp" / "miniupnpc" / "msvc" / "miniupnpc.vcxproj",
            extra_properties=(toolset_property,),
            target=target,
            step_name="DEP miniupnp",
            max_cpu_count=dependency_max_cpu_count,
        )
        if clean:
            remove_tree_if_present(libpcpnatpmp_build_root(layout, options.platform))
        invoke_cmake_dependency_build(
            session,
            source_directory=third_party / "emulebb-libpcpnatpmp",
            build_directory=libpcpnatpmp_build_root(layout, options.platform),
            target_name="pcpnatpmp",
            step_name="DEP libpcpnatpmp",
            configure_arguments=static_msvc_runtime_cmake_arguments(),
        )
        invoke_msbuild_project(
            session,
            project_path=third_party / "emulebb-resizablelib" / "ResizableLib" / "ResizableLib.vcxproj",
            extra_properties=(toolset_property,),
            target=target,
            step_name="DEP ResizableLib",
            max_cpu_count=dependency_max_cpu_count,
        )
        if clean and options.platform == "x64":
            remove_stale_generated_artifacts(third_party / "emulebb-zlib", "zlib")
            remove_stale_generated_artifacts(third_party / "emulebb-mbedtls", "mbedtls")
        invoke_msbuild_project(
            session,
            project_path=third_party / "emulebb-zlib" / "contrib" / "vstudio" / "vc" / "zlib.vcxproj",
            extra_properties=(toolset_property, f"/p:WorkspaceCMakeExe={get_cmake_path()}"),
            target=target,
            step_name="DEP zlib",
            max_cpu_count=dependency_max_cpu_count,
        )
        invoke_msbuild_project(
            session,
            project_path=mbedtls_project_path(layout),
            extra_properties=(
                toolset_property,
                f"/p:WorkspaceCMakeExe={get_cmake_path()}",
                f"/p:WorkspacePerlExe={get_perl_path()}",
            ),
            target=target,
            step_name="DEP mbedtls",
            max_cpu_count=dependency_max_cpu_count,
        )
        stage_app_dependency_artifacts(layout, options.configuration, options.platform)
        prune_repo_local_dependency_outputs(layout)
    finally:
        session.write_recap()


def build_apps(
    layout: WorkspaceLayout,
    options: WorkspaceOptions,
    *,
    clean: bool,
    app_variant_names: tuple[str, ...],
    enable_startup_diagnostics: bool | None = None,
    enable_diagnostics: bool = False,
) -> None:
    """Builds selected managed app variants."""

    if enable_diagnostics and options.configuration != "Release":
        raise RuntimeError("build app --diagnostics requires --config Release.")

    session = BuildSession(layout=layout, options=options, command_name="build app", clean=clean)
    try:
        assert_app_layout(layout)
        selected_variant_names = app_variant_names
        if enable_diagnostics and not selected_variant_names:
            selected_variant_names = ("main",)
        variants = selected_app_variants(layout, selected_variant_names)
        if enable_diagnostics:
            unsupported = [variant.name for variant in variants if variant.name != "main"]
            if unsupported:
                raise RuntimeError(
                    "build app --diagnostics is only supported for the main app variant; "
                    f"unsupported variant(s): {', '.join(unsupported)}."
                )
        ensure_app_dependency_artifacts(layout, options, clean=clean)
        target = "Rebuild" if clean else "Build"
        for variant in variants:
            extra_properties = [*app_property_overrides(layout, options.platform)]
            diagnostics_flags: dict[str, bool] = (
                {property_name: True for _env_name, property_name in DIAGNOSTIC_INSTRUMENTATION_ENV_FLAGS}
                if enable_diagnostics
                else {}
            )
            for env_name, property_name in DIAGNOSTIC_INSTRUMENTATION_ENV_FLAGS:
                if enable_diagnostics:
                    enabled = True
                elif env_name == "EMULEBB_ENABLE_STARTUP_DIAGNOSTICS" and enable_startup_diagnostics is not None:
                    enabled = enable_startup_diagnostics
                elif value := env_override(env_name):
                    enabled = enabled_from_env_value(value)
                else:
                    continue
                diagnostics_flags[property_name] = enabled
                extra_properties.append(f"/p:{property_name}={'true' if enabled else 'false'}")
            local_executable_name = APP_EXE_NAME
            if options.configuration == "Release" and all(
                diagnostics_flags.get(property_name, False)
                for _env_name, property_name in DIAGNOSTIC_INSTRUMENTATION_ENV_FLAGS
            ):
                local_executable_name = DIAGNOSTICS_APP_EXE_NAME
                extra_properties.append(f"/p:TargetName={Path(DIAGNOSTICS_APP_EXE_NAME).stem}")
            step_suffix = " diagnostics" if local_executable_name == DIAGNOSTICS_APP_EXE_NAME else ""
            override = env_override(layout.toolset_override_variable)
            if override:
                extra_properties.append(f"/p:PlatformToolset={override}")
            build_output_root = app_build_output_root(
                layout,
                variant.name,
                options.configuration,
                options.platform,
                executable_name=local_executable_name,
            )
            extra_properties.append(f"/p:OutDir={with_trailing_separator(build_output_root / 'bin')}")
            extra_properties.append(f"/p:IntDir={with_trailing_separator(build_output_root / 'obj')}")
            invoke_msbuild_project(
                session,
                project_path=variant.path / "srchybrid" / "emule.vcxproj",
                extra_properties=extra_properties,
                target=target,
                step_name=f"APP {variant.name}{step_suffix}",
            )
            if variant.name == "main":
                verify_app_control_flow_guard(
                    session,
                    binary_path=app_build_binary_path(
                        layout,
                        variant.name,
                        options.configuration,
                        options.platform,
                        executable_name=local_executable_name,
                    ),
                    step_name=f"APP {variant.name}{step_suffix} CFG",
                )
    finally:
        session.write_recap()


def build_clients(layout: WorkspaceLayout, options: WorkspaceOptions, build_options: BuildClientsOptions) -> None:
    """Builds opt-in third-party P2P clients used by live multi-client tests."""

    session = BuildSession(layout=layout, options=options, command_name="build clients", clean=build_options.clean)
    try:
        selected_clients = tuple(dict.fromkeys(build_options.clients or ("emulebb-rust",)))
        for client in selected_clients:
            if client == "amule" and build_options.target_os == "linux":
                build_amule_linux(session, clean=build_options.clean)
            elif client == "amule":
                build_amule_client(session, clean=build_options.clean)
            elif client == "emulebb-rust":
                build_emulebb_rust_client(
                    session,
                    clean=build_options.clean,
                    diagnostics=build_options.diagnostics,
                    target_os=build_options.target_os,
                )
            else:
                raise RuntimeError(f"Unsupported client build target: {client}")
    finally:
        session.write_recap()


def build_ed2k_server(
    layout: WorkspaceLayout, options: WorkspaceOptions, *, clean: bool, upstream_revision: str | None = None,
) -> None:
    """Build the current official server or replay a specific upstream commit."""

    if options.configuration != "Release":
        raise RuntimeError("build ed2k-server supports only --config Release.")
    if options.platform != "x64":
        raise RuntimeError("build ed2k-server currently supports only --platform x64.")
    session = BuildSession(layout=layout, options=options, command_name="build ed2k-server", clean=clean)
    try:
        if upstream_revision is None:
            build_managed_ed2k_server(session, clean=clean)
        else:
            build_upstream_ed2k_server(session, upstream_revision)
    finally:
        session.write_recap()


ED2K_SERVER_LINUX_TARGET = "x86_64-unknown-linux-gnu"
ED2K_SERVER_MANAGED_BUILD = "emulebb.ed2k-server-managed-build/1"
ED2K_SERVER_BINARY = "bin/ed2k-server"


def resolve_current_ed2k_server(layout: WorkspaceLayout) -> str:
    """Fetch the exact published default head, independent of local checkout contents."""
    return _fetch_reference_revision(layout.ed2k_server_repo_root, ED2K_SERVER_UPSTREAM_URL)


def verify_managed_ed2k_server(
    server: Path, *, upstream_tip: str,
) -> dict[str, object]:
    """Verify the staged bytes against the selected official revision."""
    receipt_path = server.parent.parent / "build-receipt.json"
    if server.name != "ed2k-server" or server.parent.name != "bin" or not server.is_file():
        raise RuntimeError(f"Invalid managed ed2k-server executable path: {server}")
    if not receipt_path.is_file():
        raise RuntimeError(f"Missing managed ed2k-server build receipt: {receipt_path}")
    try:
        receipt = load_json(receipt_path)
    except ValueError as error:
        raise RuntimeError(f"Invalid managed ed2k-server build receipt: {receipt_path}") from error
    if (
        receipt.get("schema") != ED2K_SERVER_MANAGED_BUILD
        or receipt.get("sourceUrl") != ED2K_SERVER_UPSTREAM_URL
        or receipt.get("sourceRevision") != upstream_tip
        or receipt.get("upstreamUrl") != ED2K_SERVER_UPSTREAM_URL
        or receipt.get("upstreamTip") != upstream_tip
        or receipt.get("target") != ED2K_SERVER_LINUX_TARGET
        or receipt.get("binary") != ED2K_SERVER_BINARY
        or not re.fullmatch(r"[0-9a-f]{40}", str(receipt.get("builderRevision", "")))
    ):
        raise RuntimeError(f"Managed ed2k-server receipt does not match current sources: {receipt_path}")
    if receipt.get("sha256") != _executable_digest(server):
        raise RuntimeError(f"Managed ed2k-server binary digest differs from its receipt: {server}")
    return receipt


def _executable_digest(binary: Path) -> str:
    with binary.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def build_managed_ed2k_server(session: BuildSession, *, clean: bool, upstream_tip: str | None = None) -> None:
    """Stage a receipt-backed binary built from the official upstream archive."""
    upstream_tip = upstream_tip or resolve_current_ed2k_server(session.layout)
    stage = staged_ed2k_server_root(session.layout)
    if not clean:
        try:
            verify_managed_ed2k_server(
                stage / ED2K_SERVER_BINARY, upstream_tip=upstream_tip,
            )
        except RuntimeError:
            pass
        else:
            print(f"Reusing current managed ed2k-server stage: {stage}")
            return

    builder = Path(__file__).resolve().parent.parent
    builder_revision = git_output(builder, "rev-parse", "HEAD").strip()
    if git_output(builder, "status", "--porcelain").strip():
        raise RuntimeError("Build the managed server from a clean Builder checkout.")
    run_stage = session.log_directory / "ed2k-server"
    _build_archived_ed2k_server(session, upstream_tip, run_stage)
    if (git_output(builder, "rev-parse", "HEAD").strip() != builder_revision
            or git_output(builder, "status", "--porcelain").strip()):
        raise RuntimeError("Builder checkout changed during the managed server build.")

    binary = run_stage / ED2K_SERVER_BINARY
    receipt = run_stage / "build-receipt.json"
    write_json(receipt, {
        "schema": ED2K_SERVER_MANAGED_BUILD,
        "sourceUrl": ED2K_SERVER_UPSTREAM_URL,
        "sourceRevision": upstream_tip,
        "upstreamUrl": ED2K_SERVER_UPSTREAM_URL,
        "upstreamTip": upstream_tip,
        "builderRevision": builder_revision,
        "target": ED2K_SERVER_LINUX_TARGET,
        "binary": ED2K_SERVER_BINARY,
        "sha256": _executable_digest(binary),
    })
    staged_binary = stage / ED2K_SERVER_BINARY
    staged_binary.parent.mkdir(parents=True, exist_ok=True)
    # WHY: publish the receipt last so an interrupted stage cannot attest to
    # different executable bytes. Retain the immutable run-owned copy.
    for source, destination in ((binary, staged_binary), (receipt, stage / receipt.name)):
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temporary:
            temporary_path = Path(temporary.name)
        try:
            shutil.copy2(source, temporary_path)
            temporary_path.replace(destination)
        finally:
            temporary_path.unlink(missing_ok=True)
    print(f"Managed ed2k-server receipt: {stage / receipt.name}")


def _build_archived_ed2k_server(session: BuildSession, revision: str, staged_root: Path) -> None:
    if staged_root.exists():
        raise RuntimeError(f"Run-owned server stage already exists: {staged_root}")
    with tempfile.TemporaryDirectory(prefix="source-", dir=session.log_directory) as temporary:
        archive = Path(temporary) / "source.tar"
        source = Path(temporary) / "source"
        git_output(session.layout.ed2k_server_repo_root, "archive", "--format=tar", f"--output={archive}", revision)
        with tarfile.open(archive, "r:") as tar:
            tar.extractall(source, filter="data")
        build_ed2k_server_service(session, clean=True, repo_root=source, staged_root=staged_root)


def build_upstream_ed2k_server(session: BuildSession, revision: str) -> None:
    """Build the fetched upstream commit into a run-owned stage with a source receipt."""
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise RuntimeError("ed2k-server upstream revision must be a full lowercase commit SHA.")
    managed_repo = session.layout.ed2k_server_repo_root
    upstream_tip = resolve_current_ed2k_server(session.layout)
    if git_output(managed_repo, "merge-base", revision, upstream_tip).strip() != revision:
        raise RuntimeError("Selected ed2k-server revision is outside official default branch history.")
    builder = Path(__file__).resolve().parent.parent
    builder_revision = git_output(builder, "rev-parse", "HEAD").strip()
    if git_output(builder, "status", "--porcelain").strip():
        raise RuntimeError("Build the upstream server from a clean Builder checkout.")

    staged_root = session.log_directory / "ed2k-server"
    _build_archived_ed2k_server(session, revision, staged_root)
    if (git_output(builder, "rev-parse", "HEAD").strip() != builder_revision
            or git_output(builder, "status", "--porcelain").strip()):
        raise RuntimeError("Builder checkout changed during the upstream server build.")
    binary = staged_root / ED2K_SERVER_BINARY
    receipt = staged_root / "build-receipt.json"
    write_json(receipt, {
        "schema": "emulebb.ed2k-server-upstream-build/1",
        "sourceRevision": revision,
        "upstreamRef": "refs/remotes/origin/HEAD",
        "upstreamTip": upstream_tip,
        "upstreamUrl": ED2K_SERVER_UPSTREAM_URL,
        "builderRevision": builder_revision,
        "target": ED2K_SERVER_LINUX_TARGET,
        "binary": ED2K_SERVER_BINARY,
        "sha256": _executable_digest(binary),
    })
    print(f"Upstream ed2k-server receipt: {receipt}")


def build_ed2k_server_service(
    session: BuildSession,
    *,
    clean: bool,
    use_wsl: bool | None = None,
    repo_root: Path | None = None,
    staged_root: Path | None = None,
) -> None:
    """Build the Linux Rust index server and stage its sole runnable binary."""

    repo_root = repo_root or session.layout.ed2k_server_repo_root
    if not (repo_root / "Cargo.toml").is_file():
        raise RuntimeError(f"ed2k-server repository was not found: {repo_root}")

    use_wsl = os.name == "nt" if use_wsl is None else use_wsl
    target_root = session.layout.output_rust_target_root
    if use_wsl:
        target_root = target_root.parent / "target-wsl"
    release_root = target_root / ED2K_SERVER_LINUX_TARGET / "release"
    source_binary = release_root / "ed2k-server"
    staged_root = staged_root or staged_ed2k_server_root(session.layout)
    staged_binary = staged_root / "bin" / "ed2k-server"
    if clean and not use_wsl:
        remove_tree_if_present(staged_root)
        source_binary.unlink(missing_ok=True)
    if not use_wsl:
        staged_binary.parent.mkdir(parents=True, exist_ok=True)

    cargo_arguments = [
        "build",
        "--locked",
        "--release",
        "--target",
        ED2K_SERVER_LINUX_TARGET,
    ]
    cargo_build_jobs = os.environ.get("CARGO_BUILD_JOBS", "").strip()
    if cargo_build_jobs:
        try:
            cargo_build_jobs_count = int(cargo_build_jobs)
        except ValueError as error:
            raise RuntimeError("CARGO_BUILD_JOBS must be a positive integer.") from error
        if cargo_build_jobs_count < 1:
            raise RuntimeError("CARGO_BUILD_JOBS must be a positive integer.")
        cargo_arguments.extend(("--jobs", str(cargo_build_jobs_count)))
    cargo_path = None if use_wsl else find_tool(("cargo.exe", "cargo"))
    if not use_wsl and cargo_path is None:
        raise RuntimeError("build ed2k-server requires Rust cargo on PATH.")

    translated_paths: tuple[tuple[str, str], ...] = ()
    if use_wsl:
        wsl_workspace = wsl_path(session.layout.emule_workspace_root)
        wsl_output = wsl_path(session.layout.output_root)
        wsl_target = wsl_path(target_root)
        wsl_repo = wsl_path(repo_root)
        wsl_source_binary = wsl_path(source_binary)
        wsl_staged_root = wsl_path(staged_root)
        wsl_staged_binary = wsl_path(staged_binary)
        wsl_staged_parent = wsl_staged_binary.rpartition("/")[0]
        translated_paths = (
            (str(session.layout.emule_workspace_root), wsl_workspace),
            (str(session.layout.output_root), wsl_output),
            (str(target_root), wsl_target),
            (str(repo_root), wsl_repo),
        )
        staging_commands = []
        if clean:
            # WHY: Windows deletion followed immediately by a WSL move can leave
            # DrvFS observing the removed destination as a directory. Keep the
            # clean, build, and stage operations in one filesystem view.
            staging_commands.extend(
                (
                    f"rm -rf -- {shlex.quote(wsl_staged_root)}",
                    f"rm -f -- {shlex.quote(wsl_source_binary)}",
                )
            )
        staging_commands.append(f"mkdir -p -- {shlex.quote(wsl_staged_parent)}")
        command = [
            "wsl.exe",
            "--",
            "bash",
            "-lc",
            " && ".join(
                (
                    f"export EMULEBB_WORKSPACE_ROOT={shlex.quote(wsl_workspace)}",
                    f"export EMULEBB_WORKSPACE_OUTPUT_ROOT={shlex.quote(wsl_output)}",
                    f"export CARGO_TARGET_DIR={shlex.quote(wsl_target)}",
                    f"cd {shlex.quote(wsl_repo)}",
                    "exec 1>&2",
                    *staging_commands,
                    "cargo --version",
                    "rustc --version",
                    f"cargo {shlex.join(cargo_arguments)}",
                    (
                        f"if [ {shlex.quote(wsl_source_binary)} -ef {shlex.quote(wsl_staged_binary)} ]; "
                        f"then rm -f -- {shlex.quote(wsl_source_binary)}; "
                        f"else mv -f -- {shlex.quote(wsl_source_binary)} {shlex.quote(wsl_staged_binary)}; fi"
                    ),
                )
            ),
        ]
    else:
        command = [str(cargo_path), *cargo_arguments]

    env = subprocess_os_environ()
    env.update({name: str(value) for name, value in session.layout.subprocess_environment().items()})
    log_path = session.log_directory / "ed2k-server-linux-x64-release.log"
    started_at = time.monotonic()
    try:
        with log_path.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(f"Cargo: {'WSL cargo' if use_wsl else cargo_path}\n")
            stream.write(f"Rust target: {ED2K_SERVER_LINUX_TARGET}\n")
            stream.write(f"CARGO_TARGET_DIR: {target_root}\n")
            for source, translated in translated_paths:
                stream.write(f"WSL path: {source} -> {translated}\n")
            stream.write(" ".join(shlex.quote(part) for part in command) + "\n\n")
            stream.flush()
            if not use_wsl:
                for tool in (cargo_path, find_tool(("rustc.exe", "rustc"))):
                    if tool is None:
                        continue
                    subprocess.run(
                        [str(tool), "--version"],
                        cwd=repo_root,
                        stdout=stream,
                        stderr=subprocess.STDOUT,
                        text=True,
                        check=False,
                        env=env,
                    )
            completed = subprocess.run(
                command,
                cwd=repo_root,
                stdout=stream,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
                env=env,
            )
        if completed.returncode != 0:
            raise RuntimeError(f"ed2k-server build failed with exit code {completed.returncode}. See {log_path}")
        if not use_wsl:
            if not source_binary.is_file():
                raise RuntimeError(f"ed2k-server build did not produce the expected binary: {source_binary}")
            source_binary.replace(staged_binary)
        if not staged_binary.is_file():
            raise RuntimeError(f"Staged ed2k-server binary is missing: {staged_binary}")
        session.add_step(
            name="SERVICE ed2k-server Linux x64",
            succeeded=True,
            log_path=log_path,
            duration_seconds=time.monotonic() - started_at,
            warning_count=count_warnings(log_path),
        )
    except Exception:
        session.add_step(
            name="SERVICE ed2k-server Linux x64",
            succeeded=False,
            log_path=log_path,
            duration_seconds=time.monotonic() - started_at,
            warning_count=count_warnings(log_path),
        )
        raise


def staged_ed2k_server_root(layout: WorkspaceLayout) -> Path:
    """Return the output-root staging directory for the managed index server."""

    return layout.output_tools_root / "ed2k-server"


RUST_CLIENT_TARGETS = {
    "windows": {
        "x86": "i686-pc-windows-msvc",
        "x64": "x86_64-pc-windows-msvc",
        "ARM64": "aarch64-pc-windows-msvc",
    },
    "linux": {
        "x64": "x86_64-unknown-linux-gnu",
        "ARM64": "aarch64-unknown-linux-gnu",
    },
    "macos": {
        "x64": "x86_64-apple-darwin",
        "ARM64": "aarch64-apple-darwin",
    },
}
STALE_EMULEBB_RUST_UI_ARTIFACTS = (
    "emulebb-rust-ui.exe",
    "emulebb-rust-ui.pdb",
    "emulebb_rust_ui.pdb",
)
WINDOWS_FILE_LOCK_RETRY_DELAYS = (0.05, 0.1, 0.2, 0.4, 0.8)


def _retry_windows_file_lock(
    operation: Callable[[], None],
    *,
    path: Path,
    description: str,
) -> None:
    """Retries a bounded artifact operation after transient Windows file locks."""

    delays = WINDOWS_FILE_LOCK_RETRY_DELAYS if os.name == "nt" else ()
    for attempt in range(len(delays) + 1):
        try:
            operation()
            return
        except OSError as exc:
            locked = os.name == "nt" and getattr(exc, "winerror", None) in {32, 33}
            if not locked:
                raise
            if attempt == len(delays):
                raise RuntimeError(
                    f"Could not {description} because another process keeps the file open: {path}"
                ) from exc
            time.sleep(delays[attempt])


def _copy_rust_runtime_artifact(source: Path, destination: Path) -> None:
    _retry_windows_file_lock(
        lambda: shutil.copy2(source, destination),
        path=destination,
        description="replace the staged eMuleBB Rust artifact",
    )


def _remove_rust_runtime_artifact(path: Path) -> None:
    _retry_windows_file_lock(
        lambda: path.unlink(missing_ok=True),
        path=path,
        description="remove the Cargo eMuleBB Rust artifact",
    )


def build_emulebb_rust_client(
    session: BuildSession,
    *,
    clean: bool,
    diagnostics: bool = False,
    target_os: str = "windows",
    release_environment: dict[str, str] | None = None,
) -> None:
    """Builds and stages the headless Rust eMuleBB client under the output root."""
    from .rust_runtime_stage import discard_stage, prepare_stage, stage_root

    description = None
    source = session.layout.emulebb_rust_repo_root
    if source is not None and source.is_dir():
        target = rust_client_target(session.options.platform, target_os=target_os)
        if stage_root(session.layout, target) is not None:
            description = prepare_stage(session.layout, target=target,
                                        flavor="diagnostics" if diagnostics else "regular")
    try:
        _build_emulebb_rust_client(session, clean=clean, diagnostics=diagnostics,
                                  target_os=target_os, runtime_description=description,
                                  release_environment=release_environment)
    finally:
        if description is not None:
            discard_stage(session.layout, description)


def _build_emulebb_rust_client(
    session: BuildSession, *, clean: bool, diagnostics: bool, target_os: str,
    runtime_description: dict | None, release_environment: dict[str, str] | None,
) -> None:
    """Produce the selected native flavor and WebUI before publishing its bundle."""

    repo_root = session.layout.emulebb_rust_repo_root
    if repo_root is None:
        raise RuntimeError("build clients --client emulebb-rust requires repos/emulebb-rust in the workspace manifest.")
    if not repo_root.is_dir():
        raise RuntimeError(f"eMuleBB Rust repo was not found: {repo_root}")
    target = rust_client_target(session.options.platform, target_os=target_os)
    use_wsl = os.name == "nt" and target_os == "linux"
    cargo_path = None if use_wsl else find_tool(("cargo.exe", "cargo"))
    if not use_wsl and cargo_path is None:
        raise RuntimeError("build clients --client emulebb-rust requires Rust cargo on PATH.")
    if target_os == "windows" and session.options.platform == "x86" and find_tool(("nasm.exe", "nasm")) is None:
        raise RuntimeError("Building eMuleBB Rust for Windows x86 requires NASM on PATH for AWS-LC.")
    if clean and runtime_description is None:
        from .rust_runtime_stage import remove_empty_canonical_runtime
        remove_empty_canonical_runtime(staged_emulebb_rust_root(session.layout, target))

    flavor = "diagnostics" if diagnostics else "release"
    # The diagnostics flavor is a distinct bin target (emulebb-rust-diagnostics)
    # so cargo emits emulebb-rust-diagnostics.exe DIRECTLY — same source, distinct
    # name, mirroring the MFC emulebb.exe vs emulebb-diagnostics.exe split.
    bin_name = "emulebb-rust-diagnostics" if diagnostics else "emulebb-rust"
    log_path = session.log_directory / f"client-emulebb-rust-build-{flavor}-{session.options.platform.lower()}.log"
    cargo_arguments = [
        "build",
        "--locked",
        "-p",
        "emulebb-daemon",
        "--bin",
        bin_name,
        "--release",
        "--target",
        target,
    ]
    if diagnostics:
        cargo_arguments.extend(["--features", "packet-diagnostics"])
    if target_os == "linux":
        cargo_arguments.extend(["--bin", "emulebb-profile-init"])
    source_target_root = session.layout.output_rust_target_root
    if use_wsl:
        source_target_root = session.layout.output_rust_target_root.parent / "target-wsl"
        wsl_workspace = wsl_path(session.layout.emule_workspace_root)
        wsl_output = wsl_path(session.layout.output_root)
        wsl_target = wsl_path(source_target_root)
        wsl_repo = wsl_path(repo_root)
        from .rust_source_cache import inherited_native_roots

        # WHY: a WSL login profile can select a stale or unrelated native
        # checkout. Bind both builders to the exact inputs in the host receipt.
        native_roots = inherited_native_roots(session.layout)
        miniupnp, pcpnatpmp = map(wsl_path, native_roots)
        wsl_prefix = (
            f"export EMULEBB_WORKSPACE_ROOT={shlex.quote(wsl_workspace)}",
            f"export EMULEBB_WORKSPACE_OUTPUT_ROOT={shlex.quote(wsl_output)}",
            f"export CARGO_TARGET_DIR={shlex.quote(wsl_target)}",
            f"export MINIUPNP_ROOT={shlex.quote(miniupnp)}",
            f"export PCPNATPMP_ROOT={shlex.quote(pcpnatpmp)}",
            f"cd {shlex.quote(wsl_repo)}",
        )
        command = ["wsl.exe", "--", "bash", "-lc",
                   " && ".join((*wsl_prefix, f"exec cargo {shlex.join(cargo_arguments)}"))]
    else:
        cargo_command = "cargo.exe" if os.name == "nt" else "cargo"
        command = [cargo_command, *cargo_arguments]
    env = subprocess_os_environ()
    env.update({name: str(value) for name, value in session.layout.subprocess_environment().items()})
    if release_environment:
        env.update(release_environment)
    from .rust_source_cache import ensure_rust_source_cache
    if use_wsl:
        def cache_cargo(arguments):
            script = " && ".join((*wsl_prefix, f"cargo {shlex.join(arguments)}"))
            return subprocess.run(["wsl.exe", "--", "bash", "-lc", script], env=env,
                                  text=True, capture_output=True, check=True,
                                  timeout=None if arguments[0] == "fetch" else 120).stdout
        ensure_rust_source_cache(session.layout, target=source_target_root, runner=cache_cargo,
                                 execution_source=wsl_repo, execution_target=wsl_target,
                                 native_roots=native_roots, prefetch=True,
                                 execution_identity={"miniupnp": miniupnp, "pcpnatpmp": pcpnatpmp})
    else:
        ensure_rust_source_cache(session.layout, prefetch=True)
    started_at = time.monotonic()
    try:
        with log_path.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(f"Cargo: {'WSL ~/.cargo/bin/cargo' if use_wsl else cargo_path}\n")
            stream.write(f"Rust target: {target}\n")
            stream.write(f"Diagnostics: {diagnostics}\n")
            stream.write(f"CARGO_TARGET_DIR: {source_target_root}\n")
            stream.write(" ".join(shlex.quote(part) for part in command) + "\n\n")
            completed = subprocess.run(
                command,
                cwd=repo_root,
                stdout=stream,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
                env=env,
            )
        if completed.returncode != 0:
            raise RuntimeError(f"eMuleBB Rust client build failed with exit code {completed.returncode}. See {log_path}")
        stage_emulebb_rust_runtime(
            session.layout,
            target,
            diagnostics=diagnostics,
            target_os=target_os,
            source_target_root=source_target_root,
            runtime_description=runtime_description,
        )
        if use_wsl:
            remove_tree_if_present(session.layout.output_rust_target_root / target)
        build_emulebb_rust_webui(session, repo_root, target=target, runtime_description=runtime_description)
        if runtime_description is not None:
            from .rust_runtime_stage import publish_stage
            publish_stage(session.layout, runtime_description)
        session.add_step(
            name=f"CLIENT eMuleBB Rust{' diagnostics' if diagnostics else ''}",
            succeeded=True,
            log_path=log_path,
            duration_seconds=time.monotonic() - started_at,
            warning_count=0,
        )
    except Exception:
        session.add_step(
            name=f"CLIENT eMuleBB Rust{' diagnostics' if diagnostics else ''}",
            succeeded=False,
            log_path=log_path,
            duration_seconds=time.monotonic() - started_at,
            warning_count=0,
        )
        raise


def _rust_runtime_bin_dir(layout: WorkspaceLayout, description: dict | None, *, target: str | None = None) -> Path:
    """Admit writes only to a pending registered bundle or the canonical default."""
    from .rust_runtime_stage import pending_bin_dir, stage_root

    if description is not None:
        if target is not None and target != description.get("target"):
            raise RuntimeError("Runtime producer target must match its owned bundle target")
        return pending_bin_dir(layout, description)
    if stage_root(layout, target) is not None:
        raise RuntimeError("Registered runtime writes require an unpublished owned bundle")
    return _unregistered_rust_runtime_root(layout, target) / "bin"


def build_emulebb_rust_webui(
    session: BuildSession, repo_root: Path, *, target: str | None = None, runtime_description: dict | None = None,
) -> None:
    """Builds and stages the embedded Rust WebUI bundle beside the staged daemon."""

    staged_bin = _rust_runtime_bin_dir(session.layout, runtime_description, target=target)
    webui_root = repo_root / "webui"
    if not (webui_root / "package.json").is_file():
        raise RuntimeError(f"eMuleBB Rust WebUI package.json was not found: {webui_root / 'package.json'}")
    npm_candidates = ("npm.cmd", "npm.exe", "npm") if os.name == "nt" else ("npm",)
    npm_path = find_tool(npm_candidates)
    if npm_path is None:
        raise RuntimeError("build clients --client emulebb-rust requires Node npm on PATH to build the WebUI.")

    webui_build_parent = session.layout.output_build_root / "emulebb-rust"
    source_stage = webui_build_parent / "webui-source"
    source_build_root = source_stage / "webui"
    build_root = webui_build_parent / "webui-dist"
    # WHY: The WebUI type checker resolves a shared settings fixture relative
    # to webui/tests. Preserve the checkout layout inside the owned stage.
    settings_fixture = Path("crates/emulebb-settings/tests/fixtures/default-settings.json")
    remove_tree_if_present(source_stage)
    remove_tree_if_present(build_root)
    webui_build_parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        webui_root,
        source_build_root,
        ignore=shutil.ignore_patterns("node_modules", "dist", "test-results"),
    )
    staged_fixture = source_stage / settings_fixture
    staged_fixture.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(repo_root / settings_fixture, staged_fixture)
    log_path = session.log_directory / f"client-emulebb-rust-webui-{session.options.platform.lower()}.log"
    npm_command = str(npm_path)
    commands = (
        [npm_command, "ci", "--ignore-scripts"],
        [npm_command, "run", "build", "--", "--outDir", str(build_root)],
    )
    npm_env = subprocess_os_environ()
    npm_env["NPM_CONFIG_CACHE"] = str(session.layout.output_cache_root / "npm")
    started_at = time.monotonic()
    try:
        with log_path.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(f"npm: {npm_path}\n")
            stream.write(f"WebUI source copy: {source_build_root}\n")
            stream.write(f"WebUI output: {build_root}\n")
            for command in commands:
                stream.write(" ".join(shlex.quote(part) for part in command) + "\n\n")
                completed = subprocess.run(
                    command,
                    cwd=source_build_root,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    text=True,
                    check=False,
                    env=npm_env,
                )
                if completed.returncode != 0:
                    raise RuntimeError(
                        f"eMuleBB Rust WebUI build failed with exit code {completed.returncode}. See {log_path}"
                    )
        if not (build_root / "index.html").is_file():
            raise RuntimeError(f"eMuleBB Rust WebUI build did not produce index.html: {build_root / 'index.html'}")
        staged_webui = staged_bin / "webui"
        remove_tree_if_present(staged_webui)
        shutil.copytree(build_root, staged_webui)
        session.add_step(
            name="CLIENT eMuleBB Rust WebUI",
            succeeded=True,
            log_path=log_path,
            duration_seconds=time.monotonic() - started_at,
            warning_count=0,
        )
    except Exception:
        session.add_step(
            name="CLIENT eMuleBB Rust WebUI",
            succeeded=False,
            log_path=log_path,
            duration_seconds=time.monotonic() - started_at,
            warning_count=0,
        )
        raise


def rust_client_target(platform: str, *, target_os: str = "windows") -> str:
    """Returns the Rust target triple for one workspace package platform and OS."""

    try:
        targets = RUST_CLIENT_TARGETS[target_os]
        return targets[platform]
    except KeyError as error:
        supported = ", ".join(
            f"{os_name}/{platform_name}"
            for os_name, platforms in sorted(RUST_CLIENT_TARGETS.items())
            for platform_name in sorted(platforms)
        )
        raise RuntimeError(
            f"Unsupported eMuleBB Rust client target {target_os}/{platform}; supported: {supported}"
        ) from error


def wsl_path(path: Path) -> str:
    """Translates one Windows path for a persisted WSL orchestration boundary."""

    completed = subprocess.run(
        ["wsl.exe", "--", "wslpath", "-a", "-u", path.resolve().as_posix()],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    translated = completed.stdout.strip()
    if completed.returncode != 0 or not translated.startswith("/"):
        raise RuntimeError(f"Could not translate Windows path for WSL: {path}: {translated}")
    return translated


def rust_pdb_source_names(staged_pdb_name: str) -> tuple[str, ...]:
    """Returns PDB names cargo/rustc may emit for one staged Rust executable."""

    path = Path(staged_pdb_name)
    rustc_name = f"{path.stem.replace('-', '_')}{path.suffix}"
    if rustc_name == staged_pdb_name:
        return (staged_pdb_name,)
    return (staged_pdb_name, rustc_name)


def rust_pdb_stage_names(staged_pdb_name: str) -> tuple[str, ...]:
    """Returns staged PDB aliases needed by humans and Windows symbol loaders."""

    return rust_pdb_source_names(staged_pdb_name)


def remove_rust_target_runtime_artifacts(layout: WorkspaceLayout) -> None:
    """Removes runnable Rust client copies from Cargo target dirs after staging."""

    names = (
        "emulebb-rust",
        "emulebb-rust-diagnostics",
        "emulebb-rust.exe",
        "emulebb-rust.pdb",
        "emulebb_rust.pdb",
        "emulebb-rust-diagnostics.exe",
        "emulebb-rust-diagnostics.pdb",
        "emulebb_rust_diagnostics.pdb",
        "emulebb-profile-init",
        "emulebb-profile-init.exe",
        "emulebb-profile-init.pdb",
        "emulebb_profile_init.pdb",
    )
    cargo_roots = (
        layout.output_rust_target_root,
        layout.output_rust_target_root.parent / "target-wsl",
    )
    profile_roots = []
    for cargo_root in cargo_roots:
        for profile in ("debug", "release"):
            profile_roots.extend(
                [
                    cargo_root / profile,
                    *(
                        cargo_root / target / profile
                        for targets in RUST_CLIENT_TARGETS.values()
                        for target in targets.values()
                    ),
                ]
            )
    for profile_root in profile_roots:
        for name in names:
            path = profile_root / name
            if path.exists():
                _remove_rust_runtime_artifact(path)


def staged_emulebb_rust_root(layout: WorkspaceLayout, target: str | None = None) -> Path:
    """Returns the output-root eMuleBB Rust runtime staging root."""
    from .rust_runtime_stage import stage_root
    selected = stage_root(layout, target)
    if selected is not None:
        return selected
    return _unregistered_rust_runtime_root(layout, target)


def _unregistered_rust_runtime_root(layout: WorkspaceLayout, target: str | None) -> Path:
    # Keep the new x86 stage from replacing the traditional canonical runtime.
    name = "emulebb-rust-x86" if target == RUST_CLIENT_TARGETS["windows"]["x86"] else "emulebb-rust"
    return layout.output_tools_root / name


def stage_emulebb_rust_runtime(
    layout: WorkspaceLayout,
    target: str,
    *,
    diagnostics: bool = False,
    target_os: str = "windows",
    source_target_root: Path | None = None,
    runtime_description: dict | None = None,
) -> None:
    """Stages the built headless Rust client below the output root.

    The diagnostics flavor is built as its own bin target, so cargo emits
    ``emulebb-rust-diagnostics.exe`` directly (mirroring the MFC ``emulebb.exe`` vs
    ``emulebb-diagnostics.exe`` split). Each flavor is staged under its own name, so
    the plain release and diagnostics binaries never collide and consumers can pick
    the build that emits the ``ed2k_packet_v1`` / ``diag_event_v1`` dumps
    unambiguously.
    """

    executable_suffix = ".exe" if target_os == "windows" else ""
    exe_name = ("emulebb-rust-diagnostics" if diagnostics else "emulebb-rust") + executable_suffix
    pdb_name = "emulebb-rust-diagnostics.pdb" if diagnostics else "emulebb-rust.pdb"
    source_root = (source_target_root or layout.output_rust_target_root) / target / "release"
    exe = source_root / exe_name
    if not exe.is_file():
        raise RuntimeError(f"Built eMuleBB Rust client executable was not found: {exe}")
    bin_root = _rust_runtime_bin_dir(layout, runtime_description, target=target)
    bin_root.mkdir(parents=True, exist_ok=True)
    for stale_artifact in STALE_EMULEBB_RUST_UI_ARTIFACTS:
        _remove_rust_runtime_artifact(bin_root / stale_artifact)
    _copy_rust_runtime_artifact(exe, bin_root / exe_name)
    if target_os == "linux":
        initializer = source_root / "emulebb-profile-init"
        if not initializer.is_file():
            raise RuntimeError(f"Built container profile initializer was not found: {initializer}")
        _copy_rust_runtime_artifact(initializer, bin_root / initializer.name)
    if target_os == "windows":
        staged_pdb_source = None
        for pdb_source_name in rust_pdb_source_names(pdb_name):
            pdb = source_root / pdb_source_name
            if pdb.is_file():
                staged_pdb_source = pdb
                break
        if staged_pdb_source is not None:
            for staged_pdb_name in rust_pdb_stage_names(pdb_name):
                _copy_rust_runtime_artifact(staged_pdb_source, bin_root / staged_pdb_name)
    if not (bin_root / exe_name).is_file():
        raise RuntimeError(f"Staged eMuleBB Rust runtime is missing required file: {bin_root / exe_name}")
    remove_rust_target_runtime_artifacts(layout)


AMULE_MSYS2_PACKAGE_SNAPSHOT = (
    "base-devel",
    "git",
    "zip",
    "mingw-w64-clang-x86_64-clang",
    "mingw-w64-clang-x86_64-cmake",
    "mingw-w64-clang-x86_64-make",
    "mingw-w64-clang-x86_64-ninja",
    "mingw-w64-clang-x86_64-pkgconf",
    "mingw-w64-clang-x86_64-wxwidgets3.3-msw",
    "mingw-w64-clang-x86_64-boost",
    "mingw-w64-clang-x86_64-crypto++",
    "mingw-w64-clang-x86_64-pupnp",
    "mingw-w64-clang-x86_64-libmaxminddb",
    "mingw-w64-clang-x86_64-gettext-runtime",
    "mingw-w64-clang-x86_64-gettext-tools",
    "mingw-w64-clang-x86_64-zlib",
    "mingw-w64-clang-x86_64-libpng",
    "mingw-w64-clang-x86_64-libgd",
    "mingw-w64-clang-x86_64-readline",
)

AMULE_BUILD_TARGET = "x86_64-pc-windows-gnu"
AMULE_MEDIA_PROBE = "amule-media-probe.exe"
AMULE_LINUX_TARGET = "x86_64-unknown-linux-musl"
AMULE_LINUX_BINARIES = ("amuled", "amulecmd", "amule-media-probe")
AMULE_EXPERIMENTAL_CMAKE_FLAGS = (
    "-DENABLE_ALL_EXPERIMENTAL=ON",
    "-DBUILD_FILEVIEW=ON",
    "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
)


def fetch_current_amule_revision(repo: Path) -> str:
    """Fetches the official default branch and returns its exact revision."""

    return _fetch_reference_revision(repo, AMULE_UPSTREAM_URL)


def _fetch_reference_revision(repo: Path, official_url: str) -> str:
    """Resolve and fetch an upstream default branch without building the working tree."""
    if git_output(repo, "remote", "get-url", "origin").strip() != official_url:
        raise RuntimeError(f"Reference origin must point to {official_url}.")
    advertised = git_output(repo, "ls-remote", "--symref", "origin", "HEAD")
    match = re.search(r"^ref: refs/heads/(.+)\tHEAD$", advertised, re.MULTILINE)
    head = re.search(r"^([0-9a-f]{40})\tHEAD$", advertised, re.MULTILINE)
    if match is None or head is None:
        raise RuntimeError("Official upstream did not advertise a default branch and commit.")
    revision = head.group(1)
    tracking_ref = f"refs/remotes/origin/{match.group(1)}"
    # WHY: the branch may advance between discovery and fetch. Qualify the exact advertised commit.
    git_output(repo, "fetch", "--no-tags", "origin", f"+{revision}:{tracking_ref}")
    if git_output(repo, "rev-parse", "--verify", f"{tracking_ref}^{{commit}}").strip() != revision:
        raise RuntimeError("The fetched reference commit differs from the advertised upstream commit.")
    git_output(repo, "symbolic-ref", "refs/remotes/origin/HEAD", tracking_ref)
    return revision


def _amule_linux_bin(layout: WorkspaceLayout, only: str | None) -> Path:
    root = layout.output_tools_root / "amule-linux"
    if only is None:
        return root / "bin"
    if only not in ("quic", "utp"):
        raise ValueError("Unknown Linux aMule transport selection")
    return root / f"{only}-only" / "bin"


def _amule_transport_recipe(archive: Path, only: str) -> str:
    """Keep every pinned source byte. Add a build instruction for one supported CMake option."""
    from io import BytesIO

    if only not in ("quic", "utp"):
        raise ValueError("Expected exactly one Linux aMule transport")
    with tarfile.open(archive, "r:") as files:
        source = files.getmember("packaging/linux/static/Dockerfile")
        name = f"emulebb-{only}-only.Dockerfile"
        if not source.isfile() or source.size > 1024 * 1024 or name in files.getnames():
            raise RuntimeError("Unexpected static aMule build input")
        original = files.extractfile(source).read()
        # Do not silently label a changed upstream recipe as single-transport.
        for option in (b"UTP", b"QUIC", b"NAT_TRAVERSAL"):
            prefix = b"-DENABLE_" + option + b"="
            if original.count(prefix) != 1 or not re.search(rb"(?m)^\s*" + prefix + rb"ON\s+\\$", original):
                raise RuntimeError("Review the upstream aMule transport options")
        off = b"-DENABLE_UTP=" if only == "quic" else b"-DENABLE_QUIC="
        data = original.replace(off + b"ON", off + b"OFF")
        recipe = tarfile.TarInfo(name)
        recipe.size = len(data)
        recipe.mtime = source.mtime
    with tarfile.open(archive, "a:") as files:
        files.addfile(recipe, BytesIO(data))
    return name


def amule_stage_matches(layout: WorkspaceLayout, revision: str, *, linux: bool = False,
                        only: str | None = None) -> bool:
    """Require a current official receipt and matching executables before reuse."""
    if only is not None and not linux:
        raise ValueError("Transport selection requires Linux aMule")
    root = _amule_linux_bin(layout, only) if linux else staged_amule_root(layout) / "bin"
    try:
        receipt = load_json(root / "amule-build.json")
        binaries = receipt.get("binaries")
        if (receipt.get("schema") != "emulebb.amule-build/1"
                or receipt.get("source_url") != AMULE_UPSTREAM_URL
                or receipt.get("revision") != revision
                or receipt.get("singleTransport") != only
                or receipt.get("target") != (AMULE_LINUX_TARGET if linux else AMULE_BUILD_TARGET)
                or not isinstance(binaries, dict)):
            return False
        names = list(AMULE_LINUX_BINARIES) if linux else ["amuled.exe", "amulecmd.exe", AMULE_MEDIA_PROBE]
        if not linux and ("amule.exe" in binaries or (root / "amule.exe").exists()):
            names.append("amule.exe")
        return all(
            (root / name).is_file() and not (root / name).is_symlink()
            and binaries.get(name) == _executable_digest(root / name)
            for name in names
        )
    except (OSError, RuntimeError, ValueError):
        return False


def _amule_static_inputs(versions: str, wrapper: str, dockerfile: str) -> dict[str, str]:
    """Resolve the official static recipe without sourcing shell from the checkout."""
    from string import Template

    values = {}
    section = wrapper.partition("\nbuild_static() {")[2].partition("\n}")[0]
    selected = dict(re.findall(r'--build-arg "([A-Z0-9_]+)=\$\{([A-Z0-9_]+)\}"', section))
    required = re.findall(r"^ARG ([A-Z0-9_]+)$", dockerfile, re.MULTILINE)
    if not {"ALPINE_STATIC_BASE", "NGTCP2_TARBALL_URL", "NGTCP2_SHA256"}.issubset(required):
        raise RuntimeError("The current aMule static build has no recognized inputs")
    try:
        for name, value in re.findall(r"^([A-Z0-9_]+)=(\S+)$", versions, re.MULTILINE):
            values[name] = Template(value).substitute(values)
        inputs = {name: values[selected[name]] for name in required}
    except (KeyError, ValueError) as error:
        raise RuntimeError("The current aMule static pins cannot be resolved") from error
    if any((key.endswith("_SHA256") and re.fullmatch(r"[0-9a-f]{64}", value) is None)
           or (key.endswith("_URL") and not value.startswith("https://")) for key, value in inputs.items()):
        raise RuntimeError("The official aMule static input has an invalid URL or SHA-256")
    return inputs


def _stage_amule_linux(layout: WorkspaceLayout, revision: str, export: Path, *, only: str | None = None) -> None:
    """Check the daemon, control tool and media probe before replacing any staged executable."""
    stage = _amule_linux_bin(layout, only)
    stage.mkdir(parents=True, exist_ok=True)
    binaries = {}
    for name in AMULE_LINUX_BINARIES:
        source = export / name
        if source.is_symlink() or not source.is_file():
            raise RuntimeError(f"Missing regular Linux aMule executable: {name}")
        with source.open("rb") as stream:
            elf = stream.read(20)
        if elf[:6] != b"\x7fELF\x02\x01" or elf[18:20] != b"\x3e\x00":
            raise RuntimeError(f"Expected a Linux x86-64 executable for {name}")
        binaries[name] = _executable_digest(source)
    for name in binaries:
        with tempfile.NamedTemporaryFile(dir=stage, delete=False) as temporary:
            copied = Path(temporary.name)
        try:
            shutil.copy2(export / name, copied)
            copied.chmod(0o755)
            copied.replace(stage / name)
        finally:
            copied.unlink(missing_ok=True)
    write_json(stage / "amule-build.json", {
        "schema": "emulebb.amule-build/1", "source_url": AMULE_UPSTREAM_URL,
        "revision": revision, "target": AMULE_LINUX_TARGET, "binaries": binaries,
        **({"singleTransport": only} if only else {}),
    })
    if not amule_stage_matches(layout, revision, linux=True, only=only):
        raise RuntimeError("Linux aMule executables differ from their stage")


def _archive_amule_linux(repo: Path, revision: str, archive: Path) -> None:
    """Keep executable script shebangs intact even when the Windows checkout uses CRLF."""
    git_output(repo, "-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive",
               "--format=tar", f"--output={archive}", revision)


def build_amule_linux(session: BuildSession, *, revision: str | None = None, clean: bool = False,
                      only: str | None = None) -> None:
    """Build the official static reader. Windows aMule allows only one local core."""
    from .linux_containers import LinuxDocker

    if session.options.platform != "x64":
        raise RuntimeError("The native Linux aMule reader requires --platform x64.")
    repo = session.layout.amule_repo_root
    revision = revision or fetch_current_amule_revision(repo)
    if only is not None and only not in ("quic", "utp"):
        raise ValueError("Unknown Linux aMule transport selection")
    label = f"-{only}-only" if only else ""
    log = session.log_directory / f"client-amule-linux-x64{label}.log"
    started = time.monotonic()
    succeeded = False
    try:
        with (tempfile.TemporaryDirectory(prefix="amule-linux-", dir=log.parent) as work,
              LinuxDocker("Ubuntu") as docker, log.open("w", encoding="utf-8") as stream):
            if docker.run("version", "--format", "{{.Server.Os}}/{{.Server.Arch}}", capture=True).stdout.strip() != "linux/amd64":
                raise RuntimeError("The aMule reader requires native Linux AMD64 Docker")
            archive = Path(work) / "source.tar"
            export = Path(work) / "export"
            export.mkdir()
            recipe = "packaging/linux/static/Dockerfile"
            inputs = _amule_static_inputs(
                git_output(repo, "show", f"{revision}:packaging/linux/versions.env"),
                git_output(repo, "show", f"{revision}:packaging/linux/build.sh"),
                git_output(repo, "show", f"{revision}:{recipe}"),
            )
            _archive_amule_linux(repo, revision, archive)
            if only:
                recipe = _amule_transport_recipe(archive, only)
            command = [*docker.prefix, "docker", "buildx", "build", "--platform", "linux/amd64", "--progress", "plain",
                       "--file", recipe, "--output", "type=local,dest=" + docker.path(export)]
            if clean:
                command.append("--no-cache")
            for name, value in inputs.items():
                command.extend(["--build-arg", f"{name}={value}"])
            print(f"Building official aMule Linux {revision} with {recipe}. Log {log}", flush=True)
            print(revision, file=stream, flush=True)
            with archive.open("rb") as source:
                result = subprocess.run([*command, "-"], stdin=source, stdout=stream, stderr=subprocess.STDOUT)
            if result.returncode != 0:
                raise RuntimeError(f"Upstream Linux aMule build failed with exit code {result.returncode}. See {log}")
            _stage_amule_linux(session.layout, revision, export, only=only)
            succeeded = True
    finally:
        session.add_step(name=f"CLIENT aMule Linux{label}", succeeded=succeeded, log_path=log, warning_count=0,
                         duration_seconds=time.monotonic() - started)


_AMULE_CODEC_NOTICES = (
    ("libx264", "0.165.r3222.b35605a",
     "https://raw.githubusercontent.com/mirror/x264/b35605ace3ddf7c1a5d67a2eb553f034aef41d55/COPYING",
     "32b1062f7da84967e7019d01ab805935caa7ab7321a7ced0e30ebe75e5df1670"),
    ("x265", "4.3",
     "https://raw.githubusercontent.com/Multicorewareinc/x265/e9b88125dc21393b3fd8d68e98083bdfb89778a8/COPYING",
     "d8afb1bcc7a2cfc603683b168d6987ef0a48e59e0da3693bf55c5d33b67e2b49"),
    # MSYS2 4.4-1 still omits COPYING. Verified against its x265_4.4.tar.gz source.
    ("x265", "4.4",
     "https://raw.githubusercontent.com/Multicorewareinc/x265/8a37c0476b0399002f45c371bfafaea1c3176838/COPYING",
     "d8afb1bcc7a2cfc603683b168d6987ef0a48e59e0da3693bf55c5d33b67e2b49"),
)


def prepare_amule_license_fallbacks(layout: WorkspaceLayout, msys2_root: Path) -> None:
    """Supply missing MSYS2 package notices only in the disposable build worktree."""
    # WHY: wxWidgets splits its licenses into a sibling package and some codec DLL
    # packages omit COPYING. Let the upstream collector decide which DLLs need them.
    licenses = amule_build_source_root(layout) / "packaging/licenses"
    if not licenses.is_dir():
        return
    wx = licenses / "wxwidgets3.3-msw-libs"
    installed = msys2_root / "clang64/share/licenses/wxWidgets3.3"
    if not wx.exists() and (installed / "licence.txt").is_file():
        shutil.copytree(installed, wx)
    for package, version, url, digest in _AMULE_CODEC_NOTICES:
        target = licenses / package
        if target.exists():
            continue
        # Keep unknown package versions subject to the upstream missing-license error.
        database = msys2_root / "var/lib/pacman/local"
        if not any(database.glob(f"mingw-w64-clang-x86_64-{package}-{version}-*/desc")):
            continue
        cached = layout.output_cache_root / "amule/licenses" / digest
        download_verified(url, cached, digest)
        target.mkdir()
        shutil.copyfile(cached, target / "COPYING")


def build_amule_client(session: BuildSession, *, clean: bool, revision: str | None = None) -> None:
    """Builds the aMule Windows portable client and stages daemon tools under the output root."""

    if session.options.platform != "x64":
        raise RuntimeError("build clients --client amule currently supports only --platform x64 via MSYS2 CLANG64.")
    msys2_root = resolve_msys2_root()
    bash = msys2_root / "usr" / "bin" / "bash.exe"
    revision = revision or fetch_current_amule_revision(session.layout.amule_repo_root)
    source_root = amule_build_source_root(session.layout)
    from .release_support import _safe_path
    if os.path.lexists(_safe_path(session.layout.output_root, source_root)):
        raise RuntimeError(f"Review the pre-existing aMule build tree before rebuilding: {source_root}")
    if clean:
        for path in (
            amule_build_output_root(session.layout),
            amule_release_output_root(session.layout),
            staged_amule_root(session.layout),
        ):
            remove_tree_if_present(path)

    log_path = session.log_directory / "client-amule-build-release-x64.log"
    started_at = time.monotonic()
    owned = None
    try:
        prepare_amule_build_worktree(session.layout, revision=revision)
        owned = source_root.lstat()
        _verify_amule_build_source(source_root, revision)
        script_path = source_root / "packaging" / "windows" / "build.sh"
        if not script_path.is_file():
            raise RuntimeError(f"aMule Windows build script was not found at {revision}: {script_path}")
        prepare_amule_license_fallbacks(session.layout, msys2_root)
        build_command = build_amule_msys2_command(source_root)
        with log_path.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(f"MSYS2 root: {msys2_root}\n")
            stream.write(f"MSYS2 bash: {bash}\n")
            stream.write(f"aMule source: {source_root}\n")
            stream.write(f"aMule revision: {revision}\n")
            stream.write("MSYSTEM: CLANG64\n")
            stream.write("WINDOWS_MSYSTEM: CLANG64\n")
            stream.write(f"{bash} -lc {build_command}\n\n")
            stream.flush()
            completed = subprocess.run(
                [str(bash), "-lc", build_command],
                cwd=msys2_root,
                stdout=stream,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
                env=msys2_clang64_environment(msys2_root, session.layout),
            )
        if completed.returncode != 0:
            raise RuntimeError(f"aMule Windows build failed with exit code {completed.returncode}. See {log_path}")
        build_flags = verify_amule_experimental_build(source_root)
        stage_amule_runtime(session.layout, source_root=source_root, revision=revision, build_flags=build_flags)
        session.add_step(
            name="CLIENT aMule",
            succeeded=True,
            log_path=log_path,
            duration_seconds=time.monotonic() - started_at,
            warning_count=0,
        )
    except Exception:
        session.add_step(
            name="CLIENT aMule",
            succeeded=False,
            log_path=log_path,
            duration_seconds=time.monotonic() - started_at,
            warning_count=0,
        )
        raise
    finally:
        if owned is not None:
            if not os.path.samestat(owned, source_root.lstat()):
                raise RuntimeError(f"Temporary aMule build directory was replaced: {source_root}")
            remove_amule_build_worktree(session.layout)


def resolve_msys2_root() -> Path:
    """Returns the system MSYS2 root used for aMule Windows builds."""

    import os

    candidates: list[Path] = []
    override = os.environ.get("EMULEBB_MSYS2_ROOT")
    if override:
        candidates.append(Path(override))
    candidates.extend((Path("C:/msys64"), Path("C:/tools/msys64")))
    for candidate in candidates:
        root = candidate.resolve()
        if (root / "usr" / "bin" / "bash.exe").is_file():
            return root
    checked = ", ".join(str(path) for path in candidates)
    raise RuntimeError(
        "build clients --client amule requires system MSYS2. "
        f"Install MSYS2 at C:\\msys64 or set EMULEBB_MSYS2_ROOT. Checked: {checked}"
    )


def msys2_clang64_environment(msys2_root: Path, layout: WorkspaceLayout | None = None) -> dict[str, str]:
    """Builds the environment used to launch the MSYS2 CLANG64 aMule recipe."""

    env = subprocess_os_environ()
    env["MSYSTEM"] = "CLANG64"
    env["WINDOWS_MSYSTEM"] = "CLANG64"
    env["CHERE_INVOKING"] = "1"
    env["MSYS2_PATH_TYPE"] = "inherit"
    clang_bin = msys2_root / "clang64" / "bin"
    usr_bin = msys2_root / "usr" / "bin"
    env["PATH"] = f"{clang_bin};{usr_bin};{env.get('PATH', '')}"
    if layout is not None:
        env.update({name: str(value) for name, value in layout.subprocess_environment().items()})
    return env


def build_amule_msys2_command(repo_root: Path) -> str:
    """Returns the shell command that runs the aMule Windows recipe inside CLANG64."""

    package_snapshot = " ".join(shlex.quote(package) for package in AMULE_MSYS2_PACKAGE_SNAPSHOT)
    repo = shlex.quote(windows_path_to_msys(repo_root))
    cmake_flags = " ".join(shlex.quote(flag) for flag in AMULE_EXPERIMENTAL_CMAKE_FLAGS)
    return (
        "set -euo pipefail; "
        "echo '==> MSYS2 probe'; "
        "echo \"MSYSTEM=${MSYSTEM:-unset}\"; "
        "echo \"WINDOWS_MSYSTEM=${WINDOWS_MSYSTEM:-unset}\"; "
        "command -v cmake; cmake --version; "
        "command -v mingw32-make; mingw32-make --version | sed -n '1p'; "
        f"pacman -Q {package_snapshot}; "
        f"cd {repo}; "
        # WHY: the upstream recipe kills every aMule process before installing
        # over an existing portable tree. This worktree has a fresh install root.
        "taskkill() { return 0; }; export -f taskkill; "
        # WHY: the upstream packaging script has no configure-argument hook.
        # Its configure call starts with -B; build and install use separate commands.
        f'cmake() {{ if [[ "${{1:-}}" == -B ]]; then command cmake "$@" {cmake_flags}; '
        'else command cmake "$@"; fi; }; export -f cmake; '
        "./packaging/windows/build.sh"
    )


def windows_path_to_msys(path: Path) -> str:
    """Converts an absolute Windows path to the /c/... form accepted by MSYS2 bash."""

    resolved = path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    if not drive:
        raise RuntimeError(f"Cannot convert path without drive to MSYS2 form: {resolved}")
    parts = [part for part in resolved.parts[1:]]
    return f"/{drive}/" + "/".join(parts)


def subprocess_os_environ() -> dict[str, str]:
    """Returns a mutable environment dictionary without importing `os` at call sites."""

    import os

    return os.environ.copy()


def staged_amule_root(layout: WorkspaceLayout) -> Path:
    """Returns the output-root aMule runtime staging root."""

    return layout.output_tools_root / "amule"


def amule_build_source_root(layout: WorkspaceLayout) -> Path:
    """Returns the temporary output-root worktree used by the upstream recipe."""

    return amule_build_output_root(layout) / "source"


def amule_build_output_root(layout: WorkspaceLayout) -> Path:
    """Returns the output-root aMule build root used by the Windows recipe."""

    return layout.output_build_root / "amule"


def amule_release_output_root(layout: WorkspaceLayout) -> Path:
    """Returns the output-root aMule distribution root used by the Windows recipe."""

    return layout.output_release_root / "amule"


def prepare_amule_build_worktree(layout: WorkspaceLayout, *, revision: str) -> Path:
    """Creates a detached aMule worktree under the generated-output root."""

    source_root = amule_build_source_root(layout)
    source_root.parent.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(
        ["git", "-C", str(layout.amule_repo_root), "worktree", "add", "--detach", str(source_root), revision],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(f"Unable to create temporary aMule build worktree at {source_root}: {detail}")
    return source_root


def remove_amule_build_worktree(layout: WorkspaceLayout) -> None:
    """Remove only this build's worktree. Preserve failures and unrelated registrations."""
    from .storage import _storage_path
    source_root = _storage_path(layout.output_root, amule_build_source_root(layout))

    completed = subprocess.run(
        ["git", "-C", str(layout.amule_repo_root), "worktree", "remove", "--force", str(source_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"Could not retire aMule worktree {source_root}: {completed.stderr.strip()}")


def _verify_amule_build_source(source_root: Path, revision: str) -> None:
    if git_output(source_root, "rev-parse", "HEAD").strip() != revision:
        raise RuntimeError("aMule build worktree does not match the selected upstream revision.")
    if git_output(source_root, "diff", "--name-only", "HEAD", "--").strip():
        raise RuntimeError("Tracked aMule source differs from the selected upstream revision.")


def verify_amule_experimental_build(source_root: Path) -> dict[str, str]:
    """Check that the upstream build used the requested options and compiled its experiments."""
    build_root = source_root / "build-windows-x64"
    options = (build_root / "CMakeCache.txt").read_text(encoding="utf-8")
    required = ("ENABLE_ALL_EXPERIMENTAL", "BUILD_FILEVIEW", "ENABLE_UTP", "ENABLE_QUIC",
                "ENABLE_NAT_TRAVERSAL", "ENABLE_IPV6")
    verified = {}
    for flag in required:
        enabled = re.search(rf"^{flag}:BOOL=(ON|YES)$", options, re.MULTILINE)
        if not enabled:
            raise RuntimeError(f"aMule did not enable the requested CMake option {flag}.")
        verified[flag] = enabled.group(1)
    source_options = (source_root / "cmake/options.cmake").read_text(encoding="utf-8")
    # WHY: upstream explicitly declares an empty list after graduating its last
    # experiment. A missing or ambiguous declaration must still fail validation.
    declared = re.findall(r"(?m)^set\s*\(\s*AMULE_EXPERIMENTAL_OPTIONS\b([^)]*)\)", source_options)
    if len(declared) != 1:
        raise RuntimeError("Cannot identify the aMule upstream experimental option list.")
    commands = (build_root / "compile_commands.json").read_text(encoding="utf-8")
    for flag in declared[0].split():
        if re.fullmatch(r"[A-Z0-9_]+", flag) is None or re.search(rf"-D{flag}(?=[\s=])", commands) is None:
            raise RuntimeError(f"aMule experimental definition {flag} is missing from the compiled targets.")
        verified[flag] = "ON"
    return verified


def _build_amule_media_probe(layout: WorkspaceLayout, source: Path, work: Path) -> Path:
    """Build and smoke-test the official standalone parser with its sandbox enabled."""
    msys = resolve_msys2_root()
    tools = msys / "clang64" / "bin"
    env = msys2_clang64_environment(msys, layout)
    env.update(TEMP=str(work), TMP=str(work), TMPDIR=str(work), PYTHONDONTWRITEBYTECODE="1")

    def run(*args: str | Path) -> None:
        subprocess.run(args, cwd=work, env=env, check=True, timeout=300)

    # WHY: The sandboxed child can fail before its parser header (0xc0000135)
    # loading libc++.dll beside the portable EXE. --version only tests the parent.
    cmake = tools / "cmake.exe"
    run(cmake, "-G", "Ninja", "-S", source / "src" / "mediaprobe", "-B", work,
        "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_CXX_COMPILER={tools / 'clang++.exe'}",
        "-DCMAKE_EXE_LINKER_FLAGS=-static", f"-DPython3_EXECUTABLE={sys.executable}", "-DBUILD_TESTING=ON")
    run(cmake, "--build", work, "--target", "amule-media-probe", "--parallel", "4")
    run(tools / "ctest.exe", "--output-on-failure", "--no-tests=error", "-R", "^MediaProbeStartup$")
    return work / "src" / AMULE_MEDIA_PROBE


def stage_amule_runtime(layout: WorkspaceLayout, *, source_root: Path, revision: str,
                        build_flags: dict[str, str] | None = None) -> None:
    """Stages the portable runtime and stamps the executable digests after copying."""

    _verify_amule_build_source(source_root, revision)
    portable_root = find_amule_portable_root(layout, source_root=source_root)
    target_root = staged_amule_root(layout)
    bin_root = target_root / "bin"
    with tempfile.TemporaryDirectory(prefix="amule-media-probe-", dir=layout.output_tmp_root) as work:
        helper = _build_amule_media_probe(layout, source_root, Path(work))
        _verify_amule_build_source(source_root, revision)
        remove_tree_if_present(target_root)
        shutil.copytree(portable_root, target_root)
        shutil.copy2(helper, bin_root / AMULE_MEDIA_PROBE)
    binaries = {}
    for name in ("amuled.exe", "amulecmd.exe", "amule.exe", AMULE_MEDIA_PROBE):
        executable = bin_root / name
        if name == "amule.exe" and not executable.is_file():
            continue
        binaries[name] = _executable_digest(executable)
    receipt = {
        "schema": "emulebb.amule-build/1",
        "source_url": AMULE_UPSTREAM_URL,
        "revision": revision,
        "target": AMULE_BUILD_TARGET,
        "binaries": binaries,
    }
    if build_flags is not None:
        receipt["cmake_options"] = build_flags
    write_json(bin_root / "amule-build.json", receipt)


def find_amule_portable_root(layout: WorkspaceLayout, *, source_root: Path) -> Path:
    """Finds or extracts the portable aMule runtime built by the Windows recipe."""

    release_root = source_root / "dist"
    candidates = sorted(
        (
            path.parent.parent
            for path in source_root.glob("**/bin/amuled.exe")
            if "amule-portable" in str(path.parent.parent).lower() or "dist" in str(path.parent.parent).lower()
        ),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    for candidate in candidates:
        if (candidate / "bin" / "amulecmd.exe").is_file():
            return candidate

    zip_candidates = sorted(release_root.glob("*.zip"), key=lambda path: path.stat().st_mtime, reverse=True)
    if not zip_candidates:
        raise RuntimeError(
            "aMule build did not produce a portable runtime or zip under "
            f"{source_root} or {release_root}"
        )
    extract_root = layout.output_tmp_root / "amule-portable-extracted"
    remove_tree_if_present(extract_root)
    with zipfile.ZipFile(zip_candidates[0]) as archive:
        archive.extractall(extract_root)
    extracted = sorted((path.parent.parent for path in extract_root.glob("**/bin/amuled.exe")), key=lambda path: str(path))
    for candidate in extracted:
        if (candidate / "bin" / "amulecmd.exe").is_file():
            return candidate
    raise RuntimeError(f"aMule zip does not contain bin/amuled.exe and bin/amulecmd.exe: {zip_candidates[0]}")


def selected_app_variants(layout: WorkspaceLayout, names: tuple[str, ...]):
    """Returns selected app variants, defaulting to all materialized variants."""

    if not names:
        return layout.app_variants
    selected = []
    for name in dict.fromkeys(name.strip() for name in names if name.strip()):
        selected.append(layout.get_app_variant(name))
    return tuple(selected)


def assert_app_layout(layout: WorkspaceLayout) -> None:
    """Checks that app worktrees exist and match branch policy."""

    layout.require_mfc_harness()
    missing = [variant.path for variant in layout.app_variants if not variant.path.exists()]
    if missing:
        raise RuntimeError("Missing app worktrees:\n" + "\n".join(str(path) for path in missing))
    for variant in layout.app_variants:
        current_branch = repo_branch(variant.path)
        if not test_app_branch_allowed(variant.branch, current_branch):
            raise RuntimeError(
                f"App checkout '{variant.path}' is on branch '{current_branch}', expected '{variant.branch}'."
            )


def ensure_app_dependency_artifacts(layout: WorkspaceLayout, options: WorkspaceOptions, *, clean: bool) -> None:
    """Builds dependencies when required app dependency outputs are missing."""

    missing = missing_app_dependency_artifacts(layout, options.configuration, options.platform)
    if not missing:
        return
    print(f"Missing dependency outputs for {options.configuration}|{options.platform}; running build libs.")
    build_libs(layout, options, clean=clean)
    missing = missing_app_dependency_artifacts(layout, options.configuration, options.platform)
    if missing:
        details = "\n".join(f"{name}: {path}" for name, path in missing)
        raise RuntimeError(f"Required dependency outputs are still missing for {options.configuration}|{options.platform}:\n{details}")


def missing_app_dependency_artifacts(layout: WorkspaceLayout, configuration: str, platform: str) -> list[tuple[str, Path]]:
    """Returns missing dependency artifacts required by app builds."""

    return [(name, path) for name, path in app_dependency_artifacts(layout, configuration, platform) if not path.exists()]


def app_dependency_artifacts(layout: WorkspaceLayout, configuration: str, platform: str) -> tuple[tuple[str, Path], ...]:
    """Returns required dependency library outputs for app builds."""

    return (
        ("cryptopp", dependency_library_path(layout, "cryptopp", configuration, platform, "cryptlib.lib")),
        ("id3lib", dependency_library_path(layout, "id3lib", configuration, platform, "id3lib.lib")),
        ("miniupnp", dependency_library_path(layout, "miniupnp", configuration, platform, "miniupnpc.lib")),
        ("libpcpnatpmp", dependency_library_path(layout, "libpcpnatpmp", configuration, platform, "pcpnatpmp.lib")),
        ("ResizableLib", dependency_library_path(layout, "ResizableLib", configuration, platform, "ResizableLib.lib")),
        ("zlib", dependency_library_path(layout, "zlib", configuration, platform, "zlib.lib")),
        ("mbedtls", dependency_library_path(layout, "mbedtls", configuration, platform, "mbedtls.lib")),
        ("mbedx509", dependency_library_path(layout, "mbedtls", configuration, platform, "mbedx509.lib")),
        ("tfpsacrypto", dependency_library_path(layout, "mbedtls", configuration, platform, "tfpsacrypto.lib")),
    )


def arm64_host_tool_architecture() -> str:
    """Returns the 64-bit MSBuild host-tool architecture to use for ARM64 app builds.

    WHY: Building the large MFC precompiled header with the default 32-bit host
    cl.exe exhausts its address space - the app build fails with C3859 "Failed to
    create virtual memory for PCH" and C1076 "internal heap limit reached". A
    64-bit host has room. On a native ARM64 host (e.g. the windows-11-arm CI
    runner) the native HostARM64 compiler is correct and avoids the x64-emulation
    PCH exhaustion; on an x64 host cross-compiling ARM64 the HostX64 compiler is
    correct. PROCESSOR_ARCHITEW6432 reports the true machine architecture even when
    this process itself runs under emulation.
    """

    native = (os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ.get("PROCESSOR_ARCHITECTURE") or "").upper()
    return "ARM64" if native == "ARM64" else "x64"


def app_property_overrides(layout: WorkspaceLayout, platform: str) -> tuple[str, ...]:
    """Returns app MSBuild dependency root properties."""

    third_party = layout.resolve_workspace_path("repos/third_party")
    properties = [
        f"/p:WorkspaceRoot={with_trailing_separator(layout.emule_workspace_root)}",
        f"/p:CryptoPpRoot={with_trailing_separator(third_party / 'emulebb-cryptopp')}",
        f"/p:CryptoPpLibRoot={with_trailing_separator(dependency_library_root(layout, 'cryptopp', '$(Configuration)', platform))}",
        f"/p:Id3libRoot={with_trailing_separator(third_party / 'emulebb-id3lib')}",
        f"/p:Id3libLibRoot={with_trailing_separator(dependency_library_root(layout, 'id3lib', '$(Configuration)', platform))}",
        f"/p:MbedTlsRoot={with_trailing_separator(third_party / 'emulebb-mbedtls')}",
        f"/p:MbedTlsLibRoot={with_trailing_separator(dependency_library_root(layout, 'mbedtls', '$(Configuration)', platform))}",
        f"/p:MbedTlsCryptoLibRoot={with_trailing_separator(dependency_library_root(layout, 'mbedtls', '$(Configuration)', platform))}",
        f"/p:MiniUpnpRoot={with_trailing_separator(third_party / 'emulebb-miniupnp')}",
        f"/p:MiniUpnpLibRoot={with_trailing_separator(dependency_library_root(layout, 'miniupnp', '$(Configuration)', platform))}",
        f"/p:NlohmannJsonRoot={with_trailing_separator(third_party / 'emulebb-nlohmann-json' / 'single_include')}",
        f"/p:PcpNatPmpRoot={with_trailing_separator(third_party / 'emulebb-libpcpnatpmp')}",
        f"/p:PcpNatPmpLibRoot={with_trailing_separator(dependency_library_root(layout, 'libpcpnatpmp', '$(Configuration)', platform))}",
        f"/p:ResizableLibRoot={with_trailing_separator(third_party / 'emulebb-resizablelib')}",
        f"/p:ResizableLibLibRoot={with_trailing_separator(dependency_library_root(layout, 'ResizableLib', '$(Configuration)', platform))}",
        f"/p:ZlibRoot={with_trailing_separator(third_party / 'emulebb-zlib')}",
        f"/p:ZlibLibRoot={with_trailing_separator(dependency_library_root(layout, 'zlib', '$(Configuration)', platform))}",
    ]
    if platform == "ARM64":
        # WHY: select a 64-bit host compiler so the large MFC PCH fits; native
        # ARM64 hosts use HostARM64 (no x64 emulation), x64 hosts use HostX64.
        # See arm64_host_tool_architecture for the C3859/C1076 rationale.
        properties.append(f"/p:PreferredToolArchitecture={arm64_host_tool_architecture()}")
    return tuple(properties)


def crypto_pp_properties(layout: WorkspaceLayout, platform: str) -> tuple[str, ...]:
    """Returns Crypto++ MSBuild policy overrides."""

    properties = [default_platform_toolset_property(layout)]
    if platform == "ARM64":
        properties.extend(
            [
                f"/p:ForceImportAfterCppProps={arm64_overrides_props_path(layout)}",
                f"/p:ForceImportAfterCppTargets={arm64_overrides_targets_path(layout)}",
            ]
        )
    return tuple(properties)


def id3lib_properties(configuration: str, platform: str) -> tuple[str, ...]:
    """Returns id3lib MSBuild policy overrides."""

    if configuration == "Release" and platform == "ARM64":
        return ("/p:ConfigurationType=StaticLibrary",)
    return ()


def default_platform_toolset_property(layout: WorkspaceLayout) -> str:
    """Returns the active MSBuild PlatformToolset policy property."""

    return f"/p:PlatformToolset={env_override(layout.toolset_override_variable) or 'v143'}"


def crypto_pp_environment(platform: str) -> dict[str, str]:
    """Returns Crypto++ compiler environment overrides."""

    if platform != "ARM64":
        return {}
    return {"CL": "/DCRYPTOPP_DISABLE_ASM /DCRYPTOPP_NO_CPU_FEATURE_PROBES"}


def ensure_arm64_override_targets(layout: WorkspaceLayout) -> None:
    """Writes ARM64 Crypto++ override files under workspace state."""

    props_path = arm64_overrides_props_path(layout)
    targets_path = arm64_overrides_targets_path(layout)
    props_path.parent.mkdir(parents=True, exist_ok=True)
    props_path.write_text(
        """<Project ToolsVersion="Current" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemDefinitionGroup Condition="'$(Platform)'=='ARM64'">
    <ClCompile>
      <MultiProcessorCompilation>false</MultiProcessorCompilation>
      <AdditionalOptions>/DCRYPTOPP_DISABLE_ASM /DCRYPTOPP_NO_CPU_FEATURE_PROBES %(AdditionalOptions)</AdditionalOptions>
    </ClCompile>
  </ItemDefinitionGroup>
</Project>
""",
        encoding="utf-8",
        newline="\n",
    )
    targets_path.write_text(
        """<Project ToolsVersion="Current" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup Condition="'$(Platform)'=='ARM64'">
    <ClCompile Remove="blake2s_simd.cpp;blake2b_simd.cpp;chacha_simd.cpp;crc_simd.cpp;gcm_simd.cpp;gf2n_simd.cpp;lea_simd.cpp;rijndael_simd.cpp;sha_simd.cpp;simon128_simd.cpp;speck128_simd.cpp" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
        newline="\n",
    )


def verify_app_control_flow_guard(session: BuildSession, *, binary_path: Path, step_name: str) -> None:
    """Verifies Control Flow Guard metadata in a built app executable."""

    log_path = session.log_directory / f"{file_token(str(binary_path.resolve().with_suffix('')))}-cfg.log"
    started_at = time.monotonic()
    try:
        if not binary_path.is_file():
            raise RuntimeError(f"Built app binary not found: {binary_path}")
        completed = subprocess.run(
            [str(get_dumpbin_path()), "/headers", "/loadconfig", str(binary_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        log_path.write_text(completed.stdout, encoding="utf-8", newline="\n")
        if completed.returncode != 0:
            raise RuntimeError(f"dumpbin failed with exit code {completed.returncode} for {binary_path}")
        dumpbin_output = completed.stdout.lower()
        for pattern in ("cf instrumented", "fid table present"):
            if pattern not in dumpbin_output:
                raise RuntimeError(f"CFG verification failed for {binary_path}: missing '{pattern}' in dumpbin output.")
        session.add_step(
            name=step_name,
            succeeded=True,
            log_path=log_path,
            duration_seconds=time.monotonic() - started_at,
            warning_count=0,
        )
    except Exception:
        session.add_step(
            name=step_name,
            succeeded=False,
            log_path=log_path,
            duration_seconds=time.monotonic() - started_at,
            warning_count=0,
        )
        raise


def app_binary_path(app_root: Path, configuration: str, platform: str, *, executable_name: str = APP_EXE_NAME) -> Path:
    """Returns the built eMuleBB executable path."""

    return app_root / "srchybrid" / platform / configuration / executable_name


def app_build_output_root(
    layout: WorkspaceLayout,
    variant_name: str,
    configuration: str,
    platform: str,
    *,
    executable_name: str = APP_EXE_NAME,
) -> Path:
    """Returns the external routine app build root for one variant and flavor."""

    flavor = "diagnostics" if executable_name == DIAGNOSTICS_APP_EXE_NAME else "standard"
    return layout.output_build_root / "app" / variant_name / platform / configuration / flavor


def app_build_binary_path(
    layout: WorkspaceLayout,
    variant_name: str,
    configuration: str,
    platform: str,
    *,
    executable_name: str = APP_EXE_NAME,
) -> Path:
    """Returns the external routine app executable path."""

    return app_build_output_root(
        layout,
        variant_name,
        configuration,
        platform,
        executable_name=executable_name,
    ) / "bin" / executable_name


def mbedtls_project_path(layout: WorkspaceLayout) -> Path:
    """Returns the mbedTLS Visual Studio project path."""

    return layout.resolve_workspace_path("repos/third_party/emulebb-mbedtls") / "visualc" / "VS2017" / "mbedTLS.vcxproj"


def mbedtls_library_root(layout: WorkspaceLayout, platform: str) -> Path:
    """Returns the mbedTLS library output root for a target platform."""

    return layout.resolve_workspace_path("repos/third_party/emulebb-mbedtls") / "visualc" / f"VS2017-{platform}" / "library"


def libpcpnatpmp_build_root(layout: WorkspaceLayout, platform: str) -> Path:
    """Returns the libpcpnatpmp CMake build root."""

    return layout.output_third_party_build_root / "libpcpnatpmp" / platform / "cmake-build"


def libpcpnatpmp_library_path(layout: WorkspaceLayout, configuration: str, platform: str) -> Path:
    """Returns the libpcpnatpmp static library path."""

    return libpcpnatpmp_build_root(layout, platform) / "lib" / configuration / "pcpnatpmp.lib"


def dependency_library_root(layout: WorkspaceLayout, dependency: str, configuration: str, platform: str) -> Path:
    """Returns the canonical staged library root for one dependency."""

    return layout.output_third_party_build_root / dependency / platform / configuration


def dependency_library_path(
    layout: WorkspaceLayout,
    dependency: str,
    configuration: str,
    platform: str,
    file_name: str,
) -> Path:
    """Returns one canonical staged dependency library path."""

    return dependency_library_root(layout, dependency, configuration, platform) / file_name


def stage_app_dependency_artifacts(layout: WorkspaceLayout, configuration: str, platform: str) -> None:
    """Copies dependency libraries from native build layouts into the canonical contract."""

    missing: list[str] = []
    for name, source_path, destination_path in staged_dependency_artifact_map(layout, configuration, platform):
        if not source_path.is_file():
            missing.append(f"{name}: {source_path}")
            continue
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        if source_path.resolve() != destination_path.resolve():
            shutil.copy2(source_path, destination_path)
    if missing:
        raise RuntimeError(
            f"Cannot stage dependency outputs for {configuration}|{platform}; missing native outputs:\n"
            + "\n".join(missing)
        )


def staged_dependency_artifact_map(layout: WorkspaceLayout, configuration: str, platform: str) -> tuple[tuple[str, Path, Path], ...]:
    """Returns native dependency output paths and their canonical staged paths."""

    third_party = layout.resolve_workspace_path("repos/third_party")
    mbedtls_root = mbedtls_library_root(layout, platform)
    tfpsa_configured = mbedtls_root.parent / "tf-psa-crypto" / "core" / configuration / "tfpsacrypto.lib"
    tfpsa_flat = mbedtls_root / "tfpsacrypto.lib"
    tfpsa_source = tfpsa_configured if tfpsa_configured.is_file() else tfpsa_flat
    return (
        (
            "cryptopp",
            third_party / "emulebb-cryptopp" / platform / "Output" / configuration / "cryptlib.lib",
            dependency_library_path(layout, "cryptopp", configuration, platform, "cryptlib.lib"),
        ),
        (
            "id3lib",
            third_party / "emulebb-id3lib" / "libprj" / platform / configuration / "id3lib.lib",
            dependency_library_path(layout, "id3lib", configuration, platform, "id3lib.lib"),
        ),
        (
            "miniupnp",
            third_party / "emulebb-miniupnp" / "miniupnpc" / "msvc" / platform / configuration / "miniupnpc.lib",
            dependency_library_path(layout, "miniupnp", configuration, platform, "miniupnpc.lib"),
        ),
        (
            "libpcpnatpmp",
            libpcpnatpmp_library_path(layout, configuration, platform),
            dependency_library_path(layout, "libpcpnatpmp", configuration, platform, "pcpnatpmp.lib"),
        ),
        (
            "ResizableLib",
            third_party / "emulebb-resizablelib" / "ResizableLib" / platform / configuration / "ResizableLib.lib",
            dependency_library_path(layout, "ResizableLib", configuration, platform, "ResizableLib.lib"),
        ),
        (
            "zlib",
            third_party / "emulebb-zlib" / "contrib" / "vstudio" / "vc" / platform / configuration / "zlib.lib",
            dependency_library_path(layout, "zlib", configuration, platform, "zlib.lib"),
        ),
        (
            "mbedtls",
            mbedtls_root / configuration / "mbedtls.lib",
            dependency_library_path(layout, "mbedtls", configuration, platform, "mbedtls.lib"),
        ),
        (
            "mbedx509",
            mbedtls_root / configuration / "mbedx509.lib",
            dependency_library_path(layout, "mbedtls", configuration, platform, "mbedx509.lib"),
        ),
        (
            "tfpsacrypto",
            tfpsa_source,
            dependency_library_path(layout, "mbedtls", configuration, platform, "tfpsacrypto.lib"),
        ),
    )


def prune_repo_local_dependency_outputs(layout: WorkspaceLayout) -> None:
    """Removes known repo-local dependency outputs after canonical staging."""

    for path in repo_local_dependency_output_paths(layout):
        if path.is_dir():
            shutil.rmtree(path)
        elif path.is_file():
            path.unlink()


def repo_local_dependency_output_paths(layout: WorkspaceLayout) -> tuple[Path, ...]:
    """Returns known dependency build outputs that must not survive orchestration."""

    third_party = layout.resolve_workspace_path("repos/third_party")
    return (
        third_party / "emulebb-cryptopp" / "x64",
        third_party / "emulebb-cryptopp" / "ARM64",
        third_party / "emulebb-cryptopp" / "adhoc.cpp",
        third_party / "emulebb-cryptopp" / "adhoc.cpp.copied",
        third_party / "emulebb-id3lib" / "libprj" / "x64",
        third_party / "emulebb-id3lib" / "libprj" / "ARM64",
        third_party / "emulebb-id3lib" / "libprj" / "id3lib",
        third_party / "emulebb-libpcpnatpmp" / "cmake-build-x64",
        third_party / "emulebb-libpcpnatpmp" / "cmake-build-arm64",
        third_party / "emulebb-mbedtls" / "visualc" / "VS2017-x64",
        third_party / "emulebb-mbedtls" / "visualc" / "VS2017-ARM64",
        third_party / "emulebb-mbedtls" / "visualc" / "VS2017" / "x64",
        third_party / "emulebb-mbedtls" / "visualc" / "VS2017" / "ARM64",
        third_party / "emulebb-miniupnp" / "miniupnpc" / "msvc" / "x64",
        third_party / "emulebb-miniupnp" / "miniupnpc" / "msvc" / "ARM64",
        third_party / "emulebb-miniupnp" / "miniupnpc" / "miniupnpcstrings.h",
        third_party / "emulebb-miniupnp" / "miniupnpc" / "rc_version.h",
        third_party / "emulebb-resizablelib" / "ResizableLib" / "x64",
        third_party / "emulebb-resizablelib" / "ResizableLib" / "ARM64",
        third_party / "emulebb-zlib" / "cmake-build-x64",
        third_party / "emulebb-zlib" / "cmake-build-ARM64",
        third_party / "emulebb-zlib" / "contrib" / "vstudio" / "vc" / "x64",
        third_party / "emulebb-zlib" / "contrib" / "vstudio" / "vc" / "ARM64",
        third_party / "emulebb-zlib" / "contrib" / "vstudio" / "vc" / "zlib",
    )


def with_trailing_separator(path: Path) -> str:
    """Formats an absolute path with a trailing separator for MSBuild properties."""

    text = str(path.resolve())
    return text if text.endswith("\\") else text + "\\"


def arm64_overrides_props_path(layout: WorkspaceLayout) -> Path:
    """Returns the generated ARM64 Crypto++ props path."""

    return layout.output_build_root / "arm64-overrides" / "arm64-build-overrides.props"


def arm64_overrides_targets_path(layout: WorkspaceLayout) -> Path:
    """Returns the generated ARM64 Crypto++ targets path."""

    return layout.output_build_root / "arm64-overrides" / "arm64-build-overrides.targets"


def remove_stale_generated_artifacts(repo_path: Path, kind: str) -> None:
    """Removes stale generated dependency artifacts for clean x64 rebuilds."""

    paths = {
        "zlib": (repo_path / "cmake-build-x64",),
        "mbedtls": (repo_path / "visualc" / "VS2017-x64", repo_path / "visualc" / "VS2017" / "x64"),
    }[kind]
    for path in paths:
        if path.exists():
            shutil.rmtree(path)
