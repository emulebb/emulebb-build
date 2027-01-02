"""Click command surface for eMule workspace orchestration."""

from __future__ import annotations

import os
import json
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone
from functools import partial, wraps
from pathlib import Path
from typing import Any, TypeVar

import click

from .android_inputs import APK_IMAGES
from .build_tests import invoke_build_tests
from .artifact_audit import audit_workspace_artifacts, print_artifact_audit
from .build import build_apps as invoke_build_apps
from .build import build_clients as invoke_build_clients
from .build import build_ed2k_server as invoke_build_ed2k_server
from .build import build_libs as invoke_build_libs
from .certification import invoke_certification
from .cleanup import cleanup_workspace
from .config import (
    ACTIVE_EMULEBB_RELEASE_VERSION,
    BROAD_LIVE_E2E_PRE_RUN_CLEANUP_PROFILES,
    BuildClientsOptions,
    BuildTestsOptions,
    CampaignScenarioOptions,
    CertificationOptions,
    CleanupOptions,
    CommunityCoverageOptions,
    EmulebbRustPackageOptions,
    FakeKadTrustSoakOptions,
    LiveE2eOptions,
    LocalHammerCampaignOptions,
    LocalPackageInstallOptions,
    MiniupnpcPackageOptions,
    PythonTestOptions,
    ReleasePackageOptions,
    ReleaseCampaignOptions,
    VariantComparisonOptions,
    WorkspaceOptions,
    resolve_required_workspace_roots,
    resolve_workspace_options,
)
from .campaign_scenario_runner import invoke_campaign_scenario
from .evidence import build_heavy_evidence_index, print_heavy_evidence_index, write_heavy_evidence_index
from .config import WORKSPACE_OUTPUT_ROOT_ENV
from .freebsd_portable import FREEBSD_PORTS
from .layout import WorkspaceLayout, build_ci_layout, load_layout
from .linux_port_preflight import PORT_CARGO_JOBS
from .linux_port_preflight import PORTS as GNU_LINUX_PORTS
from .linux_port_preflight import PORTS as GNU_LINUX_PACKAGE_PORTS
from .local_hammer_campaign import invoke_local_hammer_campaign
from .local_package_install import install_local_package
from .locks import WORKSPACE_LOCK_TOKEN_ENV, WorkspaceLock
from .materialize import materialize_workspace, sync_workspace
from .miniupnpc_release import create_miniupnpc_package
from .product_family import audit_product_family_toolchain, prepare_product_family_repos, print_product_family_toolchain
from .process import get_python_invocation, run_native
from .python_tests import invoke_python_tests
from .release import (
    assemble_emulebb_rust_release_assets,
    build_emulebb_rust_image_ci,
    build_emulebb_rust_image_local,
    create_emulebb_rust_package,
    create_release_package,
)
from .release_campaign_runner import invoke_release_campaign
from .release_candidate import GNU_PORTS
from .setup_commands import run_compare, write_dependency_update_report, write_materialization_status
from .status import write_dependency_status, write_workspace_repo_status, write_workspace_summary
from .test_runs import (
    RUST_PACKAGE_SMOKE_CHANNELS,
    RUST_REASK_SCENARIOS,
    invoke_builder_unit_tests,
    invoke_community_core_coverage,
    invoke_fake_kad_trust_soak,
    invoke_rust_native_peer_browse,
    invoke_rust_network_proof,
    invoke_rust_nat_lease,
    invoke_rust_server_admission,
    invoke_rust_server_recheck,
    invoke_rust_partial_source_exchange,
    invoke_rust_buddy_keepalive,
    invoke_rust_upload_wait_recovery,
    invoke_rust_clippy,
    invoke_rust_rest_openapi,
    invoke_rust_packet_diagnostics_control,
    invoke_rust_profile_imports,
    invoke_rust_windows_vpn,
    invoke_rust_shared_library_io,
    invoke_rust_release_package,
    invoke_rust_unit_tests,
    validate_rust_test_target,
    invoke_rust_webui_tests,
    invoke_rust_wire_identity,
    invoke_live_diff_runs,
    invoke_live_e2e_suite,
    invoke_native_test_suites,
    invoke_protocol_parity,
    invoke_test_runs,
)
from .topology import SETUP_WORKSPACE_PROFILES
from .workstreams import REPOSITORY_FIELDS, OPTIONAL_REPOSITORY_FIELDS
from .validation import validate_workspace
from .windows_vm_lab import (
    VmManualOptions,
    VmPrepareOptions,
    WindowsVmTestOptions,
    audit_vm_lab,
    invoke_windows_vm_tests,
    launch_manual_vm,
    parse_matrix,
    prepare_vm_lab,
)

F = TypeVar("F", bound=Callable[..., Any])

APP_VARIANT_HELP = "Configured app variant key (for example: main, community). This is not the worktree folder name."
APP_VARIANT_BUILD_HELP = f"{APP_VARIANT_HELP} Defaults to all variants, or main when --diagnostics is set."
TEST_RUN_VARIANT_HELP = f"{APP_VARIANT_HELP} Defaults to the workspace test-run variant."
BASELINE_VARIANT_HELP = f"{APP_VARIANT_HELP} Defaults to the workspace baseline variant."


def _common_options(function: F, *, allow_x86: bool = False, registration_status: bool = False) -> F:
    platforms = ("x64", "ARM64", "x86") if allow_x86 else ("x64", "ARM64")

    @click.option("--workstream", default=None, help="Registered parent-coordinated source workstream.")
    @click.option("--workspace-name", default=None, help="Workspace name. Defaults to build manifest value.")
    @click.option("--config", "configuration", type=click.Choice(["Debug", "Release"]), default="Release", show_default=True)
    @click.option("--platform", type=click.Choice(platforms), default="x64", show_default=True)
    @click.option(
        "--build-output-mode",
        type=click.Choice(["Full", "Warnings", "ErrorsOnly"]),
        default="ErrorsOnly",
        show_default=True,
    )
    @wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        workstream_id = kwargs.pop("workstream", None)
        inspect_sources = registration_status and kwargs.get("check_sources")
        preview = registration_status and kwargs.get("retirement_plan")
        if preview and inspect_sources:
            raise click.UsageError("--check-sources and --retirement-plan are mutually exclusive")
        if preview and (workstream_id is not None or kwargs.get("workstream_id") == ""):
            raise click.UsageError("--retirement-plan accepts an optional positional ID and no --workstream option")
        if inspect_sources and (not kwargs.get("workstream_id") or workstream_id is not None):
            raise click.UsageError("--check-sources requires one positional workstream ID and no --workstream option")
        try:
            workspace_options = resolve_workspace_options(
                workspace_name=kwargs.pop("workspace_name"),
                configuration=kwargs.pop("configuration"),
                platform=kwargs.pop("platform"),
                build_output_mode=kwargs.pop("build_output_mode"),
            )
            layout = load_layout(
                workspace_options.workspace_root,
                workspace_options.workspace_name,
                output_root=workspace_options.output_root,
            )
            from .workstreams import apply_workstream_layout, resolve_workstream

            registration = None
            # WHY: Source inspection verifies its positional registration itself.
            # Resolving the caller first would hide an invalid registration's JSON.
            if not (inspect_sources or preview) and (workstream_id or Path.cwd().resolve().is_relative_to(
                workspace_options.workspace_root / "workspaces" / "agents"
            )):
                registration = resolve_workstream(
                    workspace_options.workspace_root, workspace_options.output_root,
                    repo=None if workstream_id else Path.cwd(), workstream_id=workstream_id,
                )
            if registration is not None:
                layout = apply_workstream_layout(layout, registration)
        except Exception as exc:
            raise click.ClickException(str(exc)) from exc
        if function.__name__ == "cleanup" and kwargs.get("profile") == "bytecode" and registration is not None:
            kwargs["selected_workstream"] = registration["id"]
        if function.__name__ == "local_check":
            kwargs["workstream"] = workstream_id
        return function(*args, workspace_options=workspace_options, layout=layout, **kwargs)

    return wrapper  # type: ignore[return-value]


def _locked(command_name: str, function: F) -> F:
    @wraps(function)
    def wrapper(*args: Any, workspace_options: WorkspaceOptions, layout, **kwargs: Any) -> Any:
        lock = WorkspaceLock(layout=layout, command=command_name, options=workspace_options)
        if not lock.acquire():
            raise click.ClickException(
                f"Workspace busy: command '{command_name}' cannot start for "
                f"{layout.emule_workspace_root}. Active owner: {lock.active_owner_text()}."
            )
        previous_lock_token = os.environ.get(WORKSPACE_LOCK_TOKEN_ENV)
        if lock.delegation_token:
            os.environ[WORKSPACE_LOCK_TOKEN_ENV] = lock.delegation_token
        try:
            try:
                from .pinned_cache import input_session
                with input_session(layout):
                    return function(*args, workspace_options=workspace_options, layout=layout, **kwargs)
            except click.ClickException:
                raise
            except Exception as exc:
                raise click.ClickException(str(exc)) from exc
        finally:
            if previous_lock_token is None:
                os.environ.pop(WORKSPACE_LOCK_TOKEN_ENV, None)
            else:
                os.environ[WORKSPACE_LOCK_TOKEN_ENV] = previous_lock_token
            lock.release()

    return wrapper  # type: ignore[return-value]


def _comparison_options(function: F) -> F:
    @click.option("--test-run-variant", default=None, help=TEST_RUN_VARIANT_HELP)
    @click.option("--baseline-variant", default=None, help=BASELINE_VARIANT_HELP)
    @wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        comparison_options = VariantComparisonOptions(
            test_run_variant=kwargs.pop("test_run_variant"),
            baseline_variant=kwargs.pop("baseline_variant"),
        )
        return function(*args, comparison_options=comparison_options, **kwargs)

    return wrapper  # type: ignore[return-value]


def _live_e2e_options(function: F) -> F:
    @click.option("--suite", "suites", multiple=True, help="Live E2E suite to run.")
    @click.option(
        "--test-network",
        type=click.Choice(["default", "offline", "lan", "vpn", "all"]),
        default="default",
        show_default=True,
        help="Network scope for live E2E suite selection.",
    )
    @click.option(
        "--profile",
        type=click.Choice([
            "default",
            "multi-client-p2p",
            "multi-client-p2p-required",
            "protocol-parity",
            "beta-green",
            "controller-surface",
            "installer-controller-surface",
            "installer-controller-surface-soak",
            "controller-local",
            "package-helpers",
            "beta-release",
            "release-expanded",
            "release-expanded-quick",
            "stabilization-stress",
            "stabilization-stress-quick",
            "cpu-heavy",
            "cpu-heavy-quick",
            "ui-resource-depth",
            "diagnostics-soak",
        ]),
        default="default",
        show_default=True,
        help="Named live E2E suite profile.",
    )
    @click.option("--fail-fast", is_flag=True, help="Stop the live E2E suite after the first failure.")
    @click.option("--skip-live-seed-refresh", is_flag=True, help="Reuse the existing live seed state.")
    @click.option("--startup-trace-mode", type=click.Choice(["required", "optional"]), default="required", show_default=True)
    @click.option("--shared-root", default=None, help="Shared file root for live UI scenarios.")
    @click.option("--admin-volume-fixtures", is_flag=True, help="Enable admin-only VHD drive-letter and folder-mount live fixtures.")
    @click.option("--vhd-size-mb", default=256, show_default=True, type=int)
    @click.option("--mount-root", default=None, help="Parent directory for admin-only folder mount fixtures.")
    @click.option("--keep-admin-fixtures", is_flag=True, help="Leave admin VHD fixture files after a live suite for inspection.")
    @click.option("--dependency-mode", type=click.Choice(["cache-only", "auto-download", "off"]), default="cache-only", show_default=True)
    @click.option("--dependency-channel", type=click.Choice(["pinned", "latest"]), default="pinned", show_default=True)
    @click.option("--dependency-cache-root", default=None,
                  help="Optional absolute path check for EMULEBB_WORKSPACE_OUTPUT_ROOT/cache/test-tools-cache.")
    @click.option("--refresh-dependencies", is_flag=True, help="Refresh cached portable live-test dependencies before running selected suites.")
    @click.option("--prowlarr-exe", default=None, help="Explicit Prowlarr executable for package-helper live tests.")
    @click.option("--radarr-exe", default=None, help="Explicit Radarr executable for package-helper live tests.")
    @click.option("--sonarr-exe", default=None, help="Explicit Sonarr executable for package-helper live tests.")
    @click.option("--ed2k-server-exe", default=None, help="Explicit Rust ED2K server executable for live tests.")
    @click.option("--preference-ui-directories-tree-stress", is_flag=True, help="Exercise the Preferences Directories tree with a large shared-directory profile.")
    @click.option("--shared-files-ui-scenario", "shared_files_ui_scenarios", multiple=True)
    @click.option("--shared-files-tree-stress-churn-cycles", default=-1, show_default=True, type=int)
    @click.option("--profile-cpu", is_flag=True, help="Capture bounded ETW CPU profiles for suites selected by broad diagnostics.")
    @click.option("--profile-cpu-max-file-mb", default=512, show_default=True, type=int)
    @click.option("--profile-cpu-stack", is_flag=True, help="Export stack-attributed CPU profile summaries when CPU profiling is enabled.")
    @click.option("--profile-cpu-stack-min-hits", default=10, show_default=True, type=int)
    @click.option("--profile-symbols-required/--no-profile-symbols-required", default=True, show_default=True)
    @click.option("--profile-memory", is_flag=True, help="Surface child suite resource monitor and memory delta diagnostics in aggregate reports.")
    @click.option("--profile-resource-interval-seconds", default=2.0, show_default=True, type=float)
    @click.option("--live-wire-inputs-file", default=None, help="Runtime live-wire search input JSON.")
    @click.option("--materialize-test-install", is_flag=True, help="Materialize an installer-backed isolated test install before live E2E.")
    @click.option("--materialize-test-install-release-version", default=ACTIVE_EMULEBB_RELEASE_VERSION, show_default=True)
    @click.option("--materialize-test-install-clean", is_flag=True, help="Clean package outputs before materializing the test install.")
    @click.option("--materialize-test-install-skip-build", is_flag=True, help="Reuse existing package artifacts when materializing the test install.")
    @click.option("--live-process-monitor-profile-dir", default=None, help="Existing profile directory for the live-process-monitor suite.")
    @click.option("--radarr-movie-root", default=None, help="Radarr-visible movie root for Radarr import live checks.")
    @click.option("--sonarr-series-root", default=None, help="Sonarr-visible series root for Sonarr import live checks.")
    @click.option("--acquisition-timeout-minutes", default=None, type=float, help="Arr acquisition timeout forwarded to live suites.")
    @click.option("--arr-download-proof-mode", type=click.Choice(["complete", "handoff"]), default="complete", show_default=True)
    @click.option("--p2p-bind-interface-name", default="hide.me", show_default=True)
    @click.option("--rest-server-search-count", default=6, show_default=True, type=int)
    @click.option("--rest-kad-search-count", default=6, show_default=True, type=int)
    @click.option("--rest-download-trigger-count", default=1, show_default=True, type=int)
    @click.option("--rest-search-method-override", type=click.Choice(["", "automatic", "server", "global", "kad"]), default="")
    @click.option("--rest-webserver-scheme", type=click.Choice(["http", "https"]), default="https", show_default=True)
    @click.option("--local-kad-bootstrap-mode", type=click.Choice(["rest", "preseed", "both"]), default="rest", show_default=True)
    @click.option("--local-kad-nodes-dat-fixture-mode", type=click.Choice(["valid", "truncated", "stale"]), default="valid", show_default=True)
    @click.option("--rest-coverage-budget", type=click.Choice(["smoke", "contract", "contract-stress"]), default="contract")
    @click.option("--rest-stress-budget", type=click.Choice(["off", "smoke", "soak"]), default="smoke")
    @click.option("--rest-stress-duration-seconds", default=30.0, show_default=True, type=float)
    @click.option("--rest-stress-concurrency", default=4, show_default=True, type=int)
    @click.option("--rest-stress-max-failures", default=1, show_default=True, type=int)
    @click.option("--rest-stress-request-timeout-seconds", default=5.0, show_default=True, type=float)
    @click.option("--rest-socket-adversity-budget", type=click.Choice(["off", "smoke"]), default="off")
    @click.option("--rest-tls-handshake-adversity-budget", type=click.Choice(["off", "smoke"]), default="off")
    @click.option("--rest-leak-churn-budget", type=click.Choice(["off", "smoke", "soak"]), default="off")
    @click.option("--rest-leak-churn-cycles", default=-1, show_default=True, type=int)
    @click.option("--rest-stop-start-after-churn", is_flag=True)
    @click.option("--vpn-guard-live-config", default=None)
    @click.option("--vpn-guard-allowed-public-ip-cidrs", default="")
    @click.option("--vpn-guard-scenario", type=click.Choice(["off", "success", "not-allowlisted", "vpn-off"]), default="success")
    @click.option("--vpn-guard-expected-startup-block", is_flag=True)
    @click.option("--multi-client-require-optional-clients", is_flag=True)
    @click.option("--multi-client-native-sx2", type=click.Choice(("stock", "amule", "both")))
    @click.option("--multi-client-native-size-boundary", type=click.Choice(("stock", "amule", "both")))
    @click.option("--search-ui-search-rounds", default=1, show_default=True, type=int)
    @click.option("--search-ui-download-lifecycle-count", default=1, show_default=True, type=int)
    @click.option("--godzilla-visible-ui", is_flag=True, help="Run the Godzilla local swarm with visible eMuleBB windows.")
    @click.option("--godzilla-p2p-bind-interface-address", default=None, help="Explicit LAN IPv4 address forwarded to the Godzilla local swarm.")
    @click.option("--godzilla-cpu-profile", is_flag=True, help="Capture a bounded ETW CPU profile for the Godzilla local swarm.")
    @click.option(
        "--godzilla-stage",
        type=click.Choice(["full", "launch-scale"]),
        default=None,
        help="Godzilla campaign boundary to run through.",
    )
    @click.option("--godzilla-total-client-count", default=30, show_default=True, type=int)
    @click.option("--godzilla-peer-transfer-count", default=300, show_default=True, type=int)
    @click.option("--godzilla-harness-transfer-count", default=300, show_default=True, type=int)
    @click.option("--godzilla-emulebb-files", default=600, show_default=True, type=int)
    @click.option("--godzilla-extra-emulebb-files", default=50, show_default=True, type=int)
    @click.option("--godzilla-harness-files", default=400, show_default=True, type=int)
    @click.option("--godzilla-adverse-kill-cycles", default=2, show_default=True, type=int)
    @click.option("--godzilla-adverse-kill-warmup-seconds", default=45.0, show_default=True, type=float)
    @click.option("--godzilla-adverse-recovery-timeout-seconds", default=300.0, show_default=True, type=float)
    @click.option(
        "--godzilla-vhd-runtime-root",
        type=click.Choice(["drive-letter"]),
        default="drive-letter",
        show_default=True,
        help="Runtime root used by Godzilla VHD fixtures; mixed aMule/MFC-oracle runs must stay on the short VHD drive-letter root.",
    )
    @click.option("--rest-cold-start-dump-stress-waves", default=4, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-searches-per-wave", default=12, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-max-concurrent-searches", default=8, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-search-observation-timeout-seconds", default=60.0, show_default=True, type=float)
    @click.option("--rest-cold-start-dump-stress-downloads-per-wave", default=600, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-downloads-per-search", default=50, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-max-missing-download-triggers", default=0, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-synthetic-queue-fill-count", default=0, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-synthetic-queue-fill-size-bytes", default=1024 * 1024, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-synthetic-queue-fill-batch-size", default=50, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-target-completed-downloads", default=0, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-completion-timeout-seconds", default=1800.0, show_default=True, type=float)
    @click.option("--rest-cold-start-dump-stress-max-active-downloads", default=512, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-allow-required-zero-result-searches", is_flag=True)
    @click.option("--rest-cold-start-dump-stress-skip-transfer-cleanup", is_flag=True)
    @click.option("--rest-cold-start-dump-stress-download-churn-interval-seconds", default=0.0, show_default=True, type=float)
    @click.option("--rest-cold-start-dump-stress-download-remove-count-per-churn", default=0, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-resource-monitor-interval-seconds", default=5.0, show_default=True, type=float)
    @click.option("--rest-cold-start-dump-stress-post-drain-seconds", default=30.0, show_default=True, type=float)
    @click.option("--rest-cold-start-dump-stress-tool-timeout-seconds", default=60.0, show_default=True, type=float)
    @click.option("--rest-cold-start-dump-stress-enable-umdh", is_flag=True)
    @click.option("--rest-cold-start-dump-stress-skip-umdh-diffs", is_flag=True)
    @click.option("--rest-cold-start-dump-stress-cpu-profile", is_flag=True)
    @click.option("--rest-cold-start-dump-stress-cpu-profile-max-file-mb", default=512, show_default=True, type=int)
    @click.option("--rest-cold-start-dump-stress-cpu-profile-stack", is_flag=True)
    @click.option("--rest-cold-start-dump-stress-cpu-profile-stack-min-hits", default=10, show_default=True, type=int)
    @click.option(
        "--rest-cold-start-dump-stress-cpu-profile-symbols-required/--no-rest-cold-start-dump-stress-cpu-profile-symbols-required",
        default=True,
        show_default=True,
    )
    @click.option(
        "--pre-run-cleanup/--skip-pre-run-cleanup",
        default=None,
        help="Prune old generated outcomes before broad live E2E profiles.",
    )
    @click.option("--plan-only", is_flag=True, help="Plan live E2E child commands without executing them.")
    @click.option("--rest-cold-start-dump-stress-skip-dumps", is_flag=True)
    @wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        defaults = LiveE2eOptions()
        pre_run_cleanup = kwargs.pop("pre_run_cleanup", None)
        context = click.get_current_context(silent=True)
        arr_download_proof_mode_explicit = (
            context is not None
            and context.get_parameter_source("arr_download_proof_mode") == click.core.ParameterSource.COMMANDLINE
        )
        values = {
            key: kwargs.pop(key, getattr(defaults, key))
            for key in LiveE2eOptions.model_fields
            if key != "pre_run_cleanup"
        }
        values["arr_download_proof_mode_explicit"] = arr_download_proof_mode_explicit
        if pre_run_cleanup is None:
            pre_run_cleanup = values["profile"] in BROAD_LIVE_E2E_PRE_RUN_CLEANUP_PROFILES
        live_options = LiveE2eOptions(**values, pre_run_cleanup=pre_run_cleanup)
        return function(*args, live_options=live_options, **kwargs)

    return wrapper  # type: ignore[return-value]


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
def main() -> None:
    """Build, validate, test, and package an eMuleBB workspace."""


@main.command("provision-ubuntu-dependencies-ci")
@click.option("--profile", type=click.Choice(["rust-native-release", "rust-prepared-builder"]), required=True)
@click.option("--deadline-seconds", type=click.IntRange(10, 900),
              help="Optional overall limit for a deliberately timed provisioning probe.")
@click.option("--network-timeout-seconds", type=click.IntRange(1, 60), default=20, show_default=True)
@click.option("--attempts", type=click.IntRange(1, 5), default=3, show_default=True)
@click.option("--report", type=click.Path(path_type=Path), default=None)
def provision_ubuntu_dependencies_ci(profile, deadline_seconds, network_timeout_seconds, attempts, report):
    """Provision signed Ubuntu dependencies before workspace materialization."""
    import platform
    from .ubuntu_ci import ProvisioningError, provision_dependencies, write_receipt

    if os.environ.get("GITHUB_ACTIONS") != "true" or platform.system() != "Linux":
        raise click.ClickException("Ubuntu CI provisioning requires GitHub Actions on Linux")
    scratch = Path(os.environ.get("RUNNER_TEMP", ""))
    source = Path(__file__).resolve().parents[1]
    if (not scratch.is_absolute() or not scratch.is_dir() or scratch.resolve().is_relative_to(source)
            or (report is not None and (not report.is_absolute() or report.resolve().is_relative_to(source)))):
        raise click.ClickException("Provisioning scratch/report paths must be absolute and outside the checkout")
    try:
        receipt = provision_dependencies(profile=profile, deadline_seconds=deadline_seconds,
                                         network_timeout_seconds=network_timeout_seconds,
                                         attempts=attempts, scratch_root=scratch)
    except ProvisioningError as error:
        click.echo(write_receipt(error.receipt, report))
        raise click.ClickException(str(error)) from error
    click.echo(write_receipt(receipt, report))


@main.group("workstream")
def workstream() -> None:
    """Manage parent-assigned source checkouts; shared validation remains serialized."""


def _print_workstream(value: Any) -> None:
    import json
    click.echo(json.dumps(value, indent=2))


@workstream.command("create")
@click.argument("workstream_id")
@click.option("--branch", required=True)
@click.option("--owner", required=True, help="Accountable parent/coordinator identifier.")
@click.option("--repo", "repositories", multiple=True, required=True,
              type=click.Choice(tuple(REPOSITORY_FIELDS)))
@click.option("--issue", "issues", multiple=True)
@click.option("--pull-request", "pull_requests", multiple=True)
@_common_options
def workstream_create(*, workstream_id, branch, owner, repositories, issues, pull_requests,
                      workspace_options, layout) -> None:
    """Create unrelated worktrees from origin's advertised main tip during builds."""
    from .workstreams import create_workstream
    try:
        _print_workstream(create_workstream(layout, workstream_id, branch, owner,
                                          repositories, issues=issues, pull_requests=pull_requests))
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc


@workstream.command("add-repo")
@click.argument("workstream_id")
@click.option("--repo", required=True,
              type=click.Choice(tuple(REPOSITORY_FIELDS)))
@_common_options
def workstream_add_repo(*, workstream_id, repo, workspace_options, layout) -> None:
    """Add one previously unassigned repository to a workstream."""
    from .workstreams import add_repository
    def execute(**kwargs):
        _print_workstream(add_repository(kwargs["layout"], workstream_id, repo))
    _locked("workstream add-repo", execute)(workspace_options=workspace_options, layout=layout)


@workstream.command("status")
@click.argument("workstream_id", required=False)
@click.option("--check-sources", is_flag=True,
              help="Check local HEAD and changes in one registration. Fail on dirty or unreadable sources.")
@click.option("--retirement-plan", is_flag=True,
              help="Preview local changes and origin/main integration for one or all registrations. No removal.")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable registration status.")
@partial(_common_options, registration_status=True)
def workstream_status_command(*, workstream_id, check_sources, retirement_plan, as_json, workspace_options, layout) -> None:
    """Inspect registrations without changing checkouts or acquiring the build lock."""
    from .workstreams import RETIREMENT_NOTICE, workstream_status
    if retirement_plan:
        statuses = workstream_status(layout, workstream_id, retirement_plan=True)
    else:
        statuses = workstream_status(layout, workstream_id, check_sources=check_sources)
    if as_json:
        _print_workstream(statuses)
    else:
        if retirement_plan:
            click.echo(RETIREMENT_NOTICE)
        for status in statuses:
            click.echo(f"{status['id']}: {status['verification']}" +
                       (" requires-review" if retirement_plan and status["requires_review"] else "") +
                       (f" ({status['error']})" if "error" in status else ""))
            if retirement_plan:
                for name, item in status.get("retirement_plan", {}).items():
                    click.echo(f"  {name}: {item['revision'] or 'unknown'} dirty={item['dirty']} "
                               f"ignored={item['ignored']} origin/main={item['origin_main'] or 'unknown'} "
                               f"{item['integration']}" + (f" ({item['error']})" if "error" in item else ""))
            if check_sources:
                for name, source in status.get("sources", {}).items():
                    if "error" in source:
                        click.echo(f"  {name}: unreadable ({source['error']})")
                    else:
                        click.echo(f"  {name}: {source['revision']} {'dirty' if source['dirty'] else 'clean'}")
    if retirement_plan and any(status["verification"] != "valid" or
                               any("error" in item for item in status["retirement_plan"].values())
                               for status in statuses):
        raise click.exceptions.Exit(1)
    if check_sources and (statuses[0]["verification"] != "valid" or
                          any(source["dirty"] is not False for source in statuses[0]["sources"].values())):
        raise click.exceptions.Exit(1)


@workstream.command("readiness")
@click.argument("workstream_id")
@click.option("--queue", multiple=True,
              help="Add an ordered TASK=MINUTES estimate for local staging, REST, native or resource validation.")
@click.option("--available-minutes", type=click.IntRange(min=1), default=420, show_default=True,
              help="Available validation time including teardown.")
@click.option("--ed2k-server-exe", type=click.Path(path_type=Path, dir_okay=False),
              help="Receipt-backed server for a native browse task.")
@click.option("--resource-archive", type=click.Path(path_type=Path, dir_okay=False),
              help="GNU amd64 persistence qualification archive for resource tasks.")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable readiness evidence.")
@_common_options
def workstream_readiness_command(*, workstream_id, queue, available_minutes, ed2k_server_exe, resource_archive, as_json,
                                 workspace_options, layout) -> None:
    """Preview selected Rust sources, tools, runtime and an optional local queue."""
    from .workstream_readiness import parse_queue, readiness
    try:
        report = readiness(layout, workspace_options, workstream_id, parse_queue(queue), available_minutes,
                           server=ed2k_server_exe, archive=resource_archive)
    except (OSError, RuntimeError, ValueError) as error:
        raise click.ClickException(str(error)) from error
    if as_json:
        _print_workstream(report)
        return
    click.echo(f"{workstream_id}: {report['runtime']['state']} runtime, {report['workspaceLock']['state']}")
    if report["runtime"]["missingFlavors"]:
        click.echo("  Required staging may include " + ", ".join(report["runtime"]["missingFlavors"]) + ".")
    for name, tool in report["deliveryTools"].items():
        click.echo(f"  {name} {tool['expected']}: {tool['detected'] or 'unavailable'}"
                   + (f" at {tool['path']}" if tool["path"] else ""))
    for blocker in report["blockers"]:
        click.echo(f"  {blocker}")
    for row in report["queue"]:
        click.echo(f"  {row['task']} ({row['estimatedMinutes']} min): "
                   + ("ready to plan" if row["ready"] else " / ".join(row["blockers"])))
        click.echo("  " + json.dumps(row["command"]))


@workstream.command("remove")
@click.argument("workstream_id")
@click.option("--owner", required=True, help="Assigned parent owner; workers must not invoke removal.")
@click.option("--abandoned", is_flag=True,
              help="Parent withdraws work with no open PR, archiving exact heads in local recovery refs before removal.")
@_common_options
def workstream_remove(*, workstream_id, owner, abandoned, workspace_options, layout) -> None:
    """Remove safe worktrees; retained local branches preserve their history."""
    from .workstreams import remove_workstream
    def execute(**kwargs):
        remove_workstream(kwargs["layout"], workstream_id, owner, abandoned=abandoned)
        click.echo(f"Removed workstream {workstream_id}; local branches retained.")
    _locked("workstream remove", execute)(workspace_options=workspace_options, layout=layout)


@workstream.command("remove-repo")
@click.argument("workstream_id")
@click.option("--repo", required=True, type=click.Choice(tuple(REPOSITORY_FIELDS)))
@click.option("--owner", required=True, help="Assigned parent owner; workers must not invoke removal.")
@_common_options
def workstream_remove_repo(*, workstream_id, repo, owner, workspace_options, layout) -> None:
    """Retire one integrated companion; repeat outside the workstream to resume."""
    from .workstreams import remove_repository
    def execute(**kwargs):
        _print_workstream(remove_repository(kwargs["layout"], workstream_id, repo, owner))
    _locked("workstream remove-repo", execute)(workspace_options=workspace_options, layout=layout)


@main.command("bootstrap-python")
@click.option("--update-lock", is_flag=True, help="Explicitly regenerate the reviewed dependency lock")
@click.option("--reinstall", is_flag=True, help="Reinstall only the private managed interpreter")
def bootstrap_python(*, update_lock: bool, reinstall: bool) -> None:
    """Install the workspace-only Python runtime and locked development environment."""
    from .python_runtime import bootstrap

    try:
        bootstrap(update_lock=update_lock, reinstall=reinstall)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as error:
        raise click.ClickException(str(error)) from error


@main.command("fetch-rust-android-tools")
@_common_options
def fetch_rust_android_tools(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Download verified Android build inputs for Linux/WSL; do not install or execute them."""
    from .android_toolchain import fetch_tool_inputs

    def fetch(**kwargs: Any) -> None:
        print(f"Verified Android input cache: {fetch_tool_inputs()}")

    _locked("fetch-rust-android-tools", fetch)(workspace_options=workspace_options, layout=layout)


@main.command("fetch-rust-android-emulator-tools")
@_common_options
@click.option("--image", "images", type=click.Choice(["min", "current"]), multiple=True,
              help="Also fetch this pinned system image; default: emulator and ADB only.")
def fetch_rust_android_emulator_tools(*, images: tuple[str, ...], workspace_options: WorkspaceOptions, layout) -> None:
    """Cache pinned emulator inputs without executing tools or accepting licenses."""
    from .android_toolchain import fetch_emulator_inputs

    def fetch(**kwargs: Any) -> None:
        print(f"Verified Android emulator input cache: {fetch_emulator_inputs(images=images)}")

    _locked("fetch-rust-android-emulator-tools", fetch)(workspace_options=workspace_options, layout=layout)


@main.command("prepare-rust-android-toolchain")
@_common_options
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
def prepare_rust_android_toolchain(*, wsl_distro: str, workspace_options: WorkspaceOptions, layout) -> None:
    """Build and probe the pinned Android toolchain through native Linux/WSL Docker."""
    from .android_toolchain import prepare_toolchain

    def prepare(**kwargs: Any) -> None:
        print(f"Android toolchain probe passed: {prepare_toolchain(kwargs['layout'], wsl_distro=wsl_distro)}")

    _locked("prepare-rust-android-toolchain", prepare)(workspace_options=workspace_options, layout=layout)


@main.command("prepare-rust-android-emulator")
@_common_options
@click.option("--image", "images", type=click.Choice(["min", "current"]), multiple=True)
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
def prepare_rust_android_emulator(*, images: tuple[str, ...], wsl_distro: str,
                                  workspace_options: WorkspaceOptions, layout) -> None:
    """Build/probe emulator tools offline without booting a device or requiring local KVM."""
    from .android_toolchain import prepare_emulator_toolchain

    def prepare(**kwargs: Any) -> None:
        report = prepare_emulator_toolchain(kwargs["layout"], images=images, wsl_distro=wsl_distro)
        print(f"Android emulator tool probe passed: {report}")

    _locked("prepare-rust-android-emulator", prepare)(workspace_options=workspace_options, layout=layout)


@main.command("probe-rust-android-guest")
@_common_options
@click.option("--image", type=click.Choice(["min", "current", *APK_IMAGES]), required=True)
@click.option("--tls-startup", is_flag=True, help="Also execute the six fixed source-bound Android TLS cases.")
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
def probe_rust_android_guest(*, image: str, tls_startup: bool, wsl_distro: str, workspace_options: WorkspaceOptions, layout) -> None:
    """Boot one pinned Android guest with KVM; APK qualification is separate."""
    from .android_toolchain import probe_emulator_guest

    def probe(**kwargs: Any) -> None:
        extra = {"tls_startup": True} if tls_startup else {}
        print(f"Android guest boot passed: {probe_emulator_guest(kwargs['layout'], image=image, wsl_distro=wsl_distro, **extra)}")

    _locked("probe-rust-android-guest", probe)(workspace_options=workspace_options, layout=layout)


@main.command("probe-rust-android-guest-ci")
@click.option("--image", type=click.Choice(["min", "current", *APK_IMAGES]), required=True)
@click.option("--tls-startup", is_flag=True, help="Also execute the six fixed source-bound Android TLS cases.")
def probe_rust_android_guest_ci(*, image: str, tls_startup: bool) -> None:
    """Use the same guest boot owner on minimal hosted build/harness checkouts."""
    from .android_toolchain import probe_emulator_guest
    from .release import _emulebb_rust_artifact_origin

    if _emulebb_rust_artifact_origin()["origin"] != "github-actions":
        raise click.ClickException("CI Android guest boot requires GitHub Actions; use probe-rust-android-guest locally")
    workspace, output = resolve_required_workspace_roots()
    value = os.environ.get("EMULEBB_TESTS_REPO", "").strip()
    if not value:
        raise click.ClickException("CI Android guest boot requires inherited EMULEBB_TESTS_REPO")
    harness = Path(value).resolve()
    if not harness.is_dir() or not harness.is_relative_to(workspace):
        raise click.ClickException("EMULEBB_TESTS_REPO must name an existing checkout below the workspace root")
    layout = replace(build_ci_layout(output_root=output), emule_workspace_root=workspace,
                     tests_repo_root=harness, build_repo_root=Path(__file__).resolve().parents[1])
    options = WorkspaceOptions(workspace_root=workspace, output_root=output, workspace_name="ci")
    if tls_startup:
        options, compile_layout = _android_ci_layout()
        layout = replace(compile_layout, tests_repo_root=harness)

    def probe(**kwargs: Any) -> None:
        extra = {"tls_startup": True} if tls_startup else {}
        print(f"Android guest boot passed: {probe_emulator_guest(kwargs['layout'], image=image, **extra)}")

    _locked("probe-rust-android-guest-ci", probe)(workspace_options=options, layout=layout)


@main.command("validate-rust-android")
@_common_options
@click.option("--abi", "abis", type=click.Choice(["arm64-v8a", "x86_64"]), multiple=True,
              default=("arm64-v8a", "x86_64"), show_default=True)
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
def validate_rust_android(*, abis: tuple[str, ...], wsl_distro: str, workspace_options: WorkspaceOptions, layout) -> None:
    """Run locked offline Rust target checks and Android ELF audits via Linux/WSL Docker."""
    from .android_validation import validate_android

    def validate(**kwargs: Any) -> None:
        print(f"Android Rust target validation passed: {validate_android(kwargs['layout'], abis=abis, wsl_distro=wsl_distro)}")

    _locked("validate-rust-android", validate)(workspace_options=workspace_options, layout=layout)


@main.command("validate-rust-android-ci")
@click.option("--abi", "abis", type=click.Choice(["arm64-v8a", "x86_64"]), multiple=True,
              default=("arm64-v8a", "x86_64"), show_default=True)
@click.option("--use-ci-image-mirrors", is_flag=True, help="Read the exact Rust base digest from the public CI mirror.")
def validate_rust_android_ci(*, abis: tuple[str, ...], use_ci_image_mirrors: bool) -> None:
    """Run the local Android validator on explicit, minimal GitHub checkouts."""
    from .android_validation import validate_android

    options, layout = _android_ci_layout()

    def validate(**kwargs: Any) -> None:
        report = validate_android(kwargs["layout"], abis=abis, use_ci_image_mirrors=use_ci_image_mirrors)
        print(f"Android Rust target validation passed: {report}")

    _locked("validate-rust-android-ci", validate)(workspace_options=options, layout=layout)


@main.command("package-rust-android-ci")
@click.option("--abi", required=True, type=click.Choice(["arm64-v8a", "x86_64"]))
@click.option("--release-version", required=True)
@click.option("--channel", required=True, type=click.Choice(["nightly", "stable"]))
@click.option("--expected-source-sha", required=True)
def package_rust_android_ci(*, abi: str, release_version: str, channel: str, expected_source_sha: str) -> None:
    """Build source-bound native Android shell archives."""
    from .android_package import package_android

    options, layout = _android_ci_layout()

    def package(**kwargs: Any) -> None:
        archive = package_android(kwargs["layout"], abi=abi, release_version=release_version,
                                  channel=channel, expected_source_sha=expected_source_sha)
        print(f"Android native shell archive: {archive}")

    _locked("package-rust-android-ci", package)(workspace_options=options, layout=layout)


@main.command("package-rust-android")
@click.option("--abi", required=True, type=click.Choice(["arm64-v8a", "x86_64"]))
@click.option("--release-version", required=True)
@click.option("--channel", required=True, type=click.Choice(["nightly", "stable"]))
@click.option("--expected-source-sha", required=True)
@_common_options
def package_rust_android(*, abi: str, release_version: str, channel: str, expected_source_sha: str,
                         workspace_options, layout) -> None:
    """Use the existing canonical native producer for one exact local peer archive."""
    from .android_package import package_android
    def package(**kwargs):
        print(package_android(kwargs["layout"], abi=abi, release_version=release_version,
                              channel=channel, expected_source_sha=expected_source_sha))
    _locked("package-rust-android", package)(workspace_options=workspace_options, layout=layout)


@main.command("package-rust-android-apk-ci")
@click.option("--release-version", required=True)
@click.option("--channel", required=True, type=click.Choice(["nightly", "stable"]))
@click.option("--expected-source-sha", required=True)
@click.option("--expected-cert-sha256", required=True)
@click.option("--version-code", required=True, type=click.IntRange(1, 2_100_000_000))
@click.option("--github-output", type=click.Path(path_type=Path, dir_okay=False))
@click.option("--universal-api28", is_flag=True, help="Build the signed Android 9+ candidate with three native ABIs.")
def package_rust_android_apk_ci(*, release_version: str, channel: str,
                               expected_source_sha: str, expected_cert_sha256: str, version_code: int,
                               github_output: Path | None, universal_api28: bool) -> None:
    """Build and sign the source-bound universal Android application."""
    from .android_apk import package_apk, write_github_outputs
    options, layout = _android_ci_layout()
    def package(**kwargs):
        artifact = package_apk(kwargs["layout"], release_version=release_version, channel=channel,
              expected_source_sha=expected_source_sha, expected_cert_sha256=expected_cert_sha256,
              version_code=version_code, universal_api28=universal_api28)
        if github_output is not None:
            write_github_outputs(artifact, github_output, version=release_version, source_sha=expected_source_sha,
                                 signer_sha256=expected_cert_sha256, version_code=version_code,
                                 universal_api28=universal_api28, channel=channel)
        print(artifact)
    _locked("package-rust-android-apk-ci", package)(workspace_options=options, layout=layout)


def _android_debug_apk_version(rust: Path, source_sha: str) -> tuple[str, int]:
    """Derive the debug APK version and code from the selected Rust source and UTC date."""
    from .release import _emulebb_rust_workspace_version, rust_nightly_version

    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    base = _emulebb_rust_workspace_version(rust)
    return rust_nightly_version(base, day, source_sha[:8]), int(day)


@main.command("package-rust-android-debug-apk-ci")
@click.option("--source-sha", required=True)
@click.option("--github-output", required=True, type=click.Path(path_type=Path, dir_okay=False))
@click.option("--tv-development", is_flag=True,
              help="Build an API 28 debug APK for arm64-v8a, x86_64 and armeabi-v7a.")
def package_rust_android_debug_apk_ci(*, source_sha: str, github_output: Path, tv_development: bool) -> None:
    """Build the requested hosted debug APK and export its smoke-test inputs."""
    from .android_apk import package_apk
    from .python_runtime import sha256

    options, layout = _android_ci_layout()

    def package(**kwargs):
        selected = kwargs["layout"]
        version, version_code = _android_debug_apk_version(selected.emulebb_rust_repo_root, source_sha)
        apk = package_apk(selected, release_version=version, channel="nightly", expected_source_sha=source_sha,
                          version_code=version_code, debug=True, debug_abi=None if tv_development else "x86_64",
                          tv_development=tv_development)
        manifest = apk.with_name(apk.name + ".manifest.json")
        data = json.loads(manifest.read_text(encoding="utf-8"))
        with github_output.open("a", encoding="utf-8", newline="\n") as stream:
            print(f"payload={apk.parent}\nmanifest={manifest.name}", file=stream)
            print(f"manifest_sha256={sha256(manifest)}\nsigner_sha256={data['signerSha256']}", file=stream)

    _locked("package-rust-android-debug-apk-ci", package)(workspace_options=options, layout=layout)


@main.command("prepare-rust-android-apk-gradle")
@_common_options
def prepare_rust_android_apk_gradle(*, workspace_options, layout) -> None:
    """Probe pinned Gradle/JDK and exact Android Gradle plugin resolution."""
    from .android_apk import probe_gradle
    def probe(**kwargs):
        print(probe_gradle(kwargs["layout"]))
    _locked("prepare-rust-android-apk-gradle", probe)(workspace_options=workspace_options, layout=layout)


@main.command("author-rust-android-apk-guest-inputs")
@click.option("--image", "images", multiple=True, type=click.Choice(["apk31", "apk32", "apk33", "apk34", "apk35", "apk36"]))
@_common_options
def author_rust_android_apk_guest_inputs(*, images, workspace_options, layout) -> None:
    """Download selected official guest archives and retain proposed SHA-256 pins."""
    from .android_toolchain import author_apk_guest_inputs
    def author(**kwargs):
        print(author_apk_guest_inputs(kwargs["layout"], images=images))
    _locked("author-rust-android-apk-guest-inputs", author)(workspace_options=workspace_options, layout=layout)


@main.command("prepare-rust-android-apk-emulator")
@click.option("--image", required=True, type=click.Choice(APK_IMAGES))
@_common_options
def prepare_rust_android_apk_emulator(*, image: str, workspace_options, layout) -> None:
    """Prepare pinned emulator/browser tools without booting or qualifying an APK."""
    from .android_toolchain import prepare_apk_emulator_toolchain
    def prepare(**kwargs):
        print(prepare_apk_emulator_toolchain(kwargs["layout"], image=image))
    _locked("prepare-rust-android-apk-emulator", prepare)(workspace_options=workspace_options, layout=layout)


def _apk_evidence_options(function):
    for name, options in (
        ("--apk-payload", {"type": click.Path(path_type=Path, exists=True, file_okay=False)}),
        ("--apk-manifest-name", {}), ("--apk-manifest-sha256", {}), ("--apk-source-sha", {}),
        ("--expected-cert-sha256", {}), ("--apk-version-code", {"type": click.IntRange(1, 2_100_000_000)}),
        ("--release-version", {}), ("--apk-build-ref", {}), ("--apk-harness-ref", {}),
    ):
        function = click.option(name, required=True, **options)(function)
    function = click.option("--universal-api28", is_flag=True)(function)
    function = click.option("--channel", type=click.Choice(["nightly", "stable"]), default="nightly", show_default=True)(function)
    return click.option("--github-output", type=click.Path(path_type=Path, dir_okay=False))(function)


def _apk_evidence_arguments(values):
    return {"payload": values["apk_payload"], "manifest_name": values["apk_manifest_name"],
        "manifest_sha256": values["apk_manifest_sha256"], "source_sha": values["apk_source_sha"],
        "signer_sha256": values["expected_cert_sha256"], "version_code": values["apk_version_code"],
        "version": values["release_version"], "build_ref": values["apk_build_ref"], "harness_ref": values["apk_harness_ref"],
        "universal_api28": values["universal_api28"], "channel": values["channel"]}


def _apk_evidence_layout(*, requires_rust: bool = True):
    options, layout = _android_ci_layout(requires_rust=requires_rust)
    value = os.environ.get("EMULEBB_TESTS_REPO", "")
    harness = Path(value).resolve()
    if not value or not harness.is_dir() or not harness.is_relative_to(layout.emule_workspace_root):
        raise click.ClickException("APK qualification requires EMULEBB_TESTS_REPO below the inherited workspace")
    return options, replace(layout, tests_repo_root=harness)


def _apk_evidence_output(path, destination, name):
    if destination is not None:
        if "\n" in str(path) or "\r" in str(path):
            raise click.ClickException("APK evidence output must be one generated path")
        with destination.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(name + "=" + str(path) + "\n")
    print(path)


@main.command("qualify-rust-android-apk-ci")
@click.option("--image", required=True, type=click.Choice(("apk28", "apk29", "apk30", *APK_IMAGES)))
@click.option("--peer-artifacts", type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--peer-build-ref")
@click.option("--soak-seconds", default=0, show_default=True, type=click.IntRange(0, 7 * 86400))
@click.option("--profile-upgrade", is_flag=True, help="Exercise an in-place update from the published signed APK.")
@click.option("--stable-profile-baseline", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@_apk_evidence_options
def qualify_rust_android_apk_ci(**values) -> None:
    """Qualify one exact signed APK on one pinned API through the existing guest owner."""
    from .android_apk_qualification import qualify
    options, layout = _apk_evidence_layout()
    def probe(**kwargs):
        report = qualify(kwargs["layout"], **_apk_evidence_arguments(values), image=values["image"],
            peer_artifacts=values["peer_artifacts"], peer_build_ref=values["peer_build_ref"],
            soak_seconds=values["soak_seconds"], profile_upgrade=values["profile_upgrade"],
            stable_baseline=values["stable_profile_baseline"])
        _apk_evidence_output(report, values["github_output"], "qualification_path")
    _locked("qualify-rust-android-apk-ci", probe)(workspace_options=options, layout=layout)


@main.command("qualify-rust-android-apk-local")
@_common_options
@click.option("--image", required=True, type=click.Choice(APK_IMAGES))
@click.option("--rust-sha", required=True)
@click.option("--apk-manifest", "manifest", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--apk-manifest-sha256", "manifest_sha256", required=True)
@click.option("--apk-sha256", required=True)
@click.option("--apk-version-code", "version_code", required=True, type=click.IntRange(1, 2_100_000_000))
@click.option("--peer-manifest", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--peer-manifest-sha256", required=True)
@click.option("--local-apk-signer-sha256", "local_apk_signer", help="Independently selected unpublished candidate certificate SHA-256.")
@click.option("--local-prepared-image-receipt", "local_image", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Verify a prepared image built locally from the pinned proposed Builder commit.")
def qualify_rust_android_apk_local(*, workspace_options: WorkspaceOptions, layout, **inputs) -> None:
    """Run and retain the full local signed APK lifecycle on one isolated API."""
    from .local_release_android import qualify_local_apk

    if layout.emulebb_rust_repo_root is None:
        raise click.ClickException("Select the managed Rust workstream for local Android runtime qualification")
    _locked("qualify-rust-android-apk-local", lambda **kwargs: print(qualify_local_apk(kwargs["layout"], **inputs)))(
        workspace_options=workspace_options, layout=layout,
    )


@main.command("read-rust-android-replay-pins-ci")
@click.option("--producer-run-id", required=True)
@click.option("--producer-source-sha", required=True)
@click.option("--github-output", required=True, type=click.Path(path_type=Path, dir_okay=False))
def read_rust_android_replay_pins_ci(producer_run_id: str, producer_source_sha: str, github_output: Path) -> None:
    """Select original support revisions before setting up the diagnostic guest."""
    from .android_apk_qualification import replay_support_pins

    pins = replay_support_pins(producer_run_id=producer_run_id, producer_source_sha=producer_source_sha)
    # WHY: Only data checkouts may follow the producer. The executor and
    # Harness remain independently pinned in the diagnostic workflow.
    outputs = {"emulebbTooling": "tooling", "emulebbMiniupnp": "miniupnp", "emulebbLibpcpnatpmp": "pcpnatpmp"}
    if (not isinstance(pins, dict) or pins.keys() != outputs.keys()
            or not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) for value in pins.values())):
        raise click.ClickException("Android replay requires exactly three immutable support revisions")
    with github_output.open("a", encoding="utf-8", newline="\n") as stream:
        for key, name in outputs.items():
            stream.write(f"{name}={pins[key]}\n")


@main.command("diagnose-rust-android-apk-ci")
@click.option("--producer-run-id", required=True)
@click.option("--producer-source-sha", required=True)
@click.option("--apk-manifest-sha256", required=True)
@click.option("--image", required=True, type=click.Choice((*APK_IMAGES, "apk36-recovery", "apk34-rollback-preflight")))
@click.option("--expected-cert-sha256", required=True)
@click.option("--diagnostic-build-ref", required=True)
@click.option("--diagnostic-harness-ref", required=True)
@click.option("--github-output", type=click.Path(path_type=Path, dir_okay=False))
def diagnose_rust_android_apk_ci(**values) -> None:
    """Replay admitted original bytes for diagnostics, never release qualification."""
    from .android_apk_qualification import diagnose
    options, layout = _apk_evidence_layout(requires_rust=False)
    def probe(**kwargs):
        report = diagnose(kwargs["layout"], producer_run_id=values["producer_run_id"],
            producer_source_sha=values["producer_source_sha"], manifest_sha256=values["apk_manifest_sha256"],
            image=values["image"], signer_sha256=values["expected_cert_sha256"],
            build_ref=values["diagnostic_build_ref"], harness_ref=values["diagnostic_harness_ref"])
        _apk_evidence_output(report, values["github_output"], "diagnostic_path")
    _locked("diagnose-rust-android-apk-ci", probe)(workspace_options=options, layout=layout)


@main.command("assemble-rust-android-apk-evidence-ci")
@click.option("--evidence-dir", required=True, type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--release-dir", required=True, type=click.Path(path_type=Path, file_okay=False))
@click.option("--profile-upgrade-evidence", type=click.Path(path_type=Path, exists=True, file_okay=True, dir_okay=False))
@click.option("--stable-profile-baseline", type=click.Path(path_type=Path, exists=True, file_okay=True, dir_okay=False))
@_apk_evidence_options
def assemble_rust_android_apk_evidence_ci(**values) -> None:
    """Bind the selected API receipts into the single canonical public APK proof."""
    from .android_apk_qualification import assemble
    options, layout = _apk_evidence_layout()
    def combine(**kwargs):
        report = assemble(kwargs["layout"], **_apk_evidence_arguments(values),
            evidence_dir=values["evidence_dir"], release_dir=values["release_dir"],
            profile_upgrade_evidence=values["profile_upgrade_evidence"], stable_baseline=values["stable_profile_baseline"])
        _apk_evidence_output(report, values["github_output"], "qualification_path")
    _locked("assemble-rust-android-apk-evidence-ci", combine)(workspace_options=options, layout=layout)


@main.command("prepare-rust-android-apk-peer")
@click.option("--abi", required=True, type=click.Choice(["arm64-v8a", "x86_64"]))
@click.option("--peer-artifacts", required=True, type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--release-version", required=True)
@click.option("--expected-source-sha", required=True)
@click.option("--peer-build-ref", required=True)
@click.option("--channel", type=click.Choice(["nightly", "stable"]), default="nightly", show_default=True)
@_common_options
def prepare_rust_android_apk_peer(*, abi: str, peer_artifacts: Path, release_version: str,
        expected_source_sha: str, peer_build_ref: str, channel: str, workspace_options, layout) -> None:
    """Inspect and flatten a canonical same-source native archive without compiling."""
    from .android_apk_qualification import prepare_peer
    from .release import _sha256
    def prepare(**kwargs):
        directory = prepare_peer(kwargs["layout"], artifacts=peer_artifacts, abi=abi, version=release_version,
            source_sha=expected_source_sha, peer_build_ref=peer_build_ref, channel=channel)
        print(json.dumps({"peer_payload": str(directory), "peer_manifest_sha256": _sha256(directory / "manifest.json")}))
    _locked("prepare-rust-android-apk-peer", prepare)(workspace_options=workspace_options, layout=layout)


@main.command("probe-rust-android-apk-device")
@click.option("--adb", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--serial", required=True, help="Exact operator-selected connected Wi-Fi serial.")
@click.option("--server-port", default=5037, show_default=True, type=click.IntRange(1, 65535))
@click.option("--apk-payload", required=True, type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--apk-manifest-name", required=True)
@click.option("--apk-manifest-sha256", required=True)
@click.option("--apk-source-sha", required=True)
@click.option("--expected-cert-sha256", required=True)
@click.option("--report-dir", required=True, type=click.Path(path_type=Path, file_okay=False))
@click.option("--universal-api28", is_flag=True, help="Select the signed universal Android 9 and newer APK.")
@click.option("--execute", is_flag=True, help="Perform the selected check on an owned installation.")
@click.option("--tv-dpad", is_flag=True, help="Check only the Leanback launch and service status using D-pad navigation.")
@click.option("--reset-owned-profile", is_flag=True,
              help="Reset only the verified owned app using the supplied installation receipt.")
@click.option("--verify-fresh-defaults", is_flag=True, help="Verify defaults on a proven fresh owned profile.")
@click.option("--check-system-theme", is_flag=True, help="Check system theme following and restore the baseline.")
@click.option("--installation-receipt", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--installation-receipt-sha256")
@click.option("--dwell-seconds", default=30, show_default=True, type=click.IntRange(15, 300))
@click.option("--render-webui", is_flag=True)
@click.option("--configure-storage", is_flag=True)
@click.option("--probe-local-listeners", is_flag=True)
@click.option("--allow-owned-compatible-update", is_flag=True)
@click.option("--compatibility-receipt", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--compatibility-receipt-sha256")
@click.option("--configuration-receipt", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--configuration-receipt-sha256")
@click.option("--cleanup-transfer-report", type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--cleanup-transfer-report-sha256")
@click.option("--cleanup-transfer-fixture-sha256")
@click.option("--peer-payload", type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--peer-manifest-sha256")
@click.option("--peer-abi", type=click.Choice(["arm64-v8a", "x86_64"]))
@click.option("--rust-source", type=click.Path(path_type=Path, exists=True, file_okay=False))
@_common_options
def probe_rust_android_apk_device(*, adb: Path, serial: str, server_port: int, apk_payload: Path,
        apk_manifest_name: str, apk_manifest_sha256: str, apk_source_sha: str, expected_cert_sha256: str,
        report_dir: Path, execute: bool, universal_api28: bool, tv_dpad: bool,
        reset_owned_profile: bool, verify_fresh_defaults: bool,
        check_system_theme: bool, installation_receipt: Path | None,
        installation_receipt_sha256: str | None, dwell_seconds: int, render_webui: bool,
        configure_storage: bool, probe_local_listeners: bool, allow_owned_compatible_update: bool, compatibility_receipt: Path | None,
        compatibility_receipt_sha256: str | None, configuration_receipt: Path | None,
        configuration_receipt_sha256: str | None, cleanup_transfer_report: Path | None,
        cleanup_transfer_report_sha256: str | None, cleanup_transfer_fixture_sha256: str | None,
        peer_payload: Path | None, peer_manifest_sha256: str | None, peer_abi: str | None, rust_source: Path | None,
        workspace_options, layout) -> None:
    """Use the maintained physical-device owner with one explicit Android device."""
    if tv_dpad:
        if not (execute and universal_api28):
            raise click.UsageError("--tv-dpad requires --execute and --universal-api28")
        if (render_webui or configure_storage or reset_owned_profile or verify_fresh_defaults or check_system_theme
                or allow_owned_compatible_update or probe_local_listeners or any(value is not None for value in (
                    configuration_receipt, configuration_receipt_sha256, compatibility_receipt,
                    compatibility_receipt_sha256, cleanup_transfer_report, cleanup_transfer_report_sha256,
                    cleanup_transfer_fixture_sha256, peer_payload, peer_manifest_sha256, peer_abi, rust_source))):
            raise click.UsageError("--tv-dpad conflicts with daemon, profile, storage, and peer checks")
    if (reset_owned_profile or verify_fresh_defaults or check_system_theme) and not execute:
        raise click.UsageError("--reset-owned-profile, --verify-fresh-defaults and --check-system-theme require --execute")
    if reset_owned_profile:
        if installation_receipt is None or not installation_receipt_sha256:
            raise click.UsageError("--reset-owned-profile requires --installation-receipt and --installation-receipt-sha256")
        if (configure_storage or probe_local_listeners or allow_owned_compatible_update
                or any(value is not None for value in (compatibility_receipt, compatibility_receipt_sha256,
                    configuration_receipt, configuration_receipt_sha256, cleanup_transfer_report,
                    cleanup_transfer_report_sha256, cleanup_transfer_fixture_sha256,
                    peer_payload, peer_manifest_sha256, peer_abi, rust_source))):
            raise click.UsageError("--reset-owned-profile conflicts with storage configuration, listener/peer probes, "
                                   "compatible updates and prior compatibility/configuration/cleanup evidence")
    if verify_fresh_defaults and (configure_storage or any(value is not None for value in (
            configuration_receipt, configuration_receipt_sha256, cleanup_transfer_report,
            cleanup_transfer_report_sha256, cleanup_transfer_fixture_sha256))):
        raise click.UsageError("--verify-fresh-defaults conflicts with --configure-storage and prior configuration/cleanup evidence")
    def probe(**kwargs):
        if rust_source is not None:
            from .release_candidate import _checked_checkout
            _checked_checkout(rust_source, apk_source_sha, "Physical APK peer Rust source")
        arguments = [kwargs["layout"].tests_repo_root / "scripts/probe-android-apk-device.py"]
        values = {"adb": adb, "serial": serial, "server-port": server_port, "apk-payload": apk_payload,
            "apk-manifest-name": apk_manifest_name, "apk-manifest-sha256": apk_manifest_sha256,
            "apk-source-sha": apk_source_sha, "expected-cert-sha256": expected_cert_sha256,
            "report-dir": report_dir, "dwell-seconds": dwell_seconds,
            "installation-receipt": installation_receipt,
            "installation-receipt-sha256": installation_receipt_sha256,
            "compatibility-receipt": compatibility_receipt, "compatibility-receipt-sha256": compatibility_receipt_sha256,
            "configuration-receipt": configuration_receipt, "configuration-receipt-sha256": configuration_receipt_sha256,
            "cleanup-transfer-report": cleanup_transfer_report,
            "cleanup-transfer-report-sha256": cleanup_transfer_report_sha256,
            "cleanup-transfer-fixture-sha256": cleanup_transfer_fixture_sha256,
            "peer-payload": peer_payload, "peer-manifest-sha256": peer_manifest_sha256, "peer-abi": peer_abi, "rust-source": rust_source}
        for name, value in values.items():
            if value is not None:
                arguments.extend(("--" + name, str(value)))
        arguments.extend(flag for flag, enabled in (("--execute", execute), ("--universal-api28", universal_api28),
            ("--tv-dpad", tv_dpad),
            ("--render-webui", render_webui),
            ("--reset-owned-profile", reset_owned_profile), ("--verify-fresh-defaults", verify_fresh_defaults),
            ("--check-system-theme", check_system_theme),
            ("--configure-storage", configure_storage), ("--probe-local-listeners", probe_local_listeners),
            ("--allow-owned-compatible-update", allow_owned_compatible_update)) if enabled)
        # WHY: the exact Wi-Fi endpoint is operator state. This process owner
        # executes without printing or retaining argv; do not add argv logging.
        run_native(get_python_invocation().command(arguments), label="physical Android APK probe",
                   cwd=kwargs["layout"].tests_repo_root)
    _locked("probe-rust-android-apk-device", probe)(workspace_options=workspace_options, layout=layout)


@main.command("android-public-sharing")
@click.argument("action", type=click.Choice(["prepare", "start", "observe", "status", "stop", "inspect-failed-prepare", "resume-failed-prepare"]))
@click.option("--campaign-dir", required=True, type=click.Path(path_type=Path))
@click.option("--adb", type=click.Path(path_type=Path))
@click.option("--serial")
@click.option("--server-port", default=5037, type=click.IntRange(1, 65535))
@click.option("--apk-payload", type=click.Path(path_type=Path))
@click.option("--apk-manifest-name")
@click.option("--apk-manifest-sha256")
@click.option("--apk-source-sha")
@click.option("--expected-cert-sha256")
@click.option("--installation-receipt", type=click.Path(path_type=Path))
@click.option("--installation-receipt-sha256")
@click.option("--source-dir", type=click.Path(path_type=Path))
@click.option("--expected-file-count", type=click.IntRange(min=1))
@click.option("--expected-total-bytes", type=click.IntRange(min=1))
@click.option("--route", type=click.Choice(["direct-wifi"]))
@click.option("--duration-seconds", type=click.IntRange(1, 86400))
@click.option("--interval-seconds", type=click.IntRange(5, 300))
@click.option("--upload-limit-kibps", type=click.IntRange(1, 10240))
@click.option("--history-max-bytes", type=click.IntRange(65536, 67108864))
@click.option("--minimum-free-bytes", type=click.IntRange(67108864, 1099511627776))
@click.option("--campaign-receipt-sha256")
@click.option("--recover-stale-monitor", is_flag=True)
@_common_options
def android_public_sharing(*, action: str, workspace_options, layout, **values) -> None:
    """Delegate an owned public-sharing campaign to the selected harness."""
    prepare_fields = ("apk_payload", "apk_manifest_name", "apk_manifest_sha256", "apk_source_sha",
        "expected_cert_sha256", "installation_receipt", "installation_receipt_sha256", "source_dir",
        "expected_file_count", "expected_total_bytes", "route")
    limit_fields = ("duration_seconds", "interval_seconds", "upload_limit_kibps", "history_max_bytes", "minimum_free_bytes")
    if action != "status" and (not values["adb"] or not values["serial"]):
        raise click.UsageError("This action requires --adb and --serial")
    if action == "prepare":
        if any(values[name] is None or values[name] == "" for name in prepare_fields):
            raise click.UsageError("prepare requires all APK, installation, source and route inputs")
        if values["campaign_receipt_sha256"] or values["recover_stale_monitor"]:
            raise click.UsageError("prepare does not accept campaign receipt or recovery options")
    else:
        if not values["campaign_receipt_sha256"]:
            raise click.UsageError("This action requires --campaign-receipt-sha256")
        if any(values[name] is not None for name in (*prepare_fields, *limit_fields)):
            raise click.UsageError("APK, source and limit inputs are only valid for prepare")
        if values["recover_stale_monitor"] and action not in ("start", "observe"):
            raise click.UsageError("--recover-stale-monitor is only valid for start or observe")
    if action == "status" and (values["adb"] is not None or values["serial"] is not None):
        raise click.UsageError("status does not accept device inputs")

    def invoke(**kwargs):
        arguments = [kwargs["layout"].tests_repo_root / "scripts/android-public-sharing.py", action]
        for name, value in values.items():
            if name == "recover_stale_monitor":
                if value:
                    arguments.append("--recover-stale-monitor")
            elif value is not None and (name != "server_port" or action != "status"):
                arguments.extend(("--" + name.replace("_", "-"), str(value)))
        # The endpoint and campaign paths are private; never print or retain argv.
        try:
            run_native(get_python_invocation().command(arguments), label="Android public sharing",
                       cwd=kwargs["layout"].tests_repo_root)
        except Exception as exc:
            raise click.ClickException("Android public sharing operation failed") from exc
    if action == "status":
        invoke(workspace_options=workspace_options, layout=layout)
    else:
        _locked("android-public-sharing", invoke)(workspace_options=workspace_options, layout=layout)


@main.command("prove-rust-android-profile-compatibility")
@click.option("--from-source-sha", required=True)
@click.option("--to-source-sha", required=True)
@_common_options
def prove_rust_android_profile_compatibility(*, from_source_sha: str, to_source_sha: str,
                                              workspace_options, layout) -> None:
    """Prove exact schema equality for a separately authorized owned-phone update."""
    from .android_profile import prove_profile_compatibility
    def prove(**kwargs):
        print(prove_profile_compatibility(kwargs["layout"], from_source_sha=from_source_sha, to_source_sha=to_source_sha))
    _locked("prove-rust-android-profile-compatibility", prove)(workspace_options=workspace_options, layout=layout)


@main.command("provision-rust-android-signing")
@_common_options
def provision_rust_android_signing(*, workspace_options, layout) -> None:
    """Create retained release key once and configure the four GitHub signing secrets."""
    from .android_signing import provision_signing
    def provision(**kwargs):
        print(json.dumps(provision_signing(kwargs["layout"]), sort_keys=True))
    _locked("provision-rust-android-signing", provision)(workspace_options=workspace_options, layout=layout)


@main.command("package-rust-android-apk")
@click.option("--release-version",
              help="Numbered stable or source-bound Nightly version, e.g. 0.1.2-nightly.20261230.gabcdef12.")
@click.option("--channel", type=click.Choice(["nightly", "stable"]), default="nightly", show_default=True)
@click.option("--expected-source-sha", help="Full Git commit SHA of the selected Rust source.")
@click.option("--expected-cert-sha256", help="Trusted public release certificate SHA-256; required for production.")
@click.option("--version-code", type=click.IntRange(1, 2_100_000_000), help="Android versionCode.")
@click.option("--debug", is_flag=True, help="Explicit local test APK; never publication evidence.")
@click.option("--debug-abi", type=click.Choice(["arm64-v8a", "x86_64", "armeabi-v7a", "x86"]),
              help="Build one ABI for a debug APK. x86 selects the API 28 diagnostic lane.")
@click.option("--tv-development", is_flag=True,
              help="Debug only: use API 28 and build arm64-v8a, x86_64 and armeabi-v7a unless one ABI is selected.")
@click.option("--universal-api28", is_flag=True, help="Production API 28 universal APK and three standalone APKs.")
@click.option("--cargo-jobs", type=click.IntRange(min=1), help="Limit Cargo jobs for this APK build.")
@click.option("--retained-signing", is_flag=True, help="Explicitly use the verified operator-owned retained release identity.")
@click.option("--author-gradle-verification", is_flag=True, help="Debug only: retain resolved dependency checksums for source review.")
@click.option("--kotlin-only", is_flag=True, help="Compile the staged app only; no native build, APK or runtime proof.")
@click.option("--lint-only", is_flag=True, help="Compile and lint the staged app; no native build, APK or runtime proof.")
@click.option("--reproducibility-input", is_flag=True, help="Retain an unsigned release APK for independent comparison.")
@_common_options
def package_rust_android_apk(*, release_version: str | None, expected_source_sha: str | None, channel: str,
                            expected_cert_sha256: str | None, version_code: int | None, debug: bool,
                            retained_signing: bool,
                            author_gradle_verification: bool, kotlin_only: bool, lint_only: bool,
                            debug_abi: str | None, tv_development: bool, universal_api28: bool,
                            cargo_jobs: int | None, reproducibility_input: bool,
                            workspace_options, layout) -> None:
    """Build Android APKs through the selected registered source set.

    Supply --release-version, --expected-source-sha and --version-code together.
    A Nightly --debug build can omit all three to derive its identity from the
    selected Rust checkout and the current UTC date.
    """
    missing = (release_version, expected_source_sha, version_code).count(None)
    if missing and (missing != 3 or not debug or channel != "nightly"):
        raise click.UsageError(
            "Supply --release-version, --expected-source-sha and --version-code together. "
            "Omit all three for a Nightly --debug build with automatic source binding."
        )

    from .android_apk import package_apk

    def package(**kwargs):
        selected = kwargs["layout"]
        version, source_sha, code = release_version, expected_source_sha, version_code
        if missing:
            from .release import _git_value

            # WHY: Bind to the selected Rust HEAD while holding the workspace lock.
            rust = selected.emulebb_rust_repo_root
            source_sha = _git_value(rust, "rev-parse", "HEAD")
            version, code = _android_debug_apk_version(rust, source_sha)
        print(package_apk(selected, release_version=version, channel=channel,
              expected_source_sha=source_sha, version_code=code, debug=debug,
              retained_signing=retained_signing, author_gradle_verification=author_gradle_verification,
              kotlin_only=kotlin_only, lint_only=lint_only, expected_cert_sha256=expected_cert_sha256,
              debug_abi=debug_abi, tv_development=tv_development, universal_api28=universal_api28,
              cargo_jobs=cargo_jobs, reproducibility_input=reproducibility_input))
    _locked("package-rust-android-apk", package)(workspace_options=workspace_options, layout=layout)


@main.command("smoke-rust-android-debug-apk")
@click.option("--adb", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--serial", required=True)
@click.option("--server-port", type=click.IntRange(1, 65535), default=5037)
@click.option("--manifest", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--manifest-sha256", required=True)
@click.option("--source-sha", required=True)
@click.option("--certificate-sha256", required=True)
@click.option("--abi", required=True, type=click.Choice(["arm64-v8a", "x86_64", "armeabi-v7a", "x86"]))
@click.option("--min-sdk", type=click.Choice([28, 31]), default=31)
@click.option("--universal-tv", is_flag=True)
@click.option("--report", required=True, type=click.Path(path_type=Path, dir_okay=False))
@_common_options
def smoke_rust_android_debug_apk(*, workspace_options, layout, min_sdk: int, universal_tv: bool, **inputs) -> None:
    """Smoke one exact debug APK on an already booted, empty emulator."""
    from .android_debug_smoke import run_smoke

    def smoke(**kwargs):
        if universal_tv and min_sdk != 28:
            raise click.ClickException("Select --min-sdk 28 for universal TV development smoke")
        sdk_selection = {"min_sdk": min_sdk, "universal_tv": universal_tv} if min_sdk == 28 else {}
        run_smoke(kwargs["layout"].tests_repo_root, **inputs, **sdk_selection)

    _locked("smoke-rust-android-debug-apk", smoke)(workspace_options=workspace_options, layout=layout)


@main.command("rehearse-rust-android-fdroid")
@click.option("--rust-sha", required=True)
@click.option("--builder-sha", required=True)
@click.option("--version", required=True)
@click.option("--version-code", type=click.IntRange(1, 2_100_000_000), required=True)
@click.option("--wsl-distro", default="Ubuntu")
@_common_options
def rehearse_rust_android_fdroid(*, workspace_options, layout, **inputs) -> None:
    """Run F-Droid lint, source build and scans with public inputs in a fresh Debian container."""
    from .android_fdroid_local import rehearse

    def run(**kwargs):
        print(rehearse(kwargs["layout"], **inputs))

    _locked("rehearse-rust-android-fdroid", run)(workspace_options=workspace_options, layout=layout)


@main.command("sign-rust-android-fdroid-test")
@click.option("--apk", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--source-sha", required=True)
@click.option("--version", required=True)
@click.option("--version-code", type=click.IntRange(1, 2_100_000_000), required=True)
@click.option("--sdk-root", type=click.Path(path_type=Path, exists=True, file_okay=False))
@_common_options
def sign_rust_android_fdroid_test(*, workspace_options, layout, **inputs) -> None:
    """Sign an isolated copy of the unsigned F-Droid APK with a fresh test key."""
    from .android_signed_smoke import sign_fdroid_test

    def sign(**kwargs):
        print(sign_fdroid_test(kwargs["layout"], **inputs))

    _locked("sign-rust-android-fdroid-test", sign)(workspace_options=workspace_options, layout=layout)


@main.command("test-rust-android-signed-apk")
@click.option("--manifest", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--manifest-sha256", required=True)
@click.option("--source-sha", required=True)
@click.option("--expected-cert-sha256", required=True)
@click.option("--abi", required=True, type=click.Choice(["arm64-v8a", "armeabi-v7a", "x86_64"]))
@click.option("--sdk-root", type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--user-home", type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--avd", help="Select a provisioned AVD from the isolated emulator home.")
@click.option("--image", type=click.Choice(["min", "apk30", "apk34", "apk37"]), default="apk37")
@click.option("--stable-baseline", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--baseline-payload", type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--baseline-abi", type=click.Choice(["matching", "guest-default", "reselect"]), default="matching",
              help="Use the target ABI, the guest default, or both in sequence for the old universal APK.")
@click.option("--universal-api28", is_flag=True, help="Upgrade to the signed universal APK on the requested ABI.")
@click.option("--fdroid", is_flag=True, help="Use the separately signed, local F-Droid test APK.")
@click.option("--capture-webui", is_flag=True)
@click.option("--route-recovery", is_flag=True, help="Exercise isolated emulator Wi-Fi loss and restoration.")
@click.option("--partial-peer-manifest-sha256",
              help="Use the matching local native x86_64 package to verify a signed partial transfer on API 34.")
@_common_options
def test_rust_android_signed_apk(*, workspace_options, layout, **inputs) -> None:
    """Verify a signed GitHub upgrade or an isolated F-Droid installation."""
    from .android_signed_smoke import boot_and_smoke

    if inputs["fdroid"]:
        if (inputs["stable_baseline"] or inputs["baseline_payload"] or inputs["baseline_abi"] != "matching"
                or inputs["abi"] != "arm64-v8a" or inputs["universal_api28"]):
            raise click.UsageError("F-Droid smoke requires ARM64 and a fresh installation")
    elif not inputs["stable_baseline"]:
        raise click.UsageError("GitHub upgrade smoke requires --stable-baseline")
    elif inputs["baseline_abi"] == "reselect" and inputs["abi"] == "x86_64":
        raise click.UsageError("Reselecting the old APK requires a translated ARM target")

    def smoke(**kwargs):
        print(boot_and_smoke(kwargs["layout"], **inputs))

    _locked("test-rust-android-signed-apk", smoke)(workspace_options=workspace_options, layout=layout)


@main.command("test-rust-android-debug-apk")
@click.option("--manifest", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--sdk-root", type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--user-home", type=click.Path(path_type=Path, exists=True, file_okay=False),
              help="Isolated emulator home under the workspace output root.")
@click.option("--avd", help="Select a provisioned AVD from the isolated emulator home.")
@click.option("--image", type=click.Choice(["min", "apk30", "apk37", "x86-28"]), default="apk37")
@click.option("--universal-tv", is_flag=True)
@click.option("--abi", type=click.Choice(["arm64-v8a", "armeabi-v7a", "x86_64", "x86"]),
              help="Select the APK ABI. ARM translation requires --image apk30 --universal-tv.")
@click.option("--schema-149-upgrade", is_flag=True, help="Exercise an upgrade on the owned Android 9 debug guest.")
@_common_options
def test_rust_android_debug_apk(*, workspace_options, layout, manifest: Path, sdk_root: Path | None,
                               user_home: Path | None, avd: str | None, image: str, universal_tv: bool,
                               schema_149_upgrade: bool, abi: str | None) -> None:
    """Boot a local Windows emulator and test a retained debug APK."""
    from uuid import uuid4
    from .android_debug_smoke import boot_and_smoke

    def smoke(**kwargs):
        selected = kwargs["layout"]
        output = selected.output_root.resolve()
        sdk = (sdk_root or output / "tools/android-windows-smoke").resolve()
        home = user_home
        if home is None and avd is None and image == "apk30":
            from .android_signed_smoke import _guest_home

            home = _guest_home(output, image)
        emulator_home = (home or sdk / "user").resolve()
        report = output / "reports/android-debug-apk-smoke" / uuid4().hex / "smoke.json"
        print(boot_and_smoke(selected.tests_repo_root, output=output, sdk=sdk, user_home=emulator_home,
                             avd_home=emulator_home / "avd", manifest=manifest.absolute(), report=report,
                             image=image, universal_tv=universal_tv, avd=avd, abi=abi,
                             schema_149_upgrade=schema_149_upgrade))

    _locked("test-rust-android-debug-apk", smoke)(workspace_options=workspace_options, layout=layout)


@main.command("test-rust-android-debug-apk-ci")
@click.option("--manifest", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--manifest-sha256", required=True)
@click.option("--source-sha", required=True)
@click.option("--certificate-sha256", required=True)
@click.option("--image", type=click.Choice(["min", "apk29", "apk30", "tv36", "apk37"]), default="apk37")
@click.option("--replay-provenance", type=click.Path(path_type=Path, exists=True, dir_okay=False))
def test_rust_android_debug_apk_ci(*, image: str, replay_provenance: Path | None, **inputs) -> None:
    """Smoke the exact retained debug APK on a fresh hosted Linux emulator."""
    from .android_debug_smoke import boot_and_smoke, prepare_hosted_emulator
    from .release import _emulebb_rust_artifact_origin, _assert_emulebb_rust_hosted_artifact
    from .python_runtime import sha256

    if _emulebb_rust_artifact_origin()["origin"] != "github-actions":
        raise click.ClickException("CI debug APK smoke requires GitHub Actions")
    workspace, output = resolve_required_workspace_roots()
    harness = (workspace / "repos/emulebb-build-tests").resolve()
    if not harness.is_relative_to(workspace) or not (harness / "scripts/smoke-android-debug-apk.py").is_file():
        raise click.ClickException("CI debug APK smoke requires the pinned shared harness checkout")
    manifest = inputs["manifest"]
    if (manifest.is_symlink() or manifest.stat().st_size > 65536
            or not manifest.resolve().is_relative_to(output) or sha256(manifest) != inputs["manifest_sha256"]):
        raise click.ClickException("Retained debug APK manifest identity differs")
    package = json.loads(manifest.read_text(encoding="utf-8"))
    if replay_provenance is None:
        _assert_emulebb_rust_hosted_artifact(package)
    else:
        _assert_debug_apk_replay_provenance(replay_provenance, output, package, image, inputs)
    options = WorkspaceOptions(workspace_root=workspace, output_root=output, workspace_name="ci")
    layout = replace(build_ci_layout(output_root=output), emule_workspace_root=workspace, tests_repo_root=harness)

    def smoke(**kwargs):
        sdk, user_home, avd_home = prepare_hosted_emulator(kwargs["layout"].output_root, image=image)
        report = output / "reports/android-debug-apk-smoke/smoke.json"
        print(boot_and_smoke(harness, output=output, sdk=sdk, user_home=user_home,
                             avd_home=avd_home, report=report, image=image, universal_tv=image != "apk37", **inputs))

    _locked("test-rust-android-debug-apk-ci", smoke)(workspace_options=options, layout=layout)


def _assert_debug_apk_replay_provenance(receipt: Path, output: Path, package: dict, image: str, inputs: dict) -> None:
    """Bind this debug-only launch to the original workflow admitted by the replay job."""
    if (receipt.is_symlink() or receipt.stat().st_size > 8192
            or not receipt.resolve().is_relative_to(output)):
        raise click.ClickException("Debug APK replay provenance must be a bounded output file")
    proof = json.loads(receipt.read_text(encoding="utf-8"))
    if (not isinstance(proof, dict) or proof.get("kind") != "debug-apk-replay"
            or proof.get("publishable") is not False or image not in {"min", "apk29", "tv36"}
            or proof.get("guestImage") != image or proof.get("manifestSha256") != inputs["manifest_sha256"]
            or proof.get("sourceSha") != inputs["source_sha"] or proof.get("signerSha256") != inputs["certificate_sha256"]
            or package.get("debug") is not True or package.get("origin") != "github-actions"
            or os.environ.get("GITHUB_REPOSITORY") != "emulebb/emulebb-build"):
        raise click.ClickException("Debug APK replay provenance does not match the selected smoke")
    for field in ("producerRun", "producerAttempt", "artifactId"):
        if re.fullmatch(r"[1-9][0-9]{0,14}", str(proof.get(field, ""))) is None:
            raise click.ClickException("Debug APK replay requires exact producer and artifact identifiers")
    if (proof["producerRun"] == os.environ.get("GITHUB_RUN_ID")
            or re.fullmatch(r"[0-9a-f]{40}", str(proof.get("workflowSha", ""))) is None
            or re.fullmatch(r"sha256:[0-9a-f]{64}", str(proof.get("artifactDigest", ""))) is None
            or package.get("workflow") != {"repository": "emulebb/emulebb-build", "runId": proof["producerRun"],
                                          "runAttempt": proof["producerAttempt"], "workflowSha": proof["workflowSha"]}):
        raise click.ClickException("Debug APK replay does not match the original package workflow")


def _android_ci_layout(*, requires_rust: bool = True):
    """Share the validated minimal hosted checkout boundary for Android owners."""
    from .release import _emulebb_rust_artifact_origin

    if _emulebb_rust_artifact_origin()["origin"] != "github-actions":
        raise click.ClickException("CI Android validation requires GitHub Actions; use validate-rust-android locally")
    workspace, output = resolve_required_workspace_roots()
    paths = {}
    for name in ((("EMULEBB_RUST_REPO",) if requires_rust else ())
                 + ("EMULEBB_TOOLING_REPO", "MINIUPNP_ROOT", "PCPNATPMP_ROOT")):
        value = os.environ.get(name, "").strip()
        if not value:
            raise click.ClickException(f"CI Android validation requires inherited {name}")
        path = Path(value).resolve()
        if not path.is_dir() or not path.is_relative_to(workspace):
            raise click.ClickException(f"{name} must name an existing checkout below the workspace root")
        paths[name] = path
    layout = replace(build_ci_layout(output_root=output), emule_workspace_root=workspace,
                     emulebb_rust_repo_root=paths.get("EMULEBB_RUST_REPO"),
                     tooling_repo_root=paths["EMULEBB_TOOLING_REPO"])
    options = WorkspaceOptions(workspace_root=workspace, output_root=output, workspace_name="ci")

    return options, layout


@main.command("local-check")
@click.option("--repo", type=click.Path(path_type=Path, exists=True), required=True)
@click.option("--stage", type=click.Choice(["commit", "push", "dev", "full"]), default="dev",
              help="dev=focused Windows checks; commit/push=hook checks; full=whole-tree validation.")
@click.option("--plan", "plan_only", is_flag=True, help="Show selected inputs and commands without running checks.")
@click.option("--cargo-jobs", type=click.IntRange(min=1), help="Limit Cargo jobs for this invocation.")
@click.option("--resume", type=click.Path(path_type=Path, exists=True, file_okay=False), help="Resume a matching local validation receipt directory.")
@click.option("--remote", default="origin")
@click.option("--push-stdin", is_flag=True, help="Read Git pre-push ref updates from stdin.")
@_common_options
def local_check(*, repo: Path, stage: str, remote: str, push_stdin: bool, plan_only: bool,
                cargo_jobs: int | None, resume: Path | None, workspace_options, layout,
                workstream: str | None = None) -> None:
    """Run fast commit/push checks or explicit full local validation."""
    import sys
    from .local_checks import run_checks

    if push_stdin and stage != "push":
        raise click.ClickException("--push-stdin is only valid with --stage push")
    updates = sys.stdin.read() if push_stdin else None

    def execute(**kwargs):
        return run_checks(
            repo=repo, stage=stage, remote=remote, updates=updates,
            root=workspace_options.workspace_root.resolve(), output=workspace_options.output_root.resolve(),
            workstream=workstream, plan_only=plan_only, cargo_jobs=cargo_jobs, resume=resume,
        )

    if plan_only or stage in {"commit", "push"}:
        try:
            execute()
        except Exception as exc:
            raise click.ClickException(str(exc)) from exc
    else:
        _locked("local-check", execute)(workspace_options=workspace_options, layout=layout)


@main.command("rust-runtime-stage")
@click.argument("action", type=click.Choice(["prepare", "publish", "verify", "discard"]))
@click.option("--rust-repo", type=click.Path(path_type=Path, exists=True), required=True)
@click.option("--target", default=None, help="Selected native Rust target, defaulting to the compiler host.")
@click.option("--flavor", type=click.Choice(["fresh", "regular", "diagnostics"]), default="fresh")
@_common_options
def rust_runtime_stage(*, action, rust_repo, target, flavor, workspace_options, layout) -> None:
    """Control a registered runtime bundle under the caller's existing workspace lock."""
    import json
    import sys
    from .rust_runtime_stage import discard_stage, prepare_stage, publish_stage, verify_stage

    if layout.emulebb_rust_repo_root is None or rust_repo.resolve() != layout.emulebb_rust_repo_root.resolve():
        raise click.ClickException("Runtime source must match the selected registered layout")
    try:
        if action == "prepare":
            result = prepare_stage(layout, target=target, flavor=flavor)
        elif action == "verify":
            result = verify_stage(layout, target=target, diagnostics=flavor == "diagnostics")
        else:
            description = json.load(sys.stdin)
            if action == "publish":
                result = publish_stage(layout, description)
            else:
                discard_stage(layout, description)
                result = {"discarded": True}
    except (OSError, ValueError, RuntimeError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(json.dumps(result, sort_keys=True))


@main.command()
@click.option("--workspace-name", default=None, help="Workspace name. Defaults to canonical topology.")
@click.option("--artifacts-seed-root", default=None, help="Stage third-party inputs under output artifacts/materialize.")
@click.option(
    "--profile",
    "profiles",
    multiple=True,
    type=click.Choice(SETUP_WORKSPACE_PROFILES),
    help="Select Rust-only sources, the MFC harness, or the public presence repositories.",
)
def materialize(*, workspace_name: str | None, artifacts_seed_root: str | None, profiles: tuple[str, ...]) -> None:
    """Materialize a new canonical workspace around this emulebb-build clone."""

    try:
        workspace_root, _output_root = resolve_required_workspace_roots()
        materialize_workspace(
            workspace_root=str(workspace_root),
            workspace_name=workspace_name,
            artifacts_seed_root=artifacts_seed_root,
            profiles=profiles,
        )
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.option("--workspace-name", default=None, help="Workspace name. Defaults to canonical topology.")
@click.option("--artifacts-seed-root", default=None, help="Stage third-party inputs under output artifacts/materialize.")
@click.option(
    "--profile",
    "profiles",
    multiple=True,
    type=click.Choice(SETUP_WORKSPACE_PROFILES),
    help="Select a source profile. Ordinary sync retains the current source profile.",
)
@click.option("--optional-only", is_flag=True,
              help="Admit only explicit optional profiles in an existing workspace; leave core sources unchanged.")
def sync(*, workspace_name: str | None, artifacts_seed_root: str | None, profiles: tuple[str, ...],
         optional_only: bool = False) -> None:
    """Synchronize setup-owned workspace state."""

    try:
        workspace_root, _output_root = resolve_required_workspace_roots()
        options = dict(
            workspace_root=str(workspace_root),
            workspace_name=workspace_name,
            artifacts_seed_root=artifacts_seed_root,
            profiles=profiles,
        )
        if optional_only:
            options["optional_only"] = True
        sync_workspace(**options)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc


@main.command()
@_common_options
@click.option(
    "--include-product-family",
    is_flag=True,
    help="Also run repo-native checks for materialized product-family repositories.",
)
@click.option(
    "--product-family-tier",
    type=click.Choice(["quick", "quality", "full"]),
    default="quality",
    show_default=True,
    help="Repo-native product-family validation depth used with --include-product-family.",
)
@click.pass_context
def validate(
    ctx: click.Context,
    *,
    include_product_family: bool,
    product_family_tier: str,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run workspace validation and centralized policy audits."""

    del ctx
    _locked(
        "validate",
        lambda **kwargs: validate_workspace(
            kwargs["layout"],
            include_product_family=include_product_family,
            product_family_tier=product_family_tier,
        ),
    )(
        workspace_options=workspace_options,
        layout=layout,
    )


@main.command("prepare-product-family")
@_common_options
def prepare_product_family(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Install or fetch dependencies for product-family repositories."""

    _locked("prepare-product-family", lambda **kwargs: prepare_product_family_repos(kwargs["layout"]))(
        workspace_options=workspace_options,
        layout=layout,
    )


@main.command("product-family-toolchain")
@_common_options
@click.option("--strict", is_flag=True, help="Fail when any product-family runtime is missing or outside policy.")
def product_family_toolchain(*, strict: bool, workspace_options: WorkspaceOptions, layout) -> None:
    """Report product-family runtime and tool version policy."""

    _locked(
        "product-family-toolchain",
        lambda **kwargs: print_product_family_toolchain(audit_product_family_toolchain(strict=strict)),
    )(
        workspace_options=workspace_options,
        layout=layout,
    )


@main.command("cleanup")
@_common_options
@click.option("--apply", "apply_cleanup", is_flag=True, help="Delete selected artifacts. Omit for a dry run.")
@click.option("--profile", type=click.Choice(["routine", "deep", "storage", "bytecode"]), default="routine", show_default=True)
@click.option("--report-payload-retention-hours", default=24.0, show_default=True, type=float)
@click.option("--report-run-retention-days", default=3.0, show_default=True, type=float)
@click.option("--arr-acquisition-retention-hours", default=24.0, show_default=True, type=float)
@click.option("--build-log-retention-days", default=7.0, show_default=True, type=float)
@click.option("--keep-build-log-runs", default=25, show_default=True, type=int)
@click.option("--include-build-outputs", is_flag=True, help="Also prune generated app/test/dependency build outputs.")
@click.option("--include-release-state", is_flag=True, help="Also prune superseded release rehearsal state.")
@click.option("--include-product-family-outputs", is_flag=True, help="Also prune generated outputs from product-family repos.")
@click.option("--include-root-legacy-state", is_flag=True, help="Also prune legacy generated state directories at workspace root.")
@click.option("--include-legacy-root-logs", is_flag=True, help="Also prune retired root-level workspace log files.")
@click.option(
    "--include-profiling-artifacts/--skip-profiling-artifacts",
    default=True,
    show_default=True,
    help="Prune profiling diagnostics, dumps, ETW, UMDH, and pageheap output.",
)
@click.option(
    "--include-legacy-test-reports/--skip-legacy-test-reports",
    default=True,
    show_default=True,
    help="Prune legacy generated reports under repos/emulebb-build-tests/reports.",
)
def cleanup(
    *,
    apply_cleanup: bool,
    profile: str,
    workspace_options: WorkspaceOptions,
    layout,
    selected_workstream: str | None = None,
    **controls: Any,
) -> None:
    """Prune generated workspace artifacts, dry-run by default.

    The bytecode profile only removes reproducible Python caches from selected sources.
    """

    if profile == "bytecode":
        context = click.get_current_context()
        if any(context.get_parameter_source(name) != click.core.ParameterSource.DEFAULT for name in controls):
            raise click.UsageError("Bytecode cleanup cannot be combined with broader cleanup flags.")
        controls = {"workstream_id": selected_workstream}
    if profile == "storage":
        configured_output = Path(os.environ[WORKSPACE_OUTPUT_ROOT_ENV].strip()).expanduser().absolute()
        if configured_output.resolve(strict=True) != configured_output:
            raise click.ClickException("Storage cleanup requires a direct EMULEBB_WORKSPACE_OUTPUT_ROOT path.")
    cleanup_options = CleanupOptions(apply=apply_cleanup, profile=profile, **controls)
    _locked("cleanup", lambda **kwargs: cleanup_workspace(kwargs["layout"], cleanup_options))(
        workspace_options=workspace_options,
        layout=layout,
    )


@main.command("health")
@_common_options
@click.option("--online", is_flag=True, help="Compare references with official upstream heads.")
@click.option("--after-login", is_flag=True, help="Also verify inherited operator settings.")
@click.option("--save", is_flag=True, help="Replace the private health snapshot for this mode.")
@click.option("--json", "as_json", is_flag=True)
def workspace_health_command(*, workspace_options, layout, online, after_login, save, as_json):
    """Check sources, managed paths, tools, reference binaries and scheduled maintenance."""
    from .workspace_health import health, save_health

    def run(**_):
        report = health(layout, online=online, after_login=after_login)
        if save:
            save_health(layout.output_root, report, after_login=after_login)
        return report

    data = _locked("health", run)(workspace_options=workspace_options, layout=layout)
    if as_json:
        click.echo(json.dumps(data, indent=2))
    else:
        click.echo(f"Checked {len(data.get('sources', {}))} checkouts, "
                   f"{len(data.get('references', {}))} references and "
                   f"{len(data.get('tools', {}).get('items', []))} tools")
        if "ssdFree" in data.get("storage", {}):
            click.echo(f"Output free {data['storage']['ssdFree']/1024**3:.2f} GiB")
        if capacity := data.get("capacity"):
            click.echo(f"Host CPUs {capacity['cpus']}, RAM available {capacity['availableBytes']/1024**3:.1f} "
                       f"of {capacity['totalBytes']/1024**3:.1f} GiB, "
                       f"automatic native Cargo budget {capacity['nativeJobLimit']} jobs")
        state = data.get("maintenance", {})
        if state:
            click.echo(f"Daily maintenance {state['daily']['state']}, "
                       f"upstream observations pending {state.get('upstream', {}).get('pending', 'unknown')}")
        for key in ("warnings", "errors"):
            for message in data[key]:
                click.echo(f"{key.upper()}  {message}")
        click.echo("PASS" if data["ok"] else "FAIL")
    if not data["ok"]:
        raise click.exceptions.Exit(1)


@main.command("refresh-references")
@_common_options
def refresh_references(*, workspace_options, layout):
    """Rebuild stale managed aMule and Rust server stages against the official heads."""
    from .reference_health import refresh
    if workspace_options.configuration != "Release" or workspace_options.platform != "x64":
        raise click.UsageError("Reference stages require Release x64.")
    _locked("refresh-references", lambda **_: refresh(layout, workspace_options))(
        workspace_options=workspace_options, layout=layout)


@main.command("storage")
@_common_options
@click.argument("action", type=click.Choice(["audit", "build-cache", "scratch", "snapshots", "archive", "daily", "restore", "consolidate"]))
@click.option("--apply", is_flag=True, help="Execute the verified plan. Default is preview.")
@click.option("--cold", is_flag=True, help="Explicitly retire recent, idle cross-target caches too.")
@click.option("--item", help="Select one relative archive item, or a failed scratch journal filename.")
def storage_command(*, workspace_options, layout, action, apply, cold, item):
    """Maintain registered local storage under the shared workspace lock."""
    from .storage_plan import run

    if cold and action != "build-cache":
        raise click.UsageError("--cold requires build-cache")
    if (action == "restore" and not item) or (item and action not in {"archive", "restore", "scratch"}):
        raise click.UsageError("Use --item for restore, archive or scratch recovery")
    _locked("storage", lambda **kw: run(kw["layout"], action, apply=apply, cold=cold, item=item))(
        workspace_options=workspace_options, layout=layout)


@main.command("audit-artifacts")
@_common_options
def audit_artifacts(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Check workspace boundaries, worktrees, ignored files and generated output."""

    def run(**kwargs):
        target_layout = kwargs["layout"]
        findings = audit_workspace_artifacts(target_layout)
        print_artifact_audit(target_layout, findings)
        if findings:
            raise click.ClickException("Review workspace findings. Preserve unknown files and active work.")

    _locked("audit-artifacts", run)(workspace_options=workspace_options, layout=layout)


@main.command("evidence-index")
@_common_options
@click.option("--threshold-mb", default=512.0, show_default=True, type=float, help="Minimum directory size to include.")
@click.option("--write/--no-write", default=True, show_default=True, help="Write state/heavy-evidence-index.json.")
def evidence_index(*, threshold_mb: float, write: bool, workspace_options: WorkspaceOptions, layout) -> None:
    """Index large generated evidence directories before cleanup decisions."""

    def run(**kwargs):
        target_layout = kwargs["layout"]
        payload = (
            write_heavy_evidence_index(target_layout, threshold_mb=threshold_mb)
            if write
            else build_heavy_evidence_index(target_layout, threshold_mb=threshold_mb)
        )
        print_heavy_evidence_index(target_layout, payload)

    _locked("evidence-index", run)(workspace_options=workspace_options, layout=layout)


@main.command("dep-status")
@_common_options
def dep_status(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Report dependency and app worktree status."""

    _locked("dep-status", lambda **kwargs: write_dependency_status(kwargs["layout"]))(
        workspace_options=workspace_options,
        layout=layout,
    )


@main.command("workspace-status")
@_common_options
def workspace_status(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Report branch, upstream, and dirty-state for every managed workspace repo."""

    _locked("workspace-status", lambda **kwargs: write_workspace_repo_status(kwargs["layout"]))(
        workspace_options=workspace_options,
        layout=layout,
    )


@main.command("status")
def materialization_status() -> None:
    """Report setup-managed repository status."""

    try:
        workspace_root, _output_root = resolve_required_workspace_roots()
        write_materialization_status(workspace_root=str(workspace_root))
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc


@main.command("dep-updates")
@click.option("--workspace-name", default=None, help="Workspace name. Defaults to canonical topology.")
def dep_updates(*, workspace_name: str | None) -> None:
    """Report advisory third-party dependency updates."""

    try:
        workspace_root, _output_root = resolve_required_workspace_roots()
        write_dependency_update_report(workspace_root=str(workspace_root), workspace_name=workspace_name)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc


@main.command("compare")
@click.argument("preset_key", required=False)
def compare_command(*, preset_key: str | None) -> None:
    """Show or launch WinMerge comparison presets."""

    try:
        workspace_root, _output_root = resolve_required_workspace_roots()
        run_compare(preset_key=preset_key, workspace_root=str(workspace_root))
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc


@main.command("analyze-diagnostic-logs")
@_common_options
@click.option(
    "--logs-dir",
    type=click.Path(exists=True, file_okay=False, dir_okay=True, path_type=Path),
    required=True,
    help="eMuleBB profile logs directory containing emulebb-diagnostics-*.log files.",
)
@click.option("--window-minutes", type=float, default=15.0, show_default=True, help="Bad-peer analysis window.")
@click.option("--top", "top_count", type=int, default=12, show_default=True, help="Maximum rows per top list.")
@click.option("--json", "json_output", is_flag=True, help="Write machine-readable JSON.")
def analyze_diagnostic_logs_command(
    *,
    logs_dir: Path,
    window_minutes: float,
    top_count: int,
    json_output: bool,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Analyze eMuleBB diagnostics logs from one running or stopped profile."""

    script_path = layout.tests_repo_root / "scripts" / "analyze-diagnostic-logs.py"
    command = get_python_invocation().command(
        [
            script_path,
            "--logs-dir",
            logs_dir,
            "--window-minutes",
            str(window_minutes),
            "--top",
            str(top_count),
            *(("--json",) if json_output else ()),
        ]
    )
    _locked(
        "analyze diagnostic logs",
        lambda **kwargs: run_native(command, label="diagnostic log analysis", cwd=kwargs["layout"].tests_repo_root),
    )(workspace_options=workspace_options, layout=layout)


@main.group()
def build() -> None:
    """Build workspace targets."""


@build.command("libs")
@_common_options
@click.option("--clean", is_flag=True, help="Clean selected dependency outputs before building.")
def build_libs(
    *,
    clean: bool,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build the shared dependency set."""

    _locked(
        "build libs",
        lambda **kwargs: invoke_build_libs(kwargs["layout"], kwargs["workspace_options"], clean=clean),
    )(workspace_options=workspace_options, layout=layout)


@build.command("app")
@_common_options
@click.option("--clean", is_flag=True, help="Clean selected app outputs before building.")
@click.option("--variant", "app_variants", multiple=True, help=APP_VARIANT_BUILD_HELP)
@click.option(
    "--diagnostics",
    is_flag=True,
    help="Build the Release diagnostics executable with all release diagnostics flags enabled.",
)
def build_app(
    *,
    clean: bool,
    app_variants: tuple[str, ...],
    diagnostics: bool,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build selected app worktrees."""

    _locked(
        "build app",
        lambda **kwargs: invoke_build_apps(
            kwargs["layout"],
            kwargs["workspace_options"],
            clean=clean,
            app_variant_names=app_variants,
            enable_diagnostics=diagnostics,
        ),
    )(workspace_options=workspace_options, layout=layout)


@build.command("tests")
@_common_options
@click.option("--clean", is_flag=True, help="Clean native test intermediates before building.")
@click.option("--test-run-variant", default=None, help=TEST_RUN_VARIANT_HELP)
def build_tests(
    *,
    clean: bool,
    test_run_variant: str | None,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build the shared native emule-tests executable."""

    build_options = BuildTestsOptions(clean=clean, test_run_variant=test_run_variant)
    _locked(
        "build tests",
        lambda **kwargs: invoke_build_tests(kwargs["layout"], kwargs["workspace_options"], build_options),
    )(workspace_options=workspace_options, layout=layout)


@build.command("clients")
@partial(_common_options, allow_x86=True)
@click.option("--clean", is_flag=True, help="Clean selected client outputs before building.")
@click.option("--diagnostics", is_flag=True, help="Build diagnostics-flavored clients when supported.")
@click.option(
    "--target-os",
    type=click.Choice(["windows", "linux", "macos"]),
    default="windows",
    show_default=True,
    help="Target OS for emulebb-rust. aMule also supports a static Linux x64 build alongside Windows.",
)
@click.option(
    "--client",
    "clients",
    multiple=True,
    type=click.Choice(["amule", "emulebb-rust"]),
    help=(
        "Optional P2P client to build. Defaults to emulebb-rust. "
        "aMule uses the managed official upstream checkout."
    ),
)
def build_clients(
    *,
    clean: bool,
    diagnostics: bool,
    target_os: str,
    clients: tuple[str, ...],
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build opt-in third-party P2P clients for local multi-client tests."""

    build_options = BuildClientsOptions(
        clean=clean,
        clients=clients,
        diagnostics=diagnostics,
        target_os=target_os,
    )
    _locked(
        "build clients",
        lambda **kwargs: invoke_build_clients(kwargs["layout"], kwargs["workspace_options"], build_options),
    )(workspace_options=workspace_options, layout=layout)


@build.command("ed2k-server")
@_common_options
@click.option("--clean", is_flag=True, help="Clean the staged server and executable before building.")
@click.option("--upstream-revision", help="Replay an exact stock commit from official default branch history in a separate stage.")
def build_ed2k_server(
    *,
    clean: bool,
    upstream_revision: str | None,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Stage the Linux ed2k-server from the official default branch."""

    _locked(
        "build ed2k-server",
        lambda **kwargs: invoke_build_ed2k_server(
            kwargs["layout"], kwargs["workspace_options"], clean=clean, upstream_revision=upstream_revision,
        ),
    )(workspace_options=workspace_options, layout=layout)


@main.command("check-ed2k-server")
@_common_options
@click.option("--server-exe", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
def check_ed2k_server(*, server_exe: Path, workspace_options: WorkspaceOptions, layout) -> None:
    """Verify a staged server against the current official upstream revision."""
    from .build import resolve_current_ed2k_server, verify_managed_ed2k_server

    server = server_exe.resolve()
    if not server.is_relative_to(layout.output_root.resolve()):
        raise click.ClickException("The staged eD2K server must be under the workspace output root.")
    try:
        # This check is also called by the Harness inside a locked Builder command.
        upstream_tip = resolve_current_ed2k_server(layout)
        verify_managed_ed2k_server(server, upstream_tip=upstream_tip)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error


@build.command("all")
@_common_options
@click.option("--clean", is_flag=True, help="Clean selected build outputs before building.")
@click.option("--variant", "app_variants", multiple=True, help=APP_VARIANT_BUILD_HELP)
@click.option("--test-run-variant", default=None, help=TEST_RUN_VARIANT_HELP)
def build_all(
    *,
    clean: bool,
    app_variants: tuple[str, ...],
    test_run_variant: str | None,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build dependencies, app variants, and the native test executable."""

    build_options = BuildTestsOptions(clean=clean, test_run_variant=test_run_variant)

    def run_all(**kwargs: Any) -> None:
        invoke_build_libs(kwargs["layout"], kwargs["workspace_options"], clean=clean)
        invoke_build_apps(kwargs["layout"], kwargs["workspace_options"], clean=clean, app_variant_names=app_variants)
        invoke_build_tests(kwargs["layout"], kwargs["workspace_options"], build_options)

    _locked("build all", run_all)(workspace_options=workspace_options, layout=layout)


@main.group()
def test() -> None:
    """Run workspace test suites."""


@test.command("python", context_settings={"ignore_unknown_options": True, "allow_extra_args": True})
@_common_options
@click.option("--quiet", "-q", is_flag=True, help="Pass -q to pytest.")
@click.option("--path", "paths", multiple=True, help="Pytest path to run, relative to emulebb-build-tests.")
@click.option("--expression", "-k", default=None, help="Pytest -k expression.")
@click.argument("extra_args", nargs=-1, type=click.UNPROCESSED)
def test_python(
    *,
    quiet: bool,
    paths: tuple[str, ...],
    expression: str | None,
    extra_args: tuple[str, ...],
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run the fast pytest harness suite."""

    test_options = PythonTestOptions(
        quiet=quiet,
        paths=paths,
        expression=expression,
        extra_args=extra_args,
    )
    _locked(
        "test python",
        lambda **kwargs: invoke_python_tests(kwargs["layout"], test_options),
    )(workspace_options=workspace_options, layout=layout)


@test.command("builder-unit")
@_common_options
@click.option("--path", "paths", multiple=True, required=True,
              help="Selected Builder tests/test_NAME.py file; repeat for a scoped suite.")
def test_builder_unit(*, paths: tuple[str, ...], workspace_options: WorkspaceOptions, layout) -> None:
    """Run scoped Builder unit regressions with external evidence and one owner."""
    _locked("test builder-unit", lambda **kwargs: invoke_builder_unit_tests(
        kwargs["layout"], paths=paths))(workspace_options=workspace_options, layout=layout)


@test.command("native")
@_common_options
@click.option("--test-run-variant", default=None, help=TEST_RUN_VARIANT_HELP)
@click.option("--suite-name", multiple=True, help="Native doctest suite to run. Defaults to parity and web_api.")
def test_native(
    *,
    test_run_variant: str | None,
    suite_name: tuple[str, ...],
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run native emule-tests suites without live-diff or live E2E work."""

    _locked(
        "test native",
        lambda **kwargs: invoke_native_test_suites(
            kwargs["layout"],
            kwargs["workspace_options"],
            test_run_variant,
            suite_name,
        ),
    )(workspace_options=workspace_options, layout=layout)


@test.command("all")
@_common_options
def test_all(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Run native parity, coverage, and live-diff checks."""

    _locked("test all", lambda **kwargs: invoke_test_runs(kwargs["layout"], kwargs["workspace_options"]))(
        workspace_options=workspace_options,
        layout=layout,
    )


@test.command("live-diff")
@_common_options
@_comparison_options
def test_live_diff(
    *,
    comparison_options: VariantComparisonOptions,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Compare two configured app variants."""

    _locked(
        "test live-diff",
        lambda **kwargs: invoke_live_diff_runs(kwargs["layout"], kwargs["workspace_options"], comparison_options),
    )(workspace_options=workspace_options, layout=layout)


@test.command("protocol-parity")
@_common_options
@_comparison_options
def test_protocol_parity(
    *,
    comparison_options: VariantComparisonOptions,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run focused Kad/eD2K protocol parity checks against the community baseline."""

    _locked(
        "test protocol-parity",
        lambda **kwargs: invoke_protocol_parity(kwargs["layout"], kwargs["workspace_options"], comparison_options),
    )(workspace_options=workspace_options, layout=layout)


@test.command("community-core-coverage")
@_common_options
@click.option("--test-run-variant", default=None, help=TEST_RUN_VARIANT_HELP)
@click.option("--baseline-variant", default=None, help=BASELINE_VARIANT_HELP)
@click.option("--rest-coverage-budget", type=click.Choice(["smoke", "contract", "contract-stress"]), default="contract")
@click.option("--rest-stress-budget", type=click.Choice(["off", "smoke", "soak"]), default="smoke")
def test_community_core_coverage(
    *,
    test_run_variant: str | None,
    baseline_variant: str | None,
    rest_coverage_budget: str,
    rest_stress_budget: str,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run community-core coverage checks."""

    coverage_options = CommunityCoverageOptions(
        test_run_variant=test_run_variant,
        baseline_variant=baseline_variant,
        rest_coverage_budget=rest_coverage_budget,
        rest_stress_budget=rest_stress_budget,
    )
    _locked(
        "test community-core-coverage",
        lambda **kwargs: invoke_community_core_coverage(kwargs["layout"], kwargs["workspace_options"], coverage_options),
    )(workspace_options=workspace_options, layout=layout)


@test.command("live-e2e")
@_common_options
@_live_e2e_options
def test_live_e2e(
    *,
    live_options: LiveE2eOptions,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run aggregate live E2E suites."""

    _locked(
        "test live-e2e",
        lambda **kwargs: invoke_live_e2e_suite(kwargs["layout"], kwargs["workspace_options"], live_options),
    )(workspace_options=workspace_options, layout=layout)


@test.command("windows-vm")
@_common_options
@click.option("--config-file", default=None, help="Ignored Windows VM lab JSON config. Defaults to vm-lab.local.json.")
@click.option("--matrix", default="win10,win11", show_default=True, help="Comma-separated Windows VM targets.")
@click.option(
    "--profile",
    default="package-smoke",
    show_default=True,
    help="Windows VM test profile from emulebb-build-tests.",
)
@click.option("--release-version", default=ACTIVE_EMULEBB_RELEASE_VERSION, show_default=True)
@click.option("--skip-build", is_flag=True, help="Reuse an existing release package artifact.")
@click.option("--keep-running", is_flag=True, help="Leave the guest running after the test for debugging.")
@click.option("--dry-run", is_flag=True, help="Plan the VM test commands without changing VMs.")
@click.option("--fixture-size-bytes", default=25 * 1024 * 1024, show_default=True, type=int)
@click.option("--local-swarm-mode", type=click.Choice(["plan", "execute"]), default="plan", show_default=True)
def test_windows_vm(
    *,
    config_file: str | None,
    matrix: str,
    profile: str,
    release_version: str,
    skip_build: bool,
    keep_running: bool,
    dry_run: bool,
    fixture_size_bytes: int,
    local_swarm_mode: str,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run clean Windows Hyper-V package and live tests."""

    vm_options = WindowsVmTestOptions(
        config_file=config_file,
        matrix=parse_matrix(matrix),
        profile=profile,
        release_version=release_version,
        skip_build=skip_build,
        keep_running=keep_running,
        dry_run=dry_run,
        fixture_size_bytes=fixture_size_bytes,
        local_swarm_mode=local_swarm_mode,
    )
    _locked(
        "test windows-vm",
        lambda **kwargs: invoke_windows_vm_tests(kwargs["layout"], kwargs["workspace_options"], vm_options),
    )(workspace_options=workspace_options, layout=layout)


@test.command("campaign-scenario")
@_common_options
@click.option("--scenario", required=True, help="Reusable campaign scenario key, id, or VM profile.")
@click.option("--mode", type=click.Choice(["local", "vm"]), default="local", show_default=True)
@click.option("--release-version", default=ACTIVE_EMULEBB_RELEASE_VERSION, show_default=True)
@click.option("--skip-build/--build", default=True, show_default=True, help="Reuse or rebuild the release package in VM mode.")
@click.option("--dry-run", is_flag=True, help="Plan VM commands without changing VMs.")
@click.option("--fixture-size-bytes", default=25 * 1024 * 1024, show_default=True, type=int)
@click.option("--matrix", default="win10,win11", show_default=True, help="Comma-separated VM targets for VM mode.")
@click.option("--swarm-tier", type=click.Choice(["1", "2", "3"]), default="1", show_default=True)
@click.option("--local-swarm-mode", type=click.Choice(["plan", "execute"]), default="execute", show_default=True)
def test_campaign_scenario(
    *,
    scenario: str,
    mode: str,
    release_version: str,
    skip_build: bool,
    dry_run: bool,
    fixture_size_bytes: int,
    matrix: str,
    swarm_tier: str,
    local_swarm_mode: str,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run one reusable campaign scenario locally or in Hyper-V."""

    scenario_options = CampaignScenarioOptions(
        scenario=scenario,
        mode=mode,  # type: ignore[arg-type]
        release_version=release_version,
        skip_build=skip_build,
        dry_run=dry_run,
        fixture_size_bytes=fixture_size_bytes,
        vm_matrix=parse_matrix(matrix),
        swarm_tier=int(swarm_tier),  # type: ignore[arg-type]
        local_swarm_mode=local_swarm_mode,  # type: ignore[arg-type]
    )
    _locked(
        "test campaign-scenario",
        lambda **kwargs: invoke_campaign_scenario(kwargs["layout"], kwargs["workspace_options"], scenario_options),
    )(workspace_options=workspace_options, layout=layout)


@test.command("overnight-local-hammer")
@_common_options
@click.option("--until-local", default=None, help="Local wall-clock deadline, for example 2026-05-30T05:00:00.")
@click.option("--timezone", "timezone_str", default="Europe/Berlin", show_default=True)
@click.option("--max-cycles", default=0, show_default=True, type=int, help="Maximum full smoke-to-heavy cycles; 0 means until deadline.")
@click.option("--cycle-pause-seconds", default=0.0, show_default=True, type=float)
@click.option("--dry-run", is_flag=True, help="Write the planned campaign matrix without running phases.")
@click.option("--live-wire-inputs-file", default=None, help="Runtime live-wire JSON with local_package_install settings.")
@click.option("--release-version", default=ACTIVE_EMULEBB_RELEASE_VERSION, show_default=True)
@click.option("--clean", is_flag=True, help="Clean package outputs before installer materialization.")
@click.option("--skip-build", is_flag=True, help="Reuse existing package artifacts during installer materialization.")
@click.option("--p2p-bind-interface-name", default="hide.me", show_default=True)
@click.option("--godzilla-p2p-bind-interface-address", default=None, help="Explicit LAN IPv4 address for Godzilla swarm binding.")
@click.option("--profile-symbols-required/--no-profile-symbols-required", default=True, show_default=True)
def test_overnight_local_hammer(
    *,
    until_local: str | None,
    timezone_str: str,
    max_cycles: int,
    cycle_pause_seconds: float,
    dry_run: bool,
    live_wire_inputs_file: str | None,
    release_version: str,
    clean: bool,
    skip_build: bool,
    p2p_bind_interface_name: str,
    godzilla_p2p_bind_interface_address: str | None,
    profile_symbols_required: bool,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run the installer-backed local overnight heavy hammer campaign."""

    campaign_options = LocalHammerCampaignOptions(
        until_local=until_local,
        timezone_str=timezone_str,
        max_cycles=max_cycles,
        cycle_pause_seconds=cycle_pause_seconds,
        dry_run=dry_run,
        live_wire_inputs_file=live_wire_inputs_file,
        release_version=release_version,
        clean=clean,
        skip_build=skip_build,
        p2p_bind_interface_name=p2p_bind_interface_name,
        godzilla_p2p_bind_interface_address=godzilla_p2p_bind_interface_address,
        profile_symbols_required=profile_symbols_required,
    )
    _locked(
        "test overnight-local-hammer",
        lambda **kwargs: invoke_local_hammer_campaign(kwargs["layout"], kwargs["workspace_options"], campaign_options),
    )(workspace_options=workspace_options, layout=layout)


@test.command("release-campaign")
@_common_options
@click.option("--campaign", default="emulebb-0.7.3", show_default=True, help="Release campaign manifest id.")
@click.option("--phase", default=None, help="Optional strict taxonomy phase id to show.")
@click.option("--template", "show_template", is_flag=True, help="Show the generic eMuleBB release campaign template.")
@click.option("--json", "json_output", is_flag=True, help="Emit machine-readable JSON instead of a terminal table.")
@click.option("--execute", is_flag=True, help="Run the selected campaign commands instead of only reporting evidence.")
@click.option(
    "--local-vm-swarm-mode",
    type=click.Choice(["manifest", "local", "vm"]),
    default="manifest",
    show_default=True,
    help="Override reusable local/VM swarm rows to run in local or VM mode during execution.",
)
@click.option(
    "--local-vm-swarm-execution-mode",
    type=click.Choice(["manifest", "plan", "execute"]),
    default="manifest",
    show_default=True,
    help="Override selected reusable local/VM swarm rows to plan or execute.",
)
@click.option("--include-nonblocking", is_flag=True, help="Include nonblocking optional campaign scenarios during execution.")
@click.option("--continue-on-failure", is_flag=True, help="Run remaining campaign commands after a failure.")
@click.option("--dry-run", is_flag=True, help="Write an execution plan report without running campaign commands.")
@click.option("--skip-pre-run-cleanup", is_flag=True, help="Do not prune old generated outcomes before executing campaign commands.")
@click.option("--test-network", type=click.Choice(["default", "offline", "lan", "vpn", "all"]), default="default", show_default=True)
@click.option("--live-wire-inputs-file", default=None, help="Runtime live-wire search/download input JSON for campaign commands.")
@click.option("--radarr-movie-root", default=None, help="Radarr-visible movie root for campaign live checks.")
@click.option("--sonarr-series-root", default=None, help="Sonarr-visible series root for campaign live checks.")
@click.option("--acquisition-timeout-minutes", default=None, type=float, help="Arr acquisition timeout forwarded to campaign live checks.")
@click.option("--p2p-bind-interface-name", default="hide.me", show_default=True)
@click.option("--vpn-guard-live-config", default=None, help="Runtime VPN Guard config forwarded to campaign live checks.")
@click.option("--skip-live-seed-refresh", is_flag=True, help="Reuse the existing live seed state in campaign live checks.")
def test_release_campaign(
    *,
    campaign: str,
    phase: str | None,
    show_template: bool,
    json_output: bool,
    execute: bool,
    local_vm_swarm_mode: str,
    local_vm_swarm_execution_mode: str,
    include_nonblocking: bool,
    continue_on_failure: bool,
    dry_run: bool,
    skip_pre_run_cleanup: bool,
    test_network: str,
    live_wire_inputs_file: str | None,
    radarr_movie_root: str | None,
    sonarr_series_root: str | None,
    acquisition_timeout_minutes: float | None,
    p2p_bind_interface_name: str,
    vpn_guard_live_config: str | None,
    skip_live_seed_refresh: bool,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Show or run release campaign phases, feature flows, and evidence status."""

    campaign_options = ReleaseCampaignOptions(
        campaign=campaign,
        test_network=test_network,
        phase=phase,
        show_template=show_template,
        json_output=json_output,
        execute=execute,
        local_vm_swarm_mode=local_vm_swarm_mode,  # type: ignore[arg-type]
        local_vm_swarm_execution_mode=local_vm_swarm_execution_mode,  # type: ignore[arg-type]
        include_nonblocking=include_nonblocking,
        continue_on_failure=continue_on_failure,
        dry_run=dry_run,
        pre_run_cleanup=not skip_pre_run_cleanup,
        live_wire_inputs_file=live_wire_inputs_file,
        radarr_movie_root=radarr_movie_root,
        sonarr_series_root=sonarr_series_root,
        acquisition_timeout_minutes=acquisition_timeout_minutes,
        p2p_bind_interface_name=p2p_bind_interface_name,
        vpn_guard_live_config=vpn_guard_live_config,
        skip_live_seed_refresh=skip_live_seed_refresh,
    )
    _locked(
        "test release-campaign",
        lambda **kwargs: invoke_release_campaign(kwargs["layout"], kwargs["workspace_options"], campaign_options),
    )(workspace_options=workspace_options, layout=layout)


@test.command("certification")
@_common_options
@click.option("--profile", type=click.Choice(["quick", "fast", "overnight"]), default="fast", show_default=True)
@click.option("--test-network", type=click.Choice(["default", "offline", "lan", "vpn", "all"]), default="default", show_default=True)
@click.option("--live-wire-inputs-file", default=None, help="Runtime live-wire search/download input JSON.")
@click.option("--radarr-movie-root", default=None, help="Radarr-visible movie root for Radarr import live checks.")
@click.option("--sonarr-series-root", default=None, help="Sonarr-visible series root for Sonarr import live checks.")
@click.option("--acquisition-timeout-minutes", default=None, type=float, help="Arr acquisition timeout forwarded to live suites.")
@click.option("--p2p-bind-interface-name", default="hide.me", show_default=True)
@click.option("--vpn-guard-live-config", default=None, help="Runtime VPN Guard config forwarded to certification live checks.")
@click.option("--skip-live-seed-refresh", is_flag=True, help="Reuse the existing live seed state.")
@click.option("--continue-on-failure", is_flag=True, help="Run remaining certification steps after a failed or inconclusive step.")
@click.option("--skip-pre-run-cleanup", is_flag=True, help="Do not prune old generated outcomes before the certification run.")
def test_certification(
    *,
    profile: str,
    test_network: str,
    live_wire_inputs_file: str | None,
    radarr_movie_root: str | None,
    sonarr_series_root: str | None,
    acquisition_timeout_minutes: float | None,
    p2p_bind_interface_name: str,
    vpn_guard_live_config: str | None,
    skip_live_seed_refresh: bool,
    continue_on_failure: bool,
    skip_pre_run_cleanup: bool,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run the release-certification test matrix."""

    certification_options = CertificationOptions(
        profile=profile,
        test_network=test_network,
        pre_run_cleanup=not skip_pre_run_cleanup,
        continue_on_failure=continue_on_failure,
        live_wire_inputs_file=live_wire_inputs_file,
        radarr_movie_root=radarr_movie_root,
        sonarr_series_root=sonarr_series_root,
        acquisition_timeout_minutes=acquisition_timeout_minutes,
        p2p_bind_interface_name=p2p_bind_interface_name,
        vpn_guard_live_config=vpn_guard_live_config,
        skip_live_seed_refresh=skip_live_seed_refresh,
    )
    _locked(
        "test certification",
        lambda **kwargs: invoke_certification(kwargs["layout"], kwargs["workspace_options"], certification_options),
    )(workspace_options=workspace_options, layout=layout)




@test.command("public-presence")
@_common_options
@click.option("--repo", "repository", type=click.Choice(tuple(OPTIONAL_REPOSITORY_FIELDS)), required=True)
def test_public_presence(*, repository: str, workspace_options: WorkspaceOptions, layout) -> None:
    """Validate optional public sources using their selected Tooling authority."""
    from .public_presence_checks import validate_public_presence

    _locked("test public-presence", lambda **kwargs: validate_public_presence(
        kwargs["layout"], repository=repository,
    ))(workspace_options=workspace_options, layout=layout)


@test.command("rust-shared-library-io")
@click.argument("action", type=click.Choice([
    "describe", "prepare", "run", "mixed-transfer", "offerfiles-scale", "lan-startup",
]))
@click.option("--allow-non-ssd", is_flag=True, help="Explicitly admit a non-SSD synthetic fixture target.")
@click.option("--timeout-seconds", type=click.FloatRange(min=0, min_open=True),
              help="Startup timeout in seconds. Defaults to 300 for lan-startup and 7200 for other campaigns.")
@click.option("--poll-seconds", type=click.FloatRange(min=0, min_open=True),
              help="Polling interval. Defaults to 1 second for lan-startup and 2 seconds otherwise.")
@click.option("--kad-observe-seconds", type=click.IntRange(0, 604800),
              help="For lan-startup, observe independent Kad queries for 300 to 604800 seconds after overlap. "
                   "Zero disables observation (default).")
@click.option("--kad-sample-seed", type=click.IntRange(0, 2**32 - 1),
              help="Unsigned sample seed for lan-startup (default 720).")
@click.option("--verify-warm-reuse", is_flag=True, help="Require an extra reload proving catalog reuse and bounded staging.")
@click.option("--measure-webui", is_flag=True, help="For mixed-transfer, compare embedded browser reads during a local transfer.")
@click.option("--watcher-replay-from", help="Owned verified baseline run ID; excludes initial hashing qualification.")
@click.option("--resume-run-id", help="Reuse the accepted offline scan for an owned OFFERFILES scale run.")
@_common_options
def test_rust_shared_library_io(*, action, allow_non_ssd, timeout_seconds, poll_seconds, watcher_replay_from,
                                resume_run_id, verify_warm_reuse, kad_observe_seconds, kad_sample_seed, measure_webui,
                                workspace_options, layout) -> None:
    """Qualify the synthetic library, transfers, LAN discovery or negotiated server publication."""
    if measure_webui and action != "mixed-transfer":
        raise click.UsageError("--measure-webui requires mixed-transfer.")
    _locked("test rust-shared-library-io", lambda **kwargs: invoke_rust_shared_library_io(
        kwargs["layout"], kwargs["workspace_options"], action=action, allow_non_ssd=allow_non_ssd,
        timeout_seconds=timeout_seconds, poll_seconds=poll_seconds,
        watcher_replay_from=watcher_replay_from, resume_run_id=resume_run_id,
        verify_warm_reuse=verify_warm_reuse, measure_webui=measure_webui, kad_observe_seconds=kad_observe_seconds,
        kad_sample_seed=kad_sample_seed,
    ))(workspace_options=workspace_options, layout=layout)


@test.command("rust-linux-quality-diagnostics")
@_common_options
@click.option("--libc", type=click.Choice(["gnu", "musl"]), required=True)
@click.option("--architecture", type=click.Choice(["amd64", "arm64"]), required=True)
def test_rust_linux_quality_diagnostics(*, libc: str, architecture: str,
                                       workspace_options: WorkspaceOptions, layout) -> None:
    """Collect Linux Clippy diagnostics; this does not pass the package gate."""
    from .linux_containers import collect_linux_quality_diagnostics

    _locked("collect Linux quality diagnostics", lambda **kwargs: collect_linux_quality_diagnostics(
        kwargs["layout"], libc=libc, architecture=architecture,
    ))(workspace_options=workspace_options, layout=layout)


@test.command("rust-packet-diagnostics-control")
@_common_options
def test_rust_packet_diagnostics_control(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Confirm that the public package check rejects the staged diagnostics client."""
    _locked("test rust-packet-diagnostics-control", lambda **kwargs: invoke_rust_packet_diagnostics_control(
        kwargs["layout"]))(workspace_options=workspace_options, layout=layout)


@test.command("rust-profile-imports")
@_common_options
def test_rust_profile_imports(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Check every Windows profile import against the registered staged client."""
    _locked("test rust-profile-imports", lambda **kwargs: invoke_rust_profile_imports(
        kwargs["layout"]))(workspace_options=workspace_options, layout=layout)


@test.command("rust-clippy")
@_common_options
def test_rust_clippy(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Run the selected Rust CI lint gate against all workspace targets."""
    _locked("test rust-clippy", lambda **kwargs: invoke_rust_clippy(
        kwargs["layout"]))(workspace_options=workspace_options, layout=layout)


@test.command("rust-rest-openapi")
@_common_options
def test_rust_rest_openapi(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Gate the selected staged daemon through the persisted REST harness."""
    _locked("test rust-rest-openapi", lambda **kwargs: invoke_rust_rest_openapi(
        kwargs["layout"]))(workspace_options=workspace_options, layout=layout)


@test.command("rust-upload-wait-recovery")
@_common_options
def test_rust_upload_wait_recovery(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Verify upload wait recovery after abrupt and graceful daemon exits."""
    _locked("test rust-upload-wait-recovery", lambda **kwargs: invoke_rust_upload_wait_recovery(
        kwargs["layout"]))(workspace_options=workspace_options, layout=layout)


@test.command("rust-nat-lease")
@_common_options
@click.option("--gluetun-control", is_flag=True,
              help="Only exercise authenticated forwarded ports on a dedicated loopback port 8000.")
@click.option("--gateway-restart", type=click.Choice(("both", "pcp_v2", "nat_pmp_v0")),
              help="Check epoch resets and independent leases on an isolated gateway.")
@click.option("--port-restart", is_flag=True,
              help="Check automatic UPnP suggestions across private Linux guest restarts.")
@click.option("--cached-reader", is_flag=True,
              help="Require a current Linux aMule client to reuse the first mapping with --port-restart.")
def test_rust_nat_lease(*, gluetun_control: bool, gateway_restart: str | None, port_restart: bool,
                        cached_reader: bool, workspace_options: WorkspaceOptions, layout) -> None:
    """Check automatic leases or externally owned assignments on the selected daemon."""
    if sum((gluetun_control, bool(gateway_restart), port_restart)) > 1:
        raise click.UsageError("Choose one of gateway restart, port restart or Gluetun control.")
    if cached_reader and not port_restart:
        raise click.UsageError("--cached-reader requires --port-restart.")
    _locked("test rust-nat-lease", lambda **kwargs: invoke_rust_nat_lease(
        kwargs["layout"], gluetun_control=gluetun_control, gateway_restart=gateway_restart,
        port_restart=port_restart, cached_reader_options=kwargs["workspace_options"] if cached_reader else None,
    ))(workspace_options=workspace_options, layout=layout)


@test.command("rust-server-admission")
@_common_options
@click.option("--server-revision", required=True, help="Full upstream SHA of the managed server stage.")
def test_rust_server_admission(*, server_revision: str, workspace_options: WorkspaceOptions, layout) -> None:
    """Compare verified server probes at idle and at the inbound connection cap."""
    _locked("test rust-server-admission", lambda **kwargs: invoke_rust_server_admission(
        kwargs["layout"], server_revision=server_revision))(workspace_options=workspace_options, layout=layout)


@test.command("rust-partial-source-exchange")
@_common_options
def test_rust_partial_source_exchange(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Validate partial and complete source replies and read a block on loopback."""
    _locked("test rust-partial-source-exchange", lambda **kwargs: invoke_rust_partial_source_exchange(
        kwargs["layout"]))(workspace_options=workspace_options, layout=layout)


@test.command("rust-buddy-keepalive")
@_common_options
def test_rust_buddy_keepalive(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Measure kernel keepalives on scripted Buddy links inside the isolated Linux guest."""
    _locked("test rust-buddy-keepalive", lambda **kwargs: invoke_rust_buddy_keepalive(
        kwargs["layout"]))(workspace_options=workspace_options, layout=layout)


@test.command("rust-server-recheck")
@_common_options
def test_rust_server_recheck(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Verify negotiated and legacy IPv4 listener changes with a scripted loopback server."""
    _locked("test rust-server-recheck", lambda **kwargs: invoke_rust_server_recheck(
        kwargs["layout"]))(workspace_options=workspace_options, layout=layout)


@test.command("rust-windows-vpn")
@_common_options
@click.option("--inputs", type=click.Path(path_type=Path, exists=True, dir_okay=False), required=True)
@click.option("--transition-timeout", type=click.FloatRange(min=5, max=180), default=90, show_default=True)
def test_rust_windows_vpn(*, inputs: Path, transition_timeout: float, workspace_options: WorkspaceOptions,
                         layout) -> None:
    """Capture the selected Rust runtime during a native hide.me interruption."""
    _locked("test rust-windows-vpn", lambda **kwargs: invoke_rust_windows_vpn(
        kwargs["layout"], inputs=inputs, transition_timeout=transition_timeout,
    ))(workspace_options=workspace_options, layout=layout)


@test.command("rust-release-package")
@_common_options
@click.option("--release-dir", type=click.Path(path_type=Path, exists=True, file_okay=False), required=True)
@click.option("--release-version", required=True)
@click.option("--target-os", type=click.Choice(["windows", "linux", "macos"]), required=True)
@click.option("--linux-libc", type=click.Choice(["gnu", "musl"]), default=None)
@click.option("--linux-install", type=click.Choice(["deb", "rpm"]), default=None)
@click.option("--verify-profile-ownership", is_flag=True)
@click.option("--render-webui", is_flag=True)
@click.option("--verify-mobile-webui", is_flag=True,
              help="Check mobile Chromium and WebKit on a fresh archive. Requires --verify-profile-ownership, "
                   "--render-webui and --expected-channel stable.")
@click.option("--expected-channel", type=click.Choice(RUST_PACKAGE_SMOKE_CHANNELS), default=None)
@click.option("--capture-public-webui", is_flag=True, help="Capture neutral Search/About from this fresh strict package proof.")
def test_rust_release_package(*, release_dir, release_version, target_os, linux_libc, linux_install,
                              verify_profile_ownership, render_webui, verify_mobile_webui, expected_channel,
                              capture_public_webui, workspace_options, layout) -> None:
    """Smoke exact-source native packages with disposable profiles and the existing lock."""
    _locked("test rust-release-package", lambda **kwargs: invoke_rust_release_package(
        kwargs["layout"], kwargs["workspace_options"], release_dir=release_dir, linux_install=linux_install,
        release_version=release_version, target_os=target_os, linux_libc=linux_libc,
        verify_profile_ownership=verify_profile_ownership, render_webui=render_webui,
        verify_mobile_webui=verify_mobile_webui, expected_channel=expected_channel,
        capture_public_webui=capture_public_webui,
    ))(workspace_options=workspace_options, layout=layout)


@test.command("rust-unit")
@_common_options
@click.option("--package", "packages", multiple=True,
              help="Limit to selected Rust workspace packages. Repeat to test them together.")
@click.option("--lib", "library_only", is_flag=True, help="Run only library unit tests for fast developer feedback.")
@click.option("--release", is_flag=True, help="Run tests in the optimized Cargo release profile for measurement.")
@click.option("--test-target", multiple=True, metavar="NAME",
              help="Repeat to build and run several exact integration targets together for one --package.")
@click.option("--affected-since", metavar="REF",
              help="Partial developer feedback for Rust packages affected since this Git ref.")
@click.option("--features", multiple=True, help="Enable Cargo features in this test run. Repeat as needed.")
@click.option("--filter", "test_filter", default=None,
              help="Substring filter for diagnostic runs. Fails if no test matches.")
@click.option("--ignored", "ignored_only", is_flag=True,
              help="Run one ignored test with --package, an exact --filter and either --lib or --test-target.")
@click.option("--nocapture", is_flag=True, help="Show Rust test output during diagnostics.")
@click.option("--refresh-workspace-lock", is_flag=True,
              help="Authoring only: resolve workspace lock changes, including new dependencies, before locked tests.")
def test_rust_unit(*, packages: tuple[str, ...], library_only: bool, release: bool, test_target: tuple[str, ...],
                   affected_since: str | None, refresh_workspace_lock: bool,
                   features: tuple[str, ...], test_filter: str | None, nocapture: bool, ignored_only: bool,
                   workspace_options: WorkspaceOptions, layout) -> None:
    """Run Rust tests through workspace orchestration."""

    try:
        validate_rust_test_target(test_target, packages, library_only=library_only, affected_since=affected_since,
                                  ignored_only=ignored_only, test_filter=test_filter)
    except ValueError as error:
        raise click.UsageError(str(error)) from error
    if affected_since is not None and (packages or refresh_workspace_lock):
        raise click.UsageError("--affected-since cannot be combined with --package or --refresh-workspace-lock.")
    _locked(
        "test rust-unit",
        lambda **kwargs: invoke_rust_unit_tests(
            kwargs["layout"], packages=packages, library_only=library_only, test_target=test_target or None,
            refresh_workspace_lock=refresh_workspace_lock, features=features, test_filter=test_filter, nocapture=nocapture,
            affected_since=affected_since, ignored_only=ignored_only, release=release,
        ),
    )(workspace_options=workspace_options, layout=layout)


@test.command("rust-webui")
@click.option("--unit-only", is_flag=True, help="Run locked TypeScript and WebUI unit checks.")
@_common_options
def test_rust_webui(*, workspace_options: WorkspaceOptions, layout, unit_only: bool) -> None:
    """Run the Rust WebUI unit, stateful Playwright, type, and build gates."""

    _locked(
        "test rust-webui",
        lambda **kwargs: invoke_rust_webui_tests(kwargs["layout"], unit_only=unit_only),
    )(workspace_options=workspace_options, layout=layout)


@test.command("rust-native-peer-browse")
@click.option("--disconnected", is_flag=True, help="Browse one native fixture before starting its download.")
@click.option("--automatic", is_flag=True, help="Prove an automatic browse on a new native peer connection.")
@click.option("--linux-publisher", is_flag=True, help="Browse a Linux aMule share privately in WSL.")
@click.option("--ed2k-server-exe", type=click.Path(path_type=Path, dir_okay=False),
              help="Receipt-backed managed server executable required for LAN scenarios.")
@click.option("--artifacts-dir", type=click.Path(path_type=Path, file_okay=False),
              help="New directory under the workspace output root. Defaults to the Harness run directory.")
@_common_options
def test_rust_native_peer_browse(*, ed2k_server_exe: Path | None, artifacts_dir: Path | None, disconnected: bool,
                                 automatic: bool, linux_publisher: bool, workspace_options: WorkspaceOptions, layout) -> None:
    """Prove peer browsing with stock eMule and current aMule on LAN, or a private Linux publisher."""
    if linux_publisher and (ed2k_server_exe is not None or disconnected or automatic):
        raise click.UsageError("--linux-publisher runs separately from all LAN options.")
    if linux_publisher and workspace_options.configuration != "Release":
        raise click.UsageError("--linux-publisher requires --config Release.")
    if not linux_publisher and ed2k_server_exe is None:
        raise click.UsageError("--ed2k-server-exe is required for LAN browsing.")
    if disconnected and automatic:
        raise click.UsageError("--disconnected and --automatic select separate scenarios.")
    _locked("test rust-native-peer-browse", lambda **kwargs: invoke_rust_native_peer_browse(
        kwargs["layout"], kwargs["workspace_options"], ed2k_server_exe=ed2k_server_exe,
        artifacts_dir=artifacts_dir, disconnected=disconnected, automatic=automatic, linux_publisher=linux_publisher,
    ))(workspace_options=workspace_options, layout=layout)


@test.command("rust-wire-identity")
@click.option("--ed2k-server-exe", required=True, type=click.Path(path_type=Path, dir_okay=False),
              help="Receipt-backed local eD2K server executable.")
@click.option("--artifacts-dir", required=True, type=click.Path(path_type=Path, file_okay=False),
              help="New directory under the workspace output root for the two mode runs.")
@_common_options
def test_rust_wire_identity(*, ed2k_server_exe: Path, artifacts_dir: Path, workspace_options: WorkspaceOptions,
                            layout) -> None:
    """Transfer against stock eMule and verify both advertised Rust identities."""
    _locked("test rust-wire-identity", lambda **kwargs: invoke_rust_wire_identity(
        kwargs["layout"], kwargs["workspace_options"], ed2k_server_exe=ed2k_server_exe,
        artifacts_dir=artifacts_dir,
    ))(workspace_options=workspace_options, layout=layout)


@test.command("rust-network-proof")
@_common_options
@click.option("--lane", type=click.Choice(["local-cross", "local-kad", "local-protocol", "local-reask", "windows-direct", "windows-consumer", "prepare-corpus"]), required=True)
@click.option("--reask-scenario", type=click.Choice(RUST_REASK_SCENARIOS),
              help="Bilateral client UDP case for local-reask. Defaults to v4.")
@click.option("--inputs", default=None, help="Operator-local safe transfer allowlist for Windows direct mode.")
@click.option("--release-zip", default=None, help="Exact hosted Windows release ZIP for consumer mode.")
@click.option("--search-term", default=None, help="Explicit runtime query for consumer mode; not retained in reports.")
@click.option(
    "--replace-running-profile-settings",
    default=None,
    help="Suspend an idle port-owning Rust daemon and restore it after consumer mode.",
)
@click.option(
    "--restore-operator-executable",
    default=None,
    help="Restore this operator executable when it was already stopped before consumer mode.",
)
@click.option("--source-root", default=None, help="Operator-approved source files for corpus preparation.")
@click.option("--max-candidates", default=50, type=int, show_default=True)
@click.option("--max-transfer-bytes", default=5 * 1024 * 1024 - 1, type=int, show_default=True)
@click.option("--max-completion-bytes", default=5 * 1024 * 1024 - 1, type=int, show_default=True)
@click.option("--complete-transfers", is_flag=True, help="Download and SHA-256 verify the allowlisted transfers.")
@click.option("--disposable-iso-entry", type=click.IntRange(min=1),
              help="Windows direct only. Select a single allowlisted ISO by one-based row and remove its test data.")
@click.option("--enable-upnp", is_flag=True, help="Require automatic TCP and UDP mappings for Windows direct.")
@click.option("--probe-count", default=0, type=int, show_default=True, help="Queue up to 50 allowlisted transfers for bounded source observation.")
@click.option("--network-timeout-seconds", default=240.0, type=float, show_default=True)
@click.option("--observe-seconds", default=60.0, type=float, show_default=True)
@click.option("--transfer-timeout-seconds", default=3600.0, type=float, show_default=True)
def test_rust_network_proof(
    *,
    lane: str,
    reask_scenario: str | None,
    inputs: str | None,
    release_zip: str | None,
    search_term: str | None,
    replace_running_profile_settings: str | None,
    restore_operator_executable: str | None,
    source_root: str | None,
    max_candidates: int,
    max_transfer_bytes: int,
    max_completion_bytes: int,
    complete_transfers: bool,
    disposable_iso_entry: int | None,
    enable_upnp: bool,
    probe_count: int,
    network_timeout_seconds: float,
    observe_seconds: float,
    transfer_timeout_seconds: float,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run a diagnostics-first Rust network proof with persisted harnesses."""

    _locked(
        "test rust-network-proof",
        lambda **kwargs: invoke_rust_network_proof(
            kwargs["layout"], kwargs["workspace_options"], lane=lane, reask_scenario=reask_scenario,
            inputs=inputs,
            release_zip=release_zip, search_term=search_term,
            replace_running_profile_settings=replace_running_profile_settings,
            restore_operator_executable=restore_operator_executable,
            source_root=source_root,
            max_candidates=max_candidates, max_transfer_bytes=max_transfer_bytes,
            max_completion_bytes=max_completion_bytes, complete_transfers=complete_transfers,
            disposable_iso_entry=disposable_iso_entry, enable_upnp=enable_upnp,
            probe_count=probe_count, network_timeout_seconds=network_timeout_seconds,
            observe_seconds=observe_seconds,
            transfer_timeout_seconds=transfer_timeout_seconds,
        ),
    )(workspace_options=workspace_options, layout=layout)


@test.command("fake-kad-trust-soak")
@_common_options
@click.option("--live-wire-inputs-file", default=None, help="Runtime live-wire search input JSON.")
@click.option("--test-network", type=click.Choice(["vpn", "all"]), default="vpn", show_default=True)
@click.option("--keep-artifacts", is_flag=True, help="Keep source artifacts after the soak run.")
@click.option("--keep-running", is_flag=True, help="Leave eMule running when the soak passes.")
@click.option("--skip-live-seed-refresh", is_flag=True, help="Reuse the existing live seed state.")
@click.option("--duration-seconds", default=3 * 60 * 60, show_default=True, type=float)
@click.option("--cycle-pause-seconds", default=10.0, show_default=True, type=float)
@click.option("--search-observation-timeout-seconds", default=90.0, show_default=True, type=float)
@click.option("--resource-sample-interval-seconds", default=60.0, show_default=True, type=float)
@click.option("--min-result-rows", default=1, show_default=True, type=int)
@click.option("--min-kad-publish-info-rows", default=1, show_default=True, type=int)
@click.option("--max-failed-cycles", default=0, show_default=True, type=int)
@click.option("--require-kad-connected", is_flag=True, help="Require full Kad connected state before soaking.")
@click.option("--p2p-bind-interface-name", default="hide.me", show_default=True)
def test_fake_kad_trust_soak(
    *,
    live_wire_inputs_file: str | None,
    test_network: str,
    keep_artifacts: bool,
    keep_running: bool,
    skip_live_seed_refresh: bool,
    duration_seconds: float,
    cycle_pause_seconds: float,
    search_observation_timeout_seconds: float,
    resource_sample_interval_seconds: float,
    min_result_rows: int,
    min_kad_publish_info_rows: int,
    max_failed_cycles: int,
    require_kad_connected: bool,
    p2p_bind_interface_name: str,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run a focused fake-file risk and Kad trust live soak."""

    soak_options = FakeKadTrustSoakOptions(
        live_wire_inputs_file=live_wire_inputs_file,
        test_network=test_network,
        keep_artifacts=keep_artifacts,
        keep_running=keep_running,
        skip_live_seed_refresh=skip_live_seed_refresh,
        duration_seconds=duration_seconds,
        cycle_pause_seconds=cycle_pause_seconds,
        search_observation_timeout_seconds=search_observation_timeout_seconds,
        resource_sample_interval_seconds=resource_sample_interval_seconds,
        min_result_rows=min_result_rows,
        min_kad_publish_info_rows=min_kad_publish_info_rows,
        max_failed_cycles=max_failed_cycles,
        require_kad_connected=require_kad_connected,
        p2p_bind_interface_name=p2p_bind_interface_name,
    )
    _locked(
        "test fake-kad-trust-soak",
        lambda **kwargs: invoke_fake_kad_trust_soak(kwargs["layout"], kwargs["workspace_options"], soak_options),
    )(workspace_options=workspace_options, layout=layout)








@main.command()
@_common_options
@click.option("--clean", is_flag=True, help="Clean selected build outputs before building.")
@click.option("--variant", "app_variants", multiple=True, help=APP_VARIANT_BUILD_HELP)
@click.option("--test-run-variant", default=None, help=TEST_RUN_VARIANT_HELP)
def full(
    *,
    clean: bool,
    app_variants: tuple[str, ...],
    test_run_variant: str | None,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Run build all, test all, and a workspace summary."""

    build_options = BuildTestsOptions(clean=clean, test_run_variant=test_run_variant)

    def run_full(**kwargs: Any) -> None:
        invoke_build_libs(kwargs["layout"], kwargs["workspace_options"], clean=clean)
        invoke_build_apps(kwargs["layout"], kwargs["workspace_options"], clean=clean, app_variant_names=app_variants)
        invoke_build_tests(kwargs["layout"], kwargs["workspace_options"], build_options)
        invoke_test_runs(kwargs["layout"], kwargs["workspace_options"])
        write_workspace_summary(kwargs["layout"])

    _locked("full", run_full)(workspace_options=workspace_options, layout=layout)


@main.command("package-release")
@_common_options
@click.option("--clean", is_flag=True, help="Clean selected package build outputs before building.")
@click.option("--require-signing", is_flag=True, help="Require configured Authenticode signing for release package files.")
@click.option(
    "--release-version",
    default=ACTIVE_EMULEBB_RELEASE_VERSION,
    show_default=True,
    help="Release version in MAJOR.MINOR.PATCH[-rc.N|-beta.N|-nightly.YYYYMMDD.SHA] form.",
)
def package_release(
    *,
    clean: bool,
    require_signing: bool,
    release_version: str,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build the main app and create release package artifacts."""

    package_options = ReleasePackageOptions(release_version=release_version, clean=clean, require_signing=require_signing)
    _locked(
        "package release",
        lambda **kwargs: create_release_package(kwargs["layout"], kwargs["workspace_options"], package_options),
    )(workspace_options=workspace_options, layout=layout)


def _rust_package_version(function: F) -> F:
    return click.option(
        "--release-version", default=None, show_default="selected Cargo workspace version",
        help="Rust release version. Supply the full derived version for a Nightly package.",
    )(function)


def _package_selected_rust(*, layout: WorkspaceLayout, workspace_options: WorkspaceOptions,
                           release_version: str | None, **options: Any) -> None:
    """Resolve an omitted version only after selecting and locking the source."""
    from .release_support import _emulebb_rust_workspace_version

    if release_version is None:
        rust = layout.emulebb_rust_repo_root
        if rust is None:
            raise RuntimeError("package emulebb-rust requires repos/emulebb-rust in the workspace manifest.")
        release_version = _emulebb_rust_workspace_version(rust)
    create_emulebb_rust_package(layout, workspace_options, EmulebbRustPackageOptions(
        release_version=release_version, **options,
    ))


@main.command("package-emulebb-rust")
@partial(_common_options, allow_x86=True)
@click.option("--clean", is_flag=True, help="Clean selected Rust build/staging outputs before building.")
@_rust_package_version
@click.option("--stable-rehearsal", is_flag=True,
              help="Build a local Windows ZIP with Stable profile upgrades and the selected source identity.")
@click.option("--skip-build", is_flag=True, help="Reuse the staged regular Rust runtime instead of rebuilding it.")
@click.option(
    "--target-os",
    type=click.Choice(["windows", "linux", "macos"]),
    default="windows",
    show_default=True,
    help="Package Windows ZIP, Linux DEB/AppImage, or macOS DMG assets.",
)
@click.option(
    "--linux-format",
    "linux_formats",
    type=click.Choice(["deb", "appimage", "rpm"]),
    multiple=True,
    default=("deb", "appimage"),
    show_default=True,
    help="Linux package formats to create when --target-os linux.",
)
def package_emulebb_rust(
    *,
    clean: bool,
    release_version: str | None,
    stable_rehearsal: bool,
    skip_build: bool,
    target_os: str,
    linux_formats: tuple[str, ...],
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build or reuse the regular emulebb-rust daemon and create release artifacts."""

    _locked("package emulebb-rust", _package_selected_rust)(
        workspace_options=workspace_options, layout=layout, release_version=release_version,
        clean=clean, skip_build=skip_build, target_os=target_os, linux_formats=linux_formats,
        stable_rehearsal=stable_rehearsal,
    )


@main.command("prepare-rust-windows-catalogs")
@click.option("--release-dir", required=True, type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--release-version", required=True)
@_common_options
def prepare_rust_windows_catalogs(
    *, release_dir: Path, release_version: str, workspace_options: WorkspaceOptions, layout,
) -> None:
    """Stage candidate WinGet and Chocolatey recipes for verified Windows ZIPs."""
    from .rust_distribution import prepare_windows_catalogs

    def prepare(**kwargs):
        print(prepare_windows_catalogs(kwargs["layout"], release_dir, release_version))

    _locked("prepare-rust-windows-catalogs", prepare)(workspace_options=workspace_options, layout=layout)


@main.command("prepare-rust-nas-template")
@click.option("--release-version", required=True)
@click.option("--image", required=True, help="Verified ghcr.io/emulebb/emulebb-rust image digest.")
@_common_options
def prepare_rust_nas_template(*, release_version: str, image: str, workspace_options, layout) -> None:
    """Stage a local Compose candidate for appliance testing."""
    from .rust_distribution import prepare_nas_template

    def prepare(**kwargs):
        print(prepare_nas_template(kwargs["layout"].output_root, release_version, image))

    _locked("prepare-rust-nas-template", prepare)(workspace_options=workspace_options, layout=layout)


@main.command("prepare-rust-release-distribution")
@click.option("--release-dir", required=True, type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--candidate-sha256", required=True, help="Digest of the verified release candidate manifest.")
@click.option("--lane", required=True, type=click.Choice(["scoop", "fedora", "nas", "homebrew", "aur", "compose", "gluetun"]))
@click.option("--architecture", type=click.Choice(["x86_64", "aarch64"]), help="Native Fedora architecture.")
@click.option("--rust-repo", type=click.Path(path_type=Path, exists=True, file_okay=False),
              help="Exact Rust checkout containing the Compose examples.")
@_common_options
def prepare_rust_release_distribution(
    *, release_dir: Path, candidate_sha256: str, lane: str, architecture: str | None,
    rust_repo: Path | None, workspace_options: WorkspaceOptions, layout,
) -> None:
    """Prepare an optional distribution from a verified Nightly or Beta 3 assembly."""
    from .rust_distribution import prepare_release_distribution

    def prepare(**kwargs):
        print(prepare_release_distribution(
            kwargs["layout"].output_root, release_dir, candidate_sha256, lane, architecture,
            rust_repo=rust_repo,
        ))

    _locked("prepare-rust-release-distribution", prepare)(workspace_options=workspace_options, layout=layout)


@main.command("prepare-rust-fdroid-candidate")
@click.option("--release-version", required=True)
@click.option("--manifest", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--manifest-sha256", required=True, help="Trusted SHA-256 of the published APK manifest.")
@click.option("--apk-sha256", required=True, help="Trusted SHA-256 of the published signed APK.")
@click.option("--signer-sha256", required=True, help="Approved SHA-256 of the production signing certificate.")
@click.option("--apk", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Optional local copy of the published APK for byte verification.")
@click.option("--source-checkout", type=click.Path(path_type=Path, exists=True, file_okay=False),
              help="Exact Rust checkout for the complete catalog draft. Also requires --apk.")
@_common_options
def prepare_rust_fdroid_candidate(*, release_version: str, manifest: Path, manifest_sha256: str,
                                  apk_sha256: str, signer_sha256: str, apk: Path | None,
                                  source_checkout: Path | None,
                                  workspace_options: WorkspaceOptions, layout) -> None:
    """Stage disabled metadata for one pinned production APK."""
    from .fdroid_preparation import prepare_fdroid_candidate

    def prepare(**kwargs: Any) -> None:
        print(prepare_fdroid_candidate(kwargs["layout"].output_root, manifest, release_version,
                                       manifest_sha256=manifest_sha256, apk_sha256=apk_sha256,
                                       signer_sha256=signer_sha256, apk=apk, source_checkout=source_checkout))

    _locked("prepare-rust-fdroid-candidate", prepare)(workspace_options=workspace_options, layout=layout)


@main.command("verify-rust-android-reproduction")
@click.option("--unsigned", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--upstream", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Upstream-signed APK for exact signed verification.")
@click.option("--expected-sha256", help="Authenticated SHA-256 for --upstream.")
@click.option("--unsigned-receipt", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Builder build.json for --unsigned in unsigned pair comparison.")
@click.option("--compare-unsigned", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Second independently produced universal unsigned APK.")
@click.option("--compare-receipt", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Builder build.json for --compare-unsigned.")
@_common_options
def verify_rust_android_reproduction(*, unsigned: Path, upstream: Path | None, expected_sha256: str | None,
                                     unsigned_receipt: Path | None, compare_unsigned: Path | None,
                                     compare_receipt: Path | None,
                                     workspace_options, layout) -> None:
    """Verify a rebuilt APK against upstream-signed bytes or compare two unsigned builds."""
    from uuid import uuid4

    from .rust_distribution import compare_unsigned_apk_reproduction, verify_apk_reproduction
    from .workstreams import _safe_path

    pair = (unsigned_receipt, compare_unsigned, compare_receipt)
    if any(pair):
        if not all(pair) or upstream is not None or expected_sha256 is not None:
            raise click.UsageError("Use --unsigned-receipt, --compare-unsigned and --compare-receipt together. "
                                   "Use --upstream and --expected-sha256 for signed verification.")
    elif upstream is None or expected_sha256 is None:
        raise click.UsageError("Signed verification requires --upstream and --expected-sha256.")

    def verify(**kwargs):
        output = kwargs["layout"].output_root.resolve()
        report_dir = _safe_path(output, output / "reports/rust-apk-reproduction" / uuid4().hex)
        if unsigned_receipt is not None:
            print(compare_unsigned_apk_reproduction(unsigned.resolve(), unsigned_receipt.resolve(),
                                                    compare_unsigned.resolve(), compare_receipt.resolve(), report_dir))
        else:
            print(verify_apk_reproduction(unsigned.resolve(), upstream.resolve(), report_dir,
                                         expected_sha256=expected_sha256))

    _locked("verify-rust-android-reproduction", verify)(workspace_options=workspace_options, layout=layout)


@main.command("validate-emulebb-rust-linux")
@_common_options
@click.option("--scope", type=click.Choice(["musl", "full", "image"]), default="musl", show_default=True)
def validate_emulebb_rust_linux(*, scope: str, workspace_options: WorkspaceOptions, layout) -> None:
    """Run local GNU/musl gates and name the native GitHub checks still required."""
    from .linux_validation import validate_linux

    def validate(**kwargs: Any) -> None:
        report = validate_linux(kwargs["layout"], scope=scope)
        print(f"Selected local Linux gates passed: {report}")

    _locked("validate emulebb-rust linux", validate)(workspace_options=workspace_options, layout=layout)


@main.command("build-local-prepared-linux-image")
@_common_options
@click.option("--builder-sha", required=True)
def build_local_prepared_linux_image(*, builder_sha: str, workspace_options: WorkspaceOptions, layout) -> None:
    """Build and probe the exact Builder proposal's unpublished native image."""
    from .local_prepared_image import build_local_prepared_image

    _locked("build-local-prepared-linux-image", lambda **kwargs: print(build_local_prepared_image(
        kwargs["layout"].output_root, kwargs["layout"].build_repo_root, builder_sha,
    )))(workspace_options=workspace_options, layout=layout)


@main.command("prepare-arm64-kad-capsule")
@_common_options
@click.option("--rust-sha", required=True)
@click.option("--image-id", required=True)
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
@click.option("--jobs", type=click.IntRange(min=1, max=8), default=2, show_default=True)
def prepare_arm64_kad_capsule(*, rust_sha: str, image_id: str, wsl_distro: str,
                              jobs: int, workspace_options: WorkspaceOptions, layout) -> None:
    """Cross-compile only the private Kad overlap fixture from exact local inputs."""
    from .arm64_kad_capsule import build_capsule

    def prepare(**kwargs: Any) -> None:
        print(build_capsule(kwargs["layout"], rust_sha=rust_sha, image_id=image_id,
                            wsl_distro=wsl_distro, jobs=jobs))

    _locked("prepare-arm64-kad-capsule", prepare)(workspace_options=workspace_options, layout=layout)


@main.command("qualify-rust-linux-release-packages-local")
@_common_options
@click.option("--rust-sha", required=True)
@click.option("--resume-release-dir", type=click.Path(path_type=Path, exists=True, file_okay=False),
              help="Revalidate existing local DEB and AppImage bytes and resume their smoke tests.")
@click.option("--local-prepared-image-receipt", "local_image", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Use the exact unpublished image built from the proposed Builder revision.")
def qualify_rust_linux_release_packages_local(*, rust_sha: str, resume_release_dir: Path | None,
                                             local_image: Path | None,
                                             workspace_options: WorkspaceOptions, layout) -> None:
    """Build and smoke the exact Linux DEB and AppImage on native Docker."""
    from .local_release_gnu import qualify_local_gnu

    if layout.emulebb_rust_repo_root is None:
        raise click.ClickException("Select the managed Rust workstream for local GNU package qualification")
    _locked("qualify-rust-linux-release-packages-local", lambda **kwargs: print(
        qualify_local_gnu(kwargs["layout"], rust_sha=rust_sha, resume_release_dir=resume_release_dir,
                          local_image=local_image),
    ))(workspace_options=workspace_options, layout=layout)


@main.command("smoke-emulebb-rust-linux")
@_common_options
@click.option("--archive", type=click.Path(path_type=Path), required=True)
@click.option("--libc", type=click.Choice(["gnu", "musl"]), required=True)
@click.option("--architecture", type=click.Choice(["amd64", "arm64"]), required=True)
@click.option("--expected-channel", type=click.Choice(["nightly"]))
def smoke_emulebb_rust_linux(*, archive: Path, libc: str, architecture: str, expected_channel: str | None,
                            workspace_options: WorkspaceOptions, layout) -> None:
    """Test an existing source-verified archive without rebuilding its bytes."""
    from .linux_containers import smoke_linux_archive

    def smoke(**kwargs: Any) -> None:
        smoke_linux_archive(kwargs["layout"], archive=archive, libc=libc, architecture=architecture,
                            expected_channel=expected_channel)

    _locked("smoke emulebb-rust linux", smoke)(workspace_options=workspace_options, layout=layout)


@main.command("preflight-rust-linux-port")
@_common_options
@click.option("--target", type=click.Choice(tuple(GNU_LINUX_PORTS)), required=True)
@click.option("--check-dependencies", is_flag=True, help="Verify the locked host and target Cargo inputs offline.")
@click.option("--build-dependencies", is_flag=True, help="Also compile and link SQLite, TLS and NAT dependencies.")
@click.option("--cargo-jobs", type=click.IntRange(min=1), default=PORT_CARGO_JOBS, show_default=True,
              help="Limit Cargo jobs for this invocation.")
def preflight_rust_linux_port(*, target: str, check_dependencies: bool, build_dependencies: bool,
                             cargo_jobs: int, workspace_options: WorkspaceOptions, layout) -> None:
    """Probe the exact Rust target and Debian cross-linker without producing a release package."""
    from .linux_port_preflight import preflight_linux_port

    try:
        path = _locked("preflight Rust Linux port", lambda **kwargs: preflight_linux_port(
            kwargs["layout"], target=target, check_dependencies=check_dependencies,
            build_dependencies=build_dependencies, cargo_jobs=cargo_jobs,
        ))(workspace_options=workspace_options, layout=layout)
        click.echo(path)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error


@main.command("package-rust-linux-port")
@_common_options
@click.option("--target", type=click.Choice(tuple(GNU_LINUX_PACKAGE_PORTS)), required=True)
@click.option("--release-version", required=True)
@click.option("--expected-source-sha", required=True, help="Independently selected full Rust source commit.")
@click.option("--reuse-cargo-target", is_flag=True, help="Reuse the guarded local target for this port and toolchain.")
@click.option("--cargo-jobs", type=click.IntRange(min=1), default=PORT_CARGO_JOBS, show_default=True,
              help="Limit Cargo jobs for this invocation.")
def package_rust_linux_port(*, target: str, release_version: str, expected_source_sha: str, reuse_cargo_target: bool,
                           cargo_jobs: int, workspace_options: WorkspaceOptions, layout) -> None:
    """Build an exact GNU portable archive for the selected Linux port."""
    from .linux_port_preflight import package_linux_port

    try:
        path = _locked("package Rust Linux port", lambda **kwargs: package_linux_port(
            kwargs["layout"], target=target, version=release_version, expected_source_sha=expected_source_sha,
            reuse_cargo_target=reuse_cargo_target, cargo_jobs=cargo_jobs,
        ))(workspace_options=workspace_options, layout=layout)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(path)


def _portable_port_ci_layout(version: str, source: str) -> tuple[WorkspaceOptions, WorkspaceLayout]:
    """Resolve the explicit checkouts used by an isolated release producer."""
    from .release import STABLE_VERSION_PATTERN, _emulebb_rust_artifact_origin, matches_rust_nightly

    origin = _emulebb_rust_artifact_origin()
    channel = os.environ.get("RELEASE_CHANNEL")
    stable = channel == "stable"
    if origin["origin"] != "github-actions" or (channel != "nightly" and not stable):
        raise RuntimeError("Portable port CI packaging requires a GitHub Actions Nightly or supported Stable run")
    if re.fullmatch(r"[0-9a-f]{40}", source) is None:
        raise RuntimeError("Portable port CI packaging requires the exact Rust source revision")
    if stable:
        workflow = origin["workflow"]
        if (STABLE_VERSION_PATTERN.fullmatch(version) is None or workflow["repository"] != "emulebb/emulebb-rust"
                or workflow["workflowSha"] != source):
            raise RuntimeError("Portable Stable packaging requires a numbered version and the exact Rust release workflow")
    elif not matches_rust_nightly(version, source=source):
        raise RuntimeError("Portable Nightly packaging requires a version bound to the exact Rust source")
    workspace, output = resolve_required_workspace_roots()
    keys = ("EMULEBB_RUST_REPO", "EMULEBB_TOOLING_REPO", "MINIUPNP_ROOT", "PCPNATPMP_ROOT")
    missing = [key for key in keys if not os.environ.get(key)]
    if missing:
        raise RuntimeError(f"Portable port CI packaging requires inherited values: {', '.join(missing)}")
    rust, tooling, miniupnp, pcpnatpmp = (Path(os.environ[key]).resolve() for key in keys)
    if any(not path.is_dir() or not path.is_relative_to(workspace) for path in (rust, tooling, miniupnp, pcpnatpmp)):
        raise RuntimeError("Portable port CI sources must be existing checkouts inside the workspace")
    layout = replace(build_ci_layout(output_root=output), emule_workspace_root=workspace,
                     emulebb_rust_repo_root=rust, tooling_repo_root=tooling)
    return WorkspaceOptions(workspace_root=workspace, output_root=output, workspace_name="ci"), layout


@main.command("package-rust-linux-port-ci")
@click.option("--target", type=click.Choice(tuple(GNU_LINUX_PACKAGE_PORTS)), required=True)
@click.option("--release-version", required=True)
@click.option("--expected-source-sha", required=True)
@click.option("--artifact-dir", type=click.Path(path_type=Path, file_okay=False), required=True)
def package_rust_linux_port_ci(*, target: str, release_version: str, expected_source_sha: str,
                              artifact_dir: Path) -> None:
    """Build a GNU portable candidate on a minimal GitHub Actions checkout."""
    from .linux_port_preflight import package_linux_port

    try:
        options, layout = _portable_port_ci_layout(release_version, expected_source_sha)
        path = _locked("package Rust Linux port CI", lambda **kwargs: package_linux_port(
            kwargs["layout"], target=target, version=release_version, expected_source_sha=expected_source_sha,
            destination=artifact_dir,
        ))(workspace_options=options, layout=layout)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(path)


@main.command("package-rust-freebsd-port")
@_common_options
@click.option("--architecture", type=click.Choice(tuple(FREEBSD_PORTS)), required=True)
@click.option("--release-version", required=True)
@click.option("--expected-source-sha", required=True)
@click.option("--artifact-dir", type=click.Path(path_type=Path, file_okay=False), required=True)
def package_rust_freebsd_port(*, architecture: str, release_version: str, expected_source_sha: str,
                             artifact_dir: Path, workspace_options: WorkspaceOptions, layout) -> None:
    """Build an exact FreeBSD portable archive on a Linux host."""
    from .freebsd_portable import build_freebsd_port

    try:
        path = _locked("package Rust FreeBSD port", lambda **kwargs: build_freebsd_port(
            kwargs["layout"], architecture=architecture, version=release_version,
            expected_source_sha=expected_source_sha, destination=artifact_dir,
        ))(workspace_options=workspace_options, layout=layout)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(path)


@main.command("package-rust-freebsd-port-ci")
@click.option("--architecture", type=click.Choice(tuple(FREEBSD_PORTS)), required=True)
@click.option("--release-version", required=True)
@click.option("--expected-source-sha", required=True)
@click.option("--artifact-dir", type=click.Path(path_type=Path, file_okay=False), required=True)
def package_rust_freebsd_port_ci(*, architecture: str, release_version: str, expected_source_sha: str,
                                artifact_dir: Path) -> None:
    """Build a FreeBSD portable candidate on a minimal GitHub Actions checkout."""
    from .freebsd_portable import build_freebsd_port

    try:
        options, layout = _portable_port_ci_layout(release_version, expected_source_sha)
        path = _locked("package Rust FreeBSD port CI", lambda **kwargs: build_freebsd_port(
            kwargs["layout"], architecture=architecture, version=release_version,
            expected_source_sha=expected_source_sha, destination=artifact_dir,
        ))(workspace_options=options, layout=layout)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(path)


def _freebsd_native_input_options(function: F) -> F:
    options = [
        click.option("--architecture", type=click.Choice(tuple(FREEBSD_PORTS)), required=True),
        click.option("--release-version", "version", required=True),
        click.option("--channel", type=click.Choice(("development", "nightly", "stable")), required=True),
        click.option("--expected-source-sha", required=True),
        click.option("--archive", type=click.Path(path_type=Path, dir_okay=False, exists=True), required=True),
        click.option("--archive-manifest-sha256", "expected_manifest_sha256", required=True),
    ]
    for option in reversed(options):
        function = option(function)
    return function


def _local_openbsd_options(function: F) -> F:
    function = click.option("--toolchain-iso", type=click.Path(path_type=Path, dir_okay=False), required=True)(function)
    function = click.option("--prepared-dir", type=click.Path(path_type=Path, file_okay=False), required=True)(function)
    for name in ("builder-sha", "rust-sha", "harness-sha"):
        function = click.option(f"--{name}", required=True)(function)
    return _common_options(function)


_PINNED_OPENBSD_FILE = (click.Path(path_type=Path, dir_okay=False, exists=True), str)


@main.command("prepare-rust-openbsd-arm64-local")
@_local_openbsd_options
@click.option("--tooling-repo", type=click.Path(path_type=Path, file_okay=False, exists=True), required=True)
@click.option("--toolchain-inputs", type=_PINNED_OPENBSD_FILE, required=True)
def prepare_rust_openbsd_arm64_local(*, workspace_options: WorkspaceOptions, layout, **arguments: Any) -> None:
    """Stage exact source and sealed OpenBSD ARM64 media without starting a guest."""
    from .openbsd_local import prepare_local_openbsd

    _locked("prepare local OpenBSD ARM64", lambda **_: prepare_local_openbsd(layout, **arguments))(
        workspace_options=workspace_options, layout=layout,
    )


@main.command("qualify-rust-openbsd-arm64-local")
@_local_openbsd_options
@click.option("--prepared-sha", required=True)
@click.option("--installed", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--qemu", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--qemu-img", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--firmware-code", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--firmware-vars", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--package-cpus", type=click.IntRange(3, 8), required=True)
@click.option("--report-dir", type=click.Path(path_type=Path, file_okay=False), required=True)
def qualify_rust_openbsd_arm64_local(*, workspace_options: WorkspaceOptions, layout, **arguments: Any) -> None:
    """Qualify the prepared source in an installed OpenBSD ARM64 guest locally."""
    from .openbsd_local import qualify_local_openbsd

    _locked("qualify local OpenBSD ARM64", lambda **_: qualify_local_openbsd(layout, **arguments))(
        workspace_options=workspace_options, layout=layout,
    )


@main.command("replay-rust-openbsd-arm64-local")
@_local_openbsd_options
@click.option("--prepared-sha", required=True)
@click.option("--toolchain-inputs", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--build-validation", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--package-manifest-sha", required=True)
@click.option("--installed", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--qemu", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--qemu-img", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--firmware-code", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--firmware-vars", type=_PINNED_OPENBSD_FILE, required=True)
@click.option("--report-dir", type=click.Path(path_type=Path, file_okay=False), required=True)
def replay_rust_openbsd_arm64_local(*, workspace_options: WorkspaceOptions, layout, **arguments: Any) -> None:
    """Smoke the exact retained OpenBSD ARM64 package in a fresh installed-disk overlay."""
    from .openbsd_local import replay_local_openbsd

    _locked("replay local OpenBSD ARM64", lambda **_: replay_local_openbsd(layout, **arguments))(
        workspace_options=workspace_options, layout=layout,
    )


def _run_freebsd_native_operation(name: str, operation: Callable[..., Path], **arguments: Any) -> None:
    try:
        root, output = resolve_required_workspace_roots()
        options = WorkspaceOptions(workspace_root=root, output_root=output, workspace_name="ci")
        layout = replace(build_ci_layout(output_root=output), emule_workspace_root=root)
        path = _locked(name, lambda **_: operation(output_root=output, **arguments))(
            workspace_options=options, layout=layout,
        )
    except (OSError, ValueError, RuntimeError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(path)


@main.command("package-rust-freebsd-native")
@_freebsd_native_input_options
@click.option("--pkg-tool", type=click.Path(path_type=Path, dir_okay=False, exists=True), required=True)
@click.option("--pkg-tool-sha256", required=True)
@click.option("--artifact-dir", "destination", type=click.Path(path_type=Path, file_okay=False), required=True)
def package_rust_freebsd_native(*, pkg_tool: Path, pkg_tool_sha256: str, **arguments: Any) -> None:
    """Convert an exact portable archive into a native FreeBSD package on the matching guest."""
    from .freebsd_native import build_freebsd_native

    _run_freebsd_native_operation("package Rust FreeBSD native", build_freebsd_native,
                                  pkg=pkg_tool, pkg_sha256=pkg_tool_sha256, **arguments)


@main.command("check-rust-freebsd-catalog")
@click.option("--architecture", type=click.Choice(["arm64", "x64"]), required=True)
@click.option("--stage-dir", type=click.Path(path_type=Path, file_okay=False),
              help="Retain the verified catalogue and packages for offline boot input preparation.")
def check_rust_freebsd_catalog(architecture: str, stage_dir: Path | None) -> None:
    """Verify the signed catalogue and the exact selected FreeBSD packages."""
    from .freebsd_arm64_diagnostic import check_catalog

    try:
        receipt = check_catalog(architecture=architecture, stage_dir=stage_dir)
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(json.dumps(receipt, indent=2))


@main.command("stage-rust-freebsd-native")
@_freebsd_native_input_options
@click.option("--stage-dir", "destination", type=click.Path(path_type=Path, file_okay=False), required=True)
def stage_rust_freebsd_native(**arguments: Any) -> None:
    """Stage verified package files and metadata for pkg create on FreeBSD."""
    from .freebsd_native import stage_freebsd_native

    _run_freebsd_native_operation("stage Rust FreeBSD native", stage_freebsd_native, **arguments)


@main.command("admit-rust-freebsd-native")
@click.option("--stage-manifest", type=click.Path(path_type=Path, dir_okay=False, exists=True), required=True)
@click.option("--stage-sha256", "expected_stage_sha256", required=True)
@click.option("--package", type=click.Path(path_type=Path, dir_okay=False, exists=True), required=True)
@click.option("--guest-receipt", type=click.Path(path_type=Path, dir_okay=False, exists=True), required=True)
@click.option("--guest-receipt-sha256", "expected_receipt_sha256", required=True)
@click.option("--pkg-tool-sha256", "expected_pkg_tool_sha256", required=True)
@click.option("--artifact-dir", "destination", type=click.Path(path_type=Path, file_okay=False), required=True)
def admit_rust_freebsd_native(**arguments: Any) -> None:
    """Verify the guest-built pkg bytes and bind them to the original host stage."""
    from .freebsd_native import admit_freebsd_native

    _run_freebsd_native_operation("admit Rust FreeBSD native", admit_freebsd_native, **arguments)


@main.command("package-emulebb-rust-linux")
@_common_options
@click.option("--libc", type=click.Choice(["gnu", "musl"]), required=True)
@click.option("--architecture", type=click.Choice(["amd64", "arm64"]), required=True)
@click.option("--webui-dist", type=click.Path(path_type=Path))
@click.option("--release-version")
@click.option("--release-channel", type=click.Choice(["nightly"]),
              help="Build a source-bound local musl release artifact with --test-scope full.")
@click.option("--smoke", is_flag=True, help="Run the shared non-root runtime and local-transfer gate.")
@click.option("--persistence-qualification", is_flag=True,
              help="Build a local GNU amd64 archive for persistence-policy comparisons.")
@click.option("--test-scope", type=click.Choice(["portable", "full"]), default="portable", show_default=True,
              help="Full compiles every test; native CPUs execute the workspace, cross CPUs execute portable libraries.")
def package_emulebb_rust_linux(*, libc: str, architecture: str, webui_dist: Path | None,
                              release_version: str | None, release_channel: str | None, smoke: bool, test_scope: str,
                              persistence_qualification: bool, workspace_options: WorkspaceOptions, layout) -> None:
    """Build a verified native GNU/musl archive through Linux/WSL Docker."""
    from .linux_containers import build_linux_artifacts

    def package(**kwargs: Any) -> None:
        build_linux_artifacts(kwargs["layout"], libc=libc, architecture=architecture,
                              webui_dist=webui_dist, release_version=release_version, smoke=smoke,
                              test_scope=test_scope, release_channel=release_channel,
                              persistence_qualification=persistence_qualification)

    _locked("package emulebb-rust linux", package)(workspace_options=workspace_options, layout=layout)


@main.command("package-emulebb-rust-linux-ci")
@click.option("--use-ci-image-mirrors", is_flag=True, help="Use verified exact-digest Build mirrors; never fall back to upstream.")
@click.option("--libc", type=click.Choice(["gnu", "musl"]), required=True)
@click.option("--architecture", type=click.Choice(["amd64", "arm64"]), required=True)
@click.option("--webui-dist", type=click.Path(path_type=Path))
@click.option("--release-version")
@click.option("--persistence-qualification", is_flag=True, help="Build the private GNU/AMD64 resource-test archive.")
@click.option("--smoke", is_flag=True)
@click.option("--smoke-report-path", type=click.Path(path_type=Path),
              help="Retain the passed lifecycle receipt at this new path below the output root.")
@click.option("--test-scope", type=click.Choice(["portable", "full"]), default="portable", show_default=True)
def package_emulebb_rust_linux_ci(*, libc: str, architecture: str, webui_dist: Path | None,
                                 release_version: str | None, smoke: bool, smoke_report_path: Path | None,
                                 test_scope: str, use_ci_image_mirrors: bool = False,
                                 persistence_qualification: bool = False) -> None:
    """Use the local Linux container recipe on a minimal native CI checkout."""
    from .linux_containers import build_linux_artifacts, prepare_ci_smoke_runtime, smoke_linux_archive
    from .release import _emulebb_rust_artifact_origin
    if _emulebb_rust_artifact_origin()["origin"] != "github-actions":
        raise click.ClickException("CI Linux packaging requires GitHub Actions; use package-emulebb-rust-linux locally")
    if persistence_qualification:
        if (libc, architecture, test_scope) != ("gnu", "amd64", "portable") or any(
            (release_version, smoke, use_ci_image_mirrors)
        ):
            raise click.ClickException("Persistence qualification requires GNU/AMD64 portable qualification inputs")
    elif release_version is None:
        raise click.ClickException("--release-version is required for CI release packaging")
    if smoke_report_path is not None and not smoke:
        raise click.ClickException("--smoke-report-path requires --smoke")
    required = [WORKSPACE_OUTPUT_ROOT_ENV, "EMULEBB_RUST_REPO", "EMULEBB_TOOLING_REPO", "MINIUPNP_ROOT", "PCPNATPMP_ROOT"]
    if smoke:
        required.append("EMULEBB_BUILD_TESTS_REPO")
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        raise click.ClickException(f"Linux packaging requires inherited values: {', '.join(missing)}")
    layout = replace(build_ci_layout(output_root=Path(os.environ[WORKSPACE_OUTPUT_ROOT_ENV])),
                     emulebb_rust_repo_root=Path(os.environ["EMULEBB_RUST_REPO"]).resolve(),
                     tooling_repo_root=Path(os.environ["EMULEBB_TOOLING_REPO"]).resolve())
    if smoke:
        layout = replace(layout, tests_repo_root=Path(os.environ["EMULEBB_BUILD_TESTS_REPO"]).resolve())
    report_target = None
    if smoke_report_path is not None:
        report_target = smoke_report_path.resolve()
        if (smoke_report_path.is_symlink() or report_target.exists()
                or not report_target.is_relative_to(layout.output_root)):
            raise click.ClickException("Smoke report requires a new regular path below the inherited output root")
    try:
        options = WorkspaceOptions(workspace_root=layout.emule_workspace_root, output_root=layout.output_root,
                                   workspace_name="ci")

        def package(*, layout, workspace_options):
            runtime = (prepare_ci_smoke_runtime(libc=libc, architecture=architecture)
                       if smoke and use_ci_image_mirrors else None)
            archive = build_linux_artifacts(
                layout, libc=libc, architecture=architecture, webui_dist=webui_dist,
                release_version=release_version, smoke=False, test_scope=test_scope,
                **({"persistence_qualification": True} if persistence_qualification else {}),
                **({"use_ci_image_mirrors": True} if use_ci_image_mirrors else {}))
            return archive, runtime

        archive, runtime = _locked("package emulebb-rust linux ci", package)(workspace_options=options, layout=layout)
        if smoke:
            receipt = smoke_linux_archive(layout, archive=archive, libc=libc, architecture=architecture,
                                          **({"use_ci_image_mirrors": True, "prepared_runtime": runtime}
                                             if use_ci_image_mirrors else {}))
            if report_target is not None:
                if receipt.is_symlink() or not receipt.is_file() or not receipt.resolve().is_relative_to(layout.output_root):
                    raise click.ClickException("Lifecycle receipt must be a regular file below the output root")
                report_target.parent.mkdir(parents=True, exist_ok=True)
                # WHY: CI needs one explicit artifact path, not a guess at a
                # UUID report directory. Exclusive creation preserves an older
                # receipt if another producer races this retention step.
                with receipt.open("rb") as source, report_target.open("xb") as destination:
                    shutil.copyfileobj(source, destination)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc


@main.command("linux-containers")
@_common_options
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
@click.option("--setup-arm64", is_flag=True, help="Register pinned ARM64 QEMU in the Docker host.")
@click.option("--resource-budget", is_flag=True, help="Verify the scale campaign's 512 MiB/one-CPU kernel budget in an owned probe.")
def linux_containers(*, wsl_distro: str, setup_arm64: bool, resource_budget: bool, workspace_options: WorkspaceOptions, layout) -> None:
    """Verify local WSL/Linux Docker and actual ARM64 execution."""
    from .linux_containers import LinuxDocker, verify_resource_budget

    def verify(**kwargs: Any) -> None:
        with LinuxDocker(wsl_distro) as docker:
            docker.preflight(kwargs["layout"].output_root, setup_arm64=setup_arm64)
            if resource_budget:
                verify_resource_budget(kwargs["layout"], docker)

    _locked("linux containers", verify)(workspace_options=workspace_options, layout=layout)


@test.command("rust-armv7-resource")
@click.option("--archive", type=click.Path(exists=True, dir_okay=False, path_type=Path), required=True)
@click.option("--archive-sha256", required=True)
@click.option("--manifest-sha256", required=True)
@click.option("--inputs", type=click.Path(exists=True, dir_okay=False, path_type=Path), required=True)
@click.option("--inputs-sha256", required=True)
@click.option("--preflight", is_flag=True, help="Seal and verify the guest inputs without booting.")
@_common_options
def test_rust_armv7_resource(*, workspace_options, layout, **selection) -> None:
    """Exercise a local ARMv7 development package under one CPU and 256 MiB."""
    from .test_runs import invoke_rust_armv7_resource

    _locked("test rust-armv7-resource", lambda **kwargs: invoke_rust_armv7_resource(
        kwargs["layout"], **selection))(workspace_options=workspace_options, layout=layout)

@test.command("rust-library-container")
@_common_options
@click.option("--archive", type=click.Path(path_type=Path), required=True)
@click.option("--verify-warm-reuse", is_flag=True, help="Require an extra reload proving catalog reuse and bounded staging.")
@click.option("--library-files", type=click.Choice(["50000", "100000"]), help="Default without a profile is 100000.")
@click.option("--resource-profile", type=click.Choice(["regression-256", "advisory-128"]))
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
@click.option("--persistence-policy", type=click.Choice(["adaptive", "fixed", "scaled-bytes", "candidate-eight"]))
@click.option("--larger-host", is_flag=True, help="Use 4 GiB and eight CPUs for a persistence comparison.")
def test_rust_library_container(*, archive: Path, library_files: str | None, resource_profile: str | None, wsl_distro: str,
                               persistence_policy: str | None, larger_host: bool, verify_warm_reuse: bool,
                               workspace_options: WorkspaceOptions, layout) -> None:
    """Qualify a full library tier or run a small local resource profile."""
    from .linux_containers import run_library_resource_campaign

    if resource_profile is not None and (library_files is not None or persistence_policy is not None or larger_host):
        raise click.ClickException("--resource-profile selects its own capacity and cannot use a persistence override.")
    _locked("test Rust library container", lambda **kwargs: run_library_resource_campaign(
        kwargs["layout"], archive=archive, library_files=int(library_files or "100000"), wsl_distro=wsl_distro,
        persistence_policy=persistence_policy, larger_host=larger_host, resource_profile=resource_profile,
        verify_warm_reuse=verify_warm_reuse))(
            workspace_options=workspace_options, layout=layout)


@test.command("rust-library-container-ci")
@click.option("--archive", type=click.Path(path_type=Path), required=True)
@click.option("--library-files", type=click.Choice(["50000", "100000"]))
@click.option("--persistence-policy", type=click.Choice(["adaptive", "fixed"]))
@click.option("--resource-profile", type=click.Choice(["regression-256"]))
def test_rust_library_container_ci(*, archive: Path, library_files: str | None, persistence_policy: str | None,
                                   resource_profile: str | None) -> None:
    """Run the one-CPU persistence comparison or the native ARM64 regression."""
    from .linux_containers import run_library_resource_campaign
    from .release import _emulebb_rust_artifact_origin

    if _emulebb_rust_artifact_origin()["origin"] != "github-actions" or sys.platform != "linux":
        raise click.ClickException("Hosted resource qualification requires GitHub Actions on Linux")
    if resource_profile is None and (library_files is None or persistence_policy is None):
        raise click.UsageError("Select --resource-profile or both --library-files and --persistence-policy")
    if resource_profile is not None and (library_files is not None or persistence_policy is not None):
        raise click.UsageError("--resource-profile has a fixed capacity and takes no persistence override")
    workspace, output = resolve_required_workspace_roots()
    checkout_keys = ("EMULEBB_RUST_REPO", "EMULEBB_TOOLING_REPO", "EMULEBB_BUILD_TESTS_REPO")
    if any(not os.environ.get(key) for key in checkout_keys):
        raise click.ClickException("Hosted resource qualification requires explicit Rust, Tooling and Harness checkouts")
    rust, tooling, harness = (Path(os.environ[key]).resolve() for key in checkout_keys)
    layout = replace(build_ci_layout(output_root=output), emule_workspace_root=workspace,
                     emulebb_rust_repo_root=rust, tooling_repo_root=tooling, tests_repo_root=harness)
    options = WorkspaceOptions(workspace_root=workspace, output_root=output, workspace_name="ci")
    capacity = {"resource_profile": resource_profile} if resource_profile is not None else {
        "library_files": int(library_files), "persistence_policy": persistence_policy,
    }
    _locked("test Rust library container ci", lambda **kwargs: run_library_resource_campaign(
        kwargs["layout"], archive=archive, hosted=True, **capacity))(workspace_options=options, layout=layout)


@test.command("rust-library-heap-profile")
@_common_options
@click.option("--archive", type=click.Path(path_type=Path), required=True)
@click.option("--receipt", type=click.Path(path_type=Path), required=True)
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
def test_rust_library_heap_profile(*, archive: Path, receipt: Path, wsl_distro: str,
                                   workspace_options: WorkspaceOptions, layout) -> None:
    """Profile a copied retained library at 1 GiB; never qualify the workload."""
    from .linux_containers import run_library_heap_profile
    _locked("test Rust library heap profile", lambda **kwargs: run_library_heap_profile(
        kwargs["layout"], archive=archive, receipt=receipt, wsl_distro=wsl_distro))(
            workspace_options=workspace_options, layout=layout)


@main.command("cleanup-rust-library-container")
@_common_options
@click.option("--receipt", type=click.Path(path_type=Path), required=True)
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
def cleanup_rust_library_container(*, receipt: Path, wsl_distro: str,
                                  workspace_options: WorkspaceOptions, layout) -> None:
    """Remove only the unused labelled native volume belonging to a campaign receipt."""
    from .linux_containers import remove_library_campaign_volume

    _locked("cleanup Rust library container", lambda **kwargs: remove_library_campaign_volume(
        kwargs["layout"], receipt=receipt, wsl_distro=wsl_distro))(
            workspace_options=workspace_options, layout=layout)


@main.command("verify-linux-profile-scratch")
@_common_options
def verify_linux_profile_scratch(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Prove native GNU/AMD64 profile permissions and alias isolation only."""
    from .linux_containers import verify_linux_profile_scratch as verify

    _locked("verify Linux profile scratch", lambda **kwargs: verify(kwargs["layout"]))(
        workspace_options=workspace_options, layout=layout)


@main.command("validate-emulebb-rust-image")
@_common_options
@click.option("--archive", type=click.Path(path_type=Path), required=True)
@click.option("--image", required=True)
@click.option("--architecture", "architectures", type=click.Choice(["amd64", "arm64"]), multiple=True,
              default=("amd64", "arm64"), show_default=True)
@click.option("--security-dir", type=click.Path(path_type=Path))
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
def validate_emulebb_rust_image(*, archive: Path, image: str, architectures: tuple[str, ...], security_dir: Path | None,
                                wsl_distro: str, workspace_options: WorkspaceOptions, layout) -> None:
    """Run fresh image lifecycle, SBOM and fixable HIGH/CRITICAL CVE gates."""
    from .image_security import validate_image

    def validate(**kwargs: Any) -> None:
        report = validate_image(kwargs["layout"], archive=archive, image=image, architectures=architectures,
                                security_dir=security_dir, wsl_distro=wsl_distro)
        print(f"Image validation passed: {report}")

    _locked("validate emulebb-rust image", validate)(workspace_options=workspace_options, layout=layout)


@main.command("scan-emulebb-rust-image-child")
@_common_options
@click.option("--archive", type=click.Path(path_type=Path, exists=True, dir_okay=False), required=True)
@click.option("--image", required=True, help="Exact image already loaded in local Docker.")
@click.option("--architecture", type=click.Choice(["amd64", "arm64"]), required=True)
@click.option("--source-sha", required=True)
@click.option("--archive-sha256", required=True)
@click.option("--index-digest", required=True)
@click.option("--child-digest", required=True)
@click.option("--security-dir", type=click.Path(path_type=Path))
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
def scan_emulebb_rust_image_child(*, archive: Path, image: str, architecture: str, source_sha: str,
                                 archive_sha256: str, index_digest: str, child_digest: str, security_dir: Path | None,
                                 wsl_distro: str, workspace_options: WorkspaceOptions, layout) -> None:
    """Scan one verified OCI child for local SBOM and vulnerability evidence."""
    from .image_security import StaticScanPins, validate_image

    def scan(**kwargs: Any) -> None:
        report = validate_image(kwargs["layout"], archive=archive, image=image, architectures=(architecture,),
                                security_dir=security_dir, wsl_distro=wsl_distro,
                                static_pins=StaticScanPins(source_sha, archive_sha256, index_digest, child_digest))
        print(f"Static image scan passed: {report}")

    _locked("scan emulebb-rust OCI child", scan)(workspace_options=workspace_options, layout=layout)


@main.command("smoke-emulebb-rust-image")
@_common_options
@click.option("--archive", type=click.Path(path_type=Path), required=True)
@click.option("--image", required=True)
@click.option("--architecture", "architectures", type=click.Choice(["amd64", "arm64"]), multiple=True,
              default=("amd64", "arm64"), show_default=True)
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
@click.option("--require-daemon-shutdown-completion", is_flag=True,
              help="Require daemon SIGTERM, completed teardown and exit zero in the image smoke receipt.")
@click.option("--verify-profile-ownership", is_flag=True,
              help="Verify the Debian template, database and profile lease. Select one native --architecture.")
@click.option("--verify-startup-retry", is_flag=True,
              help="Verify repeated invalid settings rejection and s6 recovery without restarting the container.")
@click.option("--expected-channel", type=click.Choice(["development", "candidate", "beta", "nightly", "stable"]),
              help="Verify the channel and exact source revision reported by the running daemon.")
@click.option("--controlled-gluetun-lease", is_flag=True,
              help="Exercise a local single-platform Debian development image through isolated OpenVPN port changes.")
@click.option("--controlled-gluetun-nat-pmp", is_flag=True,
              help="Verify private shared-port NAT-PMP grants and renewals across isolated OpenVPN reconnects.")
@click.option("--controlled-gluetun-shared", type=click.Choice(["ipv4", "kad-index"]),
              help="Use local helpers to exercise either private shared-exit transfers or Kad index replay.")
def smoke_emulebb_rust_image(*, archive: Path, image: str, architectures: tuple[str, ...], wsl_distro: str,
                             require_daemon_shutdown_completion: bool, verify_startup_retry: bool,
                             verify_profile_ownership: bool, expected_channel: str | None,
                             controlled_gluetun_lease: bool, controlled_gluetun_nat_pmp: bool,
                             controlled_gluetun_shared: str | None,
                             workspace_options: WorkspaceOptions, layout) -> None:
    """Validate a source-verified OCI archive through Linux/WSL Docker."""
    from .rust_images import smoke_image

    def smoke(**kwargs: Any) -> None:
        report = smoke_image(kwargs["layout"], archive=archive, image=image,
                             architectures=architectures, wsl_distro=wsl_distro,
                             expected_channel=expected_channel,
                             require_daemon_shutdown_completion=require_daemon_shutdown_completion,
                             verify_startup_retry=verify_startup_retry,
                             verify_profile_ownership=verify_profile_ownership,
                             controlled_gluetun_lease=controlled_gluetun_lease,
                             controlled_gluetun_nat_pmp=controlled_gluetun_nat_pmp,
                             controlled_gluetun_shared=controlled_gluetun_shared)
        print(f"Image smoke passed: {report}")

    _locked("smoke emulebb-rust image", smoke)(workspace_options=workspace_options, layout=layout)


@main.command("package-emulebb-rust-image-local")
@_common_options
@click.option("--variant", type=click.Choice(["debian", "alpine"]), default="debian", show_default=True)
@click.option("--release-version", required=True)
@click.option("--assets-dir", type=click.Path(path_type=Path))
@click.option("--image")
@click.option("--wsl-distro", default="Ubuntu", show_default=True)
@click.option("--architecture", "architectures", type=click.Choice(["amd64", "arm64"]), multiple=True,
              default=("amd64", "arm64"), show_default=True)
def package_emulebb_rust_image_local(
    *,
    variant: str,
    release_version: str,
    assets_dir: Path | None,
    image: str | None,
    wsl_distro: str,
    architectures: tuple[str, ...],
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build a verified multiarch OCI archive using Linux/WSL Docker."""

    selected_image = image or f"local/emulebb-rust:{release_version}-{variant}"

    def build_local_image(**kwargs: Any) -> None:
        from .rust_images import collect_linux_packages

        selected_assets = assets_dir or collect_linux_packages(kwargs["layout"], version=release_version,
                                                               architectures=architectures, variant=variant)
        built = build_emulebb_rust_image_local(
            rust_root=kwargs["layout"].emulebb_rust_repo_root,
            output_root=kwargs["layout"].output_root,
            assets_dir=selected_assets,
            version=release_version,
            image=selected_image,
            wsl_distro=wsl_distro,
            architectures=architectures,
            variant=variant,
        )
        print(f"Local Rust image archived: {built}")

    _locked("package emulebb-rust image local", build_local_image)(
        workspace_options=workspace_options,
        layout=layout,
    )


@main.command("package-emulebb-rust-ci")
@click.option("--prepared-image-receipt", type=click.Path(path_type=Path, exists=True, dir_okay=False), default=None, hidden=True)
@_rust_package_version
@click.option("--clean", is_flag=True, help="Clean selected Rust build/staging outputs before building.")
@click.option("--target-os", type=click.Choice(["windows", "linux", "macos"]), required=True)
@click.option("--platform", type=click.Choice(["x64", "ARM64", "x86"]), required=True)
def package_emulebb_rust_ci(*, release_version: str | None, clean: bool, target_os: str, platform: str,
                           prepared_image_receipt: Path | None = None) -> None:
    """Build Rust assets from fork checkouts on a clean native CI runner."""

    if platform == "x86" and target_os != "windows":
        raise click.ClickException("--platform x86 requires --target-os windows.")
    output_root_value = os.environ.get(WORKSPACE_OUTPUT_ROOT_ENV, "").strip()
    rust_repo_value = os.environ.get("EMULEBB_RUST_REPO", "").strip()
    tooling_repo_value = os.environ.get("EMULEBB_TOOLING_REPO", "").strip()
    missing = [
        name
        for name, value in (
            (WORKSPACE_OUTPUT_ROOT_ENV, output_root_value),
            ("EMULEBB_RUST_REPO", rust_repo_value),
            ("EMULEBB_TOOLING_REPO", tooling_repo_value),
        )
        if not value
    ]
    if missing:
        raise click.ClickException(f"CI Rust packaging requires: {', '.join(missing)}.")

    layout = replace(
        build_ci_layout(output_root=Path(output_root_value)),
        emulebb_rust_repo_root=Path(rust_repo_value).resolve(),
        tooling_repo_root=Path(tooling_repo_value).resolve(),
    )
    options = WorkspaceOptions(
        workspace_root=layout.emule_workspace_root,
        output_root=layout.output_root,
        workspace_name="ci",
        configuration="Release",
        platform=platform,
    )
    if prepared_image_receipt:
        from .prepared_native_ci import load_environment, seed_runtime
        if target_os != "linux" or os.environ.get("GITHUB_ACTIONS") != "true":
            raise click.ClickException("Prepared image evidence belongs only to hosted native Linux packages")
        environment = load_environment(prepared_image_receipt, layout.output_root)
        architecture = "amd64" if platform == "x64" else "arm64"
        if environment.get("runtimeProbe", {}).get("architecture") != architecture:
            raise click.ClickException("Prepared package evidence has the wrong native CPU")
        seed_runtime(layout.output_root, "x86_64" if platform == "x64" else "aarch64")
    _locked("package emulebb-rust native ci", _package_selected_rust)(
        workspace_options=options, layout=layout, release_version=release_version,
        clean=clean, target_os=target_os, prepared_image_receipt=prepared_image_receipt,
    )


@main.command("package-emulebb-rust-prepared-ci")
@click.option("--image", required=True)
@click.option("--release-version", required=True)
@click.option("--platform", type=click.Choice(["x64", "ARM64"]), required=True)
def package_emulebb_rust_prepared_ci(image, release_version, platform):
    """Run the unchanged native Linux package pipeline in the verified CI image."""
    from .prepared_native_ci import package
    try:
        print(f"Prepared native package evidence: {package(image=image, release_version=release_version, target_platform=platform)}")
    except Exception as error:
        raise click.ClickException(str(error)) from error


@main.command("package-rust-native-nas-ci")
@click.option("--architecture", type=click.Choice(("x64", "arm64")), required=True)
@click.option("--release-version", required=True)
@click.option("--package-revision", type=click.IntRange(1), required=True)
@click.option("--expected-source-sha", required=True)
@click.option("--archive", type=click.Path(path_type=Path, dir_okay=False, exists=True), required=True)
@click.option("--archive-manifest-sha256", required=True)
@click.option("--rust-repo", type=click.Path(path_type=Path, file_okay=False, exists=True), required=True)
@click.option("--qdk-repo", type=click.Path(path_type=Path, file_okay=False, exists=True), required=True)
@click.option("--artifact-dir", type=click.Path(path_type=Path, file_okay=False), required=True)
def package_rust_native_nas_ci(*, architecture: str, release_version: str, package_revision: int,
                              expected_source_sha: str, archive: Path, archive_manifest_sha256: str,
                              rust_repo: Path, qdk_repo: Path, artifact_dir: Path) -> None:
    """Produce both native NAS packages and static receipts for one exact archive."""
    from .native_nas_candidate import package_native_nas_assets

    try:
        _, output = resolve_required_workspace_roots()
        path = package_native_nas_assets(
            archive=archive, manifest_sha256=archive_manifest_sha256, version=release_version,
            architecture=architecture, source_sha=expected_source_sha, rust_repo=rust_repo,
            qdk_repo=qdk_repo, package_revision=package_revision, output_root=output, destination=artifact_dir,
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(path)


@main.command("assemble-emulebb-rust-release-ci")
@click.option("--release-version", required=True)
@click.option("--assets-dir", type=click.Path(path_type=Path), required=True)
@click.option("--platform-profile", type=click.Choice(["full", "windows-linux"]), default="full", show_default=True)
@click.option("--channel", type=click.Choice(["beta", "candidate", "nightly", "stable"]))
def assemble_emulebb_rust_release_ci(*, release_version: str, assets_dir: Path,
                                    platform_profile: str, channel: str | None) -> None:
    """Verify native/musl packages and checksum all assembled public evidence."""

    output_root_value = os.environ.get(WORKSPACE_OUTPUT_ROOT_ENV, "").strip()
    if not output_root_value:
        raise click.ClickException(f"{WORKSPACE_OUTPUT_ROOT_ENV} must be inherited for release assembly.")
    output_root = Path(output_root_value).resolve()
    assets_dir = assets_dir.resolve()
    if not assets_dir.is_relative_to(output_root):
        raise click.ClickException("Rust release assets must be under the inherited output root.")
    try:
        sums = assemble_emulebb_rust_release_assets(assets_dir, release_version,
                                                   platform_profile=platform_profile, channel=channel)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    print(f"Rust release checksums: {sums}")


@main.command("check-rust-rest-inputs")
@_common_options
@click.option("--rust-sha", required=True, help="Full outgoing Rust revision in the local Git object store.")
def check_rust_rest_inputs(*, rust_sha: str, workspace_options: WorkspaceOptions, layout) -> None:
    """Check the exact pinned REST inventory offline, without compiling the application."""
    from .local_release_inputs import check_rest_inputs

    try:
        evidence = check_rest_inputs(layout.emule_workspace_root, layout.output_root, rust_sha)
    except (KeyError, ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise click.ClickException(f"Pinned REST preflight failed: {error}") from error
    click.echo(json.dumps(evidence, sort_keys=True))


@main.command("check-rust-release-inputs")
@_common_options
@click.option("--rust-sha", required=True, help="Full proposed Rust commit SHA in the local Git object store.")
@click.option("--windows-x64", is_flag=True, help="Also build and render-smoke the exact local Windows candidate.")
@click.option("--windows-smoke", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Verify an existing local rendered Windows smoke report and its exact package.")
@click.option("--linux-native", is_flag=True, help="Build and smoke exact local GNU and musl packages on native Docker.")
@click.option("--linux-proof", multiple=True, type=(click.Path(path_type=Path, exists=True, dir_okay=False),
              click.Path(path_type=Path, exists=True, dir_okay=False)), metavar="ARCHIVE SMOKE",
              help="Verify retained local Linux archive and smoke evidence. Supply a GNU/musl pair.")
@click.option("--native-release-dir", type=click.Path(path_type=Path, exists=True, file_okay=False),
              help="Verify the full local native package inventory and its lifecycle reports.")
@click.option("--native-platform-dir", "native_platform_dirs", multiple=True,
              type=(str, click.Path(path_type=Path, exists=True, file_okay=False)), metavar="PLATFORM DIRECTORY",
              help="Verify a complete native inventory from separate managed per-platform directories.")
@click.option("--android-shell-dir", "android_shell_dirs", multiple=True,
              type=(click.Choice(["arm64-v8a", "x86_64"]), click.Path(path_type=Path, exists=True, file_okay=False)),
              metavar="ABI DIRECTORY", help="Verify one native Android archive and compile/ELF proof per ABI.")
@click.option("--oci-archive", "oci_archives", multiple=True,
              type=(click.Choice(["debian", "alpine"]), click.Path(path_type=Path, exists=True, dir_okay=False)),
              metavar="VARIANT ARCHIVE", help="Verify an exact OCI release archive against its native package inputs.")
@click.option("--oci-report", "oci_reports", multiple=True,
              type=(click.Choice(["debian", "alpine"]), click.Choice(["amd64", "arm64"]),
                    click.Path(path_type=Path, exists=True, dir_okay=False)), metavar="VARIANT CPU REPORT",
              help="Verify the native security and lifecycle evidence for one OCI variant and CPU.")
@click.option("--apk-manifest", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Admit an existing release-flavor Android APK manifest under managed output.")
@click.option("--apk-manifest-sha256", help="Independent staged APK manifest SHA-256.")
@click.option("--apk-sha256", help="Independent staged APK payload SHA-256.")
@click.option("--apk-version-code", type=click.IntRange(1, 2_100_000_000), help="Independent Android version code.")
@click.option("--apk-runtime-report", type=click.Path(path_type=Path, exists=True, dir_okay=False), multiple=True,
              help="Verify an owned local APK runtime report. Supply all seven Android API reports.")
@click.option("--local-prepared-image-receipt", "local_image", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Verify a prepared image built locally from the pinned proposed Builder commit.")
@click.option("--local-apk-signer-sha256", "local_apk_signer", help="Independently selected unpublished candidate certificate SHA-256.")
@click.option("--coordinated-refresh", nargs=3, metavar="BUILDER_SHA HARNESS_SHA IMAGE",
              help="Require independently selected provider revisions and prepared image in both release callers.")
@click.option("--plan-only", is_flag=True, help="List required local PR evidence without running checks.")
def check_rust_release_inputs(*, rust_sha: str, windows_x64: bool, windows_smoke: Path | None, linux_native: bool,
                              linux_proof: tuple[tuple[Path, Path], ...], native_release_dir: Path | None, plan_only: bool,
                              native_platform_dirs: tuple[tuple[str, Path], ...],
                              android_shell_dirs: tuple[tuple[str, Path], ...],
                              oci_archives: tuple[tuple[str, Path], ...], oci_reports: tuple[tuple[str, str, Path], ...],
                              apk_manifest: Path | None, apk_manifest_sha256: str | None,
                              apk_sha256: str | None, apk_version_code: int | None,
                              apk_runtime_report: tuple[Path, ...],
                              local_image: Path | None, local_apk_signer: str | None,
                              coordinated_refresh: tuple[str, str, str] | None,
                              workspace_options: WorkspaceOptions, layout) -> None:
    """Check the exact proposed Rust release inputs without starting a GitHub workflow."""
    from .local_release_inputs import (
        admit_local_apk, admit_windows_smoke, build_local_linux, check_inputs, plan_release_checks, qualify_windows,
        release_proposal_checkouts,
    )

    def windows_runner(report: Path, inputs: dict) -> dict:
        if windows_smoke is not None:
            return admit_windows_smoke(layout.emule_workspace_root, layout.output_root, report, inputs, rust_sha,
                                       windows_smoke)
        rust = layout.emulebb_rust_repo_root
        if rust is None:
            raise click.ClickException("Select a managed Rust source checkout for Windows qualification")
        return _locked("qualify local Windows Rust package", lambda **_: qualify_windows(
            layout.emule_workspace_root, layout.output_root, report, inputs,
            rust_sha, layout.workspace_name, rust,
        ))(workspace_options=workspace_options, layout=layout)

    def apk_runner(inputs: dict) -> dict:
        return admit_local_apk(layout.emule_workspace_root, layout.output_root, rust_sha, inputs,
                               manifest=apk_manifest, manifest_sha256=apk_manifest_sha256,
                               apk_sha256=apk_sha256, version_code=apk_version_code)

    def linux_runner(inputs: dict) -> tuple[tuple[Path, Path], ...]:
        rust = layout.emulebb_rust_repo_root
        if rust is None:
            raise click.ClickException("Select a managed Rust workstream for local Linux qualification")
        return _locked("exact local Linux release candidate", lambda **kwargs: build_local_linux(
            layout.emule_workspace_root, layout.output_root, inputs,
            rust_sha, layout.workspace_name, rust,
        ))(workspace_options=workspace_options, layout=layout)

    try:
        proposals = release_proposal_checkouts(layout)
        apk_options = (apk_manifest, apk_manifest_sha256, apk_sha256, apk_version_code)
        apk_requested = any(value is not None for value in apk_options)
        if apk_requested and any(value is None for value in apk_options):
            raise click.UsageError("Use --apk-manifest, --apk-manifest-sha256, --apk-sha256 and --apk-version-code together")
        if apk_runtime_report and not apk_requested:
            raise click.UsageError("Use --apk-runtime-report with the admission options for the same APK")
        if windows_x64 and windows_smoke is not None:
            raise click.UsageError("Use either --windows-x64 or --windows-smoke")
        if linux_native and linux_proof:
            raise click.UsageError("Use either --linux-native or --linux-proof")
        if native_release_dir is not None and native_platform_dirs:
            raise click.UsageError("Use either --native-release-dir or --native-platform-dir")
        if plan_only:
            if any((windows_x64, windows_smoke, linux_native, linux_proof, native_release_dir,
                    native_platform_dirs, android_shell_dirs, oci_archives, oci_reports, apk_requested, local_image,
                    local_apk_signer)):
                raise click.UsageError("Use --plan-only without requesting package qualification")
            plan = plan_release_checks(layout.emule_workspace_root, rust_sha, proposals=proposals,
                                       coordinated_refresh=coordinated_refresh)
            click.echo(json.dumps(plan, indent=2))
            return
        path = check_inputs(layout.emule_workspace_root, layout.output_root, rust_sha,
                            windows=windows_runner if windows_x64 or windows_smoke is not None else None,
                            linux=linux_proof,
                            linux_build=linux_runner if linux_native else None,
                            apk=apk_runner if apk_requested else None, apk_runtime=apk_runtime_report,
                            native_release_dir=native_release_dir, native_platform_dirs=native_platform_dirs,
                            android_shell_dirs=android_shell_dirs,
                            oci_archives=oci_archives, oci_reports=oci_reports,
                            policy=layout.tooling_repo_root / "docs/reference/DELIVERY-POLICY.md", proposals=proposals,
                            local_prepared_image=local_image, local_apk_signer=local_apk_signer,
                            coordinated_refresh=coordinated_refresh)
    except (click.ClickException, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        for note in getattr(error, "__notes__", ()):
            click.echo(note, err=True)
        if isinstance(error, click.ClickException):
            raise
        raise click.ClickException(str(error)) from error
    click.echo(path)


@main.command("verify-rust-release-inputs")
@_common_options
@click.option("--rust-sha", required=True)
@click.option("--receipt", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--coordinated-refresh", nargs=3, metavar="BUILDER_SHA HARNESS_SHA IMAGE",
              help="Require the same independently selected coordinated refresh in the receipt.")
@click.option("--require-windows-x64", is_flag=True)
@click.option("--require-android-apk-admission", is_flag=True)
@click.option("--for-pr", is_flag=True, help="Require exact static release inputs and current pushed batch revisions.")
@click.option("--require-full-candidate", is_flag=True, help="Require the complete planned local candidate evidence.")
def verify_rust_release_inputs(*, rust_sha: str, receipt: Path, require_windows_x64: bool, require_android_apk_admission: bool,
                               for_pr: bool, require_full_candidate: bool, coordinated_refresh: tuple[str, str, str] | None,
                               workspace_options: WorkspaceOptions, layout) -> None:
    """Verify local release evidence without starting a new build."""
    from .local_release_inputs import release_proposal_checkouts, verify_receipt

    try:
        proposals = release_proposal_checkouts(layout)
        if for_pr and "emulebb-rust" not in proposals:
            raise click.UsageError("PR intake requires a registered Rust proposal workstream")
        verify_receipt(layout.emule_workspace_root, layout.output_root, rust_sha, receipt,
                       layout.tooling_repo_root / "docs/reference/DELIVERY-POLICY.md",
                       require_windows=require_windows_x64, require_apk=require_android_apk_admission, for_pr=for_pr,
                       require_full_candidate=require_full_candidate, proposals=proposals,
                       coordinated_refresh=coordinated_refresh)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error
    click.echo("Local release receipt matches the selected inputs")


@main.command("verify-rust-windows-x86-package")
@click.option("--release-dir", required=True, type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--smoke-report", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--release-version", required=True)
@click.option("--channel", type=click.Choice(["nightly", "beta", "candidate", "stable"]), default="nightly", show_default=True)
@click.option("--source-pins", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="JSON object of independently selected source and validator revisions.")
@click.option("--producer-workflow", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="Independently selected GitHub producer workflow JSON. Omit for a local package.")
@click.option("--package-sha256", required=True)
@click.option("--manifest-sha256", required=True)
@click.option("--smoke-sha256", required=True)
def verify_rust_windows_x86_package(*, release_dir: Path, smoke_report: Path, release_version: str, channel: str,
                                    source_pins: Path, producer_workflow: Path | None, package_sha256: str,
                                    manifest_sha256: str, smoke_sha256: str) -> None:
    """Verify a Windows x86 candidate and its native Windows 10 guest proof."""
    from .release_candidate import verify_windows_x86_package

    try:
        source = json.loads(source_pins.read_text(encoding="utf-8"))
        workflow = json.loads(producer_workflow.read_text(encoding="utf-8")) if producer_workflow else None
        if not isinstance(source, dict) or (producer_workflow and not isinstance(workflow, dict)):
            raise ValueError("Source pins and supplied producer workflow must be JSON objects")
        evidence = verify_windows_x86_package(
            release_dir, smoke_report, version=release_version, source=source, channel=channel,
            package_sha256=package_sha256, manifest_sha256=manifest_sha256,
            smoke_sha256=smoke_sha256, workflow=workflow,
        )
    except (OSError, ValueError, RuntimeError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(json.dumps(evidence, indent=2))


@main.command("stage-rust-windows-x86-distribution-ci")
@click.option("--channel", type=click.Choice(["nightly", "stable"]), default="nightly")
@click.option("--base-release-dir", required=True, type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--base-manifest-sha256", required=True)
@click.option("--package-dir", required=True, type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--smoke-report", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--qualified-dir", required=True, type=click.Path(path_type=Path, file_okay=False))
@click.option("--release-version", required=True)
@click.option("--source-sha", required=True)
@click.option("--validator-build-sha", required=True)
def stage_rust_windows_x86_distribution_ci(*, base_release_dir: Path, base_manifest_sha256: str,
                                           package_dir: Path, smoke_report: Path, qualified_dir: Path,
                                           release_version: str, source_sha: str, validator_build_sha: str,
                                           channel: str) -> None:
    """Qualify the current Actions run's Windows x86 package with a native guest receipt."""
    from .release import _emulebb_rust_artifact_origin
    from .release_candidate import DISTRIBUTION_ARTIFACT_PREFIX, write_qualified_windows_x86

    try:
        origin = _emulebb_rust_artifact_origin()
        if origin["origin"] != "github-actions":
            raise RuntimeError("Windows x86 release staging requires the current GitHub Actions run")
        path = write_qualified_windows_x86(
            qualified_dir / (DISTRIBUTION_ARTIFACT_PREFIX + "windows-x86"),
            base_release_dir, package_dir, smoke_report, version=release_version, source=source_sha,
            digest=base_manifest_sha256, workflow=origin["workflow"], validator_build_sha=validator_build_sha,
            channel=channel,
        )
    except (OSError, ValueError, RuntimeError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(path)


@main.command("stage-rust-gnu-port-distribution-ci")
@click.option("--channel", type=click.Choice(["nightly", "stable"]), default="nightly")
@click.option("--lane", required=True, type=click.Choice(tuple(GNU_PORTS)))
@click.option("--base-release-dir", required=True, type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--base-manifest-sha256", required=True)
@click.option("--package-dir", required=True, type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--guest-verification", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--guest-verification-sha256", required=True)
@click.option("--qualified-dir", required=True, type=click.Path(path_type=Path, file_okay=False))
@click.option("--release-version", required=True)
@click.option("--source-sha", required=True)
@click.option("--validator-build-sha", required=True)
def stage_rust_gnu_port_distribution_ci(*, lane: str, base_release_dir: Path, base_manifest_sha256: str,
                                        package_dir: Path, guest_verification: Path, guest_verification_sha256: str,
                                        qualified_dir: Path, release_version: str, source_sha: str,
                                        validator_build_sha: str, channel: str) -> None:
    """Stage a GNU release port from a same-run independent guest verifier."""
    from .release import _emulebb_rust_artifact_origin
    from .release_candidate import DISTRIBUTION_ARTIFACT_PREFIX, write_qualified_gnu_port

    try:
        origin = _emulebb_rust_artifact_origin()
        if origin["origin"] != "github-actions" or origin["workflow"]["repository"] != "emulebb/emulebb-rust":
            raise RuntimeError("GNU port staging requires the current Rust Actions run")
        path = write_qualified_gnu_port(
            qualified_dir / (DISTRIBUTION_ARTIFACT_PREFIX + lane),
            base_release_dir, package_dir, guest_verification, lane=lane, proof_sha256=guest_verification_sha256,
            version=release_version, source=source_sha, digest=base_manifest_sha256, workflow=origin["workflow"],
            validator_build_sha=validator_build_sha, channel=channel,
        )
    except (OSError, ValueError, RuntimeError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(path)


@main.command("create-release-pr")
@_common_options
@click.option("--repository", required=True, help="Repository in the registered Rust release workstream.")
@click.option("--approved-head", required=True, help="Full target repository SHA approved for PR creation.")
@click.option("--rust-sha", required=True, help="Full Rust source SHA from the original release receipt.")
@click.option("--receipt", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--coordinated-refresh", nargs=3, metavar="BUILDER_SHA HARNESS_SHA IMAGE",
              help="Require the same independently selected coordinated refresh in the receipt.")
@click.option("--title", required=True)
@click.option("--body-file", "body", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--draft", is_flag=True)
def create_release_pr(*, workspace_options: WorkspaceOptions, layout, **options) -> None:
    """Open an approved release batch PR after checking its original local receipt."""
    from .local_release_inputs import create_release_pull_request

    def create(**kwargs):
        return create_release_pull_request(kwargs["layout"], **options)

    click.echo(_locked("create-release-pr", create)(workspace_options=workspace_options, layout=layout))


@main.command("retain-rust-actions-evidence")
@click.option("--workflow", required=True, help="Rust workflow filename or Builder's rust-distribution-candidates.yml "
              "or rust-loongarch-media-intake.yml.")
@click.option("--run-id", type=click.IntRange(min=1), required=True)
@click.option("--attempt", type=click.IntRange(min=1), required=True, help="Current attempt being observed.")
@click.option("--source-sha", required=True, help="Full workflow head SHA. For Builder runs use the Builder commit.")
@click.option("--artifact-id", "artifact_ids", type=click.IntRange(min=1), multiple=True,
              help="Archive to retain by ID. Repeat for more. Omit to index only.")
@click.option("--test-job", type=click.IntRange(min=1), help="Successful CI build and test job for one evidence ZIP.")
@click.option("--require-test", "required_tests", multiple=True, help="Require this Rust test once. Repeat for more.")
def retain_rust_actions_evidence(workflow: str, run_id: int, attempt: int, source_sha: str,
                                 artifact_ids: tuple[int, ...], test_job: int | None,
                                 required_tests: tuple[str, ...]) -> None:
    """Index Actions evidence and verify selected ZIPs. Never publish or extract."""
    from .rust_actions_evidence import retain

    _, output = resolve_required_workspace_roots()
    try:
        path = retain(output=output, workflow=workflow, run_id=run_id, attempt=attempt, source_sha=source_sha,
                      artifact_ids=artifact_ids, test_job=test_job, required_tests=required_tests)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(path)


@main.command("replay-rust-nightly")
@click.option("--run-id", type=click.IntRange(min=1), required=True)
@click.option("--attempt", type=click.IntRange(min=1), required=True)
@click.option("--expected-candidate-sha256", help="Independently observed digest of the assembled candidate.")
def replay_rust_nightly(run_id: int, attempt: int, expected_candidate_sha256: str | None) -> None:
    """Replay original nightly inputs with the production assembly and verifiers."""
    from .nightly_replay import replay

    workspace, output = resolve_required_workspace_roots()
    try:
        path = replay(workspace=workspace, output=output, run_id=run_id, attempt=attempt,
                      expected_candidate_sha256=expected_candidate_sha256)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(path)


@main.command("package-emulebb-rust-image-ci")
@click.option("--use-ci-image-mirrors", is_flag=True, help="Use exact-digest unpack-stage mirror; GHCR runtime bases stay unchanged.")
@click.option("--variant", type=click.Choice(["debian", "alpine"]), default="debian", show_default=True)
@click.option("--release-version", required=True)
@click.option("--assets-dir", type=click.Path(path_type=Path), required=True)
@click.option("--control-rust-repo", type=click.Path(path_type=Path, exists=True, file_okay=False), required=True)
@click.option("--package-builder-sha", required=True, help="Exact revision that produced the native inputs.")
def package_emulebb_rust_image_ci(
    *,
    variant: str,
    release_version: str,
    assets_dir: Path,
    control_rust_repo: Path,
    package_builder_sha: str,
    use_ci_image_mirrors: bool = False,
) -> None:
    """Build a verified multi-architecture Debian or Alpine image."""

    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise click.ClickException("CI image production requires GitHub Actions; use package-emulebb-rust-image-local for local validation.")
    output_value = os.environ.get(WORKSPACE_OUTPUT_ROOT_ENV, "").strip()
    rust_value = os.environ.get("EMULEBB_RUST_REPO", "").strip()
    if not output_value or not rust_value:
        raise click.ClickException(f"{WORKSPACE_OUTPUT_ROOT_ENV} and EMULEBB_RUST_REPO must be inherited.")
    output_root = Path(output_value).resolve()
    assets_dir = assets_dir.resolve()
    if not assets_dir.is_relative_to(output_root):
        raise click.ClickException("Rust image assets must be under the inherited output root.")
    try:
        archive = build_emulebb_rust_image_ci(
            rust_root=Path(rust_value),
            output_root=output_root,
            assets_dir=assets_dir,
            version=release_version,
            control_rust_root=control_rust_repo.resolve(),
            package_builder_sha=package_builder_sha,
            variant=variant,
            **({"use_ci_image_mirrors": True} if use_ci_image_mirrors else {}),
        )
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    print(f"Rust image archived: {archive}")


@main.command("validate-emulebb-rust-image-ci")
@click.option("--archive", type=click.Path(path_type=Path, exists=True, dir_okay=False), required=True)
@click.option("--image", required=True)
@click.option("--architecture", type=click.Choice(["amd64", "arm64"]), required=True)
@click.option("--security-dir", type=click.Path(path_type=Path), required=True)
@click.option("--control-rust-repo", type=click.Path(path_type=Path, exists=True, file_okay=False), required=True)
@click.option("--expected-channel", type=click.Choice(["development", "candidate", "beta", "nightly", "stable"]))
def validate_emulebb_rust_image_ci(*, archive: Path, image: str, architecture: str,
                                  security_dir: Path, control_rust_repo: Path, expected_channel: str | None) -> None:
    """Run fresh image proof on the requested native GitHub Linux runner."""
    from .image_security import validate_image_ci

    required = (WORKSPACE_OUTPUT_ROOT_ENV, "EMULEBB_RUST_REPO", "EMULEBB_BUILD_TESTS_REPO")
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        raise click.ClickException("CI image validation requires inherited values: " + ", ".join(missing))
    layout = replace(build_ci_layout(output_root=Path(os.environ[WORKSPACE_OUTPUT_ROOT_ENV])),
                     emulebb_rust_repo_root=Path(os.environ["EMULEBB_RUST_REPO"]).resolve(),
                     tests_repo_root=Path(os.environ["EMULEBB_BUILD_TESTS_REPO"]).resolve())
    try:
        evidence = validate_image_ci(layout, archive=archive, image=image, architecture=architecture,
                                     security_dir=security_dir, control_rust_root=control_rust_repo.resolve(),
                                     expected_channel=expected_channel)
    except Exception as error:
        raise click.ClickException(str(error)) from error
    print(f"Native GitHub image validation passed: {evidence}")


@main.command("assemble-emulebb-rust-image-evidence-ci")
@click.option("--archive", type=click.Path(path_type=Path, exists=True, dir_okay=False), required=True)
@click.option("--evidence-dir", type=click.Path(path_type=Path, exists=True, file_okay=False), required=True)
@click.option("--release-dir", type=click.Path(path_type=Path, exists=True, file_okay=False), required=True)
@click.option("--release-version", required=True)
@click.option("--source-sha", required=True)
@click.option("--harness-repo", type=click.Path(path_type=Path, exists=True, file_okay=False), required=True)
@click.option("--harness-sha", required=True)
@click.option("--control-rust-repo", type=click.Path(path_type=Path, exists=True, file_okay=False), required=True)
def assemble_emulebb_rust_image_evidence_ci(*, archive: Path, evidence_dir: Path, release_dir: Path,
                                           release_version: str, source_sha: str, harness_repo: Path,
                                           harness_sha: str, control_rust_repo: Path) -> None:
    """Bind both native image proofs to the exact candidate GNU packages."""
    from .image_security import assemble_image_security_ci

    output_value = os.environ.get(WORKSPACE_OUTPUT_ROOT_ENV, "").strip()
    if not output_value:
        raise click.ClickException(f"{WORKSPACE_OUTPUT_ROOT_ENV} must be inherited for image evidence assembly.")
    try:
        evidence = assemble_image_security_ci(
            output_root=Path(output_value), archive=archive, evidence_dir=evidence_dir, release_dir=release_dir,
            version=release_version, source_sha=source_sha, harness_root=harness_repo,
            harness_sha=harness_sha, control_rust_root=control_rust_repo)
    except Exception as error:
        raise click.ClickException(str(error)) from error
    print(f"Native image evidence assembled: {evidence}")


@main.group("vm-lab")
def vm_lab() -> None:
    """Prepare local Hyper-V Windows VM test images."""


@vm_lab.command("prepare")
@_common_options
@click.option("--config-file", default=None, help="Ignored Windows VM lab JSON config. Defaults to vm-lab.local.json.")
@click.option("--matrix", default="win10,win11", show_default=True, help="Comma-separated Windows VM targets.")
@click.option("--rebuild-images", is_flag=True, help="Remove and rebuild existing VM images before checkpointing.")
@click.option("--dry-run", is_flag=True, help="Plan the VM preparation commands without changing VMs.")
def vm_lab_prepare(
    *,
    config_file: str | None,
    matrix: str,
    rebuild_images: bool,
    dry_run: bool,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build Windows VM images and clean checkpoints from configured ISOs."""

    prepare_options = VmPrepareOptions(
        config_file=config_file,
        matrix=parse_matrix(matrix),
        rebuild_images=rebuild_images,
        dry_run=dry_run,
    )
    _locked(
        "vm-lab prepare",
        lambda **kwargs: prepare_vm_lab(kwargs["layout"], prepare_options),
    )(workspace_options=workspace_options, layout=layout)


@vm_lab.command("audit")
@_common_options
@click.option("--config-file", default=None, help="Ignored Windows VM lab JSON config. Defaults to vm-lab.local.json.")
@click.option("--matrix", default="win10,win11", show_default=True, help="Comma-separated configured Windows VM targets.")
@click.option("--vm-name-pattern", default="emulebb-*", show_default=True, help="Additional Hyper-V VM name pattern to audit.")
def vm_lab_audit(
    *,
    config_file: str | None,
    matrix: str,
    vm_name_pattern: str,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Audit Hyper-V VM lab registrations for stale workspace-state disks."""

    def run_audit(**kwargs: Any) -> None:
        result = audit_vm_lab(
            kwargs["layout"],
            config_file=config_file,
            matrix=parse_matrix(matrix),
            vm_name_pattern=vm_name_pattern,
        )
        if result.get("status") != "passed":
            raise RuntimeError("Windows VM lab audit found stale or missing VM disks.")

    _locked("vm-lab audit", run_audit)(workspace_options=workspace_options, layout=layout)


@vm_lab.command("manual")
@_common_options
@click.option("--config-file", default=None, help="Ignored Windows VM lab JSON config. Defaults to vm-lab.local.json.")
@click.option("--matrix", default="win10", show_default=True, help="Comma-separated Windows VM targets to leave running.")
@click.option(
    "--release-version",
    default=ACTIVE_EMULEBB_RELEASE_VERSION,
    show_default=True,
    help="Release version in MAJOR.MINOR.PATCH[-rc.N|-beta.N|-nightly.YYYYMMDD.SHA] form.",
)
@click.option("--skip-build", is_flag=True, help="Use an existing release package instead of building one first.")
@click.option("--install-root", default=r"C:\eMuleBBManual", show_default=True, help="Guest path for the manual install.")
@click.option("--start-app", is_flag=True, help="Start eMuleBB after staging the manual profile.")
@click.option("--dry-run", is_flag=True, help="Plan the manual VM launch commands without changing VMs.")
def vm_lab_manual(
    *,
    config_file: str | None,
    matrix: str,
    release_version: str,
    skip_build: bool,
    install_root: str,
    start_app: bool,
    dry_run: bool,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Restore prepared VM(s), install eMuleBB, and leave them running."""

    manual_options = VmManualOptions(
        config_file=config_file,
        matrix=parse_matrix(matrix),
        release_version=release_version,
        skip_build=skip_build,
        install_root=install_root,
        start_app=start_app,
        dry_run=dry_run,
    )
    _locked(
        "vm-lab manual",
        lambda **kwargs: launch_manual_vm(kwargs["layout"], kwargs["workspace_options"], manual_options),
    )(workspace_options=workspace_options, layout=layout)




@main.command("package-miniupnpc")
@_common_options
@click.option("--clean", is_flag=True, help="Clean selected package build outputs before building.")
@click.option(
    "--release-version",
    default="2.3.3-emulebb.1",
    show_default=True,
    help="MiniUPnP release version in MAJOR.MINOR.PATCH-emulebb.N form.",
)
def package_miniupnpc(
    *,
    clean: bool,
    release_version: str,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build the optional MiniUPnP upnpc Windows package artifact."""

    package_options = MiniupnpcPackageOptions(release_version=release_version, clean=clean)
    _locked(
        "package miniupnpc",
        lambda **kwargs: create_miniupnpc_package(kwargs["layout"], kwargs["workspace_options"], package_options),
    )(workspace_options=workspace_options, layout=layout)


@main.command("install-local-package")
@_common_options
@click.option("--clean", is_flag=True, help="Clean selected package build outputs before building.")
@click.option("--skip-build", is_flag=True, help="Deploy existing package artifacts without rebuilding them.")
@click.option("--live-wire-inputs-file", default=None, help="Ignored live-wire JSON containing local_package_install settings.")
@click.option(
    "--package-flavor",
    type=click.Choice(["standard", "diagnostics"]),
    default="standard",
    show_default=True,
    help="eMuleBB release package flavor to install locally.",
)
@click.option(
    "--release-version",
    default=ACTIVE_EMULEBB_RELEASE_VERSION,
    show_default=True,
    help="Release version in MAJOR.MINOR.PATCH[-rc.N|-beta.N|-nightly.YYYYMMDD.SHA] form.",
)
def install_local_package_command(
    *,
    clean: bool,
    skip_build: bool,
    live_wire_inputs_file: str | None,
    package_flavor: str,
    release_version: str,
    workspace_options: WorkspaceOptions,
    layout,
) -> None:
    """Build and refresh a local package install from ignored live-wire JSON."""

    install_options = LocalPackageInstallOptions(
        release_version=release_version,
        clean=clean,
        skip_build=skip_build,
        live_wire_inputs_file=live_wire_inputs_file,
        package_flavor=package_flavor,
    )
    _locked(
        "install local-package",
        lambda **kwargs: install_local_package(kwargs["layout"], kwargs["workspace_options"], install_options),
    )(workspace_options=workspace_options, layout=layout)


@main.command("env-check")
@_common_options
def env_check(*, workspace_options: WorkspaceOptions, layout) -> None:
    """Verify basic tool discovery and manifest loading."""

    from .validation import env_check as run_env_check

    _locked("env-check", lambda **kwargs: run_env_check(kwargs["layout"]))(
        workspace_options=workspace_options,
        layout=layout,
    )
