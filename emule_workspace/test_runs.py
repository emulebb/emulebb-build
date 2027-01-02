"""Workspace test and live-test orchestration."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import os
import platform
from pathlib import Path
import re
import subprocess
import time
import urllib.error
import urllib.request

from .config import (
    CommunityCoverageOptions,
    FakeKadTrustSoakOptions,
    LiveE2eOptions,
    LocalPackageInstallOptions,
    ReleaseCampaignOptions,
    VariantComparisonOptions,
    WORKSPACE_OUTPUT_ROOT_ENV,
    WorkspaceOptions,
)
from .build import (
    APP_EXE_NAME,
    DIAGNOSTICS_APP_EXE_NAME,
    ED2K_SERVER_BINARY,
    amule_stage_matches,
    app_build_binary_path,
    build_amule_client,
    build_amule_linux,
    build_apps,
    build_managed_ed2k_server,
    fetch_current_amule_revision,
    remove_rust_target_runtime_artifacts,
    resolve_current_ed2k_server,
    staged_ed2k_server_root,
    verify_managed_ed2k_server,
)
from .build_state import BuildSession
from .cleanup import run_pre_test_cleanup
from .hide_me_split_tunnel import ensure_split_tunnel_apps, restart_hide_me_after_upnp_failure_if_requested
from .layout import WorkspaceLayout, get_test_build_tag
from .local_package_install import materialize_test_local_install
from .network_context import (
    LAN_IP_RESOLVED_ENV,
    X_LOCAL_IP_ENV,
    TestNetwork,
    resolve_workspace_network_context,
    validate_lan_ip,
)
from .process import get_python_invocation, run_native
from .rust_affected import affected_rust_packages
from .rust_source_cache import ensure_rust_source_cache
from .toolchain import bind_rust_validation_tools, rust_validation_tools

MATERIALIZED_ARR_SERVICE_WAIT_SECONDS = 120.0
MATERIALIZED_ARR_SERVICE_POLL_SECONDS = 1.0
RUST_PACKAGE_SMOKE_CHANNELS = ("development", "candidate", "beta", "nightly", "stable")
MFC_PACKET_SUITES = frozenset({
    "deterministic-two-client-transfer", "native-ed2k-duplicate-blocks", "local-parity-swarm-matrix",
})
# Native doctest suites run by ``test all`` across every certification tier. The
# core three (parity, protocol-parity, web_api) carry the bulk of parity/REST
# coverage; the rest are fast, seam-driven behavior suites that were previously
# dormant (reachable only via ``test native --suite-name``) and are wired in here
# so they actually gate. Each was verified green and fast before inclusion.
# Deliberately excluded: divergence (a 0.8.0 scheduler-removal guard that stays
# red until the legacy removal lands), performance suites (benchmark, pipeline,
# pipeline-benchmark), and the frozen MFC UI-shortcut suites.
# Keep in sync with TIER_NATIVE_SUITES in emulebb-build-tests test_inventory.py.
TEST_ALL_NATIVE_SUITES = (
    "parity",
    "protocol-parity",
    "web_api",
    "async_dns_resolve",
    "background_refresh",
    "diagnostic_snapshot",
    "fake_file_detector",
    "kad-base",
    "known_file_hash_open",
    "packets",
    "part_file_hash_launch",
    "part_file_majority_name",
    "process_launch",
    "restart_app",
    "search_trust_hint",
    "server_connect",
    "server_info",
    "standby_prevention",
    "startup",
    "startup_storage",
    "version_check_launch",
    "windows_firewall_repair",
)


@dataclass(frozen=True)
class MaterializedArrServiceSpec:
    """One ARR-compatible service staged by the suite installer."""

    name: str
    config_name: str
    app_dir_name: str
    exe_name: str
    data_dir_name: str
    status_api_path: str


@dataclass
class StartedMaterializedService:
    """One service process started for a materialized live E2E run."""

    spec: MaterializedArrServiceSpec
    process: subprocess.Popen[str]
    log_handle: object


MATERIALIZED_ARR_SERVICES = (
    MaterializedArrServiceSpec(
        name="Prowlarr",
        config_name="prowlarr",
        app_dir_name="prowlarr",
        exe_name="Prowlarr.exe",
        data_dir_name="prowlarr",
        status_api_path="/api/v1/system/status",
    ),
    MaterializedArrServiceSpec(
        name="Radarr",
        config_name="radarr",
        app_dir_name="radarr",
        exe_name="Radarr.exe",
        data_dir_name="radarr",
        status_api_path="/api/v3/system/status",
    ),
    MaterializedArrServiceSpec(
        name="Sonarr",
        config_name="sonarr",
        app_dir_name="sonarr",
        exe_name="Sonarr.exe",
        data_dir_name="sonarr",
        status_api_path="/api/v3/system/status",
    ),
)

ARR_LIVE_E2E_SUITES = frozenset(
    {
        "prowlarr-emulebb",
        "radarr-emulebb",
        "sonarr-emulebb",
        "radarr-emulebb-local",
        "sonarr-emulebb-local",
    }
)
ARR_LIVE_E2E_PROFILES = frozenset({"controller-local"})
INSTALLER_BACKED_LIVE_E2E_PROFILES = frozenset(
    {
        "installer-controller-surface",
        "installer-controller-surface-soak",
    }
)


def invoke_test_runs(layout: WorkspaceLayout, options: WorkspaceOptions, *, coverage: bool = True) -> None:
    """Runs native parity/web_api suites, optional coverage, and live-diff.

    The coverage pass re-executes the native suites under instrumentation, so it
    doubles native runtime. Pass ``coverage=False`` for the lean quick tier where
    coverage reporting is not needed; release-gating tiers keep it on.
    """

    invoke_native_test_suites(layout, options, None, TEST_ALL_NATIVE_SUITES)

    if coverage:
        python = get_python_invocation()
        test_run_variant = layout.test_targets.test_run_variant
        app_root = layout.get_app_variant(test_run_variant).path
        run_native(
            python.command(
                [
                    layout.tests_repo_root / "scripts" / "run-native-coverage.py",
                    "--test-repo-root",
                    layout.tests_repo_root,
                    "--app-root",
                    app_root,
                    "--configuration",
                    options.configuration,
                    "--platform",
                    options.platform,
                    "--suite-name",
                    "parity",
                    "--suite-name",
                    "protocol-parity",
                    "--suite-name",
                    "web_api",
                ]
            ),
            label="native coverage",
            cwd=layout.emule_workspace_root,
            env=_workspace_env(layout),
        )
    invoke_live_diff_runs(layout, options, VariantComparisonOptions())


def invoke_native_test_suites(
    layout: WorkspaceLayout,
    options: WorkspaceOptions,
    test_run_variant: str | None,
    suite_names: Sequence[str],
) -> None:
    """Runs the native emule-tests executable without live-diff or live E2E work."""

    _assert_test_execution_platform_supported(options)
    selected_variant = test_run_variant or layout.test_targets.test_run_variant
    app_root = layout.get_app_variant(selected_variant).path
    build_tag = get_test_build_tag(layout.workspace_root, app_root)
    binary_path = (
        layout.output_build_root
        / "tests"
        / build_tag
        / options.platform
        / options.configuration
        / "bin"
        / "emule-tests.exe"
    )
    if not binary_path.is_file():
        raise RuntimeError(f"Built test executable not found: {binary_path}")

    suites = tuple(suite_names) if suite_names else ("parity", "web_api")
    for suite_name in suites:
        run_native(
            [binary_path, f"--test-suite={suite_name}"],
            label=f"{suite_name} tests {selected_variant} {options.configuration}/{options.platform}",
            cwd=layout.tests_repo_root,
        )


def invoke_live_diff_runs(
    layout: WorkspaceLayout,
    options: WorkspaceOptions,
    comparison_options: VariantComparisonOptions,
) -> None:
    """Runs live-diff between two configured app variants."""

    _assert_test_execution_platform_supported(options)
    test_run_variant = comparison_options.test_run_variant or layout.test_targets.test_run_variant
    baseline_variant = comparison_options.baseline_variant or layout.test_targets.baseline_variant
    test_run_app_root = layout.get_app_variant(test_run_variant).path
    baseline_app_root = layout.get_app_variant(baseline_variant).path
    python = get_python_invocation()
    run_native(
        python.command(
            [
                layout.tests_repo_root / "scripts" / "run-live-diff.py",
                "--test-repo-root",
                layout.tests_repo_root,
                "--test-run-workspace-root",
                layout.workspace_root,
                "--baseline-workspace-root",
                layout.workspace_root,
                "--test-run-app-root",
                test_run_app_root,
                "--baseline-app-root",
                baseline_app_root,
                "--configuration",
                options.configuration,
                "--platform",
                options.platform,
            ]
        ),
        label=f"live diff {test_run_variant} vs {baseline_variant}",
        cwd=layout.emule_workspace_root,
        env=_workspace_env(layout),
    )


def invoke_protocol_parity(
    layout: WorkspaceLayout,
    options: WorkspaceOptions,
    comparison_options: VariantComparisonOptions,
) -> None:
    """Runs the focused Kad/eD2K protocol parity gate."""

    _assert_test_execution_platform_supported(options)
    test_run_variant = comparison_options.test_run_variant or layout.test_targets.test_run_variant
    baseline_variant = comparison_options.baseline_variant or layout.test_targets.baseline_variant
    test_run_app_root = layout.get_app_variant(test_run_variant).path
    baseline_app_root = layout.get_app_variant(baseline_variant).path
    python = get_python_invocation()

    run_native(
        python.command(
            [
                layout.tests_repo_root / "scripts" / "run-protocol-surface-diff.py",
                "--test-repo-root",
                layout.tests_repo_root,
                "--test-run-app-root",
                test_run_app_root,
                "--baseline-app-root",
                baseline_app_root,
            ]
        ),
        label=f"protocol surface diff {test_run_variant} vs {baseline_variant}",
        cwd=layout.emule_workspace_root,
        env=_workspace_env(layout),
    )
    run_native(
        python.command(
            [
                layout.tests_repo_root / "scripts" / "validate-protocol-catalog.py",
                "--test-repo-root",
                layout.tests_repo_root,
            ]
        ),
        label="protocol parity catalog validation",
        cwd=layout.emule_workspace_root,
        env=_workspace_env(layout),
    )
    run_native(
        python.command(
            [
                layout.tests_repo_root / "scripts" / "run-live-diff.py",
                "--test-repo-root",
                layout.tests_repo_root,
                "--test-run-workspace-root",
                layout.workspace_root,
                "--baseline-workspace-root",
                layout.workspace_root,
                "--test-run-app-root",
                test_run_app_root,
                "--baseline-app-root",
                baseline_app_root,
                "--configuration",
                options.configuration,
                "--platform",
                options.platform,
                "--suite-name",
                "protocol-parity",
            ]
        ),
        label=f"protocol parity live diff {test_run_variant} vs {baseline_variant}",
        cwd=layout.emule_workspace_root,
        env=_workspace_env(layout),
    )


def invoke_community_core_coverage(
    layout: WorkspaceLayout,
    options: WorkspaceOptions,
    coverage_options: CommunityCoverageOptions,
) -> None:
    """Runs community-core coverage checks between two variants."""

    _assert_test_execution_platform_supported(options)
    test_run_variant = coverage_options.test_run_variant or layout.test_targets.test_run_variant
    baseline_variant = coverage_options.baseline_variant or layout.test_targets.baseline_variant
    test_run_app_root = layout.get_app_variant(test_run_variant).path
    baseline_app_root = layout.get_app_variant(baseline_variant).path
    python = get_python_invocation()
    run_native(
        python.command(
            [
                layout.tests_repo_root / "scripts" / "run-community-core-coverage.py",
                "--test-repo-root",
                layout.tests_repo_root,
                "--main-app-root",
                test_run_app_root,
                "--community-app-root",
                baseline_app_root,
                "--configuration",
                options.configuration,
                "--platform",
                options.platform,
                "--include-live-rest-e2e",
                "--rest-coverage-budget",
                coverage_options.rest_coverage_budget,
                "--rest-stress-budget",
                coverage_options.rest_stress_budget,
            ]
        ),
        label=f"community core coverage {test_run_variant} vs {baseline_variant}",
        cwd=layout.emule_workspace_root,
        env=_workspace_env(layout),
    )


def current_ed2k_server_input(
    layout: WorkspaceLayout, options: WorkspaceOptions, server: Path | None = None,
) -> Path:
    """Resolve the official server tip and refresh its owned stage under the caller's lock."""
    default = staged_ed2k_server_root(layout) / ED2K_SERVER_BINARY
    server = server or default
    upstream_tip = resolve_current_ed2k_server(layout)
    try:
        verify_managed_ed2k_server(server, upstream_tip=upstream_tip)
    except RuntimeError:
        # WHY: an explicit external stage belongs to the caller and must never be replaced.
        if server != default or options.configuration != "Release" or options.platform != "x64":
            raise
        session = BuildSession(layout, options, "build ed2k-server")
        try:
            build_managed_ed2k_server(session, clean=False, upstream_tip=upstream_tip)
        finally:
            session.write_recap()
        verify_managed_ed2k_server(server, upstream_tip=upstream_tip)
    return server


def current_multi_client_inputs(
    layout: WorkspaceLayout, options: WorkspaceOptions, server: Path | None = None,
) -> tuple[Path, str]:
    """Pin both official heads and refresh only workspace-owned stages under the caller's lock."""
    server = current_ed2k_server_input(layout, options, server)
    return server, current_amule_input(layout, options)


def current_amule_input(layout: WorkspaceLayout, options: WorkspaceOptions, *, linux: bool = False) -> str:
    """Select the current official daemon and matching tools, including for Kad-only suites."""
    revision = fetch_current_amule_revision(layout.amule_repo_root)
    _ensure_amule_stage(layout, options, revision, linux=linux)
    return revision


def _ensure_amule_stage(layout: WorkspaceLayout, options: WorkspaceOptions, revision: str, *,
                       linux: bool, only: str | None = None) -> None:
    """The native rendezvous reader and target must use the same official source."""
    selection = {"only": only} if only is not None else {}
    if amule_stage_matches(layout, revision, linux=linux, **selection):
        return
    session = BuildSession(layout, options, "build clients")
    try:
        build_reader = build_amule_linux if linux else build_amule_client
        build_reader(session, clean=False, revision=revision, **selection)
    finally:
        session.write_recap()
    if not amule_stage_matches(layout, revision, linux=linux, **selection):
        raise RuntimeError("The staged aMule binaries do not match the selected upstream revision.")


def _verify_live_rust_stage(layout: WorkspaceLayout, *, linux: bool = False, require_registration: bool = False) -> None:
    """Bind the Harness's checkout-relative Rust lookup to the selected native runtime."""
    from .rust_runtime_stage import verify_stage
    from .workstreams import resolve_workstream

    rust = layout.emulebb_rust_repo_root
    registration = resolve_workstream(layout.emule_workspace_root, layout.output_root, repo=rust)
    if registration is None:
        if linux or require_registration:
            raise RuntimeError("The native fixture requires a registered workstream.")
        return
    # WHY: A canonical Harness resolves canonical Rust even when Builder selected a worktree.
    repositories = registration["repositories"]
    for name, path in (("emulebb-rust", rust), ("emulebb-build-tests", layout.tests_repo_root)):
        if name not in repositories or Path(repositories[name]["path"]) != path:
            raise RuntimeError("Live native suites require Rust and Harness in the same registered workstream.")
    if linux:
        verify_stage(layout, diagnostics=True, target="x86_64-unknown-linux-gnu")
    else:
        verify_stage(layout, diagnostics=True)


def invoke_live_e2e_suite(layout: WorkspaceLayout, options: WorkspaceOptions, live_options: LiveE2eOptions) -> None:
    """Runs the aggregate live E2E suite."""

    _assert_live_e2e_execution_platform_supported(options)
    if live_options.dependency_cache_root is not None:
        from .workstreams import _safe_path

        cache_root = layout.output_cache_root / "test-tools-cache"
        if Path(os.path.expandvars(live_options.dependency_cache_root)) != cache_root:
            raise ValueError("--dependency-cache-root must match EMULEBB_WORKSPACE_OUTPUT_ROOT/cache/test-tools-cache")
        _safe_path(layout.output_cache_root.parent, cache_root)
    effective_test_network = _live_e2e_effective_test_network(live_options)
    amule_revision = None
    ed2k_server = (
        Path(_resolve_workspace_path_argument(layout, live_options.ed2k_server_exe))
        if live_options.ed2k_server_exe else None
    )
    dual_input_suites = {
        "multi-client-p2p-matrix", "native-ed2k-file-metadata",
        "native-ed2k-secure-ident-amule", "native-ed2k-queued-grant-amule", "native-ed2k-late-file-amule",
        "native-ed2k-id-change-control-amule", "native-ed2k-id-change-high-amule",
    }
    needs_both_inputs = bool(
        dual_input_suites.intersection(live_options.suites)
        if live_options.suites
        else live_options.profile in {"multi-client-p2p", "multi-client-p2p-required"}
    )
    packet_suites = MFC_PACKET_SUITES.intersection(live_options.suites)
    run_lan = effective_test_network in {"default", "lan", "all"} and not live_options.plan_only
    if run_lan:
        needs_local_server = packet_suites or {
            "native-ed2k-queued-grant-stock", "native-ed2k-secure-ident-stock", "native-ed2k-sx2-clock-stock",
            "native-ed2k-late-file-stock",
            "native-ed2k-id-change-control-stock", "native-ed2k-id-change-high-stock",
        }.intersection(live_options.suites)
        native_suite = (
            any(suite.startswith("native-") for suite in live_options.suites)
            if live_options.suites
            else live_options.profile in {"protocol-parity", "release-expanded", "stabilization-stress"}
        )
        translators = {
            "native-kad-buddy-nat": None, "native-kad-buddy-nat-restricted": None,
            "native-kad-buddy-nat-quic": "quic", "native-kad-buddy-nat-utp": "utp",
        }
        paired = translators.keys() & set(live_options.suites)
        if (not paired or set(live_options.suites) - paired) and (needs_both_inputs or needs_local_server or native_suite):
            _verify_live_rust_stage(layout)
        if paired:
            _verify_live_rust_stage(layout, linux=True)
        if packet_suites and (options.configuration != "Release" or options.platform != "x64"):
            raise RuntimeError("MFC packet diagnostics require Release x64.")
        if needs_both_inputs:
            ed2k_server, amule_revision = current_multi_client_inputs(layout, options, ed2k_server)
        else:
            # Scripted listeners need no server. The real transfer cases share
            # one verified server stage, even when no aMule reader is selected.
            if needs_local_server:
                ed2k_server = current_ed2k_server_input(layout, options, ed2k_server)
            if any(
                name in {"native-kad-buddy-rotation", "native-kad-buddy-rendezvous",
                         "native-kad-buddy-promotion", "native-kad-buddy-fallback",
                         "native-kad-buddy-mixed-promotion",
                         "native-kad-tcp-check-amule",
                         "native-kad-buddy-crypt-amule", "native-kad-buddy-reask-relay-amule",
                         "native-ed2k-listener-amule", "native-ed2k-smart-id-amule"}
                or name.startswith(("native-kad-verify-amule-", "native-kad-source-replay-"))
                for name in live_options.suites
            ):
                amule_revision = current_amule_input(layout, options)
        readers = [translators[name] for name in live_options.suites if name in paired]
        if {"native-kad-buddy-rendezvous", "native-kad-buddy-crypt-stock",
                "native-kad-buddy-crypt-amule"}.intersection(live_options.suites):
            readers.append(None)
        # The stock relay needs only its Linux aMule target on this host.
        if readers and not amule_revision:
            amule_revision = fetch_current_amule_revision(layout.amule_repo_root)
        if readers:
            if not amule_revision:
                raise RuntimeError("The native aMule reader requires a verified official revision.")
            for only in dict.fromkeys(readers):
                _ensure_amule_stage(layout, options, amule_revision, linux=True, only=only)

    if live_options.pre_run_cleanup:
        run_pre_test_cleanup(layout)
    materialize_test_install = _live_e2e_materialize_test_install(live_options)
    lan_bind_address = _pre_materialize_lan_bind_address(
        layout,
        live_options,
        materialize_test_install=materialize_test_install,
        test_network=effective_test_network,
    )
    app_root = layout.get_app_variant(layout.test_targets.test_run_variant).path
    app_exe: Path | None = None
    profile_seed_config_dir: Path | None = None
    live_process_monitor_profile_dir: Path | None = None
    packet_oracle = None
    if run_lan and packet_suites:
        packet_oracle = _build_mfc_packet_oracle(layout, options)
    if materialize_test_install:
        materialized = materialize_test_local_install(
            layout,
            options,
            LocalPackageInstallOptions(
                live_wire_inputs_file=live_options.live_wire_inputs_file,
                release_version=live_options.materialize_test_install_release_version,
                clean=live_options.materialize_test_install_clean,
                skip_build=live_options.materialize_test_install_skip_build,
            ),
            run_id=_live_e2e_test_install_run_id(),
            suite_name="live-e2e-suite",
            client_id=layout.test_targets.test_run_variant,
            lan_bind_address=lan_bind_address,
        )
        app_root = materialized.app_root
        app_exe = materialized.app_exe
        profile_seed_config_dir = materialized.profile_seed_config_dir
        live_process_monitor_profile_dir = materialized.profile_dir
    elif packet_oracle and packet_suites.issuperset(live_options.suites):
        app_exe = packet_oracle
    elif _live_e2e_requires_startup_diagnostics_workspace_build(live_options):
        build_apps(
            layout,
            options,
            clean=False,
            app_variant_names=(layout.test_targets.test_run_variant,),
            enable_startup_diagnostics=True,
        )
    if live_options.live_process_monitor_profile_dir:
        live_process_monitor_profile_dir = Path(
            _resolve_workspace_path_argument(layout, live_options.live_process_monitor_profile_dir)
        )
    resolved_app_exe = _resolve_live_e2e_app_exe(layout, app_root, app_exe, options)
    resolved_client2_app_exe = packet_oracle or _resolve_live_e2e_client2_app_exe(layout, options, live_options)
    _ensure_hide_me_split_tunnel_for_live(
        test_network=live_options.test_network,
        p2p_bind_interface_name=live_options.p2p_bind_interface_name,
        app_exe=resolved_app_exe,
    )
    network_env = _test_network_env(
        layout,
        test_network=effective_test_network,
        vpn_interface_name=live_options.p2p_bind_interface_name,
        require_lan=(
            live_options.campaign_scenario_uses_local_swarm
            or (materialize_test_install and effective_test_network in {"lan", "vpn", "all"})
        ),
    )
    script_path = layout.tests_repo_root / "scripts" / "run-live-e2e-suite.py"
    if not script_path.is_file():
        raise RuntimeError(f"Missing live E2E suite runner: {script_path}")

    args: list[str | Path | int | float] = [
        script_path,
        "--app-root",
        app_root,
        "--configuration",
        options.configuration,
        "--startup-trace-mode",
        live_options.startup_trace_mode,
        "--test-network",
        effective_test_network,
        "--profile-cpu-max-file-mb",
        live_options.profile_cpu_max_file_mb,
        "--profile-cpu-stack-min-hits",
        live_options.profile_cpu_stack_min_hits,
        "--profile-resource-interval-seconds",
        live_options.profile_resource_interval_seconds,
        "--rest-server-search-count",
        live_options.rest_server_search_count,
        "--rest-kad-search-count",
        live_options.rest_kad_search_count,
        "--rest-download-trigger-count",
        live_options.rest_download_trigger_count,
        "--rest-coverage-budget",
        live_options.rest_coverage_budget,
        "--rest-stress-budget",
        live_options.rest_stress_budget,
        "--rest-stress-duration-seconds",
        live_options.rest_stress_duration_seconds,
        "--rest-stress-concurrency",
        live_options.rest_stress_concurrency,
        "--rest-stress-max-failures",
        live_options.rest_stress_max_failures,
        "--rest-stress-request-timeout-seconds",
        live_options.rest_stress_request_timeout_seconds,
        "--rest-socket-adversity-budget",
        live_options.rest_socket_adversity_budget,
        "--rest-tls-handshake-adversity-budget",
        live_options.rest_tls_handshake_adversity_budget,
        "--rest-leak-churn-budget",
        live_options.rest_leak_churn_budget,
        "--search-ui-search-rounds",
        live_options.search_ui_search_rounds,
        "--search-ui-download-lifecycle-count",
        live_options.search_ui_download_lifecycle_count,
        "--p2p-bind-interface-name",
        live_options.p2p_bind_interface_name,
        "--rest-cold-start-dump-stress-waves",
        live_options.rest_cold_start_dump_stress_waves,
        "--rest-cold-start-dump-stress-searches-per-wave",
        live_options.rest_cold_start_dump_stress_searches_per_wave,
        "--rest-cold-start-dump-stress-max-concurrent-searches",
        live_options.rest_cold_start_dump_stress_max_concurrent_searches,
        "--rest-cold-start-dump-stress-search-observation-timeout-seconds",
        live_options.rest_cold_start_dump_stress_search_observation_timeout_seconds,
        "--rest-cold-start-dump-stress-downloads-per-wave",
        live_options.rest_cold_start_dump_stress_downloads_per_wave,
        "--rest-cold-start-dump-stress-downloads-per-search",
        live_options.rest_cold_start_dump_stress_downloads_per_search,
        "--rest-cold-start-dump-stress-max-missing-download-triggers",
        live_options.rest_cold_start_dump_stress_max_missing_download_triggers,
        "--rest-cold-start-dump-stress-synthetic-queue-fill-count",
        live_options.rest_cold_start_dump_stress_synthetic_queue_fill_count,
        "--rest-cold-start-dump-stress-synthetic-queue-fill-size-bytes",
        live_options.rest_cold_start_dump_stress_synthetic_queue_fill_size_bytes,
        "--rest-cold-start-dump-stress-synthetic-queue-fill-batch-size",
        live_options.rest_cold_start_dump_stress_synthetic_queue_fill_batch_size,
        "--rest-cold-start-dump-stress-target-completed-downloads",
        live_options.rest_cold_start_dump_stress_target_completed_downloads,
        "--rest-cold-start-dump-stress-completion-timeout-seconds",
        live_options.rest_cold_start_dump_stress_completion_timeout_seconds,
        "--rest-cold-start-dump-stress-max-active-downloads",
        live_options.rest_cold_start_dump_stress_max_active_downloads,
        "--rest-cold-start-dump-stress-download-churn-interval-seconds",
        live_options.rest_cold_start_dump_stress_download_churn_interval_seconds,
        "--rest-cold-start-dump-stress-download-remove-count-per-churn",
        live_options.rest_cold_start_dump_stress_download_remove_count_per_churn,
        "--rest-cold-start-dump-stress-resource-monitor-interval-seconds",
        live_options.rest_cold_start_dump_stress_resource_monitor_interval_seconds,
        "--rest-cold-start-dump-stress-post-drain-seconds",
        live_options.rest_cold_start_dump_stress_post_drain_seconds,
        "--rest-cold-start-dump-stress-tool-timeout-seconds",
        live_options.rest_cold_start_dump_stress_tool_timeout_seconds,
        "--rest-cold-start-dump-stress-cpu-profile-max-file-mb",
        live_options.rest_cold_start_dump_stress_cpu_profile_max_file_mb,
        "--rest-cold-start-dump-stress-cpu-profile-stack-min-hits",
        live_options.rest_cold_start_dump_stress_cpu_profile_stack_min_hits,
    ]
    if app_exe is not None:
        args.extend(["--app-exe", app_exe])
    elif resolved_app_exe is not None:
        args.extend(["--app-exe", resolved_app_exe])
    if profile_seed_config_dir is not None:
        args.extend(["--profile-seed-dir", profile_seed_config_dir])
    if resolved_client2_app_exe is not None:
        args.extend(["--client2-app-exe", resolved_client2_app_exe])
    if live_process_monitor_profile_dir is not None:
        args.extend(["--live-process-monitor-profile-dir", live_process_monitor_profile_dir])
    _append_optional_flag(args, live_options.profile_cpu, "--profile-cpu")
    _append_optional_flag(args, live_options.profile_cpu_stack, "--profile-cpu-stack")
    _append_optional_flag(args, live_options.multi_client_require_optional_clients, "--multi-client-require-optional-clients")
    if live_options.multi_client_native_sx2 is not None:
        args.extend(["--multi-client-native-sx2", live_options.multi_client_native_sx2])
    if live_options.multi_client_native_size_boundary is not None:
        args.extend(["--multi-client-native-size-boundary", live_options.multi_client_native_size_boundary])
    _append_optional_flag(args, live_options.godzilla_visible_ui, "--godzilla-visible-ui")
    _append_optional_flag(args, live_options.godzilla_cpu_profile, "--godzilla-cpu-profile")
    if live_options.godzilla_p2p_bind_interface_address:
        args.extend(["--godzilla-p2p-bind-interface-address", live_options.godzilla_p2p_bind_interface_address])
    if live_options.godzilla_stage is not None:
        args.extend(["--godzilla-stage", live_options.godzilla_stage])
    args.extend(["--godzilla-vhd-runtime-root", live_options.godzilla_vhd_runtime_root])
    args.extend(["--godzilla-total-client-count", live_options.godzilla_total_client_count])
    args.extend(["--godzilla-peer-transfer-count", live_options.godzilla_peer_transfer_count])
    args.extend(["--godzilla-harness-transfer-count", live_options.godzilla_harness_transfer_count])
    args.extend(["--godzilla-emulebb-files", live_options.godzilla_emulebb_files])
    args.extend(["--godzilla-extra-emulebb-files", live_options.godzilla_extra_emulebb_files])
    args.extend(["--godzilla-harness-files", live_options.godzilla_harness_files])
    args.extend(["--godzilla-adverse-kill-cycles", live_options.godzilla_adverse_kill_cycles])
    args.extend(["--godzilla-adverse-kill-warmup-seconds", live_options.godzilla_adverse_kill_warmup_seconds])
    args.extend(["--godzilla-adverse-recovery-timeout-seconds", live_options.godzilla_adverse_recovery_timeout_seconds])
    if not live_options.profile_symbols_required:
        args.append("--no-profile-symbols-required")
    _append_optional_flag(args, live_options.profile_memory, "--profile-memory")
    _append_optional_flag(args, live_options.rest_cold_start_dump_stress_enable_umdh, "--rest-cold-start-dump-stress-enable-umdh")
    _append_optional_flag(args, live_options.rest_cold_start_dump_stress_cpu_profile, "--rest-cold-start-dump-stress-cpu-profile")
    _append_optional_flag(args, live_options.rest_cold_start_dump_stress_cpu_profile_stack, "--rest-cold-start-dump-stress-cpu-profile-stack")
    _append_optional_flag(
        args,
        live_options.rest_cold_start_dump_stress_allow_required_zero_result_searches,
        "--rest-cold-start-dump-stress-allow-required-zero-result-searches",
    )
    _append_optional_flag(
        args,
        live_options.rest_cold_start_dump_stress_skip_transfer_cleanup,
        "--rest-cold-start-dump-stress-skip-transfer-cleanup",
    )
    _append_optional_flag(args, live_options.rest_cold_start_dump_stress_skip_umdh_diffs, "--rest-cold-start-dump-stress-skip-umdh-diffs")
    if not live_options.rest_cold_start_dump_stress_cpu_profile_symbols_required:
        args.append("--no-rest-cold-start-dump-stress-cpu-profile-symbols-required")
    _append_optional_flag(args, live_options.rest_cold_start_dump_stress_skip_dumps, "--rest-cold-start-dump-stress-skip-dumps")
    if live_options.rest_leak_churn_cycles >= 0:
        args.extend(["--rest-leak-churn-cycles", live_options.rest_leak_churn_cycles])
    _append_optional_flag(args, live_options.rest_stop_start_after_churn, "--rest-stop-start-after-churn")
    if live_options.vpn_guard_live_config:
        args.extend(["--vpn-guard-live-config", _resolve_workspace_argument(layout, live_options.vpn_guard_live_config)])
    if live_options.vpn_guard_allowed_public_ip_cidrs:
        args.extend(["--vpn-guard-allowed-public-ip-cidrs", live_options.vpn_guard_allowed_public_ip_cidrs])
    args.extend(["--vpn-guard-scenario", live_options.vpn_guard_scenario])
    _append_optional_flag(args, live_options.vpn_guard_expected_startup_block, "--vpn-guard-expected-startup-block")
    if live_options.shared_root:
        args.extend(["--shared-root", live_options.shared_root])
    _append_optional_flag(args, live_options.admin_volume_fixtures, "--admin-volume-fixtures")
    args.extend(["--vhd-size-mb", live_options.vhd_size_mb])
    if live_options.mount_root:
        args.extend(["--mount-root", live_options.mount_root])
    _append_optional_flag(args, live_options.keep_admin_fixtures, "--keep-admin-fixtures")
    args.extend(["--dependency-mode", live_options.dependency_mode])
    args.extend(["--dependency-channel", live_options.dependency_channel])
    if live_options.dependency_cache_root is not None:
        args.extend(["--dependency-cache-root", str(cache_root)])
    _append_optional_flag(args, live_options.refresh_dependencies, "--refresh-dependencies")
    if live_options.prowlarr_exe:
        args.extend(["--prowlarr-exe", _resolve_workspace_path_argument(layout, live_options.prowlarr_exe)])
    if live_options.radarr_exe:
        args.extend(["--radarr-exe", _resolve_workspace_path_argument(layout, live_options.radarr_exe)])
    if live_options.sonarr_exe:
        args.extend(["--sonarr-exe", _resolve_workspace_path_argument(layout, live_options.sonarr_exe)])
    if ed2k_server is not None:
        args.extend(["--ed2k-server-exe", ed2k_server])
    if amule_revision is not None:
        args.extend(["--amule-revision", amule_revision])
    _append_optional_flag(args, live_options.preference_ui_directories_tree_stress, "--preference-ui-directories-tree-stress")
    for scenario_name in live_options.shared_files_ui_scenarios:
        args.extend(["--shared-files-ui-scenario", scenario_name])
    if live_options.shared_files_tree_stress_churn_cycles >= 0:
        args.extend(["--shared-files-tree-stress-churn-cycles", live_options.shared_files_tree_stress_churn_cycles])
    if live_options.live_wire_inputs_file:
        args.extend(["--live-wire-inputs-file", _resolve_workspace_argument(layout, live_options.live_wire_inputs_file)])
    if live_options.radarr_movie_root:
        args.extend(["--radarr-movie-root", live_options.radarr_movie_root])
    if live_options.sonarr_series_root:
        args.extend(["--sonarr-series-root", live_options.sonarr_series_root])
    if live_options.acquisition_timeout_minutes is not None:
        args.extend(["--media-acquisition-timeout-minutes", live_options.acquisition_timeout_minutes])
    if live_options.arr_download_proof_mode_explicit or live_options.arr_download_proof_mode != "complete":
        args.extend(["--arr-download-proof-mode", live_options.arr_download_proof_mode])
    if live_options.rest_search_method_override:
        args.extend(["--rest-search-method-override", live_options.rest_search_method_override])
    args.extend(["--rest-webserver-scheme", live_options.rest_webserver_scheme])
    args.extend(["--local-kad-bootstrap-mode", live_options.local_kad_bootstrap_mode])
    args.extend(["--local-kad-nodes-dat-fixture-mode", live_options.local_kad_nodes_dat_fixture_mode])
    if live_options.profile != "default":
        args.extend(["--profile", live_options.profile])
    for suite_name in live_options.suites:
        args.extend(["--suite", suite_name])
    if live_options.campaign_scenario_key:
        args.extend(["--campaign-scenario-key", live_options.campaign_scenario_key])
    if live_options.campaign_scenario_id:
        args.extend(["--campaign-scenario-id", live_options.campaign_scenario_id])
    if live_options.campaign_scenario_vm_profile:
        args.extend(["--campaign-scenario-vm-profile", live_options.campaign_scenario_vm_profile])
    for suite_name in live_options.campaign_scenario_local_suites:
        args.extend(["--campaign-scenario-local-suite", suite_name])
    _append_optional_flag(
        args,
        live_options.campaign_scenario_uses_local_swarm,
        "--campaign-scenario-uses-local-swarm",
    )
    _append_optional_flag(args, live_options.plan_only, "--plan-only")
    _append_optional_flag(args, live_options.fail_fast, "--fail-fast")
    _append_optional_flag(args, live_options.skip_live_seed_refresh, "--skip-live-seed-refresh")

    python = get_python_invocation()
    needs_materialized_arr_services = materialize_test_install and _live_e2e_needs_arr_services(live_options)
    materialized_service_env = (
        _materialized_arr_service_env(
            materialized,
            require_explicit_lan=needs_materialized_arr_services,
        )
        if materialize_test_install
        else {}
    )
    started_services: list[StartedMaterializedService] = []
    try:
        if needs_materialized_arr_services:
            started_services = _start_materialized_arr_services(materialized, materialized_service_env)
        _run_live_native(
            layout,
            python.command(args),
            label="live E2E suite",
            test_network=effective_test_network,
            cwd=layout.emule_workspace_root,
            env={
                **network_env,
                **materialized_service_env,
            },
        )
    finally:
        _stop_materialized_arr_services(started_services)


def _materialized_arr_service_env(materialized: object, *, require_explicit_lan: bool = True) -> dict[str, str]:
    """Returns ARR service endpoints from an installer-materialized suite config."""

    app_root = Path(getattr(materialized, "app_root"))
    target_root = Path(getattr(materialized, "target_path", app_root.parent.parent))
    config_path = target_root / "manifests" / "suite-config.json"
    if not config_path.is_file():
        return {}
    payload = json.loads(config_path.read_text(encoding="utf-8-sig"))
    services = payload.get("services")
    if not isinstance(services, dict):
        return {}

    mappings = {
        "prowlarr": ("PROWLARR_URL", "PROWLARR_API_KEY"),
        "radarr": ("RADARR_URL", "RADARR_API_KEY"),
        "sonarr": ("SONARR_URL", "SONARR_API_KEY"),
    }
    values: dict[str, str] = {}
    for service_name, (url_key, api_key_key) in mappings.items():
        service = services.get(service_name)
        if not isinstance(service, dict):
            continue
        lan_bind_address = str(service.get("bindAddress") or "").strip()
        port = str(service.get("port") or "").strip()
        api_key = str(service.get("apiKey") or "").strip()
        if not lan_bind_address or not port or not api_key:
            continue
        if lan_bind_address in {"0.0.0.0", "::", "[::]", "localhost", "::1"} or lan_bind_address.startswith("127."):
            if require_explicit_lan:
                raise RuntimeError(f"Materialized {service_name} bindAddress must be an explicit LAN address.")
            continue
        values[url_key] = f"http://{lan_bind_address}:{port}"
        values[api_key_key] = api_key
    return values


def _live_e2e_needs_arr_services(live_options: LiveE2eOptions) -> bool:
    """Returns whether a selected aggregate live run requires local ARR controllers."""

    if live_options.profile in ARR_LIVE_E2E_PROFILES or live_options.profile in INSTALLER_BACKED_LIVE_E2E_PROFILES:
        return True
    if not live_options.suites:
        return True
    return bool(ARR_LIVE_E2E_SUITES.intersection(live_options.suites))


def _start_materialized_arr_services(
    materialized: object, service_env: dict[str, str]
) -> list[StartedMaterializedService]:
    """Starts ARR controller services from an installer-materialized live E2E install."""

    app_root = Path(getattr(materialized, "app_root"))
    target_root = Path(getattr(materialized, "target_path", app_root.parent.parent))
    started: list[StartedMaterializedService] = []
    logs_dir = target_root / "logs" / "live-e2e-services"
    logs_dir.mkdir(parents=True, exist_ok=True)
    try:
        for spec in MATERIALIZED_ARR_SERVICES:
            url = service_env.get(_materialized_service_url_env_name(spec))
            api_key = service_env.get(_materialized_service_api_key_env_name(spec))
            if not url or not api_key:
                continue
            if _materialized_service_ready(url, api_key, spec.status_api_path):
                print(f"Materialized {spec.name} service already available at {url}.")
                continue

            exe_path = _find_materialized_service_exe(target_root, spec)
            if exe_path is None:
                raise RuntimeError(f"Materialized {spec.name} executable not found under {target_root / 'apps' / spec.app_dir_name}.")
            data_dir = target_root / "data" / spec.data_dir_name
            if not data_dir.is_dir():
                raise RuntimeError(f"Materialized {spec.name} data directory not found: {data_dir}")

            log_path = logs_dir / f"{spec.config_name}.log"
            log_handle = log_path.open("a", encoding="utf-8", newline="\n")
            command = [str(exe_path), f"/data={data_dir}", "/nobrowser"]
            creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            process = subprocess.Popen(
                command,
                cwd=str(exe_path.parent),
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                text=True,
                creationflags=creationflags,
            )
            started.append(StartedMaterializedService(spec=spec, process=process, log_handle=log_handle))
            print(f"Started materialized {spec.name} service from {exe_path}.")
            _wait_for_materialized_service(spec, url, api_key, log_path=log_path)
    except Exception:
        _stop_materialized_arr_services(started)
        raise
    return started


def _stop_materialized_arr_services(started_services: Sequence[StartedMaterializedService]) -> None:
    """Stops only the materialized service processes started by this runner."""

    for started in reversed(tuple(started_services)):
        process = started.process
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=20)
        close = getattr(started.log_handle, "close", None)
        if callable(close):
            close()


def _wait_for_materialized_service(
    spec: MaterializedArrServiceSpec,
    url: str,
    api_key: str,
    *,
    log_path: Path | None = None,
) -> None:
    deadline = time.monotonic() + MATERIALIZED_ARR_SERVICE_WAIT_SECONDS
    while time.monotonic() < deadline:
        if _materialized_service_ready(url, api_key, spec.status_api_path):
            return
        time.sleep(MATERIALIZED_ARR_SERVICE_POLL_SECONDS)
    log_tail = _read_text_tail(log_path, max_chars=4000) if log_path is not None else ""
    detail = f" Recent {spec.name} log tail:\n{log_tail}" if log_tail else ""
    raise RuntimeError(f"Timed out waiting for materialized {spec.name} service at {url}{spec.status_api_path}.{detail}")


def _read_text_tail(path: Path, *, max_chars: int) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[-max_chars:]
    except OSError:
        return ""


def _materialized_service_ready(url: str, api_key: str, status_api_path: str) -> bool:
    endpoint = url.rstrip("/") + status_api_path
    request = urllib.request.Request(endpoint, headers={"X-Api-Key": api_key})
    try:
        with urllib.request.urlopen(request, timeout=2) as response:
            return 200 <= response.status < 300
    except (OSError, urllib.error.URLError):
        return False


def _find_materialized_service_exe(target_root: Path, spec: MaterializedArrServiceSpec) -> Path | None:
    root = target_root / "apps" / spec.app_dir_name
    direct = root / spec.exe_name
    if direct.is_file():
        return direct
    matches = sorted(path for path in root.rglob(spec.exe_name) if path.is_file())
    return matches[0] if matches else None


def _materialized_service_url_env_name(spec: MaterializedArrServiceSpec) -> str:
    return f"{spec.config_name.upper()}_URL"


def _materialized_service_api_key_env_name(spec: MaterializedArrServiceSpec) -> str:
    return f"{spec.config_name.upper()}_API_KEY"


def invoke_release_campaign_report(
    layout: WorkspaceLayout,
    campaign_options: ReleaseCampaignOptions,
) -> None:
    """Shows the eMuleBB release campaign matrix and latest evidence status."""

    script_path = layout.tests_repo_root / "scripts" / "show-release-campaigns.py"
    if not script_path.is_file():
        raise RuntimeError(f"Missing release campaign reporter: {script_path}")

    args: list[str | Path] = [
        script_path,
        "--test-repo-root",
        layout.tests_repo_root,
        "--campaign",
        campaign_options.campaign,
    ]
    if campaign_options.phase:
        args.extend(["--phase", campaign_options.phase])
    _append_optional_flag(args, campaign_options.show_template, "--template")
    _append_optional_flag(args, campaign_options.json_output, "--json")

    python = get_python_invocation()
    run_native(
        python.command(args),
        label="release campaign report",
        cwd=layout.emule_workspace_root,
        env=_workspace_env(layout),
    )




RUST_REASK_SCENARIOS = ("v1", "v2", "v3", "v4", "clear", "encrypted", "queue-full", "file-not-found")


def invoke_rust_network_proof(
    layout: WorkspaceLayout,
    options: WorkspaceOptions,
    *,
    lane: str,
    reask_scenario: str | None = None,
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
    disposable_iso_entry: int | None = None,
    enable_upnp: bool = False,
    probe_count: int,
    network_timeout_seconds: float,
    observe_seconds: float,
    transfer_timeout_seconds: float,
) -> None:
    """Runs one persisted Rust network-proof lane under the workspace lock."""

    _assert_test_execution_platform_supported(options)
    if reask_scenario is not None and lane != "local-reask":
        raise ValueError("--reask-scenario requires --lane local-reask")
    if (disposable_iso_entry is not None or enable_upnp) and lane != "windows-direct":
        raise ValueError("Port mapping and disposable ISO options require --lane windows-direct")
    if disposable_iso_entry is not None and (disposable_iso_entry < 1 or not complete_transfers or probe_count):
        raise ValueError("--disposable-iso-entry needs a positive row and --complete-transfers without probes")
    scripts = {
        "local-cross": "emulebb-rust-emulebb-cross-client.py",
        "local-kad": "emulebb-rust-emulebb-cross-client.py",
        "local-protocol": "local-ed2k-rust-protocol-combinations.py",
        "local-reask": "emulebb-rust-reask-cross-client.py",
        "windows-direct": "rust-windows-direct-smoke.py",
        "windows-consumer": "rust-consumer-live.py",
        "prepare-corpus": "prepare-rust-direct-corpus.py",
    }
    script = layout.tests_repo_root / "scripts" / scripts[lane]
    if not script.is_file():
        raise RuntimeError(f"Rust network proof runner is missing: {script}")
    args: list[str | Path | float | int] = [script]
    if lane == "prepare-corpus":
        if not inputs or not source_root:
            raise RuntimeError("Corpus preparation requires --inputs and --source-root.")
        args.extend(["--operator-inputs", Path(inputs).resolve(), "--source-root", Path(source_root).resolve(),
                     "--max-candidates", max_candidates])
    elif lane == "windows-consumer":
        if not inputs or not release_zip or not search_term:
            raise RuntimeError(
                "Windows consumer proof requires --inputs, --release-zip, and --search-term."
            )
        args.extend(
            [
                "--inputs",
                Path(inputs).resolve(),
                "--release-zip",
                Path(release_zip).resolve(),
                "--search-term",
                search_term,
                "--max-transfer-bytes",
                max_transfer_bytes,
                "--max-completion-bytes",
                max_completion_bytes,
                "--network-timeout-seconds",
                network_timeout_seconds,
                "--transfer-timeout-seconds",
                transfer_timeout_seconds if complete_transfers else observe_seconds,
            ]
        )
        if complete_transfers:
            args.append("--complete-transfer")
        if replace_running_profile_settings:
            args.extend(
                [
                    "--replace-running-profile-settings",
                    Path(replace_running_profile_settings).resolve(),
                ]
            )
        if restore_operator_executable:
            args.extend(
                [
                    "--restore-operator-executable",
                    Path(restore_operator_executable).resolve(),
                ]
            )
    elif lane == "windows-direct":
        if not inputs:
            raise RuntimeError("Windows direct proof requires an operator-local --inputs allowlist.")
        args.extend(["--inputs", Path(inputs).resolve(), "--observe-seconds", observe_seconds,
                     "--transfer-timeout-seconds", transfer_timeout_seconds, "--probe-count", probe_count])
        if complete_transfers:
            args.append("--complete-transfers")
        if disposable_iso_entry is not None:
            args.extend(["--disposable-iso-entry", disposable_iso_entry])
        if enable_upnp:
            args.append("--enable-upnp")
    else:
        lan_ip = os.environ.get("X_LOCAL_IP", "").strip()
        if not lan_ip:
            raise RuntimeError("Local Rust network proof requires inherited X_LOCAL_IP.")
        if lane == "local-reask":
            # The bilateral runner builds both diagnostic binaries and the server itself.
            args.extend(["--lan-bind-addr", lan_ip, "--keep-artifacts", "--scenario", reask_scenario or "v4"])
        else:
            mfc_exe = (
                layout.output_build_root / "app" / "main" / "x64" /
                "Release" / "diagnostics" / "bin" / "emulebb-diagnostics.exe"
            )
            if not mfc_exe.is_file():
                raise RuntimeError(f"Staged MFC diagnostics executable is missing: {mfc_exe}")
            args.extend(["--app-exe", mfc_exe, "--lan-bind-addr", lan_ip, "--diagnostics", "--keep-artifacts"])
            if lane == "local-protocol":
                args.extend(["--client2-app-exe", mfc_exe])
            if lane == "local-kad":
                args.append("--rust-kad-enabled")
    python = get_python_invocation()
    run_native(
        python.command(args),
        label=f"Rust network proof ({lane})",
        cwd=layout.tests_repo_root,
        env=_workspace_env(layout),
    )


def _native_lan_browse_args(layout: WorkspaceLayout, options: WorkspaceOptions, ed2k_server_exe: Path, *,
                            disconnected: bool, automatic: bool) -> list[str | Path]:
    from .workstreams import _safe_path

    lan_ip = os.environ.get(X_LOCAL_IP_ENV, "").strip()
    if not lan_ip:
        raise RuntimeError(f"Rust native peer browse requires inherited {X_LOCAL_IP_ENV}.")
    validate_lan_ip(lan_ip)

    output = layout.output_root.resolve()
    server = _safe_path(output, ed2k_server_exe)
    receipt = _safe_path(output, server.parent.parent / "build-receipt.json")
    if (server.name != "ed2k-server" or server.parent.name != "bin"
            or not server.is_file() or not receipt.is_file()):
        raise RuntimeError("Rust native peer browse requires a receipt-backed managed ED2K server.")
    server, amule_revision = current_multi_client_inputs(layout, options, server)

    arguments = [
        "--lan-bind-addr", lan_ip, "--ed2k-server-exe", server,
        "--amule-revision", amule_revision,
        "--require-scenario", "rust-downloads-from-stock-emule",
        "--require-scenario", "rust-downloads-from-amule",
        "--verify-peer-browse",
    ]
    if disconnected:
        arguments.append("--verify-disconnected-peer-browse")
    elif automatic:
        arguments.extend(["--verify-automatic-peer-browse", "--fixture-size-bytes", "33554432"])
    else:
        arguments.extend([
            "--native-browse-buckets", "27", "--native-reverse-browse-buckets", "27",
            "--fixture-size-bytes", "33554432",
        ])
    return arguments


def invoke_rust_native_peer_browse(
    layout: WorkspaceLayout,
    options: WorkspaceOptions,
    *,
    ed2k_server_exe: Path | None,
    artifacts_dir: Path | None = None,
    disconnected: bool = False,
    automatic: bool = False,
    linux_publisher: bool = False,
) -> None:
    """Run native LAN browsing or the isolated Linux publisher case through the selected Harness."""
    from .workstreams import _safe_path

    if os.name != "nt" or options.platform != "x64":
        raise RuntimeError("Rust native peer browse requires a Windows x64 host.")
    if layout.emulebb_rust_repo_root is None:
        raise RuntimeError("Rust native peer browse requires selected Rust sources.")
    harness = layout.tests_repo_root
    script = _safe_path(harness, harness / "scripts" / "multi-client-p2p-matrix.py")
    if not script.is_file():
        raise RuntimeError("Selected Harness is missing the multi-client P2P matrix.")
    if artifacts_dir is not None:
        artifacts_dir = _safe_path(layout.output_root, artifacts_dir)
        if artifacts_dir.exists():
            raise RuntimeError("Rust native peer browse requires a new artifacts directory.")

    arguments = ["-B", script, "--configuration", options.configuration]
    if linux_publisher:
        if ed2k_server_exe is not None or disconnected or automatic:
            raise ValueError("The isolated Linux publisher does not accept LAN settings.")
        if options.configuration != "Release":
            raise ValueError("The isolated Linux publisher requires a Release build.")
        _verify_live_rust_stage(layout, linux=True)
        revision = current_amule_input(layout, options, linux=True)
        arguments.extend(["--amule-revision", revision, "--verify-linux-peer-browse"])
    else:
        if ed2k_server_exe is None or (disconnected and automatic):
            raise ValueError("Select one LAN scenario with a managed server.")
        _verify_live_rust_stage(layout, require_registration=True)
        arguments.extend(_native_lan_browse_args(layout, options, ed2k_server_exe,
                                                 disconnected=disconnected, automatic=automatic))
    if artifacts_dir is not None:
        arguments.extend(["--artifacts-dir", artifacts_dir])
    run_native(get_python_invocation().command(arguments), label="Rust native peer browse",
               cwd=harness, env=_workspace_env(layout))


def invoke_rust_wire_identity(
    layout: WorkspaceLayout, options: WorkspaceOptions, *, ed2k_server_exe: Path, artifacts_dir: Path,
) -> None:
    """Verify both Rust wire identities against the frozen stock Windows client."""
    from .rust_runtime_stage import verify_stage
    from .workstreams import _safe_path, resolve_workstream

    if os.name != "nt" or options.platform != "x64":
        raise RuntimeError("Rust wire identity proof requires Windows x64.")
    lan_ip = os.environ.get(X_LOCAL_IP_ENV, "").strip()
    if not lan_ip:
        raise RuntimeError(f"Rust wire identity proof requires inherited {X_LOCAL_IP_ENV}.")
    validate_lan_ip(lan_ip)
    output = layout.output_root.resolve()
    rust = layout.emulebb_rust_repo_root
    harness = layout.tests_repo_root
    registration = resolve_workstream(layout.emule_workspace_root, output, repo=rust) if rust else None
    if registration is None:
        raise RuntimeError("Rust wire identity proof requires a registered Rust and Harness workstream.")
    harness_entry = registration["repositories"].get("emulebb-build-tests")
    if harness_entry is None or Path(harness_entry["path"]) != harness:
        raise RuntimeError("The Harness must share the selected registered Rust workstream.")

    artifacts = _safe_path(output, artifacts_dir)
    if artifacts.exists():
        raise RuntimeError("Rust wire identity proof needs a new artifacts directory.")
    server = _safe_path(output, ed2k_server_exe)
    receipt = _safe_path(output, server.parent.parent / "build-receipt.json")
    if server.name != "ed2k-server" or server.parent.name != "bin" or not server.is_file() or not receipt.is_file():
        raise RuntimeError("Rust wire identity proof requires a receipt-backed eD2K server.")
    data = json.loads(receipt.read_text(encoding="utf-8"))
    # This narrow stock comparison accepts a retained upstream server build; the
    # current-server requirement for cross-client qualification remains separate.
    if not isinstance(data, dict) or data.get("schema") not in {
        "emulebb.ed2k-server-upstream-build/1", "emulebb.ed2k-server-managed-build/1",
    }:
        raise RuntimeError("Rust wire identity proof requires a managed or historical upstream server build receipt.")
    script = _safe_path(harness, harness / "scripts" / "deterministic-two-client-transfer.py")
    if not script.is_file():
        raise RuntimeError("Selected Harness is missing the deterministic transfer verifier.")
    verify_stage(layout, diagnostics=True)
    python = get_python_invocation()
    environment = _workspace_env(layout)
    for mode in ("emulebbRust", "stockEmule072a"):
        run_native(
            python.command([
                "-B", script, "--configuration", options.configuration, "--lan-bind-addr", lan_ip,
                "--client2-identity", "stock_emule", "--ed2k-server-exe", server,
                "--verify-rust-wire-identity", mode, "--artifacts-dir", artifacts / mode,
                "--fixture-size-bytes", "33554432", "--transfer-completion-timeout-seconds", "120",
            ]),
            label=f"Rust wire identity ({mode})", cwd=harness, env=environment,
        )


def invoke_builder_unit_tests(layout: WorkspaceLayout, *, paths: tuple[str, ...]) -> Path:
    """Run only explicit selected-Builder test files and retain source/JUnit proof."""
    import hashlib
    import re
    import xml.etree.ElementTree as ET
    from .artifact_receipts import builder_check_run
    from .git_environment import git_environment
    from .workstreams import _safe_path, _git, resolve_workstream

    def source_git(*arguments):
        return _git(source, "--no-optional-locks", *arguments)

    workspace, output = layout.emule_workspace_root.resolve(), layout.output_root.resolve()
    source = _safe_path(workspace, layout.build_repo_root.absolute())
    if output.is_relative_to(workspace):
        raise RuntimeError("Builder unit output must remain outside source")
    if (not paths or any(not re.fullmatch(r"tests/test_[a-zA-Z0-9_]+\.py", path) for path in paths)):
        raise ValueError("Builder unit tests require explicit flat tests/test_NAME.py paths")
    for name in paths:
        if not _safe_path(source, source / name).is_file():
            raise ValueError("Selected Builder test file does not exist")
    if Path(source_git("rev-parse", "--show-toplevel")).resolve() != source:
        raise RuntimeError("Builder tests must use the selected repository root")
    head = source_git("rev-parse", "HEAD")
    if source_git("status", "--porcelain"):
        raise RuntimeError("Builder unit qualification requires committed clean source")
    environment = git_environment()
    environment.update({key: str(value) for key, value in layout.subprocess_environment().items()})
    registration = resolve_workstream(workspace, output, repo=source)
    with builder_check_run(output, stage="builder-unit",
                           workstream=registration["id"] if registration else None) as (scratch, report):
        environment.update(TEMP=str(scratch), TMP=str(scratch), TMPDIR=str(scratch),
                           PYTHONDONTWRITEBYTECODE="1", PYTHONPYCACHEPREFIX=str(output / "cache/pycache"))
        junit, log = report / "junit.xml", report / "stdout.log"
        command = get_python_invocation().command([
            "-B", "-m", "pytest", *dict.fromkeys(paths), "-q", "-p", "no:cacheprovider",
            "--basetemp", str(scratch / "pytest"), "--junitxml", str(junit)])
        value = {"schema": "emulebb.builder-unit/1", "source": {"path": str(source), "head": head},
                 "command": command, "status": "failed", "exitCode": None}
        started = time.monotonic()
        print(f"Builder unit evidence: {report}", flush=True)
        try:
            with log.open("w", encoding="utf-8", newline="\n") as stream:
                result = subprocess.run(command, cwd=source, env=environment, stdout=stream, stderr=subprocess.STDOUT)
            value["exitCode"] = result.returncode
            if result.returncode:
                raise RuntimeError(f"Builder unit tests failed ({result.returncode}); inspect {log}")
            root = ET.parse(junit).getroot()
            suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
            counts = {name: sum(int(suite.get(name, "0")) for suite in suites)
                      for name in ("tests", "failures", "errors", "skipped")}
            value["junit"] = counts
            if not counts["tests"] or any(counts[name] for name in ("skipped", "failures", "errors")):
                raise RuntimeError("Builder unit JUnit does not prove a passing nonempty suite without skips")
            if source_git("rev-parse", "HEAD") != head or source_git("status", "--porcelain"):
                raise RuntimeError("Selected Builder source changed during unit qualification")
            value["status"] = "passed"
            return report
        except BaseException as error:
            value["error"] = str(error)
            raise
        finally:
            value["elapsedSeconds"] = round(time.monotonic() - started, 3)
            for name, path in (("stdoutSha256", log), ("junitSha256", junit)):
                if path.is_file():
                    with path.open("rb") as stream:
                        value[name] = hashlib.file_digest(stream, "sha256").hexdigest()
            (report / "results.json").write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
            print(f"Builder unit {value['status']}; evidence: {report}", flush=True)


def _rust_validation_sources(layout: WorkspaceLayout) -> dict[str, Path]:
    """Select the same four source roots for locked Rust qualification."""
    from .workstreams import _safe_path

    if layout.emulebb_rust_repo_root is None:
        raise RuntimeError("Rust validation requires selected Rust sources")
    root = layout.emule_workspace_root.resolve()
    sources = {"emulebb-build": layout.build_repo_root, "emulebb-rust": layout.emulebb_rust_repo_root,
               "emulebb-build-tests": layout.tests_repo_root, "emulebb-tooling": layout.tooling_repo_root}
    return {name: _safe_path(root, path) for name, path in sources.items()}


def invoke_rust_clippy(layout: WorkspaceLayout) -> None:
    """Run CI's all-target lint gate locally without staging a binary or starting a matrix."""
    from .build_capacity import limit_native_jobs
    from .local_checks import _source_snapshot
    from .workstreams import _safe_path

    sources = _rust_validation_sources(layout)
    rust = sources["emulebb-rust"]
    gate = _safe_path(rust, rust / "tools/rust_quality_gate.py")
    if not gate.is_file():
        raise RuntimeError("The selected Rust quality gate is missing")
    before = _source_snapshot(sources, clean=True)
    environment = dict(_workspace_env(layout))
    limit_native_jobs(environment)
    ensure_rust_source_cache(layout, prefetch=True)
    run_native(get_python_invocation().command(["-B", gate, "clippy"]), cwd=rust,
               label="Rust workspace Clippy", env=environment)
    if _source_snapshot(sources, clean=True) != before:
        raise RuntimeError("Selected sources changed during Rust Clippy")


def invoke_rust_shared_library_io(layout: WorkspaceLayout, options: WorkspaceOptions, *, action: str,
                                  allow_non_ssd: bool = False,
                                  timeout_seconds: float | None = None,
                                  poll_seconds: float | None = None,
                                  kad_observe_seconds: int | None = None,
                                  kad_sample_seed: int | None = None,
                                  watcher_replay_from: str | None = None,
                                  resume_run_id: str | None = None,
                                  verify_warm_reuse: bool = False,
                                  measure_webui: bool = False) -> None:
    """Invoke only the existing synthetic-library campaign with selected sources."""
    from uuid import uuid4
    from .local_checks import _source_snapshot
    from .workstreams import _safe_path, resolve_workstream

    if action not in {"describe", "prepare", "run", "mixed-transfer", "offerfiles-scale", "lan-startup"}:
        raise ValueError("Invalid shared-library campaign action")
    if type(measure_webui) is not bool:
        raise ValueError("WebUI measurement requires a boolean flag")
    if measure_webui and action != "mixed-transfer":
        raise ValueError("--measure-webui requires mixed-transfer")
    lan_startup = action == "lan-startup"
    if not lan_startup and (kad_observe_seconds is not None or kad_sample_seed is not None):
        raise ValueError("--kad-observe-seconds and --kad-sample-seed require lan-startup")
    if lan_startup:
        kad_observe_seconds = 0 if kad_observe_seconds is None else kad_observe_seconds
        kad_sample_seed = 720 if kad_sample_seed is None else kad_sample_seed
        if type(kad_observe_seconds) is not int or (
            kad_observe_seconds != 0 and not 300 <= kad_observe_seconds <= 604800
        ):
            raise ValueError("--kad-observe-seconds must be 0 or between 300 and 604800")
        if type(kad_sample_seed) is not int or not 0 <= kad_sample_seed < 2**32:
            raise ValueError("--kad-sample-seed must be an unsigned 32-bit integer")
    # WHY: the short LAN overlap window precedes a separate observation period.
    # Reusing the offline scan defaults can miss overlap or hide a startup failure for hours.
    if timeout_seconds is None:
        timeout_seconds = 300.0 if lan_startup else 7200.0
    if poll_seconds is None:
        poll_seconds = 1.0 if lan_startup else 2.0
    if not all(math.isfinite(value) and value > 0 for value in (timeout_seconds, poll_seconds)):
        raise ValueError("Shared-library timeouts must be positive and finite")
    if action in {"describe", "mixed-transfer"} and allow_non_ssd:
        raise ValueError(f"{action} does not override fixture storage admission")
    if verify_warm_reuse and (action != "run" or watcher_replay_from is not None):
        raise ValueError("--verify-warm-reuse requires a full library run without watcher replay")
    if watcher_replay_from is not None and action != "run":
        raise ValueError("watcher replay requires the run action")
    if resume_run_id is not None and (
        action != "offerfiles-scale" or not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9]+", resume_run_id)
    ):
        raise ValueError("Only offerfiles-scale accepts a retained scale run ID")
    if layout.emulebb_rust_repo_root is None:
        raise RuntimeError("Shared-library campaign requires selected Rust sources")
    root, output = layout.emule_workspace_root.resolve(), layout.output_root.resolve()
    sources = _rust_validation_sources(layout)
    rust, harness = sources["emulebb-rust"], sources["emulebb-build-tests"]
    registration = resolve_workstream(root, output, repo=rust)
    script = _safe_path(harness, harness / "scripts/rust-shared-library-io.py")
    if not script.is_file():
        raise RuntimeError("Selected shared-library campaign script is missing")
    before = _source_snapshot(sources, clean=True)
    arguments = ["-B", script, "--rust-repo", rust]
    if registration is not None:
        arguments.append("--registered-stage")
    arguments.append(action)
    if allow_non_ssd:
        arguments.append("--allow-non-ssd")
    environment = _workspace_env(layout)
    if action in {"offerfiles-scale", "lan-startup"}:
        address = str(environment.get(X_LOCAL_IP_ENV) or os.environ.get(X_LOCAL_IP_ENV, "")).strip()
        if not address:
            campaign = "LAN startup" if lan_startup else "OFFERFILES scale"
            raise RuntimeError(f"{campaign} requires inherited {X_LOCAL_IP_ENV}.")
        validate_lan_ip(address)
        if registration is not None:
            from .rust_runtime_stage import verify_stage

            # WHY: Reject a diagnostics-only stage before refreshing the server.
            # Harness still verifies the regular runtime at launch.
            try:
                verify_stage(layout)
            except (OSError, RuntimeError, ValueError) as error:
                raise RuntimeError(
                    f"{action} requires a verified regular Rust runtime ({error}). "
                    "Run python -B -m emule_workspace build clients --client emulebb-rust "
                    f"--workstream {registration['id']}"
                ) from error
        # Keep staging under our existing lock. The Harness rechecks the receipt
        # and current upstream tip before it starts the independent server.
        server = current_ed2k_server_input(layout, options)
        arguments.extend(["--lan-bind-addr", address, "--ed2k-server-exe", server])
        if resume_run_id is not None:
            arguments.extend(["--resume-run-id", resume_run_id])
    if action in {"run", "offerfiles-scale", "lan-startup"}:
        arguments.extend(["--timeout-seconds", str(timeout_seconds), "--poll-seconds", str(poll_seconds)])
        if watcher_replay_from is not None:
            arguments.extend(["--watcher-replay-from", watcher_replay_from])
    receipt = {"schema": "emulebb.shared-library-campaign-source/1", "action": action,
               "sources": before, "status": "failed"}
    if lan_startup:
        arguments.extend(["--kad-observe-seconds", str(kad_observe_seconds), "--kad-sample-seed", str(kad_sample_seed)])
        receipt.update(kadObserveSeconds=kad_observe_seconds, kadSampleSeed=kad_sample_seed,
                       timeoutSeconds=timeout_seconds, pollSeconds=poll_seconds)
    if resume_run_id is not None:
        receipt["resumeRunId"] = resume_run_id
    if verify_warm_reuse:
        arguments.append("--verify-warm-reuse")
        receipt["verifyWarmReuse"] = True
    if measure_webui:
        arguments.append("--measure-webui")
        receipt["measureWebui"] = True
    try:
        run_native(get_python_invocation().command(arguments), label="Rust shared-library I/O",
                   cwd=harness, env=environment)
        if _source_snapshot(sources, clean=True) != before:
            raise RuntimeError("Selected shared-library sources changed during campaign")
        receipt["status"] = "passed"
    finally:
        if action != "describe":
            reports = output / "reports"
            if registration is not None:
                reports = reports / "workstreams" / registration["id"]
            report = _safe_path(output, reports / "shared-library-io-admission" / uuid4().hex)
            report.mkdir(parents=True)
            (report / "sources.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
            print(f"Shared-library source evidence: {report}", flush=True)


def invoke_rust_packet_diagnostics_control(layout: WorkspaceLayout) -> None:
    """Bind the Harness package exclusion control to the registered diagnostics stage."""
    from .artifact_receipts import builder_check_run
    from .rust_runtime_stage import verify_stage
    from .workstreams import _safe_path

    stage = verify_stage(layout, diagnostics=True)
    binary = Path(stage["executable"])
    digest = next(item["sha256"] for item in stage["files"] if item["path"] == "bin/" + binary.name)
    harness = _safe_path(layout.emule_workspace_root.resolve(), layout.tests_repo_root)
    suite = _safe_path(harness, harness / "tests/python/test_smoke_rust_release_package.py")
    test = "test_staged_packet_diagnostics_fails_public_package_check"
    with builder_check_run(layout.output_root.resolve(), stage="rust-release-package",
                           workstream=stage["workstream"]) as (scratch, reports):
        base = scratch / "pytest"
        xml = reports / "diagnostics-control.xml"
        env = {**_workspace_env(layout), "PYTHONDONTWRITEBYTECODE": "1",
               "TEMP": scratch, "TMP": scratch, "TMPDIR": scratch}
        run_native(get_python_invocation().command([
            "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", "native", "-s",
            "--basetemp", base, "--junitxml", xml, f"{suite}::{test}",
        ]), label="Rust packet diagnostics exclusion control", cwd=harness, env=env)
        # WHY: pytest can exit successfully on a skip. Require fresh proof from this run.
        controls = list(base.rglob("diagnostics-control.json"))
        if len(controls) != 1 or not xml.is_file() or not xml.stat().st_size:
            raise RuntimeError("Expected one diagnostics control receipt and its JUnit report")
        receipt = _safe_path(base, controls[0]).read_bytes()
        proof = json.loads(receipt)
        if (not isinstance(proof, dict) or proof.get("publicationEligible") is not False
                or proof.get("sourceSha") != stage["source"]["revision"]
                or proof.get("target") != stage["target"] or proof.get("executableSha256") != digest):
            raise RuntimeError("Diagnostics control receipt does not match the non-public diagnostics stage")
        (reports / "diagnostics-control.json").write_bytes(receipt)
        print(f"Packet diagnostics control evidence for {stage['source']['revision']}: {reports}")


def invoke_rust_profile_imports(layout: WorkspaceLayout) -> None:
    """Use the same published fixture, native Harness entry and verifier as Stable."""
    from tempfile import TemporaryDirectory

    from .artifact_receipts import builder_check_run
    from .release_support import _emulebb_rust_workspace_version
    from .rust_runtime_stage import verify_stage
    from .workstreams import _safe_path

    if os.name != "nt":
        raise RuntimeError("test rust-profile-imports requires native Windows")
    workspace = layout.emule_workspace_root.resolve()
    if layout.emulebb_rust_repo_root is None:
        raise RuntimeError("test rust-profile-imports requires the selected Rust repository")
    rust = _safe_path(workspace, layout.emulebb_rust_repo_root)
    harness = _safe_path(workspace, layout.tests_repo_root)
    verifier = _safe_path(workspace, rust / "tools/nightly_release.py")
    suite = _safe_path(workspace, harness / "tests/python/test_profile_import_job.py")
    if not verifier.is_file() or not suite.is_file():
        raise RuntimeError("Missing selected Windows profile import verifier or Harness suite")
    stage = verify_stage(layout)
    version = _emulebb_rust_workspace_version(rust)
    if stage["target"] != "x86_64-pc-windows-msvc":
        raise RuntimeError("The published Windows upgrade fixture requires the x64 stage")
    identity = subprocess.run([stage["executable"], "--version"], cwd=rust, capture_output=True,
                              text=True, timeout=20, check=True).stdout.strip()
    expected = f"emulebb-rust {version} (stable; x64; {stage['source']['revision']})"
    if identity != expected:
        raise RuntimeError("Windows imports require the exact Stable client. Run package-emulebb-rust "
                           f"--stable-rehearsal --workstream {stage['workstream']} first")
    output = layout.output_root.resolve()
    python = get_python_invocation()
    with (
        builder_check_run(output, stage="rust-profile-imports",
                          workstream=stage["workstream"]) as (scratch, report_dir),
        TemporaryDirectory(prefix="fixture-", dir=scratch) as fixture,
    ):
        env = {**_workspace_env(layout), "PYTHONDONTWRITEBYTECODE": "1",
               "TEMP": scratch, "TMP": scratch, "TMPDIR": scratch}
        previous = Path(fixture) / "published-nightly-windows-x64.zip"
        run_native(python.command(["-B", verifier, "profile-upgrade-fixture", "--output", previous]),
                   label="Verify the published Windows upgrade fixture", cwd=rust, env=env)
        report = report_dir / "profile-upgrade.xml"
        (report_dir / "stage.json").write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
        # The native Harness prefers a ZIP over a binary. Do not let a prior
        # package selection replace the verified workstream executable.
        native = {**env, "EMULEBB_IMPORT_TEST_WINDOWS_ZIP": "",
                  "EMULEBB_IMPORT_TEST_BINARY": stage["executable"],
                  "EMULEBB_IMPORT_TEST_PREVIOUS_WINDOWS_ZIP": previous}
        test = "test_operator_import_reuses_shareddir_hashes_with_existing_profile"
        run_native(python.command(["-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", "native",
                                   "--basetemp", scratch / "pytest", "--junitxml", report,
                                   f"{suite}::{test}"]),
                   label="Windows stock and MFC profile imports", cwd=harness, env=native)
        run_native(python.command(["-B", verifier, "verify-windows-profile-imports",
                                   "--report", report, "--source-root", rust]),
                   label="Verify the Windows profile import matrix", cwd=rust, env=env)
        print(f"Windows import evidence for {stage['source']['revision']}: {report}")


def invoke_rust_rest_openapi(layout: WorkspaceLayout) -> None:
    """Run the persisted REST campaign against selected sources under the CLI lock."""
    from .workstreams import _safe_path, resolve_workstream

    workspace = layout.emule_workspace_root.resolve()
    if layout.emulebb_rust_repo_root is None:
        raise RuntimeError("test rust-rest-openapi requires the selected Rust repository")
    rust = _safe_path(workspace, layout.emulebb_rust_repo_root)
    harness = _safe_path(workspace, layout.tests_repo_root)
    script = _safe_path(workspace, harness / "scripts/rust-rest-openapi-ci.py")
    contract = _safe_path(workspace, layout.tooling_repo_root /
                          "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml")
    if not rust.is_dir() or not script.is_file() or not contract.is_file():
        raise RuntimeError("test rust-rest-openapi requires existing selected Rust, Harness script and OpenAPI contract")
    registration = resolve_workstream(workspace, layout.output_root, repo=rust)
    arguments = ["-B", script, "--rust-repo", rust, "--openapi-contract", contract]
    if registration is not None:
        arguments.append("--registered-stage")
    run_native(get_python_invocation().command(arguments), label="Rust REST/OpenAPI conformance",
               cwd=harness, env=_workspace_env(layout))


def invoke_rust_windows_vpn(layout: WorkspaceLayout, *, inputs: Path, transition_timeout: float) -> None:
    """Run the selected native VPN harness under the Builder lock."""
    if os.name != "nt":
        raise RuntimeError("test rust-windows-vpn requires native Windows")
    inputs = inputs.resolve(strict=True)
    if inputs.is_relative_to(layout.emule_workspace_root.resolve()):
        raise RuntimeError("Keep the VPN wire inputs outside the workspace")
    _invoke_registered_rust_network(
        layout, "smoke-rust-windows-vpn.py", "Rust Windows VPN wire qualification",
        "--inputs", inputs, "--transition-timeout", str(transition_timeout),
    )


def invoke_rust_upload_wait_recovery(layout: WorkspaceLayout) -> None:
    """Run the single-slot loopback test with the registered daemon and Harness."""
    _invoke_registered_rust_network(layout, "rust-upload-wait-recovery.py", "Rust upload wait recovery")


def invoke_rust_server_admission(layout: WorkspaceLayout, *, server_revision: str) -> None:
    """Require the exact managed upstream artifact for listener admission checks."""
    if not re.fullmatch(r"[a-f0-9]{40}", server_revision):
        raise ValueError("Expected the full lowercase upstream server commit SHA")
    _invoke_registered_rust_network(
        layout, "local-ed2k-server-state-campaign.py", "Rust server admission",
        "--server-admission", "--server-revision", server_revision,
    )


def invoke_rust_partial_source_exchange(layout: WorkspaceLayout) -> None:
    """Use the two-client transfer fixture without running the lease campaign."""
    _invoke_registered_rust_network(
        layout, "smoke-rust-nat-lease.py", "Rust partial source exchange", "--partial-source-exchange",
    )


def invoke_rust_buddy_keepalive(layout: WorkspaceLayout) -> None:
    """Run a Linux transport comparison separately from daemon qualification."""
    _invoke_registered_rust_network(
        layout, "smoke-rust-nat-lease.py", "Linux Buddy keepalive comparison", "--buddy-keepalive",
    )


def invoke_rust_server_recheck(layout: WorkspaceLayout) -> None:
    """Keep the scripted recheck isolated from upstream server parity runs."""
    _invoke_registered_rust_network(
        layout, "local-ed2k-server-state-campaign.py", "Rust IPv4 firewall recheck", "--firewall-recheck",
    )


def invoke_rust_nat_lease(layout: WorkspaceLayout, *, gluetun_control: bool = False,
                          gateway_restart: str | None = None, port_restart: bool = False,
                          cached_reader_options: WorkspaceOptions | None = None) -> None:
    """Run the selected lease campaign, optionally with a native reader across restarts."""
    if cached_reader_options is not None and not port_restart:
        raise ValueError("The cached reader requires port restart")
    if port_restart:
        if gluetun_control or gateway_restart is not None:
            raise ValueError("Port restart requires a separate isolated guest")
        reader_flags: tuple[str, ...] = ()
        if cached_reader_options is not None:
            _verify_live_rust_stage(layout, linux=True)
            revision = current_amule_input(layout, cached_reader_options, linux=True)
            reader_flags = ("--amule-revision", revision)
        _invoke_registered_rust_network(layout, "smoke-rust-nat-lease.py", "Rust automatic port restart",
                                        "--port-restart", *reader_flags)
        return
    if gateway_restart is not None:
        if gluetun_control or gateway_restart not in {"both", "nat_pmp_v0", "pcp_v2"}:
            raise ValueError("Select only a supported gateway restart protocol")
        _invoke_registered_rust_network(layout, "smoke-rust-nat-lease.py", "Rust gateway restart",
                                        "--gateway-restart", gateway_restart)
        return
    flags = ("--gluetun-control",) if gluetun_control else ()
    label = "Rust Gluetun control qualification" if gluetun_control else "Rust NAT-PMP lease qualification"
    _invoke_registered_rust_network(layout, "smoke-rust-nat-lease.py", label, *flags)


def _invoke_registered_rust_network(layout: WorkspaceLayout, script_name: str, label: str,
                                    *options: str | Path) -> None:
    from .workstreams import _safe_path, resolve_workstream

    workspace = layout.emule_workspace_root.resolve()
    if layout.emulebb_rust_repo_root is None:
        raise RuntimeError("Select a Rust workstream for this network campaign")
    rust = _safe_path(workspace, layout.emulebb_rust_repo_root)
    registration = resolve_workstream(workspace, layout.output_root, repo=rust)
    if registration is None:
        raise RuntimeError("This network campaign requires a registered Rust workstream")
    harness = _safe_path(workspace, layout.tests_repo_root)
    script = _safe_path(workspace, harness / "scripts" / script_name)
    if not script.is_file():
        raise RuntimeError(f"The selected Harness checkout is missing {script_name}")
    arguments = ["-B", script, "--rust-repo", rust, *options]
    run_native(get_python_invocation().command(arguments), label=label,
               cwd=harness, env=_workspace_env(layout))


def invoke_rust_armv7_resource(
    layout: WorkspaceLayout, *, archive: Path, archive_sha256: str, manifest_sha256: str,
    inputs: Path, inputs_sha256: str, preflight: bool,
) -> Path:
    """Select clean registered sources for the 256 MiB local ARMv7 regression."""
    from uuid import uuid4

    from .local_checks import _source_snapshot
    from .workstreams import _safe_path, resolve_workstream

    workspace, output = layout.emule_workspace_root.resolve(), layout.output_root.resolve()
    if layout.emulebb_rust_repo_root is None or os.environ.get("GITHUB_ACTIONS") == "true":
        raise RuntimeError("Use a local Rust workstream for the ARMv7 resource test")
    sources = _rust_validation_sources(layout)
    rust, harness = sources["emulebb-rust"], sources["emulebb-build-tests"]
    if resolve_workstream(workspace, output, repo=rust) is None:
        raise RuntimeError("This resource campaign requires a registered Rust workstream")
    archive, inputs = (_safe_path(output, path.absolute()) for path in (archive, inputs))
    before = _source_snapshot(sources, clean=True)
    label = "armv7-" + uuid4().hex
    report = _safe_path(output, output / "reports/armv7-local" / label)
    report.mkdir(parents=True)
    arguments = [
        "-B", "-m", "emule_test_harness.armv7_local_resource", "--run-id", label,
        "--rust", rust, "--builder", sources["emulebb-build"], "--tooling", sources["emulebb-tooling"],
        "--source-sha", before["emulebb-rust"]["revision"], "--harness-sha", before["emulebb-build-tests"]["revision"],
        "--package", archive, archive_sha256, "--manifest-sha256", manifest_sha256,
        "--inputs", inputs, inputs_sha256,
    ]
    if preflight:
        arguments.append("--preflight")
    receipt = {"schema": "emulebb.armv7-local-sources/1", "sources": before, "status": "failed",
               "preflightOnly": preflight, "publicationEligible": False}
    print(f"ARMv7 resource evidence: {report}", flush=True)
    try:
        run_native(get_python_invocation().command(arguments), label="ARMv7 mixed resource workload",
                   cwd=harness, env=_workspace_env(layout))
        if before != _source_snapshot(sources, clean=True):
            raise RuntimeError("Selected sources changed during ARMv7 validation")
        evidence = json.loads((report / "preflight.json").read_bytes())
        if evidence["status"] != "verified" or evidence["inputsSha256"] != inputs_sha256:
            raise RuntimeError("Missing ARMv7 input proof")
        if not preflight:
            result = json.loads((report / "runtime/resource-regression.json").read_bytes())
            if (result.get("status") != "passed" or result.get("hostLifecycleVerified") is not True
                    or result.get("mediaReceiptSha256") != evidence["mediaSha256"]
                    or result.get("packageSha256") != archive_sha256 or result.get("manifestSha256") != manifest_sha256):
                raise RuntimeError("Missing the verified ARMv7 overlap result")
        receipt["status"] = "passed"
        return report
    finally:
        (report / "sources.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


def _complete_mobile_webui(proof: object) -> bool:
    """Require independent successes for every engine and phone width."""
    if not isinstance(proof, dict) or proof.get("status") != "passed":
        return False
    cases = proof.get("cases")
    pending = {(engine, width) for engine in ("chromium", "webkit") for width in (320, 390)}
    if not isinstance(cases, list) or len(cases) != len(pending):
        return False
    checks = ("administration", "settingsRestored", "sessionInterrupted", "cleanup")
    for case in cases:
        if not isinstance(case, dict):
            return False
        engine, width = case.get("engine"), case.get("width")
        if (not isinstance(engine, str) or type(width) is not int or (engine, width) not in pending
                or any(case.get(key) is not True for key in checks)):
            return False
        pending.remove((engine, width))
    return True


def invoke_rust_release_package(
    layout: WorkspaceLayout, options: WorkspaceOptions, *, release_dir: Path,
    release_version: str, target_os: str, linux_libc: str | None = None, linux_install: str | None = None,
    verify_profile_ownership: bool = False, render_webui: bool = False,
    expected_channel: str | None = None,
    capture_public_webui: bool = False, verify_mobile_webui: bool = False,
) -> Path:
    """Smoke exact selected-source packages through the existing native Harness owner."""
    from .artifact_receipts import builder_check_run
    from .local_checks import _source_snapshot
    from .release import _is_release_version
    from .workstreams import _safe_path, resolve_workstream

    workspace, output = layout.emule_workspace_root.resolve(), layout.output_root.resolve()
    if layout.emulebb_rust_repo_root is None:
        raise RuntimeError("test rust-release-package requires selected Rust sources")
    sources = _rust_validation_sources(layout)
    rust, harness = sources["emulebb-rust"], sources["emulebb-build-tests"]
    registration = resolve_workstream(workspace, output, repo=rust)
    script = _safe_path(harness, harness / "scripts/smoke-rust-release-package.py")
    release_dir = _safe_path(output, release_dir.absolute())
    if not release_dir.is_dir() or not script.is_file():
        raise RuntimeError("Package smoke requires an existing OUTPUT release directory and selected Harness script")
    if not _is_release_version(release_version) or (linux_libc is not None and target_os != "linux"):
        raise ValueError("Package smoke requires a valid release version; --linux-libc requires Linux")
    if expected_channel is not None and expected_channel not in RUST_PACKAGE_SMOKE_CHANNELS:
        raise ValueError("Package smoke requires a supported expected channel")
    if capture_public_webui and not (render_webui and expected_channel):
        raise ValueError("Public capture requires rendered WebUI and explicit expected channel")
    if verify_mobile_webui:
        if not (verify_profile_ownership and render_webui and expected_channel == "stable"):
            raise ValueError("--verify-mobile-webui requires --verify-profile-ownership, --render-webui "
                             "and --expected-channel stable")
        if (options.platform not in ("x64", "ARM64") or linux_install is not None or capture_public_webui
                or (target_os, linux_libc) not in (("windows", None), ("linux", "gnu"), ("linux", "musl"))):
            raise ValueError("--verify-mobile-webui requires a fresh x64 or ARM64 Windows ZIP or Linux GNU/musl archive "
                             "without public capture")
    before = _source_snapshot(sources, clean=True)
    environment = dict(_workspace_env(layout))
    with builder_check_run(output, stage="rust-release-package",
                           workstream=registration["id"] if registration else None) as (scratch, report):
        environment.update(TEMP=str(scratch), TMP=str(scratch), TMPDIR=str(scratch), PYTHONDONTWRITEBYTECODE="1")
        arguments = ["-B", script, "--release-dir", release_dir, "--release-version", release_version,
                     "--rust-repo", rust, "--target-os", target_os, "--platform", options.platform,
                     "--expected-source-sha", before["emulebb-rust"]["revision"], "--report-path", report / "report.json",
                     "--failure-report-path", report / "failure.json"]
        if linux_libc:
            arguments.extend(["--linux-libc", linux_libc])
        if linux_install:
            arguments.extend(["--linux-install", linux_install])
        if verify_profile_ownership:
            arguments.append("--verify-profile-ownership")
        if render_webui:
            arguments.append("--render-webui")
        if verify_mobile_webui:
            arguments.append("--verify-mobile-webui")
        if expected_channel is not None:
            arguments.extend(["--expected-channel", expected_channel])
        if capture_public_webui:
            arguments.append("--capture-public-webui")
        # WHY: retain orchestration provenance separately from the persisted runner's
        # package/SBOM/CPU/restart proof; a changed clean support HEAD cannot borrow it.
        receipt = {"schema": "emulebb.rust-package-smoke-source/1", "sources": before, "status": "failed"}
        print(f"Native package smoke evidence: {report}", flush=True)
        try:
            run_native(get_python_invocation().command(arguments), label="Rust native package smoke", cwd=harness, env=environment)
            if _source_snapshot(sources, clean=True) != before:
                raise RuntimeError("Selected package-smoke source set changed during validation")
            result_path = _safe_path(report, report / "report.json")
            if not result_path.is_file():
                raise RuntimeError("Native package smoke did not retain its result")
            result = json.loads(result_path.read_text(encoding="utf-8"))
            if (not isinstance(result, dict) or result.get("schema") != "emulebb.rust.package-smoke/3"
                    or result.get("status") != "passed" or result.get("sourceSha") != before["emulebb-rust"]["revision"]
                    or result.get("harnessSha") != before["emulebb-build-tests"]["revision"]
                    or not isinstance(result.get("results"), list) or not result["results"]
                    or (report / "failure.json").exists()
                    or any(not isinstance(row, dict) or row.get("status") != "passed"
                           or row.get("sourceSha") != result["sourceSha"] for row in result["results"])):
                raise RuntimeError("Native package smoke evidence is incomplete or belongs to another source")
            # WHY: an older Harness can report a desktop success without exercising either phone browser.
            if verify_mobile_webui and any(
                not _complete_mobile_webui(row.get("webuiMobile")) for row in result["results"]
            ):
                raise RuntimeError("Packaged mobile WebUI evidence is incomplete")
            receipt["status"] = "passed"
            return report
        finally:
            (report / "sources.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


_LIBTEST_SUMMARY = re.compile(r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;")


def validate_rust_test_target(
    test_target: str | tuple[str, ...] | None, packages: tuple[str, ...], *, library_only: bool, affected_since: str | None,
    ignored_only: bool = False, test_filter: str | None = None,
) -> tuple[str, ...]:
    """Batch explicit targets while keeping diagnostic filters scoped to one binary."""
    targets = (test_target,) if isinstance(test_target, str) else test_target or ()
    if len(targets) > 1 and (ignored_only or test_filter is not None):
        raise ValueError("Use a single --test-target with --ignored or --filter.")
    if ignored_only and ((not targets and not library_only) or not (test_filter or "").strip()):
        raise ValueError("--ignored requires --lib or --test-target and a non-empty exact --filter.")
    if not targets and not ignored_only:
        return ()
    if targets and (library_only or affected_since is not None):
        raise ValueError("--test-target cannot be combined with --lib or --affected-since.")
    if ignored_only and affected_since is not None:
        raise ValueError("--ignored cannot be combined with --affected-since.")
    if len(packages) != 1 or not packages[0] or any(char in packages[0] for char in "*?[]"):
        option = "--ignored" if ignored_only else "--test-target"
        raise ValueError(f"{option} requires exactly one explicit --package.")
    if any(not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", target) for target in targets):
        raise ValueError("--test-target requires an exact Cargo integration target name.")
    if len(set(targets)) != len(targets):
        raise ValueError("Repeated --test-target names must be distinct.")
    return targets


def invoke_rust_unit_tests(
    layout: WorkspaceLayout, *, packages: tuple[str, ...] = (), library_only: bool = False,
    refresh_workspace_lock: bool = False,
    features: tuple[str, ...] = (), test_filter: str | None = None, nocapture: bool = False,
    affected_since: str | None = None, test_target: str | tuple[str, ...] | None = None, ignored_only: bool = False,
    release: bool = False,
) -> None:
    """Run Rust tests with per-run scratch, preserving it only for diagnosis."""
    from uuid import uuid4
    from .build_capacity import limit_native_jobs
    from .storage import remove_storage_tree
    from .workstreams import _safe_path

    targets = validate_rust_test_target(test_target, packages, library_only=library_only, affected_since=affected_since,
                                        ignored_only=ignored_only, test_filter=test_filter)
    if affected_since is not None and (packages or refresh_workspace_lock):
        raise ValueError("--affected-since cannot be combined with --package or --refresh-workspace-lock.")
    extra_args = []
    if features:
        extra_args.append("--features=" + ",".join(features))
    if test_filter is not None or nocapture:
        extra_args.append("--")
        if nocapture:
            extra_args.append("--nocapture")
        if ignored_only:
            extra_args.extend(("--ignored", "--exact"))
        if test_filter is not None:
            # Keep the filter literal and outside Cargo/libtest option parsing.
            extra_args.extend(["--", test_filter])
    matched_filter = False

    def observe_test_summary(line: str) -> None:
        nonlocal matched_filter
        if summary := _LIBTEST_SUMMARY.match(line):
            counts = summary.groups()[:2] if ignored_only else summary.groups()
            matched_filter |= any(int(count) for count in counts)

    marker = None
    try:
        environment = dict(_workspace_env(layout))
        limit_native_jobs(environment)
        output = layout.output_root.resolve()
        scratch_root = output / "tmp/rust-unit"
        scratch = _safe_path(output, scratch_root / uuid4().hex)
        scratch.mkdir(parents=True)
        marker = scratch / ".run.json"
        marker.write_text(json.dumps({"status": "running", "pid": os.getpid()}), encoding="utf-8")
        # WHY: runtime fixtures and metadata tests historically used different
        # temp roots. Point both at the same owned directory in the child.
        environment.update(
            EMULEBB_RUST_TEST_SCRATCH=str(scratch), TEMP=str(scratch), TMP=str(scratch), TMPDIR=str(scratch),
        )
        selected_packages = packages or None
        if affected_since is not None:
            selected_packages = affected_rust_packages(
                layout.emulebb_rust_repo_root, affected_since, environment, features=features,
            )
            if selected_packages == () and test_filter is not None:
                raise RuntimeError(f"No affected Rust packages to run for test filter {test_filter!r}.")
        if refresh_workspace_lock:
            # WHY: explicit authoring may add workspace crates or registry
            # dependencies. Workspace-only resolution retains unrelated pins;
            # normal CI still uses the unchanged locked test command.
            run_native(
                ["cargo", "update", "--workspace"],
                label="eMuleBB Rust workspace lock refresh",
                cwd=layout.emulebb_rust_repo_root,
                env=environment,
            )
        if selected_packages != ():
            args = ["cargo", "test", "--locked"]
            if release:
                args.append("--release")
            if library_only:
                args.append("--lib")
                print("Running library unit tests for developer feedback.", flush=True)
            args.extend([argument for name in selected_packages for argument in ("-p", name)]
                        if selected_packages else ["--workspace"])
            for target in targets:
                args.extend(["--test", target])
            ensure_rust_source_cache(layout, prefetch=True)
            run_native(
                [*args, *extra_args],
                label="eMuleBB Rust tests",
                cwd=layout.emulebb_rust_repo_root,
                env=environment,
                stdout_line=observe_test_summary if test_filter is not None else None,
            )
            if test_filter is not None and not matched_filter:
                if ignored_only:
                    raise RuntimeError(f"Rust test filter {test_filter!r} did not execute an ignored test.")
                raise RuntimeError(f"Rust test filter {test_filter!r} matched no tests.")
    except BaseException:
        if marker is not None:
            try:
                _safe_path(output, marker).write_text(
                    json.dumps({"status": "failed", "pid": os.getpid()}), encoding="utf-8",
                )
            except (OSError, RuntimeError) as exc:
                print(f"Could not mark Rust test scratch as failed: {exc}")
            print(f"Retained Rust test scratch: {scratch}")
        raise
    else:
        remove_storage_tree(scratch_root, scratch)
    finally:
        # `cargo test` can materialize binary targets even when the selected
        # package is a library. Keep the staged tools path as the sole runnable
        # workspace location on both successful and failed test runs.
        remove_rust_target_runtime_artifacts(layout)


def invoke_rust_webui_tests(layout: WorkspaceLayout, *, unit_only: bool = False) -> None:
    """Delegate the locked WebUI/browser gates to their selected source owner."""
    rust_root = layout.emulebb_rust_repo_root
    if rust_root is None:
        raise RuntimeError("test rust-webui requires the emulebb-rust repository.")
    script = rust_root / "tools/test_webui.py"
    if not script.is_file():
        raise RuntimeError("test rust-webui requires the persisted Rust tools/test_webui.py owner.")
    # WHY: this source-owned helper also controls browser installation, caches,
    # staging and screenshots. A second npm sequence drifts from its CI gates.
    args: list[str | Path] = ["-B", script]
    if unit_only:
        args.append("--unit-only")
    workspace_env = _workspace_env(layout)
    environment = {**os.environ, **{name: str(path) for name, path in workspace_env.items()}}
    tools = rust_validation_tools(rust_root, workspace_env[WORKSPACE_OUTPUT_ROOT_ENV], environment, names=("node", "npm"))
    bind_rust_validation_tools(tools, environment)
    run_native(get_python_invocation().command(args), label="Rust WebUI tests",
               cwd=rust_root, env=environment)


def invoke_fake_kad_trust_soak(
    layout: WorkspaceLayout,
    options: WorkspaceOptions,
    soak_options: FakeKadTrustSoakOptions,
) -> None:
    """Runs the focused fake-file/Kad trust live soak."""

    _assert_test_execution_platform_supported(options)
    app_root = layout.get_app_variant(layout.test_targets.test_run_variant).path
    script_path = layout.tests_repo_root / "scripts" / "fake-kad-trust-soak.py"
    if not script_path.is_file():
        raise RuntimeError(f"Missing fake/Kad trust soak runner: {script_path}")

    args: list[str | Path | float | int] = [
        script_path,
        "--app-root",
        app_root,
        "--configuration",
        options.configuration,
        "--duration-seconds",
        soak_options.duration_seconds,
        "--cycle-pause-seconds",
        soak_options.cycle_pause_seconds,
        "--search-observation-timeout-seconds",
        soak_options.search_observation_timeout_seconds,
        "--resource-sample-interval-seconds",
        soak_options.resource_sample_interval_seconds,
        "--min-result-rows",
        soak_options.min_result_rows,
        "--min-kad-publish-info-rows",
        soak_options.min_kad_publish_info_rows,
        "--max-failed-cycles",
        soak_options.max_failed_cycles,
        "--p2p-bind-interface-name",
        soak_options.p2p_bind_interface_name,
    ]
    if soak_options.live_wire_inputs_file:
        args.extend(["--live-wire-inputs-file", _resolve_workspace_argument(layout, soak_options.live_wire_inputs_file)])
    _append_optional_flag(args, soak_options.keep_artifacts, "--keep-artifacts")
    _append_optional_flag(args, soak_options.keep_running, "--keep-running")
    _append_optional_flag(args, soak_options.skip_live_seed_refresh, "--skip-live-seed-refresh")
    _append_optional_flag(args, soak_options.require_kad_connected, "--require-kad-connected")

    python = get_python_invocation()
    _run_live_native(
        layout,
        python.command(args),
        label="fake/Kad trust soak",
        test_network=soak_options.test_network,
        cwd=layout.emule_workspace_root,
        env=_test_network_env(
            layout,
            test_network=soak_options.test_network,
            vpn_interface_name=soak_options.p2p_bind_interface_name,
            require_vpn=True,
        ),
    )








def _append_optional_flag(args: list, enabled: bool, flag: str) -> None:
    if enabled:
        args.append(flag)


def _workspace_env(layout: WorkspaceLayout) -> dict[str, Path]:
    """Returns the mandatory root environment passed to child test scripts."""

    return layout.subprocess_environment()


def _append_lan_bind_addr(args: list[str | Path | float], env: dict[str, str]) -> None:
    lan_bind_address = _lan_bind_address_from_env(env)
    if lan_bind_address:
        args.extend(["--lan-bind-addr", lan_bind_address])


def _run_live_native(
    layout: WorkspaceLayout,
    command: Sequence[str | os.PathLike[str]],
    *,
    label: str,
    cwd: Path,
    env: dict[str, str],
    test_network: TestNetwork,
) -> None:
    retried_after_upnp_restart = False
    while True:
        completed = run_native(command, label=label, cwd=cwd, env={**_workspace_env(layout), **env}, allow_failure=True)
        if int(getattr(completed, "returncode", 0) or 0) == 0:
            return

        if test_network in {"vpn", "all"} and not retried_after_upnp_restart:
            restart = restart_hide_me_after_upnp_failure_if_requested(_recent_live_failure_text(layout))
            if restart.get("requested"):
                retried_after_upnp_restart = True
                continue
        raise RuntimeError(f"{label} failed with exit code {completed.returncode}.")


def _recent_live_failure_text(layout: WorkspaceLayout) -> str:
    candidates: list[Path] = []
    for root in (layout.output_reports_root, layout.output_artifacts_root):
        if root.is_dir():
            candidates.extend(path for path in root.rglob("*.json") if path.is_file())
            candidates.extend(path for path in root.rglob("emulebb*.log") if path.is_file())

    def sort_key(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    fragments: list[str] = []
    for path in sorted(candidates, key=sort_key, reverse=True)[:32]:
        try:
            fragments.append(path.read_text(encoding="utf-8", errors="replace")[:65536])
        except OSError:
            continue
    return "\n".join(fragments)


def _hide_me_registration_paths(app_exe: Path) -> list[Path]:
    return [app_exe]


def _ensure_hide_me_split_tunnel_for_live(
    *,
    test_network: TestNetwork,
    p2p_bind_interface_name: str,
    app_exe: Path,
) -> dict[str, object]:
    """Ensures hide.me sees the eMuleBB executable before public live tests start."""

    if test_network not in {"vpn", "all"}:
        return {"enabled": False, "reason": f"test_network={test_network} does not use VPN"}
    required = p2p_bind_interface_name.strip().casefold() == "hide.me"
    return ensure_split_tunnel_apps(_hide_me_registration_paths(app_exe), required=required)


def _live_e2e_materialize_test_install(live_options: LiveE2eOptions) -> bool:
    if live_options.plan_only:
        return False
    return live_options.materialize_test_install or live_options.profile in INSTALLER_BACKED_LIVE_E2E_PROFILES


def _live_e2e_requires_startup_diagnostics_workspace_build(live_options: LiveE2eOptions) -> bool:
    """Returns whether workspace-app live E2E needs the startup diagnostics compile flag."""

    return not live_options.plan_only and live_options.startup_trace_mode == "required"


def _live_e2e_effective_test_network(live_options: LiveE2eOptions) -> TestNetwork:
    if (
        live_options.profile in INSTALLER_BACKED_LIVE_E2E_PROFILES
        and live_options.test_network == "default"
        and not live_options.suites
    ):
        return "vpn"
    return live_options.test_network


def _pre_materialize_lan_bind_address(
    layout: WorkspaceLayout,
    live_options: LiveE2eOptions,
    *,
    materialize_test_install: bool,
    test_network: TestNetwork,
) -> str | None:
    """Resolves only the LAN controller bind address needed before materialization."""

    if not materialize_test_install:
        return None
    if test_network not in {"lan", "vpn", "all"}:
        return None
    context = resolve_workspace_network_context(
        workspace_root=layout.workspace_root,
        output_root=layout.output_build_root.parent,
        test_network="lan",
        require_lan=True,
    )
    return _lan_bind_address_from_env(context.env())


def _live_e2e_test_install_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-pid{os.getpid()}"


def _resolve_live_e2e_app_exe(
    layout: WorkspaceLayout,
    app_root: Path,
    app_exe: Path | None,
    options: WorkspaceOptions,
) -> Path:
    """Returns the eMuleBB executable path used by live E2E runners."""

    if app_exe is not None:
        return app_exe
    variant = next((candidate for candidate in layout.app_variants if candidate.path.resolve() == app_root.resolve()), None)
    if variant is None:
        raise RuntimeError(f"Cannot map app root to a configured variant: {app_root}")
    return app_build_binary_path(
        layout,
        variant.name,
        options.configuration,
        options.platform,
        executable_name=APP_EXE_NAME,
    )


def _build_mfc_packet_oracle(layout: WorkspaceLayout, options: WorkspaceOptions) -> Path:
    """Startup tracing alone does not emit process-bound packet diagnostics."""
    build_apps(layout, options, clean=False, app_variant_names=("main",), enable_diagnostics=True)
    executable = app_build_binary_path(
        layout, "main", options.configuration, options.platform, executable_name=DIAGNOSTICS_APP_EXE_NAME,
    )
    if not executable.is_file():
        raise RuntimeError(f"Missing MFC packet diagnostics executable after build: {executable}")
    return executable



def _resolve_live_e2e_client2_app_exe(
    layout: WorkspaceLayout,
    options: WorkspaceOptions,
    _live_options: LiveE2eOptions,
) -> Path | None:
    """Returns the standard MFC peer when no packet diagnostics are needed."""

    candidate = _resolve_live_e2e_mfc_oracle_app_exe(layout, options)
    return candidate if candidate.is_file() else None


def _resolve_live_e2e_mfc_oracle_app_exe(
    layout: WorkspaceLayout,
    options: WorkspaceOptions,
) -> Path:
    """Returns the current standard output-root MFC executable."""

    variant = layout.get_app_variant("main")
    return app_build_binary_path(
        layout,
        variant.name,
        options.configuration,
        options.platform,
        executable_name=APP_EXE_NAME,
    )


def _resolve_workspace_argument(layout: WorkspaceLayout, value: str) -> str:
    """Resolves an existing workspace-relative operator input path."""

    path = Path(value)
    if path.is_absolute():
        return str(path)
    workspace_path = layout.emule_workspace_root / path
    if workspace_path.exists():
        return str(workspace_path.resolve())
    return value


def _resolve_workspace_path_argument(layout: WorkspaceLayout, value: str) -> str:
    """Resolves workspace-relative path knobs even when the target is created later."""

    expanded = os.path.expandvars(value)
    path = Path(expanded)
    if path.is_absolute():
        return str(path)
    return str((layout.emule_workspace_root / path).resolve())


def _test_network_env(
    layout: WorkspaceLayout,
    *,
    test_network: TestNetwork,
    vpn_interface_name: str | None = None,
    require_vpn: bool = False,
    require_lan: bool = False,
) -> dict[str, str]:
    """Returns the eMule workspace environment for one network-scoped child run."""

    context = resolve_workspace_network_context(
        workspace_root=layout.workspace_root,
        output_root=layout.output_build_root.parent,
        test_network=test_network,
        vpn_interface_name=vpn_interface_name,
        require_vpn=require_vpn,
        require_lan=require_lan,
    )
    context_env = context.env()
    lan_bind_address = _lan_bind_address_from_env(context_env)
    if lan_bind_address:
        context_env.setdefault("X_LOCAL_IP", lan_bind_address)
    return {**{key: str(value) for key, value in layout.subprocess_environment().items()}, **context_env}


def _lan_bind_address_from_env(env: dict[str, str]) -> str | None:
    """Returns the resolved LAN controller bind address propagated to child launchers."""

    return (env.get("X_LOCAL_IP") or os.environ.get("X_LOCAL_IP", "") or env.get(LAN_IP_RESOLVED_ENV) or "").strip() or None


def _assert_test_execution_platform_supported(options: WorkspaceOptions) -> None:
    if options.platform != "x64":
        raise RuntimeError("Test execution supports x64 only.")


def _assert_live_e2e_execution_platform_supported(options: WorkspaceOptions) -> None:
    if options.platform == "x64":
        return
    if options.platform == "ARM64" and _host_supports_arm64_test_execution():
        return
    raise RuntimeError("Live E2E ARM64 execution requires an ARM64 host.")


def _host_supports_arm64_test_execution() -> bool:
    values = (
        os.environ.get("RUNNER_ARCH", ""),
        os.environ.get("PROCESSOR_ARCHITECTURE", ""),
        os.environ.get("PROCESSOR_ARCHITEW6432", ""),
        platform.machine(),
    )
    return any(value.strip().upper() == "ARM64" for value in values)
