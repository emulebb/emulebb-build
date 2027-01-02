from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace.config import LiveE2eOptions, ReleaseCampaignOptions, WorkspaceOptions
from emule_workspace.layout import AppVariant, TestTargets as LayoutTestTargets, WorkspaceLayout
from emule_workspace import hide_me_split_tunnel, test_runs


def make_layout(tmp_path: Path) -> WorkspaceLayout:
    """Builds a minimal layout with the live E2E runner script present."""

    emule_workspace_root = tmp_path
    workspace_root = emule_workspace_root / "workspaces" / "workspace"
    tests_repo_root = emule_workspace_root / "repos" / "emulebb-build-tests"
    app_root = workspace_root / "app" / "emulebb-main"
    (tests_repo_root / "scripts").mkdir(parents=True)
    (tests_repo_root / "scripts" / "run-live-e2e-suite.py").write_text("# test runner\n", encoding="utf-8")
    (tests_repo_root / "scripts" / "show-release-campaigns.py").write_text("# campaign reporter\n", encoding="utf-8")
    app_root.mkdir(parents=True)
    return WorkspaceLayout(
        emule_workspace_root=emule_workspace_root,
        workspace_name="workspace",
        workspace_root=workspace_root,
        build_repo_root=emule_workspace_root / "repos" / "emulebb-build",
        tests_repo_root=tests_repo_root,
        tooling_repo_root=emule_workspace_root / "repos" / "emulebb-tooling",
        ed2k_server_repo_root=emule_workspace_root / "repos" / "ed2k-server",
        amule_repo_root=emule_workspace_root / "repos" / "amule",
        seed_repo_path=emule_workspace_root / "repos" / "emulebb",
        seed_repo_branch="main",
        dependencies=(),
        app_variants=(AppVariant(name="main", path=app_root, branch="main"),),
        test_targets=LayoutTestTargets(test_build_variant="main", test_run_variant="main", baseline_variant="community"),
        toolset_override_variable="",
        output_root=emule_workspace_root.parent / f"{emule_workspace_root.name}-output",
    )


def option_values(command: list[str], option: str) -> list[str]:
    """Returns values that immediately follow an option in a captured command."""

    return [command[index + 1] for index, value in enumerate(command[:-1]) if value == option]


@pytest.fixture(autouse=True)
def fake_network_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output_root = tmp_path.parent / f"{tmp_path.name}-output"
    cargo_target_dir = output_root / "builds" / "rust" / "target"
    cargo_target_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("EMULEBB_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("EMULEBB_WORKSPACE_OUTPUT_ROOT", str(output_root))
    monkeypatch.setenv("CARGO_TARGET_DIR", str(cargo_target_dir))
    monkeypatch.delenv("X_LOCAL_IP", raising=False)
    monkeypatch.setattr(test_runs, "build_apps", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(test_runs, "resolve_current_ed2k_server", lambda _layout: "b" * 40)
    monkeypatch.setattr(test_runs, "verify_managed_ed2k_server", lambda _path, **_kwargs: None)
    monkeypatch.setattr(test_runs, "amule_stage_matches", lambda *_, **__: True)
    monkeypatch.setattr(test_runs, "fetch_current_amule_revision", lambda _repo: "a" * 40)

    def resolve(*, workspace_root, output_root, test_network, vpn_interface_name=None, require_vpn=False, require_lan=False):
        values = {
            "EMULEBB_TEST_NETWORK": test_network,
            "EMULEBB_TEST_NETWORK_CONTEXT_JSON": str(Path(output_root) / "reports" / "network-context" / "fake.json"),
        }
        if require_lan:
            values["EMULEBB_TEST_LAN_IP_RESOLVED"] = "192.0.2.11"
        return SimpleNamespace(env=lambda: values)

    monkeypatch.setattr(test_runs, "resolve_workspace_network_context", resolve)


def test_live_e2e_rebuilds_workspace_app_with_startup_diagnostics_when_required(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_build_apps(_layout, _options, **kwargs):
        captured.update(kwargs)

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "build_apps", fake_build_apps)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("startup-diagnostics",), startup_trace_mode="required"),
    )

    assert captured["clean"] is False
    assert captured["app_variant_names"] == ("main",)
    assert captured["enable_startup_diagnostics"] is True
    assert "--startup-trace-mode" in captured["command"]


def test_live_e2e_forwards_plan_only_option(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("local-ed2k-search-soak",), plan_only=True),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--plan-only" in command


def test_live_e2e_allows_arm64_on_arm64_host(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setenv("RUNNER_ARCH", "ARM64")
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="ARM64"),
        LiveE2eOptions(suites=("command-line-smoke",), test_network="offline"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--app-root") == [str(layout.get_app_variant("main").path)]
    assert option_values(command, "--configuration") == ["Release"]
    assert option_values(command, "--suite") == ["command-line-smoke"]


def test_live_e2e_rejects_arm64_on_non_arm64_host(tmp_path: Path, monkeypatch) -> None:
    layout = make_layout(tmp_path)
    monkeypatch.setenv("RUNNER_ARCH", "X64")
    monkeypatch.setenv("PROCESSOR_ARCHITECTURE", "AMD64")
    monkeypatch.delenv("PROCESSOR_ARCHITEW6432", raising=False)
    monkeypatch.setattr(test_runs.platform, "machine", lambda: "AMD64")

    with pytest.raises(RuntimeError, match="Live E2E ARM64 execution requires an ARM64 host"):
        test_runs.invoke_live_e2e_suite(
            layout,
            WorkspaceOptions(workspace_root=tmp_path, platform="ARM64"),
            LiveE2eOptions(suites=("command-line-smoke",), test_network="offline"),
        )


def test_live_e2e_forwards_campaign_scenario_metadata(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)
        captured["env"] = dict(env or {})

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("local-ed2k-search-soak", "godzilla-local-swarm"),
            campaign_scenario_key="search-ui-local-swarm",
            campaign_scenario_id="emulebb.flow.ui.search.local-swarm.v1",
            campaign_scenario_vm_profile="search-ui-local-swarm-vm",
            campaign_scenario_local_suites=("local-ed2k-search-soak", "godzilla-local-swarm"),
            campaign_scenario_uses_local_swarm=True,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--campaign-scenario-key") == ["search-ui-local-swarm"]
    assert option_values(command, "--campaign-scenario-id") == ["emulebb.flow.ui.search.local-swarm.v1"]
    assert option_values(command, "--campaign-scenario-vm-profile") == ["search-ui-local-swarm-vm"]
    assert option_values(command, "--campaign-scenario-local-suite") == [
        "local-ed2k-search-soak",
        "godzilla-local-swarm",
    ]
    assert "--campaign-scenario-uses-local-swarm" in command
    assert captured["env"]["X_LOCAL_IP"] == "192.0.2.11"


def test_live_e2e_forwards_cold_stress_cpu_profile_options(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)
        captured["label"] = label
        captured["cwd"] = cwd
        captured["env"] = dict(env or {})

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("rest-cold-start-dump-stress",),
            profile_cpu=True,
            profile_cpu_max_file_mb=96,
            profile_cpu_stack=True,
            profile_cpu_stack_min_hits=15,
            profile_symbols_required=False,
            profile_memory=True,
            profile_resource_interval_seconds=1.5,
            rest_cold_start_dump_stress_enable_umdh=True,
            rest_cold_start_dump_stress_cpu_profile=True,
            rest_cold_start_dump_stress_cpu_profile_max_file_mb=64,
            rest_cold_start_dump_stress_cpu_profile_stack=True,
            rest_cold_start_dump_stress_cpu_profile_stack_min_hits=25,
            rest_cold_start_dump_stress_cpu_profile_symbols_required=False,
            rest_cold_start_dump_stress_max_missing_download_triggers=1,
            rest_cold_start_dump_stress_synthetic_queue_fill_count=5,
            rest_cold_start_dump_stress_synthetic_queue_fill_size_bytes=4096,
            rest_cold_start_dump_stress_synthetic_queue_fill_batch_size=3,
            rest_cold_start_dump_stress_search_observation_timeout_seconds=12.0,
            rest_cold_start_dump_stress_allow_required_zero_result_searches=True,
            rest_cold_start_dump_stress_skip_transfer_cleanup=True,
            rest_cold_start_dump_stress_skip_umdh_diffs=True,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--profile-cpu" in command
    assert option_values(command, "--profile-cpu-max-file-mb") == ["96"]
    assert "--profile-cpu-stack" in command
    assert option_values(command, "--profile-cpu-stack-min-hits") == ["15"]
    assert "--no-profile-symbols-required" in command
    assert "--profile-memory" in command
    assert option_values(command, "--profile-resource-interval-seconds") == ["1.5"]
    assert "--rest-cold-start-dump-stress-enable-umdh" in command
    assert "--rest-cold-start-dump-stress-cpu-profile" in command
    assert option_values(command, "--rest-cold-start-dump-stress-cpu-profile-max-file-mb") == ["64"]
    assert "--rest-cold-start-dump-stress-cpu-profile-stack" in command
    assert option_values(command, "--rest-cold-start-dump-stress-cpu-profile-stack-min-hits") == ["25"]
    assert option_values(command, "--rest-cold-start-dump-stress-max-missing-download-triggers") == ["1"]
    assert option_values(command, "--rest-cold-start-dump-stress-synthetic-queue-fill-count") == ["5"]
    assert option_values(command, "--rest-cold-start-dump-stress-synthetic-queue-fill-size-bytes") == ["4096"]
    assert option_values(command, "--rest-cold-start-dump-stress-synthetic-queue-fill-batch-size") == ["3"]
    assert option_values(command, "--rest-cold-start-dump-stress-search-observation-timeout-seconds") == ["12.0"]
    assert "--rest-cold-start-dump-stress-allow-required-zero-result-searches" in command
    assert "--rest-cold-start-dump-stress-skip-transfer-cleanup" in command
    assert "--rest-cold-start-dump-stress-skip-umdh-diffs" in command
    assert "--no-rest-cold-start-dump-stress-cpu-profile-symbols-required" in command
    assert "--rest-cold-start-dump-stress-skip-dumps" not in command
    assert captured["env"]["EMULEBB_WORKSPACE_ROOT"] == str(layout.emule_workspace_root)
    assert captured["env"]["EMULEBB_TEST_NETWORK"] == "default"


def test_live_e2e_forwards_vpn_guard_options(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("rest-api",),
            vpn_guard_live_config="vpn-guard-live.local.json",
            vpn_guard_allowed_public_ip_cidrs="8.8.8.8/32",
            vpn_guard_scenario="not-allowlisted",
            vpn_guard_expected_startup_block=True,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--vpn-guard-live-config") == ["vpn-guard-live.local.json"]
    assert option_values(command, "--vpn-guard-allowed-public-ip-cidrs") == ["8.8.8.8/32"]
    assert option_values(command, "--vpn-guard-scenario") == ["not-allowlisted"]
    assert "--vpn-guard-expected-startup-block" in command


def test_live_e2e_forwards_preference_directory_tree_stress(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("preference-ui",),
            shared_root=r"C:\tmp\large-shared-root",
            preference_ui_directories_tree_stress=True,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--preference-ui-directories-tree-stress" in command
    assert option_values(command, "--shared-root") == [r"C:\tmp\large-shared-root"]


def test_live_e2e_forwards_local_kad_bootstrap_mode(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("local-kad-swarm",),
            local_kad_bootstrap_mode="preseed",
            local_kad_nodes_dat_fixture_mode="stale",
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--local-kad-bootstrap-mode") == ["preseed"]
    assert option_values(command, "--local-kad-nodes-dat-fixture-mode") == ["stale"]


def test_live_e2e_forwards_admin_volume_fixture_options(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("shared-cache-volume-identity",),
            admin_volume_fixtures=True,
            vhd_size_mb=384,
            mount_root=r"C:\tmp\emulebb-admin-mounts",
            keep_admin_fixtures=True,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--admin-volume-fixtures" in command
    assert option_values(command, "--vhd-size-mb") == ["384"]
    assert option_values(command, "--mount-root") == [r"C:\tmp\emulebb-admin-mounts"]
    assert "--keep-admin-fixtures" in command


def test_live_e2e_forwards_dependency_resolution_options(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    cache_root = layout.output_cache_root / "test-tools-cache"
    prowlarr_exe = r"tools\Prowlarr\Prowlarr.exe"
    radarr_exe = r"tools\Radarr\Radarr.exe"
    sonarr_exe = r"tools\Sonarr\Sonarr.exe"
    ed2k_server_exe = r"tools\ed2k-server\bin\ed2k-server"
    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            profile="package-helpers",
            dependency_mode="auto-download",
            dependency_channel="latest",
            dependency_cache_root=str(cache_root),
            refresh_dependencies=True,
            prowlarr_exe=prowlarr_exe,
            radarr_exe=radarr_exe,
            sonarr_exe=sonarr_exe,
            ed2k_server_exe=ed2k_server_exe,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["package-helpers"]
    assert option_values(command, "--dependency-mode") == ["auto-download"]
    assert option_values(command, "--dependency-channel") == ["latest"]
    assert option_values(command, "--dependency-cache-root") == [str(cache_root)]
    assert "--refresh-dependencies" in command
    assert option_values(command, "--prowlarr-exe") == [str((layout.emule_workspace_root / prowlarr_exe).resolve())]
    assert option_values(command, "--radarr-exe") == [str((layout.emule_workspace_root / radarr_exe).resolve())]
    assert option_values(command, "--sonarr-exe") == [str((layout.emule_workspace_root / sonarr_exe).resolve())]
    assert option_values(command, "--ed2k-server-exe") == [str((layout.emule_workspace_root / ed2k_server_exe).resolve())]


def test_live_e2e_rejects_unmanaged_dependency_cache_before_launch(tmp_path, monkeypatch):
    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", lambda *args, **kwargs: pytest.fail("unexpected launch"))
    for cache in (Path("arr-cache"), tmp_path / "arr-cache", layout.output_cache_root / "other"):
        with pytest.raises(ValueError, match="--dependency-cache-root"):
            test_runs.invoke_live_e2e_suite(
                layout, WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
                LiveE2eOptions(profile="package-helpers", dependency_cache_root=str(cache)),
            )


def test_live_e2e_forwards_search_ui_live_stress_options(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("search-ui-live",),
            search_ui_search_rounds=4,
            search_ui_download_lifecycle_count=3,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--search-ui-search-rounds") == ["4"]
    assert option_values(command, "--search-ui-download-lifecycle-count") == ["3"]


def test_live_e2e_forwards_godzilla_visible_ui_and_lan_bind(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("godzilla-local-swarm",),
            p2p_bind_interface_name="Ethernet",
            godzilla_p2p_bind_interface_address="192.0.2.10",
            godzilla_visible_ui=True,
            godzilla_cpu_profile=True,
            godzilla_stage="launch-scale",
            godzilla_vhd_runtime_root="drive-letter",
            godzilla_total_client_count=12,
            godzilla_peer_transfer_count=444,
            godzilla_harness_transfer_count=222,
            godzilla_emulebb_files=700,
            godzilla_extra_emulebb_files=70,
            godzilla_harness_files=500,
            godzilla_adverse_kill_cycles=3,
            godzilla_adverse_kill_warmup_seconds=0.5,
            godzilla_adverse_recovery_timeout_seconds=45.0,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--p2p-bind-interface-name") == ["Ethernet"]
    assert option_values(command, "--godzilla-p2p-bind-interface-address") == ["192.0.2.10"]
    assert option_values(command, "--godzilla-stage") == ["launch-scale"]
    assert option_values(command, "--godzilla-vhd-runtime-root") == ["drive-letter"]
    assert option_values(command, "--godzilla-total-client-count") == ["12"]
    assert option_values(command, "--godzilla-peer-transfer-count") == ["444"]
    assert option_values(command, "--godzilla-harness-transfer-count") == ["222"]
    assert option_values(command, "--godzilla-emulebb-files") == ["700"]
    assert option_values(command, "--godzilla-extra-emulebb-files") == ["70"]
    assert option_values(command, "--godzilla-harness-files") == ["500"]
    assert "--godzilla-amule-files" not in command
    assert option_values(command, "--godzilla-adverse-kill-cycles") == ["3"]
    assert option_values(command, "--godzilla-adverse-kill-warmup-seconds") == ["0.5"]
    assert option_values(command, "--godzilla-adverse-recovery-timeout-seconds") == ["45.0"]
    assert "--godzilla-visible-ui" in command
    assert "--godzilla-cpu-profile" in command


def test_live_e2e_leaves_godzilla_stage_unset_for_profile_defaults(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="release-expanded"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--godzilla-stage" not in command


def test_live_e2e_can_run_against_materialized_installer_test_install(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}
    materialize_calls: list[object] = []

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)
        captured["env"] = dict(env or {})

    def fake_materialize(layout, workspace_options, install_options, *, run_id, suite_name, client_id, lan_bind_address=None):
        materialize_calls.append(
            SimpleNamespace(
                layout=layout,
                workspace_options=workspace_options,
                install_options=install_options,
                run_id=run_id,
                suite_name=suite_name,
                client_id=client_id,
                lan_bind_address=lan_bind_address,
            )
        )
        install_root = layout.output_tmp_root / "test-installs" / "run" / "live-e2e-suite" / "main"
        manifests = install_root / "manifests"
        manifests.mkdir(parents=True)
        (manifests / "suite-config.json").write_text(
            json.dumps(
                {
                    "services": {
                        "prowlarr": {"bindAddress": "192.0.2.11", "port": 9696, "apiKey": "prowlarr-secret"},
                        "radarr": {"bindAddress": "192.0.2.11", "port": 7878, "apiKey": "radarr-secret"},
                        "sonarr": {"bindAddress": "192.0.2.11", "port": 8989, "apiKey": "sonarr-secret"},
                    }
                }
            ),
            encoding="utf-8",
        )
        return SimpleNamespace(
            target_path=install_root,
            app_root=install_root / "apps" / "eMuleBB",
            app_exe=install_root / "apps" / "eMuleBB" / "emulebb.exe",
            profile_dir=install_root / "profiles" / "emulebb",
            profile_config_dir=install_root / "profiles" / "emulebb" / "config",
            profile_seed_config_dir=install_root / "harness-profile-seed" / "config",
        )

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "materialize_test_local_install", fake_materialize)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("godzilla-local-swarm",),
            live_wire_inputs_file="repos/emulebb-build-tests/live-wire-inputs.local.json",
            materialize_test_install=True,
            materialize_test_install_release_version="0.7.4-rc.2",
            materialize_test_install_clean=True,
            materialize_test_install_skip_build=True,
        ),
    )

    command = captured["command"]
    call = materialize_calls[0]
    assert isinstance(command, list)
    assert call.install_options.live_wire_inputs_file == "repos/emulebb-build-tests/live-wire-inputs.local.json"
    assert call.install_options.release_version == "0.7.4-rc.2"
    assert call.install_options.clean is True
    assert call.install_options.skip_build is True
    assert call.suite_name == "live-e2e-suite"
    assert call.client_id == "main"
    assert call.lan_bind_address is None
    assert call.run_id.endswith("-pid" + str(os.getpid()))
    install_root = call.layout.output_tmp_root / "test-installs" / "run" / "live-e2e-suite" / "main"
    assert option_values(command, "--app-root") == [str(install_root / "apps" / "eMuleBB")]
    assert option_values(command, "--app-exe") == [
        str(install_root / "apps" / "eMuleBB" / "emulebb.exe")
    ]
    assert option_values(command, "--profile-seed-dir") == [str(install_root / "harness-profile-seed" / "config")]
    assert option_values(command, "--live-process-monitor-profile-dir") == [str(install_root / "profiles" / "emulebb")]
    assert option_values(command, "--live-wire-inputs-file") == ["repos/emulebb-build-tests/live-wire-inputs.local.json"]
    env = captured["env"]
    assert isinstance(env, dict)
    assert env["PROWLARR_URL"] == "http://192.0.2.11:9696"
    assert env["PROWLARR_API_KEY"] == "prowlarr-secret"
    assert env["RADARR_URL"] == "http://192.0.2.11:7878"
    assert env["RADARR_API_KEY"] == "radarr-secret"
    assert env["SONARR_URL"] == "http://192.0.2.11:8989"
    assert env["SONARR_API_KEY"] == "sonarr-secret"


def test_live_e2e_materialized_vpn_uses_lan_bind(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}
    materialize_calls: list[object] = []
    events: list[str] = []

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)
        captured["env"] = dict(env or {})

    def fake_materialize(layout, workspace_options, install_options, *, run_id, suite_name, client_id, lan_bind_address=None):
        events.append("materialize")
        materialize_calls.append(SimpleNamespace(lan_bind_address=lan_bind_address))
        install_root = layout.output_tmp_root / "test-installs" / "run" / "live-e2e-suite" / "main"
        app_exe = install_root / "apps" / "eMuleBB" / "emulebb.exe"
        app_exe.parent.mkdir(parents=True)
        app_exe.write_bytes(b"exe")
        return SimpleNamespace(
            target_path=install_root,
            app_root=install_root / "apps" / "eMuleBB",
            app_exe=app_exe,
            profile_dir=install_root / "profiles" / "emulebb",
            profile_config_dir=install_root / "profiles" / "emulebb" / "config",
            profile_seed_config_dir=install_root / "harness-profile-seed" / "config",
        )

    def fake_register(paths, **kwargs):
        events.append("register")
        assert kwargs == {"required": True}
        assert Path(paths[0]).name == "emulebb.exe"
        return {"enabled": True, "changed": True, "restart": {"requested": True, "vpn_ipv4": "10.8.0.9"}}

    def fake_resolve(*, workspace_root, output_root, test_network, vpn_interface_name=None, require_vpn=False, require_lan=False):
        events.append(f"resolve:{test_network}")
        values = {
            "EMULEBB_TEST_NETWORK": test_network,
            "EMULEBB_TEST_NETWORK_CONTEXT_JSON": str(Path(output_root) / "reports" / "network-context" / f"{test_network}.json"),
        }
        if require_lan:
            values["EMULEBB_TEST_LAN_IP_RESOLVED"] = "192.0.2.11"
        if test_network in {"vpn", "all"} or require_vpn:
            values["EMULEBB_TEST_VPN_IP_RESOLVED"] = "10.8.0.9"
        return SimpleNamespace(env=lambda: values)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "materialize_test_local_install", fake_materialize)
    monkeypatch.setattr(test_runs, "ensure_split_tunnel_apps", fake_register)
    monkeypatch.setattr(test_runs, "resolve_workspace_network_context", fake_resolve)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("rest-api",),
            test_network="vpn",
            materialize_test_install=True,
            materialize_test_install_skip_build=True,
        ),
    )

    assert materialize_calls[0].lan_bind_address == "192.0.2.11"
    assert captured["env"]["X_LOCAL_IP"] == "192.0.2.11"
    assert captured["env"]["EMULEBB_TEST_VPN_IP_RESOLVED"] == "10.8.0.9"
    assert events == ["resolve:lan", "materialize", "register", "resolve:vpn"]


def test_process_x_local_ip_overrides_resolved_lan_bind_for_host_runs(monkeypatch) -> None:
    monkeypatch.setenv("X_LOCAL_IP", "192.168.1.42")

    lan_bind_addr = test_runs._lan_bind_address_from_env(
        {
            "EMULEBB_TEST_LAN_INTERFACE": "hide.me",
            "EMULEBB_TEST_LAN_IP_RESOLVED": "10.8.0.9",
        }
    )

    assert lan_bind_addr == "192.168.1.42"


def test_live_e2e_installer_controller_surface_profile_materializes_by_default(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}
    materialize_calls: list[object] = []

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)
        captured["env"] = dict(env or {})

    def fake_materialize(layout, workspace_options, install_options, *, run_id, suite_name, client_id, lan_bind_address=None):
        materialize_calls.append(SimpleNamespace(lan_bind_address=lan_bind_address))
        install_root = layout.output_tmp_root / "test-installs" / "run" / "live-e2e-suite" / "main"
        app_exe = install_root / "apps" / "eMuleBB" / "emulebb.exe"
        app_exe.parent.mkdir(parents=True)
        app_exe.write_bytes(b"exe")
        manifests = install_root / "manifests"
        manifests.mkdir(parents=True)
        (manifests / "suite-config.json").write_text(
            json.dumps(
                {
                    "services": {
                        "prowlarr": {"bindAddress": "192.0.2.11", "port": 9696, "apiKey": "prowlarr-secret"},
                        "radarr": {"bindAddress": "192.0.2.11", "port": 7878, "apiKey": "radarr-secret"},
                        "sonarr": {"bindAddress": "192.0.2.11", "port": 8989, "apiKey": "sonarr-secret"},
                    }
                }
            ),
            encoding="utf-8",
        )
        return SimpleNamespace(
            target_path=install_root,
            app_root=app_exe.parent,
            app_exe=app_exe,
            profile_dir=install_root / "profiles" / "emulebb",
            profile_config_dir=install_root / "profiles" / "emulebb" / "config",
            profile_seed_config_dir=install_root / "harness-profile-seed" / "config",
        )

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "materialize_test_local_install", fake_materialize)
    monkeypatch.setattr(test_runs, "ensure_split_tunnel_apps", lambda paths, **_kwargs: {"enabled": True})
    monkeypatch.setattr(test_runs, "_start_materialized_arr_services", lambda *_args: [])

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="installer-controller-surface"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert materialize_calls[0].lan_bind_address == "192.0.2.11"
    assert option_values(command, "--profile") == ["installer-controller-surface"]
    assert option_values(command, "--test-network") == ["vpn"]
    assert option_values(command, "--app-exe")[0].endswith("emulebb.exe")
    assert captured["env"]["X_LOCAL_IP"] == "192.0.2.11"
    assert captured["env"]["PROWLARR_URL"] == "http://192.0.2.11:9696"


def test_live_e2e_installer_controller_surface_soak_materializes_by_default(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}
    materialize_calls: list[object] = []

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    def fake_materialize(layout, workspace_options, install_options, *, run_id, suite_name, client_id, lan_bind_address=None):
        materialize_calls.append(SimpleNamespace(lan_bind_address=lan_bind_address))
        install_root = layout.output_tmp_root / "test-installs" / "run" / "live-e2e-suite" / "main"
        app_exe = install_root / "apps" / "eMuleBB" / "emulebb.exe"
        app_exe.parent.mkdir(parents=True)
        app_exe.write_bytes(b"exe")
        return SimpleNamespace(
            target_path=install_root,
            app_root=app_exe.parent,
            app_exe=app_exe,
            profile_dir=install_root / "profiles" / "emulebb",
            profile_config_dir=install_root / "profiles" / "emulebb" / "config",
            profile_seed_config_dir=install_root / "harness-profile-seed" / "config",
        )

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "materialize_test_local_install", fake_materialize)
    monkeypatch.setattr(test_runs, "ensure_split_tunnel_apps", lambda paths, **_kwargs: {"enabled": True})
    monkeypatch.setattr(test_runs, "_start_materialized_arr_services", lambda *_args: [])

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="installer-controller-surface-soak"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert materialize_calls[0].lan_bind_address == "192.0.2.11"
    assert option_values(command, "--profile") == ["installer-controller-surface-soak"]
    assert option_values(command, "--test-network") == ["vpn"]
    assert option_values(command, "--live-process-monitor-profile-dir")[0].endswith("profiles\\emulebb")


def test_live_e2e_plan_only_skips_installer_profile_materialization(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    def fail_materialize(*_args, **_kwargs):
        raise AssertionError("plan-only live E2E runs should only resolve child commands")

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "materialize_test_local_install", fail_materialize)
    monkeypatch.setattr(test_runs, "ensure_split_tunnel_apps", lambda paths, **_kwargs: {"enabled": False})

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            profile="installer-controller-surface",
            suites=("command-line-smoke", "package-helper-integration"),
            plan_only=True,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--plan-only" in command
    assert option_values(command, "--profile") == ["installer-controller-surface"]
    assert option_values(command, "--test-network") == ["default"]
    assert option_values(command, "--suite") == ["command-line-smoke", "package-helper-integration"]
    assert "--profile-seed-dir" not in command


def test_live_e2e_starts_materialized_arr_services_for_arr_suites(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}
    started_commands: list[tuple[list[str], str]] = []
    stopped: list[str] = []
    ready_urls: set[str] = set()
    exe_url_map = {
        "Prowlarr.exe": "http://192.0.2.11:9696",
        "Radarr.exe": "http://192.0.2.11:7878",
        "Sonarr.exe": "http://192.0.2.11:8989",
    }

    class FakeProcess:
        def __init__(self, command, *, cwd=None, stdout=None, stderr=None, text=None, creationflags=0):
            self.command = [str(part) for part in command]
            self.returncode = None
            started_commands.append((self.command, str(cwd)))
            ready_urls.add(exe_url_map[Path(self.command[0]).name])

        def poll(self):
            return self.returncode

        def terminate(self):
            self.returncode = 0
            stopped.append(Path(self.command[0]).name)

        def wait(self, timeout=None):
            self.returncode = 0
            return 0

        def kill(self):
            self.returncode = -9

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)
        captured["env"] = dict(env or {})

    def fake_materialize(layout, workspace_options, install_options, *, run_id, suite_name, client_id, lan_bind_address=None):
        install_root = layout.output_tmp_root / "test-installs" / "run" / "live-e2e-suite" / "main"
        manifests = install_root / "manifests"
        manifests.mkdir(parents=True)
        (manifests / "suite-config.json").write_text(
            json.dumps(
                {
                    "services": {
                        "prowlarr": {"bindAddress": "192.0.2.11", "port": 9696, "apiKey": "prowlarr-secret"},
                        "radarr": {"bindAddress": "192.0.2.11", "port": 7878, "apiKey": "radarr-secret"},
                        "sonarr": {"bindAddress": "192.0.2.11", "port": 8989, "apiKey": "sonarr-secret"},
                    }
                }
            ),
            encoding="utf-8",
        )
        for app_name, exe_name, data_name in (
            ("prowlarr", "Prowlarr.exe", "prowlarr"),
            ("radarr", "Radarr.exe", "radarr"),
            ("sonarr", "Sonarr.exe", "sonarr"),
        ):
            app_dir = install_root / "apps" / app_name
            app_dir.mkdir(parents=True)
            (app_dir / exe_name).write_text("stub\n", encoding="utf-8")
            (install_root / "data" / data_name).mkdir(parents=True)
        return SimpleNamespace(
            target_path=install_root,
            app_root=install_root / "apps" / "eMuleBB",
            app_exe=install_root / "apps" / "eMuleBB" / "emulebb.exe",
            profile_dir=install_root / "profiles" / "emulebb",
            profile_config_dir=install_root / "profiles" / "emulebb" / "config",
            profile_seed_config_dir=install_root / "harness-profile-seed" / "config",
        )

    def fake_ready(url, api_key, status_api_path):
        return url in ready_urls

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "materialize_test_local_install", fake_materialize)
    monkeypatch.setattr(test_runs.subprocess, "Popen", FakeProcess)
    monkeypatch.setattr(test_runs, "_materialized_service_ready", fake_ready)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("prowlarr-emulebb",), materialize_test_install=True),
    )

    command_names = [Path(command[0]).name for command, _cwd in started_commands]
    assert command_names == ["Prowlarr.exe", "Radarr.exe", "Sonarr.exe"]
    assert all(any(part.startswith("/data=") for part in command) for command, _cwd in started_commands)
    env = captured["env"]
    assert isinstance(env, dict)
    assert env["PROWLARR_URL"] == "http://192.0.2.11:9696"
    assert stopped == ["Sonarr.exe", "Radarr.exe", "Prowlarr.exe"]


def test_live_e2e_does_not_start_materialized_arr_services_for_non_arr_suites(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}
    start_calls: list[object] = []

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    def fake_materialize(layout, workspace_options, install_options, *, run_id, suite_name, client_id, lan_bind_address=None):
        install_root = layout.output_tmp_root / "test-installs" / "run" / "live-e2e-suite" / "main"
        return SimpleNamespace(
            target_path=install_root,
            app_root=install_root / "apps" / "eMuleBB",
            app_exe=install_root / "apps" / "eMuleBB" / "emulebb.exe",
            profile_dir=install_root / "profiles" / "emulebb",
            profile_config_dir=install_root / "profiles" / "emulebb" / "config",
            profile_seed_config_dir=install_root / "harness-profile-seed" / "config",
        )

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "materialize_test_local_install", fake_materialize)
    monkeypatch.setattr(test_runs, "_start_materialized_arr_services", lambda *args: start_calls.append(args) or [])

    def fake_materialized_arr_service_env(_materialized, *, require_explicit_lan=True):
        assert require_explicit_lan is False
        return {}

    monkeypatch.setattr(test_runs, "_materialized_arr_service_env", fake_materialized_arr_service_env)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("command-line-smoke",), materialize_test_install=True),
    )

    assert captured["command"]
    assert start_calls == []


def test_materialized_arr_service_ready_path_does_not_spawn_process(tmp_path: Path, monkeypatch) -> None:
    install_root = tmp_path / "suite"
    (install_root / "apps" / "prowlarr").mkdir(parents=True)
    (install_root / "data" / "prowlarr").mkdir(parents=True)
    materialized = SimpleNamespace(target_path=install_root, app_root=install_root / "apps" / "eMuleBB")
    service_env = {
        "PROWLARR_URL": "http://192.0.2.11:9696",
        "PROWLARR_API_KEY": "prowlarr-secret",
    }

    def fail_popen(*_args, **_kwargs):
        raise AssertionError("ready materialized services should not be spawned")

    monkeypatch.setattr(test_runs, "_materialized_service_ready", lambda *_args: True)
    monkeypatch.setattr(test_runs.subprocess, "Popen", fail_popen)

    assert test_runs._start_materialized_arr_services(materialized, service_env) == []


def test_materialized_arr_service_env_can_ignore_loopback_when_optional(tmp_path: Path) -> None:
    install_root = tmp_path / "suite"
    manifest_dir = install_root / "manifests"
    manifest_dir.mkdir(parents=True)
    (manifest_dir / "suite-config.json").write_text(
        json.dumps(
            {
                "services": {
                    "prowlarr": {"bindAddress": "127.0.0.1", "port": 9696, "apiKey": "prowlarr-secret"},
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )
    materialized = SimpleNamespace(target_path=install_root, app_root=install_root / "apps" / "eMuleBB")

    assert test_runs._materialized_arr_service_env(materialized, require_explicit_lan=False) == {}
    with pytest.raises(RuntimeError, match="explicit LAN address"):
        test_runs._materialized_arr_service_env(materialized, require_explicit_lan=True)


def test_materialized_arr_service_timeout_reports_log_tail(tmp_path: Path, monkeypatch) -> None:
    install_root = tmp_path / "suite"
    app_dir = install_root / "apps" / "prowlarr"
    data_dir = install_root / "data" / "prowlarr"
    app_dir.mkdir(parents=True)
    data_dir.mkdir(parents=True)
    (app_dir / "Prowlarr.exe").write_text("stub\n", encoding="utf-8")
    materialized = SimpleNamespace(target_path=install_root, app_root=install_root / "apps" / "eMuleBB")
    service_env = {
        "PROWLARR_URL": "http://192.0.2.11:9696",
        "PROWLARR_API_KEY": "prowlarr-secret",
    }

    class FakeProcess:
        def __init__(self, command, *, cwd=None, stdout=None, stderr=None, text=None, creationflags=0):
            self.returncode = None
            if stdout is not None:
                stdout.write("arr boot failed before binding\n")
                stdout.flush()

        def poll(self):
            return self.returncode

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            self.returncode = 0
            return 0

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(test_runs.subprocess, "Popen", FakeProcess)
    monkeypatch.setattr(test_runs, "_materialized_service_ready", lambda *_args: False)
    monkeypatch.setattr(test_runs, "MATERIALIZED_ARR_SERVICE_WAIT_SECONDS", 0.001)
    monkeypatch.setattr(test_runs.time, "sleep", lambda _seconds: None)

    with pytest.raises(RuntimeError, match="arr boot failed before binding"):
        test_runs._start_materialized_arr_services(materialized, service_env)


def test_live_e2e_forwards_explicit_live_process_monitor_profile_dir(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "ensure_split_tunnel_apps", lambda paths, **_kwargs: {"enabled": False})

    profile_dir = tmp_path / "operator-profile"
    monkeypatch.setenv("EMULEBB_LOCAL_TEST_PROFILE_PATH", str(profile_dir))
    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("live-process-monitor",),
            test_network="vpn",
            live_process_monitor_profile_dir="%EMULEBB_LOCAL_TEST_PROFILE_PATH%",
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--live-process-monitor-profile-dir") == [str(profile_dir)]


def test_live_e2e_registers_materialized_exe_for_developer_hide_me_split_tunnel(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}
    registered: list[Path] = []

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    def fake_materialize(layout_arg, workspace_options, install_options, *, run_id, suite_name, client_id, lan_bind_address=None):
        install_root = layout.output_tmp_root / "test-installs" / run_id / suite_name / client_id
        app_exe = install_root / "apps" / "eMuleBB" / "emulebb.exe"
        seed_config = install_root / "harness-profile-seed" / "config"
        profile_dir = install_root / "profiles" / "emulebb"
        app_exe.parent.mkdir(parents=True)
        seed_config.mkdir(parents=True)
        profile_dir.mkdir(parents=True)
        app_exe.write_bytes(b"exe")
        return SimpleNamespace(
            app_root=app_exe.parent,
            app_exe=app_exe,
            profile_dir=profile_dir,
            profile_config_dir=profile_dir / "config",
            profile_seed_config_dir=seed_config,
        )

    def fake_register(paths, **kwargs):
        registered.extend(paths)
        captured["register_kwargs"] = dict(kwargs)
        return {"enabled": True}

    layout = make_layout(tmp_path)
    node_exe = tmp_path / "runtime" / "node" / "node.exe"
    node_exe.parent.mkdir(parents=True)
    node_exe.write_bytes(b"node")
    browser_exe = tmp_path / "local-appdata" / "ms-playwright" / "chromium-1234" / "chrome-win64" / "chrome.exe"
    browser_exe.parent.mkdir(parents=True)
    browser_exe.write_bytes(b"chrome")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local-appdata"))
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "materialize_test_local_install", fake_materialize)
    monkeypatch.setattr(test_runs, "ensure_split_tunnel_apps", fake_register)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("prowlarr-emulebb",),
            test_network="vpn",
            materialize_test_install=True,
            materialize_test_install_skip_build=True,
        ),
    )

    assert registered == [Path(option_values(captured["command"], "--app-exe")[0])]
    assert captured["register_kwargs"] == {"required": True}
    assert node_exe not in registered
    assert browser_exe not in registered


def test_live_e2e_hide_me_registration_updates_only_whitelist_for_materialized_exe(tmp_path: Path, monkeypatch) -> None:
    settings = tmp_path / "vpn.settings"
    unrelated_limit_entry = {"Name": "Other", "Path": r"C:\Tools\other.exe", "Paths": None, "Icon": None}
    settings.write_text(
        json.dumps(
            {
                "KillswitchWhitelist": [],
                "SplitTunneling": {
                    "Mode": 1,
                    "Whitelisted": [],
                    "LimitToVpn": [unrelated_limit_entry],
                },
            }
        ),
        encoding="utf-8",
    )
    events: list[str] = []

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        events.append("run")

    def fake_materialize(layout_arg, workspace_options, install_options, *, run_id, suite_name, client_id, lan_bind_address=None):
        events.append("materialize")
        install_root = layout.output_tmp_root / "test-installs" / run_id / suite_name / client_id
        app_exe = install_root / "apps" / "eMuleBB" / "emulebb.exe"
        app_exe.parent.mkdir(parents=True)
        app_exe.write_bytes(b"exe")
        (install_root / "harness-profile-seed" / "config").mkdir(parents=True)
        (install_root / "profiles" / "emulebb").mkdir(parents=True)
        return SimpleNamespace(
            target_path=install_root,
            app_root=app_exe.parent,
            app_exe=app_exe,
            profile_dir=install_root / "profiles" / "emulebb",
            profile_config_dir=install_root / "profiles" / "emulebb" / "config",
            profile_seed_config_dir=install_root / "harness-profile-seed" / "config",
        )

    def fake_stop():
        events.append("stop")
        assert json.loads(settings.read_text(encoding="utf-8"))["SplitTunneling"]["Whitelisted"] == []
        return {"requested": True, "returncode": 0}

    def fake_start():
        events.append("start")
        payload = json.loads(settings.read_text(encoding="utf-8"))
        assert payload["SplitTunneling"]["Whitelisted"][0]["Path"].endswith("emulebb.exe")
        return {"requested": True, "returncode": 0, "vpn_ipv4": "10.8.0.9"}

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "materialize_test_local_install", fake_materialize)
    monkeypatch.setattr(test_runs, "ensure_split_tunnel_apps", hide_me_split_tunnel.ensure_split_tunnel_apps)
    monkeypatch.setattr(hide_me_split_tunnel, "stop_hide_me", fake_stop)
    monkeypatch.setattr(hide_me_split_tunnel, "start_hide_me", fake_start)
    monkeypatch.setenv(hide_me_split_tunnel.SETTINGS_PATH_ENV, str(settings))
    monkeypatch.setenv(hide_me_split_tunnel.ALLOW_LOOPBACK_ENV, "0")

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("rest-api",),
            test_network="vpn",
            materialize_test_install=True,
            materialize_test_install_skip_build=True,
        ),
    )

    payload = json.loads(settings.read_text(encoding="utf-8"))
    whitelisted = payload["SplitTunneling"]["Whitelisted"]
    assert payload["SplitTunneling"]["Mode"] == 2
    assert len(whitelisted) == 1
    assert whitelisted[0]["Name"] == "eMuleBB"
    assert whitelisted[0]["Path"].endswith("emulebb.exe")
    assert payload["SplitTunneling"]["LimitToVpn"] == [unrelated_limit_entry]
    assert events == ["materialize", "stop", "start", "run"]


def test_live_e2e_restarts_hide_me_when_failed_report_points_at_upnp(tmp_path: Path, monkeypatch) -> None:
    layout = make_layout(tmp_path)
    reports = layout.output_reports_root / "live-e2e-suite" / "run"
    reports.mkdir(parents=True)
    (reports / "rest-api-smoke-result.json").write_text(
        '{"status":"failed","failed_phase":"nat_backend_order","error":"Timed out waiting for UPnP NAT backend order"}',
        encoding="utf-8",
    )
    recovery_inputs: list[str] = []

    class Completed:
        returncode = 1

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        assert allow_failure is True
        return Completed()

    def fake_recover(failure_text):
        recovery_inputs.append(failure_text)
        return {"requested": True}

    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "ensure_split_tunnel_apps", lambda paths, **_kwargs: {"enabled": False})
    monkeypatch.setattr(test_runs, "restart_hide_me_after_upnp_failure_if_requested", fake_recover)

    with pytest.raises(RuntimeError, match="live E2E suite failed with exit code 1"):
        test_runs.invoke_live_e2e_suite(
            layout,
            WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
            LiveE2eOptions(suites=("rest-api",), test_network="vpn"),
        )

    assert len(recovery_inputs) == 1
    assert "nat_backend_order" in recovery_inputs[0]


def test_live_e2e_restarts_hide_me_when_app_log_points_at_upnp(tmp_path: Path, monkeypatch) -> None:
    layout = make_layout(tmp_path)
    logs = layout.output_reports_root / "live-e2e-suite" / "run" / "rest-api" / "logs"
    logs.mkdir(parents=True)
    (logs / "emulebb-verbose.log").write_text(
        "UPnP failed to setup port forwarding\nAdding PortMapping failed for port 9447 (TCP), Error Code 501\n",
        encoding="utf-8",
    )
    recovery_inputs: list[str] = []

    class Completed:
        returncode = 1

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        assert allow_failure is True
        return Completed()

    def fake_recover(failure_text):
        recovery_inputs.append(failure_text)
        return {"requested": True}

    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "ensure_split_tunnel_apps", lambda paths, **_kwargs: {"enabled": False})
    monkeypatch.setattr(test_runs, "restart_hide_me_after_upnp_failure_if_requested", fake_recover)

    with pytest.raises(RuntimeError, match="live E2E suite failed with exit code 1"):
        test_runs.invoke_live_e2e_suite(
            layout,
            WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
            LiveE2eOptions(suites=("rest-api",), test_network="vpn"),
        )

    assert len(recovery_inputs) == 1
    assert "PortMapping failed" in recovery_inputs[0]


def test_live_e2e_retries_once_after_hide_me_upnp_recovery(tmp_path: Path, monkeypatch) -> None:
    layout = make_layout(tmp_path)
    logs = layout.output_reports_root / "live-e2e-suite" / "run" / "rest-api" / "logs"
    logs.mkdir(parents=True)
    (logs / "emulebb-verbose.log").write_text(
        "UPnP failed to setup port forwarding\n",
        encoding="utf-8",
    )
    calls = 0
    recovery_inputs: list[str] = []

    class Completed:
        def __init__(self, returncode: int):
            self.returncode = returncode

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        nonlocal calls
        calls += 1
        assert allow_failure is True
        return Completed(1 if calls == 1 else 0)

    def fake_recover(failure_text):
        recovery_inputs.append(failure_text)
        return {"requested": True}

    monkeypatch.setattr(test_runs, "run_native", fake_run_native)
    monkeypatch.setattr(test_runs, "ensure_split_tunnel_apps", lambda paths, **_kwargs: {"enabled": False})
    monkeypatch.setattr(test_runs, "restart_hide_me_after_upnp_failure_if_requested", fake_recover)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("rest-api",), test_network="vpn"),
    )

    assert calls == 2
    assert len(recovery_inputs) == 1


@pytest.mark.parametrize("selection", [
    {"suites": ("multi-client-p2p-matrix",), "multi_client_native_sx2": "both", "test_network": "lan"},
    {"suites": ("rest-api", "native-kad-target-correlation"), "test_network": "all"},
    {"suites": ("native-kad-ingress-admission",)},
    {"suites": ("native-kad-verify-amule-disabled",)},
    {"suites": ("native-ed2k-file-metadata",)},
    {"suites": ("native-ed2k-legacy-offers",)},
    {"suites": ("native-ed2k-buddy-callback",)},
    {"suites": ("native-download-slot-recycle",)},
    {"suites": ("deterministic-two-client-transfer",)},
    {"suites": ("local-parity-swarm-matrix",), "test_network": "lan"},
    {"suites": ("native-ed2k-duplicate-blocks",), "test_network": "lan"},
    *({"profile": profile} for profile in ("multi-client-p2p", "multi-client-p2p-required",
                                           "protocol-parity", "release-expanded", "stabilization-stress")),
])
def test_live_rust_only_registration_stops_before_cleanup_or_staging(tmp_path, monkeypatch, selection):
    from emule_workspace import workstreams

    rust = tmp_path / "workspaces/agents/selected/emulebb-rust"
    layout = replace(make_layout(tmp_path), emulebb_rust_repo_root=rust)

    def registration(root, output, *, repo):
        assert (root, output, repo) == (tmp_path, layout.output_root, rust)
        return {"repositories": {"emulebb-rust": {"path": str(rust)}}}

    monkeypatch.setattr(workstreams, "resolve_workstream", registration)
    for operation in (
        "run_pre_test_cleanup", "current_multi_client_inputs", "current_amule_input",
        "materialize_test_local_install", "run_native",
    ):
        monkeypatch.setattr(test_runs, operation, lambda *args, **kwargs: pytest.fail("launched before pairing"))
    with pytest.raises(RuntimeError, match="same registered workstream"):
        test_runs.invoke_live_e2e_suite(layout, WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
                                        LiveE2eOptions(**selection, pre_run_cleanup=True, materialize_test_install=True))


@pytest.mark.parametrize("wrong", ["emulebb-build-tests", "emulebb-rust", "stage", None])
def test_live_native_validates_pair_and_diagnostics_before_launch(tmp_path, monkeypatch, wrong):
    from emule_workspace import rust_runtime_stage, workstreams

    root = tmp_path / "workspaces/agents/selected"
    layout = replace(make_layout(tmp_path), emulebb_rust_repo_root=root / "emulebb-rust",
                     tests_repo_root=root / "emulebb-build-tests")
    script = layout.tests_repo_root / "scripts/run-live-e2e-suite.py"
    script.parent.mkdir(parents=True)
    script.touch()
    repositories = {name: {"path": str((root.parent / "other" if name == wrong else root) / name)}
                    for name in ("emulebb-rust", "emulebb-build-tests")}
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *a, **kw: {"repositories": repositories})
    events = []

    def verify(selected, *, diagnostics):
        assert selected == layout and diagnostics
        events.append("verify")
        if wrong == "stage":
            raise RuntimeError("stale stage")

    monkeypatch.setattr(rust_runtime_stage, "verify_stage", verify)
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kw: events.append("run"))
    options = WorkspaceOptions(workspace_root=tmp_path, platform="x64")
    live = LiveE2eOptions(suites=("native-kad-firewall-keyed-probe",), test_network="lan")
    if wrong:
        with pytest.raises(RuntimeError, match="stale stage" if wrong == "stage" else "same registered workstream"):
            test_runs.invoke_live_e2e_suite(layout, options, live)
        assert events == (["verify"] if wrong == "stage" else [])
    else:
        test_runs.invoke_live_e2e_suite(layout, options, live)
        assert events == ["verify", "run"]


@pytest.mark.parametrize("selection", [
    {}, {"profile": "multi-client-p2p", "suites": ("local-kad-mixed-client-swarm",)},
    {"profile": "multi-client-p2p", "plan_only": True},
    {"suites": ("native-kad-ingress-admission",), "test_network": "offline"},
    {"suites": ("native-ed2k-legacy-offers",), "test_network": "vpn"},
    {"suites": ("native-ed2k-id-change-high-stock",), "test_network": "offline"},
    {"suites": ("native-ed2k-id-change-control-amule",), "test_network": "vpn"},
    {"suites": ("native-ed2k-id-change-high-amule",), "test_network": "lan", "plan_only": True},
])
def test_unrelated_or_preview_live_selection_skips_native_stage(tmp_path, monkeypatch, selection):
    layout = replace(make_layout(tmp_path), emulebb_rust_repo_root=tmp_path / "workspaces/agents/selected/emulebb-rust")
    monkeypatch.setattr(test_runs, "_verify_live_rust_stage", lambda _: pytest.fail("unexpected native stage"))
    monkeypatch.setattr(test_runs, "_ensure_hide_me_split_tunnel_for_live", lambda **kwargs: {})
    monkeypatch.setattr(test_runs, "run_native", lambda *args, **kwargs: None)
    test_runs.invoke_live_e2e_suite(layout, WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
                                    LiveE2eOptions(**selection))


@pytest.mark.parametrize("network", ["lan", "default", "offline"])
def test_failed_local_live_run_skips_report_scan_and_vpn_recovery(tmp_path, monkeypatch, network):
    monkeypatch.setattr(test_runs, "run_native", lambda *args, **kwargs: SimpleNamespace(returncode=7))
    for name in ("_recent_live_failure_text", "restart_hide_me_after_upnp_failure_if_requested"):
        monkeypatch.setattr(test_runs, name, lambda _: pytest.fail("attempted VPN recovery"))
    with pytest.raises(RuntimeError, match="exit code 7"):
        test_runs.invoke_live_e2e_suite(make_layout(tmp_path), WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
                                        LiveE2eOptions(suites=("local-kad-swarm",), test_network=network))


def test_live_e2e_forwards_multi_client_required_optional_clients(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("multi-client-p2p-matrix",),
            multi_client_require_optional_clients=True,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--multi-client-require-optional-clients" in command
    assert option_values(command, "--amule-revision") == ["a" * 40]
    assert option_values(command, "--ed2k-server-exe") == [
        str(layout.output_root / "tools" / "ed2k-server" / "bin" / "ed2k-server")
    ]
    assert option_values(command, "--app-exe") == [
        str(layout.output_root / "builds" / "app" / "main" / "x64" / "Release" / "standard" / "bin" / "emulebb.exe")
    ]


def test_kad_only_live_e2e_does_not_resolve_ed2k_server(tmp_path: Path, monkeypatch) -> None:
    commands = []
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kwargs: commands.append(command))

    def reject_server(_layout):
        pytest.fail("Kad-only selection resolved an eD2K server")

    monkeypatch.setattr(test_runs, "resolve_current_ed2k_server", reject_server)
    test_runs.invoke_live_e2e_suite(
        make_layout(tmp_path),
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("local-kad-swarm",)),
    )

    command, = commands
    assert "--ed2k-server-exe" not in command
    assert "--amule-revision" not in command


@pytest.mark.parametrize("suites, reader", [
    (("native-ed2k-secure-ident-amule",), True),
    (("native-ed2k-queued-grant-amule",), True),
    (("native-ed2k-queued-grant-stock",), False),
    (("native-ed2k-id-change-control-stock",), False),
    (("native-ed2k-id-change-high-stock",), False),
    (("native-ed2k-id-change-control-amule",), True),
    (("native-ed2k-id-change-high-amule",), True),
    (("native-ed2k-id-change-control-stock", "native-ed2k-id-change-high-stock",
      "native-ed2k-id-change-control-amule", "native-ed2k-id-change-high-amule"), True),
    (("native-ed2k-late-file-amule",), True),
    (("native-ed2k-late-file-stock",), False),
    (("native-ed2k-late-file-stock", "native-ed2k-late-file-amule"), True),
    (("native-ed2k-sx2-clock-stock",), False),
    (("native-ed2k-secure-ident-stock",), False),
    (("native-ed2k-duplicate-blocks",), False),
    (("deterministic-two-client-transfer",), False),
    (("local-parity-swarm-matrix",), False),
    (("local-parity-swarm-matrix", "native-ed2k-listener-amule"), True),
    (("local-parity-swarm-matrix", "native-ed2k-queued-grant-amule"), True),
    (("native-ed2k-duplicate-blocks", "native-ed2k-secure-ident-stock", "native-ed2k-queued-grant-stock"), False),
    (("native-ed2k-queued-grant-stock", "native-ed2k-listener-amule"), True),
    (("native-ed2k-queued-grant-amule", "native-ed2k-queued-grant-stock", "native-ed2k-listener-amule"), True),
])
def test_native_transfer_selects_the_current_server_and_only_requested_reader(tmp_path, monkeypatch, suites, reader):
    revisions = []
    monkeypatch.setattr(test_runs, "fetch_current_amule_revision", lambda repo: revisions.append(repo) or "a" * 40)
    servers = []
    monkeypatch.setattr(test_runs, "resolve_current_ed2k_server", lambda layout: servers.append(layout) or "b" * 40)
    commands = []
    layout = make_layout(tmp_path)
    builds = []
    packet = layout.output_root / "builds/app/main/x64/Release/diagnostics/bin/emulebb-diagnostics.exe"

    def build(_layout, _options, **kwargs):
        builds.append(kwargs)
        if kwargs.get("enable_diagnostics"):
            packet.parent.mkdir(parents=True)
            packet.write_bytes(b"diagnostics")

    monkeypatch.setattr(test_runs, "build_apps", build)
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kwargs: commands.append(command))
    test_runs.invoke_live_e2e_suite(
        layout, WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=suites, test_network="lan"),
    )
    command, = commands
    assert servers == [layout]
    assert revisions == ([layout.amule_repo_root] if reader else [])
    assert option_values(command, "--amule-revision") == (["a" * 40] if reader else [])
    assert option_values(command, "--ed2k-server-exe") == [
        str(layout.output_root / "tools" / "ed2k-server" / "bin" / "ed2k-server")
    ]
    required = {"deterministic-two-client-transfer", "native-ed2k-duplicate-blocks", "local-parity-swarm-matrix"}
    diagnostic_builds = [b for b in builds if b.get("enable_diagnostics")]
    if required.intersection(suites):
        assert diagnostic_builds == [{"clean": False, "app_variant_names": ("main",), "enable_diagnostics": True}]
        assert option_values(command, "--client2-app-exe") == [str(packet)]
        if required.issuperset(suites):
            assert builds == diagnostic_builds
            assert option_values(command, "--app-exe") == [str(packet)]
    else:
        assert not diagnostic_builds


@pytest.mark.parametrize("suites, expected", [
    (("native-kad-buddy-rotation",), True),
    (("native-kad-buddy-rendezvous",), True),
    (("native-kad-buddy-promotion",), True),
    (("native-kad-buddy-mixed-promotion",), True),
    (("native-kad-stock-buddy-promotion", "native-kad-buddy-mixed-promotion"), True),
    (("native-kad-buddy-fallback",), True),
    (("native-kad-tcp-check-stock",), False),
    (("native-kad-tcp-check-amule",), True),
    (("native-kad-buddy-crypt-stock",), True),
    (("native-kad-buddy-crypt-amule",), True),
    (("native-kad-buddy-reask-relay-stock",), False),
    (("native-kad-buddy-reask-relay-amule",), True),
    (("native-kad-buddy-reask-requester-stock",), False),
    (("native-kad-buddy-crypt-stock", "native-kad-buddy-crypt-amule", "native-kad-buddy-rendezvous"), True),
    (("native-kad-buddy-fallback", "native-kad-buddy-promotion"), True),
    (("native-kad-stock-buddy-fallback", "native-kad-stock-buddy-promotion"), False),
    (("native-ed2k-smart-id-amule",), True),
    (("native-ed2k-smart-id-stock",), False),
    (("native-ed2k-listener-amule",), True),
    (("native-ed2k-listener-stock",), False),
    (("native-kad-verify-amule-enabled", "native-kad-verify-amule-disabled"), True),
    (("native-kad-source-replay-direct", "native-kad-source-replay-buddy"), True),
    (("native-kad-verify-stock-disabled", "native-kad-ingress-admission"), False),
])
def test_scripted_native_clients_refresh_only_the_official_reader_once(tmp_path, monkeypatch, suites, expected):
    revisions, commands = [], []
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kwargs: commands.append(command))
    monkeypatch.setattr(test_runs, "resolve_current_ed2k_server", lambda _: pytest.fail("unneeded server"))
    monkeypatch.setattr(test_runs, "fetch_current_amule_revision", lambda repo: revisions.append(repo) or "a" * 40)
    stages = []
    monkeypatch.setattr(test_runs, "amule_stage_matches",
                        lambda _, rev, *, linux: stages.append((rev, linux)) is None)
    layout = make_layout(tmp_path)
    test_runs.invoke_live_e2e_suite(
        layout, WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=suites, test_network="lan"),
    )
    command, = commands
    assert revisions == ([layout.amule_repo_root] if expected else [])
    linux = {"native-kad-buddy-rendezvous", "native-kad-buddy-crypt-stock", "native-kad-buddy-crypt-amule"}
    windows = expected and suites != ("native-kad-buddy-crypt-stock",)
    assert stages == ([("a" * 40, False)] if windows else []) + (
        [("a" * 40, True)] if linux.intersection(suites) else []
    )
    assert option_values(command, "--amule-revision") == (["a" * 40] if expected else [])
    assert "--ed2k-server-exe" not in command


@pytest.mark.parametrize("alongside", [(), ("native-kad-buddy-rendezvous",)])
def test_two_private_translators_admit_only_the_required_binaries(tmp_path, monkeypatch, alongside):
    from emule_workspace import rust_runtime_stage, workstreams

    root = tmp_path / "workspaces/agents/selected"
    layout = replace(make_layout(tmp_path), emulebb_rust_repo_root=root / "emulebb-rust",
                     tests_repo_root=root / "emulebb-build-tests")
    script = layout.tests_repo_root / "scripts/run-live-e2e-suite.py"
    script.parent.mkdir(parents=True)
    script.touch()
    repositories = {name: {"path": str(root / name)} for name in ("emulebb-rust", "emulebb-build-tests")}
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *a, **kw: {"repositories": repositories})
    stages, calls, receipts = [], [], []

    def verify(selected, *, diagnostics, target=None):
        assert selected == layout and diagnostics
        stages.append(target)

    monkeypatch.setattr(rust_runtime_stage, "verify_stage", verify)
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kw: calls.append(command))
    monkeypatch.setattr(test_runs, "fetch_current_amule_revision", lambda repo: "b" * 40)
    monkeypatch.setattr(test_runs, "amule_stage_matches",
                        lambda _, rev, *, linux, only=None: receipts.append((rev, linux, only)) is None)
    options = WorkspaceOptions(workspace_root=tmp_path, platform="x64")
    suites = ("native-kad-buddy-nat", "native-kad-buddy-nat-restricted",
              "native-kad-buddy-nat-quic", "native-kad-buddy-nat-utp", *alongside)
    live = LiveE2eOptions(suites=suites, test_network="lan")

    test_runs.invoke_live_e2e_suite(layout, options, live)
    assert stages == ([None] if alongside else []) + ["x86_64-unknown-linux-gnu"]
    assert receipts == ([("b" * 40, False, None)] if alongside else []) + [
        ("b" * 40, True, only) for only in (None, "quic", "utp")
    ]
    assert len(calls) == 1 and option_values(calls[0], "--amule-revision") == ["b" * 40]

    calls.clear()
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *a, **kw: None)
    with pytest.raises(RuntimeError, match="registered workstream"):
        test_runs.invoke_live_e2e_suite(layout, options, live)
    assert not calls


@pytest.mark.parametrize("mode", ["connected", "disconnected", "automatic"])
def test_lan_peer_browse_keeps_both_readers_and_the_selected_server(tmp_path, monkeypatch, mode):
    from emule_workspace import rust_runtime_stage, workstreams

    layout = replace(make_layout(tmp_path), emulebb_rust_repo_root=tmp_path / "repos/emulebb-rust")
    script = layout.tests_repo_root / "scripts/multi-client-p2p-matrix.py"
    script.touch()
    server = layout.output_root / "managed/bin/ed2k-server"
    server.parent.mkdir(parents=True)
    server.touch()
    (server.parent.parent / "build-receipt.json").touch()
    repositories = {name: {"path": str(tmp_path / "repos" / name)} for name in ("emulebb-rust", "emulebb-build-tests")}
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *a, **kw: {"repositories": repositories})
    monkeypatch.setattr(test_runs, "os", SimpleNamespace(name="nt", environ={"X_LOCAL_IP": "192.0.2.11"}))
    stages, calls, validated = [], [], []
    monkeypatch.setattr(test_runs, "validate_lan_ip", validated.append)
    monkeypatch.setattr(rust_runtime_stage, "verify_stage", lambda current, **kw: stages.append((current, kw)))
    monkeypatch.setattr(test_runs, "current_multi_client_inputs", lambda _, options, path: (path, "c" * 40))
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kw: calls.append(command))
    options = WorkspaceOptions(workspace_root=tmp_path, platform="x64")
    test_runs.invoke_rust_native_peer_browse(layout, options, ed2k_server_exe=server,
                                             disconnected=mode == "disconnected", automatic=mode == "automatic")
    assert stages == [(layout, {"diagnostics": True})]
    assert validated == ["192.0.2.11"]
    command, = calls
    assert option_values(command, "--ed2k-server-exe") == [str(server)]
    assert option_values(command, "--lan-bind-addr") == validated
    assert option_values(command, "--amule-revision") == ["c" * 40]
    assert option_values(command, "--require-scenario") == ["rust-downloads-from-stock-emule", "rust-downloads-from-amule"]
    assert "--verify-peer-browse" in command and "--verify-linux-peer-browse" not in command
    assert ("--verify-disconnected-peer-browse" in command) == (mode == "disconnected")
    assert ("--verify-automatic-peer-browse" in command) == (mode == "automatic")
    for flag in ("--native-browse-buckets", "--native-reverse-browse-buckets"):
        assert option_values(command, flag) == (["27"] if mode == "connected" else [])
    assert option_values(command, "--fixture-size-bytes") == ([] if mode == "disconnected" else ["33554432"])


def test_linux_peer_browse_uses_the_registered_linux_pair_without_lan_or_server(tmp_path, monkeypatch):
    from emule_workspace import rust_runtime_stage, workstreams

    root = tmp_path / "workspaces/agents/selected"
    layout = replace(make_layout(tmp_path), emulebb_rust_repo_root=root / "emulebb-rust",
                     tests_repo_root=root / "emulebb-build-tests")
    script = layout.tests_repo_root / "scripts/multi-client-p2p-matrix.py"
    script.parent.mkdir(parents=True)
    script.touch()
    repositories = {name: {"path": str(root / name)} for name in ("emulebb-rust", "emulebb-build-tests")}
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *a, **kw: {"repositories": repositories})
    stages, calls, receipts = [], [], []
    monkeypatch.setattr(test_runs, "os", SimpleNamespace(name="nt", environ=os.environ))
    monkeypatch.setattr(rust_runtime_stage, "verify_stage", lambda current, **kw: stages.append((current, kw)))
    monkeypatch.setattr(test_runs, "amule_stage_matches",
                        lambda current, rev, *, linux: receipts.append((current, rev, linux)) is None)
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kw: calls.append((command, kw["cwd"])))
    monkeypatch.setattr(test_runs, "current_multi_client_inputs", lambda *a: pytest.fail("unexpected LAN inputs"))
    options = WorkspaceOptions(workspace_root=tmp_path, platform="x64")
    result = layout.output_root / "reports/peer-browse"

    def run(selected=options):
        test_runs.invoke_rust_native_peer_browse(layout, selected, ed2k_server_exe=None, linux_publisher=True,
                                                 artifacts_dir=result)

    with pytest.raises(ValueError, match="Release"):
        run(WorkspaceOptions(workspace_root=tmp_path, platform="x64", configuration="Debug"))
    assert not stages and not calls and not receipts
    run()
    assert stages == [(layout, {"diagnostics": True, "target": "x86_64-unknown-linux-gnu"})]
    assert receipts == [(layout, "a" * 40, True)]
    (command, cwd), = calls
    assert cwd == layout.tests_repo_root
    assert command[command.index(str(script)) - 1:] == [
        "-B", str(script), "--configuration", options.configuration, "--amule-revision", "a" * 40,
        "--verify-linux-peer-browse", "--artifacts-dir", str(result),
    ]
    repositories.pop("emulebb-build-tests")
    with pytest.raises(RuntimeError, match="registered workstream"):
        run()
    result.mkdir(parents=True)
    with pytest.raises(RuntimeError, match="new artifacts directory"):
        run()
    assert len(calls) == len(stages) == len(receipts) == 1


def test_rendezvous_builds_only_the_missing_reader_and_rechecks_its_pair(tmp_path, monkeypatch):
    layout = make_layout(tmp_path)
    options = WorkspaceOptions(workspace_root=tmp_path, platform="x64")
    built = []
    monkeypatch.setattr(test_runs, "amule_stage_matches", lambda _, rev, *, linux: not linux or rev in built)
    monkeypatch.setattr(test_runs, "build_amule_client", lambda *_a, **_k: pytest.fail("unexpected Windows build"))
    monkeypatch.setattr(test_runs, "build_amule_linux", lambda _, *, clean, revision: built.append(revision))
    for _ in range(2):
        test_runs._ensure_amule_stage(layout, options, "a" * 40, linux=True)
    assert built == ["a" * 40]
    monkeypatch.setattr(test_runs, "amule_stage_matches", lambda *_a, **_k: False)
    with pytest.raises(RuntimeError, match="selected upstream revision"):
        test_runs._ensure_amule_stage(layout, options, "b" * 40, linux=True)


@pytest.mark.parametrize("selection", [None, "stock", "amule", "both"])
@pytest.mark.parametrize("case", ("sx2", "size_boundary"))
def test_live_e2e_forwards_multi_client_native_case(tmp_path: Path, monkeypatch, selection, case) -> None:
    commands = []
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kwargs: commands.append(command))
    test_runs.invoke_live_e2e_suite(
        make_layout(tmp_path),
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("multi-client-p2p-matrix",), **{f"multi_client_native_{case}": selection}),
    )
    command, = commands
    flag = f"--multi-client-native-{case.replace('_', '-')}"
    assert option_values(command, flag) == ([] if selection is None else [selection])


def test_live_e2e_forwards_output_root_mfc_oracle_when_available(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    oracle_exe = layout.output_root / "builds" / "app" / "main" / "x64" / "Release" / "standard" / "bin" / "emulebb.exe"
    oracle_exe.parent.mkdir(parents=True)
    oracle_exe.write_bytes(b"exe")
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("multi-client-p2p-matrix",)),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--client2-app-exe") == [str(oracle_exe)]


@pytest.mark.parametrize("suite", [
    "deterministic-two-client-transfer", "native-ed2k-duplicate-blocks", "local-parity-swarm-matrix",
])
def test_packet_oracle_does_not_substitute_a_standard_build(tmp_path, monkeypatch, suite):
    layout = make_layout(tmp_path)
    standard = layout.output_root / "builds/app/main/x64/Release/standard/bin/emulebb.exe"
    standard.parent.mkdir(parents=True)
    standard.write_bytes(b"standard")
    monkeypatch.setattr(test_runs, "run_native", lambda *a, **kw: pytest.fail("missing packet build"))
    with pytest.raises(RuntimeError, match="Missing MFC packet diagnostics"):
        test_runs.invoke_live_e2e_suite(
            layout, WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
            LiveE2eOptions(suites=(suite,), test_network="lan"),
        )


def test_packet_oracle_plan_avoids_build_and_debug_execution_is_rejected(tmp_path, monkeypatch):
    layout = make_layout(tmp_path)
    options = WorkspaceOptions(workspace_root=tmp_path, platform="x64", configuration="Debug")
    live = LiveE2eOptions(suites=("native-ed2k-duplicate-blocks",), test_network="lan")
    monkeypatch.setattr(test_runs, "build_apps", lambda *a, **kw: pytest.fail("unexpected build"))
    commands = []
    monkeypatch.setattr(test_runs, "run_native", lambda command, **kw: commands.append(command))
    test_runs.invoke_live_e2e_suite(layout, options, live.model_copy(update={"plan_only": True}))
    with pytest.raises(RuntimeError, match="MFC packet diagnostics require Release x64"):
        test_runs.invoke_live_e2e_suite(layout, options, live)
    assert len(commands) == 1


def test_live_e2e_does_not_substitute_package_for_missing_mfc_oracle(
    tmp_path: Path,
    monkeypatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    package_exe = (
        layout.output_root
        / "packages"
        / "build"
        / "emulebb-v0.7.4-rc.2"
        / "x64"
        / "standard"
        / "app"
        / "emulebb.exe"
    )
    package_exe.parent.mkdir(parents=True)
    package_exe.write_bytes(b"exe")
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("multi-client-p2p-matrix",),
            materialize_test_install_release_version="0.7.4-rc.2",
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--client2-app-exe") == []


def test_live_e2e_forwards_radarr_movie_root_only_when_configured(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("radarr-sonarr-emulebb",)),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--radarr-movie-root" not in command

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("radarr-sonarr-emulebb",), radarr_movie_root="/media/radarr-import-root"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--radarr-movie-root") == ["/media/radarr-import-root"]


def test_live_e2e_forwards_sonarr_series_root_only_when_configured(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("sonarr-emulebb",)),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--sonarr-series-root" not in command

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("sonarr-emulebb",), sonarr_series_root="/media/sonarr-import-root"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--sonarr-series-root") == ["/media/sonarr-import-root"]


def test_live_e2e_forwards_acquisition_timeout_only_when_configured(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("sonarr-emulebb",)),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--media-acquisition-timeout-minutes" not in command

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("sonarr-emulebb",), acquisition_timeout_minutes=90.0),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--media-acquisition-timeout-minutes") == ["90.0"]


def test_live_e2e_forwards_arr_download_proof_mode(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("radarr-emulebb",)),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--arr-download-proof-mode" not in command

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("radarr-emulebb",), arr_download_proof_mode="handoff"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--arr-download-proof-mode") == ["handoff"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("radarr-emulebb",),
            arr_download_proof_mode="complete",
            arr_download_proof_mode_explicit=True,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--arr-download-proof-mode") == ["complete"]


def test_live_e2e_forwards_profile_only_when_configured(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--profile" not in command

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="controller-surface"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["controller-surface"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="release-expanded"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["release-expanded"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="release-expanded-quick"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["release-expanded-quick"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="stabilization-stress"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["stabilization-stress"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="stabilization-stress-quick"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["stabilization-stress-quick"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="cpu-heavy"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["cpu-heavy"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="cpu-heavy-quick"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["cpu-heavy-quick"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="ui-resource-depth"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["ui-resource-depth"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="multi-client-p2p-required"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["multi-client-p2p-required"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="controller-local"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["controller-local"]

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="diagnostics-soak"),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--profile") == ["diagnostics-soak"]


def test_live_e2e_runs_pre_run_cleanup_when_requested(tmp_path: Path, monkeypatch) -> None:
    calls: list[str] = []

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        calls.append("run")

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_pre_test_cleanup", lambda _layout: calls.append("cleanup"))
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(profile="release-expanded", pre_run_cleanup=True),
    )

    assert calls == ["cleanup", "run"]


def test_live_e2e_uses_env_workspace_root(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("disk-space-guard-live",)),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--workspace-root" not in command
    assert "--artifacts-dir" not in command


def test_live_e2e_forwards_live_wire_inputs_file_only_when_configured(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("prowlarr-emulebb",)),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert "--live-wire-inputs-file" not in command

    live_wire_inputs_file = str(tmp_path / "repos" / "emulebb-build-tests" / "live-wire-inputs.local.json")
    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(suites=("prowlarr-emulebb",), live_wire_inputs_file=live_wire_inputs_file),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--live-wire-inputs-file") == [live_wire_inputs_file]


def test_live_e2e_resolves_existing_workspace_relative_live_wire_inputs_file(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)

    layout = make_layout(tmp_path)
    inputs_file = layout.tests_repo_root / "live-wire-inputs.local.json"
    inputs_file.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_live_e2e_suite(
        layout,
        WorkspaceOptions(workspace_root=tmp_path, platform="x64"),
        LiveE2eOptions(
            suites=("rest-api",),
            live_wire_inputs_file=r"repos\emulebb-build-tests\live-wire-inputs.local.json",
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert option_values(command, "--live-wire-inputs-file") == [str(inputs_file.resolve())]


def test_release_campaign_report_forwards_campaign_phase_and_json_options(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run_native(command, *, label, cwd, env=None, allow_failure=False):
        captured["command"] = list(command)
        captured["label"] = label
        captured["cwd"] = cwd
        captured["env"] = dict(env or {})

    layout = make_layout(tmp_path)
    monkeypatch.setattr(test_runs, "run_native", fake_run_native)

    test_runs.invoke_release_campaign_report(
        layout,
        ReleaseCampaignOptions(
            campaign="emulebb-0.7.3",
            phase="live-wire-release",
            json_output=True,
        ),
    )

    command = captured["command"]
    assert isinstance(command, list)
    assert captured["label"] == "release campaign report"
    assert option_values(command, "--campaign") == ["emulebb-0.7.3"]
    assert option_values(command, "--phase") == ["live-wire-release"]
    assert option_values(command, "--test-repo-root") == [str(layout.tests_repo_root)]
    assert "--workspace-root" not in command
    assert "--workspace-state-root" not in command
    assert "--json" in command
    assert captured["env"] == layout.subprocess_environment()


def test_current_inputs_refresh_stale_default_stages_once_and_preserve_overrides(tmp_path, monkeypatch):
    layout = make_layout(tmp_path)
    options = WorkspaceOptions(workspace_root=tmp_path, configuration="Release", platform="x64")
    built = []

    def verify(path, *, upstream_tip):
        if not built or path.name != "ed2k-server":
            raise RuntimeError("stale")
        assert upstream_tip == "b" * 40

    monkeypatch.setattr(test_runs, "verify_managed_ed2k_server", verify)
    monkeypatch.setattr(test_runs, "amule_stage_matches", lambda _, rev, *, linux: rev in built)
    monkeypatch.setattr(test_runs, "build_managed_ed2k_server",
                        lambda _, *, clean, upstream_tip: built.append(upstream_tip))
    monkeypatch.setattr(test_runs, "build_amule_client", lambda _, *, clean, revision: built.append(revision))
    monkeypatch.setattr(test_runs.BuildSession, "write_recap", lambda _: None)
    with pytest.raises(RuntimeError, match="stale"):
        test_runs.current_multi_client_inputs(layout, options, tmp_path / "override")
    assert not built
    first = test_runs.current_multi_client_inputs(layout, options)
    assert first == test_runs.current_multi_client_inputs(layout, options)
    assert built == ["b" * 40, "a" * 40]
