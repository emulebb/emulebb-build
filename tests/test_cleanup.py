from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import cleanup
from emule_workspace.cleanup import plan_cleanup
from emule_workspace.config import CleanupOptions


def test_signing_identity_and_ancestors_are_never_cleanup_candidates(tmp_path, monkeypatch):
    from emule_workspace import cleanup
    layout = make_layout(tmp_path)
    retained = layout.output_root / "tools/signing/android/release.p12"
    ordinary = layout.output_root / "tmp/generated"
    candidates = [cleanup.CleanupCandidate(path, "directory", "synthetic", "test", 0, 0)
                  for path in (retained, retained.parent, layout.output_root / "tools", ordinary)]
    monkeypatch.setattr(cleanup, "_path_anomaly_candidates", lambda _layout: candidates)
    planned = cleanup.plan_cleanup(layout, CleanupOptions(profile="deep"))
    assert ordinary in {candidate.path for candidate in planned}
    assert not any(candidate.path in {retained, retained.parent, layout.output_root / "tools"}
                   for candidate in planned)


def test_routine_cleanup_selects_old_generated_artifacts(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    old_payload = write_file(layout.output_root / "reports" / "rest-api-smoke" / "20260501-run" / "temp" / "001.part", 10)
    recent_payload = write_file(layout.output_root / "reports" / "rest-api-smoke" / "latest" / "temp" / "001.part", 10)
    old_build_log = write_file(layout.output_root / "logs" / "builds" / "20260401T120000Z-build-app" / "build-result.json", 10)
    old_arr_output = write_file(layout.output_root / "artifacts" / "arr-acquisition" / "radarr" / "movie.mkv", 10)
    old_live_artifact = write_file(layout.output_root / "artifacts" / "live-e2e-suite" / "20260501T120000Z-emulebb-main-release-pid100" / "live-e2e-suite-result.json", 10)
    recent_live_artifact = write_file(layout.output_root / "artifacts" / "live-e2e-suite" / "20260521T120000Z-emulebb-main-release-pid100" / "live-e2e-suite-result.json", 10)
    cache_file = write_file(layout.build_repo_root / ".pytest_cache" / "README.md", 10)
    release_rehearsal = write_file(layout.output_root / "release" / "emulebb-v1.0.1" / "package.zip", 10)
    for path in (old_payload, old_build_log, old_arr_output, old_live_artifact, cache_file, release_rehearsal):
        make_old(path, tmp_path)

    candidates = plan_cleanup(layout, CleanupOptions(report_run_retention_days=3650.0, keep_build_log_runs=0))
    candidate_paths = {candidate.path for candidate in candidates}
    categories = {candidate.category for candidate in candidates}

    assert old_payload.parent in candidate_paths
    assert recent_payload.parent not in candidate_paths
    assert old_build_log.parent in candidate_paths
    assert old_arr_output.parent in candidate_paths
    assert old_live_artifact.parent in candidate_paths
    assert recent_live_artifact.parent not in candidate_paths
    assert cache_file.parent in candidate_paths
    assert release_rehearsal.parent not in candidate_paths
    assert categories == {"arr-acquisition", "build-logs", "caches", "report-payload", "test-artifacts"}


def test_routine_and_deep_preserve_historical_and_held_reports(tmp_path):
    layout = make_layout(tmp_path)
    reports = layout.output_root / "reports"
    for family, run in (("distribution-phase-4", "goal-1"), ("storage", "20260101T000000Z-run"),
                        ("live-e2e-suite", "20260101T000000Z-run"), ("rest-api-smoke", "20260101-run")):
        payload = write_file(reports / family / run / "temp" / "archive.zip", 1)
        if family == "rest-api-smoke":
            (payload.parent / ".retain").touch()
        make_old(payload, tmp_path)
    for profile in ("routine", "deep"):
        assert not plan_cleanup(layout, CleanupOptions(profile=profile))


def test_release_state_cleanup_is_explicit(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    current_release = write_file(layout.output_root / "release" / "emulebb-v0.7.3-rc.2" / "package.zip", 10)
    rehearsal_release = write_file(layout.output_root / "release" / "emulebb-v1.0.1" / "package.zip", 10)

    candidates = plan_cleanup(layout, CleanupOptions(include_release_state=True))
    candidate_paths = {candidate.path for candidate in candidates}

    assert current_release.parent not in candidate_paths
    assert rehearsal_release.parent in candidate_paths


def test_package_build_outputs_are_explicit_build_output_cleanup(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    package_build_output = write_file(layout.output_root / "packages" / "build" / "emulebb-v0.7.3-rc.2" / "x64" / "app" / "emulebb.exe", 10)
    canonical_third_party_output = write_file(layout.output_root / "builds" / "third_party" / "emulebb-zlib" / "x64" / "Release" / "zlib.lib", 10)
    amule_output = write_file(layout.output_root / "builds" / "amule" / "windows-x64" / "src" / "amuled.exe", 10)
    native_test_output = write_file(layout.output_root / "builds" / "tests" / "tag" / "x64" / "Release" / "bin" / "emule-tests.exe", 10)

    routine_candidates = plan_cleanup(layout, CleanupOptions())
    build_candidates = plan_cleanup(layout, CleanupOptions(include_build_outputs=True))

    assert package_build_output.parents[3] not in {candidate.path for candidate in routine_candidates}
    assert package_build_output.parents[3] in {candidate.path for candidate in build_candidates}
    assert canonical_third_party_output.parents[3] in {candidate.path for candidate in build_candidates}
    assert amule_output.parents[2] in {candidate.path for candidate in build_candidates}
    assert native_test_output.parents[4] in {candidate.path for candidate in build_candidates}


def test_third_party_dependency_outputs_are_explicit_build_output_cleanup(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    third_party = layout.emule_workspace_root / "repos" / "third_party"
    cryptopp_lib = write_file(third_party / "emulebb-cryptopp" / "x64" / "Output" / "Release" / "cryptlib.lib", 10)
    zlib_output = write_file(third_party / "emulebb-zlib" / "cmake-build-x64" / "zlib.lib", 10)
    miniupnp_header = write_file(third_party / "emulebb-miniupnp" / "miniupnpc" / "rc_version.h", 10)

    routine_candidates = plan_cleanup(layout, CleanupOptions())
    build_candidates = plan_cleanup(layout, CleanupOptions(include_build_outputs=True))
    routine_paths = {candidate.path for candidate in routine_candidates}
    build_paths = {candidate.path for candidate in build_candidates}

    assert cryptopp_lib.parents[2] not in routine_paths
    assert zlib_output.parent not in routine_paths
    assert miniupnp_header not in routine_paths
    assert cryptopp_lib.parents[2] in build_paths
    assert zlib_output.parent in build_paths
    assert miniupnp_header in build_paths


def test_product_family_outputs_are_explicit_cleanup(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    rust_target = write_file(layout.emulebb_rust_repo_root / "target" / "debug" / "emulebb-rust.exe", 10)
    coordinator_modules = write_file(
        layout.p2p_overlord_be_repo_root / "overlord-be-coordinator" / "node_modules" / "pkg" / "index.js",
        10,
    )

    routine_candidates = plan_cleanup(layout, CleanupOptions())
    product_candidates = plan_cleanup(layout, CleanupOptions(include_product_family_outputs=True))
    deep_candidates = plan_cleanup(layout, CleanupOptions(profile="deep"))

    assert rust_target.parents[1] not in {candidate.path for candidate in routine_candidates}
    assert rust_target.parents[1] in {candidate.path for candidate in product_candidates}
    assert coordinator_modules.parents[1] not in {candidate.path for candidate in routine_candidates}
    assert coordinator_modules.parents[1] in {candidate.path for candidate in product_candidates}
    assert coordinator_modules.parents[1] in {candidate.path for candidate in deep_candidates}


def test_root_legacy_state_and_logs_are_explicit_cleanup(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    root_state = write_file(layout.emule_workspace_root / "state" / "smoke" / "result.json", 10)
    nested_state = write_file(layout.build_repo_root / "workspaces" / "workspace" / "state" / "split-tunnel-tools" / "settings.json", 10)
    legacy_log = write_file(layout.emule_workspace_root / "eMule-workspace.log", 10)
    current_log = write_file(layout.emule_workspace_root / "emulebb-workspace.log", 10)

    routine_candidates = plan_cleanup(layout, CleanupOptions())
    legacy_candidates = plan_cleanup(
        layout,
        CleanupOptions(include_root_legacy_state=True, include_legacy_root_logs=True),
    )

    assert root_state.parent not in {candidate.path for candidate in routine_candidates}
    assert nested_state.parents[1] not in {candidate.path for candidate in routine_candidates}
    assert legacy_log not in {candidate.path for candidate in routine_candidates}
    assert root_state.parent in {candidate.path for candidate in legacy_candidates}
    assert nested_state.parents[1] in {candidate.path for candidate in legacy_candidates}
    assert legacy_log in {candidate.path for candidate in legacy_candidates}
    assert current_log not in {candidate.path for candidate in legacy_candidates}


def test_profiling_artifacts_are_routine_cleanup_with_retention(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    diagnostic_dump = write_file(layout.output_root / "reports" / "diagnostics" / "pid-100-cpu-spikes" / "sample.dmp", 10)
    recent_diagnostic_dump = write_file(layout.output_root / "reports" / "diagnostics" / "pid-200-cpu-spikes" / "sample.dmp", 10)
    pageheap_report = write_file(layout.output_root / "reports" / "real-live-pageheap" / "trace.etl", 10)
    normal_report = write_file(layout.output_root / "reports" / "live-e2e-suite" / "result.json", 10)
    crash_evidence = write_file(layout.output_root / "reports" / "crash-evidence" / "crash.dmp", 10)
    for path in (diagnostic_dump, pageheap_report, crash_evidence):
        make_old(path, tmp_path)

    routine_candidates = plan_cleanup(layout, CleanupOptions())
    skipped_candidates = plan_cleanup(layout, CleanupOptions(include_profiling_artifacts=False))

    assert diagnostic_dump.parent in {candidate.path for candidate in routine_candidates}
    assert recent_diagnostic_dump.parent not in {candidate.path for candidate in routine_candidates}
    assert pageheap_report in {candidate.path for candidate in routine_candidates}
    assert crash_evidence in {candidate.path for candidate in routine_candidates}
    assert normal_report.parent not in {candidate.path for candidate in routine_candidates}
    assert diagnostic_dump.parent not in {candidate.path for candidate in skipped_candidates}
    assert all(
        candidate.category != "profiling-artifact"
        for candidate in skipped_candidates
        if candidate.path == pageheap_report
    )


def test_legacy_build_test_reports_are_routine_cleanup(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    old_run = write_file(layout.tests_repo_root / "reports" / "rest-api-smoke" / "20260501-run" / "result.json", 10)
    recent_run = write_file(layout.tests_repo_root / "reports" / "rest-api-smoke" / "20260525-run" / "result.json", 10)
    old_latest = write_file(layout.tests_repo_root / "reports" / "rest-api-smoke-latest" / "result.json", 10)
    old_root_file = write_file(layout.tests_repo_root / "reports" / "test-run-parity.log", 10)
    for path in (old_run, old_latest, old_root_file):
        make_old(path, tmp_path)

    routine_candidates = plan_cleanup(layout, CleanupOptions())
    skipped_candidates = plan_cleanup(layout, CleanupOptions(include_legacy_test_reports=False))
    routine_paths = {candidate.path for candidate in routine_candidates}
    skipped_paths = {candidate.path for candidate in skipped_candidates}

    assert old_run.parent in routine_paths
    assert recent_run.parent not in routine_paths
    assert old_latest.parent in routine_paths
    assert old_root_file in routine_paths
    assert old_run.parent not in skipped_paths
    assert old_latest.parent not in skipped_paths
    assert old_root_file not in skipped_paths


def test_cleanup_selects_generated_state_paths_with_trailing_space_or_dot(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    trailing_space_dir = (
        layout.output_root
        / "reports"
        / "shared-directories-rest"
        / "latest"
        / "shared-rest-exact-names. "
    )
    trailing_space_dir.parent.mkdir(parents=True)
    # POSIX accepts the exact names directly. Only Windows needs the extended path prefix.
    prefix = "\\\\?\\" if os.name == "nt" else ""
    os.mkdir(prefix + str(trailing_space_dir))
    trailing_dot_file = layout.output_root / "artifacts" / "suite" / "run" / "result."
    trailing_dot_file.parent.mkdir(parents=True)
    with open(prefix + str(trailing_dot_file), "wb") as stream:
        stream.write(b"x" * 10)

    candidates = plan_cleanup(layout, CleanupOptions())
    candidate_paths = {candidate.path for candidate in candidates}
    path_anomalies = {candidate.path for candidate in candidates if candidate.category == "path-anomaly"}

    assert trailing_space_dir in candidate_paths
    assert trailing_dot_file in candidate_paths
    assert {trailing_space_dir, trailing_dot_file} <= path_anomalies
    for candidate in candidates:
        if candidate.path in {trailing_space_dir, trailing_dot_file}:
            cleanup._delete_candidate(candidate)
            assert not os.path.lexists(prefix + str(candidate.path))


@pytest.mark.parametrize("under_output", [False, True])
def test_cleanup_preserves_redirected_path_between_plan_and_apply(tmp_path: Path, monkeypatch, under_output):
    layout = make_layout(tmp_path)
    owned = layout.output_root / "tmp" if under_output else layout.build_repo_root
    owned.mkdir(parents=True)
    retained = write_file(tmp_path / "operator" / "input", 9)
    redirect = owned / "formerly-generated"
    try:
        redirect.symlink_to(retained)
    except OSError as error:
        pytest.skip(f"File symlinks unavailable: {error}")
    candidate = cleanup.CleanupCandidate(redirect, "file", "generated", "stale plan", 0, 1)
    # Simulate a candidate replaced by a link after the dry-run snapshot.
    monkeypatch.setattr(cleanup, "plan_cleanup", lambda *_: [candidate])
    removed = []
    monkeypatch.setattr(cleanup, "_delete_candidate", removed.append)
    with pytest.raises(cleanup.CleanupFailedError, match="Redirected storage path"):
        cleanup.cleanup_workspace(layout, CleanupOptions(apply=True))
    assert not removed
    assert retained.stat().st_size == 9
    assert not cleanup._safe_output_candidate(layout, candidate)


def test_delete_candidate_uses_windows_long_path_prefix(tmp_path: Path, monkeypatch) -> None:
    layout = make_layout(tmp_path)
    edge_path = layout.output_root / "reports" / "shared-directories-rest" / "20260501-run" / "shared-rest-exact-names. "
    candidate = cleanup.CleanupCandidate(edge_path, "directory", "report-run", "windows path edge case", 10, 1)
    removed_paths: list[str] = []

    monkeypatch.setattr(cleanup.os, "name", "nt")
    monkeypatch.setattr(cleanup.shutil, "rmtree", lambda path: removed_paths.append(path))

    cleanup._delete_candidate(candidate)

    assert removed_paths
    assert removed_paths[0].startswith("\\\\?\\")
    assert "shared-rest-exact-names. " in removed_paths[0]


def test_directory_candidate_does_not_follow_broken_link(tmp_path: Path) -> None:
    candidate_root = tmp_path / "generated-report"
    regular_file = write_file(candidate_root / "result.json", 10)
    broken_link = candidate_root / "payload-link"
    try:
        os.symlink(candidate_root / "missing-payload", broken_link)
    except OSError as exc:
        pytest.skip(f"symbolic links are unavailable: {exc}")

    candidate = cleanup._directory_candidate(candidate_root, "report-run", "old generated report")

    assert candidate.path == candidate_root
    assert candidate.files == 2
    assert candidate.bytes >= regular_file.stat().st_size


def test_heavy_file_scan_ignores_non_heavy_entry_before_resolving_it(tmp_path: Path, monkeypatch) -> None:
    scope = tmp_path / "generated-report"
    inaccessible_entry = write_file(scope / ".DirIcon", 0)
    original_is_file = Path.is_file

    def fail_for_inaccessible_entry(path: Path) -> bool:
        if path == inaccessible_entry:
            raise OSError("reparse target cannot be accessed")
        return original_is_file(path)

    monkeypatch.setattr(Path, "is_file", fail_for_inaccessible_entry)

    candidates = cleanup._direct_heavy_file_candidates(
        scope,
        datetime.max,
        24.0,
        category="report-payload",
        reason_label="report",
    )

    assert candidates == []


def write_file(path: Path, size: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    return path


def make_old(path: Path, stop: Path) -> None:
    old_timestamp = 1_700_000_000
    os.utime(path, (old_timestamp, old_timestamp))
    current = path.parent
    while current != stop.parent:
        os.utime(current, (old_timestamp, old_timestamp))
        current = current.parent


def make_layout(tmp_path: Path):
    workspace_root = tmp_path / "workspaces" / "workspace"
    return SimpleNamespace(
        emule_workspace_root=tmp_path,
        output_root=tmp_path / "output",
        workspace_root=workspace_root,
        build_repo_root=tmp_path / "repos" / "emulebb-build",
        tests_repo_root=tmp_path / "repos" / "emulebb-build-tests",
        tooling_repo_root=tmp_path / "repos" / "emulebb-tooling",
        app_variants=(),
        dependencies=(),
        ed2k_server_repo_root=tmp_path / "repos" / "ed2k-server",
        emulebb_rust_repo_root=tmp_path / "repos" / "emulebb-rust",
        p2p_overlord_agents_repo_root=tmp_path / "repos" / "p2p-overlord-agents",
        p2p_overlord_be_repo_root=tmp_path / "repos" / "p2p-overlord-be",
        output_third_party_build_root=tmp_path / "output" / "builds" / "third_party",
    )
