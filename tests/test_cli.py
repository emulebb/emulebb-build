from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from emule_workspace import cli


@pytest.mark.parametrize("fault", [None, "missing", "extra", "newline", "branch", "not-string"])
def test_android_replay_pin_output_checks_all_three_before_writing(tmp_path, monkeypatch, fault):
    from emule_workspace import android_apk_qualification

    pins = {"emulebbTooling": "a" * 40, "emulebbMiniupnp": "b" * 40, "emulebbLibpcpnatpmp": "c" * 40}
    if fault == "missing":
        pins.pop("emulebbTooling")
    if fault == "extra":
        pins["emulebbBuild"] = "e" * 40
    if fault in {"newline", "branch", "not-string"}:
        pins["emulebbLibpcpnatpmp"] = {"newline": "c" * 40 + "\n", "branch": "main", "not-string": None}[fault]

    def read_pins(*, producer_run_id, producer_source_sha):
        assert producer_run_id == "123" and producer_source_sha == "f" * 40
        return pins

    monkeypatch.setattr(android_apk_qualification, "replay_support_pins", read_pins)
    output = tmp_path / "outputs"
    output.write_bytes(b"earlier=untouched\n")
    result = CliRunner().invoke(cli.main, ["read-rust-android-replay-pins-ci", "--producer-run-id", "123",
        "--producer-source-sha", "f" * 40, "--github-output", str(output)])
    if fault:
        assert result.exit_code == 1 and "exactly three immutable support revisions" in result.output
        assert output.read_bytes() == b"earlier=untouched\n"
    else:
        assert result.exit_code == 0, result.output
        assert output.read_bytes() == (
            f"earlier=untouched\ntooling={'a' * 40}\nminiupnp={'b' * 40}\npcpnatpmp={'c' * 40}\n".encode()
        )


@pytest.mark.parametrize("enabled", [False, True])
def test_debian_image_profile_check_is_opt_in(tmp_path, monkeypatch, enabled):
    from emule_workspace import rust_images

    def resolve(*, configuration, **_):
        return cli.WorkspaceOptions(workspace_root=tmp_path, configuration=configuration)

    requests = []
    monkeypatch.setattr(cli, "resolve_workspace_options", resolve)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: object())
    monkeypatch.setattr(cli, "_locked", lambda name, action: action)
    monkeypatch.setattr(rust_images, "smoke_image", lambda layout, **kw: requests.append(kw))
    arguments = ["smoke-emulebb-rust-image", "--archive", "image.tar", "--image", "local/fixture",
                 "--expected-channel", "stable", "--architecture", "amd64", "--verify-startup-retry"]
    if enabled:
        arguments.append("--verify-profile-ownership")
    result = CliRunner().invoke(cli.main, arguments)
    assert result.exit_code == 0, result.output
    request, = requests
    assert request["verify_profile_ownership"] is enabled
    assert request["verify_startup_retry"] is True
    assert request["expected_channel"] == "stable" and request["architectures"] == ("amd64",)


def test_peer_browse_keeps_linux_and_lan_inputs_separate(tmp_path, monkeypatch):
    def resolve(*, configuration, **_):
        return cli.WorkspaceOptions(workspace_root=tmp_path, configuration=configuration)

    monkeypatch.setattr(cli, "resolve_workspace_options", resolve)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: object())
    locked, selections = [], []

    def lock(name, operation):
        locked.append(name)
        return operation

    monkeypatch.setattr(cli, "_locked", lock)
    monkeypatch.setattr(cli, "invoke_rust_native_peer_browse", lambda *a, **kw: selections.append(kw))
    runner = CliRunner()
    command = ["test", "rust-native-peer-browse"]
    linux = ["--linux-publisher"]
    server = ["--ed2k-server-exe", "ed2k-server"]
    for flags in ([], ["--automatic"], [*linux, *server], [*linux, "--disconnected"], [*linux, "--automatic"],
                  [*server, "--disconnected", "--automatic"]):
        result = runner.invoke(cli.main, [*command, *flags])
        assert result.exit_code == 2, result.output
    result = runner.invoke(cli.main, [*command, *linux, "--config", "Debug"])
    assert result.exit_code == 2 and "--config Release" in result.output, result.output
    assert not locked and not selections
    for flags in (linux, server, [*server, "--disconnected"], [*server, "--automatic"]):
        result = runner.invoke(cli.main, [*command, *flags])
        assert result.exit_code == 0, result.output
        assert selections[-1] == {
            "ed2k_server_exe": None if flags == linux else Path("ed2k-server"),
            "linux_publisher": flags == linux, "artifacts_dir": None,
            "automatic": "--automatic" in flags, "disconnected": "--disconnected" in flags,
        }
    assert locked == ["test rust-native-peer-browse"] * 4


def test_check_sources_requires_one_id_and_preserves_other_workstream_resolution(tmp_path, monkeypatch):
    from emule_workspace import workstreams

    options = cli.WorkspaceOptions(workspace_root=tmp_path / "source")
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: SimpleNamespace(
        emule_workspace_root=options.workspace_root, output_root=tmp_path / "output"))
    caller = options.workspace_root / "workspaces/agents/alpha/emulebb-build"
    caller.mkdir(parents=True)
    monkeypatch.chdir(caller)
    runner = CliRunner()
    command = ["workstream", "status"]
    for selectors in ([], ["alpha", "--workstream", "other"]):
        result = runner.invoke(cli.main, [*command, *selectors, "--check-sources"])
        assert result.exit_code == 2 and "one positional workstream ID" in result.output
    result = runner.invoke(cli.main, [*command, "alpha", "--check-sources", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.output)[0]["verification"] == "invalid"

    def refuse(*args, **kwargs):
        raise RuntimeError("caller registration invalid")

    monkeypatch.setattr(workstreams, "resolve_workstream", refuse)
    for action in ("status", "readiness"):
        result = runner.invoke(cli.main, ["workstream", action, "alpha"])
        assert result.exit_code == 1 and "caller registration invalid" in result.output


@pytest.mark.parametrize("dirty", [True, False, None])
def test_check_sources_exit_and_output(tmp_path, monkeypatch, dirty):
    from emule_workspace import workstreams

    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: cli.WorkspaceOptions(workspace_root=tmp_path))
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: object())
    source = {"revision": "a" * 40, "dirty": dirty} if dirty is not None else {
        "revision": None, "dirty": None, "error": "cannot read index"}
    report = [{"id": "alpha", "verification": "valid", "sources": {"emulebb-build": source}}]

    def status(layout, workstream_id, *, check_sources):
        assert workstream_id == "alpha" and check_sources
        return report

    monkeypatch.setattr(workstreams, "workstream_status", status)
    runner = CliRunner()
    command = ["workstream", "status", "alpha", "--check-sources"]
    result = runner.invoke(cli.main, [*command, "--json"])
    assert result.exit_code == int(dirty is not False)
    assert json.loads(result.output) == report
    text = runner.invoke(cli.main, command)
    assert text.exit_code == result.exit_code
    assert "emulebb-build" in text.output
    assert {True: "dirty", False: "clean", None: "unreadable"}[dirty] in text.output
    if dirty is not None:
        assert source["revision"] in text.output


@pytest.fixture
def local_android_apk_layout(tmp_path, monkeypatch):
    layout = SimpleNamespace()
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: cli.WorkspaceOptions(workspace_root=tmp_path))
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: layout)
    return layout


@pytest.mark.parametrize("mode", ["automatic", "debug-explicit", "stable-explicit"])
def test_local_android_apk_identity_passed_to_packager(tmp_path, monkeypatch, local_android_apk_layout, mode):
    from datetime import datetime, timezone

    from emule_workspace import android_apk, release

    rust = tmp_path / "selected-rust"
    rust.mkdir()
    selected = SimpleNamespace(emulebb_rust_repo_root=rust)
    explicit = ["--release-version", "0.1.2-nightly.20261101.gbbbbbbbb",
                "--version-code", "1002", "--expected-source-sha", "b" * 40]
    expected = ("0.1.2-nightly.20261101.gbbbbbbbb", "b" * 40, 1002)
    flags = ["--debug", "--tv-development"]

    if mode == "automatic":
        expected = ("0.1.2-nightly.20261230.gaaaaaaaa", "a" * 40, 20261230)
    elif mode == "stable-explicit":
        explicit[1] = "0.1.2"
        expected = ("0.1.2", "b" * 40, 1002)
        flags = ["--channel", "stable", "--universal-api28"]
    if mode != "automatic":
        flags.extend(explicit)

    def now(zone):
        assert zone is timezone.utc
        return datetime(2026, 12, 30, tzinfo=zone)

    def lock(name, operation):
        assert name == "package-rust-android-apk"

        def run(**kwargs):
            assert kwargs["layout"] is local_android_apk_layout
            if mode == "automatic":
                (rust / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.2"\n', encoding="utf-8")
            operation(**{**kwargs, "layout": selected})

        return run

    def git_value(path, *args):
        assert mode == "automatic"
        assert path == rust and (rust / "Cargo.toml").is_file()
        assert args == ("rev-parse", "HEAD")
        return "a" * 40

    def package_apk(bound, **kwargs):
        assert bound is selected
        assert (kwargs["release_version"], kwargs["expected_source_sha"], kwargs["version_code"]) == expected
        assert kwargs["channel"] == ("stable" if mode == "stable-explicit" else "nightly")
        assert kwargs["debug"] == kwargs["tv_development"] == (mode != "stable-explicit")
        return "selected.apk"

    monkeypatch.setattr(cli, "datetime", SimpleNamespace(now=now))
    monkeypatch.setattr(cli, "_locked", lock)
    monkeypatch.setattr(release, "_git_value", git_value)
    monkeypatch.setattr(android_apk, "package_apk", package_apk)

    result = CliRunner().invoke(cli.main, ["package-rust-android-apk", *flags])
    assert result.exit_code == 0, result.output
    assert result.output.strip() == "selected.apk"


@pytest.mark.parametrize("flags", [
    [],
    ["--channel", "stable", "--debug"],
    ["--debug", "--release-version", "0.1.2"],
    ["--debug", "--expected-source-sha", "a" * 40],
    ["--debug", "--version-code", "1002"],
    ["--debug", "--release-version", "0.1.2", "--version-code", "1002"],
])
def test_local_android_apk_requires_complete_explicit_identity(monkeypatch, local_android_apk_layout, flags):
    monkeypatch.setattr(cli, "_locked", lambda *args: pytest.fail("Unexpected workspace lock"))

    result = CliRunner().invoke(cli.main, ["package-rust-android-apk", *flags])
    assert result.exit_code == 2, result.output
    assert "Supply --release-version, --expected-source-sha and --version-code together" in result.output


@pytest.mark.parametrize("ci", [False, True], ids=["local", "ci"])
@pytest.mark.parametrize("override", [None, "", "0.1.0-beta.1", "2.4.6-nightly.20261228.gabcdef12"])
def test_native_rust_package_uses_locked_checkout_version(tmp_path, monkeypatch, ci, override):
    from dataclasses import replace

    rust = tmp_path / "selected"
    rust.mkdir()
    output = tmp_path / "output"
    layout = replace(cli.build_ci_layout(output_root=output), emulebb_rust_repo_root=rust)
    command = ["package-emulebb-rust"]
    if ci:
        monkeypatch.setattr(cli, "os", SimpleNamespace(environ={
            cli.WORKSPACE_OUTPUT_ROOT_ENV: str(output),
            "EMULEBB_RUST_REPO": str(rust),
            "EMULEBB_TOOLING_REPO": str(tmp_path / "tools"),
        }))
        command = ["package-emulebb-rust-ci", "--target-os", "windows", "--platform", "x64"]
    else:
        options = cli.WorkspaceOptions(workspace_root=tmp_path, output_root=output)
        monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: options)
        monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: layout)
        command += ["--skip-build"]
    if override is not None:
        command += ["--release-version", override]

    def lock(name, operation):
        def run(**kwargs):
            # Only the checkout selected under the lock is authoritative.
            (rust / "Cargo.toml").write_text('[workspace.package]\nversion = "2.4.6"\n', encoding="utf-8")
            operation(**kwargs)

        return run

    calls = []
    monkeypatch.setattr(cli, "_locked", lock)
    monkeypatch.setattr(cli, "create_emulebb_rust_package", lambda *args: calls.append(args))
    result = CliRunner().invoke(cli.main, command)
    assert result.exit_code == 0, result.output
    [(selected, _, package)] = calls
    assert selected.emulebb_rust_repo_root == rust.resolve()
    assert package.release_version == ("2.4.6" if override is None else override)
    assert package.skip_build == (not ci)


@pytest.mark.parametrize("packages", [(), ("emulebb-core",), ("emulebb-rest", "emulebb-core")])
def test_rust_unit_package_flags_select_one_locked_run(tmp_path, monkeypatch, packages):
    layout = object()
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_kwargs: cli.WorkspaceOptions(workspace_root=tmp_path))
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: layout)
    lock_calls = []
    calls = []

    def lock(name, operation):
        lock_calls.append(name)
        return operation

    monkeypatch.setattr(cli, "_locked", lock)
    monkeypatch.setattr(cli, "invoke_rust_unit_tests", lambda selected, **kwargs: calls.append((selected, kwargs)))
    package_flags = [argument for name in packages for argument in ("--package", name)]
    runner = CliRunner()
    result = runner.invoke(cli.main, ["test", "rust-unit", *package_flags, "--lib", "--filter", "route_fixture"])
    assert result.exit_code == 0, result.output
    assert lock_calls == ["test rust-unit"]
    assert calls == [(layout, {
        "packages": packages, "library_only": True, "test_target": None, "test_filter": "route_fixture",
        "affected_since": None, "refresh_workspace_lock": False, "features": (), "nocapture": False, "ignored_only": False,
        "release": False,
    })]

    if packages:
        result = runner.invoke(cli.main, ["test", "rust-unit", *package_flags, "--affected-since", "HEAD"])
        assert result.exit_code == 2
        assert "--affected-since cannot be combined with --package or --refresh-workspace-lock" in result.output
        assert lock_calls == ["test rust-unit"]


def test_rust_unit_exact_target_uses_workspace_lock(tmp_path, monkeypatch):
    layout = object()
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: cli.WorkspaceOptions(workspace_root=tmp_path))
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: layout)
    lock_calls = []
    calls = []
    def lock(name, operation):
        lock_calls.append(name)
        return operation
    monkeypatch.setattr(cli, "_locked", lock)
    monkeypatch.setattr(cli, "invoke_rust_unit_tests",
                        lambda selected, **kwargs: calls.append((selected, kwargs["packages"], kwargs["test_target"])))
    base = ["test", "rust-unit", "--test-target", "kad_swarm"]
    package = ["--package", "emulebb-core"]
    runner = CliRunner()
    for flags, reason in (
        ([], "requires exactly one explicit --package"),
        (package + ["--package", "emulebb-rest"], "requires exactly one explicit --package"),
        (["--package", "emulebb-*"], "requires exactly one explicit --package"),
        (package + ["--lib"], "cannot be combined with --lib or --affected-since"),
        (package + ["--affected-since", "HEAD"], "cannot be combined with --lib or --affected-since"),
    ):
        result = runner.invoke(cli.main, base + flags)
        assert result.exit_code == 2
        assert reason in result.output
    assert not lock_calls
    result = runner.invoke(cli.main, base + package)
    assert result.exit_code == 0, result.output
    assert lock_calls == ["test rust-unit"]
    assert calls == [(layout, ("emulebb-core",), ("kad_swarm",))]
    batch = base + package + ["--test-target", "profile_persistence"]
    for extra in (["--filter", "specific"], ["--ignored"], ["--test-target", "kad_swarm"],
                  ["--test-target", "other*"]):
        assert runner.invoke(cli.main, batch + extra).exit_code == 2
    assert lock_calls == ["test rust-unit"]
    result = runner.invoke(cli.main, batch)
    assert result.exit_code == 0, result.output
    assert lock_calls == ["test rust-unit", "test rust-unit"]
    assert calls[-1] == (layout, ("emulebb-core",), ("kad_swarm", "profile_persistence"))


def test_rust_unit_ignored_requires_named_target_and_exact_filter_before_lock(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: cli.WorkspaceOptions(workspace_root=tmp_path))
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: object())
    locks = []
    calls = []

    def lock(name, operation):
        locks.append(name)
        return operation

    monkeypatch.setattr(cli, "_locked", lock)
    monkeypatch.setattr(cli, "invoke_rust_unit_tests", lambda *_args, **kwargs: calls.append(kwargs))
    runner = CliRunner()
    base = ["test", "rust-unit", "--package", "emulebb-core", "--ignored"]
    target = ["--test-target", "kad_swarm"]
    filter_name = ["--filter", "diagnose_overlapping_kad_downloads_from_one_seeder"]
    for options in ([], target, filter_name, [*target, "--filter", "  "], ["--lib"]):
        result = runner.invoke(cli.main, base + options)
        assert result.exit_code == 2
        assert "requires --lib or --test-target and a non-empty exact --filter" in result.output
    lib = ["test", "rust-unit", "--lib", "--ignored", *filter_name]
    for options in ([], ["--package", "*"], ["--package", "a", "--package", "b"],
                    ["--package", "a", "--affected-since", "HEAD"], ["--package", "a", *target]):
        assert runner.invoke(cli.main, lib + options).exit_code == 2
    assert not locks and not calls
    result = runner.invoke(cli.main, base + target + filter_name)
    assert result.exit_code == 0, result.output
    assert locks == ["test rust-unit"]
    assert calls[0]["ignored_only"] is True and calls[0]["test_filter"] == filter_name[-1]
    result = runner.invoke(cli.main, lib + ["--package", "emulebb-ed2k", "--release"])
    assert result.exit_code == 0, result.output
    assert calls[1]["library_only"] and calls[1]["ignored_only"] and calls[1]["test_target"] is None
    assert calls[1]["release"] is True


def test_local_check_stage_dispatch_keeps_fast_hooks_outside_heavy_lock(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from emule_workspace import local_checks

    repo = tmp_path / "repos/emulebb-build"
    repo.mkdir(parents=True)
    options = SimpleNamespace(workspace_root=tmp_path, output_root=tmp_path / "out", workspace_name="workspace")
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **kwargs: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: object())
    events = []
    monkeypatch.setattr(local_checks, "run_checks", lambda **kwargs: events.append(("check", kwargs["stage"])))
    def locked(name, function):
        def invoke(**kwargs):
            events.append(("lock", name))
            return function(**kwargs)
        return invoke
    monkeypatch.setattr(cli, "_locked", locked)
    for stage in ("commit", "push", "full"):
        events.clear()
        result = CliRunner().invoke(cli.main, ["local-check", "--repo", str(repo), "--stage", stage])
        assert result.exit_code == 0, result.output
        assert events == ([("lock", "local-check"), ("check", stage)] if stage == "full" else [("check", stage)])
    result = CliRunner().invoke(cli.main, ["local-check", "--repo", str(repo), "--stage", "full", "--push-stdin"])
    assert result.exit_code != 0 and "only valid with --stage push" in result.output
    result = CliRunner().invoke(cli.main, ["local-check", "--repo", str(repo), "--stage", "invalid"])
    assert result.exit_code != 0 and "Invalid value" in result.output


def test_ci_android_guest_rejects_local_execution(monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    result = CliRunner().invoke(cli.main, ["probe-rust-android-guest-ci", "--image", "min"])
    assert result.exit_code != 0 and "requires GitHub Actions" in result.output


@pytest.mark.parametrize("fault", [None, "attempt", "signer", "publishable", "same-run", "source", "image"])
def test_debug_apk_replay_binds_the_exact_original_workflow(tmp_path, monkeypatch, fault):
    import json
    from click import ClickException

    monkeypatch.setenv("GITHUB_REPOSITORY", "emulebb/emulebb-build")
    monkeypatch.setenv("GITHUB_RUN_ID", "999")
    inputs = {"manifest_sha256": "a" * 64, "source_sha": "b" * 40, "certificate_sha256": "c" * 64}
    proof = {"kind": "debug-apk-replay", "publishable": False, "guestImage": "min",
             "manifestSha256": inputs["manifest_sha256"], "sourceSha": inputs["source_sha"],
             "signerSha256": inputs["certificate_sha256"], "producerRun": "123",
             "producerAttempt": "1", "artifactId": "456", "workflowSha": "d" * 40,
             "artifactDigest": "sha256:" + "e" * 64}
    package = {"origin": "github-actions", "debug": True,
               "workflow": {"repository": "emulebb/emulebb-build", "runId": "123",
                            "runAttempt": "1", "workflowSha": "d" * 40}}
    overrides = {"attempt": {"producerAttempt": "2"}, "signer": {"signerSha256": "f" * 64},
                 "publishable": {"publishable": True}, "same-run": {"producerRun": "999"},
                 "source": {"sourceSha": "a" * 40}, "image": {"guestImage": "tv36"}}
    receipt = tmp_path / "replay.json"
    receipt.write_text(json.dumps({**proof, **overrides.get(fault, {})}), encoding="utf-8")
    if fault is None:
        cli._assert_debug_apk_replay_provenance(receipt, tmp_path, package, "min", inputs)
    else:
        with pytest.raises(ClickException, match="Debug APK replay"):
            cli._assert_debug_apk_replay_provenance(receipt, tmp_path, package, "min", inputs)


def test_managed_debug_smoke_rejects_changed_manifest_before_boot(tmp_path):
    import json
    from emule_workspace.android_debug_smoke import boot_and_smoke

    manifest = tmp_path / "apk.manifest.json"
    manifest.write_text(json.dumps({"buildIdentity": {"sourceRevision": "a" * 40},
                                    "signerSha256": "b" * 64, "debug": True, "abis": ["x86_64"]}),
                        encoding="utf-8")
    report = tmp_path / "reports/smoke.json"
    with pytest.raises(ValueError, match="exact retained debug APK"):
        boot_and_smoke(tmp_path / "harness", output=tmp_path, sdk=tmp_path / "sdk",
                       user_home=tmp_path / "user", avd_home=tmp_path / "user/avd",
                       manifest=manifest, manifest_sha256="c" * 64, report=report)
    assert not report.parent.exists()


@pytest.mark.parametrize("image,min_sdk,api,page_size,universal_tv,requested_abi", [
    ("apk37", 31, 37, 16384, False, None),
    ("min", 28, 28, 4096, False, None),
    ("min", 28, 28, 4096, True, None),
    ("tv36", 28, 36, 4096, True, None),
    ("x86-28", 28, 28, 4096, False, None),
    ("apk30", 28, 30, 4096, True, None),
    ("apk30", 28, 30, 4096, True, "x86_64"),
    ("apk30", 28, 30, 4096, True, "arm64-v8a"),
    ("apk30", 28, 30, 4096, True, "armeabi-v7a"),
])
def test_managed_debug_smoke_selects_reviewed_emulator_and_manifest(
    tmp_path, monkeypatch, image, min_sdk, api, page_size, universal_tv, requested_abi,
):
    from contextlib import contextmanager
    import json
    from emule_workspace import android_debug_smoke as smoke

    x86_diagnostic = image == "x86-28"
    abi = requested_abi or ("x86" if x86_diagnostic else "x86_64")
    manifest = tmp_path / "apk.manifest.json"
    manifest.write_text(json.dumps({"buildIdentity": {"sourceRevision": "a" * 40},
                                    "signerSha256": "b" * 64, "debug": True, "minSdk": min_sdk,
                                    "abis": ["arm64-v8a", "x86_64", "armeabi-v7a"] if universal_tv else [abi]}),
                        encoding="utf-8")
    report = tmp_path / "reports/smoke.json"
    facts = {"api": api, "pageSizeBytes": page_size, "systemImageFingerprint": "system/image",
             "emulatorVersion": "36.1.2", "accelerator": "accelerated"}

    @contextmanager
    def owned(**options):
        assert (options["avd"], options["expected_api"], options["expected_page_size"]) == (
            "emulebb-smoke-x86" if x86_diagnostic else "emulebb-smoke-x64", api, page_size,
        )
        assert (options["parse_auxv"] is not None) == (api < 31)
        if api < 31:
            assert options["parse_auxv"](b"auxv") == page_size
        assert options["directory"] == report.parent
        options["directory"].mkdir()
        yield smoke.OwnedEmulator(tmp_path / "adb", "emulator-5580", 49153, {}, facts)

    def run(harness, *, environment, **inputs):
        assert environment == {}
        assert (inputs["abi"], inputs["serial"], inputs["server_port"]) == (abi, "emulator-5580", 49153)
        assert inputs["manifest"] == manifest and inputs["report"] == report
        assert inputs.get("min_sdk", 31) == min_sdk
        assert inputs.get("universal_tv", False) is universal_tv
        assert inputs.get("tv_dpad", False) == (image == "tv36")
        if min_sdk == 28:
            assert inputs["expected_api"] == api

    monkeypatch.setattr(smoke, "owned_emulator", owned)
    monkeypatch.setattr(smoke, "run_smoke", run)
    def read_guest_properties(path):
        assert api < 31
        assert str(path).endswith("android_guest_properties.py")
        def page_size_from_auxv(_data, *, word_bytes=8):
            assert word_bytes == (4 if x86_diagnostic else 8)
            return page_size
        return {"page_size_from_auxv": page_size_from_auxv}
    monkeypatch.setattr(smoke, "run_path", read_guest_properties)
    assert smoke.boot_and_smoke(tmp_path / "harness", output=tmp_path, sdk=tmp_path / "sdk",
                                user_home=tmp_path / "user", avd_home=tmp_path / "user/avd",
                                manifest=manifest, report=report, image=image, universal_tv=universal_tv,
                                abi=requested_abi) == report
    assert json.loads(report.with_name("emulator.json").read_bytes()) == facts


@pytest.mark.parametrize(("image", "universal_tv", "abis", "message"), [
    ("apk30", False, ["x86_64"], "use an ARM ABI with"),
    ("min", True, ["arm64-v8a", "x86_64", "armeabi-v7a"], "use an ARM ABI with"),
    ("apk30", True, ["arm64-v8a"], "exact retained debug APK"),
])
def test_managed_debug_smoke_rejects_unqualified_arm_slice(tmp_path, image, universal_tv, abis, message):
    from emule_workspace.android_debug_smoke import boot_and_smoke

    manifest = tmp_path / "apk.manifest.json"
    manifest.write_text(json.dumps({"buildIdentity": {"sourceRevision": "a" * 40},
                                    "signerSha256": "b" * 64, "debug": True, "minSdk": 28, "abis": abis}),
                        encoding="utf-8")
    report = tmp_path / "reports/smoke.json"
    with pytest.raises(ValueError, match=message):
        boot_and_smoke(tmp_path / "harness", output=tmp_path, sdk=tmp_path / "sdk",
                       user_home=tmp_path / "user", avd_home=tmp_path / "user/avd",
                       manifest=manifest, report=report, image=image, universal_tv=universal_tv, abi="arm64-v8a")
    assert not report.parent.exists()


@pytest.mark.parametrize(("image", "custom_home", "avd"), [
    (None, False, None), ("apk30", False, None), ("apk30", True, None), ("apk30", False, "custom-avd"),
])
def test_local_debug_smoke_selects_api30_home_only_without_override(tmp_path, monkeypatch, image, custom_home, avd):
    from emule_workspace import android_debug_smoke, android_signed_smoke

    layout = SimpleNamespace(output_root=tmp_path, tests_repo_root=tmp_path / "harness")
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: cli.WorkspaceOptions(workspace_root=tmp_path))
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: layout)
    monkeypatch.setattr(cli, "_locked", lambda name, operation: operation)

    use_pinned_guest = image == "apk30" and not custom_home and avd is None
    sdk_home = tmp_path / "tools/android-windows-smoke/user"
    home = tmp_path / "custom" if custom_home else tmp_path / "pinned-api30" if use_pinned_guest else sdk_home
    manifest = tmp_path / "apk.manifest.json"
    manifest.touch()
    flags = ["test-rust-android-debug-apk", "--manifest", str(manifest)]
    if image:
        flags.extend(["--image", image, "--universal-tv", "--abi", "arm64-v8a"])
    if custom_home:
        home.mkdir()
        flags.extend(["--user-home", str(home)])
    if avd:
        flags.extend(["--avd", avd])

    def guest_home(output, guest_image):
        assert use_pinned_guest and output == tmp_path and guest_image == "apk30"
        return home

    def smoke(harness, **kwargs):
        assert harness == layout.tests_repo_root
        assert kwargs["image"] == (image or "apk37")
        assert kwargs["user_home"] == home and kwargs["avd_home"] == home / "avd" and kwargs["avd"] == avd
        assert kwargs["universal_tv"] == bool(image)
        assert kwargs["abi"] == ("arm64-v8a" if image else None)
        return "smoke.json"

    monkeypatch.setattr(android_signed_smoke, "_guest_home", guest_home)
    monkeypatch.setattr(android_debug_smoke, "boot_and_smoke", smoke)
    result = CliRunner().invoke(cli.main, flags)
    assert result.exit_code == 0, result.output
    assert result.output.strip() == "smoke.json"


@pytest.mark.parametrize("scenario", ["expected-guest", "legacy-auxv", "wrong-api", "outside-avd"])
def test_managed_emulator_checks_selected_guest_and_cleans_up(tmp_path, monkeypatch, scenario):
    from contextlib import contextmanager, nullcontext
    from types import SimpleNamespace
    from emule_workspace import android_debug_smoke as smoke

    sdk = tmp_path / "sdk"
    suffix = ".exe" if smoke.os.name == "nt" else ""
    adb = sdk / f"platform-tools/adb{suffix}"
    emulator = sdk / f"emulator/emulator{suffix}"
    for tool in (adb, emulator):
        tool.parent.mkdir(parents=True)
        tool.touch()
    user_home = tmp_path / "user"
    avd_home = user_home / "avd"
    avd_home.mkdir(parents=True)
    avd = (avd_home if scenario != "outside-avd" else tmp_path) / "owned-api35.avd"
    avd.mkdir(parents=True)
    (avd_home / "owned-api35.ini").write_text(f"path={avd}\n", encoding="utf-8")
    adb_selectors = {"ADB_SERVER_SOCKET": "tcp:unrelated-host:5037",
                     "ANDROID_ADB_SERVER_ADDRESS": "unrelated-host", "ANDROID_SERIAL": "physical-device"}
    for key, value in adb_selectors.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(smoke, "_private_port", lambda: 49153)
    events = []
    legacy = scenario == "legacy-auxv"

    def parse_auxv(data):
        assert data == b"synthetic ELF64 auxv"
        return 4096

    def connect(address, *, timeout):
        assert address == ("127.0.0.1", 49153)
        return nullcontext()

    @contextmanager
    def owned(command, environment, log):
        assert not adb_selectors.keys() & environment.keys()
        assert environment["ANDROID_ADB_SERVER_PORT"] == "49153"
        assert environment["ADB_USB"] == environment["ADB_MDNS"] == "0"
        if log.name == "emulator.log":
            assert command[1:5] == ["-avd", "owned-api35", "-port", "5580"]
            assert "-read-only" in command
        else:
            assert command == [adb, "-P", "49153", "server", "nodaemon"]
        try:
            yield SimpleNamespace(poll=lambda: None, wait=lambda **kwargs: None)
        finally:
            events.append(log.name)

    def run(command, **kwargs):
        match command:
            case [tool, "-accel-check"] if tool == emulator:
                stdout = "accel:\n0\naccelerated\n"
            case [tool, "-version"] if tool == emulator:
                stdout = "Android emulator version 36.1.2\n"
            case [tool, "-P", "49153", "-s", "emulator-5580", *args] if tool == adb:
                if tuple(args) == ("exec-out", "cat", "/proc/self/auxv"):
                    assert legacy and kwargs["text"] is False
                    return SimpleNamespace(stdout=b"synthetic ELF64 auxv", check_returncode=lambda: None)
                if tuple(args) == ("shell", "getconf", "PAGE_SIZE"):
                    assert not legacy
                stdout = {
                    ("shell", "getprop", "sys.boot_completed"): "1",
                    ("emu", "avd", "name"): "owned-api35\nOK\n",
                    ("shell", "getprop", "ro.build.version.sdk"): "36" if scenario == "wrong-api" else "35",
                    ("shell", "getconf", "PAGE_SIZE"): "4096",
                    ("shell", "getprop", "ro.build.fingerprint"): "google/test:15/test",
                    ("emu", "kill"): "OK",
                }[tuple(args)]
                events.append(tuple(args))
            case _:
                raise AssertionError(command)
        return SimpleNamespace(stdout=stdout, stderr="")

    monkeypatch.setattr(smoke.socket, "create_connection", connect)
    monkeypatch.setattr(smoke, "_owned_process", owned)
    monkeypatch.setattr(smoke.subprocess, "run", run)
    session = smoke.owned_emulator(output=tmp_path, sdk=sdk, user_home=user_home, avd_home=avd_home,
                                   directory=tmp_path / "report", avd="owned-api35",
                                   expected_api=35, expected_page_size=4096,
                                   parse_auxv=parse_auxv if legacy else None)
    if scenario == "outside-avd":
        with pytest.raises(RuntimeError, match="isolated Android AVD home"), session:
            pytest.fail("An external AVD must not be yielded")
        assert not events
        return
    if scenario in {"expected-guest", "legacy-auxv"}:
        with session as guest:
            assert (guest.adb, guest.serial, guest.server_port) == (adb, "emulator-5580", 49153)
            assert guest.guest_facts == {"api": 35, "pageSizeBytes": 4096, "systemImageFingerprint": "google/test:15/test",
                                         "emulatorVersion": "36.1.2", "accelerator": "accelerated"}
            assert ("emu", "kill") not in events
    else:
        with pytest.raises(RuntimeError, match="API 35 emulator image with 4 KiB pages"), session:
            pytest.fail("An unexpected Android API must not be yielded")
    assert events[-3:] == [("emu", "kill"), "emulator.log", "adb.log"]


def test_physical_android_apk_adapter_uses_exact_harness_owner_under_lock_without_logging_serial(tmp_path, monkeypatch):
    from types import SimpleNamespace
    adb = tmp_path / "adb.exe"
    adb.write_bytes(b"synthetic tool")
    payload = tmp_path / "payload"
    payload.mkdir()
    receipt = tmp_path / "installation.json"
    receipt.write_text("{}")
    harness = tmp_path / "harness"
    layout = SimpleNamespace(tests_repo_root=harness)
    options = SimpleNamespace(workspace_root=tmp_path, workspace_name="workspace", output_root=tmp_path / "output")
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **kwargs: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: layout)
    events = []
    def locked(name, operation):
        def invoke(**kwargs):
            events.append(name)
            return operation(**kwargs)
        return invoke
    monkeypatch.setattr(cli, "_locked", locked)
    def execute(command, *, label, cwd):
        assert events == ["probe-rust-android-apk-device"]
        assert command[1] == str(harness / "scripts/probe-android-apk-device.py")
        assert command[command.index("--serial") + 1] == "phone.example.invalid:37099"
        assert command[command.index("--adb") + 1] == str(adb)
        assert command[command.index("--expected-cert-sha256") + 1] == "c" * 64
        assert command[command.index("--installation-receipt") + 1] == str(receipt)
        assert command[command.index("--installation-receipt-sha256") + 1] == "d" * 64
        assert "--execute" in command and "--render-webui" in command
        assert "--configure-storage" in command and "--allow-owned-compatible-update" in command
        assert "--probe-local-listeners" in command
        assert not {"--reset-owned-profile", "--verify-fresh-defaults", "--check-system-theme"}.intersection(command)
        assert command[command.index("--compatibility-receipt-sha256") + 1] == "e" * 64
        assert command[command.index("--configuration-receipt-sha256") + 1] == "f" * 64
        assert command[command.index("--cleanup-transfer-report") + 1] == str(payload)
        assert command[command.index("--cleanup-transfer-report-sha256") + 1] == "1" * 64
        assert command[command.index("--cleanup-transfer-fixture-sha256") + 1] == "2" * 64
        assert label == "physical Android APK probe" and cwd == harness
        events.append("executed")
    monkeypatch.setattr(cli, "run_native", execute)
    result = CliRunner().invoke(cli.main, ["probe-rust-android-apk-device", "--adb", str(adb),
        "--serial", "phone.example.invalid:37099", "--apk-payload", str(payload),
        "--apk-manifest-name", "manifest.json", "--apk-manifest-sha256", "a" * 64,
        "--apk-source-sha", "b" * 40, "--expected-cert-sha256", "c" * 64,
        "--report-dir", str(tmp_path / "reports"), "--execute", "--render-webui",
        "--installation-receipt", str(receipt), "--installation-receipt-sha256", "d" * 64,
        "--configure-storage", "--probe-local-listeners", "--allow-owned-compatible-update", "--compatibility-receipt", str(receipt),
        "--compatibility-receipt-sha256", "e" * 64, "--configuration-receipt", str(receipt),
        "--configuration-receipt-sha256", "f" * 64, "--cleanup-transfer-report", str(payload),
        "--cleanup-transfer-report-sha256", "1" * 64, "--cleanup-transfer-fixture-sha256", "2" * 64])
    assert result.exit_code == 0, result.output
    assert events == ["probe-rust-android-apk-device", "executed"]
    assert "phone.example.invalid" not in result.output


@pytest.fixture
def physical_apk_arguments(tmp_path, monkeypatch):
    from types import SimpleNamespace
    adb = tmp_path / "adb.exe"
    adb.write_bytes(b"synthetic tool")
    payload = tmp_path / "payload"
    payload.mkdir()
    receipt = tmp_path / "installation.json"
    receipt.write_text("{}")
    harness = tmp_path / "selected-harness"
    layout = SimpleNamespace(tests_repo_root=harness)
    options = SimpleNamespace(workspace_root=tmp_path, workspace_name="workspace", output_root=tmp_path / "output")
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **kwargs: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: layout)
    arguments = ["probe-rust-android-apk-device", "--adb", str(adb),
        "--serial", "phone.example.invalid:37099", "--apk-payload", str(payload),
        "--apk-manifest-name", "manifest.json", "--apk-manifest-sha256", "a" * 64,
        "--apk-source-sha", "b" * 40, "--expected-cert-sha256", "c" * 64,
        "--report-dir", str(tmp_path / "reports")]
    return arguments, receipt, payload, layout, options


@pytest.mark.parametrize("flags", [
    ["--universal-api28"],
    ["--universal-api28", "--tv-dpad"],
    ["--reset-owned-profile", "--verify-fresh-defaults", "--check-system-theme"],
    ["--verify-fresh-defaults"], ["--check-system-theme"],
])
def test_physical_android_opt_ins_keep_selected_owner_context(physical_apk_arguments, monkeypatch, flags):
    import os
    arguments, receipt, _, layout, options = physical_apk_arguments
    events = []
    def locked(name, operation):
        def invoke(**kwargs):
            assert name == "probe-rust-android-apk-device"
            assert kwargs == {"workspace_options": options, "layout": layout}
            events.append("locked")
            return operation(**kwargs)
        return invoke
    monkeypatch.setattr(cli, "_locked", locked)
    def execute(command, *, label, cwd):
        assert events == ["locked"]
        assert command[1] == str(layout.tests_repo_root / "scripts/probe-android-apk-device.py")
        assert cwd == layout.tests_repo_root and label == "physical Android APK probe"
        assert all(command.count(flag) == 1 for flag in flags)
        assert command[command.index("--installation-receipt") + 1] == str(receipt)
        assert command[command.index("--installation-receipt-sha256") + 1] == "d" * 64
        assert "--render-webui" not in command and "--configure-storage" not in command
        events.append("executed")
    monkeypatch.setattr(cli, "run_native", execute)
    before = os.environ.copy()
    result = CliRunner().invoke(cli.main, arguments + ["--execute", "--installation-receipt", str(receipt),
        "--installation-receipt-sha256", "d" * 64] + flags)
    assert result.exit_code == 0, result.output
    assert events == ["locked", "executed"] and os.environ == before
    assert "phone.example.invalid" not in result.output


@pytest.mark.parametrize("flags, error", [
    (["--tv-dpad", "--universal-api28"], "requires --execute and --universal-api28"),
    (["--tv-dpad", "--execute"], "requires --execute and --universal-api28"),
    (["--tv-dpad", "--execute", "--universal-api28", "--render-webui"], "conflicts"),
    (["--tv-dpad", "--execute", "--universal-api28", "--reset-owned-profile"], "conflicts"),
    (["--tv-dpad", "--execute", "--universal-api28", "--configuration-receipt-sha256", "e" * 64], "conflicts"),
    (["--tv-dpad", "--execute", "--universal-api28", "--cleanup-transfer-report-sha256", "e" * 64], "conflicts"),
    (["--tv-dpad", "--execute", "--universal-api28", "--peer-abi", "arm64-v8a"], "conflicts"),
    (["--reset-owned-profile"], "require --execute"),
    (["--verify-fresh-defaults"], "require --execute"),
    (["--check-system-theme"], "require --execute"),
    (["--execute", "--reset-owned-profile"], "requires --installation-receipt"),
    (["--execute", "--reset-owned-profile", "--configure-storage"], "conflicts"),
    (["--execute", "--reset-owned-profile", "--probe-local-listeners"], "conflicts"),
    (["--execute", "--reset-owned-profile", "--allow-owned-compatible-update"], "conflicts"),
    (["--execute", "--reset-owned-profile", "--compatibility-receipt-sha256", "e" * 64], "conflicts"),
    (["--execute", "--reset-owned-profile", "--peer-abi", "arm64-v8a"], "conflicts"),
    (["--execute", "--reset-owned-profile", "--configuration-receipt-sha256", "e" * 64], "conflicts"),
    (["--execute", "--reset-owned-profile", "--cleanup-transfer-report-sha256", "e" * 64], "conflicts"),
    (["--execute", "--verify-fresh-defaults", "--configure-storage"], "conflicts"),
    (["--execute", "--verify-fresh-defaults", "--configuration-receipt-sha256", "e" * 64], "conflicts"),
    (["--execute", "--verify-fresh-defaults", "--cleanup-transfer-report-sha256", "e" * 64], "conflicts"),
])
def test_physical_android_opt_in_conflicts_fail_before_lock(physical_apk_arguments, monkeypatch, flags, error):
    arguments, receipt, _, _, _ = physical_apk_arguments
    def forbidden(*args, **kwargs):
        pytest.fail("Invalid flags must fail before locking or device operations")
    monkeypatch.setattr(cli, "_locked", forbidden)
    monkeypatch.setattr(cli, "run_native", forbidden)
    if error == "conflicts":
        flags = flags + ["--installation-receipt", str(receipt), "--installation-receipt-sha256", "d" * 64]
    result = CliRunner().invoke(cli.main, arguments + flags)
    assert result.exit_code == 2 and error in result.output
    assert "phone.example.invalid" not in result.output


@pytest.mark.parametrize("selected_image", ["current", "apk31", "apk32", "apk33", "apk34", "apk35", "apk36", "apk37"])
def test_ci_android_guest_uses_shared_owner_under_lock(tmp_path, monkeypatch, selected_image):
    import os
    from emule_workspace import android_toolchain, release

    workspace = tmp_path / "workspace"
    harness = workspace / "repos/emulebb-build-tests"
    harness.mkdir(parents=True)
    output = tmp_path / "output"
    output.mkdir()
    monkeypatch.setenv("EMULEBB_TESTS_REPO", str(harness))
    monkeypatch.setattr(cli, "resolve_required_workspace_roots", lambda: (workspace, output))
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: {"origin": "github-actions"})
    called = []

    def locked(name, operation):
        def invoke(**kwargs):
            assert name == "probe-rust-android-guest-ci"
            called.append("locked")
            return operation(**kwargs)
        return invoke

    def probe(layout, *, image):
        assert called == ["locked"] and image == selected_image
        assert layout.tests_repo_root == harness and layout.emule_workspace_root == workspace
        assert layout.output_root == output
        called.append("probed")
        return output / "validation.json"

    monkeypatch.setattr(cli, "_locked", locked)
    monkeypatch.setattr(android_toolchain, "probe_emulator_guest", probe)
    before = os.environ.copy()
    result = CliRunner().invoke(cli.main, ["probe-rust-android-guest-ci", "--image", selected_image])
    assert result.exit_code == 0, result.output
    assert called == ["locked", "probed"] and os.environ == before


def test_ci_android_tls_uses_fixed_proof_and_complete_compile_layout(tmp_path, monkeypatch):
    from emule_workspace import android_toolchain, release

    workspace = tmp_path / "workspace"
    harness = workspace / "repos/emulebb-build-tests"
    harness.mkdir(parents=True)
    output = tmp_path / "output"
    output.mkdir()
    monkeypatch.setenv("EMULEBB_TESTS_REPO", str(harness))
    monkeypatch.setattr(cli, "resolve_required_workspace_roots", lambda: (workspace, output))
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: {"origin": "github-actions"})
    # replace() needs the real immutable layout type from the existing CI owner.
    from dataclasses import replace
    layout = replace(cli.build_ci_layout(output_root=output), emulebb_rust_repo_root=workspace / "rust")
    monkeypatch.setattr(cli, "_android_ci_layout", lambda: (object(), layout))
    monkeypatch.setattr(cli, "_locked", lambda name, operation: operation)

    def probe(actual, *, image, tls_startup):
        assert actual.emulebb_rust_repo_root == workspace / "rust" and actual.tests_repo_root == harness
        assert image == "current" and tls_startup is True
        return output / "proof.json"

    monkeypatch.setattr(android_toolchain, "probe_emulator_guest", probe)
    result = CliRunner().invoke(cli.main, ["probe-rust-android-guest-ci", "--image", "current", "--tls-startup"])
    assert result.exit_code == 0, result.output
    result = CliRunner().invoke(cli.main, ["probe-rust-android-guest-ci", "--image", "current", "--test-filter", "arbitrary"])
    assert result.exit_code != 0 and "No such option" in result.output


def test_ci_android_validation_rejects_local_execution(monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    result = CliRunner().invoke(cli.main, ["validate-rust-android-ci"])
    assert result.exit_code != 0 and "requires GitHub Actions" in result.output


@pytest.mark.parametrize("use_mirror", [False, True])
def test_ci_android_validation_uses_shared_checks_and_workspace_lock(tmp_path, monkeypatch, use_mirror):
    import os
    from emule_workspace import android_validation, release

    output = tmp_path / "output"
    output.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    names = ("EMULEBB_RUST_REPO", "EMULEBB_TOOLING_REPO", "MINIUPNP_ROOT", "PCPNATPMP_ROOT")
    for name in names:
        path = workspace / name.lower()
        path.mkdir()
        monkeypatch.setenv(name, str(path))
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: {"origin": "github-actions"})
    monkeypatch.setattr(cli, "resolve_required_workspace_roots", lambda: (workspace, output))
    before = os.environ.copy()
    captured = []
    def locked(name, function):
        def invoke(**kwargs):
            assert name == "validate-rust-android-ci"
            assert kwargs["workspace_options"].workspace_root == workspace
            captured.append("locked")
            return function(**kwargs)
        return invoke
    def validate(layout, *, abis, use_ci_image_mirrors):
        assert captured == ["locked"]
        assert layout.emule_workspace_root == workspace
        assert layout.output_root == output
        assert layout.emulebb_rust_repo_root == Path(os.environ["EMULEBB_RUST_REPO"])
        assert layout.tooling_repo_root == Path(os.environ["EMULEBB_TOOLING_REPO"])
        assert abis == ("x86_64",)
        assert use_ci_image_mirrors == use_mirror
        captured.append("validated")
        return output / "validation.json"
    monkeypatch.setattr(cli, "_locked", locked)
    monkeypatch.setattr(android_validation, "validate_android", validate)
    args = ["validate-rust-android-ci", "--abi", "x86_64"]
    if use_mirror:
        args.append("--use-ci-image-mirrors")
    result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 0, result.output
    assert captured == ["locked", "validated"]
    assert os.environ == before


def test_ci_android_validation_rejects_missing_and_external_inputs(tmp_path, monkeypatch):
    from emule_workspace import release

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: {"origin": "github-actions"})
    monkeypatch.setattr(cli, "resolve_required_workspace_roots", lambda: (workspace, tmp_path))
    monkeypatch.delenv("EMULEBB_RUST_REPO", raising=False)
    result = CliRunner().invoke(cli.main, ["validate-rust-android-ci"])
    assert result.exit_code != 0 and "requires inherited EMULEBB_RUST_REPO" in result.output
    monkeypatch.setenv("EMULEBB_RUST_REPO", str(tmp_path))
    result = CliRunner().invoke(cli.main, ["validate-rust-android-ci"])
    assert result.exit_code != 0 and "below the workspace root" in result.output


def test_python_bootstrap_reports_failures_as_cli_errors(monkeypatch):
    from emule_workspace import python_runtime

    def failed(**kwargs):
        raise RuntimeError("synthetic bootstrap failure")
    monkeypatch.setattr(python_runtime, "bootstrap", failed)
    result = CliRunner().invoke(cli.main, ["bootstrap-python"])
    assert result.exit_code == 1 and "synthetic bootstrap failure" in result.output


def test_image_packaging_rejects_direct_publication_options() -> None:
    for option in ("--push", "--channel-tag"):
        result = CliRunner().invoke(cli.main, ["package-emulebb-rust-image-ci", option])
        assert result.exit_code != 0
        assert "No such option" in result.output and option in result.output


def test_ci_image_packaging_rejects_local_artifact_production(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    result = CliRunner().invoke(cli.main, ["package-emulebb-rust-image-ci", "--release-version", "0.1.0-beta.2",
                                          "--assets-dir", str(tmp_path), "--control-rust-repo", str(tmp_path),
                                          "--package-builder-sha", "a" * 40])
    assert result.exit_code != 0 and "requires GitHub Actions" in result.output


def test_cli_requires_workspace_root() -> None:
    runner = CliRunner()

    result = runner.invoke(
        cli.main,
        ["env-check"],
        env={"EMULEBB_WORKSPACE_ROOT": "", "EMULEBB_WORKSPACE_OUTPUT_ROOT": ""},
    )

    assert result.exit_code != 0
    assert "EMULEBB_WORKSPACE_ROOT is required" in result.output


def test_cli_requires_workspace_output_root(tmp_path: Path) -> None:
    runner = CliRunner()

    result = runner.invoke(
        cli.main,
        ["env-check"],
        env={"EMULEBB_WORKSPACE_ROOT": str(tmp_path), "EMULEBB_WORKSPACE_OUTPUT_ROOT": ""},
    )

    assert result.exit_code != 0
    assert "EMULEBB_WORKSPACE_OUTPUT_ROOT is required" in result.output


def test_build_tests_help_exposes_clean_architecture_command() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["build", "tests", "--help"])

    assert result.exit_code == 0
    assert "--test-run-variant" in result.output
    assert "Configured app variant key" in result.output
    assert "worktree" in result.output
    assert "folder" in result.output
    assert "name" in result.output
    assert "--build-output-mode" in result.output


def test_build_app_help_exposes_variant_selection() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["build", "app", "--help"])

    assert result.exit_code == 0
    assert "--variant" in result.output
    assert "Configured app variant key" in result.output
    assert "--clean" in result.output
    assert "--diagnostics" in result.output


def test_build_app_diagnostics_flag_is_forwarded(tmp_path: Path, monkeypatch) -> None:
    runner = CliRunner()
    captured: dict[str, object] = {}

    monkeypatch.setattr(
        cli,
        "resolve_workspace_options",
        lambda **_kwargs: cli.WorkspaceOptions(workspace_root=tmp_path),
    )
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(cli, "_locked", lambda _command_name, function: function)
    monkeypatch.setattr(
        cli,
        "invoke_build_apps",
        lambda _layout, _workspace_options, **kwargs: captured.update(kwargs),
    )

    result = runner.invoke(
        cli.main,
        [
            "build",
            "app",
            "--variant",
            "main",
            "--diagnostics",
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured == {
        "clean": False,
        "app_variant_names": ("main",),
        "enable_diagnostics": True,
    }


def test_analyze_diagnostic_logs_command_delegates_to_tests_repo(tmp_path: Path, monkeypatch) -> None:
    runner = CliRunner()
    captured: dict[str, object] = {}
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    tests_repo_root = tmp_path / "repos" / "emulebb-build-tests"
    tests_repo_root.mkdir(parents=True)

    class FakePython:
        def command(self, args):
            return ["python", *[str(arg) for arg in args]]

    monkeypatch.setattr(
        cli,
        "resolve_workspace_options",
        lambda **_kwargs: cli.WorkspaceOptions(workspace_root=tmp_path),
    )
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: type("Layout", (), {"tests_repo_root": tests_repo_root})())
    monkeypatch.setattr(cli, "_locked", lambda _command_name, function: function)
    monkeypatch.setattr(cli, "get_python_invocation", lambda: FakePython())
    monkeypatch.setattr(
        cli,
        "run_native",
        lambda command, *, label, cwd: captured.update(command=command, label=label, cwd=cwd),
    )

    result = runner.invoke(
        cli.main,
        [
            "analyze-diagnostic-logs",
            "--logs-dir",
            str(logs_dir),
            "--window-minutes",
            "7",
            "--top",
            "3",
            "--json",
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured["label"] == "diagnostic log analysis"
    assert captured["cwd"] == tests_repo_root
    command = captured["command"]
    assert command[:2] == ["python", str(tests_repo_root / "scripts" / "analyze-diagnostic-logs.py")]
    assert "--logs-dir" in command
    assert str(logs_dir) in command
    assert "--json" in command


def test_build_libs_help_exposes_clean_option() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["build", "libs", "--help"])

    assert result.exit_code == 0
    assert "--clean" in result.output


def test_python_test_help_exposes_pytest_options() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["test", "python", "--help"])

    assert result.exit_code == 0
    assert "--path" in result.output
    assert "--expression" in result.output


def test_test_live_e2e_help_exposes_live_options() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["test", "live-e2e", "--help"])

    assert result.exit_code == 0
    assert "--suite" in result.output
    assert "--profile" in result.output
    assert "multi-client-p2p" in result.output
    assert "multi-client-p2p-required" in result.output
    assert "controller-local" in result.output
    assert "release-expanded" in result.output
    assert "release-expanded-quick" in result.output
    assert "installer-controller-surface" in result.output
    assert "stabilization-stress" in result.output
    assert "stabilization-stress-quick" in result.output
    assert "cpu-heavy-quick" in result.output
    assert "ui-resource-depth" in result.output
    assert "diagnostics-soak" in result.output
    assert "--p2p-bind-interface-name" in result.output
    assert "--live-wire-inputs-file" in result.output
    assert "--ed2k-server-exe" in result.output
    assert "--materialize-test-install" in result.output
    assert "--materialize-test-install-release-version" in result.output
    assert "--materialize-test-install-clean" in result.output
    assert "--materialize-test-install-skip-build" in result.output
    assert "--plan-only" in result.output
    assert "--arr-download-proof-mode" in result.output
    assert "--pre-run-cleanup" in result.output
    assert "--skip-pre-run-cleanup" in result.output
    assert "--search-ui-search-rounds" in result.output
    assert "--search-ui-download-lifecycle-count" in result.output
    assert "--radarr-movie-root" in result.output
    assert "--sonarr-series-root" in result.output
    assert "--profile-cpu" in result.output
    assert "--profile-cpu-stack" in result.output
    assert "--profile-memory" in result.output
    assert "--profile-resource-interval-seconds" in result.output
    assert "--admin-volume-fixtures" in result.output
    assert "--vhd-size-mb" in result.output
    assert "--mount-root" in result.output
    assert "--keep-admin-fixtures" in result.output
    assert "--rest-cold-start-dump-stress-cpu-profile" in result.output
    assert "--rest-cold-start-dump-stress-cpu-profile-stack" in result.output


def test_live_e2e_command_defaults_model_options(tmp_path: Path, monkeypatch) -> None:
    runner = CliRunner()
    captured: dict[str, object] = {}

    monkeypatch.setattr(
        cli,
        "resolve_workspace_options",
        lambda **_kwargs: cli.WorkspaceOptions(workspace_root=tmp_path),
    )
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(cli, "_locked", lambda _command_name, function: function)
    monkeypatch.setattr(
        cli,
        "invoke_live_e2e_suite",
        lambda _layout, _workspace_options, options: captured.update(
            plan_only=options.plan_only,
            suites=options.suites,
            skip_live_seed_refresh=options.skip_live_seed_refresh,
        ),
    )

    result = runner.invoke(
        cli.main,
        [
            "test",
            "live-e2e",
            "--suite",
            "command-line-smoke",
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured == {
        "plan_only": False,
        "suites": ("command-line-smoke",),
        "skip_live_seed_refresh": False,
    }


def test_live_e2e_command_accepts_plan_only(tmp_path: Path, monkeypatch) -> None:
    runner = CliRunner()
    captured: dict[str, object] = {}

    monkeypatch.setattr(
        cli,
        "resolve_workspace_options",
        lambda **_kwargs: cli.WorkspaceOptions(workspace_root=tmp_path),
    )
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(cli, "_locked", lambda _command_name, function: function)
    monkeypatch.setattr(
        cli,
        "invoke_live_e2e_suite",
        lambda _layout, _workspace_options, options: captured.update(plan_only=options.plan_only),
    )

    result = runner.invoke(
        cli.main,
        [
            "test",
            "live-e2e",
            "--suite",
            "command-line-smoke",
            "--plan-only",
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured == {"plan_only": True}


def test_test_windows_vm_help_exposes_vm_lab_options() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["test", "windows-vm", "--help"])

    assert result.exit_code == 0
    assert "--config-file" in result.output
    assert "--matrix" in result.output
    assert "--profile" in result.output
    assert "package-smoke" in result.output
    assert "local-ed2k-transfer" not in result.output
    assert "hideme-live-wire" not in result.output
    assert "--skip-build" in result.output
    assert "--keep-running" in result.output
    assert "--dry-run" in result.output
    assert "--local-swarm-mode" in result.output


def test_test_campaign_scenario_help_exposes_mode_options() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["test", "campaign-scenario", "--help"])

    assert result.exit_code == 0
    assert "--scenario" in result.output
    assert "--mode" in result.output
    assert "--release-version" in result.output
    assert "--skip-build" in result.output
    assert "--build" in result.output
    assert "--matrix" in result.output
    assert "--swarm-tier" in result.output
    assert "--local-swarm-mode" in result.output


def test_test_release_campaign_help_exposes_local_vm_swarm_mode() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["test", "release-campaign", "--help"])

    assert result.exit_code == 0
    assert "--local-vm-swarm-mode" in result.output
    assert "--local-vm-swarm-execution-mode" in result.output


def test_vm_lab_prepare_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["vm-lab", "prepare", "--help"])

    assert result.exit_code == 0
    assert "--config-file" in result.output
    assert "--matrix" in result.output
    assert "--rebuild-images" in result.output
    assert "--dry-run" in result.output


def test_vm_lab_audit_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["vm-lab", "audit", "--help"])

    assert result.exit_code == 0
    assert "--config-file" in result.output
    assert "--matrix" in result.output
    assert "--vm-name-pattern" in result.output


def test_vm_lab_manual_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["vm-lab", "manual", "--help"])

    assert result.exit_code == 0
    assert "--config-file" in result.output
    assert "--matrix" in result.output
    assert "--release-version" in result.output
    assert "--skip-build" in result.output
    assert "--install-root" in result.output
    assert "--start-app" in result.output
    assert "--dry-run" in result.output


def test_overnight_local_hammer_help_exposes_campaign_options() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["test", "overnight-local-hammer", "--help"])

    assert result.exit_code == 0
    assert "--until-local" in result.output
    assert "--live-wire-inputs-file" in result.output
    assert "--skip-build" in result.output
    assert "--godzilla-p2p-bind-interface-address" in result.output
    assert "--no-profile-symbols-required" in result.output


def test_test_certification_help_exposes_release_gate_options() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["test", "certification", "--help"])

    assert result.exit_code == 0
    assert "--profile" in result.output
    assert "overnight" in result.output
    assert "--live-wire-inputs-file" in result.output
    assert "--radarr-movie-root" in result.output
    assert "--sonarr-series-root" in result.output
    assert "--vpn-guard-live-config" in result.output
    assert "--p2p-bind-interface-name" in result.output
    assert "--continue-on-failure" in result.output
    assert "--skip-pre-run-cleanup" in result.output


def test_test_release_campaign_help_exposes_report_options() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["test", "release-campaign", "--help"])

    assert result.exit_code == 0
    assert "--campaign" in result.output
    assert "--phase" in result.output
    assert "--template" in result.output
    assert "--json" in result.output
    assert "--execute" in result.output
    assert "--include-nonblocking" in result.output
    assert "--continue-on-failure" in result.output
    assert "--dry-run" in result.output
    assert "--skip-pre-run-cleanup" in result.output
    assert "--live-wire-inputs-file" in result.output
    assert "--radarr-movie-root" in result.output
    assert "--sonarr-series-root" in result.output


def test_build_all_help_exposes_composed_build_options() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["build", "all", "--help"])

    assert result.exit_code == 0
    assert "--variant" in result.output
    assert "--test-run-variant" in result.output
    assert "Configured app variant key" in result.output


def test_dep_status_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["dep-status", "--help"])

    assert result.exit_code == 0
    assert "Report dependency" in result.output


def test_workspace_status_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["workspace-status", "--help"])

    assert result.exit_code == 0
    assert "dirty-state" in result.output


def test_validate_help_exposes_product_family_option() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["validate", "--help"])

    assert result.exit_code == 0
    assert "--include-product-family" in result.output
    assert "--product-family-tier" in result.output


def test_prepare_product_family_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["prepare-product-family", "--help"])

    assert result.exit_code == 0
    assert "product-family" in result.output


def test_install_local_package_help_exposes_live_wire_config() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["install-local-package", "--help"])

    assert result.exit_code == 0
    assert "--live-wire-inputs-file" in result.output
    assert "--release-version" in result.output
    assert "--skip-build" in result.output


def test_product_family_toolchain_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["product-family-toolchain", "--help"])

    assert result.exit_code == 0
    assert "--strict" in result.output


def test_evidence_index_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["evidence-index", "--help"])

    assert result.exit_code == 0
    assert "--threshold-mb" in result.output
    assert "--no-write" in result.output


def test_cleanup_help_exposes_retention_toggles() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["cleanup", "--help"])

    assert result.exit_code == 0
    assert "--report-run-retention-days" in result.output
    assert "--skip-profiling-artifacts" in result.output
    assert "--skip-legacy-test-reports" in result.output


def test_package_release_help_exposes_release_version() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["package-release", "--help"])

    assert result.exit_code == 0
    assert "--release-version" in result.output
    assert "--require-signing" in result.output
    assert "0.7.3" in result.output


def test_package_miniupnpc_help_exposes_release_version() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["package-miniupnpc", "--help"])

    assert result.exit_code == 0
    assert "--release-version" in result.output
    assert "2.3.3-emulebb.1" in result.output


def test_materialize_help_exposes_bootstrap_options() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["materialize", "--help"])

    assert result.exit_code == 0
    assert "--artifacts-seed-root" in result.output
    assert "--profile" in result.output
    assert "public-presence|rust-only|mfc-harness" in result.output
    assert "--include-analysis" not in result.output


def test_sync_help_exposes_bootstrap_options() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["sync", "--help"])

    assert result.exit_code == 0
    assert "--artifacts-seed-root" in result.output
    assert "--profile" in result.output
    assert "public-presence|rust-only|mfc-harness" in result.output
    assert "--include-analysis" not in result.output
    assert "--workspace-root" not in result.output


def test_optional_lifecycle_and_validation_help_expose_bounded_choices():
    runner = CliRunner()
    for command in (["workstream", "create", "--help"], ["workstream", "add-repo", "--help"],
                    ["test", "public-presence", "--help"]):
        result = runner.invoke(cli.main, command)
        assert result.exit_code == 0, result.output
        assert "emulebb-pages" in result.output and "emulebb-org-profile" in result.output
    assert "--optional-only" in runner.invoke(cli.main, ["sync", "--help"]).output


def test_optional_only_sync_forwards_explicit_mode_without_environment_repair(tmp_path, monkeypatch):
    import os
    called = []
    monkeypatch.setattr(cli, "resolve_required_workspace_roots", lambda: (tmp_path, tmp_path / "output"))
    monkeypatch.setattr(cli, "sync_workspace", lambda **kwargs: called.append(kwargs))
    before = os.environ.copy()
    result = CliRunner().invoke(cli.main, ["sync", "--profile", "public-presence", "--optional-only"])
    assert result.exit_code == 0, result.output
    assert called[0]["optional_only"] is True
    assert called[0]["profiles"] == ("public-presence",)
    assert os.environ == before


def test_public_checks_use_selected_workstream_and_existing_lock(tmp_path, monkeypatch):
    from emule_workspace import workstreams, public_presence_checks
    root, output, base, selected, received = _workstream_cli_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "alpha"})
    monkeypatch.setattr(public_presence_checks, "validate_public_presence",
                        lambda layout, *, repository: received.append((layout, repository)))
    result = CliRunner().invoke(cli.main, ["test", "public-presence", "--repo", "emulebb-pages", "--workstream", "alpha"])
    assert result.exit_code == 0, result.output
    assert received == [(selected, "emulebb-pages")]


def test_setup_status_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["status", "--help"])

    assert result.exit_code == 0
    assert "setup-managed" in result.output


def test_dep_updates_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["dep-updates", "--help"])

    assert result.exit_code == 0
    assert "third-party" in result.output


def test_compare_help_is_available() -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["compare", "--help"])

    assert result.exit_code == 0
    assert "WinMerge" in result.output


def test_sync_rejects_workspace_root_outside_current_build_clone(tmp_path: Path) -> None:
    runner = CliRunner()
    output_root = tmp_path.parent / "emulebb-output"
    output_root.mkdir(parents=True)

    result = runner.invoke(
        cli.main,
        ["sync"],
        env={
            "EMULEBB_WORKSPACE_ROOT": str(tmp_path),
            "EMULEBB_WORKSPACE_OUTPUT_ROOT": str(output_root),
        },
    )

    assert result.exit_code != 0
    assert "repos\\emulebb-build" in result.output


def test_rust_network_proof_help_exposes_consumer_live_lane() -> None:
    result = CliRunner().invoke(cli.main, ["test", "rust-network-proof", "--help"])

    assert result.exit_code == 0
    assert "windows-consumer" in result.output
    assert "--release-zip" in result.output
    assert "--search-term" in result.output
    assert "--max-transfer-bytes" in result.output
    assert "--replace-running-profile-settings" in result.output
    assert "--restore-operator-executable" in result.output


@pytest.mark.parametrize("mapping", [True, False])
def test_direct_iso_uses_locked_harness(tmp_path, monkeypatch, mapping):
    from emule_workspace import test_runs

    script = tmp_path / "scripts" / "rust-windows-direct-smoke.py"
    script.parent.mkdir()
    script.touch()
    inputs = tmp_path / "operator.json"
    layout = SimpleNamespace(tests_repo_root=tmp_path, subprocess_environment=lambda: {})
    events = []
    lock = SimpleNamespace(acquire=lambda: events.append("lock") or True,
                           release=lambda: events.append("unlock"), delegation_token=None)
    monkeypatch.setattr(cli, "WorkspaceLock", lambda **_: lock)
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: cli.WorkspaceOptions(workspace_root=tmp_path))
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: layout)
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: SimpleNamespace(command=list))
    monkeypatch.setattr(test_runs, "run_native", lambda argv, **_: events.append(argv))
    flag = ["--enable-upnp"] if mapping else []
    result = CliRunner().invoke(cli.main, [
        "test", "rust-network-proof", "--lane", "windows-direct", "--inputs", str(inputs),
        "--complete-transfers", "--disposable-iso-entry", "3", "--transfer-timeout-seconds", "2700", *flag,
    ])
    assert result.exit_code == 0, result.output
    assert events == ["lock", [
        script, "--inputs", inputs.resolve(), "--observe-seconds", 60.0,
        "--transfer-timeout-seconds", 2700.0, "--probe-count", 0, "--complete-transfers",
        "--disposable-iso-entry", 3, *flag,
    ], "unlock"]


@pytest.mark.parametrize("lane, flags", [
    ("local-kad", ["--enable-upnp"]),
    ("windows-consumer", ["--disposable-iso-entry", "2", "--complete-transfers"]),
    ("windows-direct", ["--disposable-iso-entry", "1"]),
    ("windows-direct", ["--disposable-iso-entry", "2", "--complete-transfers", "--probe-count", "1"]),
])
def test_direct_iso_refuses_other_lanes_or_probes(tmp_path, monkeypatch, lane, flags):
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: cli.WorkspaceOptions(workspace_root=tmp_path))
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: object())
    lock = SimpleNamespace(acquire=lambda: True, release=lambda: None, delegation_token=None)
    monkeypatch.setattr(cli, "WorkspaceLock", lambda **_: lock)
    result = CliRunner().invoke(cli.main, ["test", "rust-network-proof", "--lane", lane, *flags])
    assert result.exit_code != 0
    assert "require --lane windows-direct" in result.output or "without probes" in result.output


@pytest.mark.parametrize("scenario", [None, *cli.RUST_REASK_SCENARIOS])
def test_local_reask_uses_the_scenario_runner_owned_builds(tmp_path, monkeypatch, scenario):
    from emule_workspace import test_runs

    script = tmp_path / "scripts" / "emulebb-rust-reask-cross-client.py"
    script.parent.mkdir()
    script.touch()
    layout = SimpleNamespace(tests_repo_root=tmp_path, subprocess_environment=lambda: {})
    commands = []
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: cli.WorkspaceOptions(workspace_root=tmp_path))
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: layout)
    monkeypatch.setattr(cli, "_locked", lambda name, operation: operation)
    monkeypatch.setattr(test_runs, "os", SimpleNamespace(environ={"X_LOCAL_IP": "192.0.2.17"}))
    monkeypatch.setattr(test_runs, "get_python_invocation", lambda: SimpleNamespace(command=list))
    monkeypatch.setattr(test_runs, "run_native", lambda argv, **_: commands.append(argv))
    args = ["test", "rust-network-proof", "--lane", "local-reask"]
    if scenario:
        args.extend(["--reask-scenario", scenario])
    result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 0, result.output
    assert commands == [[
        script, "--lan-bind-addr", "192.0.2.17", "--keep-artifacts", "--scenario", scenario or "v4",
    ]]


def test_local_reask_scenarios_do_not_apply_to_other_lanes(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: cli.WorkspaceOptions(workspace_root=tmp_path))
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: object())
    events = []
    lock = SimpleNamespace(acquire=lambda: events.append("acquire") or True,
                           release=lambda: events.append("release"), delegation_token=None)
    monkeypatch.setattr(cli, "WorkspaceLock", lambda **kwargs: lock)
    result = CliRunner().invoke(
        cli.main, ["test", "rust-network-proof", "--lane", "local-kad", "--reask-scenario", "v1"],
    )
    assert result.exit_code != 0
    assert "--reask-scenario requires --lane local-reask" in result.output
    assert events == ["acquire", "release"]


def test_rust_webui_help_exposes_stateful_playwright_gate() -> None:
    result = CliRunner().invoke(cli.main, ["test", "rust-webui", "--help"])

    assert result.exit_code == 0
    assert "stateful Playwright" in result.output
    assert "--unit-only" in result.output


def _workstream_cli_fixture(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from emule_workspace import workstreams

    root = tmp_path / "source"
    canonical = root / "repos" / "emulebb-build"
    canonical.mkdir(parents=True)
    output = tmp_path / "output"
    output.mkdir()
    options = SimpleNamespace(workspace_root=root, output_root=output, workspace_name="workspace")
    base = SimpleNamespace(tests_repo_root=root / "repos" / "emulebb-build-tests")
    selected = SimpleNamespace(tests_repo_root=root / "workspaces" / "agents" / "alpha" / "emulebb-build-tests")
    monkeypatch.chdir(canonical)
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **kwargs: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: base)
    monkeypatch.setattr(cli, "_locked", lambda name, operation: operation)
    received = []
    monkeypatch.setattr(cli, "invoke_python_tests", lambda layout, options: received.append(layout))
    monkeypatch.setattr(workstreams, "apply_workstream_layout", lambda layout, registration: selected)
    return root, output, base, selected, received


def test_explicit_workstream_selects_sources_from_canonical_cli_cwd(tmp_path, monkeypatch):
    import os
    from emule_workspace import workstreams

    root, output, base, selected, received = _workstream_cli_fixture(tmp_path, monkeypatch)
    resolutions = []
    def resolve(root_arg, output_arg, *, repo, workstream_id):
        resolutions.append((root_arg, output_arg, repo, workstream_id))
        return {"id": "alpha", "repositories": {}}
    monkeypatch.setattr(workstreams, "resolve_workstream", resolve)
    before = os.environ.copy()
    result = CliRunner().invoke(cli.main, ["test", "python", "--workstream", "alpha"])
    assert result.exit_code == 0, result.output
    assert resolutions == [(root, output, None, "alpha")]
    assert received == [selected] and os.environ == before


def test_managed_subdirectory_selects_registered_sources_without_explicit_flag(tmp_path, monkeypatch):
    from emule_workspace import workstreams

    root, output, base, selected, received = _workstream_cli_fixture(tmp_path, monkeypatch)
    nested = root / "workspaces" / "agents" / "alpha" / "emulebb-build" / "tests"
    nested.mkdir(parents=True)
    monkeypatch.chdir(nested)
    resolutions = []
    def resolve(root_arg, output_arg, *, repo, workstream_id):
        resolutions.append((repo, workstream_id))
        return {"id": "alpha", "repositories": {}}
    monkeypatch.setattr(workstreams, "resolve_workstream", resolve)
    result = CliRunner().invoke(cli.main, ["test", "python"])
    assert result.exit_code == 0, result.output
    assert resolutions == [(nested, None)] and received == [selected]


def test_default_canonical_cli_does_not_require_workstream_registration(tmp_path, monkeypatch):
    from emule_workspace import workstreams

    root, output, base, selected, received = _workstream_cli_fixture(tmp_path, monkeypatch)
    def unexpected(*args, **kwargs):
        raise AssertionError("Canonical commands must not require a registration")
    monkeypatch.setattr(workstreams, "resolve_workstream", unexpected)
    result = CliRunner().invoke(cli.main, ["test", "python"])
    assert result.exit_code == 0, result.output
    assert received == [base]


def test_rest_campaign_help_uses_the_fixed_persisted_runner():
    result = CliRunner().invoke(cli.main, ["test", "rust-rest-openapi", "--help"])
    assert result.exit_code == 0, result.output
    assert "--workstream" in result.output
    assert "--executable" not in result.output


@pytest.mark.parametrize("action,replay,verify", [
    ("describe", None, False), ("prepare", None, False), ("run", None, False),
    ("run", "verified-run", False), ("offerfiles-scale", None, False), ("run", None, True),
    ("lan-startup", None, False), ("mixed-transfer", None, False),
])
def test_shared_library_campaign_selects_workstream_under_existing_lock(tmp_path, monkeypatch, action, replay, verify):
    from types import SimpleNamespace
    from emule_workspace import workstreams

    locked = cli._locked
    root, output, _, selected, _ = _workstream_cli_fixture(tmp_path, monkeypatch)
    selected.emule_workspace_root = root
    monkeypatch.setattr(cli, "_locked", locked)
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "alpha"})
    for acquired in (True, False):
        events = []
        lock = SimpleNamespace(acquire=lambda: events.append("acquire") or acquired,
                               release=lambda: events.append("release"), delegation_token=None,
                               active_owner_text=lambda: "fixture owner")
        monkeypatch.setattr(cli, "WorkspaceLock", lambda **kwargs: lock)
        monkeypatch.setattr(cli, "invoke_rust_shared_library_io",
                            lambda layout, options, **kwargs: events.append((layout, options.workspace_root, kwargs)))
        arguments = ["test", "rust-shared-library-io", action, "--workstream", "alpha"]
        lan = action == "lan-startup"
        measure = action == "mixed-transfer"
        if measure:
            arguments.append("--measure-webui")
        if lan:
            arguments += ["--kad-observe-seconds", "300", "--kad-sample-seed", "0",
                          "--timeout-seconds", "180", "--poll-seconds", "0.5"]
        if verify:
            arguments.append("--verify-warm-reuse")
        resume = "20261224T004412Z-13248" if action == "offerfiles-scale" else None
        if resume:
            arguments += ["--resume-run-id", resume]
        if replay is not None:
            arguments += ["--watcher-replay-from", replay]
        result = CliRunner().invoke(cli.main, arguments)
        if acquired:
            assert result.exit_code == 0, result.output
            assert events == ["acquire", (selected, root, {
                "action": action, "allow_non_ssd": False, "timeout_seconds": 180.0 if lan else None,
                "poll_seconds": 0.5 if lan else None, "watcher_replay_from": replay, "resume_run_id": resume,
                "verify_warm_reuse": verify, "kad_observe_seconds": 300 if lan else None,
                "kad_sample_seed": 0 if lan else None, "measure_webui": measure,
            }), "release"]
        else:
            assert result.exit_code != 0 and "Workspace busy" in result.output
            assert events == ["acquire"]


@pytest.mark.parametrize("flag,value", [
    ("--kad-observe-seconds", "604801"), ("--kad-observe-seconds", "-1"),
    ("--kad-sample-seed", "-1"), ("--kad-sample-seed", "4294967296"),
])
def test_shared_library_cli_rejects_invalid_kad_bounds(flag, value):
    result = CliRunner().invoke(cli.main, ["test", "rust-shared-library-io", "lan-startup", flag, value])
    assert result.exit_code != 0 and "Invalid value" in result.output and flag in result.output


def test_shared_library_ui_measurement_rejects_non_transfer_before_lock(tmp_path, monkeypatch):
    _workstream_cli_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "_locked", lambda *a, **kw: pytest.fail("invalid selector reached lock"))
    result = CliRunner().invoke(cli.main, ["test", "rust-shared-library-io", "run", "--measure-webui"])
    assert result.exit_code == 2 and "requires mixed-transfer" in result.output


@pytest.mark.parametrize("action", ["media-run", "cleanup"])
def test_shared_library_campaign_excludes_operator_or_destructive_actions(action):
    result = CliRunner().invoke(cli.main, ["test", "rust-shared-library-io", action])
    assert result.exit_code != 0 and "Invalid value" in result.output


def test_package_campaign_uses_selected_sources_and_existing_lock(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from emule_workspace import workstreams

    locked = cli._locked
    root, output, _, selected, _ = _workstream_cli_fixture(tmp_path, monkeypatch)
    selected.emule_workspace_root = root
    release = output / "release/candidate"
    release.mkdir(parents=True)
    monkeypatch.setattr(cli, "_locked", locked)
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "alpha"})
    for acquired in (True, False):
        events = []
        lock = SimpleNamespace(acquire=lambda: events.append("acquire") or acquired,
                               release=lambda: events.append("release"), delegation_token=None,
                               active_owner_text=lambda: "fixture owner")
        monkeypatch.setattr(cli, "WorkspaceLock", lambda **kwargs: lock)
        monkeypatch.setattr(cli, "invoke_rust_release_package", lambda layout, options, **kwargs:
                            events.append((layout, kwargs["verify_profile_ownership"], kwargs["expected_channel"],
                                           kwargs["capture_public_webui"])))
        result = CliRunner().invoke(cli.main, ["test", "rust-release-package", "--workstream", "alpha",
            "--release-dir", str(release), "--release-version", "0.1.0-beta.2", "--target-os", "windows",
            "--verify-profile-ownership", "--expected-channel", "nightly", "--capture-public-webui", "--render-webui"])
        if acquired:
            assert result.exit_code == 0, result.output
            assert events == ["acquire", (selected, True, "nightly", True), "release"]
        else:
            assert result.exit_code != 0 and "Workspace busy" in result.output
            assert events == ["acquire"]


@pytest.mark.parametrize("command, gluetun", [("rust-clippy", False), ("rust-rest-openapi", False),
                                               ("rust-packet-diagnostics-control", False),
                                               ("rust-profile-imports", False),
                                               ("rust-upload-wait-recovery", False),
                                               ("rust-windows-vpn", False),
                                               ("rust-server-recheck", False),
                                               ("rust-buddy-keepalive", False),
                                               ("rust-server-admission", False),
                                               ("rust-partial-source-exchange", False),
                                               ("rust-nat-lease", False), ("rust-nat-lease", True),
                                               ("rust-nat-lease", "both"), ("rust-nat-lease", "port"),
                                               ("rust-nat-lease", "cached")])
def test_rust_campaign_uses_selected_sources_and_existing_lock(tmp_path, monkeypatch, command, gluetun):
    import os
    from types import SimpleNamespace
    from emule_workspace import workstreams

    locked = cli._locked
    root, output, base, selected, _ = _workstream_cli_fixture(tmp_path, monkeypatch)
    selected.emule_workspace_root = root
    monkeypatch.setattr(cli, "_locked", locked)
    monkeypatch.setattr(workstreams, "resolve_workstream", lambda *args, **kwargs: {"id": "alpha"})
    arguments = ["test", command, "--workstream", "alpha"]
    expected_options = {}
    adapter = f"invoke_{command.replace('-', '_')}"
    if command == "rust-windows-vpn":
        private_inputs = tmp_path / "vpn-inputs.json"
        private_inputs.write_text("{}", encoding="utf-8")
        arguments.extend(("--inputs", str(private_inputs), "--transition-timeout", "15"))
        expected_options = {"inputs": private_inputs, "transition_timeout": 15}
    if command == "rust-server-admission":
        arguments.extend(("--server-revision", "d3" * 20))
        expected_options = {"server_revision": "d3" * 20}
    if command == "rust-nat-lease":
        port_restart = gluetun in ("port", "cached")
        restart = gluetun if isinstance(gluetun, str) and not port_restart else None
        if port_restart:
            arguments.append("--port-restart")
            if gluetun == "cached":
                arguments.append("--cached-reader")
        elif restart:
            arguments.extend(("--gateway-restart", restart))
        elif gluetun:
            arguments.append("--gluetun-control")
        expected_options = {"gluetun_control": gluetun is True, "gateway_restart": restart,
                            "port_restart": port_restart, "cached_reader_options": None}
    before = os.environ.copy()
    for acquired in (True, False):
        events = []
        lock = SimpleNamespace(acquire=lambda: events.append("acquire") or acquired,
                               release=lambda: events.append("release"), delegation_token="fixture-delegation",
                               active_owner_text=lambda: "fixture owner")
        monkeypatch.setattr(cli, "WorkspaceLock", lambda **kwargs: lock)
        def campaign(layout, **kwargs):
            assert os.environ[cli.WORKSPACE_LOCK_TOKEN_ENV] == "fixture-delegation"
            if gluetun == "cached":
                options = kwargs["cached_reader_options"]
                assert options.workspace_root == root and options.output_root == output
                expected_options["cached_reader_options"] = options
            assert kwargs == expected_options
            events.append(("campaign", layout))
        monkeypatch.setattr(cli, adapter, campaign)
        result = CliRunner().invoke(cli.main, arguments)
        if acquired:
            assert result.exit_code == 0, result.output
            assert events == ["acquire", ("campaign", selected), "release"]
        else:
            assert result.exit_code != 0 and "Workspace busy" in result.output
            assert events == ["acquire"]
        assert os.environ == before


@pytest.mark.parametrize("extra, message", [
    ([], "--cached-reader requires --port-restart"),
    (["--gateway-restart", "both"], "--cached-reader requires --port-restart"),
    (["--port-restart", "--gluetun-control"], "Choose one"),
    (["--port-restart", "--amule-revision", "a" * 40], "No such option"),
])
def test_cached_reader_rejects_other_modes_and_manual_revisions(tmp_path, monkeypatch, extra, message):
    _workstream_cli_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "_locked", lambda *args: pytest.fail("invalid selection acquired the lock"))
    result = CliRunner().invoke(cli.main, ["test", "rust-nat-lease", "--cached-reader", *extra])
    assert result.exit_code == 2 and message in result.output, result.output


@pytest.mark.parametrize("action", ["prepare", "start", "observe", "stop", "status", "inspect-failed-prepare", "resume-failed-prepare"])
def test_public_sharing_delegates_privately_with_bounded_lock(action, tmp_path, monkeypatch):
    from types import SimpleNamespace

    harness = tmp_path / "selected-harness"
    layout = SimpleNamespace(tests_repo_root=harness)
    options = SimpleNamespace(workspace_root=tmp_path, workspace_name="workspace", output_root=tmp_path / "out")
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **kwargs: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: layout)
    events = []
    def locked(name, operation):
        def invoke(**kwargs):
            events.append(("lock", name))
            return operation(**kwargs)
        return invoke
    monkeypatch.setattr(cli, "_locked", locked)
    def execute(command, *, label, cwd):
        assert command[1:3] == [str(harness / "scripts/android-public-sharing.py"), action]
        assert command[command.index("--campaign-dir") + 1] == "private-campaign"
        assert cwd == harness and label == "Android public sharing"
        assert ("--adb" in command) == (action != "status")
        if action != "status":
            assert command[command.index("--serial") + 1] == "private-endpoint"
        if action == "prepare":
            assert command[command.index("--source-dir") + 1] == "private-source"
            assert command[command.index("--expected-file-count") + 1] == "221"
            assert command[command.index("--duration-seconds") + 1] == "120"
        else:
            assert command[command.index("--campaign-receipt-sha256") + 1] == "a" * 64
        assert ("--recover-stale-monitor" in command) == (action in ("start", "observe"))
        events.append(("execute", action))
    monkeypatch.setattr(cli, "run_native", execute)
    args = ["android-public-sharing", action, "--campaign-dir", "private-campaign"]
    if action != "status":
        args += ["--adb", "private-adb", "--serial", "private-endpoint"]
    if action == "prepare":
        args += ["--apk-payload", "private-apk", "--apk-manifest-name", "manifest.json",
                 "--apk-manifest-sha256", "b" * 64, "--apk-source-sha", "c" * 40,
                 "--expected-cert-sha256", "d" * 64, "--installation-receipt", "private-receipt",
                 "--installation-receipt-sha256", "e" * 64, "--source-dir", "private-source",
                 "--expected-file-count", "221", "--expected-total-bytes", "1301166929",
                 "--route", "direct-wifi", "--duration-seconds", "120"]
    else:
        args += ["--campaign-receipt-sha256", "a" * 64]
        if action in ("start", "observe"):
            args += ["--recover-stale-monitor"]
    result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 0, result.output
    assert events == ([] if action == "status" else [("lock", "android-public-sharing")]) + [("execute", action)]
    assert "private-" not in result.output


@pytest.mark.parametrize("action,extra", [
    ("prepare", ["--adb", "private-adb", "--serial", "private-endpoint"]),
    ("start", ["--campaign-receipt-sha256", "a" * 64]),
    ("inspect-failed-prepare", ["--adb", "private-adb", "--serial", "private-endpoint"]),
    ("resume-failed-prepare", ["--adb", "private-adb", "--serial", "private-endpoint"]),
    ("status", ["--campaign-receipt-sha256", "a" * 64, "--serial", "private-endpoint"]),
    ("stop", ["--adb", "private-adb", "--serial", "private-endpoint", "--campaign-receipt-sha256", "a" * 64,
              "--recover-stale-monitor"]),
])
def test_public_sharing_rejects_incomplete_or_inapplicable_inputs_without_execution(action, extra, tmp_path, monkeypatch):
    from types import SimpleNamespace

    options = SimpleNamespace(workspace_root=tmp_path, workspace_name="workspace", output_root=tmp_path / "out")
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **kwargs: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: SimpleNamespace(tests_repo_root=tmp_path))
    monkeypatch.setattr(cli, "run_native", lambda *args, **kwargs: pytest.fail("unexpected execution"))
    monkeypatch.setattr(cli, "_locked", lambda *args, **kwargs: pytest.fail("unexpected lock"))
    result = CliRunner().invoke(cli.main, ["android-public-sharing", action, "--campaign-dir", "private-campaign", *extra])
    assert result.exit_code != 0
    assert "private-" not in result.output


def test_public_sharing_status_hides_subprocess_errors(tmp_path, monkeypatch):
    from types import SimpleNamespace

    options = SimpleNamespace(workspace_root=tmp_path, workspace_name="workspace", output_root=tmp_path / "out")
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **kwargs: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: SimpleNamespace(tests_repo_root=tmp_path))
    def fail(*args, **kwargs):
        raise OSError("private-endpoint private-campaign")
    monkeypatch.setattr(cli, "run_native", fail)
    result = CliRunner().invoke(cli.main, ["android-public-sharing", "status", "--campaign-dir", "private-campaign",
                                           "--campaign-receipt-sha256", "a" * 64])
    assert result.exit_code != 0
    assert "Android public sharing operation failed" in result.output
    assert "private-" not in result.output
