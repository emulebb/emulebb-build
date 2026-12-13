"""Native Android archives retain exact bytes and compile-only claims."""
from dataclasses import replace
import json
from pathlib import Path
import shutil

import pytest
from android_package_fixtures import SOURCE, VERSION, WORKFLOW, synthetic_bundle
from emule_workspace import android_package as package, release_candidate as candidate, release
from emule_workspace.android_validation import needed_libraries


def context():
    return candidate.CandidateContext(VERSION, "nightly",
        {**SOURCE, "emulebbBuildTests": "3" * 40}, {**WORKFLOW, "runAttempt": "2"})


def stage_pair(tmp_path, monkeypatch, *, cpp=False, version=VERSION, channel="nightly", build_sha=SOURCE["emulebbBuild"]):
    public = tmp_path / "public"
    public.mkdir()
    for abi in package.TARGETS:
        directory, _report, _layout, _archive = synthetic_bundle(
            tmp_path / abi, monkeypatch, abi=abi, cpp=cpp, version=version, channel=channel, build_sha=build_sha,
        )
        for name in package.names(version, abi).values():
            shutil.copy2(directory / name, public / name)
    return public


@pytest.mark.parametrize("cpp", [False, True])
@pytest.mark.parametrize(("version", "channel"), [
    (VERSION, "nightly"), ("1.0.1-nightly.20261109.g11111111", "nightly"), ("1.0.0", "stable"),
])
def test_android_both_abis_are_bound_without_claiming_runtime(tmp_path, monkeypatch, cpp, version, channel):
    selected = replace(context(), version=version, channel=channel)
    build_sha = selected.source["emulebbBuild"]
    if channel == "stable":
        build_sha = "8" * 40
        selected = replace(selected, apk_sources=candidate.ApkSourceContext(build_sha, "9" * 40),
                           release_validator_build_sha=build_sha)
        seen = []
        def check(checkout, revision, label):
            seen.append((checkout, revision, label))
            return checkout
        monkeypatch.setattr(candidate, "_checked_checkout", check)
        with pytest.raises(RuntimeError, match="exact APK Builder"):
            candidate._android_packages(tmp_path, replace(selected, release_validator_build_sha="2" * 40))
    root = stage_pair(tmp_path, monkeypatch, cpp=cpp, version=version, channel=channel, build_sha=build_sha)
    result = candidate._android_packages(root, selected)
    if channel == "stable":
        assert seen == [(Path(candidate.__file__).resolve().parents[1], build_sha, "Stable Android shell producer")]
    assert {item["abi"] for item in result} == set(package.TARGETS)
    assert all(item["runtimeExecution"] == "not-run" for item in result)
    assert all(item["asset"].endswith(".tar.zst") for item in result)
    for abi in package.TARGETS:
        names = package.names(version, abi)
        for key, schema in (("manifest", "emulebb.android.native-package/1"),
                            ("proof", "emulebb.android.compile-elf/2")):
            record = json.loads((root / names[key]).read_text(encoding="utf-8"))
            assert record["schema"] == schema
            assert record["distribution"] == "native-shell"
            assert record["runtimeExecution"] == "not-run"
            assert record["channel"] == channel
            assert record["source"]["emulebbBuild"]["commit"] == build_sha
            assert "experimental" not in record


def test_android_developer_toolchain_follows_its_checked_producer_checkout(tmp_path, monkeypatch):
    root = stage_pair(tmp_path, monkeypatch)
    producer_root = tmp_path / "producer"
    validator = replace(context(), release_validator_build_sha="9" * 40)
    with pytest.raises(RuntimeError, match="independently pinned producer toolchain"):
        candidate._android_packages(root, validator)

    inventory = candidate.tool_inputs()
    config = producer_root / "emule_workspace/release_assets/android/toolchain.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps(inventory), encoding="utf-8")
    checked = []

    def check(checkout, revision, label):
        checked.append((checkout, revision, label))
        return checkout

    monkeypatch.setattr(candidate, "_checked_checkout", check)
    selected = replace(validator, producer_build_root=producer_root)
    assert len(candidate._android_packages(root, selected)) == 2
    assert checked == [(producer_root, SOURCE["emulebbBuild"], "Android native shell producer")]


def test_local_shell_admission_checks_both_abis_and_rejects_hosted_metadata(tmp_path, monkeypatch):
    root = stage_pair(tmp_path, monkeypatch)
    directories = dict.fromkeys(package.TARGETS, root)
    producer = tmp_path / "producer"
    config = producer / "emule_workspace/release_assets/android/toolchain.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps(candidate.tool_inputs()), encoding="utf-8")
    monkeypatch.setattr(candidate, "_checked_checkout", lambda checkout, revision, label: checkout)

    def verify(selected):
        return candidate.verify_local_android_shells(selected, version=VERSION, source=SOURCE, producer_root=producer)

    with pytest.raises(RuntimeError, match="both supported ABIs"):
        verify({"x86_64": root})
    with pytest.raises(RuntimeError, match="explicit local-development provenance"):
        verify(directories)
    for abi in package.TARGETS:
        names = package.names(VERSION, abi)
        for key in ("proof", "manifest"):
            path = root / names[key]
            value = json.loads(path.read_bytes())
            value.update(origin="local-development", workflow=None)
            if key == "manifest":
                value["compileProofSha256"] = release._sha256(root / names["proof"])
            path.write_text(json.dumps(value), encoding="utf-8")
    evidence = verify(directories)
    assert {item["abi"] for item in evidence} == set(package.TARGETS)
    for item in evidence:
        assert item["runtimeExecution"] == "not-run"
        assert item["artifacts"] == {name: release._sha256(root / name)
                                     for name in package.names(VERSION, item["abi"]).values()}
    manifest = root / package.names(VERSION, "x86_64")["manifest"]
    value = json.loads(manifest.read_bytes())
    del value["workflow"]
    manifest.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(RuntimeError, match="explicit local-development provenance"):
        verify(directories)


@pytest.mark.parametrize("field,value", [
    ("minApi", 27), ("pageSize", 4096), ("channel", "development"),
    ("runtimeExecution", "passed"), ("abi", "armeabi-v7a"), ("experimental", True),
    ("schema", "emulebb.rust.package/2"),
])
def test_android_rejects_false_platform_and_runtime_claims(tmp_path, monkeypatch, field, value):
    root = stage_pair(tmp_path, monkeypatch)
    name = package.names(VERSION, "arm64-v8a")["manifest"]
    metadata = json.loads((root/name).read_text())
    metadata[field] = value
    (root/name).write_text(json.dumps(metadata))
    with pytest.raises(RuntimeError):
        candidate._android_packages(root, context())


def test_android_missing_proof_and_changed_payload_fail_closed(tmp_path, monkeypatch):
    root = stage_pair(tmp_path, monkeypatch)
    names = package.names(VERSION, "arm64-v8a")
    (root/names["archive"]).write_bytes(b"changed")
    with pytest.raises(RuntimeError):
        candidate._android_packages(root, context())
    (root/names["proof"]).unlink()
    with pytest.raises(RuntimeError):
        candidate._android_packages(root, context())


def test_unresolved_needed_library_is_not_called_system():
    text = "Dynamic section\n(NEEDED) Shared library: [libprivate.so]"
    assert needed_libraries(text) == ["libprivate.so"]
    with pytest.raises(RuntimeError):
        needed_libraries("unrelated successful command output")


@pytest.mark.parametrize("abi", ["arm64-v8a", "x86_64"])
def test_version_is_compiled_once_before_export(tmp_path, monkeypatch, abi):
    directory, report, layout, archive = synthetic_bundle(tmp_path/"fixture", monkeypatch, abi=abi)
    marker = tmp_path / "validation.json"
    marker.write_text(json.dumps(report))
    (layout.emulebb_rust_repo_root / "Cargo.toml").write_text(
        '[workspace.package]\nversion = "0.1.0-beta.2"\n', encoding="utf-8")
    calls = []
    def validate(*args, **kwargs):
        calls.append(kwargs)
        return marker
    monkeypatch.setattr(package, "validate_android", validate)
    monkeypatch.setattr(package, "write_bundle", lambda *args, **kwargs: archive)
    monkeypatch.setattr(package.subprocess, "run", lambda *args, **kwargs: None)
    result = package.package_android(layout, abi=abi, release_version=VERSION, channel="nightly",
                                     expected_source_sha=SOURCE["emulebbRust"])
    assert result == archive
    assert len(calls) == 1
    assert calls[0]["release_version"] == VERSION and calls[0]["channel"] == "nightly"
    assert calls[0]["expected_source_sha"] == SOURCE["emulebbRust"]


def test_nightly_inventory_adds_android_without_replacing_existing_proofs():
    nightly = candidate.public_names(context())
    ordinary = candidate.public_names(candidate.CandidateContext("0.1.0-beta.2", "candidate",
                                                                 context().source, context().workflow))
    assert len(candidate.package_layout(context())) == 8
    assert sum("android-" in name for name in nightly) == 8
    assert not any("android-" in name for name in ordinary)
    assert not any("package-smoke-android" in name for name in nightly)


@pytest.mark.parametrize("fault", ["failed-check", "missing-test-link", "wrong-source", "unresolved-library"])
def test_android_proof_failures_cannot_be_hidden_by_refreshing_checksums(tmp_path, monkeypatch, fault):
    root = stage_pair(tmp_path, monkeypatch)
    names = package.names(VERSION, "arm64-v8a")
    manifest = json.loads((root/names["manifest"]).read_text())
    proof = json.loads((root/names["proof"]).read_text())
    if fault == "failed-check":
        proof["checks"][1]["status"] = "failed"
    elif fault == "missing-test-link":
        proof["checks"] = [item for item in proof["checks"] if "workspace-test-link" not in item["label"]]
    elif fault == "wrong-source":
        proof["source"]["emulebbRust"]["commit"] = "9" * 40
    else:
        runtime = {"needed": ["libprivate.so"], "readelf": "Dynamic section\n(NEEDED) Shared library: [libprivate.so]",
                   "bundled": []}
        manifest["runtimeDependencies"] = proof["runtimeDependencies"] = runtime
    (root/names["proof"]).write_text(json.dumps(proof))
    manifest["compileProofSha256"] = release._sha256(root/names["proof"])
    (root/names["manifest"]).write_text(json.dumps(manifest))
    with pytest.raises(RuntimeError):
        candidate._android_packages(root, context())


def test_hosted_android_package_command_keeps_source_identity_and_lock(tmp_path, monkeypatch):
    import os
    from click.testing import CliRunner
    from emule_workspace import cli
    layout = object()
    monkeypatch.setattr(cli, "_android_ci_layout", lambda: (object(), layout))
    called = []
    def locked(name, function):
        def invoke(**kwargs):
            called.append(name)
            return function(**kwargs)
        return invoke
    monkeypatch.setattr(cli, "_locked", locked)
    def produce(selected, **kwargs):
        assert selected is layout
        called.append(kwargs)
        return tmp_path/"developer.tar.zst"
    monkeypatch.setattr(package, "package_android", produce)
    before = os.environ.copy()
    result = CliRunner().invoke(cli.main, ["package-rust-android-ci", "--abi", "arm64-v8a",
        "--release-version", VERSION, "--channel", "nightly", "--expected-source-sha", SOURCE["emulebbRust"]])
    assert result.exit_code == 0, result.output
    assert called[0] == "package-rust-android-ci"
    assert called[1] == {"abi": "arm64-v8a", "release_version": VERSION, "channel": "nightly",
                         "expected_source_sha": SOURCE["emulebbRust"]}
    assert os.environ == before


def test_local_android_package_reuses_existing_producer_without_changing_environment(tmp_path, monkeypatch):
    import os
    from types import SimpleNamespace
    from click.testing import CliRunner
    from emule_workspace import cli
    layout = object()
    options = SimpleNamespace(workspace_root=tmp_path, output_root=tmp_path / "output", workspace_name="workspace")
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **kwargs: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: layout)
    events = []
    def locked(name, operation):
        def invoke(**kwargs):
            events.append(name)
            return operation(**kwargs)
        return invoke
    monkeypatch.setattr(cli, "_locked", locked)
    def produce(selected, **kwargs):
        assert selected is layout and events == ["package-rust-android"]
        assert kwargs == {"abi": "arm64-v8a", "release_version": VERSION, "channel": "nightly", "expected_source_sha": SOURCE["emulebbRust"]}
        return tmp_path / "peer.tar.zst"
    monkeypatch.setattr(package, "package_android", produce)
    before = os.environ.copy()
    result = CliRunner().invoke(cli.main, ["package-rust-android", "--abi", "arm64-v8a", "--release-version", VERSION,
        "--channel", "nightly", "--expected-source-sha", SOURCE["emulebbRust"]])
    assert result.exit_code == 0, result.output
    assert os.environ == before
