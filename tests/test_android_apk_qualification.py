"""Qualification composition retains exact APK, native-peer and seven-guest authorities."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from android_package_fixtures import SOURCE, VERSION, synthetic_bundle
from emule_workspace import android_apk_qualification as qualification, cli, release
from emule_workspace import android_apk_candidate as candidate_apk
from emule_workspace.android_apk import public_names
from test_android_apk_candidate import evidence as apk_evidence, set_apk_attempts


def test_stable_profile_baseline_binds_version_schema_and_signer(tmp_path):
    record = tmp_path / "stable-profile-baseline.json"
    signer = "a" * 64
    android = {"versionCode": 21, "apkSha256": "b" * 64, "manifestSha256": "c" * 64,
               "signerSha256": signer}
    record.write_text(json.dumps({"version": "0.1.0", "sourceSha": "d" * 40, "schema": 150,
                                  "android": android}), encoding="utf-8")
    baseline = qualification.stable_profile_baseline(record, "0.1.1", signer)
    assert (baseline["channel"], baseline["schema"], baseline["apkSha256"]) == ("stable", 150, "b" * 64)
    for version, expected_signer in (("0.1.0", signer), ("0.1.1", "e" * 64)):
        with pytest.raises(RuntimeError, match="Stable Android profile baseline"):
            qualification.stable_profile_baseline(record, version, expected_signer)


def test_admits_selected_published_stable_package_bytes(tmp_path, monkeypatch):
    layout = tmp_path / "apk"
    layout.mkdir()
    names = public_names("0.1.0")
    apk, receipt = layout / names["apk"], layout / names["manifest"]
    apk.write_bytes(b"previous Stable APK")
    signer = "a" * 64
    source = "d" * 40
    receipt.write_text(json.dumps({
        "schema": qualification.APK_PACKAGE_SCHEMA, "status": "passed", "debug": False, "sourceDirty": False,
        "minSdk": qualification.MIN_API, "signerSha256": signer, "versionCode": 21,
        "buildIdentity": {"version": "0.1.0", "channel": "stable", "sourceRevision": source},
        "apk": {"path": names["apk"], "sha256": release._sha256(apk), "sizeBytes": apk.stat().st_size},
    }), encoding="utf-8")
    pin = {"version": "0.1.0", "sourceSha": source, "schema": 150, "channel": "stable", "versionCode": 21,
           "apkSha256": release._sha256(apk), "manifestSha256": release._sha256(receipt)}
    def download(command, **options):
        assert command[:3] == ["gh", "release", "download"]
        assert options["check"] and options.get("timeout") is None
        destination = Path(command[command.index("--dir") + 1])
        for item in (apk, receipt):
            (destination / item.name).write_bytes(item.read_bytes())

    monkeypatch.setattr(qualification.subprocess, "run", download)
    assert qualification.profile_upgrade_baseline(tmp_path, signer, pin)["schema"] == 150
    apk.write_bytes(b"different package")
    with pytest.raises(RuntimeError, match="pinned published bytes"):
        qualification.profile_upgrade_baseline(tmp_path, signer, pin, payload=layout)


@pytest.mark.parametrize("target_schema", [150, 151])
def test_signed_upgrade_receipt_distinguishes_continuity_and_migration(target_schema):
    baseline = {"schema": 150, "apkSha256": "b" * 64, "versionCode": 21}
    candidate = {"apk": {"sha256": "c" * 64}, "versionCode": 22, "signerSha256": "a" * 64}
    backup_field = "migrationBackupAbsent" if target_schema == 150 else "backupVerified"
    proof = {
        "schema": "emulebb.android.apk-profile-upgrade/2", "status": "passed",
        "baselineSchema": 150, "targetSchema": target_schema,
        "baselineApkSha256": baseline["apkSha256"], "candidateApkSha256": candidate["apk"]["sha256"],
        "baselineVersionCode": baseline["versionCode"], "candidateVersionCode": candidate["versionCode"],
        "signerSha256": candidate["signerSha256"], "targetDefaults": ["maxConcurrentDownloads", "maxSourcesPerFile"],
        **dict.fromkeys((backup_field, "sameProfile", "bootstrapPreserved", "exclusiveProfileOwner",
                         "verifiedPartialBytesPreserved", "gracefulShutdown"), True),
        "completedHistory": {"id": "1", "sha256": "f" * 64, "sizeBytes": 128 * 1024, "state": "completed"},
        "delivered": {"id": "2", "sha256": "e" * 64, "sizeBytes": 12 * 1024**2, "state": "completed"},
        "verifiedPartial": {"verifiedBytes": 9_728_000, "verifiedPartIndices": [0],
                            "partsTotal": 2, "state": "stopped", "intent": "stopped"},
    }
    qualification.validate_profile_upgrade(proof, candidate, baseline, target_schema)
    proof[backup_field] = False
    with pytest.raises(RuntimeError, match="exact signed profile transition"):
        qualification.validate_profile_upgrade(proof, candidate, baseline, target_schema)


@pytest.mark.parametrize("cpp", [False, True])
@pytest.mark.parametrize(("version", "channel"), [(VERSION, "nightly"), ("1.0.0", "stable")])
def test_peer_exports_only_canonically_verified_same_source_native_bytes_and_target(
        tmp_path, monkeypatch, cpp, version, channel):
    artifacts, report, layout, _archive = synthetic_bundle(
        tmp_path / "peer", monkeypatch, abi="x86_64", cpp=cpp, version=version, channel=channel,
    )
    monkeypatch.setattr(release, "_emulebb_rust_package_provenance", lambda *args: report["source"])
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: {"origin": "local"})
    directory = qualification.prepare_peer(layout, artifacts=artifacts, abi="x86_64", version=version,
        source_sha=SOURCE["emulebbRust"], peer_build_ref=SOURCE["emulebbBuild"], channel=channel)
    manifest = json.loads((directory / "manifest.json").read_text())
    assert manifest["abi"] == "x86_64" and manifest["target"] == "x86_64-linux-android"
    assert manifest["sourceRevision"] == SOURCE["emulebbRust"]
    assert manifest["buildIdentity"] == {"sourceRevision": SOURCE["emulebbRust"], "version": version, "channel": channel}
    assert set(manifest["files"]) == ({"emulebb-rust", "libc++_shared.so"} if cpp else {"emulebb-rust"})
    for name, value in manifest["files"].items():
        assert release._sha256(directory / name) == value["sha256"]
    with pytest.raises(RuntimeError, match="source authority"):
        qualification.prepare_peer(layout, artifacts=artifacts, abi="x86_64", version=version,
            source_sha=SOURCE["emulebbRust"], peer_build_ref="a" * 40, channel=channel)


@pytest.mark.parametrize("case,apk_evidence", [
    ("complete", "nightly"), ("missing", "nightly"), ("complete", "stable"), ("missing", "stable"),
    ("retry", "stable"), ("early-guest", "stable"), ("early-upgrade", "stable"),
], indirect=["apk_evidence"])
def test_aggregation_requires_all_selected_source_bound_api_receipts(apk_evidence, monkeypatch, case):
    root, context, metadata, proof, _save = apk_evidence
    if case in {"retry", "early-guest", "early-upgrade"}:
        context = set_apk_attempts(apk_evidence, producer=2, retry=1 if case == "early-guest" else 3,
                                   qualification=3, assembly=3)
    def selected_context(*args, **kwargs):
        assert kwargs["channel"] == context.channel
        return context
    monkeypatch.setattr(qualification, "qualification_context", selected_context)
    monkeypatch.setattr(qualification, "apk_contract", lambda context: candidate_apk.apk_contract(context))
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: {"origin": "github-actions", "workflow": context.workflow})
    path = root / public_names(context.version)["proof"]
    path.unlink()
    evidence = root.parent / "evidence"
    for item in proof["proofs"][:-1] if case == "missing" else proof["proofs"]:
        directory = evidence / str(item["guest"]["sdk"])
        directory.mkdir(parents=True)
        (directory / "validation.json").write_text(json.dumps(item))
    parameters = dict(payload=root, manifest_name=public_names(context.version)["manifest"],
        manifest_sha256=release._sha256(root / public_names(context.version)["manifest"]), evidence_dir=evidence,
        release_dir=root, source_sha=context.source["emulebbRust"], signer_sha256=context.apk_signer_sha256,
        version_code=2, version=context.version, build_ref=context.apk_sources.build_sha, harness_ref=context.apk_sources.harness_sha,
        channel=context.channel, universal_api28=context.apk_universal_api28)
    layout = SimpleNamespace(output_root=root.parent, emulebb_rust_repo_root=root.parent)
    if context.channel == "stable":
        with pytest.raises(RuntimeError, match="requires a hosted upgrade receipt"):
            qualification.assemble(layout, **parameters)
        baseline = root.parent / "stable-profile-baseline.json"
        baseline.write_text(json.dumps({"version": "0.1.0", "sourceSha": "d" * 40, "schema": 150, "android": {
            "versionCode": 1, "apkSha256": "b" * 64, "manifestSha256": "c" * 64,
            "signerSha256": context.apk_signer_sha256,
        }}), encoding="utf-8")
        baseline_values = qualification.stable_profile_baseline(baseline, context.version, context.apk_signer_sha256)
        receipt = next(item for item in proof["proofs"] if item["guest"]["sdk"] == 34)
        receipt = {**receipt, "scope": "apk-profile-upgrade", "applicationQualification": "apk-profile-upgrade",
                   "baseline": {**baseline_values, "manifestName": public_names("0.1.0")["manifest"]}, "profileUpgrade": {}}
        upgrade = root.parent / "apk-profile-upgrade.json"
        if case == "early-upgrade":
            receipt["workflow"] = {**receipt["workflow"], "runAttempt": "1"}
        upgrade.write_text(json.dumps(receipt), encoding="utf-8")
        monkeypatch.setattr(qualification, "_target_profile_schema", lambda _path: 150)
        # Receipt provenance is verified before considering guest-specific state.
        if case == "early-upgrade":
            with pytest.raises(RuntimeError, match="APK guest attempt"):
                qualification.assemble(layout, **parameters, stable_baseline=baseline, profile_upgrade_evidence=upgrade)
            assert not path.exists()
            return
        with pytest.raises(RuntimeError, match="exact signed profile transition"):
            qualification.assemble(layout, **parameters, stable_baseline=baseline, profile_upgrade_evidence=upgrade)
        monkeypatch.setattr(qualification, "validate_profile_upgrade", lambda *args: None)
        parameters.update(stable_baseline=baseline, profile_upgrade_evidence=upgrade)
    if case in {"missing", "early-guest"}:
        error = "APK guest attempt" if case == "early-guest" else "one owned guest receipt file per selected Android API"
        with pytest.raises(RuntimeError, match=error):
            qualification.assemble(layout, **parameters)
        assert not path.exists()
    else:
        assert qualification.assemble(layout, **parameters) == path
        assert candidate_apk.verify_apk(root, context)["androidApis"] == sorted(
            candidate_apk.qualification_apis(context.apk_universal_api28),
        )


@pytest.mark.parametrize("channel", ["nightly", "stable"])
def test_hosted_qualifier_cli_passes_explicit_authorities_through_lock_and_reports_verified_output(
        tmp_path, monkeypatch, channel):
    payload, peers = tmp_path / "payload", tmp_path / "peers"
    payload.mkdir()
    peers.mkdir()
    layout = object()
    monkeypatch.setattr(cli, "_apk_evidence_layout", lambda: (object(), layout))
    events = []
    def locked(name, operation):
        def invoke(**kwargs):
            events.append(name)
            return operation(**kwargs)
        return invoke
    monkeypatch.setattr(cli, "_locked", locked)
    def run(selected, **kwargs):
        assert selected is layout and events == ["qualify-rust-android-apk-ci"]
        assert kwargs["image"] == "apk35" and kwargs["version_code"] == 123
        assert kwargs["peer_build_ref"] == "4" * 40 and kwargs["build_ref"] == "5" * 40
        assert kwargs["harness_ref"] == "6" * 40 and kwargs["signer_sha256"] == "3" * 64
        assert kwargs["channel"] == channel and kwargs["universal_api28"] is (channel == "stable")
        return tmp_path / "validation.json"
    monkeypatch.setattr(qualification, "qualify", run)
    output = tmp_path / "github-output"
    arguments = ["qualify-rust-android-apk-ci", "--image", "apk35", "--apk-payload", str(payload),
        "--apk-manifest-name", "manifest.json", "--apk-manifest-sha256", "1" * 64, "--apk-source-sha", "2" * 40,
        "--expected-cert-sha256", "3" * 64, "--apk-version-code", "123", "--release-version", VERSION,
        "--peer-artifacts", str(peers), "--peer-build-ref", "4" * 40, "--apk-build-ref", "5" * 40,
        "--apk-harness-ref", "6" * 40, "--github-output", str(output)]
    if channel == "stable":
        arguments.extend(["--channel", channel, "--universal-api28"])
    result = CliRunner().invoke(cli.main, arguments)
    assert result.exit_code == 0, result.output
    assert output.read_text().strip() == "qualification_path=" + str(tmp_path / "validation.json")


@pytest.mark.parametrize("apk_evidence", ["stable"], indirect=True)
def test_stable_hosted_qualifier_refuses_a_peer_from_the_native_builder(apk_evidence, monkeypatch):
    root, context, _metadata, _proof, _save = apk_evidence
    manifest = root / public_names(context.version)["manifest"]
    monkeypatch.setattr(qualification, "qualification_context", lambda *args, **kwargs: context)
    monkeypatch.setattr(qualification, "prepare_peer", lambda *args, **kwargs: pytest.fail("wrong peer reached staging"))
    with pytest.raises(RuntimeError, match="native peer source authority"):
        qualification.qualify(
            SimpleNamespace(output_root=root.parent), image="apk36", payload=root, manifest_name=manifest.name,
            manifest_sha256=release._sha256(manifest), source_sha=context.source["emulebbRust"],
            signer_sha256=context.apk_signer_sha256, version_code=context.apk_version_code, version=context.version,
            peer_artifacts=root, peer_build_ref=context.source["emulebbBuild"],
            build_ref=context.apk_sources.build_sha, harness_ref=context.apk_sources.harness_sha,
            universal_api28=True, channel="stable",
        )


def test_apk_browser_image_pins_match_the_dockerfile_and_hashed_dependency_authority():
    root = Path(qualification.__file__).parent / "release_assets/android"
    config = json.loads((root / "apk-browser.json").read_text())
    assert config["image"] in (root / "Dockerfile.apk-emulator").read_text()
    requirements = (root / "apk-browser-requirements.txt").read_text()
    assert "playwright==" + config["version"] in requirements
    assert "--hash=sha256:" in requirements and "../ci_linux/requirements.txt" in requirements


def test_apk_browser_image_retries_signed_index_and_package_acquisition():
    root = Path(qualification.__file__).parent / "release_assets/android"
    dockerfile = (root / "Dockerfile.apk-emulator").read_text(encoding="utf-8")
    apt = next(line for line in dockerfile.replace("\\\n", "").splitlines() if line.startswith("RUN apt-get "))
    assert apt.split() == [
        "RUN", "apt-get", "-o", "Acquire::Retries=3", "-o", "APT::Update::Error-Mode=any", "update", "&&",
        "apt-get", "-o", "Acquire::Retries=3", "install", "--no-install-recommends", "-y",
        "python3-venv", "libpulse0", "libegl1", "libgl1", "libxcb1", "libxkbcommon0", "&&",
        "rm", "-rf", "/var/lib/apt/lists/*",
    ]
