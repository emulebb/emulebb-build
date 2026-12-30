"""Diagnostic old-byte replay keeps original provenance separate from execution."""
import base64
import hashlib
import io
import json
from dataclasses import replace
from contextlib import nullcontext
from types import SimpleNamespace
import zipfile

import pytest
from click.testing import CliRunner

from android_package_fixtures import SOURCE, synthetic_bundle
from emule_workspace import android_apk_qualification as replay, cli, release
from emule_workspace.android_apk import public_names
from test_android_apk_candidate import evidence as apk_evidence
from emule_workspace import android_apk_candidate as candidate_apk


@pytest.mark.parametrize("fault", [None, "six-files", "digest", "source", "run", "path", "duplicate"])
def test_artifact_envelope_digest_and_flat_inventory_are_verified_before_use(tmp_path, monkeypatch, fault):
    memory = io.BytesIO()
    with pytest.warns(UserWarning, match="Duplicate name") if fault == "duplicate" else nullcontext():
        with zipfile.ZipFile(memory, "w") as archive:
            names = ("one", "two", "../three" if fault == "path" else "two" if fault == "duplicate" else "three")
            if fault == "six-files":
                names += ("arm64", "armv7", "x86_64")
            for name in names:
                archive.writestr(name, b"synthetic public bytes")
    content = memory.getvalue()
    artifact = {"id": 12, "name": "payload", "expired": False, "size_in_bytes": len(content),
        "digest": "sha256:" + hashlib.sha256(content).hexdigest(), "workflow_run": {"head_sha": "1" * 40, "id": 123}}
    if fault == "digest": artifact["digest"] = "sha256:" + "0" * 64
    if fault == "source": artifact["workflow_run"]["head_sha"] = "2" * 40
    if fault == "run": artifact["workflow_run"]["id"] = 124
    def download(command, **kwargs):
        assert command == ["gh", "api", "repos/emulebb/emulebb-rust/actions/artifacts/12/zip"]
        assert kwargs["check"] and kwargs.get("timeout") is None
        kwargs["stdout"].write(content)
    monkeypatch.setattr(replay.subprocess, "run", download)
    directory = tmp_path / "payload"
    parameters = dict(repository="emulebb/emulebb-rust", source_sha="1" * 40, run_id="123")
    if fault not in (None, "six-files"):
        with pytest.raises(RuntimeError): replay._download_diagnostic_artifact(artifact, directory, **parameters)
        assert not (directory / "one").exists()
    else:
        assert replay._download_diagnostic_artifact(artifact, directory, **parameters)["id"] == 12
        assert {path.name for path in directory.iterdir()} == set(names)


@pytest.mark.parametrize(("apk_evidence", "legacy_metadata", "universal", "fault"), [
    *((channel, legacy, universal, fault)
      for channel, legacy, universal in (("nightly", False, False), ("nightly", True, False),
                                        ("nightly", False, True), ("stable", False, True))
      for fault in (None, "original-run", "producer-job", "manifest", "support-pin",
                    "unknown-schema", "symlink", "blob-digest", "oversize")),
    *(("stable", False, True, fault) for fault in ("branch", "pull_request", "fork", "in-progress",
        "candidate", "cargo", "signer", "wrong-attempt", "wrong-prefix", "duplicate-job", "floating", "recovery", "rollback")),
    ("stable", False, True, "missing-standalone"), ("stable", False, True, "changed-standalone"),
    ("stable", True, True, "legacy"), ("stable", False, False, "older-sdk"),
], indirect=["apk_evidence"])
def test_replay_admits_original_authority_then_calls_existing_guest_with_distinct_executor(
        apk_evidence, tmp_path, monkeypatch, fault, legacy_metadata, universal):
    root, original, metadata, _proof, _save = apk_evidence
    stable = original.channel == "stable"
    repository = "emulebb/emulebb-rust"
    original = replace(original, workflow={**original.workflow, "repository": repository,
        "workflowSha": original.source["emulebbRust"]})
    metadata["workflow"] = dict(original.workflow)
    if legacy_metadata:
        metadata.update(schema="emulebb.android.apk-package/1", experimental=True)
    if universal:
        metadata.update(minSdk=replay.MIN_API, abis=list(replay.UNIVERSAL_API28_ABIS))
    elif stable:
        metadata["minSdk"] = replay.MIN_SDK
    if fault == "candidate":
        metadata["buildIdentity"]["channel"] = "candidate"
    if fault == "unknown-schema":
        metadata["schema"] = "unknown"
    names = public_names(original.version)
    (root / names["manifest"]).write_text(json.dumps(metadata))
    checksum = release._sha256(root / names["manifest"])
    source_sha = original.source["emulebbRust"]
    current_workflow = {**original.workflow, "runId": "987", "workflowSha": "f" * 40}
    layout = SimpleNamespace(output_root=tmp_path / "output", tests_repo_root=tmp_path / "harness")
    pins = {**original.source, "apkBuild": original.apk_sources.build_sha,
        "emulebbBuildTests": original.apk_sources.harness_sha}
    if fault == "support-pin": pins["emulebbTooling"] = "0" * 40
    if fault == "floating": pins["emulebbTooling"] = "main"
    workflow = {"env": {
        "EMULEBB_BUILD_REF": pins["emulebbBuild"],
        "EMULEBB_APK_BUILD_TESTS_REF": pins["emulebbBuildTests"],
        "EMULEBB_APK_BUILD_REF": pins["apkBuild"],
        "EMULEBB_TOOLING_REF": pins["emulebbTooling"],
        "MINIUPNP_REF": pins["emulebbMiniupnp"],
        "PCPNATPMP_REF": pins["emulebbLibpcpnatpmp"],
    }}
    base_version = "2.0.0" if fault == "cargo" else original.version.split(".nightly.")[0]
    source_files = {".github/workflows/release.yml": json.dumps(workflow).encode(),
                    "Cargo.toml": f'[workspace.package]\nversion = "{base_version}"\n'.encode(),
                    **{path: path.encode() for path in replay.REPLAY_PROFILE_FILES}}
    blobs = {}
    entries = []
    for path, content in source_files.items():
        sha = hashlib.sha1(f"blob {len(content)}\0".encode() + content, usedforsecurity=False).hexdigest()
        is_workflow = path == ".github/workflows/release.yml"
        entries.append({"path": path, "type": "blob", "mode": "120000" if is_workflow and fault == "symlink" else "100644",
                        "sha": sha, "size": 1024**2 + 1 if is_workflow and fault == "oversize" else len(content)})
        data = b"x" * len(content) if is_workflow and fault == "blob-digest" else content
        blobs[sha] = {"sha": sha, "size": len(content), "encoding": "base64", "content": base64.b64encode(data).decode()}
    seen = []

    def check_sources(_layout, materials, harness_ref):
        assert harness_ref == "b" * 40
        if materials["emulebbTooling"] != original.source["emulebbTooling"]:
            raise RuntimeError("Support pin mismatch")

    monkeypatch.setattr(replay, "_check_replay_checkouts", check_sources)
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin",
                        lambda: {"origin": "github-actions", "workflow": current_workflow})
    artifacts = [{"name": name} for name in ("emulebb-rust-android-apk-payload", "emulebb-rust-android-developer-payload-x86_64")]
    def github(endpoint):
        seen.append(endpoint)
        tree_sha = "d" * 40
        if endpoint.endswith(f"/git/commits/{source_sha}"):
            return {"sha": source_sha, "tree": {"sha": tree_sha}}
        if endpoint.endswith(f"/git/trees/{tree_sha}?recursive=1"):
            return {"sha": tree_sha, "truncated": False, "tree": entries}
        if "/git/blobs/" in endpoint:
            return blobs[endpoint.split("/")[-1]]
        if "/jobs?" in endpoint:
            assert f"/attempts/{original.workflow['runAttempt']}/jobs?" in endpoint
            if "&page=2" not in endpoint:
                earlier = [{"name": f"Earlier job {index}"} for index in range(100)]
                if fault == "duplicate-job":
                    earlier[0] = {"name": "Signed universal Android application", "status": "completed",
                        "conclusion": "success", "run_attempt": int(original.workflow["runAttempt"]),
                        "run_id": int(original.workflow["runId"]), "head_sha": source_sha}
                return {"total_count": 102, "jobs": earlier}
            prefix = "" if stable and fault != "wrong-prefix" else "Build and optionally publish nightly / "
            return {"total_count": 102, "jobs": [{"name": prefix + name, "status": "completed",
                "conclusion": "failure" if fault == "producer-job" else "success",
                "run_attempt": int(original.workflow["runAttempt"]) + (fault == "wrong-attempt"),
                "run_id": int(original.workflow["runId"]), "head_sha": source_sha}
                for name in ("Signed universal Android application", "Android native shell archive (x86_64)")]}
        if "/artifacts?" in endpoint:
            return {"total_count": 1, "artifacts": [artifact for artifact in artifacts if f"name={artifact['name']}&" in endpoint]}
        return {"id": int(original.workflow["runId"]), "head_sha": "0" * 40 if fault == "original-run" else source_sha,
            "repository": {"full_name": repository}, "head_repository": {"full_name": "other/project" if fault == "fork" else repository},
            "event": "pull_request" if fault == "pull_request" else "workflow_dispatch",
            "head_branch": "feature" if fault == "branch" else "main",
            "path": ".github/workflows/release.yml" if stable else ".github/workflows/nightly.yml",
            "status": "in_progress" if fault == "in-progress" else "completed", "run_attempt": int(original.workflow["runAttempt"]) + 2}
    monkeypatch.setattr(replay, "_github_json", github)
    def download(artifact, destination, **kwargs):
        destination.mkdir()
        if destination.name == "apk":
            standalone = metadata.get("standaloneApks", {})
            if stable:
                assert set(standalone) == set(replay.UNIVERSAL_API28_ABIS)
            files = [names["apk"], names["manifest"], names["sbom"]]
            files.extend(record["path"] for record in standalone.values())
            for name in files:
                data = (root / name).read_bytes()
                if name == standalone.get("arm64-v8a", {}).get("path"):
                    if fault == "missing-standalone":
                        continue
                    if fault == "changed-standalone":
                        data = data[:-1] + bytes([data[-1] ^ 1])
                (destination / name).write_bytes(data)
        return artifact
    monkeypatch.setattr(replay, "_download_diagnostic_artifact", download)
    def peer(_layout, **kwargs):
        assert kwargs["producer_context"].workflow == original.workflow
        assert kwargs["peer_build_ref"] == pins["apkBuild" if stable else "emulebbBuild"]
        assert kwargs["channel"] == kwargs["producer_context"].channel == original.channel
        assert kwargs["legacy_metadata"] is legacy_metadata
        path = tmp_path / "flattened-peer"
        path.mkdir()
        (path / "manifest.json").write_text("{}")
        return path
    monkeypatch.setattr(replay, "prepare_peer", peer)
    from emule_workspace import android_toolchain
    def probe(_layout, **kwargs):
        payload = kwargs["apk_payload"]
        assert payload["context"].workflow == current_workflow and payload["producerContext"].workflow == original.workflow
        assert {path.relative_to(payload["replayProfile"]).as_posix(): path.read_bytes()
                for path in payload["replayProfile"].rglob("*") if path.is_file()} == {
                    name: source_files[name] for name in replay.REPLAY_PROFILE_FILES}
        assert payload["diagnosticReplay"]["publicationEligible"] is False
        assert payload["legacyPackageMetadata"] is legacy_metadata
        assert payload["producerContext"].apk_universal_api28 is universal
        assert payload["context"].channel == original.channel
        assert payload["diagnosticReplay"]["apk34RollbackPreflight"] is (universal and not stable)
        assert kwargs["image"] == ("apk34" if universal and not stable else "apk36")
        assert payload["diagnosticReplay"]["producerWorkflow"] != payload["diagnosticReplay"]["executorWorkflow"]
        assert payload["metadata"]["apk"]["sha256"] == metadata["apk"]["sha256"]
        return tmp_path / "diagnostic.json"
    monkeypatch.setattr(android_toolchain, "probe_emulator_guest", probe)
    arguments = dict(producer_run_id=original.workflow["runId"], producer_source_sha=source_sha,
        manifest_sha256="0" * 64 if fault == "manifest" else checksum,
        image="apk34-rollback-preflight" if universal and not stable else "apk36",
        signer_sha256="0" * 64 if fault == "signer" else original.apk_signer_sha256, build_ref="a" * 40, harness_ref="b" * 40)
    if fault in ("rollback", "recovery"):
        arguments["image"] = "apk34-rollback-preflight" if fault == "rollback" else "apk36-recovery"
    selector = dict(producer_run_id=original.workflow["runId"], producer_source_sha=source_sha)
    if fault in ("branch", "pull_request", "fork", "in-progress", "floating", "symlink", "blob-digest", "oversize"):
        with pytest.raises(RuntimeError):
            replay.replay_support_pins(**selector)
    if fault is None:
        assert replay.replay_support_pins(**selector) == {
            key: pins[key] for key in ("emulebbTooling", "emulebbMiniupnp", "emulebbLibpcpnatpmp")}
        assert not any("/artifacts" in endpoint for endpoint in seen)
    if fault is not None:
        expected = {"missing-standalone": "Expected a bounded regular Android APK",
                    "changed-standalone": "Standalone APK differs"}
        with pytest.raises(RuntimeError, match=expected.get(fault)):
            replay.diagnose(layout, **arguments)
        if fault == "original-run":
            assert seen == [f"repos/{repository}/actions/runs/{original.workflow['runId']}"]
    else:
        assert replay.diagnose(layout, **arguments) == tmp_path / "diagnostic.json"


@pytest.mark.parametrize("apk_evidence", ["nightly", "stable"], indirect=True)
def test_replay_peer_binds_original_builder_and_attempt_without_rust_checkout(apk_evidence, tmp_path, monkeypatch):
    _, context, *_ = apk_evidence
    context = replace(context, source={**context.source, **SOURCE})
    build = context.apk_sources.build_sha if context.channel == "stable" else SOURCE["emulebbBuild"]
    artifacts, *_ = synthetic_bundle(tmp_path / "native", monkeypatch, abi="x86_64",
        version=context.version, channel=context.channel, build_sha=build)
    layout = SimpleNamespace(output_root=tmp_path)
    arguments = dict(artifacts=artifacts, abi="x86_64", version=context.version, channel=context.channel,
        source_sha=SOURCE["emulebbRust"], peer_build_ref=build)
    peer = replay.prepare_peer(layout, producer_context=context, **arguments)
    assert json.loads((peer / "manifest.json").read_text())["buildIdentity"]["channel"] == context.channel
    later = replace(context, workflow={**context.workflow, "runAttempt": "2"})
    with pytest.raises(RuntimeError, match="producing attempt"):
        replay.prepare_peer(layout, producer_context=later, **arguments)


def test_production_candidate_rejects_diagnostic_scope_even_with_all_runtime_cases_passed(apk_evidence):
    _root, context, metadata, proof, _save = apk_evidence
    value = proof["proofs"][0]
    value.update(scope="apk-diagnostic-replay", applicationQualification="not-run", publicationEligible=False)
    with pytest.raises(RuntimeError, match="APK guest receipt"):
        candidate_apk.validate_guest(value, context=context, identity=metadata["buildIdentity"], apk_sha256=metadata["apk"]["sha256"],
            manifest_sha256=value["apkManifestSha256"], api=value["guest"]["sdk"], contract=candidate_apk.apk_contract(context))


def test_diagnostic_cli_has_only_diagnostic_output_and_reuses_workspace_lock(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_apk_evidence_layout", lambda *, requires_rust: (object(), object()) if not requires_rust else pytest.fail("Unexpected checkout"))
    events = []
    def locked(name, operation):
        def invoke(**kwargs):
            events.append(name)
            return operation(**kwargs)
        return invoke
    monkeypatch.setattr(cli, "_locked", locked)
    monkeypatch.setattr(replay, "diagnose", lambda *args, **kwargs: tmp_path / "validation.json")
    output = tmp_path / "outputs"
    result = CliRunner().invoke(cli.main, ["diagnose-rust-android-apk-ci", "--producer-run-id", "123",
        "--producer-source-sha", "1" * 40, "--apk-manifest-sha256", "2" * 64, "--image", "apk36",
        "--expected-cert-sha256", "3" * 64, "--diagnostic-build-ref", "4" * 40,
        "--diagnostic-harness-ref", "5" * 40, "--github-output", str(output)])
    assert result.exit_code == 0, result.output
    assert events == ["diagnose-rust-android-apk-ci"]
    assert output.read_text() == "diagnostic_path=" + str(tmp_path / "validation.json") + "\n"
