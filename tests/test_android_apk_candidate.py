"""APK publication cannot substitute source, signer or middle-version runtime proof."""
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import struct
import zipfile

import pytest

from android_package_fixtures import native_elf
from emule_workspace import android_apk_candidate as apk, release_candidate as candidate, release
from emule_workspace.android_apk import public_names, standalone_names, write_github_outputs
from emule_workspace.android_apk_notices import spdx_components

VERSION = "0.1.0-beta.2.nightly.20261113.g1111111"
SOURCE = dict(zip(sorted(candidate.SOURCE_NAMES), (str(value) * 40 for value in range(1, 7))))
SOURCE["emulebbRust"] = "1" * 40
WORKFLOW = {"repository": "example/project", "runId": "101", "runAttempt": "1", "workflowSha": "7" * 40}


@pytest.fixture
def evidence(tmp_path, monkeypatch, request):
    return _evidence(tmp_path, monkeypatch, getattr(request, "param", "nightly"))


def _evidence(tmp_path, monkeypatch, channel, *, notice_fault=None):
    root = tmp_path / "release"
    root.mkdir()
    stable = channel == "stable"
    version = "1.0.0" if stable else VERSION
    abis = apk.UNIVERSAL_API28_ABIS if stable else tuple(apk.TARGETS)
    context = candidate.CandidateContext(version, channel, SOURCE, WORKFLOW,
        apk_sources=candidate.ApkSourceContext("8" * 40, "9" * 40), apk_signer_sha256="c" * 64,
        release_validator_build_sha="a" * 40, apk_harness_root=tmp_path / "harness", apk_version_code=2,
        apk_universal_api28=stable)
    contract = {"MIN_SCREEN_OFF_DWELL_SECONDS": 60, "MIN_SCREEN_OFF_SAMPLES": 3,
        "required_apk_cases": lambda api, universal_api28=False: {"start-stop"} if api in apk.OLDER_APIS else (
            {"start-stop", "delivery-collision", "browser", "doze"} | ({"lan-denial"} if api == 37 else set())),
        "APK_FILE_LINK_CASES": frozenset({"resolve", "pending", "confirm"}),
        "FILE_LINK_BROWSER_REQUIRED_CHECKS": frozenset({"signInPreserved", "cancelWithoutEnqueue", "explicitConfirmation", "repeatedNavigationWithoutEnqueue"})}
    names = public_names(version)
    license_bytes = b"Synthetic source/runtime license text"
    license_hash = hashlib.sha256(license_bytes).hexdigest()
    monkeypatch.setattr(apk, "APACHE_SHA", license_hash)
    notices = {name: license_hash for name in ("eMuleBB-LICENSE", "MiniUPnPc-LICENSE", "libpcpnatpmp-COPYING", "Apache-2.0-LICENSE")}
    key = hashlib.sha256(b"org.jetbrains:annotations:13.0/META-INF/NOTICE").hexdigest()[:16]
    embedded = {"source": "META-INF/NOTICE", "path": f"runtime-{key}.txt", "sha256": license_hash}
    # Change the inputs *before* producing the APK and its proofs. All digests
    # must agree so the test isolates the missing runtime inventory check.
    if notice_fault != "missing-asset":
        notices[embedded["path"]] = license_hash
    records = [embedded]
    if notice_fault == "duplicate":
        records.append(embedded.copy())
    elif notice_fault == "wrong-source":
        embedded["source"] = "META-INF/OTHER"
    elif notice_fault == "wrong-digest":
        embedded["sha256"] = "0" * 64
    elif notice_fault == "orphan":
        records.clear()
    artifact = {"path": "annotations.jar", "sha256": "b" * 64, "sizeBytes": 100}
    if notice_fault != "missing-list":
        artifact["embeddedNotices"] = records
    native = {}
    with zipfile.ZipFile(root / names["apk"], "w") as archive:
        archive.writestr("AndroidManifest.xml", b"synthetic binary manifest")
        archive.writestr("classes.dex", b"synthetic code")
        archive.writestr("assets/webui/index.html", b"synthetic WebUI")
        for name in notices:
            archive.writestr("assets/licenses/" + name, license_bytes)
        for abi in abis:
            library = native_elf(tmp_path / abi / "libemulebb_android.so", abi, shared=True)
            native[abi] = {"sha256": release._sha256(library), "elfAudit": apk.audit_android_elf(library, abi, shared_library=True),
                           "runtimeDependencies": {"bundled": [], "needed": ["libc.so"],
                               "readelf": "Dynamic section\n(NEEDED) Shared library: [libc.so]"}}
            name = f"lib/{abi}/libemulebb_android.so"
            entry = zipfile.ZipInfo(name)
            padding = -(archive.fp.tell() + 30 + len(name)) % 16384
            if padding < 4:
                padding += 16384
            entry.extra = struct.pack("<HH", 0xffff, padding - 4) + bytes(padding - 4)
            archive.writestr(entry, library.read_bytes())
    def audit(path, *, scratch, elf_auditor, runtime_libraries, universal_api28=False, standalone_abi=None):
        assert elf_auditor is apk.audit_android_elf
        assert universal_api28 is stable
        selected = (standalone_abi,) if standalone_abi else abis
        assert path.name == (standalone_names(version)[standalone_abi] if standalone_abi else names["apk"])
        assert runtime_libraries == {abi: {} for abi in selected}
        records = {}
        with zipfile.ZipFile(path) as archive:
            for abi in selected:
                library = scratch / (abi + ".so")
                library.write_bytes(archive.read(f"lib/{abi}/libemulebb_android.so"))
                records[abi] = {"sha256": release._sha256(library), "elf": elf_auditor(library, abi, shared_library=True)}
        return {"native": records}
    contract["audit_native_payloads"] = audit
    monkeypatch.setattr(apk, "apk_contract", lambda context: contract)
    monkeypatch.setattr(apk, "_checked_checkout", lambda root, *args: root)
    monkeypatch.setattr(apk, "_checked_reader", lambda context: None)
    monkeypatch.setattr(apk, "guest_inputs", lambda api: {"api": api})
    runtime = {"schema": "emulebb.android.runtime-notices/1", "configuration": "releaseRuntimeClasspath", "components": [
        {"group": "org.jetbrains", "name": "annotations", "version": "13.0", "license": "Apache-2.0",
         "artifacts": [artifact]}]}
    identity = {"sourceRevision": SOURCE["emulebbRust"], "version": version, "channel": channel}
    metadata = {"schema": "emulebb.android.apk-package/2", "status": "passed", "debug": False,
        "applicationId": apk.APPLICATION_ID, "minSdk": 28 if stable else 31, "targetSdk": 37, "versionCode": 2,
        "sourceDirty": False, "source": {key: {"commit": value} for key, value in context.apk_materials.items()},
        "origin": "github-actions", "workflow": WORKFLOW, "signerSha256": context.apk_signer_sha256,
        "buildIdentity": identity, "runtimeExecution": "not-run", "toolInputs": apk.tool_inputs(), "abis": list(abis),
        "apk": {"path": names["apk"], "sha256": release._sha256(root / names["apk"]), "sizeBytes": (root / names["apk"]).stat().st_size},
        "native": native, "notices": notices, "runtimeClasspath": runtime, "sbom": names["sbom"]}
    source_names = {"emulebb-rust source": "emulebbRust", "eMule build orchestration": "emulebbBuild", "eMule tooling docs": "emulebbTooling",
                    "eMuleBB MiniUPnP fork": "emulebbMiniupnp", "eMuleBB libpcpnatpmp fork": "emulebbLibpcpnatpmp"}
    sbom = {"spdxVersion": "SPDX-2.3", "packages": [
        {"name": name, "versionInfo": context.apk_materials[source], "licenseDeclared": "BSD-2-Clause" if "libpcpnatpmp" in name else "NOASSERTION"}
        for name, source in source_names.items()] + spdx_components(runtime) + [{"name": "emulebb-rust-android-universal", "versionInfo": version}],
        "files": []}
    if stable:
        metadata["standaloneApks"] = {}
        for abi, name in standalone_names(version).items():
            path = root / name
            with zipfile.ZipFile(root / names["apk"]) as source, zipfile.ZipFile(path, "w") as target:
                for entry in source.namelist():
                    if not entry.startswith("lib/") or entry.startswith(f"lib/{abi}/"):
                        target.writestr(entry, source.read(entry))
            metadata["standaloneApks"][abi] = {
                "path": name, "sha256": release._sha256(path), "sizeBytes": path.stat().st_size}
    for record in [metadata["apk"], *metadata.get("standaloneApks", {}).values()]:
        sbom["files"].append({"fileName": "sbom-payload/" + record["path"],
            "checksums": [{"algorithm": "SHA256", "checksumValue": record["sha256"]}]})
    def save(name, data):
        (root / name).write_text(json.dumps(data), encoding="utf-8")
    save(names["sbom"], sbom)
    metadata["sbomSha256"] = release._sha256(root / names["sbom"])
    save(names["manifest"], metadata)
    source = {"build": {"commit": context.apk_sources.build_sha}, "harness": {"commit": context.apk_sources.harness_sha}}
    proofs = []
    passed = lambda names: [{"name": name, "status": "passed"} for name in sorted(names)]
    for api in sorted(apk.qualification_apis(stable)):
        older = api in apk.OLDER_APIS
        scope = "apk-basic" if older else "apk-lifecycle"
        execution = {"schema": "emulebb.android.apk-lifecycle/1", "status": "passed", "apkSha256": metadata["apk"]["sha256"],
            "sourceRevision": identity["sourceRevision"], "signerSha256": context.apk_signer_sha256, "androidApiLevel": api, "versionCode": 2,
            "runtimeExecution": "executed", "deviceQualification": "emulator-only", "physicalDevice": "not-run",
            "cases": passed(contract["required_apk_cases"](api)),
            "localTransfer": {"status": "passed", "sizeBytes": 1024, "sha256": "d" * 64, "collisionPreserved": True,
                              "deliveredInSharedStorage": True, "completedDeliverySurvivesRestart": True,
                              "peerSourceRevision": identity["sourceRevision"]},
            "fileLinks": {"schema": "emulebb.android.apk-file-links/1", "status": "passed", "cases": passed(contract["APK_FILE_LINK_CASES"]),
                "browser": {"schema": "emulebb-rust.webui-file-link-proof/1", "status": "passed", "buildIdentity": identity,
                    "confirmation": {"status": "passed", "sizeBytes": 1, "intent": "stopped", "downloadId": "1", "hash": "e" * 32,
                                     **{key: True for key in contract["FILE_LINK_BROWSER_REQUIRED_CHECKS"]}}, "cleanup": {"status": "passed"}}},
            "endurance": {"activityClosed": True, "requestedSeconds": 0, "observedSeconds": 60.5, "samples": 3, "minimumDwellSeconds": 60, "minimumSamples": 3, "over24Hours": False}}
        proofs.append({"schema": "emulebb.android.guest-validation/1", "status": "passed", "origin": "github-actions", "workflow": WORKFLOW,
            "scope": scope, "applicationQualification": scope, "selectedGuest": "apk" + str(api),
            "apkSha256": metadata["apk"]["sha256"], "apkManifestSha256": release._sha256(root / names["manifest"]),
            "signerSha256": context.apk_signer_sha256, "versionCode": 2, "buildIdentity": identity, "source": source, "kvm": True,
            "inputs": {"api": api}, "imageId": "sha256:" + "f" * 64, "guest": {"sdk": api, "codename": "REL", "machine": "x86_64",
            "pageSize": 16384 if api == 37 else 4096, "emulator": True}, "apk": execution})
        if stable:
            execution.update(qualificationMode="older-api-basic" if older else "modern-full",
                             installedAbi="x86_64", runtimeAbi="x86_64")
    qualification = {"schema": "emulebb.android.apk-qualification/1", "status": "passed", "origin": "github-actions", "workflow": WORKFLOW,
        "apkSha256": metadata["apk"]["sha256"], "apkManifestSha256": release._sha256(root / names["manifest"]),
        "signerSha256": context.apk_signer_sha256, "versionCode": 2, "buildIdentity": identity, "source": source,
        "runtimeExecution": "executed", "deviceQualification": "emulator-only", "proofs": proofs}
    save(names["proof"], qualification)
    return root, context, metadata, qualification, save


@pytest.mark.parametrize("fault", ["missing-list", "missing-asset", "duplicate", "wrong-source", "wrong-digest", "orphan"])
def test_candidate_reconciles_embedded_notices_with_license_assets(tmp_path, monkeypatch, fault):
    root, context, *_ = _evidence(tmp_path, monkeypatch, "nightly", notice_fault=fault)
    with pytest.raises(RuntimeError, match="APK embedded notice"):
        apk.verify_apk(root, context)


def test_apk_binds_seven_guest_proofs_to_distinct_producer_and_native_authorities(evidence):
    root, context, _metadata, _proof, _save = evidence
    result = apk.verify_apk(root, context)
    assert result["androidApis"] == [31, 32, 33, 34, 35, 36, 37] and result["signerSha256"] == "c" * 64
    assert result["runtimeExecution"] == "executed"
    assert result["deviceQualification"] == "emulator-only"
    assert context.source["emulebbBuild"] != context.apk_materials["emulebbBuild"]
    assert set(candidate.public_names(context)) - candidate.public_names(replace(context,
        apk_sources=None, apk_signer_sha256=None, apk_harness_root=None, apk_version_code=None)) == set(public_names(VERSION).values())


@pytest.mark.parametrize("api", [28, 29, 30])
def test_api28_opt_in_requires_basic_receipts_only_on_the_older_guests(evidence, api):
    _, context, metadata, proof, _ = evidence
    guest = deepcopy(proof["proofs"][0])
    guest.update(selectedGuest=f"apk{api}", scope="apk-basic", applicationQualification="apk-basic", inputs={"api": api})
    guest["guest"]["sdk"] = api
    runtime = guest["apk"]
    runtime.update(androidApiLevel=api, qualificationMode="older-api-basic", installedAbi="x86_64", runtimeAbi="x86_64",
                   cases=[{"name": "start-stop", "status": "passed"}])
    for field in ("localTransfer", "fileLinks", "endurance"):
        del runtime[field]
    inputs = dict(identity=metadata["buildIdentity"], apk_sha256=metadata["apk"]["sha256"],
                  manifest_sha256=guest["apkManifestSha256"], api=api,
                  contract={"required_apk_cases": lambda api, universal_api28: {"start-stop"}})
    expanded = replace(context, apk_universal_api28=True)
    assert apk.qualification_apis(True) == frozenset(range(28, 38))
    apk.validate_guest(guest, context=expanded, **inputs)
    with pytest.raises(RuntimeError, match="APK guest receipt"):
        apk.validate_guest(guest, context=context, **inputs)
    runtime["installedAbi"] = "armeabi-v7a"
    with pytest.raises(RuntimeError, match="APK runtime ABI"):
        apk.validate_guest(guest, context=expanded, **inputs)


def test_api28_opt_in_still_requires_the_modern_transfer_proof(evidence):
    _, context, metadata, proof, _ = evidence
    guest = proof["proofs"][0]
    contract = apk.apk_contract(context)
    legacy_cases = contract["required_apk_cases"]
    contract["required_apk_cases"] = lambda api, universal_api28: legacy_cases(api)
    guest["apk"].update(qualificationMode="modern-full", installedAbi="x86_64", runtimeAbi="x86_64")
    del guest["apk"]["localTransfer"]
    with pytest.raises(RuntimeError, match="APK local transfer"):
        apk.validate_guest(guest, context=replace(context, apk_universal_api28=True),
            identity=metadata["buildIdentity"], apk_sha256=metadata["apk"]["sha256"],
            manifest_sha256=guest["apkManifestSha256"], api=31, contract=contract)


@pytest.mark.parametrize("fault", ["missing-middle-api", "duplicate-api", "wrong-cert", "wrong-run", "wrong-harness", "wrong-apk",
    "missing-case", "failed-case", "browser-not-executed", "collision-not-preserved", "short-doze", "two-samples", "activity-not-closed", "activity-closed-missing", "wrong-page-size", "wrong-input-pins",
    "wrong-version-code", "wrong-installed-code"])
def test_incomplete_or_substituted_runtime_evidence_cannot_publish(evidence, fault):
    root, context, metadata, proof, save = evidence
    guest = proof["proofs"][1]
    if fault == "missing-middle-api": proof["proofs"].pop(1)
    elif fault == "duplicate-api": proof["proofs"][1] = deepcopy(proof["proofs"][0])
    elif fault == "wrong-cert": guest["signerSha256"] = "b" * 64
    elif fault == "wrong-run": guest["workflow"] = {**WORKFLOW, "runId": "102"}
    elif fault == "wrong-harness": guest["source"] = {**guest["source"], "harness": {"commit": "a" * 40}}
    elif fault == "wrong-apk": guest["apkSha256"] = "b" * 64
    elif fault == "missing-case": guest["apk"]["cases"].pop()
    elif fault == "failed-case": guest["apk"]["cases"][0]["status"] = "failed"
    elif fault == "browser-not-executed": guest["apk"]["fileLinks"]["browser"]["confirmation"]["explicitConfirmation"] = False
    elif fault == "collision-not-preserved": guest["apk"]["localTransfer"]["collisionPreserved"] = False
    elif fault == "short-doze": guest["apk"]["endurance"]["observedSeconds"] = 1
    elif fault == "two-samples": guest["apk"]["endurance"]["samples"] = 2
    elif fault == "activity-not-closed": guest["apk"]["endurance"]["activityClosed"] = False
    elif fault == "activity-closed-missing": del guest["apk"]["endurance"]["activityClosed"]
    elif fault == "wrong-version-code": guest["versionCode"] = 3
    elif fault == "wrong-installed-code": guest["apk"]["versionCode"] = 3
    elif fault == "wrong-page-size": proof["proofs"][-1]["guest"]["pageSize"] = 4096
    elif fault == "wrong-input-pins": guest["inputs"] = {"api": 99}
    save(public_names(VERSION)["proof"], proof)
    with pytest.raises(RuntimeError):
        apk.verify_apk(root, context)


@pytest.mark.parametrize("fault", ["native-producer", "local-origin", "unsigned-debug", "wrong-workflow", "native-hash", "version-code",
    "legacy-schema", "retired-label", "producer-runtime"])
def test_changed_producer_authority_or_native_bytes_cannot_be_hidden_by_new_receipt_hash(evidence, fault):
    root, context, metadata, proof, save = evidence
    if fault == "native-producer": metadata["source"]["emulebbBuild"] = {"commit": context.source["emulebbBuild"]}
    elif fault == "local-origin": metadata["origin"] = "local"
    elif fault == "unsigned-debug": metadata["debug"] = True
    elif fault == "wrong-workflow": metadata["workflow"] = {**WORKFLOW, "workflowSha": "b" * 40}
    elif fault == "native-hash": metadata["native"]["arm64-v8a"]["sha256"] = "b" * 64
    elif fault == "version-code": metadata["versionCode"] = 3
    elif fault == "legacy-schema": metadata["schema"] = "emulebb.android.apk-package/1"
    elif fault == "retired-label": metadata["experimental"] = True
    elif fault == "producer-runtime": metadata["runtimeExecution"] = "executed"
    save(public_names(VERSION)["manifest"], metadata)
    digest = release._sha256(root / public_names(VERSION)["manifest"])
    proof["apkManifestSha256"] = digest
    for guest in proof["proofs"]: guest["apkManifestSha256"] = digest
    save(public_names(VERSION)["proof"], proof)
    with pytest.raises(RuntimeError):
        apk.verify_apk(root, context)


def test_missing_apk_authority_is_rejected_without_changing_native_context(evidence):
    _root, context, _metadata, _proof, _save = evidence
    assert replace(context, apk_sources=None, apk_signer_sha256=None, apk_harness_root=None, apk_version_code=None).checked()
    for field in ("apk_sources", "apk_signer_sha256", "release_validator_build_sha", "apk_harness_root", "apk_version_code"):
        with pytest.raises(RuntimeError):
            replace(context, **{field: None}).checked()


def test_release_reader_uses_its_own_revision_instead_of_the_native_producer_pin(evidence, monkeypatch):
    from emule_workspace import git
    _root, context, _metadata, _proof, _save = evidence
    reader = Path(candidate.__file__).resolve().parents[1]
    def query(root, *arguments):
        if arguments == ("rev-parse", "--show-toplevel"): return str(reader)
        if arguments == ("rev-parse", "HEAD"): return context.source["emulebbBuild"]
        return ""
    monkeypatch.setattr(git, "git_output", query)
    with pytest.raises(RuntimeError, match="Release reader"):
        candidate._checked_reader(context)


def test_foreign_apk_harness_revision_is_rejected_before_contract_code_execution(tmp_path, monkeypatch):
    context = candidate.CandidateContext(VERSION, "nightly", SOURCE, WORKFLOW,
        apk_sources=candidate.ApkSourceContext("8" * 40, "9" * 40), apk_signer_sha256="c" * 64,
        release_validator_build_sha="a" * 40, apk_harness_root=tmp_path, apk_version_code=2)
    def reject(root, revision, label):
        assert revision == "9" * 40
        raise RuntimeError("wrong selected Harness revision")
    monkeypatch.setattr(apk, "_checked_checkout", reject)
    monkeypatch.setattr(apk.runpy, "run_path", lambda *args: pytest.fail("untrusted contract executed"))
    with pytest.raises(RuntimeError, match="wrong selected"):
        apk.apk_contract(context)


@pytest.mark.parametrize("evidence", ["nightly", "stable"], indirect=True)
def test_ci_outputs_bind_actual_verified_apk_and_never_echo_signing_credentials(evidence, monkeypatch):
    root, context, metadata, _proof, _save = evidence
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: {"origin": "github-actions", "workflow": WORKFLOW})
    destination = root.parent / "github-output"
    names = public_names(context.version)
    arguments = dict(version=context.version, source_sha=SOURCE["emulebbRust"], version_code=2,
                     universal_api28=context.apk_universal_api28, channel=context.channel)
    write_github_outputs(root / names["apk"], destination, signer_sha256=context.apk_signer_sha256, **arguments)
    outputs = dict(line.split("=", 1) for line in destination.read_text().splitlines())
    assert outputs["apk_sha256"] == metadata["apk"]["sha256"]
    assert outputs["manifest_sha256"] == release._sha256(root / names["manifest"])
    assert outputs["apk_version_code"] == "2"
    variants = {key: value for key, value in outputs.items() if key.endswith("_apk_path")}
    assert variants == ({abi.replace("-", "_") + "_apk_path": str(root / name)
                         for abi, name in standalone_names(context.version).items()} if context.apk_universal_api28 else {})
    with pytest.raises(RuntimeError):
        write_github_outputs(root / names["apk"], destination, signer_sha256="b" * 64, **arguments)


def set_apk_attempts(evidence, *, producer=1, retry=2, qualification=2, assembly=3):
    """Bind nine guest receipts to the original attempt and vary only API 32."""
    root, context, metadata, proof, save = evidence

    def workflow(number):
        return {**context.workflow, "runAttempt": str(number)}

    names = public_names(context.version)
    metadata["workflow"] = workflow(producer)
    save(names["manifest"], metadata)
    # Keep every digest correct even when testing impossible chronology.
    digest = release._sha256(root / names["manifest"])
    proof.update(workflow=workflow(qualification), apkManifestSha256=digest)
    for guest in proof["proofs"]:
        attempt = retry if guest["guest"]["sdk"] == 32 else producer
        guest.update(workflow=workflow(attempt), apkManifestSha256=digest)
    save(names["proof"], proof)
    return replace(context, workflow=workflow(assembly))


@pytest.mark.parametrize("evidence", ["stable"], indirect=True)
@pytest.mark.parametrize("fault", [
    None, "pre-producer", "post-qualification", "post-assembly", "other-run", "other-revision", "missing",
])
def test_stable_api32_retry_must_belong_to_the_qualified_attempt_range(evidence, fault):
    root, context, _metadata, proof, save = evidence
    context = set_apk_attempts(evidence, producer=2, retry={
        "pre-producer": 1, "post-qualification": 4, "post-assembly": 5,
    }.get(fault, 3), qualification=3, assembly=4)
    api32, = (guest for guest in proof["proofs"] if guest["guest"]["sdk"] == 32)
    if fault is None:
        assert apk.verify_apk(root, context)["androidApis"] == list(range(28, 38))
        return
    if fault == "other-run":
        api32["workflow"]["runId"] = "500"
    if fault == "other-revision":
        api32["workflow"]["workflowSha"] = "a" * 40
    if fault == "missing":
        proof["proofs"].remove(api32)
    save(public_names(context.version)["proof"], proof)
    with pytest.raises(RuntimeError, match="APK (guest|requires separate)"):
        apk.verify_apk(root, context)


@pytest.mark.parametrize("evidence", ["stable"], indirect=True)
@pytest.mark.parametrize("wrong_guest_field", [None, "version", "channel", "sourceRevision"])
def test_stable_candidate_requires_the_exact_universal_build_on_all_ten_apis(evidence, wrong_guest_field):
    root, context, _metadata, proof, save = evidence
    if wrong_guest_field is None:
        result = apk.verify_apk(root, context)
        assert result["androidApis"] == list(range(28, 38))
        assert result["standaloneApks"] == _metadata["standaloneApks"]
    else:
        guest = proof["proofs"][0]
        guest["buildIdentity"] = {**guest["buildIdentity"], wrong_guest_field: "wrong"}
        save(public_names(context.version)["proof"], proof)
        with pytest.raises(RuntimeError, match="APK guest receipt"):
            apk.verify_apk(root, context)


@pytest.mark.parametrize("evidence", ["stable"], indirect=True)
@pytest.mark.parametrize("fault", ["missing", "extra", "copied", "size", "false-path", "wrong-hash", "wrong-abi",
                                   "spdx-duplicate", "spdx-missing", "spdx-hash", "spdx-name", "dex", "webui", "jni"])
def test_standalones_reject_rebound_receipts_and_nonmatching_bytes(evidence, fault):
    root, context, metadata, proof, save = evidence
    names = public_names(context.version)
    records = metadata["standaloneApks"]
    entry = records["arm64-v8a"]
    path = root / entry["path"]
    sbom = json.loads((root / names["sbom"]).read_bytes())
    files = sbom["files"]
    if fault == "missing":
        del records["arm64-v8a"]
    elif fault == "extra":
        records["x86"] = deepcopy(entry)
    elif fault == "copied":
        path.write_bytes((root / names["apk"]).read_bytes())
    elif fault == "size":
        entry["sizeBytes"] = float(entry["sizeBytes"])
    elif fault == "false-path":
        entry["path"] = "../" + path.name
    elif fault == "wrong-hash":
        entry["sha256"] = "b" * 64
    elif fault == "wrong-abi":
        path.write_bytes((root / records["x86_64"]["path"]).read_bytes())
    elif fault == "spdx-duplicate":
        files[-1] = deepcopy(files[0])
    elif fault == "spdx-missing":
        files.pop()
    elif fault == "spdx-hash":
        files[-1]["checksums"][0]["checksumValue"] = "d" * 64
    elif fault == "spdx-name":
        files[-1]["fileName"] += ".old"
    else:
        member = {"dex": "classes.dex", "webui": "assets/webui/index.html",
                  "jni": "lib/arm64-v8a/libemulebb_android.so"}[fault]
        with zipfile.ZipFile(path) as archive:
            entries = {name: archive.read(name) for name in archive.namelist()}
        entries[member] += b"changed"
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in entries.items():
                archive.writestr(name, data)
    if fault in {"copied", "wrong-abi", "dex", "webui", "jni"}:
        entry.update(sizeBytes=path.stat().st_size, sha256=release._sha256(path))
        for item in files:
            if item["fileName"] == "sbom-payload/" + path.name:
                item["checksums"][0]["checksumValue"] = entry["sha256"]
    save(names["sbom"], sbom)
    metadata["sbomSha256"] = release._sha256(root / names["sbom"])
    save(names["manifest"], metadata)
    proof["apkManifestSha256"] = release._sha256(root / names["manifest"])
    for guest in proof["proofs"]:
        guest["apkManifestSha256"] = proof["apkManifestSha256"]
    save(names["proof"], proof)
    with pytest.raises(RuntimeError, match="APK"):
        apk.verify_apk(root, context)
