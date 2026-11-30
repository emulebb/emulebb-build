import hashlib
import json
import os
import subprocess

import pytest

from emule_workspace.android_apk_candidate import guest_inputs
from emule_workspace.git_environment import git_environment
from emule_workspace.local_release_apk_runtime import verify_local_apk_runtime


RUST = "a" * 40
BUILD = "b" * 40
EXECUTOR = "f" * 40
APK = "c" * 64
MANIFEST = "d" * 64
SIGNER = "e" * 64
VERSION = "0.1.0-beta.2.nightly.20000101.gaaaaaaa"
IDENTITY = {"sourceRevision": RUST, "version": VERSION, "channel": "nightly"}


@pytest.fixture(scope="module")
def harness(tmp_path_factory):
    root = tmp_path_factory.mktemp("pinned-apk-harness")
    sources = root / "emule_test_harness"
    sources.mkdir()
    (sources / "android_apk_lifecycle.py").write_text(
        "SUPPORTED_ANDROID_APIS = frozenset(range(31, 38))\n"
        "def required_apk_cases(api):\n"
        "    return frozenset({'start-stop', f'api-{api}'})\n"
        "APK_FILE_LINK_CASES = frozenset({'browser'})\n"
        "FILE_LINK_BROWSER_REQUIRED_CHECKS = frozenset({'explicitPost'})\n"
        "MIN_SCREEN_OFF_DWELL_SECONDS = 60\n"
        "MIN_SCREEN_OFF_SAMPLES = 3\n",
        encoding="utf-8",
    )
    (sources / "android_apk.py").write_text("def audit_native_payloads(): pass\n", encoding="utf-8")

    def git(*args):
        return subprocess.run(
            ["git", "-C", str(root), "-c", "core.autocrlf=false", *args],
            capture_output=True, check=True, env=git_environment(), text=True, timeout=20,
        ).stdout.strip()

    git("init", "--quiet")
    git("add", ".")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgSign=false", "commit", "--quiet", "-m", "APK contract fixture")
    return root, git("rev-parse", "HEAD")


def _report(api, harness_sha):
    return {
        "schema": "emulebb.android.guest-validation/1",
        "status": "passed",
        "origin": "local-development",
        "workflow": None,
        "publicationEligible": False,
        "scope": "apk-lifecycle",
        "applicationQualification": "apk-lifecycle",
        "selectedGuest": f"apk{api}",
        "apkSha256": APK,
        "apkManifestSha256": MANIFEST,
        "signerSha256": SIGNER,
        "versionCode": 123,
        "buildIdentity": IDENTITY,
        "source": {"build": {"commit": EXECUTOR}, "harness": {"commit": harness_sha}},
        "apkProducerSource": {"emulebbBuild": BUILD, "emulebbRust": RUST},
        "inputs": guest_inputs(api),
        "imageId": "sha256:" + "f" * 64,
        "kvm": True,
        "guest": {"sdk": api, "codename": "REL", "machine": "x86_64",
                  "pageSize": 16384 if api == 37 else 4096, "emulator": True},
        "apk": {
            "schema": "emulebb.android.apk-lifecycle/1", "status": "passed",
            "apkSha256": APK, "sourceRevision": RUST, "signerSha256": SIGNER,
            "androidApiLevel": api, "versionCode": 123, "runtimeExecution": "executed",
            "deviceQualification": "emulator-only", "physicalDevice": "not-run",
            "cases": [{"name": name, "status": "passed"} for name in ("start-stop", f"api-{api}")],
            "localTransfer": {"status": "passed", "collisionPreserved": True, "deliveredInSharedStorage": True,
                              "completedDeliverySurvivesRestart": True, "peerSourceRevision": RUST,
                              "sizeBytes": 1024, "sha256": "f" * 64},
            "fileLinks": {
                "schema": "emulebb.android.apk-file-links/1", "status": "passed",
                "cases": [{"name": "browser", "status": "passed"}],
                "browser": {
                    "schema": "emulebb-rust.webui-file-link-proof/1", "status": "passed", "buildIdentity": IDENTITY,
                    "confirmation": {"status": "passed", "sizeBytes": 1, "intent": "stopped",
                                     "downloadId": "1", "hash": "f" * 32, "explicitPost": True},
                    "cleanup": {"status": "passed"},
                },
            },
            "endurance": {"minimumDwellSeconds": 60, "minimumSamples": 3, "activityClosed": True,
                          "requestedSeconds": 0, "observedSeconds": 60.5, "samples": 3, "over24Hours": False},
        },
    }


@pytest.fixture
def evidence(tmp_path, harness):
    output = tmp_path / "output"
    root, sha = harness
    admission = {
        "source": {"emulebbBuild": BUILD, "emulebbRust": RUST}, "harnessSha": sha,
        "version": VERSION, "versionCode": 123, "signerSha256": SIGNER,
        "apkSha256": APK, "manifestSha256": MANIFEST, "runtimeExecution": "not-run",
    }
    paths = []
    for api in range(31, 38):
        path = output / "reports" / "android-emulator-boot" / f"{api:032x}" / "validation.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(_report(api, sha)), encoding="utf-8")
        paths.append(path)
    return output, admission, root, tuple(paths)


def _verify(evidence, paths=None):
    output, admission, root, originals = evidence
    return verify_local_apk_runtime(output, admission, root, originals if paths is None else paths,
                                    executor_sha=EXECUTOR)


def test_runtime_binds_exact_report_bytes_in_api_order(evidence):
    output, _, _, paths = evidence
    result = _verify(evidence, tuple(reversed(paths)))
    assert result["status"] == "passed"
    assert (result["origin"], result["workflow"], result["publicationEligible"]) == ("local-development", None, False)
    assert result["buildIdentity"] == IDENTITY
    assert result["apkSha256"] == APK and result["apkManifestSha256"] == MANIFEST
    assert result["signerSha256"] == SIGNER and result["versionCode"] == 123
    assert result["source"] == {"build": {"commit": EXECUTOR}, "harness": {"commit": evidence[1]["harnessSha"]}}
    assert result["apkProducerSource"] == evidence[1]["source"]
    assert result["runtimeExecution"] == "executed" and result["deviceQualification"] == "emulator-only"
    assert result["reports"] == [
        {"api": api, "path": path.relative_to(output).as_posix(),
         "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        for api, path in enumerate(paths, 31)
    ]
    paths[0].write_bytes(paths[0].read_bytes() + b"\n")
    assert _verify(evidence)["reports"][0]["sha256"] != result["reports"][0]["sha256"]


@pytest.mark.parametrize("duplicate", [False, True])
def test_runtime_requires_all_seven_distinct_apis(evidence, duplicate):
    paths = evidence[-1]
    if duplicate:
        paths[-1].write_bytes(paths[0].read_bytes())
    with pytest.raises(RuntimeError, match="exactly one report for every API"):
        _verify(evidence, paths if duplicate else paths[:-1])


@pytest.mark.parametrize(("key", "value"), [
    ("origin", "github-actions"),
    ("workflow", {"runId": "1"}),
    ("workflow", ...),
    ("publicationEligible", True),
    ("publicationEligible", 0),
    ("publicationEligible", ...),
    ("diagnosticReplay", {"publicationEligible": False}),
])
def test_runtime_requires_explicit_local_provenance(evidence, key, value):
    path = evidence[-1][0]
    record = json.loads(path.read_bytes())
    if value is ...:
        del record[key]
    else:
        record[key] = value
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(RuntimeError, match="non-publishable local-development provenance"):
        _verify(evidence)


@pytest.mark.parametrize(("fields", "value", "error"), [
    (("apkSha256",), "1" * 64, "receipt"),
    (("apkManifestSha256",), "1" * 64, "receipt"),
    (("signerSha256",), "1" * 64, "receipt"),
    (("versionCode",), 124, "receipt"),
    (("buildIdentity", "sourceRevision"), "1" * 40, "receipt"),
    (("buildIdentity", "version"), "0.0.1", "receipt"),
    (("source", "build", "commit"), BUILD, "guest sources"),
    (("source", "harness", "commit"), "1" * 40, "guest sources"),
    (("apkProducerSource", "emulebbBuild"), EXECUTOR, "producer sources differ"),
    (("kvm",), False, "receipt"),
    (("guest", "pageSize"), 16384, "guest facts"),
    (("apk", "runtimeExecution"), "not-run", "lifecycle"),
    (("apk", "cases"), [], "lifecycle"),
    (("apk", "localTransfer", "completedDeliverySurvivesRestart"), False, "local transfer"),
    (("apk", "fileLinks", "browser", "confirmation", "explicitPost"), False, "browser confirmation"),
    (("apk", "endurance", "observedSeconds"), 59, "screen-off proof"),
])
def test_runtime_rejects_wrong_identity_and_incomplete_execution(evidence, fields, value, error):
    path = evidence[-1][0]
    record = json.loads(path.read_bytes())
    target = record
    for field in fields[:-1]:
        target = target[field]
    target[fields[-1]] = value
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(RuntimeError, match=error):
        _verify(evidence)


def test_runtime_rejects_wrong_harness_checkout(evidence):
    evidence[1]["harnessSha"] = "1" * 40
    with pytest.raises(RuntimeError, match="clean, explicitly selected source revision"):
        _verify(evidence)


def test_runtime_rejects_dirty_harness_checkout(evidence):
    untracked = evidence[2] / "untracked.txt"
    untracked.write_text("untracked", encoding="utf-8")
    try:
        with pytest.raises(RuntimeError, match="clean, explicitly selected source revision"):
            _verify(evidence)
    finally:
        untracked.unlink()


@pytest.mark.parametrize("inside_reports", [False, True])
def test_runtime_requires_owned_paths(evidence, inside_reports):
    output, _, _, paths = evidence
    parent = paths[0].parent.parent if inside_reports else output.parent
    foreign = parent / "foreign" / "validation.json"
    foreign.parent.mkdir(parents=True)
    foreign.write_bytes(paths[0].read_bytes())
    with pytest.raises(RuntimeError, match="managed boundary|owned emulator"):
        _verify(evidence, (foreign, *paths[1:]))


def test_runtime_rejects_hard_link_to_the_report(evidence):
    output, _, _, paths = evidence
    os.link(paths[0], output / "unowned.json")
    with pytest.raises(RuntimeError, match="owned regular report"):
        _verify(evidence)


def test_runtime_rejects_redirected_report_directory(evidence):
    output, _, _, paths = evidence
    foreign = output.parent / "redirected"
    original = paths[0].parent
    original.rename(foreign)
    try:
        original.symlink_to(foreign, target_is_directory=True)
    except OSError:
        pytest.skip("OS cannot create directory symbolic links")
    with pytest.raises(RuntimeError, match="Redirected workstream path"):
        _verify(evidence)


def test_runtime_rejects_ambiguous_provenance_json(evidence):
    path = evidence[-1][0]
    raw = path.read_bytes()
    path.write_bytes(b'{"origin":"github-actions",' + raw[1:])
    with pytest.raises(RuntimeError, match="repeats a JSON field"):
        _verify(evidence)
