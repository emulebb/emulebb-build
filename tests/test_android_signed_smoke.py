"""The owned local emulator and one-use signing key stay outside publication."""
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import android_signed_smoke as smoke


@pytest.mark.parametrize("api", [30, 34, 37])
def test_translation_avd_only_uses_the_reviewed_guest_archive(tmp_path, monkeypatch, api):
    from zipfile import ZipFile

    from emule_workspace import android_inputs, python_runtime

    inputs = android_inputs.emulator_inputs()
    image = f"apk{api}"
    asset = inputs["assets"]["system-image-current" if api == 37 else "system-image-" + image]
    platform = asset["version"].split("-")[0]
    tag = "google_apis_ps16k" if api == 37 else "google_apis"

    def fixture(url, path, sha):
        assert url == asset["url"] and sha == asset["sha256"]
        path.parent.mkdir(exist_ok=True, parents=True)
        if not path.exists():
            with ZipFile(path, "w") as archive:
                archive.writestr("x86_64/system.img", b"fixture")

    monkeypatch.setattr(python_runtime, "download_verified", fixture)
    user = smoke._guest_home(tmp_path, image)
    assert user == smoke._guest_home(tmp_path, image)
    avd = user / "avd" / f"{smoke.AVD}.avd"
    assert f"target=android-{platform}" in avd.with_suffix(".ini").read_text()
    assert f"android-{platform}/{tag}/x86_64/" in (avd / "config.ini").read_text()


def test_fdroid_signing_preserves_input_and_observes_single_test_certificate(tmp_path, monkeypatch):
    sdk = tmp_path / "sdk"
    tools = sdk / "build-tools" / smoke.tool_inputs()["assets"]["build-tools"]["version"]
    (tools / "lib").mkdir(parents=True)
    for tool in ("aapt2", "aapt2.exe", "lib/apksigner.jar", "zipalign", "zipalign.exe"):
        (tools / tool).touch()
    unsigned = tmp_path / "app.apk"
    unsigned.write_bytes(b"unsigned")
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        assert kwargs["env"]["EMULEBB_APK_TEST_PASSWORD"] not in map(str, args)
        if "-P" in args:
            assert args[1:5] == ("-c", "-P", "16", "4")
            return
        if "badging" in args:
            return SimpleNamespace(stdout=(
                "package: name='org.emulebb.android' versionCode='1002' versionName='0.1.2'\n"
                "minSdkVersion:'28'\ntargetSdkVersion:'37'\nnative-code: 'arm64-v8a'\n"))
        if "verify" in args:
            if args[-1] == unsigned.resolve():
                return SimpleNamespace(returncode=1, stdout="", stderr="DOES NOT VERIFY\n")
            return SimpleNamespace(stdout="Signer #1 certificate SHA-256 digest: " + "a" * 64)
        if "sign" in args:
            target = args[args.index("--out") + 1]
            target.write_bytes(b"signed")
            assert args[args.index("--ks") + 1].parent == target.parent
        else:
            assert args[0] == "keytool" and "-genkeypair" in args

    monkeypatch.setattr(smoke.subprocess, "run", run)
    receipt = smoke.sign_fdroid_test(SimpleNamespace(output_root=tmp_path), apk=unsigned, source_sha="c" * 40,
                                    version="0.1.2", version_code=1002, sdk_root=sdk)
    evidence = json.loads(receipt.read_bytes())
    assert unsigned.read_bytes() == b"unsigned" and evidence["publishable"] is False
    assert evidence["unsignedSha256"] == hashlib.sha256(b"unsigned").hexdigest()
    assert evidence["apk"]["sha256"] == hashlib.sha256(b"signed").hexdigest()
    assert evidence["signerSha256"] == "a" * 64 and evidence["abis"] == ["arm64-v8a"]
    assert len(calls) == 6


@pytest.mark.parametrize(("fdroid", "selection", "universal"), [
    (False, "matching", False), (False, "guest-default", False), (False, "reselect", False),
    (False, "matching", True), (False, "guest-default", True), (True, "matching", False),
])
def test_smoke_uses_private_emulator_and_separates_install_modes(tmp_path, monkeypatch, fdroid, selection, universal):
    layout = SimpleNamespace(output_root=tmp_path, tests_repo_root=tmp_path, emulebb_rust_repo_root=tmp_path)
    baseline = tmp_path / "tools/stable-profile-baseline.json"
    baseline.parent.mkdir()
    baseline.write_text(json.dumps({"android": {"signerSha256": "a" * 64}}))
    manifest = tmp_path / "manifest.json"
    signer = ("b" if fdroid else "a") * 64
    value = {"schema": "emulebb.android.fdroid-test-apk/1" if fdroid else "emulebb.android.apk-package/2",
             "buildIdentity": {"version": "0.1.2", "sourceRevision": "c" * 40}, "signerSha256": signer,
             "status": "passed", "debug": False, "applicationId": smoke.APPLICATION_ID, "minSdk": 28,
             "versionCode": 1002}
    manifest.write_text(json.dumps(value))
    pins = {"versionCode": 1001, "manifestSha256": "d" * 64, "sourceSha": "e" * 40}

    @contextmanager
    def guest(**kwargs):
        assert kwargs["user_home"] == tmp_path / "apk37"
        assert kwargs["expected_api"] == 37 and kwargs["expected_page_size"] == 16384
        kwargs["directory"].mkdir(parents=True)
        yield SimpleNamespace(adb="adb", serial="emulator-5580", server_port=6012, environment={},
                              guest_facts={"api": 37})

    def run(command, **kwargs):
        assert command[command.index("--server-port") + 1] == "6012"
        assert ("--baseline" in command) != fdroid and ("--fdroid" in command) == fdroid
        assert ("--universal-api28" in command) == universal
        if fdroid:
            assert "--baseline-abi" not in command
        else:
            assert command[command.index("--baseline-abi") + 1] == selection
        assert "--capture-webui" in command and command[2].endswith("smoke-android-signed-apk.py")
        assert ("--route-recovery" in command) == fdroid
        result = {"status": "passed"}
        if fdroid:
            result["candidate"] = {"routeRecovery": {"phase": "complete"}}
        Path(command[command.index("--report") + 1]).write_text(json.dumps(result))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(smoke, "owned_emulator", guest)
    monkeypatch.setattr(smoke, "_guest_home", lambda output, image: output / image)
    monkeypatch.setattr(smoke, "stable_profile_baseline", lambda *args: pins)
    monkeypatch.setattr(smoke, "profile_upgrade_baseline",
                        lambda *args, **kwargs: {**pins, "payload": tmp_path, "manifestName": "prior.json"})
    monkeypatch.setattr(smoke.subprocess, "run", run)
    options = dict(manifest=manifest, manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
                   source_sha="c" * 40, expected_cert_sha256=signer, abi="arm64-v8a", fdroid=fdroid,
                   capture_webui=True, route_recovery=fdroid)
    with pytest.raises(ValueError, match="fresh ARM64"):
        smoke.boot_and_smoke(layout, stable_baseline=baseline if fdroid else None, **options)
    for invalid in ("guest-default", "reselect") if fdroid else ("unknown",):
        with pytest.raises(ValueError, match="fresh ARM64"):
            smoke.boot_and_smoke(layout, stable_baseline=None if fdroid else baseline,
                                 baseline_abi=invalid, **options)
    if fdroid:
        with pytest.raises(ValueError, match="fresh ARM64"):
            smoke.boot_and_smoke(layout, universal_api28=True, **options)
    else:
        with pytest.raises(ValueError, match="fresh ARM64"):
            smoke.boot_and_smoke(layout, stable_baseline=baseline, baseline_abi="reselect",
                                 **{**options, "abi": "x86_64"})
    report = smoke.boot_and_smoke(layout, stable_baseline=None if fdroid else baseline,
                                  baseline_abi=selection, universal_api28=universal, **options)
    assert json.loads(report.read_bytes())["status"] == "passed"
    assert json.loads(report.with_name("emulator.json").read_bytes())["api"] == 37
