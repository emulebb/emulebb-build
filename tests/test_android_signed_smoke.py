"""The owned local emulator and one-use signing key stay outside publication."""
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import android_signed_smoke as smoke


@pytest.mark.parametrize("fault", ["pass", "origin", "hash", "revision", "replaced"])
def test_partial_transfer_admits_only_the_apk_producers_peer(tmp_path, monkeypatch, fault):
    from emule_workspace import android_apk_qualification as owner, android_package, release

    layout = SimpleNamespace(output_root=tmp_path, emulebb_rust_repo_root=tmp_path / "rust")
    version = "0.1.2"
    source = {name: {"commit": str(digit) * 40} for digit, name in enumerate(
        ("emulebbRust", "emulebbBuild", "emulebbTooling", "emulebbMiniupnp", "emulebbLibpcpnatpmp"), start=1)}
    candidate = {"origin": "local-development" if fault != "origin" else "github-actions", "workflow": None,
                 "sourceDirty": False, "source": source,
                 "buildIdentity": {"version": version, "channel": "stable", "sourceRevision": "1" * 40}}
    current = dict(source, emulebbBuild={"commit": "b" * 40})
    if fault == "revision":
        current["emulebbTooling"] = {"commit": "f" * 40}
    monkeypatch.setattr(release, "_emulebb_rust_artifact_origin", lambda: {"origin": "local-development"})
    monkeypatch.setattr(release, "_emulebb_rust_package_provenance", lambda *a: {"source": current})
    monkeypatch.setattr(owner, "_target_profile_schema", lambda rust: 152)
    folder = tmp_path / "packages/rust-android" / version / "x86_64"
    folder.mkdir(parents=True)
    names = android_package.names(version, "x86_64")
    for item in ("manifest", "archive", "sbom"):
        (folder / names[item]).write_bytes(item.encode())
    digest = "0" * 64 if fault == "hash" else smoke._sha256(folder / names["manifest"])
    calls = []

    def prepare(selected, **kw):
        assert layout is selected and kw["channel"] == "stable" and kw["abi"] == "x86_64"
        assert kw["peer_build_ref"] == "2" * 40 and kw["source_sha"] == "1" * 40
        assert kw["local_materials"] == {key: value["commit"] for key, value in source.items()}
        assert kw["artifacts"] == folder
        calls.append(kw["local_directory"])
        if fault == "replaced":
            (folder / names["manifest"]).write_text("different")
        calls[-1].mkdir(parents=True)
        (calls[-1] / "manifest.json").write_bytes(b"peer")
        return calls[-1]

    monkeypatch.setattr(owner, "prepare_peer", prepare)
    if fault == "pass":
        path, peer_hash, schema = smoke._local_transfer_peer(layout, candidate, digest)
        assert path.parent == tmp_path / "packages/android-apk-peer"
        assert schema == 152 and peer_hash == hashlib.sha256(b"peer").hexdigest()
    else:
        with pytest.raises((ValueError, RuntimeError), match="signed candidate|transfer sources|original receipt|changed"):
            smoke._local_transfer_peer(layout, candidate, digest)
        assert len(calls) == int(fault == "replaced")


@pytest.mark.parametrize("universal", [False, True])
def test_signed_partial_transfer_uses_the_selected_apk_in_the_profile_verifier(monkeypatch, universal):
    from emule_workspace import android_apk_qualification as owner

    checked = []
    source = {"apk": {"sha256": "u"}, "standaloneApks": {"x86_64": {"sha256": "x"}}}
    digest = "u" if universal else "x"
    result = {
        "scope": "github-" + ("universal" if universal else "standalone") + "-upgrade-partial",
        "publishable": False, "peerManifestSha256": "peer", "androidApiLevel": 34,
        "sameUid": True, "sameBootstrapKey": True, "guestEgress": "non-loopback-ipv4-and-ipv6-blocked",
        "candidate": {"installedAbi": "x86_64", "apkSha256": digest, "foregroundService": True,
                      "authenticated": True, "gracefulStop": True}, "profileUpgrade": "proof",
    }
    monkeypatch.setattr(owner, "recheck_prepared_peer", lambda *args: checked.append(args))
    monkeypatch.setattr(owner, "validate_profile_upgrade", lambda *args: checked.append(args))

    def verify():
        smoke._require_transfer(result, source, "base", "path", "peer", 152, universal=universal)

    verify()
    assert checked[0] == ("path", "peer")
    assert checked[1] == ("proof", dict(source, apk={"sha256": digest}), "base", 152)
    assert source["apk"]["sha256"] == "u"
    for field, value in (("publishable", True), ("sameUid", False), ("guestEgress", None), ("peerManifestSha256", "new")):
        prior = result[field]
        result[field] = value
        with pytest.raises(RuntimeError, match="incomplete"):
            verify()
        result[field] = prior
    result["candidate"]["apkSha256"] = "x" if universal else "u"
    with pytest.raises(RuntimeError, match="incomplete"):
        verify()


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


@pytest.mark.parametrize("failure", [None, "keytool", "sign", "verify-signed"])
def test_fdroid_signing_preserves_input_and_observes_single_test_certificate(tmp_path, monkeypatch, failure):
    sdk = tmp_path / "sdk"
    tools = sdk / "build-tools" / smoke.tool_inputs()["assets"]["build-tools"]["version"]
    (tools / "lib").mkdir(parents=True)
    for tool in ("aapt2", "aapt2.exe", "lib/apksigner.jar", "zipalign", "zipalign.exe"):
        (tools / tool).touch()
    unsigned = tmp_path / "app.apk"
    unsigned.write_bytes(b"unsigned")
    calls, keys, unexpected = [], [], []
    sibling = tmp_path / "tmp" / "unrelated"
    sibling.parent.mkdir()
    sibling.write_bytes(b"keep")

    def run(args, **kwargs):
        calls.append(args)
        if args[0] == "keytool" or "sign" in args:
            assert kwargs["env"]["EMULEBB_APK_TEST_PASSWORD"] not in map(str, args)
        elif "EMULEBB_APK_TEST_PASSWORD" in kwargs["env"]:
            unexpected.append(args[0])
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
            if failure == "verify-signed":
                raise RuntimeError(failure)
            return SimpleNamespace(stdout="Signer #1 certificate SHA-256 digest: " + "a" * 64)
        if "sign" in args:
            target = args[args.index("--out") + 1]
            target.write_bytes(b"signed")
            key = args[args.index("--ks") + 1]
            assert [key] == keys and key.read_bytes() == b"synthetic"
            if failure == "sign":
                raise RuntimeError(failure)
        else:
            assert args[0] == "keytool" and "-genkeypair" in args
            key = args[args.index("-keystore") + 1]
            keys.append(key)
            key.write_bytes(b"synthetic")
            if failure == "keytool":
                raise RuntimeError(failure)

    monkeypatch.setattr(smoke.subprocess, "run", run)
    def sign():
        return smoke.sign_fdroid_test(SimpleNamespace(output_root=tmp_path), apk=unsigned, source_sha="c" * 40,
                                      version="0.1.2", version_code=1002, sdk_root=sdk)

    if failure:
        with pytest.raises(RuntimeError, match=failure):
            sign()
    else:
        receipt = sign()
    assert len(keys) == 1 and keys[0].parent.parent == sibling.parent
    assert not keys[0].parent.exists() and sibling.read_bytes() == b"keep"
    assert not unexpected
    assert unsigned.read_bytes() == b"unsigned"
    if failure:
        assert not (tmp_path / "packages").exists()
        return
    assert {item.name for item in receipt.parent.iterdir()} == {"arm64-test.apk", "test-signature.json"}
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
