"""Exercise retained signed packages on the existing private, read-only local emulator."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
from runpy import run_path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from .android_apk import APPLICATION_ID, TARGET_SDK, audit_badging, certificate_sha256
from .android_apk_qualification import profile_upgrade_baseline, stable_profile_baseline
from .android_debug_smoke import AVD, GUESTS, owned_emulator
from .android_inputs import tool_inputs
from .release import _sha256
from .release_support import _safe_path


def sign_fdroid_test(layout, *, apk: Path, source_sha: str, version: str, version_code: int,
                     sdk_root: Path | None = None) -> Path:
    """Sign a copy with a fresh disposable key. Never select a release or operator key."""
    output = layout.output_root.resolve()
    if (apk.is_symlink() or not apk.is_file() or not apk.resolve().is_relative_to(output)
            or not 0 < apk.stat().st_size <= 512 * 1024**2 or not re.fullmatch("[a-f0-9]{40}", source_sha)
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
            or type(version_code) is not int or not 0 < version_code <= 2_100_000_000):
        raise ValueError("Select an unsigned F-Droid APK below the output root and its stable source identity")
    sdk = sdk_root or output / "tools/android-windows-smoke"
    tools = sdk.resolve() / "build-tools" / tool_inputs()["assets"]["build-tools"]["version"]
    aapt = tools / ("aapt2.exe" if os.name == "nt" else "aapt2")
    jar = tools / "lib/apksigner.jar"
    align = tools / ("zipalign.exe" if os.name == "nt" else "zipalign")
    if not (aapt.is_file() and jar.is_file() and align.is_file()):
        raise ValueError(f"Select an SDK containing the pinned Android build tools in {tools}")
    apk = apk.resolve()
    original = _sha256(apk)
    # Only the two signing tools need a password. Never pass it to inspection tools.
    environment = {name: os.environ[name] for name in
                   ("PATH", "SYSTEMROOT", "TEMP", "TMP", "JAVA_HOME", "HOME", "USERPROFILE") if name in os.environ}
    scratch = _safe_path(output, output / "tmp")
    scratch.mkdir(exist_ok=True)
    with TemporaryDirectory(prefix="fdroid-smoke-", dir=scratch) as directory:
        work = Path(directory)
        key, signed = work / "one-use-test.p12", work / "arm64-test.apk"

        def run(*args, check=True, password=None):
            env = environment if password is None else {**environment, "EMULEBB_APK_TEST_PASSWORD": password}
            return subprocess.run(args, cwd=work, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  env=env, check=check)

        badging = run(aapt, "dump", "badging", apk).stdout
        audit_badging(badging, version=version, version_code=version_code, abis=("arm64-v8a",), min_sdk=28)
        if "application-debuggable" in badging:
            raise ValueError("F-Droid smoke requires an unsigned non-debug release APK")
        signer = ("java", "-jar", jar)
        verification = run(*signer, "verify", "--verbose", "--print-certs", apk, check=False)
        if verification.returncode != 1 or "DOES NOT VERIFY" not in verification.stderr + verification.stdout:
            raise ValueError("The F-Droid input must be unsigned")
        password = secrets.token_hex(32)
        run("keytool", "-genkeypair", "-alias", "smoke", "-storetype", "PKCS12", "-keystore", key,
            "-storepass:env", "EMULEBB_APK_TEST_PASSWORD", "-keyalg", "RSA", "-keysize", "2048",
            "-dname", "CN=eMuleBB disposable emulator test", "-validity", "7", "-noprompt", password=password)
        run(*signer, "sign", "--ks", key, "--ks-key-alias", "smoke", "--ks-pass", "env:EMULEBB_APK_TEST_PASSWORD",
            "--alignment-preserved", "true", "--v1-signing-enabled", "false",
            "--v4-signing-enabled", "false", "--out", signed, apk, password=password)
        certificate = certificate_sha256(run(*signer, "verify", "--verbose", "--print-certs", signed).stdout)
        run(align, "-c", "-P", "16", "4", signed)
        if _sha256(apk) != original:
            raise RuntimeError("Unsigned F-Droid input changed while signing its emulator copy")
        # Keep only the verified test APK and its receipt. The key and partial
        # outputs are confined to the temporary directory even when a tool fails.
        root = _safe_path(output, output / "packages/android-fdroid-test" / uuid4().hex)
        root.mkdir(mode=0o700, parents=True)
        signed = signed.replace(root / signed.name)
    receipt = root / "test-signature.json"
    evidence = {"schema": "emulebb.android.fdroid-test-apk/1", "status": "passed", "publishable": False,
                "debug": False, "applicationId": APPLICATION_ID, "minSdk": 28, "targetSdk": TARGET_SDK,
                "abis": ["arm64-v8a"], "versionCode": version_code, "unsignedSha256": original,
                "signerSha256": certificate, "buildIdentity": {"channel": "stable", "version": version,
                "sourceRevision": source_sha}, "apk": {"path": signed.name, "sizeBytes": signed.stat().st_size,
                "sha256": _sha256(signed)}}
    receipt.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    return receipt


def _guest_home(output: Path, image: str) -> Path:
    """Use a reviewed Google APIs image with the existing local emulator binary."""
    import stat
    from zipfile import ZipFile

    from .android_inputs import emulator_inputs, emulator_subset
    from .android_install import emulator_layout
    from .python_runtime import download_verified

    if image not in {"apk30", "apk34", "apk37"}:
        raise ValueError("Select a supported translation guest")
    inputs = emulator_subset(emulator_inputs(), (image,))
    role = "system-image-" + image
    asset = inputs["assets"][role]
    # AVD target and ZIP version retain the pinned minor release. ADB
    # reports the API level as a whole number on the 16 KiB system image.
    sdk_version = asset["version"].split("-")[0]
    api = int(sdk_version.split(".")[0])
    if api != int(image.removeprefix("apk")):
        raise RuntimeError("Inconsistent API in pinned emulator image")
    digest = asset["sha256"]
    from .pinned_cache import input_directory
    inputs_root = input_directory(output)
    cache = _safe_path(inputs_root, inputs_root / "android-emulator-inputs" / digest / asset["url"].rsplit("/", 1)[1])
    download_verified(asset["url"], cache, digest)
    root = _safe_path(output, output / "tools/android-signed-guests" / digest[:24])
    home = root / "user"
    directory = root / emulator_layout(inputs)[role][1]
    avd = home / "avd" / f"{AVD}.avd"
    locator = avd.with_suffix(".ini")
    if not root.exists():
        root.mkdir(parents=True)
        directory.parent.mkdir(parents=True)
        with ZipFile(cache) as archive:
            for item in archive.infolist():
                name = item.filename
                if (not name.startswith("x86_64/") or ".." in name.split("/") or "\\" in name
                        or ":" in name or stat.S_ISLNK(item.external_attr >> 16)):
                    raise RuntimeError("Unexpected emulator image archive layout")
            archive.extractall(directory.parent)
        avd.mkdir(parents=True)
        config = {"AvdId": AVD, "avd.ini.encoding": "UTF-8", "abi.type": "x86_64", "hw.cpu.arch": "x86_64",
                  "hw.lcd.width": "1080", "hw.lcd.height": "1920", "hw.lcd.density": "420", "hw.gpu.enabled": "yes",
                  "tag.id": "google_apis_ps16k" if image == "apk37" else "google_apis",
                  "image.sysdir.1": directory.as_posix() + "/", "disk.dataPartition.size": "8G"}
        (avd / "config.ini").write_text("".join(f"{key}={value}\n" for key, value in config.items()), encoding="utf-8")
        locator.write_text(f"path={avd}\ntarget=android-{sdk_version}\n", encoding="utf-8")
    if not locator.is_file() or not (directory / "system.img").is_file():
        raise RuntimeError(f"Incomplete {image} system image below the output root")
    return home


def _local_transfer_peer(layout, candidate: dict, manifest_hash: str) -> tuple[Path, str, int]:
    """Use the APK producer's exact five sources, independently of this local test adapter."""
    from . import android_package, release
    from .android_apk_qualification import _target_profile_schema, prepare_peer
    from .image_security import _material_commits

    output = layout.output_root.resolve()
    rust = layout.emulebb_rust_repo_root
    identity = candidate["buildIdentity"]
    if (release._emulebb_rust_artifact_origin()["origin"] != "local-development"
            or candidate.get("origin") != "local-development" or candidate.get("sourceDirty") is not False
            or "workflow" not in candidate or candidate["workflow"] is not None
            or identity["channel"] != "stable" or not re.fullmatch(r"[0-9a-f]{64}", manifest_hash)):
        raise ValueError("An installed transfer requires an exact local signed candidate and peer digest")
    version, source = identity["version"], identity["sourceRevision"]
    android_package.identity(version, "stable", source)
    materials = _material_commits(candidate["source"])
    current = _material_commits(release._emulebb_rust_package_provenance(layout, rust)["source"])
    if (materials["emulebbRust"] != source
            or any(current[name] != rev for name, rev in materials.items() if name != "emulebbBuild")):
        raise RuntimeError("Android transfer sources differ from the selected APK")
    names = android_package.names(version, "x86_64")
    artifacts = output / "packages/rust-android" / version / "x86_64"
    destination = output / "packages/android-apk-peer" / uuid4().hex
    manifest = artifacts / names["manifest"]
    if (artifacts.resolve() != artifacts or destination.resolve() != destination
            or any((artifacts / names[key]).is_symlink() or not (artifacts / names[key]).is_file()
                   for key in ("archive", "manifest", "sbom"))
            or not 0 < manifest.stat().st_size <= 1024**2 or _sha256(manifest) != manifest_hash):
        raise RuntimeError("Require the retained local native package with its original receipt")
    peer = prepare_peer(layout, artifacts=artifacts, abi="x86_64", version=version, source_sha=source,
                        peer_build_ref=materials["emulebbBuild"], local_materials=materials,
                        local_directory=destination, channel="stable")
    if _sha256(manifest) != manifest_hash:
        raise RuntimeError("Android native package changed during local admission")
    return peer, _sha256(peer / "manifest.json"), _target_profile_schema(rust)


def _require_transfer(result, source, baseline, peer, digest, target_schema, *, universal):
    """Bind the result to the selected installed APK, peer and baseline."""
    from .android_apk_qualification import recheck_prepared_peer, validate_profile_upgrade

    recheck_prepared_peer(peer, digest)
    selected = source["apk"] if universal else source["standaloneApks"]["x86_64"]
    expected = "github-universal-upgrade-partial" if universal else "github-standalone-upgrade-partial"
    installed = result.get("candidate", {})
    if (result.get("publishable") is not False or result.get("scope") != expected
            or result.get("peerManifestSha256") != digest or result.get("sameUid") is not True
            or result.get("sameBootstrapKey") is not True or result.get("androidApiLevel") != 34
            or result.get("guestEgress") != "non-loopback-ipv4-and-ipv6-blocked"
            or installed.get("installedAbi") != "x86_64" or installed.get("apkSha256") != selected["sha256"]
            or not all(installed.get(name) is True for name in ("foregroundService", "authenticated", "gracefulStop"))):
        raise RuntimeError("Signed emulator transfer evidence is incomplete")
    validate_profile_upgrade(result.get("profileUpgrade"), {**source, "apk": selected}, baseline, target_schema)


def boot_and_smoke(layout, *, manifest: Path, manifest_sha256: str, source_sha: str, expected_cert_sha256: str,
                   abi: str, image: str = "apk37", sdk_root: Path | None = None, user_home: Path | None = None,
                   avd: str | None = None, stable_baseline: Path | None = None, baseline_payload: Path | None = None,
                   fdroid: bool = False, capture_webui: bool = False, baseline_abi: str = "matching",
                   universal_api28: bool = False, route_recovery: bool = False,
                   partial_peer_manifest_sha256: str | None = None) -> Path:
    """Keep the local same-UID upgrade and the separate F-Droid test install out of release qualification."""
    output, harness = layout.output_root.resolve(), layout.tests_repo_root.resolve()
    if (image not in {"min", "apk30", "apk34", "apk37"} or abi not in {"arm64-v8a", "armeabi-v7a", "x86_64"}
            or baseline_abi not in {"matching", "guest-default", "reselect"}
            or baseline_abi == "reselect" and abi == "x86_64"
            or fdroid and (abi != "arm64-v8a" or stable_baseline is not None or baseline_payload is not None
                           or baseline_abi != "matching" or universal_api28)
            or not fdroid and stable_baseline is None):
        raise ValueError("Select either a signed GitHub upgrade or a fresh ARM64 F-Droid test install")
    if partial_peer_manifest_sha256 is not None and (
            fdroid or route_recovery or capture_webui or abi != "x86_64"
            or image != "apk34" or baseline_abi != "matching"):
        raise ValueError("Partial transfer requires a separate signed API 34 x86_64 upgrade")
    if (manifest.is_symlink() or not manifest.is_file() or not manifest.resolve().is_relative_to(output)
            or not 0 < manifest.stat().st_size <= 65536
            or not re.fullmatch("[a-f0-9]{40}", source_sha) or not re.fullmatch("[a-f0-9]{64}", expected_cert_sha256)):
        raise ValueError("Select a retained manifest, trusted source and certificate")
    manifest = manifest.resolve()
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest_sha256:
        raise ValueError("Signed smoke manifest differs from the supplied SHA-256")
    value = json.loads(raw)
    identity = value["buildIdentity"]
    if (value.get("status") != "passed" or value["signerSha256"] != expected_cert_sha256
            or identity["sourceRevision"] != source_sha
            or value["debug"] is not False or value["minSdk"] != 28 or value["applicationId"] != APPLICATION_ID):
        raise ValueError("Signed smoke manifest differs from the requested build")
    pinned = layout.emulebb_rust_repo_root.resolve() / "tools/stable-profile-baseline.json"
    selection = []
    if fdroid:
        if (value["schema"] != "emulebb.android.fdroid-test-apk/1"
                or expected_cert_sha256 == json.loads(pinned.read_text(encoding="utf-8"))["android"]["signerSha256"]):
            raise ValueError("F-Droid smoke requires a distinct disposable test certificate")
        selection.append("--fdroid")
    else:
        if stable_baseline.is_symlink() or stable_baseline.resolve() != pinned:
            raise ValueError("Select the current Rust checkout's coordinated stable profile baseline")
        pins = stable_profile_baseline(pinned, identity["version"].split("-")[0], expected_cert_sha256)
        if value["versionCode"] <= pins["versionCode"]:
            raise ValueError("The candidate must upgrade the published version code")
        prior = profile_upgrade_baseline(output, expected_cert_sha256, pins, payload=baseline_payload)
        selection.extend(["--baseline", str((prior["payload"] / prior["manifestName"]).resolve()),
                          "--baseline-manifest-sha256", prior["manifestSha256"],
                          "--baseline-source-sha", prior["sourceSha"]])
        selection.extend(["--baseline-abi", baseline_abi])
        if universal_api28:
            selection.append("--universal-api28")
    if partial_peer_manifest_sha256 is not None:
        peer, digest, target_schema = _local_transfer_peer(layout, value, partial_peer_manifest_sha256)
        selection.extend(["--partial-peer", str(peer), "--partial-peer-sha256", digest,
                          "--previous-schema", str(prior["schema"]), "--current-schema", str(target_schema)])
    if capture_webui:
        selection.append("--capture-webui")
    if route_recovery:
        selection.append("--route-recovery")
    sdk = (sdk_root or output / "tools/android-windows-smoke").resolve()
    if user_home is None and avd is None and image in {"apk30", "apk34", "apk37"}:
        user_home = _guest_home(output, image)
    home = (user_home or (output / "tools/android-api28-storage-probe/user" if image == "min" else sdk / "user")).resolve()
    expected_api, expected_page_size = (34, 4096) if image == "apk34" else GUESTS[image]
    auxv = (run_path(str(harness / "emule_test_harness/android_guest_properties.py"))["page_size_from_auxv"]
            if expected_api < 31 else None)
    report = output / "reports/android-signed-apk-smoke" / uuid4().hex / "smoke.json"
    with owned_emulator(output=output, sdk=sdk, user_home=home, avd_home=home / "avd", directory=report.parent,
                        avd=avd or ("phase2-api28-x64" if image == "min" else AVD), expected_api=expected_api,
                        expected_page_size=expected_page_size, parse_auxv=auxv) as session:
        with (report.parent / "emulator.json").open("x", encoding="utf-8") as stream:
            json.dump(session.guest_facts, stream, indent=2)
        command = [sys.executable, "-B", str(harness / "scripts/smoke-android-signed-apk.py"),
                   "--adb", str(session.adb), "--serial", session.serial, "--server-port", str(session.server_port),
                   "--expected-api", str(expected_api), "--abi", abi, "--manifest", str(manifest),
                   "--manifest-sha256", manifest_sha256, "--source-sha", source_sha,
                   "--expected-cert-sha256", expected_cert_sha256, "--report", str(report), *selection]
        outcome = subprocess.run(command, env=session.environment)
        result = json.loads(report.read_bytes()) if report.is_file() and not outcome.returncode else {}
        recovery = result.get("candidate", {}).get("routeRecovery", {})
        if result.get("status") != "passed" or (route_recovery and recovery.get("phase") != "complete"):
            raise RuntimeError(f"Signed emulator smoke failed. Inspect the local evidence in {report.parent}")
        if partial_peer_manifest_sha256 is not None:
            if (_sha256(manifest) != manifest_sha256 or result.get("manifestSha256") != manifest_sha256
                    or result.get("baselineManifestSha256") != prior["manifestSha256"]):
                raise RuntimeError("Signed installation receipts changed during transfer")
            _require_transfer(result, value, prior, peer, digest, target_schema, universal=universal_api28)
    return report
