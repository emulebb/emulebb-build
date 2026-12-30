"""APK production must isolate signing secrets and preserve daemon build defaults."""
import hashlib
import os
import inspect
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import zipfile

import pytest

from emule_workspace import android_apk as apk, android_apk_variants as variants
from emule_workspace.android_validation import AndroidSourcePaths, compiler_environment


def _gradle_http_failure(status=429, repository="repo.maven.apache.org", method="GET"):
    return (f"    > Could not {method} 'https://{repository}/maven2/sample/1/sample.pom'.\n"
            f"       > Received status code {status} from server: Example\n")


@pytest.mark.parametrize("wrapped", [False, True])
def test_kotlin_preflight_retries_only_failed_attempts_and_retains_each_log(tmp_path, monkeypatch, wrapped):
    sleeps = []
    monkeypatch.setattr(apk.time, "sleep", sleeps.append)
    labels = []
    first = _gradle_http_failure(repository="plugins.gradle.org")
    second = _gradle_http_failure(503, "dl.google.com", "HEAD")

    def run(label, use_mirror):
        assert not use_mirror
        labels.append(label)
        failures = [first, second]
        if len(labels) > len(failures):
            (tmp_path / f"{label}.log").write_text("BUILD SUCCESSFUL", encoding="utf-8")
            return
        (tmp_path / f"{label}.log").write_text(failures[len(labels) - 1], encoding="utf-8")
        failure = subprocess.CalledProcessError(1, ["gradle"])
        if wrapped:
            raise RuntimeError("Linux container check failed") from failure
        raise failure

    assert not apk.run_verified_gradle(tmp_path, "kotlin-preflight", run, use_mirror=False)

    assert labels == ["kotlin-preflight", "kotlin-preflight-attempt-2", "kotlin-preflight-attempt-3"]
    assert sleeps == [15, 45]
    assert [(tmp_path / f"{label}.log").read_text(encoding="utf-8") for label in labels] == [
        first, second, "BUILD SUCCESSFUL",
    ]


@pytest.mark.parametrize("output,attempts", [
    (_gradle_http_failure(502), 3),
    (_gradle_http_failure(504), 3),
    (_gradle_http_failure(401), 1),
    (_gradle_http_failure(404), 1),
    (_gradle_http_failure(repository="not-maven.example"), 1),
    ("e: Compiler error\n" + _gradle_http_failure(), 1),
    ("Dependency verification failed\n" + _gradle_http_failure(), 1),
    (_gradle_http_failure() + _gradle_http_failure(403), 1),
    ("Signing failed\n" + _gradle_http_failure(), 1),
    ("Received status code 429 from server: Example\n", 1),
])
def test_kotlin_preflight_stops_on_permanent_failures_or_exhaustion(tmp_path, monkeypatch, output, attempts):
    sleeps = []
    monkeypatch.setattr(apk.time, "sleep", sleeps.append)
    labels = []

    def run(label, use_mirror):
        assert not use_mirror
        labels.append(label)
        (tmp_path / f"{label}.log").write_text(output, encoding="utf-8")
        raise subprocess.CalledProcessError(1, ["gradle"])

    with pytest.raises(subprocess.CalledProcessError):
        apk.run_verified_gradle(tmp_path, "kotlin-preflight", run, use_mirror=False)

    assert len(labels) == attempts
    assert sleeps == [15, 45][:attempts - 1]


def test_maven_central_429_switches_once_then_retries_on_the_mirror(tmp_path, monkeypatch):
    sleeps, invocations = [], []
    monkeypatch.setattr(apk.time, "sleep", sleeps.append)

    def run(label, use_mirror):
        invocations.append((label, use_mirror))
        if len(invocations) == 1:
            output = _gradle_http_failure(method="HEAD")
        elif len(invocations) == 2:
            output = _gradle_http_failure(503, apk.MAVEN_MIRROR)
        else:
            return
        (tmp_path / f"{label}.log").write_text(output, encoding="utf-8")
        raise subprocess.CalledProcessError(1, ["gradle"])

    assert apk.run_verified_gradle(tmp_path, "kotlin-preflight", run, use_mirror=False)
    assert invocations == [("kotlin-preflight", False), ("kotlin-preflight-attempt-2", True),
                           ("kotlin-preflight-attempt-3", True)]
    assert sleeps == [15]


def test_readonly_apk_container_selects_installed_rust_toolchain_explicitly():
    # The source toolchain file otherwise asks rustup to synchronize into the
    # immutable image's /usr/local/rustup before Cargo can execute at all.
    assert '"RUSTUP_TOOLCHAIN": "1.101.0"' in inspect.getsource(apk.package_apk)


@pytest.mark.parametrize("version", ["9.5.1", "9.2.0"])
def test_tools_probe_uses_the_source_owned_gradle_plugin_pin(tmp_path, version):
    project = tmp_path / "android"
    project.mkdir()
    (project / "build.gradle.kts").write_text(f'plugins {{ id("com.android.application") version "{version}" apply false }}')
    assert apk.gradle_plugin_version(tmp_path) == version


@pytest.mark.parametrize("version", ["9.+", "latest.release", "9.5.1-alpha01"])
def test_tools_probe_rejects_floating_or_prerelease_plugin_pins(tmp_path, version):
    project = tmp_path / "android"
    project.mkdir()
    (project / "build.gradle.kts").write_text(f'plugins {{ id("com.android.application") version "{version}" apply false }}')
    with pytest.raises(RuntimeError, match="pin"):
        apk.gradle_plugin_version(tmp_path)


def test_plugin_resolution_has_no_elapsed_time_limit(tmp_path, monkeypatch):
    from contextlib import nullcontext

    monkeypatch.setattr(apk, "prepare_toolchain", lambda *args, **kwargs: None)
    monkeypatch.setattr(apk, "gradle_plugin_version", lambda _rust: "1.0")
    monkeypatch.setattr(apk, "LinuxDocker", lambda _distro: nullcontext(SimpleNamespace(path=str)))
    monkeypatch.setattr(apk, "_builder_user", lambda _docker: "1000:1000")

    def execute(_docker, arguments, log, *, timeout):
        assert timeout is None and arguments[-1] == "help"
        log.write_text("plugin resolved")

    monkeypatch.setattr(apk, "run_owned_container", execute)
    layout = SimpleNamespace(output_root=tmp_path, emulebb_rust_repo_root=tmp_path)
    assert apk.probe_gradle(layout).read_text() == "plugin resolved"


def test_gradle_apk_command_uses_explicit_linux_buildserver_paths():
    command = apk.gradle_apk_command(
        "assembleRelease", gradle_executable="/srv/tools/gradle/bin/gradle",
        project_dir="/srv/fdroid/source/android", project_cache_dir="/srv/fdroid/cache/gradle project",
        build_root="/srv/fdroid/output/build", native_dir="/srv/fdroid/output/jni",
        webui_dir="/srv/fdroid/output/webui", notices_dir="/srv/fdroid/output/notices",
        runtime_inventory_dir="/srv/fdroid/output/runtime", release_version="0.1.0", version_code=123,
        universal_api28=True, reproducibility_input=True,
    )
    assert command == [
        "/srv/tools/gradle/bin/gradle", "--no-daemon", "--console=plain",
        "--project-dir", "/srv/fdroid/source/android",
        "--project-cache-dir", "/srv/fdroid/cache/gradle project",
        "--dependency-verification", "strict", "--no-build-cache",
        "-PandroidBuildRoot=/srv/fdroid/output/build",
        "-PemulebbNativeDir=/srv/fdroid/output/jni",
        "-PemulebbWebuiDir=/srv/fdroid/output/webui",
        "-PemulebbNoticesDir=/srv/fdroid/output/notices",
        "-PemulebbRuntimeInventoryDir=/srv/fdroid/output/runtime",
        "-PemulebbRuntimeVariant=release",
        "-PemulebbUniversalApi28=true", "-PemulebbVersionName=0.1.0", "-PemulebbVersionCode=123",
        ":app:assembleRelease",
    ]


def test_gradle_apk_output_resolves_the_standard_release_and_debug_artifacts(tmp_path):
    assert apk.gradle_apk_output(tmp_path) == tmp_path / "app/outputs/apk/release/app-release-unsigned.apk"
    assert apk.gradle_apk_output(tmp_path, debug=True) == tmp_path / "app/outputs/apk/debug/app-debug.apk"


@pytest.mark.parametrize("missing_export", [False, True])
def test_apk_assembly_audits_each_jni_library_before_gradle(tmp_path, monkeypatch, missing_export):
    target, native, notices, build = (tmp_path / name for name in ("target", "native", "notices", "build"))
    native.mkdir()
    notices.mkdir()
    runtime, notice = tmp_path / "libc++_shared.so", tmp_path / "NOTICE.toolchain"
    runtime.write_bytes(b"C++ runtime")
    notice.write_bytes(b"runtime notice")
    abis = ("arm64-v8a", "x86_64", "armeabi-v7a")
    triples = ("aarch64-linux-android", "x86_64-linux-android", "armv7-linux-androideabi")
    audit = {"sharedLibrary": True}
    events = []
    report = {}

    def binary(abi):
        return target / triples[abis.index(abi)] / "release/libemulebb_android.so"

    def elf(path, abi, *, shared_library):
        events.append((abi, "elf"))
        assert path == binary(abi) and shared_library
        return audit

    def run(label, argv, *, environment=None, capture=False, timeout=3600):
        abi, stage = label.split("-jni", 1)
        triple = triples[abis.index(abi)]
        if stage == "":
            assert timeout is None
            events.append((abi, "cargo"))
            assert argv == ["cargo", "build", "--locked", "--offline", "--release",
                            "--manifest-path", "/srv/fdroid/source/Cargo.toml",
                            "--target", triple, "-p", "emulebb-android"]
            linker = environment["CARGO_TARGET_" + triple.upper().replace("-", "_") + "_LINKER"]
            assert linker.startswith("/srv/fdroid/ndk/") and linker.endswith("28-clang")
            flags = environment["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
            assert "--remap-path-prefix=/srv/fdroid/source=/source" in flags
            assert not capture
            library = binary(abi)
            library.parent.mkdir(parents=True)
            library.write_bytes(abi.encode())
            return ""
        events.append((abi, "exports"))
        assert environment is None and capture and timeout == 3600
        assert argv == ["/srv/fdroid/ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf",
                        "--dyn-syms", "--wide", f"/build/target/{triple}/release/libemulebb_android.so"]
        return "" if missing_export and abi == abis[-1] else (
            "Java_org_emulebb_android_NativeBridge_request__Ljava_lang_String_2"
        )

    def runtime_audit(abi, path):
        events.append((abi, "runtime"))
        assert path == binary(abi)
        return {"bundled": [{"path": runtime.name, "name": runtime.name, "licensePath": notice.name}]}

    expected_apk = build / "app/outputs/apk/release/app-release-unsigned.apk"

    def gradle(task, label):
        events.append((task, label))
        assert list(report) == list(abis)
        assert all((native / abi / binary(abi).name).read_bytes() == abi.encode() for abi in abis)
        assert all((native / abi / runtime.name).read_bytes() == runtime.read_bytes() for abi in abis)
        assert (notices / "Android-NDK-NOTICE").read_bytes() == notice.read_bytes()
        expected_apk.parent.mkdir(parents=True)
        expected_apk.write_bytes(b"unsigned APK")

    monkeypatch.setattr(apk, "audit_android_elf", elf)
    options = dict(min_sdk=28, manifest_path="/srv/fdroid/source/Cargo.toml", target_dir=target,
                   native_dir=native, notices_dir=notices, build_root=build, output_root=tmp_path,
                   native_report=report, run=run, gradle=gradle, audit_runtime=runtime_audit,
                   execution_path=lambda path: "/build/" + path.relative_to(tmp_path).as_posix(),
                   ndk_root="/srv/fdroid/ndk", source_paths=AndroidSourcePaths(
                       "/srv/fdroid/source", "/srv/fdroid/mini", "/srv/fdroid/pcp",
                       "/srv/fdroid/cargo-home", "/build/target",
                   ))
    expected = [(abi, stage) for abi in abis for stage in ("cargo", "elf", "exports", "runtime")]
    if missing_export:
        with pytest.raises(RuntimeError, match="does not export its application bridge"):
            apk.assemble_apk(abis, **options)
        assert events == expected[:-1] and list(report) == list(abis[:-1])
        assert not expected_apk.exists()
    else:
        result = apk.assemble_apk(abis, **options)
        assert events == [*expected, ("assembleRelease", "gradle")]
        assert result == expected_apk and result.read_bytes() == b"unsigned APK"
        assert all(report[abi]["sha256"] == hashlib.sha256(abi.encode()).hexdigest() for abi in abis)


def test_apk_api_floor_does_not_change_cli_compilation():
    for abi in ("arm64-v8a", "x86_64"):
        assert any("android28-clang" in value for value in compiler_environment(abi).values())
        assert any("android31-clang" in value for value in compiler_environment(abi, min_api=31).values())
    with pytest.raises(ValueError):
        compiler_environment("arm64-v8a", min_api=1)


def test_public_apk_names_cannot_escape_output():
    assert apk.public_names("0.1.0-beta.2.nightly.20261113.gabcdef0")["apk"].endswith("android-universal.apk")
    assert apk.standalone_names("0.1.2") == {
        abi: f"emulebb-rust-v0.1.2-android-{abi}.apk" for abi in ("arm64-v8a", "armeabi-v7a", "x86_64")}
    for value in ("../payload", "version/other", ""):
        for names in (apk.public_names, apk.standalone_names):
            with pytest.raises(ValueError):
                names(value)


def test_x86_diagnostic_apk_and_sidecars_use_explicit_basename():
    version = "0.1.0-beta.2.nightly.20261113.gabcdef0"
    stem = f"emulebb-rust-v{version}-android-x86-debug"
    assert apk._apk_names(version, x86_diagnostic=True) == {
        "apk": stem + ".apk", "manifest": stem + ".apk.manifest.json",
        "sbom": stem + ".sbom.spdx.json", "proof": stem + "-apk-lifecycle.json",
    }
    assert apk._apk_names(version, x86_diagnostic=False) == apk.public_names(version)


@pytest.mark.parametrize("change", [None, "name", "versionName", "versionCode", "minSdkVersion", "native-code"])
def test_packaged_manifest_is_verified_against_release(change):
    text = ("package: name='org.emulebb.android' versionName='0.1.0' versionCode='1'\n"
            "minSdkVersion:'31'\ntargetSdkVersion:'37'\nnative-code: 'arm64-v8a' 'x86_64'\n")
    if change is None:
        apk.audit_badging(text, version="0.1.0", version_code=1)
    else:
        altered = text.replace(change, "unrecognized-field", 1)
        with pytest.raises(RuntimeError):
            apk.audit_badging(altered, version="0.1.0", version_code=1)


def test_pinned_aapt2_badging_uses_explicit_min_sdk_version_field():
    version = "0.1.0-beta.2.nightly.20261113.g09bbc2d1"
    text = ("package: name='org.emulebb.android' versionCode='1' "
        f"versionName='{version}' platformBuildVersionName='17' platformBuildVersionCode='37' "
        "compileSdkVersion='37' compileSdkVersionCodename='17'\n"
        "minSdkVersion:'31'\ntargetSdkVersion:'37'\n"
        "uses-permission: name='android.permission.FOREGROUND_SERVICE_SPECIAL_USE'\n"
        "application-label:'eMuleBB'\napplication: label='eMuleBB' icon=''\n"
        "launchable-activity: name='org.emulebb.android.MainActivity'  label='' icon=''\n"
        "native-code: 'arm64-v8a' 'x86_64'\n")
    apk.audit_badging(text, version=version, version_code=1)
    with pytest.raises(RuntimeError, match="SDK bounds"):
        apk.audit_badging(text.replace("minSdkVersion", "sdkVersion"), version=version, version_code=1)
    with pytest.raises(RuntimeError, match="SDK bounds"):
        apk.audit_badging(text + "minSdkVersion:'31'\n", version=version, version_code=1)


def test_api28_armv7_badging_requires_explicit_development_bounds():
    text = ("package: name='org.emulebb.android' versionName='0.1.0' versionCode='1'\n"
            "minSdkVersion:'28'\ntargetSdkVersion:'37'\nnative-code: 'armeabi-v7a'\n")
    apk.audit_badging(text, version="0.1.0", version_code=1, abis=("armeabi-v7a",), min_sdk=28)
    with pytest.raises(RuntimeError, match="SDK bounds"):
        apk.audit_badging(text, version="0.1.0", version_code=1)
    with pytest.raises(RuntimeError, match="native ABIs"):
        apk.audit_badging(text, version="0.1.0", version_code=1, min_sdk=28)


def test_api28_development_mode_cannot_produce_a_release():
    with pytest.raises(ValueError, match="requires a debug APK"):
        apk.package_apk(SimpleNamespace(), release_version="0.1.0-beta.2.nightly.20261113.gaaaaaaa",
                        channel="nightly", expected_source_sha="a" * 40, version_code=1, tv_development=True)


@pytest.mark.parametrize("flags", [{}, {"universal_api28": True, "debug": True},
                                    {"universal_api28": True, "reproducibility_input": True}])
def test_stable_requires_the_production_universal_apk(flags):
    with pytest.raises(ValueError, match="signed universal API 28 APK"):
        apk.package_apk(SimpleNamespace(), release_version="1.0.0", channel="stable",
                        expected_source_sha="a" * 40, version_code=1, **flags)


def test_missing_release_signing_fails_before_build(monkeypatch):
    for name in apk.SIGNING_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(apk, "prepare_toolchain", lambda *_args, **_kwargs: pytest.fail("must not build"))
    with pytest.raises(RuntimeError, match="four"):
        apk.package_apk(SimpleNamespace(), release_version="0.1.0-beta.2.nightly.20261113.g" + "a" * 7,
                        channel="nightly", expected_source_sha="a" * 40, version_code=1)


@pytest.mark.parametrize("expected", [None, "", "A" * 64, "a" * 63])
def test_production_requires_independently_supplied_signer_authority(tmp_path, monkeypatch, expected):
    _signing(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="expected certificate"):
        apk.package_apk(SimpleNamespace(), release_version="0.1.0-beta.2.nightly.20261113.gaaaaaaa",
            channel="nightly", expected_source_sha="a" * 40, version_code=1, expected_cert_sha256=expected)


@pytest.mark.parametrize("text", ["V2 Signer: certificate SHA-256 digest: " + "A" * 64,
    "Signer #1 certificate SHA-256 digest: " + "A" * 64,
    "V2 Signer: certificate SHA-256 digest: " + "a" * 64 + "\nV3 Signer: certificate SHA-256 digest: " + "a" * 64])
def test_pinned_apksigner_formats_identify_one_certificate_across_schemes(text):
    assert apk.certificate_sha256(text) == "a" * 64


@pytest.mark.parametrize("scheme", ["V3.0", "V3.1", "V3.2"])
def test_pinned_verbose_production_signer_output_uses_certificate_and_single_signer_count(scheme):
    text = ("Verifies\n"
        "Verified using v1 scheme (JAR signing): false\n"
        "Verified using v2 scheme (APK Signature Scheme v2): false\n"
        "Verified using v3 scheme (APK Signature Scheme v3): true\n"
        "Verified using v3.1 scheme (APK Signature Scheme v3.1): false\n"
        "Verified using v3.2 scheme (APK Signature Scheme v3.2): false\n"
        "Verified using v4 scheme (APK Signature Scheme v4): false\n"
        "Verified for SourceStamp: false\n"
        "Number of signers: 1\n"
        f"{scheme} Signer: certificate DN: CN=eMuleBB\n"
        f"{scheme} Signer: certificate SHA-256 digest: " + "a" * 64 + "\n"
        f"{scheme} Signer: key algorithm: RSA\n"
        f"{scheme} Signer: key size (bits): 4096\n"
        f"{scheme} Signer: public key SHA-256 digest: " + "b" * 64 + "\n")
    assert apk.certificate_sha256(text) == "a" * 64


@pytest.mark.parametrize("count", ["0", "2", "01", "1\nNumber of signers: 1"])
def test_verbose_signer_count_must_identify_exactly_one_signer(count):
    text = "Number of signers: " + count + "\nV3.0 Signer: certificate SHA-256 digest: " + "a" * 64
    with pytest.raises(RuntimeError, match="exactly one signer"):
        apk.certificate_sha256(text)


@pytest.mark.parametrize("text", ["a" * 64,
    "prefix V2 Signer: certificate SHA-256 digest: " + "a" * 64,
    "Signer #2 certificate SHA-256 digest: " + "a" * 64,
    "V2 Signer: certificate SHA-256 digest: " + "a" * 64 + "suffix",
    "V2 Signer: certificate SHA-256 digest: " + "a" * 64 + "\nV3 Signer: certificate SHA-256 digest: " + "b" * 64,
    ("V2 Signer: certificate SHA-256 digest: " + "a" * 64 + "\n") * 2])
def test_ambiguous_multiple_or_unanchored_signer_evidence_is_rejected(text):
    with pytest.raises(RuntimeError, match="exactly one signer"):
        apk.certificate_sha256(text)


@pytest.mark.parametrize("debug,retained,author", [(False, False, True), (True, True, False)])
def test_authoring_and_retained_signing_modes_cannot_be_mixed(debug, retained, author):
    with pytest.raises(ValueError):
        apk.package_apk(SimpleNamespace(), release_version="0.1.0-beta.2.nightly.20261113.gaaaaaaa",
            channel="nightly", expected_source_sha="a" * 40, version_code=1, debug=debug,
            retained_signing=retained, author_gradle_verification=author)


@pytest.mark.parametrize("debug,tv", [(False, False), (True, True)])
def test_x86_diagnostic_requires_its_own_debug_mode(debug, tv):
    with pytest.raises(ValueError):
        apk.package_apk(SimpleNamespace(), release_version="0.1.0-beta.2.nightly.20261113.gaaaaaaa",
                        channel="nightly", expected_source_sha="a" * 40, version_code=1, debug=debug,
                        tv_development=tv, debug_abi="x86")


def test_retained_passwords_are_scoped_to_signer_child(tmp_path, monkeypatch):
    scratch = _signing(tmp_path, monkeypatch)
    selected = {name: os.environ[name] for name in apk.SIGNING_ENV}
    selected[apk.SIGNING_ENV[2]] = "synthetic-retained-password"
    selected[apk.SIGNING_ENV[3]] = "synthetic-retained-password"
    def run(_docker, arguments, _log, **kwargs):
        if "sign" in arguments:
            assert kwargs["environment"][apk.SIGNING_ENV[2]] == "synthetic-retained-password"
            assert "synthetic-retained-password" not in " ".join(arguments)
        return "Signer #1 certificate SHA-256 digest: " + "a" * 64
    monkeypatch.setattr(apk, "run_owned_container", run)
    apk._sign(SimpleNamespace(path=str), base=[], image="reviewed", scratch=scratch, output=tmp_path,
        unsigned=tmp_path / "unsigned.apk", signed=tmp_path / "signed.apk", report_root=tmp_path, signing=selected)
    assert os.environ[apk.SIGNING_ENV[2]] == "synthetic-store-secret"


def _signing(tmp_path, monkeypatch):
    key = tmp_path / "operator.keystore"
    key.write_bytes(b"synthetic-keystore")
    for name, value in zip(apk.SIGNING_ENV, (str(key), "release", "synthetic-store-secret", "synthetic-key-secret")):
        monkeypatch.setenv(name, value)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    return scratch


@pytest.mark.parametrize("fail", [False, True])
def test_signing_uses_env_references_and_always_removes_copied_key(tmp_path, monkeypatch, fail):
    scratch = _signing(tmp_path, monkeypatch)
    calls = []
    def run(_docker, arguments, _log, **kwargs):
        calls.append((arguments, kwargs))
        if "sign" in arguments:
            assert (scratch / "signing/release.keystore").read_bytes() == b"synthetic-keystore"
            if fail:
                raise RuntimeError("synthetic signing failure")
        return "Signer #1 certificate SHA-256 digest: " + "a" * 64
    monkeypatch.setattr(apk, "run_owned_container", run)
    kwargs = dict(base=[], image="reviewed", scratch=scratch, output=tmp_path,
                  unsigned=tmp_path / "unsigned.apk", signed=tmp_path / "signed.apk", report_root=tmp_path)
    docker = SimpleNamespace(path=lambda value: str(value))
    if fail:
        with pytest.raises(RuntimeError, match="synthetic"):
            apk._sign(docker, **kwargs)
    else:
        assert apk._sign(docker, **kwargs) == "a" * 64
    assert not (scratch / "signing").exists()
    for arguments, options in calls:
        assert "synthetic-store-secret" not in " ".join(arguments)
        assert "synthetic-key-secret" not in " ".join(arguments)
        if "sign" in arguments:
            assert "env:EMULEBB_ANDROID_KEYSTORE_PASSWORD" in arguments
            assert arguments[arguments.index("--v1-signing-enabled") + 1] == "false"
            assert arguments[arguments.index("--alignment-preserved") + 1] == "true"
            assert options["environment"]["EMULEBB_ANDROID_KEY_PASSWORD"] == "synthetic-key-secret"
        else:
            assert "environment" not in options


def test_bad_keystore_and_alias_fail_before_signing(tmp_path):
    environment = dict(zip(apk.SIGNING_ENV, ("relative", "release", "synthetic", "synthetic")))
    with pytest.raises(RuntimeError, match="absolute"):
        apk.signing_inputs(environment)
    key = tmp_path / "key"
    key.write_bytes(b"synthetic")
    environment[apk.SIGNING_ENV[0]] = str(key)
    environment[apk.SIGNING_ENV[1]] = "release\nother"
    with pytest.raises(RuntimeError, match="alias"):
        apk.signing_inputs(environment)


@pytest.mark.parametrize("scope,fail_task", [("kotlin", None), ("kotlin", "compileDebugKotlin"),
                                           ("lint", None), ("lint", "lintDebug"),
                                           ("reproduction", "compileReleaseKotlin"),
                                           ("production", None), ("rate-limit", "compileDebugKotlin"),
                                           ("rate-limit", "emulebbRuntimeInventory")])
@pytest.mark.parametrize("user", ["1000:1000", "1001:1001"])
def test_gradle_preflight_never_compiles_native_or_claims_an_apk(tmp_path, monkeypatch, scope, fail_task, user):
    rust, output = tmp_path / "rust", tmp_path / "output"
    (rust / "android").mkdir(parents=True)
    (rust / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0-beta.2"\n', encoding="utf-8")
    (rust / "android/build.gradle.kts").write_text("synthetic staged Gradle source")
    (rust / "android/gradle").mkdir()
    (rust / "android/gradle/verification-metadata.xml").write_text("synthetic verification metadata")
    reproduction = scope == "reproduction"
    production = scope == "production"
    rate_limit = scope == "rate-limit"
    debug = not (reproduction or production)
    license_text = "Synthetic License\nCopyright Synthetic Authors\n" + "redistribution permitted " * 4
    (rust / "LICENSE").write_text(license_text)
    mini, pcp = tmp_path / "mini", tmp_path / "pcp"
    (mini / "miniupnpc").mkdir(parents=True)
    pcp.mkdir()
    (mini / "LICENSE").write_text(license_text)
    (mini / "miniupnpc/LICENSE").write_text("../LICENSE")
    (pcp / "COPYING").write_text(license_text)
    monkeypatch.setattr(apk, "stage_runtime_notices", lambda *args, **kwargs: {"components": []})
    if scope == "kotlin":
        monkeypatch.setattr(apk, "stage_source_notices", lambda *args: pytest.fail("Kotlin compilation needs no notice preparation"))
    source = "a" * 40
    version = "0.1.0-beta.2.nightly.20261113.gaaaaaaa"
    monkeypatch.setattr(apk.release, "_emulebb_rust_package_provenance", lambda *_args:
                        {"source": {"emulebbRust": {"commit": source}},
                         "origin": "github-actions" if production else "local-development"})
    monkeypatch.setattr(apk.release, "_assert_emulebb_rust_package_provenance", lambda *_args: None)
    monkeypatch.setattr(apk.release, "_emulebb_rust_native_source_roots", lambda *_args: (mini, pcp))
    def prepare_toolchain(_layout, *, wsl_distro, x86_diagnostic, hosted):
        assert wsl_distro == "Ubuntu" and not x86_diagnostic and hosted is production
    monkeypatch.setattr(apk, "prepare_toolchain", prepare_toolchain)
    monkeypatch.setattr(apk, "_builder_user", lambda _docker: user)
    if production:
        monkeypatch.setattr(apk, "signing_inputs", lambda _environment: None)
        monkeypatch.setattr(apk, "_expected_certificate", lambda _certificate: "a" * 64)
    monkeypatch.setenv("EMULEBB_ANDROID_KEYSTORE_PASSWORD", "synthetic-build-secret")
    def webui(arguments, **kwargs):
        assert not set(apk.SIGNING_ENV).intersection(kwargs["env"])
        directory = Path(arguments[arguments.index("--stage-dir") + 1])
        directory.mkdir()
        (directory / "index.html").write_text("synthetic webui")
    monkeypatch.setattr(apk.subprocess, "run", webui)
    class Docker:
        def __init__(self, _distro): pass
        def __enter__(self): return self
        def __exit__(self, *_args): pass
        def path(self, value): return str(value)
    monkeypatch.setattr(apk, "LinuxDocker", Docker)
    calls = []
    def execute(_docker, arguments, log, **_kwargs):
        assert _kwargs["timeout"] is None
        previous_calls = len(calls)
        calls.append(arguments)
        assert "cargo" not in arguments
        owner = "uid-" + user.replace(":", "-gid-")
        assert {"HOME=/apk-home", "CARGO_HOME=/apk-cargo-home", "CARGO_TARGET_DIR=/apk-cargo-target",
                "GRADLE_USER_HOME=/apk-home/gradle"} <= set(arguments)
        if reproduction:
            scratch = next((output / "tmp/android-apk").iterdir())
            assert {
                f"type=bind,source={scratch / 'home'},target=/apk-home",
                f"type=bind,source={scratch / 'cargo-home'},target=/apk-cargo-home",
                f"type=bind,source={scratch / 'target'},target=/apk-cargo-target",
                "--dependency-verification", "--no-build-cache",
            } <= set(arguments)
            assert all(not list((scratch / name).iterdir()) for name in ("home", "cargo-home", "target"))
        else:
            assert {
                f"type=bind,source={output / 'cache/android-apk-home' / owner},target=/apk-home",
                f"type=bind,source={output / 'cache/cargo-android-apk' / owner},target=/apk-cargo-home",
                f"type=bind,source={output / 'builds/rust' / ('target-android-apk-' + owner)},target=/apk-cargo-target",
            } <= set(arguments)
            assert ("--no-build-cache" in arguments) == production
        assert arguments[arguments.index("--project-cache-dir") + 1] == "/apk-home/gradle-project-cache"
        task = arguments[-1].removeprefix(":app:")
        assert task in {"compileDebugKotlin", "lintDebug", "emulebbRuntimeInventory", "compileReleaseKotlin"}
        if rate_limit:
            assert arguments[arguments.index("--dependency-verification") + 1] == "strict"
            earlier_tasks = [call[-1].removeprefix(":app:") for call in calls[:previous_calls]]
            if fail_task in earlier_tasks:
                init_script = arguments[arguments.index("--init-script") + 1]
                assert (f"type=bind,source={apk.MAVEN_MIRROR_INIT},target={init_script},readonly"
                        in arguments)
                assert not set(apk.SIGNING_ENV).intersection(
                    arg.split("=", 1)[0] for arg in arguments if "=" in arg)
            else:
                assert "--init-script" not in arguments
                if task == fail_task:
                    log.write_text(_gradle_http_failure(), encoding="utf-8")
                    raise subprocess.CalledProcessError(1, ["gradle"])
        if task == "lintDebug":
            build_root = Path(next(argument.split("=", 1)[1] for argument in arguments
                                   if argument.startswith("-PandroidBuildRoot=")))
            reports = output / build_root.relative_to("/output") / "app/reports"
            reports.mkdir(parents=True)
            (reports / "lint-results-debug.xml").write_text('<issues format="6"/>')
        if task == fail_task and not rate_limit:
            raise RuntimeError("synthetic Gradle error")
        return ""
    monkeypatch.setattr(apk, "run_owned_container", execute)
    layout = SimpleNamespace(output_root=output, emulebb_rust_repo_root=rust)
    parameters = dict(release_version=version, channel="nightly", expected_source_sha=source,
                      version_code=1, debug=debug, author_gradle_verification=debug and not rate_limit,
                      kotlin_only=scope in {"kotlin", "production"}, lint_only=scope in {"lint", "rate-limit"},
                      reproducibility_input=reproduction, universal_api28=not debug)
    if fail_task and not rate_limit:
        with pytest.raises(RuntimeError, match="Gradle"):
            apk.package_apk(layout, **parameters)
    else:
        report_path = apk.package_apk(layout, **parameters)
        report = json.loads(report_path.read_text())
        assert report["scope"] == ("gradle-lint" if parameters["lint_only"] else "kotlin-compilation")
        assert report["runtimeExecution"] == "not-run"
        assert "manifest" not in report
    if parameters["lint_only"]:
        retained = list((output / "reports").rglob("lint-results-debug.xml"))
        assert len(retained) == 1 and retained[0].read_text() == '<issues format="6"/>'
    if reproduction:
        report = json.loads(next((output / "reports/android-apk").glob("*/build.json")).read_text())
        assert report["reproducibility"] == {
            "toolchainImage": apk.APK_TOOLCHAIN_IMAGE, "cargoTarget": "fresh", "cargoHome": "fresh",
            "gradleUserHome": "fresh", "gradleBuildCache": "disabled",
        }
        assert not list((output / "tmp/android-apk").iterdir())
    assert len(calls) == (4 if rate_limit else 3 if scope == "lint" else 1)
    assert not list(output.rglob("*.apk"))


@pytest.mark.parametrize("fault", [None, "already-stripped", "export", "dependency", "swapped-app", "stale-native"])
def test_release_variants_measure_real_zip_sizes_and_retain_originals(tmp_path, monkeypatch, fault):
    native = tmp_path / "native"
    abis = apk.UNIVERSAL_API28_ABIS
    report = {"native": {}}
    original = {}
    for abi in abis:
        lib = native / abi / variants.JNI_LIBRARY
        lib.parent.mkdir(parents=True)
        original[abi] = abi.encode() + b"-symbols-debug"
        lib.write_bytes(original[abi])
        report["native"][abi] = {"sha256": apk.release._sha256(lib), "elfAudit": {"abi": abi},
            "runtimeDependencies": {"bundled": [], "needed": ["libc.so"], "readelf": "original"}}
    monkeypatch.setattr(variants, "audit_android_elf", lambda path, abi, shared_library: {"abi": abi})
    def run(label, command, *, capture=False):
        if command[0].endswith("/llvm-strip"):
            assert not capture and command[2] == "-o"
            data = Path(command[4]).read_bytes().removesuffix(b"-debug")
            if command[1] == "--strip-unneeded":
                data = data.removesuffix(b"-symbols")
            else:
                assert command[1] == "--strip-debug"
            Path(command[3]).write_bytes(data)
            return ""
        assert capture and command[0].endswith("/llvm-readelf")
        if command[1] == "--sections":
            return "" if fault == "already-stripped" else " .symtab .debug_line "
        if command[1] == "--dyn-syms":
            if fault == "export" and label.endswith("-stripped-exports"):
                return "missing"
            return "Java_org_emulebb_android_NativeBridge_request__Ljava_lang_String_2"
        assert command[1] == "--dynamic"
        dependency = "libm.so" if fault == "dependency" else "libc.so"
        return f"Dynamic section\n(NEEDED) Shared library: [{dependency}]"

    calls = []
    def assemble(source, label):
        calls.append(label)
        destination = tmp_path / "app-release-unsigned.apk"
        with zipfile.ZipFile(destination, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"same package")
            archive.writestr("classes.dex", b"different" if fault == "swapped-app" and len(calls) > 1 else b"same")
            for library in sorted(source.glob("*/*.so")):
                content = original[library.parent.name] if fault == "stale-native" else library.read_bytes()
                archive.writestr("lib/" + library.relative_to(source).as_posix(), content)
        return destination

    unsigned = assemble(native, "gradle")
    options = dict(scratch=tmp_path, report=report, symbols_dir=tmp_path / "symbols",
                   assemble=assemble, run=run, execution_path=str)
    if fault:
        with pytest.raises(RuntimeError, match="JNI|non-native"):
            apk.assemble_variants(unsigned, native, **options)
        return
    packages = apk.assemble_variants(unsigned, native, **options)
    assert len(calls) == len(set(calls)) == 8
    assert set(packages) == {"universal", *abis}
    for variant, path in packages.items():
        sizes = report["apkSizes"][variant]
        assert sizes["unstrippedUnsignedBytes"] > sizes["strippedUnsignedBytes"] == path.stat().st_size
        selected = abis if variant == "universal" else (variant,)
        with zipfile.ZipFile(path) as archive:
            for abi in selected:
                assert archive.read(f"lib/{abi}/{variants.JNI_LIBRARY}") == abi.encode()
                record = report["symbols"][abi]
                assert (tmp_path / record["path"]).read_bytes() == original[abi]
                assert record["sha256"] == hashlib.sha256(original[abi]).hexdigest()
                assert record["strippedSha256"] == report["native"][abi]["sha256"] == hashlib.sha256(abi.encode()).hexdigest()
                assert record["sizeBytes"] > record["stripDebugBytes"] > record["stripUnneededBytes"]
                assert record["debugSections"] == [".debug_line"]
