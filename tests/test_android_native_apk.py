"""Exercise the native APK entry point without invoking the Android toolchain."""

import hashlib
import json
from pathlib import Path

import pytest

from emule_workspace import android_native_apk as native

VERSION = "0.1.0-beta.2.nightly.20261208.gaaaaaaa"


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    monkeypatch.setattr(native.platform, "system", lambda: "Linux")
    monkeypatch.setattr(native.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(native.os, "getuid", lambda: 1000, raising=False)
    dirs = {name: tmp_path / name for name in ("rust", "miniupnp", "pcpnatpmp", "builder", "tools",
                                               "tool-cache", "rust-toolchain")}
    for path in dirs.values():
        path.mkdir()
    verification = dirs["rust"] / "android/gradle/verification-metadata.xml"
    verification.parent.mkdir(parents=True)
    verification.write_text("exact metadata", encoding="utf-8")
    provenance = {dirs[name]: digit * 40 for name, digit in (
        ("rust", "a"), ("miniupnp", "b"), ("pcpnatpmp", "c"), ("builder", "d"),
    )}
    monkeypatch.setattr(native, "BUILDER", dirs["builder"])

    def git(root, *args):
        if args == ("rev-parse", "HEAD"):
            return provenance[root]
        assert args == ("status", "--porcelain", "--untracked-files=all")
        return ""

    monkeypatch.setattr(native.release, "_git_value", git)
    monkeypatch.setattr(native.release, "_emulebb_rust_workspace_version", lambda _path: "0.1.0-beta.2")
    options = {name: (dirs[name], provenance[dirs[name]]) for name in ("rust", "miniupnp", "pcpnatpmp")}
    return dirs, {**options, "builder_sha": provenance[dirs["builder"]], "tools": dirs["tools"],
                  "tool_cache": dirs["tool-cache"], "rust_toolchain": dirs["rust-toolchain"],
                  "release_version": VERSION, "version_code": 17, "output": tmp_path / "output"}


@pytest.mark.parametrize(("channel", "fail", "fdroid"), [
    ("nightly", False, False), ("nightly", True, False), ("stable", False, False), ("stable", False, True),
])
def test_native_unsigned_build_shares_android_and_webui_steps(inputs, monkeypatch, channel, fail, fdroid):
    dirs, options = inputs
    options["fdroid_signing"] = fdroid
    expected_abis = ("arm64-v8a",) if fdroid else native.UNIVERSAL_API28_ABIS
    if channel == "stable":
        options["release_version"] = "0.1.0"
        monkeypatch.setattr(native.release, "_emulebb_rust_workspace_version", lambda _path: "0.1.0")
    output = options["output"]
    release_apk = output / "gradle-build/app/outputs/apk/release/app-release-unsigned.apk"
    checks = []
    monkeypatch.setenv("EMULEBB_ANDROID_KEYSTORE_PASSWORD", "synthetic-signing-input")

    def check_tools(*args):
        assert args[-1] == expected_abis
        return {"checked": True}

    def strip(directory, report, *, symbols_dir, run, ndk_root):
        assert fdroid and directory == output / "native" and symbols_dir == output / "symbols"
        assert tuple(report) == expected_abis and ndk_root.is_relative_to(dirs["tools"])
        return {"arm64-v8a": {"stripped": True}}

    monkeypatch.setattr(native, "_check_tools", check_tools)
    monkeypatch.setattr(native, "strip_jni", strip)
    monkeypatch.setattr(native, "audit_packaged_notices", lambda path, notices: checks.append((path, notices)))
    monkeypatch.setattr(native, "notice_inventory", lambda _path: {"license": "preserved"})
    monkeypatch.setattr(native, "audit_badging", lambda value, **kwargs: checks.append((value, kwargs)))
    calls = []

    def command(args, **kwargs):
        assert kwargs["cwd"] == dirs["rust"]
        if Path(args[0]).name in {"zipalign", "aapt2"}:
            assert kwargs["timeout"] == 3600
        else:
            assert kwargs["timeout"] is None
        env = kwargs["env"]
        assert env["EMULEBB_RELEASE_CHANNEL"] == channel
        assert set(native.SIGNING_ENV).isdisjoint(env)
        assert env["CARGO_HOME"] == str(output / "cargo-home")
        assert env["ANDROID_USER_HOME"] == str(output / "home/android")
        assert env["ANDROID_NDK_HOME"].startswith(str(dirs["tools"] / "sdk/ndk"))
        if str(args[0]).endswith("/bin/gradle") or Path(args[0]).name == "gradle":
            assert "--dependency-verification" in args and "--no-build-cache" in args
            assert "-PemulebbUniversalApi28=true" in args
            assert "-PemulebbWebuiDir=" + str(output / "webui-work/webui") in args
            if args[-1] == ":app:lintRelease":
                path = output / "gradle-build/app/reports/lint-results-release.xml"
                path.parent.mkdir(parents=True)
                path.write_text("<issues/>", encoding="utf-8")
        if "badging" in args:
            kwargs["stdout"].write(b"checked android badging")
        calls.append(args)

    monkeypatch.setattr(native.subprocess, "run", command)

    def prepare(*, source, miniupnp, pcpnatpmp, runtime_inventory, variant, gradle, **_kwargs):
        assert (source, miniupnp, pcpnatpmp, runtime_inventory, variant) == (
            dirs["rust"], dirs["miniupnp"], dirs["pcpnatpmp"], output / "runtime-inventory", "release",
        )
        gradle("emulebbRuntimeInventory", "runtime-classpath")
        return {"prepared": True}

    monkeypatch.setattr(native, "prepare_apk_notices", prepare)

    def assemble(abis, **kwargs):
        assert abis == expected_abis
        kwargs["native_report"].update({abi: {} for abi in abis})
        assert kwargs["source_paths"].cargo_home == output / "cargo-home"
        assert kwargs["source_paths"].pcpnatpmp == dirs["pcpnatpmp"]
        assert kwargs["ndk_root"].is_relative_to(dirs["tools"])
        kwargs["run"]("arm64-v8a-jni", ["cargo", "build", "--locked", "--offline"], environment={
            "CARGO_ENCODED_RUSTFLAGS": "-C\x1fsynthetic",
        }, timeout=None)
        if fail:
            raise RuntimeError("synthetic JNI failure")
        kwargs["gradle"]("assembleRelease", "gradle")
        release_apk.parent.mkdir(parents=True, exist_ok=True)
        release_apk.write_bytes(b"unsigned APK")
        return release_apk

    monkeypatch.setattr(native, "assemble_apk", assemble)
    if fail:
        with pytest.raises(RuntimeError, match="synthetic JNI failure"):
            native.build_native_apk(**options)
        assert not (output / "app-release-unsigned.apk").exists() and not checks
    else:
        apk = native.build_native_apk(**options)
        assert apk.read_bytes() == b"unsigned APK"
        assert checks[0][0] == "checked android badging" and checks[0][1]["min_sdk"] == 28
        assert checks[0][1]["abis"] == expected_abis
        assert checks[1] == (release_apk, {"license": "preserved"})
    observed = json.loads((output / "build.json").read_bytes())
    assert observed["status"] == ("failed" if fail else "passed") and observed["publicationEligible"] is False
    assert calls[0][2:] == [str(dirs["rust"] / "tools/build_webui.py"),
                             "--output-root", str(output / "webui-work"), "--stage-dir", str(output / "webui-work/webui")]
    cargo = [call for call in calls if Path(call[0]).name == "cargo"]
    assert cargo[0][1:3] == ["fetch", "--locked"]
    assert cargo[1][1:] == ["build", "--locked", "--offline", "--target-dir", str(output / "target")]
    if not fail:
        assert observed["unsignedSha256"] == hashlib.sha256(b"unsigned APK").hexdigest()
        assert ("symbols" in observed) == fdroid
        assert not list(dirs["rust"].rglob("*.apk"))


def test_native_output_cannot_be_inside_a_companion_source(inputs):
    dirs, options = inputs
    output = dirs["miniupnp"] / "output"
    with pytest.raises(ValueError, match="outside the source and tool directories"):
        native.build_native_apk(**{**options, "output": output})
    assert not output.exists()


def test_native_build_rejects_dirty_source_before_allocating_output(inputs, monkeypatch):
    _, options = inputs
    monkeypatch.setattr(native.release, "_git_value", lambda _path, *args: "a" * 40 if args[0] == "rev-parse" else " M Cargo.toml")
    with pytest.raises(RuntimeError, match="clean exact checkout"):
        native.build_native_apk(**options)
    assert not options["output"].exists()
