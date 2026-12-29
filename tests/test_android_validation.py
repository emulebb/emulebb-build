"""Android target checks must verify ABI and loader compatibility truthfully."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import struct
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import android_validation as android


@pytest.mark.parametrize("manifest", [None, "[toolchain]", "broken =", 'toolchain = "stable"'])
def test_android_requires_a_toolchain_channel(tmp_path, manifest):
    if manifest is not None:
        (tmp_path / "rust-toolchain.toml").write_text(manifest, encoding="utf-8")
    with pytest.raises(ValueError, match="readable Rust toolchain channel"):
        android.require_rust_toolchain(tmp_path)


def test_android_tls_rejects_stale_source_before_preparing_tools(tmp_path, monkeypatch):
    from emule_workspace import release

    layout = SimpleNamespace(output_root=tmp_path, emulebb_rust_repo_root=tmp_path)
    (tmp_path / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.98.1"\n', encoding="utf-8")
    monkeypatch.setattr(android, "resolve_required_workspace_roots", lambda: (tmp_path, tmp_path))
    monkeypatch.setattr(android, "resolve_required_cargo_target_dir", lambda *_: tmp_path)
    monkeypatch.setattr(release, "_emulebb_rust_package_provenance", lambda *_: {})
    monkeypatch.setattr(android, "prepare_toolchain", lambda *args, **kwargs: pytest.fail("unexpected tool setup"))
    with pytest.raises(ValueError, match=r"requires Rust .*source selects '1\.98\.1'"):
        android.validate_android(layout, abis=("x86_64",), tls_payload=True)


def test_android_validator_uses_the_reviewed_image_channel():
    dockerfile = Path(android.__file__).parent / "release_assets/android/Dockerfile"
    assert f"ENV RUSTUP_TOOLCHAIN={android.ANDROID_RUST_CHANNEL}" in dockerfile.read_text(encoding="utf-8").splitlines()


def elf(tmp_path, *, machine=183, alignment=16384, interpreter=b"/system/bin/linker64\0", shared=False):
    content = bytearray(4096)
    content[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", content, 16, 3, machine)
    struct.pack_into("<Q", content, 32, 64)
    count = 1 if shared else 2
    struct.pack_into("<HH", content, 54, 56, count)
    struct.pack_into("<IIQQQQQQ", content, 64, 1, 5, 0, 0, 0, 4096, 4096, alignment)
    if not shared:
        content[512:512 + len(interpreter)] = interpreter
        struct.pack_into("<IIQQQQQQ", content, 120, 3, 4, 512, 512, 0, len(interpreter), len(interpreter), 1)
    path = tmp_path / "native-elf"
    path.write_bytes(content)
    return path


@pytest.mark.parametrize("abi,machine", [("arm64-v8a", 183), ("x86_64", 62)])
@pytest.mark.parametrize("shared", [False, True])
def test_android_executable_and_jni_elf_layouts(tmp_path, abi, machine, shared):
    path = elf(tmp_path, machine=machine, shared=shared)
    result = android.audit_android_elf(path, abi, shared_library=shared)
    assert result["elfMachine"] == machine and result["pageSize"] == 16384
    assert result["sharedLibrary"] is shared


@pytest.mark.parametrize("changes,reason", [
    ({"machine": 62}, "CPU"),
    ({"alignment": 4096}, "16KB"),
    ({"alignment": 24576}, "16KB"),
    ({"interpreter": b"/lib64/ld-linux-aarch64.so.1\0"}, "Bionic"),
])
def test_wrong_architecture_page_size_and_glibc_loader_are_rejected(tmp_path, changes, reason):
    with pytest.raises(RuntimeError, match=reason):
        android.audit_android_elf(elf(tmp_path, **changes), "arm64-v8a")


def test_jni_library_must_not_have_a_program_interpreter(tmp_path):
    with pytest.raises(RuntimeError, match="Bionic"):
        android.audit_android_elf(elf(tmp_path), "arm64-v8a", shared_library=True)


@pytest.mark.parametrize("abi,machine", [("armeabi-v7a", 40), ("x86", 3)])
def test_elf32_checks_cpu_layout_and_loader(abi, machine):
    content = bytearray(4096)
    content[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HH", content, 16, 3, machine)
    struct.pack_into("<I", content, 28, 52)
    struct.pack_into("<HH", content, 42, 32, 1)
    struct.pack_into("<IIIIIIII", content, 52, 1, 0, 0, 0, 4096, 4096, 5, 4096)
    result = android.audit_android_elf_stream(BytesIO(content), len(content), abi, shared_library=True)
    assert result == {"abi": abi, "elfMachine": machine, "pageSize": 4096,
                      "loadAlignments": [4096], "sharedLibrary": True}
    with pytest.raises(RuntimeError, match="Bionic"):
        android.audit_android_elf_stream(BytesIO(content), len(content), abi)
    with pytest.raises(RuntimeError, match="ELF class"):
        android.audit_android_elf_stream(BytesIO(content), len(content), "arm64-v8a", shared_library=True)
    struct.pack_into("<I", content, 28, len(content))
    with pytest.raises(RuntimeError, match="out of bounds"):
        android.audit_android_elf_stream(BytesIO(content), len(content), abi, shared_library=True)


@pytest.mark.parametrize("mutate", [
    lambda data: data.__setitem__(4, 1),
    lambda data: struct.pack_into("<Q", data, 32, 1 << 30),
    lambda data: struct.pack_into("<HH", data, 54, 32, 2),
    lambda data: struct.pack_into("<HH", data, 54, 56, 0),
    lambda data: struct.pack_into("<Q", data, 64 + 32, 8192),
])
def test_truncated_and_malformed_elf_headers_fail_closed(tmp_path, mutate):
    path = elf(tmp_path)
    content = bytearray(path.read_bytes())
    mutate(content)
    path.write_bytes(content)
    with pytest.raises(RuntimeError):
        android.audit_android_elf(path, "arm64-v8a")


@pytest.mark.parametrize("abi", ["arm64-v8a", "x86_64"])
def test_rust_and_native_compilers_share_api_floor_without_parent_environment_changes(abi):
    before = os.environ.copy()
    values = android.compiler_environment(abi)
    compiler = next(value for key, value in values.items() if key.startswith("CARGO_TARGET_"))
    version = android.tool_inputs()["assets"]["ndk"]["version"]
    assert compiler.startswith(f"/opt/android-tools/sdk/ndk/{version}/toolchains/llvm/prebuilt/linux-x86_64/bin/")
    assert compiler.endswith(android.TARGETS[abi][0] + "28-clang")
    assert next(value for key, value in values.items() if key.startswith("CC_")) == compiler
    assert next(value for key, value in values.items() if key.startswith("CXX_")) == compiler + "++"
    assert "16384" in values["RUSTFLAGS"]
    assert not {"EMULEBB_WORKSPACE_ROOT", "EMULEBB_WORKSPACE_OUTPUT_ROOT", "CARGO_TARGET_DIR", "X_LOCAL_IP"} & values.keys()
    assert os.environ == before


@pytest.mark.parametrize("root_option", ["sdk_root", "ndk_root"])
def test_android_compiler_uses_alternate_linux_toolchain_root(root_option):
    root = "/srv/fdroid/android"
    version = android.tool_inputs()["assets"]["ndk"]["version"]
    ndk = f"{root}/ndk/{version}" if root_option == "sdk_root" else root
    tools = f"{ndk}/toolchains/llvm/prebuilt/linux-x86_64/bin"
    clang = tools + "/armv7a-linux-androideabi28-clang"
    assert android.compiler_environment("armeabi-v7a", **{root_option: root}) == {
        "CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER": clang,
        "CC_armv7_linux_androideabi": clang,
        "CXX_armv7_linux_androideabi": clang + "++",
        "AR_armv7_linux_androideabi": tools + "/llvm-ar",
        "RANLIB_armv7_linux_androideabi": tools + "/llvm-ranlib",
        "RUSTFLAGS": "-C link-arg=-Wl,-z,max-page-size=4096",
    }


@pytest.mark.parametrize("roots", [
    {"sdk_root": "/sdk", "ndk_root": "/ndk"},
    {"sdk_root": "relative-sdk"},
    {"ndk_root": "relative-ndk"},
])
def test_android_compiler_rejects_ambiguous_or_relative_roots(roots):
    with pytest.raises(ValueError, match="either|absolute Linux path"):
        android.compiler_environment("arm64-v8a", **roots)


def remapped_source_paths():
    return android.AndroidSourcePaths(
        source="/srv/fdroid checkout/rust",
        miniupnp="/srv/fdroid checkout/rust/vendor/miniupnp",
        pcpnatpmp="/srv/fdroid checkout/rust/vendor/pcpnatpmp",
        cargo_home="/srv/fdroid checkout/cargo's cache",
        cargo_target="/srv/fdroid checkout/rust/target",
    )


def test_android_compiler_remap_flags_use_canonical_roots_and_keep_the_linker_pages():
    paths = remapped_source_paths()
    ndk = "/srv/fdroid tools/ndk"
    values = android.compiler_environment("armeabi-v7a", ndk_root=ndk, source_paths=paths)
    flags = values["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
    assert flags[:2] == ["-C", "link-arg=-Wl,-z,max-page-size=4096"]
    assert "RUSTFLAGS" not in values
    remaps = [flag.removeprefix("--remap-path-prefix=") for flag in flags[2:]]
    version = android.tool_inputs()["assets"]["ndk"]["version"]
    assert set(remaps) == {
        f"{paths.source}=/source", f"{paths.miniupnp}=/native/miniupnp",
        f"{paths.pcpnatpmp}=/native/pcpnatpmp", f"{paths.cargo_home}=/apk-cargo-home",
        f"{paths.cargo_target}=/apk-cargo-target", f"{ndk}=/opt/android-tools/sdk/ndk/{version}",
    }
    assert remaps.index(f"{paths.source}=/source") < remaps.index(f"{paths.cargo_target}=/apk-cargo-target")
    assert values["CC_SHELL_ESCAPED_FLAGS"] == "1"
    for language in ("C", "CXX"):
        assert shlex.split(values[f"{language}FLAGS_armv7_linux_androideabi"]) == [
            f"-ffile-prefix-map={entry}" for entry in remaps
        ]
    default = android.compiler_environment("arm64-v8a", ndk_root=ndk)
    assert default["RUSTFLAGS"] == "-C link-arg=-Wl,-z,max-page-size=16384"
    assert "CARGO_ENCODED_RUSTFLAGS" not in default and "CC_SHELL_ESCAPED_FLAGS" not in default


@pytest.mark.parametrize("source", ["/", "relative", "/tmp/a=b", "/tmp/a\x1fb", "/tmp/a\nb", "/tmp/../source"])
def test_android_compiler_rejects_unsafe_normalization_roots(source):
    with pytest.raises(ValueError, match="remap roots"):
        android.compiler_environment("x86_64", source_paths=replace(remapped_source_paths(), source=source))


def test_android_compiler_rejects_one_actual_root_for_two_canonical_roles():
    paths = remapped_source_paths()
    with pytest.raises(ValueError, match="distinct"):
        android.compiler_environment("x86_64", source_paths=replace(paths, cargo_home=paths.source))


def test_unsupported_android_abi_is_rejected():
    with pytest.raises(ValueError):
        android.compiler_environment("mips")


def test_x86_diagnostic_compiler_uses_api28_and_stays_out_of_default_targets():
    values = android.compiler_environment("x86", min_api=28)
    compiler = values["CARGO_TARGET_I686_LINUX_ANDROID_LINKER"]
    assert compiler.endswith("/i686-linux-android28-clang")
    assert values["CC_i686_linux_android"] == compiler
    assert values["RUSTFLAGS"] == "-C link-arg=-Wl,-z,max-page-size=4096"
    assert "x86" not in android.TARGETS
    with pytest.raises(ValueError):
        android.compiler_environment("x86", min_api=31)


def test_armv7_rust_target_uses_the_distinct_ndk_driver():
    values = android.compiler_environment("armeabi-v7a")
    compiler = values["CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER"]
    assert compiler.endswith("/armv7a-linux-androideabi28-clang")
    assert values["CC_armv7_linux_androideabi"] == compiler
    assert values["CXX_armv7_linux_androideabi"] == compiler + "++"
    assert values["RUSTFLAGS"] == "-C link-arg=-Wl,-z,max-page-size=4096"


@pytest.mark.parametrize("container", [False, True])
def test_runtime_dependency_audit_uses_the_selected_runner_and_ndk(tmp_path, monkeypatch, container):
    output = tmp_path / "output"
    report = output / "reports"
    report.mkdir(parents=True)
    binary = elf(output, shared=True)
    runtime = elf(tmp_path, shared=True).read_bytes()
    notice = b"NDK toolchain notice\n"
    inputs = android.tool_inputs()["assets"]["ndk"]
    ndk = f"/opt/android-tools/sdk/ndk/{inputs['version']}" if container else "/srv/fdroid/ndk"
    execution_root = "/output" if container else "/srv/fdroid/output"
    llvm = ndk + "/toolchains/llvm/prebuilt/linux-x86_64"
    readelf = llvm + "/bin/llvm-readelf"
    source = llvm + "/sysroot/usr/lib/aarch64-linux-android/libc++_shared.so"
    abi = "arm64-v8a"
    destination = f"{execution_root}/reports/runtime-libs/{abi}"
    needed_runtime = "Dynamic section\n(NEEDED) Shared library: [libc.so]\n"
    needed_binary = needed_runtime + "(NEEDED) Shared library: [libc++_shared.so]\n"
    calls = []

    def run(command, log):
        calls.append((command, log.name))
        if command[0] == "cp":
            content = runtime if command[1] == source else notice
            target = output / command[2].removeprefix(execution_root + "/")
            target.write_bytes(content)
            log.write_text("", encoding="utf-8")
        else:
            log.write_text(needed_runtime if command[-1] == source else needed_binary, encoding="utf-8")

    if container:
        docker = object()

        def run_container(owner, command, log, *, timeout):
            assert owner is docker and timeout == 120
            assert command[:4] == ["--rm", "--network", "none", "pinned-toolchain"]
            run(command[4:], log)

        monkeypatch.setattr(android, "run_owned_container", run_container)
        result = android._runtime_dependencies(docker, ["--rm"], "pinned-toolchain", output, report, abi, binary)
    else:
        result = android.audit_android_runtime_dependencies(
            output, report, abi, binary, ndk_root=ndk, run=run,
            execution_path=lambda path: f"{execution_root}/{path.relative_to(output).as_posix()}",
        )

    assert calls == [
        ([readelf, "--dynamic", "--wide", f"{execution_root}/native-elf"], f"{abi}-daemon-needed.txt"),
        (["cp", source, f"{destination}/libc++_shared.so"], f"{abi}-libc++_shared.so-copy.log"),
        (["cp", f"{ndk}/NOTICE.toolchain", f"{destination}/NOTICE.toolchain"], f"{abi}-NOTICE.toolchain-copy.log"),
        ([readelf, "--dynamic", "--wide", source], f"{abi}-libcxx-needed.txt"),
    ]
    assert result["needed"] == ["libc++_shared.so", "libc.so"]
    assert result["readelf"] == needed_binary
    [bundled] = result["bundled"]
    assert bundled["sha256"] == hashlib.sha256(runtime).hexdigest()
    assert bundled["licenseSha256"] == hashlib.sha256(notice).hexdigest()
    assert (bundled["ndkVersion"], bundled["ndkArchiveSha256"]) == (inputs["version"], inputs["sha256"])
    assert bundled["needed"] == ["libc.so"] and bundled["elfAudit"]["sharedLibrary"]
    assert bundled["path"] == f"reports/runtime-libs/{abi}/libc++_shared.so"
    assert bundled["licensePath"] == f"reports/runtime-libs/{abi}/NOTICE.toolchain"


def test_checks_remain_locked_offline_and_include_canonical_target_lints(tmp_path, monkeypatch):
    monkeypatch.setattr(android, "linux_quality_plan", lambda root, target: [
        ("clippy", ["clippy", "--workspace", "--all-targets", "--locked", "--target", target, "--", "-D", "warnings"]),
        ("packet-diagnostics", ["check", "--locked", "--features", "packet-diagnostics", "--target", target]),
    ])
    plan = android.validation_plan(tmp_path, "arm64-v8a")
    assert all("--locked" in command and "--offline" in command for _, command in plan)
    assert all("aarch64-linux-android" in command for _, command in plan)
    assert any(command[0] == "test" and "--no-run" in command for _, command in plan)
    assert any(command[0] == "build" and "--release" in command for _, command in plan)


@pytest.mark.parametrize("fail", [False, True])
@pytest.mark.parametrize("is_hosted", [False, True])
@pytest.mark.parametrize("tls_payload", [False, True])
def test_prefetch_covers_host_dependencies_and_failures_never_report_success(
        tmp_path, monkeypatch, fail, is_hosted, tls_payload):
    guarded = []
    monkeypatch.setattr("emule_workspace.rust_source_cache.ensure_rust_source_cache",
                        lambda layout, **kwargs: guarded.append(kwargs))
    from emule_workspace import release

    output = tmp_path / "output"
    output.mkdir()
    layout = SimpleNamespace(output_root=output, emulebb_rust_repo_root=tmp_path / "rust")
    layout.emulebb_rust_repo_root.mkdir()
    (layout.emulebb_rust_repo_root / "rust-toolchain.toml").write_text(
        f'[toolchain]\nchannel = "{android.ANDROID_RUST_CHANNEL}"\n', encoding="utf-8",
    )
    provenance = {"source": {"emulebbRust": {"commit": "a" * 40}},
                  "origin": "github-actions" if is_hosted else "local-development"}
    monkeypatch.setattr(release, "_emulebb_rust_package_provenance", lambda *args: provenance)
    monkeypatch.setattr(release, "_assert_emulebb_rust_package_provenance", lambda *args: None)
    monkeypatch.setattr(release, "_emulebb_rust_workspace_version", lambda *args: "0.1.0-beta.2")
    monkeypatch.setattr(release, "_emulebb_rust_native_source_roots", lambda *args: (tmp_path / "nat1", tmp_path / "nat2"))
    monkeypatch.setattr(android, "resolve_required_workspace_roots", lambda: (tmp_path, output))
    monkeypatch.setattr(android, "resolve_required_cargo_target_dir", lambda *args: output)
    def prepare_toolchain(_layout, *, wsl_distro, hosted, use_ci_image_mirrors):
        assert use_ci_image_mirrors == is_hosted
        assert wsl_distro == "Ubuntu" and hosted == is_hosted
        return output / "toolchain.json"
    monkeypatch.setattr(android, "prepare_toolchain", prepare_toolchain)
    monkeypatch.setattr(android, "_builder_user", lambda *args: "1000:1000")
    provenance["workflow"] = None
    plan = [("workspace-test-link", ["test", "--no-run"])] if tls_payload else []
    monkeypatch.setattr(android, "validation_plan", lambda *args: plan)
    monkeypatch.setattr(android, "_tls_test_executables", lambda _, output, target: {
        "core": target / "synthetic-core", "daemon": target / "synthetic-daemon",
    })
    monkeypatch.setattr(android, "_runtime_dependencies", lambda *args: {"bundled": []})
    sentinel = output / "tmp" / "other-job"
    sentinel.parent.mkdir()
    sentinel.write_bytes(b"keep")
    def audited_fixture(path, *args):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"Synthetic compiled fixture")
        return {"verified": True}
    monkeypatch.setattr(android, "audit_android_elf", audited_fixture)

    class Docker:
        def __init__(self, *args): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def path(self, path): return str(path)

    monkeypatch.setattr(android, "LinuxDocker", Docker)
    commands = []
    def execute(docker, arguments, log, **kwargs):
        commands.append(arguments)
        assert kwargs["timeout"] is None
        log.write_text("public diagnostic")
        if fail:
            raise RuntimeError("prefetch failed")
    monkeypatch.setattr(android, "run_owned_container", execute)
    if fail:
        with pytest.raises(RuntimeError, match="prefetch failed"):
            android.validate_android(layout, abis=("x86_64",), tls_payload=tls_payload, use_ci_image_mirrors=is_hosted)
    else:
        android.validate_android(layout, abis=("x86_64",), tls_payload=tls_payload, use_ci_image_mirrors=is_hosted)
    assert commands[0][-3:] == ["cargo", "fetch", "--locked"]
    assert "--target" not in commands[0]
    assert len(guarded) == (0 if fail else 1)
    if guarded:
        assert guarded[0]["execution_source"] == "/source"
        expected = "/output/tmp/android-tls-build-" if is_hosted and tls_payload else "/output/builds/rust/target-android-"
        assert guarded[0]["execution_target"].startswith(expected)
    assert sentinel.read_bytes() == b"keep" and list(sentinel.parent.iterdir()) == [sentinel]
    if is_hosted and tls_payload:
        assert not (output / "builds").exists() and not (output / "cache").exists()
    report = json.loads(next((output / "reports/rust-android").rglob("validation.json")).read_text())
    assert report["status"] == ("failed" if fail else "passed")
    assert report["runtimeExecution"] == "not-run"
    assert report["checks"][0]["status"] == ("failed" if fail else "passed")
    if tls_payload and not fail:
        manifest = next(output.glob("reports/rust-android/*/tls-payload/manifest.json"))
        runtime = output / report["binaries"]["x86_64"]["path"]
        assert runtime.read_bytes() == b"Synthetic compiled fixture"
        assert (runtime == manifest.with_name("emulebb-rust")) == is_hosted
        assert (manifest.parent / "core-tests").is_file() and (manifest.parent / "daemon-tests").is_file()


@pytest.mark.parametrize("channel", ["nightly", "stable"])
def test_android_release_build_receives_identity_before_fresh_link(tmp_path, monkeypatch, channel):
    monkeypatch.setattr("emule_workspace.rust_source_cache.ensure_rust_source_cache", lambda *args, **kwargs: None)
    from emule_workspace import release
    from android_package_fixtures import VERSION
    output = tmp_path/"output"
    output.mkdir()
    layout = SimpleNamespace(output_root=output, emulebb_rust_repo_root=tmp_path/"rust")
    version = "1.0.0" if channel == "stable" else VERSION
    layout.emulebb_rust_repo_root.mkdir()
    (layout.emulebb_rust_repo_root / "rust-toolchain.toml").write_text(
        f'[toolchain]\nchannel = "{android.ANDROID_RUST_CHANNEL}"\n', encoding="utf-8",
    )
    (layout.emulebb_rust_repo_root / "Cargo.toml").write_text('[workspace.package]\nversion="1.0.0"\n')
    sha = "1"*40
    provenance = {"source": {"emulebbRust": {"commit": sha}}, "origin": "local-development"}
    monkeypatch.setattr(release, "_emulebb_rust_package_provenance", lambda *args: provenance)
    monkeypatch.setattr(release, "_assert_emulebb_rust_package_provenance", lambda *args: None)
    monkeypatch.setattr(release, "_emulebb_rust_native_source_roots", lambda *args: (tmp_path/"mini", tmp_path/"pcp"))
    monkeypatch.setattr(android, "resolve_required_workspace_roots", lambda: (tmp_path, output))
    monkeypatch.setattr(android, "resolve_required_cargo_target_dir", lambda *args: output)
    monkeypatch.setattr(android, "prepare_toolchain", lambda *args, **kwargs: output/"tools.json")
    monkeypatch.setattr(android, "_builder_user", lambda *args: "1000:1000")
    monkeypatch.setattr(android, "validation_plan", lambda *args: [("release-link", ["build", "--release"])])
    monkeypatch.setattr(android, "_runtime_dependencies", lambda *args: {"needed": [], "bundled": []})
    binary = output/"builds/rust/target-android-uid-1000-gid-1000/aarch64-linux-android/release/emulebb-rust"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"old development binary")
    class Docker:
        def __init__(self, *args): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def path(self, path): return str(path)
    monkeypatch.setattr(android, "LinuxDocker", Docker)
    def execute(docker, arguments, log, **kwargs):
        log.write_text("Synthetic compile")
        assert "EMULEBB_RELEASE_VERSION="+version in arguments
        assert "EMULEBB_RELEASE_CHANNEL="+channel in arguments
        if arguments[-2:] == ["build", "--release"]:
            assert kwargs["timeout"] is None
            assert not binary.exists()
            binary.write_bytes(b"new nightly binary")
    monkeypatch.setattr(android, "run_owned_container", execute)
    monkeypatch.setattr(android, "audit_android_elf", lambda *args: {"verified": True})
    path = android.validate_android(layout, abis=("arm64-v8a",), release_version=version,
                                    channel=channel, expected_source_sha=sha)
    report = json.loads(path.read_text())
    assert report["binaries"]["arm64-v8a"]["sha256"] == release._sha256(binary)
    assert report["version"] == version and report["channel"] == channel and report["status"] == "passed"


@pytest.mark.parametrize("layout", ["deps", "build"])
@pytest.mark.parametrize("bad", [
    None, "missing", "duplicate", "outside", "wrong-source", "non-test", "wrong-kind", "wrong-package",
    "wrong-target", "wrong-name", "unreported", "wrong-manifest", "bad-hash", "redirected", "absent",
])
def test_tls_payload_selection_requires_actual_owned_library_artifacts(tmp_path, layout, bad):
    output = tmp_path / "output"
    target = output / "target"
    messages = []
    for role in ("core", "daemon"):
        # Cargo 1.101 on the Android TLS runner emitted these two unit hashes.
        unit = {"core": "91f9a9755082a73d", "daemon": "42c66ad5d6f8733f"}[role]
        triple = "aarch64-linux-android" if bad == "wrong-target" and role == "core" else "x86_64-linux-android"
        debug = target / triple / "debug"
        package = "emulebb-other" if bad == "wrong-package" and role == "core" else f"emulebb-{role}"
        folder = debug / "build" / package / unit / "out" if layout == "build" else debug / "deps"
        if bad == "wrong-package" and role == "core" and layout == "deps":
            folder /= package
        name = "unrelated" if bad == "wrong-name" and role == "core" else f"emulebb_{role}"
        if bad == "bad-hash" and role == "core":
            unit = "0000000000000000" if layout == "build" else "bad-hash"
        binary = folder / f"{name}-{unit}"
        folder.mkdir(parents=True, exist_ok=True)
        if role == "core" and bad == "redirected":
            other = tmp_path / "unowned"
            other.write_bytes(b"synthetic executable")
            try:
                binary.symlink_to(other)
            except OSError:
                pytest.skip("creating symbolic links requires OS permission")
        elif role != "core" or bad != "absent":
            binary.write_bytes(b"synthetic executable")
        item = {"reason": "compiler-artifact", "profile": {"test": True},
                "target": {"name": "emulebb_" + role, "kind": ["lib"],
                           "src_path": f"/source/crates/emulebb-{role}/src/lib.rs"},
                "manifest_path": f"/source/crates/emulebb-{role}/Cargo.toml",
                "executable": "/output/" + binary.relative_to(output).as_posix()}
        item["filenames"] = [item["executable"]]
        if role == "core":
            if bad == "unreported": item["filenames"] = []
            if bad == "wrong-manifest": item["manifest_path"] = "/source/crates/other/Cargo.toml"
            if bad == "outside": item["executable"] = "/output/../operator-file"
            if bad == "wrong-source": item["target"]["src_path"] = "/other/src/lib.rs"
            if bad == "non-test": item["profile"]["test"] = False
            if bad == "wrong-kind": item["target"]["kind"] = ["bin"]
        if not (bad == "missing" and role == "core"):
            messages.append(item)
        if bad == "duplicate" and role == "core": messages.append(item)
    text = "\n".join(json.dumps(item) for item in messages)
    if bad is None:
        result = android._tls_test_executables(text, output, target)
        assert set(result) == {"core", "daemon"}
        assert all(path.is_file() for path in result.values())
    else:
        with pytest.raises(RuntimeError):
            android._tls_test_executables(text, output, target)


def test_tls_export_hashes_copied_bytes_and_preserves_source_identity(tmp_path, monkeypatch):
    from emule_workspace import release
    output = tmp_path / "output"
    output.mkdir()
    directory = output / "report"
    directory.mkdir()
    executables = {}
    for role in ("core", "daemon", "runtime"):
        root = output / role
        root.mkdir()
        executables[role] = elf(root, machine=62)
    monkeypatch.setattr(android, "_runtime_dependencies", lambda *args: {"needed": ["libc.so"], "bundled": []})
    provenance = {"source": {"emulebbRust": {"commit": "1" * 40}}, "origin": "local-development", "workflow": None}
    result = android._export_tls_payload(None, [], "pinned", output, directory, provenance, executables,
                                         version="0.1.0-beta.2", channel="development")
    manifest = output / result["path"]
    assert release._sha256(manifest) == result["sha256"]
    value = json.loads(manifest.read_text())
    assert value["source"] == provenance["source"] and value["runtimeExecution"] == "not-run"
    assert value["schema"] == "emulebb.android.tls-payload/2"
    assert set(value["files"]) == {"core-tests", "daemon-tests", "emulebb-rust"}
    for name, identity in value["files"].items():
        assert identity["sha256"] == release._sha256(manifest.parent / name)
        assert identity["elf"]["elfMachine"] == 62 and identity["elf"]["pageSize"] == 16384


def test_tls_export_cannot_select_non_guest_abi():
    with pytest.raises(ValueError, match="x86_64 guest ABI"):
        android.validate_android(None, tls_payload=True)
