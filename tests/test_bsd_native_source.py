from __future__ import annotations

import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

import pytest

from emule_workspace import bsd_native_payload as bsd
from emule_workspace import bsd_native_source as source


def test_native_guest_commands_import_without_site_packages():
    subprocess.run(
        [sys.executable, "-S", "-B", "-c",
         "from emule_workspace import bsd_native_source, dragonfly_native, netbsd_native, openbsd_native"],
        cwd=Path(source.__file__).resolve().parents[1],
        check=True,
    )


@pytest.mark.parametrize(("target", "channel", "trial"), [
    ("aarch64-unknown-openbsd", "nightly", True),
    ("aarch64-unknown-openbsd", "stable", False),
    ("x86_64-unknown-openbsd", "nightly", False),
])
def test_openbsd_profile_trial_is_unpublished_only(tmp_path, monkeypatch, target, channel, trial):
    for setting in ("CARGO_PROFILE_RELEASE_OPT_LEVEL", "CARGO_PROFILE_RELEASE_LTO"):
        monkeypatch.delenv(setting, raising=False)
    env = source._build_environment(
        tools={tool: tmp_path / tool for tool in source.TOOLS},
        sources={"emulebbMiniupnp": tmp_path / "mini", "emulebbLibpcpnatpmp": tmp_path / "pcp"},
        cargo_home=tmp_path, version="0.1.1", channel=channel, source="f" * 40, target=target,
    )
    assert env.get("CARGO_PROFILE_RELEASE_OPT_LEVEL") == ("2" if trial else None)
    assert env.get("CARGO_PROFILE_RELEASE_LTO") == ("off" if trial else None)
    assert env["CARGO_INCREMENTAL"] == "0"


def test_netbsd_arm64_linker_drops_only_pkgsrc_libatomic_search_arguments(tmp_path):
    shell = shutil.which("sh")
    if shell is None:
        pytest.skip("requires a POSIX shell")
    compiler = tmp_path / "test compiler"
    compiler.write_text('#!/bin/sh\nprintf "<%s>\\n" "$@"\n', encoding="utf-8", newline="\n")
    compiler.chmod(0o755)
    inputs = {
        "tools": {"cc": compiler, "rustc": tmp_path / "rustc", "ar": tmp_path / "ar"},
        "sources": {"emulebbMiniupnp": tmp_path / "miniupnp", "emulebbLibpcpnatpmp": tmp_path / "pcp"},
        "cargo_home": tmp_path,
        "version": "0.1.0",
        "channel": "stable",
        "source": "a" * 40,
    }
    arm = source._build_environment(**inputs, target="aarch64-unknown-netbsd")
    arguments = ["file name.o", "-Wl,-R/usr/pkg/lib/libatomic", "-Wl,-R/usr/lib",
                 "-Wl,-L/usr/pkg/lib/libatomic", "-o", "target"]
    output = subprocess.check_output(
        [shell, arm["CARGO_TARGET_AARCH64_UNKNOWN_NETBSD_LINKER"], *arguments], text=True,
    )
    assert output.splitlines() == ["<file name.o>", "<-Wl,-R/usr/lib>", "<-o>", "<target>"]
    x64 = source._build_environment(**inputs, target="x86_64-unknown-netbsd")
    assert x64["CARGO_TARGET_X86_64_UNKNOWN_NETBSD_LINKER"] == str(compiler)


def _git(directory, *arguments):
    return subprocess.check_output(
        ["git", "-c", "user.name=Synthetic Fixture", "-c", "user.email=fixture@example.invalid",
         "-C", str(directory), *arguments], text=True, stderr=subprocess.DEVNULL,
    ).strip()


def _write(root, name, content):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


@pytest.fixture
def material_repositories(tmp_path):
    repositories = {name: tmp_path / name for name in bsd.SOURCES}
    files = {
        "emulebbRust": {
            "LICENSE": "synthetic license\n", "Cargo.toml": '[workspace.package]\nversion = "0.1.0"\n',
            "Cargo.lock": '[[package]]\nname = "synthetic"\nversion = "1.0.0"\n'
                          f'source = "{source.REGISTRY}"\nchecksum = "{"d" * 64}"\n',
            "emulebb-rust-settings.example.toml": "[rest]\n",
            "rust-toolchain.toml": '[toolchain]\nchannel = "1.98.1"\n',
            "webui/package-lock.json": "{}\n",
        },
        "emulebbBuild": {source.PRODUCER_PATH: Path(source.__file__).read_text(encoding="utf-8")},
        "emulebbTooling": {"docs/products/emulebb-rust/RELEASE-SCOPE.md": "synthetic scope\n"},
        "emulebbMiniupnp": {"miniupnpc/LICENSE": "synthetic MiniUPnP license\n"},
        "emulebbLibpcpnatpmp": {"COPYING": "synthetic PCP/NAT-PMP license\n"},
    }
    shas = {}
    for name in ("emulebbBuild", "emulebbTooling", "emulebbMiniupnp", "emulebbLibpcpnatpmp", "emulebbRust"):
        repo = repositories[name]
        repo.mkdir()
        if name == "emulebbRust":
            files[name]["tools/ci-toolchain.json"] = json.dumps({
                "python": "3.15.3", "node": "26.15.0", "npm": "12.2.3",
                "inputs": {tool: shas[material] for material, tool in source.COMPANION_PINS.items()},
            })
        for file, content in files[name].items():
            _write(repo, file, content)
        _git(repo, "init")
        _git(repo, "add", "--", *files[name])
        _git(repo, "commit", "-m", "Make synthetic BSD input")
        shas[name] = _git(repo, "rev-parse", "HEAD")
    return repositories, shas


@pytest.fixture
def source_bundle(tmp_path, material_repositories, monkeypatch):
    repos, expected = material_repositories
    real_run = source._run
    real_output = source.subprocess.check_output

    def run(command, **kwargs):
        if command[0] == "git":
            real_run(command, **kwargs)
        elif command[2].endswith("build_webui.py"):
            webui = Path(command[command.index("--stage-dir") + 1])
            output = Path(command[command.index("--output-root") + 1])
            assert webui.is_relative_to(output) and not kwargs["cwd"].is_relative_to(output)
            _write(webui, "index.html", "same-source WebUI\n")
            _write(webui, "assets/app.js", "same-source asset\n")
        else:
            assert command[:5] == ["cargo", "+1.98.1", "vendor", "--locked", "--versioned-dirs"]
            vendor = Path(command[-1])
            _write(vendor, "synthetic-1.0.0/.cargo-checksum.json", json.dumps({"package": "d" * 64, "files": {}}))

    def output(command, **kwargs):
        if command[0] == "node-fixture":
            return "v26.15.0\n"
        if command[0] == "npm-fixture":
            return "12.2.3\n"
        return real_output(command, **kwargs)

    monkeypatch.setattr(source, "_run", run)
    monkeypatch.setattr(source.platform, "python_version", lambda: "3.15.3")
    monkeypatch.setattr(source.shutil, "which", lambda name: f"{name}-fixture")
    monkeypatch.setattr(source.subprocess, "check_output", output)
    return source.prepare_bsd_source_bundle(
        repositories=repos, expected_materials=expected, version="0.1.0", channel="stable",
        output_root=tmp_path, destination=tmp_path / "bundle",
    )


def test_archive_requires_regular_non_redirected_members(tmp_path):
    archive = tmp_path / "unsafe.tar"
    with tarfile.open(archive, "w") as bundle:
        payload = tarfile.TarInfo("../bad")
        payload.size = 1
        bundle.addfile(payload, io.BytesIO(b"x"))
    with pytest.raises(RuntimeError, match="unsafe member"):
        source._extract(archive, tmp_path / "stage")


@pytest.mark.parametrize("link_target", ["../LICENSE", "../../LICENSE", "../missing"])
def test_miniupnp_alias_requires_a_regular_target_in_the_archive(tmp_path, link_target):
    archive = tmp_path / "miniupnp.tar"
    with tarfile.open(archive, "w") as bundle:
        alias = tarfile.TarInfo("miniupnpc/LICENSE")
        alias.type = tarfile.SYMTYPE
        alias.linkname = link_target
        bundle.addfile(alias)
        license_file = tarfile.TarInfo("LICENSE")
        license_file.size = 7
        bundle.addfile(license_file, io.BytesIO(b"license"))
    destination = tmp_path / "stage"
    if link_target != "../LICENSE":
        with pytest.raises(RuntimeError, match="unsafe member|archived regular file"):
            source._extract(archive, destination, internal_file_links=True)
        return
    source._extract(archive, destination, internal_file_links=True)
    alias = destination / "miniupnpc/LICENSE"
    assert alias.read_bytes() == b"license" and not alias.is_symlink()


def test_bundle_requires_clean_approved_revisions(material_repositories):
    repos, expected = material_repositories
    assert source._check_sources(repos, expected)["emulebbRust"]["commit"] == expected["emulebbRust"]
    _write(repos["emulebbTooling"], "untracked.md", "unsigned material\n")
    with pytest.raises(RuntimeError, match="worktree must be clean"):
        source._check_sources(repos, expected)
    with pytest.raises(RuntimeError, match="approved revision"):
        source._check_sources(repos, {**expected, "emulebbRust": "a" * 40})


def test_vendored_crate_requires_locked_checksum(tmp_path, material_repositories):
    repo = material_repositories[0]["emulebbRust"]
    vendor = tmp_path / "vendor"
    _write(vendor, "synthetic-1.0.0/.cargo-checksum.json", json.dumps({"package": "e" * 64, "files": {}}))
    with pytest.raises(RuntimeError, match="Vendored Cargo crate"):
        source._vendor_lockfiles(repo, vendor)


@pytest.mark.parametrize(("slug", "cargo_timeout"), [
    ("openbsd-arm64", None), ("openbsd-x64", 5_400), ("netbsd-arm64", None), ("netbsd-x64", 5_400),
])
def test_frozen_source_emits_existing_native_receipt(tmp_path, source_bundle, monkeypatch, slug, cargo_timeout):
    archive = source_bundle / "source-bundle.tar.gz"
    manifest = source_bundle / "source-bundle.json"
    bundle = source._read(manifest)
    assert bundle["bundle"]["sha256"] == source.release._sha256(archive)
    assert len({item["commit"] for item in bundle["source"].values()}) == 5
    toolchain = tmp_path / "toolchain.json"
    os_version, target, machine, _ = source.PORTS[slug]
    tools = {name: tmp_path / name for name in source.TOOLS}
    for name, path in tools.items():
        path.write_bytes(name.encode("ascii"))
    compiler_archive = tmp_path / "native-rust.tar.xz"
    compiler_archive.write_bytes(b"synthetic reviewed compiler archive")
    release_sha = bundle["source"]["emulebbRust"]["commit"]

    def output(command, **_kwargs):
        if Path(command[0]).name == "rustc":
            return f"release: 1.98.1\nhost: {target}\ncommit-hash: {'a' * 40}\n"
        if Path(command[0]).name == "cargo":
            return f"cargo 1.98.1 (1234abcd 2026-01-01)\nrelease: 1.98.1\nhost: {target}\n"
        assert command[1:] == ["--version"]
        return f"emulebb-rust 0.1.0 (stable; {slug.rsplit('-', 1)[1]}; {release_sha})\n"

    def build(command, *, env, cwd, timeout, openbsd_cargo, **_kwargs):
        assert command[1:6] == ["build", "--offline", "--locked", "--release", "--target"]
        assert timeout == cargo_timeout
        assert openbsd_cargo == (slug == "openbsd-arm64")
        cargo_config = Path(env["CARGO_HOME"]) / "config.toml"
        assert 'replace-with = "vendored-sources"' in cargo_config.read_text(encoding="utf-8")
        assert env["EMULEBB_SOURCE_REVISION"] == release_sha
        assert (Path(env["MINIUPNP_ROOT"]) / "miniupnpc/LICENSE").is_file()
        assert (cwd / "Cargo.lock").is_file()
        target_directory = Path(command[command.index("--target-dir") + 1])
        _write(target_directory, f"{target}/release/emulebb-rust", "synthetic native ELF fixture")

    monkeypatch.setattr(source, "_check_native_host", lambda _slug: (os_version, target, machine))
    monkeypatch.setattr(source.subprocess, "check_output", output)
    def admit(digest):
        return source.admit_bsd_toolchain(slug=slug, rust_version="1.98.1", tools=tools,
                                          materials=[(compiler_archive, "sha256", digest)],
                                          output_root=tmp_path, destination=toolchain)

    with pytest.raises(RuntimeError, match="material differs"):
        admit("e" * 64)
    assert not toolchain.exists()
    assert admit(source.release._sha256(compiler_archive)) == toolchain
    assert source._read(toolchain)["osVersion"] == os_version
    monkeypatch.setattr(source, "_run", build)
    monkeypatch.setattr(source.bsd, "audit_elf", lambda *_args, **_kwargs: ["libc.so.1"])
    monkeypatch.setattr(source, "openbsd_libraries", lambda *_args: ["libc.so.1"])
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    result = source.build_bsd_payload(
        archive=archive, expected_archive_sha256=source.release._sha256(archive),
        manifest=manifest, expected_manifest_sha256=source.release._sha256(manifest),
        toolchain_receipt=toolchain, expected_toolchain_sha256=source.release._sha256(toolchain),
        tools=tools, slug=slug, output_root=tmp_path, scratch_root=scratch,
        destination=tmp_path / "result", minimum_free_bytes=1,
    )
    receipt = result / "native-build.json"
    revisions, inventory = bsd.read_build_receipt(
        receipt, source.release._sha256(receipt), platform=slug, target=target, os_version=os_version,
        version="0.1.0", channel="stable", expected_source=release_sha,
    )
    assert revisions == bundle["source"]
    assert inventory["webui/index.html"] == bundle["files"]["webui/index.html"]
    assert bsd.NOTICES | {bsd.TEMPLATE} <= inventory.keys()
    assert (result / "SHA256SUMS").is_file()
    assert not list(scratch.iterdir())


@pytest.mark.parametrize(("cargo_release", "cargo_host"), [
    ("1.98.1", "x86_64-unknown-openbsd"),
    ("1.98.0", "x86_64-unknown-openbsd"),
    ("1.98.1", "aarch64-unknown-openbsd"),
])
def test_openbsd_cargo_admits_source_tarball_version_with_exact_host(tmp_path, monkeypatch, cargo_release, cargo_host):
    target = "x86_64-unknown-openbsd"
    tools = {name: tmp_path / name for name in source.TOOLS}
    for name in tools:
        _write(tmp_path, name, name)
    material = tmp_path / "toolchain-inputs.json"
    _write(tmp_path, material.name, "{}")
    output = tmp_path / "toolchain.json"

    def version(command, **_kwargs):
        assert command[1:] == ["--version", "--verbose"]
        if Path(command[0]).name == "rustc":
            return f"release: 1.98.1\nhost: {target}\ncommit-hash: {'a' * 40}\n"
        return f"cargo 1.98.1 (built from a source tarball)\nrelease: {cargo_release}\nhost: {cargo_host}\n"

    monkeypatch.setattr(source, "_check_native_host", lambda _slug: ("8.0", target, 62))
    monkeypatch.setattr(source.subprocess, "check_output", version)

    def admit():
        return source.admit_bsd_toolchain(
            slug="openbsd-x64", rust_version="1.98.1", tools=tools,
            materials=[(material, "sha256", source.release._sha256(material))],
            output_root=tmp_path, destination=output,
        )

    if (cargo_release, cargo_host) == ("1.98.1", target):
        assert admit() == output
    else:
        with pytest.raises(RuntimeError, match="Cargo differs"):
            admit()
        assert not output.exists()


def test_guest_rejects_wrong_bundle_digest_before_running_tools(tmp_path, source_bundle, monkeypatch):
    archive = source_bundle / "source-bundle.tar.gz"
    manifest = source_bundle / "source-bundle.json"
    monkeypatch.setattr(source, "_check_native_host", lambda slug: ("11.1", "aarch64-unknown-netbsd", 183))
    with pytest.raises(RuntimeError, match="source bundle differs"):
        source.build_bsd_payload(
            archive=archive, expected_archive_sha256="f" * 64,
            manifest=manifest, expected_manifest_sha256=source.release._sha256(manifest),
            toolchain_receipt=tmp_path / "missing.json", expected_toolchain_sha256="f" * 64,
            tools={}, slug="netbsd-arm64", output_root=tmp_path, scratch_root=tmp_path / "scratch",
            destination=tmp_path / "blocked", minimum_free_bytes=1,
        )
    assert not (tmp_path / "blocked").exists()


def test_cargo_timeout_reports_bounded_progress_without_paths(tmp_path, monkeypatch):
    log = tmp_path / "cargo-build.log"
    log.write_bytes(
        b'   Compiling first v1.0.0\n{"reason":"compiler-artifact","path":"/private/target"}\n'
        b'   Compiling second v2.0.0 (/private/source)\n   Compiling bad/path v1.0.0\n'
    )
    monkeypatch.setattr(source.time, "time", lambda: log.stat().st_mtime + 43)
    assert source._cargo_timeout_progress(log) == "EMULEBB_BSD_CARGO_PROGRESS 1 43 second"


def test_openbsd_cargo_snapshot_reports_only_compiler_workers_in_the_selected_group(monkeypatch):
    snapshot = (
        "91 R+ 1:14.05 /usr/local/bin/rustc --crate-name emulebb_rest /private/rest.rs\n"
        "91 S 0:03.40 /usr/bin/ld.lld /private/payload\n"
        "90 R 5:00.00 /usr/local/bin/rustc --crate-name unrelated\n"
        "91 R 0:00.00 /usr/bin/doas /private/other\n"
        "91 S 0:01.00 /usr/local/bin/rustc --crate-name /private/malformed\n"
    )
    monkeypatch.setattr(source.subprocess, "check_output", lambda *args, **kwargs: snapshot)
    assert source._openbsd_cargo_workers(91) == [
        "EMULEBB_BSD_CARGO_WORKER rustc emulebb_rest R 1:14.05",
        "EMULEBB_BSD_CARGO_WORKER ld.lld unknown S 0:03.40",
        "EMULEBB_BSD_CARGO_WORKER rustc unknown S 0:01.00",
    ]


def test_openbsd_cargo_live_cpu_snapshot_requires_owned_group_and_valid_workers(monkeypatch):
    started = "Tue Dec 15 10:17:23 2026"
    leader = f"91 91 {started} 0:00.01 cargo\n"
    first = f"91 92 {started} 133:11.54 rustc\n"
    unrelated = f"90 93 {started} 0:50.00 rustc\n"
    linker = f"91 94 {started} 0:02.30 ld.lld\n"
    snapshot = leader + first + unrelated + linker

    def check_output(args, **kwargs):
        assert args[-2:] == ["-o", "ucomm="]
        assert "command=" not in args and kwargs["timeout"] == 10
        return snapshot

    monkeypatch.setattr(source.subprocess, "check_output", check_output)
    assert source._openbsd_rustc_cpu_times(91) == {("92", started): 799154}
    snapshot = leader + unrelated + linker
    assert source._openbsd_rustc_cpu_times(91) == {}
    snapshot = first
    assert source._openbsd_rustc_cpu_times(91) is None
    snapshot = leader + f"91 92 {started} 0:99.50 rustc\n"
    assert source._openbsd_rustc_cpu_times(91) is None
    snapshot = leader + "".join(f"91 {pid} {started} 0:00.01 rustc\n" for pid in range(92, 109))
    assert source._openbsd_rustc_cpu_times(91) is None


def test_openbsd_cargo_live_cpu_snapshot_suppresses_failed_process_probe(monkeypatch):
    def check_output(*args, **kwargs):
        raise subprocess.TimeoutExpired("ps", 10)

    monkeypatch.setattr(source.subprocess, "check_output", check_output)
    assert source._openbsd_rustc_cpu_times(91) is None


def test_openbsd_cargo_live_activity_only_counts_complete_private_artifact_events(tmp_path, monkeypatch):
    log = tmp_path / "cargo.log"
    assert source._openbsd_cargo_log_activity(log) is None
    log.write_bytes(b'{"reason":"compiler-artifact","path":"/private/target"}\n'
                    b'{"reason":"compiler-artifact","incomplete"')
    monkeypatch.setattr(source.time, "time", lambda: log.stat().st_mtime + 123456)
    assert source._openbsd_cargo_log_activity(log) == (1, 99999)


def test_openbsd_cargo_live_sample_counts_only_observed_cpu_advances(monkeypatch, capsys, tmp_path):
    old_worker = ("92", "old")
    unchanged_worker = ("93", "old")
    new_worker = ("92", "new")
    samples = iter((
        {old_worker: 100, unchanged_worker: 80},
        {old_worker: 120, unchanged_worker: 80},
        {new_worker: 900},
        None,
        {new_worker: 901},
        {new_worker: 902},
        {new_worker: 903},
    ))
    activity = iter(((23, 300), (24, 101), None, (25, 301)))
    monkeypatch.setattr(source, "_openbsd_rustc_cpu_times", lambda group: next(samples))
    monkeypatch.setattr(source, "_openbsd_cargo_log_activity", lambda path: next(activity))

    class SamplerStop:
        intervals = iter((False, False, False, False, False, False, True))

        def wait(self, seconds):
            assert seconds == 300
            return next(self.intervals)

        def is_set(self):
            return False

    source._sample_openbsd_cargo(91, tmp_path / "private.log", SamplerStop())
    assert capsys.readouterr().out == (
        "EMULEBB_BSD_CARGO_SAMPLE 23 300 2 1\n"
        "EMULEBB_BSD_CARGO_SAMPLE 24 101 1 0\n"
        "EMULEBB_BSD_CARGO_SAMPLE 25 301 1 1\n"
    )


def test_openbsd_late_cargo_sample_emits_only_bounded_active_workers(monkeypatch, capsys, tmp_path):
    activity = iter(((299, 12), (300, 20)))
    monkeypatch.setattr(source, "_openbsd_rustc_cpu_times", lambda group: {("12", "one"): 1})
    monkeypatch.setattr(source, "_openbsd_cargo_log_activity", lambda path: next(activity))
    snapshots = []

    def workers(group):
        snapshots.append(group)
        return ["EMULEBB_BSD_CARGO_WORKER rustc emulebb_daemon R 10:03.22"]

    monkeypatch.setattr(source, "_openbsd_cargo_workers", workers)

    class Stop:
        intervals = iter((False, False, True))

        def wait(self, seconds):
            assert seconds == 300
            return next(self.intervals)

        def is_set(self):
            return False

    source._sample_openbsd_cargo(91, tmp_path / "private.log", Stop())
    assert snapshots == [91]
    assert capsys.readouterr().out.splitlines() == [
        "EMULEBB_BSD_CARGO_SAMPLE 299 12 1 0",
        "EMULEBB_BSD_CARGO_SAMPLE 300 20 1 0",
        "EMULEBB_BSD_CARGO_ACTIVE rustc emulebb_daemon R 10:03.22",
    ]


def test_openbsd_cargo_timeout_observes_workers_before_group_cleanup(tmp_path, monkeypatch, capsys):
    actions = []

    class Cargo:
        pid = 91

        def __enter__(self):
            return self

        def __exit__(self, *args):
            actions.append("reaped")

        def wait(self, *, timeout):
            assert timeout == 1_800
            raise source.subprocess.TimeoutExpired(["cargo"], timeout)

    def launch(*args, **kwargs):
        assert kwargs["start_new_session"] is True
        return Cargo()

    def snapshot(pid):
        actions.append(("snapshot", pid))
        return ["EMULEBB_BSD_CARGO_WORKER rustc emulebb_rest R 1:14.05"]

    monkeypatch.setattr(source.subprocess, "Popen", launch)
    monkeypatch.setattr(source, "_openbsd_cargo_workers", snapshot)
    monkeypatch.setattr(source, "Thread", lambda **kwargs: pytest.fail("short probe must keep its original wait"))
    monkeypatch.setattr(source.signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(source.os, "killpg", lambda pid, sig: actions.append(("kill", pid, sig)), raising=False)
    with pytest.raises(RuntimeError) as failure:
        source._run(["cargo"], cwd=tmp_path, log=tmp_path / "cargo.log", timeout=1_800, openbsd_cargo=True)

    assert isinstance(failure.value.__cause__, source.subprocess.TimeoutExpired)
    assert actions == [("snapshot", 91), ("kill", 91, 9), "reaped"]
    assert capsys.readouterr().out == "EMULEBB_BSD_CARGO_WORKER rustc emulebb_rest R 1:14.05\n"


@pytest.mark.parametrize("return_code", [0, 1])
def test_openbsd_cargo_without_inner_timeout_keeps_logging_and_exit_status(tmp_path, monkeypatch, return_code):
    from unittest.mock import MagicMock

    context = MagicMock()
    cargo = context.__enter__.return_value
    cargo.pid = 91
    cargo.wait.return_value = return_code
    sampler = MagicMock()
    launcher = MagicMock(return_value=sampler)

    def launch(command, **options):
        assert command == ["cargo"]
        assert options["start_new_session"] is True
        assert options["stderr"] == subprocess.STDOUT
        options["stdout"].write(b"private Cargo output")
        return context

    monkeypatch.setattr(source.subprocess, "Popen", launch)
    monkeypatch.setattr(source, "Thread", launcher)
    log = tmp_path / "cargo.log"
    if return_code == 0:
        source._run(["cargo"], cwd=tmp_path, log=log, timeout=None, openbsd_cargo=True)
    else:
        with pytest.raises(RuntimeError) as failure:
            source._run(["cargo"], cwd=tmp_path, log=log, timeout=None, openbsd_cargo=True)
        assert isinstance(failure.value.__cause__, subprocess.CalledProcessError)
        assert failure.value.__cause__.returncode == return_code
    cargo.wait.assert_called_once_with(timeout=None)
    launch_options = launcher.call_args.kwargs
    assert launch_options["daemon"] is True and launch_options["target"] is source._sample_openbsd_cargo
    assert launch_options["args"][:2] == (91, log) and launch_options["args"][2].is_set()
    sampler.start.assert_called_once_with()
    sampler.join.assert_not_called()
    assert log.read_bytes() == b"private Cargo output"


def test_native_cargo_failure_reports_only_bounded_rust_identity(tmp_path):
    log = tmp_path / "cargo.log"
    record = {"reason": "compiler-message", "target": {"name": "emulebb_daemon"},
              "message": {"level": "error", "code": {"code": "E0308"}, "rendered": "raw developer path",
                          "spans": [{"is_primary": True, "file_name": "/sensitive/work/crates/network.rs",
                                     "line_start": 23}]}}
    log.write_text('{"reason":"compiler-message",\n' + json.dumps(record, separators=(",", ":")) + "\n")
    assert source._cargo_failure_identity(log) == "rust E0308 emulebb_daemon network.rs 23"
    record["message"]["code"] = None
    log.write_text(json.dumps(record) + "\n")
    assert source._cargo_failure_identity(log) == "rust none emulebb_daemon network.rs 23"
    assert source._cargo_failure_identity(tmp_path / "absent") == "cargo"


def test_native_cargo_failure_reports_build_script_and_c_location(tmp_path):
    log = tmp_path / "cargo.log"
    log.write_text("error: failed to run custom build command for `emulebb-miniupnpc-sys v0.1.0 (/private/tree)`\n"
                   "cargo:warning=/private/source/minissdpc.c:132:15: error: use of undeclared identifier 'value'\n")
    assert source._cargo_failure_identity(log) == "native emulebb-miniupnpc-sys minissdpc.c 132"
    log.write_text("error: could not execute process `/private/path`\n")
    assert source._cargo_failure_identity(log) == "cargo execute"
    log.write_text("error: could not compile `emulebb-daemon` (bin `emulebb-rust`)\n")
    assert source._cargo_failure_identity(log) == "cargo crate emulebb-daemon"
    log.write_text("process didn't exit successfully: `/private/rustc ...` (signal: 11, SIGSEGV)\n")
    assert source._cargo_failure_identity(log) == "cargo signal sigsegv"
    log.write_text("error: could not compile `emulebb-daemon`\n"
                   "  process exited (signal: 10, SIGBUS)\n")
    assert source._cargo_failure_identity(log) == "cargo signal sigbus emulebb-daemon"


def test_native_cargo_failure_ignores_optional_c_compiler_probes(tmp_path):
    log = tmp_path / "cargo.log"
    log.write_text(
        "error: failed to run custom build command for `aws-lc-sys v0.45.0 (/private/tree)`\n"
        "cargo:warning=/private/source/compiler_features_tests/c11.c:24:1: error: feature probe failed\n"
        "cargo:warning=/private/source/crypto/refcount.c:42:5: error: compilation failed\n"
    )
    assert source._cargo_failure_identity(log) == "native aws-lc-sys refcount.c 42"


@pytest.mark.parametrize(("output", "expected"), [
    ("  process didn't exit successfully: `/private/build/script` (exit status: 1)\n",
     "buildscript aws-lc-sys exit 1"),
    ("  process didn't exit successfully: `/private/build/script` (signal: 9 (SIGKILL))\n",
     "buildscript aws-lc-sys signal sigkill"),
    ("cargo:warning=/private/source/crypto/aarch64.S:30: Error: unsupported instruction\n",
     "native aws-lc-sys aarch64.S 30"),
    ("cargo:warning=/private/source/crypto/aarch64.S:21: fatal error: /private/path/header.h: No such file or directory\n",
     "native aws-lc-sys aarch64.S 21 missing-include"),
    ("cargo:warning=/private/source/crypto/aarch64.S:24: Error: unknown pseudo-op: `.private_directive`\n",
     "native aws-lc-sys aarch64.S 24 directive"),
])
def test_native_build_script_reports_an_assembler_location_or_exit(tmp_path, output, expected):
    log = tmp_path / "cargo.log"
    log.write_text("error: failed to run custom build command for `aws-lc-sys v0.45.0 (/private/tree)`\n" + output)
    assert source._cargo_failure_identity(log) == expected


def test_buildscript_panic_reports_the_source_location_without_the_path_or_message(tmp_path):
    log = tmp_path / "cargo.log"
    log.write_text(
        "error: failed to run custom build command for `aws-lc-sys v0.45.0 (/private/tree)`\n"
        "cargo:warning=/private/source/compiler_features_tests/c11.c:24:1: error: feature probe failed\n"
        "thread 'main' (765) panicked at /private/source/builder/main.rs:812:9:\n"
        "private error detail\n",
        encoding="utf-8",
    )
    assert source._cargo_failure_identity(log) == "rust none aws-lc-sys main.rs 812"


@pytest.mark.parametrize(("note", "identity"), [
    ("ld: cannot find -lutil: No such file", "missing-library emulebb-rust util"),
    ("ld: undefined reference to 'getifaddrs'", "undefined-symbol emulebb-rust getifaddrs"),
    ("ld: undefined reference to /private/build/file", "undefined-symbol emulebb-rust"),
    ("ld: unrecognized option '/private/build/flag'", "unsupported-option emulebb-rust"),
])
def test_native_cargo_linker_failure_preserves_only_reviewed_fields(tmp_path, note, identity):
    log = tmp_path / "cargo.log"
    message = {"level": "error", "message": "linking with cc failed: exit status: 1",
               "children": [{"level": "note", "message": note}], "spans": []}
    log.write_text(json.dumps({"reason": "compiler-message", "target": {"name": "emulebb-rust"},
                               "message": message}) + "\n")
    assert source._cargo_failure_identity(log) == f"cargo linker {identity}"
