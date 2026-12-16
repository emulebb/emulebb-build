from dataclasses import replace
import json
from pathlib import Path
import struct
import tarfile

import pytest
from click.testing import CliRunner

from emule_workspace import cli
from emule_workspace import freebsd_portable as freebsd
from emule_workspace import linux_port_preflight
from emule_workspace.layout import build_ci_layout


@pytest.mark.parametrize("architecture", ["x64", "arm64"])
@pytest.mark.parametrize("hosted_job", [False, True])
def test_freebsd_cross_build_stages_audited_archive(tmp_path, monkeypatch, architecture, hosted_job):
    workspace = tmp_path / "workspace"
    rust, tooling, miniupnp, pcpnatpmp = (
        workspace / name for name in ("rust", "tooling", "miniupnp", "pcpnatpmp")
    )
    for path, content in {
        rust / "Cargo.toml": '[workspace.package]\nversion = "0.1.0"\n',
        rust / "Cargo.lock": "locked-input\n",
        rust / "rust-toolchain.toml": '[toolchain]\nchannel = "1.98.1"\n',
        rust / "LICENSE": "example license\n",
        rust / "emulebb-rust-settings.example.toml": 'listen = "127.0.0.1"\n',
        tooling / "docs/products/emulebb-rust/RELEASE-SCOPE.md": "example release scope\n",
        miniupnp / "miniupnpc/LICENSE": "MiniUPnP example license\n",
        pcpnatpmp / "COPYING": "NAT library example license\n",
    }.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    output = tmp_path / "output"
    output.mkdir()
    destination = output / "candidate"
    layout = replace(build_ci_layout(output_root=output), emule_workspace_root=workspace,
                     emulebb_rust_repo_root=rust, tooling_repo_root=tooling)
    source = "a" * 40
    provenance = {"source": {"emulebbRust": {"commit": source}}, "origin": "local-development"}
    monkeypatch.setattr(freebsd.sys, "platform", "linux")
    monkeypatch.setattr(freebsd.shutil, "which", lambda name: f"/toolchain/{name}")
    monkeypatch.setattr(freebsd.release, "_emulebb_rust_package_provenance", lambda *_: provenance)
    monkeypatch.setattr(freebsd.release, "_emulebb_rust_sbom_components", lambda *_: [])
    monkeypatch.setattr(freebsd.release, "_emulebb_rust_native_source_roots", lambda *_: (miniupnp, pcpnatpmp))
    target, machine, directory, sysroot_sha256 = freebsd.FREEBSD_PORTS[architecture]
    calls = []
    timeouts = []

    def download(url, destination, digest, *, progress_label):
        assert url == f"https://download.freebsd.org/releases/{directory}/15.1-RELEASE/base.txz"
        assert progress_label == "FreeBSD sysroot"
        assert digest == sysroot_sha256
        assert destination == output / "cache/freebsd-sysroots" / (digest + ".txz")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(b"verified test media")
        calls.append("verified sysroot")

    def run(command, *, check, timeout, cwd=None, env=None):
        assert check
        timeouts.append(timeout)
        if command[0] == "tar":
            assert calls == ["verified sysroot"]
            calls.append("extracted")
        elif command[0] == "rustup":
            assert command == ["rustup", "toolchain", "install", "1.98.1", "--profile", "minimal", "--target", target]
            calls.append("toolchain")
        elif command[:3] == ["cargo", "+1.98.1", "fetch"]:
            assert command == ["cargo", "+1.98.1", "fetch", "--locked"]
            calls.append("fetch")
        elif command[:3] == ["cargo", "+1.98.1", "build"]:
            assert {"--locked", "--offline", target} <= set(command)
            assert env["EMULEBB_SOURCE_REVISION"] == source
            assert env["EMULEBB_RELEASE_CHANNEL"] == "development"
            linker = Path(env[f"CARGO_TARGET_{target.replace('-', '_').upper()}_LINKER"])
            assert f"--target={target}15.1" in linker.read_text(encoding="utf-8")
            daemon = Path(command[command.index("--target-dir") + 1]) / target / "release" / "emulebb-rust"
            daemon.parent.mkdir(parents=True)
            header = bytearray(64)
            header[:8] = b"\x7fELF\x02\x01\x01\x09"
            struct.pack_into("<H", header, 18, machine)
            daemon.write_bytes(header + b"test daemon")
            calls.append("build")
        else:
            assert command[2] == str(rust / "tools/build_webui.py")
            assets = Path(command[command.index("--stage-dir") + 1])
            assert assets.parent == Path(command[command.index("--output-root") + 1])
            assets.mkdir()
            (assets / "index.html").write_text("<html></html>", encoding="utf-8")
            calls.append("webui")

    monkeypatch.setattr(freebsd, "download_verified", download)
    monkeypatch.setattr(freebsd.subprocess, "run", run)
    monkeypatch.setattr(freebsd.subprocess, "check_output", lambda *a, **kw:
                        "[Requesting program interpreter: /libexec/ld-elf.so.1]\n (NEEDED) [libc.so.7]")
    monkeypatch.setattr(freebsd.release, "_assert_emulebb_rust_package_provenance",
                        lambda *a: calls.append("source rechecked"))
    options = {"hosted_job": True} if hosted_job else {}
    archive = freebsd.build_freebsd_port(layout, architecture=architecture, version="0.1.0",
                                        expected_source_sha=source, destination=destination, **options)

    assert calls == ["verified sysroot", "extracted", "toolchain", "fetch", "build", "webui", "source rechecked"]
    assert timeouts == ([None] * 5 if hosted_job else [180, 600, 900, 5400, 900])
    assert archive.name == f"emulebb-rust-v0.1.0-freebsd-{architecture}.tar.zst"
    manifest = json.loads(archive.with_name(archive.name + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["target"] == target and manifest["sysrootSha256"] == sysroot_sha256
    assert manifest["sha256"] == freebsd.release._sha256(archive)
    assert manifest["source"] == provenance["source"] and manifest["channel"] == "development"
    with tarfile.open(archive, "r:zst") as bundle:
        assert bundle.getmember("emulebb-rust/emulebb-rust").mode == 0o755
        assert bundle.getmember("emulebb-rust/emulebb-rust-settings.toml").mode == 0o600
        assert bundle.getmember("emulebb-rust/webui/index.html").isfile()
        assert "emulebb-rust/emulebb-profile-init" not in bundle.getnames()
    assert (destination / "SHA256SUMS").is_file()


@pytest.mark.parametrize("error", ["machine", "loader", "libc"])
def test_freebsd_archive_rejects_wrong_abi(tmp_path, monkeypatch, error):
    daemon = tmp_path / "emulebb-rust"
    header = bytearray(64)
    header[:8] = b"\x7fELF\x02\x01\x01\x09"
    struct.pack_into("<H", header, 18, 183 if error == "machine" else 62)
    daemon.write_bytes(header)
    loader = "/lib64/ld-linux-x86-64.so.2" if error == "loader" else "/libexec/ld-elf.so.1"
    libc = "libc.so.6" if error == "libc" else "libc.so.7"
    monkeypatch.setattr(freebsd.subprocess, "check_output", lambda *a, **kw:
                        f"[Requesting program interpreter: {loader}]\n (NEEDED) [{libc}]")

    with pytest.raises(RuntimeError, match="wrong ELF ABI|wrong runtime loader or libc"):
        freebsd._verify_freebsd_daemon(daemon, 62)


@pytest.mark.parametrize(("command", "module", "producer", "option", "target"), [
    ("package-rust-linux-port-ci", linux_port_preflight, "package_linux_port",
     "--target", "s390x-unknown-linux-gnu"),
    ("package-rust-freebsd-port-ci", freebsd, "build_freebsd_port", "--architecture", "arm64"),
])
def test_hosted_port_commands_require_exact_source_and_use_selected_layout(
    tmp_path, monkeypatch, command, module, producer, option, target,
):
    workspace = tmp_path / "workspace"
    output = tmp_path / "output"
    output.mkdir()
    keys = ("EMULEBB_RUST_REPO", "EMULEBB_TOOLING_REPO", "MINIUPNP_ROOT", "PCPNATPMP_ROOT")
    for key in keys:
        path = workspace / key
        path.mkdir(parents=True)
        monkeypatch.setenv(key, str(path))
    monkeypatch.setattr(cli, "resolve_required_workspace_roots", lambda: (workspace, output))
    origin = {"origin": "local-development"}
    monkeypatch.setattr(freebsd.release, "_emulebb_rust_artifact_origin", lambda: origin)
    monkeypatch.setenv("RELEASE_CHANNEL", "nightly")
    source = "a" * 40
    archive = output / "candidate" / "archive.tar.zst"
    calls = []

    def produce(layout, **arguments):
        assert layout.emule_workspace_root == workspace and layout.output_root == output
        assert layout.emulebb_rust_repo_root == workspace / "EMULEBB_RUST_REPO"
        assert layout.tooling_repo_root == workspace / "EMULEBB_TOOLING_REPO"
        assert arguments["expected_source_sha"] == source
        assert arguments["destination"] == archive.parent
        assert arguments[option.removeprefix("--")] == target
        if module is freebsd:
            assert arguments["hosted_job"] is True
        calls.append("produced")
        return archive

    monkeypatch.setattr(cli, "_locked", lambda name, operation: operation)
    monkeypatch.setattr(module, producer, produce)
    arguments = [command, option, target, "--expected-source-sha", source, "--artifact-dir", str(archive.parent)]
    version = "0.1.0-nightly.20261208.gaaaaaaa"
    runner = CliRunner()
    local = runner.invoke(cli.main, [*arguments, "--release-version", version])
    assert local.exit_code == 1 and "requires a GitHub Actions Nightly" in local.output
    origin["origin"] = "github-actions"
    mismatched = runner.invoke(cli.main, [*arguments, "--release-version", "0.1.0-nightly.20261208.gbbbbbbb"])
    assert mismatched.exit_code == 1 and "bound to the exact Rust source" in mismatched.output
    assert calls == []

    accepted = runner.invoke(cli.main, [*arguments, "--release-version", version])
    assert accepted.exit_code == 0, accepted.output
    assert calls == ["produced"] and str(archive) in accepted.output

    monkeypatch.setenv("RELEASE_CHANNEL", "stable")
    origin["workflow"] = {"repository": "emulebb/emulebb-rust", "workflowSha": "b" * 40}
    stable_arguments = [*arguments, "--release-version", "0.1.0"]
    assert runner.invoke(cli.main, stable_arguments).exit_code == 1
    origin["workflow"]["workflowSha"] = source
    stable = runner.invoke(cli.main, stable_arguments)
    assert stable.exit_code == 0, stable.output
    assert calls == ["produced", "produced"]
