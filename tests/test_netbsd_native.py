import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile

import pytest
import yaml

from emule_workspace import bsd_native_payload as bsd, netbsd_native as native, release


@pytest.fixture
def netbsd_staging_steps():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-netbsd-toolchain.yml"
    steps = yaml.safe_load(workflow.read_bytes())["jobs"]["native"]["steps"]
    return {step["name"]: step["run"] for step in steps if "run" in step and step.get("name", "").startswith("Stage ")}


def test_netbsd_staging_uses_https_with_connection_and_inactivity_retry(netbsd_staging_steps):
    commands = [shlex.split(line) for step in netbsd_staging_steps.values()
                for line in step.replace("\\\n", " ").splitlines() if line.strip().startswith("curl ")]
    assert len(commands) == 2
    for command in commands:
        for option, value in (("--proto", "=https"), ("--proto-redir", "=https"), ("--connect-timeout", "20"),
                              ("--speed-limit", "1"), ("--speed-time", "90"), ("--retry", "2")):
            assert command[command.index(option) + 1] == value
        assert "--retry-connrefused" in command
        assert "--max-time" not in command and "--retry-max-time" not in command
    rust = netbsd_staging_steps["Stage official NetBSD boot media and pinned Rust packages"]
    pkgsrc = netbsd_staging_steps["Stage the verified pkgsrc prerequisite closure"]
    assert "https://cdn.netbsd.org/pub/pkgsrc/distfiles/LOCAL_PORTS/rust" in rust
    assert "https://cdn.netbsd.org/pub/pkgsrc/packages/NetBSD/$arch/11.0_2026Q3/All/$name" in pkgsrc
    assert pkgsrc.index("sha512sum -c --status -") < pkgsrc.index('mv -- "$partial" "$file"')


@pytest.mark.parametrize(("architecture", "baseline", "version"), [
    ("arm64", "false", "1.98.1"), ("x64", "true", "1.98.1"), ("x64", "false", "1.101.0"),
])
@pytest.mark.parametrize(("body", "curl_exit", "status"), [
    ("pinned fixture", 0, 0), ("corrupt fixture", 0, 1), ("truncated", 7, 7),
])
def test_netbsd_rust_staging_publishes_only_verified_complete_files(
        tmp_path, netbsd_staging_steps, body, curl_exit, status, architecture, baseline, version):
    shell = shutil.which("sh") or subprocess.check_output(["git", "var", "GIT_SHELL_PATH"], text=True).strip()
    command = netbsd_staging_steps["Stage official NetBSD boot media and pinned Rust packages"]
    downloads = command[command.index("download() (\n"):]
    if architecture == "arm64":
        names = [f"rust-{version}-aarch64-unknown-netbsd.tar.xz", f"rust-std-{version}-aarch64-unknown-netbsd.tar.xz"]
        algorithm = "sha512"
    else:
        names = [f"rust-{version}-x86_64-unknown-netbsd.tar.xz"]
        algorithm = "sha256"
    wanted = hashlib.new(algorithm, b"pinned fixture").hexdigest()
    module = tmp_path / "emule_test_harness"
    module.mkdir()
    pins = {(architecture, version): [(name, algorithm, wanted) for name in names]}
    (module / "netbsd_guest_boot.py").write_text(f"_RUST_INPUTS = {pins!r}\n", encoding="utf-8")
    (tmp_path / "rust").mkdir()
    setup = r"""
set -eu
PATH=/usr/bin:$PATH
root=.
python() { "$FIXTURE_PYTHON" "$@"; }
curl() {
    while [ "$1" != --output ]; do shift; done
    printf '%s' "$FIXTURE_BYTES" > "$2"
    return "$FIXTURE_CURL_EXIT"
}
"""
    result = subprocess.run([shell, "-s"], input=(setup + downloads).encode(), cwd=tmp_path, capture_output=True,
                            env={**os.environ, "FIXTURE_PYTHON": Path(sys.executable).as_posix(),
                                 "NETBSD_ARCH": architecture, "BASELINE_BUILD": baseline,
                                 "FIXTURE_BYTES": body, "FIXTURE_CURL_EXIT": str(curl_exit)}, timeout=10)
    assert result.returncode == status, result.stderr.decode()
    assert {path.name: path.read_bytes() for path in (tmp_path / "rust").iterdir()} == (
        {name: b"pinned fixture" for name in names} if status == 0 else {})


@pytest.fixture(params=["x64", "arm64"])
def inputs(tmp_path, monkeypatch, request):
    architecture = request.param
    target, cpu, machine = native.NETBSD_PORTS[architecture]
    monkeypatch.setattr(native.sys, "platform", "netbsd11")
    monkeypatch.setattr(native.platform, "release", lambda: "11.1")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    tool, libc = tmp_path / "pkg_create", tmp_path / "libc.so.12"
    tool.write_bytes(b"NetBSD package tool")
    libc.write_bytes(b"NetBSD shared library")
    monkeypatch.setattr(native, "_BASE_LIBRARIES", (tmp_path,))

    def read(command, **kwargs):
        assert kwargs["text"] and kwargs["timeout"] > 0
        if command == ["/sbin/sysctl", "-n", "hw.machine_arch"]:
            return cpu + "\n"
        if command == [str(tool), "-V"]:
            return "20250513\n"
        assert command[:3] == ["/usr/bin/readelf", "-l", "-d"]
        interpreter = "/usr/libexec/ld.elf_so" if architecture == "x64" else "/libexec/ld.elf_so"
        return f"[Requesting program interpreter: {interpreter}]\n (NEEDED) Shared library: [libc.so.12]\n"

    monkeypatch.setattr(native.subprocess, "check_output", read)
    payload = tmp_path / "payload"
    for relative in bsd.NOTICES | {bsd.TEMPLATE, "webui/index.html", "webui/assets/style.css"}:
        path = payload / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(relative, encoding="utf-8")
    elf = bytearray(64)
    elf[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", elf, 18, machine)
    (payload / "emulebb-rust").write_bytes(elf)
    source, receipt = "a" * 40, tmp_path / "build.json"
    receipt.write_text(json.dumps({
        "schema": "emulebb.rust.netbsd-native-build/1", "sourceDirty": False, "platform": f"netbsd-{architecture}",
        "osVersion": "11.1", "target": target, "version": "0.1.0", "channel": "stable",
        "source": {name: {"commit": source} for name in bsd.SOURCES},
        "files": {path.relative_to(payload).as_posix(): {"sizeBytes": path.stat().st_size, "sha256": release._sha256(path)}
                  for path in payload.rglob("*") if path.is_file()},
    }), encoding="utf-8")
    return {
        "payload": payload, "build_receipt": receipt, "expected_receipt_sha256": release._sha256(receipt),
        "expected_source_sha": source, "version": "0.1.0", "channel": "stable", "architecture": architecture,
        "pkg_create": tool, "pkg_create_sha256": release._sha256(tool), "output_root": tmp_path,
        "destination": tmp_path / "release",
    }


def _pkg_create(*, tamper=None):
    def run(command, *, cwd, check):
        assert command[1:4] == ["-F", "xz", "-B"]
        assert command[5] == "-p" and command[7:13] == ["-I", "/usr/pkg", "-u", "root", "-g", "wheel"]
        assert command[-1] == "emulebb-rust-0.1.0.tgz" and check
        stage = Path(command[6])
        paths = Path(command[command.index("-f") + 1]).read_text().splitlines()
        assert set(paths) == {path.relative_to(stage).as_posix() for path in stage.rglob("*") if path.is_file()}
        assert all(not name.startswith("@") and "rc.d" not in name for name in paths)
        assert (stage / bsd.LAUNCHER).read_text().endswith(f'exec /usr/pkg/{bsd.DAEMON} "$@"\n')
        assert '--profile "$HOME/.emulebb-rust"' in (stage / bsd.DOCS / "README.txt").read_text()
        build_info = Path(command[4]).read_text()
        contents = ["@cwd /usr/pkg", "@name emulebb-rust-0.1.0", *paths, "@cwd /usr/pkg"]
        contents.extend(part for name in ("+COMMENT", "+DESC", "+BUILD_INFO") for part in ("@ignore", name))
        if tamper == "hook":
            contents.append("@exec exit 1")
        if tamper == "prefix":
            contents.insert(1, "@cwd /etc")
        if tamper == "build-info":
            build_info = build_info.replace("OS_VERSION=11.1", "OS_VERSION=11.0")

        def add(output, name, body, mode):
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(body), mode
            member.uname, member.gname = "root", "wheel"
            output.addfile(member, BytesIO(body))

        with tarfile.open(cwd / command[-1], "w:xz") as output:
            for name, text in {
                "+CONTENTS": "\n".join(contents) + "\n", "+COMMENT": "eMuleBB Rust", "+DESC": "A test package",
                "+BUILD_INFO": build_info,
            }.items():
                add(output, name, text.encode(), 0o644)
            for path in paths:
                body = (stage / path).read_bytes()
                if tamper == "payload" and path.endswith("webui/index.html"):
                    body = b"!" + body[1:]
                add(output, path, body, 0o755 if path in {bsd.DAEMON, bsd.LAUNCHER} else 0o644)
    return run


def test_netbsd_creates_xz_compressed_native_tgz_with_exact_materials(inputs, monkeypatch):
    monkeypatch.setattr(native.subprocess, "run", _pkg_create())
    artifact = native.build_netbsd_native(**inputs)
    assert artifact.name == f"emulebb-rust-v0.1.0-netbsd-{inputs['architecture']}.tgz"
    manifest = json.loads(artifact.with_name(artifact.name + ".manifest.json").read_bytes())
    assert manifest["sha256"] == release._sha256(artifact)
    assert manifest["buildReceiptSha256"] == inputs["expected_receipt_sha256"]
    assert manifest["pkgCreateSha256"] == inputs["pkg_create_sha256"]
    assert manifest["baseLibraries"] == ["libc.so.12"]
    assert manifest["source"]["emulebbRust"]["commit"] == inputs["expected_source_sha"]


@pytest.mark.parametrize(("field", "value", "message"), [
    ("pkg_create_sha256", "f" * 64, "pkg_create tool differs"),
    ("expected_receipt_sha256", "f" * 64, "build receipt differs"),
    ("expected_source_sha", "f" * 40, "Rust source does not match"),
])
def test_netbsd_requires_exact_identity(inputs, monkeypatch, field, value, message):
    monkeypatch.setattr(native.subprocess, "run", lambda *args, **kwargs: pytest.fail("pkg_create ran"))
    with pytest.raises(RuntimeError, match=message):
        native.build_netbsd_native(**{**inputs, field: value})
    assert not inputs["destination"].exists()


@pytest.mark.parametrize(("tamper", "message"), [
    ("payload", "package member differs"), ("hook", "packing list differs"),
    ("prefix", "packing list differs"), ("build-info", "metadata changed"),
])
def test_netbsd_readback_rejects_changed_package(inputs, monkeypatch, tamper, message):
    monkeypatch.setattr(native.subprocess, "run", _pkg_create(tamper=tamper))
    with pytest.raises(RuntimeError, match=message):
        native.build_netbsd_native(**inputs)
    assert not inputs["destination"].exists()
