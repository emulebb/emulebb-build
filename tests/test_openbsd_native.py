from io import BytesIO
import json
from pathlib import Path
import struct
import tarfile

import pytest

from emule_workspace import openbsd_native as native


@pytest.fixture(params=["x64", "arm64"])
def prepared(tmp_path, monkeypatch, request):
    architecture = request.param
    target, arches, elf_machine = native.OPENBSD_PORTS[architecture]
    monkeypatch.setattr(native.sys, "platform", "openbsd8")
    monkeypatch.setattr(native.platform, "machine", lambda: arches.split(",")[-1])
    monkeypatch.setattr(native.platform, "release", lambda: "8.0")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    libc = tmp_path / "base/libc.so.104.0"
    libc.parent.mkdir()
    libc.write_bytes(b"OpenBSD base libc")
    monkeypatch.setattr(native, "_BASE_LIBRARIES", libc.parent)

    def audit(command, **kwargs):
        assert command[:3] == ["/usr/bin/readelf", "-l", "-d"]
        assert kwargs == {"text": True, "timeout": 30}
        assert Path(command[3]).name == "emulebb-rust"
        return "[Requesting program interpreter: /usr/libexec/ld.so]\n (NEEDED) Shared library: [libc.so.104.0]\n"

    monkeypatch.setattr(native.subprocess, "check_output", audit)
    payload = tmp_path / "payload"
    for name in native._DOCUMENTS | {native._TEMPLATE, "webui/index.html", "webui/assets/app.js"}:
        app_file = payload / name
        app_file.parent.mkdir(parents=True, exist_ok=True)
        app_file.write_text(name, encoding="utf-8")
    executable = bytearray(64)
    executable[:8] = b"\x7fELF\x02\x01\x01\x0c"
    struct.pack_into("<H", executable, 18, elf_machine)
    (payload / "emulebb-rust").write_bytes(executable)
    tool = tmp_path / "pkg_create"
    tool.write_bytes(b"pinned native tool")
    source = "a" * 40
    build_receipt = tmp_path / "build.json"
    build_receipt.write_text(json.dumps({
        "schema": "emulebb.rust.openbsd-native-build/1", "sourceDirty": False, "osVersion": "8.0",
        "target": target, "platform": f"openbsd-{architecture}", "version": "0.1.0", "channel": "stable",
        "source": {name: {"commit": source} for name in native._SOURCE_REPOSITORIES},
        "files": {path.relative_to(payload).as_posix(): {"sha256": native.release._sha256(path), "sizeBytes": path.stat().st_size}
                  for path in payload.rglob("*") if path.is_file()},
    }), encoding="utf-8")
    return {
        "payload": payload, "build_receipt": build_receipt, "expected_receipt_sha256": native.release._sha256(build_receipt),
        "expected_source_sha": source, "version": "0.1.0", "channel": "stable", "architecture": architecture,
        "pkg_create": tool, "pkg_create_sha256": native.release._sha256(tool),
        "output_root": tmp_path, "destination": tmp_path / "release",
    }


def _mock_pkg_create(options, tampering=None):
    def create(command, *, cwd, check, timeout):
        _, arches, _ = native.OPENBSD_PORTS[options["architecture"]]
        assert command[:4] == [str(options["pkg_create"]), "-A", arches, "-B"]
        assert command[5:8] == ["-p", "/usr/local", "-d"]
        assert "FULLPKGPATH=net/emulebb-rust" in command and "PORTSDIR=/usr/ports" in command
        assert command[-3:] == ["-W", "c.104.0", "emulebb-rust-0.1.0.tgz"]
        assert check and timeout == 300
        assert "headless" in Path(command[8]).read_text(encoding="utf-8").lower()
        stage = Path(command[4]) / "usr/local"
        plist = Path(command[command.index("-f") + 1]).read_text(encoding="utf-8")
        assert f"@bin {native._DAEMON}" in plist
        assert "@dir libexec/emulebb-rust/webui\n" in plist
        assert "@sample" not in plist and "rc.d" not in plist and "@exec" not in plist
        assert (stage / native._DAEMON).is_file()
        assert (stage / native._APP / "webui/index.html").is_file()
        assert (stage / native._DOCS / "settings.example.toml").is_file()
        guide = (stage / native._DOCS / "README.txt").read_text(encoding="utf-8")
        assert 'emulebb-rust --profile "$HOME/.emulebb-rust"' in guide and "removal leaves profile data intact" in guide
        contents = f"@name emulebb-rust-0.1.0\n@arch {arches}\n+DESC\n@wantlib c.104.0\n@cwd /usr/local\n{plist}"
        if tampering == "install-script":
            contents += "@exec-add exit 1\n"
        elif tampering == "unregistered-payload":
            contents = contents.replace("bin/emulebb-rust\n", "bin/other-daemon\n")

        def add_member(bundle, name, body, mode):
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(body), mode
            bundle.addfile(member, BytesIO(body))

        with tarfile.open(cwd / command[-1], "w:gz") as bundle:
            add_member(bundle, "+CONTENTS", contents.encode(), 0o444)
            add_member(bundle, "+DESC", Path(command[8]).read_bytes(), 0o444)
            for file in sorted(stage.rglob("*")):
                if file.is_file():
                    installed = file.relative_to(stage).as_posix()
                    data = file.read_bytes()
                    if tampering == "wrong-webui" and installed.endswith("webui/index.html"):
                        data = b"different index"
                    mode = 0o755 if installed in {native._DAEMON, native._LAUNCHER} else 0o644
                    add_member(bundle, installed, data, mode)

    return create


def test_openbsd_package_invokes_native_tool_and_retains_identity(prepared, monkeypatch):
    monkeypatch.setattr(native.subprocess, "run", _mock_pkg_create(prepared))
    archive = native.build_openbsd_native(**prepared)
    assert archive.name == f"emulebb-rust-v0.1.0-openbsd-{prepared['architecture']}.tgz"
    receipt = json.loads(archive.with_name(archive.name + ".manifest.json").read_bytes())
    assert receipt["sha256"] == native.release._sha256(archive)
    assert receipt["pkgCreateSha256"] == prepared["pkg_create_sha256"]
    assert receipt["buildReceiptSha256"] == prepared["expected_receipt_sha256"]
    assert receipt["source"]["emulebbRust"]["commit"] == prepared["expected_source_sha"]
    assert receipt["baseLibraries"] == ["c.104.0"]
    assert (archive.parent / "SHA256SUMS").is_file()


@pytest.mark.parametrize(("field", "value", "message"), [
    ("pkg_create_sha256", "b" * 64, "pkg_create tool differs"),
    ("expected_receipt_sha256", "b" * 64, "native build receipt differs"),
    ("expected_source_sha", "b" * 40, "Rust source does not match"),
    ("channel", "nightly", "channel and source"),
])
def test_openbsd_package_rejects_wrong_identity(prepared, monkeypatch, field, value, message):
    monkeypatch.setattr(native.subprocess, "run", lambda *args, **kwargs: pytest.fail("pkg_create ran"))
    with pytest.raises(RuntimeError, match=message):
        native.build_openbsd_native(**{**prepared, field: value})
    assert not prepared["destination"].exists()


def test_openbsd_package_rejects_changed_or_unsafe_payload(prepared, monkeypatch):
    monkeypatch.setattr(native.subprocess, "run", lambda *args, **kwargs: pytest.fail("pkg_create ran"))
    (prepared["payload"] / "webui/index.html").write_bytes(b"changed")
    with pytest.raises(RuntimeError, match="payload file differs"):
        native.build_openbsd_native(**prepared)
    receipt = json.loads(prepared["build_receipt"].read_bytes())
    receipt["files"]["../escape"] = "a" * 64
    prepared["build_receipt"].write_text(json.dumps(receipt), encoding="utf-8")
    prepared["expected_receipt_sha256"] = native.release._sha256(prepared["build_receipt"])
    with pytest.raises(RuntimeError, match="unsafe file path"):
        native.build_openbsd_native(**prepared)


def test_openbsd_package_audits_the_runtime_loader(prepared, monkeypatch):
    monkeypatch.setattr(native.subprocess, "run", lambda *args, **kwargs: pytest.fail("pkg_create ran"))
    monkeypatch.setattr(native.subprocess, "check_output", lambda *args, **kwargs:
                        "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]\n"
                        " (NEEDED) Shared library: [libc.so.104.0]\n")
    with pytest.raises(RuntimeError, match="must use the native loader"):
        native.build_openbsd_native(**prepared)


@pytest.mark.parametrize(("tampering", "message"), [
    ("wrong-webui", "member differs from the staged payload"),
    ("install-script", "metadata differs from the approved packing list"),
    ("unregistered-payload", "metadata differs from the approved packing list"),
])
def test_openbsd_package_rejects_bad_tool_output(prepared, monkeypatch, tampering, message):
    monkeypatch.setattr(native.subprocess, "run", _mock_pkg_create(prepared, tampering=tampering))
    with pytest.raises(RuntimeError, match=message):
        native.build_openbsd_native(**prepared)
    assert not prepared["destination"].exists()


def test_openbsd_pkg_versions_use_native_pre_release_format():
    source = "a" * 40
    assert native._pkg_version("0.1.0-beta.2", "development", source) == "0.1.0beta2"
    assert native._pkg_version("0.1.0-beta.2.nightly.20261212.gaaaaaaa", "nightly", source) == "0.1.0pre20261212.178956970"
    assert native._pkg_version("0.1.0", "stable", source) == "0.1.0"
