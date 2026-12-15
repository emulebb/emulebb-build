from io import BytesIO
import json
from pathlib import Path
import shlex
import struct
import tarfile

import pytest
import yaml

from emule_workspace import bsd_native_payload as bsd, dragonfly_native as native, release


def test_dports_download_bounds_inactivity_and_checks_pinned_bytes():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-dragonfly-toolchain.yml"
    steps = yaml.safe_load(workflow.read_bytes())["jobs"]["native"]["steps"]
    run = next(step["run"] for step in steps if step.get("name") == "Stage verified release media and the reviewed DPorts closure")
    curl = next(line for line in run.replace("\\\n", " ").splitlines() if line.strip().startswith("curl "))
    args = shlex.split(curl)
    for option, value in (("--proto", "=https"), ("--proto-redir", "=https"), ("--connect-timeout", "20"),
                          ("--speed-limit", "1"), ("--speed-time", "90"), ("--retry", "2"), ("--max-filesize", "$size")):
        assert args[args.index(option) + 1] == value
    assert "--retry-connrefused" in args
    assert "--max-time" not in args and "--retry-max-time" not in args
    assert 'test "$(stat -c %s "$file")" = "$size"' in run
    assert 'printf \'%s  %s\\n\' "$digest" "$file" | sha256sum -c -' in run


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    monkeypatch.setattr(native.sys, "platform", "dragonfly")
    monkeypatch.setattr(native.platform, "release", lambda: "6.4-RELEASE")
    monkeypatch.setattr(native.platform, "version", lambda: "DragonFly v6.4.2-RELEASE #0")
    monkeypatch.setattr(native.platform, "machine", lambda: "x86_64")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    tool, libc = tmp_path / "pkg", tmp_path / "libc.so.8"
    tool.write_bytes(b"DPorts native package tool")
    libc.write_bytes(b"DragonFly base shared library")
    monkeypatch.setattr(native, "_BASE_LIBRARIES", (tmp_path,))

    def read(command, **kwargs):
        assert kwargs["text"] and kwargs["timeout"] > 0
        if command == ["/usr/bin/uname", "-P"]:
            return "dragonfly:6.4:x86:64\n"
        assert command[:3] == ["/usr/bin/readelf", "-l", "-d"]
        return "[Requesting program interpreter: /libexec/ld-elf.so.2]\n (NEEDED) Shared library: [libc.so.8]\n"

    monkeypatch.setattr(native.subprocess, "check_output", read)
    payload = tmp_path / "payload"
    for relative in bsd.NOTICES | {bsd.TEMPLATE, "webui/index.html", "webui/assets/style.css"}:
        path = payload / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(relative, encoding="utf-8")
    elf = bytearray(64)
    elf[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", elf, 18, 62)
    (payload / "emulebb-rust").write_bytes(elf)
    source, receipt = "a" * 40, tmp_path / "build.json"
    receipt.write_text(json.dumps({
        "schema": "emulebb.rust.dragonfly-native-build/1", "sourceDirty": False, "platform": "dragonfly-x64",
        "osVersion": "6.4.2", "target": native.DRAGONFLY_TARGET, "version": "0.1.0", "channel": "stable",
        "source": {name: {"commit": source} for name in bsd.SOURCES},
        "files": {path.relative_to(payload).as_posix(): {"sizeBytes": path.stat().st_size, "sha256": release._sha256(path)}
                  for path in payload.rglob("*") if path.is_file()},
    }), encoding="utf-8")
    return {
        "payload": payload, "build_receipt": receipt, "expected_receipt_sha256": release._sha256(receipt),
        "expected_source_sha": source, "version": "0.1.0", "channel": "stable",
        "pkg": tool, "pkg_sha256": release._sha256(tool), "output_root": tmp_path,
        "destination": tmp_path / "release",
    }


@pytest.mark.parametrize("dynamic_tag,runpath,allowed", [
    ("RUNPATH", "/usr/lib/gcc80", True),
    ("RUNPATH", "/usr/lib/gcc80:/usr/local/lib", False),
    ("RUNPATH", "/usr/lib/gcc80:", False),
    ("RPATH", "/usr/lib/gcc80", False),
])
def test_dragonfly_elf_allows_only_the_base_gcc_runpath(dynamic_tag, runpath, allowed, inputs, monkeypatch):
    base = inputs["output_root"]
    gcc = base / "gcc80"
    gcc.mkdir()
    (gcc / "libgcc_s.so.1").touch()
    monkeypatch.setattr(native, "_BASE_LIBRARIES", (base, gcc))
    monkeypatch.setattr(native.subprocess, "check_output", lambda *args, **kwargs:
                        "[Requesting program interpreter: /libexec/ld-elf.so.2]\n"
                        " (NEEDED) Shared library: [libc.so.8]\n"
                        " (NEEDED) Shared library: [libgcc_s.so.1]\n"
                        f" ({dynamic_tag}) Library search path: [{runpath}]\n")
    daemon = inputs["payload"] / "emulebb-rust"
    if allowed:
        assert native.audit_dragonfly_elf(daemon) == ["libc.so.8", "libgcc_s.so.1"]
    else:
        with pytest.raises(bsd.ElfAuditError, match="^search-path$"):
            native.audit_dragonfly_elf(daemon)


def _pkg_create(*, tamper=None):
    def run(command, *, check, timeout):
        assert command[1:6] == ["create", "-n", "-f", "txz", "-M"]
        assert command[7] == "-r" and command[9] == "-o" and check and timeout == 300
        identity = json.loads(Path(command[6]).read_bytes())
        stage = Path(command[8])
        registry = identity.pop("files")
        assert identity["abi"] == identity["arch"] == "dragonfly:6.4:x86:64"
        assert identity["prefix"] == "/usr/local"
        assert set(registry) == {"/" + path.relative_to(stage).as_posix() for path in stage.rglob("*") if path.is_file()}
        assert all("rc.d" not in path and path.startswith("/usr/local/") for path in registry)
        guide = stage / "usr/local" / bsd.DOCS / "README.txt"
        assert '--profile "$HOME/.emulebb-rust"' in guide.read_text()
        identity["flatsize"] = sum((stage / path.lstrip("/")).stat().st_size for path in registry)
        expanded = dict(identity, files=registry)
        if tamper == "script":
            expanded["scripts"] = {"post-install": "exit 1"}
        if tamper == "registry":
            expanded["files"] = {**registry, "/usr/local/etc/rc.d/unapproved": {}}

        def add(output, name, body, mode):
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(body), mode
            member.uname, member.gname = "root", "wheel"
            output.addfile(member, BytesIO(body))

        with tarfile.open(Path(command[10]) / "emulebb-rust-0.1.0.pkg", "w:xz") as archive:
            add(archive, "+COMPACT_MANIFEST", json.dumps(identity).encode(), 0o644)
            add(archive, "+MANIFEST", json.dumps(expanded).encode(), 0o644)
            for path, metadata in registry.items():
                body = (stage / path.lstrip("/")).read_bytes()
                if tamper == "payload" and path.endswith("webui/index.html"):
                    body = b"!" + body[1:]
                add(archive, path, body, int(metadata["perm"], 8))
    return run


def test_dragonfly_pkg_checks_the_native_layout_and_identity(inputs, monkeypatch):
    monkeypatch.setattr(native.subprocess, "run", _pkg_create())
    package = native.build_dragonfly_native(**inputs)
    assert package.name == "emulebb-rust-v0.1.0-dragonfly-x64.pkg"
    receipt = json.loads(package.with_name(package.name + ".manifest.json").read_bytes())
    assert receipt["osVersion"] == "6.4.2" and receipt["abi"] == "dragonfly:6.4:x86:64"
    assert receipt["sha256"] == release._sha256(package)
    assert receipt["pkgToolSha256"] == inputs["pkg_sha256"]
    assert receipt["buildReceiptSha256"] == inputs["expected_receipt_sha256"]
    assert receipt["baseLibraries"] == ["libc.so.8"]


@pytest.mark.parametrize(("tamper", "message"), [
    ("script", "unapproved package metadata"), ("registry", "different set of files"),
    ("payload", "package member differs"),
])
def test_dragonfly_rejects_changed_package(inputs, monkeypatch, tamper, message):
    monkeypatch.setattr(native.subprocess, "run", _pkg_create(tamper=tamper))
    with pytest.raises(RuntimeError, match=message):
        native.build_dragonfly_native(**inputs)
    assert not inputs["destination"].exists()


@pytest.mark.parametrize(("field", "value", "message"), [
    ("expected_source_sha", "b" * 40, "Rust source does not match"),
    ("pkg_sha256", "b" * 64, "pkg tool differs"),
    ("expected_receipt_sha256", "b" * 64, "build receipt differs"),
])
def test_dragonfly_rejects_wrong_pins(inputs, monkeypatch, field, value, message):
    monkeypatch.setattr(native.subprocess, "run", lambda *args, **kwargs: pytest.fail("pkg ran"))
    with pytest.raises(RuntimeError, match=message):
        native.build_dragonfly_native(**{**inputs, field: value})


def test_dragonfly_requires_the_exact_release_patch(inputs, monkeypatch):
    monkeypatch.setattr(native.platform, "version", lambda: "DragonFly v6.4.1-RELEASE #0")
    with pytest.raises(RuntimeError, match="requires DragonFly 6.4.2"):
        native.build_dragonfly_native(**inputs)
