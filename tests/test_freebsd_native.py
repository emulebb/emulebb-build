from pathlib import Path
import json

import pytest

from emule_workspace import freebsd_native as native
from emule_workspace import python_runtime


@pytest.fixture(params=["x64", "arm64"])
def native_inputs(tmp_path, monkeypatch, request):
    architecture = request.param
    machine = {"x64": "amd64", "arm64": "arm64"}[architecture]
    monkeypatch.setattr(native.sys, "platform", "freebsd15")
    monkeypatch.setattr(native.platform, "release", lambda: "15.1-RELEASE-p1")
    monkeypatch.setattr(native.platform, "machine", lambda: machine)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    stage = tmp_path / "emulebb-rust"
    for name in native._PORTABLE_DOCS | native._PORTABLE_ONLY | {"emulebb-rust", "webui/index.html"}:
        path = stage / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name, encoding="utf-8")
    embedded_sbom = stage / "SBOM.spdx.json"
    embedded_sbom.write_text("{}\n", encoding="utf-8")
    slug = f"freebsd-{architecture}"
    stem = f"emulebb-rust-v0.1.0-{slug}"
    sbom = tmp_path / (stem + ".sbom.spdx.json")
    sbom.write_bytes(embedded_sbom.read_bytes())
    archive = tmp_path / (stem + ".tar.zst")
    native.release._write_emulebb_rust_portable_archive(stage, archive)
    source = "a" * 40
    target, _, _, sysroot = native.FREEBSD_PORTS[architecture]
    manifest = archive.with_name(archive.name + ".manifest.json")
    manifest.write_text(json.dumps({
        "schema": "emulebb.rust.package/2", "package": "emulebb-rust", "sourceDirty": False,
        "source": {"emulebbRust": {"commit": source}}, "platform": slug, "target": target,
        "version": "0.1.0", "channel": "development", "asset": archive.name, "sbom": sbom.name,
        "sbomSha256": native.release._sha256(sbom), "sha256": native.release._sha256(archive),
        "minimumFreeBSD": "15.1", "sysrootSha256": sysroot,
        "daemonSha256": native.release._sha256(stage / "emulebb-rust"),
        "files": native.release._staged_package_file_hashes(stage),
    }), encoding="utf-8")
    pkg = tmp_path / "pkg"
    pkg.write_bytes(b"pinned pkg tool")
    return {
        "archive": archive, "expected_manifest_sha256": native.release._sha256(manifest),
        "expected_source_sha": source, "version": "0.1.0", "channel": "development", "architecture": architecture,
        "pkg": pkg, "pkg_sha256": native.release._sha256(pkg), "output_root": tmp_path,
        "destination": tmp_path / "release",
    }


def test_native_package_owns_only_application_files(native_inputs, monkeypatch):
    architecture = native_inputs["architecture"]
    abi = {"x64": "FreeBSD:15:amd64", "arm64": "FreeBSD:15:aarch64"}[architecture]

    def create(command, *, check, timeout):
        assert command[:6] == [str(native_inputs["pkg"]), "create", "-n", "-f", "tzst", "-M"]
        assert check and timeout == 300
        manifest = json.loads(Path(command[6]).read_bytes())
        assert manifest["abi"] == abi and manifest["version"] == "0.1.0"
        assert "scripts" not in manifest
        stage = Path(command[8])
        files = manifest["files"]
        assert set(files) == {"/" + path.relative_to(stage).as_posix() for path in stage.rglob("*") if path.is_file()}
        assert files["/usr/local/bin/emulebb-rust"] == {"uname": "root", "gname": "wheel", "perm": "0755"}
        assert files["/usr/local/libexec/emulebb-rust/emulebb-rust"]["perm"] == "0755"
        assert files["/usr/local/libexec/emulebb-rust/webui/index.html"]["perm"] == "0644"
        assert "/usr/local/share/doc/emulebb-rust/settings.example.toml" in files
        assert all(path.startswith("/usr/local/") and "/rc.d/" not in path for path in files)
        assert '--profile "$HOME/.emulebb-rust"' in (stage / "usr/local/share/doc/emulebb-rust/README.txt").read_text()
        assert command[7] == "-r" and command[9] == "-o"
        (Path(command[10]) / "emulebb-rust-0.1.0.pkg").write_bytes(b"test native package")

    monkeypatch.setattr(native.subprocess, "run", create)
    package = native.build_freebsd_native(**native_inputs)
    assert package.name == f"emulebb-rust-v0.1.0-freebsd-{architecture}.pkg"
    receipt = json.loads(package.with_name(package.name + ".manifest.json").read_bytes())
    assert receipt["source"]["emulebbRust"]["commit"] == native_inputs["expected_source_sha"]
    assert receipt["sha256"] == native.release._sha256(package)
    assert receipt["archiveManifestSha256"] == native_inputs["expected_manifest_sha256"]
    assert receipt["pkgToolSha256"] == native_inputs["pkg_sha256"]
    assert (package.parent / "SHA256SUMS").is_file()


@pytest.mark.parametrize(("field", "value", "message"), [
    ("pkg_sha256", "f" * 64, "native pkg tool"),
    ("expected_manifest_sha256", "f" * 64, "trusted pin"),
    ("expected_source_sha", "b" * 40, "Rust source"),
    ("channel", "nightly", "release channel and source"),
])
def test_native_package_requires_exact_inputs(native_inputs, monkeypatch, field, value, message):
    monkeypatch.setattr(native.subprocess, "run", lambda *_args, **_kwargs: pytest.fail("pkg ran"))
    with pytest.raises(RuntimeError, match=message):
        native.build_freebsd_native(**{**native_inputs, field: value})
    assert not native_inputs["destination"].exists()


def test_native_package_rejects_changed_archive(native_inputs):
    native_inputs["archive"].write_bytes(b"changed archive")
    with pytest.raises(RuntimeError, match="archive differs"):
        native.build_freebsd_native(**native_inputs)
    assert not native_inputs["destination"].exists()


def test_native_package_requires_matching_guest_cpu(native_inputs, monkeypatch):
    monkeypatch.setattr(native.platform, "machine", lambda: "riscv64")
    with pytest.raises(RuntimeError, match="Native packaging requires FreeBSD 15.1-RELEASE"):
        native.build_freebsd_native(**native_inputs)


def test_guest_entry_point_uses_exact_native_interpreter(monkeypatch):
    from emule_workspace import cli

    monkeypatch.setattr(python_runtime.sys, "platform", "freebsd15")
    monkeypatch.setattr(python_runtime.sys, "argv", ["emule_workspace", "package-rust-freebsd-native"])
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(python_runtime.platform, "python_implementation", lambda: "CPython")
    monkeypatch.setattr(python_runtime.platform, "python_version", python_runtime.python_version)
    monkeypatch.setattr(python_runtime, "selected_python", lambda: pytest.fail("FreeBSD attempted host bootstrap"))
    called = []
    monkeypatch.setattr(cli, "main", lambda: called.append(True))
    python_runtime.main()
    assert called == [True]
    monkeypatch.setattr(python_runtime.platform, "python_version", lambda: "3.13.18")
    with pytest.raises(RuntimeError, match="require the provisioned workspace CPython"):
        python_runtime.main()
