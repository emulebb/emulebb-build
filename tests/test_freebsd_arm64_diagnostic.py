from io import BytesIO
import json
import lzma
from pathlib import Path
import tarfile

import pytest
import yaml

from emule_workspace import freebsd_arm64_diagnostic as diagnostic


def _row(name, *, origin=None, dependencies=None, abi="FreeBSD:15:aarch64", version="1.0"):
    return {"name": name, "version": version, "origin": origin or f"devel/{name}", "abi": abi,
            "deps": dependencies or {}, "path": f"All/Hashed/{name}-{version}~2$abcdef00.pkg"}


def test_closure_picks_exact_dependency_records_and_ignores_unselected_catalog_duplicates(monkeypatch):
    monkeypatch.setattr(diagnostic, "_ROOTS", ("pkg", "python"))
    dependency = _row("dep", abi="FreeBSD:15:*")
    required = {name: dependency[name] for name in ("origin", "version")}
    catalog = {
        "pkg": [_row("pkg")], "python": [_row("python", dependencies={"dep": required})],
        "dep": [_row("dep", version="2.0"), dependency], "unselected": [_row("other"), _row("other")],
    }
    assert [row["name"] for row in diagnostic._closure(catalog)] == ["pkg", "dep", "python"]
    catalog["dep"] = [_row("dep", abi="FreeBSD:15:amd64")]
    with pytest.raises(RuntimeError, match="wrong ABI"):
        diagnostic._closure(catalog)
    catalog["dep"] = [dependency, dependency]
    with pytest.raises(RuntimeError, match="missing or ambiguous"):
        diagnostic._closure(catalog)


def test_closure_selects_only_signed_package_bytes_and_independently_pinned_tool(monkeypatch, tmp_path):
    monkeypatch.setattr(diagnostic, "_ROOTS", ("pkg",))
    static = b"exact native pkg-static"
    archive = BytesIO()
    with tarfile.open(fileobj=archive, mode="w:xz") as bundle:
        member = tarfile.TarInfo("/usr/local/sbin/pkg-static")
        member.size = len(static)
        bundle.addfile(member, BytesIO(static))
    raw = archive.getvalue()
    pkg = _row("pkg")
    pkg.update(pkgsize=len(raw), sum=diagnostic._catalog_checksum(raw))
    expected = tmp_path / "pkg-static"
    expected.write_bytes(static)
    monkeypatch.setattr(diagnostic, "_PKG_STATIC_SHA", diagnostic.sha256(expected))
    selected = tmp_path / "selected"
    selected.mkdir()

    def download(url, limit):
        assert url == diagnostic._REPOSITORY + pkg["path"] and limit == len(raw)
        return raw

    monkeypatch.setattr(diagnostic, "_download_bounded", download)
    diagnostic._write_closure(selected, {"pkg": [pkg]})
    receipt = json.loads((selected / "closure.json").read_bytes())
    entry, = receipt["installationOrder"]
    assert entry["catalogDigest"] == pkg["sum"]
    assert (selected / "pkg-static").read_bytes() == static
    assert (selected / "install-order.txt").read_text() == "pkg-1.0.pkg\n"
    changed = tmp_path / "changed"
    changed.mkdir()
    monkeypatch.setattr(diagnostic, "_download_bounded", lambda *_args: b"!" + raw[1:])
    with pytest.raises(RuntimeError, match="differs from the signed catalog"):
        diagnostic._write_closure(changed, {"pkg": [pkg]})


def test_boot_media_checks_uncompressed_base_and_both_firmware_files(monkeypatch, tmp_path):
    boot = tmp_path / "boot"
    boot.mkdir()
    material = {"base.qcow2": b"base", "AAVMF_CODE.fd": b"UEFI", "AAVMF_VARS.fd": b"variables"}
    import hashlib

    for name, constant in (("base.qcow2", "_IMAGE_SHA"), ("AAVMF_CODE.fd", "_FIRMWARE_SHA"),
                           ("AAVMF_VARS.fd", "_FIRMWARE_VARS_SHA")):
        monkeypatch.setattr(diagnostic, constant, hashlib.sha256(material[name]).hexdigest())

    def stage_xz(url, path, pin):
        assert url.endswith(path.name) and pin == diagnostic._IMAGE_XZ_SHA
        path.write_bytes(lzma.compress(material["base.qcow2"]))

    def unpack(command, *, check, timeout):
        assert command[:2] == ["dpkg-deb", "--extract"] and check and timeout == 60
        target = Path(command[-1]) / "usr/share/AAVMF"
        target.mkdir(parents=True)
        for name in ("AAVMF_CODE.fd", "AAVMF_VARS.fd"):
            (target / name).write_bytes(material[name])

    monkeypatch.setattr(diagnostic, "download_verified", stage_xz)
    monkeypatch.setattr(diagnostic, "_download_bounded", lambda *_args: b"verified firmware container")
    monkeypatch.setattr(diagnostic.subprocess, "run", unpack)
    diagnostic._boot_media(boot, tmp_path)
    assert {path.name: path.read_bytes() for path in boot.iterdir()} == material


def test_manual_freebsd_dispatch_is_exclusive_and_admits_the_returned_package():
    workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
    wrapper = yaml.safe_load((workflows / "rust-distribution-candidates.yml").read_bytes())
    worker = yaml.safe_load((workflows / "rust-freebsd-arm64-diagnostic.yml").read_bytes())
    job = wrapper["jobs"]["freebsd-arm64-diagnostic"]
    assert job["uses"] == "./.github/workflows/rust-freebsd-arm64-diagnostic.yml"
    for name, other in wrapper["jobs"].items():
        if name != "freebsd-arm64-diagnostic":
            assert "inputs.freebsd_arm64_source_sha == ''" in other["if"]
            assert "inputs.freebsd_arm64_harness_sha == ''" in other["if"]
            assert "!inputs.freebsd_arm64_prepare_only" in other["if"]
    for selected in ("source_sha", "harness_sha", "release_version", "prepare_only", "exclusive"):
        assert selected in job["with"] and selected in worker[True]["workflow_call"]["inputs"]
    assert worker["permissions"] == {"contents": "read"}
    native = worker["jobs"]["native-package"]
    assert native["runs-on"] == "ubuntu-24.04-arm"
    steps = {step.get("name"): step for step in native["steps"] if "name" in step}
    assert "package-rust-freebsd-port-ci" in steps["Build, audit and stage the exact portable package"]["run"]
    assert "stage-rust-freebsd-native" in steps["Build, audit and stage the exact portable package"]["run"]
    assert "--native" in steps["Seal and read back the native FreeBSD CIDATA"]["run"]
    assert "qemu-system-arm qemu-utils" in steps["Install tools for ARM64 software emulation"]["run"]
    assert "--freebsd-accelerator tcg" in steps["Install, smoke and remove the package in the offline guest"]["run"]
    assert "portable_guest_replay freebsd-arm64-native" in steps["Install, smoke and remove the package in the offline guest"]["run"]
    admit = steps["Independently admit the cold package readback"]
    assert "admit-rust-freebsd-native" in admit["run"] and "--stage-sha256" in admit["run"]
    assert all("!inputs.prepare_only" in steps[name]["if"] for name in (
        "Install tools for ARM64 software emulation", "Install, smoke and remove the package in the offline guest",
        "Independently admit the cold package readback", "Retain verified native package and sanitized guest evidence",
    ))
