from io import BytesIO
from dataclasses import replace
import hashlib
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
    guest = diagnostic.GUEST_INPUTS["arm64"]
    monkeypatch.setattr(diagnostic, "_ROOTS", ("pkg", "python"))
    dependency = _row("dep", abi="FreeBSD:15:*")
    required = {name: dependency[name] for name in ("origin", "version")}
    catalog = {
        "pkg": [_row("pkg")], "python": [_row("python", dependencies={"dep": required})],
        "dep": [_row("dep", version="2.0"), dependency], "unselected": [_row("other"), _row("other")],
    }
    assert [row["name"] for row in diagnostic._closure(catalog, guest)] == ["pkg", "dep", "python"]
    catalog["dep"] = [_row("dep", abi="FreeBSD:15:amd64")]
    with pytest.raises(RuntimeError, match="wrong ABI"):
        diagnostic._closure(catalog, guest)
    catalog["dep"] = [dependency, dependency]
    with pytest.raises(RuntimeError, match="missing or ambiguous"):
        diagnostic._closure(catalog, guest)


def test_signed_catalog_refresh_keeps_the_same_pinned_package_selection(monkeypatch, tmp_path):
    monkeypatch.setattr(diagnostic, "_ROOTS", ("pkg",))
    pkg = {**_row("pkg"), "pkgsize": 10, "sum": "2$exact-package"}
    guest = replace(diagnostic.GUEST_INPUTS["arm64"], closure_sha=diagnostic._closure_sha([pkg]))
    refreshed = {"pkg": [pkg], "unselected": [_row("unselected", version="2.0")]}
    monkeypatch.setattr(diagnostic, "_verified_catalog", lambda *_: (refreshed, "a" * 64, "b" * 64))
    assert diagnostic._verified_closure(tmp_path, guest) == ([pkg], "a" * 64, "b" * 64)

    refreshed["pkg"] = [{**pkg, "sum": "2$changed-package"}]
    with pytest.raises(RuntimeError, match="differs from the pinned closure"):
        diagnostic._verified_closure(tmp_path, guest)


@pytest.mark.parametrize("architecture", ["arm64", "x64"])
def test_closure_selects_only_signed_package_bytes_and_independently_pinned_tool(monkeypatch, tmp_path, architecture):
    monkeypatch.setattr(diagnostic, "_ROOTS", ("pkg",))
    static = b"exact native pkg-static"
    archive = BytesIO()
    with tarfile.open(fileobj=archive, mode="w:xz") as bundle:
        member = tarfile.TarInfo("/usr/local/sbin/pkg-static")
        member.size = len(static)
        bundle.addfile(member, BytesIO(static))
    raw = archive.getvalue()
    guest = replace(diagnostic.GUEST_INPUTS[architecture], pkg_static_sha=hashlib.sha256(static).hexdigest())
    pkg = _row("pkg", abi=guest.abi)
    pkg.update(pkgsize=len(raw), sum=diagnostic._catalog_checksum(raw))
    selected = tmp_path / "selected"
    selected.mkdir()

    def download(url, limit):
        assert url == guest.repository + pkg["path"] and limit == len(raw)
        return raw

    monkeypatch.setattr(diagnostic, "_download_bounded", download)
    diagnostic._write_closure(selected, [pkg], guest, archive_sha="a" * 64, payload_sha="b" * 64)
    receipt = json.loads((selected / "closure.json").read_bytes())
    entry, = receipt["installationOrder"]
    assert receipt["abi"] == guest.abi
    assert receipt["catalogArchiveSha256"] == "a" * 64
    assert receipt["catalogPayloadSha256"] == "b" * 64
    assert entry["catalogDigest"] == pkg["sum"]
    assert (selected / "pkg-static").read_bytes() == static
    assert (selected / "install-order.txt").read_text() == "pkg-1.0.pkg\n"
    changed = tmp_path / "changed"
    changed.mkdir()
    monkeypatch.setattr(diagnostic, "_download_bounded", lambda *_args: b"!" + raw[1:])
    with pytest.raises(RuntimeError, match="differs from the signed catalog"):
        diagnostic._write_closure(changed, [pkg], guest, archive_sha="a" * 64, payload_sha="b" * 64)


@pytest.mark.parametrize("architecture", ["arm64", "x64"])
def test_boot_media_checks_uncompressed_base_and_both_firmware_files(monkeypatch, tmp_path, architecture):
    boot = tmp_path / "boot"
    boot.mkdir()
    material = {"base.qcow2": b"base", "firmware-code.fd": b"UEFI", "firmware-vars.fd": b"variables"}
    guest = diagnostic.GUEST_INPUTS[architecture]
    firmware = b"verified firmware container"
    guest = replace(guest, image_sha=hashlib.sha256(material["base.qcow2"]).hexdigest(),
                    firmware_package_sha=hashlib.sha256(firmware).hexdigest(),
                    firmware_code=(guest.firmware_code[0], hashlib.sha256(material["firmware-code.fd"]).hexdigest()),
                    firmware_vars=(guest.firmware_vars[0], hashlib.sha256(material["firmware-vars.fd"]).hexdigest()))

    def stage_xz(url, path, pin, *, progress_label):
        assert url.endswith(path.name) and pin == guest.image_xz_sha
        assert progress_label == "FreeBSD boot image"
        path.write_bytes(lzma.compress(material["base.qcow2"]))

    def unpack(command, *, check, timeout):
        assert command[:2] == ["dpkg-deb", "--extract"] and check and timeout == 60
        for name, member in (("firmware-code.fd", guest.firmware_code[0]), ("firmware-vars.fd", guest.firmware_vars[0])):
            target = Path(command[-1]) / "usr/share" / member
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(material[name])

    monkeypatch.setattr(diagnostic, "download_verified", stage_xz)
    monkeypatch.setattr(diagnostic, "_download_bounded", lambda *_args: firmware)
    monkeypatch.setattr(diagnostic.subprocess, "run", unpack)
    diagnostic._boot_media(boot, tmp_path, guest)
    assert {path.name: path.read_bytes() for path in boot.iterdir()} == material


def test_manual_freebsd_dispatch_is_exclusive_and_admits_the_returned_package():
    workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
    wrapper = yaml.safe_load((workflows / "rust-distribution-candidates.yml").read_bytes())
    worker = yaml.safe_load((workflows / "rust-freebsd-arm64-diagnostic.yml").read_bytes())
    job = wrapper["jobs"]["freebsd-arm64-diagnostic"]
    assert job["uses"] == "./.github/workflows/rust-freebsd-arm64-diagnostic.yml"
    assert "inputs.openbsd_harness_sha == ''" in job["if"]
    assert "!startsWith(inputs.freebsd_diagnostic_architecture, 'netbsd-')" in job["if"]
    assert "!startsWith(inputs.freebsd_diagnostic_architecture, 'bsd-')" in job["if"]
    assert "inputs.freebsd_diagnostic_architecture != 'dragonfly-x64'" in job["if"]
    assert "inputs.openbsd_harness_sha != ''" in wrapper["jobs"]["openbsd-install"]["if"]
    assert "inputs.freebsd_diagnostic_architecture == 'x64-upgrade-rebuild'" in wrapper["jobs"]["freebsd-upgrade-baseline"]["if"]
    assert "startsWith(inputs.freebsd_diagnostic_architecture, 'netbsd-')" in wrapper["jobs"]["netbsd-toolchain"]["if"]
    assert "inputs.freebsd_diagnostic_architecture == 'dragonfly-x64'" in wrapper["jobs"]["dragonfly-toolchain"]["if"]
    assert "startsWith(inputs.freebsd_diagnostic_architecture, 'bsd-')" in wrapper["jobs"]["bsd-native-upgrade"]["if"]
    for name in ("openbsd-install", "netbsd-toolchain", "dragonfly-toolchain", "bsd-native-upgrade",
                 "freebsd-upgrade-baseline", "freebsd-arm64-diagnostic"):
        assert "github.ref_type == 'branch' && github.ref != 'refs/heads/main'" in wrapper["jobs"][name]["if"]
        assert "github.ref_name != github.event.repository.default_branch" in wrapper["jobs"][name]["if"]
    for name, other in wrapper["jobs"].items():
        if name in {"freebsd-arm64-diagnostic", "freebsd-upgrade-baseline", "openbsd-install", "bsd-source-admission"}:
            continue
        if name not in {"netbsd-toolchain", "dragonfly-toolchain", "bsd-native-upgrade"}:
            assert "inputs.freebsd_arm64_source_sha == ''" in other["if"]
        assert "!inputs.freebsd_arm64_prepare_only" in other["if"]
        if name not in {"netbsd-toolchain", "dragonfly-toolchain", "bsd-native-upgrade"}:
            assert "inputs.freebsd_arm64_harness_sha == ''" in other["if"]
            assert "inputs.freebsd_diagnostic_architecture == 'arm64'" in other["if"]
    for selected in ("architecture", "source_sha", "harness_sha", "release_version", "prepare_only", "exclusive"):
        assert selected in job["with"] and selected in worker[True]["workflow_call"]["inputs"]
    assert worker["permissions"] == {"actions": "read", "contents": "read"}
    native = worker["jobs"]["native-package"]
    assert native["timeout-minutes"] == 360
    assert native["runs-on"] == "${{ inputs.architecture == 'x64' && 'ubuntu-24.04' || 'ubuntu-24.04-arm' }}"
    steps = {step.get("name"): step for step in native["steps"] if "name" in step}
    assert list(steps).index("Check the live signed FreeBSD package selection") < list(steps).index(
        "Build, audit and stage the exact portable package"
    )
    assert "package-rust-freebsd-port-ci" in steps["Build, audit and stage the exact portable package"]["run"]
    assert "stage-rust-freebsd-native" in steps["Build, audit and stage the exact portable package"]["run"]
    assert "--native" in steps["Seal and read back the native FreeBSD CIDATA"]["run"]
    install_tools = steps["Install tools for FreeBSD guest emulation"]
    assert "qemu_package=qemu-system-arm" in install_tools["run"]
    assert "qemu_package=qemu-system-x86" in install_tools["run"]
    replay = steps["Install, smoke and remove the package in the offline guest"]["run"]
    assert 'accelerator=tcg' in replay
    assert 'if [[ "$FREEBSD_ARCHITECTURE" == x64 ]]; then accelerator=kvm; fi' in replay
    assert '--freebsd-accelerator "$accelerator"' in replay
    assert 'portable_guest_replay "freebsd-$FREEBSD_ARCHITECTURE-native"' in steps["Install, smoke and remove the package in the offline guest"]["run"]
    admit = steps["Independently admit the cold package readback"]
    assert "admit-rust-freebsd-native" in admit["run"] and "--stage-sha256" in admit["run"]
    assert all("!inputs.prepare_only" in steps[name]["if"] for name in (
        "Install tools for FreeBSD guest emulation", "Install, smoke and remove the package in the offline guest",
        "Independently admit the cold package readback", "Retain verified native package and sanitized guest evidence",
    ))
