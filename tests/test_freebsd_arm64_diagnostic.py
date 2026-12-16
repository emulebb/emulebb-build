from io import BytesIO
from dataclasses import replace
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import tarfile
from urllib.error import HTTPError
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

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
    pkg["abi"] = diagnostic.GUEST_INPUTS["x64"].abi
    guest = replace(diagnostic.GUEST_INPUTS["x64"], closure_sha=diagnostic._closure_sha([pkg]))
    refreshed = {"pkg": [pkg], "unselected": [_row("unselected", version="2.0")]}
    monkeypatch.setattr(diagnostic, "_verified_catalog", lambda *_, **_kwargs: (refreshed, "a" * 64, "b" * 64))
    assert diagnostic._verified_closure(tmp_path, guest) == ([pkg], "a" * 64, "b" * 64)

    refreshed["pkg"] = [{**pkg, "sum": "2$changed-package"}]
    with pytest.raises(RuntimeError, match="differs from the selected guest identity"):
        diagnostic._verified_closure(tmp_path, guest)


@pytest.mark.parametrize(("architecture", "archive_sha", "payload_sha"), [
    ("arm64", "352a4df83f977bb51973ce4fd3483f6e25df788999b313692ea6a3ac2d2a0cd9",
     "cf4169747790fe2846bcfdbd151a9635aec76c5632743bc168998480c1f486f6"),
    ("x64", "c1aa001a5bc9b0f61bc9951a23175a35c98a6c1a2ad982f08768833525134fe9",
     "551a891558bee633cf16969e8b16b66e61f47d9db54926a466bda220c552ee21"),
])
def test_locked_selection_requires_a_verified_new_catalogue_and_exact_reviewed_receipt(
        monkeypatch, tmp_path, architecture, archive_sha, payload_sha):
    guest = diagnostic.GUEST_INPUTS[architecture]
    # Keep the real locked receipt check, while representing a signed catalogue with changed rows.
    monkeypatch.setattr(diagnostic, "_verified_catalog", lambda *_, **_kwargs: ({}, "a" * 64, "b" * 64))
    monkeypatch.setattr(diagnostic, "_closure", lambda *_: [])
    rows, archive, payload = diagnostic._verified_closure(tmp_path, guest)
    assert diagnostic._closure_sha(rows) == guest.closure_sha
    assert len(rows) == 20 and rows[0]["name"] == "pkg"
    assert all(diagnostic._HASH.fullmatch(row["retainedSha256"]) for row in rows)
    assert archive == archive_sha and payload == payload_sha
    with pytest.raises(RuntimeError, match="different|differs"):
        diagnostic._verified_closure(tmp_path, replace(guest, closure_sha="a" * 64))

    name = f"freebsd-{architecture}-locked-pkg-closure.json"
    (tmp_path / name).write_bytes((diagnostic._MANIFESTS / name).read_bytes() + b"\n")
    monkeypatch.setattr(diagnostic, "_MANIFESTS", tmp_path)
    with pytest.raises(RuntimeError, match="previously authenticated receipt"):
        diagnostic._verified_closure(tmp_path, guest)
    def reject_signature(*_, **_kwargs):
        raise RuntimeError("unauthenticated catalogue")
    monkeypatch.setattr(diagnostic, "_verified_catalog", reject_signature)
    with pytest.raises(RuntimeError, match="unauthenticated catalogue"):
        diagnostic._verified_closure(tmp_path, guest)


def test_staged_catalogue_checks_early_archive_digest_and_publisher_signature(monkeypatch, tmp_path):
    staged, late = tmp_path / "staged", tmp_path / "late"
    staged.mkdir()
    late.mkdir()
    key, signature = b"trusted key fixture", b"trusted signature fixture"
    payload = json.dumps(_row("pkg")).encode()
    archived = staged / "packagesite.pkg"
    with tarfile.open(archived, "w:xz") as archive:
        for name, raw in (("packagesite.yaml.pub", key), ("packagesite.yaml.sig", signature),
                          ("packagesite.yaml", payload)):
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            archive.addfile(member, BytesIO(raw))
    digest = diagnostic.sha256(archived)
    monkeypatch.setattr(diagnostic, "_CATALOG_PUBLIC_KEY_SHA256", hashlib.sha256(key).hexdigest())
    monkeypatch.setattr(diagnostic, "_download_bounded", lambda *_: pytest.fail("unexpected catalogue re-selection"))
    verified = []

    def verify(command, *, input, stdout, check, timeout):
        assert command[:4] == ["openssl", "dgst", "-sha256", "-verify"]
        assert Path(command[4]).read_bytes() == key and Path(command[6]).read_bytes() == signature
        assert check and timeout == 30 and stdout == subprocess.DEVNULL
        verified.append(input)

    monkeypatch.setattr(diagnostic.subprocess, "run", verify)
    guest = diagnostic.GUEST_INPUTS["arm64"]
    with pytest.raises(RuntimeError, match="early verified archive"):
        diagnostic._verified_catalog(late, guest, staged=(staged, "0" * 64))
    assert verified == []
    _, returned, payload_sha = diagnostic._verified_catalog(late, guest, staged=(staged, digest))
    assert returned == digest and verified == [payload_sha.encode("ascii")]


@pytest.mark.parametrize("path", ["packagesite.pkg", "All/Hashed/pkg-2.9.2~2$fec6qkzm.pkg"])
def test_freebsd_download_errors_report_only_public_object_and_http_status(monkeypatch, path):
    def missing(*_):
        raise HTTPError("https://example.invalid/private?token=unpublished", 404, "private origin message", {}, None)

    monkeypatch.setattr(diagnostic, "_download_bounded", missing)
    with pytest.raises(RuntimeError) as failure:
        diagnostic._download_catalogue_object(diagnostic.GUEST_INPUTS["arm64"], path, 1)
    assert str(failure.value) == f"FreeBSD arm64 input {path} returned HTTP 404"


def test_freebsd_no_stage_preflight_verifies_package_bytes_even_if_live_selection_matches(monkeypatch):
    def select(scratch, _guest):
        raw = b"signed catalogue fixture"
        (scratch / "packagesite.pkg").write_bytes(raw)
        return [], hashlib.sha256(raw).hexdigest(), "a" * 64

    def reject(*_, **_kwargs):
        raise RuntimeError("package transfer failed")

    monkeypatch.setattr(diagnostic, "_verified_closure", select)
    monkeypatch.setattr(diagnostic, "_write_closure", reject)
    with pytest.raises(RuntimeError, match="package transfer failed"):
        diagnostic.check_catalog(architecture="arm64")


def _pkg_archive(static):
    archive = BytesIO()
    with tarfile.open(fileobj=archive, mode="w:xz") as bundle:
        member = tarfile.TarInfo("/usr/local/sbin/pkg-static")
        member.size = len(static)
        bundle.addfile(member, BytesIO(static))
    return archive.getvalue()


@pytest.fixture
def freebsd_input_bundle(monkeypatch, tmp_path):
    static = b"exact native pkg-static"
    raw = _pkg_archive(static)
    row = _row("pkg")
    row.update(pkgsize=len(raw), sum=diagnostic._catalog_checksum(raw))
    guest = replace(diagnostic.GUEST_INPUTS["arm64"], pkg_static_sha=hashlib.sha256(static).hexdigest(),
                    closure_sha=diagnostic._closure_sha([row]))
    monkeypatch.setitem(diagnostic.GUEST_INPUTS, "arm64", guest)
    monkeypatch.setattr(diagnostic, "_ROOTS", ("pkg",))
    monkeypatch.setattr(diagnostic, "resolve_required_workspace_roots", lambda: (tmp_path, tmp_path))
    monkeypatch.setattr(diagnostic, "_download_bounded", lambda *_: pytest.fail("offline bundle used the network"))
    staged = tmp_path / "staged"
    (staged / "packages").mkdir(parents=True)
    (staged / "pkg-static").write_bytes(static)
    (staged / "packages/pkg-1.0.pkg").write_bytes(raw)
    (staged / "closure.json").write_text("untrusted cached receipt")
    key, signature = b"publisher fixture key", b"publisher fixture signature"
    catalogue = staged / "packagesite.pkg"
    with tarfile.open(catalogue, "w:xz") as archive:
        for name, data in (("packagesite.yaml.pub", key), ("packagesite.yaml.sig", signature),
                           ("packagesite.yaml", json.dumps(row).encode())):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, BytesIO(data))
    monkeypatch.setattr(diagnostic, "_CATALOG_PUBLIC_KEY_SHA256", hashlib.sha256(key).hexdigest())

    def verify(command, *, input, stdout, check, timeout):
        assert command[:4] == ["openssl", "dgst", "-sha256", "-verify"]
        assert Path(command[4]).read_bytes() == key and Path(command[6]).read_bytes() == signature
        assert input == hashlib.sha256(json.dumps(row).encode()).hexdigest().encode()
        assert check and timeout == 30 and stdout == subprocess.DEVNULL

    monkeypatch.setattr(diagnostic.subprocess, "run", verify)
    bundle = tmp_path / "verified.zip"
    catalog_sha = diagnostic.sha256(catalogue)
    digest = diagnostic.export_package_bundle(architecture="arm64", staged_dir=staged, catalog_sha256=catalog_sha,
                                              destination=bundle)
    return bundle, digest, catalog_sha, staged, guest


def test_freebsd_input_bundle_roundtrips_exact_offline_catalogue_and_package_bytes(tmp_path, freebsd_input_bundle):
    bundle, digest, catalog_sha, staged, guest = freebsd_input_bundle
    with ZipFile(bundle) as archive:
        assert archive.namelist() == ["packages/pkg-1.0.pkg", "packagesite.pkg", "pkg-static"]
    restored = tmp_path / "restored"
    diagnostic.import_package_bundle(architecture="arm64", bundle=bundle, bundle_sha256=digest,
                                     catalog_sha256=catalog_sha, destination=restored)
    for name in ("packages/pkg-1.0.pkg", "packagesite.pkg", "pkg-static"):
        assert (restored / name).read_bytes() == (staged / name).read_bytes()
    generated = json.loads((restored / "closure.json").read_bytes())
    assert generated["abi"] == guest.abi and generated["selectedClosureSha256"] == guest.closure_sha
    assert (restored / "install-order.txt").read_text() == "pkg-1.0.pkg\n"


@pytest.mark.parametrize(("architecture", "pin", "message"), [
    ("arm64", "bundle", "expected SHA-256"),
    ("arm64", "catalogue", "early verified archive"),
    ("x64", None, "wrong ABI"),
])
def test_freebsd_input_bundle_rejects_wrong_digest_or_guest_abi(tmp_path, freebsd_input_bundle, architecture, pin, message):
    bundle, digest, catalog_sha, _, _ = freebsd_input_bundle
    restored = tmp_path / "restored"
    with pytest.raises(RuntimeError, match=message):
        diagnostic.import_package_bundle(architecture=architecture, bundle=bundle,
                                         bundle_sha256="a" * 64 if pin == "bundle" else digest,
                                         catalog_sha256="b" * 64 if pin == "catalogue" else catalog_sha,
                                         destination=restored)
    assert not restored.exists()


def test_freebsd_input_bundle_rejects_unverified_signature_or_wrong_compiled_closure(
        tmp_path, monkeypatch, freebsd_input_bundle):
    bundle, digest, catalog_sha, _, guest = freebsd_input_bundle
    restored = tmp_path / "restored"
    inputs = {"architecture": "arm64", "bundle": bundle, "bundle_sha256": digest,
              "catalog_sha256": catalog_sha, "destination": restored}
    with monkeypatch.context() as check:
        def bad_signature(command, **_):
            raise subprocess.CalledProcessError(1, command)
        check.setattr(diagnostic.subprocess, "run", bad_signature)
        with pytest.raises(subprocess.CalledProcessError):
            diagnostic.import_package_bundle(**inputs)
    assert not restored.exists()
    monkeypatch.setitem(diagnostic.GUEST_INPUTS, "arm64", replace(guest, closure_sha="b" * 64))
    with pytest.raises(RuntimeError, match="differs from the selected guest identity"):
        diagnostic.import_package_bundle(**inputs)
    assert not restored.exists()


@pytest.mark.parametrize(("fault", "message"), [
    ("foreign-member", "signed closure inventory"),
    ("missing-package", "signed closure inventory"),
    ("compressed", "invalid member inventory"),
    ("duplicate", "invalid member inventory"),
    ("symlink", "invalid member inventory"),
    ("package-digest", "differs from the signed catalog"),
    ("static-digest", "differs from the signed package"),
])
def test_freebsd_input_bundle_rejects_tampered_members_even_with_matching_outer_sha(
        tmp_path, freebsd_input_bundle, fault, message):
    bundle, _, catalog_sha, _, _ = freebsd_input_bundle
    changed = tmp_path / "changed.zip"
    with ZipFile(bundle) as good, ZipFile(changed, "w") as bad:
        for name in good.namelist():
            data = good.read(name)
            if name == "packages/pkg-1.0.pkg":
                if fault == "missing-package":
                    continue
                if fault == "package-digest":
                    data = b"!" + data[1:]
                if fault == "compressed":
                    bad.writestr(name, data, compress_type=ZIP_DEFLATED)
                    continue
            if name == "pkg-static":
                if fault == "static-digest":
                    data = b"!" + data[1:]
                if fault == "symlink":
                    link = ZipInfo(name)
                    link.create_system = 3
                    link.external_attr = 0o120777 << 16
                    bad.writestr(link, data)
                    continue
            bad.writestr(name, data)
            if fault == "duplicate" and name == "pkg-static":
                with pytest.warns(UserWarning, match="Duplicate name"):
                    bad.writestr(name, data)
        if fault == "foreign-member":
            bad.writestr("../unexpected", b"outside")
    restored = tmp_path / "restored"
    with pytest.raises(RuntimeError, match=message):
        diagnostic.import_package_bundle(architecture="arm64", bundle=changed, bundle_sha256=diagnostic.sha256(changed),
                                         catalog_sha256=catalog_sha, destination=restored)
    assert not restored.exists() and not (tmp_path / "unexpected").exists()


@pytest.mark.parametrize(("status", "fallback_result"), [
    (503, "exact"), (503, "wrong-size"), (503, "wrong-digest"),
    (401, None), (403, None), (404, None), (429, None),
])
def test_freebsd_cdn_fallback_stays_on_canonical_versioned_path_and_verifies_bytes(
        monkeypatch, tmp_path, capsys, status, fallback_result):
    static = b"exact native pkg-static"
    raw = _pkg_archive(static)
    guest = replace(diagnostic.GUEST_INPUTS["arm64"], pkg_static_sha=hashlib.sha256(static).hexdigest())
    row = _row("pkg", abi=guest.abi)
    row.update(pkgsize=len(raw), sum=diagnostic._catalog_checksum(raw), retainedSha256=hashlib.sha256(raw).hexdigest())
    requested = []

    def download(url, limit):
        requested.append(url)
        assert limit == len(raw)
        if url == guest.repository + row["path"]:
            raise HTTPError(url, status, "private HTTP detail", {}, None)
        assert url == guest.repository + "All/pkg-1.0.pkg"
        return {"exact": raw, "wrong-size": raw[:-1], "wrong-digest": b"!" + raw[1:]}[fallback_result]

    monkeypatch.setattr(diagnostic, "_download_bounded", download)
    if fallback_result == "exact":
        diagnostic._write_closure(tmp_path, [row], guest, archive_sha="a" * 64, payload_sha="b" * 64)
        assert (tmp_path / "packages/pkg-1.0.pkg").read_bytes() == raw
        receipt = json.loads((tmp_path / "closure.json").read_bytes())
        assert receipt["installationOrder"][0]["url"] == guest.repository + row["path"]
    else:
        match = "differs from the signed catalog" if status == 503 else f"returned HTTP {status}"
        with pytest.raises(RuntimeError, match=match):
            diagnostic._write_closure(tmp_path, [row], guest, archive_sha="a" * 64, payload_sha="b" * 64)
        assert not (tmp_path / "closure.json").exists()
    assert requested[0] == guest.repository + row["path"]
    assert len(requested) == (2 if status == 503 else 1)
    stderr = capsys.readouterr().err
    assert ("returned HTTP 503, trying All/pkg-1.0.pkg" in stderr) == (status == 503)
    assert "private HTTP detail" not in stderr


@pytest.mark.parametrize("architecture", ["arm64", "x64"])
def test_closure_selects_only_signed_package_bytes_and_independently_pinned_tool(monkeypatch, tmp_path, architecture):
    monkeypatch.setattr(diagnostic, "_ROOTS", ("pkg",))
    static = b"exact native pkg-static"
    raw = _pkg_archive(static)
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

    offline = tmp_path / "offline"
    offline.mkdir()
    monkeypatch.setattr(diagnostic, "_download_bounded", lambda *_: pytest.fail("unexpected live package fetch"))
    diagnostic._write_closure(offline, [pkg], guest, archive_sha="a" * 64, payload_sha="b" * 64, staged_dir=selected)
    assert (offline / "closure.json").read_bytes() == (selected / "closure.json").read_bytes()
    assert (offline / "packages/pkg-1.0.pkg").read_bytes() == raw
    wrong_pin = tmp_path / "wrong-retained-pin"
    wrong_pin.mkdir()
    with pytest.raises(RuntimeError, match="differs from the signed"):
        diagnostic._write_closure(wrong_pin, [{**pkg, "retainedSha256": "0" * 64}], guest,
                                  archive_sha="a" * 64, payload_sha="b" * 64, staged_dir=selected)

    for filename, error in (("pkg-static", "pkg-static differs"), ("packages/pkg-1.0.pkg", "differs from the signed")):
        staged_file = selected / filename
        before = staged_file.read_bytes()
        staged_file.write_bytes(b"!" + before[1:])
        bad = tmp_path / filename.rsplit("/", 1)[-1]
        bad.mkdir()
        with pytest.raises(RuntimeError, match=error):
            diagnostic._write_closure(bad, [pkg], guest, archive_sha="a" * 64, payload_sha="b" * 64,
                                      staged_dir=selected)
        staged_file.write_bytes(before)
    changed = tmp_path / "changed"
    changed.mkdir()
    monkeypatch.setattr(diagnostic, "_download_bounded", lambda *_args: b"!" + raw[1:])
    with pytest.raises(RuntimeError, match="differs from the signed catalog"):
        diagnostic._write_closure(changed, [pkg], guest, archive_sha="a" * 64, payload_sha="b" * 64)


def test_freebsd_guest_workflow_stages_packages_before_build_and_reuses_immutable_catalogue():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    worker = yaml.safe_load((root / "rust-freebsd-arm64-diagnostic.yml").read_bytes())["jobs"]["native-package"]
    steps = worker["steps"]
    early = next(step for step in steps if step.get("id") == "catalog")
    compile_step = next(step for step in steps if step.get("name") == "Build, audit and stage the exact portable package")
    prepare = next(step for step in steps if step.get("name") == "Verify the signed package closure and exact boot inputs")
    assert steps.index(early) < steps.index(compile_step) < steps.index(prepare)
    assert '--stage-dir "$root/verified-packages"' in early["run"]
    assert ".verifiedLiveCatalogArchiveSha256" in early["run"]
    assert prepare["env"]["CATALOG_SHA"] == "${{ steps.catalog.outputs.archive_sha }}"
    assert '--staged-packages "$root/verified-packages" "$CATALOG_SHA"' in prepare["run"]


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
    assert list(steps).index("Stage the live signed FreeBSD package selection") < list(steps).index(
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
