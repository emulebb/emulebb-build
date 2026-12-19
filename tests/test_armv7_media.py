import hashlib
import json
import lzma
from pathlib import PurePosixPath
import re

import pytest

from emule_workspace import armv7_media, debian_guest_media


@pytest.mark.parametrize("wrong_initrd", [False, True])
def test_armv7_requires_both_signed_netboot_paths(monkeypatch, tmp_path, wrong_initrd):
    path, digest, size = armv7_media._CHECKSUMS
    release = f"Suite: stable\nSHA256:\n {digest} {size} {path}\n"
    monkeypatch.setattr(armv7_media, "_read_signed_release", lambda _stage: release)

    def qemu(command, package, *, cpu=None):
        assert command == package == "qemu-system-arm"
        assert cpu == "cortex-a15"
        return {"machine": "virt", "cpu": cpu}

    monkeypatch.setattr(armv7_media, "_probe_qemu", qemu)
    fetched = []

    def fetch(pin, destination, *, under_suite):
        assert under_suite is True
        fetched.append(pin)
        if pin == armv7_media._CHECKSUMS:
            initrd = "gtk/initrd.gz" if wrong_initrd else "initrd.gz"
            destination.write_text(
                f"{armv7_media._KERNEL[1]}  ./netboot/vmlinuz\n"
                f"{armv7_media._INITRD[1]}  ./netboot/{initrd}\n",
                encoding="utf-8",
            )

    monkeypatch.setattr(debian_guest_media, "_fetch", fetch)
    receipt = tmp_path / "armv7-media-preflight.json"
    if wrong_initrd:
        with pytest.raises(RuntimeError, match="does not bind ./netboot/initrd.gz"):
            armv7_media.prepare_media(tmp_path)
        assert not receipt.exists()
        assert fetched == [armv7_media._CHECKSUMS, armv7_media._KERNEL]
    else:
        armv7_media.prepare_media(tmp_path)
        report = json.loads(receipt.read_bytes())
        assert fetched == [armv7_media._CHECKSUMS, armv7_media._KERNEL, armv7_media._INITRD]
        assert report["schema"] == "emulebb.armv7.media-preflight/1"
        assert report["guestArchitecture"] == "armhf"
        assert report["kernelSha256"] == armv7_media._KERNEL[1]
        assert report["netbootInitrdSha256"] == armv7_media._INITRD[1]
        assert report["publicationEligible"] is report["runtimeExecuted"] is False


@pytest.mark.parametrize("fault", ("", "missing", "wrong-arch", "wrong-digest", "duplicate", "download"))
def test_stages_only_the_complete_signed_armv7_closure(monkeypatch, tmp_path, fault):
    index, packages, lock_sha = armv7_media._load_rootfs_lock()
    assert len(packages) == 74
    release = f"Suite: stable\nSHA256:\n {index[1]} {index[2]} {index[0]}\n"
    monkeypatch.setattr(debian_guest_media, "_read_signed_release", lambda _stage: release)
    rows = packages[1:] if fault == "missing" else packages
    signed = [dict(row) for row in rows]
    if fault == "wrong-arch":
        signed[0]["architecture"] = "amd64"
    if fault == "wrong-digest":
        signed[0]["sha256"] = "0" * 64
    if fault == "duplicate":
        signed.append(signed[0])
    stanzas = [f"Package: {row['name']}\nVersion: {row['version']}\nArchitecture: {row['architecture']}\n"
               f"Filename: {row['filename']}\nSHA256: {row['sha256']}\nSize: {row['bytes']}\n"
               "Description: Test package\n continuation is not an identity field"
               for row in signed]
    signed_index = lzma.compress("\n\n".join(stanzas).encode())
    fetched = []

    def fetch(pin, destination, *, under_suite=False):
        if under_suite:
            assert pin == index and not fetched
            destination.write_bytes(signed_index)
            return
        expected = packages[len(fetched)]
        assert pin == (expected["filename"], expected["sha256"], expected["bytes"])
        assert destination.name == PurePosixPath(expected["filename"]).name
        fetched.append(pin)
        if fault == "download":
            raise RuntimeError("Exact Debian package digest mismatch")
        destination.write_bytes(b"verified payload stub")

    monkeypatch.setattr(debian_guest_media, "_fetch", fetch)
    output = tmp_path / "fresh"
    receipt = output / "armv7-rootfs-packages.json"
    if fault:
        with pytest.raises(RuntimeError, match="does not bind|exact record|package digest mismatch"):
            armv7_media.stage_rootfs_packages(output)
        assert not receipt.exists() and not (output / "debs").exists()
        assert len(fetched) == (1 if fault == "download" else 0)
    else:
        armv7_media.stage_rootfs_packages(output)
        report = json.loads(receipt.read_bytes())
        assert report["schema"] == "emulebb.armv7.rootfs-packages/1"
        assert report["scope"] == "signed-deb-inputs" and report["status"] == "passed"
        assert report["packageCount"] == len(fetched) == 74
        assert report["roleCounts"] == {"base": 29, "native-tools": 49}
        assert report["packageIndexSha256"] == index[1] and report["packageLockSha256"] == lock_sha
        assert report["publicationEligible"] is report["runtimeExecuted"] is report["rootfsAssembled"] is False
        assert all((output / row["localFile"]).is_file() for row in report["packages"])
        with pytest.raises(FileExistsError):
            armv7_media.stage_rootfs_packages(output)


def test_debian_fetch_preserves_qualified_deb_name_and_bounds_progress_label(monkeypatch, tmp_path):
    name = "libpython3.13-stdlib-extra-long-name_3.13.9-1+deb13u8_armhf.deb"
    path = "pool/main/p/python3.13/" + name
    destination = tmp_path / name

    def download(url, target, digest, *, progress_label):
        assert url == debian_guest_media._SNAPSHOT + path and target == destination and digest == "a" * 64
        assert re.fullmatch(r"[A-Za-z0-9 -]{1,48}", progress_label)
        target.write_bytes(b"sample")

    monkeypatch.setattr(debian_guest_media, "download_verified", download)
    debian_guest_media._fetch((path, "a" * 64, 6), destination)
    assert destination.read_bytes() == b"sample"


@pytest.mark.parametrize("fault", ("", "inrelease", "missing", "wrong-arch", "wrong-digest", "duplicate", "download", "kernel"))
def test_stages_only_the_signed_armv7_deb_matching_the_pinned_guest_kernel(monkeypatch, tmp_path, fault):
    index, _, _ = armv7_media._load_rootfs_lock()
    filename, package_sha, package_size = armv7_media._KERNEL_PACKAGE
    kernel = b"fixture matching kernel"
    kernel_sha = hashlib.sha256(kernel).hexdigest()
    monkeypatch.setattr(armv7_media, "_KERNEL", (armv7_media._KERNEL[0], kernel_sha, len(kernel)))
    release_sha = "0" * 64 if fault == "inrelease" else index[1]
    release = f"Suite: stable\nSHA256:\n {release_sha} {index[2]} {index[0]}\n"
    monkeypatch.setattr(armv7_media, "_read_signed_release", lambda _stage: release)
    arch = "amd64" if fault == "wrong-arch" else "armhf"
    digest = "0" * 64 if fault == "wrong-digest" else package_sha
    stanza = (
        f"Package: {armv7_media._KERNEL_PACKAGE_NAME}\nVersion: {armv7_media._KERNEL_PACKAGE_VERSION}\n"
        f"Architecture: {arch}\nFilename: {filename}\nSHA256: {digest}\nSize: {package_size}\n\n"
    )
    signed_index = lzma.compress(("" if fault == "missing" else stanza * (2 if fault == "duplicate" else 1)).encode())
    fetched = []

    def fetch(pin, destination, *, under_suite=False):
        fetched.append(pin)
        if under_suite:
            assert pin == index
            destination.write_bytes(signed_index)
        else:
            assert pin == armv7_media._KERNEL_PACKAGE and destination.name == PurePosixPath(filename).name
            if fault == "download":
                raise RuntimeError("Exact Debian package digest mismatch")
            destination.write_bytes(b"verified package stub")

    def member(package, path, *, limit):
        assert package.is_file()
        assert path == f"boot/vmlinuz-{armv7_media._KERNEL_RELEASE}" and limit == len(kernel)
        return b"X" + kernel[1:] if fault == "kernel" else kernel

    monkeypatch.setattr(armv7_media, "_fetch", fetch)
    monkeypatch.setattr(armv7_media, "_deb_member", member)
    output = tmp_path / "fresh"
    receipt = output / "armv7-storage-kernel.json"
    if fault:
        with pytest.raises(RuntimeError, match="does not bind|exact record|digest mismatch|differs from the pinned"):
            armv7_media.stage_storage_kernel(output)
        assert not list(output.iterdir())
        expected_fetches = [] if fault == "inrelease" else [index]
        if fault in {"download", "kernel"}:
            expected_fetches.append(armv7_media._KERNEL_PACKAGE)
        assert fetched == expected_fetches
    else:
        armv7_media.stage_storage_kernel(output)
        report = json.loads(receipt.read_bytes())
        assert fetched == [index, armv7_media._KERNEL_PACKAGE]
        assert report["schema"] == "emulebb.armv7.storage-kernel/1"
        assert report["status"] == "passed" and report["scope"] == "signed-storage-kernel"
        assert report["runtimeExecuted"] is report["publicationEligible"] is False
        assert report["snapshot"] == armv7_media._SNAPSHOT and report["inReleaseSha256"] == armv7_media._INRELEASE[1]
        assert report["guestArchitecture"] == "armhf" and report["packageIndexSha256"] == index[1]
        assert report["kernelRelease"] == armv7_media._KERNEL_RELEASE
        assert report["kernelSha256"] == kernel_sha and report["kernelBytes"] == len(kernel)
        assert (output / report["kernelFile"]).read_bytes() == kernel
        package = report["kernelPackage"]
        assert package == {
            "name": armv7_media._KERNEL_PACKAGE_NAME, "architecture": "armhf",
            "version": armv7_media._KERNEL_PACKAGE_VERSION, "filename": filename,
            "sha256": package_sha, "bytes": package_size, "localFile": f"debs/{PurePosixPath(filename).name}",
        }
        assert (output / package["localFile"]).is_file()
        with pytest.raises(FileExistsError):
            armv7_media.stage_storage_kernel(output)


@pytest.mark.parametrize("fault", ("", "wrong-base-lock", "overlap", "wrong-index-row"))
def test_armv7_smoke_supplement_uses_the_signed_index_and_does_not_repeat_base_packages(monkeypatch, tmp_path, fault):
    index, base, base_sha = armv7_media._load_rootfs_lock()
    original = armv7_media._SMOKE_LOCK.read_bytes()
    lock = json.loads(original)
    packages = lock["packages"]
    if fault == "wrong-base-lock":
        lock["basePackageLockSha256"] = "0" * 64
    elif fault == "overlap":
        packages[0] = {key: value for key, value in base[0].items() if key != "roles"}
    if fault in {"wrong-base-lock", "overlap"}:
        substitute = tmp_path / "smoke-lock.json"
        substitute.write_text(json.dumps(lock), encoding="utf-8")
        monkeypatch.setattr(armv7_media, "_SMOKE_LOCK", substitute)

    release = f"Suite: stable\nSHA256:\n {index[1]} {index[2]} {index[0]}\n"
    monkeypatch.setattr(debian_guest_media, "_read_signed_release", lambda _stage: release)
    signed_rows = [dict(row) for row in packages]
    if fault == "wrong-index-row":
        signed_rows[0]["sha256"] = "0" * 64
    stanzas = "".join(
        f"Package: {row['name']}\nVersion: {row['version']}\nArchitecture: {row['architecture']}\n"
        f"Filename: {row['filename']}\nSHA256: {row['sha256']}\nSize: {row['bytes']}\n\n"
        for row in signed_rows
    )
    fetched = []

    def fetch(pin, destination, *, under_suite=False):
        fetched.append(pin)
        if under_suite:
            assert pin == index
            destination.write_bytes(lzma.compress(stanzas.encode()))
        else:
            row = packages[len(fetched) - 2]
            assert pin == (row["filename"], row["sha256"], row["bytes"])
            destination.write_bytes(b"verified supplement input")

    monkeypatch.setattr(debian_guest_media, "_fetch", fetch)
    output = tmp_path / "fresh"
    if fault in {"wrong-base-lock", "overlap"}:
        with pytest.raises(ValueError, match="signed userspace authority|reviewed supplemental packages"):
            armv7_media.stage_smoke_dependencies(output)
        assert fetched == [] and not output.exists()
    elif fault == "wrong-index-row":
        with pytest.raises(RuntimeError, match="signed index does not bind"):
            armv7_media.stage_smoke_dependencies(output)
        assert fetched == [index] and not list(output.iterdir())
    else:
        armv7_media.stage_smoke_dependencies(output)
        report = json.loads((output / "armv7-smoke-dependencies.json").read_bytes())
        assert report["schema"] == "emulebb.armv7.smoke-dependencies/1"
        assert report["status"] == "passed" and report["scope"] == "signed-smoke-dependencies"
        assert report["runtimeExecuted"] is report["publicationEligible"] is False
        assert report["guestArchitecture"] == "armhf" and report["packageIndexSha256"] == index[1]
        assert report["packageCount"] == len(fetched) - 1 == 9
        assert report["packageLockSha256"] == hashlib.sha256(original).hexdigest()
        assert report["basePackageLockSha256"] == base_sha
        assert {row["name"] for row in report["packages"]}.isdisjoint(row["name"] for row in base)
        assert all((output / row["localFile"]).is_file() for row in report["packages"])
