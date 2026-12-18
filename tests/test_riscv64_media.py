import hashlib
import io
import json
import lzma
from pathlib import PurePosixPath
import tarfile

import pytest

from emule_workspace import riscv64_media as media
from emule_workspace import debian_guest_media as shared


@pytest.mark.parametrize("fault", [None, "duplicate", "wrong-kernel-list", "wrong-index-size", "outside-section"])
def test_verified_release_binds_unique_sha256_rows(fault):
    rows = {path: f" {digest} {size} {path}\n" for path, digest, size in (media._INDEX, media._CHECKSUMS)}
    kernel_list = media._CHECKSUMS[0]
    index = media._INDEX[0]
    if fault == "duplicate":
        rows[kernel_list] *= 2
    elif fault == "wrong-kernel-list":
        rows[kernel_list] = rows[kernel_list].replace(media._CHECKSUMS[1], "a" * 64)
    elif fault == "wrong-index-size":
        rows[index] = rows[index].replace(str(media._INDEX[2]), "1")
    elif fault == "outside-section":
        rows[index] = "SHA512:\n" + rows[index]
    release = "Suite: stable\nSHA256:\n" + rows[kernel_list] + rows[index]
    if fault:
        with pytest.raises(RuntimeError, match="signed release"):
            shared._verify_release(release, media._INDEX, media._CHECKSUMS)
    else:
        shared._verify_release(release, media._INDEX, media._CHECKSUMS)


@pytest.mark.parametrize("fault", [None, "different-firmware", "missing-firmware", "duplicate-keyring"])
def test_package_index_binds_the_keyring_and_opensbi(tmp_path, fault):
    def row(name, version, pin):
        path, digest, size = pin
        return (f"Package: {name}\nVersion: {version}\nArchitecture: all\nFilename: {path}\n"
                f"SHA256: {digest}\nSize: {size}\n\n")

    opensbi = row("opensbi", "1.6-1", media._OPENSBI)
    keyring = row("debian-archive-keyring", "2025.1", media._KEYRING)
    if fault == "different-firmware":
        opensbi = opensbi.replace("Version: 1.6-1", "Version: 1.6-2")
    elif fault == "missing-firmware":
        opensbi = ""
    elif fault == "duplicate-keyring":
        keyring *= 2
    index = tmp_path / "Packages.xz"
    index.write_bytes(lzma.compress((opensbi + keyring).encode("ascii")))
    if fault:
        with pytest.raises(RuntimeError, match="signed index"):
            media._verify_packages(index)
    else:
        media._verify_packages(index)


@pytest.mark.parametrize("path", ["./cdrom/vmlinux", "./netboot/vmlinux"])
def test_kernel_must_appear_under_the_signed_installer_path(tmp_path, path):
    checksums = tmp_path / "SHA256SUMS"
    checksums.write_text(f"{media._KERNEL[1]}  {path}\n", encoding="ascii")
    if path == "./cdrom/vmlinux":
        shared._verify_installer_member(checksums, "./cdrom/vmlinux", media._KERNEL[1])
    else:
        with pytest.raises(RuntimeError, match="signed installer list"):
            shared._verify_installer_member(checksums, "./cdrom/vmlinux", media._KERNEL[1])


@pytest.mark.parametrize("symbolic_link", [False, True])
def test_deb_member_requires_a_regular_file(monkeypatch, tmp_path, symbolic_link):
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w") as archive:
        entry = tarfile.TarInfo("./firmware")
        if symbolic_link:
            entry.type = tarfile.SYMTYPE
            entry.linkname = "another"
            archive.addfile(entry)
        else:
            entry.size = 2
            archive.addfile(entry, io.BytesIO(b"fw"))
    monkeypatch.setattr(shared.subprocess, "check_output", lambda *_args, **_kwargs: tar.getvalue())
    if symbolic_link:
        with pytest.raises(RuntimeError, match="one regular"):
            shared._deb_member(tmp_path / "test.deb", "firmware", limit=2)
    else:
        assert shared._deb_member(tmp_path / "test.deb", "firmware", limit=2) == b"fw"


@pytest.mark.parametrize("fault", [None, "missing-signed-list", "wrong-architecture", "wrong-installer-path", "different-kernel"])
def test_storage_kernel_requires_signed_matching_inputs(monkeypatch, tmp_path, fault):
    output = tmp_path / "storage"
    kernel = b"pinned test kernel"
    digest = hashlib.sha256(kernel).hexdigest()
    monkeypatch.setattr(media, "_KERNEL", (media._KERNEL[0], digest, len(kernel)))
    signed_pins = [media._INDEX, media._CHECKSUMS]
    if fault == "missing-signed-list":
        signed_pins.remove(media._CHECKSUMS)
    release = "Suite: stable\nSHA256:\n" + "".join(f" {d} {n} {p}\n" for p, d, n in signed_pins)
    monkeypatch.setattr(media, "_read_signed_release", lambda _stage: release)
    path, package_sha, package_bytes = media._KERNEL_PACKAGE
    architecture = "armhf" if fault == "wrong-architecture" else "riscv64"
    row = (f"Package: {media._KERNEL_PACKAGE_NAME}\nVersion: {media._KERNEL_PACKAGE_VERSION}\n"
           f"Architecture: {architecture}\nFilename: {path}\nSHA256: {package_sha}\nSize: {package_bytes}\n")
    installer_path = "./netboot/vmlinux" if fault == "wrong-installer-path" else "./cdrom/vmlinux"
    fetches = []

    def fetch(pin, destination, *, under_suite=False):
        fetches.append(pin)
        if pin == media._INDEX:
            assert under_suite
            destination.write_bytes(lzma.compress(row.encode("ascii")))
        elif pin == media._CHECKSUMS:
            assert under_suite
            destination.write_text(f"{digest}  {installer_path}\n", encoding="ascii")
        else:
            assert pin == media._KERNEL_PACKAGE and not under_suite
            destination.write_bytes(b"verified package")

    def deb_member(package, member, *, limit):
        assert package.name == PurePosixPath(path).name
        assert member == f"boot/vmlinux-{media._KERNEL_RELEASE}" and limit == len(kernel)
        return b"mutated test kernel" if fault == "different-kernel" else kernel

    monkeypatch.setattr(media, "_fetch", fetch)
    monkeypatch.setattr(media, "_deb_member", deb_member)
    receipt = output / "riscv64-storage-kernel.json"
    if fault:
        with pytest.raises(RuntimeError, match="signed release|signed index|signed installer list|pinned installer kernel"):
            media.stage_storage_kernel(output)
        assert list(output.iterdir()) == []
        return

    media.stage_storage_kernel(output)
    assert fetches == [media._INDEX, media._CHECKSUMS, media._KERNEL_PACKAGE]
    report = json.loads(receipt.read_text(encoding="utf-8"))
    assert report["schema"] == "emulebb.riscv64.storage-kernel/1"
    assert report["scope"] == "signed-storage-kernel" and report["status"] == "passed"
    assert report["runtimeExecuted"] is False and report["publicationEligible"] is False
    assert report["kernelSha256"] == digest and report["installerChecksumsSha256"] == media._CHECKSUMS[1]
    assert report["kernelRelease"] == media._KERNEL_RELEASE
    assert report["kernelPackage"]["architecture"] == "riscv64"
    assert (output / report["kernelFile"]).read_bytes() == kernel
    assert (output / report["kernelPackage"]["localFile"]).read_bytes() == b"verified package"
    with pytest.raises(FileExistsError):
        media.stage_storage_kernel(output)
