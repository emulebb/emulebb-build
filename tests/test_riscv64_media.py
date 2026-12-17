import io
import lzma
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
