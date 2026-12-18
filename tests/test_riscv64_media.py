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


@pytest.mark.parametrize("retain", [False, True])
def test_prepare_media_retains_only_verified_firmware_when_requested(monkeypatch, tmp_path, retain):
    firmware = b"fixture verified firmware"
    digest = hashlib.sha256(firmware).hexdigest()
    monkeypatch.setattr(media, "_FIRMWARE_SHA256", digest)
    monkeypatch.setattr(media, "_probe_qemu", lambda *args: {"machine": "virt"})
    release = "SHA256:\n" + "".join(f" {sha} {size} {path}\n" for path, sha, size in (media._INDEX, media._CHECKSUMS))
    monkeypatch.setattr(media, "_read_signed_release", lambda _: release)
    monkeypatch.setattr(media, "_stage_installer_media", lambda *_args: None)
    monkeypatch.setattr(media, "_verify_packages", lambda path: path.stat())
    monkeypatch.setattr(media, "_fetch", lambda _pin, path, **_opts: path.write_bytes(b"fixture"))
    monkeypatch.setattr(media, "_deb_member", lambda *_args, **_opts: firmware)
    output = tmp_path / "boot"
    media.prepare_media(output, retain_firmware=retain)
    receipt = json.loads((output / "riscv64-media-preflight.json").read_bytes())
    assert receipt["firmwareSha256"] == digest and receipt["runtimeExecuted"] is False
    if retain:
        assert (output / "fw_dynamic.bin").read_bytes() == firmware
        with pytest.raises(FileExistsError):
            media.prepare_media(output, retain_firmware=True)
    else:
        assert not (output / "fw_dynamic.bin").exists()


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


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("wrong-lock-index", "signed Debian snapshot"),
    ("wrong-lock-arch", "invalid or duplicate package"),
    ("wrong-lock-role", "invalid package roles"),
    ("missing-signed-package", "exact record per package"),
    ("wrong-signed-digest", "signed index does not bind"),
    ("package-tamper", "digest mismatch"),
])
def test_riscv64_runtime_stages_exact_signed_lock(monkeypatch, tmp_path, fault, error):
    lock = json.loads(media._RUNTIME_LOCK.read_bytes())
    rows = lock["packages"]
    assert len(rows) == 84
    assert "binutils-riscv64-linux-gnu" in {row["name"] for row in rows}
    assert next(row for row in rows if row["name"] == "libcom-err2")["version"] == "1.47.2-3+b12"
    if fault == "wrong-lock-index":
        lock["indexSha256"] = "0" * 64
    elif fault == "wrong-lock-arch":
        rows[0]["architecture"] = "amd64"
    elif fault == "wrong-lock-role":
        rows[0]["roles"] = ["unreviewed"]
    lockfile = tmp_path / "lock.json"
    lockfile.write_text(json.dumps(lock), encoding="utf-8")
    monkeypatch.setattr(media, "_RUNTIME_LOCK", lockfile)

    index_path, index_sha, index_bytes = media._INDEX
    release = f"Suite: stable\nSHA256:\n {index_sha} {index_bytes} {index_path}\n"
    monkeypatch.setattr(shared, "_read_signed_release", lambda _stage: release)
    index_rows = [dict(row) for row in rows[1 if fault == "missing-signed-package" else 0:]]
    if fault == "wrong-signed-digest":
        index_rows[0]["sha256"] = "0" * 64
    stanzas = "".join(
        f"Package: {row['name']}\nVersion: {row['version']}\nArchitecture: {row['architecture']}\n"
        f"Filename: {row['filename']}\nSHA256: {row['sha256']}\nSize: {row['bytes']}\n\n"
        for row in index_rows
    )
    downloaded = []

    def fetch(pin, destination, *, under_suite=False):
        if under_suite:
            assert pin == media._INDEX
            destination.write_bytes(lzma.compress(stanzas.encode()))
        else:
            row = rows[len(downloaded)]
            assert pin == (row["filename"], row["sha256"], row["bytes"])
            downloaded.append(pin)
            if fault == "package-tamper":
                raise RuntimeError("Debian package digest mismatch")
            destination.write_bytes(b"verified fixture")

    monkeypatch.setattr(shared, "_fetch", fetch)
    output = tmp_path / "runtime"
    if error:
        with pytest.raises((RuntimeError, ValueError), match=error):
            media.stage_runtime_packages(output)
        assert not output.exists() or not list(output.iterdir())
        assert len(downloaded) == (1 if fault == "package-tamper" else 0)
        return

    media.stage_runtime_packages(output)
    receipt = json.loads((output / "riscv64-runtime-packages.json").read_bytes())
    assert receipt["schema"] == "emulebb.riscv64.runtime-packages/1"
    assert receipt["guestArchitecture"] == "riscv64" and receipt["scope"] == "signed-deb-inputs"
    assert receipt["runtimeExecuted"] is receipt["rootfsAssembled"] is receipt["publicationEligible"] is False
    assert receipt["packageCount"] == len(rows) == len(downloaded)
    assert receipt["roleCounts"] == {"base": 29, "native-tools": 50, "smoke": 9}
    assert receipt["packageLockSha256"] == hashlib.sha256(lockfile.read_bytes()).hexdigest()
    for staged, locked in zip(receipt["packages"], rows, strict=True):
        name = PurePosixPath(locked["filename"]).name
        assert staged == {**locked, "localFile": f"debs/{name}"}
        assert (output / staged["localFile"]).read_bytes() == b"verified fixture"
