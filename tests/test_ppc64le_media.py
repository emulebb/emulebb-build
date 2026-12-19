import hashlib
import json
import lzma
from pathlib import PurePosixPath
import sys

import pytest

from emule_workspace import debian_guest_media as shared
from emule_workspace import ppc64le_media as media


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("missing-signed-list", "signed release"),
    ("wrong-package-arch", "signed index"),
    ("missing-initrd", "signed installer list"),
    ("wrong-initrd-digest", "signed installer list"),
    ("wrong-kernel-path", "signed installer list"),
    ("duplicate-kernel-path", "signed installer list"),
    ("different-installer-kernel", "pinned installer kernel"),
    ("different-deb-kernel", "pinned installer kernel"),
])
def test_storage_stage_requires_signed_netboot_and_matching_kernel_deb(monkeypatch, tmp_path, fault, error):
    def pinned(pin, contents):
        return pin[0], hashlib.sha256(contents).hexdigest(), len(contents)

    kernel, initrd, package = b"fixture kernel", b"fixture initrd", b"kernel deb"
    monkeypatch.setattr(media, "_KERNEL", pinned(media._KERNEL, kernel))
    monkeypatch.setattr(media, "_INITRD", pinned(media._INITRD, initrd))
    monkeypatch.setattr(media, "_KERNEL_PACKAGE", pinned(media._KERNEL_PACKAGE, package))
    signed = [media._INDEX, media._CHECKSUMS]
    if fault == "missing-signed-list":
        signed.remove(media._CHECKSUMS)
    release = "Suite: stable\nSHA256:\n" + "".join(f" {d} {n} {p}\n" for p, d, n in signed)
    monkeypatch.setattr(media, "_read_signed_release", lambda _stage: release)
    architecture = "armhf" if fault == "wrong-package-arch" else "ppc64el"
    filename, package_sha, package_size = media._KERNEL_PACKAGE
    stanza = (f"Package: {media._KERNEL_PACKAGE_NAME}\nVersion: {media._KERNEL_PACKAGE_VERSION}\n"
              f"Architecture: {architecture}\nFilename: {filename}\nSHA256: {package_sha}\nSize: {package_size}\n")
    kernel_path = "./cdrom/vmlinux" if fault == "wrong-kernel-path" else "./netboot/debian-installer/ppc64el/vmlinux"
    checksums = f"{media._KERNEL[1]}  {kernel_path}\n"
    if fault == "duplicate-kernel-path":
        checksums *= 2
    if fault != "missing-initrd":
        digest = "f" * 64 if fault == "wrong-initrd-digest" else media._INITRD[1]
        checksums += f"{digest}  ./netboot/debian-installer/ppc64el/initrd.gz\n"
    payloads = {
        media._INDEX: lzma.compress(stanza.encode("ascii")),
        media._CHECKSUMS: checksums.encode("ascii"),
        media._KERNEL: b"wrong installer" if fault == "different-installer-kernel" else kernel,
        media._INITRD: initrd,
        media._KERNEL_PACKAGE: package,
    }
    fetches = []

    def fetch(pin, destination, *, under_suite=False):
        assert under_suite == (pin != media._KERNEL_PACKAGE)
        fetches.append(pin)
        destination.write_bytes(payloads[pin])

    def deb_member(path, member, *, limit):
        assert path.name == PurePosixPath(filename).name
        assert member == f"boot/vmlinux-{media._KERNEL_RELEASE}" and limit == len(kernel)
        return b"altered kernel" if fault == "different-deb-kernel" else kernel

    monkeypatch.setattr(media, "_fetch", fetch)
    monkeypatch.setattr(shared, "_fetch", fetch)
    monkeypatch.setattr(media, "_deb_member", deb_member)
    output = tmp_path / "signed-inputs"
    if error:
        with pytest.raises(RuntimeError, match=error):
            media.stage_storage_kernel(output)
        assert list(output.iterdir()) == []
        return

    media.stage_storage_kernel(output)
    assert fetches == [media._INDEX, media._CHECKSUMS, media._KERNEL, media._INITRD, media._KERNEL_PACKAGE]
    receipt = json.loads((output / "ppc64le-storage-kernel.json").read_bytes())
    assert receipt["schema"] == "emulebb.ppc64le.storage-kernel/1"
    assert receipt["status"] == "passed" and receipt["guestArchitecture"] == "ppc64el"
    assert receipt["runtimeExecuted"] is False and receipt["publicationEligible"] is False
    assert receipt["inReleaseSha256"] == shared._INRELEASE[1]
    assert (output / receipt["kernelFile"]).read_bytes() == kernel
    assert (output / receipt["netbootInitrdFile"]).read_bytes() == initrd
    assert (output / receipt["kernelPackage"]["localFile"]).read_bytes() == package
    with pytest.raises(FileExistsError):
        media.stage_storage_kernel(output)


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("wrong-index", "signed Debian snapshot"),
    ("wrong-architecture", "invalid or duplicate package row"),
    ("wrong-role", "invalid package roles"),
    ("missing-package", "exact record per package"),
    ("wrong-version", "signed index does not bind"),
    ("tampered-package", "digest mismatch"),
])
def test_runtime_stage_binds_signed_ppc64el_lock(monkeypatch, tmp_path, fault, error):
    raw = media._RUNTIME_LOCK.read_bytes()
    lock = json.loads(raw)
    rows = lock["packages"]
    assert len(rows) == 84 and {row["architecture"] for row in rows} == {"ppc64el", "all"}
    assert "binutils-powerpc64le-linux-gnu" in {row["name"] for row in rows}
    assert next(row for row in rows if row["name"] == "libcom-err2")["version"] == "1.47.2-3+b12"
    if fault == "wrong-index":
        lock["indexSha256"] = "0" * 64
    elif fault == "wrong-architecture":
        rows[0]["architecture"] = "riscv64"
    elif fault == "wrong-role":
        rows[0]["roles"] = ["unreviewed"]
    if fault in {"wrong-index", "wrong-architecture", "wrong-role"}:
        fixture = tmp_path / "runtime-lock.json"
        fixture.write_text(json.dumps(lock), encoding="utf-8")
        monkeypatch.setattr(media, "_RUNTIME_LOCK", fixture)

    path, digest, size = media._INDEX
    monkeypatch.setattr(shared, "_read_signed_release", lambda _: f"SHA256:\n {digest} {size} {path}\n")
    entries = [dict(row) for row in (rows[1:] if fault == "missing-package" else rows)]
    if fault == "wrong-version":
        entries[0]["version"] = "0"
    package_index = lzma.compress("".join(
        f"Package: {row['name']}\nVersion: {row['version']}\nArchitecture: {row['architecture']}\n"
        f"Filename: {row['filename']}\nSHA256: {row['sha256']}\nSize: {row['bytes']}\n\n"
        for row in entries
    ).encode())
    downloaded = []

    def fetch(pin, destination, *, under_suite=False):
        if under_suite:
            assert pin == media._INDEX
            destination.write_bytes(package_index)
            return
        row = rows[len(downloaded)]
        assert pin == (row["filename"], row["sha256"], row["bytes"])
        downloaded.append(pin)
        if fault == "tampered-package":
            raise RuntimeError("Downloaded package digest mismatch")
        destination.write_bytes(b"verified stub")

    monkeypatch.setattr(shared, "_fetch", fetch)
    output = tmp_path / "runtime"
    if error:
        with pytest.raises((RuntimeError, ValueError), match=error):
            media.stage_runtime_packages(output)
        assert not output.exists() or not list(output.iterdir())
        assert len(downloaded) == int(fault == "tampered-package")
        return

    monkeypatch.setattr(sys, "argv", ["ppc64le_media", "--stage-runtime-packages", "--output", str(output)])
    media.main()
    receipt = json.loads((output / "ppc64le-runtime-packages.json").read_bytes())
    assert receipt["schema"] == "emulebb.ppc64le.runtime-packages/1"
    assert receipt["scope"] == "signed-deb-inputs" and receipt["guestArchitecture"] == "ppc64el"
    assert receipt["packageLockSha256"] == hashlib.sha256(raw).hexdigest()
    assert receipt["packageIndexSha256"] == digest and receipt["packageCount"] == len(downloaded) == 84
    assert receipt["roleCounts"] == {"base": 29, "native-tools": 50, "smoke": 9}
    assert receipt["runtimeExecuted"] is receipt["rootfsAssembled"] is receipt["publicationEligible"] is False
    for actual, row in zip(receipt["packages"], rows, strict=True):
        filename = f"debs/{PurePosixPath(row['filename']).name}"
        assert actual == {**row, "localFile": filename}
        assert (output / filename).read_bytes() == b"verified stub"
