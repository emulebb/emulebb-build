import hashlib
import json
import lzma
from pathlib import PurePosixPath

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
