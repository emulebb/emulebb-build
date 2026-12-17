import json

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
