import hashlib
import json
import lzma
from types import SimpleNamespace

import pytest

from emule_workspace import ubuntu_qemu_firmware as media


@pytest.mark.parametrize("target", ["i686", "ppc64le"])
@pytest.mark.parametrize(("fault", "error"), [
    (None, None), ("wrong-signer", "pinned signature"), ("wrong-index", "signed release"),
    ("wrong-package", "signed index"), ("tampered-member", "reviewed bytes"),
])
def test_platform_firmware_requires_the_pinned_noble_authority(monkeypatch, tmp_path, target, fault, error):
    payload = b"signed firmware fixture"
    identity = media.firmware_identity(target)
    firmware = {**identity["firmware"], "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    monkeypatch.setitem(media._FIRMWARE, target, {"firmwarePackage": identity["firmwarePackage"], "firmware": firmware})
    package = identity["firmwarePackage"]
    index_path, digest, size = media._INDEX
    index_digest = "0" * 64 if fault == "wrong-index" else digest
    status = "[GNUPG:] VALIDSIG " + ("0" * 40 if fault == "wrong-signer" else media._SIGNER) + " "
    release = f"Codename: noble\nSHA256:\n {index_digest} {size} {index_path}\n"
    monkeypatch.setattr(media.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(stdout=release, stderr=status))
    package_sha = "0" * 64 if fault == "wrong-package" else package["sha256"]
    row = (f"Package: {package['name']}\nVersion: {package['version']}\nArchitecture: all\nFilename: {package['filename']}\n"
           f"SHA256: {package_sha}\nSize: {package['bytes']}\n")
    pin = (package["filename"], package["sha256"], package["bytes"])

    def fetch(current, destination, *, prefix=""):
        if current == media._INDEX:
            assert prefix == "dists/noble/"
            destination.write_bytes(lzma.compress(row.encode()))
        else:
            assert current in (media._INRELEASE, pin) and prefix == ""
            destination.write_bytes(b"fixture")

    monkeypatch.setattr(media, "_fetch", fetch)
    monkeypatch.setattr(media, "_deb_member", lambda *_args, **_kwargs: b"modified" if fault else payload)
    output = tmp_path / "firmware"
    if error:
        with pytest.raises(RuntimeError, match=error):
            media.stage_firmware(target, output)
        assert not list(output.iterdir())
        return
    media.stage_firmware(target, output)
    receipt = json.loads((output / "platform-firmware.json").read_bytes())
    assert (output / firmware["localFile"]).read_bytes() == payload
    assert receipt["firmware"] == firmware and receipt["firmwarePackage"] == package
    assert receipt["runtimeExecuted"] is receipt["publicationEligible"] is False
