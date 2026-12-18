import hashlib
import io
import json
import lzma
from pathlib import PurePosixPath
import struct
import subprocess
import sys
import tarfile

import pytest

from emule_workspace import i686_media as media
from emule_workspace import debian_guest_media as shared
from emule_workspace import i686_bookworm_witness as witness


def _module(*, machine=3, dependency="", soft_dependency="", vermagic=media._VERMAGIC):
    header = b"\x7fELF\x01\x01\x01" + bytes(9) + struct.pack("<HH", 1, machine) + bytes(32)
    fields = f"\0vermagic={vermagic}\0depends={dependency}\0"
    if soft_dependency:
        fields += f"softdep={soft_dependency}\0"
    return header + fields.encode("ascii")


@pytest.mark.parametrize("fault", [None, "wrong-elf", "wrong-kernel", "wrong-bytes", "missing-dependency", "unexpected-soft-dependency"])
def test_storage_module_is_exact_i386_and_its_dependencies_are_already_loaded(fault):
    payload = _module(machine=243 if fault == "wrong-elf" else 3,
                      dependency="virtio_ring,virtio",
                      soft_dependency="other" if fault == "unexpected-soft-dependency" else "pre: crypto-crc32c",
                      vermagic="another kernel" if fault == "wrong-kernel" else media._VERMAGIC)
    digest = "a" * 64 if fault == "wrong-bytes" else hashlib.sha256(payload).hexdigest()
    pin = ("lib/modules/example.ko", digest, len(payload))
    loaded = {"virtio_ring", "virtio", "crc32c_generic"}
    if fault == "missing-dependency":
        loaded.remove("virtio_ring")
    if fault:
        with pytest.raises(RuntimeError, match="reviewed bytes|ELF32|kernel release|load order"):
            media._module_evidence(payload, pin, "example", loaded)
    else:
        evidence = media._module_evidence(payload, pin, "example", loaded)
        assert evidence["dependencies"] == ["virtio_ring", "virtio"]
        assert evidence["softDependencies"] == ["pre: crypto-crc32c"]
        assert evidence["elfType"] == "ET_REL"


@pytest.mark.parametrize("forbidden", [None, 2, 3])
def test_busybox_requires_static_elf_program_headers(forbidden):
    payload = bytearray(116)
    payload[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HH", payload, 16, 2, 3)
    struct.pack_into("<I", payload, 28, 52)
    struct.pack_into("<HH", payload, 42, 32, 2 if forbidden else 1)
    struct.pack_into("<I", payload, 52, 1)
    if forbidden:
        struct.pack_into("<I", payload, 84, forbidden)
        with pytest.raises(RuntimeError, match="static ELF"):
            media._require_static_busybox(payload)
    else:
        media._require_static_busybox(payload)


@pytest.mark.parametrize("fault", [None, "duplicate", "symlink", "missing", "size"])
def test_only_exact_regular_kernel_members_are_read_in_one_pass(tmp_path, monkeypatch, fault):
    path = tmp_path / "kernel.tar"
    first = "./boot/vmlinuz"
    with tarfile.open(path, "w") as archive:
        for name in (first, "./ignore") if fault != "duplicate" else (first, first):
            member = tarfile.TarInfo(name)
            member.size = 2
            if fault == "symlink":
                member.type = tarfile.SYMTYPE
                member.linkname = "./ignore"
                archive.addfile(member)
            else:
                archive.addfile(member, io.BytesIO(b"ok"))

    popen = subprocess.Popen

    def tar_stream(args, **kwargs):
        assert args == ["dpkg-deb", "--fsys-tarfile", str(path)]
        return popen([sys.executable, "-c", "import sys; sys.stdout.buffer.write(open(sys.argv[1], 'rb').read())",
                      str(path)], **kwargs)

    monkeypatch.setattr(media.subprocess, "Popen", tar_stream)
    required = {"boot/missing" if fault == "missing" else "boot/vmlinuz": 1 if fault == "size" else 2}
    if fault:
        with pytest.raises(RuntimeError, match="exact"):
            media._kernel_members(path, required)
    else:
        assert media._kernel_members(path, required) == {"boot/vmlinuz": b"ok"}


@pytest.mark.parametrize("fault,error", [
    (None, None),
    ("wrong-snapshot", "signed Bookworm snapshot"),
    ("wrong-arch", "invalid or duplicate package row"),
    ("wrong-exclusion", "reviewed base-files exclusion"),
    ("wrong-exclusion-package", "reviewed base-files exclusion"),
    ("missing-signed-row", "signed index"),
    ("wrong-signed-digest", "signed index"),
    ("tampered-deb", "digest mismatch"),
])
def test_runtime_stage_binds_exact_bookworm_inputs(tmp_path, monkeypatch, fault, error):
    lock = json.loads(media._RUNTIME_LOCK.read_bytes())
    rows = lock["packages"]
    assert len(rows) == 89 and {row["architecture"] for row in rows} == {"i386", "all"}
    if fault == "wrong-snapshot":
        lock["indexSha256"] = "a" * 64
    elif fault == "wrong-arch":
        rows[0]["architecture"] = "amd64"
    elif fault == "wrong-exclusion":
        lock["rootfsExclusions"][0]["member"] = "var"
    elif fault == "wrong-exclusion-package":
        next(row for row in rows if row["name"] == "base-files")["sha256"] = "a" * 64
    lockfile = tmp_path / "runtime-lock.json"
    lockfile.write_text(json.dumps(lock), encoding="utf-8")
    monkeypatch.setattr(media, "_RUNTIME_LOCK", lockfile)

    authority, _ = witness._load_lock()
    inrelease = ("dists/bookworm/InRelease", authority["inReleaseSha256"], authority["inReleaseBytes"])
    index = (media._INDEX_PATH, authority["indexSha256"], authority["indexBytes"])
    signed_rows = [row.copy() for row in rows[1 if fault == "missing-signed-row" else 0:]]
    if fault == "wrong-signed-digest":
        signed_rows[0]["sha256"] = "a" * 64
    stanzas = "".join(
        f"Package: {row['name']}\nVersion: {row['version']}\nArchitecture: {row['architecture']}\n"
        f"Filename: {row['filename']}\nSHA256: {row['sha256']}\nSize: {row['bytes']}\n\n"
        for row in signed_rows
    )

    def signed_release(stage, *, inrelease, signer):
        assert inrelease == signed_release_pin and signer == authority["signer"]
        return f"Suite: bookworm\nSHA256:\n {index[1]} {index[2]} {index[0]}\n"

    def fetch_index(pin, destination, *, under_suite, suite):
        assert pin == index and under_suite and suite == "bookworm"
        destination.write_bytes(lzma.compress(stanzas.encode("ascii")))

    def fetch_package(pin, destination):
        row = rows[len(downloaded)]
        assert pin == (row["filename"], row["sha256"], row["bytes"])
        downloaded.append(pin)
        if fault == "tampered-deb":
            raise RuntimeError("Debian package digest mismatch")
        destination.write_bytes(b"verified fixture")

    downloaded = []
    signed_release_pin = inrelease
    monkeypatch.setattr(witness, "_read_signed_release", signed_release)
    monkeypatch.setattr(witness, "_fetch", fetch_index)
    monkeypatch.setattr(shared, "_fetch", fetch_package)
    output = tmp_path / "runtime"
    if error:
        with pytest.raises((RuntimeError, ValueError), match=error):
            media.stage_runtime_packages(output)
        assert not output.exists() or not list(output.iterdir())
        assert len(downloaded) == (1 if fault == "tampered-deb" else 0)
        return

    media.stage_runtime_packages(output)
    receipt = json.loads((output / "i686-runtime-packages.json").read_bytes())
    assert receipt["schema"] == "emulebb.i686.runtime-packages/1"
    assert receipt["guestArchitecture"] == "i386" and receipt["scope"] == "signed-deb-inputs"
    assert receipt["runtimeExecuted"] is receipt["rootfsAssembled"] is receipt["publicationEligible"] is False
    assert receipt["guestExecuted"] is receipt["packageSmokeExecuted"] is False
    assert receipt["packageCount"] == len(rows) == len(downloaded)
    assert receipt["packageLockSha256"] == hashlib.sha256(lockfile.read_bytes()).hexdigest()
    assert receipt["rootfsExclusions"] == lock["rootfsExclusions"]
    assert receipt["packageIndexSha256"] == index[1]
    for stage, locked in zip(receipt["packages"], rows, strict=True):
        name = PurePosixPath(locked["filename"]).name
        assert stage == {**locked, "localFile": f"debs/{name}"}
        assert (output / stage["localFile"]).read_bytes() == b"verified fixture"
    with pytest.raises(FileExistsError):
        media.stage_runtime_packages(output)
