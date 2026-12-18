import hashlib
import io
import struct
import subprocess
import sys
import tarfile

import pytest

from emule_workspace import i686_media as media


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
