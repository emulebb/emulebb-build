import json
import lzma
from pathlib import PurePosixPath
import struct

import pytest

from emule_workspace import i686_bookworm_witness as witness


def _elf(*, elf_class=1, machine=3):
    data = bytearray(52)
    data[:7] = b"\x7fELF" + bytes((elf_class, 1, 1))
    struct.pack_into("<HH", data, 16, 3, machine)
    return bytes(data)


@pytest.mark.parametrize("payload", [_elf(elf_class=2, machine=62), _elf(machine=40), b"not an ELF"])
def test_rejects_non_i386_witness_payload(payload):
    with pytest.raises(RuntimeError, match="ELF32|EM_386"):
        witness._require_i386_elf(payload)


def test_rejects_an_enabled_binfmt_handler_by_signature_not_name(tmp_path):
    (tmp_path / "status").write_text("enabled\n", encoding="ascii")
    (tmp_path / "windows").write_text("enabled\ninterpreter /init\noffset 0\nmagic 4d5a\n", encoding="ascii")
    rule = tmp_path / "arbitrary-name"
    rule.write_text("disabled\noffset 0\nmagic 7f454c4601\nmask ffffffffff\n", encoding="ascii")
    witness._reject_matching_binfmt(tmp_path, {"hello": _elf()})
    rule.write_text("enabled\noffset 0\nmagic 7f454c4601\nmask ffffffffff\n", encoding="ascii")
    with pytest.raises(RuntimeError, match="handler matches"):
        witness._reject_matching_binfmt(tmp_path, {"hello": _elf()})


def test_rejects_an_enabled_binfmt_extension_handler_for_loader(tmp_path):
    (tmp_path / "status").write_text("enabled\n", encoding="ascii")
    (tmp_path / "extension").write_text("enabled\nextension .2\n", encoding="ascii")
    with pytest.raises(RuntimeError, match="handler matches"):
        witness._reject_matching_binfmt(tmp_path, {"ld-linux.so.2": _elf()})


@pytest.mark.parametrize(("prove_native", "invalid_index"), [(False, False), (True, False), (True, True)])
def test_stages_only_signed_i386_witness_and_distinguishes_host_execution(
    monkeypatch, tmp_path, prove_native, invalid_index,
):
    lock, lock_sha = witness._load_lock()
    index = ("main/binary-i386/Packages.xz", lock["indexSha256"], lock["indexBytes"])
    pins = {"inrelease": ("dists/bookworm/InRelease", lock["inReleaseSha256"], lock["inReleaseBytes"]),
            "signer": lock["signer"]}
    packages = lock["packages"]
    stanzas = []
    for row in packages:
        arch = "amd64" if invalid_index and row["name"] == "hello" else row["architecture"]
        stanzas.append(
            f"Package: {row['name']}\nVersion: {row['version']}\nArchitecture: {arch}\n"
            f"Filename: {row['filename']}\nSHA256: {row['sha256']}\nSize: {row['bytes']}\n\n"
        )

    def signed_release(_stage, **kwargs):
        assert kwargs == pins
        return f"Suite: oldstable\nSHA256:\n {index[1]} {index[2]} {index[0]}\n"

    fetched = []

    def fetch(pin, destination, **kwargs):
        fetched.append(pin)
        if pin == index:
            assert kwargs == {"under_suite": True, "suite": "bookworm"}
            destination.write_bytes(lzma.compress("".join(stanzas).encode()))
        else:
            row = packages[len(fetched) - 2]
            assert pin == (row["filename"], row["sha256"], row["bytes"]) and not kwargs
            assert destination.name == PurePosixPath(row["filename"]).name
            destination.write_bytes(b"verified package stub")

    attempted = []

    def run(path, payloads, libc):
        assert {entry.name for entry in path.iterdir()} == set(payloads)
        assert libc == packages[1]["version"]
        attempted.append(True)
        return {"signedUserlandExecuted": True}

    monkeypatch.setattr(witness, "_read_signed_release", signed_release)
    monkeypatch.setattr(witness, "_fetch", fetch)
    monkeypatch.setattr(witness, "_deb_member", lambda *_args, **_kwargs: _elf())
    monkeypatch.setattr(witness, "_prove_native", run)
    output = tmp_path / "fresh"
    if invalid_index:
        with pytest.raises(RuntimeError, match="signed index does not bind hello"):
            witness.stage_witness(output, prove_native=prove_native)
        assert fetched == [index] and not attempted and not list(output.iterdir())
        return

    witness.stage_witness(output, prove_native=prove_native)
    report = json.loads((output / "i686-ia32-witness.json").read_bytes())
    assert report["status"] == "passed" and report["schema"] == "emulebb.i686.ia32-witness/1"
    assert report["packageIndexSha256"] == index[1] and report["inReleaseSha256"] == lock["inReleaseSha256"]
    assert report["signer"] == pins["signer"] and report["packageLockSha256"] == lock_sha
    assert len(fetched) == 3 and len(report["witnessMembers"]) == 3 and len(report["packages"]) == 2
    assert report["hostAbiWitnessExecuted"] is prove_native and bool(attempted) is prove_native
    assert report["guestExecuted"] is report["packageSmokeExecuted"] is report["publicationEligible"] is False
