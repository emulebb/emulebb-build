import gzip
import io
import tarfile

from emule_workspace.bsd_cross_probe import clip_std


def test_openbsd_target_std_can_follow_another_gzip_member(tmp_path):
    target = "aarch64-unknown-openbsd"
    archive = tmp_path / "rust.tgz"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as stream:
        for name, contents in (("bin/rustc", b"driver"),
                               (f"lib/rustlib/{target}/lib/libstd-probe.rlib", b"stdlib")):
            member = tarfile.TarInfo(name)
            member.size = len(contents)
            stream.addfile(member, io.BytesIO(contents))
    data = raw.getvalue()
    archive.write_bytes(gzip.compress(data[:1024]) + gzip.compress(data[1024:]))
    sysroot = tmp_path / "sysroot"
    clip_std(archive, sysroot, target)
    assert (sysroot / "lib" / "rustlib" / target / "lib/libstd-probe.rlib").read_bytes() == b"stdlib"
