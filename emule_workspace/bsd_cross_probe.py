"""One-shot Linux-hosted Rust and C cross-link diagnostic for BSD targets."""
from __future__ import annotations

import argparse
import bz2
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import struct
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from .openbsd_native_inputs import KEY_REVISION, KEY_SHA256, KEY_URL, _copy_asset, _read_index

RUST = "1.98.1"
NETBSD = "https://cdn.netbsd.org/pub/NetBSD/NetBSD-11.1/"
NETBSD_SETS = {
    "x86_64": ("amd64", {
        "base": "01d1ae3b28eb275f8788f9935ab5ec361ff23a95e7367ec4e2d134af37be7dde6ab9d67ed1e64c690c71dcbfe8bb770bbaaf7af57852475cb60de6ddf55220dd",
        "comp": "965216c4ef854bba10b299de78287225b60454ab1ba762af81c9e8d26d39ad28bdc26057bd656502c21dc3cda2223da94107cea1d541fe8cbfa35ada2073dcc4",
    }),
    "aarch64": ("evbarm-aarch64", {
        "base": "e39dd71119b207c8dedd03875ec2eac6b11674acfba1ba33312ac98ed0aa77726a24b16e19db1bd1013dad64c399f6a68aaccedc8c3a2aa1d5ac2e2bcac391fe",
        "comp": "20be5927ec646f4483c56ed43e4c638556e16d847d152dd0516d9bd31a1cbf91e83f7d6ab426aa43ef7682f800ae157c5898fd062572959720699887a85ba58b",
    }),
}
TARGETS = ("x86_64-unknown-netbsd", "aarch64-unknown-netbsd", "x86_64-unknown-openbsd",
           "aarch64-unknown-openbsd", "x86_64-unknown-dragonfly")
LOADERS = {"netbsd": "/libexec/ld.elf_so", "openbsd": "/usr/libexec/ld.so", "dragonfly": "/libexec/ld-elf.so.2"}


def run(*args, cwd: Path, capture: bool = False) -> str:
    result = subprocess.run(args, cwd=cwd, check=True, timeout=180, text=True,
                            stdout=subprocess.PIPE if capture else None, env={**os.environ, "LC_ALL": "C"})
    return result.stdout if capture else ""


def digest(path: Path, algorithm: str) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, algorithm).hexdigest()


def fetch(path: Path, url: str, expected: str, limit: int = 384 * 1024**2) -> Path:
    _copy_asset(path, url, limit=limit, cache=None)
    algorithm = "sha256" if len(expected) == 64 else "sha512"
    if digest(path, algorithm) != expected:
        raise RuntimeError(f"Checksum mismatch for {path.name}")
    return path


def signed_openbsd_index(work: Path, root: str, kind: str) -> tuple[Path, Path]:
    if kind == "pkg":
        key_url, key_sha = KEY_URL, KEY_SHA256
    else:
        key_url = f"https://raw.githubusercontent.com/openbsd/src/{KEY_REVISION}/etc/signify/openbsd-80-base.pub"
        key_sha = "fd6c45a7d0ff1755b56cb4964464ea8a8368523da0025e875c4cfe4e46c0fdd3"
    key = fetch(work / f"openbsd-{kind}.pub", key_url, key_sha, limit=4096)
    signature = work / f"openbsd-{kind}.sig"
    _copy_asset(signature, f"{root}/SHA256.sig", limit=4 * 1024**2, cache=None)
    return key, signature


def vendor_std(work: Path, target: str, cpu: str, os_name: str) -> Path:
    if os_name == "netbsd":
        name = f"rust-std-{RUST}-{target}.tar.xz"
        return fetch(work / name, f"https://cdn.netbsd.org/pub/pkgsrc/distfiles/LOCAL_PORTS/rust/{name}",
                     "649c3c2668f18cbbc410aa43c283cd0ef5aee06bc01a66b3a77f314e6d2d531732"
                     "b7e77e77bf3817bd44d2d7a521b9ecc0b24ad67e6a8ca8f42c8821ffcdf0d2")
    if os_name == "openbsd":
        pkg_arch = "amd64" if cpu == "x86_64" else "aarch64"
        root = f"https://cdn.openbsd.org/pub/OpenBSD/8.0/packages/{pkg_arch}"
        key, signature = signed_openbsd_index(work, root, "pkg")
        verified = work / "packages.verified"
        run("signify-openbsd", "-V", "-e", "-p", key, "-x", signature, "-m", verified, cwd=work)
        name = f"rust-{RUST}.tgz"
        return fetch(work / name, f"{root}/{name}", _read_index(verified)[name])
    manifest = Path(__file__).resolve().parents[1] / "manifests/dragonfly-toolchain-6.4.2.json"
    package, = (item for item in json.loads(manifest.read_bytes())["packages"]
                if item["url"].endswith(f"/rust-{RUST}.pkg"))
    return fetch(work / f"rust-{RUST}.pkg", package["url"], package["sha256"])


def clip_std(archive: Path, sysroot: Path, target: str) -> None:
    libraries = sysroot / "lib" / "rustlib" / target / "lib"
    libraries.mkdir(parents=True)
    # The OpenBSD package can span concatenated gzip members.
    opener, mode = (gzip.open, "r|") if archive.suffix == ".tgz" else (Path.open, "r|*")
    with opener(archive, "rb") as contents, tarfile.open(fileobj=contents, mode=mode) as stream:
        for member in stream:
            path = PurePosixPath(member.name)
            if (member.isfile() and path.parent.parts[-3:] == ("rustlib", target, "lib")
                    and path.suffix in {".rlib", ".rmeta"}):
                with stream.extractfile(member) as source, (libraries / path.name).open("xb") as output:
                    shutil.copyfileobj(source, output)
    if not list(libraries.glob("libstd-*.rlib")):
        raise RuntimeError(f"The verified archive has no standard library for {target}")


def os_sysroot(work: Path, cpu: str, os_name: str) -> Path:
    sysroot = work / "os-sysroot"
    sysroot.mkdir()
    if os_name == "netbsd":
        directory, hashes = NETBSD_SETS[cpu]
        archives = [fetch(work / f"{name}.tar.xz", f"{NETBSD}{directory}/binary/sets/{name}.tar.xz", sha)
                    for name, sha in hashes.items()]
    elif os_name == "openbsd":
        root = f"https://cdn.openbsd.org/pub/OpenBSD/8.0/{'amd64' if cpu == 'x86_64' else 'arm64'}"
        key, signature = signed_openbsd_index(work, root, "base")
        names = ("base80.tgz", "comp80.tgz")
        archives = [work / name for name in names]
        for archive in archives:
            _copy_asset(archive, f"{root}/{archive.name}", limit=512 * 1024**2, cache=None)
        run("signify-openbsd", "-C", "-p", key, "-x", signature, *names, cwd=work)
    else:
        compressed = work / "dragonfly.iso.bz2"
        _copy_asset(compressed, "https://mirror-master.dragonflybsd.org/iso-images/dfly-x86_64-6.4.2_REL.iso.bz2",
                    limit=320 * 1024**2, cache=None)
        iso = work / "dragonfly.iso"
        with bz2.open(compressed, "rb") as source, iso.open("xb") as output:
            shutil.copyfileobj(source, output)
        if digest(iso, "sha256") != "972edc4ce9421cba501fbeb2f41dbc7236526441beb113d6204aa62ef0a5d63c":
            raise RuntimeError("Checksum mismatch for DragonFly release ISO")
        command = ["xorriso", "-indev", iso, "-osirrox", "on"]
        for directory in ("lib", "libexec", "usr/include", "usr/lib"):
            (sysroot / directory).parent.mkdir(parents=True, exist_ok=True)
            command.extend(["-extract", f"/{directory}", sysroot / directory])
        run(*command, cwd=work)
        return sysroot
    for archive in archives:
        run("tar", "-xf", archive, "--no-same-owner", "--no-same-permissions", "-C", sysroot, cwd=work)
    return sysroot


def probe(target: str, report: Path) -> None:
    cpu, _, os_name = target.split("-")
    result = {"target": target, "status": "failed", "stage": "rust-standard-library"}
    report.parent.mkdir(parents=True, exist_ok=True)
    try:
        with TemporaryDirectory(prefix="work-", dir=report.parent) as directory:
            work = Path(directory)
            # Match rustc to the exact standard library shipped for each target.
            rust_version = "1.101.0" if target == "x86_64-unknown-netbsd" else RUST
            rustc = ["rustup", "run", rust_version, "rustc", "--edition=2021", "--target", target]
            result["rustc"] = run("rustup", "run", rust_version, "rustc", "-vV", cwd=work, capture=True).strip()
            if target == "x86_64-unknown-netbsd":
                run("rustup", "target", "add", "--toolchain", rust_version, target, cwd=work)
                result["rustStd"] = "rustup"
            else:
                archive = vendor_std(work, target, cpu, os_name)
                clip_std(archive, work / "rust-sysroot", target)
                rustc.extend(["--sysroot", str(work / "rust-sysroot")])
                result["rustStd"] = digest(archive, "sha256")
            program = work / "probe.rs"
            program.write_text('extern "C" { fn bsd_c_probe() -> u32; }\n'
                               'fn main() { println!("{}", unsafe { bsd_c_probe() }); }\n', encoding="utf-8")
            run(*rustc, program, "--emit=metadata", cwd=work)
            result["stage"] = "bsd-sysroot"
            sysroot = os_sysroot(work, cpu, os_name)
            version = {"netbsd": "11.1", "openbsd": "8.0", "dragonfly": "6.4.2"}[os_name]
            flags = (f"--target={target}{version}", f"--sysroot={sysroot}")
            result["stage"] = "c-compile"
            (work / "probe.c").write_text("#include <stdint.h>\nuint32_t bsd_c_probe(void) { return 42; }\n",
                                          encoding="utf-8")
            run("clang", *flags, "-c", "probe.c", "-o", "probe.o", cwd=work)
            run("llvm-ar", "rcs", "libprobe.a", "probe.o", cwd=work)
            result["stage"] = "rust-c-link"
            binary = report.with_name("bsd-cross-probe")
            run(*rustc, program, "-L", f"native={work}", "-lstatic=probe", "-Clinker=clang",
                *(f"-Clink-arg={arg}" for arg in (*flags, "-fuse-ld=lld")), "-o", binary, cwd=work)
            result["stage"] = "elf-readback"
            with binary.open("rb") as stream:
                header = stream.read(64)
            elf = run("readelf", "-lWs", binary, cwd=work, capture=True)
            if (header[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", header, 18)[0] != {"aarch64": 183, "x86_64": 62}[cpu]
                    or f"Requesting program interpreter: {LOADERS[os_name]}]" not in elf or " bsd_c_probe" not in elf):
                raise RuntimeError("Wrong ELF architecture, dynamic loader or C probe symbol")
            result.update(status="passed", binarySha256=digest(binary, "sha256"), loader=LOADERS[os_name])
    except Exception as error:
        result["error"] = str(error)
        raise
    finally:
        report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    probe(args.target, args.report.resolve())


if __name__ == "__main__":
    main()
