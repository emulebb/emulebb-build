"""Prepare and measure ABI-specific APKs using one audited Cargo build."""
from __future__ import annotations

from collections.abc import Callable
import hashlib
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import zipfile

from . import release
from .android_inputs import tool_inputs
from .android_validation import (
    ELF_TARGETS, NDK_LLVM_PATH, _linux_ndk_root, audit_android_elf, needed_libraries,
)

JNI_LIBRARY = "libemulebb_android.so"
MAX_APK_SIZE = 512 * 1024**2


def strip_jni(native_dir: Path, native_report: dict, *, symbols_dir: Path, run: Callable[..., str],
              execution_path: Callable[[Path], str] = str,
              ndk_root: str | PurePosixPath | None = None) -> dict:
    """Keep original symbols by hash and update the receipts for staged release bytes only."""
    ndk = _linux_ndk_root(tool_inputs()["assets"]["ndk"]["version"], ndk_root=ndk_root)
    tools = ndk / NDK_LLVM_PATH / "bin"
    readelf = str(tools / "llvm-readelf")
    strip = str(tools / "llvm-strip")
    symbols = {}
    for abi, receipt in native_report.items():
        if abi not in ELF_TARGETS:
            raise ValueError("Unknown Android symbol target")
        library = native_dir / abi / JNI_LIBRARY
        if library.is_symlink() or not library.is_file() or release._sha256(library) != receipt["sha256"]:
            raise RuntimeError("Staged JNI library does not match the original native receipt")
        original = symbols_dir / abi / (receipt["sha256"] + ".so")
        original.parent.mkdir(parents=True)
        shutil.copy2(library, original)
        if release._sha256(original) != receipt["sha256"]:
            raise RuntimeError("Original JNI symbol archive does not match its source")
        source, destination = execution_path(original), execution_path(library)
        sections = run(abi + "-symbol-sections", [readelf, "--sections", "--wide", source], capture=True)
        exports = run(abi + "-symbol-exports", [readelf, "--dyn-syms", "--wide", source], capture=True)
        debug_sections = sorted(set(re.findall(r"\s(\.z?debug_\w+)\s", sections)))
        if ".symtab" not in sections and not debug_sections:
            raise RuntimeError("Cannot measure an already stripped JNI input")
        # WHY: release builds may have only a static symbol table. Measure how much
        # --strip-debug leaves behind, then drop unneeded symbols without altering JNI.
        run(abi + "-strip-debug", [strip, "--strip-debug", "-o", destination, source])
        debug_only_size = library.stat().st_size
        run(abi + "-strip-unneeded", [strip, "--strip-unneeded", "-o", destination, source])
        audited = audit_android_elf(library, abi, shared_library=True)
        actual = run(abi + "-stripped-exports", [readelf, "--dyn-syms", "--wide", destination], capture=True)
        dynamic = run(abi + "-stripped-needed", [readelf, "--dynamic", "--wide", destination], capture=True)
        dependencies = receipt["runtimeDependencies"]
        if (audited != receipt["elfAudit"] or actual != exports
                or "Java_org_emulebb_android_NativeBridge_request__Ljava_lang_String_2" not in actual
                or needed_libraries(dynamic) != dependencies["needed"]):
            raise RuntimeError("JNI stripping changed the ELF layout, exports or Android dependencies")
        if library.stat().st_size >= original.stat().st_size or library.stat().st_size > debug_only_size:
            raise RuntimeError("JNI stripping did not produce the smaller release library")
        dependencies["readelf"] = dynamic
        receipt.update(elfAudit=audited, sha256=release._sha256(library))
        symbols[abi] = {
            "path": original.relative_to(symbols_dir.parent).as_posix(),
            "sha256": original.stem, "sizeBytes": original.stat().st_size,
            "debugSections": debug_sections, "staticSymbolTable": ".symtab" in sections,
            "stripDebugBytes": debug_only_size, "stripUnneededBytes": library.stat().st_size,
            "strippedSha256": receipt["sha256"], "stripMode": "--strip-unneeded",
        }
    return symbols


def apk_record(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_APK_SIZE:
        raise RuntimeError("Expected a bounded regular Android APK")
    return {"path": path.name, "sha256": release._sha256(path), "sizeBytes": path.stat().st_size}


def _payload(apk: Path, native: dict, abis: tuple[str, ...]) -> dict[str, str]:
    """Match every packaged native byte to its receipt and fingerprint the common app."""
    expected = {}
    for abi in abis:
        expected[f"lib/{abi}/{JNI_LIBRARY}"] = native[abi]["sha256"]
        for item in native[abi]["runtimeDependencies"]["bundled"]:
            expected[f"lib/{abi}/{item['name']}"] = item["sha256"]
    libraries, common = {}, {}
    if apk.is_symlink() or not apk.is_file() or not zipfile.is_zipfile(apk):
        raise RuntimeError("Expected an Android APK ZIP file")
    with zipfile.ZipFile(apk) as archive:
        entries = archive.infolist()
        if (len(entries) > 50_000 or sum(entry.file_size for entry in entries) > 2 * MAX_APK_SIZE
                or len({entry.filename for entry in entries}) != len(entries)):
            raise RuntimeError("Invalid or duplicate Android APK entry inventory")
        for entry in entries:
            name = entry.filename
            if (entry.flag_bits & 1 or stat.S_ISLNK(entry.external_attr >> 16)
                    or "\\" in name or PurePosixPath(name).as_posix() != name.removesuffix("/")
                    or name.startswith("/") or ".." in PurePosixPath(name).parts):
                raise RuntimeError("Invalid Android APK entry path or type")
            if entry.is_dir():
                continue
            if name.startswith("lib/"):
                if entry.compress_type != zipfile.ZIP_STORED:
                    raise RuntimeError("Native APK payload must be stored uncompressed")
                destination = libraries
            else:
                destination = common
            with archive.open(entry) as stream:
                destination[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    if libraries != expected or not {"AndroidManifest.xml", "classes.dex"} <= common.keys():
        raise RuntimeError("APK contents differ from the expected application and JNI payload")
    return common


def verify_variants(root: Path, metadata: dict, *, universal: str, names: dict[str, str]) -> dict:
    """Bind each standalone to its exact single ABI and the universal app's other files."""
    records = metadata.get("standaloneApks")
    if not isinstance(records, dict) or set(records) != set(names):
        raise RuntimeError("APK manifest requires exactly one standalone per supported ABI")
    native = metadata.get("native")
    if not isinstance(native, dict) or set(native) != set(names):
        raise RuntimeError("Standalone APKs require a native receipt for every ABI")
    if metadata.get("apk") != apk_record(root / universal):
        raise RuntimeError("Universal APK differs from its expected filename, size or digest")
    common = _payload(root / universal, native, tuple(names))
    for abi, name in names.items():
        row = records[abi]
        if (not isinstance(row, dict) or type(row.get("sizeBytes")) is not int
                or row != apk_record(root / name)):
            raise RuntimeError("Standalone APK differs from the expected filename, size or digest")
        if _payload(root / name, native, (abi,)) != common:
            raise RuntimeError("Standalone APK application content differs from universal")
    return records


def assemble_variants(unsigned: Path, native_dir: Path, *, scratch: Path, report: dict,
                      symbols_dir: Path, assemble: Callable[[Path, str], Path],
                      run: Callable[..., str], execution_path: Callable[[Path], str],
                      measure_standalones: bool = True) -> dict[str, Path]:
    """Use the same Gradle project for each measurement. Reuse the first universal build."""
    native = report["native"]
    abis = tuple(native)
    sizes = report["apkSizes"] = {}
    common = None
    candidates = {}
    for stage in ("unstripped", "stripped"):
        if stage == "stripped":
            report["symbols"] = strip_jni(native_dir, native, symbols_dir=symbols_dir,
                                           run=run, execution_path=execution_path)
        # Only the local size comparison needs unstripped single-ABI APKs.
        variants = ("universal", *abis) if stage == "stripped" or measure_standalones else ("universal",)
        for variant in variants:
            if variant == "universal":
                selected, source = abis, native_dir
            else:
                selected, source = (variant,), scratch / stage / variant
                shutil.copytree(native_dir / variant, source / variant)
            if stage == "unstripped" and variant == "universal":
                apk = unsigned
            else:
                apk = assemble(source, f"gradle-{stage}-{variant}")
            contents = _payload(apk, native, selected)
            if common is None:
                common = contents
            elif common != contents:
                raise RuntimeError("Gradle changed non-native APK content between variants")
            sizes.setdefault(variant, {})[stage + "UnsignedBytes"] = apk.stat().st_size
            if stage == "stripped":
                # Each subsequent Gradle invocation overwrites app-release-unsigned.apk.
                candidate = scratch / (variant + "-unsigned.apk")
                shutil.copy2(apk, candidate)
                candidates[variant] = candidate
    return candidates
