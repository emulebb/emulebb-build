"""Strict, source-bound release candidates shared by assembly and publication."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
import json
from pathlib import Path, PurePosixPath
import re
import shutil
from tempfile import NamedTemporaryFile, TemporaryDirectory
from urllib.parse import quote
from zipfile import BadZipFile

from .image_security import TRIVY_IMAGE, _material_commits, _verify_spdx_architecture
from .linux_containers import validate_elf_audit
from .platform_profiles import PLATFORM_PROFILES, package_layout as platform_package_layout
from .release import (
    STABLE_VERSION_PATTERN,
    _assert_emulebb_rust_package_contents,
    _has_deb_ca_dependency,
    _is_release_version,
    _sha256,
    _sha256sums_text,
)
from .rust_images import IMAGE_VARIANTS, image_package_name, image_prefix, verified_smoke_platforms
from . import android_package
from .android_inputs import tool_inputs
from .android_validation import MIN_API, PAGE_SIZE, TARGETS, SYSTEM_LIBRARIES, needed_libraries

from .release_support import HASH as HASH, SHA as SHA, _fields as _fields, _object as _object, _read as _read

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
CANDIDATE_FORMAT_VERSION = 5
GITHUB_RELEASE_MAX_ASSETS = 1000
GITHUB_RELEASE_ASSET_SIZE_LIMIT = 2 * 1024 ** 3
SOURCE_NAMES = frozenset({
    "emulebbRust", "emulebbBuild", "emulebbBuildTests", "emulebbTooling",
    "emulebbMiniupnp", "emulebbLibpcpnatpmp",
})
PROOF_SUFFIXES = (
    "-security.json", "-security-SHA256SUMS", "-smoke.json",
    "-scanner.txt", ".sbom.spdx.json", ".vulnerabilities.txt",
)
ArchiveIdentity = Callable[[Path], tuple[str, dict[str, dict[str, str]]]]
_MUSL_RECIPE_DISTRIBUTIONS = {
    "arch": ("x86_64", "arch", "arch", "arch-guest-smoke"),
    "arch-arm": ("aarch64", "arch", "archarm", "arch-arm-guest-smoke"),
    "alpine-x86_64": ("x86_64", "alpine", "alpine", "alpine-guest-smoke"),
    "alpine-aarch64": ("aarch64", "alpine", "alpine", "alpine-guest-smoke"),
}
_MUSL_RECIPE_SUFFIX = {"arch": "arch.pkg.tar.zst", "alpine": "alpine.apk"}
_MUSL_RECIPE_HARNESS = "c9b3f413a18780e62d0f385d23d39d08528e509b"
_FEDORA_ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}
_FEDORA_CHECKS = ("dnf-install", "authenticated-webui", "verified-transfer", "clean-shutdown", "remove-preserves-profile")
_FEDORA_LANES = {f"fedora-{architecture}": architecture for architecture in _FEDORA_ARCHITECTURES}
_SAME_RUN_CATALOGS = {"nas", "scoop", "compose", "gluetun"}
_SCOOP_NATIVE_CHECKS = ("install", "external-profile", "daemon-start", "authenticated-rest", "webui",
                        "graceful-stop", "remove-preserves-profile")
_WINDOWS_X86_LANE = "windows-x86"
_WINDOWS_X86_CHECKS = ("native-windows-10-x86", "authenticated-rest", "packaged-webui",
                       "verified-transfer", "persistent-restart", "verified-parallel-transfers", "clean-shutdown")
_STABLE_GNU_TARGETS = {
    "armv7": "armv7-unknown-linux-gnueabihf",
    "riscv64": "riscv64gc-unknown-linux-gnu",
    "ppc64le": "powerpc64le-unknown-linux-gnu",
    "i686": "i686-unknown-linux-gnu",
}
GNU_PORTS = {
    **{f"gnu-{cpu}": (cpu, target, f"emulebb.rust.{cpu}-guest-verification/1")
       for cpu, target in _STABLE_GNU_TARGETS.items()},
    "gnu-s390x": ("s390x", "s390x-unknown-linux-gnu", "emulebb.rust.ibm-z-guest-verification/1"),
    "gnu-loong64": ("loong64", "loongarch64-unknown-linux-gnu", "emulebb.rust.loongarch-guest-verification/1"),
}
_GNU_CHECKS = ("full-system-guest", "native-gnu-abi", "authenticated-rest", "packaged-webui",
               "verified-transfer", "persistent-restart", "verified-parallel-transfers", "clean-shutdown")
OPTIONAL_DISTRIBUTION_CHECKS = {
    "fedora": _FEDORA_CHECKS,
    **dict.fromkeys(_FEDORA_LANES, _FEDORA_CHECKS),
    "nas": ("compose-start", "authenticated-webui", "non-root", "read-only-share", "verified-transfer", "persistent-restart"),
    "compose": ("compose-start", "authenticated-webui", "non-root", "read-only-share", "tcp-ed2k", "udp-kad",
                "verified-transfer", "persistent-restart", "persistent-replacement"),
    "gluetun": ("controlled-openvpn", "fresh-profile-dns", "authenticated-webui", "routed-traffic",
                "tunnel-isolation", "tunnel-recovery", "real-provider"),
    "scoop": ("install", "external-profile", "daemon-start", "update", "rollback", "remove-preserves-profile"),
    _WINDOWS_X86_LANE: _WINDOWS_X86_CHECKS,
    **dict.fromkeys(GNU_PORTS, _GNU_CHECKS),
    "openwrt": ("exact-firmware", "apk-install", "authenticated-webui", "lan-peers", "reboot", "remove-preserves-profile"),
    "openwrt-arm64": ("exact-firmware", "apk-install", "authenticated-webui", "lan-peers", "reboot", "remove-preserves-profile"),
    "macos-universal2": ("native-slice", "installed-app", "authenticated-webui", "clean-shutdown"),
    **{lane: ("full-system-guest", "package-install", "authenticated-webui", "clean-shutdown",
              "remove-preserves-profile") for lane in _MUSL_RECIPE_DISTRIBUTIONS},
}
OPTIONAL_DISTRIBUTION_SCHEMA = "emulebb.rust.optional-distribution/1"
DISTRIBUTION_ARTIFACT_PREFIX = "emulebb-rust-qualified-distro-"
_DISTRIBUTION_HARNESS = {
    "openwrt": "905eb395237430127ddb59e09189de3fdc93c88f",
    "openwrt-arm64": "905eb395237430127ddb59e09189de3fdc93c88f",
    "macos-universal2": "c9b3f413a18780e62d0f385d23d39d08528e509b",
    **dict.fromkeys(_MUSL_RECIPE_DISTRIBUTIONS, _MUSL_RECIPE_HARNESS),
    "arch-arm": "2fc08c88bf164da255a1e3fb6452d58c60882059",
}
_NEW_DISTRIBUTIONS = frozenset(_DISTRIBUTION_HARNESS)
_MUSL_RECIPE_GUEST_IMAGES = {
    "arch": "5f4797b16fa8a3eb8a0fcb1bb14ba779e5f229122a23c605715ad43a4d57f361",
    "alpine-x86_64": "157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f",
    "alpine-aarch64": "cf88d8ba67389d20d9ed307366b52e487c15d7d3ee3233b62b95f709daa1d430",
}
_OPENWRT_FIRMWARE = {
    "x86_64": ("25.12.6 x86/64 x86_64", "f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499"),
    "aarch64": ("25.12.6 armsr/armv8 aarch64", "77a3802b583a6964ccb868c80f83a6ea0eb5847d3835350b5f0bcbf6f141d1d3"),
}


def _positive(value: object, label: str) -> int:
    if type(value) is not int or value <= 0:
        raise RuntimeError(f"{label} must be a positive integer")
    return value


def _counter(value: object, label: str) -> int:
    if not isinstance(value, str) or re.fullmatch(r"[1-9][0-9]*", value) is None:
        raise RuntimeError(f"{label} must be a positive decimal string")
    return int(value)


def _same(value: object, expected: object, label: str) -> None:
    # WHY: ordinary dictionary equality treats true, 1 and 1.0 as equal.
    # Comparing standard JSON encodings also preserves the evidence types.
    if json.dumps(value, sort_keys=True, separators=(",", ":")) != json.dumps(
        expected, sort_keys=True, separators=(",", ":")
    ):
        raise RuntimeError(f"{label} does not match the exact bound evidence")


@dataclass(frozen=True)
class ApkSourceContext:
    """APK producers and validators have explicit authorities beside native pins."""

    build_sha: str
    harness_sha: str

    def checked(self) -> ApkSourceContext:
        if any(not isinstance(value, str) or SHA.fullmatch(value) is None for value in (self.build_sha, self.harness_sha)):
            raise RuntimeError("APK selection requires exact producer and Harness revisions")
        return self

    def record(self) -> dict[str, str]:
        return {"emulebbBuild": self.build_sha, "emulebbBuildTests": self.harness_sha}


@dataclass(frozen=True)
class CandidateContext:
    """Expected caller-owned identities, never identities inferred from payloads."""

    version: str
    channel: str
    source: dict[str, str]
    workflow: dict[str, str]
    platform_profile: str = "full"
    apk_sources: ApkSourceContext | None = None
    apk_signer_sha256: str | None = None
    release_validator_build_sha: str | None = None
    apk_harness_root: Path | None = None
    apk_version_code: int | None = None
    producer_build_root: Path | None = None
    apk_universal_api28: bool = False
    oci_builder_sha: str | None = None
    stable_profile_baseline: dict | None = None
    profile_target_schema: int | None = None

    def checked(self, *, require_stable_apk: bool = False) -> CandidateContext:
        if not isinstance(self.version, str) or not _is_release_version(self.version):
            raise RuntimeError("Candidate requires a valid release version")
        if self.channel not in {"beta", "candidate", "nightly", "stable"}:
            raise RuntimeError("Candidate requires a supported release channel")
        if self.channel == "stable" and STABLE_VERSION_PATTERN.fullmatch(self.version) is None:
            raise RuntimeError("Stable candidates require a numbered version")
        if self.platform_profile not in PLATFORM_PROFILES:
            raise RuntimeError("Candidate requires a supported platform profile")
        if self.platform_profile != "full" and self.channel != "candidate":
            raise RuntimeError("Windows/Linux profile is restricted to unpublished manual candidates")
        if set(self.source) != SOURCE_NAMES or any(
            not isinstance(value, str) or SHA.fullmatch(value) is None
            for value in self.source.values()
        ):
            raise RuntimeError("Candidate requires every exact source and validator revision")
        if set(self.workflow) != {"repository", "runId", "runAttempt", "workflowSha"}:
            raise RuntimeError("Candidate requires the complete GitHub workflow identity")
        if (not isinstance(self.workflow["repository"], str)
                or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.workflow["repository"]) is None
                or not isinstance(self.workflow["workflowSha"], str)
                or SHA.fullmatch(self.workflow["workflowSha"]) is None):
            raise RuntimeError("Candidate requires an exact repository and workflow revision")
        _counter(self.workflow["runId"], "GitHub run ID")
        _counter(self.workflow["runAttempt"], "GitHub run attempt")
        if self.release_validator_build_sha is not None and (
                not isinstance(self.release_validator_build_sha, str) or SHA.fullmatch(self.release_validator_build_sha) is None):
            raise RuntimeError("Candidate reader requires an explicit full Build revision")
        if self.oci_builder_sha is not None:
            self.require_oci_builder_sha()
        if type(self.apk_universal_api28) is not bool:
            raise RuntimeError("APK API 28 selection must be explicit caller input")
        if self.apk_sources is None:
            if (self.apk_signer_sha256 is not None or self.apk_harness_root is not None
                    or self.apk_version_code is not None or self.apk_universal_api28):
                raise RuntimeError("APK signer and Harness require an explicit APK source context")
            if require_stable_apk and self.channel == "stable":
                raise RuntimeError("Stable assembly requires signed universal APK authority")
        else:
            if not isinstance(self.apk_sources, ApkSourceContext):
                raise RuntimeError("APK source authority must be typed caller input")
            self.apk_sources.checked()
            if (self.channel not in {"nightly", "stable"} or self.platform_profile != "full"
                    or (self.channel == "stable" and not self.apk_universal_api28)
                    or self.release_validator_build_sha is None
                    or not isinstance(self.apk_signer_sha256, str) or HASH.fullmatch(self.apk_signer_sha256) is None
                    or not isinstance(self.apk_harness_root, Path) or not self.apk_harness_root.is_absolute()
                    or type(self.apk_version_code) is not int or not 1 <= self.apk_version_code <= 2_100_000_000):
                raise RuntimeError("APK selection requires a full Nightly or stable release with trusted signer, reader "
                                   "and Harness checkout; stable requires the universal APK")
        return self

    def require_oci_builder_sha(self) -> str:
        if not isinstance(self.oci_builder_sha, str) or SHA.fullmatch(self.oci_builder_sha) is None:
            raise RuntimeError("Release candidate requires an explicit full OCI Builder revision")
        return self.oci_builder_sha

    @property
    def stem(self) -> str:
        return f"emulebb-rust-v{self.version}"

    @property
    def materials(self) -> dict[str, str]:
        return {name: value for name, value in self.source.items() if name != "emulebbBuildTests"}

    @property
    def apk_materials(self) -> dict[str, str]:
        if self.apk_sources is None:
            raise RuntimeError("APK materials require explicit APK source authority")
        return {**self.materials, "emulebbBuild": self.apk_sources.build_sha}


def _authority_record(context: CandidateContext) -> dict:
    result = {}
    if context.release_validator_build_sha is not None:
        result["releaseValidatorBuild"] = context.release_validator_build_sha
    if context.oci_builder_sha is not None:
        result["ociBuilder"] = context.oci_builder_sha
    if context.apk_sources is not None:
        result.update(apkSources=context.apk_sources.record(), apkSignerSha256=context.apk_signer_sha256,
                      apkVersionCode=context.apk_version_code)
        if context.apk_universal_api28:
            result["apkUniversalApi28"] = True
    return result


def _checked_checkout(root: Path, revision: str, label: str) -> Path:
    from .git import git_output
    root = root.resolve()
    if (Path(git_output(root, "rev-parse", "--show-toplevel").strip()).resolve() != root
            or git_output(root, "rev-parse", "HEAD").strip() != revision
            or git_output(root, "status", "--porcelain", "--untracked-files=all").strip()):
        raise RuntimeError(label + " requires its clean, explicitly selected source revision")
    return root


def _checked_reader(context: CandidateContext) -> None:
    if context.release_validator_build_sha is not None:
        _checked_checkout(Path(__file__).resolve().parents[1], context.release_validator_build_sha, "Release reader")


def _hosted(data: dict, context: CandidateContext, label: str) -> int:
    _fields(data, {"origin": "github-actions"}, label)
    workflow = _object(data.get("workflow"), f"{label} workflow")
    if set(workflow) != set(context.workflow):
        raise RuntimeError(f"{label} has an incomplete workflow identity")
    _fields(workflow, {key: context.workflow[key] for key in
                      ("repository", "runId", "workflowSha")}, label)
    attempt = _counter(workflow.get("runAttempt"), f"{label} attempt")
    if attempt > _counter(context.workflow["runAttempt"], "assembly attempt"):
        raise RuntimeError(f"{label} was produced after the bound assembly attempt")
    return attempt


def package_layout(context: CandidateContext) -> dict[str, tuple[str, ...]]:
    """Return the exact native and static-musl payloads required for each CPU."""
    return platform_package_layout(context.version, context.platform_profile)


def package_sbom(asset: str) -> str:
    """Use canonical producer names rather than names selected by a payload."""
    if asset.endswith(".zip"):
        return asset.removesuffix(".zip") + ".sbom.spdx.json"
    if asset.endswith(".tar.zst"):
        return asset.removesuffix(".tar.zst") + ".sbom.spdx.json"
    return asset + ".sbom.spdx.json"


def image_public_names(context: CandidateContext, variant: str) -> set[str]:
    prefix = image_prefix(context.version, variant)
    return {
        f"{prefix}-image-{arch}{suffix}"
        for arch in ("amd64", "arm64") for suffix in PROOF_SUFFIXES
    } | {
        f"{prefix}-multiarch.oci.tar.manifest.json",
        f"{prefix}-multiarch.oci.digest",
        f"{prefix}-image-security.json",
        f"{prefix}-image-security-SHA256SUMS",
    }


def public_names(context: CandidateContext, *, sealed: dict | None = None) -> set[str]:
    names = {"SHA256SUMS", f"RELEASE-{context.version}-NOTES.md"}
    changelog = f"RELEASE-{context.version}-CHANGELOG.md"
    # Older sealed Nightlies have no changelog asset. New candidates must include one.
    if context.channel != "nightly" or sealed is None or any(
        isinstance(asset, dict) and asset.get("name") == changelog for asset in sealed.get("artifacts", ())
    ):
        names.add(changelog)
    for platform, assets in package_layout(context).items():
        names.add(f"{context.stem}-package-smoke-{platform}.json")
        for asset in assets:
            names.update((asset, asset + ".manifest.json", package_sbom(asset)))
    for variant in IMAGE_VARIANTS:
        names.update(image_public_names(context, variant))
    if context.channel in {"nightly", "stable"}:
        for abi in TARGETS:
            names.update(android_package.names(context.version, abi).values())
    if context.apk_sources is not None:
        from .android_apk import public_names as apk_names, standalone_names
        names.update(apk_names(context.version).values())
        if context.apk_universal_api28:
            names.update(standalone_names(context.version).values())
    if context.channel == "stable":
        from .native_nas_candidate import native_nas_names
        from .portable_upgrade_candidate import UPGRADE_REPORTS
        names.update(native_nas_names(context.version))
        names.update(UPGRADE_REPORTS)
    return names


def _android_packages(root: Path, context: CandidateContext) -> list[dict]:
    """Verify the Android shell archives and their compile and ELF evidence."""
    if context.channel not in {"nightly", "stable"}:
        return []
    materials = context.materials
    if context.channel == "stable":
        if context.apk_sources is None or context.release_validator_build_sha != context.apk_sources.build_sha:
            raise RuntimeError("Stable Android shell archives require the exact APK Builder as their validator")
        producer = _checked_checkout(Path(__file__).resolve().parents[1], context.apk_sources.build_sha,
                                     "Stable Android shell producer")
        inputs = tool_inputs(producer / "emule_workspace/release_assets/android/toolchain.json")
        materials = context.apk_materials
    elif context.producer_build_root is None:
        if context.release_validator_build_sha not in (None, context.source["emulebbBuild"]):
            raise RuntimeError("Android shell archives require the independently pinned producer toolchain")
        inputs = tool_inputs()
    else:
        producer = _checked_checkout(context.producer_build_root, context.source["emulebbBuild"], "Android native shell producer")
        inputs = tool_inputs(producer / "emule_workspace/release_assets/android/toolchain.json")
    return _verify_android_shells(dict.fromkeys(TARGETS, root), context.version, materials, inputs,
                                  lambda value, label: _hosted(value, context, label), channel=context.channel)


def verify_local_android_shells(directories: dict[str, Path], *, version: str, source: dict[str, str],
                                producer_root: Path) -> list[dict]:
    """Admit both exact local shell archives and preserve their compile-only scope."""
    if directories.keys() != TARGETS.keys():
        raise RuntimeError("Local Android shell proof requires both supported ABIs")
    producer = _checked_checkout(producer_root, source["emulebbBuild"], "Android native shell producer")
    inputs = tool_inputs(producer / "emule_workspace/release_assets/android/toolchain.json")

    def local_origin(value: dict, label: str) -> None:
        if value.get("origin") != "local-development" or "workflow" not in value or value["workflow"] is not None:
            raise RuntimeError(f"{label} requires explicit local-development provenance")

    for abi, root in directories.items():
        for name in android_package.names(version, abi).values():
            _local_native_file(root / name)
    evidence = _verify_android_shells(directories, version, source, inputs, local_origin)
    for item in evidence:
        abi = item["abi"]
        root = directories[abi]
        names = android_package.names(version, abi)
        item["artifacts"] = {name: _sha256(root / name) for name in names.values()}
    return evidence


def _verify_android_shells(directories: dict[str, Path], version: str, source: dict[str, str], inputs: dict,
                           verify_origin: Callable[[dict, str], object], *, channel: str = "nightly") -> list[dict]:
    android_package.identity(version, channel, source["emulebbRust"])
    result = []
    for abi, (target, _machine) in TARGETS.items():
        root = directories[abi]
        names = android_package.names(version, abi)
        metadata, proof = _read(root / names["manifest"]), _read(root / names["proof"])
        common = {"version": version, "channel": channel, "abi": abi,
                  "target": target, "minApi": MIN_API, "pageSize": PAGE_SIZE,
                  "distribution": "native-shell",
                  "runtimeExecution": "not-run", "testCompilation": "workspace",
                  "testExecution": "not-run", "buildExecution": "cross", "sourceDirty": False,
                  "limitations": list(android_package.LIMITATIONS), "toolInputs": inputs}
        for value, label in ((metadata, names["manifest"]), (proof, names["proof"])):
            verify_origin(value, label)
            if "experimental" in value:
                raise RuntimeError(f"{label} uses retired qualification metadata")
            _fields(value, common, label)
            _same(_material_commits(value.get("source")), source, label + " source")
        _fields(metadata, {"schema": android_package.NATIVE_PACKAGE_SCHEMA, "package": "emulebb-rust",
                          "platform": "android-" + abi, "asset": names["archive"],
                          "sha256": _sha256(root / names["archive"]), "sbom": names["sbom"],
                          "sbomSha256": _sha256(root / names["sbom"]),
                          "compileProof": names["proof"],
                          "compileProofSha256": _sha256(root / names["proof"])}, names["manifest"])
        _fields(proof, {"schema": android_package.COMPILE_ELF_SCHEMA, "status": "passed"}, names["proof"])
        _fields(_read(root / names["sbom"]), {"spdxVersion": "SPDX-2.3"}, names["sbom"])
        for key in ("binary", "elfAudit", "runtimeDependencies"):
            _same(proof.get(key), metadata.get(key), names["proof"] + " " + key)
        checks = proof.get("checks")
        required = {"fetch-locked", *(abi + "-" + name for name in
                    ("clippy", "packet-diagnostics", "workspace-test-link", "release-link"))}
        if (not isinstance(checks, list) or len(checks) != len(required)
                or any(not isinstance(item, dict) or item.get("status") != "passed" for item in checks)
                or {item.get("label") for item in checks} != required):
            raise RuntimeError("Android compilation proof is missing required successful checks")
        for item in checks:
            command = item.get("command")
            if (not isinstance(command, list) or any(not isinstance(arg, str) for arg in command)
                    or "--locked" not in command
                    or (item["label"] != "fetch-locked" and ("--offline" not in command or target not in command))):
                raise RuntimeError("Android compilation proof has an invalid target/locked command")
            kind = item["label"].removeprefix(abi + "-")
            verb = {"fetch-locked": "fetch", "clippy": "clippy", "packet-diagnostics": "check",
                    "workspace-test-link": "test", "release-link": "build"}[kind]
            if not command or command[0] != verb:
                raise RuntimeError("Android compilation proof has an invalid check command")
            if kind == "workspace-test-link" and not {"--workspace", "--no-run"} <= set(command):
                raise RuntimeError("Android target tests must be linked without claiming execution")
            if kind == "release-link" and not {"--release", "--bin", "emulebb-rust", "-p", "emulebb-daemon"} <= set(command):
                raise RuntimeError("Android proof requires the release daemon link")
            if kind == "packet-diagnostics" and not {"--features", "packet-diagnostics"} <= set(command):
                raise RuntimeError("Android diagnostics compilation is missing")
        files = _object(metadata.get("files"), "Android file hashes")
        if (len(files) > android_package.MAX_FILES or any(
                not isinstance(name, str) or not isinstance(digest, str) or HASH.fullmatch(digest) is None
                for name, digest in files.items())):
            raise RuntimeError("Android file inventory requires bounded SHA-256 values")
        binary = _object(metadata.get("binary"), "Android executable")
        _fields(binary, {"path": "emulebb-rust/emulebb-rust"}, "Android executable")
        _positive(binary.get("sizeBytes"), "Android executable size")
        if files.get(binary["path"]) != binary.get("sha256"):
            raise RuntimeError("Android executable differs from its bound file checksum")
        runtime = _object(metadata.get("runtimeDependencies"), "Android runtime dependencies")
        needed = needed_libraries(runtime.get("readelf", ""))
        _same(runtime.get("needed"), needed, "Android DT_NEEDED")
        if set(needed) - SYSTEM_LIBRARIES - {"libc++_shared.so"}:
            raise RuntimeError("Android has unresolved runtime libraries")
        bundled = runtime.get("bundled")
        expected = {"libc++_shared.so"} if "libc++_shared.so" in needed else set()
        if (not isinstance(bundled, list) or len(bundled) != len(expected)
                or any(not isinstance(item, dict) for item in bundled)
                or {item.get("name") for item in bundled} != expected):
            raise RuntimeError("Android must bundle its exact non-system runtime closure")
        ndk = inputs["assets"]["ndk"]
        for library in bundled:
            _fields(library, {"path": "emulebb-rust/lib/libc++_shared.so",
                             "licensePath": "emulebb-rust/licenses/Android-NDK-NOTICE",
                             "ndkVersion": ndk["version"], "ndkArchiveSha256": ndk["sha256"]}, "Android C++ runtime")
            if (files.get(library["path"]) != library.get("sha256")
                    or files.get(library["licensePath"]) != library.get("licenseSha256")):
                raise RuntimeError("Android C++ runtime or its license differs from staged bytes")
            dependencies = needed_libraries(library.get("readelf", ""))
            _same(library.get("needed"), dependencies, "Android C++ DT_NEEDED")
            if set(dependencies) - SYSTEM_LIBRARIES:
                raise RuntimeError("Android C++ runtime has unresolved dependencies")
        actual = android_package.inspect_archive(root / names["archive"], abi=abi, files=files,
                                                  sbom_sha256=metadata["sbomSha256"])
        _same(actual["binary"], metadata.get("elfAudit"), "Android actual ELF")
        _same(actual["binarySize"], binary["sizeBytes"], "Android actual executable size")
        if set(actual["libraries"]) != expected:
            raise RuntimeError("Android archive contains an unexpected runtime library")
        for library in bundled:
            _same(actual["libraries"][library["name"]], library.get("elfAudit"), "Android bundled ELF")
        result.append({"abi": abi, "asset": names["archive"], "sha256": metadata["sha256"],
                       "manifest": names["manifest"], "compileProof": names["proof"],
                       "compileProofSha256": metadata["compileProofSha256"], "runtimeExecution": "not-run"})
    return result


def candidate_path(root: Path, context: CandidateContext) -> Path:
    return root / f"{context.stem}-candidate-manifest.json"


def _inventory(root: Path, names: set[str]) -> None:
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError("Candidate requires a real release directory")
    entries = list(root.iterdir())
    if ({path.name for path in entries} != names
            or any(path.is_symlink() or not path.is_file() for path in entries)):
        raise RuntimeError("Candidate inventory must contain exactly the allowed flat public files")


def _record(path: Path) -> dict:
    return {"name": path.name, "sha256": _sha256(path), "sizeBytes": path.stat().st_size}


def _records(root: Path, names: set[str]) -> list[dict]:
    return [_record(root / name) for name in sorted(names)]


def package_index_name(version: str) -> str:
    return f"RELEASE-{version}-PACKAGE-INDEX.md"


def check_release_asset_limits(count: int) -> None:
    if count > GITHUB_RELEASE_MAX_ASSETS:
        raise RuntimeError(f"GitHub release would require {count} assets, above the {GITHUB_RELEASE_MAX_ASSETS} limit")


def _check_release_inventory_limits(root: Path, names: set[str], *, unsealed: bool) -> None:
    check_release_asset_limits(len(names) + int(unsealed))
    for name in sorted(names):
        if (root / name).stat().st_size >= GITHUB_RELEASE_ASSET_SIZE_LIMIT:
            raise RuntimeError(f"GitHub release asset {name} must be smaller than 2 GiB")


def render_package_index(data: dict, candidate_name: str) -> str:
    """List every verified candidate asset with a stable link and its byte identity."""
    version = data["releaseVersion"]
    repository = data["workflow"]["repository"]
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) is None:
        raise RuntimeError("Package index requires a valid repository")
    base = f"https://github.com/{repository}/releases/download/rust-v{quote(version, safe='')}"
    excluded = {"SHA256SUMS", package_index_name(version)}
    lines = [f"# eMuleBB Rust {version} package index", "",
             f"[SHA256SUMS]({base}/SHA256SUMS) · [Candidate manifest]({base}/{quote(candidate_name, safe='')})", "",
             "| Asset | Bytes | SHA-256 |", "| --- | ---: | --- |"]
    for item in sorted(data["artifacts"], key=lambda artifact: artifact["name"]):
        name = item["name"]
        if name in excluded:
            continue
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", name) is None:
            raise RuntimeError("Package index requires flat public asset names")
        lines.append(f"| [{name}]({base}/{quote(name, safe='')}) | {item['sizeBytes']} | `{item['sha256']}` |")
    return "\n".join((*lines, ""))


def _check_package_index(root: Path, saved: dict, manifest_name: str) -> None:
    index = package_index_name(saved["releaseVersion"])
    if saved.get("packageIndex") != index or (root / index).read_bytes() != render_package_index(
        saved, manifest_name,
    ).encode("utf-8"):
        raise RuntimeError("Package index does not match the exact release inventory")


def _sums(root: Path, name: str, members: set[str]) -> None:
    expected = _sha256sums_text(root, tuple(root / item for item in sorted(members)))
    if (root / name).read_bytes() != expected.encode("ascii"):
        raise RuntimeError(f"Checksum inventory does not match its exact public files: {name}")


def _distribution_files(context: CandidateContext, lane: str) -> tuple[str, dict[str, tuple[str, str]], set[str]]:
    """Return the fixed receipt, source-input and public payload names for one lane."""
    stem = context.stem
    receipt = f"{stem}-distribution-{lane}.json"
    if lane == "fedora" or lane in _FEDORA_LANES:
        inputs = {
            arch: (f"{stem}-linux-{deb_arch}.deb", f"{stem}-linux-{arch}.rpm")
            for arch, deb_arch in _FEDORA_ARCHITECTURES.items()
            if lane == "fedora" or _FEDORA_LANES[lane] == arch
        }
        sidecars = {asset + suffix for _, asset in inputs.values()
                    for suffix in (".manifest.json", ".sbom.spdx.json")}
        sidecars.update(f"{stem}-distribution-fedora-{arch}-smoke.json" for arch in inputs)
    elif lane == _WINDOWS_X86_LANE:
        asset = f"{stem}-windows-x86.zip"
        inputs = {"x86": (asset, asset)}
        sidecars = {asset + ".manifest.json", package_sbom(asset), _distribution_smoke_name(context, lane, "x86")}
    elif lane in GNU_PORTS:
        cpu, _, _ = GNU_PORTS[lane]
        asset = f"{stem}-linux-{cpu}-gnu.tar.zst"
        inputs = {cpu: (asset, asset)}
        sidecars = {asset + ".manifest.json", package_sbom(asset), _distribution_smoke_name(context, lane, cpu)}
    elif lane in _NEW_DISTRIBUTIONS:
        if lane == "macos-universal2":
            asset = f"{stem}-macos-universal2.dmg"
            inputs = {arch: (f"{stem}-macos-{arch}.dmg", asset) for arch in ("x64", "arm64")}
        elif lane in _MUSL_RECIPE_DISTRIBUTIONS:
            arch, recipe, _, _ = _MUSL_RECIPE_DISTRIBUTIONS[lane]
            platform = {"x86_64": "amd64", "aarch64": "arm64"}[arch]
            asset = f"{stem}-linux-{arch}-{_MUSL_RECIPE_SUFFIX[recipe]}"
            inputs = {arch: (f"{stem}-linux-{platform}-musl.tar.zst", asset)}
        else:
            arch, platform = ("aarch64", "arm64") if lane == "openwrt-arm64" else ("x86_64", "amd64")
            asset = f"{stem}-linux-{arch}-openwrt.apk"
            inputs = {arch: (f"{stem}-linux-{platform}-musl.tar.zst", asset)}
        sidecars = {asset + ".manifest.json", *(_distribution_smoke_name(context, lane, arch) for arch in inputs)}
        if lane.startswith("alpine-"):
            sidecars.add(_alpine_key_name(arch))
    elif lane in {"nas", "compose", "gluetun"}:
        variant = "alpine" if lane == "nas" else "debian"
        suffix = {"nas": "nas-compose", "compose": "compose", "gluetun": "gluetun-compose"}[lane]
        inputs = {arch: (f"{image_prefix(context.version, variant)}-multiarch.oci.digest",
                         f"{stem}-{suffix}.zip") for arch in ("amd64", "arm64")}
        sidecars = {f"{stem}-distribution-gluetun-provider-smoke.json"} if lane == "gluetun" else set()
    else:
        inputs = {arch: (f"{stem}-windows-{arch}.zip", f"{stem}-scoop.json")
                  for arch in ("x64", "arm64")}
        sidecars = set()
    return receipt, inputs, {asset for _, asset in inputs.values()} | sidecars


def _regular_artifact(root: Path, name: str) -> Path:
    path = root / name
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"Optional distribution requires a regular file named {name}")
    return path


def _alpine_key_name(arch: str) -> str:
    return f"emulebb-rust-alpine-{arch}.rsa.pub"


def _base_distribution_context(root: Path, version: str, source: str, digest: str,
                               workflow: dict[str, str], *, channel: str = "nightly") -> tuple[CandidateContext, dict]:
    if (channel not in {"nightly", "stable"} or not _is_release_version(version)
            or SHA.fullmatch(source) is None or HASH.fullmatch(digest) is None):
        raise RuntimeError("Optional distribution requires exact base candidate inputs")
    manifest = _regular_artifact(root, f"emulebb-rust-v{version}-candidate-manifest.json")
    if _sha256(manifest) != digest:
        raise RuntimeError("Base candidate manifest differs from the trusted digest")
    data = _read(manifest)
    _fields(data, {"formatVersion": CANDIDATE_FORMAT_VERSION, "releaseVersion": version,
                   "channel": channel, "platformProfile": "full"}, "Base candidate")
    materials = _object(data.get("source"), "Base candidate source")
    _fields(materials, {"emulebbRust": source}, "Base candidate source")
    context = CandidateContext(version, channel, materials, workflow).checked()
    _hosted({"origin": "github-actions", "workflow": data.get("workflow")}, context, "Base candidate")
    return context, data


def stage_base_distribution_inputs(base: Path, output: Path, *, version: str, source: str,
                                   digest: str, workflow: dict[str, str], channel: str = "nightly",
                                   harness_sha: str | None = None) -> str:
    """Verify and split the exact same-run base into the input sets owned by this workflow."""
    context, data = _base_distribution_context(base, version, source, digest, workflow, channel=channel)
    if channel == "stable" and harness_sha != context.source["emulebbBuildTests"]:
        raise RuntimeError("Stable distribution requires the exact base candidate Harness revision")
    records = data.get("artifacts")
    if not isinstance(records, list):
        raise RuntimeError("Base candidate requires an exact artifact inventory")
    expected = {}
    for record in records:
        name = _object(record, "Base artifact").get("name")
        if not isinstance(name, str) or name in expected:
            raise RuntimeError("Base candidate artifact names must be unique")
        expected[name] = record
    stem = context.stem
    linux = {f"{stem}-linux-{arch}-musl.tar.zst" for arch in ("amd64", "arm64")}
    macos = {f"{stem}-macos-{arch}.dmg" for arch in ("x64", "arm64")}
    for group, assets in (("linux", linux), ("macos", macos)):
        destination = output / group
        destination.mkdir(parents=True)
        names = {"SHA256SUMS", *assets, *(asset + ".manifest.json" for asset in assets),
                 *(package_sbom(asset) for asset in assets)}
        for name in sorted(names):
            path = _regular_artifact(base, name)
            _same(expected.get(name), _record(path), f"Base artifact {name}")
            shutil.copyfile(path, destination / name)
        name = f"{stem}-candidate-manifest.json"
        shutil.copyfile(base / name, destination / name)
    return expected["SHA256SUMS"]["sha256"]


def _distribution_harness(context: CandidateContext, lane: str) -> str:
    # WHY: Stable qualification uses its reviewed release Harness; retained
    # Nightly evidence continues to bind the historical lane-specific producer.
    return context.source["emulebbBuildTests"] if context.channel == "stable" else _DISTRIBUTION_HARNESS[lane]


def write_qualified_distribution(destination: Path, core: Path, *, lane: str, version: str, source: str,
                                 digest: str, workflow: dict[str, str], harness_sha: str, package: Path,
                                 proofs: dict[str, Path], package_manifest: Path | None = None,
                                 signing_key: Path | None = None, channel: str = "nightly") -> Path:
    """Write a flat publication artifact only after exact runtime reports validate."""
    if lane not in _NEW_DISTRIBUTIONS:
        raise RuntimeError("Unknown prepublication distribution lane or Harness")
    context, data = _base_distribution_context(core, version, source, digest, workflow, channel=channel)
    if harness_sha != _distribution_harness(context, lane):
        raise RuntimeError("Unknown prepublication distribution lane or Harness")
    receipt, inputs, files = _distribution_files(context, lane)
    if set(proofs) != set(inputs):
        raise RuntimeError("The package lane requires a complete architecture-specific proof inventory")
    asset, = {name for _, name in inputs.values()}
    if package.is_symlink() or not package.is_file() or package.stat().st_size == 0:
        raise RuntimeError("Qualified distribution requires the actual nonempty package")
    destination.mkdir(parents=True)
    shutil.copyfile(package, destination / asset)
    manifest = destination / (asset + ".manifest.json")
    if lane == "macos-universal2" or lane in _MUSL_RECIPE_DISTRIBUTIONS:
        if package_manifest is None:
            raise RuntimeError(f"{lane} requires the original smoke-bound candidate manifest")
        shutil.copyfile(package_manifest, manifest)
    else:
        (arch, (input_name, _)), = inputs.items()
        manifest.write_text(json.dumps({
            "schema": "emulebb.rust.openwrt-package/1", "asset": asset, "version": version,
            "sha256": _sha256(package), "architecture": arch, "sourceSha": source,
            "derivedFrom": {"asset": input_name, "sha256": _sha256(_regular_artifact(core, input_name))},
        }, indent=2) + "\n", encoding="utf-8")
    if lane.startswith("alpine-"):
        (arch,) = inputs
        key_name = _alpine_key_name(arch)
        if signing_key is None or signing_key.name != key_name:
            raise RuntimeError(f"{lane} requires the public signing key named {key_name}")
        shutil.copyfile(_regular_artifact(signing_key.parent, key_name), destination / key_name)
    platforms = {}
    for arch, (input_name, _) in inputs.items():
        input_digest = _sha256(_regular_artifact(core, input_name))
        required = {input_name}
        if lane in _MUSL_RECIPE_DISTRIBUTIONS:
            required.update({input_name + ".manifest.json", package_sbom(input_name)})
        for name in required:
            _same(next((item for item in data["artifacts"] if item.get("name") == name), None),
                  _record(_regular_artifact(core, name)), f"Selected {lane} source {name}")
        shutil.copyfile(proofs[arch], destination / _distribution_smoke_name(context, lane, arch))
        platforms[arch] = {"status": "passed", "inputDigest": input_digest, "assetSha256": _sha256(package),
                           "checks": list(OPTIONAL_DISTRIBUTION_CHECKS[lane]), "runtimeExecution": "native"}
    path = destination / receipt
    path.write_text(json.dumps({
        "schema": OPTIONAL_DISTRIBUTION_SCHEMA, "lane": lane, "version": version, "sourceSha": source,
        "harnessSha": harness_sha, "origin": "github-actions", "workflow": workflow, "platforms": platforms,
        "baseCandidateManifestSha256": digest, "artifacts": _records(destination, files),
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _distribution_evidence(destination, core, context, lane, base_manifest_sha256=digest)
    _inventory(destination, files | {receipt})
    return path


def stage_workflow_distribution(root: Path, lane: str, *, version: str, source: str,
                                digest: str, harness_sha: str, channel: str = "nightly") -> Path:
    """Adapt known Actions staging directories to the exact publication envelope."""
    from .release import _emulebb_rust_artifact_origin

    origin = _emulebb_rust_artifact_origin()
    if origin["origin"] != "github-actions" or lane not in _NEW_DISTRIBUTIONS:
        raise RuntimeError("Only hosted supported distribution lanes can stage a publication artifact")
    manifest = None
    signing_key = None
    if lane == "macos-universal2":
        core = root / "distribution-input"
        manifest, = (root / "universal2-candidate").rglob("candidate.json")
        package, = manifest.parent.glob("*.dmg")
        reports = root / "universal2-proofs"
        proofs = {arch: reports / f"macos-universal2-native-smoke-{label}" / "macos-universal2-smoke.json"
                  for arch, label in (("x64", "x64"), ("arm64", "ARM64"))}
    elif lane in _MUSL_RECIPE_DISTRIBUTIONS:
        core = root / "base-distribution-linux"
        arch, recipe, _, report = _MUSL_RECIPE_DISTRIBUTIONS[lane]
        candidate, = (root / "artifacts/rust-distribution").glob("musl-recipes-*/")
        asset = f"emulebb-rust-v{version}-linux-{arch}-{_MUSL_RECIPE_SUFFIX[recipe]}"
        package = candidate / asset
        manifest = candidate / (asset + ".manifest.json")
        proofs = {arch: root / "recipe-guest-reports" / "guest" / (report + ".json")}
        if recipe == "alpine":
            signing_key = candidate / _alpine_key_name(arch)
    else:
        core = root / "base-distribution-linux"
        if lane == "openwrt-arm64":
            candidate = root / "openwrt-arm64-candidate"
            proofs = {"aarch64": root / "openwrt-arm64-reports/openwrt-smoke.json"}
        else:
            candidate = root / "artifacts/rust-distribution"
            proofs = {"x86_64": candidate / "openwrt-smoke.json"}
        package, = candidate.glob("emulebb-rust-*.apk")
    # WHY: the artifact downloader flattens a single match. Store the lane in the archive.
    destination = root / "qualified-distribution" / (DISTRIBUTION_ARTIFACT_PREFIX + lane)
    return write_qualified_distribution(destination, core, lane=lane, version=version,
                                        source=source, digest=digest, workflow=origin["workflow"],
                                        harness_sha=harness_sha, package=package, proofs=proofs,
                                        package_manifest=manifest, signing_key=signing_key, channel=channel)


def _distribution_smoke_name(context: CandidateContext, lane: str, arch: str) -> str:
    return f"{context.stem}-distribution-{lane}-{arch}-smoke.json"


def _verify_musl_recipe_distribution(root: Path, core: Path, context: CandidateContext, lane: str,
                                     input_name: str, asset: str, harness_sha: str) -> None:
    arch, recipe, distribution, report_schema = _MUSL_RECIPE_DISTRIBUTIONS[lane]
    cpu = "x64" if arch == "x86_64" else "arm64"
    manifest_path = _regular_artifact(root, asset + ".manifest.json")
    manifest = _read(manifest_path)
    source_manifest = _regular_artifact(core, input_name + ".manifest.json")
    sbom = package_sbom(input_name)
    sbom_digest = _sha256(_regular_artifact(core, sbom))
    digest = _sha256(_regular_artifact(root, asset))
    source = context.source["emulebbRust"]
    _fields(manifest, {
        "schema": "emulebb.rust.package/2", "version": context.version, "asset": asset, "sha256": digest,
        "sourceDirty": False, "channel": context.channel, "format": recipe, "libc": "musl",
        "target": f"{arch}-unknown-linux-musl", "sbom": sbom, "sbomSha256": sbom_digest,
        "derivedFrom": {"asset": input_name, "sha256": _sha256(_regular_artifact(core, input_name)),
                        "manifestSha256": _sha256(source_manifest)},
    }, asset)
    _same(_material_commits(manifest.get("source")), context.materials, asset)
    _fields(_read(source_manifest), {"sbom": sbom, "sbomSha256": sbom_digest}, input_name)

    name = _distribution_smoke_name(context, lane, arch)
    proof = _read(_regular_artifact(root, name))
    _fields(proof, {"schema": f"emulebb.rust.{report_schema}/1", "status": "passed",
                    "environment": "full-system-guest", "network": "none"}, name)
    if lane in _MUSL_RECIPE_GUEST_IMAGES:
        _fields(proof, {"imageSha256": _MUSL_RECIPE_GUEST_IMAGES[lane]}, name)
    else:
        rootfs = _object(proof.get("rootfs"), name)
        _fields(rootfs, {
            "signatureSha256": "0157d8cd6261c85205931c766b754d6d56112b28800666fb64add1de192ebe11",
            "signer": "68B3537F39A313B3E574D06777193F152BDBE6A6",
        }, name)
        for label, guest_digest in (("rootfs", rootfs.get("sha256")), ("stock kernel", proof.get("stockKernelSha256"))):
            if not isinstance(guest_digest, str) or HASH.fullmatch(guest_digest) is None:
                raise RuntimeError(f"{name} is missing its {label} digest")
    if lane != "arch":
        _fields(proof, {"guestCpu": arch, "hostCpu": arch}, name)
    if recipe == "alpine":
        key = _regular_artifact(root, _alpine_key_name(arch))
        _fields(proof, {"candidateSigningKeySha256": _sha256(key)}, name)

    smoke = _object(proof.get("packageSmoke"), name)
    _fields(smoke, {"schema": "emulebb.rust.package-smoke/3", "status": "passed",
                    "sourceSha": source, "harnessSha": harness_sha, "platform": f"linux-{cpu}",
                    "runtimeExecution": "native"}, name)
    results = smoke.get("results")
    if not isinstance(results, list) or len(results) != 1:
        raise RuntimeError(f"{name} requires one exact installed package result")
    result = _object(results[0], name)
    _fields(result, {"asset": asset, "assetSha256": digest, "packageManifestSha256": _sha256(manifest_path),
                     "sbomSha256": sbom_digest, "sourceSha": source, "status": "passed",
                     "appVersion": context.version, "appChannel": context.channel, "appSourceRevision": source,
                     "appBuild": "release", "appPlatform": cpu, "packageManager": "apk" if recipe == "alpine" else "pacman",
                     "unauthenticatedStatus": 401, "restStatus": True, "gracefulShutdown": True}, name)
    profiles = result.get("uninstallPreservedProfiles")
    if lane == "arch-arm":
        contract_digest = proof.get("openapiSha256")
        if not isinstance(contract_digest, str) or HASH.fullmatch(contract_digest) is None:
            raise RuntimeError(f"{name} is missing its Arch fixture contract digest")
        if type(profiles) is not int or profiles < 17:
            raise RuntimeError(f"{name} requires the leecher and all 16 seeder profiles preserved across uninstall")
        _transfer(result.get("localDownload"), name)
        _verify_parallel_package_lifecycle(result, f"{name} parallel lifecycle")
    else:
        _fields(result, {"uninstallPreservedProfiles": 1}, name)
    audit = _object(result.get("installedPackageAudit"), name)
    _fields(audit, {"distribution": distribution, "cpu": arch, "dynamicLibraries": []}, name)
    if recipe == "alpine":
        _fields(audit, {"distributionVersion": "3.24.4"}, name)
    if not isinstance(audit.get("kernel"), str) or not audit["kernel"]:
        raise RuntimeError(f"{name} is missing its guest kernel identity")
    for label, value in (("WebUI assets", result.get("webuiAssets")),
                         ("installed files", audit.get("installedFileCount")),
                         ("trusted CA certificates", audit.get("trustedCACertificates"))):
        _positive(value, f"{name} {label}")


def _verify_new_distribution(root: Path, core: Path, context: CandidateContext,
                             lane: str, arch: str, input_name: str, asset: str, harness_sha: str) -> None:
    digest = _sha256(_regular_artifact(root, asset))
    manifest_path = _regular_artifact(root, asset + ".manifest.json")
    manifest = _read(manifest_path)
    proof_name = _distribution_smoke_name(context, lane, arch)
    proof = _read(_regular_artifact(root, proof_name))
    input_digest = _sha256(_regular_artifact(core, input_name))
    source = context.source["emulebbRust"]
    _fields(manifest, {"version": context.version, "asset": asset, "sha256": digest}, asset)
    if lane == "macos-universal2":
        _same(_material_commits(manifest.get("source")), context.materials, asset)
        _same(manifest.get("derivedFrom"), [
            _sha256(_regular_artifact(core, f"{context.stem}-macos-{cpu}.dmg")) for cpu in ("x64", "arm64")
        ], asset)
        _hosted(proof, context, proof_name)
        _fields(proof, {"schema": "emulebb.rust.package-smoke/3", "status": "passed",
                        "sourceSha": source, "harnessSha": harness_sha,
                        "platform": f"macos-{arch}", "runtimeExecution": "native"}, proof_name)
        results = proof.get("results")
        if not isinstance(results, list) or len(results) != 1:
            raise RuntimeError("Universal2 needs one exact native package result per CPU")
        _fields(_object(results[0], proof_name), {
            "asset": asset, "assetSha256": digest, "candidateManifestSha256": _sha256(manifest_path),
            "sourceSha": source, "status": "passed", "appSourceRevision": source, "appVersion": context.version,
            "appChannel": context.channel, "appBuild": "release", "appPlatform": arch, "restStatus": True,
            "unauthenticatedStatus": 401, "gracefulShutdown": True,
            "installedApp": True, "executedSlice": "x86_64" if arch == "x64" else "arm64",
        }, proof_name)
        if context.channel == "stable":
            _stable_desktop_runtime(proof, results[0], f"macos-{arch}", proof_name, universal=True)
    else:
        release, firmware_digest = _OPENWRT_FIRMWARE[arch]
        _fields(manifest, {"schema": "emulebb.rust.openwrt-package/1", "architecture": arch,
                           "sourceSha": source, "derivedFrom": {"asset": input_name, "sha256": input_digest}},
                asset)
        _fields(proof, {"verdict": "guest-basic-smoke", "version": context.version,
                        "packageSha256": digest, "payloadSha256": input_digest, "harnessSha": harness_sha,
                        "guestArchitecture": arch, "hostArchitecture": arch, "profileNicknameRetained": True,
                        "removalRetainedProfileAndData": True, "firmwareSha256": firmware_digest}, proof_name)
        _fields(_object(proof.get("firmware"), "OpenWrt firmware"), {"release": release}, proof_name)
        _same(_material_commits(proof.get("source")), context.materials, proof_name)
        for boot in ("boot1", "boot2"):
            runtime = _object(proof.get(boot), boot)
            _fields(runtime, {"authenticatedRest": True, "unauthenticatedRestRejected": True,
                    "tcpEd2kHelloAnswer": True, "udpKadPong": True, "gracefulShutdown": True}, proof_name)
            if context.channel == "stable":
                _fields(runtime, {"appVersion": context.version, "appChannel": context.channel,
                                  "appSourceRevision": source, "appBuild": "release",
                                  "appPlatform": "arm64" if arch == "aarch64" else "x64"},
                        f"{proof_name} {boot} runtime identity")


def _distribution_evidence(root: Path, core: Path, context: CandidateContext, lane: str, *,
                           base_manifest_sha256: str | None = None) -> tuple[dict, set[str]]:
    receipt, inputs, files = _distribution_files(context, lane)
    data = _read(_regular_artifact(root, receipt))
    _hosted(data, context, f"{lane} distribution")
    if lane == _WINDOWS_X86_LANE:
        return _windows_x86_distribution_evidence(
            root, context, data, receipt, files, base_manifest_sha256=base_manifest_sha256)
    if lane in GNU_PORTS:
        records, platforms = _gnu_port_bundle(root, context, lane, files)
        digest = data.get("baseCandidateManifestSha256")
        if (not isinstance(digest, str) or HASH.fullmatch(digest) is None
                or base_manifest_sha256 is not None and digest != base_manifest_sha256):
            raise RuntimeError("GNU port does not match the exact base candidate")
        _fields(data, {
            "schema": OPTIONAL_DISTRIBUTION_SCHEMA, "lane": lane, "version": context.version,
            "sourceSha": context.source["emulebbRust"], "harnessSha": context.source["emulebbBuildTests"],
        }, receipt)
        _same(data.get("platforms"), platforms, f"{lane} platform proof")
        _same(data.get("artifacts"), records, f"{lane} artifacts")
        return {"receipt": receipt, "artifacts": records}, files | {receipt}
    catalog_base = data.get("baseCandidateManifestSha256")
    same_run_catalog = lane in {"compose", "gluetun"} or lane in _SAME_RUN_CATALOGS and (
        context.channel == "stable" or base_manifest_sha256 is not None or "baseCandidateManifestSha256" in data
    )
    required_checks = OPTIONAL_DISTRIBUTION_CHECKS[lane]
    harness_sha = data.get("harnessSha") if lane in _NEW_DISTRIBUTIONS else context.source["emulebbBuildTests"]
    if same_run_catalog:
        if (context.channel not in {"nightly", "stable"} or not isinstance(catalog_base, str) or HASH.fullmatch(catalog_base) is None
                or base_manifest_sha256 is not None and catalog_base != base_manifest_sha256):
            raise RuntimeError(f"{lane} distribution does not match the exact base candidate")
        files.update(_distribution_smoke_name(context, lane, arch) for arch in inputs)
        if lane == "scoop":
            required_checks = _SCOOP_NATIVE_CHECKS
    if lane in _NEW_DISTRIBUTIONS:
        if (context.channel not in {"nightly", "stable"} or not isinstance(data.get("baseCandidateManifestSha256"), str)
                or HASH.fullmatch(data["baseCandidateManifestSha256"]) is None
                or base_manifest_sha256 is not None and data["baseCandidateManifestSha256"] != base_manifest_sha256
                or harness_sha != _distribution_harness(context, lane)):
            raise RuntimeError(f"{lane} distribution has no matching base candidate or Harness identity")
    _fields(data, {
        "schema": OPTIONAL_DISTRIBUTION_SCHEMA, "lane": lane, "version": context.version,
        "sourceSha": context.source["emulebbRust"], "harnessSha": harness_sha,
    }, f"{lane} distribution")
    checks = _object(data.get("platforms"), f"{lane} platform proofs")
    if set(checks) != set(inputs):
        raise RuntimeError(f"{lane} distribution requires proof for its exact architecture inventory")
    for arch, (input_name, output_name) in inputs.items():
        input_path = _regular_artifact(core, input_name)
        input_digest = (input_path.read_text(encoding="ascii").strip()
                        if lane in {"nas", "compose", "gluetun"} else _sha256(input_path))
        _fields(_object(checks[arch], f"{lane}/{arch} proof"), {
            "status": "passed", "inputDigest": input_digest,
            "assetSha256": _sha256(_regular_artifact(root, output_name)),
            "checks": list(required_checks), "runtimeExecution": "native",
        }, f"{lane}/{arch} proof")
        if lane == "fedora" or lane in _FEDORA_LANES:
            _verify_fedora_distribution(root, core, context, arch, input_name, output_name)
        elif lane in _MUSL_RECIPE_DISTRIBUTIONS:
            _verify_musl_recipe_distribution(root, core, context, lane, input_name, output_name, harness_sha)
        elif lane in _NEW_DISTRIBUTIONS:
            _verify_new_distribution(root, core, context, lane, arch, input_name, output_name, harness_sha)
    if same_run_catalog and lane in {"nas", "compose", "gluetun"}:
        from .nas_distribution import verify_nas_distribution

        verify_nas_distribution(root, core, context, base_manifest_sha256=catalog_base, lane=lane)
    if same_run_catalog and lane == "scoop":
        from .scoop_distribution import verify_scoop_distribution

        verify_scoop_distribution(root, core, context, base_manifest_sha256=catalog_base)
    expected = [_record(_regular_artifact(root, name)) for name in sorted(files)]
    _same(data.get("artifacts"), expected, f"{lane} distribution artifact inventory")
    return {"receipt": receipt, "artifacts": expected}, files | {receipt}


def _verify_fedora_distribution(root: Path, core: Path, context: CandidateContext,
                                arch: str, deb: str, rpm: str) -> None:
    manifest = _read(_regular_artifact(root, rpm + ".manifest.json"))
    source_manifest = _read(_regular_artifact(core, deb + ".manifest.json"))
    _fields(manifest, {
        "schema": "emulebb.rust.package/2", "version": context.version, "asset": rpm,
        "sha256": _sha256(_regular_artifact(root, rpm)), "sourceDirty": False,
        "sbom": rpm + ".sbom.spdx.json", "sbomSha256": _sha256(_regular_artifact(root, rpm + ".sbom.spdx.json")),
    }, rpm)
    _same(manifest.get("derivedFrom"), {"asset": deb, "sha256": _sha256(_regular_artifact(core, deb))}, rpm)
    _same(_material_commits(manifest.get("source")), context.materials, rpm)
    _same(manifest["sbomSha256"], source_manifest.get("sbomSha256"), f"{rpm} upstream SBOM")
    dependencies = manifest.get("runtimeDependencies")
    if not isinstance(dependencies, list) or not dependencies or any(not isinstance(item, str) for item in dependencies):
        raise RuntimeError(f"{rpm} is missing generated RPM dependencies")
    name = f"{context.stem}-distribution-fedora-{arch}-smoke.json"
    report = _read(_regular_artifact(root, name))
    _hosted(report, context, name)
    arch_name = "x64" if arch == "x86_64" else "arm64"
    result, = _smoke_results(report, name, f"linux-{arch_name}", (rpm,), context.source)
    _validate_smoke_result(root, result, name, f"linux-{arch_name}", context.version,
                           context.source["emulebbRust"], manifest)
    _fields(result, {"packageManager": "dnf", "appChannel": context.channel}, name)
    if context.channel == "stable":
        _fields(result, {"appSourceRevision": context.source["emulebbRust"]}, f"{name} runtime source")
    _positive(result.get("uninstallPreservedProfiles"), f"{name} preserved profiles")


def write_fedora_distribution_receipt(root: Path, core: Path, context: CandidateContext, *, lane: str = "fedora") -> Path:
    """Bind exact-source DNF lifecycle reports for the selected architecture inventory."""
    context.checked()
    if lane != "fedora" and lane not in _FEDORA_LANES:
        raise RuntimeError(f"Unknown Fedora lane: {lane}")
    name, inputs, files = _distribution_files(context, lane)
    platforms = {}
    for arch, (deb, rpm) in inputs.items():
        _verify_fedora_distribution(root, core, context, arch, deb, rpm)
        platforms[arch] = {"status": "passed", "runtimeExecution": "native",
                           "inputDigest": _sha256(core / deb), "assetSha256": _sha256(root / rpm),
                           "checks": list(_FEDORA_CHECKS)}
    _inventory(root, files)
    receipt = root / name
    with receipt.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump({
            "schema": OPTIONAL_DISTRIBUTION_SCHEMA, "lane": lane, "version": context.version,
            "sourceSha": context.source["emulebbRust"], "harnessSha": context.source["emulebbBuildTests"],
            "origin": "github-actions", "workflow": context.workflow, "platforms": platforms,
            "artifacts": _records(root, files),
        }, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return receipt


def _included_distributions(root: Path, context: CandidateContext) -> tuple[dict, set[str]]:
    distributions, names = {}, set()
    for lane in OPTIONAL_DISTRIBUTION_CHECKS:
        receipt, _, _ = _distribution_files(context, lane)
        if (root / receipt).exists():
            distributions[lane], lane_names = _distribution_evidence(root, root, context, lane)
            if names & lane_names:
                raise RuntimeError("Optional distribution receipts overlap in the release inventory")
            names.update(lane_names)
    return distributions, names


def admit_optional_distributions(release_dir: Path, proof_dir: Path, context: CandidateContext, *,
                                 base_manifest_sha256: str | None = None) -> dict[str, str]:
    """Add passing lane artifacts to staging without weakening the core inventory."""
    context.checked()
    core_names = public_names(context)
    _inventory(release_dir, core_names)
    _sums(release_dir, "SHA256SUMS", core_names - {"SHA256SUMS"})
    admitted, result = set(), {}
    temporary_sums = None
    try:
        for lane in OPTIONAL_DISTRIBUTION_CHECKS:
            same_run_catalog = lane in _SAME_RUN_CATALOGS and base_manifest_sha256 is not None
            prefix = "emulebb-rust-qualified-" if lane in _FEDORA_LANES else (
                DISTRIBUTION_ARTIFACT_PREFIX if lane in _NEW_DISTRIBUTIONS or lane in GNU_PORTS or lane == _WINDOWS_X86_LANE
                or same_run_catalog else ""
            )
            incoming = proof_dir / (prefix + lane)
            if not incoming.exists():
                result[lane] = "no qualified artifacts"
                continue
            try:
                if incoming.is_symlink() or not incoming.is_dir():
                    raise RuntimeError("Optional distribution requires a real staging directory")
                receipt, _, _ = _distribution_files(context, lane)
                if (lane == "fedora" or lane in _FEDORA_LANES) and not (incoming / receipt).exists():
                    write_fedora_distribution_receipt(incoming, release_dir, context, lane=lane)
                if (lane in _NEW_DISTRIBUTIONS or lane in GNU_PORTS or lane in {"compose", "gluetun", _WINDOWS_X86_LANE}
                        ) and base_manifest_sha256 is None:
                    raise RuntimeError("A separately verified base candidate digest is required")
                _, names = _distribution_evidence(incoming, release_dir, context, lane,
                                                  base_manifest_sha256=base_manifest_sha256)
                _inventory(incoming, names)
            except (RuntimeError, OSError, UnicodeError) as error:
                result[lane] = str(error)
                continue
            if names & (core_names | admitted):
                raise RuntimeError("Optional distribution artifact name collides with release inventory")
            for name in sorted(names):
                with (release_dir / name).open("xb") as destination:
                    admitted.add(name)
                    with (incoming / name).open("rb") as source:
                        shutil.copyfileobj(source, destination)
            result[lane] = "admitted"
        if admitted:
            verified, names = _included_distributions(release_dir, context)
            if names != admitted or set(verified) != {lane for lane, status in result.items() if status == "admitted"}:
                raise RuntimeError("Staged optional distribution evidence changed during admission")
            members = tuple(release_dir / name for name in sorted((core_names | admitted) - {"SHA256SUMS"}))
            with NamedTemporaryFile("w", encoding="ascii", newline="\n", dir=release_dir, delete=False) as staged:
                temporary_sums = Path(staged.name)
                staged.write(_sha256sums_text(release_dir, members))
            temporary_sums.replace(release_dir / "SHA256SUMS")
    except BaseException:
        for name in admitted:
            (release_dir / name).unlink(missing_ok=True)
        raise
    finally:
        if temporary_sums is not None:
            temporary_sums.unlink(missing_ok=True)
    return result


def _requires_linux_dependency_proof(version: str) -> bool:
    # Numbered releases from 0.1.2 require this evidence. Retained Nightlies
    # and the first two Stable releases keep their original receipt contracts.
    return STABLE_VERSION_PATTERN.fullmatch(version) is not None and version not in {"0.1.0", "0.1.1"}


def _validate_package(root: Path, asset: str, platform: str, version: str,
                      materials: dict[str, str], metadata: dict) -> None:
    sbom = package_sbom(asset)
    _fields(metadata, {
        "schema": "emulebb.rust.package/2", "package": "emulebb-rust",
        "version": version, "sourceDirty": False, "asset": asset,
        "sha256": _sha256(root / asset), "sbom": sbom,
        "sbomSha256": _sha256(root / sbom),
    }, asset)
    _same(_material_commits(metadata.get("source")), materials, f"{asset} source")
    _fields(_read(root / sbom), {"spdxVersion": "SPDX-2.3"}, f"{asset} SBOM")
    if platform.endswith("-musl"):
        arch = "arm64" if platform == "linux-arm64-musl" else "amd64"
        _fields(metadata, {
            "target": ("aarch64" if arch == "arm64" else "x86_64") + "-unknown-linux-musl",
            "libc": "musl", "buildExecution": "native",
            "libraryTestExecution": "native", "testCompilation": "workspace",
            "testExecution": "workspace", "testProfile": "test",
        }, asset)
        audits = ("elfAudit", "initializerElfAudit") if _requires_linux_dependency_proof(version) else ("elfAudit",)
        for field in audits:
            audit = metadata.get(field)
            if not isinstance(audit, str):
                raise RuntimeError(f"{asset} requires {field}")
            validate_elf_audit(audit, libc="musl", architecture=arch)


def _packages(root: Path, context: CandidateContext) -> dict[str, dict]:
    packages = {}
    for platform, assets in package_layout(context).items():
        for asset in assets:
            metadata = _read(root / (asset + ".manifest.json"))
            _hosted(metadata, context, asset)
            _validate_package(root, asset, platform, context.version, context.materials, metadata)
            packages[asset] = metadata
    return packages


def _partial(value: object, payload_size: int, label: str) -> dict:
    snapshot = _object(value, label)
    _fields(snapshot, {"state": "stopped", "intent": "stopped"}, label)
    total = _positive(snapshot.get("partsTotal"), f"{label} part count")
    indices = snapshot.get("verifiedPartIndices")
    if (not isinstance(indices, list) or not 0 < len(indices) < total
            or any(type(index) is not int or not 0 <= index < total for index in indices)
            or len(set(indices)) != len(indices)):
        raise RuntimeError(f"{label} requires unique, in-bounds verified part indices")
    verified = _positive(snapshot.get("verifiedBytes"), f"{label} verified bytes")
    if verified >= payload_size:
        raise RuntimeError(f"{label} must prove verified data before completion")
    return snapshot


def _transfer(value: object, label: str) -> None:
    transfer = _object(value, label)
    _fields(transfer, {
        "retainedCompletedJob": True, "sourceDiscovery": "ed2k-link-direct-source",
        "publicDiscoveryDisabled": True, "gracefulShutdowns": 3,
    }, label)
    job_id = transfer.get("jobId")
    if (not isinstance(job_id, str) or re.fullmatch(r"[1-9][0-9]{0,18}", job_id) is None
            or int(job_id) > 9223372036854775807):
        raise RuntimeError(f"{label} has an invalid durable download identity")
    _fields(_object(transfer.get("snapshotCounts"), f"{label} snapshot counts"),
            {"unfinished": 0, "completed": 1}, label)
    payload = _object(transfer.get("payload"), f"{label} payload")
    size = _positive(payload.get("sizeBytes"), f"{label} payload size")
    if (not isinstance(payload.get("name"), str) or not payload["name"]
            or not isinstance(payload.get("sha256"), str)
            or HASH.fullmatch(payload["sha256"]) is None):
        raise RuntimeError(f"{label} has an invalid payload identity")
    shared = _object(transfer.get("sharedFile"), f"{label} shared file")
    _fields(shared, {"displayName": payload["name"], "sizeBytes": size}, label)
    shared_hash = shared.get("hash")
    if not isinstance(shared_hash, str) or re.fullmatch(r"[0-9a-f]{32}", shared_hash) is None:
        raise RuntimeError(f"{label} has an invalid eD2k identity")
    delivery = _object(transfer.get("delivery"), f"{label} delivery")
    _fields(delivery, {
        "id": job_id, "hash": shared_hash, "state": "completed", "completedBytes": size,
        "sharedFileRegistered": True, "deliveredPathWithinIncoming": True, "deliveredSha256": payload["sha256"],
    }, label)
    if delivery.get("deliveryOwnership") not in ("owned", "unowned"):
        raise RuntimeError(f"{label} lacks a durable delivery ownership result")
    restart = _object(transfer.get("partialRestart"), f"{label} restart")
    _fields(restart, {"sameProfile": True, "sameBinary": True, "startRequested": True,
                      "downloadLimitRestored": True}, label)
    before = _partial(restart.get("before"), size, f"{label} before restart")
    after = _partial(restart.get("after"), size, f"{label} after restart")
    if (before["partsTotal"] != after["partsTotal"]
            or not set(before["verifiedPartIndices"]).issubset(after["verifiedPartIndices"])
            or after["verifiedBytes"] < before["verifiedBytes"]):
        raise RuntimeError(f"{label} lost verified data across its same-profile restart")


def _smoke_results(report: dict, name: str, platform: str, assets: tuple[str, ...],
                   source: dict[str, str]) -> list[dict]:
    _fields(report, {
        "schema": "emulebb.rust.package-smoke/3", "status": "passed",
        "sourceSha": source["emulebbRust"], "harnessSha": source["emulebbBuildTests"],
        "runtimeExecution": "native", "platform": platform,
    }, name)
    results = report.get("results")
    if (not isinstance(results, list) or len(results) != len(assets)
            or any(not isinstance(item, dict) or not isinstance(item.get("asset"), str) for item in results)
            or sorted(item["asset"] for item in results) != sorted(assets)):
        raise RuntimeError(f"{name} must cover exactly its expected assets")
    return results


def _validate_smoke_result(root: Path, result: dict, name: str, platform: str,
                           version: str, source_sha: str, metadata: dict) -> None:
    asset = result["asset"]
    app_platform = "arm64" if "arm64" in platform else "x64"
    if platform == "windows-x86":
        app_platform = "x86"
    _fields(result, {
        "status": "passed", "assetSha256": metadata["sha256"],
        "packageManifestSha256": _sha256(root / (asset + ".manifest.json")),
        "sbomSha256": metadata["sbomSha256"], "sourceSha": source_sha,
        "appVersion": version, "appBuild": "release",
        "appPlatform": app_platform,
        "restStatus": True, "gracefulShutdown": True, "profile": "fresh-local-only",
    }, f"{name} {asset}")
    _positive(result.get("webuiAssets"), f"{name} WebUI asset count")
    if not _object(result.get("webuiPanelBackends"), f"{name} panel backends"):
        raise RuntimeError(f"{name} requires WebUI backend proof")
    if platform == "windows-x64":
        _fields(result, {"renderedWebui": True}, name)
    _transfer(result.get("localDownload"), f"{name} {asset}")


def _stable_desktop_runtime(report: dict, result: dict, platform: str, name: str, *, universal: bool = False) -> None:
    """Bind final desktop evidence to the native OS and every shipped executable slice."""
    imports = result.get("runtimeImports")
    if platform.startswith("windows-"):
        machine = {"windows-x86": 0x014C, "windows-x64": 0x8664, "windows-arm64": 0xAA64}[platform]
        host = _object(report.get("windowsHost"), f"{name} Windows host")
        _fields(host, {"nativeMachine": machine}, f"{name} Windows host")
        _positive(host.get("build"), f"{name} Windows build")
        if (not isinstance(imports, list) or not imports
                or any(not isinstance(dll, str) or not re.fullmatch(r"[a-z0-9_.-]+\.dll", dll) for dll in imports)
                or sorted(set(imports)) != imports):
            raise RuntimeError(f"{name} requires the Windows runtime imports")
        transfer = _object(result.get("localDownload"), f"{name} shared root transfer")
        units = _positive(transfer.get("sourceRootUtf16Units"), f"{name} shared root length")
        if units <= 260:
            raise RuntimeError(f"{name} requires a shared root longer than 260 UTF-16 code units")
    elif platform.startswith("macos-"):
        cpu = {"macos-x64": "x86_64", "macos-arm64": "arm64"}[platform]
        slices = ["arm64", "x86_64"] if universal else [cpu]
        _fields(result, {"installedApp": True, "executedSlice": cpu, "machOSlices": slices}, f"{name} installed app")
        version = result.get("macOSVersion")
        if not isinstance(version, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", version):
            raise RuntimeError(f"{name} requires the macOS version")
        if not isinstance(imports, dict) or set(imports) != set(slices):
            raise RuntimeError(f"{name} requires the runtime imports of every Mach-O slice")
        for arch, libraries in imports.items():
            if (not isinstance(libraries, list) or not libraries
                    or any(not isinstance(path, str) or ".." in PurePosixPath(path).parts
                           or not path.startswith(("/usr/lib/", "/System/Library/")) for path in libraries)
                    or sorted(set(libraries)) != libraries):
                raise RuntimeError(f"{name} requires macOS system libraries for {arch}")


_DEB_IMAGES = {
    "debian": "debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0",
    "ubuntu": "ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b",
}


def _stable_linux_runtime(result: dict, metadata: dict, platform: str, name: str, *, version: str) -> None:
    """Check the shipped launcher and both native package installations independently of the producer."""
    x64 = platform == "linux-x64"
    if result["asset"].endswith(".AppImage"):
        label = f"{name} AppImage"
        _fields(result, {"appImageEntryPoint": "AppRun"}, label)
        elf = _object(result.get("daemonElf"), label)
        _fields(elf, {
            "elfBits": 64, "elfMachine": 62 if x64 else 183,
            "interpreter": "/lib64/ld-linux-x86-64.so.2" if x64 else "/lib/ld-linux-aarch64.so.1",
        }, label)
        libraries = elf.get("dynamicLibraries")
        if (not isinstance(libraries, list) or "libc.so.6" not in libraries
                or any(not isinstance(lib, str) or not re.fullmatch(r"[A-Za-z0-9_.+-]+", lib) for lib in libraries)):
            raise RuntimeError(f"{label} requires GNU libc and library names without paths")
        return
    if not result["asset"].endswith(".deb"):
        raise RuntimeError(f"{name} has an unknown GNU Linux package")
    guests = _object(result.get("installedDeb"), f"{name} DEB installations")
    if guests.keys() != _DEB_IMAGES.keys():
        raise RuntimeError(f"{name} requires both Debian and Ubuntu DEB installations")
    dependencies = metadata.get("runtimeDependencies")
    if not isinstance(dependencies, str) or not dependencies.strip() or dependencies.splitlines() != [dependencies]:
        raise RuntimeError(f"{name} requires the DEB Depends field")
    require_ca = _requires_linux_dependency_proof(version)
    if require_ca and not _has_deb_ca_dependency(dependencies):
        raise RuntimeError(f"{name} requires ca-certificates in DEB Depends")
    identity = {key: result[key] for key in (
        "asset", "assetSha256", "packageManifestSha256", "sbomSha256", "sourceSha", "status", "appVersion",
        "appBuild", "appPlatform", "appChannel", "appSourceRevision", "profile", "restStatus", "gracefulShutdown",
    )}
    for distro, image in _DEB_IMAGES.items():
        label = f"{name} {distro} installed DEB"
        guest = _object(guests[distro], label)
        _fields(guest, {"image": image}, label)
        child = _object(guest.get("result"), label)
        _fields(child, {**identity, "packageManager": "apt-get", "unauthenticatedStatus": 401,
                        "uninstallPreservedProfiles": 1}, label)
        _positive(child.get("webuiAssets"), f"{label} WebUI assets")
        audit = _object(child.get("installedPackageAudit"), label)
        _fields(audit, {
            "distribution": distro, "cpu": "x86_64" if x64 else "aarch64",
            "packageArchitecture": "amd64" if x64 else "arm64", "runtimeDependencies": dependencies,
        }, label)
        _positive(audit.get("installedFileCount"), f"{label} installed file count")
        if require_ca:
            _positive(audit.get("trustedCACertificates"), f"{label} trusted CA certificates")
        for key in ("distributionVersion", "kernel"):
            if not isinstance(audit.get(key), str) or not audit[key].strip():
                raise RuntimeError(f"{label} requires {key}")


def _package_smoke(root: Path, context: CandidateContext, packages: dict[str, dict]) -> list[dict]:
    evidence = []
    for platform, assets in package_layout(context).items():
        name = f"{context.stem}-package-smoke-{platform}.json"
        report = _read(root / name)
        attempt = _hosted(report, context, name)
        for result in _smoke_results(report, name, platform, assets, context.source):
            asset = result["asset"]
            metadata = packages[asset]
            if _counter(metadata["workflow"]["runAttempt"], asset) > attempt:
                raise RuntimeError(f"{name} precedes its tested package")
            _validate_smoke_result(root, result, name, platform, context.version,
                                   context.source["emulebbRust"], metadata)
            if context.channel == "stable":
                _fields(result, {"appChannel": context.channel, "appSourceRevision": context.source["emulebbRust"]},
                        f"{name} runtime channel and source revision")
                _stable_desktop_runtime(report, result, platform, name)
                if platform in {"linux-x64", "linux-arm64"}:
                    _stable_linux_runtime(result, metadata, platform, name, version=context.version)
        evidence.append({"platform": platform, "report": name, "sha256": _sha256(root / name),
                         "assets": sorted(assets), "workflow": report["workflow"]})
    return evidence


def verify_local_windows_package(root: Path, smoke: Path, *, version: str,
                                 source: dict[str, str], channel: str) -> dict[str, str]:
    """Validate local Windows package bytes and runtime evidence against independent pins."""
    result, = verify_local_native_packages(root, smoke, platform="windows-x64", version=version,
                                           source=source, channel=channel)
    return result


def _verify_parallel_package_lifecycle(result: dict, label: str) -> None:
    """Require the documented overlapping workload as well as the direct transfer."""
    parallel = _object(result.get("parallelDownloads"), label)
    _fields(parallel, {
        "status": "passed", "jobs": 16, "sourcePeers": 16, "payloadBytesEach": 4 * 1024**2,
        "snapshotCounts": {"completed": 17, "unfinished": 0},
        "auxiliarySourceExitCodes": [0] * 15,
    }, label)
    peak = _object(parallel.get("sampledPeaks"), label).get("chargedActive")
    samples = parallel.get("resourceSamples")
    if type(peak) is not int or peak < 2 or type(samples) is not int or samples < 17:
        raise RuntimeError(f"{label} did not observe concurrent downloads")
    _fields(_object(parallel.get("qualificationScope"), label), {"realPayload": True}, label)
    deliveries = parallel.get("deliveries")
    if not isinstance(deliveries, list) or len(deliveries) != 16:
        raise RuntimeError(f"{label} must verify all sixteen delivered payloads")

    job_ids = {result["localDownload"]["jobId"]}
    file_hashes: set[str] = set()
    for row in deliveries:
        delivery = _object(row, label)
        _fields(delivery, {
            "state": "completed", "completedBytes": 4 * 1024**2, "deliveredPathWithinIncoming": True,
            "sharedFileRegistered": True,
        }, label)
        job = delivery.get("id")
        file_hash = delivery.get("hash")
        digest = delivery.get("deliveredSha256")
        if (not isinstance(job, str) or re.fullmatch(r"[1-9][0-9]{0,18}", job) is None or job in job_ids
                or not isinstance(file_hash, str) or re.fullmatch(r"[a-f0-9]{32}", file_hash) is None
                or file_hash in file_hashes or not isinstance(digest, str) or HASH.fullmatch(digest) is None):
            raise RuntimeError(f"{label} requires distinct jobs with verified eD2K and SHA-256 hashes")
        job_ids.add(job)
        file_hashes.add(file_hash)


def verify_windows_x86_package(root: Path, smoke: Path, *, version: str, source: dict[str, str],
                               channel: str, package_sha256: str, manifest_sha256: str,
                               smoke_sha256: str, workflow: dict[str, str] | None = None) -> dict:
    """Check an exact x86 package with an independently retained Windows 10 client smoke.

    ``workflow`` selects the exact hosted package producer when supplied. The
    separate guest receipt always represents local execution and is pinned by
    its own digest. This verification does not add a platform to a candidate.
    """
    if (not isinstance(version, str) or not _is_release_version(version)
            or not isinstance(source, dict) or set(source) != SOURCE_NAMES
            or any(not isinstance(value, str) or SHA.fullmatch(value) is None for value in source.values())
            or not isinstance(channel, str) or channel not in {"beta", "candidate", "nightly", "stable"}
            or (channel == "stable" and STABLE_VERSION_PATTERN.fullmatch(version) is None)
            or any(not isinstance(value, str) or HASH.fullmatch(value) is None
                   for value in (package_sha256, manifest_sha256, smoke_sha256))):
        raise RuntimeError("Windows x86 verification requires exact version, channel, source and SHA-256 pins")

    platform = "windows-x86"
    asset = f"emulebb-rust-v{version}-{platform}.zip"
    package = _local_native_file(root / asset)
    _local_native_file(root / package_sbom(asset))
    manifest = _local_native_file(root / (asset + ".manifest.json"))
    metadata = _read(manifest, expected_sha256=manifest_sha256)
    _fields(metadata, {"sha256": package_sha256, "target": "i686-pc-windows-msvc"}, asset)
    if workflow is None:
        _fields(metadata, {"origin": "local-development", "workflow": None}, asset)
    else:
        if not isinstance(workflow, dict):
            raise RuntimeError("Hosted Windows x86 verification requires an exact package producer workflow")
        context = CandidateContext(version, channel, source, workflow).checked()
        _hosted(metadata, context, asset)
        _same(metadata["workflow"], workflow, f"{asset} producer workflow")
    materials = {name: value for name, value in source.items() if name != "emulebbBuildTests"}
    _validate_package(root, asset, platform, version, materials, metadata)
    try:
        _assert_emulebb_rust_package_contents(package, "x86", announce=False)
    except (OSError, BadZipFile) as error:
        raise RuntimeError("Windows x86 verification requires a valid package ZIP") from error

    report = _read(_local_native_file(smoke), expected_sha256=smoke_sha256)
    _fields(report, {"origin": "local-development", "workflow": None}, smoke.name)
    result, = _smoke_results(report, smoke.name, platform, (asset,), source)
    _fields(result, {"appChannel": channel, "appSourceRevision": source["emulebbRust"]}, smoke.name)
    host = _object(report.get("windowsHost"), f"{smoke.name} Windows host")
    expected_host = {"nativeMachine": 0x014C, "validatorProcessMachine": 0,
                     "majorVersion": 10, "minorVersion": 0, "productType": 1}
    build = host.get("build")
    if set(host) != expected_host.keys() | {"build"} or type(build) is not int or not 10240 <= build < 22000:
        raise RuntimeError("Windows x86 proof requires a native Windows 10 client build")
    _fields(host, expected_host, "Native Windows 10 x86 client")
    _validate_smoke_result(root, result, smoke.name, platform, version, source["emulebbRust"], metadata)
    if channel == "stable":
        _stable_desktop_runtime(report, result, platform, smoke.name)
    _verify_parallel_package_lifecycle(result, "Windows x86 parallel lifecycle")
    return {
        "asset": asset, "sha256": package_sha256, "packageManifestSha256": manifest_sha256,
        "sbomSha256": metadata["sbomSha256"], "smokeSha256": smoke_sha256,
        "version": version, "channel": channel, "sourceSha": source["emulebbRust"],
        "harnessSha": source["emulebbBuildTests"], "origin": metadata["origin"], "workflow": metadata["workflow"],
        "runtimeOrigin": report["origin"], "runtimeExecution": report["runtimeExecution"], "windowsHost": host,
    }


def _windows_x86_payload_proof(root: Path, context: CandidateContext) -> dict:
    producer = context.release_validator_build_sha
    if context.channel not in {"nightly", "stable"} or context.platform_profile != "full" or producer is None:
        raise RuntimeError("Windows x86 distribution requires a full Nightly or Stable release and the exact validator Builder pin")
    asset = f"{context.stem}-windows-x86.zip"
    smoke = _regular_artifact(root, _distribution_smoke_name(context, _WINDOWS_X86_LANE, "x86"))
    manifest = _regular_artifact(root, asset + ".manifest.json")
    metadata = _read(manifest)
    _hosted(metadata, context, "Windows x86 package producer")
    # The optional x86 build uses the release validator Builder revision.
    source = {**context.source, "emulebbBuild": producer}
    return verify_windows_x86_package(
        root, smoke, version=context.version, source=source, channel=context.channel,
        package_sha256=_sha256(_regular_artifact(root, asset)), manifest_sha256=_sha256(manifest),
        smoke_sha256=_sha256(smoke), workflow=metadata["workflow"],
    )


def _windows_x86_distribution_evidence(root: Path, context: CandidateContext, data: dict,
                                       receipt: str, files: set[str], *,
                                       base_manifest_sha256: str | None) -> tuple[dict, set[str]]:
    digest = data.get("baseCandidateManifestSha256")
    if (not isinstance(digest, str) or HASH.fullmatch(digest) is None or
            base_manifest_sha256 is not None and digest != base_manifest_sha256):
        raise RuntimeError("Windows x86 distribution does not match the exact base candidate")
    _fields(data, {
        "schema": OPTIONAL_DISTRIBUTION_SCHEMA, "lane": _WINDOWS_X86_LANE, "version": context.version,
        "sourceSha": context.source["emulebbRust"], "harnessSha": context.source["emulebbBuildTests"],
    }, "Windows x86 distribution")
    proof = _windows_x86_payload_proof(root, context)
    expected = {
        "status": "passed", "inputDigest": proof["sha256"], "assetSha256": proof["sha256"],
        "checks": list(_WINDOWS_X86_CHECKS), "runtimeExecution": "native",
    }
    _same(data.get("platforms"), {"x86": expected}, "Windows x86 native platform proof")
    records = [_record(_regular_artifact(root, name)) for name in sorted(files)]
    _same(data.get("artifacts"), records, "Windows x86 distribution artifact inventory")
    return {"receipt": receipt, "artifacts": records}, files | {receipt}


def write_qualified_windows_x86(destination: Path, core: Path, package: Path, smoke: Path, *,
                                version: str, source: str, digest: str, workflow: dict[str, str],
                                validator_build_sha: str, channel: str = "nightly") -> Path:
    """Stage same-run hosted Windows x86 bytes with the independently executed guest proof."""
    base, _ = _base_distribution_context(core, version, source, digest, workflow, channel=channel)
    context = replace(base, release_validator_build_sha=validator_build_sha).checked()
    receipt, _, files = _distribution_files(context, _WINDOWS_X86_LANE)
    smoke_name = _distribution_smoke_name(context, _WINDOWS_X86_LANE, "x86")
    if destination.exists() or destination.is_symlink():
        raise RuntimeError("Windows x86 qualified output must be new")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent, prefix=".qualify-windows-x86-") as temporary:
        staged = Path(temporary) / "bundle"
        staged.mkdir()
        for name in files - {smoke_name}:
            shutil.copyfile(_regular_artifact(package, name), staged / name)
        shutil.copyfile(_local_native_file(smoke), staged / smoke_name)
        proof = _windows_x86_payload_proof(staged, context)
        (staged / receipt).write_text(json.dumps({
            "schema": OPTIONAL_DISTRIBUTION_SCHEMA, "lane": _WINDOWS_X86_LANE, "version": version,
            "sourceSha": source, "harnessSha": context.source["emulebbBuildTests"],
            "origin": "github-actions", "workflow": workflow, "baseCandidateManifestSha256": digest,
            "platforms": {"x86": {"status": "passed", "inputDigest": proof["sha256"], "assetSha256": proof["sha256"],
                                  "checks": list(_WINDOWS_X86_CHECKS), "runtimeExecution": "native"}},
            "artifacts": _records(staged, files),
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _inventory(staged, files | {receipt})
        staged.rename(destination)
    return destination / receipt


def _gnu_port_bundle(root: Path, context: CandidateContext, lane: str, files: set[str]) -> tuple[list[dict], dict]:
    cpu, target, proof_schema = GNU_PORTS[lane]
    producer = context.release_validator_build_sha
    if context.channel not in {"nightly", "stable"} or context.platform_profile != "full" or producer is None:
        raise RuntimeError("GNU ports require a full Nightly or Stable release and the exact validator Builder pin")
    platform = f"linux-{cpu}-gnu"
    asset = f"{context.stem}-{platform}.tar.zst"
    manifest = _regular_artifact(root, asset + ".manifest.json")
    metadata = _read(manifest)
    _hosted(metadata, context, asset)
    # An unrelated job rerun may advance assembly. The guest verifier must
    # still be from the package's own attempt of this exact workflow run.
    producer_workflow = metadata["workflow"]
    _fields(metadata, {"channel": context.channel, "platform": platform, "target": target, "libc": "gnu"}, asset)
    _validate_package(root, asset, platform, context.version, {**context.materials, "emulebbBuild": producer}, metadata)
    key = context.source
    proof_name = _distribution_smoke_name(context, lane, cpu)
    proof = _read(_regular_artifact(root, proof_name))
    _fields(proof, {
        "schema": proof_schema, "status": "passed", "workflow": producer_workflow,
        "target": cpu, "asset": asset, "sourceSha": key["emulebbRust"], "harnessSha": key["emulebbBuildTests"],
        "packageSha256": metadata["sha256"], "manifestSha256": _sha256(manifest),
        "sbomSha256": metadata["sbomSha256"], "publicationEligible": False,
    }, proof_name)
    digests = ["serialSha256", "guestArchiveSha256", "baseSha256"]
    if cpu in _STABLE_GNU_TARGETS:
        # WHY: The same guest runs on Builder diagnostics. Only a fresh Rust Stable
        # package and readback can authorize these additions to the sealed inventory.
        if (context.channel != "stable" or producer_workflow["repository"] != "emulebb/emulebb-rust"
                or producer_workflow["workflowSha"] != key["emulebbRust"]):
            raise RuntimeError(f"{lane} requires the exact Rust Stable workflow and source")
        _fields(metadata, {"buildExecution": "cross", "baseVersion": context.version}, asset)
        _fields(proof, {"version": context.version, "channel": context.channel,
                        "cargoLockSha256": metadata.get("cargoLockSha256")}, proof_name)
        digests.extend(("cargoLockSha256", "openApiSha256", "rootfsLockSha256"))
        if cpu != "armv7":
            digests.extend(("storageProofSha256", "storageSerialSha256", "firmwareSha256"))
    for name in digests:
        value = proof.get(name)
        if not isinstance(value, str) or HASH.fullmatch(value) is None:
            raise RuntimeError(f"{proof_name} requires a verified {name}")
    platforms = {cpu: {"status": "passed", "inputDigest": metadata["sha256"], "assetSha256": metadata["sha256"],
                       "checks": list(_GNU_CHECKS), "runtimeExecution": "native"}}
    return _records(root, files), platforms


def write_qualified_gnu_port(destination: Path, core: Path, package: Path, proof: Path, *, lane: str,
                             proof_sha256: str, version: str, source: str, digest: str,
                             workflow: dict[str, str], validator_build_sha: str, channel: str = "nightly") -> Path:
    """Stage an exact same-run GNU archive and its independent guest readback."""
    base, _ = _base_distribution_context(core, version, source, digest, workflow, channel=channel)
    context = replace(base, release_validator_build_sha=validator_build_sha).checked()
    receipt, _, files = _distribution_files(context, lane)
    cpu, _, _ = GNU_PORTS[lane]
    proof_name = _distribution_smoke_name(context, lane, cpu)
    if destination.exists() or destination.is_symlink():
        raise RuntimeError("GNU port qualified output must be new")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent, prefix=".qualify-gnu-port-") as temporary:
        staged = Path(temporary) / "bundle"
        staged.mkdir()
        for name in files - {proof_name}:
            shutil.copyfile(_regular_artifact(package, name), staged / name)
        shutil.copyfile(_local_native_file(proof), staged / proof_name)
        if _sha256(staged / proof_name) != proof_sha256:
            raise RuntimeError("GNU port readback differs from its verifier output digest")
        records, platforms = _gnu_port_bundle(staged, context, lane, files)
        (staged / receipt).write_text(json.dumps({
            "schema": OPTIONAL_DISTRIBUTION_SCHEMA, "lane": lane, "version": version,
            "sourceSha": source, "harnessSha": context.source["emulebbBuildTests"],
            "origin": "github-actions", "workflow": workflow, "baseCandidateManifestSha256": digest,
            "platforms": platforms, "artifacts": records,
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _inventory(staged, files | {receipt})
        staged.rename(destination)
    return destination / receipt


def verify_local_native_packages(root: Path, smoke: Path, *, platform: str, version: str,
                                 source: dict[str, str], channel: str) -> list[dict[str, str]]:
    """Validate the full native artifact group and lifecycle for one release platform."""
    if (not _is_release_version(version) or set(source) != SOURCE_NAMES
            or any(not isinstance(value, str) or SHA.fullmatch(value) is None for value in source.values())
            or channel not in {"beta", "candidate", "nightly", "stable"}):
        raise RuntimeError("Local native verification requires its exact release version, channel and source pins")
    assets = platform_package_layout(version).get(platform)
    if assets is None:
        raise RuntimeError("Local native verification requires a release package platform")

    def local_record(path: Path) -> dict:
        value = _read(_local_native_file(path))
        if value.get("origin") != "local-development" or "workflow" not in value or value["workflow"] is not None:
            raise RuntimeError(f"{path.name} requires explicit local-development provenance")
        return value

    report = local_record(smoke)
    materials = {name: value for name, value in source.items() if name != "emulebbBuildTests"}
    smoke_sha = _sha256(smoke)
    evidence = []
    for result in _smoke_results(report, smoke.name, platform, assets, source):
        asset = result["asset"]
        _local_native_file(root / asset)
        _local_native_file(root / package_sbom(asset))
        metadata = local_record(root / (asset + ".manifest.json"))
        _validate_package(root, asset, platform, version, materials, metadata)
        _fields(result, {"appChannel": channel, "appSourceRevision": source["emulebbRust"]}, smoke.name)
        _validate_smoke_result(root, result, smoke.name, platform, version, source["emulebbRust"], metadata)
        evidence.append({"asset": asset, "sha256": metadata["sha256"],
                         "packageManifestSha256": result["packageManifestSha256"],
                         "sbomSha256": metadata["sbomSha256"], "smokeSha256": smoke_sha})
    return evidence


def _local_native_file(path: Path) -> Path:
    if not path.is_file() or path.resolve() != path.absolute():
        raise RuntimeError(f"Local native verification requires a regular evidence file: {path.name}")
    return path


def _images(root: Path, archives: Path, context: CandidateContext,
            packages: dict[str, dict], archive_identity: ArchiveIdentity) -> dict:
    oci_builder_sha = context.require_oci_builder_sha()
    images = {}
    for variant in IMAGE_VARIANTS:
        prefix = image_prefix(context.version, variant)
        archive_name = f"{prefix}-multiarch.oci.tar"
        archive = archives / archive_name
        if archive.is_symlink() or not archive.is_file():
            raise RuntimeError(f"Candidate requires its exact OCI archive: {archive_name}")
        archive_hash = _sha256(archive)
        digest, identities = archive_identity(archive)
        if (not isinstance(digest, str) or DIGEST.fullmatch(digest) is None
                or set(identities) != {"linux/amd64", "linux/arm64"}):
            raise RuntimeError(f"{variant} requires a verified two-CPU OCI identity")
        for identity in identities.values():
            if (not isinstance(identity, dict) or set(identity) != {"manifestDigest", "configDigest"}
                    or any(not isinstance(value, str) or DIGEST.fullmatch(value) is None
                           for value in identity.values())):
                raise RuntimeError(f"{variant} has an invalid OCI CPU identity")
        if (root / f"{prefix}-multiarch.oci.digest").read_bytes() != (digest + "\n").encode("ascii"):
            raise RuntimeError(f"{variant} has a conflicting OCI digest sidecar")
        metadata_path = root / (archive_name + ".manifest.json")
        metadata = _read(metadata_path)
        build_attempt = _hosted(metadata, context, f"{variant} image build")
        common = {
            "version": context.version, "variant": variant,
            "image": f"ghcr.io/emulebb/emulebb-rust:{context.version}-{variant}",
            "sourceSha": context.source["emulebbRust"], "sourceDirty": False,
            "builderSha": oci_builder_sha, "archiveSha256": archive_hash,
            "ociManifestDigest": digest,
        }
        _fields(metadata, {"schema": "emulebb.rust.image/2", **common,
                          "archive": archive_name, "architectures": ["amd64", "arm64"]}, variant)
        recipe = metadata.get("dockerfileSha256")
        if not isinstance(recipe, str) or HASH.fullmatch(recipe) is None:
            raise RuntimeError(f"{variant} requires its source recipe hash")
        inputs = metadata.get("inputs")
        expected_assets = {image_package_name(context.version, arch, variant) for arch in ("amd64", "arm64")}
        if (not isinstance(inputs, list) or len(inputs) != 2
                or any(not isinstance(item, dict) for item in inputs)
                or {item.get("asset") for item in inputs} != expected_assets):
            raise RuntimeError(f"{variant} requires the two exact package inputs")
        for item in inputs:
            if _hosted(item, context, variant) > build_attempt:
                raise RuntimeError(f"{variant} image predates a package input")
            _same(_material_commits(item.get("source")), context.materials, f"{variant} materials")
            native = packages[item["asset"]]
            _fields(item, {key: native[key] for key in ("sha256", "sbom", "sbomSha256")}, variant)
            if not isinstance(item.get("manifestSha256"), str) or HASH.fullmatch(item["manifestSha256"]) is None:
                raise RuntimeError(f"{variant} requires each input manifest identity")
            # A later attempt may regenerate only package metadata; shared
            # source, payload and SBOM bytes still identify the image input.
        summary_name = f"{prefix}-image-security.json"
        summary = _read(root / summary_name)
        assembly_attempt = _hosted(summary, context, summary_name)
        proof_common = {**common, "validatorSha": oci_builder_sha,
                        "harnessSha": context.source["emulebbBuildTests"]}
        _fields(summary, {"schema": "emulebb.rust.image-security-set/1", "status": "passed",
                          "archive": archive_name, **proof_common}, summary_name)
        _same(summary.get("inputs"), inputs, f"{variant} summary inputs")
        proofs = []
        for arch in ("amd64", "arm64"):
            cpu_prefix = f"{prefix}-image-{arch}"
            members = {cpu_prefix + suffix for suffix in PROOF_SUFFIXES}
            sums = cpu_prefix + "-security-SHA256SUMS"
            _sums(root, sums, members - {sums})
            report_path = root / (cpu_prefix + "-security.json")
            report = _read(report_path)
            proof_attempt = _hosted(report, context, report_path.name)
            if not build_attempt <= proof_attempt <= assembly_attempt:
                raise RuntimeError(f"{variant}/{arch} has impossible producer ordering")
            _fields(report, {"schema": "emulebb.rust.image-security/2", "status": "passed",
                             **proof_common, "dockerfileSha256": recipe,
                             "imageManifestSha256": _sha256(metadata_path),
                             "scannerImage": TRIVY_IMAGE}, report_path.name)
            _same(report.get("inputs"), inputs, f"{variant}/{arch} inputs")
            _same(report.get("producerWorkflow"), metadata["workflow"], f"{variant}/{arch} producer")
            platforms = report.get("platforms")
            identity = identities[f"linux/{arch}"]
            if not isinstance(platforms, list) or len(platforms) != 1:
                raise RuntimeError(f"{variant}/{arch} requires exactly one native result")
            cpu = _object(platforms[0], report_path.name)
            _fields(cpu, {"platform": f"linux/{arch}", "status": "passed", "runtimeExecution": "native",
                          "imageManifestDigest": identity["manifestDigest"],
                          "imageConfigDigest": identity["configDigest"]}, report_path.name)
            files = {"smoke": cpu_prefix + "-smoke.json", "sbom": cpu_prefix + ".sbom.spdx.json",
                     "vulnerabilities": cpu_prefix + ".vulnerabilities.txt"}
            for key, name in files.items():
                _fields(report if key == "smoke" else cpu,
                        {key: name, key + "Sha256": _sha256(root / name)}, report_path.name)
            smoke = verified_smoke_platforms(_read(root / files["smoke"]), manifest=metadata,
                                             architectures=(arch,),
                                             expected_channel="stable" if context.channel == "stable" else None)[f"linux/{arch}"]
            _fields(smoke, {"imageManifestDigest": identity["manifestDigest"],
                            "imageConfigDigest": identity["configDigest"]}, f"{variant}/{arch} smoke")
            _verify_spdx_architecture(root / files["sbom"], arch, variant)
            if "Version: 0.75.0" not in (root / (cpu_prefix + "-scanner.txt")).read_text(encoding="utf-8"):
                raise RuntimeError(f"{variant}/{arch} requires the pinned scanner version")
            proofs.append({"platform": f"linux/{arch}", "report": report_path.name,
                           "sha256": _sha256(report_path), "workflow": report["workflow"], **identity})
        _same(summary.get("nativeEvidence"), proofs, f"{variant} native evidence")
        names = image_public_names(context, variant)
        sums_name = f"{prefix}-image-security-SHA256SUMS"
        _same(summary.get("artifacts"), _records(root, names - {summary_name, sums_name}),
              f"{variant} public image inventory")
        _sums(root, sums_name, names - {sums_name})
        images[variant] = {"archive": archive_name, "archiveSha256": archive_hash,
                           "ociManifestDigest": digest, "platforms": identities}
    return images


def admit_native_bsd(release_dir: Path, downloads: Path, context: CandidateContext, base_sha256: str) -> None:
    from .bsd_candidate import admit_native_bsd as admit

    admit(release_dir, downloads, context, base_sha256)


def candidate_manifest(*, release_dir: Path, archives_dir: Path, context: CandidateContext,
                       archive_identity: ArchiveIdentity, sealed: dict | None = None,
                       indexed: bool = False) -> dict:
    """Validate all public evidence and actual OCI bytes against caller identities."""
    from .bsd_candidate import verify_native_bsd

    context.checked(require_stable_apk=True)
    _checked_reader(context)
    optional, optional_names = _included_distributions(release_dir, context)
    native_bsd, bsd_names = verify_native_bsd(release_dir, context)
    manifest = candidate_path(release_dir, context)
    names = public_names(context, sealed=sealed) | optional_names | bsd_names
    indexed = indexed or (sealed is not None and "packageIndex" in sealed)
    index = package_index_name(context.version)
    if indexed:
        names.add(index)
    inventory = names | ({manifest.name} if sealed is not None else set())
    _inventory(release_dir, inventory)
    _check_release_inventory_limits(release_dir, inventory, unsealed=sealed is None)
    packages = _packages(release_dir, context)
    smoke = _package_smoke(release_dir, context, packages)
    images = _images(release_dir, archives_dir, context, packages, archive_identity)
    _sums(release_dir, "SHA256SUMS", names - {"SHA256SUMS"})
    result = {"formatVersion": CANDIDATE_FORMAT_VERSION, "releaseVersion": context.version, "channel": context.channel,
            "platformProfile": context.platform_profile,
            "source": context.source, "workflow": context.workflow,
            "packageSmoke": smoke, "images": images, "artifacts": _records(release_dir, names)}
    if context.channel in {"nightly", "stable"}:
        result["androidNativePackages"] = _android_packages(release_dir, context)
    if context.channel == "stable":
        from .native_nas_candidate import verify_native_nas
        from .portable_upgrade_candidate import verify_portable_upgrades
        result["nativeNasPackages"] = verify_native_nas(release_dir, context)
        result["portableProfileUpgrades"] = verify_portable_upgrades(release_dir, context)
    if optional:
        result["optionalDistributions"] = optional
    if native_bsd:
        result["nativeBsdPackages"] = native_bsd
    result.update(_authority_record(context))
    if context.apk_sources is not None:
        from .android_apk_candidate import verify_apk
        result["androidApk"] = verify_apk(release_dir, context)
    if indexed:
        result["packageIndex"] = index
        _check_package_index(release_dir, result, manifest.name)
    return result


def write_candidate(*, release_dir: Path, archives_dir: Path, context: CandidateContext,
                    archive_identity: ArchiveIdentity, indexed: bool = False) -> Path:
    """Seal verified inputs, including a changelog for each new Nightly.

    Callers opting into the package index must stage it and include it in SHA256SUMS.
    """
    data = candidate_manifest(release_dir=release_dir, archives_dir=archives_dir, context=context,
                              archive_identity=archive_identity, indexed=indexed)
    output = candidate_path(release_dir, context)
    content = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if len(content.encode("utf-8")) >= GITHUB_RELEASE_ASSET_SIZE_LIMIT:
        raise RuntimeError("GitHub release candidate manifest must be smaller than 2 GiB")
    with output.open("x", encoding="utf-8", newline="\n") as destination:
        destination.write(content)
    return output


def _original_context(saved: dict, context: CandidateContext) -> CandidateContext:
    context.checked(require_stable_apk=True)
    _checked_reader(context)
    _fields(saved, {"formatVersion": CANDIDATE_FORMAT_VERSION, "releaseVersion": context.version,
                    "channel": context.channel, "platformProfile": context.platform_profile}, "Saved candidate")
    _same(saved.get("source"), context.source, "Saved candidate source")
    _same(saved.get("ociBuilder"), context.require_oci_builder_sha(), "Saved candidate ociBuilder")
    for key in ("releaseValidatorBuild", "apkSources", "apkSignerSha256", "apkVersionCode"):
        _same(saved.get(key), _authority_record(context).get(key), "Saved candidate " + key)
    workflow = _object(saved.get("workflow"), "Saved candidate workflow")
    _hosted({"origin": "github-actions", "workflow": workflow}, context, "Saved candidate")
    return replace(context, workflow=workflow)


def verify_candidate(*, release_dir: Path, archives_dir: Path, context: CandidateContext,
                     archive_identity: ArchiveIdentity) -> dict:
    """Recheck bytes against the original assembly attempt, including partial reruns."""
    context.checked()
    path = candidate_path(release_dir, context)
    if release_dir.is_symlink() or path.is_symlink() or not path.is_file():
        raise RuntimeError("Candidate inventory must contain exactly the allowed flat public files")
    saved = _read(path)
    original = _original_context(saved, context)
    expected = candidate_manifest(release_dir=release_dir, archives_dir=archives_dir, context=original,
                                  archive_identity=archive_identity, sealed=saved)
    _same(saved, expected, "Saved candidate")
    return saved


def verify_public_candidate(*, release_dir: Path, context: CandidateContext,
                            verified_candidate_sha256: str) -> dict:
    """Verify native publication without copying OCI archives from the image publisher.

    The expected candidate SHA must come from the image publisher's full
    verification, never from an adjacent downloaded file.
    """
    from .bsd_candidate import verify_native_bsd

    if not isinstance(verified_candidate_sha256, str) or HASH.fullmatch(verified_candidate_sha256) is None:
        raise RuntimeError("Public verification requires the image publisher's candidate SHA-256")
    context.checked()
    path = candidate_path(release_dir, context)
    if path.is_symlink() or not path.is_file() or _sha256(path) != verified_candidate_sha256:
        raise RuntimeError("Public candidate differs from the image publisher's verified candidate")
    saved = _read(path)
    original = _original_context(saved, context)
    optional, optional_names = _included_distributions(release_dir, original)
    _same(saved.get("optionalDistributions", {}), optional, "Public optional distributions")
    if original.channel == "stable":
        from .native_nas_candidate import verify_native_nas
        from .portable_upgrade_candidate import verify_portable_upgrades
        _same(saved.get("nativeNasPackages"), verify_native_nas(release_dir, original), "Native NAS packages")
        _same(saved.get("portableProfileUpgrades"), verify_portable_upgrades(release_dir, original), "Portable upgrades")
    native_bsd, bsd_names = verify_native_bsd(release_dir, original, required=original.channel == "stable")
    if native_bsd:
        _same(saved.get("nativeBsdPackages"), native_bsd, "Public native BSD packages")
    names = public_names(original, sealed=saved) | optional_names | bsd_names
    if "packageIndex" in saved:
        names.add(package_index_name(original.version))
    _inventory(release_dir, names | {path.name})
    _check_release_inventory_limits(release_dir, names | {path.name}, unsealed=False)
    _same(saved.get("artifacts"), _records(release_dir, names), "Public candidate artifact bytes")
    _sums(release_dir, "SHA256SUMS", names - {"SHA256SUMS"})
    if "packageIndex" in saved:
        _check_package_index(release_dir, saved, path.name)
    return saved
