"""Source-bound Android application production and external signing."""
from __future__ import annotations

import json
from collections.abc import Callable
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import time
from uuid import uuid4

from . import android_maven_preflight, release
from .android_maven_preflight import MAVEN_CENTRAL, MAVEN_MIRROR
from .android_inputs import tool_inputs
from .android_package import identity
from .android_apk_notices import (audit_packaged_notices, notice_inventory, spdx_components,
                                 stage_runtime_notices, stage_source_notices)
from .android_apk_variants import apk_record, assemble_variants, strip_jni as strip_jni, verify_variants
from .android_toolchain import APK_TOOLCHAIN_IMAGE, APK_X86_TOOLCHAIN_IMAGE
from .android_toolchain import prepare_apk_toolchain as prepare_toolchain
from .android_validation import (
    ARMV7_ABI, ARMV7_RUST_TARGET, ELF_TARGETS, MIN_API, NDK_LLVM_PATH, TARGETS, X86_ABI, X86_RUST_TARGET,
    AndroidSourcePaths,
    _linux_ndk_root, _runtime_dependencies, audit_android_elf, compiler_environment,
)
from .linux_containers import LinuxDocker, _builder_user, run_owned_container
from .workstreams import _safe_path

APPLICATION_ID = "org.emulebb.android"
APK_PACKAGE_SCHEMA = "emulebb.android.apk-package/2"
MIN_SDK = 31
UNIVERSAL_API28_ABIS = (*TARGETS, ARMV7_ABI)
TARGET_SDK = 37
SIGNING_ENV = ("EMULEBB_ANDROID_KEYSTORE", "EMULEBB_ANDROID_KEY_ALIAS",
               "EMULEBB_ANDROID_KEYSTORE_PASSWORD", "EMULEBB_ANDROID_KEY_PASSWORD")
MAVEN_MIRROR_INIT = Path(__file__).resolve().parent / "release_assets/android/maven-central-mirror.init.gradle"
MAVEN_REPOSITORIES = {MAVEN_CENTRAL, MAVEN_MIRROR, "dl.google.com", "plugins.gradle.org"}
TRANSIENT_MAVEN_STATUS = {"429", "502", "503", "504"}
GRADLE_HTTP_FAILURE = re.compile(
    r"^[\t >]*Could not (?:GET|HEAD) 'https://([^/\s']+)/[^'\r\n]+'\.[\t ]*\n"
    r"[\t >]*Received status code ([0-9]{3}) from server:",
    re.MULTILINE,
)
GRADLE_BUILD_FAILURE = re.compile(
    r"^e: |\bCompilation error\b|\bDependency verification failed\b|\bchecksum mismatch\b|\bSigning failed\b",
    re.MULTILINE | re.IGNORECASE,
)


def _transient_maven_failures(log: Path) -> list[tuple[str, str]]:
    try:
        output = log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    failures = GRADLE_HTTP_FAILURE.findall(output)
    if GRADLE_BUILD_FAILURE.search(output) or any(
        host not in MAVEN_REPOSITORIES or status not in TRANSIENT_MAVEN_STATUS for host, status in failures
    ):
        return []
    return failures


def run_verified_gradle(log_root: Path, stage: str, run: Callable[[str, bool], object], *,
                        use_mirror: bool, allow_mirror: bool = True) -> bool:
    """Retry verified Gradle repository failures and remember the selected Central endpoint."""
    backoffs = iter((15, 45))
    attempt = 1
    while True:
        label = stage if attempt == 1 else f"{stage}-attempt-{attempt}"
        try:
            run(label, use_mirror)
        except (RuntimeError, subprocess.CalledProcessError) as exc:
            failure = exc if isinstance(exc, subprocess.CalledProcessError) else exc.__cause__
            if not isinstance(failure, subprocess.CalledProcessError):
                raise
            failures = _transient_maven_failures(log_root / f"{label}.log")
            if not failures:
                raise
            # WHY: Gradle disables a rate-limited repository for this invocation.
            # Replace only Central and keep strict artifact and metadata checks.
            if allow_mirror and not use_mirror and (MAVEN_CENTRAL, "429") in failures:
                use_mirror = True
                print(f"{label}: Maven Central returned HTTP 429. Retrying via {MAVEN_MIRROR}.", flush=True)
            else:
                delay = next(backoffs, None)
                if delay is None:
                    raise
                print(f"{label}: Maven repository temporarily unavailable. Retrying in {delay}s.", flush=True)
                time.sleep(delay)
            attempt += 1
        else:
            return use_mirror


def run_kotlin_preflight(log_root: Path, run: Callable[[str], object]) -> None:
    """Retry the native runner's existing Kotlin check on its configured repositories."""
    run_verified_gradle(log_root, "kotlin-preflight", lambda label, _mirror: run(label),
                        use_mirror=False, allow_mirror=False)


def _maven_mirror_preflight(docker, user: str, image: str, metadata: Path, report: Path) -> bool:
    """Use Gradle's image and bridge without mounting writable inputs or signing material."""
    script = Path(android_maven_preflight.__file__).resolve()
    endpoint = run_owned_container(docker, [
        "--rm", "--platform", "linux/amd64", "--user", user, "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--network", "bridge",
        "--mount", f"type=bind,source={docker.path(script)},target=/maven-preflight.py,readonly",
        "--mount", f"type=bind,source={docker.path(metadata)},target=/verification-metadata.xml,readonly",
        image, "python3", "-B", "/maven-preflight.py", "/verification-metadata.xml",
    ], report, timeout=120, capture=True).strip()
    if endpoint not in {"central", "mirror"}:
        raise RuntimeError("Pinned Maven Central preflight returned an invalid endpoint")
    print(f"Pinned Maven Central preflight verified {endpoint}", flush=True)
    return endpoint == "mirror"


def gradle_plugin_version(rust: Path) -> str:
    """Read the one explicit APK plugin pin from its owning Gradle source."""
    text = (rust / "android/build.gradle.kts").read_text(encoding="utf-8")
    versions = re.findall(r'id\("com\.android\.application"\)\s+version\s+"([0-9]+\.[0-9]+\.[0-9]+)"', text)
    if len(versions) != 1:
        raise RuntimeError("APK project requires exactly one explicit stable Android Gradle plugin pin")
    return versions[0]


def gradle_apk_command(
    task: str, *, project_dir: str, project_cache_dir: str, build_root: str, native_dir: str,
    webui_dir: str, notices_dir: str, runtime_inventory_dir: str, release_version: str, version_code: int,
    gradle_executable: str = "gradle", debug: bool = False, author_gradle_verification: bool = False,
    reproducibility_input: bool = False, tv_development: bool = False, universal_api28: bool = False,
    x86_diagnostic: bool = False,
) -> list[str]:
    """Build the APK Gradle command with paths in the process's Linux filesystem."""
    verification = ("--write-verification-metadata", "sha256") if author_gradle_verification else (
        "--dependency-verification", "strict",
    )
    return [
        gradle_executable, "--no-daemon", "--console=plain", "--project-dir", project_dir,
        "--project-cache-dir", project_cache_dir, *verification,
        *(["--no-build-cache"] if reproducibility_input else []),
        f"-PandroidBuildRoot={build_root}",
        f"-PemulebbNativeDir={native_dir}", f"-PemulebbWebuiDir={webui_dir}",
        f"-PemulebbNoticesDir={notices_dir}", f"-PemulebbRuntimeInventoryDir={runtime_inventory_dir}",
        "-PemulebbRuntimeVariant=" + ("debug" if debug else "release"),
        *(["-PemulebbTvDevelopment=true"] if tv_development else []),
        *(["-PemulebbUniversalApi28=true"] if universal_api28 else []),
        *(["-PemulebbX86Diagnostic=true"] if x86_diagnostic else []),
        f"-PemulebbVersionName={release_version}", f"-PemulebbVersionCode={version_code}", f":app:{task}",
    ]


def gradle_apk_output(build_root: Path, *, debug: bool = False) -> Path:
    """Locate the APK produced by Gradle before any separate production signing."""
    output = build_root / "app/outputs/apk"
    return output / ("debug/app-debug.apk" if debug else "release/app-release-unsigned.apk")


def prepare_apk_notices(
    *, source: Path, miniupnp: Path, pcpnatpmp: Path, notices: Path, runtime_inventory: Path, cache: Path,
    gradle: Callable[[str, str], None], variant: str,
) -> dict:
    """Stage the source and resolved Gradle runtime notices that will be packaged."""
    stage_source_notices(source, miniupnp, pcpnatpmp, notices)
    gradle("emulebbRuntimeInventory", "runtime-classpath")
    return stage_runtime_notices(runtime_inventory, notices, cache, variant=variant)


def assemble_apk(
    abis: tuple[str, ...], *, min_sdk: int, manifest_path: str, target_dir: Path, native_dir: Path,
    notices_dir: Path, build_root: Path, output_root: Path, native_report: dict[str, dict],
    run: Callable[..., str], gradle: Callable[[str, str], None], audit_runtime: Callable[[str, Path], dict],
    execution_path: Callable[[Path], str] = str, ndk_root: str | PurePosixPath | None = None,
    source_paths: AndroidSourcePaths | None = None, debug: bool = False,
) -> Path:
    """Build and audit the JNI libraries before Gradle assembles the selected APK."""
    ndk = _linux_ndk_root(tool_inputs()["assets"]["ndk"]["version"], ndk_root=ndk_root)
    readelf = str(ndk / NDK_LLVM_PATH / "bin/llvm-readelf")
    for abi in abis:
        triple = ELF_TARGETS[abi][0]
        environment = compiler_environment(abi, min_api=min_sdk, ndk_root=ndk, source_paths=source_paths)
        run(abi + "-jni", [
            "cargo", "build", "--locked", "--offline", "--release",
            "--manifest-path", manifest_path, "--target", triple, "-p", "emulebb-android",
        ], environment=environment, timeout=None)
        library = target_dir / triple / "release/libemulebb_android.so"
        audit = audit_android_elf(library, abi, shared_library=True)
        symbols = run(
            abi + "-jni-exports", [readelf, "--dyn-syms", "--wide", execution_path(library)], capture=True,
        )
        if "Java_org_emulebb_android_NativeBridge_request__Ljava_lang_String_2" not in symbols:
            raise RuntimeError("Android JNI library does not export its application bridge")
        dependencies = audit_runtime(abi, library)
        destination = native_dir / abi
        destination.mkdir()
        shutil.copy2(library, destination / library.name)
        for runtime in dependencies["bundled"]:
            shutil.copy2(output_root / runtime["path"], destination / runtime["name"])
            shutil.copy2(output_root / runtime["licensePath"], notices_dir / "Android-NDK-NOTICE")
        native_report[abi] = {"elfAudit": audit, "sha256": release._sha256(library),
                              "runtimeDependencies": dependencies}
    gradle("assembleDebug" if debug else "assembleRelease", "gradle")
    return gradle_apk_output(build_root, debug=debug)


def probe_gradle(layout, *, wsl_distro: str = "Ubuntu") -> Path:
    """Resolve the exact APK plugin with the pinned Gradle/JDK before native compilation."""
    prepare_toolchain(layout, wsl_distro=wsl_distro)
    plugin = gradle_plugin_version(layout.emulebb_rust_repo_root)
    output = layout.output_root.resolve()
    root = output / "reports/android-apk-gradle" / uuid4().hex
    project = root / "project"
    project.mkdir(parents=True)
    (project / "settings.gradle.kts").write_text(
        'pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }\n'
        'rootProject.name = "android-apk-toolchain-probe"\n', encoding="utf-8")
    (project / "build.gradle.kts").write_text(
        f'plugins {{ id("com.android.application") version "{plugin}" apply false }}\n', encoding="utf-8")
    with LinuxDocker(wsl_distro) as docker:
        home = output / "cache/android-apk-gradle-probe"
        home.mkdir(parents=True, exist_ok=True)

        def relative(path):
            return "/output/" + path.relative_to(output).as_posix()

        run_owned_container(docker, ["--rm", "--platform", "linux/amd64", "--user", _builder_user(docker),
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777",
            "--mount", f"type=bind,source={docker.path(output)},target=/output",
            "--env", "HOME=" + relative(home), "--env", "GRADLE_USER_HOME=" + relative(home / "gradle"),
            "local/emulebb-android-apk-toolchain:reviewed", "gradle", "--no-daemon", "--console=plain",
            "--project-dir", relative(project), "help"], root / "gradle.log", timeout=None)
    return root / "gradle.log"


def public_names(version: str) -> dict[str, str]:
    """Keep every published APK sidecar unambiguous beside daemon archives."""
    return _apk_names(version)


def standalone_names(version: str) -> dict[str, str]:
    """Use Android ABI names and share the universal receipt and SPDX document."""
    prefix = public_names(version)["apk"].removesuffix("universal.apk")
    return {abi: prefix + abi + ".apk" for abi in UNIVERSAL_API28_ABIS}


def verify_standalones(root: Path, metadata: dict, *, version: str) -> dict:
    """Use independently selected filenames, never paths supplied by a manifest."""
    return verify_variants(root, metadata, universal=public_names(version)["apk"], names=standalone_names(version))


def _apk_names(version: str, *, x86_diagnostic: bool = False) -> dict[str, str]:
    if not release._is_release_version(version):
        raise ValueError("APK version must be a valid distribution version")
    variant = "x86-debug" if x86_diagnostic else "universal"
    stem = f"emulebb-rust-v{version}-android-{variant}"
    return {"apk": stem + ".apk", "manifest": stem + ".apk.manifest.json",
            "sbom": stem + ".sbom.spdx.json", "proof": stem + "-apk-lifecycle.json"}


def write_github_outputs(apk: Path, destination: Path, *, version: str, source_sha: str, signer_sha256: str,
                         version_code: int, universal_api28: bool = False, channel: str = "nightly") -> None:
    """Expose only a completed production artifact's verified paths and identities."""
    identity(version, channel, source_sha)
    if channel == "stable" and not universal_api28:
        raise ValueError("Stable Android publication requires the signed universal API 28 APK")
    names = public_names(version)
    root = apk.parent
    manifest = root / names["manifest"]
    data = json.loads(manifest.read_text(encoding="utf-8"))
    release._assert_emulebb_rust_hosted_artifact(data)
    if (apk.name != names["apk"] or data.get("status") != "passed" or data.get("debug") is not False
            or data.get("minSdk") != (MIN_API if universal_api28 else MIN_SDK)
            or data.get("abis") != list(UNIVERSAL_API28_ABIS if universal_api28 else TARGETS)
            or data.get("buildIdentity") != {"sourceRevision": source_sha, "version": version, "channel": channel}
            or type(data.get("versionCode")) is not int or data["versionCode"] != version_code
            or data.get("signerSha256") != signer_sha256 or data.get("apk", {}).get("sha256") != release._sha256(apk)
            or data.get("sbomSha256") != release._sha256(root / names["sbom"])):
        raise RuntimeError("GitHub APK outputs require the exact verified production package")
    outputs = {"apk_path": str(apk), "manifest_path": str(manifest), "manifest_sha256": release._sha256(manifest),
               "sbom_path": str(root / names["sbom"]), "apk_sha256": data["apk"]["sha256"], "signer_sha256": signer_sha256,
               "apk_version_code": str(version_code)}
    if universal_api28:
        for abi, record in verify_standalones(root, data, version=version).items():
            outputs[abi.replace("-", "_") + "_apk_path"] = str(root / record["path"])
    elif "standaloneApks" in data:
        raise RuntimeError("Standalone APKs require the API 28 production contract")
    if any("\n" in value or "\r" in value for value in outputs.values()):
        raise RuntimeError("GitHub APK output values must be single-line paths or identities")
    with destination.open("a", encoding="utf-8", newline="\n") as stream:
        stream.writelines(name + "=" + value + "\n" for name, value in outputs.items())


def signing_inputs(environment: dict[str, str]) -> tuple[Path, str]:
    """Fail before compilation when release signing is not configured."""
    if any(not environment.get(name) for name in SIGNING_ENV):
        raise RuntimeError("APK release requires all four EMULEBB_ANDROID signing inputs")
    key = Path(environment[SIGNING_ENV[0]])
    if not key.is_absolute() or key.is_symlink() or not key.is_file():
        raise RuntimeError("APK keystore must be an absolute existing regular file")
    alias = environment[SIGNING_ENV[1]]
    if not alias.strip() or any(char in alias for char in "\r\n\0"):
        raise RuntimeError("APK signing alias must be a single nonempty value")
    return key, alias


def audit_badging(text: str, *, version: str, version_code: int, abis=None, min_sdk: int = MIN_SDK) -> None:
    """Validate packaged manifest/ABI metadata using the pinned Android aapt2 output."""
    expected = {"name": APPLICATION_ID, "versionName": version, "versionCode": str(version_code)}
    packages = [line for line in text.splitlines() if line.startswith("package: ")]
    if len(packages) != 1:
        raise RuntimeError("APK must have exactly one application identity")
    fields = dict(re.findall(r"([a-zA-Z]+)='([^']*)'", packages[0]))
    if any(fields.get(key) != value for key, value in expected.items()):
        raise RuntimeError("APK package identity differs from the requested source release")
    for field, expected_value in (("minSdkVersion", min_sdk), ("targetSdkVersion", TARGET_SDK)):
        if re.findall(r"^" + field + r":'([0-9]+)'$", text, re.MULTILINE) != [str(expected_value)]:
            raise RuntimeError("APK SDK bounds differ from its declared package contract")
    native = [line for line in text.splitlines() if line.startswith("native-code:")]
    if len(native) != 1 or set(re.findall(r"'([^']+)'", native[0])) != set(TARGETS if abis is None else abis):
        raise RuntimeError("APK native ABIs differ from its declared package contract")


def _write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _container_environment(values: dict[str, str]) -> list[str]:
    return [argument for name, value in values.items() for argument in ("--env", f"{name}={value}")]


def certificate_sha256(text: str) -> str:
    """Read one signer identity from pinned apksigner's scheme-specific output."""
    identities, labels = set(), set()
    counts = [line for line in text.splitlines() if line.startswith("Number of signers:")]
    if counts and counts != ["Number of signers: 1"]:
        raise RuntimeError("APK signature verification did not identify exactly one signer")
    pattern = re.compile(r"(?P<label>Signer #(?P<number>[1-9][0-9]*) certificate|(?:V[12]|V3(?:\.[012])?) Signer: certificate) "
                         r"SHA-256 digest: (?P<digest>[0-9a-fA-F]{64})")
    for line in text.splitlines():
        if "certificate SHA-256 digest:" not in line:
            continue
        match = pattern.fullmatch(line)
        if match is None or match["number"] not in {None, "1"} or match["label"] in labels:
            raise RuntimeError("APK signature verification did not identify exactly one signer")
        labels.add(match["label"])
        identities.add(match["digest"].lower())
    if len(identities) != 1:
        raise RuntimeError("APK signature verification did not identify exactly one signer")
    return identities.pop()


def _expected_certificate(value: str | None) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("Production APK requires an explicit expected certificate SHA-256")
    return value


def _sign(docker, *, base: list[str], image: str, scratch: Path, output: Path,
          unsigned: Path, signed: Path, report_root: Path,
          signing: dict[str, str] | None = None) -> str:
    """Expose passwords only to the signing subprocess, using apksigner env references."""
    selected = signing if signing is not None else dict(os.environ)
    key, alias = signing_inputs(selected)
    secret_root = scratch / "signing"
    secret_root.mkdir(mode=0o700)
    secret_key = secret_root / "release.keystore"
    try:
        shutil.copyfile(key, secret_key)
        secret_key.chmod(0o600)
        child = dict(os.environ)
        passwords = SIGNING_ENV[2:]
        child.update({name: selected[name] for name in passwords})
        if os.name == "nt":
            child["WSLENV"] = ":".join(filter(None, (child.get("WSLENV", ""), *passwords)))
        # WHY: only this container receives signing secrets. General Gradle and
        # Cargo containers cannot access the read-only keystore mount or passwords.
        mount = ["--mount", f"type=bind,source={docker.path(secret_root)},target=/signing,readonly"]
        forwarding = [argument for name in passwords for argument in ("--env", name)]
        tools = "/opt/android-tools/sdk/build-tools/" + tool_inputs()["assets"]["build-tools"]["version"]

        def path(item):
            return "/output/" + item.relative_to(output).as_posix()

        # WHY: Supported Android versions start at API 28. Preserve the audited ZIP layout
        # and omit JAR signing entries so apksigcopier can reproduce the release signature.
        run_owned_container(docker, [*base, *mount, *forwarding, "--network", "none", image,
            tools + "/apksigner", "sign", "--ks", "/signing/release.keystore", "--ks-key-alias", alias,
            "--ks-pass", "env:" + passwords[0], "--key-pass", "env:" + passwords[1],
            "--v1-signing-enabled", "false", "--alignment-preserved", "true",
            "--out", path(signed), path(unsigned)], report_root / "sign.log", timeout=120,
            environment=child)
        text = run_owned_container(docker, [*base, "--network", "none", image,
            tools + "/apksigner", "verify", "--verbose", "--print-certs", path(signed)],
            report_root / "signature.log", timeout=120, capture=True)
        return certificate_sha256(text)
    finally:
        shutil.rmtree(secret_root)


def package_apk(layout, *, release_version: str, channel: str, expected_source_sha: str,
                version_code: int, wsl_distro: str = "Ubuntu", debug: bool = False,
                retained_signing: bool = False, author_gradle_verification: bool = False,
                kotlin_only: bool = False, lint_only: bool = False,
                expected_cert_sha256: str | None = None, debug_abi: str | None = None,
                tv_development: bool = False, universal_api28: bool = False,
                cargo_jobs: int | None = None, reproducibility_input: bool = False) -> Path:
    """Build the selected JNI ABIs, bundled SPA and APK from immutable sources.

    Debug builds are explicit test inputs. Publication requires configured
    production signing and stable publication includes all three standalone APKs.
    """
    identity(release_version, channel, expected_source_sha)
    if channel == "stable" and (not universal_api28 or debug or reproducibility_input or kotlin_only or lint_only):
        raise ValueError("Stable Android publication requires the signed universal API 28 APK")
    if not 1 <= version_code <= 2_100_000_000:
        raise ValueError("APK versionCode must be between 1 and 2100000000")
    if (debug and retained_signing) or (author_gradle_verification and not debug):
        raise ValueError("Gradle verification authoring requires debug; retained signing requires release")
    if kotlin_only and lint_only:
        raise ValueError("Select one Gradle-only validation scope")
    if reproducibility_input and (debug or retained_signing or kotlin_only or lint_only):
        raise ValueError("APK reproducibility input requires a complete unsigned release build.")
    if tv_development and not debug:
        raise ValueError("TV development requires a debug APK")
    if universal_api28 and debug:
        raise ValueError("The API 28 production contract requires a release APK")
    x86_diagnostic = debug_abi == X86_ABI
    if x86_diagnostic and tv_development:
        raise ValueError("The x86 diagnostic APK is a separate API 28 debug build mode")
    expanded_abis = tv_development or universal_api28
    targets = {abi: target for abi, (target, _machine) in TARGETS.items()}
    if expanded_abis:
        targets[ARMV7_ABI] = ARMV7_RUST_TARGET
    if x86_diagnostic:
        targets[X86_ABI] = X86_RUST_TARGET
    if debug_abi is not None and (not debug or debug_abi not in targets or kotlin_only or lint_only):
        raise ValueError("Select one supported ABI only for a debug APK build")
    abis = tuple(targets) if debug_abi is None else (debug_abi,)
    min_sdk = MIN_API if expanded_abis or x86_diagnostic else MIN_SDK
    selected_signing, retained_certificate = None, None
    if retained_signing:
        from .android_signing import retained_signing_inputs
        selected_signing, retained_certificate = retained_signing_inputs()
    if not debug and not reproducibility_input:
        signing_inputs(selected_signing if selected_signing is not None else dict(os.environ))
        expected_cert_sha256 = _expected_certificate(expected_cert_sha256)
        if retained_certificate is not None and retained_certificate != expected_cert_sha256:
            raise RuntimeError("Retained APK key differs from the expected public certificate")
    rust, output = layout.emulebb_rust_repo_root, layout.output_root.resolve()
    provenance = release._emulebb_rust_package_provenance(layout, rust)
    if not author_gradle_verification and not (rust / "android/gradle/verification-metadata.xml").is_file():
        raise RuntimeError("APK source requires reviewed Gradle dependency verification metadata")
    if provenance["source"]["emulebbRust"]["commit"] != expected_source_sha:
        raise RuntimeError("APK source differs from the requested revision")
    release._assert_emulebb_rust_version_matches(rust, release_version)
    prepare_toolchain(layout, wsl_distro=wsl_distro, x86_diagnostic=x86_diagnostic,
                      hosted=provenance["origin"] == "github-actions")
    run_id = uuid4().hex
    scratch = output / "tmp/android-apk" / run_id
    report_root = output / "reports/android-apk" / run_id
    package_lane = ("rust-android-apk-reproduction" if reproducibility_input
                    else "rust-android-apk-debug" if debug else "rust-android-apk")
    root = output / "packages" / package_lane / release_version
    if tv_development:
        root /= "tv-development"
    if reproducibility_input:
        root /= run_id
    if debug_abi is not None:
        root /= debug_abi
    for directory in (scratch, report_root, root):
        if directory.is_symlink() or not directory.resolve().is_relative_to(output):
            raise RuntimeError("APK output must stay within the inherited output root")
        directory.mkdir(parents=True, exist_ok=directory != scratch)
    report = {"schema": "emulebb.android.apk-build/1", "status": "failed",
              "source": provenance["source"], "runtimeExecution": "not-run", "checks": []}
    from .rust_source_cache import container_cargo_jobs
    jobs = container_cargo_jobs(cargo_jobs) if cargo_jobs is not None or "CARGO_BUILD_JOBS" in os.environ else None
    try:
        project = scratch / "android"
        shutil.copytree(rust / "android", project, ignore=shutil.ignore_patterns(".gradle", "build", "local.properties"))
        webui = scratch / "webui"
        subprocess.run([sys.executable, "-B", str(rust / "tools/build_webui.py"),
                        "--stage-dir", str(webui)], check=True,
                       env={name: value for name, value in os.environ.items()
                            if name not in {*SIGNING_ENV, "EMULEBB_ANDROID_KEYSTORE_BASE64"}})
        with LinuxDocker(wsl_distro) as docker:
            if jobs is None:
                jobs = container_cargo_jobs(docker=None if reproducibility_input else docker)
            report["cargoJobs"] = jobs
            user = _builder_user(docker)
            if user.split(":")[0] == "0":
                raise RuntimeError("APK production requires a non-root operator")
            if reproducibility_input:
                target, home, cargo_home = (scratch / name for name in ("target", "home", "cargo-home"))
            else:
                owner = "uid-" + user.replace(":", "-gid-")
                target = _safe_path(output, output / "builds/rust" / ("target-android-apk-" + owner))
                home = _safe_path(output, output / "cache/android-apk-home" / owner)
                cargo_home = _safe_path(output, output / "cache/cargo-android-apk" / owner)
            for directory in (target, home, cargo_home):
                directory.mkdir(parents=True, exist_ok=not reproducibility_input)
            mini, pcp = release._emulebb_rust_native_source_roots(layout)
            # WHY: Keep writable host caches partitioned by owner without
            # embedding that owner's paths in compiled Android libraries.
            mounts = [argument for host, guest, readonly in (
                (output, "/output", False), (rust, "/source", True),
                (mini, "/native/miniupnp", True), (pcp, "/native/pcpnatpmp", True),
                (home, "/apk-home", False), (cargo_home, "/apk-cargo-home", False),
                (target, "/apk-cargo-target", False))
                for argument in ("--mount", f"type=bind,source={docker.path(host)},target={guest}" + (",readonly" if readonly else ""))]

            def path(item):
                return "/output/" + item.relative_to(output).as_posix()

            env = {"HOME": "/apk-home", "CARGO_HOME": "/apk-cargo-home", "CARGO_TARGET_DIR": "/apk-cargo-target",
                   "GRADLE_USER_HOME": "/apk-home/gradle", "CARGO_BUILD_JOBS": str(jobs),
                   "RUSTUP_TOOLCHAIN": "1.101.0",
                   "MINIUPNP_ROOT": "/native/miniupnp", "PCPNATPMP_ROOT": "/native/pcpnatpmp",
                   "EMULEBB_SOURCE_REVISION": expected_source_sha, "EMULEBB_RELEASE_VERSION": release_version,
                   "EMULEBB_RELEASE_CHANNEL": channel}
            base = ["--rm", "--platform", "linux/amd64", "--user", user, "--read-only",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777", *mounts, *_container_environment(env),
                    "--workdir", "/source"]
            image = APK_X86_TOOLCHAIN_IMAGE if x86_diagnostic else APK_TOOLCHAIN_IMAGE
            if reproducibility_input:
                report["reproducibility"] = {
                    "toolchainImage": image, "cargoTarget": "fresh", "cargoHome": "fresh",
                    "gradleUserHome": "fresh", "gradleBuildCache": "disabled",
                }
            # WHY: Cold builds and dependency transfers can outlast the inspection timeout.
            def execute(label, command, *, extra=(), network="none", capture=False, log_label=None, timeout=3600):
                result = run_owned_container(docker, [*base, *extra, "--network", network, image, *command],
                    report_root / ((log_label or label) + ".log"), timeout=timeout, capture=capture)
                report["checks"].append({"name": label, "status": "passed"})
                return result
            native = scratch / "native"
            native.mkdir()
            notices = scratch / "notices"
            notices.mkdir()
            runtime_inventory = scratch / "runtime-inventory"
            gradle_build_root = scratch / "gradle-build"
            # WHY: Production and independent F-Droid builds need the same
            # compiler path normalization and Gradle build-cache policy.
            source_paths = None
            if universal_api28:
                source_paths = AndroidSourcePaths(
                    "/source", env["MINIUPNP_ROOT"], env["PCPNATPMP_ROOT"],
                    env["CARGO_HOME"], env["CARGO_TARGET_DIR"],
                )

            use_maven_mirror = False
            if (channel in {"stable", "nightly"} and provenance["origin"] == "github-actions"
                    and not (debug or author_gradle_verification or reproducibility_input or kotlin_only or lint_only)):
                use_maven_mirror = _maven_mirror_preflight(docker, user, image,
                    project / "gradle/verification-metadata.xml", report_root / "kotlin-preflight-maven-central.log")

            def gradle(task, label, *, native_input=native):
                nonlocal use_maven_mirror
                try:
                    command = gradle_apk_command(
                        task, project_dir=path(project), project_cache_dir="/apk-home/gradle-project-cache",
                        build_root=path(gradle_build_root), native_dir=path(native_input), webui_dir=path(webui),
                        notices_dir=path(notices), runtime_inventory_dir=path(runtime_inventory),
                        release_version=release_version, version_code=version_code, debug=debug,
                        author_gradle_verification=author_gradle_verification,
                        reproducibility_input=reproducibility_input or universal_api28, tv_development=tv_development,
                        universal_api28=universal_api28, x86_diagnostic=x86_diagnostic,
                    )
                    if author_gradle_verification:
                        execute(label, command, network="bridge", timeout=None)
                    else:
                        def run(log_label, use_mirror):
                            if not use_mirror:
                                return execute(label, command, network="bridge", log_label=log_label, timeout=None)
                            init_script = "/emulebb-maven-central-mirror.init.gradle"
                            mount = ("--mount", f"type=bind,source={docker.path(MAVEN_MIRROR_INIT)},target={init_script},readonly")
                            return execute(label, [command[0], "--init-script", init_script, *command[1:]], extra=mount,
                                           network="bridge", log_label=log_label, timeout=None)

                        use_maven_mirror = run_verified_gradle(report_root, label, run, use_mirror=use_maven_mirror)
                finally:
                    metadata = project / "gradle/verification-metadata.xml"
                    if author_gradle_verification and metadata.is_file():
                        shutil.copy2(metadata, report_root / "verification-metadata.xml")
                    inventory_report = runtime_inventory / "report.json"
                    if task == "emulebbRuntimeInventory" and inventory_report.is_file():
                        shutil.copy2(inventory_report, report_root / "runtime-classpath-inputs.json")
                    if task.startswith("lint"):
                        for lint_report in (gradle_build_root / "app/reports").glob("lint-results-*"):
                            if lint_report.is_file() and not lint_report.is_symlink():
                                destination = report_root / "lint" / lint_report.name
                                destination.parent.mkdir(exist_ok=True)
                                shutil.copy2(lint_report, destination)
            # WHY: Kotlin/Gradle errors need no JNI bytes. Validate the actual
            # staged app before invalidating or rebuilding native Cargo caches.
            gradle("compileDebugKotlin" if debug else "compileReleaseKotlin", "kotlin-preflight")
            if kotlin_only:
                release._assert_emulebb_rust_package_provenance(layout, rust, provenance)
                report.update(status="passed", scope="kotlin-compilation", applicationQualification="not-run")
                return report_root / "build.json"
            flavor = "debug" if debug else "release"
            runtime = prepare_apk_notices(
                source=rust, miniupnp=mini, pcpnatpmp=pcp, notices=notices, runtime_inventory=runtime_inventory,
                cache=output / "cache/android-apk-notices", gradle=gradle, variant=flavor,
            )
            report["runtimeClasspath"] = runtime
            _write_json(report_root / "runtime-classpath.json", runtime)
            gradle("lintDebug" if debug else "lintRelease", "gradle-lint")
            lint_xml = report_root / "lint" / ("lint-results-" + flavor + ".xml")
            if not lint_xml.is_file():
                raise RuntimeError("Gradle lint did not retain its actual XML report")
            report["lint"] = {"status": "passed", "task": "lintDebug" if debug else "lintRelease",
                              "report": lint_xml.relative_to(output).as_posix()}
            if lint_only:
                release._assert_emulebb_rust_package_provenance(layout, rust, provenance)
                report.update(status="passed", scope="gradle-lint", applicationQualification="not-run")
                return report_root / "build.json"
            execute("fetch-locked", ["cargo", "fetch", "--locked", "--manifest-path", "/source/Cargo.toml"],
                    network="bridge", timeout=None)
            if not reproducibility_input:
                # The fence only invalidates reused workspace artifacts. The
                # reproduction target is created empty inside this run's scratch.
                from .rust_source_cache import ensure_rust_source_cache
                invocation = 0
                def cache_cargo(arguments):
                    nonlocal invocation
                    invocation += 1
                    return run_owned_container(docker, [*base, image, "cargo", *arguments],
                        report_root / f"source-cache-{invocation}.log", timeout=120, capture=True)
                ensure_rust_source_cache(layout, target=target, runner=cache_cargo,
                    execution_source="/source", execution_target=env["CARGO_TARGET_DIR"],
                    native_roots=(mini, pcp), execution_identity={
                        "image": image, "inputs": tool_inputs(),
                        "cargoHome": env["CARGO_HOME"], "targetDirectory": env["CARGO_TARGET_DIR"],
                    })
            def run_apk_command(label, command, *, environment=None, **options):
                if universal_api28 and not reproducibility_input and command[:2] == ["cargo", "build"]:
                    # Retain an address-to-line mapping privately and measure real DWARF as well as static symbols.
                    environment = {**(environment or {}), "CARGO_PROFILE_RELEASE_STRIP": "none",
                                   "CARGO_PROFILE_RELEASE_DEBUG": "line-tables-only"}
                return execute(label, command, extra=_container_environment(environment or {}), **options)

            report["native"] = {}
            unsigned = assemble_apk(
                abis, min_sdk=min_sdk, manifest_path="/source/Cargo.toml", target_dir=target,
                native_dir=native, notices_dir=notices, build_root=gradle_build_root, output_root=output,
                native_report=report["native"], run=run_apk_command, gradle=gradle, execution_path=path,
                audit_runtime=lambda abi, library: _runtime_dependencies(
                    docker, base, image, output, report_root, abi, library,
                ),
                source_paths=source_paths, debug=debug,
            )
            if reproducibility_input:
                tools = "/opt/android-tools/sdk/build-tools/" + tool_inputs()["assets"]["build-tools"]["version"]
                execute("zip-alignment", [tools + "/zipalign", "-c", "-P", "16", "4", path(unsigned)])
                badging = execute("apk-manifest", [tools + "/aapt2", "dump", "badging", path(unsigned)], capture=True)
                audit_badging(badging, version=release_version, version_code=version_code, abis=abis, min_sdk=min_sdk)
                audit_packaged_notices(unsigned, notice_inventory(notices))
                release._assert_emulebb_rust_package_provenance(layout, rust, provenance)
                candidate = root / "app-release-unsigned.apk"
                shutil.copy2(unsigned, candidate)
                report.update(status="passed", scope="unsigned-reproduction-input",
                              unsignedSha256=release._sha256(candidate), version=release_version,
                              versionCode=version_code)
                return candidate
            names = _apk_names(release_version, x86_diagnostic=x86_diagnostic)
            variants = {"universal": unsigned}
            filenames = {"universal": names["apk"]}
            if universal_api28:
                def assemble_variant(source, label):
                    gradle("assembleRelease", label, native_input=source)
                    return gradle_apk_output(gradle_build_root)

                variants = assemble_variants(unsigned, native, scratch=scratch, report=report,
                    symbols_dir=report_root / "symbols", assemble=assemble_variant, run=run_apk_command,
                    execution_path=path, measure_standalones=provenance["origin"] == "local-development")
                filenames.update(standalone_names(release_version))
            tools = "/opt/android-tools/sdk/build-tools/" + tool_inputs()["assets"]["build-tools"]["version"]
            license_assets = notice_inventory(notices)
            sbom_root = scratch / "sbom-payload"
            sbom_root.mkdir()
            assets = {}
            for variant, filename in filenames.items():
                selected = abis if variant == "universal" else (variant,)
                prefix = "" if variant == "universal" else variant + "-"
                package = root / filename
                if package.is_symlink():
                    raise RuntimeError("APK output cannot replace a symlink")
                if debug:
                    shutil.copy2(variants[variant], package)
                    certificate = execute("debug-signature",
                        [tools + "/apksigner", "verify", "--print-certs", path(package)], capture=True)
                    signer = certificate_sha256(certificate)
                else:
                    logs = report_root if variant == "universal" else report_root / variant
                    logs.mkdir(exist_ok=True)
                    signer = _sign(docker, base=base, image=image, scratch=scratch, output=output,
                                   unsigned=variants[variant], signed=package, report_root=logs, signing=selected_signing)
                    if signer != expected_cert_sha256:
                        raise RuntimeError("Signed APK differs from the expected public certificate identity")
                execute(prefix + "zip-alignment", [tools + "/zipalign", "-c", "-P", "16", "4", path(package)])
                badging = execute(prefix + "apk-manifest",
                    [tools + "/aapt2", "dump", "badging", path(package)], capture=True)
                audit_badging(badging, version=release_version, version_code=version_code, abis=selected, min_sdk=min_sdk)
                audit_packaged_notices(package, license_assets)
                shutil.copy2(package, sbom_root / filename)
                assets[variant] = apk_record(package)
                if universal_api28:
                    report["apkSizes"][variant]["signedBytes"] = assets[variant]["sizeBytes"]
            signed = root / names["apk"]
            sbom = release._build_spdx_sbom(
                name=f"eMuleBB Rust {release_version} Android application",
                namespace=f"https://github.com/emulebb/emulebb-rust/releases/download/rust-v{release_version}/{names['sbom']}",
                package_name=f"emulebb-rust-android-{debug_abi or 'universal'}", package_version=release_version,
                package_license="GPL-2.0-only", package_comment="Signed Android application. Device qualification is recorded separately.",
                package_root=sbom_root, release_root=root,
                components=[*release._emulebb_rust_sbom_components(layout, rust), *spdx_components(runtime)])
            if any(report["native"][abi]["runtimeDependencies"]["bundled"] for abi in abis):
                component = release._component_spdx_package(name="Android NDK libc++ runtime",
                    declared_license="Apache-2.0 WITH LLVM-exception", version=tool_inputs()["assets"]["ndk"]["version"],
                    comment="Pinned Android NDK archive; exact per-ABI bytes and NOTICE are bound in the APK manifest.")
                sbom["packages"].append(component)
                sbom["relationships"].append({"spdxElementId": "SPDXRef-Package", "relationshipType": "DEPENDS_ON",
                                               "relatedSpdxElement": component["SPDXID"]})
            _write_json(root / names["sbom"], sbom)
            manifest = {**provenance, "schema": APK_PACKAGE_SCHEMA, "status": "passed",
                "applicationId": APPLICATION_ID, "minSdk": min_sdk, "targetSdk": TARGET_SDK,
                "versionCode": version_code, "debug": debug,
                "source": provenance["source"], "buildIdentity": {"sourceRevision": expected_source_sha,
                "version": release_version, "channel": channel}, "signerSha256": signer,
                "runtimeExecution": "not-run", "abis": list(abis), "toolInputs": tool_inputs(),
                "apk": assets["universal"],
                "native": report["native"], "runtimeClasspath": runtime, "notices": license_assets}
            if universal_api28:
                manifest["standaloneApks"] = {abi: assets[abi] for abi in abis}
                verify_standalones(root, manifest, version=release_version)
            manifest.update(sbom=names["sbom"], sbomSha256=release._sha256(root / names["sbom"]))
            release._assert_emulebb_rust_package_provenance(layout, rust, provenance)
            _write_json(root / names["manifest"], manifest)
            report["status"] = "passed"
            report["manifest"] = manifest
            payloads = [root / filename for filename in filenames.values()]
            release._write_sha256sums(root / "SHA256SUMS", (*payloads, root / names["manifest"], root / names["sbom"]))
            return signed
    finally:
        _write_json(report_root / "build.json", report)
        if scratch.is_symlink() or not scratch.resolve().is_relative_to(output / "tmp/android-apk"):
            raise RuntimeError("APK scratch ownership changed during production")
        shutil.rmtree(scratch)
