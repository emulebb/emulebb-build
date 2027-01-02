"""Check the exact release input contract before starting a local candidate."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import platform
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from time import perf_counter
from typing import Callable
from urllib.parse import quote
from uuid import uuid4

import yaml

from . import android_apk, android_package, prepared_native_ci
from .android_release_contract import _resolve_literal, check_apk_manifest_contract
from .ci_linux_tools import check_frontend_versions
from .git_environment import git_environment
from .image_security import _material_commits
from .local_release_assembly import candidate_inventory, candidate_notes
from .local_release_linux import verify_local_linux_archive
from .nightly_replay import REPOSITORIES
from .platform_profiles import package_layout
from .release import matches_rust_nightly, rust_nightly_version
from .release_candidate import (
    _checked_checkout, _read, package_sbom, verify_local_android_shells, verify_local_native_packages,
    verify_local_windows_package,
)
from .release_workflow_contract import (
    check_coordinated_provider_refresh, check_nightly, check_workflow, has_apk_schema_preflight,
    has_release_preflight, has_stable_rehearsal,
)
from .workstreams import CORE_REPOSITORY_FIELDS, _safe_path


OPENAPI = "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
PIN_REPOS = {key: repo for repo, key in REPOSITORIES.values() if key}
CANDIDATE_COMPONENTS = {"native": "native-release-packages", "shells": "android-native-shells",
                        "apk": "android-apk-admission", "runtime": "android-apk-runtime", "oci": "oci-release-images"}
FULL_RELEASE_EVIDENCE = {*CANDIDATE_COMPONENTS.values(), "candidate-assembly"}
PREPARED_LINUX_PLATFORMS = {"linux-x64": "amd64", "linux-arm64": "arm64"}


def _git_result(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), *args], env=git_environment(),
        capture_output=True, timeout=30,
    )


def _git(repo: Path, *args: str) -> bytes:
    result = _git_result(repo, *args)
    if result.returncode == 1 and len(args) == 4 and args[:2] == ("merge-base", "--is-ancestor"):
        # A merged companion can have identical files and still be behind main.
        # Only suggest fast-forwarding after checking ancestry in reverse.
        base, head = args[2:]
        reverse = _git_result(repo, "merge-base", "--is-ancestor", head, base)
        if reverse.returncode == 0:
            raise RuntimeError(
                f"{repo.name}: base {base} already contains proposal {head}. "
                "Verify the merge, fast-forward the clean proposal branch and its remote, "
                "then generate a new release input receipt. Check the workflow pins separately."
            )
        if reverse.returncode == 1:
            raise RuntimeError(
                f"{repo.name}: proposal {head} diverged from base {base}. "
                "Preserve both histories and reconcile the branch before planning release checks."
            )
        args, result = ("merge-base", "--is-ancestor", head, base), reverse
    if result.returncode:
        raise RuntimeError(f"{repo.name}: git {' '.join(args)} failed: "
                           f"{result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def _checkout(repo: Path, sha: str, destination: Path, *, portable: bool = False) -> None:
    _git(repo, "clone", "--quiet", "--no-local" if portable else "--shared", "--no-checkout", ".", str(destination))
    _git(destination, "-c", "core.autocrlf=false", "checkout", "--quiet", "--detach", sha)


def _check_android_shell_schema(builder: Path, output: Path, producer_sha: str, validator_sha: str) -> str:
    scratch = output / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="local-release-android-shell-") as temporary:
        root = Path(temporary)
        validator = root / "validator"
        _checkout(builder, validator_sha, validator)
        producer = root / "android_package.py"
        producer.write_bytes(_git(builder, "show", f"{producer_sha}:emule_workspace/android_package.py"))
        result = subprocess.run(
            [sys.executable, "-B", "-m", "emule_workspace.android_release_contract", "--shell-producer", str(producer)],
            cwd=validator, capture_output=True, text=True, timeout=30,
        )
        schema = result.stdout.strip()
        if result.returncode or re.fullmatch(r"emulebb\.android\.native-package/[1-9][0-9]*", schema) is None:
            detail = result.stderr.strip() or "validator did not return an Android shell schema"
            raise RuntimeError(f"Android shell release preflight failed for Builder {producer_sha} and validator "
                               f"{validator_sha}: {detail}")
        return schema


def _release_renderer(rust: Path, rust_sha: str) -> Callable[..., str]:
    path = "tools/release_publish.py"
    namespace = {"__file__": str(rust / path), "__name__": "local_release_renderer"}
    exec(compile(_git(rust, "show", f"{rust_sha}:{path}"), path, "exec"), namespace)
    return namespace["release_download_guidance"]


def _project_download_inventories(builder: Path, validator_sha: str, output: Path, versions: dict[str, str]) -> dict:
    """Project the candidate names from the pinned validator without probing a real package."""
    script = """
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path.cwd()))
from emule_workspace import release_candidate as owner

projected = {}
for channel, version in json.loads(sys.argv[1]).items():
    options = {"apk_universal_api28": True} if "apk_universal_api28" in owner.CandidateContext.__dataclass_fields__ else {}
    context = owner.CandidateContext(version, channel, {}, {}, apk_sources=owner.ApkSourceContext("b" * 40, "c" * 40),
                                     **options)
    names = owner.public_names(context)
    bsd = {}
    if channel == "stable":
        from emule_workspace import bsd_candidate
        packages = {}
        for lane, (_, _, _, suffix) in bsd_candidate.native_bsd_release_lanes(version).items():
            name = f"{context.stem}-{lane}.{suffix}"
            packages[lane] = {"asset": {"name": name}}
            names.add(name)
        bsd = {"packages": packages, "deferred": bsd_candidate.native_bsd_deferred(version)}
    projected[channel] = {"names": sorted(names), "layout": owner.package_layout(context), "nativeBsdPackages": bsd}
print(json.dumps(projected))
"""
    scratch = output / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="local-release-downloads-") as temporary:
        validator = Path(temporary) / "validator"
        _checkout(builder, validator_sha, validator)
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script, json.dumps(versions)], cwd=validator,
            env=git_environment(), capture_output=True, text=True, timeout=30,
        )
    if result.returncode:
        detail = result.stderr.strip().splitlines()
        raise RuntimeError(f"Pinned validator {validator_sha} could not project downloads: "
                           f"{detail[-1] if detail else 'no inventory'}")
    return json.loads(result.stdout)


def _check_download_renderer(rust: Path, rust_sha: str, builder: Path, validator_sha: str, *,
                             output: Path, stable: bool = False) -> int:
    validator_path = "emule_workspace/release_candidate.py"
    tree = ast.parse(_git(builder, "show", f"{validator_sha}:{validator_path}"))
    constants = {
        node.targets[0].id: node.value.value for node in tree.body
        if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant)
        and type(node.value.value) is int
    }
    formats = {
        resolved for function in tree.body
        if isinstance(function, ast.FunctionDef) and function.name == "candidate_manifest"
        for node in ast.walk(function) if isinstance(node, ast.Dict)
        for key, value in zip(node.keys, node.values, strict=True)
        if isinstance(key, ast.Constant) and key.value == "formatVersion"
        if type(resolved := _resolve_literal(value, constants)) is int
    }
    if len(formats) != 1:
        raise RuntimeError("Cannot identify the candidate format emitted by the pinned validator")
    manifest_format = formats.pop()
    cargo_version = tomllib.loads(_git(rust, "show", f"{rust_sha}:Cargo.toml").decode())["workspace"]["package"]["version"]
    versions = {"nightly": rust_nightly_version(cargo_version, "20000101", rust_sha[:8])}
    if stable:
        # This renderer fixture also works before the operator selects the real Stable version.
        versions["stable"] = cargo_version.split("-", 1)[0]

    inventory = _project_download_inventories(builder, validator_sha, output, versions)
    renderer = _release_renderer(rust, rust_sha)
    # Use the proposed renderer itself. This is an inventory contract fixture;
    # archive, signature and publication checks still require real artifacts.
    for channel, version in versions.items():
        projected = inventory[channel]
        layout = projected["layout"]
        bsd = projected["nativeBsdPackages"]
        stem = f"emulebb-rust-v{version}"
        packages = {name for assets in layout.values() for name in assets}
        packages.update((f"{stem}-android-universal.apk", f"{stem}-android-arm64-v8a.tar.zst",
                         f"{stem}-android-x86_64.tar.zst"))
        # A validator with standalone support must expose all three APKs to the renderer.
        siblings = set(android_apk.standalone_names(version).values())
        has_standalones = bool(siblings.intersection(projected["names"]))
        if has_standalones:
            packages.update(siblings)
        packages.update(row["asset"]["name"] for row in bsd.get("packages", {}).values())
        changelog = f"RELEASE-{version}-CHANGELOG.md"
        names = set(projected["names"])
        if missing := packages - names:
            raise RuntimeError(f"{channel} pinned validator omitted package assets: {', '.join(sorted(missing))}")
        fixture = {
            "formatVersion": manifest_format,
            "releaseVersion": version,
            "artifacts": [{"name": name} for name in sorted(names)],
            "images": {},
            "workflow": {"repository": "emulebb/emulebb-rust", "runId": 1, "runAttempt": 1},
            "channel": channel,
            "apkUniversalApi28": stable or has_standalones,
            "nativeBsdPackages": bsd,
        }
        try:
            rendered = renderer(fixture, layout, f"{stem}-candidate-manifest.json")
        except (KeyError, RuntimeError, ValueError) as error:
            raise RuntimeError(f"{channel} downloads rejected pinned validator {validator_sha} format "
                               f"{manifest_format}: {error}") from error
        base = f"https://github.com/emulebb/emulebb-rust/releases/download/rust-v{quote(version, safe='')}"
        for name in sorted(packages):
            if f"]({base}/{quote(name, safe='')})" not in rendered:
                raise RuntimeError(f"{channel} downloads omitted the exact package link for {name}")
        if rendered.startswith("<!-- emulebb-release-downloads:start -->"):
            # Previous renderers put verification and guidance in this block.
            if f"]({base}/SHA256SUMS)" not in rendered or "/actions/runs/1#artifacts)" not in rendered:
                raise RuntimeError(f"{channel} legacy downloads omitted the checksum or same-run artifact link")
            if channel == "stable" and (
                    "GUIDE-PROFILE-IMPORT/)" not in rendered
                    or "GUIDE-GETTING-STARTED/#shutdown-updates-and-rollback)" not in rendered):
                raise RuntimeError("Stable legacy downloads omitted the profile import or upgrade and recovery guide")
        elif changelog not in names or f"]({base}/{quote(changelog, safe='')})" not in rendered:
            raise RuntimeError(f"{channel} downloads omitted the exact changelog link for {changelog}")
    return manifest_format


def _check_openapi(workspace: Path, output: Path, rust_sha: str, harness_sha: str, contract: bytes) -> dict:
    repos = workspace / "repos"
    scratch = output / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="local-release-openapi-") as temporary:
        directory = Path(temporary)
        harness = directory / "harness"
        _checkout(repos / "emulebb-build-tests", harness_sha, harness)
        # WHY: the checker resolves adjacent definitions such as error_code.rs
        # from the router source. Keep the proposed source layout intact.
        rust = directory / "rust"
        _checkout(repos / "emulebb-rust", rust_sha, rust)
        contract_path = directory / "openapi.yaml"
        contract_path.write_bytes(contract)
        command = [sys.executable, "-I", "-B", str(harness / "scripts/check-rust-openapi-routes.py"),
                   "--json", "--openapi", str(contract_path)]
        for option, source in (
            ("--rust-routes", "crates/emulebb-rest/src/routes.rs"),
            ("--route-metadata", "crates/emulebb-rest/src/route_metadata.rs"),
            ("--route-body-metadata", "crates/emulebb-rest/src/route_body_metadata.rs"),
            ("--rust-responses", "crates/emulebb-rest/src/responses.rs"),
            ("--settings-surface", "crates/emulebb-settings/src/surface.rs"),
        ):
            command.extend([option, str(rust / source)])
        result = subprocess.run(command, cwd=harness, env=git_environment(),
                                capture_output=True, timeout=60)
        try:
            report = json.loads(result.stdout)
        except ValueError as error:
            detail = result.stderr.decode(errors="replace").strip().splitlines()
            message = "The selected Harness OpenAPI checker did not emit a drift report"
            if detail:
                message += f": {detail[-1]}"
            raise RuntimeError(message) from error
        if not isinstance(report, dict) or not report or any(not isinstance(items, list) for items in report.values()):
            raise RuntimeError("The selected Harness OpenAPI checker emitted invalid evidence")
        if result.returncode or any(report.values()):
            differences = {name: items for name, items in report.items() if items}
            raise RuntimeError(f"OpenAPI metadata drift with Harness {harness_sha}: "
                               f"{json.dumps(differences, ensure_ascii=True)[:1600]}")
        return {"harnessSha": harness_sha, "checks": sorted(report),
                "driftReportSha256": hashlib.sha256(result.stdout).hexdigest()}


def check_rest_inputs(workspace: Path, output: Path, rust_sha: str) -> dict:
    """Repeat the pinned CI router check locally without starting a daemon or building packages."""
    if not re.fullmatch(r"[0-9a-f]{40}", rust_sha):
        raise ValueError("Pass the proposed Rust commit as a full lowercase SHA")
    repos = workspace / "repos"
    manifest = json.loads(_git(repos / "emulebb-rust", "show", f"{rust_sha}:tools/ci-toolchain.json"))
    # WHY: the workstream docs can already match new routes while CI still checks
    # an older contract. Read both providers from the outgoing commit, never HEAD.
    inputs = manifest["inputs"]
    for name in ("emulebb-build-tests", "emulebb-tooling"):
        revision = inputs.get(name)
        if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise RuntimeError(f"Rust CI requires a full {name} commit SHA")
        if _git(repos / name, "cat-file", "-t", revision).strip() != b"commit":
            raise RuntimeError(f"Rust CI {name} pin must name a commit")
    tooling = inputs["emulebb-tooling"]
    contract = _git(repos / "emulebb-tooling", "show", f"{tooling}:{OPENAPI}")
    digest = hashlib.sha256(contract).hexdigest()
    if digest != manifest.get("openapi_sha256"):
        raise RuntimeError(f"OpenAPI at Tooling {tooling} has SHA-256 {digest}, "
                           f"expected {manifest.get('openapi_sha256')}. Refresh the Rust CI pins together.")
    evidence = _check_openapi(workspace, output, rust_sha, inputs["emulebb-build-tests"], contract)
    return {**evidence, "rustSha": rust_sha, "toolingSha": tooling, "openapiSha256": digest}


def _release_workflow(content: bytes) -> dict:
    try:
        release = yaml.safe_load(content)
    except yaml.YAMLError as error:
        raise RuntimeError("Invalid release.yml workflow YAML") from error
    if not isinstance(release, dict) or not isinstance(release.get("env"), dict):
        raise RuntimeError("Release pins require an env mapping in release.yml")
    return release


def _release_pin(repos: Path, env: dict, key: str) -> str:
    sha = env.get(key)
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise RuntimeError(f"Release requires an immutable {key}")
    if _git(repos / PIN_REPOS[key], "cat-file", "-t", sha).strip() != b"commit":
        raise RuntimeError(f"{key} must name a commit")
    return sha


def _check_profile_fixtures(repos: Path, rust_sha: str, pins: dict, *, replay: bool = False) -> None:
    """Check the pinned reverse fixtures before starting package qualification."""
    rust = repos / "emulebb-rust"
    key = "EMULEBB_BUILD_TESTS_REF"
    if replay:
        # WHY: a plain receipt skips full input qualification. Its recorded pin cannot select the fixture.
        release = _release_workflow(_git(rust, "show", f"{rust_sha}:.github/workflows/release.yml"))
        if not isinstance(pins, dict) or pins.get(key) != _release_pin(repos, release["env"], key):
            raise RuntimeError("Local release receipt differs from the pinned profile Harness")
    harness_sha = pins[key]
    schema = _git(rust, "show", f"{rust_sha}:crates/emulebb-metadata/src/schema.rs")
    version = re.search(rb"^pub const SCHEMA_VERSION: i64 = ([0-9]{1,19});$", schema, re.M)
    if (not version or not 150 <= int(version[1]) <= 2**63 - 1
            or len(re.findall(rb"\bconst\s+SCHEMA_VERSION\b", schema)) != 1):
        raise RuntimeError("Expected one supported Rust profile SCHEMA_VERSION")
    target = int(version[1])
    source = _git(repos / PIN_REPOS[key], "show", f"{harness_sha}:emule_test_harness/rust_metadata.py")
    try:
        tree = ast.parse(source)
        values = {}
        for name in ("UPGRADE_FIXTURE_SCHEMA", "UPGRADE_FIXTURE_SOURCES"):
            binding, = (node for node in ast.walk(tree) if isinstance(node, ast.Name)
                        and node.id == name and isinstance(node.ctx, ast.Store))
            declaration, = (node for node in tree.body if isinstance(node, ast.Assign) and node.targets == [binding])
            values[name] = ast.literal_eval(declaration.value)
    except (SyntaxError, TypeError, ValueError, RecursionError) as error:
        raise RuntimeError(f"Expected unique literal profile fixture declarations in Harness {harness_sha}") from error
    fixture = values["UPGRADE_FIXTURE_SCHEMA"]
    sources = values["UPGRADE_FIXTURE_SOURCES"]
    if type(fixture) is not int or fixture != target:
        raise RuntimeError(f"Rust profile schema {target} differs from Harness {harness_sha} fixture {fixture!r}")
    # Published Nightly covers 147 and Rust migration tests cover 148. Bound work by the actual tuple.
    if (not isinstance(sources, tuple) or len(sources) != target - 149
            or any(type(n) is not int or not 149 <= n < target for n in sources) or len(set(sources)) != len(sources)):
        raise RuntimeError(f"Harness {harness_sha} must cover profile schemas 149 through {target - 1} exactly once")


def _check_inputs(workspace: Path, output: Path, rust_sha: str, *, local_image: Path | None = None,
                  local_apk_signer: str | None = None) -> dict:
    """Check Git objects and the existing immutable image without invoking Actions."""
    if not re.fullmatch(r"[0-9a-f]{40}", rust_sha):
        raise ValueError("Pass the proposed Rust commit as a full lowercase SHA")
    if local_apk_signer is not None and re.fullmatch(r"[0-9a-f]{64}", local_apk_signer) is None:
        raise ValueError("Local APK signer must be an independently selected lowercase certificate SHA-256")
    repos = workspace / "repos"
    rust = repos / "emulebb-rust"
    release_bytes = _git(rust, "show", f"{rust_sha}:.github/workflows/release.yml")
    release = _release_workflow(release_bytes)
    base_release = yaml.safe_load(_git(rust, "show", "refs/remotes/origin/main:.github/workflows/release.yml"))
    nightly_bytes = _git(rust, "show", f"{rust_sha}:.github/workflows/nightly.yml")
    nightly = yaml.safe_load(nightly_bytes)
    env = release["env"]
    pins = {key: _release_pin(repos, env, key) for key in sorted(PIN_REPOS)}
    _check_profile_fixtures(repos, rust_sha, pins)

    signer = env.get("EMULEBB_ANDROID_SIGNER_SHA256")
    if not isinstance(signer, str) or not re.fullmatch(r"[0-9a-f]{64}", signer):
        raise RuntimeError("Release requires a pinned APK signer SHA-256")
    toolchain_bytes = _git(rust, "show", f"{rust_sha}:tools/ci-toolchain.json")
    toolchain = json.loads(toolchain_bytes)
    failures = []
    try:
        check_workflow(release, require_apk_admission="android-apk-admission" in base_release["jobs"],
                       require_release_preflight=has_release_preflight(base_release),
                       require_apk_schema_preflight=has_apk_schema_preflight(base_release))
    except RuntimeError as error:
        failures.append(str(error))
    try:
        check_nightly(nightly, prepublication_distributions="seal-distributions" in release["jobs"])
    except RuntimeError as error:
        failures.append(str(error))
    tooling_sha = pins["EMULEBB_TOOLING_REF"]
    contract = _git(repos / "emulebb-tooling", "show", f"{tooling_sha}:{OPENAPI}")
    contract_sha = hashlib.sha256(contract).hexdigest()
    if contract_sha != toolchain["openapi_sha256"]:
        failures.append(f"OpenAPI at Tooling {tooling_sha} has SHA-256 {contract_sha}, "
                        f"expected {toolchain['openapi_sha256']}")
    openapi_evidence = None
    try:
        openapi_evidence = _check_openapi(workspace, output, rust_sha, pins["EMULEBB_BUILD_TESTS_REF"], contract)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        failures.append(str(error))

    apk_sha = pins["EMULEBB_APK_BUILD_REF"]
    harness_sha = pins["EMULEBB_APK_BUILD_TESTS_REF"]
    validator_sha = pins["EMULEBB_RELEASE_VALIDATOR_REF"]
    builder = repos / "emulebb-build"
    schema = None
    try:
        schema = check_apk_manifest_contract(
            producer_sha=apk_sha, harness_sha=harness_sha, validator_sha=validator_sha,
            read=lambda repo, sha, path: _git(repos / repo, "show", f"{sha}:{path}"),
        )
    except (RuntimeError, SyntaxError) as error:
        failures.append(str(error))

    shell_schema = None
    stable_shell_schema = None
    stable_rehearsal = has_stable_rehearsal(release)
    try:
        shell_schema = _check_android_shell_schema(builder, output, pins["EMULEBB_BUILD_REF"], validator_sha)
        if stable_rehearsal:
            stable_shell_schema = _check_android_shell_schema(builder, output, apk_sha, validator_sha)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        failures.append(str(error))

    manifest_format = None
    try:
        manifest_format = _check_download_renderer(rust, rust_sha, builder, validator_sha,
                                                   output=output, stable=stable_rehearsal)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        failures.append(str(error))
    if failures:
        raise RuntimeError("\n".join(failures))
    image = env.get("EMULEBB_LINUX_PREPARED_IMAGE")
    image_pattern = re.escape(prepared_native_ci.PREPARED) + r"@sha256:[0-9a-f]{64}"
    attestation = None
    local_image_evidence = None
    if not isinstance(image, str) or not re.fullmatch(image_pattern, image):
        failures.append("Release requires the exact prepared Builder image digest")
    else:
        builder_sha = pins["EMULEBB_BUILD_REF"]
        builder_tools = json.loads(_git(builder, "show", f"{builder_sha}:emule_workspace/release_assets/ci_linux/toolchain.json"))
        check_frontend_versions(toolchain, builder_tools)
        try:
            if local_image is None:
                attestation = prepared_native_ci.verify_attestation(image, builder_sha)
            else:
                from .linux_containers import LinuxDocker, docker_server_field
                from .local_prepared_image import verify_local_prepared_image

                with LinuxDocker() as docker:
                    architecture = docker_server_field(docker)
                    local_image_evidence = verify_local_prepared_image(
                        docker, output, local_image, source_sha=builder_sha, architecture=architecture, builder_repo=builder,
                    )
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            label = "attestation" if local_image is None else "local receipt"
            failures.append(f"Linux image {label} for Builder {builder_sha} failed: {error}")
    if failures:
        raise RuntimeError("\n".join(failures))

    return {
        "pins": pins,
        "releaseWorkflowSha256": hashlib.sha256(release_bytes).hexdigest(),
        "nightlyWorkflowSha256": hashlib.sha256(nightly_bytes).hexdigest(),
        "toolchainLockSha256": hashlib.sha256(toolchain_bytes).hexdigest(),
        "openapiSha256": contract_sha,
        "openapiMetadata": openapi_evidence,
        "apkSchema": schema,
        "androidShellSchema": shell_schema,
        **({"stableAndroidShellSchema": stable_shell_schema} if stable_rehearsal else {}),
        "candidateManifestFormat": manifest_format,
        "apkSignerSha256": signer,
        **({"localApkSignerSha256": local_apk_signer} if local_apk_signer is not None else {}),
        "preparedImage": image,
        "preparedImageAttestation": attestation,
        **({"localPreparedImage": local_image_evidence} if local_image_evidence is not None else {}),
    }


def _write_receipt(report: Path, receipt: dict) -> None:
    pending = report.with_suffix(".pending")
    pending.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    os.replace(pending, report)


def _file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _identity(rust: Path, rust_sha: str, policy: Path | None) -> dict:
    source_dir = Path(__file__).resolve().parent
    return {
        "rustSha": rust_sha,
        "rustTree": _git(rust, "rev-parse", f"{rust_sha}^{{tree}}").decode().strip(),
        "baseSha": _git(rust, "rev-parse", "refs/remotes/origin/main").decode().strip(),
        "deliveryPolicySha256": _file_sha256(policy) if policy is not None else None,
        "checkers": {name: _file_sha256(source_dir / name) for name in (
            "android_apk_candidate.py", "android_apk_qualification.py", "android_release_contract.py", "android_toolchain.py",
            "bsd_candidate.py", "cli.py", "linux_containers.py",
            "local_prepared_image.py", "local_release_android.py", "local_release_apk_runtime.py", "local_release_assembly.py",
            "local_release_gnu.py", "local_release_inputs.py",
            "local_release_linux.py", "local_release_linux_driver.py", "local_release_oci.py", "local_release_prepared_linux.py",
            "local_release_prepared_linux_driver.py",
            "local_release_native_driver.py", "release_candidate.py", "release_support.py", "release_workflow_contract.py",
        )},
        "python": platform.python_version(),
        "host": {"os": platform.system(), "machine": platform.machine()},
    }


def _paths_between(repo: Path, base: str, head: str) -> list[str]:
    _git(repo, "merge-base", "--is-ancestor", base, head)
    # Inspect both names of moved files so retiring an input cannot skip proof.
    names = _git(repo, "diff", "--no-renames", "--name-only", "-z", base, head).decode().split("\0")
    return sorted(name for name in names if name)


def release_proposal_checkouts(layout) -> dict[str, Path]:
    """Get the selected core workstream repositories from the resolved layout."""
    boundary = layout.emule_workspace_root / "workspaces/agents"
    return {name: path for name, field in CORE_REPOSITORY_FIELDS.items()
            if (path := getattr(layout, field, None)) is not None and path.is_relative_to(boundary)}


def _selected_sources(proposals: dict[str, Path], rust_sha: str, *, verify_remote: bool) -> dict:
    sources = {}
    base_ref = "refs/heads/main"
    for name, checkout in sorted(proposals.items()):
        if _git(checkout, "status", "--porcelain", "--untracked-files=all"):
            raise RuntimeError(f"{name}: release planning requires a clean proposal checkout")
        head = _git(checkout, "rev-parse", "HEAD").decode().strip()
        base = _git(checkout, "rev-parse", "refs/remotes/origin/main").decode().strip()
        ref = _git(checkout, "symbolic-ref", "--quiet", "HEAD").decode().strip()
        if name == "emulebb-rust" and head != rust_sha:
            raise RuntimeError("Selected Rust proposal checkout differs from --rust-sha")
        if verify_remote:
            remote = _git(checkout, "ls-remote", "--refs", "origin", base_ref, ref).decode().splitlines()
            remote_refs = {ref_name: sha for sha, ref_name in (line.split("\t", 1) for line in remote)}
            if remote_refs.get(base_ref) != base or remote_refs.get(ref) != head:
                raise RuntimeError(f"{name}: remote base or pushed proposal changed since local selection")
        sources[name] = {"headSha": head, "baseSha": base, "headRef": ref,
                         "changedPaths": _paths_between(checkout, base, head)}
    return sources


def _documentation_path(path: str) -> bool:
    return path in {"AGENTS.md", "README.md", "CONTRIBUTING.md"} or (path.startswith("docs/") and path.endswith(".md"))


def _coordinated_refresh(rust: Path, rust_sha: str, expected: tuple[str, str, str]) -> dict:
    builder, harness, image = expected
    if (any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value)
            for value in (builder, harness)) or not isinstance(image, str)
            or not re.fullmatch(re.escape(prepared_native_ci.PREPARED) + r"@sha256:[0-9a-f]{64}", image)):
        raise ValueError("Coordinated refresh requires full Builder and Harness SHAs and the immutable prepared image")
    callers = {name: _git(rust, "show", f"{rust_sha}:.github/workflows/{name}")
               for name in ("release.yml", "release-fedora.yml")}
    try:
        release, fedora = (yaml.safe_load(content) for content in callers.values())
    except yaml.YAMLError as error:
        raise RuntimeError("Coordinated refresh requires valid release caller YAML") from error
    if not isinstance(release, dict) or not isinstance(fedora, dict):
        raise RuntimeError("Coordinated refresh requires two release caller workflows")
    check_coordinated_provider_refresh(release, fedora, builder=builder, harness=harness, image=image)
    return {"expected": list(expected), "callerSha256": {
        name: hashlib.sha256(content).hexdigest() for name, content in callers.items()
    }}


def plan_release_checks(workspace: Path, rust_sha: str, *, proposals: dict[str, Path] | None = None,
                        verify_remote: bool = False, coordinated_refresh: tuple[str, str, str] | None = None) -> dict:
    """Select affected release evidence from the exact proposed change range."""
    if not re.fullmatch(r"[0-9a-f]{40}", rust_sha):
        raise ValueError("Pass the proposed Rust commit as a full lowercase SHA")
    rust = workspace / "repos/emulebb-rust"
    base = _git(rust, "rev-parse", "refs/remotes/origin/main").decode().strip()
    batch = _selected_sources(proposals, rust_sha, verify_remote=verify_remote) if proposals else {}
    rust_proposal = batch.get("emulebb-rust")
    if rust_proposal is not None and rust_proposal["baseSha"] != base:
        raise RuntimeError("Rust proposal and canonical source disagree on the current base")
    paths = rust_proposal["changedPaths"] if rust_proposal is not None else _paths_between(rust, base, rust_sha)
    evidence = {"inputs"}
    android = {"android-apk-admission", "android-apk-runtime"}
    for path in paths:
        if path.startswith(("android/", "crates/emulebb-android/")):
            evidence.update(android, {"android-native-shells"})
        elif path.startswith("webui/"):
            evidence.update(android, {"windows-x64"})
        elif not _documentation_path(path):
            evidence.update(FULL_RELEASE_EVIDENCE)
    providers = _changed_providers(batch)
    if providers:
        evidence.update(FULL_RELEASE_EVIDENCE)
    plan = {"rustSha": rust_sha, "baseSha": base, "changedPaths": paths, "proposals": batch,
            "requiredEvidence": sorted(evidence)}
    if coordinated_refresh is not None:
        plan["coordinatedRefresh"] = _coordinated_refresh(rust, rust_sha, coordinated_refresh)
    if providers:
        # WHY: A passing check of old pins cannot cover selected provider changes.
        # Reject the selection while planning, before starting any qualification.
        release = _release_workflow(_git(rust, "show", f"{rust_sha}:.github/workflows/release.yml"))
        _verify_proposal_pins(providers, release["env"])
    return plan


def _plan_digest(plan: dict) -> str:
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode("utf-8")).hexdigest()


def _changed_providers(batch: dict) -> dict[str, str]:
    return {name: proposal["headSha"] for name, proposal in batch.items()
            if name != "emulebb-rust" and any(not _documentation_path(path) for path in proposal["changedPaths"])}


def _verify_proposal_pins(providers: dict[str, str], pins: dict) -> None:
    failures = []
    for name, head in providers.items():
        roles = sorted(pin for pin, repo in PIN_REPOS.items() if repo == name)
        if any(pins.get(pin) == head for pin in roles):
            continue
        actual = []
        for pin in roles:
            value = pins.get(pin, "<missing>")
            if pin in pins and (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value)):
                value = "<invalid>"
            actual.append(f"{pin}={value}")
        failures.append(f"{name}: expected {head} in one of the release.yml pins, got {', '.join(actual)}")
    if failures:
        raise RuntimeError("Selected proposal revisions are absent from the release input pins:\n" + "\n".join(failures))


def check_inputs(workspace: Path, output: Path, rust_sha: str, *,
                 windows: Callable[[Path, dict], dict] | None = None,
                 linux: tuple[tuple[Path, Path], ...] = (),
                 linux_build: Callable[[dict], tuple[tuple[Path, Path], ...]] | None = None,
                 apk: Callable[[dict], dict] | None = None, apk_runtime: tuple[Path, ...] = (),
                 native_release_dir: Path | None = None,
                 native_platform_dirs: tuple[tuple[str, Path], ...] = (),
                 android_shell_dirs: tuple[tuple[str, Path], ...] = (),
                 oci_archives: tuple[tuple[str, Path], ...] = (),
                 oci_reports: tuple[tuple[str, str, Path], ...] = (),
                 policy: Path | None = None, proposals: dict[str, Path] | None = None,
                 local_prepared_image: Path | None = None, local_apk_signer: str | None = None,
                 coordinated_refresh: tuple[str, str, str] | None = None) -> Path:
    """Record every requested check and issue a pass only after all have succeeded."""
    if not re.fullmatch(r"[0-9a-f]{40}", rust_sha):
        raise ValueError("Pass the proposed Rust commit as a full lowercase SHA")
    if apk_runtime and apk is None:
        raise ValueError("Local Android runtime reports require admission of the same APK")
    if native_release_dir is not None and native_platform_dirs:
        raise ValueError("Select either one complete native release directory or per-platform directories")
    oci_requested = bool(oci_archives or oci_reports)
    if oci_requested and not (oci_archives and oci_reports and (native_release_dir is not None or native_platform_dirs)):
        raise ValueError("Local OCI images require both archives, their native reports and the exact native package inventory")
    rust = workspace / "repos/emulebb-rust"
    plan = None
    if proposals or coordinated_refresh is not None:
        plan = plan_release_checks(workspace, rust_sha, proposals=proposals, coordinated_refresh=coordinated_refresh)
    batch_plan = _plan_digest(plan) if plan is not None else None
    report = output / "reports" / "local-release-inputs" / f"{rust_sha[:12]}-{uuid4().hex[:12]}" / "report.json"
    report.parent.mkdir(parents=True)
    identity = _identity(rust, rust_sha, policy)
    input_options = {"local_image": local_prepared_image} if local_prepared_image is not None else {}
    if local_apk_signer is not None:
        input_options["local_apk_signer"] = local_apk_signer
    stages = {"inputs": lambda: _check_inputs(workspace, output, rust_sha, **input_options)}
    if windows is not None:
        stages["windows-x64"] = lambda: windows(report, receipt["stages"]["inputs"]["evidence"])
    if apk is not None:
        stages["android-apk-admission"] = lambda: apk(receipt["stages"]["inputs"]["evidence"])
    if apk_runtime:
        stages["android-apk-runtime"] = lambda: qualify_apk_runtime(
            workspace, output, receipt["stages"]["android-apk-admission"]["evidence"], apk_runtime,
        )
    if android_shell_dirs:
        stages["android-native-shells"] = lambda: qualify_android_shells(
            workspace, output, rust_sha, receipt["stages"]["inputs"]["evidence"], android_shell_dirs,
        )
    if native_release_dir is not None or native_platform_dirs:
        stages["native-release-packages"] = lambda: qualify_native_release_packages(
            workspace, output, rust_sha, receipt["stages"]["inputs"]["evidence"],
            native_release_dir if native_release_dir is not None else native_platform_dirs,
        )
    if oci_requested:
        stages["oci-release-images"] = lambda: qualify_oci_release_images(
            workspace, output, rust_sha, receipt["stages"]["inputs"]["evidence"],
            receipt["stages"]["native-release-packages"]["evidence"], oci_archives, oci_reports,
        )
    if linux or linux_build is not None:
        def qualify_linux() -> dict:
            inputs = receipt["stages"]["inputs"]["evidence"]
            paths = linux_build(inputs) if linux_build is not None else linux
            return qualify_linux_artifacts(workspace, output, rust_sha, inputs, paths)

        stages["linux-native"] = qualify_linux
    if all(stage in stages for stage in CANDIDATE_COMPONENTS.values()):
        stages["candidate-inventory"] = lambda: candidate_inventory(
            output, report.parent, rust_sha=rust_sha, inputs=receipt["stages"]["inputs"]["evidence"],
            **{key: receipt["stages"][stage]["evidence"] for key, stage in CANDIDATE_COMPONENTS.items()},
        )
        stages["candidate-assembly"] = lambda: candidate_notes(
            output, report.parent, receipt["stages"]["candidate-inventory"]["evidence"],
            receipt["stages"]["oci-release-images"]["evidence"], _release_renderer(rust, rust_sha),
        )
    receipt = {
        "schema": "emulebb.rust-local-release-inputs/2",
        "scope": "-and-".join(stages),
        "status": "running",
        "publicationEligible": False,
        "identity": identity,
        "proposalPlanSha256": batch_plan,
        "stages": {name: {"status": "pending"} for name in stages},
    }
    if plan is not None and "coordinatedRefresh" in plan:
        receipt["coordinatedRefresh"] = plan["coordinatedRefresh"]
    for name, run in stages.items():
        receipt["stages"][name] = {"status": "running"}
        _write_receipt(report, receipt)
        started = perf_counter()
        try:
            evidence = run()
        except BaseException as error:
            receipt["stages"][name] = {
                "status": "failed" if isinstance(error, Exception) else "interrupted",
                "seconds": round(perf_counter() - started, 3),
                "errorType": type(error).__name__,
            }
            receipt["status"] = receipt["stages"][name]["status"]
            _write_receipt(report, receipt)
            error.add_note(f"Local release evidence: {report}")
            raise
        receipt["stages"][name] = {
            "status": "passed", "seconds": round(perf_counter() - started, 3), "evidence": evidence,
        }
    if plan is not None:
        try:
            current = plan_release_checks(workspace, rust_sha, proposals=proposals, coordinated_refresh=coordinated_refresh)
            if _plan_digest(current) != batch_plan:
                raise RuntimeError("Local release batch changed during qualification")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            receipt["status"] = "stale"
            _write_receipt(report, receipt)
            raise
    receipt["status"] = "passed"
    _write_receipt(report, receipt)
    return report


def verify_receipt(workspace: Path, output: Path, rust_sha: str, report: Path, policy: Path, *,
                   require_windows: bool = False, require_apk: bool = False, for_pr: bool = False,
                   require_full_candidate: bool = False,
                   proposals: dict[str, Path] | None = None,
                   coordinated_refresh: tuple[str, str, str] | None = None) -> dict | None:
    """Fail if a requested local proof is stale, incomplete or has changed bytes."""
    if not re.fullmatch(r"[0-9a-f]{40}", rust_sha):
        raise ValueError("Pass the proposed Rust commit as a full lowercase SHA")
    output = output.resolve()
    expected_dir = output / "reports/local-release-inputs"
    report = _safe_path(expected_dir, report.absolute())
    if report.name != "report.json" or report.parent.parent != expected_dir or report.stat().st_size > 65536:
        raise RuntimeError("Choose the original local release receipt file")
    receipt = json.loads(report.read_bytes())
    rust = workspace / "repos/emulebb-rust"
    identity = _identity(rust, rust_sha, policy)
    if (receipt.get("schema") != "emulebb.rust-local-release-inputs/2"
            or receipt.get("identity") != identity or receipt.get("publicationEligible") is not False):
        raise RuntimeError("Local release receipt is stale or has the wrong identity")
    if receipt.get("status") != "passed":
        raise RuntimeError("Local release receipt did not pass all its requested stages")
    retained_refresh = receipt.get("coordinatedRefresh")
    if "coordinatedRefresh" in receipt or coordinated_refresh is not None:
        expected = retained_refresh.get("expected") if isinstance(retained_refresh, dict) else None
        if not isinstance(expected, list) or len(expected) != 3 or not all(isinstance(value, str) for value in expected):
            raise RuntimeError("Local release receipt lacks the selected coordinated refresh intent")
        if coordinated_refresh is not None and list(coordinated_refresh) != expected:
            raise RuntimeError("Local release receipt does not match the selected coordinated refresh intent")
        coordinated_refresh = tuple(expected)
    plan = None
    if for_pr or require_full_candidate or coordinated_refresh is not None:
        plan = plan_release_checks(workspace, rust_sha, proposals=proposals,
                                   verify_remote=for_pr or require_full_candidate, coordinated_refresh=coordinated_refresh)
        if coordinated_refresh is not None and retained_refresh != plan.get("coordinatedRefresh"):
            raise RuntimeError("Local release receipt does not match the exact coordinated caller inputs")
        if (proposals or coordinated_refresh is not None) and receipt.get("proposalPlanSha256") != _plan_digest(plan):
            raise RuntimeError("Local release receipt does not match the selected batch revisions")
    # The checked head itself is the integration tree only when it contains the
    # selected base. Do not transfer evidence from a divergent topic.
    _git(rust, "merge-base", "--is-ancestor", identity["baseSha"], rust_sha)
    stages = receipt.get("stages", {})
    if stages.get("inputs", {}).get("status") != "passed":
        raise RuntimeError("Local release inputs did not pass")
    input_evidence = stages["inputs"]["evidence"]
    image_receipt = input_evidence.get("localPreparedImage")
    local_apk_signer = input_evidence.get("localApkSignerSha256")
    if plan is not None or image_receipt is not None or local_apk_signer is not None:
        options = {"local_image": _safe_path(output, output / image_receipt["path"])} if image_receipt is not None else {}
        if local_apk_signer is not None:
            options["local_apk_signer"] = local_apk_signer
        if _check_inputs(workspace, output, rust_sha, **options) != input_evidence:
            raise RuntimeError("Local release input evidence differs from the selected sources and pins")
    else:
        _check_profile_fixtures(workspace / "repos", rust_sha, input_evidence.get("pins", {}), replay=True)
    if plan is not None and plan["proposals"]:
        _verify_proposal_pins(_changed_providers(plan["proposals"]), stages["inputs"]["evidence"]["pins"])
    android_shells = stages.get("android-native-shells")
    if android_shells is not None:
        if android_shells.get("status") != "passed":
            raise RuntimeError("Local Android native shell evidence did not pass")
        expected = android_shells["evidence"]
        directories = tuple((abi, output / path) for abi, path in expected["directories"].items())
        if qualify_android_shells(workspace, output, rust_sha, stages["inputs"]["evidence"], directories) != expected:
            raise RuntimeError("Local Android native shell evidence bytes changed")
    native_release = stages.get("native-release-packages")
    if native_release is not None:
        if native_release.get("status") != "passed":
            raise RuntimeError("Local native release package inventory did not pass")
        expected = native_release["evidence"]
        actual = qualify_native_release_packages(workspace, output, rust_sha, stages["inputs"]["evidence"],
                                                tuple((platform, output / path) for platform, path
                                                      in expected["releaseDirs"].items()))
        if actual != expected:
            raise RuntimeError("Local native release package inventory bytes changed")
    oci_release = stages.get("oci-release-images")
    if oci_release is not None:
        if native_release is None or oci_release.get("status") != "passed":
            raise RuntimeError("Local OCI qualification requires passed native packages and OCI image evidence")
        expected = oci_release["evidence"]
        images = expected["images"]
        archives = tuple((variant, output / image["archive"]) for variant, image in images.items())
        reports = tuple((variant, cpu, output / item["path"]) for variant, image in images.items()
                        for cpu, item in image["reports"].items())
        actual = qualify_oci_release_images(workspace, output, rust_sha, stages["inputs"]["evidence"],
                                            native_release["evidence"], archives, reports)
        if actual != expected:
            raise RuntimeError("Local OCI release image or validation evidence bytes changed")
    linux = stages.get("linux-native")
    if linux is not None:
        if linux.get("status") != "passed":
            raise RuntimeError("Local Linux qualification did not pass")
        artifacts = linux["evidence"]["artifacts"]
        actual = qualify_linux_artifacts(workspace, output, rust_sha, stages["inputs"]["evidence"], tuple(
            (_safe_path(output, output / item["archive"]), _safe_path(output, output / item["smoke"]))
            for item in artifacts
        ))
        if actual != linux["evidence"]:
            raise RuntimeError("Local Linux release proof bytes changed")
    apk = stages.get("android-apk-admission")
    if apk is not None:
        if apk.get("status") != "passed":
            raise RuntimeError("Local Android APK admission did not pass")
        evidence = apk["evidence"]
        inputs = stages["inputs"]["evidence"]
        if (evidence.get("runtimeExecution") != "not-run"
                or evidence.get("harnessSha") != inputs["pins"]["EMULEBB_APK_BUILD_TESTS_REF"]
                or evidence.get("signerSha256") != _local_apk_signer(inputs)
                or evidence.get("source") != _release_materials(rust_sha, inputs["pins"], "EMULEBB_APK_BUILD_REF")):
            raise RuntimeError("Local Android APK admission differs from its exact inputs")
        for key in ("apk", "manifest", "sbom"):
            path = _safe_path(output, output / evidence[key])
            if _file_sha256(path) != evidence[key + "Sha256"]:
                raise RuntimeError(f"Local Android APK {key} bytes changed")
    elif require_apk:
        raise RuntimeError("The selected changes require local Android APK admission")
    apk_runtime = stages.get("android-apk-runtime")
    if apk_runtime is not None:
        if apk is None or apk_runtime.get("status") != "passed":
            raise RuntimeError("Local Android runtime qualification requires passed APK admission and runtime evidence")
        admission = apk["evidence"]
        actual_admission = admit_local_apk(
            workspace, output, rust_sha, stages["inputs"]["evidence"],
            manifest=output / admission["manifest"], manifest_sha256=admission["manifestSha256"],
            apk_sha256=admission["apkSha256"], version_code=admission["versionCode"],
        )
        if actual_admission != admission:
            raise RuntimeError("Local Android runtime admission differs from the retained APK")
        expected = apk_runtime["evidence"]
        paths = tuple(output / item["path"] for item in expected["reports"])
        if qualify_apk_runtime(workspace, output, actual_admission, paths) != expected:
            raise RuntimeError("Local Android runtime evidence bytes changed")
    inventory = stages.get("candidate-inventory")
    if inventory is not None:
        if inventory.get("status") != "passed" or any(stages.get(stage, {}).get("status") != "passed"
                                                      for stage in CANDIDATE_COMPONENTS.values()):
            raise RuntimeError("Local assembly inventory requires every verified candidate component")
        actual = candidate_inventory(output, report.parent, rust_sha=rust_sha, inputs=stages["inputs"]["evidence"],
                                     **{key: stages[stage]["evidence"] for key, stage in CANDIDATE_COMPONENTS.items()},
                                     verify=True)
        if actual != inventory["evidence"]:
            raise RuntimeError("Local candidate inventory and checksum evidence changed")
    assembly = stages.get("candidate-assembly")
    if assembly is not None:
        if assembly.get("status") != "passed" or inventory is None:
            raise RuntimeError("Local candidate assembly requires the verified artifact inventory")
        actual = candidate_notes(output, report.parent, inventory["evidence"], stages["oci-release-images"]["evidence"],
                                 _release_renderer(rust, rust_sha), verify=True)
        if actual != assembly["evidence"]:
            raise RuntimeError("Local release notes evidence changed")
    if require_full_candidate:
        # WHY: the portable Linux pair covers one CPU. A complete release
        # requires the verified package inventory and OCI proofs independently.
        satisfied = {"inputs"}
        for stage in FULL_RELEASE_EVIDENCE:
            if stages.get(stage) is not None:
                satisfied.add(stage)
        if native_release is not None or stages.get("windows-x64", {}).get("status") == "passed":
            satisfied.add("windows-x64")
        missing = set(plan["requiredEvidence"]) - satisfied
        if missing:
            raise RuntimeError("Full local candidate still requires evidence for " + ", ".join(sorted(missing)))
        if image_receipt is not None and (native_release is None or
                native_release["evidence"].get("localPreparedPackages", {}).keys() != PREPARED_LINUX_PLATFORMS.keys()):
            raise RuntimeError("Local prepared image proof requires native package execution linkage for both CPUs")
    windows = stages.get("windows-x64")
    if windows is None:
        if require_windows and native_release is None:
            raise RuntimeError("The selected changes require Windows x64 package evidence")
        return plan
    if windows.get("status") != "passed":
        raise RuntimeError("Local Windows x64 package did not pass")
    evidence = windows["evidence"]
    package = _safe_path(output / "release", output / evidence["package"])
    smoke = _safe_path(report.parent, report.parent / evidence["smoke"])
    manifest = _safe_path(output / "release", package.with_name(package.name + ".manifest.json"))
    sbom = _safe_path(output / "release", package.with_name(package_sbom(package.name)))
    if any(_file_sha256(path) != evidence[key] for path, key in (
        (package, "sha256"), (manifest, "packageManifestSha256"),
        (sbom, "sbomSha256"), (smoke, "smokeSha256"),
    )):
        raise RuntimeError("Local Windows package or smoke receipt bytes changed")
    return plan


def create_release_pull_request(layout, *, repository: str, approved_head: str, rust_sha: str,
                                receipt: Path, title: str, body: Path, draft: bool,
                                coordinated_refresh: tuple[str, str, str] | None = None) -> str:
    """Open one approved release batch PR after verifying its original evidence."""
    proposals = release_proposal_checkouts(layout)
    if "emulebb-rust" not in proposals or repository not in proposals:
        raise RuntimeError("Release PR creation requires the Rust and target repositories in one registered workstream")
    checkout = proposals[repository]
    if re.fullmatch(r"[0-9a-f]{40}", approved_head) is None:
        raise ValueError("Pass the full approved repository head SHA")
    if _git(checkout, "rev-parse", "HEAD").decode().strip() != approved_head:
        raise RuntimeError("Target checkout differs from the approved PR head")
    sources = _selected_sources(proposals, rust_sha, verify_remote=False)
    for name, source in sources.items():
        revisions = f"{source['baseSha']}..{source['headSha']}"
        count = int(_git(proposals[name], "rev-list", "--count", revisions))
        if count > 100 or (name == repository and count == 0):
            raise RuntimeError(f"{name}: {count} proposal commits against main, expected 1 to 100 for PR creation")
    refresh_options = {"coordinated_refresh": coordinated_refresh} if coordinated_refresh is not None else {}
    plan = verify_receipt(layout.emule_workspace_root, layout.output_root, rust_sha, receipt,
                          layout.tooling_repo_root / "docs/reference/DELIVERY-POLICY.md",
                          for_pr=True, proposals=proposals, **refresh_options)
    if plan is None or plan["proposals"][repository]["headSha"] != approved_head:
        raise RuntimeError("Verified release evidence differs from the approved PR head")
    if plan["proposals"] != sources:
        raise RuntimeError("The selected batch changed during PR verification")
    # WHY: artifact verification may take time. Recheck live refs immediately
    # before the GitHub write so an old receipt cannot authorize a moved branch.
    if _selected_sources(proposals, rust_sha, verify_remote=True) != sources:
        raise RuntimeError("The selected batch changed during PR verification")
    target = sources[repository]
    command = ["gh", "pr", "create", "--repo", f"emulebb/{repository}", "--base", "main",
               "--head", target["headRef"].removeprefix("refs/heads/"), "--title", title,
               "--body-file", str(body.resolve())]
    if draft:
        command.append("--draft")
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=60)
    if result.returncode:
        raise RuntimeError(f"GitHub rejected the release PR: {result.stderr.strip()}")
    return result.stdout.strip()


def qualify_apk_runtime(workspace: Path, output: Path, admission: dict, reports: tuple[Path, ...]) -> dict:
    """Recheck the retained owned guest reports with the admitted APK's pinned Harness."""
    from .local_release_apk_runtime import verify_local_apk_runtime

    scratch_root = output / "tmp"
    scratch_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch_root, prefix="local-apk-runtime-") as temporary:
        harness = Path(temporary) / "harness"
        _checkout(workspace / "repos/emulebb-build-tests", admission["harnessSha"], harness)
        executor_sha = _git(Path(__file__).resolve().parents[1], "rev-parse", "HEAD").decode().strip()
        return verify_local_apk_runtime(output, admission, harness, reports, executor_sha=executor_sha)


def qualify_native_release_packages(workspace: Path, output: Path, rust_sha: str, inputs: dict,
                                    release_dirs: Path | tuple[tuple[str, Path], ...]) -> dict:
    """Check the complete native portion of a release against its exact package inventory."""
    from .local_release_prepared_linux import verify_local_image_packages

    output = output.resolve()
    version = _local_release_version(workspace / "repos/emulebb-rust", rust_sha)
    required = package_layout(version)
    if isinstance(release_dirs, Path):
        selected = dict.fromkeys(required, release_dirs)
    else:
        selected = dict(release_dirs)
        if len(selected) != len(release_dirs) or selected.keys() != required.keys():
            raise RuntimeError("Local native release requires one directory per supported platform")
    pins = inputs["pins"]
    source = {**_release_materials(rust_sha, pins, "EMULEBB_BUILD_REF"),
              "emulebbBuildTests": pins["EMULEBB_BUILD_TESTS_REF"]}
    platforms = {}
    retained_dirs = {}
    local_prepared = {}
    for platform in required:
        release_dir = _safe_path(output, selected[platform].absolute())
        if release_dir.name != f"rust-v{version}":
            raise RuntimeError(f"Local {platform} release directory differs from the exact candidate version")
        smoke = release_dir / f"emulebb-rust-v{version}-package-smoke-{platform}.json"
        platforms[platform] = verify_local_native_packages(release_dir, smoke, platform=platform, version=version,
                                                            source=source, channel="nightly")
        retained_dirs[platform] = release_dir.relative_to(output).as_posix()
        if "localPreparedImage" in inputs and platform in PREPARED_LINUX_PLATFORMS:
            local_prepared[platform] = verify_local_image_packages(
                output, release_dir, version=version, rust_sha=rust_sha, inputs=inputs,
                architecture=PREPARED_LINUX_PLATFORMS[platform], builder_repo=workspace / "repos/emulebb-build",
            )
    result = {"releaseDirs": retained_dirs, "version": version, "platforms": platforms}
    if local_prepared:
        result["localPreparedPackages"] = local_prepared
    return result


def qualify_android_shells(workspace: Path, output: Path, rust_sha: str, inputs: dict,
                            directories: tuple[tuple[str, Path], ...]) -> dict:
    """Recheck the release-pinned shell producer, exact bundles and compile/ELF proofs."""
    output = output.resolve()
    selected = {abi: _safe_path(output, directory.absolute()) for abi, directory in directories}
    if len(selected) != len(directories) or selected.keys() != android_package.TARGETS.keys():
        raise RuntimeError("Local Android shell proof requires one directory per supported ABI")
    version = _local_release_version(workspace / "repos/emulebb-rust", rust_sha)
    source = _release_materials(rust_sha, inputs["pins"], "EMULEBB_BUILD_REF")
    scratch = output / "tmp"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="local-android-shell-") as temporary:
        producer = Path(temporary) / "builder"
        _checkout(workspace / "repos/emulebb-build", source["emulebbBuild"], producer)
        packages = verify_local_android_shells(selected, version=version, source=source, producer_root=producer)
    return {"directories": {abi: path.relative_to(output).as_posix() for abi, path in selected.items()},
            "version": version, "packages": packages}


def qualify_oci_release_images(workspace: Path, output: Path, rust_sha: str, inputs: dict, native: dict,
                               archives: tuple[tuple[str, Path], ...],
                               reports: tuple[tuple[str, str, Path], ...]) -> dict:
    """Recheck both OCI archives and the exact native evidence for each CPU."""
    from .local_release_oci import verify_local_release_oci

    images = dict(archives)
    validations = {(variant, cpu): path for variant, cpu, path in reports}
    if len(images) != len(archives) or len(validations) != len(reports):
        raise RuntimeError("Local OCI release evidence repeats an archive variant or CPU report")
    pins = inputs["pins"]
    source = {**_release_materials(rust_sha, pins, "EMULEBB_BUILD_REF"),
              "emulebbBuildTests": pins["EMULEBB_BUILD_TESTS_REF"]}
    scratch = output / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="local-release-oci-") as temporary:
        root = Path(temporary)
        _checkout(workspace / "repos/emulebb-rust", rust_sha, root / "rust")
        _checkout(workspace / "repos/emulebb-build-tests", source["emulebbBuildTests"], root / "harness")
        return verify_local_release_oci(output, native, images, validations, version=native["version"], source=source,
                                        rust=root / "rust", harness=root / "harness")


def qualify_linux_artifacts(workspace: Path, output: Path, rust_sha: str, inputs: dict,
                            paths: tuple[tuple[Path, Path], ...]) -> dict:
    """Prove matching GNU and musl portable packages on at least one native CPU."""
    pins = inputs["pins"]
    contract = _git(workspace / "repos/emulebb-tooling", "show", f"{pins['EMULEBB_TOOLING_REF']}:{OPENAPI}")
    source = {**_release_materials(rust_sha, pins, "EMULEBB_BUILD_REF"),
              "emulebbBuildTests": pins["EMULEBB_BUILD_TESTS_REF"]}
    cargo = tomllib.loads(_git(workspace / "repos/emulebb-rust", "show", f"{rust_sha}:Cargo.toml").decode())
    cargo_version = cargo["workspace"]["package"]["version"]
    artifacts = []
    for archive, smoke in paths:
        match = re.fullmatch(r"emulebb-rust-v(.+)-linux-(amd64|arm64)-(gnu|musl)\.tar\.zst", archive.name)
        if match is None:
            raise RuntimeError("Local Linux qualification requires canonical portable Linux packages")
        version, architecture, libc = match.groups()
        if version != cargo_version and not matches_rust_nightly(version, base=cargo_version, source=rust_sha):
            raise RuntimeError("Local Linux release version differs from the selected Rust source")
        artifacts.append(verify_local_linux_archive(
            output, archive, smoke, version=version, source=source, openapi_sha256=inputs["openapiSha256"],
            contract=contract, architecture=architecture, libc=libc,
        ))
    targets = {(item["architecture"], item["libc"]) for item in artifacts}
    cpus = {architecture for architecture, _ in targets}
    if (not cpus or len(targets) != len(artifacts) or len({item["version"] for item in artifacts}) != 1
            or targets != {(architecture, libc) for architecture in cpus for libc in ("gnu", "musl")}):
        raise RuntimeError("Local Linux qualification requires one matching GNU/musl pair per native CPU")
    return {"artifacts": sorted(artifacts, key=lambda item: (item["architecture"], item["libc"]))}


def _release_materials(rust_sha: str, pins: dict[str, str], builder_pin: str) -> dict[str, str]:
    return {
        "emulebbRust": rust_sha, "emulebbBuild": pins[builder_pin],
        "emulebbTooling": pins["EMULEBB_TOOLING_REF"], "emulebbMiniupnp": pins["MINIUPNP_REF"],
        "emulebbLibpcpnatpmp": pins["PCPNATPMP_REF"],
    }


def _local_release_version(rust: Path, rust_sha: str) -> str:
    cargo = tomllib.loads(_git(rust, "show", f"{rust_sha}:Cargo.toml").decode())
    return rust_nightly_version(cargo["workspace"]["package"]["version"], "20000101", rust_sha)


def build_local_linux(workspace: Path, output: Path, evidence: dict,
                      rust_sha: str, workspace_name: str, rust: Path) -> tuple[tuple[Path, Path], ...]:
    """Build both portable libc variants with the pinned producer and runtime Harness."""
    if _git(rust, "rev-parse", "HEAD").decode().strip() != rust_sha or _git(rust, "status", "--porcelain"):
        raise RuntimeError("Select a clean managed Rust checkout at --rust-sha for native qualification")
    pins = evidence["pins"]
    sources = {
        "builder": "EMULEBB_BUILD_REF", "harness": "EMULEBB_BUILD_TESTS_REF", "tooling": "EMULEBB_TOOLING_REF",
        "miniupnp": "MINIUPNP_REF", "pcpnatpmp": "PCPNATPMP_REF",
    }
    environment = {
        key: value for key, value in git_environment().items()
        if not key.upper().startswith(("GITHUB_", "GH_", "ACTIONS_", "RUNNER_", "PYTHONPATH", "PYTHONHOME"))
    }
    scratch = output / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="local-release-linux-") as temporary:
        root = Path(temporary)
        for name, pin in sources.items():
            _checkout(workspace / "repos" / PIN_REPOS[pin], pins[pin], root / name, portable=name in {"harness", "tooling"})
        contract = root / "tooling" / OPENAPI
        if _file_sha256(contract) != evidence["openapiSha256"]:
            raise RuntimeError("Local Linux runtime would mount a different OpenAPI digest")
        version = _local_release_version(rust, rust_sha)
        artifact_paths = root / "linux-artifacts.json"
        environment.update(EMULEBB_RUST_REPO=str(rust), EMULEBB_TOOLING_REPO=str(root / "tooling"),
                           MINIUPNP_ROOT=str(root / "miniupnp"), PCPNATPMP_ROOT=str(root / "pcpnatpmp"),
                           TMP=temporary, TEMP=temporary, TMPDIR=temporary)
        subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("local_release_linux_driver.py")),
                        str(root / "builder"), str(root / "harness"), version, workspace_name, str(artifact_paths)],
                       cwd=root / "builder", env=environment, check=True)
        return tuple((Path(archive), Path(smoke)) for archive, smoke in json.loads(artifact_paths.read_bytes()))


def _local_apk_signer(inputs: dict) -> str:
    return inputs.get("localApkSignerSha256", inputs["apkSignerSha256"])


def admit_local_apk(workspace: Path, output: Path, rust_sha: str, inputs: dict, *, manifest: Path,
                    manifest_sha256: str, apk_sha256: str, version_code: int) -> dict:
    """Admit retained release-flavor APK bytes with the pinned runtime Harness."""
    if any(re.fullmatch(r"[0-9a-f]{64}", digest) is None for digest in (manifest_sha256, apk_sha256)):
        raise ValueError("APK admission requires independent lowercase SHA-256 digests")
    if type(version_code) is not int or not 1 <= version_code <= 2_100_000_000:
        raise ValueError("APK admission requires the independent Android version code")
    output = output.resolve()
    manifest = _safe_path(output, manifest.absolute())
    match = re.fullmatch(r"emulebb-rust-v(.+)-android-universal\.apk\.manifest\.json", manifest.name)
    if match is None:
        raise RuntimeError("APK admission requires a canonical universal APK manifest")
    version = match[1]
    android_package.identity(version, "nightly", rust_sha)
    repos = workspace / "repos"
    cargo = tomllib.loads(_git(repos / "emulebb-rust", "show", f"{rust_sha}:Cargo.toml").decode())
    if not matches_rust_nightly(version, base=cargo["workspace"]["package"]["version"]):
        raise RuntimeError("APK release version differs from the selected Cargo version")
    names = android_apk.public_names(version)
    apk = _safe_path(output, manifest.with_name(names["apk"]))
    sbom = _safe_path(output, manifest.with_name(names["sbom"]))
    pins = inputs["pins"]
    materials = _release_materials(rust_sha, pins, "EMULEBB_APK_BUILD_REF")
    harness_sha = pins["EMULEBB_APK_BUILD_TESTS_REF"]
    signer = _local_apk_signer(inputs)
    scratch = output / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="local-release-apk-") as temporary:
        harness = Path(temporary) / "harness"
        _checkout(repos / "emulebb-build-tests", harness_sha, harness)
        _checked_checkout(harness, harness_sha, "Local APK Harness")
        owner = _safe_path(harness, harness / "emule_test_harness/android_apk_lifecycle.py")
        admit = runpy.run_path(str(owner)).get("admit_payload")
        if not callable(admit):
            raise RuntimeError("The selected Harness does not export signed APK admission")
        value = admit(manifest.parent, names["manifest"], source_sha=rust_sha, manifest_sha256=manifest_sha256,
                      expected_cert_sha256=signer)
        _checked_checkout(harness, harness_sha, "Local APK Harness")
    identity = {"sourceRevision": rust_sha, "version": version, "channel": "nightly"}
    if value.get("origin") != "local-development" or "workflow" not in value or value["workflow"] is not None:
        raise RuntimeError("Local APK admission requires explicit local-development provenance")
    if (value.get("sourceDirty") is not False or value.get("buildIdentity") != identity
            or type(value.get("versionCode")) is not int or value["versionCode"] != version_code
            or value.get("runtimeExecution") != "not-run" or value.get("signerSha256") != signer):
        raise RuntimeError("Signed APK does not match the selected local release identity")
    if _material_commits(value.get("source")) != materials:
        raise RuntimeError("Signed APK does not match the pinned production sources")
    if value["apk"].get("path") != apk.name or value["apk"].get("sha256") != apk_sha256:
        raise RuntimeError("Signed APK does not match the independent payload digest")
    sbom_sha256 = _file_sha256(sbom)
    if (value.get("sbom") != sbom.name or value.get("sbomSha256") != sbom_sha256
            or _read(sbom).get("spdxVersion") != "SPDX-2.3"):
        raise RuntimeError("Signed APK SBOM does not match the verified manifest")
    return {
        "apk": apk.relative_to(output).as_posix(), "apkSha256": apk_sha256,
        "manifest": manifest.relative_to(output).as_posix(), "manifestSha256": manifest_sha256,
        "sbom": sbom.relative_to(output).as_posix(), "sbomSha256": sbom_sha256,
        "source": materials, "harnessSha": harness_sha, "signerSha256": signer,
        "version": version, "versionCode": version_code, "runtimeExecution": "not-run",
    }


def qualify_windows(workspace: Path, output: Path, report: Path, evidence: dict,
                    rust_sha: str, workspace_name: str, rust: Path) -> dict:
    """Build and smoke the proposed Windows package with its exact release support."""
    if platform.system() != "Windows" or platform.machine().lower() not in {"amd64", "x86_64"}:
        raise RuntimeError("Windows x64 qualification requires a Windows x64 host")
    from .config import resolve_required_cargo_target_dir

    resolve_required_cargo_target_dir(output)
    pins = evidence["pins"]
    if _git(rust, "rev-parse", "HEAD").decode().strip() != rust_sha or _git(rust, "status", "--porcelain"):
        raise RuntimeError("Select a clean managed Rust checkout at --rust-sha for native qualification")
    sources = {
        "builder": ("emulebb-build", pins["EMULEBB_BUILD_REF"]),
        "harness": ("emulebb-build-tests", pins["EMULEBB_BUILD_TESTS_REF"]),
        "tooling": ("emulebb-tooling", pins["EMULEBB_TOOLING_REF"]),
        "miniupnp": (PIN_REPOS["MINIUPNP_REF"], pins["MINIUPNP_REF"]),
        "pcpnatpmp": (PIN_REPOS["PCPNATPMP_REF"], pins["PCPNATPMP_REF"]),
    }
    environment = {
        key: value for key, value in git_environment().items()
        if not key.upper().startswith(("GITHUB_", "GH_", "ACTIONS_", "RUNNER_", "PYTHONPATH", "PYTHONHOME"))
    }
    scratch_root = output / "tmp"
    scratch_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch_root, prefix="local-release-") as temporary:
        root = Path(temporary)
        for name, (repo, sha) in sources.items():
            _checkout(workspace / "repos" / repo, sha, root / name)
        toolchain = tomllib.loads((rust / "rust-toolchain.toml").read_text(encoding="utf-8"))
        # A reserved test date keeps these bytes away from publication output.
        version = _local_release_version(rust, rust_sha)
        release_dir = output / "release" / f"rust-v{version}"
        smoke_receipt = report.with_name("windows-x64-smoke.json")
        environment.update(
            EMULEBB_RUST_REPO=str(rust),
            EMULEBB_TOOLING_REPO=str(root / "tooling"),
            MINIUPNP_ROOT=str(root / "miniupnp"),
            PCPNATPMP_ROOT=str(root / "pcpnatpmp"),
            EMULEBB_REST_OPENAPI_CONTRACT_PATH=str(root / "tooling" / OPENAPI),
            EMULEBB_RELEASE_VERSION=version,
            EMULEBB_RELEASE_CHANNEL="nightly",
            EMULEBB_SOURCE_REVISION=rust_sha,
            RUSTUP_TOOLCHAIN=toolchain["toolchain"]["channel"],
            TMP=temporary, TEMP=temporary, TMPDIR=temporary,
        )
        subprocess.run(
            [sys.executable, "-B", str(Path(__file__).with_name("local_release_native_driver.py")),
             str(root / "builder"), version, workspace_name],
            cwd=root / "builder", env=environment, check=True,
        )
        subprocess.run(
            [sys.executable, "-B", str(root / "harness/scripts/smoke-rust-release-package.py"),
             "--release-dir", str(release_dir), "--release-version", version, "--rust-repo", str(rust),
             "--expected-source-sha", rust_sha, "--expected-channel", "nightly", "--target-os", "windows",
             "--platform", "x64", "--verify-profile-ownership", "--render-webui", "--report-path", str(smoke_receipt)],
            cwd=root / "harness", env=environment, stdout=subprocess.DEVNULL, check=True,
        )
        return _windows_package_evidence(output, release_dir, smoke_receipt, version, rust_sha, pins)


def admit_windows_smoke(workspace: Path, output: Path, report: Path, evidence: dict,
                        rust_sha: str, smoke: Path) -> dict:
    """Check retained Windows smoke and package bytes against freshly resolved pins."""
    retained = _safe_path(output / "reports/local-release-inputs", smoke.absolute())
    version = _local_release_version(workspace / "repos/emulebb-rust", rust_sha)
    release_dir = _safe_path(output / "release", output / "release" / f"rust-v{version}")
    staged = report.with_name("windows-x64-smoke.json")
    shutil.copyfile(retained, staged)
    return _windows_package_evidence(output, release_dir, staged, version, rust_sha, evidence["pins"])


def _windows_package_evidence(output: Path, release_dir: Path, smoke: Path, version: str,
                              rust_sha: str, pins: dict[str, str]) -> dict:
    source = {**_release_materials(rust_sha, pins, "EMULEBB_BUILD_REF"),
              "emulebbBuildTests": pins["EMULEBB_BUILD_TESTS_REF"]}
    proof = verify_local_windows_package(release_dir, smoke, version=version, channel="nightly", source=source)
    return {
        "package": (release_dir / proof["asset"]).relative_to(output).as_posix(),
        "sha256": proof["sha256"], "packageManifestSha256": proof["packageManifestSha256"],
        "sbomSha256": proof["sbomSha256"], "smoke": smoke.name, "smokeSha256": proof["smokeSha256"],
    }
