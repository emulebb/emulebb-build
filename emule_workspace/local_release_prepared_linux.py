"""Produce local GNU release packages using the release-pinned prepared image."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import time
import tomllib
from uuid import uuid4

import yaml

from . import prepared_native_ci as prepared
from .config import resolve_required_workspace_roots
from .linux_containers import LinuxDocker, _builder_user, run_owned_container
from .platform_profiles import package_layout
from .release import _sha256, _sha256sums_text
from .release_candidate import SHA, _fields, _positive, _read, _validate_package, package_sbom
from .workstreams import _safe_path


SOURCE_PINS = {"build": "EMULEBB_BUILD_REF", "tooling": "EMULEBB_TOOLING_REF",
               "miniupnp": "MINIUPNP_REF", "pcpnatpmp": "PCPNATPMP_REF"}
PACKAGE_MATERIALS = {"rust": "emulebbRust", "build": "emulebbBuild", "tooling": "emulebbTooling",
                     "miniupnp": "emulebbMiniupnp", "pcpnatpmp": "emulebbLibpcpnatpmp"}
SOURCE_ENV = {"rust": "EMULEBB_RUST_REPO", "tooling": "EMULEBB_TOOLING_REPO",
              "miniupnp": "MINIUPNP_ROOT", "pcpnatpmp": "PCPNATPMP_ROOT"}
OPENAPI = "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"


def _checked_sources(workspace: Path, output: Path, sources: dict[str, Path], *, rust_sha: str,
                     builder_sha: str, image: str, version: str) -> tuple[dict[str, Path], dict[str, str], str]:
    prepared_image = re.escape(prepared.PREPARED) + r"@sha256:[0-9a-f]{64}"
    if (set(sources) != PACKAGE_MATERIALS.keys() or SHA.fullmatch(rust_sha) is None
            or SHA.fullmatch(builder_sha) is None or re.fullmatch(prepared_image, image) is None):
        raise ValueError("Local GNU packaging requires exact Rust/Builder SHAs, source roots and a dedicated image digest")
    boundaries = (workspace / "repos", workspace / "workspaces", output)
    roots = {}
    for name, source in sources.items():
        source = source.absolute()
        boundary = next((root for root in boundaries if source.is_relative_to(root)), None)
        if boundary is None:
            raise RuntimeError("Local GNU source snapshots must stay inside managed workspace or output roots")
        root = _safe_path(boundary, source)
        metadata = _safe_path(root, root / ".git")
        if not metadata.is_dir() or (metadata / "objects/info/alternates").exists():
            raise RuntimeError("Local GNU packaging requires self-contained source snapshots without Git alternates")
        roots[name] = root
    if len(set(roots.values())) != len(roots):
        raise RuntimeError("Local GNU packaging requires distinct source roots")
    revisions = prepared.snapshot(roots)
    rust = roots["rust"]
    release = yaml.safe_load((rust / ".github/workflows/release.yml").read_bytes())["env"]
    if (revisions["rust"] != rust_sha or revisions["build"] != builder_sha
            or any(revisions[name] != release[pin] for name, pin in SOURCE_PINS.items())
            or image != release["EMULEBB_LINUX_PREPARED_IMAGE"]):
        raise RuntimeError("Local GNU source or image differs from the proposed Rust release pins")
    cargo = tomllib.loads((rust / "Cargo.toml").read_text(encoding="utf-8"))
    base = cargo["workspace"]["package"]["version"]
    version_match = re.fullmatch(re.escape(base) + r"\.nightly\.\d{8}\.g([0-9a-f]{7,40})", version)
    if version_match is None or not rust_sha.startswith(version_match[1]):
        raise ValueError("Local GNU package version must bind the proposed Rust commit and Cargo version")
    product_tools = _read(rust / "tools/ci-toolchain.json")
    builder_tools = _read(roots["build"] / "emule_workspace/release_assets/ci_linux/toolchain.json")
    channel = tomllib.loads((rust / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
    if (any(product_tools.get(name) != builder_tools[name]["version"] for name in ("node", "npm"))
            or product_tools.get("python") != "3.15.2" or channel != "1.98.1"):
        raise RuntimeError("Prepared toolchain versions differ from the proposed Rust release pins")
    contract_sha = _sha256(roots["tooling"] / OPENAPI)
    if contract_sha != product_tools["openapi_sha256"]:
        raise RuntimeError("Mounted Tooling OpenAPI bytes differ from the proposed Rust release digest")
    return roots, revisions, contract_sha


def _check_packages(release: Path, version: str, architecture: str, revisions: dict[str, str]) -> tuple[str, ...]:
    platform_name, image_cpu = {"amd64": ("linux-x64", "x86_64"), "arm64": ("linux-arm64", "aarch64")}[architecture]
    materials = {material: revisions[name] for name, material in PACKAGE_MATERIALS.items()}
    assets = package_layout(version)[platform_name]
    members = (*assets, *(name + ".manifest.json" for name in assets), *(package_sbom(name) for name in assets))
    for name in members:
        if not _safe_path(release, release / name).is_file():
            raise RuntimeError(f"Prepared local GNU packaging is missing {name}")
    for asset in assets:
        manifest = asset + ".manifest.json"
        metadata = _read(release / manifest)
        if "workflow" not in metadata or "buildEnvironment" in metadata:
            raise RuntimeError("Local GNU package must carry explicit local provenance without a hosted receipt")
        _fields(metadata, {"origin": "local-development", "workflow": None,
                           "platform": f"linux-{image_cpu}"}, manifest)
        _validate_package(release, asset, platform_name, version, materials, metadata)
    sums = _safe_path(release, release / "SHA256SUMS")
    # The producer orders payloads, manifests and SBOMs by kind. Final release
    # assembly separately checksums its complete inventory in sorted order.
    if sums.read_bytes() != _sha256sums_text(release, tuple(release / name for name in members)).encode("ascii"):
        raise RuntimeError("Prepared local GNU checksum inventory differs from its package bytes")
    return tuple(sorted(members))


def _retained_execution(output: Path, release: Path, version: str) -> tuple[Path, Path, dict]:
    output = output.resolve()
    root = output / "reports/local-release-prepared-linux"
    release = _safe_path(root, release.absolute())
    report = release.parents[2]
    if report.parent != root or release != report / "output/release" / f"rust-v{version}":
        raise RuntimeError("Resume requires the original prepared Linux release directory")
    execution = _safe_path(report, report / "execution.json")
    return release, execution, _read(execution)


def _verify_retained_execution(release: Path, receipt: dict, *, output: Path, version: str, rust_sha: str, inputs: dict) -> None:
    pins = inputs["pins"]
    revisions = {"rust": rust_sha, **{name: pins[pin] for name, pin in SOURCE_PINS.items()}}
    _fields(receipt, {"schema": "emulebb.local-prepared-linux-package/1", "origin": "local-development",
                      "publicationEligible": False, "version": version, "channel": "nightly", "source": revisions,
                      "openapiSha256": inputs["openapiSha256"],
                      "releaseRoot": release.relative_to(output).as_posix()}, "Retained prepared Linux package")
    architecture = receipt.get("architecture")
    if "workflow" not in receipt or receipt["workflow"] is not None or architecture not in {"amd64", "arm64"}:
        raise RuntimeError("Retained prepared Linux host or image identity differs from the selected package")
    probe = receipt["runtimeProbe"]
    _fields(probe, {"status": "passed", "architecture": architecture}, "Retained package execution probe")
    _positive(probe.get("uid"), "Retained package execution probe non-root user")
    local_proof = inputs.get("localPreparedImage")
    if local_proof is None:
        _fields(receipt, {"producerAttestation": inputs["preparedImageAttestation"]}, "Retained prepared producer")
        if ("localImageProof" in receipt or receipt["imageIdentity"].get("image") != inputs["preparedImage"]
                or receipt["imageIdentity"].get("mismatches") != []):
            raise RuntimeError("Retained prepared Linux image differs from its attested selection")
    else:
        _fields(receipt, {"localImageProof": local_proof, "imageIdentity": local_proof["image"],
                          "architecture": local_proof["architecture"]}, "Retained local prepared image")
        if "producerAttestation" in receipt:
            raise RuntimeError("Retained local prepared execution cannot claim a production image attestation")
    members = _check_packages(release, version, architecture, revisions)
    actual = [{"name": name, "sha256": _sha256(release / name)} for name in (*members, "SHA256SUMS")]
    if receipt.get("artifacts") != actual:
        raise RuntimeError("Retained prepared Linux package receipt differs from the actual bytes")


def verify_retained_packages(output: Path, release: Path, *, version: str, rust_sha: str, inputs: dict) -> Path:
    """Revalidate the original package execution and bytes before resuming smoke."""
    release, _, receipt = _retained_execution(output, release, version)
    _verify_retained_execution(release, receipt, output=output.resolve(), version=version, rust_sha=rust_sha, inputs=inputs)
    return release


def verify_local_image_packages(output: Path, release: Path, *, version: str, rust_sha: str,
                                inputs: dict, architecture: str, builder_repo: Path) -> dict:
    """Revalidate imported native package bytes against their original local image and execution."""
    from .local_prepared_image import read_local_prepared_image

    output = output.resolve()
    release, execution, receipt = _retained_execution(output, release, version)
    _fields(receipt, {"architecture": architecture}, "Retained package execution")
    recorded = receipt.get("localImageProof")
    if not isinstance(recorded, dict):
        raise RuntimeError("Retained package execution requires its unpublished prepared image receipt")
    proof = read_local_prepared_image(output, output / recorded["path"], architecture=architecture,
                                      source_sha=inputs["pins"]["EMULEBB_BUILD_REF"], builder_repo=builder_repo)
    _verify_retained_execution(release, receipt, output=output, version=version, rust_sha=rust_sha,
                               inputs={**inputs, "localPreparedImage": proof})
    selected = inputs["localPreparedImage"]
    if selected["architecture"] == architecture and selected != proof:
        raise RuntimeError("Retained Linux package differs from the admitted image for this CPU")
    return {"execution": execution.relative_to(output).as_posix(), "executionSha256": _sha256(execution),
            "imageProof": proof}


def _attested_execution(docker, source: Path, *, image: str, architecture: str, builder_sha: str) -> tuple[str, dict, dict]:
    producer = prepared.verify_attestation(image, builder_sha, timeout=180)
    descriptor, manifest, configuration = prepared.native_image_graph(image, architecture, deadline=time.monotonic() + 120)
    execution_image = prepared.PREPARED + "@" + descriptor["digest"]
    docker_platform = "linux/" + architecture
    docker.run("pull", "--platform", docker_platform, execution_image, timeout=600)
    raw = docker.run("image", "inspect", "--platform", docker_platform, execution_image,
                     "--format", "{{json .}}", capture=True, timeout=30).stdout
    if len(raw) > 2 * 1024 * 1024:
        raise RuntimeError("Prepared image inspection exceeds its metadata bound")
    identity = prepared.verify_native_image_identity(
        json.loads(raw), image=image, architecture=architecture, descriptor=descriptor, manifest=manifest,
        configuration=configuration, required_labels={
            "org.opencontainers.image.source": "https://github.com/emulebb/emulebb-build",
            "org.opencontainers.image.revision": builder_sha,
            "io.emulebb.ci.recipe-sha256": _sha256(source / prepared.RECIPE),
        },
    )
    return execution_image, identity, {"producerAttestation": producer}


def package_local_prepared_linux(output: Path, sources: dict[str, Path], *, rust_sha: str,
                                 builder_sha: str, image: str, version: str, local_image_proof: dict | None = None) -> Path:
    """Return the fresh native DEB/AppImage release root under the caller's existing lock."""
    workspace, inherited_output = resolve_required_workspace_roots()
    output = output.resolve()
    if output != inherited_output:
        raise ValueError("Local GNU packaging requires the inherited managed output root")
    roots, revisions, contract_sha = _checked_sources(
        workspace, output, sources, rust_sha=rust_sha, builder_sha=builder_sha, image=image, version=version,
    )
    report = _safe_path(output, output / "reports/local-release-prepared-linux" / uuid4().hex)
    work_output = report / "output"
    (work_output / "builds/rust/target").mkdir(parents=True, exist_ok=False)
    with LinuxDocker() as docker:
        architecture = docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip()
        host = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine().lower())
        if host is None or host != architecture:
            raise RuntimeError("Local GNU packaging requires AMD64 or ARM64 Docker matching the operator CPU")
        user = _builder_user(docker)
        if user.split(":")[0] == "0":
            raise RuntimeError("Local GNU packaging requires a non-root Linux user")
        docker_platform = "linux/" + architecture
        if local_image_proof is None:
            execution_image, identity, provenance = _attested_execution(
                docker, roots["build"], image=image, architecture=architecture, builder_sha=builder_sha)
        else:
            from .local_prepared_image import verify_local_prepared_image

            proof_path = output / local_image_proof["path"]
            verified = verify_local_prepared_image(docker, output, proof_path, source_sha=builder_sha,
                                                  architecture=architecture, builder_repo=roots["build"])
            if verified != local_image_proof:
                raise RuntimeError("Prepared Linux image changed after local input admission")
            identity = verified["image"]
            execution_image = identity["executionId"]
            provenance = {"localImageProof": verified}
        common = ["--rm", "--pull", "never", "--platform", docker_platform, "--user", user, "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1g,mode=1777"]
        probe_arguments = [*common, "--network", "none", "--env", "HOME=/tmp", "--env", "NPM_CONFIG_CACHE=/tmp/npm",
                           execution_image, "python3", "-B", "-m", "emule_workspace.ci_linux_image_probe"]
        probe = json.loads(run_owned_container(docker, probe_arguments, report / "probe.log", timeout=180, capture=True))
        if (probe.get("status") != "passed" or probe.get("architecture") != architecture
                or probe.get("uid") != int(user.split(":")[0])):
            raise RuntimeError("Prepared image failed the local native non-root packaging probe")

        cache = _safe_path(output, output / "cache/local-release-prepared-linux" / f"{architecture}-{user.replace(':', '-')}")
        for directory in (cache / "cargo", cache / "home", cache / "target"):
            _safe_path(output, directory).mkdir(parents=True, exist_ok=True)
        selected = {name: f"/sources/{name}" for name in roots}
        controls = report / "controls"
        controls.mkdir()
        driver = "local_release_prepared_linux_driver.py"
        shutil.copyfile(Path(__file__).with_name(driver), controls / driver)
        # The pinned Builder strips repository-local Git environment overrides
        # before reading Cargo source metadata. The scoped global file survives.
        (controls / "gitconfig").write_text("[safe]\n" + "".join(
            f"\tdirectory = {mount}\n" for mount in selected.values()
        ), encoding="utf-8", newline="\n")
        # Only this invocation's output is writable. Source snapshots retained under
        # the managed host output root have no second writable mount in the child.
        mounts = ["--mount", f"type=bind,source={docker.path(work_output)},target=/output",
                  "--mount", f"type=bind,source={docker.path(controls)},target=/controls,readonly",
                  "--mount", f"type=bind,source={docker.path(cache)},target=/cache",
                  "--mount", f"type=bind,source={docker.path(cache / 'target')},target=/output/builds/rust/target"]
        for name, root in roots.items():
            mounts.extend(("--mount", f"type=bind,source={docker.path(root)},target={selected[name]},readonly"))
        environment = {"EMULEBB_WORKSPACE_ROOT": "/sources", "EMULEBB_WORKSPACE_OUTPUT_ROOT": "/output",
                       "CARGO_TARGET_DIR": "/output/builds/rust/target", "HOME": "/cache/home", "CARGO_HOME": "/cache/cargo",
                       "EMULEBB_RELEASE_VERSION": version, "EMULEBB_RELEASE_CHANNEL": "nightly",
                       "EMULEBB_SOURCE_REVISION": rust_sha, "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_GLOBAL": "/controls/gitconfig",
                       "ARCH": "x86_64" if architecture == "amd64" else "aarch64"}
        environment.update({variable: selected[name] for name, variable in SOURCE_ENV.items()})
        forwarded = [part for key, value in environment.items() for part in ("--env", f"{key}={value}")]
        target = "x64" if architecture == "amd64" else "ARM64"
        package_arguments = [*common, *mounts, *forwarded, "--workdir", selected["build"], execution_image,
                             "python3", "-B", "/controls/" + driver, version, target]
        run_owned_container(docker, package_arguments, report / "package.log", timeout=2100)
        if local_image_proof is not None and verify_local_prepared_image(
            docker, output, proof_path, source_sha=builder_sha, architecture=architecture, builder_repo=roots["build"],
        ) != local_image_proof:
            raise RuntimeError("Prepared Linux image changed during package production")

    if prepared.snapshot(roots) != revisions:
        raise RuntimeError("Local GNU package source changed during production")
    release = _safe_path(output, work_output / "release" / f"rust-v{version}")
    members = _check_packages(release, version, architecture, revisions)
    record = {"schema": "emulebb.local-prepared-linux-package/1", "origin": "local-development", "workflow": None,
              "publicationEligible": False, "source": revisions, "version": version, "channel": "nightly",
              "architecture": architecture, "openapiSha256": contract_sha, **provenance,
              "imageIdentity": identity, "runtimeProbe": probe, "releaseRoot": release.relative_to(output).as_posix(),
              "artifacts": [{"name": name, "sha256": _sha256(release / name)} for name in (*members, "SHA256SUMS")]}
    with (report / "execution.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
    return release
