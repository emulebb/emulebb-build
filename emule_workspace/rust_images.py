"""Verified OCI image builds shared by local WSL Docker and GitHub runners."""
from __future__ import annotations

import json
import re
import runpy
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from .git import git_output
from .linux_containers import LinuxDocker
from .process import run_logged_progress

BUILDKIT_IMAGE = "docker.io/moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
IMAGE_VARIANTS = ("debian", "alpine")


def image_recipe(variant: str) -> str:
    """Return the fixed recipe for a supported runtime/libc variant."""
    if variant not in IMAGE_VARIANTS:
        raise ValueError("Expected debian or alpine image variant")
    return "Dockerfile" if variant == "debian" else "Dockerfile.alpine"


def image_prefix(version: str, variant: str) -> str:
    """Keep all archives and proof inventories distinct between variants."""
    image_recipe(variant)
    return f"emulebb-rust-v{version}-{variant}"


def image_package_name(version: str, architecture: str, variant: str) -> str:
    """Select GNU DEBs or static musl archives for the requested runtime."""
    image_recipe(variant)
    suffix = ".deb" if variant == "debian" else "-musl.tar.zst"
    return f"emulebb-rust-v{version}-linux-{architecture}{suffix}"


def verified_packages(rust_root: Path, assets: Path, version: str, architectures: tuple[str, ...],
                      variant: str = "debian", *, package_builder_sha: str | None = None) -> list[dict]:
    """Require exact, clean source and matching payload/SBOM bytes for every CPU."""
    from .release import _sha256, _emulebb_rust_artifact_origin, _assert_emulebb_rust_hosted_artifact

    if not architectures or len(set(architectures)) != len(architectures) or set(architectures) - {"amd64", "arm64"}:
        raise ValueError("Image builds require distinct AMD64/ARM64 architectures")
    if git_output(rust_root, "status", "--porcelain").strip():
        raise RuntimeError("Image builds require a clean current Rust source checkout")
    source_sha = git_output(rust_root, "rev-parse", "HEAD").strip()
    hosted = _emulebb_rust_artifact_origin()["origin"] == "github-actions"
    if hosted and (not isinstance(package_builder_sha, str) or re.fullmatch(r"[0-9a-f]{40}", package_builder_sha) is None):
        raise RuntimeError("Hosted image builds require an explicit full package Builder revision")
    inputs = []
    for arch in architectures:
        name = image_package_name(version, arch, variant)
        asset = assets / name
        manifest = assets / (name + ".manifest.json")
        if not asset.is_file() or not manifest.is_file():
            raise RuntimeError(f"Image input or provenance is missing: {name}")
        data = json.loads(manifest.read_text(encoding="utf-8"))
        sbom_name = data.get("sbom")
        if (data.get("schema") != "emulebb.rust.package/2" or data.get("version") != version
                or data.get("asset") != name or data.get("sha256") != _sha256(asset)
                or data.get("source", {}).get("emulebbRust", {}).get("commit") != source_sha
                or data.get("sourceDirty") is not False):
            raise RuntimeError(f"Image input does not match the clean current Rust revision: {name}")
        if variant == "alpine" and (data.get("libc") != "musl"
                or data.get("target") != f"{'x86_64' if arch == 'amd64' else 'aarch64'}-unknown-linux-musl"):
            raise RuntimeError("Alpine image inputs require the matching static musl target")
        if hosted:
            _assert_emulebb_rust_hosted_artifact(data)
            if data.get("source", {}).get("emulebbBuild", {}).get("commit") != package_builder_sha:
                raise RuntimeError("Hosted image inputs must use the pinned current package builder")
        elif data.get("origin") != "local-development" or data.get("workflow") is not None:
            raise RuntimeError("Local image inputs require explicit local-development provenance")
        if not isinstance(sbom_name, str) or Path(sbom_name).name != sbom_name:
            raise RuntimeError(f"Image SBOM path is invalid: {name}")
        sbom = assets / sbom_name
        if not sbom.is_file() or _sha256(sbom) != data.get("sbomSha256"):
            raise RuntimeError(f"Image SBOM bytes do not match provenance: {name}")
        inputs.append({"asset": name, "sha256": data["sha256"], "sbom": sbom_name,
                       "sbomSha256": data["sbomSha256"], "source": data["source"],
                       "manifestSha256": _sha256(manifest), "origin": data.get("origin"), "workflow": data.get("workflow")})
    return inputs


def archive_digest(rust_root: Path, archive: Path, *, control_rust_root: Path | None = None) -> str:
    """Reuse the product's OCI verifier, with workflow-pinned control code on CI."""
    from .release import _emulebb_rust_artifact_origin

    origin = _emulebb_rust_artifact_origin()
    control = control_rust_root or rust_root
    if origin["origin"] == "github-actions":
        if (control_rust_root is None or git_output(control, "status", "--porcelain").strip()
                or git_output(control, "rev-parse", "HEAD").strip() != origin["workflow"]["workflowSha"]):
            raise RuntimeError("Hosted OCI verification requires clean control code at the workflow SHA")
    verifier = runpy.run_path(str(control / "tools/release_publish.py"))["oci_archive_digest"]
    return verifier(archive)


def build_image(*, rust_root: Path, output_root: Path, assets_dir: Path, version: str, image: str,
                architectures: tuple[str, ...] = ("amd64", "arm64"), wsl_distro: str = "Ubuntu",
                control_rust_root: Path | None = None, variant: str = "debian", use_ci_image_mirrors: bool = False,
                package_builder_sha: str | None = None) -> Path:
    """Build an inventoried archive with fresh OS packages and an owned builder."""
    from .release import _is_release_version, _sha256, _emulebb_rust_artifact_origin

    rust_root, output_root, assets_dir = rust_root.resolve(), output_root.resolve(), assets_dir.resolve()
    if not _is_release_version(version):
        raise RuntimeError("Image version must be valid SemVer")
    if output_root.is_relative_to(rust_root) or not assets_dir.is_relative_to(output_root):
        raise RuntimeError("Image inputs and output must be below the external operator output root")
    origin = _emulebb_rust_artifact_origin()
    if origin["origin"] == "github-actions" and control_rust_root is None:
        raise RuntimeError("Hosted image builds require workflow-pinned control Rust sources")
    builder_root = Path(__file__).resolve().parents[1]
    if git_output(builder_root, "status", "--porcelain").strip():
        raise RuntimeError("Image builds require clean builder sources")
    builder_sha = git_output(builder_root, "rev-parse", "HEAD").strip()
    builder_config = Path(__file__).parent / "release_assets/rust_images/buildkitd.toml"
    recipe = image_recipe(variant)
    inputs = verified_packages(rust_root, assets_dir, version, architectures, variant,
                               package_builder_sha=package_builder_sha)
    from .workstreams import _safe_path
    staging = _safe_path(output_root, output_root / "tmp")
    source = rust_root / "packaging/docker"
    if not (source / recipe).is_file():
        raise RuntimeError(f"Image Dockerfile is missing: {source}")
    if variant == "alpine" and use_ci_image_mirrors:
        text = (source / recipe).read_text(encoding="utf-8")
        if "ARG ALPINE_UNPACK_IMAGE=" not in text or "FROM ${ALPINE_UNPACK_IMAGE} AS unpack" not in text:
            raise RuntimeError("Selected Alpine recipe cannot honor the explicit mirror selector")
    staging.mkdir(parents=True, exist_ok=True)
    suffix = "multiarch" if len(architectures) > 1 else architectures[0]
    archive = output_root / "artifacts" / f"{image_prefix(version, variant)}-{suffix}.oci.tar"
    if not archive.resolve().is_relative_to(output_root):
        raise RuntimeError("Image archive must remain below the operator output root")
    archive.parent.mkdir(parents=True, exist_ok=True)
    for previous in (archive, archive.with_name(archive.name + ".manifest.json"), archive.with_suffix(".digest")):
        previous.unlink(missing_ok=True)
    run_id = uuid4().hex
    reports = _safe_path(output_root, output_root / "reports/rust-image-build" / run_id)
    reports.mkdir(parents=True)
    report = {"status": "running", **origin, "sourceDirty": False,
              "image": image, "version": version, "variant": variant, "architectures": architectures, "buildkitImage": BUILDKIT_IMAGE, "inputs": inputs,
              "dockerfileSha256": _sha256(source / recipe),
              "sourceSha": inputs[0]["source"]["emulebbRust"]["commit"] if inputs else None,
              "builderSha": builder_sha}
    report["buildkitConfigSha256"] = _sha256(builder_config)
    path = reports / "inputs.json"
    log = reports / "build.log"
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    # Use only this invocation's scratch. A previous build can still own its context.
    with (TemporaryDirectory(dir=staging, prefix=f"emulebb-rust-image-{variant}-") as scratch,
          LinuxDocker(wsl_distro) as docker):
        context = Path(scratch) / "context"
        shutil.copytree(source, context)
        (context / "dist").mkdir()
        for item in inputs:
            shutil.copy2(assets_dir / item["asset"], context / "dist" / item["asset"])
        docker.path(output_root)
        builder = f"emulebb-image-{run_id}"
        command = [*docker.prefix, "docker", "buildx", "build", "--builder", builder,
                   "--no-cache",
                   "--platform", ",".join(f"linux/{arch}" for arch in architectures),
                   "--file", docker.path(context) + "/" + recipe, "--build-arg", f"VERSION={version}",
                   "--tag", image, "--progress", "plain", "--provenance", "mode=max",
                   "--label", f"org.opencontainers.image.revision={report['sourceSha']}",
                   "--output", f"type=oci,dest={docker.path(archive.parent)}/{archive.name}"]
        command.append(docker.path(context))
        if variant == "alpine" and use_ci_image_mirrors:
            from .ci_image_sources import UPSTREAM_ALPINE, select_image
            selected = select_image("alpine-runtime", UPSTREAM_ALPINE, True)
            command[-1:-1] = ["--build-arg", "ALPINE_UNPACK_IMAGE=" + selected]
            report["unpackBase"] = selected
        print(f"Building {image}; diagnostics: {log}", flush=True)

        def observe_build(line: str) -> None:
            if re.match(r"^#\d+ (?:DONE\b|exporting to OCI\b)", line):
                print(f"OCI build: {line.rstrip()}", flush=True)

        try:
            docker.run("buildx", "create", "--name", builder, "--driver", "docker-container",
                       "--buildkitd-config", docker.path(builder_config.parent) + "/" + builder_config.name,
                       "--driver-opt", f"image={BUILDKIT_IMAGE}", capture=True, timeout=60)
            # BuildKit can still be installing packages or exporting a large image.
            with log.open("w", encoding="utf-8", buffering=1) as stream:
                run_logged_progress(command, stream, observe=observe_build)
            if not archive.is_file():
                raise RuntimeError("Image builder returned without producing the candidate archive")
            # Recheck source and package bytes after the build; a clean HEAD move
            # or changed payload must not inherit the initial input identity.
            if verified_packages(rust_root, assets_dir, version, architectures, variant,
                                 package_builder_sha=package_builder_sha) != inputs:
                raise RuntimeError("Image package inputs changed during production")
            if (git_output(builder_root, "status", "--porcelain").strip()
                    or git_output(builder_root, "rev-parse", "HEAD").strip() != builder_sha):
                raise RuntimeError("Image builder sources changed during production")
            report.update(status="passed", archive=archive.name, archiveSha256=_sha256(archive),
                          ociManifestDigest=archive_digest(rust_root, archive, control_rust_root=control_rust_root))
        except BaseException as error:
            report.update(status="failed", error=str(error))
            if log.is_file():
                print("\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]), flush=True)
            raise RuntimeError(f"Image build failed; diagnostics: {reports}") from error
        finally:
            # Stop only this invocation's worker, including after a client failure.
            cleanup_error = None
            try:
                cleanup = subprocess.run([*docker.prefix, "docker", "buildx", "rm", "--force", builder],
                                         capture_output=True, timeout=60)
                if cleanup.returncode:
                    cleanup_error = f"Docker returned {cleanup.returncode} removing {builder}"
            except (OSError, subprocess.TimeoutExpired) as error:
                cleanup_error = str(error)
            failed_cleanup_only = bool(cleanup_error) and report["status"] == "passed"
            if cleanup_error:
                report.update(status="failed", cleanupError=cleanup_error)
            path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            if failed_cleanup_only:
                raise RuntimeError(f"Could not remove owned image builder {builder}; diagnostics: {reports}")
    manifest = {"schema": "emulebb.rust.image/2", **{key: value for key, value in report.items() if key != "status"}}
    archive.with_name(archive.name + ".manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    archive.with_suffix(".digest").write_text(report["ociManifestDigest"] + "\n", encoding="ascii")
    return archive


def remove_smoke_resources(docker: LinuxDocker, owner: str) -> None:
    """Remove only containers/networks carrying this invocation's owner token."""
    for inspect, remove in ((["ps", "--all"], ["rm", "--force"]),
                            (["network", "ls"], ["network", "rm"])):
        listing = docker.run(*inspect, "--filter", f"label=io.emulebb.ci.image-smoke-owner={owner}",
                             "--format", "{{.ID}}", capture=True, timeout=30).stdout.split()
        if listing:
            if any(re.fullmatch(r"[0-9a-f]{12,64}", value) is None for value in listing):
                raise RuntimeError("Docker returned an invalid owned-resource ID")
            docker.run(*remove, *listing, capture=True, timeout=60)


def collect_linux_packages(layout, *, version: str, architectures: tuple[str, ...], variant: str = "debian") -> Path:
    """Collect verified local GNU or musl inputs for the selected image CPUs."""
    from .release import _is_release_version

    if not _is_release_version(version):
        raise RuntimeError("Image input version must be valid SemVer")
    image_recipe(variant)
    if not architectures or len(set(architectures)) != len(architectures) or set(architectures) - {"amd64", "arm64"}:
        raise ValueError("Image inputs require distinct AMD64/ARM64 architectures")
    root = layout.output_root.resolve() / "packages/rust-linux" / version
    destination = root / f"image-inputs-{variant}"
    if not destination.resolve().is_relative_to(layout.output_root.resolve()):
        raise RuntimeError("Image inputs must remain below the operator output root")
    libc = "gnu" if variant == "debian" else "musl"
    verified = [(root / f"{libc}-{arch}", verified_packages(layout.emulebb_rust_repo_root, root / f"{libc}-{arch}", version, (arch,), variant))
                for arch in architectures]
    destination.mkdir(parents=True, exist_ok=True)
    for source, items in verified:
        for item in items:
            for name in (item["asset"], item["asset"] + ".manifest.json", item["sbom"]):
                shutil.copy2(source / name, destination / name)
    return destination


def verified_smoke_platforms(result: dict, *, manifest: dict, architectures: tuple[str, ...],
                             expected_channel: str | None = None,
                             require_daemon_shutdown_completion: bool = False,
                             verify_startup_retry: bool = False,
                             profile_template_sha256: str | None = None) -> dict[str, dict]:
    """Require complete fresh lifecycle proof for the exact image and CPU set."""
    items = result.get("platforms")
    variant = manifest["variant"]
    schemas = {"emulebb.rust.image-smoke/5"}
    if variant == "alpine" and expected_channel is None and not verify_startup_retry:
        schemas.add("emulebb.rust.image-smoke/4")
    if (result.get("schema") not in schemas or result.get("status") != "passed"
            or result.get("image") != manifest["image"] or result.get("archiveSha256") != manifest["archiveSha256"]
            or not architectures or not isinstance(items, list) or not all(isinstance(item, dict) for item in items)
            or sorted(item.get("platform", "") for item in items) != sorted(f"linux/{arch}" for arch in architectures)):
        raise RuntimeError("Fresh image smoke evidence does not match the archive and CPU set")
    common = {"firstRunProfile": True, "webui": True, "uid": 1234, "gid": 1235,
              "daemonUid": 1234, "daemonGid": 1235, "configOwner": "1234:1235",
              "incomingOwner": "1234:1235", "tempOwner": "1234:1235",
              "networkFixture": "saved-eth0-interface-before-s6",
              "publishedPorts": 0, "restAuthentication": True, "authenticatedStatus": 200, "unauthenticatedStatus": 401,
              "appVersion": manifest["version"], "appBuild": "release", "gracefulShutdown": True,
              "networkIsolation": "internal-bridge", "dns": "loopback-only"}
    if expected_channel is not None:
        common.update(appChannel=expected_channel, appSourceRevision=manifest["sourceSha"])
    for item in items:
        arch = item["platform"].removeprefix("linux/")
        expected = {**common, "appPlatform": "x64" if arch == "amd64" else "arm64"}
        if result["schema"] == "emulebb.rust.image-smoke/5":
            expected.update(imageVariant=variant, osPackageArchitecture=arch if variant == "debian" else
                            {"amd64": "x86_64", "arm64": "aarch64"}[arch])
        if variant == "debian":
            expected["exposedPorts"] = ["20017/tcp", "20019/tcp", "20020/udp"]
        if (any(type(item.get(key)) is not type(value) or item[key] != value for key, value in expected.items())
                or any(not isinstance(item.get(key), str) or re.fullmatch(r"sha256:[0-9a-f]{64}", item[key]) is None
                       for key in ("imageManifestDigest", "imageConfigDigest"))):
            raise RuntimeError("Fresh image smoke evidence is missing the running release, authentication or isolation contract")
        if variant == "debian":
            _verify_debian_runtime(item.get("debianRuntime"), arch)
        if profile_template_sha256 is not None:
            selection = item.get("profileSelection")
            if (variant != "debian" or not isinstance(selection, dict)
                    or selection.get("observedRoot") != "/config/emulebb-rust"
                    or any(selection.get(field) is not True for field in ("databaseOpen", "leaseOpen", "profileBusy"))
                    or selection.get("outsideProfileFiles") is not False
                    or not re.fullmatch(r"[a-f0-9]{64}", profile_template_sha256)
                    or selection.get("packagedTemplateSha256") != profile_template_sha256):
                raise RuntimeError(f"Missing or invalid profile ownership evidence for {item['platform']}")
        if verify_startup_retry:
            retry = item.get("startupRetry")
            rejected = retry.get("rejectionsBeforeCorrection") if isinstance(retry, dict) else None
            # WHY: The first rejection is the initial start. Only later failures prove s6 retried.
            if (type(rejected) is not int or rejected < 2
                    or type(retry.get("failedRetriesBeforeCorrection")) is not int
                    or retry["failedRetriesBeforeCorrection"] != rejected - 1
                    or retry.get("supervisor") != "s6" or retry.get("cause") != "invalid-settings"
                    or type(retry.get("dockerRestarts")) is not int or retry["dockerRestarts"] != 0
                    or retry.get("sameContainer") is not True
                    or retry.get("oneAuthenticatedDaemonAfterCorrection") is not True):
                raise RuntimeError(f"Missing or invalid s6 startup retry evidence for {item['platform']}")
        if require_daemon_shutdown_completion:
            shutdown = item.get("daemonShutdown")
            if (not isinstance(shutdown, dict) or type(shutdown.get("containerExit")) is not int
                    or shutdown["containerExit"] != 0
                    or any(shutdown.get(key) is not True for key in (
                        "teardownStarted", "teardownCompleted", "sigtermObserved",
                    ))):
                raise RuntimeError("Exact image smoke requires observed SIGTERM and completed daemon teardown")
    return {item["platform"]: item for item in items}


def _verify_debian_runtime(runtime: object, architecture: str) -> None:
    def glibc_version(value: object) -> tuple[int, ...]:
        if not isinstance(value, str) or re.fullmatch(r"2\.[0-9]{1,2}(?:\.[0-9]{1,3})?", value) is None:
            raise RuntimeError("Debian image smoke requires a numeric glibc version")
        return tuple(map(int, value.split(".")))

    if (not isinstance(runtime, dict) or runtime.get("distribution") != "debian" or runtime.get("versionId") != 13
            or type(runtime.get("caCertificates")) is not int or runtime["caCertificates"] < 1
            or not isinstance(runtime.get("caCertificatesSha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", runtime["caCertificatesSha256"]) is None):
        raise RuntimeError("Debian image smoke requires the Debian 13 CA trust store")
    glibc = glibc_version(runtime.get("glibc"))
    binaries = runtime.get("binaries")
    if (glibc < (2, 41) or not isinstance(binaries, dict)
            or binaries.keys() != {"emulebb-rust", "emulebb-profile-init"}):
        raise RuntimeError("Debian image smoke requires the daemon and profile initializer on Debian 13 glibc")
    machine = {"amd64": "Advanced Micro Devices X86-64", "arm64": "AArch64"}[architecture]
    for proof in binaries.values():
        if (not isinstance(proof, dict) or proof.get("elfMachine") != machine
                or glibc_version(proof.get("minimumGlibc")) > glibc
                or not isinstance(proof.get("linkedLibraries"), list) or "libc.so.6" not in proof["linkedLibraries"]
                or any(not isinstance(name, str) or re.fullmatch(r"[A-Za-z0-9_.+-]+", name) is None
                       for name in proof["linkedLibraries"])
                or proof["linkedLibraries"] != sorted(set(proof["linkedLibraries"]))):
            raise RuntimeError("Debian image smoke has inconsistent GNU ELF, glibc or library evidence")


def _smoke_controlled_lease(layout, docker, python, archive, reports, manifest, platform_proof, stream, *, nat_pmp=False):
    """Apply the published Compose topology to the exact local Debian image just exercised."""
    from zipfile import ZipFile
    from .ci_linux_images import PYTHON_IMAGE
    from .release import _sha256

    root = layout.emulebb_rust_repo_root / "packaging/docker"
    bundle = reports / "local-gluetun.zip"
    with ZipFile(bundle, "x") as staged:
        for name in ("compose.gluetun.example.yaml", "SETUP.md"):
            staged.writestr(name, (root / name).read_bytes())
        staged.writestr(".env", f"EMULEBB_IMAGE={manifest['image']}\n".encode("ascii"))
    output = docker.path(reports)
    filename = "gluetun-nat-pmp.json" if nat_pmp else "gluetun-lease.json"
    mode = "--local-nat-pmp" if nat_pmp else "--local-lease"
    command = [*docker.prefix, python, "-B", docker.path(layout.tests_repo_root) + "/scripts/smoke-rust-gluetun-controlled.py",
               "--image", manifest["image"], "--test-image", manifest["image"], "--bundle", output + "/" + bundle.name,
               "--report-path", output + "/" + filename, "--scratch-root", "/tmp",
               "--release-version", manifest["version"], "--expected-channel", "development",
               "--expected-source-sha", manifest["sourceSha"], "--platform", platform_proof["platform"],
               "--vpn-guard-mode", "block", mode, docker.path(archive.parent) + "/" + archive.name, PYTHON_IMAGE]
    subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, check=True)
    proof = json.loads((reports / filename).read_text(encoding="utf-8"))
    schema = "emulebb.rust.local-gluetun-nat-pmp/1" if nat_pmp else "emulebb.rust.local-gluetun-lease/2"
    expected = {"schema": schema, "status": "passed", "cleanup": "passed",
                "publicationEligible": False, "archiveSha256": manifest["archiveSha256"], "bundleSha256": _sha256(bundle),
                "image": manifest["image"], "appSourceRevision": manifest["sourceSha"], "appChannel": "development",
                "appVersion": manifest["version"], "vpnGuardMode": "block", "peerImage": PYTHON_IMAGE,
                "tunnelIsolation": True, "tunnelRecovery": True, "manualDisconnectPreserved": True,
                "kadColdRestoreFromSqlite": True, "kadClearedContactsPreserved": True,
                **{key: platform_proof[key] for key in ("imageManifestDigest", "imageConfigDigest", "platform")}}
    observations = proof.get("assignments")
    resets = proof.get("tunnelResets")
    if (any(proof.get(key) != value or type(proof[key]) is not type(value) for key, value in expected.items())
            or not isinstance(resets, list) or len(resets) != 2
            or not isinstance(observations, list) or len(observations) != (3 if nat_pmp else 4)):
        raise RuntimeError("Controlled lease evidence differs from the local image or recovery contract")
    if nat_pmp:
        _verify_gateway_assignments(observations, resets, proof.get("withdrawals"))
    else:
        _verify_local_assignments(observations, resets)
        _verify_local_transfer(proof.get("transfer"), observations)


def _verify_local_transfer(receipt: dict | None, assignments: list[dict]) -> None:
    """Correlate the two grants and verified bytes with the exact known file across a cold restart."""
    digest = "7dc3b40b760e472c7c318322356cb81c19ce0f7e263ad22bb4a3b3569fbfbc9e"
    expected = [
        {"kind": kind, "sentBytes": size, "source": row["address"], "port": row["port"]}
        for kind, size, row in (("heldTail", 9_728_000, assignments[1]), ("transferTail", 184_320, assignments[2]))
    ]
    if (not isinstance(receipt, dict) or receipt.get("legs") != expected
            or not isinstance(receipt.get("jobId"), str) or not re.fullmatch(r"[1-9][0-9]{0,18}", receipt["jobId"])
            or receipt.get("fileHash") != "0dc7dd1252a06aaeb375715468c17bf4"
            or receipt.get("fileBytes") != 9_912_320 or receipt.get("lastState") != "completed"
            or receipt.get("initialVerifiedBytes") != 9_728_000 or receipt.get("offlineVerifiedBytes") != 9_728_000
            or receipt.get("deliveredSha256") != digest or receipt.get("coldSha256") != digest):
        raise RuntimeError("Incomplete download evidence across a controlled VPN reassignment")


def _verify_local_assignments(assignments: list[dict], resets: list[dict]) -> None:
    """Do not accept counters or an old address as proof of a replacement grant."""
    if len(assignments) != 4 or len(resets) != 2:
        raise RuntimeError("Missing stages in the local VPN port trial")
    _verify_vpn_witnesses(assignments)
    first, warm, changed, reused = assignments
    if ([item["address"] for item in assignments] != ["10.77.0.240", "10.77.0.240", "10.77.0.241", "10.77.0.242"]
            or len({first["port"], warm["port"], changed["port"]}) != 3 or changed["port"] != reused["port"]):
        raise RuntimeError("Expected a warm port change followed by changed and repeated tunnel ports")
    _verify_vpn_resets(assignments[1:], resets, nat_pmp=False)


def _verify_gateway_assignments(assignments: list[dict], resets: list[dict], withdrawals: list[dict] | None) -> None:
    """Reject a lease file, a listener-only proof or a grant with just one protocol refreshed."""
    if len(assignments) != 3 or len(resets) != 2:
        raise RuntimeError("Missing private gateway evidence")
    _verify_vpn_witnesses(assignments)
    _verify_vpn_resets(assignments, resets, nat_pmp=True)
    for index, row in enumerate(assignments):
        if (row["address"] != f"10.77.0.{240 + index}" or row["port"] != (45679 if index == 0 else 45680)
                or row.get("public") != f"198.51.100.{7 + index}" or row.get("listener") != 45678
                or row.get("matchingListeners") is not True or type(row.get("kadContacts")) is not int
                or row["kadContacts"] < 10 or any(type(row.get(field)) is not int or row[field] < 1
                                                  for field in ("tcpRenewals", "udpRenewals"))):
            raise RuntimeError("Missing protocol-specific renewal or changed gateway assignment")
    indices = [row["beforeIfindex"] for row in resets] + [resets[-1]["afterIfindex"]]
    if withdrawals != [{"index": i, "address": row["address"]} for i, row in zip(indices, assignments, strict=True)]:
        raise RuntimeError("Missing withdrawal on a retired tunnel")


def _verify_vpn_witnesses(assignments: list[dict]) -> None:
    for item in assignments:
        if (not isinstance(item, dict) or item.get("ed2kHighId") is not True or item.get("kadConnected") is not True
                or not isinstance(item.get("matchedPort"), list)
                or not all(isinstance(kind, str) for kind in item["matchedPort"])
                or not {"ed2kLogin", "helloAnswer", "inboundPong", "kadExchange"} <= set(item["matchedPort"])
                or type(item.get("port")) is not int or not 1 <= item["port"] <= 65535
                or not isinstance(item.get("address"), str) or not item["address"]):
            raise RuntimeError("Missing matched inbound transport evidence for a local VPN port")


def _verify_vpn_resets(assignments: list[dict], resets: list[dict], *, nat_pmp: bool) -> None:
    last_index = None
    for row, before, after in zip(resets, assignments[:2], assignments[1:], strict=True):
        if (not isinstance(row, dict) or row.get("beforeIpv4") != before["address"] or row.get("afterIpv4") != after["address"]
                or any(type(row.get(name)) is not int or row[name] <= 0 for name in ("beforeIfindex", "afterIfindex"))
                or row.get("ipv4Changed") is not True or row.get("kadExchange") is not True or row.get("ed2kHighId") is not True
                or (last_index is not None and row["beforeIfindex"] != last_index)
                or row["beforeIfindex"] == row["afterIfindex"] or row.get("sameDaemon") is not True
                or row.get("authenticatedRestContinuous") is not True
                or type(row.get("offTunnelPeerDnsPackets")) is not int or row["offTunnelPeerDnsPackets"] != 0
                or row.get("tcpNatPmp") is not nat_pmp or row.get("udpNatPmp") is not nat_pmp):
            raise RuntimeError("The tunnel reset does not prove isolated same-daemon recovery")
        last_index = row["afterIfindex"]


def smoke_image(layout, *, archive: Path, image: str, architectures: tuple[str, ...], wsl_distro: str = "Ubuntu",
                expected_channel: str | None = None, require_daemon_shutdown_completion: bool = False,
                verify_startup_retry: bool = False, verify_profile_ownership: bool = False,
                controlled_gluetun_lease: bool = False, controlled_gluetun_nat_pmp: bool = False) -> Path:
    """Run the shared image contract against exact bytes through local Linux/WSL."""
    from .release import _sha256

    archive, output = archive.resolve(), layout.output_root.resolve()
    if not archive.is_relative_to(output) or not archive.is_file():
        raise RuntimeError("Image smoke requires an archive below the operator output root")
    manifest = json.loads(archive.with_name(archive.name + ".manifest.json").read_text(encoding="utf-8"))
    variant = manifest.get("variant")
    image_recipe(variant)
    source_sha = git_output(layout.emulebb_rust_repo_root, "rev-parse", "HEAD").strip()
    for repo in (layout.emulebb_rust_repo_root, layout.tests_repo_root):
        if git_output(repo, "status", "--porcelain").strip():
            raise RuntimeError("Image smoke requires clean Rust and harness sources")
    if (manifest.get("schema") != "emulebb.rust.image/2" or manifest.get("sourceSha") != source_sha
            or manifest.get("archiveSha256") != _sha256(archive) or manifest.get("image") != image):
        raise RuntimeError("Image archive does not match the selected clean source, tag and bytes")
    if (not architectures or len(set(architectures)) != len(architectures)
            or set(architectures) - set(manifest.get("architectures", []))):
        raise RuntimeError("Image archive does not cover the requested architectures")
    template_digest = None
    if verify_profile_ownership:
        if variant != "debian" or len(architectures) != 1:
            raise RuntimeError("Profile ownership requires the Debian image on one native architecture")
        # Bind the installed bootstrap to the selected source. A second
        # settings file elsewhere would still fail the image inventory.
        template_digest = _sha256(layout.emulebb_rust_repo_root / "emulebb-rust-settings.example.toml")
    if controlled_gluetun_lease and controlled_gluetun_nat_pmp:
        raise RuntimeError("Select a single VPN port owner per local run")
    if (controlled_gluetun_lease or controlled_gluetun_nat_pmp) and (
        variant != "debian" or len(architectures) != 1 or expected_channel != "development"
        or image != f"local/emulebb-rust:{manifest['version']}-debian"
    ):
        raise RuntimeError("Controlled lease smoke requires one native, local Debian development image")
    owner = uuid4().hex
    reports = output / "reports/rust-image-smoke" / owner
    reports.mkdir(parents=True)
    report = {"status": "running", "image": image, "variant": variant, "archiveSha256": manifest["archiveSha256"],
              "sourceSha": source_sha, "architectures": architectures,
              "harnessSha": git_output(layout.tests_repo_root, "rev-parse", "HEAD").strip(),
              "expectedChannel": expected_channel,
              "verifyStartupRetry": verify_startup_retry,
              "verifyProfileOwnership": verify_profile_ownership,
              "requireDaemonShutdownCompletion": require_daemon_shutdown_completion}
    log = reports / "smoke.log"
    with LinuxDocker(wsl_distro) as docker:
        docker.path(output)
        python = "python3" if docker.prefix else sys.executable
        command = [*docker.prefix, python, "-B", docker.path(layout.tests_repo_root) + "/scripts/smoke-rust-container.py",
                   "--archive", docker.path(archive.parent) + "/" + archive.name, "--image", image,
                   "--report-path", docker.path(reports) + "/image-smoke.json", "--run-id", owner]
        if expected_channel is not None:
            command.extend(["--release-version", manifest["version"], "--expected-channel", expected_channel,
                            "--expected-source-sha", source_sha])
        if require_daemon_shutdown_completion:
            command.append("--require-daemon-shutdown-completion")
        if verify_startup_retry:
            command.append("--verify-startup-retry")
        if verify_profile_ownership:
            command.append("--verify-profile-ownership")
        for arch in architectures:
            command.extend(["--platform", f"linux/{arch}"])
        print(f"Validating {image}; diagnostics: {reports}", flush=True)
        try:
            with log.open("w", encoding="utf-8") as stream:
                subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, check=True)
            result = json.loads((reports / "image-smoke.json").read_text(encoding="utf-8"))
            verified = verified_smoke_platforms(
                result, manifest=manifest, architectures=architectures, expected_channel=expected_channel,
                require_daemon_shutdown_completion=require_daemon_shutdown_completion,
                verify_startup_retry=verify_startup_retry, profile_template_sha256=template_digest,
            )
            if controlled_gluetun_lease or controlled_gluetun_nat_pmp:
                if controlled_gluetun_nat_pmp:
                    report["controlledGateway"] = "gluetun-nat-pmp.json"
                else:
                    report["controlledLease"] = "gluetun-lease.json"
                with log.open("a", encoding="utf-8") as stream:
                    _smoke_controlled_lease(layout, docker, python, archive, reports, manifest,
                                            verified[f"linux/{architectures[0]}"], stream,
                                            nat_pmp=controlled_gluetun_nat_pmp)
            report["status"] = "passed"
        except BaseException as error:
            report.update(status="failed", error=str(error))
            if log.is_file():
                print("\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]), flush=True)
            raise RuntimeError(f"Image smoke failed; diagnostics: {reports}") from error
        finally:
            original_error = sys.exception()
            try:
                remove_smoke_resources(docker, owner)
            except Exception as cleanup_error:
                report.update(status="failed", cleanupError=str(cleanup_error))
                if original_error is not None:
                    original_error.add_note(f"Owned image-smoke cleanup failed: {cleanup_error}")
                else:
                    raise
            finally:
                (reports / "inputs.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return reports / "image-smoke.json"
