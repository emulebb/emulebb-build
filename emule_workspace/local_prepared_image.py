"""Build the pinned prepared Linux recipe locally from an exact Builder proposal."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import platform
import subprocess
from uuid import uuid4

from . import ci_linux_images as images
from .git_environment import git_environment
from .linux_containers import LinuxDocker, run_owned_container
from .release import _sha256
from .release_candidate import DIGEST, SHA, _checked_checkout, _fields, _positive, _read
from .rust_images import BUILDKIT_IMAGE
from .workstreams import _safe_path


def _buildx_identity(result: dict, architecture: str) -> dict:
    manifest = result.get("containerimage.digest")
    # WHY: Buildx --load can omit the config digest. The exact OCI manifest
    # commits to the configuration and layers and is the containerd Image ID.
    if not isinstance(manifest, str) or DIGEST.fullmatch(manifest) is None:
        raise RuntimeError("Native Buildx output must identify an immutable prepared image")
    descriptor = result["containerimage.descriptor"]
    _fields(descriptor, {"digest": manifest, "mediaType": "application/vnd.oci.image.manifest.v1+json"}, "Buildx image descriptor")
    _fields(descriptor["platform"], {"architecture": architecture, "os": "linux"}, "Buildx image platform")
    _positive(descriptor.get("size"), "Buildx image manifest size")
    return {"executionId": manifest, "manifestDigest": manifest,
            "manifestMediaType": descriptor["mediaType"], "manifestSize": descriptor["size"]}


def _inspect(docker: LinuxDocker, reference: str, *, architecture: str, source_sha: str,
             recipe_digest: str, identity: dict) -> None:
    selected, = json.loads(docker.run("image", "inspect", "--platform", f"linux/{architecture}", reference,
                                     capture=True, timeout=30).stdout)
    _fields(selected, {"Id": identity["executionId"], "Architecture": architecture, "Os": "linux"}, "Loaded prepared image")
    _fields(selected["Descriptor"], {"digest": identity["manifestDigest"], "mediaType": identity["manifestMediaType"],
                                    "size": identity["manifestSize"]}, "Loaded image descriptor")
    _fields(selected["Config"]["Labels"], {"org.opencontainers.image.source": "https://github.com/emulebb/emulebb-build",
                                         "org.opencontainers.image.revision": source_sha,
                                         "io.emulebb.ci.recipe-sha256": recipe_digest}, "Loaded prepared image labels")


def build_local_prepared_image(output: Path, checkout: Path, source_sha: str) -> Path:
    """Load and probe a native image without publication credentials or a registry push."""
    if SHA.fullmatch(source_sha) is None:
        raise ValueError("Pass the full proposed Builder commit SHA")
    checkout = _checked_checkout(checkout, source_sha, "Local prepared image")
    if checkout != images.ROOT:
        raise RuntimeError("Run local image production from the selected Builder checkout")
    output = output.resolve()
    report = _safe_path(output, output / "reports/local-prepared-image" / uuid4().hex)
    report.mkdir(parents=True)
    architecture = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    if architecture is None:
        raise RuntimeError("Local prepared image requires a supported native CPU")
    metadata = report / "buildx.json"
    materials = images.material_hashes()
    # WHY: A proposal can select new upstream digests before protected main mirrors them.
    bases = images.prepared_bases(use_mirrors=False)
    builder = "emulebb-local-prepared-" + report.name[:12]
    tag = f"local/emulebb-prepared:{source_sha}-{architecture}-{report.name[:12]}"

    with LinuxDocker() as docker:
        server = json.loads(docker.run("version", "--format", "{{json .Server}}", capture=True, timeout=30).stdout)
        _fields(server, {"Version": "29.10.2", "Arch": architecture, "Os": "linux"}, "Native prepared image Docker")
        buildx = docker.run("buildx", "version", capture=True, timeout=30).stdout.split()
        if "v0.39.1" not in buildx:
            raise RuntimeError("Local prepared image requires Buildx v0.39.1")
        context = docker.path(checkout).rstrip("/")
        result_path = docker.path(report).rstrip("/") + "/" + metadata.name
        args = images.native_build_arguments(architecture, metadata, source_sha, use_mirrors=False)[1:]
        args[args.index("--file") + 1] = context + "/" + images.RECIPE
        args[args.index("--metadata-file") + 1] = result_path
        docker.run("buildx", "create", "--name", builder, "--driver", "docker-container",
                   "--driver-opt", f"image={BUILDKIT_IMAGE}", capture=True, timeout=60)
        try:
            # The isolated BuildKit builder is removed on success, failure or interruption.
            docker.run(*args, "--builder", builder, "--provenance=false", "--load", "--tag", tag, context)
            result = _read(_safe_path(report, metadata))
            recipe_digest = materials[images.RECIPE]
            identity = _buildx_identity(result, architecture)
            _inspect(docker, tag, architecture=architecture, source_sha=source_sha,
                     recipe_digest=recipe_digest, identity=identity)
            probe = json.loads(run_owned_container(docker, [
                "--rm", "--pull", "never", "--platform", f"linux/{architecture}", "--network", "none", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "10000:10000",
                "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1g,mode=1777", "--env", "HOME=/tmp",
                "--env", "NPM_CONFIG_CACHE=/tmp/npm", identity["executionId"],
                "python3", "-B", "-m", "emule_workspace.ci_linux_image_probe",
            ], report / "probe.log", timeout=180, capture=True))
            _fields(probe, {"status": "passed", "architecture": architecture, "uid": 10000}, "Native prepared probe")
            _fields(probe["packagingTools"], {"nonrootAppImagePackaging": "passed", "appimageExtraction": "no-fuse",
                                             "nonrootDebPackaging": "passed"}, "Native prepared packaging probe")
            _inspect(docker, identity["executionId"], architecture=architecture, source_sha=source_sha,
                     recipe_digest=recipe_digest, identity=identity)
        finally:
            docker.run("buildx", "rm", builder, capture=True, timeout=60)

    _checked_checkout(checkout, source_sha, "Local prepared image")
    if images.material_hashes() != materials:
        raise RuntimeError("Local prepared image material bytes changed during production")
    receipt = {"schema": "emulebb.local-prepared-image/1", "origin": "local-development", "workflow": None,
               "publicationEligible": False, "status": "passed", "builderSha": source_sha, "architecture": architecture,
               "image": identity, "localTag": tag, "bases": bases, "materials": materials, "buildkitImage": BUILDKIT_IMAGE,
               "buildx": "v0.39.1", "docker": server["Version"], "probe": probe}
    path = report / "image.json"
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(receipt, stream, indent=2)
        stream.write("\n")
    return path


def _read_local_prepared_image(output: Path, receipt_path: Path, *, source_sha: str, architecture: str,
                               builder_repo: Path | None) -> tuple[dict, str]:
    output = output.resolve()
    report_root = output / "reports/local-prepared-image"
    path = _safe_path(report_root, receipt_path.absolute())
    if path.name != "image.json" or path.parent.parent != report_root:
        raise RuntimeError("Select the original local prepared image receipt")
    if SHA.fullmatch(source_sha) is None:
        raise ValueError("Local prepared image verification requires a full Builder SHA")
    evidence = _read(path)
    materials = images.material_hashes()
    if builder_repo is None:
        _checked_checkout(images.ROOT, source_sha, "Local prepared image verification")
    else:
        # The checking and producing revisions can differ. Bind the receipt
        # against Git objects from the selected producer, independently of HEAD.
        materials = {name: hashlib.sha256(subprocess.check_output(
            ["git", "-C", str(builder_repo), "show", f"{source_sha}:{name}"],
            env=git_environment(), timeout=30,
        )).hexdigest() for name in materials}
    _fields(evidence, {"schema": "emulebb.local-prepared-image/1", "origin": "local-development",
                       "publicationEligible": False, "status": "passed", "builderSha": source_sha,
                       "architecture": architecture, "materials": materials,
                       "buildkitImage": BUILDKIT_IMAGE, "buildx": "v0.39.1", "docker": "29.10.2"}, "Local prepared image receipt")
    # WHY: Earlier local proofs used the complete digest-identical mirror set.
    if evidence.get("bases") not in (images.prepared_bases(use_mirrors=False), images.prepared_bases()):
        raise RuntimeError("Local prepared image receipt does not match the reviewed base image set")
    if "workflow" not in evidence or evidence["workflow"] is not None:
        raise RuntimeError("Local prepared image receipt requires explicit unpublished provenance")
    result = _read(_safe_path(path.parent, path.parent / "buildx.json"))
    identity = _buildx_identity(result, architecture)
    if identity != evidence["image"]:
        raise RuntimeError("Local prepared image identity changed since its probe")
    probe = evidence["probe"]
    _fields(probe, {"status": "passed", "architecture": architecture, "uid": 10000}, "Native prepared probe")
    _fields(probe["packagingTools"], {"nonrootAppImagePackaging": "passed", "appimageExtraction": "no-fuse",
                                     "nonrootDebPackaging": "passed"}, "Native prepared packaging probe")
    proof = {"path": path.relative_to(output).as_posix(), "sha256": _sha256(path), "architecture": architecture,
             "sourceSha": source_sha, "image": identity}
    return proof, materials[images.RECIPE]


def read_local_prepared_image(output: Path, receipt_path: Path, *, source_sha: str, architecture: str,
                              builder_repo: Path) -> dict:
    """Verify the owned build receipt retained from a native image producer."""
    proof, _ = _read_local_prepared_image(output, receipt_path, source_sha=source_sha, architecture=architecture,
                                         builder_repo=builder_repo)
    return proof


def verify_local_prepared_image(docker: LinuxDocker, output: Path, receipt_path: Path, *,
                                source_sha: str, architecture: str, builder_repo: Path | None = None) -> dict:
    """Verify the loaded bytes on the native host that will use this receipt."""
    proof, recipe = _read_local_prepared_image(output, receipt_path, source_sha=source_sha, architecture=architecture,
                                              builder_repo=builder_repo)
    _inspect(docker, proof["image"]["executionId"], architecture=architecture, source_sha=source_sha,
             recipe_digest=recipe, identity=proof["image"])
    return proof
