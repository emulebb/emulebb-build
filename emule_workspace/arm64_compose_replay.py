"""Verify and replay the retained local Debian ARM64 Compose media."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import hashlib
import json
from pathlib import Path
import platform
import runpy
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from . import nas_distribution as nas
from .release import _is_release_version, _sha256
from .release_candidate import DIGEST, HASH, SHA, _fields, _object, _read, _regular_artifact, _same, package_sbom
from .rust_images import image_package_name, image_prefix, image_recipe
from .workstreams import _safe_path

PLATFORM = "linux/arm64"
MEDIA = "reports/distribution-phase-2/arm64-compose"
TEMPLATES = {"plain": nas.DEBIAN_TEMPLATES["compose"], "gluetun": nas.DEBIAN_TEMPLATES["gluetun"]}
SMOKES = {
    "plain": ("smoke-rust-container.py", "--plain-compose", "--plain-test-image", "--plain-expected-source-sha"),
    "gluetun": ("smoke-rust-gluetun-controlled.py", "--bundle", "--test-image", "--expected-source-sha"),
}


def _tar_file(archive: tarfile.TarFile, name: str, max_bytes: int) -> bytes:
    matches = [entry for entry in archive.getmembers() if entry.name == name]
    if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= max_bytes:
        raise RuntimeError(f"Expected one bounded regular archive member: {name}")
    with archive.extractfile(matches[0]) as stream:
        return stream.read()


def _archive_platform(archive: Path, index: str, harness: Path) -> dict:
    with tarfile.open(archive, "r:*") as packed:
        wrapper = _object(json.loads(_tar_file(packed, "index.json", 1024 * 1024)), "OCI archive index")
    manifests = wrapper.get("manifests")
    if wrapper.get("schemaVersion") != 2 or not isinstance(manifests, list) or len(manifests) != 1:
        raise RuntimeError("Local Compose expects the retained multiarch OCI index")
    _fields(_object(manifests[0], "OCI descriptor"), {"digest": index}, "Local Compose OCI archive index")
    # The exact smoke Harness checks the content digest of the index, child manifest, and config blobs.
    read_identities = runpy.run_path(str(harness / "scripts/smoke-rust-container.py"))["oci_platform_identities"]
    platforms = read_identities(archive)
    if set(platforms) != {"linux/amd64", PLATFORM}:
        raise RuntimeError("Local Compose OCI archive must contain AMD64 and ARM64")
    selected = platforms[PLATFORM]
    return {"imageManifestDigest": selected["manifestDigest"], "imageConfigDigest": selected["configDigest"]}


def _checked_input(root: Path, name: str, pins: dict, local: Path | None = None) -> Path:
    digest = pins.get(name)
    if not isinstance(digest, str) or HASH.fullmatch(digest) is None:
        raise RuntimeError(f"Missing trusted input SHA-256: {name}")
    path = _safe_path(root, root / name) if local is None else local.absolute()
    path = _regular_artifact(path.parent, path.name)
    if _sha256(path) != digest:
        raise RuntimeError(f"Local input differs from its SHA-256 pin: {name}")
    return path


def _package_inputs(root: Path, packages: object, version: str, source: str, pins: dict) -> set[str]:
    if not isinstance(packages, list) or len(packages) != 2:
        raise RuntimeError("Debian Compose replay needs both retained DEB inputs")
    packages = {_object(package, "Debian package input")["asset"]: package for package in packages}
    names = set()
    for architecture in nas.ARCHITECTURES:
        name = image_package_name(version, architecture, "debian")
        package = _object(packages.get(name), name)
        _fields(package, {"sbom": package_sbom(name), "origin": "local-development", "workflow": None}, name)
        _fields(_object(_object(package.get("source"), name).get("emulebbRust"), name), {"commit": source}, name)
        entries = ((name, "sha256"), (name + ".manifest.json", "manifestSha256"), (package["sbom"], "sbomSha256"))
        for filename, field in entries:
            material = f"packages/rust-linux/{version}/gnu-{architecture}/{filename}"
            _same(package.get(field), pins.get(material), f"DEB material {filename}")
            _checked_input(root, material, pins)
            names.add(material)
    return names


def _verified_media(args: argparse.Namespace, scratch: Path) -> tuple[dict, Path, dict[str, bytes], Path]:
    root = args.input_root.resolve()
    if HASH.fullmatch(args.inputs_sha256) is None:
        raise ValueError("Supply an exact retained media receipt SHA-256")
    metadata = _read(args.inputs, expected_sha256=args.inputs_sha256)
    _fields(metadata, {"status": "verified-read-only-media"}, "Retained runtime media receipt")
    fixture = _object(metadata.get("fixture"), "Retained runtime fixture")
    pins = _object(metadata.get("artifactInputs"), "Retained media file pins")
    version = fixture.get("version")
    revisions = {name: fixture.get(name) for name in ("sourceSha", "builderSha", "harnessSha")}
    if (fixture.get("platform") != PLATFORM or not isinstance(version, str) or not _is_release_version(version)
            or any(not isinstance(sha, str) or SHA.fullmatch(sha) is None for sha in revisions.values())):
        raise RuntimeError("Retained media requires an exact Rust release and ARM64 source fixture")
    source = revisions["sourceSha"]
    archive_name = f"{image_prefix(version, 'debian')}-multiarch.oci.tar"
    archive_key = f"artifacts/{archive_name}"
    manifest_key = archive_key + ".manifest.json"
    manifest_path = _checked_input(root, manifest_key, pins)
    manifest = _read(manifest_path, expected_sha256=pins[manifest_key])
    archive = _checked_input(root, archive_key, pins)
    index = manifest.get("ociManifestDigest")
    if not isinstance(index, str) or DIGEST.fullmatch(index) is None:
        raise RuntimeError("Retained archive needs its multiarch OCI index SHA-256")
    _fields(manifest, {"schema": "emulebb.rust.image/2", "origin": "local-development", "workflow": None,
                       "sourceDirty": False, "version": version, "variant": "debian", "sourceSha": source,
                       "builderSha": revisions["builderSha"], "architectures": list(nas.ARCHITECTURES),
                       "archive": archive_name, "archiveSha256": pins[archive_key]}, manifest_path.name)
    package_paths = _package_inputs(root, manifest.get("inputs"), version, source, pins)
    compose_key, harness_key, regctl_key = (f"{MEDIA}/{name}" for name in ("compose.tar", "harness.tar", "regctl-linux-arm64"))
    _same(sorted(pins), sorted({archive_key, manifest_key, compose_key, harness_key, regctl_key, *package_paths}),
          "Retained media material inventory")
    _fields(fixture, {"composeTarSha256": pins[compose_key], "harnessTarSha256": pins[harness_key]}, "Source tar pins")
    compose = _checked_input(root, compose_key, pins, args.compose_tar)
    harness = _checked_input(root, harness_key, pins, args.harness_tar)
    regctl = _checked_input(root, regctl_key, pins, args.regctl)
    with tarfile.open(compose, "r:*") as packed:
        recipe = _tar_file(packed, f"packaging/docker/{image_recipe('debian')}", 32 * 1024)
        _fields(manifest, {"dockerfileSha256": hashlib.sha256(recipe).hexdigest()}, "Retained image recipe")
        documents = {name: _tar_file(packed, f"packaging/docker/{name}", 32 * 1024)
                     for name in (*TEMPLATES.values(), "SETUP.md")}
    with tarfile.open(harness, "r:*") as packed:
        packed.extractall(scratch / "harness", filter="data")
    authority = {
        "origin": "local-development", "publicationEligible": False, "version": version, "platform": PLATFORM,
        "sourceSha": source, "harnessSha": revisions["harnessSha"], "archiveSha256": pins[archive_key],
        "ociManifestDigest": index, **_archive_platform(archive, index, scratch / "harness"),
        "templateSha256": {name: hashlib.sha256(documents[name]).hexdigest() for name in TEMPLATES.values()},
    }
    return authority, archive, documents, regctl


def _write_json(path: Path, data: dict) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(data, indent=2, sort_keys=True) + "\n")


def _helper_receipt(scratch: Path, helper_pin: list[str]) -> tuple[dict, Callable]:
    path, digest = helper_pin
    module = scratch / "harness/emule_test_harness/preloaded_compose_helpers.py"
    if not module.is_file():
        raise RuntimeError("This exact Harness does not support the local preloaded helper mode")
    helpers = runpy.run_path(str(module))
    images = helpers["read_preloaded_helpers"](Path(path), digest)
    if images["registry"]["reference"] != nas.REGISTRY_IMAGE:
        raise RuntimeError("Verified preloaded registry reference differs from the Builder registry")
    return images, helpers["verify_preloaded_helpers"]


def _run(
    archive: Path, authority: dict, documents: dict[str, bytes], regctl: Path, scratch: Path, output: Path,
    *, helper_pin: list[str] | None = None,
) -> int:
    index = authority["ociManifestDigest"]
    public = f"{nas.PUBLIC_REPOSITORY}@{index}"
    client = scratch / "regctl"
    client.write_bytes(regctl.read_bytes())
    client.chmod(0o700)
    result = {key: authority[key] for key in ("origin", "publicationEligible", "version", "platform", "sourceSha",
                                            "harnessSha", "archiveSha256", "ociManifestDigest")}
    stages = result["stages"] = {}
    preloaded = {}
    if helper_pin:
        preloaded, verify = _helper_receipt(scratch, helper_pin)
        if nas._command("docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}", timeout=30) != PLATFORM:
            raise RuntimeError("Preloaded helpers require a native Linux ARM64 Docker server")
        verify(preloaded, lambda reference: nas._command(
            "docker", "image", "inspect", "--platform", PLATFORM, reference, timeout=30,
        ))
        result["preloadedHelpers"] = preloaded
        result["preloadedHelpersSha256"] = helper_pin[1]
    with (nas._registry(preloaded_arm64=True) if preloaded else nas._registry()) as address:
        mirror = nas._mirror(address, archive, index, executable=str(client))
        env = f"EMULEBB_IMAGE={public}\n".encode("ascii")
        for lane, (script, bundle_flag, mirror_flag, source_flag) in SMOKES.items():
            bundle = output / f"{lane}-local.zip"
            template = TEMPLATES[lane]
            bundle_files = {template: documents[template], "SETUP.md": documents["SETUP.md"], ".env": env}
            with ZipFile(bundle, "x") as package:
                for name, content in bundle_files.items():
                    entry = ZipInfo(name)
                    entry.create_system = 3
                    entry.external_attr = 0o100644 << 16
                    package.writestr(entry, content, compress_type=ZIP_DEFLATED)
            nas._compose_zip(bundle, authority["version"], public, "compose" if lane == "plain" else lane)
            report = output / f"{lane}-smoke.json"
            with (output / f"{lane}-smoke.log").open("xb") as log:
                command = [sys.executable, "-B", str(scratch / "harness/scripts" / script), bundle_flag, str(bundle),
                           mirror_flag, mirror, source_flag, authority["sourceSha"], "--image", public,
                           "--platform", PLATFORM, "--release-version", authority["version"],
                           "--scratch-root", str(scratch), "--report-path", str(report)]
                if lane == "gluetun" and helper_pin:
                    command.extend(["--preloaded-helpers", *helper_pin])
                try:
                    status = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=1800).returncode
                except subprocess.TimeoutExpired:
                    log.write(b"ARM64 Compose smoke exceeded 1800 seconds.\n")
                    status = 124
            digest = _sha256(bundle)
            stages[lane] = {"exitCode": status, "bundleSha256": digest,
                            "reportSha256": _sha256(report) if report.is_file() else None}
            if status == 0 and report.is_file():
                evidence = _read(report)
                _fields(evidence, {
                    "status": "passed", "platform": PLATFORM, "runtimeExecution": "native", "runtimeImage": mirror,
                    "image": public, "imageManifestDigest": authority["imageManifestDigest"],
                    "imageConfigDigest": authority["imageConfigDigest"], "bundleSha256": digest,
                    "releaseVersion": authority["version"], "cleanup": "passed",
                }, report.name)
                _same(evidence.get("composeSha256"), {name: hashlib.sha256(content).hexdigest()
                                                     for name, content in bundle_files.items()}, report.name)
                if lane == "gluetun" and preloaded:
                    _fields(evidence, {"preloadedHelpers": preloaded, "preloadedHelpersSha256": helper_pin[1]}, report.name)
    result["registryCleanup"] = "passed"
    _write_json(output / "local-compose-index.json", result)
    return int(not all(stage["exitCode"] == 0 and stage["reportSha256"] for stage in stages.values()))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", required=True, type=Path, help="Retained artifact tree or extracted runtime media.")
    parser.add_argument("--inputs", required=True, type=Path, help="Retained runtime-inputs.json.")
    parser.add_argument("--inputs-sha256", required=True, help="Independently selected SHA-256 of --inputs.")
    parser.add_argument("--output", required=True, type=Path, help="Fresh local report directory.")
    parser.add_argument("--compose-tar", type=Path, help="Location of the same pinned Compose tar outside the staged media.")
    parser.add_argument("--harness-tar", type=Path, help="Location of the same pinned Harness tar outside the staged media.")
    parser.add_argument("--regctl", type=Path, help="Location of the same pinned ARM64 regctl outside the staged media.")
    parser.add_argument("--preloaded-helpers", nargs=2, metavar=("PATH", "SHA256"),
                        help="Use independently pinned local ARM64 helper images.")
    parser.add_argument("--run", action="store_true", help="Run the two exact local smokes on native Linux ARM64 with Docker.")
    args = parser.parse_args()
    if args.run and (platform.system() != "Linux" or platform.machine() != "aarch64"):
        parser.error("Runtime replay requires a Linux ARM64 Docker guest. Omit --run to verify the retained inputs only.")
    if args.output.exists() or args.output.is_symlink():
        parser.error("Use a fresh ARM64 Compose report directory.")
    args.output = args.output.absolute()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="arm64-compose-", dir=args.output.parent) as directory:
        scratch = Path(directory)
        authority, archive, documents, regctl = _verified_media(args, scratch)
        if args.preloaded_helpers and not args.run:
            _helper_receipt(scratch, args.preloaded_helpers)
        args.output.mkdir()
        proof = args.output / "arm64-compose-authority.json"
        _write_json(proof, authority)
        print(proof)
        return _run(archive, authority, documents, regctl, scratch, args.output,
                    helper_pin=args.preloaded_helpers) if args.run else 0


if __name__ == "__main__":
    raise SystemExit(main())
