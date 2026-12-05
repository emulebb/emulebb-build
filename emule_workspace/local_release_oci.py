"""Verify both local release OCI archives and their four native proofs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import runpy
import tarfile

from .image_security import TRIVY_IMAGE, _verify_spdx_architecture
from .platform_profiles import package_layout
from .release import _is_release_version, _sha256
from .release_candidate import (
    DIGEST, HASH, PROOF_SUFFIXES, SHA, SOURCE_NAMES, _checked_checkout, _fields, _object, _read, _same,
    _sums, package_sbom, verify_local_native_packages,
)
from .rust_images import BUILDKIT_IMAGE, IMAGE_VARIANTS, image_package_name, image_prefix, image_recipe, verified_smoke_platforms
from .workstreams import _safe_path


VARIANTS = IMAGE_VARIANTS
ARCHITECTURES = ("amd64", "arm64")


def _file(root: Path, file: Path) -> Path:
    file = _safe_path(root, file.absolute())
    if not file.is_file():
        raise RuntimeError(f"Local OCI evidence requires a regular file: {file.name}")
    return file


def _record(output: Path, path: Path) -> dict:
    return {"path": path.relative_to(output).as_posix(), "sha256": _sha256(path)}


def _local(value: dict, label: str, *, image_proof: bool = False) -> None:
    null_fields = ("workflow", "producerWorkflow") if image_proof else ("workflow",)
    if value.get("origin") != "local-development" or any(key not in value or value[key] is not None for key in null_fields):
        raise RuntimeError(f"{label} requires local-development provenance and null workflow identity")


def _exact_platform_inventory(archive: Path, digest: str, identities: dict, read_member) -> None:
    """Reject runnable entries omitted by the pinned Harness identity selector."""
    expected = {identity["manifestDigest"]: platform for platform, identity in identities.items()}
    seen = set()
    with tarfile.open(archive, "r:*") as stream:
        def blob(sha: str) -> bytes:
            if not isinstance(sha, str) or DIGEST.fullmatch(sha) is None:
                raise RuntimeError("OCI inventory requires a valid metadata descriptor digest")
            data = read_member(stream, "blobs/sha256/" + sha.removeprefix("sha256:"), max_bytes=1024 * 1024)
            if "sha256:" + hashlib.sha256(data).hexdigest() != sha:
                raise RuntimeError("OCI inventory metadata differs from its descriptor digest")
            return data

        index = _object(json.loads(blob(digest)), "Local OCI platform index")
        manifests = index.get("manifests")
        if not isinstance(manifests, list):
            raise RuntimeError("Local OCI archive requires a multiarch image index")
        for item in manifests:
            descriptor = _object(item, "Local OCI platform descriptor")
            platform = _object(descriptor.get("platform"), "Local OCI platform descriptor")
            selected = f"{platform.get('os')}/{platform.get('architecture')}"
            sha = descriptor.get("digest")
            if not isinstance(sha, str) or DIGEST.fullmatch(sha) is None:
                raise RuntimeError("OCI platform descriptor requires its exact metadata digest")
            if selected == "unknown/unknown":
                annotations = _object(descriptor.get("annotations"), "OCI attestation annotations")
                subject_digest = annotations.get("vnd.docker.reference.digest")
                attestation = _object(json.loads(blob(sha)), "OCI attestation manifest")
                subject = _object(attestation.get("subject"), "OCI attestation subject")
                config = _object(attestation.get("config"), "OCI attestation config")
                if (annotations.get("vnd.docker.reference.type") != "attestation-manifest"
                        or not isinstance(subject_digest, str) or subject_digest not in expected
                        or subject.get("digest") != subject_digest
                        or attestation.get("artifactType") != "application/vnd.docker.attestation.manifest.v1+json"
                        or config.get("mediaType") != "application/vnd.oci.empty.v1+json" or blob(config.get("digest")) != b"{}"):
                    raise RuntimeError("Local OCI archive contains an unexpected non-runnable descriptor")
            elif sha not in expected or selected != expected[sha] or selected in seen:
                raise RuntimeError("Local OCI archive contains an unexpected or duplicate runnable platform")
            else:
                seen.add(selected)
    if seen != set(identities):
        raise RuntimeError("Local OCI archive does not declare both verified runnable platforms")


def _package_inputs(output: Path, evidence: dict, version: str, source: dict[str, str]) -> dict[str, list[dict]]:
    names = package_layout(version).keys()
    if evidence.get("version") != version:
        raise RuntimeError("OCI packages must use the selected native release version")
    directories = _object(evidence.get("releaseDirs"), "Native release directories")
    platforms = _object(evidence.get("platforms"), "Native release proof")
    if directories.keys() != names or platforms.keys() != names:
        raise RuntimeError("Local OCI verification requires complete native release package evidence")

    inputs = {}
    for variant in VARIANTS:
        inputs[variant] = []
        for arch in ARCHITECTURES:
            platform = {"amd64": "linux-x64", "arm64": "linux-arm64"}[arch]
            if variant == "alpine":
                platform += "-musl"
            root = _safe_path(output, output / directories[platform])
            if root.name != f"rust-v{version}":
                raise RuntimeError(f"OCI {platform} input directory differs from the selected release")
            smoke = _file(output, root / f"emulebb-rust-v{version}-package-smoke-{platform}.json")
            selected = verify_local_native_packages(root, smoke, platform=platform, version=version,
                                                    source=source, channel="nightly")
            _same(selected, platforms[platform], f"OCI native package evidence for {platform}")
            asset = image_package_name(version, arch, variant)
            proof = next(item for item in selected if item["asset"] == asset)
            metadata = _read(root / (asset + ".manifest.json"))
            inputs[variant].append({"asset": asset, "sha256": proof["sha256"], "sbom": package_sbom(asset),
                                    "sbomSha256": proof["sbomSha256"], "manifestSha256": proof["packageManifestSha256"],
                                    "source": metadata["source"], "origin": "local-development", "workflow": None})
    return inputs


def _native_report(output: Path, path: Path, prefix: str, arch: str, metadata: dict, common: dict,
                   manifest_sha256: str, source: dict[str, str], identity: dict) -> dict:
    cpu_prefix = f"{prefix}-image-{arch}"
    path = _file(output, path)
    if path.name != cpu_prefix + "-security.json":
        raise RuntimeError(f"{prefix}/{arch} requires its canonical native security report")
    root = path.parent
    files = {cpu_prefix + suffix: _file(output, root / (cpu_prefix + suffix)) for suffix in PROOF_SUFFIXES}
    if any(file.stat().st_size > 32 * 1024 * 1024 for file in files.values()):
        raise RuntimeError(f"{path.name} exceeds the bounded native security evidence inventory")
    sums = cpu_prefix + "-security-SHA256SUMS"
    _sums(root, sums, files.keys() - {sums})
    report = _read(path)
    _local(report, path.name, image_proof=True)
    _fields(report, {"schema": "emulebb.rust.image-security/2", "status": "passed", **common,
                     "validatorSha": source["emulebbBuild"], "harnessSha": source["emulebbBuildTests"],
                     "imageManifestSha256": manifest_sha256, "scannerImage": TRIVY_IMAGE}, path.name)
    _same(report.get("inputs"), metadata["inputs"], path.name + " package inputs")
    platforms = report.get("platforms")
    if not isinstance(platforms, list) or len(platforms) != 1:
        raise RuntimeError(f"{path.name} requires exactly one native CPU result")
    cpu = _object(platforms[0], path.name)
    platform = f"linux/{arch}"
    expected_identity = {"imageManifestDigest": identity["manifestDigest"], "imageConfigDigest": identity["configDigest"]}
    _fields(cpu, {"platform": platform, "status": "passed", "runtimeExecution": "native", **expected_identity}, path.name)
    scanner_input = cpu.get("scannerInputSha256")
    if not isinstance(scanner_input, str) or HASH.fullmatch(scanner_input) is None:
        raise RuntimeError(f"{path.name} requires a digest for the inspected single-CPU scanner input")
    smoke, sbom, vulnerabilities = (cpu_prefix + suffix for suffix in ("-smoke.json", ".sbom.spdx.json", ".vulnerabilities.txt"))
    for key, name, proof in (("smoke", smoke, report), ("sbom", sbom, cpu), ("vulnerabilities", vulnerabilities, cpu)):
        _fields(proof, {key: name, key + "Sha256": _sha256(files[name])}, path.name)
    runtime = verified_smoke_platforms(_read(files[smoke]), manifest=metadata, architectures=(arch,))[platform]
    _fields(runtime, expected_identity, f"{prefix}/{arch} OCI lifecycle")
    _verify_spdx_architecture(files[sbom], arch, metadata["variant"])
    scanner_version = TRIVY_IMAGE.split("@", 1)[0].rsplit(":", 1)[1]
    if f"Version: {scanner_version}" not in files[cpu_prefix + "-scanner.txt"].read_text(encoding="utf-8").splitlines():
        raise RuntimeError(f"{path.name} requires the pinned vulnerability scanner version")
    return {**_record(output, path), "runtimeExecution": "native", "artifacts": [
        _record(output, files[name]) for name in sorted(files)
    ]}


def verify_local_release_oci(output: Path, native: dict, archives: dict[str, Path],
                             reports: dict[tuple[str, str], Path], *, version: str, source: dict[str, str],
                             rust: Path, harness: Path) -> dict:
    """Admit local OCI bytes against independent release pins and verified native packages."""
    if (not _is_release_version(version) or set(source) != SOURCE_NAMES
            or any(not isinstance(sha, str) or SHA.fullmatch(sha) is None for sha in source.values())):
        raise ValueError("Local OCI verification requires exact source material pins and release version")
    if set(archives) != set(VARIANTS) or set(reports) != {(variant, arch) for variant in VARIANTS for arch in ARCHITECTURES}:
        raise RuntimeError("Local OCI verification requires Debian and Alpine archives and both native CPU reports for each")

    output = output.resolve()
    rust = _checked_checkout(rust, source["emulebbRust"], "OCI Rust reader")
    harness = _checked_checkout(harness, source["emulebbBuildTests"], "OCI Harness reader")
    inputs = _package_inputs(output, native, version, source)
    rust_reader = runpy.run_path(str(_file(rust, rust / "tools/release_publish.py")))
    read_digest = rust_reader["oci_archive_digest"]
    read_identities = runpy.run_path(str(_file(harness, harness / "scripts/smoke-rust-container.py")))["oci_platform_identities"]

    images = {}
    for variant in VARIANTS:
        prefix = image_prefix(version, variant)
        archive = _file(output, archives[variant])
        if archive.name != f"{prefix}-multiarch.oci.tar":
            raise RuntimeError(f"{variant} requires its canonical multiarch OCI archive")
        manifest = _file(output, archive.with_name(archive.name + ".manifest.json"))
        sidecar = _file(output, archive.with_suffix(".digest"))
        archive_ref, manifest_ref = _record(output, archive), _record(output, manifest)
        digest, identities = read_digest(archive), read_identities(archive)
        if not isinstance(digest, str) or DIGEST.fullmatch(digest) is None or set(identities) != {f"linux/{arch}" for arch in ARCHITECTURES}:
            raise RuntimeError(f"{variant} requires a verified OCI index with both native CPU identities")
        for identity in identities.values():
            if (not isinstance(identity, dict) or set(identity) != {"manifestDigest", "configDigest"}
                    or any(not isinstance(sha, str) or DIGEST.fullmatch(sha) is None for sha in identity.values())):
                raise RuntimeError(f"{variant} has an invalid OCI manifest or config identity")
        _exact_platform_inventory(archive, digest, identities, rust_reader["_read_unique_regular_member"])
        # The pinned local writer can run on Windows even when Docker is Linux.
        if sidecar.read_bytes() not in ((digest + "\n").encode("ascii"), (digest + "\r\n").encode("ascii")):
            raise RuntimeError(f"{variant} OCI digest sidecar differs from the actual archive")
        metadata = _read(manifest)
        _local(metadata, manifest.name)
        recipe = _file(rust, rust / "packaging/docker" / image_recipe(variant))
        common = {"image": f"local/emulebb-rust:{version}-{variant}", "version": version, "variant": variant,
                  "sourceSha": source["emulebbRust"], "sourceDirty": False, "builderSha": source["emulebbBuild"],
                  "archiveSha256": archive_ref["sha256"], "ociManifestDigest": digest, "dockerfileSha256": _sha256(recipe)}
        _fields(metadata, {"schema": "emulebb.rust.image/2", "archive": archive.name, **common,
                           "architectures": list(ARCHITECTURES), "buildkitImage": BUILDKIT_IMAGE}, manifest.name)
        _same(metadata.get("inputs"), inputs[variant], f"{variant} exact package input bytes")
        proofs = {arch: _native_report(output, reports[variant, arch], prefix, arch, metadata, common,
                                      manifest_ref["sha256"], source, identities[f"linux/{arch}"]) for arch in ARCHITECTURES}
        if _sha256(archive) != archive_ref["sha256"] or _sha256(manifest) != manifest_ref["sha256"]:
            raise RuntimeError(f"{variant} OCI bytes changed during local verification")
        images[variant] = {"archive": archive_ref["path"], "archiveSha256": archive_ref["sha256"], "manifest": manifest_ref,
                           "digest": _record(output, sidecar), "ociManifestDigest": digest, "platforms": identities,
                           "inputs": inputs[variant], "reports": proofs}

    _checked_checkout(rust, source["emulebbRust"], "OCI Rust reader")
    _checked_checkout(harness, source["emulebbBuildTests"], "OCI Harness reader")
    return {"scope": "native-oci-release-images", "origin": "local-development", "workflow": None,
            "publicationEligible": False, "version": version, "source": source.copy(), "images": images}
