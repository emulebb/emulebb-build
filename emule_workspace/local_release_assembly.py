"""Collect exact verified artifacts for an unpublished Rust release candidate."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
from urllib.parse import quote

from . import android_apk, android_package
from .platform_profiles import package_layout
from .release import _sha256
from .release_candidate import HASH, PROOF_SUFFIXES, package_sbom
from .rust_images import IMAGE_VARIANTS, image_prefix
from .workstreams import _safe_path


def collect_candidate_artifacts(output: Path, *, version: str, native: dict, shells: dict,
                                apk: dict, runtime: dict, oci: dict) -> list[dict]:
    """Join the already verified evidence with its exact artifact bytes and names."""
    if any(evidence["version"] != version for evidence in (native, shells, apk, oci)):
        raise RuntimeError("Local assembly requires one exact release version across all evidence")
    if (runtime["buildIdentity"]["version"] != version or runtime["apkSha256"] != apk["apkSha256"]
            or runtime["apkManifestSha256"] != apk["manifestSha256"]):
        raise RuntimeError("Local assembly Android runtime differs from the admitted APK")

    output = output.resolve()
    artifacts = {}

    def include(name: str, relative: Path, digest: str) -> None:
        if name in artifacts or HASH.fullmatch(digest) is None:
            raise RuntimeError(f"Local assembly requires a unique hash-bound artifact: {name}")
        path = _safe_path(output, output / relative)
        if not path.is_file() or _sha256(path) != digest:
            raise RuntimeError(f"Local assembly artifact bytes changed: {name}")
        # WHY: a candidate spans multiple native runners. Reference the admitted
        # files directly instead of duplicating the multi-GB package and OCI set.
        relative_path = path.relative_to(output).as_posix()
        if any(character in relative_path for character in "\n\r\\"):
            raise RuntimeError(f"Local assembly artifact path cannot be represented in SHA256SUMS: {name}")
        artifacts[name] = {"name": name, "sha256": digest, "sizeBytes": path.stat().st_size, "path": relative_path}

    def include_named_inventory(records: list[dict], names: set[str]) -> None:
        seen = set()
        for record in records:
            path = Path(record["path"])
            include(path.name, path, record["sha256"])
            seen.add(path.name)
        if seen != names:
            raise RuntimeError("Local assembly has an incomplete named artifact inventory")

    layout = package_layout(version)
    stem = f"emulebb-rust-v{version}"
    if native["releaseDirs"].keys() != layout.keys() or native["platforms"].keys() != layout.keys():
        raise RuntimeError("Local assembly requires all native release platforms")
    for platform, names in layout.items():
        root = Path(native["releaseDirs"][platform])
        packages = {item["asset"]: item for item in native["platforms"][platform]}
        if packages.keys() != set(names) or len(packages) != len(native["platforms"][platform]):
            raise RuntimeError(f"Local assembly native inventory differs for {platform}")
        for name, package in packages.items():
            for member, key in ((name, "sha256"), (name + ".manifest.json", "packageManifestSha256"),
                                (package_sbom(name), "sbomSha256")):
                include(member, root / member, package[key])
        smoke_digests = {item["smokeSha256"] for item in packages.values()}
        if len(smoke_digests) != 1:
            raise RuntimeError(f"Local assembly requires one native smoke report for {platform}")
        smoke_name = f"{stem}-package-smoke-{platform}.json"
        include(smoke_name, root / smoke_name, smoke_digests.pop())
    for platform, evidence in native.get("localPreparedPackages", {}).items():
        include(f"{stem}-{platform}-prepared-execution.json", Path(evidence["execution"]), evidence["executionSha256"])
        proof = evidence["imageProof"]
        include(f"{stem}-{platform}-prepared-image.json", Path(proof["path"]), proof["sha256"])

    abis = set(android_package.TARGETS)
    if shells["directories"].keys() != abis or {item["abi"] for item in shells["packages"]} != abis:
        raise RuntimeError("Local assembly requires both Android native shell packages")
    for package in shells["packages"]:
        abi = package["abi"]
        root = Path(shells["directories"][abi])
        if package["artifacts"].keys() != set(android_package.names(version, abi).values()):
            raise RuntimeError(f"Local assembly Android shell inventory differs for {abi}")
        for name, digest in package["artifacts"].items():
            include(name, root / name, digest)

    apk_names = android_apk.public_names(version)
    for key in ("apk", "manifest", "sbom"):
        path = Path(apk[key])
        if path.name != apk_names[key]:
            raise RuntimeError("Local assembly requires the canonical signed APK artifact names")
        include(path.name, path, apk[key + "Sha256"])
    if {item["api"] for item in runtime["reports"]} != set(range(31, 38)):
        raise RuntimeError("Local assembly requires one Android runtime report per supported API")
    for report in runtime["reports"]:
        name = f"{stem}-android-apk-api{report['api']}-runtime.json"
        include(name, Path(report["path"]), report["sha256"])

    if oci["images"].keys() != set(IMAGE_VARIANTS):
        raise RuntimeError("Local assembly requires Debian and Alpine OCI variants")
    for variant, image in oci["images"].items():
        prefix = image_prefix(version, variant)
        archive = f"{prefix}-multiarch.oci.tar"
        include_named_inventory([{"path": image["archive"], "sha256": image["archiveSha256"]},
                                 image["manifest"], image["digest"]],
                                {archive, archive + ".manifest.json", f"{prefix}-multiarch.oci.digest"})
        if image["reports"].keys() != {"amd64", "arm64"}:
            raise RuntimeError(f"Local assembly requires both native CPUs for {variant}")
        for cpu, report in image["reports"].items():
            include_named_inventory(report["artifacts"], {f"{prefix}-image-{cpu}{suffix}" for suffix in PROOF_SUFFIXES})

    return [artifacts[name] for name in sorted(artifacts)]


def candidate_inventory(output: Path, directory: Path, *, rust_sha: str, inputs: dict, native: dict,
                        shells: dict, apk: dict, runtime: dict, oci: dict, verify: bool = False) -> dict:
    """Write or revalidate the unpublished candidate inventory and actual-file checksums."""
    version = native["version"]
    output = output.resolve()
    directory = _safe_path(output, directory)
    artifacts = collect_candidate_artifacts(output, version=version, native=native, shells=shells,
                                            apk=apk, runtime=runtime, oci=oci)
    payload = {"schema": "emulebb.rust-local-release-inventory/1", "origin": "local-development", "workflow": None,
               "publicationEligible": False, "releaseVersion": version, "sourceRevision": rust_sha,
               "pins": inputs["pins"], "openapiSha256": inputs["openapiSha256"],
               "checksumPathsRelativeTo": "workspace-output-root", "artifacts": artifacts}
    manifest = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    sums = "".join(f"{item['sha256']}  {item['path']}\n" for item in artifacts).encode("utf-8")
    paths = {"inventory": (directory / "candidate-inventory.json", manifest),
             "checksums": (directory / "SHA256SUMS", sums)}
    evidence = {"version": version, "artifactCount": len(artifacts)}
    for label, (path, content) in paths.items():
        path = _safe_path(directory, path)
        if verify:
            if not path.is_file() or path.stat().st_size != len(content) or path.read_bytes() != content:
                raise RuntimeError(f"Local candidate {label} differs from the verified artifact inventory")
        else:
            with path.open("xb") as stream:
                stream.write(content)
        evidence[label] = {"path": path.relative_to(output).as_posix(), "sha256": _sha256(path)}
    return evidence


def candidate_notes(output: Path, directory: Path, inventory: dict, oci: dict, renderer, *, verify: bool = False) -> dict:
    """Render the pinned Rust download table and verify that it links every exact local file."""
    output = output.resolve()
    directory = _safe_path(output, directory)
    manifest = _safe_path(directory, output / inventory["inventory"]["path"])
    checksums = _safe_path(directory, output / inventory["checksums"]["path"])
    payload = json.loads(manifest.read_bytes())
    version = payload["releaseVersion"]
    payload["images"] = {variant: {"archiveName": Path(image["archive"]).name,
                                     "ociManifestDigest": image["ociManifestDigest"], "platforms": image["platforms"]}
                         for variant, image in oci["images"].items()}

    def url(file: Path) -> str:
        path = _safe_path(output, file)
        return quote(Path(os.path.relpath(path, directory)).as_posix(), safe="/")

    links = {item["name"]: url(output / item["path"]) for item in payload["artifacts"]}
    links.update({manifest.name: url(manifest), checksums.name: url(checksums)})
    payload["artifacts"].append({"name": checksums.name})
    document = renderer(payload, package_layout(version), manifest.name, local_asset_urls=links)
    targets = re.findall(r"\]\(([^)\s]+)\)", document)
    if sorted(targets) != sorted(links.values()):
        raise RuntimeError("Local release notes do not link the exact verified candidate inventory")
    path = _safe_path(directory, directory / f"RELEASE-{version}-NOTES.md")
    content = (document.rstrip() + "\n").encode("utf-8")
    if verify:
        if not path.is_file() or path.stat().st_size != len(content) or path.read_bytes() != content:
            raise RuntimeError("Local release notes differ from the verified download table")
    else:
        with path.open("xb") as stream:
            stream.write(content)
    return {"notes": {"path": path.relative_to(output).as_posix(), "sha256": _sha256(path)},
            "inventorySha256": inventory["inventory"]["sha256"], "checksumsSha256": inventory["checksums"]["sha256"]}
