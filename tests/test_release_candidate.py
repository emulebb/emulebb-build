"""Release evidence must cover every native CPU, libc and image variant."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import struct
from zipfile import ZipFile

import pytest

from emule_workspace import release_candidate as candidate
from emule_workspace.release import _sha256, _sha256sums_text

VERSION = "0.1.0-beta.2"
STEM = f"emulebb-rust-v{VERSION}"
PAYLOADS = {
    "windows-x64": ["windows-x64.zip"],
    "windows-arm64": ["windows-arm64.zip"],
    "linux-x64": ["linux-amd64.deb", "linux-x86_64.AppImage"],
    "linux-arm64": ["linux-arm64.deb", "linux-aarch64.AppImage"],
    "macos-x64": ["macos-x64.dmg"],
    "macos-arm64": ["macos-arm64.dmg"],
    "linux-x64-musl": ["linux-amd64-musl.tar.zst"],
    "linux-arm64-musl": ["linux-arm64-musl.tar.zst"],
}


@pytest.fixture
def evidence(tmp_path, image_runtime_fields, request):
    root = tmp_path / "release"
    archives = tmp_path / "archives"
    root.mkdir()
    archives.mkdir()
    source = dict(zip(
        ("emulebbRust", "emulebbBuild", "emulebbBuildTests", "emulebbTooling",
         "emulebbMiniupnp", "emulebbLibpcpnatpmp"),
        (str(value) * 40 for value in range(1, 7)),
    ))
    workflow = {"repository": "example/project", "runId": "101",
                "runAttempt": "1", "workflowSha": "7" * 40}
    version = getattr(request, "param", VERSION)
    stem = f"emulebb-rust-v{version}"
    context = candidate.CandidateContext(version, "candidate", source,
                                         {**workflow, "runAttempt": "2"}, oci_builder_sha="8" * 40)

    def save(name, value):
        (root / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
        return value

    def read(name):
        return json.loads((root / name).read_text(encoding="utf-8"))

    def sums(name, members):
        (root / name).write_text(
            _sha256sums_text(root, tuple(root / item for item in sorted(members))),
            encoding="ascii", newline="\n",
        )

    def records(names):
        return [{"name": name, "sha256": _sha256(root / name),
                 "sizeBytes": (root / name).stat().st_size} for name in sorted(names)]

    material = {key: {"commit": value} for key, value in source.items() if key != "emulebbBuildTests"}
    packages = {}
    for platform, suffixes in PAYLOADS.items():
        results = []
        for suffix in suffixes:
            name = f"{stem}-{suffix}"
            (root / name).write_bytes(f"Synthetic package {suffix}".encode("ascii"))
            sbom = name.removesuffix(".zip").removesuffix(".tar.zst") + ".sbom.spdx.json"
            save(sbom, {"spdxVersion": "SPDX-2.3", "packages": []})
            metadata = {
                "schema": "emulebb.rust.package/2", "package": "emulebb-rust", "version": version,
                "sourceDirty": False, "source": material, "origin": "github-actions",
                "workflow": workflow, "asset": name, "sha256": _sha256(root / name),
                "sbom": sbom, "sbomSha256": _sha256(root / sbom),
            }
            if platform.endswith("-musl"):
                arch = "aarch64" if "arm64" in platform else "x86_64"
                metadata.update({
                    "target": f"{arch}-unknown-linux-musl", "libc": "musl",
                    "buildExecution": "native", "libraryTestExecution": "native",
                    "testCompilation": "workspace", "testExecution": "workspace", "testProfile": "test",
                    "elfAudit": "Machine: AArch64" if arch == "aarch64" else "Machine: Advanced Micro Devices X86-64",
                })
                metadata["initializerElfAudit"] = metadata["elfAudit"]
            save(name + ".manifest.json", metadata)
            packages[name] = metadata
            partial = {"state": "stopped", "intent": "stopped", "partsTotal": 2, "verifiedPartIndices": [0],
                       "verifiedBytes": 8}
            results.append({
                "asset": name, "status": "passed", "assetSha256": metadata["sha256"],
                "packageManifestSha256": _sha256(root / (name + ".manifest.json")),
                "sbomSha256": metadata["sbomSha256"], "sourceSha": source["emulebbRust"],
                "appVersion": version, "appBuild": "release",
                "appPlatform": "arm64" if "arm64" in platform else "x64",
                "restStatus": True, "gracefulShutdown": True, "profile": "fresh-local-only",
                "webuiAssets": 2, "webuiPanelBackends": {"transfers": "/api/v1/transfers"},
                "renderedWebui": platform == "windows-x64",
                **({"runtimeImports": ["kernel32.dll"]} if platform.startswith("windows-") else {}),
                "localDownload": {
                    **({"sourceRootUtf16Units": 377} if platform.startswith("windows-") else {}),
                    "payload": {"name": "synthetic.bin", "sizeBytes": 16, "sha256": "a" * 64},
                    "sharedFile": {"displayName": "synthetic.bin", "sizeBytes": 16, "hash": "b" * 32},
                    "jobId": "1", "retainedCompletedJob": True, "sourceDiscovery": "ed2k-link-direct-source",
                    "publicDiscoveryDisabled": True, "gracefulShutdowns": 3,
                    "snapshotCounts": {"unfinished": 0, "completed": 1},
                    "delivery": {"id": "1", "hash": "b" * 32, "state": "completed", "completedBytes": 16,
                                 "sharedFileRegistered": True, "deliveryOwnership": "owned",
                                 "deliveredPathWithinIncoming": True, "deliveredSha256": "a" * 64},
                    "partialRestart": {"before": partial, "after": partial, "sameProfile": True,
                                       "sameBinary": True, "startRequested": True, "downloadLimitRestored": True},
                },
            })
        save(f"{stem}-package-smoke-{platform}.json", {
            "schema": "emulebb.rust.package-smoke/3", "status": "passed",
            "sourceSha": source["emulebbRust"], "harnessSha": source["emulebbBuildTests"],
            "origin": "github-actions", "workflow": workflow,
            "runtimeExecution": "native", "platform": platform, "results": results,
            **({"windowsHost": {"nativeMachine": 0x8664 if platform == "windows-x64" else 0xAA64, "build": 26100}}
               if platform.startswith("windows-") else {}),
        })

    identities_by_archive = {}
    for variant in ("debian", "alpine"):
        prefix = f"{stem}-{variant}"
        archive_name = prefix + "-multiarch.oci.tar"
        archive = archives / archive_name
        archive.write_bytes(f"Synthetic {variant} OCI archive".encode("ascii"))
        digest = "sha256:" + ("c" if variant == "debian" else "d") * 64
        identities = {
            "linux/amd64": {"manifestDigest": "sha256:" + "1" * 64, "configDigest": "sha256:" + "2" * 64},
            "linux/arm64": {"manifestDigest": "sha256:" + "3" * 64, "configDigest": "sha256:" + "4" * 64},
        }
        identities_by_archive[archive_name] = (digest, identities)
        inputs = []
        for arch in ("amd64", "arm64"):
            asset = f"{stem}-linux-{arch}" + (".deb" if variant == "debian" else "-musl.tar.zst")
            package = packages[asset]
            inputs.append({
                "asset": asset, "sha256": package["sha256"], "sbom": package["sbom"],
                "sbomSha256": package["sbomSha256"], "manifestSha256": _sha256(root / (asset + ".manifest.json")),
                "source": material, "origin": "github-actions", "workflow": workflow,
            })
        common = {
            "version": version, "variant": variant,
            "image": f"ghcr.io/emulebb/emulebb-rust:{version}-{variant}",
            "sourceSha": source["emulebbRust"], "sourceDirty": False,
            "builderSha": context.oci_builder_sha, "archiveSha256": _sha256(archive),
            "ociManifestDigest": digest,
        }
        metadata = save(archive_name + ".manifest.json", {
            "schema": "emulebb.rust.image/2", **common, "archive": archive_name,
            "architectures": ["amd64", "arm64"], "origin": "github-actions", "workflow": workflow,
            "dockerfileSha256": "e" * 64, "inputs": inputs,
        })
        proofs = []
        for arch in ("amd64", "arm64"):
            cpu_prefix = f"{prefix}-image-{arch}"
            identity = identities[f"linux/{arch}"]
            smoke_name = cpu_prefix + "-smoke.json"
            save(smoke_name, {
                "schema": "emulebb.rust.image-smoke/5", "status": "passed",
                "image": common["image"], "archiveSha256": common["archiveSha256"],
                "platforms": [{
                    "platform": f"linux/{arch}", **image_runtime_fields(variant, arch),
                    "imageManifestDigest": identity["manifestDigest"],
                    "imageConfigDigest": identity["configDigest"],
                    "firstRunProfile": True, "webui": True, "uid": 1234, "gid": 1235,
                    "daemonUid": 1234, "daemonGid": 1235, "configOwner": "1234:1235",
                    "incomingOwner": "1234:1235", "tempOwner": "1234:1235",
                    "networkFixture": "saved-eth0-interface-before-s6",
                    "publishedPorts": 0, "restAuthentication": True, "authenticatedStatus": 200,
                    "unauthenticatedStatus": 401, "appVersion": version, "appBuild": "release",
                    "appPlatform": "x64" if arch == "amd64" else "arm64",
                    "gracefulShutdown": True, "networkIsolation": "internal-bridge", "dns": "loopback-only",
                }],
            })
            cpu_sbom = cpu_prefix + ".sbom.spdx.json"
            ecosystem, libc, package_arch = ("deb", "libc6", arch) if variant == "debian" else (
                "apk", "musl", "x86_64" if arch == "amd64" else "aarch64"
            )
            save(cpu_sbom, {"spdxVersion": "SPDX-2.3", "packages": [{
                "name": libc, "externalRefs": [{"referenceType": "purl",
                    "referenceLocator": f"pkg:{ecosystem}/{libc}@1?arch={package_arch}"}],
            }]})
            vulnerabilities = cpu_prefix + ".vulnerabilities.txt"
            (root / vulnerabilities).write_text("No fixable HIGH or CRITICAL vulnerabilities.\n", encoding="utf-8")
            (root / (cpu_prefix + "-scanner.txt")).write_text("Version: 0.75.0\n", encoding="utf-8")
            report_name = cpu_prefix + "-security.json"
            report = {
                "schema": "emulebb.rust.image-security/2", "status": "passed", **common,
                "origin": "github-actions", "workflow": workflow, "producerWorkflow": workflow,
                "validatorSha": context.oci_builder_sha, "harnessSha": source["emulebbBuildTests"],
                "imageManifestSha256": _sha256(root / (archive_name + ".manifest.json")),
                "dockerfileSha256": metadata["dockerfileSha256"], "scannerImage": candidate.TRIVY_IMAGE,
                "inputs": inputs, "smoke": smoke_name, "smokeSha256": _sha256(root / smoke_name),
                "platforms": [{
                    "platform": f"linux/{arch}", "status": "passed", "runtimeExecution": "native",
                    "imageManifestDigest": identity["manifestDigest"], "imageConfigDigest": identity["configDigest"],
                    "sbom": cpu_sbom, "sbomSha256": _sha256(root / cpu_sbom),
                    "vulnerabilities": vulnerabilities, "vulnerabilitiesSha256": _sha256(root / vulnerabilities),
                }],
            }
            save(report_name, report)
            members = {cpu_prefix + suffix for suffix in
                       ("-security.json", "-smoke.json", "-scanner.txt", ".sbom.spdx.json", ".vulnerabilities.txt")}
            sums(cpu_prefix + "-security-SHA256SUMS", members)
            proofs.append({"platform": f"linux/{arch}", "report": report_name,
                           "sha256": _sha256(root / report_name), "workflow": workflow, **identity})
        digest_name = prefix + "-multiarch.oci.digest"
        (root / digest_name).write_text(digest + "\n", encoding="ascii", newline="\n")
        retained = {archive_name + ".manifest.json", digest_name} | {
            f"{prefix}-image-{arch}{suffix}" for arch in ("amd64", "arm64") for suffix in
            ("-security.json", "-security-SHA256SUMS", "-smoke.json", "-scanner.txt", ".sbom.spdx.json", ".vulnerabilities.txt")
        }
        summary_name = prefix + "-image-security.json"
        save(summary_name, {
            "schema": "emulebb.rust.image-security-set/1", "status": "passed", **common,
            "origin": "github-actions", "workflow": workflow, "archive": archive_name,
            "validatorSha": context.oci_builder_sha, "harnessSha": source["emulebbBuildTests"],
            "inputs": inputs, "nativeEvidence": proofs, "artifacts": records(retained),
        })
        sums(prefix + "-image-security-SHA256SUMS", retained | {summary_name})

    for suffix in ("NOTES", "CHANGELOG"):
        (root / f"RELEASE-{version}-{suffix}.md").write_text("Synthetic release documentation.\n", encoding="utf-8")
    sums("SHA256SUMS", {path.name for path in root.iterdir()})


    def refresh_root():
        sums("SHA256SUMS", {path.name for path in root.iterdir()
                           if path.name != "SHA256SUMS" and not path.name.endswith("-candidate-manifest.json")})

    def rebind_package_manifest(asset):
        for platform, suffixes in PAYLOADS.items():
            if asset not in {f"{stem}-{suffix}" for suffix in suffixes}:
                continue
            name = f"{stem}-package-smoke-{platform}.json"
            report = read(name)
            for result in report["results"]:
                if result["asset"] == asset:
                    result["packageManifestSha256"] = _sha256(root / (asset + ".manifest.json"))
            save(name, report)
        refresh_root()

    def refresh_image(variant):
        prefix = f"{stem}-{variant}"
        proofs = []
        retained = {f"{prefix}-multiarch.oci.tar.manifest.json", f"{prefix}-multiarch.oci.digest"}
        for arch in ("amd64", "arm64"):
            cpu_prefix = f"{prefix}-image-{arch}"
            members = {cpu_prefix + suffix for suffix in
                       ("-security.json", "-smoke.json", "-scanner.txt", ".sbom.spdx.json", ".vulnerabilities.txt")}
            sums(cpu_prefix + "-security-SHA256SUMS", members)
            retained.update(members | {cpu_prefix + "-security-SHA256SUMS"})
            report_name = cpu_prefix + "-security.json"
            report = read(report_name)
            cpu = report["platforms"][0]
            proofs.append({"platform": f"linux/{arch}", "report": report_name,
                           "sha256": _sha256(root / report_name), "workflow": report["workflow"],
                           "manifestDigest": cpu["imageManifestDigest"], "configDigest": cpu["imageConfigDigest"]})
        summary_name = prefix + "-image-security.json"
        summary = read(summary_name)
        summary["nativeEvidence"] = proofs
        summary["artifacts"] = records(retained)
        save(summary_name, summary)
        sums(prefix + "-image-security-SHA256SUMS", retained | {summary_name})
        refresh_root()

    def archive_identity(path):
        return deepcopy(identities_by_archive[path.name])

    return {"release_dir": root, "archives_dir": archives, "context": context,
            "archive_identity": archive_identity, "read": read, "save": save,
            "refresh_root": refresh_root, "rebind_package_manifest": rebind_package_manifest,
            "refresh_image": refresh_image}


def args(evidence):
    return {name: evidence[name] for name in ("release_dir", "archives_dir", "context", "archive_identity")}


@pytest.mark.parametrize("failure", [None, "missing architecture", "wrong staged image"])
@pytest.mark.parametrize(("fedora_lanes", "failed_fedora"), [
    (("fedora",), None),
    (("fedora-x86_64", "fedora-aarch64"), "fedora-x86_64"),
])
def test_optional_distributions_publish_only_independently_qualified_lanes(
        evidence, tmp_path, failure, fedora_lanes, failed_fedora):
    options = args(evidence)
    context = options["context"]
    release_dir = options["release_dir"]
    staging = tmp_path / "optional"
    for lane in (*fedora_lanes, "nas", "scoop"):
        folder = staging / (f"emulebb-rust-qualified-{lane}" if lane.startswith("fedora-") else lane)
        folder.mkdir(parents=True)
        receipt, inputs, assets = candidate._distribution_files(context, lane)
        for name in assets:
            (folder / name).write_text(f"Synthetic extra: {name}", encoding="ascii")
        proofs = {}
        for arch, (input_name, output_name) in inputs.items():
            source = release_dir / input_name
            proofs[arch] = {
                "status": "passed", "runtimeExecution": "native",
                "inputDigest": source.read_text(encoding="ascii").strip() if lane == "nas" else _sha256(source),
                "assetSha256": _sha256(folder / output_name),
                "checks": list(candidate.OPTIONAL_DISTRIBUTION_CHECKS[lane]),
            }
            if lane in fedora_lanes:
                upstream = evidence["read"](input_name + ".manifest.json")
                sbom = folder / (output_name + ".sbom.spdx.json")
                sbom.write_bytes((release_dir / upstream["sbom"]).read_bytes())
                metadata_path = folder / (output_name + ".manifest.json")
                metadata = {
                    **upstream, "asset": output_name, "sha256": _sha256(folder / output_name),
                    "derivedFrom": {"asset": input_name, "sha256": _sha256(source)},
                    "runtimeDependencies": ["ca-certificates"], "sbom": sbom.name,
                }
                metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
                arch_name = "x64" if arch == "x86_64" else "arm64"
                smoke = evidence["read"](f"{STEM}-package-smoke-linux-{arch_name}.json")
                smoke["results"] = [{
                    **smoke["results"][0], "asset": output_name, "assetSha256": metadata["sha256"],
                    "packageManifestSha256": _sha256(metadata_path), "packageManager": "dnf",
                    "uninstallPreservedProfiles": 1, "appChannel": context.channel,
                }]
                if lane == failed_fedora:
                    smoke["results"][0]["assetSha256"] = "f" * 64
                (folder / f"{STEM}-distribution-fedora-{arch}-smoke.json").write_text(
                    json.dumps(smoke), encoding="utf-8",
                )
        if lane in fedora_lanes:
            continue
        if lane == "nas" and failure == "missing architecture":
            del proofs["arm64"]
        if lane == "nas" and failure == "wrong staged image":
            proofs["arm64"]["inputDigest"] = "sha256:" + "f" * 64
        (folder / receipt).write_text(json.dumps({
            "schema": candidate.OPTIONAL_DISTRIBUTION_SCHEMA,
            "lane": lane, "version": context.version,
            "origin": "github-actions", "workflow": context.workflow,
            "sourceSha": context.source["emulebbRust"], "harnessSha": context.source["emulebbBuildTests"],
            "platforms": proofs, "artifacts": candidate._records(folder, assets),
        }), encoding="utf-8")

    selection = candidate.admit_optional_distributions(release_dir, staging, context)
    expected_fedora = set(fedora_lanes) - {failed_fedora}
    for lane in {*expected_fedora, "scoop"}:
        assert selection[lane] == "admitted"
    if failed_fedora:
        assert selection[failed_fedora] != "admitted"
    expected_lanes = {*expected_fedora, "scoop"}
    if failure is None:
        assert selection["nas"] == "admitted"
        expected_lanes.add("nas")
    else:
        assert "proof" in selection["nas"]
    index = add_candidate_index(options)
    path = candidate.write_candidate(**options, indexed=True)
    saved = candidate.verify_candidate(**options)
    assert set(saved["optionalDistributions"]) == expected_lanes
    assert (f"{STEM}-nas-compose.zip" in {record["name"] for record in saved["artifacts"]}) == (failure is None)
    candidate.verify_public_candidate(release_dir=release_dir, context=context, verified_candidate_sha256=_sha256(path))
    sums = (release_dir / "SHA256SUMS").read_text()
    indexed = index.read_text(encoding="utf-8")
    assert f"  {STEM}-scoop.json\n" in sums
    assert f"[{STEM}-scoop.json]" in indexed
    assert f"[{STEM}-windows-x64.zip]" in indexed
    if failed_fedora:
        _, inputs, _ = candidate._distribution_files(context, failed_fedora)
        for _, package in inputs.values():
            assert package not in indexed
            assert f"  {package}\n" not in sums

    (release_dir / f"{STEM}-scoop.json").write_text("changed after admission", encoding="utf-8")
    with pytest.raises(RuntimeError, match="scoop/x64 proof"):
        candidate.verify_public_candidate(release_dir=release_dir, context=context, verified_candidate_sha256=_sha256(path))


@pytest.mark.parametrize("lane", ["nas", "scoop"])
def test_current_nightly_requires_namespaced_catalog_bound_to_exact_base(evidence, tmp_path, lane):
    root = evidence["release_dir"]
    context = replace(evidence["context"], channel="nightly")
    existing = {path.name for path in root.iterdir()}
    nightly = candidate.public_names(context)
    for name in existing - nightly:
        (root / name).unlink()
    for name in nightly - existing:
        (root / name).write_text("Synthetic nightly member", encoding="ascii")
    evidence["refresh_root"]()
    staging = tmp_path / "qualifications"
    legacy = staging / lane
    legacy.mkdir(parents=True)
    receipt, _, _ = candidate._distribution_files(context, lane)
    (legacy / receipt).write_text(json.dumps({
        "origin": "github-actions",
        "workflow": context.workflow,
        "baseCandidateManifestSha256": "f" * 64,
    }), encoding="utf-8")
    digest = "a" * 64
    result = candidate.admit_optional_distributions(root, staging, context, base_manifest_sha256=digest)
    assert result[lane] == "no qualified artifacts"

    current = staging / (candidate.DISTRIBUTION_ARTIFACT_PREFIX + lane)
    legacy.rename(current)
    result = candidate.admit_optional_distributions(root, staging, context, base_manifest_sha256=digest)
    assert "exact base candidate" in result[lane]
    assert not (root / receipt).exists()


@pytest.mark.parametrize("evidence", [VERSION, "1.0.0"], indirect=True)
def test_base_distribution_stage_requires_exact_same_run_bytes(evidence, tmp_path):
    root = evidence["release_dir"]
    version = evidence["context"].version
    context = replace(evidence["context"], channel="nightly" if version == VERSION else "stable")
    manifest = candidate.candidate_path(root, context)
    manifest.write_text(json.dumps({
        "formatVersion": 5, "releaseVersion": version, "channel": context.channel, "platformProfile": "full",
        "source": context.source, "workflow": context.workflow,
        "artifacts": candidate._records(root, {path.name for path in root.iterdir()}),
    }), encoding="utf-8")
    options = {"version": version, "source": context.source["emulebbRust"], "channel": context.channel,
               "digest": _sha256(manifest), "workflow": context.workflow, "harness_sha": context.source["emulebbBuildTests"]}
    staged = tmp_path / "staged"
    assert candidate.stage_base_distribution_inputs(root, staged, **options) == _sha256(root / "SHA256SUMS")
    assert len(list((staged / "linux").iterdir())) == len(list((staged / "macos").iterdir())) == 8
    assert (staged / "macos" / manifest.name).read_bytes() == manifest.read_bytes()
    with pytest.raises(RuntimeError, match="required release identity"):
        candidate.stage_base_distribution_inputs(root, tmp_path / "foreign", **{
            **options, "workflow": {**context.workflow, "runId": "999"},
        })
    if context.channel == "stable":
        with pytest.raises(RuntimeError, match="exact base candidate Harness"):
            candidate.stage_base_distribution_inputs(root, tmp_path / "wrong-harness", **{**options, "harness_sha": "0" * 40})
        with pytest.raises(RuntimeError, match="Base candidate does not match"):
            candidate.stage_base_distribution_inputs(root, tmp_path / "wrong-channel", **{**options, "channel": "nightly"})
    (root / f"{context.stem}-linux-arm64-musl.tar.zst").write_text("altered", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Base artifact"):
        candidate.stage_base_distribution_inputs(root, tmp_path / "changed", **options)


@pytest.mark.parametrize("lane", ["openwrt", "openwrt-arm64", "macos-universal2"])
@pytest.mark.parametrize("evidence", [VERSION, "1.0.0"], indirect=True)
def test_qualified_package_is_bound_to_native_receipts_and_base_bytes(evidence, tmp_path, monkeypatch, lane):
    root = evidence["release_dir"]
    version = evidence["context"].version
    context = replace(evidence["context"], channel="nightly" if version == VERSION else "stable")
    manifest = candidate.candidate_path(root, context)
    receipt_name, inputs, assets = candidate._distribution_files(context, lane)
    manifest.write_text(json.dumps({
        "formatVersion": 5, "releaseVersion": version, "channel": context.channel, "platformProfile": "full",
        "source": context.source, "workflow": context.workflow,
        "artifacts": candidate._records(root, {name for name, _ in inputs.values()}),
    }), encoding="utf-8")
    material = {key: {"commit": value} for key, value in context.materials.items()}
    package = tmp_path / "native-package"
    package.write_bytes(b"qualified candidate bytes")
    package_digest = _sha256(package)
    package_manifest = tmp_path / "candidate.json"
    asset, = {name for _, name in inputs.values()}
    package_manifest.write_text(json.dumps({
        "version": version, "asset": asset, "sha256": package_digest, "source": material,
        "derivedFrom": [_sha256(root / name) for name, _ in inputs.values()],
    }), encoding="utf-8")
    source = context.source["emulebbRust"]
    harness = context.source["emulebbBuildTests"] if context.channel == "stable" else candidate._DISTRIBUTION_HARNESS[lane]
    proofs = {}
    for arch, (input_name, _) in inputs.items():
        proof_path = tmp_path / f"{arch}.json"
        if lane == "macos-universal2":
            proof = {
                "origin": "github-actions", "workflow": context.workflow, "schema": "emulebb.rust.package-smoke/3",
                "status": "passed", "sourceSha": source, "harnessSha": harness, "platform": f"macos-{arch}",
                "runtimeExecution": "native", "results": [{
                    "asset": asset, "assetSha256": package_digest, "candidateManifestSha256": _sha256(package_manifest),
                    "sourceSha": source, "status": "passed", "appSourceRevision": source, "appVersion": version,
                    "appChannel": context.channel, "appBuild": "release", "appPlatform": arch, "restStatus": True,
                    "unauthenticatedStatus": 401, "gracefulShutdown": True, "installedApp": True,
                    "executedSlice": "x86_64" if arch == "x64" else "arm64",
                    "machOSlices": ["arm64", "x86_64"], "macOSVersion": "15.4.1",
                    "runtimeImports": {cpu: ["/usr/lib/libSystem.B.dylib"] for cpu in ("arm64", "x86_64")},
                }],
            }
        else:
            firmware_release, firmware_digest = candidate._OPENWRT_FIRMWARE[arch]
            boot = {"authenticatedRest": True, "unauthenticatedRestRejected": True,
                    "tcpEd2kHelloAnswer": True, "udpKadPong": True, "gracefulShutdown": True}
            if context.channel == "stable":
                boot.update(appVersion=version, appChannel=context.channel, appSourceRevision=source,
                            appBuild="release", appPlatform="arm64" if arch == "aarch64" else "x64")
            proof = {
                "verdict": "guest-basic-smoke", "version": version, "packageSha256": package_digest,
                "payloadSha256": _sha256(root / input_name), "harnessSha": harness, "guestArchitecture": arch,
                "hostArchitecture": arch, "profileNicknameRetained": True, "removalRetainedProfileAndData": True,
                "firmware": {"release": firmware_release}, "firmwareSha256": firmware_digest,
                "source": material, "boot1": boot, "boot2": boot,
            }
        proof_path.write_text(json.dumps(proof), encoding="utf-8")
        proofs[arch] = proof_path
    output = tmp_path / (candidate.DISTRIBUTION_ARTIFACT_PREFIX + lane)
    options = dict(lane=lane, version=version, source=source, digest=_sha256(manifest), channel=context.channel,
                   workflow=context.workflow, harness_sha=harness, package=package, proofs=proofs,
                   package_manifest=package_manifest)
    path = candidate.write_qualified_distribution(output, root, **options)
    assert path.name == receipt_name
    assert candidate._distribution_evidence(output, root, context, lane)[1] == assets | {receipt_name}
    if lane == "openwrt":
        root.rename(tmp_path / "base-distribution-linux")
        workflow_input = tmp_path / "artifacts/rust-distribution"
        workflow_input.mkdir(parents=True)
        (workflow_input / asset).write_bytes(package.read_bytes())
        (workflow_input / "openwrt-smoke.json").write_bytes(proofs["x86_64"].read_bytes())
        for key, value in {
            "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": context.workflow["repository"],
            "GITHUB_RUN_ID": context.workflow["runId"], "GITHUB_RUN_ATTEMPT": context.workflow["runAttempt"],
            "GITHUB_WORKFLOW_SHA": context.workflow["workflowSha"],
        }.items():
            monkeypatch.setenv(key, value)
        staged = candidate.stage_workflow_distribution(
            tmp_path, lane, version=version, source=source, digest=options["digest"], harness_sha=harness, channel=context.channel,
        )
        assert staged == tmp_path / "qualified-distribution" / output.name / receipt_name
        assert staged.read_bytes() == path.read_bytes()
        (tmp_path / "base-distribution-linux").rename(root)
    with pytest.raises(RuntimeError, match="matching base candidate"):
        candidate._distribution_evidence(output, root, context, lane, base_manifest_sha256="0" * 64)
    if lane == "openwrt" and context.channel == "stable":
        proof_path = proofs["x86_64"]
        altered = json.loads(proof_path.read_text())
        altered["boot2"]["appSourceRevision"] = "0" * 40
        proof_path.write_text(json.dumps(altered))
        with pytest.raises(RuntimeError, match="boot2 runtime identity"):
            candidate.write_qualified_distribution(tmp_path / "wrong-runtime", root, **options)
    del proofs[next(iter(proofs))]
    with pytest.raises(RuntimeError, match="complete architecture-specific"):
        candidate.write_qualified_distribution(tmp_path / "compile-only", root, **options)
    (output / asset).write_bytes(b"changed")
    with pytest.raises(RuntimeError, match="proof"):
        candidate._distribution_evidence(output, root, context, lane)


@pytest.mark.parametrize("lane", ["arch", "arch-arm", "alpine-x86_64", "alpine-aarch64"])
def test_musl_recipe_requires_full_system_package_manifest_and_matching_alpine_key(evidence, tmp_path, lane):
    root = evidence["release_dir"]
    context = replace(evidence["context"], channel="nightly")
    receipt, inputs, names = candidate._distribution_files(context, lane)
    (arch, (input_name, asset)), = inputs.items()
    cpu = "x64" if arch == "x86_64" else "arm64"
    recipe = "arch" if lane.startswith("arch") else "alpine"
    base = candidate.candidate_path(root, context)
    sbom = candidate.package_sbom(input_name)
    source_manifest = root / (input_name + ".manifest.json")
    base.write_text(json.dumps({
        "formatVersion": 5, "releaseVersion": VERSION, "channel": "nightly", "platformProfile": "full",
        "source": context.source, "workflow": context.workflow,
        "artifacts": candidate._records(root, {input_name, source_manifest.name, sbom}),
    }), encoding="utf-8")
    package = tmp_path / asset
    package.write_bytes(b"qualified native package")
    package_manifest = tmp_path / (asset + ".manifest.json")
    package_manifest.write_text(json.dumps({
        **json.loads(source_manifest.read_text(encoding="utf-8")),
        "asset": asset, "sha256": _sha256(package), "channel": "nightly", "format": recipe,
        "derivedFrom": {"asset": input_name, "sha256": _sha256(root / input_name),
                        "manifestSha256": _sha256(source_manifest)},
    }), encoding="utf-8")
    source = context.source["emulebbRust"]
    harness = candidate._DISTRIBUTION_HARNESS[lane]
    audit = {"distribution": {"arch": "arch", "arch-arm": "archarm"}.get(lane, "alpine"),
             "cpu": arch, "dynamicLibraries": [], "kernel": "6.0", "installedFileCount": 5,
             "trustedCACertificates": 1}
    report = {
        "schema": f"emulebb.rust.{lane if recipe == 'arch' else 'alpine'}-guest-smoke/1",
        "status": "passed", "environment": "full-system-guest", "network": "none",
        "guestCpu": arch, "hostCpu": arch,
        "packageSmoke": {
            "schema": "emulebb.rust.package-smoke/3", "status": "passed", "origin": "local-development",
            "workflow": None, "sourceSha": source, "harnessSha": harness, "platform": f"linux-{cpu}",
            "runtimeExecution": "native",
            "results": [{
                "asset": asset, "assetSha256": _sha256(package), "sbomSha256": _sha256(root / sbom),
                "packageManifestSha256": _sha256(package_manifest), "sourceSha": source, "status": "passed",
                "appVersion": VERSION, "appChannel": "nightly", "appSourceRevision": source, "appBuild": "release",
                "appPlatform": cpu, "packageManager": "apk" if recipe == "alpine" else "pacman",
                "unauthenticatedStatus": 401, "restStatus": True, "gracefulShutdown": True,
                "uninstallPreservedProfiles": 1, "webuiAssets": 2, "installedPackageAudit": audit,
            }],
        },
    }
    if lane == "arch-arm":
        result, = report["packageSmoke"]["results"]
        base_smoke = evidence["read"](f"{STEM}-package-smoke-linux-x64-musl.json")
        result.update(uninstallPreservedProfiles=17, localDownload=base_smoke["results"][0]["localDownload"],
                      parallelDownloads=_parallel_package_report())
        report.update({
            "openapiSha256": "4" * 64,
            "rootfs": {"signatureSha256": "0157d8cd6261c85205931c766b754d6d56112b28800666fb64add1de192ebe11",
                       "signer": "68B3537F39A313B3E574D06777193F152BDBE6A6", "sha256": "2" * 64},
            "stockKernelSha256": "3" * 64,
        })
    else:
        report["imageSha256"] = candidate._MUSL_RECIPE_GUEST_IMAGES[lane]
    key = None
    if recipe == "alpine":
        audit["distributionVersion"] = "3.24.4"
        key = tmp_path / f"emulebb-rust-alpine-{arch}.rsa.pub"
        key.write_bytes(b"exact guest-installed public key")
        report["candidateSigningKeySha256"] = _sha256(key)
    proof = tmp_path / "guest.json"
    proof.write_text(json.dumps(report), encoding="utf-8")
    options = dict(lane=lane, version=VERSION, source=source, digest=_sha256(base),
                   workflow=context.workflow, harness_sha=harness, package=package, proofs={arch: proof},
                   package_manifest=package_manifest, signing_key=key)
    output = tmp_path / (candidate.DISTRIBUTION_ARTIFACT_PREFIX + lane)
    assert candidate.write_qualified_distribution(output, root, **options).name == receipt
    assert candidate._distribution_evidence(output, root, context, lane)[1] == names | {receipt}
    if key is not None:
        assert (output / key.name).read_bytes() == key.read_bytes()
        with pytest.raises(RuntimeError, match="public signing key"):
            candidate.write_qualified_distribution(tmp_path / "no-key", root, **(options | {"signing_key": None}))
        key.write_bytes(b"other public key")
        with pytest.raises(RuntimeError, match="identity or proof"):
            candidate.write_qualified_distribution(tmp_path / "changed-key", root, **options)
        key.write_bytes(b"exact guest-installed public key")
    if lane == "arch-arm":
        full_lifecycle = result.pop("parallelDownloads")
        proof.write_text(json.dumps(report), encoding="utf-8")
        with pytest.raises(RuntimeError, match="parallel lifecycle"):
            candidate.write_qualified_distribution(tmp_path / "basic-only-arm64", root, **options)
        result["parallelDownloads"] = full_lifecycle
    proof.write_text(json.dumps(report["packageSmoke"]), encoding="utf-8")
    with pytest.raises(RuntimeError, match="identity or proof"):
        candidate.write_qualified_distribution(tmp_path / "container-only", root, **options)
    proof.write_text(json.dumps(report), encoding="utf-8")
    package_manifest.write_text(package_manifest.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="identity or proof"):
        candidate.write_qualified_distribution(tmp_path / "changed-manifest", root, **options)


def test_complete_candidate_covers_all_native_and_musl_cpus_and_both_images(evidence):
    path = candidate.write_candidate(**args(evidence))
    saved = candidate.verify_candidate(**args(evidence))
    assert len(saved["artifacts"]) == 73
    assert "packageIndex" not in saved
    assert saved["formatVersion"] == 5
    assert saved["platformProfile"] == "full"
    assert saved["ociBuilder"] == "8" * 40
    assert saved["source"]["emulebbBuild"] == "2" * 40
    assert {item["platform"] for item in saved["packageSmoke"]} == set(PAYLOADS)
    assert set(saved["images"]) == {"debian", "alpine"}
    assert all(set(image["platforms"]) == {"linux/amd64", "linux/arm64"} for image in saved["images"].values())
    assert not any(item["name"].endswith(".oci.tar") for item in saved["artifacts"])
    assert path.name == f"{STEM}-candidate-manifest.json"
    assert candidate.verify_public_candidate(
        release_dir=evidence["release_dir"], context=evidence["context"],
        verified_candidate_sha256=_sha256(path),
    ) == saved


def test_nightly_writes_require_changelog_and_legacy_public_readback_still_passes(evidence):
    options = args(evidence)
    original = candidate.candidate_manifest(**options)
    root = options["release_dir"]
    context = replace(evidence["context"], channel="nightly")
    changelog = f"RELEASE-{context.version}-CHANGELOG.md"
    old_names = candidate.public_names(context) - {changelog}
    for name in sorted(old_names - {path.name for path in root.iterdir()}):
        (root / name).write_text("Synthetic historical Nightly member\n", encoding="ascii")
    (root / changelog).unlink()
    members = tuple(root / name for name in sorted(old_names - {"SHA256SUMS"}))
    (root / "SHA256SUMS").write_text(_sha256sums_text(root, members), encoding="ascii", newline="\n")
    with pytest.raises(RuntimeError, match="exactly the allowed flat public files"):
        candidate.write_candidate(**{**options, "context": context})

    older = {**original, "channel": "nightly", "artifacts": candidate._records(root, old_names)}
    manifest = candidate.candidate_path(root, context)
    manifest.write_text(json.dumps(older), encoding="utf-8")
    assert candidate.verify_public_candidate(release_dir=root, context=context,
                                             verified_candidate_sha256=_sha256(manifest)) == older
    assert changelog in candidate.public_names(context, sealed={"artifacts": [{"name": changelog}]})


def add_candidate_index(options):
    context, root = options["context"], options["release_dir"]
    data = candidate.candidate_manifest(**options)
    output = candidate.candidate_path(root, context)
    index = root / candidate.package_index_name(context.version)
    index.write_bytes(candidate.render_package_index(data, output.name).encode("utf-8"))
    members = {item["name"] for item in data["artifacts"]} | {index.name}
    members.remove("SHA256SUMS")
    sums = root / "SHA256SUMS"
    sums.write_bytes(candidate._sha256sums_text(root, tuple(root / name for name in sorted(members))).encode("ascii"))
    return index


def test_package_index_binds_exact_assets_without_a_self_digest(evidence):
    options = args(evidence)
    root, context = options["release_dir"], options["context"]
    index = add_candidate_index(options)
    output = candidate.write_candidate(**options, indexed=True)
    saved = candidate.verify_candidate(**options)
    assert saved["packageIndex"] == index.name
    assert index.name not in index.read_text(encoding="utf-8")
    assert f"{_sha256(index)}  {index.name}" in (root / "SHA256SUMS").read_text(encoding="ascii")
    assert candidate.verify_public_candidate(release_dir=root, context=context,
                                             verified_candidate_sha256=_sha256(output)) == saved
    index.write_bytes(b"## stale index\n")
    members = tuple(root / name for name in sorted(
        item["name"] for item in saved["artifacts"] if item["name"] != "SHA256SUMS"
    ))
    (root / "SHA256SUMS").write_bytes(_sha256sums_text(root, members).encode("ascii"))
    with pytest.raises(RuntimeError, match="Package index does not match"):
        candidate.verify_candidate(**options)
    index.unlink()
    with pytest.raises(RuntimeError, match="exactly the allowed flat public files"):
        candidate.verify_candidate(**options)


def test_release_asset_limits_check_count_and_strict_size_boundary(tmp_path, monkeypatch):
    candidate.check_release_asset_limits(1000)
    with pytest.raises(RuntimeError, match="1001 assets"):
        candidate.check_release_asset_limits(1001)
    name = "package"
    path_stat = type(tmp_path).stat
    monkeypatch.setattr(type(tmp_path), "stat", lambda path, **kwargs: (
        type("LargeAsset", (), {"st_size": candidate.GITHUB_RELEASE_ASSET_SIZE_LIMIT})()
        if path == tmp_path / name else path_stat(path, **kwargs)
    ))
    with pytest.raises(RuntimeError, match="smaller than 2 GiB"):
        candidate._check_release_inventory_limits(tmp_path, {name}, unsealed=True)


@pytest.mark.parametrize("evidence", ["1.0.0"], indirect=True)
def test_stable_fedora_binds_the_observed_runtime_source(evidence, tmp_path):
    root = evidence["release_dir"]
    context = replace(evidence["context"], channel="stable")
    upstream = f"{context.stem}-linux-amd64.deb"
    package = f"{context.stem}-linux-x86_64.rpm"
    (tmp_path / package).write_bytes(b"Synthetic RPM")
    manifest = evidence["read"](upstream + ".manifest.json")
    sbom = (root / manifest["sbom"]).read_bytes()
    (tmp_path / (package + ".sbom.spdx.json")).write_bytes(sbom)
    manifest.update(asset=package, sha256=_sha256(tmp_path / package), sbom=package + ".sbom.spdx.json",
                    runtimeDependencies=["ca-certificates"], derivedFrom={"asset": upstream, "sha256": _sha256(root / upstream)})
    package_manifest = tmp_path / (package + ".manifest.json")
    package_manifest.write_text(json.dumps(manifest))
    upstream_report = evidence["read"](f"{context.stem}-package-smoke-linux-x64.json")
    result = next(item for item in upstream_report["results"] if item["asset"] == upstream)
    result.update(asset=package, assetSha256=manifest["sha256"], packageManifestSha256=_sha256(package_manifest),
                  packageManager="dnf", uninstallPreservedProfiles=1, appChannel="stable",
                  appSourceRevision=context.source["emulebbRust"])
    report = tmp_path / f"{context.stem}-distribution-fedora-x86_64-smoke.json"
    upstream_report["results"] = [result]
    report.write_text(json.dumps(upstream_report))
    candidate._verify_fedora_distribution(tmp_path, root, context, "x86_64", upstream, package)
    result["appSourceRevision"] = "0" * 40
    report.write_text(json.dumps(upstream_report))
    with pytest.raises(RuntimeError, match="runtime source"):
        candidate._verify_fedora_distribution(tmp_path, root, context, "x86_64", upstream, package)


def test_stable_assembly_requires_numbered_full_scope_and_universal_apk_authority(evidence, tmp_path):
    prior = evidence["context"]
    stable = replace(prior, version="1.0.0", channel="stable")
    with pytest.raises(RuntimeError, match="numbered version"):
        replace(stable, version=VERSION).checked()
    with pytest.raises(RuntimeError, match="unpublished manual"):
        replace(stable, platform_profile="windows-linux").checked()
    with pytest.raises(RuntimeError, match="signed universal APK authority"):
        candidate.write_candidate(**{**args(evidence), "context": stable})
    with pytest.raises(RuntimeError, match="signed universal APK authority"):
        candidate._original_context({}, stable)

    apk = replace(stable, apk_sources=candidate.ApkSourceContext("9" * 40, "a" * 40),
                  apk_signer_sha256="b" * 64, release_validator_build_sha="c" * 40,
                  apk_harness_root=tmp_path, apk_version_code=42)
    with pytest.raises(RuntimeError, match="stable requires the universal APK"):
        apk.checked()
    names = candidate.public_names(replace(apk, apk_universal_api28=True).checked(require_stable_apk=True))
    assert sum("android-arm64-v8a" in name for name in names) == 5
    assert sum("android-x86_64" in name for name in names) == 5
    assert {name for name in names if name.startswith(f"{stable.stem}-android-") and name.endswith(".apk")} == {
        f"{stable.stem}-android-{abi}.apk" for abi in ("universal", "arm64-v8a", "armeabi-v7a", "x86_64")
    }


@pytest.mark.parametrize("fault", [None, "missing-channel", "wrong-channel", "wrong-source"])
def test_stable_native_smoke_requires_exact_runtime_identity(evidence, monkeypatch, fault):
    root = evidence["release_dir"]
    stable = replace(evidence["context"], version="1.0.0", channel="stable")
    report = evidence["read"](f"{STEM}-package-smoke-windows-x64.json")
    result, = report["results"]
    asset = result["asset"]
    result.update(appVersion=stable.version, appChannel="stable", appSourceRevision=stable.source["emulebbRust"])
    if fault == "missing-channel":
        result.pop("appChannel")
    elif fault == "wrong-channel":
        result["appChannel"] = "nightly"
    elif fault == "wrong-source":
        result["appSourceRevision"] = "0" * 40
    evidence["save"](f"{stable.stem}-package-smoke-windows-x64.json", report)
    monkeypatch.setattr(candidate, "package_layout", lambda _context: {"windows-x64": (asset,)})
    packages = {asset: evidence["read"](asset + ".manifest.json")}
    if fault is None:
        assert candidate._package_smoke(root, stable, packages)[0]["assets"] == [asset]
    else:
        with pytest.raises(RuntimeError, match="runtime channel and source revision"):
            candidate._package_smoke(root, stable, packages)


@pytest.mark.parametrize("arch", ["x64", "arm64"])
@pytest.mark.parametrize(("version", "fault"), [
    ("0.1.0", None), ("0.1.1", None),
    *(("0.1.2", fault) for fault in (
        None, "missing-guest", "wrong-guest", "extra-guest", "image", "package", "cpu", "package-arch",
        "dependencies", "files", "webui", "shutdown", "preservation", "entry", "loader", "elf", "libraries",
        "missing-ca", "optional-ca", "missing-trust", "empty-trust", "boolean-trust",
    )),
])
def test_stable_gnu_linux_requires_installed_debs_and_native_apprun(evidence, monkeypatch, arch, version, fault):
    platform = f"linux-{arch}"
    stable = replace(evidence["context"], version=version, channel="stable")
    report = evidence["read"](f"{STEM}-package-smoke-{platform}.json")
    packages = {}
    for item in report["results"]:
        item.update(appVersion=stable.version, appChannel="stable", appSourceRevision=stable.source["emulebbRust"])
        packages[item["asset"]] = evidence["read"](item["asset"] + ".manifest.json")
    deb, = [item for item in report["results"] if item["asset"].endswith(".deb")]
    app, = [item for item in report["results"] if item["asset"].endswith(".AppImage")]
    dependencies = "libc6 (>= 2.35), libgcc-s1"
    if version == "0.1.2" and fault != "missing-ca":
        dependencies += ", ca-certificates | fallback" if fault == "optional-ca" else ", ca-certificates"
    packages[deb["asset"]]["runtimeDependencies"] = dependencies
    pins = {
        "debian": "debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0",
        "ubuntu": "ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b",
    }
    guests = {}
    for distribution, image in pins.items():
        audit = {"distribution": distribution, "distributionVersion": "24", "kernel": "6.8",
                 "cpu": "x86_64" if arch == "x64" else "aarch64",
                 "packageArchitecture": "amd64" if arch == "x64" else "arm64",
                 "runtimeDependencies": dependencies, "installedFileCount": 4}
        if version == "0.1.2":
            audit["trustedCACertificates"] = 124
        child = {**deb, "packageManager": "apt-get", "unauthenticatedStatus": 401,
                 "uninstallPreservedProfiles": 1, "installedPackageAudit": audit}
        guests[distribution] = {"image": image, "result": child}
    deb["installedDeb"] = guests
    elf = {"elfBits": 64, "elfMachine": 62 if arch == "x64" else 183,
           "interpreter": "/lib64/ld-linux-x86-64.so.2" if arch == "x64" else "/lib/ld-linux-aarch64.so.1",
           "dynamicLibraries": ["libgcc_s.so.1", "libc.so.6"]}
    app.update(appImageEntryPoint="AppRun", daemonElf=elf)
    child = guests["ubuntu"]["result"]
    audit = child["installedPackageAudit"]
    faults = {
        "wrong-guest": (audit, "distribution", "debian"), "extra-guest": (guests, "extra", {}),
        "image": (guests["ubuntu"], "image", "ubuntu:latest"), "package": (child, "assetSha256", "0" * 64),
        "cpu": (audit, "cpu", "i686"), "package-arch": (audit, "packageArchitecture", "i386"),
        "dependencies": (audit, "runtimeDependencies", "libc6"), "files": (audit, "installedFileCount", True),
        "empty-trust": (audit, "trustedCACertificates", 0), "boolean-trust": (audit, "trustedCACertificates", True),
        "webui": (child, "webuiAssets", 0), "shutdown": (child, "gracefulShutdown", 1),
        "preservation": (child, "uninstallPreservedProfiles", 0), "entry": (app, "appImageEntryPoint", "daemon"),
        "loader": (elf, "interpreter", "/tmp/ld.so"), "elf": (elf, "elfMachine", 3),
        "libraries": (elf, "dynamicLibraries", ["libc.so.6", "/tmp/libgcc_s.so.1"]),
    }
    if fault == "missing-guest":
        del guests["debian"]
    elif fault == "missing-trust":
        del guests["debian"]["result"]["installedPackageAudit"]["trustedCACertificates"]
    elif fault in faults:
        target, field, wrong = faults[fault]
        target[field] = wrong
    evidence["save"](f"{stable.stem}-package-smoke-{platform}.json", report)
    monkeypatch.setattr(candidate, "package_layout", lambda _context: {platform: tuple(packages)})
    if fault is None:
        assert candidate._package_smoke(evidence["release_dir"], stable, packages)[0]["assets"] == sorted(packages)
    else:
        with pytest.raises(RuntimeError, match="DEB|AppImage"):
            candidate._package_smoke(evidence["release_dir"], stable, packages)


@pytest.mark.parametrize("arch", ["x64", "arm64"])
@pytest.mark.parametrize("universal", [False, True])
def test_stable_macos_requires_installed_native_app_and_system_imports_per_slice(arch, universal):
    cpu = "arm64" if arch == "arm64" else "x86_64"
    slices = ["arm64", "x86_64"] if universal else [cpu]
    imports = {item: ["/usr/lib/libSystem.B.dylib"] for item in slices}
    result = {"installedApp": True, "executedSlice": cpu, "machOSlices": slices,
              "macOSVersion": "15.6", "runtimeImports": imports}

    def check(**changes):
        candidate._stable_desktop_runtime({}, {**result, **changes}, f"macos-{arch}", "test", universal=universal)

    check()
    for change in ({"installedApp": False}, {"executedSlice": "translated"}, {"macOSVersion": ""},
                   {"machOSlices": []}, {"runtimeImports": {}}, {"runtimeImports": {**imports, cpu: []}},
                   {"runtimeImports": {**imports, cpu: ["/usr/lib/../../private/libfoo.dylib"]}},
                   {"runtimeImports": {**imports, cpu: ["@rpath/libfoo.dylib"]}}):
        with pytest.raises(RuntimeError):
            check(**change)


def test_stable_windows_requires_matching_host_and_import_list():
    host = {"nativeMachine": 0xAA64, "build": 26100}
    result = {"runtimeImports": ["kernel32.dll"], "localDownload": {"sourceRootUtf16Units": 261}}
    candidate._stable_desktop_runtime({"windowsHost": host}, result, "windows-arm64", "test")
    with pytest.raises(RuntimeError, match="Windows host"):
        candidate._stable_desktop_runtime({"windowsHost": host}, result, "windows-x64", "test")
    for invalid in (None, [], ["../kernel32.dll"], [[]], ["kernel32.dll", "kernel32.dll"]):
        with pytest.raises(RuntimeError, match="runtime imports"):
            candidate._stable_desktop_runtime({"windowsHost": host}, {**result, "runtimeImports": invalid},
                                              "windows-arm64", "test")


@pytest.mark.parametrize(("platform", "machine"), [
    ("windows-x86", 0x014C), ("windows-x64", 0x8664), ("windows-arm64", 0xAA64),
])
def test_stable_windows_requires_the_transfer_to_use_a_long_shared_root(platform, machine):
    host = {"nativeMachine": machine, "build": 19044}
    result = {"runtimeImports": ["kernel32.dll"], "localDownload": {"sourceRootUtf16Units": 261}}
    candidate._stable_desktop_runtime({"windowsHost": host}, result, platform, "test")
    for bad in ({}, *({"sourceRootUtf16Units": value} for value in (None, True, -1, 0, 260, "377", 261.0))):
        with pytest.raises(RuntimeError, match="shared root"):
            candidate._stable_desktop_runtime({"windowsHost": host}, {**result, "localDownload": bad},
                                              platform, "test")


def test_local_windows_proof_checks_package_sbom_smoke_and_independent_pins(evidence):
    root = evidence["release_dir"]
    context = evidence["context"]
    asset = f"{STEM}-windows-x64.zip"
    manifest_name = asset + ".manifest.json"
    metadata = evidence["read"](manifest_name)
    evidence["save"](manifest_name, {**metadata, "origin": "local-development", "workflow": None})
    evidence["rebind_package_manifest"](asset)

    smoke_name = f"{STEM}-package-smoke-windows-x64.json"
    smoke = evidence["read"](smoke_name)
    smoke.update(origin="local-development", workflow=None)
    smoke["results"][0].update(appChannel="nightly", appSourceRevision=context.source["emulebbRust"])
    evidence["save"](smoke_name, smoke)
    evidence["refresh_root"]()

    def verify(source=context.source):
        return candidate.verify_local_windows_package(root, root / smoke_name, version=VERSION,
                                                      source=source, channel="nightly")

    assert verify() == {
        "asset": asset, "sha256": _sha256(root / asset),
        "packageManifestSha256": _sha256(root / manifest_name),
        "sbomSha256": _sha256(root / metadata["sbom"]),
        "smokeSha256": _sha256(root / smoke_name),
    }
    with pytest.raises(RuntimeError, match="source does not match the exact bound evidence"):
        verify({**context.source, "emulebbBuild": "9" * 40})
    with pytest.raises(RuntimeError, match="does not match the required release identity"):
        verify({**context.source, "emulebbBuildTests": "9" * 40})
    with pytest.raises(RuntimeError, match="does not match the required release identity"):
        candidate.write_candidate(**args(evidence))

    smoke["workflow"] = context.workflow
    evidence["save"](smoke_name, smoke)
    with pytest.raises(RuntimeError, match="requires explicit local-development provenance"):
        verify()
    smoke["workflow"] = None
    smoke["results"][0]["renderedWebui"] = False
    evidence["save"](smoke_name, smoke)
    with pytest.raises(RuntimeError, match="does not match the required release identity"):
        verify()
    smoke["results"][0]["renderedWebui"] = True
    evidence["save"](smoke_name, smoke)
    evidence["save"](metadata["sbom"], {"spdxVersion": "SPDX-2.3", "packages": ["changed"]})
    with pytest.raises(RuntimeError, match="does not match the required release identity"):
        verify()


def test_local_linux_release_platform_requires_both_deb_and_appimage_lifecycles(evidence):
    root = evidence["release_dir"]
    source = evidence["context"].source
    platform = "linux-x64"
    expected = {f"{STEM}-{suffix}" for suffix in PAYLOADS[platform]}
    for asset in expected:
        name = asset + ".manifest.json"
        evidence["save"](name, {**evidence["read"](name), "origin": "local-development", "workflow": None})
        evidence["rebind_package_manifest"](asset)
    smoke_name = f"{STEM}-package-smoke-{platform}.json"
    smoke = evidence["read"](smoke_name)
    smoke.update(origin="local-development", workflow=None)
    for result in smoke["results"]:
        result.update(appChannel="nightly", appSourceRevision=source["emulebbRust"])
    evidence["save"](smoke_name, smoke)

    def verify():
        return candidate.verify_local_native_packages(root, root / smoke_name, platform=platform,
                                                      version=VERSION, source=source, channel="nightly")

    assert {result["asset"] for result in verify()} == expected
    smoke["results"].pop()
    evidence["save"](smoke_name, smoke)
    with pytest.raises(RuntimeError, match="must cover exactly its expected assets"):
        verify()


def _parallel_package_report():
    return {
        "status": "passed", "jobs": 16, "sourcePeers": 16, "payloadBytesEach": 4 * 1024**2,
        "snapshotCounts": {"completed": 17, "unfinished": 0}, "auxiliarySourceExitCodes": [0] * 15,
        "resourceSamples": 19, "sampledPeaks": {"chargedActive": 4}, "qualificationScope": {"realPayload": True},
        "deliveries": [
            {"id": str(index), "hash": f"{index:032x}", "deliveredSha256": f"{index:064x}", "state": "completed",
             "completedBytes": 4 * 1024**2, "deliveredPathWithinIncoming": True, "sharedFileRegistered": True}
            for index in range(100, 116)
        ],
    }


@pytest.fixture
def windows_x86_evidence(evidence):
    root = evidence["release_dir"]
    context = evidence["context"]
    source = context.source
    asset = f"{context.stem}-windows-x86.zip"
    manifest = asset + ".manifest.json"
    sbom = candidate.package_sbom(asset)
    smoke = f"{context.stem}-package-smoke-windows-x86.json"

    def write_zip(*, machine=0x014C, optional_magic=0x010B):
        pe = bytearray(0x40 + 24 + 96)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x40)
        struct.pack_into("<4sH", pe, 0x40, b"PE\0\0", machine)
        struct.pack_into("<H", pe, 0x40 + 20, 96)
        struct.pack_into("<H", pe, 0x40 + 24, optional_magic)
        with ZipFile(root / asset, "w") as archive:
            archive.writestr("emulebb-rust/emulebb-rust.exe", pe)
            for name in ("webui/index.html", "emulebb-rust-settings.toml", "LICENSE", "README.md",
                         "RELEASE-SCOPE.md", "SBOM.spdx.json"):
                archive.writestr(f"emulebb-rust/{name}", f"synthetic {name}")

    write_zip()
    evidence["save"](sbom, {"spdxVersion": "SPDX-2.3"})
    report = evidence["read"](f"{context.stem}-package-smoke-windows-x64.json")
    report.update(platform="windows-x86", origin="local-development", workflow=None, windowsHost={
        "nativeMachine": 0x014C, "validatorProcessMachine": 0, "majorVersion": 10,
        "minorVersion": 0, "build": 19044, "productType": 1,
    })
    result, = report["results"]
    result.update(asset=asset, appPlatform="x86", appChannel="nightly", appSourceRevision=source["emulebbRust"],
                  renderedWebui=False)
    result["parallelDownloads"] = _parallel_package_report()
    metadata = evidence["read"](f"{context.stem}-windows-x64.zip.manifest.json")
    metadata.update(asset=asset, target="i686-pc-windows-msvc", sbom=sbom, origin="local-development", workflow=None)

    def persist():
        metadata.update(sha256=_sha256(root / asset), sbomSha256=_sha256(root / sbom))
        evidence["save"](manifest, metadata)
        result.update(assetSha256=metadata["sha256"], packageManifestSha256=_sha256(root / manifest),
                      sbomSha256=metadata["sbomSha256"])
        evidence["save"](smoke, report)
        return dict(package_sha256=metadata["sha256"], manifest_sha256=_sha256(root / manifest),
                    smoke_sha256=_sha256(root / smoke))

    def verify(*, pins=None, **overrides):
        return candidate.verify_windows_x86_package(root, root / smoke, **{
            "version": context.version, "source": source, "channel": "nightly",
            **(persist() if pins is None else pins), **overrides,
        })

    return dict(verify=verify, persist=persist, write_zip=write_zip, metadata=metadata, report=report, result=result,
                root=root, asset=asset, sbom=sbom, manifest=manifest, smoke=smoke)


def test_windows_x86_accepts_native_local_client_without_changing_public_inventory(windows_x86_evidence, evidence, capsys):
    fixture = windows_x86_evidence
    proof = fixture["verify"]()
    assert capsys.readouterr().out == ""
    assert proof["asset"] == fixture["asset"]
    assert proof["windowsHost"] == fixture["report"]["windowsHost"]
    assert proof["sha256"] == _sha256(fixture["root"] / fixture["asset"])
    assert proof["packageManifestSha256"] == _sha256(fixture["root"] / fixture["manifest"])
    assert proof["smokeSha256"] == _sha256(fixture["root"] / fixture["smoke"])
    assert proof["harnessSha"] == evidence["context"].source["emulebbBuildTests"]
    assert proof["origin"] == proof["runtimeOrigin"] == "local-development"
    assert proof["workflow"] is None
    assert "windows-x86" not in candidate.package_layout(evidence["context"])
    assert fixture["asset"] not in candidate.public_names(evidence["context"])


@pytest.fixture
def windows_x86_seal_inputs(windows_x86_evidence, evidence, tmp_path, request):
    fixture = windows_x86_evidence
    channel = getattr(request, "param", "nightly")
    context = replace(evidence["context"], channel=channel, release_validator_build_sha="8" * 40)
    fixture["metadata"].update(origin="github-actions", workflow={**context.workflow, "runAttempt": "1"},
                               source={**fixture["metadata"]["source"],
                                       "emulebbBuild": {"commit": context.release_validator_build_sha}})
    fixture["result"]["appChannel"] = channel
    fixture["persist"]()
    core = fixture["root"]
    package = tmp_path / "hosted-package"
    package.mkdir()
    for name in ("asset", "manifest", "sbom", "smoke"):
        (core / fixture[name]).rename(package / fixture[name])
    existing = {path.name for path in core.iterdir()}
    expected = candidate.public_names(context)
    for name in existing - expected:
        (core / name).unlink()
    for name in expected - existing:
        (core / name).write_text("Synthetic release member", encoding="ascii")
    evidence["refresh_root"]()
    manifest = candidate.candidate_path(core, context)
    manifest.write_text(json.dumps({
        "formatVersion": candidate.CANDIDATE_FORMAT_VERSION, "releaseVersion": context.version,
        "channel": channel, "platformProfile": "full", "source": context.source,
        "workflow": context.workflow,
    }), encoding="utf-8")
    bundle = tmp_path / "incoming" / (candidate.DISTRIBUTION_ARTIFACT_PREFIX + "windows-x86")
    options = {"version": context.version, "channel": channel, "source": context.source["emulebbRust"], "digest": _sha256(manifest),
               "workflow": context.workflow, "validator_build_sha": context.release_validator_build_sha}
    return core, manifest, package, package / fixture["smoke"], bundle, options, context


@pytest.mark.parametrize(("evidence", "windows_x86_seal_inputs"), [(VERSION, "nightly"), ("0.1.0", "stable")], indirect=True)
def test_windows_x86_seal_admits_exact_native_proof_and_publishes_checksum_inventory(windows_x86_seal_inputs):
    core, manifest, package, smoke, bundle, options, context = windows_x86_seal_inputs
    receipt = candidate.write_qualified_windows_x86(bundle, core, package, smoke, **options)
    manifest.unlink()
    result = candidate.admit_optional_distributions(core, bundle.parent, context,
                                                    base_manifest_sha256=options["digest"])
    assert result["windows-x86"] == "admitted"
    admitted, new_names = candidate._included_distributions(core, context)
    assert admitted["windows-x86"]["receipt"] == receipt.name
    assert len(new_names) == 5
    asset = f"{context.stem}-windows-x86.zip"
    assert (core / asset).read_bytes() == (package / asset).read_bytes()
    candidate._sums(core, "SHA256SUMS", (candidate.public_names(context) | new_names) - {"SHA256SUMS"})


@pytest.mark.parametrize(("lane", "evidence", "windows_x86_seal_inputs", "producer_attempt", "fault"), [
    *((lane, version, channel, attempt, fault)
      for lane in ("gnu-s390x", "gnu-loong64")
      for version, channel in ((VERSION, "nightly"), ("0.1.0", "stable"))
      for attempt, fault in (("2", None), ("1", None), ("2", "mismatched-attempt"), ("1", "other-run"),
                             ("3", "future-attempt"), ("2", "wrong-archive"), ("2", "wrong-receipt-digest"))),
    *((lane, "0.1.2", "stable", attempt, fault)
      for lane in ("gnu-armv7", "gnu-riscv64", "gnu-ppc64le", "gnu-i686")
      for attempt, fault in (("2", None), ("1", None), ("2", "mismatched-attempt"), ("2", "other-caller"),
                             ("2", "wrong-channel"), ("2", "wrong-archive"), ("2", "wrong-receipt-digest"))),
    ("gnu-armv7", VERSION, "nightly", "2", "diagnostic"),
], indirect=["evidence", "windows_x86_seal_inputs"])
def test_gnu_port_seals_only_same_run_verified_bytes(windows_x86_seal_inputs, tmp_path, lane, producer_attempt, fault):
    core, base_manifest, _, _, _, options, context = windows_x86_seal_inputs
    cpu, target, schema = candidate.GNU_PORTS[lane]
    if lane not in {"gnu-s390x", "gnu-loong64"}:
        caller = "emulebb/emulebb-build" if fault == "other-caller" else "emulebb/emulebb-rust"
        workflow = {**context.workflow, "repository": caller, "workflowSha": context.source["emulebbRust"]}
        context = replace(context, workflow=workflow)
        base = {**json.loads(base_manifest.read_bytes()), "workflow": workflow}
        base_manifest.write_text(json.dumps(base), encoding="utf-8")
        options.update(workflow=workflow, digest=_sha256(base_manifest))
    package = tmp_path / "gnu-package"
    package.mkdir()
    platform = f"linux-{cpu}-gnu"
    asset = f"{context.stem}-{platform}.tar.zst"
    manifest = package / (asset + ".manifest.json")
    sbom = candidate.package_sbom(asset)
    (package / asset).write_bytes(b"exact hosted GNU archive")
    (package / sbom).write_text('{"spdxVersion":"SPDX-2.3"}', encoding="utf-8")
    package_sha, sbom_sha = _sha256(package / asset), _sha256(package / sbom)
    materials = {**context.materials, "emulebbBuild": options["validator_build_sha"]}
    producer_workflow = {**context.workflow, "runAttempt": producer_attempt}
    if fault == "other-run":
        producer_workflow["runId"] = "999"
    manifest.write_text(json.dumps({
        "schema": "emulebb.rust.package/2", "package": "emulebb-rust", "version": context.version, "origin": "github-actions",
        "workflow": producer_workflow, "sourceDirty": False, "platform": platform, "libc": "gnu", "target": target,
        "asset": asset, "sha256": package_sha, "sbom": sbom, "sbomSha256": sbom_sha, "channel": context.channel,
        "buildExecution": "cross", "baseVersion": context.version, "cargoLockSha256": "7" * 64,
        "source": {name: {"commit": revision} for name, revision in materials.items()},
    }), encoding="utf-8")
    proof = tmp_path / "verified-guest.json"
    workflow = {**producer_workflow, "runAttempt": "1"} if fault == "mismatched-attempt" else producer_workflow
    proof.write_text(json.dumps({
        "schema": schema, "status": "passed", "workflow": workflow, "asset": asset, "target": cpu,
        "sourceSha": context.source["emulebbRust"], "harnessSha": context.source["emulebbBuildTests"],
        "packageSha256": "b" * 64 if fault == "wrong-archive" else package_sha,
        "manifestSha256": _sha256(manifest), "sbomSha256": sbom_sha,
        "serialSha256": "a" * 64, "guestArchiveSha256": "c" * 64, "baseSha256": "e" * 64,
        "publicationEligible": False,
        **({
            "version": context.version, "channel": "nightly" if fault == "wrong-channel" else context.channel,
            "rootfsLockSha256": "3" * 64, "cargoLockSha256": "7" * 64, "openApiSha256": "8" * 64,
            **({"storageProofSha256": "1" * 64, "storageSerialSha256": "2" * 64, "firmwareSha256": "4" * 64}
               if cpu != "armv7" else {}),
        } if lane not in {"gnu-s390x", "gnu-loong64"} else {}),
    }), encoding="utf-8")
    bundle = tmp_path / "incoming" / (candidate.DISTRIBUTION_ARTIFACT_PREFIX + lane)
    proof_sha = "d" * 64 if fault == "wrong-receipt-digest" else _sha256(proof)
    if fault:
        expected = ("exact Rust Stable" if fault in {"other-caller", "diagnostic"} else
                    "required release identity|verifier output digest|after the bound assembly attempt")
        with pytest.raises(RuntimeError, match=expected):
            candidate.write_qualified_gnu_port(bundle, core, package, proof, lane=lane, proof_sha256=proof_sha, **options)
        assert not bundle.exists()
        return
    receipt = candidate.write_qualified_gnu_port(bundle, core, package, proof, lane=lane, proof_sha256=proof_sha, **options)
    base_manifest.unlink()
    result = candidate.admit_optional_distributions(core, bundle.parent, context, base_manifest_sha256=options["digest"])
    assert result[lane] == "admitted"
    admitted, new_names = candidate._included_distributions(core, context)
    assert admitted[lane]["receipt"] == receipt.name and asset in new_names
    assert _sha256(core / asset) == package_sha
    assert json.loads((core / manifest.name).read_bytes())["workflow"]["runAttempt"] == producer_attempt
    candidate._sums(core, "SHA256SUMS", (candidate.public_names(context) | new_names) - {"SHA256SUMS"})


@pytest.mark.parametrize("fault,match", [
    ("other-run", "required release identity"),
    ("wrong-builder", "source"),
    ("wow64", "Windows 10"),
    ("mismatched-base", "trusted digest"),
    ("different-package", "required release identity"),
])
def test_windows_x86_stage_rejects_current_release_contamination(windows_x86_seal_inputs, fault, match):
    core, _, package, smoke, bundle, options, _ = windows_x86_seal_inputs
    manifest = package / f"{STEM}-windows-x86.zip.manifest.json"
    metadata = json.loads(manifest.read_text(encoding="utf-8"))
    report = json.loads(smoke.read_text(encoding="utf-8"))
    if fault == "other-run":
        metadata["workflow"]["runId"] = "999"
    elif fault == "wrong-builder":
        metadata["source"]["emulebbBuild"]["commit"] = "9" * 40
    elif fault == "wow64":
        report["windowsHost"]["nativeMachine"] = 0x8664
    elif fault == "mismatched-base":
        options["digest"] = "f" * 64
    else:
        with (package / f"{STEM}-windows-x86.zip").open("ab") as target:
            target.write(b"changed")
    manifest.write_text(json.dumps(metadata), encoding="utf-8")
    report["results"][0]["packageManifestSha256"] = _sha256(manifest)
    smoke.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(RuntimeError, match=match):
        candidate.write_qualified_windows_x86(bundle, core, package, smoke, **options)
    assert not bundle.exists()


def test_windows_x86_seal_revalidates_the_guest_after_bundle_staging(windows_x86_seal_inputs):
    core, manifest, package, smoke, bundle, options, context = windows_x86_seal_inputs
    receipt = candidate.write_qualified_windows_x86(bundle, core, package, smoke, **options)
    manifest.unlink()
    staged_smoke = bundle / f"{STEM}-distribution-windows-x86-x86-smoke.json"
    report = json.loads(staged_smoke.read_text(encoding="utf-8"))
    report["windowsHost"]["nativeMachine"] = 0x8664
    staged_smoke.write_text(json.dumps(report), encoding="utf-8")
    data = json.loads(receipt.read_text(encoding="utf-8"))
    data["artifacts"] = candidate._records(bundle, {item["name"] for item in data["artifacts"]})
    receipt.write_text(json.dumps(data), encoding="utf-8")
    result = candidate.admit_optional_distributions(core, bundle.parent, context, base_manifest_sha256=options["digest"])
    assert "Windows 10" in result["windows-x86"]
    assert not (core / f"{STEM}-windows-x86.zip").exists()


@pytest.mark.parametrize("evidence", ["0.1.1"], indirect=True)
def test_windows_x86_cli_verifies_stable_and_binds_the_original_producer(windows_x86_evidence, evidence, tmp_path):
    from click.testing import CliRunner
    from emule_workspace.cli import main

    fixture = windows_x86_evidence
    context = evidence["context"]
    workflow = {**context.workflow, "repository": "emulebb/emulebb-rust"}
    fixture["metadata"].update(origin="github-actions", workflow=workflow)
    fixture["result"]["appChannel"] = "stable"
    pins = fixture["persist"]()
    source, producer = tmp_path / "source.json", tmp_path / "producer.json"
    source.write_text(json.dumps(context.source), encoding="utf-8")
    producer.write_text(json.dumps(workflow), encoding="utf-8")
    arguments = ["verify-rust-windows-x86-package", "--channel", "stable", "--release-version", context.version,
                 "--release-dir", str(fixture["root"]), "--smoke-report", str(fixture["root"] / fixture["smoke"]),
                 "--source-pins", str(source), "--producer-workflow", str(producer),
                 "--package-sha256", pins["package_sha256"], "--manifest-sha256", pins["manifest_sha256"],
                 "--smoke-sha256", pins["smoke_sha256"]]
    runner = CliRunner()
    result = runner.invoke(main, arguments)
    assert result.exit_code == 0, result.output
    assert json.loads(result.output) == fixture["verify"](pins=pins, channel="stable", workflow=workflow)

    producer.write_text(json.dumps({**workflow, "runAttempt": "3"}), encoding="utf-8")
    result = runner.invoke(main, arguments)
    assert result.exit_code == 1 and "producer workflow" in result.output


def test_windows_x86_staging_cli_requires_the_workflow_context(windows_x86_seal_inputs):
    from click.testing import CliRunner
    from emule_workspace.cli import main

    core, _, package, smoke, bundle, options, context = windows_x86_seal_inputs
    arguments = ["stage-rust-windows-x86-distribution-ci", "--base-release-dir", str(core),
                 "--base-manifest-sha256", options["digest"], "--package-dir", str(package),
                 "--smoke-report", str(smoke), "--qualified-dir", str(bundle.parent),
                 "--release-version", options["version"], "--source-sha", options["source"],
                 "--validator-build-sha", options["validator_build_sha"]]
    runner = CliRunner()
    result = runner.invoke(main, arguments, env={"GITHUB_ACTIONS": "false"})
    assert result.exit_code != 0 and "requires the current GitHub Actions run" in result.output
    assert not bundle.exists()
    result = runner.invoke(main, arguments, env={
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": context.workflow["repository"],
        "GITHUB_RUN_ID": context.workflow["runId"], "GITHUB_RUN_ATTEMPT": context.workflow["runAttempt"],
        "GITHUB_WORKFLOW_SHA": context.workflow["workflowSha"],
    })
    assert result.exit_code == 0, result.output
    assert Path(result.output.strip()).is_file()


def test_windows_x86_seal_requires_independently_bound_base_digest(windows_x86_seal_inputs):
    core, manifest, package, smoke, bundle, options, context = windows_x86_seal_inputs
    candidate.write_qualified_windows_x86(bundle, core, package, smoke, **options)
    manifest.unlink()
    for base_digest in (None, "a" * 64):
        result = candidate.admit_optional_distributions(core, bundle.parent, context,
                                                        base_manifest_sha256=base_digest)
        assert "base candidate" in result["windows-x86"]
        assert not (core / f"{STEM}-windows-x86.zip").exists()


@pytest.mark.parametrize("fault", ["omitted", "incomplete", "duplicate", "unverified", "nonconcurrent", "lost-history"])
def test_windows_x86_requires_full_parallel_lifecycle_against_freshly_pinned_receipt(windows_x86_evidence, fault):
    fixture = windows_x86_evidence
    result = fixture["result"]
    parallel = result["parallelDownloads"]
    if fault == "omitted":
        del result["parallelDownloads"]
    elif fault == "incomplete":
        parallel["deliveries"].pop()
    elif fault == "duplicate":
        parallel["deliveries"][1]["hash"] = parallel["deliveries"][0]["hash"]
    elif fault == "unverified":
        parallel["deliveries"][0]["sharedFileRegistered"] = False
    elif fault == "nonconcurrent":
        parallel["sampledPeaks"]["chargedActive"] = 1
    else:
        parallel["snapshotCounts"]["completed"] = 16
    with pytest.raises(RuntimeError, match="Windows x86 parallel lifecycle"):
        fixture["verify"]()


def test_windows_x86_accepts_out_of_band_guest_receipt_for_exact_hosted_producer(windows_x86_evidence, evidence):
    fixture = windows_x86_evidence
    workflow = {**evidence["context"].workflow, "repository": "emulebb/emulebb-rust"}
    fixture["metadata"].update(origin="github-actions", workflow=workflow)
    proof = fixture["verify"](workflow=workflow)
    assert proof["workflow"] == workflow
    assert proof["origin"] == "github-actions" and proof["runtimeOrigin"] == "local-development"
    with pytest.raises(RuntimeError, match="producer workflow"):
        fixture["verify"](workflow={**workflow, "runAttempt": "3"})
    with pytest.raises(RuntimeError, match="required release identity"):
        fixture["verify"](workflow={**workflow, "runId": "999"})
    with pytest.raises(RuntimeError, match="required release identity"):
        fixture["verify"]()
    fixture["report"].update(origin="github-actions", workflow=workflow)
    with pytest.raises(RuntimeError, match="required release identity"):
        fixture["verify"](workflow=workflow)


@pytest.mark.parametrize("field,value", [
    ("nativeMachine", 0x8664), ("nativeMachine", 0xAA64), ("validatorProcessMachine", 0x014C),
    ("validatorProcessMachine", False), ("build", 22000), ("build", "19044"),
    ("build", 9600), ("majorVersion", 6), ("minorVersion", 1), ("productType", 3),
])
def test_windows_x86_rejects_wrong_guest_even_with_freshly_pinned_receipt(windows_x86_evidence, field, value):
    fixture = windows_x86_evidence
    fixture["report"]["windowsHost"][field] = value
    with pytest.raises(RuntimeError, match="Windows 10"):
        fixture["verify"]()


@pytest.mark.parametrize("field,value", [("runtimeExecution", "emulated"), ("harnessSha", "a" * 40),
                                         ("sourceSha", "a" * 40)])
def test_windows_x86_rejects_wrong_runtime_or_validator_identity(windows_x86_evidence, field, value):
    fixture = windows_x86_evidence
    fixture["report"][field] = value
    with pytest.raises(RuntimeError, match="required release identity"):
        fixture["verify"]()


@pytest.mark.parametrize("item", ["asset", "manifest", "sbom", "smoke"])
def test_windows_x86_rejects_changed_exact_artifacts(windows_x86_evidence, item):
    fixture = windows_x86_evidence
    pins = fixture["persist"]()
    path = fixture["root"] / fixture[item]
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(RuntimeError, match="trusted pin|required release identity"):
        fixture["verify"](pins=pins)


@pytest.mark.parametrize("machine,magic,reason", [(0x8664, 0x010B, "PE architecture"),
                                                  (0x014C, 0x020B, "PE32 optional header")])
def test_windows_x86_rejects_an_aliased_non_pe32_executable(windows_x86_evidence, machine, magic, reason):
    fixture = windows_x86_evidence
    fixture["write_zip"](machine=machine, optional_magic=magic)
    with pytest.raises(RuntimeError, match=reason):
        fixture["verify"]()


def test_windows_x86_requires_the_actual_release_channel_application_and_transfer(windows_x86_evidence):
    fixture = windows_x86_evidence
    with pytest.raises(RuntimeError, match="required release identity"):
        fixture["verify"](channel="beta")
    fixture["result"]["appPlatform"] = "x64"
    with pytest.raises(RuntimeError, match="required release identity"):
        fixture["verify"]()
    fixture["result"]["appPlatform"] = "x86"
    fixture["result"]["localDownload"]["delivery"]["deliveredSha256"] = "a" * 63 + "b"
    with pytest.raises(RuntimeError, match="required release identity"):
        fixture["verify"]()


@pytest.mark.parametrize("name", [
    f"{STEM}-linux-arm64-musl.tar.zst",
    f"{STEM}-package-smoke-macos-arm64.json",
    f"{STEM}-alpine-image-arm64-security.json",
])
def test_missing_supported_platform_proof_is_rejected(evidence, name):
    (evidence["release_dir"] / name).unlink()
    with pytest.raises(RuntimeError, match="exactly the allowed"):
        candidate.write_candidate(**args(evidence))


def _scoped_evidence(evidence):
    """Remove optional producers entirely, exercising the actual strict validator."""
    from dataclasses import replace

    evidence["context"] = replace(evidence["context"], platform_profile="windows-linux")
    root = evidence["release_dir"]
    for path in root.iterdir():
        if "macos-" in path.name:
            path.unlink()
    evidence["refresh_root"]()


def test_scoped_candidate_requires_no_optional_files_but_keeps_both_oci_variants(evidence):
    _scoped_evidence(evidence)
    candidate.write_candidate(**args(evidence))
    saved = candidate.verify_candidate(**args(evidence))
    assert saved["platformProfile"] == "windows-linux"
    assert len(saved["artifacts"]) == 65
    assert {row["platform"] for row in saved["packageSmoke"]} == set(PAYLOADS) - {"macos-x64", "macos-arm64"}
    assert set(saved["images"]) == {"debian", "alpine"}
    assert all(set(image["platforms"]) == {"linux/amd64", "linux/arm64"} for image in saved["images"].values())


@pytest.mark.parametrize("suffix", [
    "windows-x64.zip", "windows-arm64.zip", "linux-amd64.deb", "linux-x86_64.AppImage",
    "linux-arm64.deb", "linux-aarch64.AppImage", "linux-amd64-musl.tar.zst", "linux-arm64-musl.tar.zst",
    "package-smoke-windows-arm64.json", "alpine-image-arm64-security.json",
])
def test_scoped_candidate_still_rejects_every_missing_mandatory_producer(evidence, suffix):
    _scoped_evidence(evidence)
    (evidence["release_dir"] / f"{STEM}-{suffix}").unlink()
    with pytest.raises(RuntimeError):
        candidate.write_candidate(**args(evidence))


def test_scoped_candidate_does_not_infer_profile_or_accept_optional_inventory(evidence):
    from dataclasses import replace

    _scoped_evidence(evidence)
    candidate.write_candidate(**args(evidence))
    path = candidate.candidate_path(evidence["release_dir"], evidence["context"])
    saved = evidence["read"](path.name)
    saved["platformProfile"] = "full"
    evidence["save"](path.name, saved)
    with pytest.raises(RuntimeError, match="Saved candidate"):
        candidate.verify_candidate(**args(evidence))
    evidence["context"] = replace(evidence["context"], platform_profile="full")
    with pytest.raises(RuntimeError):
        candidate.verify_candidate(**args(evidence))


@pytest.mark.parametrize("field,value", [("sourceDirty", True), ("origin", "local-development"),
                                        ("source", {"emulebbRust": {"commit": "f" * 40}})])
def test_scoped_profile_keeps_exact_source_and_hosted_provenance_checks(evidence, field, value):
    _scoped_evidence(evidence)
    asset = f"{STEM}-windows-x64.zip"
    name = asset + ".manifest.json"
    metadata = evidence["read"](name)
    metadata[field] = value
    evidence["save"](name, metadata)
    evidence["rebind_package_manifest"](asset)
    with pytest.raises(RuntimeError):
        candidate.write_candidate(**args(evidence))


@pytest.mark.parametrize("channel", ["nightly", "beta"])
def test_scoped_profile_cannot_be_promoted_to_a_published_channel(evidence, channel):
    from dataclasses import replace

    _scoped_evidence(evidence)
    with pytest.raises(RuntimeError, match="unpublished manual"):
        replace(evidence["context"], channel=channel).checked()


@pytest.mark.parametrize("name", ["diagnostics.log", "synthetic-private.key", "unexpected-directory"])
def test_only_flat_public_allowlist_is_accepted(evidence, name):
    path = evidence["release_dir"] / name
    if name.endswith("directory"):
        path.mkdir()
    else:
        path.write_text("Synthetic unexpected content", encoding="utf-8")
    with pytest.raises(RuntimeError, match="exactly the allowed"):
        candidate.write_candidate(**args(evidence))


@pytest.mark.parametrize("field,value", [
    ("sourceDirty", True), ("origin", "local-development"),
    ("source", {"emulebbRust": {"commit": "1" * 40}}),
    ("sbom", f"{STEM}-windows-arm64.sbom.spdx.json"),
])
def test_package_origin_materials_and_canonical_sbom_are_required(evidence, field, value):
    name = f"{STEM}-windows-x64.zip.manifest.json"
    data = evidence["read"](name)
    data[field] = value
    evidence["save"](name, data)
    evidence["rebind_package_manifest"](name.removesuffix(".manifest.json"))
    with pytest.raises(RuntimeError):
        candidate.write_candidate(**args(evidence))


@pytest.mark.parametrize("field,value", [
    ("repository", "example/other"), ("runId", "102"), ("workflowSha", "8" * 40),
    ("runAttempt", "3"), ("runAttempt", True),
])
def test_cross_run_or_newer_package_proof_cannot_be_promoted(evidence, field, value):
    name = f"{STEM}-macos-arm64.dmg.manifest.json"
    data = evidence["read"](name)
    data["workflow"][field] = value
    evidence["save"](name, data)
    evidence["rebind_package_manifest"](name.removesuffix(".manifest.json"))
    with pytest.raises(RuntimeError):
        candidate.write_candidate(**args(evidence))


@pytest.mark.parametrize("fault", [
    "schema", "emulated", "harness", "manifest-hash", "delivery-hash",
    "wrong-job", "unregistered-delivery", "shutdown-count", "index-bool", "index-range", "duplicate-index", "part-count",
    "lost-verified", "completed-before-restart", "other-profile",
])
def test_package_restart_proof_is_strict(evidence, fault):
    name = f"{STEM}-package-smoke-linux-x64-musl.json"
    data = evidence["read"](name)
    result = data["results"][0]
    transfer = result["localDownload"]
    restart = transfer["partialRestart"]
    if fault == "schema":
        data["schema"] = "emulebb.rust.package-smoke/2"
    elif fault == "emulated":
        data["runtimeExecution"] = "emulated"
    elif fault == "harness":
        data["harnessSha"] = "9" * 40
    elif fault == "manifest-hash":
        result["packageManifestSha256"] = "f" * 64
    elif fault == "delivery-hash":
        transfer["delivery"]["deliveredSha256"] = "f" * 64
    elif fault == "wrong-job":
        transfer["delivery"]["id"] = "2"
    elif fault == "unregistered-delivery":
        transfer["delivery"]["sharedFileRegistered"] = False
    elif fault == "shutdown-count":
        transfer["gracefulShutdowns"] = 2
    elif fault == "index-bool":
        restart["before"]["verifiedPartIndices"] = [False]
    elif fault == "index-range":
        restart["before"]["verifiedPartIndices"] = [2]
    elif fault == "duplicate-index":
        restart["before"]["verifiedPartIndices"] = [0, 0]
    elif fault == "part-count":
        restart["after"]["partsTotal"] = 3
    elif fault == "lost-verified":
        restart["after"]["verifiedBytes"] = 7
    elif fault == "completed-before-restart":
        restart["before"]["verifiedBytes"] = 16
    elif fault == "other-profile":
        restart["sameProfile"] = False
    evidence["save"](name, data)
    evidence["refresh_root"]()
    with pytest.raises(RuntimeError):
        candidate.write_candidate(**args(evidence))


@pytest.mark.parametrize("evidence", ["0.1.0", "0.1.1", "0.1.1-nightly.20261222.g11111111", "0.1.2"], indirect=True)
def test_stable_musl_requires_both_elf_audits_and_preserves_historical_receipts(evidence):
    context = evidence["context"]
    root = evidence["release_dir"]
    name = f"{context.stem}-linux-arm64-musl.tar.zst.manifest.json"
    metadata = evidence["read"](name)
    candidate._packages(root, context)
    del metadata["initializerElfAudit"]
    evidence["save"](name, metadata)
    if context.version != "0.1.2":
        candidate._packages(root, context)
        return
    with pytest.raises(RuntimeError, match="initializerElfAudit"):
        candidate._packages(root, context)
    for invalid in (False, "Machine: Advanced Micro Devices X86-64", "Machine: AArch64\nINTERP",
                    "Machine: AArch64\nNEEDED libgcc_s.so.1"):
        metadata["initializerElfAudit"] = invalid
        evidence["save"](name, metadata)
        with pytest.raises(RuntimeError, match="initializerElfAudit|ELF architecture|musl portability"):
            candidate._packages(root, context)


@pytest.mark.parametrize("fault", ["wrong-libc", "cross-build", "limited-tests", "dynamic-elf"])
def test_musl_requires_native_full_workspace_and_static_binary(evidence, fault):
    name = f"{STEM}-linux-arm64-musl.tar.zst.manifest.json"
    data = evidence["read"](name)
    field, value = {
        "wrong-libc": ("libc", "gnu"), "cross-build": ("buildExecution", "cross"),
        "limited-tests": ("testExecution", "selected-libraries"),
        "dynamic-elf": ("elfAudit", "Machine: AArch64\nINTERP NEEDED libc.so\n"),
    }[fault]
    data[field] = value
    evidence["save"](name, data)
    evidence["rebind_package_manifest"](name.removesuffix(".manifest.json"))
    with pytest.raises(RuntimeError):
        candidate.write_candidate(**args(evidence))


@pytest.mark.parametrize("fault", ["qemu", "wrong-config", "wrong-source", "wrong-oci-builder",
                                  "wrong-oci-validator", "local-origin", "future-attempt"])
def test_each_image_requires_its_exact_native_cpu_proof(evidence, fault):
    name = f"{STEM}-alpine-image-arm64-security.json"
    data = evidence["read"](name)
    if fault == "qemu":
        data["platforms"][0]["runtimeExecution"] = "qemu"
    elif fault == "wrong-config":
        data["platforms"][0]["imageConfigDigest"] = "sha256:" + "f" * 64
    elif fault == "wrong-source":
        data["sourceSha"] = "9" * 40
    elif fault == "wrong-oci-builder":
        data["builderSha"] = evidence["context"].source["emulebbBuild"]
    elif fault == "wrong-oci-validator":
        data["validatorSha"] = evidence["context"].source["emulebbBuild"]
    elif fault == "local-origin":
        data["origin"] = "local-development"
    elif fault == "future-attempt":
        data["workflow"]["runAttempt"] = "3"
    evidence["save"](name, data)
    evidence["refresh_image"]("alpine")
    with pytest.raises(RuntimeError):
        candidate.write_candidate(**args(evidence))


def update_image_smoke(evidence, variant, arch, smoke):
    prefix = f"{evidence['context'].stem}-{variant}-image-{arch}"
    name = f"{prefix}-smoke.json"
    evidence["save"](name, smoke)
    security_name = f"{prefix}-security.json"
    security = evidence["read"](security_name)
    security["smokeSha256"] = _sha256(evidence["release_dir"] / name)
    evidence["save"](security_name, security)


@pytest.mark.parametrize("evidence", ["1.0.0"], indirect=True)
@pytest.mark.parametrize(("variant", "arch", "fault"), [
    (None, None, None),
    ("debian", "amd64", "missing-channel"),
    ("debian", "arm64", "wrong-channel"),
    ("alpine", "amd64", "missing-source"),
    ("alpine", "arm64", "wrong-source"),
    ("alpine", "arm64", "legacy-schema"),
])
def test_stable_images_require_current_runtime_identity_on_both_variants_and_cpus(evidence, variant, arch, fault):
    context = replace(evidence["context"], channel="stable").checked()
    for image_variant in candidate.IMAGE_VARIANTS:
        for cpu in ("amd64", "arm64"):
            prefix = f"{context.stem}-{image_variant}-image-{cpu}"
            smoke = evidence["read"](f"{prefix}-smoke.json")
            runtime, = smoke["platforms"]
            runtime.update(appChannel="stable", appSourceRevision=context.source["emulebbRust"])
            if (image_variant, cpu) == (variant, arch):
                if fault == "missing-channel":
                    runtime.pop("appChannel")
                elif fault == "wrong-channel":
                    runtime["appChannel"] = "nightly"
                elif fault == "missing-source":
                    runtime.pop("appSourceRevision")
                elif fault == "wrong-source":
                    runtime["appSourceRevision"] = "a" * 40
                else:
                    smoke["schema"] = "emulebb.rust.image-smoke/4"
            update_image_smoke(evidence, image_variant, cpu, smoke)
        evidence["refresh_image"](image_variant)
    root = evidence["release_dir"]
    packages = candidate._packages(root, context)
    if fault is None:
        images = candidate._images(root, evidence["archives_dir"], context, packages, evidence["archive_identity"])
        assert all(set(image["platforms"]) == {"linux/amd64", "linux/arm64"} for image in images.values())
    else:
        with pytest.raises(RuntimeError, match="Fresh image smoke evidence"):
            candidate._images(root, evidence["archives_dir"], context, packages, evidence["archive_identity"])


@pytest.mark.parametrize("channel", ["beta", "nightly"])
def test_old_alpine_smoke_without_runtime_fields_is_still_readable(evidence, channel):
    context = replace(evidence["context"], channel=channel)
    name = f"{context.stem}-alpine-image-arm64-smoke.json"
    smoke = evidence["read"](name)
    smoke["schema"] = "emulebb.rust.image-smoke/4"
    for field in ("imageVariant", "osPackageArchitecture"):
        smoke["platforms"][0].pop(field)
    update_image_smoke(evidence, "alpine", "arm64", smoke)
    evidence["refresh_image"]("alpine")
    root = evidence["release_dir"]
    images = candidate._images(root, evidence["archives_dir"], context, candidate._packages(root, context),
                               evidence["archive_identity"])
    assert set(images["alpine"]["platforms"]) == {"linux/amd64", "linux/arm64"}


def test_candidate_rejects_using_native_builder_for_oci_authority(evidence):
    context = replace(evidence["context"], oci_builder_sha=evidence["context"].source["emulebbBuild"])
    with pytest.raises(RuntimeError, match="debian does not match the required release identity"):
        candidate.write_candidate(**{**args(evidence), "context": context})

    path = candidate.write_candidate(**args(evidence))
    with pytest.raises(RuntimeError, match="ociBuilder"):
        candidate.verify_public_candidate(
            release_dir=evidence["release_dir"], context=context, verified_candidate_sha256=_sha256(path),
        )


def test_actual_archive_is_rehashed_on_every_verification(evidence):
    candidate.write_candidate(**args(evidence))
    archive = evidence["archives_dir"] / f"{STEM}-debian-multiarch.oci.tar"
    archive.write_bytes(b"Changed OCI archive with an unchanged declared digest")
    with pytest.raises(RuntimeError):
        candidate.verify_candidate(**args(evidence))


def test_rerun_cannot_substitute_producers_newer_than_original_assembly(evidence):
    candidate.write_candidate(**args(evidence))
    later = replace(evidence["context"], workflow={**evidence["context"].workflow, "runAttempt": "3"})
    assert candidate.verify_candidate(**{**args(evidence), "context": later})["workflow"]["runAttempt"] == "2"
    name = f"{STEM}-windows-x64.zip.manifest.json"
    data = evidence["read"](name)
    data["workflow"]["runAttempt"] = "3"
    evidence["save"](name, data)
    with pytest.raises(RuntimeError, match="after the bound assembly"):
        candidate.verify_candidate(**{**args(evidence), "context": later})


def test_forged_or_incomplete_root_checksum_inventory_is_rejected(evidence):
    (evidence["release_dir"] / "SHA256SUMS").write_text("0" * 64 + "  synthetic.txt\n", encoding="ascii")
    with pytest.raises(RuntimeError, match="Checksum inventory"):
        candidate.write_candidate(**args(evidence))


def test_publication_binds_the_manifest_sha_supplied_by_image_publisher(evidence):
    path = candidate.write_candidate(**args(evidence))
    kwargs = {"release_dir": evidence["release_dir"], "context": evidence["context"]}
    with pytest.raises(RuntimeError, match="differs from the image publisher"):
        candidate.verify_public_candidate(**kwargs, verified_candidate_sha256="f" * 64)
    digest = _sha256(path)
    (evidence["release_dir"] / f"{STEM}-windows-x64.zip").write_bytes(b"Changed public bytes")
    with pytest.raises(RuntimeError, match="artifact bytes"):
        candidate.verify_public_candidate(**kwargs, verified_candidate_sha256=digest)


def test_candidate_writer_refuses_overwrite(evidence):
    path = candidate.write_candidate(**args(evidence))
    original = path.read_bytes()
    with pytest.raises(RuntimeError, match="exactly the allowed"):
        candidate.write_candidate(**args(evidence))
    assert path.read_bytes() == original


def test_symlink_cannot_replace_an_allowed_public_file(evidence, tmp_path):
    path = evidence["release_dir"] / f"RELEASE-{VERSION}-NOTES.md"
    path.unlink()
    target = tmp_path / "outside-public-inventory.md"
    target.write_text("Synthetic outside content", encoding="utf-8")
    try:
        path.symlink_to(target)
    except (NotImplementedError, OSError):
        pytest.skip("This host does not permit creation of a test symlink")
    with pytest.raises(RuntimeError, match="exactly the allowed"):
        candidate.write_candidate(**args(evidence))


@pytest.mark.parametrize("fault", ["missing-harness", "mutable-builder", "mutable-workflow", "zero-attempt",
                                  "missing-oci", "mutable-oci"])
def test_expected_context_must_pin_every_source_and_the_workflow(evidence, fault):
    source = dict(evidence["context"].source)
    workflow = dict(evidence["context"].workflow)
    if fault == "missing-harness":
        del source["emulebbBuildTests"]
    elif fault == "mutable-builder":
        source["emulebbBuild"] = "main"
    elif fault == "mutable-workflow":
        workflow["workflowSha"] = "main"
    elif fault == "zero-attempt":
        workflow["runAttempt"] = "0"
    context = replace(evidence["context"], source=source, workflow=workflow)
    if fault in {"missing-oci", "mutable-oci"}:
        context = replace(context, oci_builder_sha=None if fault == "missing-oci" else "main")
    with pytest.raises(RuntimeError):
        candidate.write_candidate(**{**args(evidence), "context": context})


@pytest.mark.parametrize("old_format", [2, 3, 4])
def test_old_candidate_format_cannot_be_verified(evidence, old_format):
    path = candidate.write_candidate(**args(evidence))
    data = evidence["read"](path.name)
    data["formatVersion"] = old_format
    evidence["save"](path.name, data)
    with pytest.raises(RuntimeError, match="Saved candidate"):
        candidate.verify_candidate(**args(evidence))


def test_native_publication_uses_verified_candidate_without_redownloading_oci(evidence):
    path = candidate.write_candidate(**args(evidence))
    digest = _sha256(path)
    for archive in evidence["archives_dir"].iterdir():
        archive.unlink()
    context = replace(evidence["context"], workflow={**evidence["context"].workflow, "runAttempt": "3"})
    saved = candidate.verify_public_candidate(
        release_dir=evidence["release_dir"], context=context, verified_candidate_sha256=digest,
    )
    assert saved["workflow"]["runAttempt"] == "2"
    with pytest.raises(RuntimeError, match="exact OCI archive"):
        candidate.verify_candidate(**args(evidence))


def test_native_publication_rejects_different_expected_source_even_with_the_right_manifest_hash(evidence):
    path = candidate.write_candidate(**args(evidence))
    context = replace(evidence["context"], source={**evidence["context"].source, "emulebbRust": "9" * 40})
    with pytest.raises(RuntimeError, match="Saved candidate source"):
        candidate.verify_public_candidate(
            release_dir=evidence["release_dir"], context=context, verified_candidate_sha256=_sha256(path),
        )


def test_candidate_symlink_is_rejected_before_parsing_its_target(evidence, tmp_path):
    path = candidate.write_candidate(**args(evidence))
    path.unlink()
    target = tmp_path / "synthetic-private-data"
    target.write_bytes(b"Synthetic content that is deliberately not JSON")
    try:
        path.symlink_to(target)
    except (NotImplementedError, OSError):
        pytest.skip("This host does not permit creation of a test symlink")
    with pytest.raises(RuntimeError, match="exactly the allowed"):
        candidate.verify_candidate(**args(evidence))
