import hashlib
from io import BytesIO
import json
import tarfile
from types import SimpleNamespace

import pytest

from emule_workspace import local_release_oci as local
from emule_workspace.release import _sha256, _write_sha256sums


def _save(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def _report_checksums(report):
    prefix = report.name.removesuffix("-security.json")
    names = sorted(prefix + suffix for suffix in local.PROOF_SUFFIXES if suffix != "-security-SHA256SUMS")
    _write_sha256sums(report.with_name(prefix + "-security-SHA256SUMS"), tuple(report.with_name(name) for name in names))


def _write_archive(path, identities, *, extra=None, attestation_config=b"{}"):
    descriptors = [{"digest": identity["manifestDigest"], "platform": {"os": "linux", "architecture": platform.split("/")[1]}}
                   for platform, identity in identities.items()]
    subject = {"digest": descriptors[0]["digest"]}
    def digest(data):
        return "sha256:" + hashlib.sha256(data).hexdigest()

    config = {"digest": digest(attestation_config), "mediaType": "application/vnd.oci.empty.v1+json"}
    attestation = json.dumps({"artifactType": "application/vnd.docker.attestation.manifest.v1+json", "subject": subject,
                              "config": config}).encode("utf-8")
    descriptors.append({"digest": digest(attestation), "platform": {"os": "unknown", "architecture": "unknown"},
                        "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                                        "vnd.docker.reference.digest": subject["digest"]}})
    if extra is not None:
        descriptors.append(extra)
    index = json.dumps({"manifests": descriptors}).encode("utf-8")
    with tarfile.open(path, "w") as archive:
        for data in (index, attestation, attestation_config):
            member = tarfile.TarInfo("blobs/" + digest(data).replace(":", "/"))
            member.size = len(data)
            archive.addfile(member, BytesIO(data))
    return digest(index)


@pytest.fixture
def candidate(tmp_path, monkeypatch, image_runtime_fields):
    output = tmp_path / "out"
    rust, harness = tmp_path / "rust", tmp_path / "harness"
    source = {name: f"{index:040x}" for index, name in enumerate(sorted(local.SOURCE_NAMES), 1)}
    version = f"0.1.0-beta.2.nightly.20000101.g{source['emulebbRust']}"
    materials = {name: {"commit": sha} for name, sha in source.items() if name != "emulebbBuildTests"}
    release = output / f"rust-v{version}"
    release.mkdir(parents=True)
    layout = local.package_layout(version)
    stages = {"version": version, "releaseDirs": dict.fromkeys(layout, release.name), "platforms": {}}
    for platform, assets in layout.items():
        for asset in assets:
            (release / asset).write_bytes(asset.encode("ascii"))
            _save(release / (asset + ".manifest.json"), {"source": materials})
            _save(release / local.package_sbom(asset), {"spdxVersion": "SPDX-2.3"})
        (release / f"emulebb-rust-v{version}-package-smoke-{platform}.json").write_text("{}", encoding="utf-8")

    def native(root, smoke, *, platform, version, source, channel):
        assert version == stages["version"] and channel == "nightly"
        assert source == expected_sources and smoke.parent == release and root == release
        return [{"asset": asset, "sha256": _sha256(root / asset),
                 "packageManifestSha256": _sha256(root / (asset + ".manifest.json")),
                 "sbomSha256": _sha256(root / local.package_sbom(asset)), "smokeSha256": _sha256(smoke)} for asset in layout[platform]]

    expected_sources = source.copy()
    for platform in layout:
        smoke = release / f"emulebb-rust-v{version}-package-smoke-{platform}.json"
        stages["platforms"][platform] = native(release, smoke, platform=platform, version=version, source=source, channel="nightly")
    monkeypatch.setattr(local, "verify_local_native_packages", native)
    expected = local._package_inputs(output, stages, version, source)

    for script in (rust / "tools/release_publish.py", harness / "scripts/smoke-rust-container.py"):
        script.parent.mkdir(parents=True)
        script.touch()
    (rust / "packaging/docker").mkdir(parents=True)
    def checkout(root, sha, label):
        assert (root, sha) in ((rust, source["emulebbRust"]), (harness, source["emulebbBuildTests"]))
        return root

    identities = {"linux/amd64": {"manifestDigest": "sha256:" + "1" * 64, "configDigest": "sha256:" + "2" * 64},
                  "linux/arm64": {"manifestDigest": "sha256:" + "3" * 64, "configDigest": "sha256:" + "4" * 64}}
    checked_archives = []
    archive_digests = {}
    def read_member(archive, name, *, max_bytes):
        member = archive.getmember(name)
        assert member.size <= max_bytes
        return archive.extractfile(member).read()

    def reader(script):
        if script.endswith("release_publish.py"):
            return {"oci_archive_digest": archive_digests.__getitem__, "_read_unique_regular_member": read_member}

        def read_identities(archive):
            checked_archives.append(archive)
            return identities

        return {"oci_platform_identities": read_identities}

    monkeypatch.setattr(local, "_checked_checkout", checkout)
    monkeypatch.setattr(local.runpy, "run_path", reader)
    archives, reports = {}, {}
    for variant in local.VARIANTS:
        prefix = local.image_prefix(version, variant)
        recipe = rust / "packaging/docker" / local.image_recipe(variant)
        recipe.write_text(f"FROM {variant}\n", encoding="utf-8")
        archive = archives[variant] = output / f"{prefix}-multiarch.oci.tar"
        digest = archive_digests[archive] = _write_archive(archive, identities)
        archive_sha = _sha256(archive)
        archive.with_suffix(".digest").write_bytes((digest + ("\r\n" if variant == "debian" else "\n")).encode("ascii"))
        manifest = archive.with_name(archive.name + ".manifest.json")
        common = {"variant": variant, "image": f"local/emulebb-rust:{version}-{variant}", "version": version,
                  "sourceSha": source["emulebbRust"], "sourceDirty": False, "builderSha": source["emulebbBuild"],
                  "archiveSha256": archive_sha, "ociManifestDigest": digest, "dockerfileSha256": _sha256(recipe)}
        _save(manifest, {"schema": "emulebb.rust.image/2", "archive": archive.name, "buildkitImage": local.BUILDKIT_IMAGE,
                         "origin": "local-development", "workflow": None, "architectures": list(local.ARCHITECTURES),
                         "inputs": expected[variant], **common})
        for arch in local.ARCHITECTURES:
            root = output / f"{variant}-{arch}"
            root.mkdir()
            cpu = f"{prefix}-image-{arch}"
            platform = f"linux/{arch}"
            identity = identities[platform]
            pinned = {"platform": platform, "imageManifestDigest": identity["manifestDigest"], "imageConfigDigest": identity["configDigest"]}
            smoke, sbom, vulnerabilities = (root / (cpu + suffix) for suffix in ("-smoke.json", ".sbom.spdx.json", ".vulnerabilities.txt"))
            _save(smoke, {"schema": "emulebb.rust.image-smoke/5", "status": "passed", "image": common["image"],
                          "archiveSha256": archive_sha, "platforms": [{**pinned, **image_runtime_fields(variant, arch), "firstRunProfile": True, "webui": True,
                          "uid": 1234, "gid": 1235, "daemonUid": 1234, "daemonGid": 1235, "configOwner": "1234:1235",
                          "incomingOwner": "1234:1235", "tempOwner": "1234:1235", "networkFixture": "saved-eth0-interface-before-s6",
                          "publishedPorts": 0, "restAuthentication": True, "authenticatedStatus": 200, "unauthenticatedStatus": 401,
                          "appVersion": version, "appBuild": "release", "appPlatform": "x64" if arch == "amd64" else "arm64",
                          "gracefulShutdown": True, "networkIsolation": "internal-bridge", "dns": "loopback-only"}]})
            ecosystem, libc, cpu_name = ("deb", "libc6", arch) if variant == "debian" else (
                "apk", "musl", "x86_64" if arch == "amd64" else "aarch64",
            )
            _save(sbom, {"spdxVersion": "SPDX-2.3", "packages": [{"name": libc, "externalRefs": [
                {"referenceType": "purl", "referenceLocator": f"pkg:{ecosystem}/{libc}@1?arch={cpu_name}"},
            ]}]})
            vulnerabilities.write_text("No fixable vulnerabilities.\n", encoding="utf-8")
            (root / (cpu + "-scanner.txt")).write_text("Version: 0.75.0\n", encoding="utf-8")
            report = reports[variant, arch] = root / (cpu + "-security.json")
            _save(report, {"schema": "emulebb.rust.image-security/2", "status": "passed", "origin": "local-development", "workflow": None,
                           "producerWorkflow": None, "validatorSha": source["emulebbBuild"], "harnessSha": source["emulebbBuildTests"],
                           "imageManifestSha256": _sha256(manifest), "scannerImage": local.TRIVY_IMAGE, "inputs": expected[variant],
                           "smoke": smoke.name, "smokeSha256": _sha256(smoke), **common, "platforms": [
                               {**pinned, "status": "passed", "runtimeExecution": "native", "scannerInputSha256": "a" * 64,
                                "sbom": sbom.name, "sbomSha256": _sha256(sbom), "vulnerabilities": vulnerabilities.name,
                                "vulnerabilitiesSha256": _sha256(vulnerabilities)},
                           ]})
            _report_checksums(report)

    return SimpleNamespace(output=output, stages=stages, archives=archives, reports=reports, version=version, source=source,
                           rust=rust, harness=harness, checked_archives=checked_archives, identities=identities,
                           archive_digests=archive_digests)


def _verify(case):
    return local.verify_local_release_oci(case.output, case.stages, case.archives, case.reports, version=case.version,
                                          source=case.source, rust=case.rust, harness=case.harness)


def test_local_oci_evidence_binds_both_variant_archives_and_four_native_reports(candidate):
    result = _verify(candidate)
    assert result["source"] == candidate.source and result["version"] == candidate.version
    assert (result["origin"], result["workflow"], result["publicationEligible"]) == ("local-development", None, False)
    assert candidate.checked_archives == list(candidate.archives.values())
    for variant, image in result["images"].items():
        assert candidate.output / image["archive"] == candidate.archives[variant]
        assert image["archiveSha256"] == _sha256(candidate.archives[variant])
        for arch, report in image["reports"].items():
            assert candidate.output / report["path"] == candidate.reports[variant, arch]
            assert report["runtimeExecution"] == "native" and len(report["artifacts"]) == 6


@pytest.mark.parametrize("fault,match", [
    ("missing", "both native CPU reports"), ("emulated", "required release identity"),
    ("hosted", "null workflow identity"), ("moved-package", "native package evidence"),
    ("sidecar", "differs from the actual archive"), ("scanner", "Checksum inventory"),
    ("extra-platform", "unexpected or duplicate runnable platform"), ("hidden-platform", "unexpected non-runnable descriptor"),
])
def test_local_oci_rejects_incomplete_or_misbound_proof(candidate, fault, match):
    report = candidate.reports["alpine", "arm64"]
    if fault == "missing":
        del candidate.reports["alpine", "arm64"]
    elif fault in {"emulated", "hosted"}:
        value = json.loads(report.read_bytes())
        if fault == "emulated":
            value["platforms"][0]["runtimeExecution"] = "qemu"
        else:
            value["producerWorkflow"] = {"runId": "1"}
        _save(report, value)
        _report_checksums(report)
    elif fault == "moved-package":
        root = candidate.output / candidate.stages["releaseDirs"]["linux-arm64-musl"]
        name = candidate.stages["platforms"]["linux-arm64-musl"][0]["asset"] + ".manifest.json"
        (root / name).write_text("{}", encoding="utf-8")
    elif fault == "sidecar":
        candidate.archives["alpine"].with_suffix(".digest").write_bytes(b"wrong\n")
    elif fault == "scanner":
        scanner = report.with_name(report.name.replace("-security.json", "-scanner.txt"))
        scanner.write_text("Version: 0.75.1\n", encoding="utf-8")
    elif fault == "extra-platform":
        archive = candidate.archives["alpine"]
        candidate.archive_digests[archive] = _write_archive(archive, candidate.identities, extra={
            "digest": "sha256:" + "f" * 64, "platform": {"os": "linux", "architecture": "s390x"},
        })
    elif fault == "hidden-platform":
        archive = candidate.archives["alpine"]
        candidate.archive_digests[archive] = _write_archive(
            archive, candidate.identities, attestation_config=b'{"os":"linux","architecture":"s390x"}',
        )
    with pytest.raises(RuntimeError, match=match):
        _verify(candidate)
