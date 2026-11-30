import hashlib
import json

import pytest

from emule_workspace.local_release_linux import verify_local_linux_archive
from emule_workspace.release import _sha256
from emule_workspace.release_candidate import package_sbom


@pytest.fixture(params=[("gnu", "arm64"), ("musl", "amd64")])
def linux_evidence(tmp_path, request):
    libc, architecture = request.param
    output = tmp_path / "output"
    packages = output / "packages"
    reports = output / "reports"
    packages.mkdir(parents=True)
    reports.mkdir()
    version = "0.1.0-beta.2"
    source = {
        "emulebbRust": "1" * 40, "emulebbBuild": "2" * 40, "emulebbBuildTests": "3" * 40,
        "emulebbTooling": "4" * 40, "emulebbMiniupnp": "5" * 40, "emulebbLibpcpnatpmp": "6" * 40,
    }
    native_platform = f"linux-{architecture}-{libc}"
    archive = packages / f"emulebb-rust-v{version}-{native_platform}.tar.zst"
    manifest = archive.with_name(archive.name + ".manifest.json")
    sbom = archive.with_name(package_sbom(archive.name))
    smoke = reports / "package-smoke.json"
    runtime = smoke.with_name("runtime-inputs.json")
    archive.write_bytes(b"synthetic portable release artifact")
    sbom.write_text('{"spdxVersion":"SPDX-2.3"}', encoding="utf-8")
    cpu, machine, app_cpu = (
        ("aarch64", "AArch64", "arm64") if architecture == "arm64"
        else ("x86_64", "Advanced Micro Devices X86-64", "x64")
    )
    provenance = {"origin": "local-development", "workflow": None}
    manifest.write_text(json.dumps({
        **provenance, "schema": "emulebb.rust.package/2", "package": "emulebb-rust", "version": version,
        "sourceDirty": False, "source": {name: {"commit": sha} for name, sha in source.items()
                                         if name != "emulebbBuildTests"},
        "asset": archive.name, "sha256": _sha256(archive), "sbom": sbom.name, "sbomSha256": _sha256(sbom),
        "platform": native_platform, "target": f"{cpu}-unknown-linux-{libc}", "libc": libc,
        "buildExecution": "native", "libraryTestExecution": "native", "testCompilation": "workspace",
        "testExecution": "workspace", "testProfile": "test", "elfAudit": f"Machine: {machine}",
        "initializerElfAudit": f"Machine: {machine}",
    }), encoding="utf-8")
    partial = {"state": "stopped", "intent": "stopped", "partsTotal": 2, "verifiedPartIndices": [0], "verifiedBytes": 8}
    smoke.write_text(json.dumps({
        **provenance, "schema": "emulebb.rust.package-smoke/3", "status": "passed",
        "sourceSha": source["emulebbRust"], "harnessSha": source["emulebbBuildTests"],
        "runtimeExecution": "native", "platform": f"linux-{app_cpu}-{libc}",
        "results": [{
            "status": "passed", "asset": archive.name, "assetSha256": _sha256(archive),
            "packageManifestSha256": _sha256(manifest), "sbomSha256": _sha256(sbom),
            "sourceSha": source["emulebbRust"], "appVersion": version, "appBuild": "release",
            "appPlatform": app_cpu, "restStatus": True, "gracefulShutdown": True,
            "profile": "fresh-local-only", "webuiAssets": 1, "webuiPanelBackends": {"transfers": "/api/v1/transfers"},
            "localDownload": {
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
        }],
    }), encoding="utf-8")
    runtime.write_text(json.dumps({
        "runtimeBase": "example.invalid/base@sha256:" + "c" * 64,
        "execution": "native", "filesystem": "tmpfs", "user": "1000:1000",
        "sourceSha": source["emulebbRust"], "archiveSha256": _sha256(archive),
        "harnessSha": source["emulebbBuildTests"], "toolingSha": source["emulebbTooling"],
    }), encoding="utf-8")
    contract = b"openapi: 3.1.0"
    args = {
        "version": version, "source": source, "openapi_sha256": hashlib.sha256(contract).hexdigest(),
        "contract": contract, "architecture": architecture, "libc": libc,
    }
    return output, archive, smoke, (archive, manifest, sbom, smoke, runtime), args


def test_local_linux_archive_binds_package_and_native_lifecycle(linux_evidence):
    output, archive, smoke, files, args = linux_evidence
    evidence = verify_local_linux_archive(output, archive, smoke, **args)
    assert evidence["scope"] == "portable-linux-archive"
    assert evidence["origin"] == "local-development"
    assert evidence["publicationEligible"] is False
    assert evidence["runtimeExecution"] == "native"
    assert evidence["source"] == args["source"]
    assert evidence["openapiSha256"] == args["openapi_sha256"]
    for role, path in zip(("archive", "manifest", "sbom", "smoke", "runtimeInputs"), files, strict=True):
        assert evidence[role] == path.relative_to(output).as_posix()
        assert evidence[role + "Sha256"] == _sha256(path)


def test_local_linux_archive_rejects_wrong_source_pins_and_openapi(linux_evidence):
    output, archive, smoke, _, args = linux_evidence
    for name in args["source"]:
        wrong = {**args["source"], name: "0" * 40}
        with pytest.raises(RuntimeError, match="exact bound evidence|required release identity"):
            verify_local_linux_archive(output, archive, smoke, **(args | {"source": wrong}))
    with pytest.raises(RuntimeError, match="exact pinned OpenAPI contract bytes"):
        verify_local_linux_archive(output, archive, smoke, **(args | {"contract": b"changed contract"}))


@pytest.mark.parametrize("index, key, value, message", [
    (1, "origin", "github-actions", "local-development provenance"),
    (3, "workflow", {"runId": "1"}, "local-development provenance"),
    (3, "runtimeExecution", "emulated", "required release identity"),
    (4, "execution", "qemu", "required release identity"),
    (4, "archiveSha256", "0" * 64, "required release identity"),
    (4, "user", "0:0", "non-root user"),
])
def test_local_linux_archive_rejects_hosted_or_unbound_runtime_claims(linux_evidence, index, key, value, message):
    output, archive, smoke, files, args = linux_evidence
    path = files[index]
    data = json.loads(path.read_bytes())
    path.write_text(json.dumps({**data, key: value}), encoding="utf-8")
    with pytest.raises(RuntimeError, match=message):
        verify_local_linux_archive(output, archive, smoke, **args)


def test_local_linux_archive_rehashes_actual_bytes(linux_evidence):
    output, archive, smoke, files, args = linux_evidence
    for path in (archive, files[2]):
        actual = path.read_bytes()
        path.write_bytes(b"modified artifact")
        with pytest.raises(RuntimeError, match="required release identity"):
            verify_local_linux_archive(output, archive, smoke, **args)
        path.write_bytes(actual)
