"""NAS publication requires the original Compose bundle and both exact native proofs."""

from argparse import Namespace
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

import pytest

from emule_workspace import nas_distribution as nas
from emule_workspace import release_candidate as candidate
from emule_workspace.release import _sha256
from emule_workspace.release_candidate import CANDIDATE_FORMAT_VERSION, SOURCE_NAMES, _distribution_evidence, _records


@pytest.mark.parametrize("preloaded", [False, True])
def test_registry_limits_readiness_after_any_image_pull(monkeypatch, preloaded):
    calls = []

    def command(arguments, *, timeout, text):
        calls.append(arguments[1])
        if arguments[1] == "run":
            assert timeout == (180 if preloaded else None)
            assert ("--pull" in arguments) is preloaded
            return "container"
        assert timeout == 120
        return "invalid binding"

    monkeypatch.setattr(nas.subprocess, "check_output", command)
    with pytest.raises(RuntimeError, match="isolated loopback"):
        with nas._registry(preloaded_arm64=preloaded):
            pytest.fail("Invalid binding reached the provider")
    assert calls == ["run", "port", "container"]


def test_mirror_import_allows_slow_transfer_and_verifies_digest(tmp_path, monkeypatch):
    calls = []

    def command(arguments, *, timeout, text):
        calls.append((arguments[4], timeout))
        return "wrong digest"

    monkeypatch.setattr(nas.subprocess, "check_output", command)
    with pytest.raises(RuntimeError, match="Mirrored OCI index"):
        nas._mirror("127.0.0.1:5000", tmp_path / "archive", "expected")
    assert calls == [("import", None), ("digest", 120)]


def save(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


@pytest.fixture
def nas_inputs(tmp_path, monkeypatch, request):
    channel = getattr(request, "param", "nightly")
    version = "1.0.0" if channel == "stable" else "0.1.0-beta.3.nightly.20261204.g1111111"
    source = dict.fromkeys(SOURCE_NAMES, "1" * 40)
    workflow = {"repository": "emulebb/emulebb-rust", "runId": "100", "runAttempt": "2", "workflowSha": "2" * 40}
    for name, value in {
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": workflow["repository"], "GITHUB_RUN_ID": "100",
        "GITHUB_RUN_ATTEMPT": "2", "GITHUB_WORKFLOW_SHA": workflow["workflowSha"],
    }.items():
        monkeypatch.setenv(name, value)
    origin = {"origin": "github-actions", "workflow": workflow}
    context = nas.CandidateContext(version, channel, source, workflow)
    core = tmp_path / "original"
    core.mkdir()
    digest_file, metadata_file, security_file = nas._oci_members(version)
    index = "sha256:" + "3" * 64
    archive_hash = "4" * 64
    platforms = {
        "linux/amd64": {"manifestDigest": "sha256:" + "5" * 64, "configDigest": "sha256:" + "6" * 64},
        "linux/arm64": {"manifestDigest": "sha256:" + "7" * 64, "configDigest": "sha256:" + "8" * 64},
    }
    common = {"archive": metadata_file.removesuffix(".manifest.json"), "archiveSha256": archive_hash,
              "ociManifestDigest": index, "variant": "alpine", "version": version, "sourceSha": source["emulebbRust"]}
    (core / digest_file).write_text(index + "\n", encoding="ascii")
    save(core / metadata_file, {"schema": "emulebb.rust.image/2", "sourceDirty": False, **common, **origin})
    save(core / security_file, {"schema": "emulebb.rust.image-security-set/1", "status": "passed", **common, **origin,
                               "nativeEvidence": [{"platform": platform, **value} for platform, value in platforms.items()]})
    base = core / f"{context.stem}-candidate-manifest.json"
    save(base, {"formatVersion": CANDIDATE_FORMAT_VERSION, "releaseVersion": version, "channel": channel,
                "platformProfile": "full", "source": source, "workflow": workflow,
                "images": {"alpine": {key: common[key] for key in ("archive", "archiveSha256", "ociManifestDigest")}
                           | {"platforms": platforms}},
                "artifacts": _records(core, {digest_file, metadata_file, security_file})})
    args = Namespace(version=version, channel=channel, source=source["emulebbRust"], harness_sha=source["emulebbBuildTests"],
                     base_digest=_sha256(base))
    inputs = tmp_path / "nas-inputs"
    nas.stage(core, inputs, args)
    bundle = inputs / f"{context.stem}-nas-compose.zip"
    image = f"{nas.PUBLIC_REPOSITORY}@{index}"
    with ZipFile(bundle) as zipped:
        templates = {name: hashlib.sha256(zipped.read(name)).hexdigest() for name in nas.TEMPLATES}
    reports = tmp_path / "nas-proofs"
    for arch in nas.ARCHITECTURES:
        directory = reports / f"emulebb-rust-nas-native-{arch}"
        directory.mkdir(parents=True)
        platform = f"linux/{arch}"
        release = {
            "authenticatedStatus": 200, "unauthenticatedStatus": 401, "webui": True, "appVersion": version,
            "appBuild": "release", "appSourceRevision": args.source, "appPlatform": "x64" if arch == "amd64" else "arm64",
            "tcpEd2kHelloAnswer": True, "udpKadPong": True,
        }
        if channel == "stable":
            release["appChannel"] = channel
        save(directory / f"{context.stem}-distribution-nas-{arch}-smoke.json", {
            "schema": "emulebb.rust.nas-compose-smoke/1", "status": "passed", "releaseVersion": version, **origin,
            "sourceSha": args.source, "harnessSha": args.harness_sha, "baseCandidateManifestSha256": args.base_digest,
            "bundleSha256": _sha256(bundle), "archiveSha256": archive_hash, "ociManifestDigest": index, "image": image,
            "imageManifestDigest": platforms[platform]["manifestDigest"], "imageConfigDigest": platforms[platform]["configDigest"],
            "platform": platform, "runtimeExecution": "native", "registryOverride": "loopback-image-only",
            "runtimeImage": f"127.0.0.1:54321/{nas.MIRROR_REPOSITORY}@{index}", "registryCleanup": "passed",
            "composeSha256": templates, "readOnlyShare": "passed", "persistentProfileAndData": True,
            "gracefulShutdown": True, "cleanup": "passed", "mountOwnership": {"PUID": "1234", "PGID": "1235"},
            "transferResume": {"checkpointAfterRestart": True, "checkpointAfterReplacement": True,
                               "exactDeliveryVerified": True, "verifiedPartialBytes": 1, "sizeBytes": 2,
                               "sha256": "9" * 64},
            "started": {**release, "containerId": "0" * 64, "startedAt": "started"},
            "restarted": {**release, "containerId": "0" * 64, "startedAt": "restarted"},
            "replaced": {**release, "containerId": "1" * 64, "startedAt": "replaced"},
            "seeder": release,
        })
    return args, context, inputs, reports


@pytest.mark.parametrize("fault", [None, "missing-arm64", "foreign-run", "public-registry", "wrong-image",
                                    "no-transfer", "different-base", "edited-template"])
def test_nas_seals_only_the_exact_bundle_and_both_native_proofs(nas_inputs, tmp_path, fault):
    args, context, inputs, reports = nas_inputs
    bundle = inputs / f"{context.stem}-nas-compose.zip"
    arm = reports / "emulebb-rust-nas-native-arm64" / f"{context.stem}-distribution-nas-arm64-smoke.json"
    proof = json.loads(arm.read_text(encoding="utf-8"))
    if fault == "foreign-run":
        proof["workflow"]["runId"] = "99"
    elif fault == "public-registry":
        proof["runtimeImage"] = proof["image"]
    elif fault == "wrong-image":
        proof["imageManifestDigest"] = "sha256:" + "0" * 64
    elif fault == "no-transfer":
        del proof["transferResume"]["exactDeliveryVerified"]
    elif fault == "different-base":
        args.base_digest = "0" * 64
    elif fault == "edited-template":
        with ZipFile(bundle) as before:
            documents = {name: before.read(name) for name in before.namelist()}
        documents["compose.yaml"] += b"unexpected: true\n"
        with ZipFile(bundle, "w") as changed:
            for name, data in documents.items():
                changed.writestr(name, data)
    save(arm, proof)
    if fault == "missing-arm64":
        arm.unlink()
    output = tmp_path / nas.NAMESPACE
    if fault:
        with pytest.raises(RuntimeError):
            nas.seal(inputs, reports, output, args)
        return
    nas.seal(inputs, reports, output, args)
    names = {path.name for path in output.iterdir()}
    assert names == {bundle.name, f"{context.stem}-distribution-nas.json",
                     *(f"{context.stem}-distribution-nas-{arch}-smoke.json" for arch in nas.ARCHITECTURES)}
    assert (output / bundle.name).read_bytes() == bundle.read_bytes()
    nas.verify_nas_distribution(output, inputs / "core", context, base_manifest_sha256=args.base_digest)
    _, included = _distribution_evidence(output, inputs / "core", context, "nas",
                                         base_manifest_sha256=args.base_digest)
    assert included == names


def test_nas_native_rejects_substituted_archive_before_starting_registry(nas_inputs, tmp_path, monkeypatch):
    args, _, inputs, _ = nas_inputs
    archives = tmp_path / "archives"
    archives.mkdir()
    _, name, _ = nas._oci_members(args.version)
    (archives / name.removesuffix(".manifest.json")).write_bytes(b"foreign OCI archive")
    monkeypatch.setattr(nas, "_checked_checkout", lambda root, *args, **kwargs: root)
    monkeypatch.setattr(nas, "_registry", lambda: pytest.fail("Unchecked archive reached the registry"))
    with pytest.raises(RuntimeError, match="archive differs"):
        nas.native(inputs, archives, tmp_path, "arm64", tmp_path / "report.json", args)


@pytest.mark.parametrize("nas_inputs", ["stable"], indirect=True)
@pytest.mark.parametrize("wrong_phase", [None, "seeder", "restarted", "replaced"])
def test_stable_nas_sealing_checks_every_runtime_phase(nas_inputs, tmp_path, wrong_phase):
    args, context, inputs, reports = nas_inputs
    output = tmp_path / nas.NAMESPACE
    if wrong_phase is None:
        nas.seal(inputs, reports, output, args)
        nas.verify_nas_distribution(output, inputs / "core", context, base_manifest_sha256=args.base_digest)
    else:
        arm64 = reports / "emulebb-rust-nas-native-arm64" / f"{context.stem}-distribution-nas-arm64-smoke.json"
        proof = json.loads(arm64.read_text())
        proof[wrong_phase]["appChannel"] = "nightly"
        save(arm64, proof)
        with pytest.raises(RuntimeError, match="arm64-smoke"):
            nas.seal(inputs, reports, output, args)


@pytest.fixture
def gluetun_inputs(nas_inputs, tmp_path, monkeypatch):
    args, context, nas_stage, reports = nas_inputs
    old_core = nas_stage / "core"
    core = tmp_path / "debian-base"
    core.mkdir()
    digest, metadata, security = nas._oci_members(args.version, "debian")
    alpine_digest, *alpine_sidecars = nas._oci_members(args.version)
    (core / digest).write_bytes((old_core / alpine_digest).read_bytes())
    for name, original in zip((metadata, security), alpine_sidecars, strict=True):
        document = json.loads((old_core / original).read_text(encoding="utf-8"))
        document.update(variant="debian", archive=metadata.removesuffix(".manifest.json"))
        save(core / name, document)
    base_name = f"{context.stem}-candidate-manifest.json"
    base = json.loads((old_core / base_name).read_text(encoding="utf-8"))
    identity = {**base["images"]["alpine"], "archive": metadata.removesuffix(".manifest.json")}
    base.update(images={"debian": identity}, artifacts=_records(core, {digest, metadata, security}))
    save(core / base_name, base)
    args.base_digest = _sha256(core / base_name)
    args.rust_repo = tmp_path / "synthetic-rust"
    source = args.rust_repo / "packaging/docker"
    source.mkdir(parents=True)
    (source / nas.DEBIAN_TEMPLATES["gluetun"]).write_text("services: {}\n", encoding="utf-8")
    (source / "SETUP.md").write_text("Synthetic setup\n", encoding="utf-8")
    monkeypatch.setattr(candidate, "_checked_checkout", lambda path, *_args, **_kwargs: path)
    inputs = tmp_path / "gluetun-inputs"
    nas.stage(core, inputs, args, "gluetun")
    bundle = inputs / f"{context.stem}-gluetun-compose.zip"
    image = f"{nas.PUBLIC_REPOSITORY}@{identity['ociManifestDigest']}"
    templates = nas._compose_zip(bundle, args.version, image, "gluetun")
    for arch in nas.ARCHITECTURES:
        platform = f"linux/{arch}"
        directory = reports / f"emulebb-rust-gluetun-native-{arch}"
        directory.mkdir()
        filename = f"{context.stem}-distribution-gluetun-{arch}-smoke.json"
        old = reports / f"emulebb-rust-nas-native-{arch}" / f"{context.stem}-distribution-nas-{arch}-smoke.json"
        proof = json.loads(old.read_text(encoding="utf-8"))
        proof.update({
            "schema": nas.GLUETUN_CONTROLLED_MATRIX, "gluetunImage": nas.GLUETUN_IMAGE,
            "baseCandidateManifestSha256": args.base_digest, "bundleSha256": _sha256(bundle),
            "composeSha256": {name: hashlib.sha256(data).hexdigest() for name, data in templates.items()},
        })
        proof["guardModes"] = {
            mode: {
                **{key: proof[key] for key in nas.GLUETUN_BOUND_FIELDS},
                "schema": nas.GLUETUN_CONTROLLED_PROOF, "gluetunImage": nas.GLUETUN_IMAGE,
                "vpnGuardMode": mode, "compatibilityOnly": False, "freshProfileSettings": True,
                "appVersion": context.version, "appSourceRevision": args.source, "appBuild": "release",
                "appPlatform": "x64" if arch == "amd64" else "arm64", "authenticatedStatus": 200,
                "webui": True, "serviceHealthGate": True, "tunnelTraffic": True,
                "tunnelIsolation": True, "tunnelRecovery": True, "manualDisconnectPreserved": True,
                "kadColdRestoreFromSqlite": True, "kadClearedContactsPreserved": True,
                "tunnelResets": [
                    {"beforeIfindex": before, "afterIfindex": before + 1,
                     "beforeIpv4": f"10.77.0.{240 + position}", "afterIpv4": f"10.77.0.{241 + position}",
                     "ipv4Changed": True,
                     "authenticatedRestContinuous": True, "sameDaemon": True, "ed2kHighId": True,
                     "kadExchange": True, "tcpNatPmp": True, "udpNatPmp": True, "offTunnelPeerDnsPackets": 0}
                    for position, before in enumerate((10, 11))
                ],
            }
            for mode in nas.GLUETUN_GUARD_MODES
        }
        if context.channel == "stable":
            for mode in proof["guardModes"].values():
                mode["appChannel"] = context.channel
                runtime = {key: mode[key] for key in ("appVersion", "appChannel", "appSourceRevision", "appBuild",
                                                      "appPlatform", "authenticatedStatus")}
                mode.update(coldRestartApp=runtime, clearedRestartApp=runtime)
        save(directory / filename, proof)
        selected = json.loads((inputs / f"gluetun-provider-authority-{arch}.json").read_text(encoding="utf-8"))
        assert selected == {
            "schema": "emulebb.rust.gluetun-provider-authority/1", "releaseVersion": context.version,
            "provider": "hide.me", "transport": "openvpn", "dnsEndpoint": "9.9.9.9:53",
            "sourceSha": args.source, "platform": platform, "image": image, "gluetunImage": nas.GLUETUN_IMAGE,
            "imageConfigDigest": identity["platforms"][platform]["configDigest"],
            "baseCandidateManifestSha256": args.base_digest, "bundleSha256": _sha256(bundle),
            "archiveSha256": identity["archiveSha256"],
            "composeSha256": hashlib.sha256(templates["compose.gluetun.example.yaml"]).hexdigest(),
        }
    authority = json.loads((inputs / "gluetun-provider-authority-amd64.json").read_text(encoding="utf-8"))
    provider = tmp_path / "sanitized-provider.json"
    save(provider, {**authority, "schema": "emulebb.rust.gluetun-provider-smoke/2", "status": "passed",
                    "offTunnelPacketCount": 0, "checks": {"authenticatedRestAndWebui": True, "freshProfileDns": True,
                    "routedTraffic": True, "tunnelIsolation": True, "tunnelRecovery": True, "cleanTeardown": True,
                    "sameDaemon": True, "tunnelInterfaceRecreated": True, "authenticatedRestContinuous": True,
                    "ed2kHighId": True, "kadOpen": True, "tcpNatPmp": True, "udpNatPmp": True}})
    args.provider_proof = provider
    return args, context, inputs, reports


@pytest.mark.parametrize("fault", [None, "missing-provider", "wrong-dns", "private-field", "wrong-base",
                                    "wrong-config", "off-tunnel-traffic", "missing-arm64", "foreign-run",
                                    "manual-provider-proof", "daemon-restarted", "no-provider-udp-lease",
                                    "legacy-controlled", "missing-guard-mode", "wrong-guard-image", "same-ifindex",
                                    "discontinuous-ifindex", "same-ipv4", "discontinuous-ipv4",
                                    "physical-leak", "no-tcp-lease", "no-kad-restore", "preloaded-helpers"])
def test_gluetun_publication_requires_controlled_and_sanitized_provider_proofs(gluetun_inputs, tmp_path, fault):
    args, context, inputs, reports = gluetun_inputs
    provider = json.loads(args.provider_proof.read_text(encoding="utf-8"))
    arm64 = reports / "emulebb-rust-gluetun-native-arm64" / f"{context.stem}-distribution-gluetun-arm64-smoke.json"
    if fault == "missing-arm64":
        arm64.unlink()
    elif fault == "foreign-run":
        foreign = json.loads(arm64.read_text(encoding="utf-8"))
        foreign["workflow"]["runId"] = "435"
        save(arm64, foreign)
    elif fault in {"legacy-controlled", "missing-guard-mode", "wrong-guard-image", "same-ifindex",
                   "discontinuous-ifindex", "same-ipv4", "discontinuous-ipv4", "physical-leak",
                   "no-tcp-lease", "no-kad-restore", "preloaded-helpers"}:
        controlled = json.loads(arm64.read_text(encoding="utf-8"))
        block = controlled["guardModes"]["block"]
        if fault == "legacy-controlled":
            controlled.update(block, schema="emulebb.rust.gluetun-controlled-smoke/1")
            del controlled["guardModes"]
        elif fault == "missing-guard-mode":
            del controlled["guardModes"]["block"]
        elif fault == "wrong-guard-image":
            block["imageConfigDigest"] = "sha256:" + "f" * 64
        elif fault == "same-ifindex":
            block["tunnelResets"][0]["afterIfindex"] = 10
        elif fault == "discontinuous-ifindex":
            block["tunnelResets"][1]["beforeIfindex"] = 9
        elif fault == "same-ipv4":
            block["tunnelResets"][0]["afterIpv4"] = "10.77.0.240"
        elif fault == "discontinuous-ipv4":
            block["tunnelResets"][1]["beforeIpv4"] = "10.77.0.239"
        elif fault == "physical-leak":
            block["tunnelResets"][0]["offTunnelPeerDnsPackets"] = 1
        elif fault == "no-tcp-lease":
            del block["tunnelResets"][0]["tcpNatPmp"]
        elif fault == "preloaded-helpers":
            block["preloadedHelpers"] = {}
        else:
            block["kadColdRestoreFromSqlite"] = False
        save(arm64, controlled)
    elif fault == "missing-provider":
        args.provider_proof = None
    elif fault == "manual-provider-proof":
        provider["schema"] = "emulebb.rust.gluetun-provider-smoke/1"
        for check in ("sameDaemon", "tunnelInterfaceRecreated", "authenticatedRestContinuous",
                      "ed2kHighId", "kadOpen", "tcpNatPmp", "udpNatPmp"):
            del provider["checks"][check]
        save(args.provider_proof, provider)
    elif fault in {"daemon-restarted", "no-provider-udp-lease"}:
        provider["checks"]["sameDaemon" if fault == "daemon-restarted" else "udpNatPmp"] = False
        save(args.provider_proof, provider)
    else:
        change = {
            "wrong-dns": {"dnsEndpoint": "1.1.1.1:53"}, "private-field": {"endpoint": "private"},
            "wrong-base": {"baseCandidateManifestSha256": "f" * 64},
            "wrong-config": {"imageConfigDigest": "sha256:" + "e" * 64},
            "off-tunnel-traffic": {"offTunnelPacketCount": 1},
        }.get(fault, {})
        save(args.provider_proof, {**provider, **change})
    output = tmp_path / "qualified-gluetun"
    if fault:
        with pytest.raises(RuntimeError):
            nas.seal(inputs, reports, output, args, "gluetun")
        return
    nas.seal(inputs, reports, output, args, "gluetun")
    _, included = _distribution_evidence(output, inputs / "core", context, "gluetun",
                                         base_manifest_sha256=args.base_digest)
    assert included == {path.name for path in output.iterdir()}
    assert len(included) == 5


@pytest.mark.parametrize("nas_inputs", ["nightly", "stable"], indirect=True)
def test_gluetun_native_runs_both_guard_modes_and_binds_their_receipts(gluetun_inputs, tmp_path, monkeypatch):
    args, context, inputs, reports = gluetun_inputs
    name = f"{context.stem}-distribution-gluetun-amd64-smoke.json"
    existing = reports / "emulebb-rust-gluetun-native-amd64" / name
    issued = json.loads(existing.read_text(encoding="utf-8"))
    monkeypatch.setattr(nas, "_checked_checkout", lambda root, *args, **kwargs: root)
    monkeypatch.setattr(nas, "_checked_archive", lambda *args: tmp_path / "admitted.oci.tar")
    monkeypatch.setattr(nas, "_mirror", lambda *args: issued["runtimeImage"])

    @contextmanager
    def registry():
        yield "127.0.0.1:54321"

    monkeypatch.setattr(nas, "_registry", registry)
    observed = {}

    def run(command, *, check, timeout=None):
        assert check and timeout is None
        if context.channel == "stable":
            assert command[command.index("--expected-channel") + 1] == "stable"
        else:
            assert "--expected-channel" not in command
        mode = command[command.index("--vpn-guard-mode") + 1]
        mode_report = Path(command[command.index("--report-path") + 1])
        assert mode not in observed and mode_report not in observed.values()
        observed[mode] = mode_report
        save(mode_report, issued["guardModes"][mode])

    monkeypatch.setattr(nas.subprocess, "run", run)
    report = tmp_path / name
    nas.native(inputs, tmp_path, tmp_path, "amd64", report, args, "gluetun")
    assert tuple(observed) == nas.GLUETUN_GUARD_MODES
    assert json.loads(report.read_text(encoding="utf-8"))["guardModes"] == issued["guardModes"]


@pytest.mark.parametrize("fault", [None, "foreign-base", "wrong-authority", "registry-cleanup", "private-field",
                                    "existing-private-evidence"])
def test_local_provider_handoff_releases_only_verified_receipt(gluetun_inputs, tmp_path, monkeypatch, fault):
    args, context, inputs, _ = gluetun_inputs
    monkeypatch.delenv("GITHUB_ACTIONS")
    bundle = inputs / f"{context.stem}-gluetun-compose.zip"
    proof = tmp_path / "public" / "provider.json"
    private_report = tmp_path / "private" / "raw.json"
    archives = tmp_path / "archives"
    archive = archives / "exact.tar"
    mirror = "127.0.0.1:32779/emulebb/emulebb-rust@sha256:" + "3" * 64
    seen = []
    if fault == "foreign-base":
        args.base_digest = "0" * 64
    if fault == "wrong-authority":
        authority_file = inputs / "gluetun-provider-authority-amd64.json"
        authority = json.loads(authority_file.read_bytes())
        save(authority_file, {**authority, "dnsEndpoint": "1.1.1.1:53"})
    if fault == "existing-private-evidence":
        private_report.parent.mkdir()
        private_report.write_text("existing receipt", encoding="utf-8")
    monkeypatch.setattr(nas, "_checked_checkout", lambda checkout, *_args, **_kw: checkout)
    monkeypatch.setattr(nas, "_checked_archive", lambda *_: archive)
    monkeypatch.setattr(nas, "_mirror", lambda *_: mirror)

    @contextmanager
    def registry():
        yield "127.0.0.1:32779"
        assert not proof.exists()
        if fault == "registry-cleanup":
            raise RuntimeError("registry teardown failed")

    def run(command, **options):
        assert options["check"] and options.get("timeout") is None
        seen.append(command)
        values = dict(zip(command[3::2], command[4::2], strict=True))
        assert values["--archive"] == str(archive)
        assert values["--image"] == mirror
        assert values["--compose-dns"] == "9.9.9.9:53"
        assert Path(values["--report"]) == private_report
        with ZipFile(bundle) as zipped:
            assert Path(values["--compose"]).read_bytes() == zipped.read("compose.gluetun.example.yaml")
        assert Path(options["stdout"].name) == private_report.with_suffix(".log")
        assert options["env"]["EMULEBB_WEBUI_BIND"] == "127.0.0.1"
        result = json.loads(args.provider_proof.read_bytes())
        if fault == "private-field":
            result["privatePath"] = "private"
        save(Path(values["--public-proof"]), result)

    monkeypatch.setattr(nas, "_registry", registry)
    monkeypatch.setattr(nas.subprocess, "run", run)
    options = (inputs, archives, tmp_path / "harness", "amd64", proof, tmp_path / "private-vpn", private_report, args)
    if fault:
        with pytest.raises(RuntimeError):
            nas.provider(*options)
        assert not proof.exists()
        assert bool(seen) == (fault in {"private-field", "registry-cleanup"})
        if fault == "existing-private-evidence":
            assert private_report.read_text(encoding="utf-8") == "existing receipt"
    else:
        nas.provider(*options)
        assert len(seen) == 1
        assert proof.read_bytes() == args.provider_proof.read_bytes()
