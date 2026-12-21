"""Qualify digest-pinned direct or NAS Compose from an exact same-run OCI archive."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import http.client
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
from uuid import uuid4
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
from zlib import error as ZlibError

from .release import _emulebb_rust_artifact_origin, _sha256
from .release_candidate import (
    CandidateContext, DIGEST, HASH, OPTIONAL_DISTRIBUTION_CHECKS, OPTIONAL_DISTRIBUTION_SCHEMA,
    _base_distribution_context, _checked_checkout, _fields, _hosted, _object, _positive, _read, _record,
    _records, _regular_artifact, _same,
)
from .rust_distribution import prepare_nas_template, prepare_release_distribution
from .rust_images import image_prefix


ARCHITECTURES = ("amd64", "arm64")
PUBLIC_REPOSITORY = "ghcr.io/emulebb/emulebb-rust"
MIRROR_REPOSITORY = "emulebb/emulebb-rust"
REGISTRY_IMAGE = "docker.io/library/registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e"
NAMESPACE = "emulebb-rust-qualified-distro-nas"
TEMPLATES = ("compose.yaml", "compose.read-only-share.yaml")
DEBIAN_TEMPLATES = {"compose": "compose.example.yaml", "gluetun": "compose.gluetun.example.yaml"}
BUNDLE_SUFFIXES = {"nas": "nas-compose", "compose": "compose", "gluetun": "gluetun-compose"}
GLUETUN_IMAGE = "qmcgaw/gluetun:v3.41.3@sha256:fa19cc76b2af13d57a8d3dc3066f2ada061b1c761b8aecf989b3877c0486e027"
GLUETUN_CONTROLLED_PROOF = "emulebb.rust.gluetun-controlled-smoke/2"
GLUETUN_CONTROLLED_MATRIX = "emulebb.rust.gluetun-controlled-matrix/1"
GLUETUN_GUARD_MODES = ("off", "block")
GLUETUN_BOUND_FIELDS = (
    "status", "releaseVersion", "bundleSha256", "composeSha256", "image", "imageManifestDigest",
    "imageConfigDigest", "platform", "runtimeExecution", "runtimeImage", "cleanup",
)
GLUETUN_PROVIDER_AUTHORITY = "emulebb.rust.gluetun-provider-authority/1"
GLUETUN_PROVIDER_PROOF = "emulebb.rust.gluetun-provider-smoke/2"
GLUETUN_PROVIDER_CHECKS = (
    "authenticatedRestAndWebui", "freshProfileDns", "routedTraffic",
    "tunnelIsolation", "tunnelRecovery", "cleanTeardown",
    "sameDaemon", "tunnelInterfaceRecreated", "authenticatedRestContinuous",
    "ed2kHighId", "kadOpen", "tcpNatPmp", "udpNatPmp",
)


def _oci_members(version: str, variant: str = "alpine") -> tuple[str, str, str]:
    prefix = image_prefix(version, variant)
    return (f"{prefix}-multiarch.oci.digest", f"{prefix}-multiarch.oci.tar.manifest.json",
            f"{prefix}-image-security.json")


def _identity(core: Path, context: CandidateContext, variant: str = "alpine") -> dict:
    """Recover the exact OCI identity from records the core assembler verifies."""
    digest_file, metadata_file, security_file = _oci_members(context.version, variant)
    index_digest = _regular_artifact(core, digest_file).read_text(encoding="ascii").removesuffix("\n")
    metadata = _read(_regular_artifact(core, metadata_file))
    security = _read(_regular_artifact(core, security_file))
    archive = metadata_file.removesuffix(".manifest.json")
    archive_digest = metadata.get("archiveSha256")
    if (DIGEST.fullmatch(index_digest) is None or not isinstance(archive_digest, str)
            or HASH.fullmatch(archive_digest) is None):
        raise RuntimeError(f"Compose requires the admitted {variant} archive and OCI index identities")
    exact = {"archive": archive, "archiveSha256": archive_digest, "ociManifestDigest": index_digest,
             "variant": variant, "version": context.version, "sourceSha": context.source["emulebbRust"]}
    _hosted(metadata, context, metadata_file)
    _hosted(security, context, security_file)
    _fields(metadata, {"schema": "emulebb.rust.image/2", "sourceDirty": False, **exact}, metadata_file)
    _fields(security, {"schema": "emulebb.rust.image-security-set/1", "status": "passed", **exact}, security_file)
    proofs = security.get("nativeEvidence")
    if not isinstance(proofs, list) or len(proofs) != len(ARCHITECTURES):
        raise RuntimeError(f"Compose requires both admitted native {variant} image identities")
    platforms = {}
    for entry in proofs:
        proof = _object(entry, security_file)
        platform = proof.get("platform")
        if not isinstance(platform, str) or platform not in {f"linux/{arch}" for arch in ARCHITECTURES} or platform in platforms:
            raise RuntimeError("NAS requires one image identity per native Linux CPU")
        parts = {name: proof.get(name) for name in ("manifestDigest", "configDigest")}
        if any(not isinstance(value, str) or DIGEST.fullmatch(value) is None for value in parts.values()):
            raise RuntimeError("NAS requires both child manifest and config digests")
        platforms[platform] = parts
    return {"archive": archive, "archiveSha256": archive_digest,
            "ociManifestDigest": index_digest, "platforms": platforms}


def _base_inputs(core: Path, args: argparse.Namespace, variant: str = "alpine", *,
                 workflow: dict | None = None) -> tuple[CandidateContext, dict]:
    if workflow is None:
        origin = _emulebb_rust_artifact_origin()
        if origin["origin"] != "github-actions":
            raise RuntimeError("NAS candidate staging requires its hosted release run")
        workflow = origin["workflow"]
    context, data = _base_distribution_context(
        core, args.version, args.source, args.base_digest, workflow, channel=getattr(args, "channel", "nightly"),
    )
    if context.workflow["repository"] != "emulebb/emulebb-rust":
        raise RuntimeError("NAS candidates require the trusted Rust release repository")
    if context.source["emulebbBuildTests"] != args.harness_sha:
        raise RuntimeError("NAS Harness differs from the base candidate authority")
    artifacts = data.get("artifacts")
    if not isinstance(artifacts, list):
        raise RuntimeError("Base candidate artifact inventory is missing")
    for name in _oci_members(args.version, variant):
        current = _record(_regular_artifact(core, name))
        matches = [item for item in artifacts if isinstance(item, dict) and item.get("name") == name]
        _same(matches, [current], name)
    identity = _identity(core, context, variant)
    _same(_object(data.get("images"), "Base candidate images").get(variant), identity, f"Base {variant} OCI")
    return context, identity


def _compose_zip(path: Path, version: str, image: str, lane: str = "nas") -> dict[str, bytes]:
    """Reject any ZIP that changes the public digest or the native Compose topology."""
    expected = {DEBIAN_TEMPLATES[lane], ".env", "SETUP.md"} if lane in DEBIAN_TEMPLATES else {*TEMPLATES, "README.md"}
    try:
        with ZipFile(path) as bundle:
            entries = bundle.infolist()
            if len(entries) != len(expected) or {entry.filename for entry in entries} != expected:
                raise RuntimeError("ZIP contains an unexpected Compose inventory")
            if any(entry.is_dir() or (entry.external_attr >> 16) & 0o170000 == 0o120000
                   or entry.flag_bits & 1 or entry.compress_type not in {ZIP_STORED, ZIP_DEFLATED}
                   or not 0 < entry.file_size <= 32 * 1024 for entry in entries):
                raise RuntimeError("ZIP requires bounded regular Compose documents")
            documents = {name: bundle.read(name) for name in expected}
    except (OSError, BadZipFile, ZlibError) as error:
        raise RuntimeError("Cannot read the qualified Compose ZIP") from error
    if lane in DEBIAN_TEMPLATES:
        if documents[".env"] != f"EMULEBB_IMAGE={image}\n".encode("ascii"):
            raise RuntimeError("Compose ZIP changed the admitted Debian image")
        return documents
    with tempfile.TemporaryDirectory(prefix="nas-template-") as scratch:
        canonical = prepare_nas_template(Path(scratch), version, image)
        for name in TEMPLATES:
            if documents[name] != (canonical / name).read_bytes():
                raise RuntimeError(f"NAS ZIP changed the public template: {name}")
    return {name: documents[name] for name in TEMPLATES}


def _verify_native(root: Path, context: CandidateContext, arch: str, identity: dict, bundle: Path,
                   templates: dict[str, bytes], base_digest: str, lane: str = "nas") -> None:
    name = f"{context.stem}-distribution-{lane}-{arch}-smoke.json"
    receipt = _read(_regular_artifact(root, name))
    _hosted(receipt, context, name)
    source = context.source["emulebbRust"]
    platform = f"linux/{arch}"
    index = identity["ociManifestDigest"]
    exact = identity["platforms"][platform]
    image = f"{PUBLIC_REPOSITORY}@{index}"
    _fields(receipt, {
        "status": "passed", "releaseVersion": context.version,
        "sourceSha": source, "harnessSha": context.source["emulebbBuildTests"],
        "baseCandidateManifestSha256": base_digest, "bundleSha256": _sha256(bundle),
        "archiveSha256": identity["archiveSha256"], "ociManifestDigest": index,
        "image": image, "imageManifestDigest": exact["manifestDigest"], "imageConfigDigest": exact["configDigest"],
        "platform": platform, "runtimeExecution": "native",
        "registryCleanup": "passed", "composeSha256": {part: hashlib.sha256(data).hexdigest()
                                                      for part, data in templates.items()},
        "cleanup": "passed",
    }, name)
    runtime = receipt.get("runtimeImage")
    mirror = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})/emulebb/emulebb-rust@"
                          + re.escape(index), runtime) if isinstance(runtime, str) else None
    if mirror is None or int(mirror[1]) > 65535:
        raise RuntimeError(f"{name} requires the exact OCI index at an isolated loopback registry")
    if lane == "gluetun":
        _verify_gluetun_guard_modes(receipt, context, arch, name)
        return
    _fields(receipt, {
        "schema": f"emulebb.rust.{'plain' if lane == 'compose' else 'nas'}-compose-smoke/1",
        "registryOverride": "loopback-image-only", "readOnlyShare": "passed", "persistentProfileAndData": True,
        "gracefulShutdown": True, "mountOwnership": {"PUID": "1234", "PGID": "1235"},
    }, name)
    if lane == "compose":
        _fields(receipt, {"persistentNamedVolumes": True}, name)
    transfer = _object(receipt.get("transferResume"), name)
    _fields(transfer, {
        "checkpointAfterRestart": True, "checkpointAfterReplacement": True, "exactDeliveryVerified": True,
    }, name)
    partial = _positive(transfer.get("verifiedPartialBytes"), name)
    total = _positive(transfer.get("sizeBytes"), name)
    if (partial >= total or not isinstance(transfer.get("sha256"), str)
            or HASH.fullmatch(transfer["sha256"]) is None):
        raise RuntimeError(f"{name} requires an identified payload and a partial transfer checkpoint")
    runtime_identity = {"appVersion": context.version, "appBuild": "release", "appSourceRevision": source,
                        "appPlatform": "x64" if arch == "amd64" else "arm64", "authenticatedStatus": 200}
    if context.channel == "stable":
        runtime_identity["appChannel"] = context.channel
        _fields(_object(receipt.get("seeder"), name), runtime_identity, f"{name} seeder runtime identity")
    phases = [_object(receipt.get(phase), name) for phase in ("started", "restarted", "replaced")]
    for phase in phases:
        _fields(phase, {
            **runtime_identity, "unauthenticatedStatus": 401, "webui": True,
            "tcpEd2kHelloAnswer": True, "udpKadPong": True,
        }, name)
        if (not isinstance(phase.get("containerId"), str) or HASH.fullmatch(phase["containerId"]) is None
                or not isinstance(phase.get("startedAt"), str) or not phase["startedAt"]):
            raise RuntimeError(f"{name} requires the owned Compose container transitions")
    started, restarted, replaced = phases
    if (started["containerId"] != restarted["containerId"] or started["startedAt"] == restarted["startedAt"]
            or started["containerId"] == replaced["containerId"]):
        raise RuntimeError(f"{name} requires both restart and replacement")


def _verify_gluetun_guard_modes(receipt: dict, context: CandidateContext, arch: str, name: str) -> None:
    _fields(receipt, {"schema": GLUETUN_CONTROLLED_MATRIX, "gluetunImage": GLUETUN_IMAGE}, name)
    modes = _object(receipt.get("guardModes"), name)
    if set(modes) != set(GLUETUN_GUARD_MODES):
        raise RuntimeError(f"{name} requires separate VPN Guard off and block receipts")
    for mode in GLUETUN_GUARD_MODES:
        label = f"{name} (VPN Guard {mode})"
        proof = _object(modes[mode], label)
        if "preloadedHelpers" in proof:
            raise RuntimeError(f"{label} requires hosted helper-image qualification")
        _fields(proof, {key: receipt[key] for key in GLUETUN_BOUND_FIELDS}, label)
        _fields(proof, {
            "schema": GLUETUN_CONTROLLED_PROOF, "gluetunImage": GLUETUN_IMAGE,
            "vpnGuardMode": mode, "compatibilityOnly": False, "freshProfileSettings": True,
            "appVersion": context.version, "appSourceRevision": context.source["emulebbRust"],
            "appBuild": "release", "appPlatform": "x64" if arch == "amd64" else "arm64",
            "authenticatedStatus": 200, "webui": True, "serviceHealthGate": True,
            "tunnelTraffic": True, "tunnelIsolation": True, "tunnelRecovery": True,
            "manualDisconnectPreserved": True, "kadColdRestoreFromSqlite": True,
            "kadClearedContactsPreserved": True,
        }, label)
        if context.channel == "stable":
            _fields(proof, {"appChannel": context.channel}, f"{label} runtime channel")
            for phase in ("coldRestartApp", "clearedRestartApp"):
                _fields(_object(proof.get(phase), phase), {
                    "appVersion": context.version, "appChannel": context.channel,
                    "appSourceRevision": context.source["emulebbRust"], "appBuild": "release",
                    "appPlatform": "x64" if arch == "amd64" else "arm64", "authenticatedStatus": 200,
                }, f"{label} {phase} runtime identity")
        resets = proof.get("tunnelResets")
        if not isinstance(resets, list) or len(resets) != 2:
            raise RuntimeError(f"{label} requires two controlled tunnel resets")
        previous = None
        for number, entry in enumerate(resets, 1):
            reset_label = f"{label}, reset {number}"
            reset = _object(entry, reset_label)
            before = _positive(reset.get("beforeIfindex"), reset_label)
            after = _positive(reset.get("afterIfindex"), reset_label)
            try:
                before_ip = IPv4Address(str(reset.get("beforeIpv4")))
                after_ip = IPv4Address(str(reset.get("afterIpv4")))
            except ValueError as exc:
                raise RuntimeError(f"{reset_label} requires both tunnel IPv4 addresses") from exc
            if before == after or (previous is not None and previous[0] != before):
                raise RuntimeError(f"{reset_label} requires a new, consecutive tunnel interface index")
            if before_ip == after_ip or (previous is not None and previous[1] != before_ip):
                raise RuntimeError(f"{reset_label} requires a new, consecutive tunnel IPv4 address")
            _fields(reset, {
                "ipv4Changed": True, "authenticatedRestContinuous": True, "sameDaemon": True,
                "ed2kHighId": True, "kadExchange": True, "tcpNatPmp": True, "udpNatPmp": True,
                "offTunnelPeerDnsPackets": 0,
            }, reset_label)
            previous = (after, after_ip)


def _provider_authority(context: CandidateContext, identity: dict, bundle: Path, templates: dict[str, bytes],
                        base_digest: str, platform: str) -> dict:
    return {
        "schema": GLUETUN_PROVIDER_AUTHORITY, "provider": "hide.me", "transport": "openvpn",
        "releaseVersion": context.version, "sourceSha": context.source["emulebbRust"], "platform": platform,
        "baseCandidateManifestSha256": base_digest, "bundleSha256": _sha256(bundle),
        "archiveSha256": identity["archiveSha256"],
        "composeSha256": hashlib.sha256(templates[DEBIAN_TEMPLATES["gluetun"]]).hexdigest(),
        "image": f"{PUBLIC_REPOSITORY}@{identity['ociManifestDigest']}",
        "imageConfigDigest": identity["platforms"][platform]["configDigest"],
        "gluetunImage": GLUETUN_IMAGE, "dnsEndpoint": "9.9.9.9:53",
    }


def _verify_provider(path: Path, context: CandidateContext, identity: dict, bundle: Path,
                     templates: dict[str, bytes], base_digest: str) -> None:
    report = _read(_regular_artifact(path.parent, path.name))
    platform = report.get("platform")
    if not isinstance(platform, str) or platform not in identity["platforms"]:
        raise RuntimeError("Gluetun provider receipt requires a qualified Debian CPU and OCI config")
    expected = _provider_authority(context, identity, bundle, templates, base_digest, platform)
    expected.update(schema=GLUETUN_PROVIDER_PROOF, status="passed", offTunnelPacketCount=0,
                    checks=dict.fromkeys(GLUETUN_PROVIDER_CHECKS, True))
    # Exact allowlist equality keeps private paths, endpoints, packet data and logs out of release assets.
    _same(report, expected, "Sanitized Gluetun provider receipt")


def verify_nas_distribution(root: Path, core: Path, context: CandidateContext, *,
                            base_manifest_sha256: str | None = None, lane: str = "nas") -> None:
    """Verify public Compose bytes and their exact native lifecycle and mirror receipts."""
    envelope = _read(_regular_artifact(root, f"{context.stem}-distribution-{lane}.json"))
    base_digest = envelope.get("baseCandidateManifestSha256")
    if (context.channel not in {"nightly", "stable"} or not isinstance(base_digest, str) or HASH.fullmatch(base_digest) is None
            or base_manifest_sha256 is not None and base_digest != base_manifest_sha256):
        raise RuntimeError("Compose distribution has no matching base candidate digest")
    identity = _identity(core, context, "debian" if lane in DEBIAN_TEMPLATES else "alpine")
    bundle = _regular_artifact(root, f"{context.stem}-{BUNDLE_SUFFIXES[lane]}.zip")
    image = f"{PUBLIC_REPOSITORY}@{identity['ociManifestDigest']}"
    templates = _compose_zip(bundle, context.version, image, lane)
    for arch in ARCHITECTURES:
        _verify_native(root, context, arch, identity, bundle, templates, base_digest, lane)
    if lane == "gluetun":
        _verify_provider(root / f"{context.stem}-distribution-gluetun-provider-smoke.json",
                         context, identity, bundle, templates, base_digest)


def stage(base: Path, destination: Path, args: argparse.Namespace, lane: str = "nas") -> None:
    """Copy only exact base identity files and the public bundle into the job inputs."""
    variant = "debian" if lane in DEBIAN_TEMPLATES else "alpine"
    context, identity = _base_inputs(base, args, variant)
    destination.mkdir()
    core = destination / "core"
    core.mkdir()
    for name in (*_oci_members(args.version, variant), f"{context.stem}-candidate-manifest.json"):
        shutil.copyfile(_regular_artifact(base, name), core / name)
    with tempfile.TemporaryDirectory(prefix="nas-package-", dir=destination.parent) as scratch:
        package = prepare_release_distribution(
            Path(scratch), base, args.base_digest, lane, None,
            rust_repo=args.rust_repo if lane in DEBIAN_TEMPLATES else None,
        )
        name = f"{context.stem}-{BUNDLE_SUFFIXES[lane]}.zip"
        shutil.copyfile(_regular_artifact(package, name), destination / name)
    if lane == "gluetun":
        bundle = destination / name
        image = f"{PUBLIC_REPOSITORY}@{identity['ociManifestDigest']}"
        templates = _compose_zip(bundle, context.version, image, lane)
        for arch in ARCHITECTURES:
            data = _provider_authority(context, identity, bundle, templates, args.base_digest, f"linux/{arch}")
            (destination / f"gluetun-provider-authority-{arch}.json").write_text(
                json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _command(*arguments: str, timeout: int | None = 120) -> str:
    return subprocess.check_output(arguments, timeout=timeout, text=True).strip()


@contextmanager
def _registry(*, preloaded_arm64: bool = False):
    """Expose a disposable Distribution registry only on an ephemeral IPv4 loopback port."""
    name = "emulebb-nas-registry-" + uuid4().hex
    options = ("--pull", "never", "--platform", "linux/arm64") if preloaded_arm64 else ()
    # WHY: Docker may pull the pinned registry before the readiness check can start.
    container = _command("docker", "run", *options, "--detach", "--rm", "--name", name, "--publish",
                         "127.0.0.1::5000", REGISTRY_IMAGE, timeout=180 if preloaded_arm64 else None)
    try:
        address = _command("docker", "port", container, "5000/tcp")
        match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", address)
        if match is None:
            raise RuntimeError("NAS mirror registry was not bound to an isolated loopback port")
        deadline = time.monotonic() + 15
        while True:
            connection = http.client.HTTPConnection("127.0.0.1", int(match[1]), timeout=2)
            try:
                connection.request("GET", "/v2/")
                if connection.getresponse().status == 200:
                    break
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            if time.monotonic() >= deadline:
                raise RuntimeError("NAS loopback registry did not become ready")
            time.sleep(0.3)
        yield address
    finally:
        _command("docker", "container", "rm", "--force", "--volumes", container)


def _checked_archive(inputs: Path, archives: Path, harness: Path, identity: dict) -> Path:
    archive = _regular_artifact(archives, identity["archive"])
    if _sha256(archive) != identity["archiveSha256"]:
        raise RuntimeError("Same-run OCI archive differs from the base candidate")
    manifest = archive.name + ".manifest.json"
    _same(_record(_regular_artifact(archives, manifest)), _record(_regular_artifact(inputs / "core", manifest)),
          "Same-run OCI archive manifest")
    identities = runpy.run_path(str(harness / "scripts/smoke-rust-container.py"))["oci_platform_identities"]
    _same(identities(archive), identity["platforms"], "OCI archive platform identities")
    return archive


def _mirror(address: str, archive: Path, index: str, *, executable: str = "regctl") -> str:
    target = f"{address}/{MIRROR_REPOSITORY}"
    client = (executable, "--host", f"reg={address},tls=disabled", "image")
    _command(*client, "import", f"{target}:admitted", str(archive), timeout=None)
    _same(_command(*client, "digest", f"{target}:admitted"), index, "Mirrored OCI index")
    return f"{target}@{index}"


def provider(inputs: Path, archives: Path, harness: Path, arch: str, proof: Path,
             private_root: Path, private_report: Path, args: argparse.Namespace) -> None:
    """Run the private provider check against independently selected hosted input bytes."""
    core = inputs / "core"
    manifest = _regular_artifact(core, f"emulebb-rust-v{args.version}-candidate-manifest.json")
    _same(_sha256(manifest), args.base_digest, "Independently selected base candidate")
    workflow = _object(_read(manifest).get("workflow"), "Base candidate workflow")
    context, identity = _base_inputs(core, args, "debian", workflow=workflow)
    harness = _checked_checkout(harness, args.harness_sha, label="Gluetun provider Harness")
    archive = _checked_archive(inputs, archives, harness, identity)
    bundle = _regular_artifact(inputs, f"{context.stem}-gluetun-compose.zip")
    index = identity["ociManifestDigest"]
    templates = _compose_zip(bundle, context.version, f"{PUBLIC_REPOSITORY}@{index}", "gluetun")
    authority = _regular_artifact(inputs, f"gluetun-provider-authority-{arch}.json")
    expected = _provider_authority(context, identity, bundle, templates, args.base_digest, f"linux/{arch}")
    _same(_read(authority), expected, "Staged Gluetun provider authority")
    for target in (proof, private_report, private_report.with_suffix(".log"),
                   private_report.with_suffix(".off-tunnel.pcap")):
        if target.exists() or target.is_symlink():
            raise RuntimeError("Gluetun provider proof and private evidence require fresh output paths")
    private_report = private_report.resolve()
    proof = proof.resolve()
    private_log = private_report.with_suffix(".log")
    if proof in {private_report, private_log, private_report.with_suffix(".off-tunnel.pcap")}:
        raise ValueError("The public Gluetun receipt must be separate from private evidence")
    proof.parent.mkdir(parents=True, exist_ok=True)
    private_report.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="gluetun-provider-", dir=private_report.parent) as directory:
        scratch = Path(directory)
        template = scratch / DEBIAN_TEMPLATES["gluetun"]
        template.write_bytes(templates[template.name])
        staged_proof = scratch / "provider.json"
        with private_log.open("xb") as log, _registry() as address:
            image = _mirror(address, archive, index)
            subprocess.run([
                sys.executable, "-B", str(harness / "scripts/smoke-rust-gluetun.py"),
                "--archive", str(archive), "--compose", str(template), "--private-root", str(private_root.resolve()),
                "--report", str(private_report), "--image", image, "--expected-gluetun-image", expected["gluetunImage"],
                "--compose-dns", expected["dnsEndpoint"], "--release-proof-authority", str(authority),
                "--public-proof", str(staged_proof),
            ], stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "EMULEBB_WEBUI_BIND": "127.0.0.1"},
                check=True)
        _verify_provider(staged_proof, context, identity, bundle, templates, args.base_digest)
        with proof.open("xb") as target:
            target.write(staged_proof.read_bytes())


def native(inputs: Path, archives: Path, harness: Path, arch: str, report: Path,
           args: argparse.Namespace, lane: str = "nas") -> None:
    """Import the exact admitted archive and run the persisted native Compose lifecycle."""
    variant = "debian" if lane in DEBIAN_TEMPLATES else "alpine"
    context, identity = _base_inputs(inputs / "core", args, variant)
    harness = _checked_checkout(harness, args.harness_sha, label="NAS lifecycle Harness")
    platform = f"linux/{arch}"
    archive = _checked_archive(inputs, archives, harness, identity)
    script = harness / "scripts/smoke-rust-container.py"
    index = identity["ociManifestDigest"]
    public = f"{PUBLIC_REPOSITORY}@{index}"
    bundle = _regular_artifact(inputs, f"{context.stem}-{BUNDLE_SUFFIXES[lane]}.zip")
    templates = _compose_zip(bundle, context.version, public, lane)
    with tempfile.TemporaryDirectory(prefix="nas-mirror-", dir=report.parent) as scratch:
        root = Path(scratch)
        for name, data in templates.items():
            (root / name).write_bytes(data)
        with _registry() as address:
            target = _mirror(address, archive, index)
            if lane == "gluetun":
                script = harness / "scripts/smoke-rust-gluetun-controlled.py"
                options = [
                    "--bundle", str(bundle), "--test-image", target,
                    "--expected-source-sha", args.source,
                ]
            elif lane == "compose":
                options = [
                    "--plain-compose", str(bundle), "--plain-test-image", target,
                    "--plain-expected-source-sha", args.source,
                ]
            else:
                options = [
                    "--nas-compose", str(root / TEMPLATES[0]), "--nas-share", str(root / TEMPLATES[1]),
                    "--nas-test-image", target, "--nas-expected-source-sha", args.source,
                ]
            if context.channel == "stable":
                options.extend(["--expected-channel", context.channel])
            command = [
                sys.executable, "-B", str(script), *options, "--image", public,
                "--platform", platform, "--release-version", args.version,
                "--scratch-root", str(root),
            ]
            if lane == "gluetun":
                modes = {}
                for mode in GLUETUN_GUARD_MODES:
                    mode_report = root / f"vpn-guard-{mode}.json"
                    # Each invocation provisions its own Compose project and profile.
                    try:
                        subprocess.run([*command, "--vpn-guard-mode", mode, "--report-path", str(mode_report)],
                                       check=True)
                    except subprocess.CalledProcessError:
                        if mode_report.is_file():
                            modes[mode] = _read(mode_report)
                        report.write_text(json.dumps({"status": "failed", "guardModes": modes}, indent=2) + "\n",
                                          encoding="utf-8")
                        raise
                    modes[mode] = _read(mode_report)
                raw = {key: modes["off"].get(key) for key in GLUETUN_BOUND_FIELDS}
                raw.update({"schema": GLUETUN_CONTROLLED_MATRIX, "gluetunImage": GLUETUN_IMAGE, "guardModes": modes})
            else:
                subprocess.run([*command, "--report-path", str(report)], check=True)
                raw = _read(report)
    raw.update({
        "origin": "github-actions", "workflow": context.workflow, "sourceSha": args.source,
        "harnessSha": args.harness_sha, "baseCandidateManifestSha256": args.base_digest,
        "bundleSha256": _sha256(bundle), "archiveSha256": identity["archiveSha256"],
        "ociManifestDigest": index, "registryCleanup": "passed",
    })
    report.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _verify_native(report.parent, context, arch, identity, bundle, templates, args.base_digest, lane)


def seal(inputs: Path, reports: Path, destination: Path, args: argparse.Namespace, lane: str = "nas") -> None:
    """Retain the ZIP and both exact native receipts in one public admission envelope."""
    provider = getattr(args, "provider_proof", None)
    if lane == "gluetun" and provider is None:
        raise RuntimeError("Gluetun sealing requires a separately admitted same-daemon provider recovery receipt")
    variant = "debian" if lane in DEBIAN_TEMPLATES else "alpine"
    context, identity = _base_inputs(inputs / "core", args, variant)
    bundle = f"{context.stem}-{BUNDLE_SUFFIXES[lane]}.zip"
    if lane == "gluetun":
        image = f"{PUBLIC_REPOSITORY}@{identity['ociManifestDigest']}"
        path = _regular_artifact(inputs, bundle)
        templates = _compose_zip(path, context.version, image, lane)
        _verify_provider(provider, context, identity, path, templates, args.base_digest)
    destination.mkdir(parents=True)
    shutil.copyfile(_regular_artifact(inputs, bundle), destination / bundle)
    names = {bundle}
    for arch in ARCHITECTURES:
        name = f"{context.stem}-distribution-{lane}-{arch}-smoke.json"
        shutil.copyfile(_regular_artifact(reports / f"emulebb-rust-{lane}-native-{arch}", name), destination / name)
        names.add(name)
    if lane == "gluetun":
        name = f"{context.stem}-distribution-gluetun-provider-smoke.json"
        shutil.copyfile(_regular_artifact(provider.parent, provider.name), destination / name)
        names.add(name)
    envelope = {
        "schema": OPTIONAL_DISTRIBUTION_SCHEMA, "lane": lane, "version": context.version,
        "sourceSha": args.source, "harnessSha": args.harness_sha, "origin": "github-actions",
        "workflow": context.workflow, "baseCandidateManifestSha256": args.base_digest,
        "artifacts": _records(destination, names),
        "platforms": {arch: {
            "status": "passed", "runtimeExecution": "native", "inputDigest": identity["ociManifestDigest"],
            "assetSha256": _sha256(destination / bundle), "checks": list(OPTIONAL_DISTRIBUTION_CHECKS[lane]),
        } for arch in ARCHITECTURES},
    }
    (destination / f"{context.stem}-distribution-{lane}.json").write_text(
        json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    verify_nas_distribution(destination, inputs / "core", context, base_manifest_sha256=args.base_digest, lane=lane)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("stage", "native", "provider", "seal"))
    parser.add_argument("--lane", choices=tuple(BUNDLE_SUFFIXES), default="nas")
    parser.add_argument("--rust-repo", type=Path)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--archives", type=Path)
    parser.add_argument("--reports", type=Path)
    parser.add_argument("--provider-proof", type=Path,
                        help="Trusted sanitized real-provider receipt required to seal Gluetun.")
    parser.add_argument("--private-root", type=Path, help="Private OpenVPN fixture for provider mode.")
    parser.add_argument("--private-report", type=Path, help="Private report and log location for provider mode.")
    parser.add_argument("--harness", type=Path)
    parser.add_argument("--arch", choices=ARCHITECTURES)
    parser.add_argument("--version", default=os.environ.get("RELEASE_VERSION"), required="RELEASE_VERSION" not in os.environ)
    parser.add_argument("--channel", choices=("nightly", "stable"), default=os.environ.get("RELEASE_CHANNEL", "nightly"))
    parser.add_argument("--source", default=os.environ.get("BASE_SOURCE"), required="BASE_SOURCE" not in os.environ)
    parser.add_argument("--base-digest", default=os.environ.get("BASE_MANIFEST_SHA"),
                        required="BASE_MANIFEST_SHA" not in os.environ)
    parser.add_argument("--harness-sha", default=os.environ.get("HARNESS_REF"), required="HARNESS_REF" not in os.environ)
    args = parser.parse_args()
    if args.mode == "stage":
        stage(args.inputs, args.output, args, args.lane)
    elif args.mode == "native":
        if not (args.archives and args.harness and args.arch):
            parser.error("Native NAS qualification requires --archives, --harness, and --arch")
        native(args.inputs, args.archives, args.harness, args.arch, args.output, args, args.lane)
    elif args.mode == "provider":
        if args.lane != "gluetun" or not all((args.archives, args.harness, args.arch,
                                              args.private_root, args.private_report)):
            parser.error("Provider mode requires Gluetun, --archives, --harness, --arch, --private-root and --private-report")
        provider(args.inputs, args.archives, args.harness, args.arch, args.output,
                 args.private_root, args.private_report, args)
    else:
        if not args.reports:
            parser.error("NAS sealing requires --reports")
        seal(args.inputs, args.reports, args.output / f"emulebb-rust-qualified-distro-{args.lane}", args, args.lane)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
