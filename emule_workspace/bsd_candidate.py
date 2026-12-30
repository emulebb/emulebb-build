"""Read back exact BSD native packages and their same-run guest evidence."""

import argparse
import json
from pathlib import Path
import re
import shutil
import tarfile
from tempfile import TemporaryDirectory

from .image_security import _material_commits
from .portable_upgrade_candidate import verify_profile_upgrade
from .release_candidate import CandidateContext, _fields, _hosted, _inventory, _object, _positive, _read, _record, _regular_artifact, _same, _sha256
from .release_support import HASH, _emulebb_rust_artifact_origin, _safe_path, _write_sha256sums


# FreeBSD records kernel names, OpenBSD records uname -m, and NetBSD records its input CPU lane.
_LANES = {
    "freebsd-x64": ("15.1", "amd64", "x86_64-unknown-freebsd", "pkg"),
    "freebsd-arm64": ("15.1", "aarch64", "aarch64-unknown-freebsd", "pkg"),
    "openbsd-x64": ("8.0", "amd64", "x86_64-unknown-openbsd", "tgz"),
    "openbsd-arm64": ("8.0", "arm64", "aarch64-unknown-openbsd", "tgz"),
    "netbsd-x64": ("11.1", "x64", "x86_64-unknown-netbsd", "tgz"),
    "netbsd-arm64": ("11.1", "arm64", "aarch64-unknown-netbsd", "tgz"),
    "dragonfly-x64": ("6.4.2", "x86_64", "x86_64-unknown-dragonfly", "pkg"),
}
_BOOT_SCHEMAS = {
    "openbsd": ("emulebb.openbsd.installed-first-boot/1", "baseDiskSha256"),
    "netbsd": ("emulebb.netbsd.bootable-image/1", "imageSha256"),
    "dragonfly": ("emulebb.dragonfly.installer-boot/1", "installerSha256"),
}
_SHARED_SCHEMA147_BASELINE = ("1279550349faca5fbad70d7273a91a7de556f700", "0.1.0-beta.2.nightly.20261213.g12795503")
_UPGRADE_BASELINES = {
    "openbsd-x64": _SHARED_SCHEMA147_BASELINE,
    "netbsd-x64": _SHARED_SCHEMA147_BASELINE,
    "dragonfly-x64": _SHARED_SCHEMA147_BASELINE,
}


def native_bsd_deferred(version: str) -> dict[str, str]:
    """Record explicit version-specific native BSD release exceptions."""
    if version == "0.1.0":
        return {"openbsd-arm64": "native-build-hosted-runtime-limit"}
    return {}


def native_bsd_release_lanes(version: str) -> dict[str, tuple[str, str, str, str]]:
    """Select the exact native BSD proof inventory for a numbered release."""
    deferred = native_bsd_deferred(version)
    return {lane: platform for lane, platform in _LANES.items() if lane not in deferred}


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or HASH.fullmatch(value) is None:
        raise RuntimeError(f"BSD evidence requires an exact SHA-256 for {label}")
    return value


def _check_profile_target(lane: str, observed: object, context: CandidateContext) -> int:
    label = f"{lane} profile target"
    expected = _positive(context.profile_target_schema, label)
    _same(observed, expected, label)
    return expected


def _verify_native_upgrade(witness: dict, lane: str, context: CandidateContext) -> int:
    earlier = _object(witness.get("baseline"), lane)
    if lane == "freebsd-x64":
        source = "808e0c0191e73ca32bcb9abedbdd37c747152968"
        version = "0.1.0-beta.2.nightly.20261210.g808e0c01"
    else:
        source, version = _UPGRADE_BASELINES[lane]
    target = verify_profile_upgrade(
        witness, lane, baseline_source=source, baseline_version=version,
        baseline_digest=_digest(earlier.get("assetSha256"), "earlier native BSD package"),
    )
    return _check_profile_target(lane, target, context)


def _freebsd_guest(root: Path, lane: str, context: CandidateContext, manifest: dict, cpu: str) -> dict:
    replay = root / "replay"
    guest_path = _regular_artifact(replay, "guest-packaging.json")
    digest = _digest(manifest.get("guestPackagingReceiptSha256"), "guest packaging receipt")
    package = _read(guest_path, expected_sha256=digest)
    _fields(package, {"schema": "emulebb.rust.freebsd-native-guest-package/1", "cpu": cpu, "os": "FreeBSD",
                      "sha256": manifest["sha256"], "stageSha256": manifest.get("stageManifestSha256"),
                      "osVersion": manifest["osVersion"], "pkgToolSha256": manifest.get("pkgToolSha256")}, lane)
    if not isinstance(package["osVersion"], str) or re.fullmatch(r"15\.1-RELEASE(?:-p[0-9]+)?", package["osVersion"]) is None:
        raise RuntimeError(f"{lane} guest OS is outside the qualified release")
    smoke_path = _regular_artifact(replay, "package-smoke.json")
    smoke = _read(smoke_path)
    architecture = lane.removeprefix("freebsd-")
    identity = {"appSourceRevision": context.source["emulebbRust"], "appPlatform": architecture,
                "appVersion": context.version, "appChannel": context.channel, "appBuild": "release"}
    _fields(smoke, {"schema": f"emulebb.rust.{lane}-native-lifecycle/1", "status": "passed",
                    "sourceSha": context.source["emulebbRust"], "harnessSha": context.source["emulebbBuildTests"],
                    "daemonSha256": manifest.get("daemonSha256"), "hostLifecycleVerified": True,
                    "packageInstalled": True, "packageVerified": True, "packageRemoved": True,
                    "profileRetained": True}, lane)
    _same(smoke.get("packageReceipt"), package, lane)
    _fields(_object(smoke.get("lifecycle"), lane),
            {**identity, "status": "passed", "restStatus": True, "gracefulShutdown": True}, lane)
    cold_path = _regular_artifact(replay, "runtime-exit.json")
    cold = _read(cold_path)
    _fields(cold, {"target": f"{lane}-native", "baseUnchanged": True, "shutdownMarker": True,
                   "timeout": False, "guestExit": 0, "qemuExit": 0}, lane)
    evidence = {"osVersion": package["osVersion"], "serialSha256": _digest(cold.get("serialSha256"), "guest serial"),
                "guestProofSha256": _sha256(smoke_path), "guestExitSha256": _sha256(cold_path)}
    if lane == "freebsd-x64":
        upgrade = _object(smoke.get("nativeUpgrade"), f"{lane} upgrade")
        _fields(upgrade, {**identity, "status": "passed", "schema": "emulebb.freebsd.native-profile-upgrade/1",
                          "candidatePackageSha256": manifest["sha256"], "packageManager": "pkg"}, lane)
        witness = _object(upgrade.get("upgrade"), lane)
        evidence["profileTargetSchema"] = _verify_native_upgrade(witness, lane, context)
    return evidence


def _verify_openbsd_arm64_profile(evidence: dict) -> None:
    """Apply the same guest requirements on intake and sealed-package readback."""
    # Retain the earlier three-CPU receipts alongside hosted four-CPU and dedicated six-CPU builds.
    cpus = evidence.get("onlineCpus")
    if evidence.get("kernel") != "GENERIC.MP" or type(cpus) is not int or cpus not in {3, 4, 6}:
        raise RuntimeError("OpenBSD ARM64 requires its admitted multiprocessor package build")


def _source_built_guest(root: Path, family: str, lane: str, context: CandidateContext,
                        manifest: dict, version: str, cpu: str, target: str) -> dict:
    proof_path = _regular_artifact(root, "validation.json")
    proof = _read(proof_path)
    schema, boot_key = _BOOT_SCHEMAS[family]
    _fields(proof, {"schema": schema, "status": "passed", "osVersion": version, "architecture": cpu}, lane)
    returned = _object(proof.get("nativePackage"), lane)
    _fields(returned, {key: manifest[key] for key in ("asset", "sha256")}, lane)
    _fields(returned, {"packageInstalled": True, "installedVersionVerified": True, "packageRemoved": True,
                       "profileSentinelRetained": True}, lane)
    build_key = proof.get("nativeBuild") if family == "openbsd" else returned
    build = _object(build_key, lane)
    _fields(build, {"nativeBuildReceiptSha256": _digest(manifest.get("buildReceiptSha256"), "native build receipt")}, lane)
    if lane == "openbsd-arm64":
        _verify_openbsd_arm64_profile(build)
    receipt = _read(_regular_artifact(root, "native-build.json"), expected_sha256=build["nativeBuildReceiptSha256"])
    _fields(receipt, {"schema": f"emulebb.rust.{family}-native-build/1", "status": "passed", "sourceDirty": False,
                      "buildExecution": "native", "osVersion": version, "platform": lane, "target": target,
                      "version": context.version, "channel": context.channel}, lane)
    _same(_material_commits(receipt.get("source")), context.materials, lane)
    daemon = _object(_object(receipt.get("files"), lane).get("emulebb-rust"), lane)
    _fields(daemon, {"sha256": _digest(build.get("daemonSha256"), "guest daemon")}, lane)
    _fields(_object(manifest.get("files"), lane), {"libexec/emulebb-rust/emulebb-rust": daemon["sha256"]}, lane)
    _fields(returned, {"runtimeProfileRetained": True}, lane)
    runtime_digest = _digest(returned.get("nativeRuntimeSha256"), "installed runtime")
    runtime = _read(_regular_artifact(root, "native-runtime.json"), expected_sha256=runtime_digest)
    _fields(runtime, {"status": "passed", "appBuild": "release", "appPlatform": lane.rsplit("-", 1)[1],
                      "appSourceRevision": context.source["emulebbRust"], "appVersion": context.version,
                      "appChannel": context.channel, "restStatus": True, "unauthenticatedStatus": 401,
                      "gracefulShutdown": True}, lane)
    if type(runtime.get("webuiAssets")) is not int or runtime["webuiAssets"] <= 0:
        raise RuntimeError(f"{lane} lacks installed WebUI evidence")
    evidence = {"osVersion": version, "bootMediaSha256": _digest(proof.get(boot_key), "guest boot media"),
                "serialSha256": _digest(proof.get("serialSha256"), "guest serial"),
                "guestProofSha256": _sha256(proof_path), "runtimeSha256": runtime_digest}
    if lane == "openbsd-arm64":
        evidence.update(kernel=build["kernel"], onlineCpus=build["onlineCpus"])
    if lane in _UPGRADE_BASELINES and context.channel == "stable":
        upgrade_digest = _digest(returned.get("nativeUpgradeSha256"), "native upgrade")
        upgrade = _read(_regular_artifact(root, "native-upgrade.json"), expected_sha256=upgrade_digest)
        _fields(upgrade, {"schema": "emulebb.rust.bsd-native-profile-upgrade/1", "platform": lane,
                          "status": "passed", "sourceSha": context.source["emulebbRust"],
                          "candidatePackageSha256": manifest["sha256"]}, lane)
        witness = _object(upgrade.get("upgrade"), lane)
        evidence["profileTargetSchema"] = _verify_native_upgrade(witness, lane, context)
        evidence["upgradeSha256"] = upgrade_digest
    return evidence


def read_bsd_candidate(root: Path, lane: str, context: CandidateContext) -> tuple[Path, Path, dict]:
    """Admit the exact package, smoke and required Stable upgrade for one lane."""
    context.checked()
    os_version, cpu, target, suffix = _LANES[lane]
    family = lane.split("-", 1)[0]
    assets = root / "native" if family == "freebsd" else root
    name = f"{context.stem}-{lane}.{suffix}"
    file = _regular_artifact(assets, name)
    manifest_file = _regular_artifact(assets, name + ".manifest.json")
    producer_file = _regular_artifact(assets, "bsd-run.json")
    manifest = _read(manifest_file)
    producer = _read(producer_file)
    _hosted(producer, context, lane)
    _fields(producer, {"schema": "emulebb.rust.bsd-package-producer/1", "platform": lane,
                       "sourceSha": context.source["emulebbRust"], "builderSha": context.source["emulebbBuild"],
                       "harnessSha": context.source["emulebbBuildTests"], "version": context.version,
                       "channel": context.channel}, lane)
    _fields(manifest, {"schema": f"emulebb.rust.{family}-native-package/1", "sourceDirty": False, "asset": name,
                       "sha256": _sha256(file), "version": context.version, "channel": context.channel,
                       "platform": lane, "target": target}, lane)
    _same(_material_commits(manifest.get("source")), context.materials, lane)
    if family == "freebsd":
        _same(manifest.get("workflow"), producer["workflow"], lane)
        evidence = _freebsd_guest(root, lane, context, manifest, cpu)
    else:
        evidence = _source_built_guest(root, family, lane, context, manifest, os_version, cpu, target)
    return file, manifest_file, {"producer": producer["workflow"], "producerSha256": _sha256(producer_file), **evidence}


def _receipt_name(context: CandidateContext) -> str:
    return f"{context.stem}-native-bsd.json"


def admit_native_bsd(release_dir: Path, downloads: Path, context: CandidateContext, base_sha256: str) -> None:
    """Admit the exact same-run native artifacts inside the private finalization directory."""
    if context.channel != "stable" or downloads.is_symlink() or not downloads.is_dir():
        raise RuntimeError("Native BSD admission requires a Stable release and a real artifact directory")
    lanes = native_bsd_release_lanes(context.version)
    if {entry.name for entry in downloads.iterdir()} != set(lanes) or any(
            entry.is_symlink() or not entry.is_dir() for entry in downloads.iterdir()):
        raise RuntimeError("Stable requires the exact native BSD artifact directories")
    base = _digest(base_sha256, "base candidate")
    admitted = {lane: read_bsd_candidate(downloads / lane, lane, context) for lane in lanes}
    results = {}
    for lane, (package, manifest, proof) in admitted.items():
        for path in (package, manifest):
            with (release_dir / path.name).open("xb") as output, path.open("rb") as contents:
                shutil.copyfileobj(contents, output)
        results[lane] = {**proof, "asset": _record(package), "manifest": _record(manifest)}
    receipt = release_dir / _receipt_name(context)
    record = {"schema": "emulebb.rust.native-bsd-seal/1", "version": context.version,
              "source": context.source, "origin": "github-actions", "workflow": context.workflow,
              "baseCandidateManifestSha256": base, "packages": results}
    if deferred := native_bsd_deferred(context.version):
        record["deferred"] = deferred
    with receipt.open("x", encoding="utf-8", newline="\n") as output:
        json.dump(record, output, sort_keys=True, indent=2)
        output.write("\n")
    verify_native_bsd(release_dir, context, required=True)
    files = tuple(path for path in sorted(release_dir.iterdir()) if path.name != "SHA256SUMS")
    _inventory(release_dir, {path.name for path in files} | {"SHA256SUMS"})
    _write_sha256sums(release_dir / "SHA256SUMS", files)


def verify_native_bsd(root: Path, context: CandidateContext, *, required: bool = False) -> tuple[dict, set[str]]:
    """Reverify the selected public package byte pairs and the same-run seal."""
    receipt_name = _receipt_name(context)
    if not required and not (root / receipt_name).exists():
        return {}, set()
    if context.channel != "stable":
        raise RuntimeError("Native BSD seal requires a Stable release")
    seal = _read(_regular_artifact(root, receipt_name))
    _hosted(seal, context, receipt_name)
    _fields(seal, {"schema": "emulebb.rust.native-bsd-seal/1", "version": context.version,
                   "source": context.source}, receipt_name)
    _digest(seal.get("baseCandidateManifestSha256"), "base candidate")
    packages = _object(seal.get("packages"), receipt_name)
    lanes = native_bsd_release_lanes(context.version)
    if set(packages) != set(lanes):
        raise RuntimeError("Stable native BSD seal must contain exactly the required lanes")
    _same(seal.get("deferred", {}), native_bsd_deferred(context.version), "Stable native BSD release deferral")
    names = {receipt_name}
    for lane, (_, _, target, suffix) in lanes.items():
        row = _object(packages[lane], lane)
        _hosted({"origin": "github-actions", "workflow": row.get("producer")}, context, lane)
        for key in ("producerSha256", "serialSha256", "guestProofSha256"):
            _digest(row.get(key), f"{lane} {key}")
        family = lane.split("-", 1)[0]
        if family != "freebsd":
            for key in ("bootMediaSha256", "runtimeSha256"):
                _digest(row.get(key), f"{lane} {key}")
        if lane == "openbsd-arm64":
            _verify_openbsd_arm64_profile(row)
        if lane in _UPGRADE_BASELINES:
            _digest(row.get("upgradeSha256"), f"{lane} upgrade")
        if lane == "freebsd-x64" or lane in _UPGRADE_BASELINES:
            # The first two published seals predate the per-package target.
            if context.version not in {"0.1.0", "0.1.1"} or "profileTargetSchema" in row:
                _check_profile_target(lane, row.get("profileTargetSchema"), context)
        package_name = f"{context.stem}-{lane}.{suffix}"
        manifest_name = package_name + ".manifest.json"
        for name, kind in ((package_name, "asset"), (manifest_name, "manifest")):
            _same(row.get(kind), _record(_regular_artifact(root, name)), lane)
            names.add(name)
        manifest = _read(root / manifest_name)
        _fields(manifest, {"schema": f"emulebb.rust.{family}-native-package/1", "version": context.version,
                           "channel": context.channel, "target": target, "platform": lane, "asset": package_name,
                           "sha256": row["asset"]["sha256"], "sourceDirty": False}, lane)
        _same(_material_commits(manifest.get("source")), context.materials, lane)
    return seal, names


def stage_upgrade_baseline(download: Path, destination: Path, *, lane: str, version: str,
                           source_sha: str, builder_sha: str, harness_sha: str) -> Path:
    """Seal a same-run exact earlier native package and its schema-147 source into guest inputs."""
    if ((source_sha, version) != _UPGRADE_BASELINES.get(lane)
            or download.is_symlink() or not download.is_dir()):
        raise RuntimeError("Select a real x64 native BSD baseline artifact directory")
    if destination.exists() or destination.is_symlink():
        raise RuntimeError("Select a fresh BSD baseline staging directory")
    origin = _emulebb_rust_artifact_origin()
    if origin["origin"] != "github-actions":
        raise RuntimeError("BSD upgrade baseline staging requires the authorized hosted workflow")
    _, _, _, suffix = _LANES[lane]
    package_name = f"emulebb-rust-v{version}-{lane}.{suffix}"
    manifest = _read(_regular_artifact(download, package_name + ".manifest.json"))
    materials = _material_commits(manifest.get("source"))
    _fields(materials, {"emulebbRust": source_sha, "emulebbBuild": builder_sha}, lane)
    context = CandidateContext(version, "nightly", {**materials, "emulebbBuildTests": harness_sha}, origin["workflow"])
    package, _, _ = read_bsd_candidate(download, lane, context)
    build = _read(_regular_artifact(download, "native-build.json"))
    daemon = _object(_object(build.get("files"), lane).get("emulebb-rust"), lane)
    source = _regular_artifact(download, "upgrade-rust.tar")
    if not 0 < source.stat().st_size <= 512 * 1024**2 or not 0 < package.stat().st_size <= 128 * 1024**2:
        raise RuntimeError("BSD upgrade baseline exceeds the guest input sizes")
    source_digest = _sha256(source)
    with tarfile.open(source, "r:") as archive:
        if archive.pax_headers.get("comment") != source_sha:
            raise RuntimeError("BSD upgrade baseline source archive belongs to a different revision")
        schema = archive.getmember("crates/emulebb-metadata/src/schema.rs")
        if (not schema.isfile() or not 0 < schema.size <= 1024**2
                or not re.search(rb"(?m)^pub const SCHEMA_VERSION: i64 = 147;$", archive.extractfile(schema).read())):
            raise RuntimeError("BSD upgrade baseline does not preserve schema 147")
    native_version = manifest.get("pkgVersion")
    if not isinstance(native_version, str) or re.fullmatch(r"[0-9][0-9A-Za-z.]*", native_version) is None:
        raise RuntimeError("BSD upgrade baseline package manager version is invalid")
    native_name = f"emulebb-rust-{native_version}.{suffix}"
    with TemporaryDirectory(prefix=".bsd-upgrade-baseline-", dir=destination.parent) as temporary:
        staged = Path(temporary) / "ready"
        staged.mkdir()
        shutil.copyfile(source, staged / source.name)
        shutil.copyfile(package, staged / native_name)
        if _sha256(staged / native_name) != manifest["sha256"] or _sha256(staged / source.name) != source_digest:
            raise RuntimeError("BSD baseline package changed while staging")
        receipt = {
            "schema": "emulebb.rust.bsd-native-upgrade-baseline/1", "platform": lane,
            "profileSchema": 147, "sourceSha": source_sha, "version": version, "file": native_name,
            "pkgVersion": native_version, "packageSha256": manifest["sha256"],
            "sourceArchiveSha256": source_digest,
            "daemonSha256": _digest(daemon.get("sha256"), "earlier daemon"),
        }
        (staged / "upgrade-baseline.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        staged.rename(destination)
    return destination / "upgrade-baseline.json"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--lane", choices=sorted(_UPGRADE_BASELINES), required=True)
    for name in ("version", "source-sha", "builder-sha", "harness-sha"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    try:
        from .config import resolve_required_workspace_roots

        _, root = resolve_required_workspace_roots()
        args.download = _safe_path(root, args.download)
        args.destination = _safe_path(root, args.destination)
        print(stage_upgrade_baseline(**vars(args)))
    except (OSError, RuntimeError, ValueError, KeyError, tarfile.TarError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
