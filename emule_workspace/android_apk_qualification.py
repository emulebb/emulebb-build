"""Prepare source-bound peers and compose the existing APK guest qualification owner."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tomllib
from uuid import uuid4
import zipfile

from . import android_package, release
from .android_apk import (APK_PACKAGE_SCHEMA, MIN_SDK, UNIVERSAL_API28_ABIS, public_names,
                          standalone_names, verify_standalones)
from .android_apk_candidate import (OLDER_APIS, apk_contract, qualification_apis, require_guest_attempt,
                                    validate_guest, validate_guest_identity)
from .android_inputs import APK_IMAGES, tool_inputs
from .android_validation import MIN_API, TARGETS
from .image_security import _material_commits
from .release_candidate import ApkSourceContext, CandidateContext, _checked_checkout, _fields, _hosted, _read, _same


REPLAY_PROFILE_FILES = (
    "crates/emulebb-metadata/src/schema.sql",
    "crates/emulebb-metadata/src/schema.rs",
    "crates/emulebb-settings/tests/fixtures/default-settings.json",
)


PROFILE_BASELINE = {
    "version": "0.1.0-beta.2.nightly.20261210.g808e0c01",
    "sourceSha": "808e0c0191e73ca32bcb9abedbdd37c747152968",
    "manifestSha256": "15cc11c1bb21f29f62758f479f9515830ae813d8639121be70770f32af355496",
    "apkSha256": "5f707fd9aae6091f034da60e4308090005c6ac98f55d1528fa5f4d617d0e839d",
    "versionCode": 219106218,
    "channel": "nightly",
    "schema": 147,
}


def stable_profile_baseline(path: Path, candidate_version: str, signer: str) -> dict:
    """Read the Stable Android inputs from the coordinated Rust release baseline."""
    value = _read(path)
    version = value.get("version")
    source = value.get("sourceSha")
    schema = value.get("schema")
    android = value.get("android")
    if (not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
            or tuple(map(int, version.split("."))) >= tuple(map(int, candidate_version.split(".")))
            or not isinstance(source, str) or not re.fullmatch(r"[0-9a-f]{40}", source)
            or type(schema) is not int or schema <= 0 or not isinstance(android, dict)
            or android.get("signerSha256") != signer
            or any(not isinstance(android.get(key), str) or not re.fullmatch(r"[0-9a-f]{64}", android[key])
                   for key in ("manifestSha256", "apkSha256"))
            or type(android.get("versionCode")) is not int or android["versionCode"] <= 0):
        raise RuntimeError("Invalid preceding Stable Android profile baseline")
    return {"version": version, "sourceSha": source, "channel": "stable", "schema": schema,
            **{key: android[key] for key in ("manifestSha256", "apkSha256", "versionCode")}}


def profile_upgrade_baseline(output: Path, signer: str, selected: dict, *, payload: Path | None = None) -> dict:
    """Admit the selected published APK and receipt against independently pinned hashes."""
    names = public_names(selected["version"])
    if payload is None:
        payload = output / "packages/android-apk-upgrade" / uuid4().hex
        payload.mkdir(parents=True)
        subprocess.run(["gh", "release", "download", "rust-v" + selected["version"],
            "--repo", "emulebb/emulebb-rust", "--dir", str(payload),
            "--pattern", names["apk"], "--pattern", names["manifest"]], check=True)
    if (payload.is_symlink() or not payload.resolve().is_relative_to(output.resolve())
            or {item.name for item in payload.iterdir()} != {names["apk"], names["manifest"]}):
        raise RuntimeError("Android profile baseline must be the isolated published APK and its receipt")
    manifest, apk = payload / names["manifest"], payload / names["apk"]
    for path, key, bound in ((manifest, "manifestSha256", 1024**2), (apk, "apkSha256", 512 * 1024**2)):
        if (not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= bound
                or release._sha256(path) != selected[key]):
            raise RuntimeError("Android profile baseline differs from the pinned published bytes")
    value = _read(manifest)
    _fields(value, {"schema": APK_PACKAGE_SCHEMA, "status": "passed", "debug": False, "sourceDirty": False,
        "minSdk": MIN_API, "signerSha256": signer, "versionCode": selected["versionCode"],
        "buildIdentity": {"version": selected["version"], "channel": selected["channel"],
                          "sourceRevision": selected["sourceSha"]},
        "apk": {"path": names["apk"], "sha256": selected["apkSha256"], "sizeBytes": apk.stat().st_size}},
        "Android profile baseline receipt")
    return {**selected, "manifestName": names["manifest"], "payload": payload}


def validate_profile_upgrade(proof: dict, candidate: dict, baseline: dict, target_schema: int) -> None:
    """Verify the exact signed pair and require continuity or migration evidence as appropriate."""
    backup_field = "migrationBackupAbsent" if target_schema == baseline["schema"] else "backupVerified"
    expected = {
        "schema": "emulebb.android.apk-profile-upgrade/2", "status": "passed",
        "baselineSchema": baseline["schema"], "targetSchema": target_schema,
        "baselineApkSha256": baseline["apkSha256"], "candidateApkSha256": candidate["apk"]["sha256"],
        "baselineVersionCode": baseline["versionCode"], "candidateVersionCode": candidate["versionCode"],
        "signerSha256": candidate["signerSha256"], "targetDefaults": ["maxConcurrentDownloads", "maxSourcesPerFile"],
        **dict.fromkeys((backup_field, "sameProfile", "bootstrapPreserved",
                         "exclusiveProfileOwner", "verifiedPartialBytesPreserved", "gracefulShutdown"), True),
    }
    if (not isinstance(proof, dict)
            or set(proof) != (expected.keys() | {"completedHistory", "verifiedPartial", "delivered"})
            or any(type(proof[key]) is not type(value) or proof[key] != value for key, value in expected.items())):
        raise RuntimeError("Android guest did not establish the exact signed profile transition")
    for key, size in (("completedHistory", 128 * 1024), ("delivered", 12 * 1024**2)):
        item = proof[key]
        if (not isinstance(item, dict) or set(item) != {"id", "sha256", "sizeBytes", "state"}
                or not isinstance(item["id"], str) or re.fullmatch("[1-9][0-9]{0,18}", item["id"]) is None
                or not isinstance(item["sha256"], str) or re.fullmatch("[0-9a-f]{64}", item["sha256"]) is None
                or item["sizeBytes"] != size or item["state"] != "completed"):
            raise RuntimeError("Android guest did not prove delivery of the expected transfer fixtures")
    partial = proof["verifiedPartial"]
    if (not isinstance(partial, dict) or not any(
            partial == {"verifiedBytes": size, "verifiedPartIndices": [part], "partsTotal": 2,
                        "state": "stopped", "intent": "stopped"}
            for part, size in enumerate((9_728_000, 12 * 1024**2 - 9_728_000)))
            or proof["delivered"]["id"] == proof["completedHistory"]["id"]):
        raise RuntimeError("Android guest did not prove the separate stopped transfer with a verified eD2k part")


def _target_profile_schema(rust: Path) -> int:
    path = rust / "crates/emulebb-metadata/src/schema.rs"
    declaration = re.search(r"^pub const SCHEMA_VERSION: i64 = ([0-9]+);$", path.read_text(encoding="utf-8"), re.M)
    if declaration is None:
        raise RuntimeError("Missing exact Rust profile schema declaration")
    return int(declaration[1])


def qualification_context(layout, *, version: str, source_sha: str, signer_sha256: str,
                          version_code: int, build_ref: str, harness_ref: str,
                          universal_api28: bool = False, channel: str = "nightly") -> CandidateContext:
    """Use selected clean source checkouts and caller pins, never artifact-chosen identities."""
    android_package.identity(version, channel, source_sha)
    provenance = release._emulebb_rust_package_provenance(layout, layout.emulebb_rust_repo_root)
    materials = _material_commits(provenance["source"])
    if materials["emulebbRust"] != source_sha or materials["emulebbBuild"] != build_ref:
        raise RuntimeError("APK qualification source differs from the caller's exact Rust/Build revisions")
    _checked_checkout(layout.tests_repo_root, harness_ref, "APK qualification Harness")
    origin = release._emulebb_rust_artifact_origin()
    if origin["origin"] != "github-actions":
        raise RuntimeError("Hosted APK qualification requires the actual GitHub workflow context")
    return CandidateContext(version, channel, {**materials, "emulebbBuildTests": harness_ref}, origin["workflow"],
        apk_sources=ApkSourceContext(build_ref, harness_ref), apk_signer_sha256=signer_sha256,
        release_validator_build_sha=build_ref, apk_harness_root=layout.tests_repo_root.resolve(),
        apk_version_code=version_code, apk_universal_api28=universal_api28).checked()


def admitted_apk(payload: Path, *, manifest_name: str, manifest_sha256: str, context: CandidateContext,
                 legacy_metadata: bool = False) -> dict:
    if legacy_metadata and context.channel != "nightly":
        raise ValueError("Legacy APK diagnostic receipts require the Nightly channel")
    names = public_names(context.version)
    if manifest_name != names["manifest"] or not isinstance(manifest_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", manifest_sha256) is None:
        raise RuntimeError("APK qualification requires the canonical independently hashed producer receipt")
    path = payload / manifest_name
    if payload.is_symlink() or path.is_symlink() or not path.is_file() or release._sha256(path) != manifest_sha256:
        raise RuntimeError("APK producer receipt differs from its caller-bound hash")
    value = _read(path)
    _hosted(value, context, "APK qualification producer")
    schema = "emulebb.android.apk-package/1" if legacy_metadata else APK_PACKAGE_SCHEMA
    if (legacy_metadata and value.get("experimental") is not True
            or not legacy_metadata and "experimental" in value):
        raise RuntimeError("APK producer qualification metadata does not match its schema")
    _fields(value, {"schema": schema, "status": "passed", "debug": False, "sourceDirty": False, "runtimeExecution": "not-run",
        "signerSha256": context.apk_signer_sha256, "versionCode": context.apk_version_code,
        "buildIdentity": {"sourceRevision": context.source["emulebbRust"], "version": context.version,
                          "channel": context.channel}}, "APK qualification producer")
    if not legacy_metadata:
        abis = UNIVERSAL_API28_ABIS if context.apk_universal_api28 else tuple(TARGETS)
        _fields(value, {"minSdk": MIN_API if context.apk_universal_api28 else MIN_SDK, "abis": list(abis)},
                "APK qualification producer ABI/SDK contract")
    _same(_material_commits(value.get("source")), context.apk_materials, "APK qualification materials")
    apk = payload / names["apk"]
    if apk.is_symlink() or not apk.is_file():
        raise RuntimeError("APK qualification needs its exact regular producer payload")
    _same(value.get("apk"), {"path": names["apk"], "sha256": release._sha256(apk), "sizeBytes": apk.stat().st_size}, "APK qualification bytes")
    return value


def prepare_peer(layout, *, artifacts: Path, abi: str, version: str, source_sha: str, peer_build_ref: str,
                 producer_context: CandidateContext | None = None, legacy_metadata: bool = False,
                 local_materials: dict[str, str] | None = None, local_directory: Path | None = None,
                 channel: str = "nightly") -> Path:
    """Flatten only an already canonically inspected native archive, without compilation."""
    android_package.identity(version, channel, source_sha)
    if legacy_metadata and channel != "nightly":
        raise ValueError("Legacy native peer receipts require the Nightly channel")
    if abi not in android_package.TARGETS or re.fullmatch(r"[0-9a-f]{40}", peer_build_ref) is None:
        raise ValueError("APK peer preparation requires a supported ABI and explicit native producer revision")
    if (local_materials is None) != (local_directory is None):
        raise ValueError("Local APK peer preparation requires selected sources and scratch directory together")
    provenance = None
    if producer_context is not None and local_materials is None:
        # WHY: replay uses a newer Builder and reads only selected original Rust
        # blobs. Bind the peer to the verified producer, not an executor checkout.
        if producer_context.channel != channel:
            raise RuntimeError("Diagnostic peer channel differs from its producer")
        expected = producer_context.apk_materials if channel == "stable" else producer_context.materials
    elif local_materials is None:
        provenance = release._emulebb_rust_package_provenance(layout, layout.emulebb_rust_repo_root)
        materials = _material_commits(provenance["source"])
        if channel == "stable" and materials["emulebbBuild"] != peer_build_ref:
            raise RuntimeError("Stable APK native peer source authority must match the APK Builder revision")
        expected = {**materials, "emulebbBuild": peer_build_ref}
    else:
        if producer_context is not None or release._emulebb_rust_artifact_origin()["origin"] != "local-development":
            raise RuntimeError("Local APK peer authority requires explicit local execution")
        expected = local_materials
    if expected.get("emulebbRust") != source_sha or expected.get("emulebbBuild") != peer_build_ref:
        raise RuntimeError("APK peer profile schema requires the exact selected Rust source")
    names = android_package.names(version, abi)
    archive = artifacts / names["archive"]
    metadata = _read(artifacts / names["manifest"])
    schema = "emulebb.rust.package/2" if legacy_metadata else android_package.NATIVE_PACKAGE_SCHEMA
    if legacy_metadata:
        _fields(metadata, {"experimental": True}, "Diagnostic original peer")
    elif "experimental" in metadata:
        raise RuntimeError("APK native peer receipt uses retired qualification metadata")
    _fields(metadata, {"schema": schema, "version": version, "channel": channel, "abi": abi,
        "distribution": "developer-daemon" if legacy_metadata else "native-shell", "runtimeExecution": "not-run",
        "target": android_package.TARGETS[abi][0], "sourceDirty": False, "asset": names["archive"],
        "sha256": release._sha256(archive), "sbom": names["sbom"], "sbomSha256": release._sha256(artifacts / names["sbom"])}, "APK native peer archive")
    _same(_material_commits(metadata.get("source")), expected, "APK native peer source authority")
    if local_materials is not None:
        if metadata.get("origin") != "local-development" or "workflow" not in metadata or metadata["workflow"] is not None:
            raise RuntimeError("Local Android native peer requires explicit local-development provenance")
    elif producer_context is not None:
        attempt = _hosted(metadata, producer_context, "Diagnostic original peer producer")
        if attempt != int(producer_context.workflow["runAttempt"]):
            raise RuntimeError("Diagnostic peer and APK must share a producing attempt")
    elif release._emulebb_rust_artifact_origin()["origin"] == "github-actions":
        release._assert_emulebb_rust_hosted_artifact(metadata)
    android_package.inspect_archive(archive, abi=abi, files=metadata["files"], sbom_sha256=metadata["sbomSha256"])
    directory = local_directory or layout.output_root.resolve() / "packages/android-apk-peer" / uuid4().hex
    if not directory.resolve().is_relative_to(layout.output_root.resolve()):
        raise RuntimeError("APK peer output must remain below the inherited output root")
    directory.mkdir(parents=True)
    selected = {"emulebb-rust": "emulebb-rust/emulebb-rust"}
    bundled = metadata.get("runtimeDependencies", {}).get("bundled", [])
    if not isinstance(bundled, list) or len(bundled) > 1 or any(item.get("name") != "libc++_shared.so" for item in bundled):
        raise RuntimeError("APK peer requires the exact reviewed native runtime closure")
    for item in bundled:
        selected[item["name"]] = "emulebb-rust/lib/" + item["name"]
    files = {}
    with tarfile.open(archive, "r:zst") as bundle:
        for name, member in selected.items():
            content = bundle.extractfile(member).read()
            target = directory / name
            target.write_bytes(content)
            if release._sha256(target) != metadata["files"][member]:
                raise RuntimeError("APK peer bytes changed after canonical archive inspection")
            files[name] = {"sha256": release._sha256(target), "sizeBytes": len(content)}
    if release._sha256(archive) != metadata["sha256"]:
        raise RuntimeError("APK peer archive changed during preparation")
    manifest = {"schema": "emulebb.android.apk-peer/1", "sourceRevision": source_sha,
        "buildIdentity": {"sourceRevision": source_sha, "version": version, "channel": channel},
        "abi": abi, "target": android_package.TARGETS[abi][0], "files": files}
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if provenance is not None:
        release._assert_emulebb_rust_package_provenance(layout, layout.emulebb_rust_repo_root, provenance)
    return directory


def _github_json(endpoint: str) -> dict:
    """Read public same-repository Actions authority without retaining credentials."""
    result = subprocess.run(["gh", "api", endpoint], capture_output=True, text=True, check=True, timeout=60)
    if len(result.stdout.encode("utf-8")) > 4 * 1024**2:
        raise RuntimeError("Diagnostic GitHub response exceeds its bound")
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise RuntimeError("Diagnostic GitHub response must be an object")
    return value


def _producer_tree(repository: str, source_sha: str) -> dict[str, dict]:
    commit = _github_json(f"repos/{repository}/git/commits/{source_sha}")
    tree_sha = commit.get("tree", {}).get("sha", "")
    if commit.get("sha") != source_sha or re.fullmatch(r"[0-9a-f]{40}", tree_sha) is None:
        raise RuntimeError("Diagnostic producer Git commit does not bind a valid tree")
    tree = _github_json(f"repos/{repository}/git/trees/{tree_sha}?recursive=1")
    if tree.get("sha") != tree_sha or tree.get("truncated") is not False or not isinstance(tree.get("tree"), list):
        raise RuntimeError("Diagnostic producer requires a complete Git tree")
    entries = {entry["path"]: entry for entry in tree["tree"]}
    if len(entries) != len(tree["tree"]):
        raise RuntimeError("Diagnostic producer Git tree contains duplicate paths")
    return entries


def _producer_blob(repository: str, tree: dict[str, dict], path: str) -> bytes:
    entry = tree.get(path, {})
    sha = entry.get("sha", "")
    size = entry.get("size")
    if (entry.get("type") != "blob" or entry.get("mode") != "100644"
            or type(size) is not int or not 0 < size <= 1024**2
            or re.fullmatch(r"[0-9a-f]{40}", sha) is None):
        raise RuntimeError(f"Diagnostic producer requires a bounded regular Git blob at {path}")
    blob = _github_json(f"repos/{repository}/git/blobs/{sha}")
    if (blob.get("sha") != sha or blob.get("size") != size or blob.get("encoding") != "base64"
            or not isinstance(blob.get("content"), str)):
        raise RuntimeError(f"Diagnostic producer Git blob identity differs at {path}")
    content = base64.b64decode("".join(blob["content"].splitlines()), validate=True)
    # Git object identity binds the API payload to the verified tree entry.
    header = f"blob {size}\0".encode("ascii")
    if len(content) != size or hashlib.sha1(header + content, usedforsecurity=False).hexdigest() != sha:
        raise RuntimeError(f"Diagnostic producer Git blob bytes differ at {path}")
    return content


def _check_replay_checkouts(layout, materials: dict[str, str], harness_ref: str) -> None:
    miniupnp, pcpnatpmp = release._emulebb_rust_native_source_roots(layout)
    for key, path in (("emulebbBuild", Path(__file__).resolve().parents[1]),
                      ("emulebbTooling", layout.tooling_repo_root), ("emulebbMiniupnp", miniupnp),
                      ("emulebbLibpcpnatpmp", pcpnatpmp), ("emulebbBuildTests", layout.tests_repo_root)):
        revision = harness_ref if key == "emulebbBuildTests" else materials[key]
        _checked_checkout(path, revision, f"Diagnostic executor {key}")


def _original_pins(workflow: bytes) -> dict:
    """Read immutable source-owned pins with the Builder's pinned YAML parser."""
    import yaml
    value = yaml.safe_load(workflow)
    keys = {"emulebbBuild": "EMULEBB_BUILD_REF", "emulebbBuildTests": "EMULEBB_APK_BUILD_TESTS_REF",
        "apkBuild": "EMULEBB_APK_BUILD_REF", "emulebbTooling": "EMULEBB_TOOLING_REF",
        "emulebbMiniupnp": "MINIUPNP_REF", "emulebbLibpcpnatpmp": "PCPNATPMP_REF"}
    environment = value.get("env", {}) if isinstance(value, dict) else {}
    pins = {name: environment.get(key) for name, key in keys.items()}
    if any(not isinstance(ref, str) or re.fullmatch(r"[0-9a-f]{40}", ref) is None for ref in pins.values()):
        raise RuntimeError("Original workflow requires every immutable producer source pin")
    return pins


def _download_diagnostic_artifact(artifact: dict, destination: Path, *, repository: str,
                                  source_sha: str, run_id: str, names: set[str] | None = None) -> dict:
    """Verify GitHub's whole ZIP digest before extracting only bounded flat files."""
    workflow = artifact.get("workflow_run", {})
    if (type(artifact.get("id")) is not int or artifact["id"] <= 0 or artifact.get("expired") is not False
            or type(artifact.get("size_in_bytes")) is not int or not 0 < artifact["size_in_bytes"] <= 512 * 1024**2
            or re.fullmatch(r"sha256:[0-9a-f]{64}", artifact.get("digest", "")) is None
            or workflow.get("head_sha") != source_sha or str(workflow.get("id")) != run_id):
        raise RuntimeError("Diagnostic artifact lacks the exact original run/source/digest authority")
    destination.mkdir(exist_ok=False)
    envelope = destination.parent / (destination.name + ".zip")
    with envelope.open("xb") as stream:
        subprocess.run(["gh", "api", f"repos/{repository}/actions/artifacts/{artifact['id']}/zip"],
                       stdout=stream, stderr=subprocess.PIPE, check=True)
    if envelope.stat().st_size != artifact["size_in_bytes"] or "sha256:" + release._sha256(envelope) != artifact["digest"]:
        raise RuntimeError("Diagnostic artifact ZIP differs from GitHub's independent digest")
    with zipfile.ZipFile(envelope) as archive:
        entries = archive.infolist()
        actual_names = {entry.filename for entry in entries}
        if (len(entries) not in {3, 4, 6} or len(actual_names) != len(entries)
                or names is not None and actual_names != names
                or sum(entry.file_size for entry in entries) > 768 * 1024**2
                or any(re.fullmatch(r"[A-Za-z0-9_.+-]+", entry.filename) is None or entry.filename in {".", ".."}
                       or Path(entry.filename).name != entry.filename or "\\" in entry.filename
                       or entry.is_dir() or stat.S_ISLNK(entry.external_attr >> 16)
                       or entry.flag_bits & 1 or not 0 < entry.file_size <= 512 * 1024**2 for entry in entries)):
            raise RuntimeError("Diagnostic artifact requires only its bounded canonical flat payload files")
        for entry in entries:
            with archive.open(entry) as source, (destination / entry.filename).open("xb") as target:
                shutil.copyfileobj(source, target)
    return {key: artifact[key] for key in ("id", "name", "digest")}


_REPLAY_REPOSITORY = "emulebb/emulebb-rust"
_SUPPORT_KEYS = ("emulebbTooling", "emulebbMiniupnp", "emulebbLibpcpnatpmp")


@dataclass(frozen=True)
class _ReplayAuthority:
    channel: str
    executor: dict
    run: dict
    tree: dict[str, dict]
    pins: dict[str, str]

    def support_pins(self) -> dict[str, str]:
        return {key: self.pins[key] for key in _SUPPORT_KEYS}


def _replay_authority(producer_run_id: str, producer_source_sha: str) -> _ReplayAuthority:
    if (re.fullmatch(r"[1-9][0-9]*", producer_run_id) is None
            or re.fullmatch(r"[0-9a-f]{40}", producer_source_sha) is None):
        raise ValueError("Diagnostic replay requires exact producer identities")
    current = release._emulebb_rust_artifact_origin()
    repository = _REPLAY_REPOSITORY
    if current["origin"] != "github-actions" or current["workflow"]["repository"] != repository:
        raise RuntimeError("Diagnostic replay requires the actual same-repository GitHub caller")
    run = _github_json(f"repos/{repository}/actions/runs/{producer_run_id}")
    if (str(run.get("id")) != producer_run_id or run.get("head_sha") != producer_source_sha
            or run.get("repository", {}).get("full_name") != repository
            or run.get("head_repository", {}).get("full_name") != repository
            or run.get("status") != "completed"
            or type(run.get("run_attempt")) is not int or run["run_attempt"] <= 0):
        raise RuntimeError("Diagnostic producer must be a completed exact-source official run")
    if run.get("path") == ".github/workflows/nightly.yml" and run.get("event") in ("workflow_dispatch", "schedule"):
        channel = "nightly"
    elif (run.get("path") == ".github/workflows/release.yml" and run.get("head_branch") == "main"
          and run.get("event") == "workflow_dispatch"):
        # A release dispatch alone cannot attest Stable. Admission also requires
        # the selected receipt's Stable identity and exact Cargo version.
        channel = "stable"
    else:
        raise RuntimeError("Diagnostic replay requires an official Nightly or main Stable dispatch")
    tree = _producer_tree(repository, producer_source_sha)
    pins = _original_pins(_producer_blob(repository, tree, ".github/workflows/release.yml"))
    return _ReplayAuthority(channel, current["workflow"], run, tree, pins)


def replay_support_pins(*, producer_run_id: str, producer_source_sha: str) -> dict[str, str]:
    """Resolve only immutable support checkout refs, without admitting any artifact."""
    return _replay_authority(producer_run_id, producer_source_sha).support_pins()


def diagnose(layout, *, producer_run_id: str, producer_source_sha: str, manifest_sha256: str,
             image: str, signer_sha256: str, build_ref: str, harness_ref: str) -> Path:
    """Replay verified old bytes under new diagnostics; never create publication evidence."""
    from .android_toolchain import probe_emulator_guest
    exercise_recovery = image == "apk36-recovery"
    rollback_preflight = image == "apk34-rollback-preflight"
    if exercise_recovery:
        image = "apk36"
    if rollback_preflight:
        image = "apk34"
    if (re.fullmatch(r"[0-9a-f]{64}", manifest_sha256) is None
            or re.fullmatch(r"[0-9a-f]{64}", signer_sha256) is None
            or image not in APK_IMAGES):
        raise ValueError("Diagnostic replay requires exact producer identities, signer and one APK API")
    repository = _REPLAY_REPOSITORY
    producer = _replay_authority(producer_run_id, producer_source_sha)
    channel, tree, pins = producer.channel, producer.tree, producer.pins
    stable = channel == "stable"
    if stable and (exercise_recovery or rollback_preflight):
        raise RuntimeError("Recovery and rollback diagnostics require a Nightly producer")
    manifest = tomllib.loads(_producer_blob(repository, tree, "Cargo.toml").decode("utf-8"))
    base_version = manifest.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(base_version, str) or not base_version:
        raise RuntimeError("Diagnostic original Rust workspace version is missing")
    materials = producer.support_pins()
    materials.update(emulebbRust=producer_source_sha, emulebbBuild=build_ref)
    _check_replay_checkouts(layout, materials, harness_ref)
    selected = {}
    for name in ("emulebb-rust-android-apk-payload", "emulebb-rust-android-developer-payload-x86_64"):
        listing = _github_json(f"repos/{repository}/actions/runs/{producer_run_id}/artifacts?name={name}&per_page=100")
        matches = listing.get("artifacts", [])
        if listing.get("total_count") != 1 or len(matches) != 1 or matches[0].get("name") != name:
            raise RuntimeError("Diagnostic replay requires one exact original artifact per producer")
        selected[name] = matches[0]
    root = layout.output_root.resolve() / "packages/android-apk-diagnostic" / uuid4().hex
    if not root.resolve().is_relative_to(layout.output_root.resolve()):
        raise RuntimeError("Diagnostic replay output must remain within the inherited output root")
    root.mkdir(parents=True, exist_ok=False)
    payload = root / "apk"
    authority = [_download_diagnostic_artifact(selected["emulebb-rust-android-apk-payload"], payload,
        repository=repository, source_sha=producer_source_sha, run_id=producer_run_id)]
    manifests = list(payload.glob("*.apk.manifest.json"))
    if len(manifests) != 1 or release._sha256(manifests[0]) != manifest_sha256:
        raise RuntimeError("Diagnostic APK receipt differs from the independently selected manifest hash")
    metadata = _read(manifests[0])
    # WHY: an emulator retry keeps the original bytes. Use the independently
    # hashed receipt's producing attempt and verify that attempt on GitHub.
    attempt = metadata.get("workflow", {}).get("runAttempt", "")
    if (not isinstance(attempt, str) or re.fullmatch(r"[1-9][0-9]{0,8}", attempt) is None
            or int(attempt) > producer.run["run_attempt"]):
        raise RuntimeError("Diagnostic APK receipt has no valid producing attempt")
    jobs_endpoint = f"repos/{repository}/actions/runs/{producer_run_id}/attempts/{attempt}/jobs?per_page=100"
    first_page = _github_json(jobs_endpoint)
    job_count = first_page.get("total_count")
    if type(job_count) is not int or not 1 <= job_count <= 500:
        raise RuntimeError("Diagnostic job inventory exceeds its bound")
    jobs = first_page.get("jobs", [])
    for number in range(2, (job_count + 99) // 100 + 1):
        page = _github_json(f"{jobs_endpoint}&page={number}")
        if page.get("total_count") != job_count:
            raise RuntimeError("Diagnostic job count changed during inventory readback")
        jobs.extend(page.get("jobs", []))
    if len(jobs) != job_count:
        raise RuntimeError("Diagnostic job inventory is incomplete")
    successful_jobs = [job.get("name") for job in jobs
        if job.get("status") == "completed" and job.get("conclusion") == "success"
        and job.get("run_attempt") == int(attempt) and str(job.get("run_id")) == producer_run_id
        and job.get("head_sha") == producer_source_sha]
    prefix = "" if stable else "Build and optionally publish nightly / "
    peer_jobs = {prefix + "Android native shell archive (x86_64)"}
    if not stable:
        peer_jobs.add(prefix + "Experimental Android developer bundle (x86_64)")
    if (successful_jobs.count(prefix + "Signed universal Android application") != 1
            or sum(name in peer_jobs for name in successful_jobs) != 1):
        raise RuntimeError("Diagnostic original APK and peer producer jobs must have succeeded")
    # Display names can change without changing the immutable package schema.
    legacy_metadata = metadata.get("schema") == "emulebb.android.apk-package/1"
    # This independently hashed receipt selects a supported producer contract.
    universal_api28 = not legacy_metadata and metadata.get("minSdk") == MIN_API
    if stable and not universal_api28:
        raise RuntimeError("Stable replay requires the modern universal API 28 APK")
    if rollback_preflight and not universal_api28:
        raise RuntimeError("Rollback snapshot preflight requires the signed universal API 28 APK")
    # WHY: the caller selected this exact immutable receipt hash independently.
    # It binds the original version/code; source-owned pins and GitHub's run
    # authority below remain independent of every declaration inside that file.
    version = metadata.get("buildIdentity", {}).get("version", "")
    matches_source = version == base_version if stable else release.matches_rust_nightly(version, base=base_version)
    if not matches_source:
        raise RuntimeError("Diagnostic APK version differs from its exact Cargo source")
    android_package.identity(version, channel, producer_source_sha)
    names = public_names(version)
    expected = {names["apk"], names["manifest"], names["sbom"]}
    # The independently bound producer receipt identifies older universal-only diagnostics.
    if "standaloneApks" in metadata:
        if not universal_api28:
            raise RuntimeError("Standalone APK diagnostics require the API 28 contract")
        expected.update(standalone_names(version).values())
        verify_standalones(payload, metadata, version=version)
    if {item.name for item in payload.iterdir()} != expected:
        raise RuntimeError("Diagnostic APK artifact inventory is not canonical")
    original_workflow = {"repository": repository, "runId": producer_run_id,
        "runAttempt": attempt, "workflowSha": producer_source_sha}
    original = CandidateContext(version, channel, {**materials, "emulebbBuild": pins["emulebbBuild"],
        "emulebbBuildTests": pins["emulebbBuildTests"]}, original_workflow,
        apk_sources=ApkSourceContext(pins["apkBuild"], pins["emulebbBuildTests"]),
        apk_signer_sha256=signer_sha256, apk_version_code=metadata.get("versionCode"), apk_universal_api28=universal_api28,
        release_validator_build_sha=build_ref, apk_harness_root=layout.tests_repo_root.resolve()).checked()
    admitted_apk(payload, manifest_name=names["manifest"], manifest_sha256=manifest_sha256, context=original,
                 legacy_metadata=legacy_metadata)
    _fields(metadata, {"sbom": names["sbom"], "sbomSha256": release._sha256(payload / names["sbom"])}, "Diagnostic original SPDX bytes")
    native_names = android_package.names(version, "x86_64")
    native = root / "peer"
    authority.append(_download_diagnostic_artifact(selected["emulebb-rust-android-developer-payload-x86_64"], native,
        repository=repository, source_sha=producer_source_sha, run_id=producer_run_id, names=set(native_names.values())))
    peer = prepare_peer(layout, artifacts=native, abi="x86_64", version=version,
        source_sha=producer_source_sha, peer_build_ref=pins["apkBuild" if stable else "emulebbBuild"],
        producer_context=original, channel=channel,
        legacy_metadata=legacy_metadata)
    executor = CandidateContext(version, channel, {**materials, "emulebbBuildTests": harness_ref},
        producer.executor, apk_sources=ApkSourceContext(build_ref, harness_ref), apk_signer_sha256=signer_sha256,
        release_validator_build_sha=build_ref, apk_harness_root=layout.tests_repo_root.resolve(),
        apk_version_code=metadata["versionCode"], apk_universal_api28=universal_api28).checked()
    # The pinned Harness needs producer schema data to seed the native peer.
    # Project only those files, never the producer source tree.
    profile_root = root / "producer-profile"
    profile_hashes = {}
    for name in REPLAY_PROFILE_FILES:
        content = _producer_blob(repository, tree, name)
        path = profile_root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(content)
        profile_hashes[name] = hashlib.sha256(content).hexdigest()
    _check_replay_checkouts(layout, materials, harness_ref)
    return probe_emulator_guest(layout, image=image, apk_payload={"context": executor, "producerContext": original,
        "legacyPackageMetadata": legacy_metadata,
        "diagnosticReplay": {"producerWorkflow": original_workflow, "producerSources": original.apk_materials,
            "executorWorkflow": executor.workflow, "executorSources": {"build": build_ref, "harness": harness_ref},
            "artifacts": authority, "publicationEligible": False,
            "exerciseApk36Recovery": exercise_recovery, "apk34RollbackPreflight": rollback_preflight}, "metadata": metadata,
        "payload": payload.resolve(), "manifestName": names["manifest"], "manifestSha256": manifest_sha256,
        "peer": peer, "peerManifestSha256": release._sha256(peer / "manifest.json"), "soakSeconds": 0,
        "replayProfile": profile_root, "replayProfileHashes": profile_hashes})


def recheck_prepared_peer(directory: Path, manifest_sha256: str) -> None:
    """Protect the exact flattened bytes mounted by both fresh guest invocations."""
    manifest = directory / "manifest.json"
    if directory.is_symlink() or manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 65536:
        raise RuntimeError("Android fresh guest peer manifest is missing or redirected")
    files = _read(manifest, expected_sha256=manifest_sha256).get("files")
    if not isinstance(files, dict) or set(files) not in ({"emulebb-rust"}, {"emulebb-rust", "libc++_shared.so"}):
        raise RuntimeError("Android fresh guest peer files differ from the admitted native subset")
    for name, record in files.items():
        path = directory / name
        if (not isinstance(record, dict) or path.is_symlink() or not path.is_file()
                or type(record.get("sizeBytes")) is not int
                or not 0 < record["sizeBytes"] <= 512 * 1024**2 or path.stat().st_size != record["sizeBytes"]
                or release._sha256(path) != record.get("sha256")):
            raise RuntimeError("Android fresh guest peer bytes differ from the admitted native subset")


def qualify(layout, *, image: str, payload: Path, manifest_name: str, manifest_sha256: str,
            source_sha: str, signer_sha256: str, version_code: int, version: str,
            peer_artifacts: Path | None, peer_build_ref: str | None, build_ref: str, harness_ref: str,
            soak_seconds: int = 0, universal_api28: bool = False, channel: str = "nightly",
            profile_upgrade: bool = False, stable_baseline: Path | None = None) -> Path:
    from .android_apk_fresh_guest import enabled
    from .android_toolchain import probe_emulator_guest
    if image not in {"apk" + str(api) for api in qualification_apis(universal_api28)}:
        raise ValueError("Select an APK guest in the independently requested qualification matrix")
    older_guest = universal_api28 and int(image.removeprefix("apk")) in OLDER_APIS
    if type(soak_seconds) is not int or not 0 <= soak_seconds <= 7 * 86400:
        raise ValueError("APK observation requires an explicit bounded duration")
    if older_guest and (peer_artifacts is not None or peer_build_ref is not None or soak_seconds):
        raise ValueError("Older Android basic qualification cannot accept a peer or endurance inputs")
    if not older_guest and (peer_artifacts is None or peer_build_ref is None):
        raise ValueError("Full Android lifecycle requires the exact same-source peer")
    context = qualification_context(layout, version=version, source_sha=source_sha, signer_sha256=signer_sha256,
        version_code=version_code, build_ref=build_ref, harness_ref=harness_ref, universal_api28=universal_api28,
        channel=channel)
    metadata = admitted_apk(payload, manifest_name=manifest_name, manifest_sha256=manifest_sha256, context=context)
    baseline_inputs = {}
    if (stable_baseline is not None) != (profile_upgrade and channel == "stable"):
        raise ValueError("Stable Android profile qualification requires the explicit preceding Stable baseline")
    if profile_upgrade:
        selected = (stable_profile_baseline(stable_baseline, version, signer_sha256)
                    if stable_baseline is not None else PROFILE_BASELINE)
        target_schema = _target_profile_schema(layout.emulebb_rust_repo_root)
        if (image != "apk34" or not universal_api28 or soak_seconds or version_code <= selected["versionCode"]
                or source_sha == selected["sourceSha"] or target_schema < selected["schema"]):
            raise RuntimeError("Android profile upgrade requires the API 34 guest and a newer signed universal APK")
        baseline_inputs = {
            "upgradeBaseline": profile_upgrade_baseline(layout.output_root.resolve(), signer_sha256, selected),
            "upgradeTargetSchema": target_schema,
        }
    peer_inputs = {}
    if not older_guest:
        if channel == "stable" and peer_build_ref != context.apk_sources.build_sha:
            raise RuntimeError("Stable APK native peer source authority must match the APK Builder revision")
        peer = prepare_peer(layout, artifacts=peer_artifacts, abi="x86_64", version=version,
                            source_sha=source_sha, peer_build_ref=peer_build_ref, channel=channel)
        peer_inputs = {"peer": peer, "peerManifestSha256": release._sha256(peer / "manifest.json")}
    return probe_emulator_guest(layout, image=image, apk_payload={"context": context, "metadata": metadata,
        "payload": payload.resolve(), "manifestName": manifest_name, "manifestSha256": manifest_sha256,
        "soakSeconds": soak_seconds, **peer_inputs, **baseline_inputs,
        "provenance": release._emulebb_rust_package_provenance(layout, layout.emulebb_rust_repo_root)},
        fresh_guest_recovery=enabled(context, image, profile_upgrade=profile_upgrade))


def assemble(layout, *, payload: Path, manifest_name: str, manifest_sha256: str, evidence_dir: Path,
             release_dir: Path, source_sha: str, signer_sha256: str, version_code: int, version: str,
             build_ref: str, harness_ref: str, universal_api28: bool = False, channel: str = "nightly",
             profile_upgrade_evidence: Path | None = None, stable_baseline: Path | None = None) -> Path:
    context = qualification_context(layout, version=version, source_sha=source_sha, signer_sha256=signer_sha256,
        version_code=version_code, build_ref=build_ref, harness_ref=harness_ref, universal_api28=universal_api28,
        channel=channel)
    metadata = admitted_apk(payload, manifest_name=manifest_name, manifest_sha256=manifest_sha256, context=context)
    # Both workflow identities have already been checked on admission. A
    # rerun can mix emulator attempts without changing the APK bytes.
    producer_attempt = int(metadata["workflow"]["runAttempt"])
    qualification_attempt = int(context.workflow["runAttempt"])
    if channel == "stable" or profile_upgrade_evidence is not None or stable_baseline is not None:
        if (channel != "stable" or profile_upgrade_evidence is None or stable_baseline is None
                or not universal_api28 or profile_upgrade_evidence.is_symlink()
                or not profile_upgrade_evidence.resolve().is_relative_to(layout.output_root.resolve())):
            raise RuntimeError("Stable APK assembly requires a hosted upgrade receipt and the selected baseline")
        baseline = stable_profile_baseline(stable_baseline, version, signer_sha256)
        target_schema = _target_profile_schema(layout.emulebb_rust_repo_root)
        if target_schema < baseline["schema"]:
            raise RuntimeError("Stable Android profile target is below the previous release schema")
        receipt = _read(profile_upgrade_evidence)
        attempt = _hosted(receipt, context, "APK profile upgrade guest receipt")
        require_guest_attempt(attempt, producer=producer_attempt, qualification=qualification_attempt)
        validate_guest_identity(receipt, identity=metadata["buildIdentity"], apk_sha256=metadata["apk"]["sha256"],
            manifest_sha256=manifest_sha256, api=34, source=context.apk_sources, signer_sha256=signer_sha256,
            version_code=version_code, scope="apk-profile-upgrade")
        _same(receipt.get("baseline"), {**baseline, "manifestName": public_names(baseline["version"])["manifest"]},
              "APK profile upgrade baseline")
        validate_profile_upgrade(receipt.get("profileUpgrade"), metadata, baseline, target_schema)
    contract = apk_contract(context)
    apis = qualification_apis(universal_api28)
    paths = sorted(evidence_dir.rglob("validation.json"))
    if len(paths) != len(apis) or any(path.is_symlink() or not path.resolve().is_relative_to(evidence_dir.resolve()) for path in paths):
        raise RuntimeError("APK assembly requires one owned guest receipt file per selected Android API")
    proofs = [_read(path) for path in paths]
    if {proof.get("guest", {}).get("sdk") for proof in proofs} != apis:
        raise RuntimeError("APK assembly requires separate receipts for the complete selected API matrix")
    for proof in proofs:
        attempt = validate_guest(
            proof, context=context, identity=metadata["buildIdentity"], apk_sha256=metadata["apk"]["sha256"],
            manifest_sha256=manifest_sha256, api=proof["guest"]["sdk"], contract=contract,
        )
        require_guest_attempt(attempt, producer=producer_attempt, qualification=qualification_attempt)
    if not release_dir.resolve().is_relative_to(layout.output_root.resolve()):
        raise RuntimeError("APK qualification assembly must remain below the inherited output root")
    release_dir.mkdir(parents=True, exist_ok=True)
    output = release_dir / public_names(version)["proof"]
    value = {"schema": "emulebb.android.apk-qualification/1", "status": "passed", "apkSha256": metadata["apk"]["sha256"],
        "apkManifestSha256": manifest_sha256, "signerSha256": signer_sha256, "versionCode": version_code,
        "buildIdentity": metadata["buildIdentity"], "source": {"build": {"commit": build_ref}, "harness": {"commit": harness_ref}},
        "runtimeExecution": "executed", "deviceQualification": "emulator-only", "proofs": sorted(proofs, key=lambda proof: proof["guest"]["sdk"]),
        **release._emulebb_rust_artifact_origin()}
    with output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True) + "\n")
    return output
