"""Run one release-flavor APK on the isolated local KVM runner."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import re
import tempfile

from . import android_package
from .android_apk_qualification import prepare_peer
from .android_toolchain import LocalApkGuestPayload, probe_emulator_guest
from .local_release_inputs import OPENAPI, _check_inputs, _checkout, _file_sha256, _git, _release_materials, admit_local_apk
from .release import _emulebb_rust_artifact_origin
from .release_candidate import _checked_checkout, _read
from .workstreams import _safe_path


def qualify_local_apk(layout, *, rust_sha: str, image: str, manifest: Path, manifest_sha256: str,
                      apk_sha256: str, version_code: int, peer_manifest: Path, peer_manifest_sha256: str,
                      local_apk_signer: str | None = None, local_image: Path | None = None) -> Path:
    """Admit exact local bytes and keep producer and executor revisions separate."""
    if _emulebb_rust_artifact_origin()["origin"] != "local-development":
        raise RuntimeError("Local signed APK runtime cannot execute as a hosted release gate")
    workspace, output = layout.emule_workspace_root.resolve(), layout.output_root.resolve()
    builder = Path(__file__).resolve().parents[1]
    executor_sha = _git(builder, "rev-parse", "HEAD").decode().strip()
    _checked_checkout(builder, executor_sha, "Local APK runtime Builder")
    rust = _checked_checkout(layout.emulebb_rust_repo_root, rust_sha, "Local APK Rust source")
    options = {name: value for name, value in {"local_apk_signer": local_apk_signer, "local_image": local_image}.items()
               if value is not None}
    inputs = _check_inputs(workspace, output, rust_sha, **options)
    pins = inputs["pins"]
    admission = admit_local_apk(workspace, output, rust_sha, inputs, manifest=manifest, manifest_sha256=manifest_sha256,
                                 apk_sha256=apk_sha256, version_code=version_code)
    manifest = _safe_path(output, output / admission["manifest"])
    peer_manifest = _safe_path(output, peer_manifest.absolute())
    names = android_package.names(admission["version"], "x86_64")
    if (peer_manifest.name != names["manifest"] or re.fullmatch(r"[0-9a-f]{64}", peer_manifest_sha256) is None
            or _file_sha256(peer_manifest) != peer_manifest_sha256):
        raise RuntimeError("Local Android native peer requires its canonical, independently hashed manifest")
    peer_record = _read(peer_manifest)
    peer_archive = _safe_path(output, peer_manifest.with_name(names["archive"]))
    peer_sbom = _safe_path(output, peer_manifest.with_name(names["sbom"]))
    scratch = output / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="local-apk-qualification-") as temporary:
        root = Path(temporary)
        for name, repo, sha in (("harness", "emulebb-build-tests", admission["harnessSha"]),
                                ("tooling", "emulebb-tooling", pins["EMULEBB_TOOLING_REF"])):
            _checkout(workspace / "repos" / repo, sha, root / name, portable=True)
        contract = _safe_path(root / "tooling", root / "tooling" / OPENAPI)
        local_layout = replace(layout, tests_repo_root=root / "harness", tooling_repo_root=root / "tooling")
        peer = prepare_peer(
            local_layout, artifacts=peer_manifest.parent, abi="x86_64", version=admission["version"],
            source_sha=rust_sha, peer_build_ref=pins["EMULEBB_BUILD_REF"],
            legacy_metadata=peer_record.get("schema") == "emulebb.rust.package/2",
            local_materials=_release_materials(rust_sha, pins, "EMULEBB_BUILD_REF"), local_directory=root / "peer",
        )
        flattened = peer / "manifest.json"
        flattened_sha256 = _file_sha256(flattened)
        artifacts = [(output / admission[key], admission[key + "Sha256"]) for key in ("apk", "manifest", "sbom")]
        artifacts.extend(((peer_manifest, peer_manifest_sha256), (peer_archive, peer_record["sha256"]),
                          (peer_sbom, peer_record["sbomSha256"]), (flattened, flattened_sha256),
                          (contract, inputs["openapiSha256"])))
        artifacts.extend((peer / name, facts["sha256"]) for name, facts in _read(flattened)["files"].items())

        def recheck() -> None:
            for path, digest in artifacts:
                if _file_sha256(_safe_path(output, path)) != digest:
                    raise RuntimeError(f"Local signed APK runtime input changed: {path.name}")
            _checked_checkout(rust, rust_sha, "Local APK Rust source")
            _checked_checkout(root / "tooling", pins["EMULEBB_TOOLING_REF"], "Local APK OpenAPI Tooling")

        recheck()
        return probe_emulator_guest(local_layout, image=image, local_apk_payload=LocalApkGuestPayload(
            metadata=_read(manifest), payload=manifest.parent, manifest_name=manifest.name,
            manifest_sha256=manifest_sha256, peer=peer, peer_manifest_sha256=flattened_sha256,
            producer_source=admission["source"], executor_build_sha=executor_sha,
            harness_sha=admission["harnessSha"], openapi_sha256=inputs["openapiSha256"], recheck=recheck,
        ))
