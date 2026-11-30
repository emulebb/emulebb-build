"""Verify retained local APK emulator reports against independently admitted bytes."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .android_apk_candidate import APIS, load_apk_contract, validate_guest_execution
from .android_package import identity as validate_identity
from .release_candidate import ApkSourceContext, HASH, _object
from .workstreams import _safe_path


MAX_RECEIPT_BYTES = 32 * 1024 * 1024


def _unique_fields(pairs: list[tuple[str, object]]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise RuntimeError("Local Android runtime report repeats a JSON field")
    return fields


def _read_receipt(path: Path) -> tuple[dict, str]:
    try:
        original = path.stat()
        if not stat.S_ISREG(original.st_mode) or original.st_nlink != 1:
            raise RuntimeError("Local Android runtime requires one owned regular report file per API")
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(opened, original) or opened.st_nlink != 1:
                raise RuntimeError("Local Android runtime report changed while being opened")
            raw = stream.read(MAX_RECEIPT_BYTES + 1)
        if len(raw) > MAX_RECEIPT_BYTES:
            raise RuntimeError("Local Android runtime report exceeds the evidence limit")
        receipt = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (OSError, ValueError, RecursionError) as error:
        raise RuntimeError("Cannot read the retained Android runtime report") from error
    return _object(receipt, "Local Android runtime report"), hashlib.sha256(raw).hexdigest()


def verify_local_apk_runtime(output: Path, apk_admission: dict, harness_root: Path,
                             paths: tuple[Path, ...], *, executor_sha: str) -> dict:
    """Bind seven owned KVM lifecycle reports to previously verified local APK admission."""
    if len(paths) != len(APIS):
        raise RuntimeError("Local Android runtime requires exactly one report for every API 31–37")
    materials = _object(apk_admission.get("source"), "Admitted APK sources")
    source = ApkSourceContext(executor_sha, apk_admission.get("harnessSha")).checked()
    rust_sha, version = materials.get("emulebbRust"), apk_admission.get("version")
    apk_sha256, manifest_sha256, signer_sha256 = (
        apk_admission.get(field) for field in ("apkSha256", "manifestSha256", "signerSha256")
    )
    version_code = apk_admission.get("versionCode")
    if (apk_admission.get("runtimeExecution") != "not-run"
            or any(not isinstance(value, str) or HASH.fullmatch(value) is None
                   for value in (apk_sha256, manifest_sha256, signer_sha256))
            or type(version_code) is not int or not 1 <= version_code <= 2_100_000_000
            or not isinstance(rust_sha, str) or not isinstance(version, str)):
        raise RuntimeError("Local Android runtime requires independently admitted signed APK identity")
    validate_identity(version, "nightly", rust_sha)
    identity = {"sourceRevision": rust_sha, "version": version, "channel": "nightly"}
    output = output.resolve()
    reports_root = output / "reports" / "android-emulator-boot"
    contract = load_apk_contract(harness_root, source.harness_sha)
    reports = []
    remaining = set(APIS)
    for selected in paths:
        path = _safe_path(reports_root, selected)
        parts = path.relative_to(reports_root).parts
        if len(parts) != 2 or re.fullmatch(r"[0-9a-f]{32}", parts[0]) is None or parts[1] != "validation.json":
            raise RuntimeError("Local Android runtime requires an owned emulator validation.json report")
        receipt, digest = _read_receipt(path)
        if (receipt.get("origin") != "local-development" or "workflow" not in receipt
                or receipt["workflow"] is not None or receipt.get("publicationEligible") is not False
                or "diagnosticReplay" in receipt):
            raise RuntimeError("Local Android runtime requires explicit non-publishable local-development provenance")
        if receipt.get("apkProducerSource") != materials:
            raise RuntimeError("Local Android runtime APK producer sources differ from admission")
        api = _object(receipt.get("guest"), "Local Android guest facts").get("sdk")
        if type(api) is not int or api not in remaining:
            raise RuntimeError("Local Android runtime requires exactly one report for every API 31–37")
        validate_guest_execution(receipt, identity=identity, apk_sha256=apk_sha256, manifest_sha256=manifest_sha256,
                                 api=api, contract=contract, source=source, signer_sha256=signer_sha256,
                                 version_code=version_code)
        remaining.remove(api)
        reports.append({"api": api, "path": path.relative_to(output).as_posix(), "sha256": digest})
    return {
        "schema": "emulebb.android.local-apk-runtime/1",
        "status": "passed",
        "origin": "local-development",
        "workflow": None,
        "publicationEligible": False,
        "buildIdentity": identity,
        "apkSha256": apk_sha256,
        "apkManifestSha256": manifest_sha256,
        "signerSha256": signer_sha256,
        "versionCode": version_code,
        "source": {"build": {"commit": source.build_sha}, "harness": {"commit": source.harness_sha}},
        "apkProducerSource": materials,
        "runtimeExecution": "executed",
        "deviceQualification": "emulator-only",
        "reports": sorted(reports, key=lambda item: item["api"]),
    }
