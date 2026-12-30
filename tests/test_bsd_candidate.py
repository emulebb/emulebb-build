import json

import pytest

from emule_workspace import bsd_candidate
from emule_workspace.bsd_candidate import (
    _LANES, _UPGRADE_BASELINES, admit_native_bsd, native_bsd_deferred, native_bsd_release_lanes,
    stage_upgrade_baseline, verify_native_bsd,
)
from emule_workspace.release_candidate import CandidateContext, SOURCE_NAMES, _record, _sha256


@pytest.fixture
def sealed_bsd(tmp_path, request):
    context = CandidateContext(
        getattr(request, "param", "0.1.2"), "stable", {name: "a" * 40 for name in SOURCE_NAMES},
        {"repository": "emulebb/emulebb-rust", "runId": "7", "runAttempt": "1", "workflowSha": "a" * 40},
        profile_target_schema=155,
    )
    packages = {}
    for lane, (version, _, target, suffix) in native_bsd_release_lanes(context.version).items():
        family = lane.split("-", 1)[0]
        archive = tmp_path / f"{context.stem}-{lane}.{suffix}"
        archive.write_bytes(lane.encode())
        manifest = archive.with_name(archive.name + ".manifest.json")
        manifest.write_text(json.dumps({
            "schema": f"emulebb.rust.{family}-native-package/1", "version": context.version,
            "source": {name: {"commit": sha} for name, sha in context.materials.items()}, "sourceDirty": False,
            "channel": context.channel, "target": target, "platform": lane, "asset": archive.name,
            "sha256": _sha256(archive),
        }), encoding="utf-8")
        packages[lane] = {"asset": _record(archive), "manifest": _record(manifest), "producer": context.workflow,
                          "osVersion": version, **{name: "b" * 64 for name in (
                              "producerSha256", "serialSha256", "guestProofSha256", "guestExitSha256",
                              "bootMediaSha256", "runtimeSha256", "upgradeSha256",
                          )}}
        if context.version not in {"0.1.0", "0.1.1"} and lane in {"freebsd-x64", *_UPGRADE_BASELINES}:
            packages[lane]["profileTargetSchema"] = context.profile_target_schema
        if lane == "openbsd-arm64":
            packages[lane].update(kernel="GENERIC.MP", onlineCpus=3)
    receipt = tmp_path / f"{context.stem}-native-bsd.json"
    data = {"schema": "emulebb.rust.native-bsd-seal/1", "version": context.version, "source": context.source.copy(),
            "origin": "github-actions", "workflow": context.workflow, "baseCandidateManifestSha256": "c" * 64,
            "packages": packages}
    if deferred := native_bsd_deferred(context.version):
        data["deferred"] = deferred
    receipt.write_text(json.dumps(data), encoding="utf-8")
    return context, receipt, data


@pytest.mark.parametrize("lane", ["freebsd-x64", *_UPGRADE_BASELINES])
@pytest.mark.parametrize("target", [None, 154, 156, "155", 155.0, True])
def test_bsd_seal_requires_the_exact_upgrade_target(sealed_bsd, lane, target):
    context, receipt, data = sealed_bsd
    proof = data["packages"][lane]
    if target is None:
        del proof["profileTargetSchema"]
    else:
        proof["profileTargetSchema"] = target
    receipt.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(RuntimeError, match=f"{lane} profile target"):
        verify_native_bsd(receipt.parent, context, required=True)


@pytest.mark.parametrize("lane", ["freebsd-x64", *_UPGRADE_BASELINES])
def test_upgrade_admission_compares_the_verified_target_with_source(sealed_bsd, monkeypatch, lane):
    context, _, _ = sealed_bsd
    outcomes = iter([154, 155])
    monkeypatch.setattr(bsd_candidate, "verify_profile_upgrade", lambda *a, **kw: next(outcomes))
    witness = {"baseline": {"assetSha256": "b" * 64}}
    with pytest.raises(RuntimeError, match=f"{lane} profile target"):
        bsd_candidate._verify_native_upgrade(witness, lane, context)
    assert bsd_candidate._verify_native_upgrade(witness, lane, context) == 155


@pytest.mark.parametrize("sealed_bsd", ["0.1.1", "0.1.2"], indirect=True)
def test_stable_bsd_seal_must_match_all_seven_packages(sealed_bsd):
    context, receipt, data = sealed_bsd
    found, names = verify_native_bsd(receipt.parent, context, required=True)
    assert found == data and len(names) == 15
    assert "deferred" not in found and "openbsd-arm64" in found["packages"]


@pytest.mark.parametrize("sealed_bsd", ["0.1.1"], indirect=True)
@pytest.mark.parametrize("cpus", [3, 4, 6])
def test_openbsd_arm64_seal_keeps_the_admitted_guest_profile(sealed_bsd, cpus):
    context, receipt, data = sealed_bsd
    data["packages"]["openbsd-arm64"]["onlineCpus"] = cpus
    receipt.write_text(json.dumps(data), encoding="utf-8")
    found, _ = verify_native_bsd(receipt.parent, context, required=True)
    assert found["packages"]["openbsd-arm64"]["onlineCpus"] == cpus


@pytest.mark.parametrize(("kernel", "cpus"), [
    ("GENERIC", 6), (None, 6), ("GENERIC.MP", "6"), ("GENERIC.MP", 6.0),
    ("GENERIC.MP", 5), ("GENERIC.MP", 7), ("GENERIC.MP", 8), ("GENERIC.MP", None),
])
def test_openbsd_arm64_seal_rejects_other_guest_profiles(sealed_bsd, kernel, cpus):
    context, receipt, data = sealed_bsd
    data["packages"]["openbsd-arm64"].update(kernel=kernel, onlineCpus=cpus)
    receipt.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(RuntimeError, match="multiprocessor"):
        verify_native_bsd(receipt.parent, context, required=True)


@pytest.mark.parametrize("sealed_bsd", ["0.1.0"], indirect=True)
def test_versioned_stable_seal_explicitly_defers_only_openbsd_arm64(sealed_bsd):
    context, receipt, data = sealed_bsd
    found, names = verify_native_bsd(receipt.parent, context, required=True)
    assert found == data and len(names) == 13
    assert set(found["packages"]) == set(_LANES) - {"openbsd-arm64"}
    assert found["deferred"] == {"openbsd-arm64": "native-build-hosted-runtime-limit"}
    assert not any("openbsd-arm64" in name for name in names)


@pytest.mark.parametrize("sealed_bsd", ["0.1.0"], indirect=True)
@pytest.mark.parametrize("fault", ["another-lane", "extra-lane", "missing-deferral", "misstated-deferral"])
def test_deferred_stable_rejects_other_omissions_or_incorrect_disclosure(sealed_bsd, fault):
    context, receipt, data = sealed_bsd
    if fault == "another-lane":
        data["packages"].pop("openbsd-x64")
    elif fault == "extra-lane":
        data["packages"]["openbsd-arm64"] = data["packages"]["openbsd-x64"]
    elif fault == "missing-deferral":
        data.pop("deferred")
    else:
        data["deferred"]["openbsd-arm64"] = "unknown"
    receipt.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(RuntimeError):
        verify_native_bsd(receipt.parent, context, required=True)


@pytest.mark.parametrize("sealed_bsd", ["0.1.1"], indirect=True)
@pytest.mark.parametrize("fault", ["missing-lane", "openbsd-missing", "source", "package", "upgrade", "openbsd-single-cpu"])
def test_stable_bsd_seal_rejects_incomplete_or_mismatched_evidence(sealed_bsd, fault):
    context, receipt, data = sealed_bsd
    if fault == "missing-lane":
        del data["packages"]["freebsd-x64"]
    elif fault == "openbsd-missing":
        del data["packages"]["openbsd-arm64"]
    elif fault == "source":
        data["source"]["emulebbRust"] = "d" * 40
    elif fault == "package":
        (receipt.parent / data["packages"]["dragonfly-x64"]["asset"]["name"]).write_bytes(b"wrong package")
    elif fault == "openbsd-single-cpu":
        data["packages"]["openbsd-arm64"]["onlineCpus"] = 1
    else:
        del data["packages"]["netbsd-x64"]["upgradeSha256"]
    receipt.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(RuntimeError):
        verify_native_bsd(receipt.parent, context, required=True)


def test_stable_bsd_requires_all_same_run_downloads(sealed_bsd):
    context, receipt, _ = sealed_bsd
    downloads = receipt.parent / "incoming"
    downloads.mkdir()
    (downloads / "freebsd-arm64").mkdir()
    with pytest.raises(RuntimeError, match="exact native BSD artifact directories"):
        admit_native_bsd(receipt.parent, downloads, context, "c" * 64)


@pytest.mark.parametrize("sealed_bsd", ["0.1.0"], indirect=True)
def test_deferred_stable_refuses_an_extra_openbsd_arm64_download(sealed_bsd):
    context, receipt, _ = sealed_bsd
    downloads = receipt.parent / "incoming"
    downloads.mkdir()
    for lane in _LANES:
        (downloads / lane).mkdir()
    with pytest.raises(RuntimeError, match="exact native BSD artifact directories"):
        admit_native_bsd(receipt.parent, downloads, context, "c" * 64)


@pytest.mark.parametrize(("lane", "other_lane"), [("dragonfly-x64", "openbsd-x64"), ("netbsd-x64", "dragonfly-x64")])
def test_native_upgrade_rejects_another_platform_baseline(tmp_path, monkeypatch, lane, other_lane):
    source, version = _UPGRADE_BASELINES[other_lane]
    monkeypatch.setattr(bsd_candidate, "_emulebb_rust_artifact_origin", lambda: {"origin": "github-actions"})
    other_suffix = _LANES[other_lane][3]
    (tmp_path / f"emulebb-rust-v{version}-{other_lane}.{other_suffix}.manifest.json").write_text("{}", encoding="utf-8")
    with pytest.raises(RuntimeError, match=f"regular file named .*{lane}"):
        stage_upgrade_baseline(tmp_path, tmp_path / "staged", lane=lane, version=version,
                               source_sha=source, builder_sha="b" * 40, harness_sha="c" * 40)
