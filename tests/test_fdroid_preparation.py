"""F-Droid drafts bind production inputs and require separate publishing proof."""

from dataclasses import dataclass
import json
from pathlib import Path

import pytest
import yaml

from emule_workspace.android_apk import APPLICATION_ID, public_names
from emule_workspace.fdroid_preparation import prepare_fdroid_candidate
from emule_workspace.release import _sha256

VERSION = "0.1.0-beta.2.nightly.20261208.gaaaaaaa"
SIGNER = "b" * 64


@dataclass
class Inputs:
    output: Path
    apk: Path
    manifest: Path
    data: dict

    def write(self):
        self.manifest.write_text(json.dumps(self.data), encoding="utf-8")

    def prepare(self, *, apk=False, **pins):
        expected = {"manifest_sha256": _sha256(self.manifest), "apk_sha256": self.data["apk"]["sha256"],
                    "signer_sha256": SIGNER, **pins}
        return prepare_fdroid_candidate(self.output, self.manifest, VERSION, apk=self.apk if apk else None, **expected)


@pytest.fixture
def inputs(tmp_path):
    names = public_names(VERSION)
    apk = tmp_path / names["apk"]
    apk.write_bytes(b"APK bytes")
    fixture = Inputs(tmp_path, apk, tmp_path / names["manifest"], {
        "schema": "emulebb.android.apk-package/2", "status": "passed", "applicationId": APPLICATION_ID,
        "debug": False, "origin": "github-actions", "workflow": {"repository": "emulebb/emulebb-rust"},
        "buildIdentity": {"version": VERSION, "sourceRevision": "a" * 40, "channel": "nightly"},
        "signerSha256": SIGNER, "versionCode": 218862629, "minSdk": 28, "targetSdk": 37,
        "abis": ["arm64-v8a", "x86_64", "armeabi-v7a"],
        "source": {name: {"commit": "a" * 40} for name in (
            "emulebbRust", "emulebbBuild", "emulebbLibpcpnatpmp", "emulebbMiniupnp", "emulebbTooling")},
        "toolInputs": {"schema": "emulebb.android-tool-inputs/1", "assets": {"ndk": {"version": "30.0.16248370"}}},
        "apk": {"path": apk.name, "sha256": _sha256(apk), "sizeBytes": apk.stat().st_size},
    })
    fixture.write()
    return fixture


@pytest.mark.parametrize("apk", [False, True])
def test_fdroid_draft_records_exact_build_and_always_stays_disabled(inputs, apk):
    output = inputs.prepare(apk=apk)
    draft_file = output / f"{APPLICATION_ID}.yml"
    document = draft_file.read_text(encoding="utf-8")
    metadata = yaml.safe_load(document)
    build, = metadata["Builds"]
    assert build["disable"] and build["subdir"] == "android"
    assert build["commit"] == inputs.data["buildIdentity"]["sourceRevision"]
    assert build["versionCode"] == inputs.data["versionCode"]
    assert build["binary"].endswith(f"/rust-v{VERSION}/{inputs.apk.name}")
    assert metadata["Categories"] == ["File Transfer"]
    assert "Categories:\n  - File Transfer\n" in document
    assert "Builds:\n  - versionName:" in document
    assert metadata["Name"] == "eMuleBB"
    assert "eD2K and Kad" in metadata["Summary"] and len(metadata["Summary"]) <= 80
    assert "Android TV" in metadata["Description"]
    assert metadata["AllowedAPKSigningKeys"] == [SIGNER]
    assert metadata["AutoUpdateMode"] == metadata["UpdateCheckMode"] == "None"
    receipt = json.loads((output / "candidate.json").read_text(encoding="utf-8"))
    assert receipt["status"] == "disabled-draft" and receipt["publicationEligible"] is False
    assert receipt["apk"]["localBytesVerified"] is apk
    assert receipt["metadata"]["sha256"] == _sha256(draft_file)
    assert receipt["manifest"]["sha256"] == _sha256(inputs.manifest)
    assert any("signature reuse" in item for item in receipt["remainingChecks"])
    assert any("downloaded production APK" in item for item in receipt["remainingChecks"]) is not apk


@pytest.mark.parametrize("pin", ["manifest_sha256", "apk_sha256", "signer_sha256"])
def test_fdroid_draft_requires_independent_pins(inputs, pin):
    with pytest.raises(RuntimeError, match="trusted pin|required release identity"):
        inputs.prepare(**{pin: "0" * 64})
    assert not (inputs.output / "artifacts").exists()


@pytest.mark.parametrize(("field", "value"), [("debug", True), ("origin", "local-development"),
                                            ("applicationId", "org.emulebb.debug"), ("versionCode", True),
                                            ("abis", ["arm64-v8a"])])
def test_fdroid_draft_rejects_wrong_production_identity(inputs, field, value):
    inputs.data[field] = value
    inputs.write()
    with pytest.raises(RuntimeError, match="required release identity|positive integer"):
        inputs.prepare()
    assert not (inputs.output / "artifacts").exists()


def test_fdroid_draft_rejects_changed_local_apk(inputs):
    inputs.apk.write_bytes(b"bad bytes")
    with pytest.raises(ValueError, match="Local APK differs"):
        inputs.prepare(apk=True)
