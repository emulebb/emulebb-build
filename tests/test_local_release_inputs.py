from pathlib import Path

import pytest

from emule_workspace import local_release_inputs as local


@pytest.mark.parametrize("expression, declaration", [
    ('"emulebb.android.apk-package/1"', ""),
    ("APK_PACKAGE_SCHEMA", 'APK_PACKAGE_SCHEMA = "emulebb.android.apk-package/1"'),
])
def test_apk_schema_follows_signed_producer_and_harness(expression, declaration):
    producer = f'{declaration}\ndef package():\n    return {{"schema": {expression}}}\n'
    harness = '''
def admit_payload():
    return _admit_payload()

def _admit_payload():
    return receipt.get("schema") == "emulebb.android.apk-package/1"

def other():
    return "emulebb.android.apk-package/2"
'''
    assert local._producer_schemas(producer.encode()) == {"emulebb.android.apk-package/1"}
    assert local._harness_schema(harness.encode()) == "emulebb.android.apk-package/1"


def test_download_renderer_exercises_the_pinned_format(monkeypatch):
    files = {
        "emule_workspace/release_candidate.py": b'def candidate_manifest():\n    return {"formatVersion": 4}\n',
        "Cargo.toml": b'[workspace.package]\nversion = "0.1.0-beta.2"\n',
        "emule_workspace/platform_profiles.py": b'def package_layout(version):\n    return {"windows-x64": ("test.zip",)}\n',
        "tools/release_publish.py": b'''
def release_download_guidance(data, layout, name):
    if data["formatVersion"] != 5:
        raise RuntimeError("Release download guidance requires candidate format 5")
''',
    }

    def git_show(repo, command, object_path):
        assert command == "show"
        _, path = object_path.split(":", 1)
        return files[path]

    monkeypatch.setattr(local, "_git", git_show)
    with pytest.raises(RuntimeError, match="pinned validator's format 4"):
        local._check_download_renderer(Path("rust"), "a" * 40, Path("builder"), "b" * 40)
