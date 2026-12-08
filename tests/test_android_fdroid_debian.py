"""Require actual fdroidserver scans and keep the catalog draft disabled."""
from pathlib import Path
import subprocess
from zipfile import ZipFile

import pytest
import yaml

from emule_workspace import android_fdroid_debian as debian


def test_local_recipe_activation_keeps_the_shareable_metadata_disabled(tmp_path, monkeypatch):
    source = tmp_path / "emulebb-rust"
    source.mkdir()
    builder = tmp_path / "emulebb-build"
    builder.mkdir()
    monkeypatch.setattr(debian, "BUILDER", builder)
    recipe, ephemeral = tmp_path / "recipe", tmp_path / "ephemeral"
    app = f"{debian.APPLICATION_ID}.yml"
    (recipe / "metadata").mkdir(parents=True)
    (recipe / "srclibs").mkdir()
    metadata = {"Repo": "https://github.com/emulebb/emulebb-rust.git",
                "Builds": [{"disable": "rehearsal", "commit": "a" * 40, "output": debian.RECIPE_APK}]}
    draft = recipe / "metadata" / app
    draft.write_text(yaml.safe_dump(metadata), encoding="utf-8")
    for name in debian.SOURCE_LIBRARIES:
        (recipe / "srclibs" / f"{name}.yml").write_text(yaml.safe_dump({"RepoType": "git", "Repo": "public"}))
    debian._activate_local_recipe(recipe, ephemeral, source)
    active = yaml.safe_load((ephemeral / "metadata" / app).read_bytes())
    assert active["Repo"] == source.as_uri()
    assert active["Builds"] == [{"commit": "a" * 40, "output": debian.RECIPE_APK}]
    assert yaml.safe_load(draft.read_bytes()) == metadata
    for name, (_, checkout) in debian.SOURCE_LIBRARIES.items():
        active_srclib = yaml.safe_load((ephemeral / "srclibs" / f"{name}.yml").read_bytes())
        assert active_srclib["Repo"] == (tmp_path / checkout).as_uri()
    metadata["Builds"][0]["binary"] = "https://example.org/signed.apk"
    draft.write_text(yaml.safe_dump(metadata), encoding="utf-8")
    with pytest.raises(ValueError, match="disabled unsigned"):
        debian._activate_local_recipe(recipe, tmp_path / "signed-attempt", source)


def test_dexdump_must_accept_every_root_dex(tmp_path, monkeypatch):
    apk, dexdump = tmp_path / "candidate.apk", tmp_path / "dexdump"
    with ZipFile(apk, "w") as archive:
        archive.writestr("classes.dex", b"one")
        archive.writestr("classes2.dex", b"two")
        archive.writestr("assets/classes3.dex", b"not a root DEX")
    seen = []

    def scan(command, **kwargs):
        program, dex = map(Path, command)
        assert program == dexdump and kwargs["check"]
        seen.append(dex.read_bytes())

    monkeypatch.setattr(debian.subprocess, "run", scan)
    debian._verify_dex_reader(apk, dexdump, tmp_path)
    assert seen == [b"one", b"two"]

    def malformed(command, **kwargs):
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(debian.subprocess, "run", malformed)
    with pytest.raises(subprocess.CalledProcessError):
        debian._verify_dex_reader(apk, dexdump, tmp_path)
    with ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"Dex-free fixture")
    with pytest.raises(RuntimeError, match="no root DEX"):
        debian._verify_dex_reader(apk, dexdump, tmp_path)
