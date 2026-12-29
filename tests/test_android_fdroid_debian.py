"""Require fdroidserver scans and keep public and local rehearsal paths separate."""
import json
from pathlib import Path
import subprocess
from zipfile import ZipFile

import pytest
import yaml

from emule_workspace import android_fdroid_debian as debian


def test_local_recipe_activation_keeps_the_shareable_metadata_disabled(tmp_path, monkeypatch):
    source = tmp_path / "emulebb-rust"
    source.mkdir()
    subprocess.run(["git", "init", "--quiet"], cwd=source, check=True)
    subprocess.run(
        ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.com",
         "-c", "commit.gpgsign=false", "commit", "--quiet", "--allow-empty", "-m", "Source fixture"],
        cwd=source, check=True,
    )
    source_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source, text=True).strip()
    source_epoch = subprocess.check_output(["git", "show", "-s", "--format=%ct"], cwd=source, text=True).strip()
    builder = tmp_path / "emulebb-build"
    builder.mkdir()
    monkeypatch.setattr(debian, "BUILDER", builder)
    recipe, ephemeral = tmp_path / "recipe", tmp_path / "ephemeral"
    app = f"{debian.APPLICATION_ID}.yml"
    (recipe / "metadata").mkdir(parents=True)
    (recipe / "srclibs").mkdir()
    metadata = {"Repo": "https://github.com/emulebb/emulebb-rust.git",
                "Builds": [{"disable": "rehearsal", "commit": source_commit, "output": debian.RECIPE_APK}]}
    draft = recipe / "metadata" / app
    draft.write_text(yaml.safe_dump(metadata), encoding="utf-8")
    for name in debian.SOURCE_LIBRARIES:
        (recipe / "srclibs" / f"{name}.yml").write_text(yaml.safe_dump({"RepoType": "git", "Repo": "public"}))
    debian._activate_local_recipe(recipe, ephemeral, source)
    active = yaml.safe_load((ephemeral / "metadata" / app).read_bytes())
    assert active["Repo"] == source.as_uri()
    assert active["Builds"] == [{"commit": source_commit, "output": debian.RECIPE_APK}]
    scratch_epoch = subprocess.check_output(
        ["git", "log", "-n1", "--pretty=%ct", "--", f"metadata/{app}"], cwd=ephemeral, text=True,
    ).strip()
    assert scratch_epoch == source_epoch
    assert yaml.safe_load(draft.read_bytes()) == metadata
    for name, (_, checkout) in debian.SOURCE_LIBRARIES.items():
        active_srclib = yaml.safe_load((ephemeral / "srclibs" / f"{name}.yml").read_bytes())
        assert active_srclib["Repo"] == (tmp_path / checkout).as_uri()
    metadata["Builds"][0]["binary"] = "https://example.org/signed.apk"
    draft.write_text(yaml.safe_dump(metadata), encoding="utf-8")
    with pytest.raises(ValueError, match="disabled unsigned"):
        debian._activate_local_recipe(recipe, tmp_path / "signed-attempt", source)


def test_public_rehearsal_keeps_pinned_urls_lints_and_runs_both_scans(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    pins = {"emulebbRust": "a" * 40, "emulebbBuild": "b" * 40}
    metadata = {"Repo": "https://github.com/emulebb/emulebb-rust.git",
                "Builds": [{"commit": pins["emulebbRust"], "output": debian.RECIPE_APK}]}
    app = f"{debian.APPLICATION_ID}.yml"
    apk = f"{debian.APPLICATION_ID}_1002.apk"
    run = tmp_path / "fdroid-project"

    def prepare(evidence, _source, version, **options):
        assert options["fdroid_signing"] and version == "0.1.2"
        recipe = evidence / "recipe"
        (recipe / "metadata").mkdir(parents=True)
        (recipe / "metadata" / app).write_text(yaml.safe_dump(metadata), encoding="utf-8")
        (recipe / "srclibs").mkdir()
        (recipe / "srclibs/Test.yml").write_text("Repo: https://example.com/src.git\n", encoding="utf-8")
        (recipe / "recipe.json").write_text(json.dumps({
            "metadata": {}, "sourceCommits": pins, "abis": ["arm64-v8a"],
        }), encoding="utf-8")
        return recipe

    def download(url, archive, sha):
        assert url.startswith("https://") and len(sha) == 64
        if archive.name == "categories.yml":
            archive.write_text("File Transfer: {}\n", encoding="utf-8")

    calls = []

    def execute(command, **options):
        assert options["cwd"] == run and options["check"]
        assert set(debian.PRELOADED).isdisjoint(options["env"])
        assert yaml.safe_load((run / "metadata" / app).read_bytes()) == metadata
        assert yaml.safe_load((run / "srclibs/Test.yml").read_bytes())["Repo"].startswith("https://")
        calls.append(command[1])
        if command[1] == "build":
            assert "--scan-binary" in command and "--no-refresh" not in command
            options["stdout"].write(b"Scanning source for common problems\nScanning APK with dexdump\n")
            for path in (run / "tmp" / apk, run / "build" / debian.APPLICATION_ID / "android" / debian.RECIPE_APK):
                path.parent.mkdir(parents=True)
                path.write_bytes(b"unsigned fixture")
        elif command[1] == "scanner":
            assert "--exit-code" in command and command[-1] == str(run / "tmp" / apk)

    monkeypatch.setattr(debian.platform, "freedesktop_os_release", lambda: {"ID": "debian", "VERSION_ID": "13"})
    monkeypatch.setattr(debian.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(debian.os, "getuid", lambda: 1000, raising=False)
    monkeypatch.setattr(debian.subprocess, "check_output", lambda *_args, **_kwargs: debian.FDROID_VERSION)
    monkeypatch.setattr(debian.subprocess, "run", execute)
    monkeypatch.setattr(debian, "prepare_fdroid_source_recipe", prepare)
    monkeypatch.setattr(debian, "_record_metadata", lambda *_args: None)
    monkeypatch.setattr(debian, "download_verified", download)
    monkeypatch.setattr(debian, "_scanner_build_tools", lambda _cache, output: output)
    monkeypatch.setattr(debian, "_verify_dex_reader", lambda *_args: None)
    monkeypatch.setenv("FDROID_EMULEBB_ANDROID_CACHE", "must-not-be-used")
    output = debian.rehearse(output=tmp_path, source=source, version="0.1.2", version_code=1002,
                             rust_sha=pins["emulebbRust"], builder_sha=pins["emulebbBuild"], fdroid_signing=True)
    assert calls == ["rewritemeta", "lint", "build", "scanner"]
    receipt = json.loads((output.parent / "rehearsal.json").read_bytes())
    assert receipt["provisioning"] == "public" and receipt["sourceCommits"] == pins
    assert receipt["fdroidBuildserver"] == "not-run" and receipt["sudoCommandsExecuted"] is False
    assert output.name == apk and debian._sha256(output) == receipt["unsignedSha256"]


def test_explicit_cache_rehearsal_is_all_or_nothing(tmp_path):
    with pytest.raises(ValueError, match="Both"):
        debian._build_environment(tmp_path, None, fdroid_signing=True)
    with pytest.raises(ValueError, match="Both"):
        debian._build_environment(None, None, fdroid_signing=False)
    env = debian._build_environment(tmp_path, tmp_path, fdroid_signing=True)
    assert env["FDROID_EMULEBB_ANDROID_CACHE"] == env["FDROID_EMULEBB_RUST_TOOLCHAIN"] == str(tmp_path.resolve())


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
