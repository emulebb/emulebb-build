"""Check that the local F-Droid rehearsal cannot silently use local build inputs."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import android_fdroid_local as local


@pytest.mark.parametrize("fault", [None, "changed", "cached", "scan", "source"])
def test_cold_result_requires_exact_unmodified_arm64_apk(tmp_path, fault):
    apk = tmp_path / f"{local.APP}_1002.apk"
    apk.write_bytes(b"unsigned")
    pins = {"emulebbRust": "a" * 40, "emulebbBuild": "b" * 40}
    proof = {"schema": "emulebb.android.fdroid-debian-rehearsal/1", "status": "passed",
             "version": "0.1.2", "versionCode": 1002, "sourceCommits": pins, "signing": "fdroid",
             "provisioning": "public", "abis": ["arm64-v8a"], "publicationEligible": False,
             "sourceScan": "passed", "binaryScan": "passed", "lint": "passed", "scanner": "passed",
             "unsignedSha256": hashlib.sha256(apk.read_bytes()).hexdigest()}
    if fault == "changed":
        apk.write_bytes(b"other")
    elif fault == "cached":
        proof["provisioning"] = "preloaded"
    elif fault == "scan":
        del proof["binaryScan"]
    elif fault == "source":
        proof["sourceCommits"] = {**pins, "emulebbBuild": "f" * 40}
    (tmp_path / "rehearsal.json").write_text(json.dumps(proof), encoding="utf-8")
    if fault is None:
        assert local._readback(tmp_path, pins, "0.1.2", 1002) == apk
    else:
        with pytest.raises(RuntimeError, match="public source"):
            local._readback(tmp_path, pins, "0.1.2", 1002)


def test_local_public_rehearsal_exposes_only_controller_and_fresh_evidence(monkeypatch, tmp_path):
    from emule_workspace import android_fdroid, linux_containers

    pins = {"emulebbRust": "a" * 40, "emulebbBuild": "b" * 40}
    calls = []

    def recipe(source, rust_sha, builder_sha, version, code, *, fdroid_signing):
        assert source == tmp_path and (rust_sha, builder_sha) == tuple(pins.values())
        assert fdroid_signing and (version, code) == ("0.1.2", 1002)
        calls.append("sources")
        return pins, {}

    image = "sha256:" + "e" * 64

    def execute(docker, args, log, *, append, timeout):
        assert append and timeout is None and image in args
        assert args[args.index("--user") + 1] == "1000:1000"
        assert "no-new-privileges" in args and "PATH=/usr/bin:/bin" in args
        mounts = [args[i + 1] for i, value in enumerate(args) if value == "--mount"]
        assert mounts == [f"type=bind,source={log.parent / 'controller'},target=/controller,readonly",
                          f"type=bind,source={log.parent / 'artifacts'},target=/export"]
        assert not list((log.parent / "artifacts").iterdir())
        assert not any("FDROID_EMULEBB_" in value for value in args)
        calls.append("run")

    monkeypatch.setattr(android_fdroid, "recipe_inputs", recipe)
    monkeypatch.setattr(linux_containers, "_builder_user", lambda _: "1000:1000")
    monkeypatch.setattr(linux_containers, "run_owned_container", execute)
    monkeypatch.setattr(linux_containers.LinuxDocker, "path", lambda _, path: str(path))
    monkeypatch.setattr(local.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=image.encode()))
    monkeypatch.setattr(local, "_readback", lambda *args: Path("checked.apk"))
    layout = SimpleNamespace(output_root=tmp_path, emulebb_rust_repo_root=tmp_path)
    assert local.rehearse(layout, rust_sha="a" * 40, builder_sha="b" * 40,
                           version="0.1.2", version_code=1002) == Path("checked.apk")
    assert calls == ["sources", "run", "sources"]
