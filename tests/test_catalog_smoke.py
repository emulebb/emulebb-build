import argparse
from contextlib import nullcontext
import subprocess
import sys
from types import ModuleType, SimpleNamespace

import pytest

from emule_workspace import catalog_smoke


@pytest.mark.parametrize("fault", [None, "translated", "dmg-bytes", "installed-bytes", "wrong-slice", "wrong-harness"])
def test_homebrew_smoke_binds_the_installed_app_and_uses_pinned_native_harness(tmp_path, monkeypatch, fault):
    version = "0.1.0-beta.2.nightly.20261130.gab3ba9ae"
    dmg = tmp_path / f"emulebb-rust-v{version}-macos-arm64.dmg"
    dmg.write_bytes(b"selected dmg")
    app = tmp_path / "eMuleBB Rust.app"
    app.mkdir()
    harness = tmp_path / "harness"
    harness.mkdir()
    args = argparse.Namespace(harness=harness, harness_sha="a" * 40, source_sha="b" * 40,
                              dmg=dmg, dmg_sha256=catalog_smoke._sha256(dmg), installed_app=app,
                              architecture="arm64", version=version, work=tmp_path / "runtime")
    if fault == "dmg-bytes":
        dmg.write_bytes(b"wrong dmg")
    monkeypatch.setattr(catalog_smoke.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(catalog_smoke.platform, "machine", lambda: "arm64")
    monkeypatch.setattr(catalog_smoke, "_mounted_dmg", lambda *_: nullcontext(tmp_path / "original.app"))

    def check_output(command, **_):
        if command[0] == "sysctl":
            return "1" if fault == "translated" else "0"
        assert command == ["lipo", "-archs", str(app / "Contents/MacOS/emulebb-rust")]
        return "x86_64" if fault == "wrong-slice" else "arm64"

    def run(command, **_):
        assert command == ["diff", "-qr", str(tmp_path / "original.app"), str(app)]
        if fault == "installed-bytes":
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(catalog_smoke.subprocess, "check_output", check_output)
    monkeypatch.setattr(catalog_smoke.subprocess, "run", run)
    invoked = []

    def smoke(binary, webui, work, identity):
        invoked.append(identity)
        assert binary == app / "Contents/MacOS/emulebb-rust"
        assert webui == app / "Contents/MacOS/webui" and work == args.work
        return {"status": "passed"}

    provenance = ModuleType("emule_test_harness.build_provenance")
    provenance.require_clean_git_source = lambda *a, **k: SimpleNamespace(
        revision="c" * 40 if fault == "wrong-harness" else args.harness_sha,
    )
    scripts = ModuleType("emule_test_harness.script_modules")
    scripts.load_script_module = lambda *_: SimpleNamespace(_smoke_basic_startup=smoke)
    monkeypatch.setitem(sys.modules, provenance.__name__, provenance)
    monkeypatch.setitem(sys.modules, scripts.__name__, scripts)
    monkeypatch.setattr(sys, "path", sys.path.copy())

    if fault:
        with pytest.raises((ValueError, RuntimeError, subprocess.CalledProcessError)):
            catalog_smoke.smoke_homebrew_app(args)
        assert invoked == []
    else:
        result = catalog_smoke.smoke_homebrew_app(args)
        assert result["installedBundleMatchesDmg"] and result["nativeSlice"] == "arm64"
        assert invoked == [{"version": version, "channel": "nightly", "sourceRevision": args.source_sha,
                            "platform": "arm64", "build": "release"}]
