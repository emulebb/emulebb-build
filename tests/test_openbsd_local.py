import json
from pathlib import Path
from types import SimpleNamespace

from click.testing import CliRunner
import pytest

from emule_workspace import cli, openbsd_local
from emule_workspace.release_support import _sha256


@pytest.fixture
def local_inputs(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    volume = tmp_path / "volume"
    volume.mkdir()
    monkeypatch.setenv("EMULEBB_MECHANICAL_VOLUME_ROOT", str(volume))
    prepared = tmp_path / "prepared"
    prepared.mkdir()
    iso = volume / "toolchain.iso"
    iso.write_bytes(b"media")
    shas = {"builder_sha": "b" * 40, "rust_sha": "a" * 40, "harness_sha": "c" * 40}
    receipt = prepared / "toolchain-media.json"
    receipt.write_text(json.dumps({"schema": "emulebb.openbsd.toolchain-media/1", "status": "sealed",
                                  "platform": "openbsd-arm64", "sourceSha": shas["rust_sha"],
                                  "isoSha256": _sha256(iso)}))
    identity = prepared / "local-inputs.json"
    identity.write_text(json.dumps({"schema": "emulebb.openbsd.local-inputs/1", "builderSha": shas["builder_sha"],
                                    "rustSha": shas["rust_sha"], "harnessSha": shas["harness_sha"],
                                    "mediaReceiptSha256": _sha256(receipt)}))
    harness = tmp_path / "harness"
    monkeypatch.setattr(openbsd_local, "_selected", lambda *_args, **_options: {"harness": harness})
    layout = SimpleNamespace(output_root=tmp_path)
    arguments = dict(shas, prepared_dir=prepared, prepared_sha=_sha256(identity), toolchain_iso=iso,
                     report_dir=tmp_path / "new-report", package_cpus=5)
    arguments.update({name: (tmp_path / name, "a" * 64) for name in (
        "installed", "qemu", "qemu_img", "firmware_code", "firmware_vars",
    )})
    return layout, arguments, receipt, harness


def test_local_qualification_delegates_only_installed_tcg_package(local_inputs, monkeypatch):
    layout, arguments, receipt, harness = local_inputs
    calls = []
    monkeypatch.setattr(openbsd_local, "_harness", lambda *call: calls.append(call))
    openbsd_local.qualify_local_openbsd(layout, **arguments)
    module, flags, cwd = calls[0]
    assert module == "openbsd_installer" and cwd == harness
    assert flags[:5] == ["--architecture", "arm64", "--accelerator", "tcg", "--installed"]
    offset = flags.index("--with-toolchain")
    assert flags[offset + 1:offset + 5] == [arguments["toolchain_iso"], _sha256(arguments["toolchain_iso"]),
                                          receipt, _sha256(receipt)]
    assert flags[-5:] == ["--package-cpus", "5", "--deadline-seconds", "20700", "--local-compile-progress"]


@pytest.mark.parametrize("mutation", ["stale-source", "other-harness", "bad-prepared-pin", "changed-receipt", "other-volume"])
def test_local_qualification_refuses_invalid_inputs_without_running_guest(local_inputs, monkeypatch, mutation):
    layout, arguments, receipt, _ = local_inputs
    monkeypatch.setattr(openbsd_local, "_harness", lambda *_: pytest.fail("launched with invalid input"))
    match mutation:
        case "stale-source":
            arguments["rust_sha"] = "d" * 40
        case "other-harness":
            arguments["harness_sha"] = "d" * 40
        case "bad-prepared-pin":
            arguments["prepared_sha"] = "d" * 64
        case "changed-receipt":
            receipt.write_text("{}")
        case "other-volume":
            arguments["toolchain_iso"] = layout.output_root / "other.iso"
            arguments["toolchain_iso"].touch()
    with pytest.raises(RuntimeError):
        openbsd_local.qualify_local_openbsd(layout, **arguments)


@pytest.mark.parametrize(("hosted", "volume", "error"), [
    ("true", "/volume", "unavailable in GitHub Actions"), ("", "", "EMULEBB_MECHANICAL_VOLUME_ROOT"),
])
def test_local_workstream_selection_requires_local_volume(monkeypatch, hosted, volume, error):
    monkeypatch.setenv("GITHUB_ACTIONS", hosted)
    monkeypatch.setenv("EMULEBB_MECHANICAL_VOLUME_ROOT", volume)
    with pytest.raises(RuntimeError, match=error):
        openbsd_local._selected(object(), builder_sha="", rust_sha="", harness_sha="")


def test_local_prepare_freezes_and_seals_without_starting_guest(tmp_path, monkeypatch):
    volume = tmp_path / "volume"
    volume.mkdir()
    monkeypatch.setenv("EMULEBB_MECHANICAL_VOLUME_ROOT", str(volume))
    rust, builder, harness = (tmp_path / name for name in ("rust", "builder", "harness"))
    (rust / "tools").mkdir(parents=True)
    (rust / "tools/ci-toolchain.json").write_text(json.dumps({"inputs": {
        pin: "d" * 40 for pin in openbsd_local.COMPANION_PINS.values()
    }}))
    monkeypatch.setattr(openbsd_local, "_selected", lambda *_args, **_kwargs: {
        "emulebbRust": rust, "emulebbBuild": builder, "harness": harness,
    })
    monkeypatch.setattr(openbsd_local, "_emulebb_rust_native_source_roots", lambda _: (
        tmp_path / "miniupnp", tmp_path / "libpcpnatpmp",
    ))
    monkeypatch.setattr(openbsd_local.release, "_emulebb_rust_workspace_version", lambda _: "0.1.1")
    authority = tmp_path / "toolchain-inputs.json"
    authority.write_text(json.dumps({"schema": "emulebb.openbsd.native-toolchain-inputs/1", "status": "verified",
                                    "platform": "openbsd-arm64", "buildPackages": ["sqlite3.tgz"]}))

    def freeze(**inputs):
        assert inputs["version"] == "0.1.1" and inputs["channel"] == "development"
        assert inputs["expected_materials"]["emulebbRust"] == "a" * 40
        source = inputs["destination"]
        source.mkdir(parents=True)
        (source / "source-bundle.tar.gz").touch()
        (source / "source-bundle.json").touch()
        return source

    def archive(command, *, cwd, **_):
        assert cwd == builder and command[:3] == ["git", "archive", "--format=tar"]
        assert command[-1] == "b" * 40
        Path(command[3].removeprefix("--output=")).touch()

    def seal(module, arguments, checkout):
        assert module == "openbsd_toolchain_media" and checkout == harness
        assert arguments[:3] == ["--inputs", authority, _sha256(authority)]
        arguments[-1].write_text("sealed")

    monkeypatch.setattr(openbsd_local, "prepare_bsd_source_bundle", freeze)
    monkeypatch.setattr(openbsd_local, "run_native", archive)
    monkeypatch.setattr(openbsd_local, "_harness", seal)
    prepared = tmp_path / "prepared"
    openbsd_local.prepare_local_openbsd(SimpleNamespace(output_root=tmp_path, emule_workspace_root=tmp_path),
        builder_sha="b" * 40, rust_sha="a" * 40, harness_sha="c" * 40, tooling_repo=tmp_path / "tooling",
        toolchain_inputs=(authority, _sha256(authority)), prepared_dir=prepared, toolchain_iso=volume / "toolchain.iso")
    identity = json.loads((prepared / "local-inputs.json").read_text())
    assert identity == {"schema": "emulebb.openbsd.local-inputs/1", "rustSha": "a" * 40,
                        "builderSha": "b" * 40, "harnessSha": "c" * 40,
                        "mediaReceiptSha256": _sha256(prepared / "toolchain-media.json")}


@pytest.mark.parametrize("command", ["prepare", "qualify"])
def test_local_cli_requires_single_builder_lock(tmp_path, monkeypatch, command):
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **_: cli.WorkspaceOptions(workspace_root=tmp_path))
    layout = object()
    monkeypatch.setattr(cli, "load_layout", lambda *_args, **_kwargs: layout)
    launched = []
    locks = []
    monkeypatch.setattr(openbsd_local, f"{command}_local_openbsd", lambda *args, **kwargs: launched.append((args, kwargs)))

    def lock(name, operation):
        locks.append(name)
        return operation

    monkeypatch.setattr(cli, "_locked", lock)
    pinned = tmp_path / "file"
    pinned.touch()
    argv = [f"{command}-rust-openbsd-arm64-local", "--builder-sha", "a" * 40, "--rust-sha", "b" * 40,
            "--harness-sha", "c" * 40, "--prepared-dir", str(tmp_path), "--toolchain-iso", str(pinned)]
    if command == "prepare":
        argv += ["--tooling-repo", str(tmp_path), "--toolchain-inputs", str(pinned), "choose-authority"]
    else:
        argv += ["--prepared-sha", "choose-prepared", "--report-dir", str(tmp_path), "--package-cpus", "5"]
        for name in ("installed", "qemu", "qemu-img", "firmware-code", "firmware-vars"):
            argv += [f"--{name}", str(pinned), "choose-file"]
    result = CliRunner().invoke(cli.main, argv)
    assert result.exit_code == 0, result.output
    assert locks == [f"{command} local OpenBSD ARM64"]
    assert launched[0][0] == (layout,)
    assert launched[0][1]["toolchain_iso"] == Path(pinned)
