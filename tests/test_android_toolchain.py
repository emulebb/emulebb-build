"""Android inputs must fail closed before any downloaded tool can be used."""
from __future__ import annotations

import copy
import hashlib
import io
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.error import HTTPError

import pytest

from emule_workspace import android_inputs, config, python_runtime, storage_plan
from emule_workspace import android_toolchain as android
from emule_workspace.ci_linux_images import PYTHON_IMAGE


@pytest.mark.parametrize(("failure", "expected", "exit_code"), [
    ("none", "azure:update azure:download azure:install", 0),
    ("update", "azure:update official:update official:download official:install", 0),
    ("download", "azure:update azure:download official:update official:download official:install", 0),
    ("install", "azure:update azure:download azure:install", 1),
    ("both-updates", "azure:update official:update", 1),
    ("both-downloads", "azure:update azure:download official:update official:download", 1),
])
def test_emulator_image_retries_signed_fetch_once_before_offline_install(tmp_path, failure, expected, exit_code):
    shell = shutil.which("sh")
    if shell is None:
        shell = subprocess.check_output(["git", "var", "GIT_SHELL_PATH"], text=True).strip()
    recipe = (Path(android.__file__).parent / "release_assets/android/Dockerfile.emulator").read_text(encoding="utf-8")
    assert f"FROM {PYTHON_IMAGE} AS apt-ca" in recipe
    assert "mirror=https://azure.archive.ubuntu.com/ubuntu" in recipe
    commands = recipe.split("<<'APT'\n", 1)[1].split("\nAPT\n", 1)[0]
    assert commands.count("apt-get") == 1
    assert all("timeout " not in line for line in commands.splitlines() if not line.lstrip().startswith("#"))
    commands = commands.replace(". /etc/os-release", "VERSION_CODENAME=resolute", 1)
    # Intercept APT so we can verify the exact error and fallback sequence offline.
    commands = commands.replace("apt-get", "fake_apt_get", 1)
    fake_apt = r"""
PATH=/usr/bin:$PATH
export TMPDIR=.
fake_apt_get() {
    [ "$DEBIAN_FRONTEND" = noninteractive ] || return 99
    for option in Dir::Etc::sourceparts=- Acquire::Retries=0 Acquire::https::Timeout=20 \
        Acquire::https::AllowRedirect=false Acquire::https::CAInfo=/run/emulebb-apt-ca.crt \
        Acquire::https::Verify-Peer=true Acquire::https::Verify-Host=true \
        Acquire::AllowInsecureRepositories=false APT::Get::AllowUnauthenticated=false; do
        case " $* " in
            *" $option "*) ;;
            *) return 99 ;;
        esac
    done
    source_file= origin= operation=
    for argument do
        case "$argument" in
            Dir::Etc::sourcelist=*) source_file=${argument#*=} ;;
            update) operation=update ;;
            --download-only) operation=download ;;
            --no-download) operation=install ;;
        esac
    done
    [ "$(grep -c '^deb \[signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg\] https://' "$source_file")" = 3 ] || return 99
    case "$(cat "$source_file")" in
        *azure.archive.ubuntu.com*) origin=azure ;;
        *archive.ubuntu.com*) origin=official ;;
        *) return 99 ;;
    esac
    printf '%s:%s\n' "$origin" "$operation"
    [ "$origin:$operation" != "azure:$fixture_failure" ] &&
        [ "$operation:$fixture_failure" != "update:both-updates" ] &&
        [ "$operation:$fixture_failure" != "download:both-downloads" ]
}
"""
    result = subprocess.run(
        [shell, "-s"], input=f"fixture_failure={failure}\n" + fake_apt + commands,
        cwd=tmp_path, text=True, capture_output=True, timeout=10,
    )
    assert result.returncode == exit_code, result.stderr
    assert result.stdout.split() == expected.split()


@pytest.fixture
def cache(tmp_path, monkeypatch):
    payload = b"synthetic official archive bytes"
    value = copy.deepcopy(android.tool_inputs())
    for item in value["assets"].values():
        item["sha256"] = hashlib.sha256(payload).hexdigest()
    monkeypatch.setattr(config, "resolve_required_workspace_roots", lambda: (tmp_path / "workspace", tmp_path))
    monkeypatch.setattr(android, "tool_inputs", lambda: value)
    monkeypatch.setattr(android_inputs, "tool_inputs", lambda: value)
    # Exercise the real checksum-verifying downloader, with only HTTP mocked.
    download = Mock(side_effect=lambda *args, **kwargs: io.BytesIO(payload))
    monkeypatch.setattr(python_runtime.urllib.request, "urlopen", download)
    return tmp_path, value, payload, download


def test_registered_cache_serves_pins_under_one_lease_and_blocks_external_mode(cache, monkeypatch):
    from contextlib import contextmanager
    from emule_workspace import pinned_cache
    output, _, payload, _ = cache
    workspace = output / "workspace"
    inventory = workspace / storage_plan.INVENTORY
    inventory.parent.mkdir(parents=True)
    inventory.write_text('{"storage":{}}')
    disk = output / "volume"
    cold = disk / "emulebb-cache"
    cold.mkdir(parents=True)
    layout = SimpleNamespace(emule_workspace_root=workspace, output_root=output)
    plan = {"environment": {"EMULEBB_COLD_CACHE_ROOT": str(cold)}, "cacheVolume": "a", "reservePercent": 10}
    monkeypatch.setattr(pinned_cache.shutil, "disk_usage", lambda _: SimpleNamespace(total=100, free=60))
    events = []

    @contextmanager
    def lease(path, *, read_only):
        assert path == disk
        events.append("leased")
        try:
            yield
        finally:
            events.append("released")

    guest = SimpleNamespace(mechanical_volume_lease=lease)
    monkeypatch.setattr(pinned_cache, "placement", lambda _: ({"storage": plan}, {"a": disk}, guest))
    with pinned_cache.input_session(layout):
        receipt = android.fetch_tool_inputs()
        assert receipt.parent == cold / "android-tool-inputs"
        value = json.loads(receipt.read_text())
        assert value["root"] == "EMULEBB_COLD_CACHE_ROOT"
        assert all((cold / item["path"]).read_bytes() == payload for item in value["assets"].values())
        assert android.fetch_tool_inputs() == receipt
        assert events == ["leased"]
        assert not (output / "cache").exists()
        external = output / "standalone"
        external.mkdir()
        with pytest.raises(ValueError, match="External Android output"):
            android.fetch_tool_inputs(external_output=external)
        assert not list(external.iterdir())
    assert events == ["leased", "released"]
    plan["environment"]["EMULEBB_COLD_CACHE_ROOT"] = str(disk / "missing")
    with pinned_cache.input_session(layout), pytest.raises(ValueError, match="unavailable"):
        android.fetch_tool_inputs()
    assert not (output / "cache").exists()


def test_fetch_records_actual_bytes_and_rechecks_offline_cache(cache):
    output, inputs, payload, download = cache
    receipt = android.fetch_tool_inputs()
    value = json.loads(receipt.read_text(encoding="utf-8"))
    assert value["schema"] == "emulebb.android-tool-cache/1"
    assert set(value["assets"]) == android.ROLES
    for role, item in value["assets"].items():
        assert (output / item["path"]).read_bytes() == payload
        assert item["size"] == len(payload)
        assert item["sha256"] == inputs["assets"][role]["sha256"]
    before = receipt.read_bytes()
    download.reset_mock()
    assert android.fetch_tool_inputs() == receipt
    assert receipt.read_bytes() == before
    download.assert_not_called()


def test_fetch_stages_verified_cache_with_only_an_explicit_output(cache, monkeypatch):
    monkeypatch.setattr(storage_plan, "_configured_role", lambda: False)
    root, _inputs, payload, _download = cache
    workspace, output = root / "workspace", root / "buildserver"
    workspace.mkdir()
    output.mkdir()
    monkeypatch.setenv("EMULEBB_WORKSPACE_ROOT", str(workspace))
    monkeypatch.delenv("EMULEBB_WORKSPACE_OUTPUT_ROOT", raising=False)
    monkeypatch.setattr(config, "resolve_required_workspace_roots", Mock(side_effect=AssertionError))

    receipt = android.fetch_tool_inputs(external_output=output)
    assert receipt == output / "cache/android-tool-inputs/verified-inputs.json"
    for item in json.loads(receipt.read_bytes())["assets"].values():
        assert (output / item["path"]).read_bytes() == payload
    with pytest.raises(ValueError, match="outside source directories"):
        android.fetch_tool_inputs(external_output=workspace)
    assert not list(workspace.iterdir())
    inventory = workspace / storage_plan.INVENTORY
    inventory.parent.mkdir(parents=True)
    inventory.write_text('{"storage":{}}')
    with pytest.raises(ValueError, match="External Android output"):
        android.fetch_tool_inputs(external_output=output)


def test_corrupt_cache_does_not_refresh_receipt_or_download_over_it(cache):
    output, _inputs, _payload, download = cache
    receipt = android.fetch_tool_inputs()
    before = receipt.read_bytes()
    first = next(iter(json.loads(before)["assets"].values()))
    (output / first["path"]).write_bytes(b"corrupted cached input")
    download.reset_mock()
    with pytest.raises(RuntimeError, match="checksum mismatch"):
        android.fetch_tool_inputs()
    assert receipt.read_bytes() == before
    download.assert_not_called()


def test_corrupt_download_is_never_published_as_verified(cache, monkeypatch):
    output, _inputs, _payload, _download = cache
    monkeypatch.setattr(python_runtime.urllib.request, "urlopen", lambda *args, **kwargs: io.BytesIO(b"tampered"))
    with pytest.raises(RuntimeError, match="checksum mismatch"):
        android.fetch_tool_inputs()
    assert not (output / "cache/android-tool-inputs/verified-inputs.json").exists()
    assert not list((output / "cache/android-tool-inputs").rglob("*.zip"))


def test_http_failure_identifies_the_reviewed_asset_without_creating_a_receipt(cache, monkeypatch):
    output, inputs, _payload, _download = cache
    role = sorted(inputs["assets"])[0]
    item = inputs["assets"][role]
    failed = Mock(side_effect=HTTPError(item["url"], 504, "Gateway Time-out", {}, None))
    monkeypatch.setattr(android, "download_verified", failed)
    with pytest.raises(RuntimeError, match=f"Android input {role} from .* failed: HTTP Error 504"):
        android.fetch_tool_inputs()
    assert not (output / "cache/android-tool-inputs/verified-inputs.json").exists()


def test_archive_symlink_is_rejected_without_touching_target(cache):
    output, _inputs, _payload, download = cache
    receipt = android.fetch_tool_inputs()
    item = next(iter(json.loads(receipt.read_text())["assets"].values()))
    archive = output / item["path"]
    external = output / "operator-file"
    external.write_bytes(b"preserve operator data")
    archive.unlink()
    archive.symlink_to(external)
    download.reset_mock()
    with pytest.raises(RuntimeError, match="symlink archives"):
        android.fetch_tool_inputs()
    assert external.read_bytes() == b"preserve operator data"
    download.assert_not_called()


def test_external_cache_directory_is_rejected(cache, tmp_path):
    output, _inputs, _payload, download = cache
    external = tmp_path.parent / (tmp_path.name + "-outside")
    external.mkdir()
    (output / "cache").mkdir()
    (output / "cache/android-tool-inputs").symlink_to(external, target_is_directory=True)
    with pytest.raises(RuntimeError, match="selected output root"):
        android.fetch_tool_inputs()
    assert not list(external.iterdir())
    download.assert_not_called()


@pytest.mark.parametrize("images,roles", [
    ((), {"emulator", "platform-tools"}),
    (("min",), {"emulator", "platform-tools", "system-image-min"}),
    (("current",), {"emulator", "platform-tools", "system-image-current"}),
    (("min", "current"), {"emulator", "platform-tools", "system-image-min", "system-image-current"}),
])
def test_emulator_cache_downloads_only_requested_images_and_rechecks_every_byte(cache, monkeypatch, images, roles):
    output, _tools, payload, download = cache
    value = copy.deepcopy(android.emulator_inputs())
    for item in value["assets"].values():
        item["sha256"] = hashlib.sha256(payload).hexdigest()
    monkeypatch.setattr(android, "emulator_inputs", lambda: value)
    receipt = android.fetch_emulator_inputs(images=images)
    assert receipt == output / "cache/android-emulator-inputs/verified-inputs.json"
    records = json.loads(receipt.read_text())
    assert records["schema"] == "emulebb.android-emulator-cache/1"
    assert set(records["assets"]) == roles
    assert download.call_count == len(roles)
    before = receipt.read_bytes()
    download.reset_mock()
    android.fetch_emulator_inputs(images=images)
    download.assert_not_called()
    first = next(iter(records["assets"].values()))
    (output / first["path"]).write_bytes(b"tampered input")
    with pytest.raises(RuntimeError, match="checksum mismatch"):
        android.fetch_emulator_inputs(images=images)
    assert receipt.read_bytes() == before
    download.assert_not_called()


@pytest.mark.parametrize("images", [("unknown",), ("min", "min")])
def test_unknown_or_duplicate_image_selection_fails_before_downloading(monkeypatch, images):
    download = Mock()
    monkeypatch.setattr(android, "download_verified", download)
    with pytest.raises(ValueError, match="unique"):
        android.fetch_emulator_inputs(images=images)
    download.assert_not_called()


@pytest.mark.parametrize("hosted", [False, True])
def test_apk_image_is_probed_after_registration_as_nonroot_and_readonly(tmp_path, monkeypatch, hosted):
    from emule_workspace import linux_containers
    base = Mock()
    monkeypatch.setattr(android, "prepare_toolchain", base)
    docker = Mock()
    docker.__enter__ = Mock(return_value=docker)
    docker.__exit__ = Mock(return_value=False)
    docker.prefix = []
    docker.path.side_effect = str
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda distro: docker)
    monkeypatch.setattr(linux_containers, "_builder_user", lambda docker: "1000:1000")
    def execute(docker, arguments, log, **kwargs):
        assert kwargs["timeout"] == 300
        assert arguments[-1] == "--apk"
        assert "local/emulebb-android-apk-toolchain:reviewed" in arguments
        assert "--read-only" in arguments and "none" in arguments and "1000:1000" in arguments
        log.write_text(json.dumps({"schema": "emulebb.android-apk-toolchain-probe/1", "inputs": android.tool_inputs()}))
    monkeypatch.setattr(linux_containers, "run_owned_container", execute)
    build = Mock()
    monkeypatch.setattr(android, "_build_android_image", build)
    report = android.prepare_apk_toolchain(SimpleNamespace(output_root=tmp_path), hosted=hosted)
    assert json.loads(report.read_text())["schema"] == "emulebb.android-apk-toolchain-probe/1"
    base.assert_called_once_with(SimpleNamespace(output_root=tmp_path), wsl_distro="Ubuntu", hosted=hosted)
    if hosted:
        docker.run.assert_not_called()
        command, log = build.call_args.args
        assert command[:3] == ["docker", "build", "--progress=plain"]
        assert command[command.index("--file") + 1].endswith("/Dockerfile.apk")
        assert log == report.with_name("build.log")
    else:
        build.assert_not_called()
        assert docker.run.call_args.args[0] == "build"
        assert docker.run.call_args.kwargs.get("timeout") is None


@pytest.mark.parametrize(("hosted", "use_mirror"), [(False, False), (True, False), (True, True)])
def test_native_image_build_streams_progress_only_with_explicit_hosted_provenance(
        tmp_path, monkeypatch, hosted, use_mirror):
    from emule_workspace import ci_image_sources, linux_containers
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(config, "resolve_required_workspace_roots", lambda: (tmp_path, tmp_path))
    fetch = Mock(return_value=tmp_path / "verified-inputs.json")
    monkeypatch.setattr(android, "fetch_tool_inputs", fetch)
    docker = Mock()
    docker.__enter__ = Mock(return_value=docker)
    docker.__exit__ = Mock(return_value=False)
    docker.prefix = []
    docker.path.side_effect = str
    docker.run.return_value = SimpleNamespace(stdout="amd64")
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda distro: docker)
    monkeypatch.setattr(linux_containers, "_builder_user", lambda docker: "1000:1000")
    build = Mock()
    monkeypatch.setattr(android, "_build_android_image", build)

    def execute(_docker, arguments, log, *, timeout):
        assert "--read-only" in arguments and "none" in arguments and "1000:1000" in arguments
        assert timeout == 300
        log.write_text(json.dumps({"schema": "emulebb.android-toolchain-probe/1", "inputs": android.tool_inputs()}))

    monkeypatch.setattr(linux_containers, "run_owned_container", execute)
    report = android.prepare_toolchain(SimpleNamespace(output_root=tmp_path), hosted=hosted,
                                       use_ci_image_mirrors=use_mirror)
    assert json.loads(report.read_text())["schema"] == "emulebb.android-toolchain-probe/1"
    fetch.assert_called_once_with()
    if hosted:
        docker.run.assert_called_once_with("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30)
        command, log = build.call_args.args
        assert command[:3] == ["docker", "build", "--progress=plain"]
        assert command[command.index("--file") + 1].endswith("/Dockerfile")
        assert log == report.with_name("build.log")
        if use_mirror:
            upstream = ci_image_sources.UPSTREAM_RUST["gnu"]
            digest = upstream.rsplit("@", 1)[1]
            assert command[command.index("--build-arg") + 1] == (
                f"RUST_IMAGE=ghcr.io/emulebb/emulebb-build-ci/rust-gnu@{digest}")
            assert upstream not in command
        else:
            assert "--build-arg" not in command
    else:
        build.assert_not_called()
        assert docker.run.call_args.args[0] == "build"
        assert docker.run.call_args.kwargs.get("timeout") is None
        assert "--build-arg" not in docker.run.call_args.args


def test_native_android_image_default_pin_and_local_mirror_rejection():
    from emule_workspace.ci_image_sources import UPSTREAM_RUST
    dockerfile = Path(android.__file__).parent / "release_assets/android/Dockerfile"
    assert dockerfile.read_text(encoding="utf-8").splitlines()[:2] == [
        "ARG RUST_IMAGE=" + UPSTREAM_RUST["gnu"], "FROM ${RUST_IMAGE}"]
    with pytest.raises(ValueError, match="requires hosted provenance"):
        android.prepare_toolchain(None, use_ci_image_mirrors=True)


def test_emulator_preparation_never_fetches_or_prepares_compiler_tools(tmp_path, monkeypatch):
    from emule_workspace import linux_containers

    monkeypatch.setattr(config, "resolve_required_workspace_roots", lambda: (tmp_path / "workspace", tmp_path))
    compiler = Mock(side_effect=AssertionError("guest boot must not prepare compiler inputs"))
    monkeypatch.setattr(android, "prepare_toolchain", compiler)
    monkeypatch.setattr(android, "fetch_tool_inputs", compiler)
    receipt = tmp_path / "runtime-cache/receipt.json"
    receipt.parent.mkdir()
    fetch = Mock(return_value=receipt)
    monkeypatch.setattr(android, "fetch_emulator_inputs", fetch)
    docker = Mock()
    docker.__enter__ = Mock(return_value=docker)
    docker.__exit__ = Mock(return_value=False)
    docker.prefix = []
    docker.path.side_effect = lambda path: str(path)
    identity = "sha256:" + "5" * 64
    docker.run.side_effect = lambda *args, **kwargs: SimpleNamespace(stdout="amd64" if args[0] == "version" else identity)
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda distro: docker)
    monkeypatch.setattr(linux_containers, "_builder_user", lambda docker: "1000:1000")
    build = Mock()
    monkeypatch.setattr(android, "_build_android_image", build)
    inputs = android.emulator_subset(android.emulator_inputs(), ())
    def probe(docker, arguments, log, **kwargs):
        assert identity in arguments and "none" in arguments
        log.write_text(json.dumps({"schema": "emulebb.android-emulator-toolchain-probe/1",
            "inputs": inputs, "runtimeExecution": "not-run"}))
    monkeypatch.setattr(linux_containers, "run_owned_container", probe)
    report = android.prepare_emulator_toolchain(SimpleNamespace(output_root=tmp_path))
    value = json.loads(report.read_text())
    assert set(value["inputs"]["assets"]) == {"emulator", "platform-tools"}
    assert value["image"]["id"] == identity
    assert "toolchainReport" not in value
    compiler.assert_not_called()
    fetch.assert_called_once_with(images=())
    assert "--progress=plain" in build.call_args.args[0]
    assert build.call_args.kwargs == {"phase": "emulator-tools"}


def test_android_image_build_reports_completed_stages_without_echoing_raw_output(tmp_path, capsys):
    log = tmp_path / "build.log"
    android._build_android_image(
        [sys.executable, "-c", 'print("#4 preparing /private/path"); print("#4 DONE 5.0s"); print("#5 CACHED")'],
        log,
    )
    assert "/private/path" in log.read_text()
    assert capsys.readouterr().out.splitlines() == ["Docker stage 4 done", "Docker stage 5 cached"]

    with pytest.raises(RuntimeError, match="Android APK toolchain build exited with code 7") as compiler_failure:
        android._build_android_image([sys.executable, "-c", "raise SystemExit(7)"], log, label="Android APK toolchain")
    assert type(compiler_failure.value) is RuntimeError


@pytest.mark.parametrize("second_failure", ["", "#9 ERROR: also-private"])
def test_android_image_failure_preserves_only_bounded_buildkit_facts(tmp_path, capsys, second_failure):
    log = tmp_path / "build.log"
    lines = ["#7 CACHED", "#6 DONE 1.2s", "#8 0.2 #99 ERROR: forged stage",
             "#10000 ERROR: unbounded-stage", "#8 ERROR: private-value", second_failure]
    output = "\n".join(lines)
    command = [sys.executable, "-c", f"print({output!r}); raise SystemExit(1)"]
    with pytest.raises(android._AndroidImageBuildError) as caught:
        android._build_android_image(command, log, phase="browser-image")
    expected = {"phase": "image-build", "imagePhase": "browser-image", "reason": "docker-build-failed",
                "exitCode": 1, "lastCompletedStage": 6}
    if not second_failure:
        expected["failedStage"] = 8
    assert caught.value.public_details() == expected
    assert "private-value" in log.read_text()
    assert capsys.readouterr().out.splitlines() == ["Docker stage 7 cached", "Docker stage 6 done"]


def test_android_image_failure_omits_untrusted_phase_and_invalid_numeric_fields():
    def failure(phase):
        return android._AndroidImageBuildError("private failure message", phase=phase, exit_code=-99,
                                              completed_stage=True, failed_stage=10000)

    assert failure("private phase").public_details() == {}
    assert failure("emulator-tools").public_details() == {
        "phase": "image-build", "imagePhase": "emulator-tools", "reason": "docker-build-failed",
    }
