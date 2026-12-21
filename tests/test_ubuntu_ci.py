"""Provisioning failures must be bounded and must never weaken APT trust."""
from pathlib import Path
import json
import os
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from emule_workspace import cli, ubuntu_ci


@pytest.mark.parametrize("status", ["passed", "failed"])
def test_image_entrypoint_publishes_receipt_and_preserves_failure(tmp_path, monkeypatch, capsys, status):
    monkeypatch.setattr(ubuntu_ci.os, "geteuid", lambda: 0, raising=False)
    receipt = {"status": status, "operations": [{"operation": "install", "attempt": 1,
                                               "returncode": 100 if status == "failed" else 0}]}
    if status == "failed":
        receipt["diagnostic"] = "Synthetic public APT install failure"
    failure = ubuntu_ci.ProvisioningError("Synthetic Ubuntu install failure", receipt)
    calls = []
    def provision(**kwargs):
        calls.append(kwargs)
        if status == "failed":
            raise failure
        return receipt
    monkeypatch.setattr(ubuntu_ci, "provision_dependencies", provision)
    report = tmp_path / "provisioning.json"
    arguments = ["--image-build", "--report", str(report)]
    if status == "failed":
        with pytest.raises(ubuntu_ci.ProvisioningError) as raised:
            ubuntu_ci.image_build_main(arguments)
        assert raised.value is failure
    else:
        ubuntu_ci.image_build_main(arguments)
    assert calls == [{"profile": "rust-prepared-builder", "image_build": True}]
    assert json.loads(capsys.readouterr().out) == receipt
    assert json.loads(report.read_text(encoding="utf-8")) == receipt


class AptHost:
    def __init__(self, root, architecture="amd64", failures=(), diagnostic="public apt diagnostic"):
        self.root, self.architecture = root, architecture
        self.failures = list(failures)
        self.diagnostic = diagnostic
        self.commands = []
        self.sources = []
        self.keyring = root / "ubuntu-archive-keyring.gpg"
        self.keyring.write_bytes(b"synthetic signing keyring")

    def run(self, arguments, **kwargs):
        self.commands.append((arguments, kwargs))
        if "apt-get" in arguments:
            source = next(item.split("=", 1)[1] for item in arguments if item.startswith("Dir::Etc::sourcelist="))
            self.sources.append(Path(source).read_text(encoding="utf-8"))
            return SimpleNamespace(returncode=self.failures.pop(0) if self.failures else 0, stdout=self.diagnostic)
        if "dpkg-query" in arguments:
            return SimpleNamespace(returncode=0, stdout=(
                "dpkg-dev\t1.0\tall\n"
                f"appstream\t1.0\t{self.architecture}\ndesktop-file-utils\t1.0\t{self.architecture}\n"
                f"file\t1.0\t{self.architecture}\n"))
        return SimpleNamespace(returncode=0, stdout=self.architecture + "\n")

    def provision(self, **kwargs):
        return ubuntu_ci.provision_dependencies(profile="rust-native-release", runner=self.run,
                                                os_release={"ID": "ubuntu", "VERSION_CODENAME": "noble"},
                                                keyring=self.keyring, scratch_root=self.root,
                                                privileged=False, **kwargs)


def test_productive_image_install_survives_the_old_total_limit(tmp_path, capsys):
    host = AptHost(tmp_path)
    elapsed = 0

    def install(arguments):
        nonlocal elapsed
        assert elapsed == 0
        assert arguments[:4] == ["env", "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C", "apt-get"]
        assert "timeout" not in arguments and "sudo" not in arguments
        assert "Acquire::https::Timeout=20" in arguments and "Acquire::Retries=0" in arguments
        assert "Acquire::https::Verify-Host=true" in arguments
        assert "APT::Get::AllowUnauthenticated=false" in arguments
        assert arguments[-len(ubuntu_ci.PROFILES["rust-prepared-builder"]):] == list(
            ubuntu_ci.PROFILES["rust-prepared-builder"])
        elapsed = 601
        return host.run(arguments)

    proof = ubuntu_ci.provision_dependencies(
        profile="rust-prepared-builder", deadline_seconds=600, runner=host.run, clock=lambda: elapsed,
        os_release={"ID": "ubuntu", "VERSION_CODENAME": "noble"}, keyring=host.keyring,
        scratch_root=tmp_path, privileged=True, image_build=True, image_installer=install,
    )
    assert proof["status"] == "passed" and proof["elapsedSeconds"] == 601
    assert proof["installDeadlineSeconds"] is None
    assert proof["sourceGroup"] == "official" and proof["hostSourcesModified"] is False
    assert host.sources[0] == host.sources[1]
    assert [entry["returncode"] for entry in proof["operations"]] == [0, 0]
    assert host.commands[-1][1]["timeout"] == 30
    assert "timeout" in host.commands[-1][0] and "dpkg-query" in host.commands[-1][0]
    assert "install attempt 1/3" in capsys.readouterr().out


def test_image_install_preserves_the_finite_attempt_limit(tmp_path):
    host = AptHost(tmp_path, failures=[0, 100, 100, 100])
    with pytest.raises(ubuntu_ci.ProvisioningError) as error:
        ubuntu_ci.provision_dependencies(
            profile="rust-prepared-builder", deadline_seconds=600, runner=host.run,
            os_release={"ID": "ubuntu", "VERSION_CODENAME": "noble"}, keyring=host.keyring,
            scratch_root=tmp_path, privileged=True, image_build=True, image_installer=host.run,
        )
    result = error.value.receipt
    assert result["status"] == "failed" and result["maximumAttempts"] == 3
    installs = [entry for entry in result["operations"] if entry["operation"] == "install"]
    assert [(entry["attempt"], entry["returncode"]) for entry in installs] == [(1, 100), (2, 100), (3, 100)]
    assert all("dpkg-query" not in args for args, _ in host.commands)


def test_image_install_reports_closed_progress_and_keeps_failure_diagnostic(monkeypatch, capsys):
    proc = SimpleNamespace(stdout=iter([
        "Unpacking libc6:amd64 (2.39) ...\n",
        "synthetic private line\n",
        "Setting up cmake (3.28.3) ...\n",
        "synthetic public install error\n",
    ]), wait=lambda: 100)
    class FakeProcess:
        def __enter__(self):
            return proc

        def __exit__(self, *_):
            return False

    monkeypatch.setattr(ubuntu_ci.subprocess, "Popen", lambda *a, **kw: FakeProcess())
    result = ubuntu_ci._install_in_image(["apt-get", "install"])
    assert result.returncode == 100 and result.stdout.endswith("synthetic public install error\n")
    assert capsys.readouterr().out.splitlines() == [
        "Ubuntu image provisioning: Unpacking libc6:amd64",
        "Ubuntu image provisioning: Setting up cmake",
    ]


@pytest.mark.parametrize("architecture,archive,security", [
    ("amd64", "https://archive.ubuntu.com/ubuntu", "https://security.ubuntu.com/ubuntu"),
    ("arm64", "https://ports.ubuntu.com/ubuntu-ports", "https://ports.ubuntu.com/ubuntu-ports"),
])
def test_signed_https_architecture_sources_without_rewriting_other_repositories(tmp_path, architecture, archive, security):
    vendor = tmp_path / "unrelated-vendor.sources"
    vendor.write_bytes(b"Types: deb\nURIs: https://vendor.example.invalid/repo\nSigned-By: /vendor.gpg\n")
    before = vendor.read_bytes()
    host = AptHost(tmp_path, architecture)
    result = host.provision()
    assert result["status"] == "passed" and result["architecture"] == architecture
    assert vendor.read_bytes() == before
    sources = host.sources[0].splitlines()
    assert len(sources) == 3 and all(f"arch={architecture} signed-by={host.keyring}" in line for line in sources)
    assert f"] {archive} noble main universe" in sources[0]
    assert f"] {security} noble-security main universe" in sources[2]
    apt = [args for args, _ in host.commands if "apt-get" in args]
    for args in apt:
        assert args[:3] == ["sudo", "--non-interactive", "--"]
        assert "timeout" not in args
        assert "APT::Update::Error-Mode=any" in args
        assert "Acquire::Retries=0" in args and "Acquire::https::Timeout=20" in args
        assert "Acquire::https::Verify-Peer=true" in args
        assert "Acquire::AllowInsecureRepositories=false" in args
        assert "APT::Get::AllowUnauthenticated=false" in args
        assert "Dir::Etc::sourceparts=-" in args and "APT::Get::List-Cleanup=false" in args
        assert "--allow-unauthenticated" not in args
    assert "--no-install-recommends" in apt[-1]
    assert apt[-1][-4:] == ["dpkg-dev", "appstream", "desktop-file-utils", "file"]
    assert not list(tmp_path.glob("emulebb-ubuntu-apt-*"))


def test_default_provisioning_waits_across_slow_apt_operations_and_uses_fresh_readback(tmp_path):
    host = AptHost(tmp_path, failures=[100, 0, 0])
    ticks = iter([0, 172800])
    report = host.provision(clock=lambda: next(ticks))
    assert report["deadlineSeconds"] is None and report["elapsedSeconds"] == 172800
    assert [entry["operation"] for entry in report["operations"]] == ["update", "update", "install"]
    for argv, options in host.commands:
        if "apt-get" in argv:
            assert "timeout" not in argv and options["timeout"] is None
        else:
            assert options["timeout"] == 30


def test_incomplete_update_exhausts_bounded_attempts_and_never_installs(tmp_path):
    host = AptHost(tmp_path, failures=[100, 100, 100])
    with pytest.raises(ubuntu_ci.ProvisioningError) as failure:
        host.provision()
    assert failure.value.receipt["status"] == "failed"
    assert [item["returncode"] for item in failure.value.receipt["operations"]] == [100] * 3
    assert [item["sourceGroup"] for item in failure.value.receipt["operations"]] == ["official", "mirror", "mirror"]
    assert all(args[-1] == "update" for args, _ in host.commands if "apt-get" in args)


def test_transient_update_retries_then_records_installed_versions(tmp_path):
    host = AptHost(tmp_path, failures=[100, 0, 0])
    result = host.provision()
    assert [(item["operation"], item["attempt"]) for item in result["operations"]] == [
        ("update", 1), ("update", 2), ("install", 1)]
    assert result["installedPackages"] == ["dpkg-dev\t1.0\tall",
                                          "appstream\t1.0\tamd64", "desktop-file-utils\t1.0\tamd64", "file\t1.0\tamd64"]


@pytest.mark.parametrize("architecture,mirror", [
    ("amd64", "https://mirrors.edge.kernel.org/ubuntu"),
    ("arm64", "https://mirror.csclub.uwaterloo.ca/ubuntu-ports"),
])
def test_fallback_replaces_all_suites_and_installs_from_successfully_updated_group(tmp_path, architecture, mirror):
    vendor = tmp_path / "unrelated-vendor.sources"
    vendor.write_bytes(b"Synthetic untouched host repository\n")
    before = vendor.read_bytes()
    host = AptHost(tmp_path, architecture, failures=[100, 0, 100, 0],
                   diagnostic="Temporary failure resolving archive")

    result = host.provision()

    assert result["status"] == "passed" and result["sourceGroup"] == "mirror"
    assert [(item["operation"], item["attempt"], item["sourceGroup"]) for item in result["operations"]] == [
        ("update", 1, "official"), ("update", 2, "mirror"),
        ("install", 1, "mirror"), ("install", 2, "mirror")]
    expected = [f"deb [arch={architecture} signed-by={host.keyring}] {mirror} {suite} main universe"
                for suite in ("noble", "noble-updates", "noble-security")]
    assert result["sources"] == expected
    assert all(source.splitlines() == expected for source in host.sources[1:])
    assert result["operations"][0]["sources"] == host.sources[0].splitlines()
    assert all(item["sources"] == expected for item in result["operations"][1:])
    assert result["operations"][0]["diagnostic"] == "Temporary failure resolving archive"
    assert vendor.read_bytes() == before
    for arguments, _ in host.commands:
        if "apt-get" in arguments:
            assert "Dir::Etc::sourceparts=-" in arguments
            assert "APT::Update::Error-Mode=any" in arguments
            assert "Acquire::https::Verify-Peer=true" in arguments
            assert "Acquire::https::Verify-Host=true" in arguments
            assert "Acquire::https::AllowRedirect=false" in arguments
            assert "Acquire::AllowInsecureRepositories=false" in arguments
            assert "APT::Get::AllowUnauthenticated=false" in arguments
    assert not list(tmp_path.glob("emulebb-ubuntu-apt-*"))


def test_fallback_cannot_reset_the_overall_deadline(tmp_path):
    host = AptHost(tmp_path, failures=[100])
    readings = iter([0, 0, 1, 7, 8])
    with pytest.raises(ubuntu_ci.ProvisioningError, match="overall deadline") as failure:
        host.provision(deadline_seconds=10, clock=lambda: next(readings))
    assert failure.value.receipt["status"] == "failed"
    assert len(host.sources) == 1
    assert len(failure.value.receipt["operations"]) == 1
    assert failure.value.receipt["operations"][0]["sourceGroup"] == "official"


def test_bad_signatures_on_all_sources_never_authorize_installation(tmp_path):
    host = AptHost(tmp_path, failures=[100, 100, 100], diagnostic="BADSIG synthetic archive signature")
    with pytest.raises(ubuntu_ci.ProvisioningError) as failure:
        host.provision()
    assert failure.value.receipt["status"] == "failed"
    assert len(host.sources) == 3
    assert all(item["returncode"] == 100 for item in failure.value.receipt["operations"])
    assert all("BADSIG" in item["diagnostic"] for item in failure.value.receipt["operations"])
    assert all(arguments[-1] == "update" for arguments, _ in host.commands if "apt-get" in arguments)


def test_one_attempt_never_adds_a_mirror_retry(tmp_path):
    host = AptHost(tmp_path, failures=[100])
    with pytest.raises(ubuntu_ci.ProvisioningError) as failure:
        host.provision(attempts=1)
    assert len(host.sources) == 1
    assert failure.value.receipt["maximumAttempts"] == 1
    assert failure.value.receipt["sourceGroup"] == "official"


def test_overall_budget_does_not_restart_for_retry_or_install(tmp_path):
    host = AptHost(tmp_path)
    readings = iter([0, 0, 296, 299])
    with pytest.raises(ubuntu_ci.ProvisioningError, match="overall deadline"):
        host.provision(deadline_seconds=300, clock=lambda: next(readings))
    assert not any("apt-get" in args for args, _ in host.commands)


def test_timeout_of_root_process_is_not_retried(tmp_path):
    host = AptHost(tmp_path, failures=[124])
    with pytest.raises(ubuntu_ci.ProvisioningError):
        host.provision()
    assert len([args for args, _ in host.commands if "apt-get" in args]) == 1


def test_outer_process_timeout_fails_with_receipt(tmp_path):
    host = AptHost(tmp_path)
    def timed_out(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])
    host.run = timed_out
    with pytest.raises(ubuntu_ci.ProvisioningError, match="overall deadline") as failure:
        host.provision(deadline_seconds=300)
    assert failure.value.receipt["status"] == "failed"


@pytest.mark.parametrize("architecture", ["armhf", "", "amd64\nmalformed"])
def test_unsupported_architecture_cannot_trigger_apt(tmp_path, architecture):
    host = AptHost(tmp_path, architecture)
    with pytest.raises(ValueError):
        host.provision()
    assert not any("apt-get" in args for args, _ in host.commands)


def test_ci_command_works_before_workspace_roots_or_heavy_lock(tmp_path, monkeypatch):
    import platform
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    def forbidden(*args, **kwargs):
        raise AssertionError("Early provisioning must not materialize or acquire the heavy lock")
    monkeypatch.setattr(cli, "resolve_required_workspace_roots", forbidden)
    monkeypatch.setattr(cli.WorkspaceLock, "acquire", forbidden)
    calls = []
    monkeypatch.setattr(ubuntu_ci, "provision_dependencies", lambda **kwargs: calls.append(kwargs) or {"status": "passed"})
    result = CliRunner().invoke(cli.main, ["provision-ubuntu-dependencies-ci", "--profile", "rust-native-release",
                                         "--deadline-seconds", "300", "--network-timeout-seconds", "20", "--attempts", "3"])
    assert result.exit_code == 0, result.output
    assert calls == [{"profile": "rust-native-release", "deadline_seconds": 300, "network_timeout_seconds": 20,
                      "attempts": 3, "scratch_root": tmp_path}]


def test_ci_command_rejects_local_provisioning(monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    result = CliRunner().invoke(cli.main, ["provision-ubuntu-dependencies-ci", "--profile", "rust-native-release"])
    assert result.exit_code != 0 and "requires GitHub Actions" in result.output


@pytest.mark.skipif(sys.platform != "linux", reason="GNU timeout process-group proof requires Linux")
def test_real_deadline_stops_owned_descendant_without_using_apt(tmp_path, monkeypatch):
    """Exercise the actual timeout wrapper against an isolated fake APT tree."""
    binaries = tmp_path / "bin"
    binaries.mkdir()
    heartbeat = tmp_path / "heartbeat"
    child_pid = tmp_path / "child.pid"
    dpkg = binaries / "dpkg"
    dpkg.write_text("#!/bin/sh\nprintf 'amd64\\n'\n", encoding="utf-8")
    dpkg.chmod(0o755)
    fake_apt = binaries / "apt-get"
    child = ("from pathlib import Path; import time; p=Path(" + repr(str(heartbeat)) + "); "
             "exec('while True:\\n p.write_text(str(time.monotonic()))\\n time.sleep(0.03)')")
    fake_apt.write_text("#!/usr/bin/env -S python3 -B\nimport subprocess,sys,time\nfrom pathlib import Path\n"
                        "child=subprocess.Popen([sys.executable,'-B','-c'," + repr(child) + "])\n"
                        "Path(" + repr(str(child_pid)) + ").write_text(str(child.pid))\n"
                        "time.sleep(30)\n", encoding="utf-8")
    fake_apt.chmod(0o755)
    monkeypatch.setenv("PATH", str(binaries) + os.pathsep + os.environ["PATH"])
    keyring = tmp_path / "keyring"
    keyring.write_bytes(b"synthetic keyring")
    try:
        with pytest.raises(ubuntu_ci.ProvisioningError):
            ubuntu_ci.provision_dependencies(profile="rust-native-release", deadline_seconds=10, attempts=1,
                                              os_release={"ID": "ubuntu", "VERSION_CODENAME": "noble"},
                                              keyring=keyring, scratch_root=tmp_path, privileged=True)
        assert heartbeat.is_file()
        before = heartbeat.read_bytes()
        time.sleep(0.2)
        assert heartbeat.read_bytes() == before, "Owned descendant survived provisioning timeout"
    finally:
        if child_pid.exists():
            pid = int(child_pid.read_text())
            command = Path(f"/proc/{pid}/cmdline")
            # Cleanup only an exact still-running fixture child, never a reused PID.
            if command.exists() and str(heartbeat).encode() in command.read_bytes():
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
