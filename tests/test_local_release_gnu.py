import hashlib
from types import SimpleNamespace

import pytest

from emule_workspace import local_release_gnu as local


@pytest.mark.parametrize("change_contract", [False, True])
def test_local_gnu_smoke_isolates_inputs_and_retains_only_verified_lifecycle(tmp_path, monkeypatch, change_contract):
    output = tmp_path / "managed"
    version = "1.2.3.nightly.20000101.g" + "a" * 40
    release = output / "staged" / "release" / f"rust-v{version}"
    release.mkdir(parents=True)
    sources = {role: output / "tmp" / role for role in ("rust", "build", "harness", "tooling")}
    contract = sources["tooling"] / local.OPENAPI
    contract.parent.mkdir(parents=True)
    contract.write_bytes(b"pinned OpenAPI")
    pins = dict.fromkeys(("EMULEBB_BUILD_REF", "EMULEBB_BUILD_TESTS_REF", "EMULEBB_TOOLING_REF",
                         "MINIUPNP_REF", "PCPNATPMP_REF"), "b" * 40)

    class Docker:
        prefix = []

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def path(self, path):
            return path.as_posix()

        def run(self, action, *arguments, **options):
            if action == "version":
                assert options["timeout"] == 30
                return SimpleNamespace(stdout="amd64\n")
            assert action == "build" and "linux/amd64" in arguments
            assert options.get("timeout") is None
            assert arguments[-1].startswith(sources["build"].as_posix())

    def smoke(docker, command, log, *, timeout):
        assert timeout is None
        mounts = [command[index + 1] for index, value in enumerate(command) if value == "--mount"]
        assert mounts[0] == f"type=bind,source={log.parent.as_posix()}/output,target=/output"
        assert all(mount.endswith(",readonly") for mount in mounts[1:])
        assert f"source={release.as_posix()},target=/input-release,readonly" in mounts[1]
        assert mounts[2] == f"type=bind,source={log.parent.as_posix()}/controls,target=/controls,readonly"
        assert (log.parent / "controls/gitconfig").is_file()
        assert "--verify-profile-ownership" in command and "--linux-libc" not in command
        assert command[command.index("--expected-channel") + 1] == "nightly"
        (log.parent / "output/package-smoke.json").write_bytes(b"retained lifecycle")
        if change_contract:
            contract.write_bytes(b"moved OpenAPI")

    def verify(root, report, **criteria):
        assert not change_contract and root == release and report.read_bytes() == b"retained lifecycle"
        assert criteria["platform"] == "linux-x64" and criteria["source"]["emulebbBuildTests"] == "b" * 40

    monkeypatch.setattr(local, "LinuxDocker", Docker)
    monkeypatch.setattr(local, "_builder_user", lambda docker: "1000:1000")
    monkeypatch.setattr(local, "run_owned_container", smoke)
    monkeypatch.setattr(local, "_checked_checkout", lambda path, *args: path)
    monkeypatch.setattr(local, "verify_local_native_packages", verify)
    options = {"version": version, "rust_sha": "a" * 40, "pins": pins,
               "openapi_sha256": hashlib.sha256(contract.read_bytes()).hexdigest()}
    if change_contract:
        with pytest.raises(RuntimeError, match="OpenAPI digest changed"):
            local.smoke_local_gnu(output, release, sources, **options)
    else:
        result = local.smoke_local_gnu(output, release, sources, **options)
        assert result == release / f"emulebb-rust-v{version}-package-smoke-linux-x64.json"
        assert result.read_bytes() == b"retained lifecycle"
