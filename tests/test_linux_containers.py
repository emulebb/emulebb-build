"""Verify architecture preflight rejects advertised but unusable ARM64 execution."""
import json
import subprocess
import sys
import time
from types import ModuleType, SimpleNamespace

import pytest

from emule_workspace.linux_containers import LinuxDocker, BINFMT_IMAGE
from emule_workspace.linux_containers import validate_elf_audit
from emule_workspace.linux_containers import build_configuration, RUST_IMAGES, MUSL_CROSS_IMAGE
from emule_workspace.linux_containers import run_owned_container
from emule_workspace.linux_containers import _package_gnu_deb
from emule_workspace.linux_containers import linux_test_plan, linux_quality_plan
from emule_workspace import linux_containers
from emule_workspace import linux_port_preflight


def test_rust_bootstrap_images_stay_within_the_two_product_versions():
    assets = linux_port_preflight.RECIPE.parents[1]
    trixie = linux_port_preflight.TOOLCHAIN_BASES["trixie"]
    for base in (RUST_IMAGES["gnu"], RUST_IMAGES["musl"], trixie):
        assert base.split(":", 1)[1].split("-", 1)[0] in {"1.98.1", "1.101.0"}
    assert linux_port_preflight.TOOLCHAIN_BASES["bookworm"] == RUST_IMAGES["gnu"]
    assert trixie in linux_port_preflight.RECIPE.read_text(encoding="utf-8")
    assert "FROM " + trixie in (assets / "android/Dockerfile.fdroid-debian").read_text(encoding="utf-8")
    assert RUST_IMAGES["musl"] in (assets / "rust_linux/Dockerfile").read_text(encoding="utf-8")


@pytest.mark.parametrize(("node", "npm", "error"), [
    ("v26.15.0", "12.2.3", None),
    ("v26.13.0", "12.2.3", "node 26.15.0, found v26.13.0"),
    ("v26.15.0", "12.2.2", "npm 12.2.3, found 12.2.2"),
])
def test_linux_package_webui_tool_versions_match_checkout(tmp_path, monkeypatch, node, npm, error):
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools/ci-toolchain.json").write_text('{"node":"26.15.0","npm":"12.2.3"}')
    monkeypatch.setattr(linux_containers.shutil, "which", lambda tool: tool)
    versions = {"node": node, "npm": npm}
    monkeypatch.setattr(linux_containers.subprocess, "check_output",
                        lambda command, **kwargs: versions[command[0]] + "\n")
    if error:
        with pytest.raises(RuntimeError, match=error):
            linux_containers.verify_linux_package_webui_tools(tmp_path)
    else:
        linux_containers.verify_linux_package_webui_tools(tmp_path)


@pytest.mark.parametrize(("target", "suite", "debian_arch"), [
    ("i686-unknown-linux-gnu", "bookworm", "i386"),
    ("loongarch64-unknown-linux-gnu", "forky", "loong64"),
])
@pytest.mark.parametrize("want_metadata", [False, True])
def test_gnu_toolchain_pins_base_suite_and_target(tmp_path, monkeypatch, target, suite, debian_arch, want_metadata):
    docker = SimpleNamespace(prefix=[], path=lambda path: path.as_posix(),
                             run=lambda *args, **kwargs: SimpleNamespace(
                                 stdout="amd64" if args[0] == "version" else "sha256:image"))
    commands = []
    def build(command, **kwargs):
        assert kwargs["check"] and kwargs.get("timeout") is None
        commands.append(command)
    monkeypatch.setattr(linux_port_preflight.subprocess, "run", build)
    port = linux_port_preflight.PORTS[target]
    metadata = tmp_path / "image.json" if want_metadata else None
    assert linux_port_preflight._build_toolchain(
        docker, target, port, "owned-port", tmp_path / "docker.log", metadata=metadata) == "sha256:image"
    command, = commands
    assert f"BASE_IMAGE={linux_port_preflight.TOOLCHAIN_BASES[suite]}" in command
    assert {f"DEBIAN_SUITE={suite}", f"DEBIAN_ARCH={debian_arch}", f"RUST_TARGET={target}"} <= set(command)
    assert ("--metadata-file" in command) is want_metadata
    if want_metadata:
        assert command[command.index("--metadata-file") + 1] == metadata.as_posix()
    if suite == "forky":
        assert "TOOLCHAIN_STAGE=with-pinned-rust" in command
        assert f"RUST_IMAGE={linux_port_preflight.TOOLCHAIN_BASES['trixie']}" in command
    else:
        assert not any(argument.startswith("TOOLCHAIN_STAGE=") for argument in command)


def test_linux_port_probe_checks_the_selected_toolchain(tmp_path):
    (tmp_path / "rust-toolchain.toml").write_text(
        '[toolchain]\nchannel = "stable"\n[other]\nchannel = "1.101.0"\n'
    )
    with pytest.raises(RuntimeError, match="Linux port image and Rust toolchain must match"):
        linux_port_preflight.preflight_linux_port(
            SimpleNamespace(emulebb_rust_repo_root=tmp_path),
            target="i686-unknown-linux-gnu",
            build_dependencies=False,
        )


def test_linux_port_dependency_link_uses_cargo_progress_and_keeps_probes_bounded(tmp_path, monkeypatch):
    from contextlib import nullcontext

    module = linux_port_preflight
    rust = tmp_path / "rust"
    rust.mkdir()
    (rust / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.101.0"\n')
    (rust / "Cargo.lock").write_text("locked")
    layout = SimpleNamespace(output_root=tmp_path / "output", emulebb_rust_repo_root=rust)
    docker = SimpleNamespace(prefix=[], path=lambda path: path.as_posix())
    monkeypatch.setattr(module, "LinuxDocker", lambda: nullcontext(docker))
    monkeypatch.setattr(module, "_emulebb_rust_native_source_roots", lambda _: (tmp_path / "mini", tmp_path / "pcp"))
    monkeypatch.setattr(module, "_builder_user", lambda _: "1000:1000")
    monkeypatch.setattr(module, "git_output", lambda _, action, *_args: "a" * 40 if action == "rev-parse" else "")
    monkeypatch.setattr(module, "_build_toolchain", lambda *_: "image")
    monkeypatch.setattr(module, "_audit_probe", lambda *_: "2.36")
    monkeypatch.setattr(module.subprocess, "run", lambda *args, **kwargs: None)
    calls = []

    def run(_docker, command, log, *, timeout, observe=None):
        calls.append(log.name)
        if log.name == "cargo-fetch.log":
            assert timeout is None and callable(observe) and "fetch" in command
        elif log.name == "dependencies.log":
            assert timeout is None and callable(observe)
            assert "test" in command and "--no-run" in command
            assert command[command.index("--jobs") + 1] == "8"
        else:
            assert timeout > 0
        if log.name == "link.log":
            log.with_name("elf.txt").write_text("ELF")
            log.with_name("abi-probe").write_bytes(b"probe")

    monkeypatch.setattr(module, "run_owned_container", run)
    monkeypatch.setattr(linux_containers, "run_owned_container", run)
    module.preflight_linux_port(layout, target="i686-unknown-linux-gnu", build_dependencies=True, cargo_jobs=8)
    assert calls == ["link.log", "cargo-fetch.log", "cargo-fetch-offline.log", "dependencies.log"]


def test_gnu_toolchain_maps_existing_wsl_directory_for_new_metadata(tmp_path, monkeypatch):
    module = linux_port_preflight
    target = "armv7-unknown-linux-gnueabihf"
    port = module.PORTS[target]
    report = tmp_path / "managed-volume" / "report"
    report.mkdir(parents=True)
    metadata = report / "toolchain-build.json"
    docker = LinuxDocker()
    docker.prefix = ["wsl.exe", "-d", "Ubuntu", "--"]
    monkeypatch.setattr(docker, "run", lambda *args, **_kwargs: SimpleNamespace(
        stdout="amd64" if args[0] == "version" else "sha256:image"))
    translated = []
    commands = []

    def translate(command, **_kwargs):
        host_path = command[-1]
        assert host_path in {report.resolve().as_posix(), module.RECIPE.parent.resolve().as_posix()}
        translated.append(host_path)
        return "/mnt/c/report" if host_path == report.resolve().as_posix() else "/mnt/c/recipe"

    def run(command, **_kwargs):
        commands.append(command)
        return SimpleNamespace(returncode=int(command[-2:] == ["-d", "/mnt/c/report"]))

    monkeypatch.setattr(module.subprocess, "check_output", translate)
    monkeypatch.setattr(module.subprocess, "run", run)
    with docker:
        image_id = module._build_toolchain(docker, target, port, "owned-port", report / "docker.log",
                                           metadata=metadata)
    assert image_id == "sha256:image" and not metadata.exists()
    assert translated == [report.resolve().as_posix(), module.RECIPE.parent.resolve().as_posix()]
    mount, = [command for command in commands if command[6:7] == ["mount"]]
    build, = [command for command in commands if "docker" in command]
    assert mount[-2] == report.resolve().as_posix()
    assert build[build.index("--metadata-file") + 1] == f"{mount[-1]}/{metadata.name}"
    assert any(command[6:] == ["umount", mount[-1]] for command in commands)


def test_gnu_port_cache_uses_native_manifest_and_isolates_port_and_owner(tmp_path, monkeypatch):
    module = linux_port_preflight
    report = tmp_path / "report"
    report.mkdir()
    layout = SimpleNamespace(output_root=tmp_path)
    docker = SimpleNamespace(path=lambda path: path.as_posix())
    metadata = report / "toolchain-build.json"
    miniupnp, pcp = tmp_path / "miniupnp", tmp_path / "pcp"
    calls = []
    tag = "local/emulebb-linux-port:synthetic"

    def guard(layout_arg, **fields):
        assert layout_arg == layout and fields["native_roots"] == (miniupnp, pcp)
        assert fields["execution_source"] == "/source"
        assert fields["runner"](["metadata", "--offline"]) == "metadata"
        calls.append(fields)

    def owned(_docker, command, _log, **fields):
        assert command[:2] == ["--network", "none"] and fields["capture"]
        assert command[command.index("--pull") + 1] == "never"
        assert f"CARGO_TARGET_DIR={module.PORT_CACHE_TARGET}" in command
        assert command[-5] == execution_ids[-1] and tag not in command
        assert command[-4:] == ["cargo", "+1.101.0", "metadata", "--offline"]
        return "metadata"

    monkeypatch.setattr(module, "ensure_rust_source_cache", guard)
    monkeypatch.setattr(module, "run_owned_container", owned)
    execution_ids = []

    def select(index, leaf="f", owner="1000:1000", arch="i686-unknown-linux-gnu"):
        image_id = "sha256:" + index * 64
        native_id = "sha256:" + leaf * 64
        metadata.write_text(json.dumps({"containerimage.digest": image_id}))
        execution_ids.append(image_id)
        monkeypatch.setattr(module, "_toolchain_execution", lambda *args: (native_id, image_id))
        return module._guarded_port_target(layout, docker, module.PORTS[arch], owner, image_id,
                                           tag, [], report, miniupnp, pcp, {"target": arch})

    first, options, image = select("1")
    assert first.parent == tmp_path / "builds/rust"
    assert first == select("2")[0]
    assert first != select("2", leaf="e")[0]
    assert first != select("2", owner="1000:1001")[0]
    assert first != select("2", arch="powerpc64le-unknown-linux-gnu")[0]
    assert any(f"source={first.as_posix()},target={module.PORT_CACHE_TARGET}" in opt for opt in options)
    assert calls[0]["execution_target"] == module.PORT_CACHE_TARGET
    assert calls[0]["execution_identity"]["toolchainImage"] == "sha256:" + "f" * 64
    assert image == execution_ids[0]
    assert len(calls) == 5


@pytest.mark.parametrize("fault", [
    None, "build-index", "image-name", "tag-index", "local-index", "index-descriptor",
    "repo", "local-tag", "platform", "descriptor-platform", "leaf-digest", "missing-leaf",
    "index-instead-of-leaf",
])
def test_gnu_port_toolchain_binds_buildx_index_and_native_leaf(tmp_path, fault):
    module = linux_port_preflight
    repository = "local/emulebb-linux-port"
    tag = f"{repository}:exact-attempt"
    index, leaf, wrong = ("sha256:" + digit * 64 for digit in ("a", "b", "c"))
    header = {"digest": index, "mediaType": "application/vnd.oci.image.index.v1+json", "size": 856}
    native = {"digest": leaf, "mediaType": "application/vnd.oci.image.manifest.v1+json", "size": 1642,
              "platform": {"os": "linux", "architecture": "amd64"}}
    metadata = {"containerimage.digest": index, "containerimage.descriptor": dict(header),
                "image.name": f"docker.io/{tag}"}
    local = {"Id": index, "Descriptor": dict(header), "RepoTags": [tag], "RepoDigests": [f"{repository}@{index}"]}
    selected = {"Id": leaf, "Descriptor": native, "Os": "linux", "Architecture": "amd64"}
    inspected = index
    if fault == "build-index":
        metadata["containerimage.descriptor"]["digest"] = wrong
    elif fault == "image-name":
        metadata["image.name"] = "docker.io/local/emulebb-linux-port:other-attempt"
    elif fault == "tag-index":
        inspected = wrong
    elif fault == "local-index":
        local["Id"] = wrong
    elif fault == "index-descriptor":
        local["Descriptor"]["size"] += 1
    elif fault == "repo":
        local["RepoDigests"] = ["other/emulebb-linux-port@" + index]
    elif fault == "local-tag":
        local["RepoTags"] = ["local/emulebb-linux-port:other-attempt"]
    elif fault == "platform":
        selected["Architecture"] = "arm64"
    elif fault == "descriptor-platform":
        native["platform"]["architecture"] = "arm64"
    elif fault == "leaf-digest":
        native["digest"] = wrong
    elif fault == "missing-leaf":
        selected = None
    elif fault == "index-instead-of-leaf":
        selected["Id"] = native["digest"] = index

    path = tmp_path / "toolchain-build.json"
    path.write_text(json.dumps(metadata))
    index_args = ("image", "inspect", index)
    select_args = ("image", "inspect", "--platform", "linux/amd64", index)
    leaf_args = ("image", "inspect", "--platform", "linux/amd64", leaf)
    observations = {index_args: local, select_args: selected}
    calls = []

    def inspect(*args, **kwargs):
        assert kwargs == {"capture": True, "timeout": 30}
        calls.append(args)
        if args == leaf_args:
            raise subprocess.CalledProcessError(1, args, stderr="No such image")
        row = observations[args]
        return SimpleNamespace(stdout=json.dumps([row] if row else []))

    docker = SimpleNamespace(run=inspect)
    if fault:
        with pytest.raises((ValueError, RuntimeError)):
            module._toolchain_execution(docker, path, inspected, tag)
    else:
        assert module._toolchain_execution(docker, path, inspected, tag) == (leaf, index)
        assert calls == [index_args, select_args]


def test_gnu_port_toolchain_preserves_classic_config_identity(tmp_path):
    module = linux_port_preflight
    config, result = ("sha256:" + digit * 64 for digit in ("a", "b"))
    tag = "local/emulebb-linux-port:classic"
    path = tmp_path / "toolchain-build.json"
    path.write_text(json.dumps({"containerimage.config.digest": config, "containerimage.digest": result}))
    image = {"Id": config, "Os": "linux", "Architecture": "amd64", "RepoTags": [tag]}

    def inspect(*args, **_kwargs):
        assert args == ("image", "inspect", config)
        return SimpleNamespace(stdout=json.dumps([image]))

    assert module._toolchain_execution(SimpleNamespace(run=inspect), path, config, tag) == (config, config)


@pytest.mark.parametrize(("origin", "reuse", "reject_cache"), [
    ("local-development", True, False), ("local-development", True, True),
    ("local-development", True, "inspect-failed"),
    ("local-development", False, False), ("github-actions", False, False),
    ("github-actions", True, False),
])
def test_gnu_port_packages_with_guarded_local_or_fresh_target(tmp_path, monkeypatch, origin, reuse, reject_cache):
    from contextlib import nullcontext
    from pathlib import Path

    module = linux_port_preflight
    source, target = "f" * 40, "i686-unknown-linux-gnu"
    toolchain_index = "sha256:" + "a" * 64
    workspace, output = tmp_path / "workspace", tmp_path / "output"
    rust = workspace / "rust"
    rust.mkdir(parents=True)
    output.mkdir()
    (rust / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.101.0"\n')
    (rust / "Cargo.lock").write_text("example lock")
    layout = SimpleNamespace(emulebb_rust_repo_root=rust, emule_workspace_root=workspace, output_root=output)
    provenance = {"origin": origin, "source": {"emulebbRust": {"commit": source}}}
    docker = SimpleNamespace(prefix=[], path=lambda path: path.as_posix())
    calls = []
    monkeypatch.setattr(module, "LinuxDocker", lambda: nullcontext(docker))
    monkeypatch.setattr(module, "_builder_user", lambda _docker: "1000:1000")
    monkeypatch.setattr(module, "_emulebb_rust_native_source_roots", lambda _layout: (workspace / "mini", workspace / "pcp"))
    monkeypatch.setattr(module, "_linux_release_channel", lambda **_fields: "development")
    monkeypatch.setattr(module, "verify_linux_package_webui_tools", lambda _rust: None)
    monkeypatch.setattr(module, "resolve_required_cargo_target_dir", lambda root: calls.append(("inherited", root)))
    monkeypatch.setattr(module.release, "_assert_emulebb_rust_version_matches", lambda *_args: None)
    monkeypatch.setattr(module.release, "_emulebb_rust_package_provenance", lambda *_args: provenance)
    monkeypatch.setattr(module.release, "_emulebb_rust_workspace_version", lambda _rust: "0.1.1")
    monkeypatch.setattr(module.release, "_assert_emulebb_rust_package_provenance",
                        lambda *_args: calls.append(("provenance", _args[-1])))
    def subprocess_run(command, **options):
        if command[:3] == ["docker", "image", "rm"]:
            assert options["timeout"] == 60
        else:
            assert command[2] == str(rust / "tools/build_webui.py")
            assert options["check"] and options.get("timeout") is None
    monkeypatch.setattr(module.subprocess, "run", subprocess_run)

    def toolchain(_docker, _target, _port, _image, _log, *, metadata):
        calls.append(("buildkit", metadata is not None))
        return toolchain_index

    def guard(*_args):
        calls.append(("guard", target))
        if reject_cache == "inspect-failed":
            raise subprocess.CalledProcessError(1, ["docker", "image", "inspect"])
        if reject_cache:
            raise ValueError("metadata could not identify the image")
        return output / "builds/rust/cached", ["--pull", "never", "--mount", "persistent"], toolchain_index

    def stage(**fields):
        calls.append(("asset", fields["executable"]))
        fields["stage"].mkdir(parents=True)
        (fields["stage"] / "SBOM.spdx.json").write_bytes(b"SBOM")

    monkeypatch.setattr(module, "_build_toolchain", toolchain)
    monkeypatch.setattr(module, "_guarded_port_target", guard)
    monkeypatch.setattr(module, "run_owned_container",
                        lambda _docker, command, _log, **_fields: calls.append(("container", command)) or "evidence")
    monkeypatch.setattr(module, "run_linux_cargo_stage",
                        lambda _docker, command, _log, **fields: calls.append(("fetch" if fields.get("fetching") else "cargo", command)))
    monkeypatch.setattr(module, "_audit_probe", lambda audit, _port: "2.36" if audit == "evidence" else None)
    monkeypatch.setattr(module.release, "_stage_emulebb_rust_linux_portable", lambda _layout, **fields: stage(**fields))
    monkeypatch.setattr(module.release, "_write_emulebb_rust_linux_sbom", lambda **_fields: None)
    monkeypatch.setattr(module.release, "_write_emulebb_rust_portable_archive",
                        lambda _stage, asset: asset.write_bytes(b"PACKAGE"))

    if origin == "github-actions" and reuse:
        with pytest.raises(ValueError, match="local-development only"):
            module.package_linux_port(layout, target=target, version="0.1.1", expected_source_sha=source,
                                      reuse_cargo_target=reuse)
        assert calls == []
        return
    options = {"cargo_jobs": 8} if origin == "local-development" else {}
    asset = module.package_linux_port(layout, target=target, version="0.1.1", expected_source_sha=source,
                                      reuse_cargo_target=reuse, **options)
    warm = reuse and not reject_cache
    assert asset.is_file() and ("buildkit", reuse) in calls
    assert (("guard", target) in calls) is reuse
    directory = module.PORT_CACHE_TARGET if warm else "/port/target"
    fetch, = [row for name, row in calls if name == "fetch"]
    assert "fetch" in fetch and "--locked" in fetch
    command, = [row for name, row in calls if name == "cargo"]
    assert command[:2] == ["--network", "none"]
    assert command[command.index("--jobs") + 1] == ("8" if origin == "local-development" else "2")
    assert command[command.index("--target-dir") + 1] == directory and ("persistent" in command) is warm
    assert (toolchain_index in command) is warm and ("--pull" in command) is warm
    if warm:
        assert command[command.index("--pull") + 1] == "never"
        assert command[command.index("--platform") + 1] == "linux/amd64"
        assert command[command.index("cargo") - 1] == toolchain_index
    audits = [row[-1] for name, row in calls if name == "container" and "readelf" in row]
    assert audits == [f"{directory}/{target}/release/emulebb-rust", f"{directory}/{target}/release/emulebb-profile-init"]
    selected = next(Path(path) for name, path in calls if name == "asset")
    assert selected.is_relative_to(output / ("builds/rust/cached" if warm else "tmp/rust-linux-port"))
    manifest = json.loads(asset.with_name(asset.name + ".manifest.json").read_bytes())
    assert manifest["minimumGlibc"] == {"emulebb-rust": "2.36", "emulebb-profile-init": "2.36"}
    assert manifest["toolchainImageId"] == toolchain_index
    assert calls[-1] == ("provenance", provenance)


@pytest.mark.parametrize("minimum", ["2.34", "2.38"])
def test_gnu_i686_elf_audit_enforces_bookworm_glibc_baseline(minimum):
    port = linux_port_preflight.PORTS["i686-unknown-linux-gnu"]
    audit = (
        "  Class: ELF32\n  Machine: Intel 80386\n  Data: 2's complement, little endian\n"
        "      [Requesting program interpreter: /lib/ld-linux.so.2]\n"
        f"  Name: GLIBC_2.3\n  Name: GLIBC_{minimum}\n"
    )
    if minimum == "2.38":
        with pytest.raises(RuntimeError, match="above the selected 2.36 baseline"):
            linux_port_preflight._audit_probe(audit, port)
    else:
        assert linux_port_preflight._audit_probe(audit, port) == minimum


@pytest.mark.parametrize(("target", "machine", "order", "interpreter", "abi"), [
    ("powerpc64le-unknown-linux-gnu", "PowerPC64", "little", "/lib64/ld64.so.2", "0x2, abiv2"),
    ("s390x-unknown-linux-gnu", "IBM S/390", "big", "/lib/ld64.so.1", "0x0"),
    ("loongarch64-unknown-linux-gnu", "LoongArch", "little", "/lib64/ld-linux-loongarch-lp64d.so.1",
     "0x43, DOUBLE-FLOAT, OBJ-v1"),
])
def test_gnu_port_audit_checks_byte_order_loader_and_abi(target, machine, order, interpreter, abi):
    port = linux_port_preflight.PORTS[target]
    audit = (
        f"  Class: ELF64\n  Machine: {machine}\n  Data: 2's complement, {order} endian\n  Flags: {abi}\n"
        f"      [Requesting program interpreter: {interpreter}]\n"
        "  Name: GLIBC_2.34\n"
    )
    assert linux_port_preflight._audit_probe(audit, port) == "2.34"
    opposite = "big" if order == "little" else "little"
    with pytest.raises(RuntimeError, match="expected ELF Data"):
        linux_port_preflight._audit_probe(audit.replace(f"{order} endian", f"{opposite} endian"), port)
    with pytest.raises(RuntimeError, match="wrong GNU loader"):
        linux_port_preflight._audit_probe(audit.replace(interpreter, "/lib/unexpected.so"), port)
    if port.abi_flag:
        with pytest.raises(RuntimeError, match="ABI flags"):
            linux_port_preflight._audit_probe(audit.replace(abi, "0x0"), port)


@pytest.mark.parametrize("proof_ok,cleanup_ok", [(True, True), (False, True), (True, False)])
def test_budget_probe_requires_kernel_proof_and_owned_cleanup(tmp_path, monkeypatch, proof_ok, cleanup_ok):
    source = tmp_path / "workspace/repos/emulebb-build-tests"
    source.mkdir(parents=True)
    layout = SimpleNamespace(tests_repo_root=source, output_root=tmp_path / "output")
    monkeypatch.setattr(linux_containers, "git_output", lambda _repo, *args: "" if args[0] == "status" else "a" * 40)
    monkeypatch.setattr(linux_containers, "_runtime_source_snapshot", lambda *_args: source)
    commands = []
    def run(*args, **_kwargs):
        commands.append(args)
        if args[0] == "build":
            assert _kwargs.get("timeout") is None
        return SimpleNamespace(stdout="amd64" if args[0] == "version" else "", stderr="")
    docker = SimpleNamespace(run=run, path=lambda value: value.as_posix())
    def owned(_docker, arguments, _log, **kwargs):
        commands.append(arguments)
        assert kwargs["timeout"] == 120
        kwargs["ownership"].update(name="synthetic-budget-probe", absent=cleanup_ok)
        return json.dumps({"status": "passed", "qualificationScope": {"containerLimitsEnforced": proof_ok},
                           "kernelResourceBudget": {"ok": proof_ok}})
    monkeypatch.setattr(linux_containers, "run_owned_container", owned)
    if proof_ok and cleanup_ok:
        path = linux_containers.verify_resource_budget(layout, docker)
    else:
        with pytest.raises(RuntimeError, match="not proved"):
            linux_containers.verify_resource_budget(layout, docker)
        path = next((layout.output_root / "reports/linux-containers/budget").glob("*/report.json"))
    value = json.loads(path.read_text())
    assert value["status"] == ("passed" if proof_ok and cleanup_ok else "failed")
    assert value["workloadQualified"] is False
    arguments = commands[-1]
    for option, expected in (("--memory", "536870912"), ("--memory-swap", "536870912"),
                             ("--cpus", "1"), ("--cgroupns", "private"), ("--network", "none")):
        assert arguments[arguments.index(option) + 1] == expected
    assert "readonly" in arguments[arguments.index("--mount") + 1]


def test_budget_probe_keeps_image_failure_output(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    layout = SimpleNamespace(tests_repo_root=source, output_root=tmp_path / "output")
    monkeypatch.setattr(linux_containers, "git_output", lambda _repo, *args: "" if args[0] == "status" else "a" * 40)
    monkeypatch.setattr(linux_containers, "_runtime_source_snapshot", lambda *_args: source)
    def run(*args, **_kwargs):
        if args[0] == "version":
            return SimpleNamespace(stdout="amd64")
        raise subprocess.CalledProcessError(1, "docker build", output="build output", stderr="build failure")
    with pytest.raises(subprocess.CalledProcessError):
        linux_containers.verify_resource_budget(layout, SimpleNamespace(run=run, path=lambda value: value.as_posix()))
    path = next((layout.output_root / "reports/linux-containers/budget").glob("*/report.json"))
    assert json.loads(path.read_text())["status"] == "failed"
    assert (path.parent / "image.log").read_text() == "build outputbuild failure"


def _linked_harness_fixture(tmp_path):
    """Build a real linked checkout whose host Git pointer cannot be mounted."""
    canonical = tmp_path / "workspace/repos/emulebb-build-tests"
    canonical.mkdir(parents=True)
    def git(repo, *args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()
    git(canonical, "init", "--initial-branch", "main")
    git(canonical, "config", "user.name", "Synthetic Fixture")
    git(canonical, "config", "user.email", "fixture@example.invalid")
    git(canonical, "config", "commit.gpgsign", "false")
    git(canonical, "config", "core.autocrlf", "false")
    (canonical / "sample.txt").write_text("sample harness\n", encoding="utf-8")
    git(canonical, "add", "sample.txt")
    git(canonical, "commit", "-m", "Synthetic harness")
    selected = tmp_path / "workspace/workspaces/agents/sample/emulebb-build-tests"
    selected.parent.mkdir(parents=True)
    git(canonical, "worktree", "add", "-b", "chore/sample", str(selected))
    reports = tmp_path / "output/reports/sample"
    reports.mkdir(parents=True)
    layout = SimpleNamespace(tests_repo_root=selected, output_root=tmp_path / "output",
                             emule_workspace_root=tmp_path / "workspace")
    return layout, reports, git


@pytest.mark.parametrize("name", ["harness", "rust"])
def test_runtime_source_worktree_gets_independent_git_metadata_and_exact_revision(tmp_path, name):
    layout, reports, git = _linked_harness_fixture(tmp_path)
    original_pointer = (layout.tests_repo_root / ".git").read_text()
    expected = git(layout.tests_repo_root, "rev-parse", "HEAD")
    snapshot = linux_containers._runtime_source_snapshot(layout, reports, source=layout.tests_repo_root, name=name)
    assert snapshot.is_relative_to(layout.output_root / "tmp/linux-source-snapshots")
    assert (snapshot / ".git").is_dir()
    assert not (snapshot / ".git/objects/info/alternates").exists()
    assert git(snapshot, "rev-parse", "HEAD") == expected
    assert git(snapshot, "status", "--porcelain") == ""
    assert (snapshot / "sample.txt").read_text() == "sample harness\n"
    assert (layout.tests_repo_root / ".git").read_text() == original_pointer
    receipt = json.loads((reports / f"{name}-snapshot.json").read_text())
    assert receipt["revision"] == expected
    assert receipt["sourcePath"] == str(layout.tests_repo_root.resolve())


def test_runtime_harness_snapshot_refuses_dirty_selected_source(tmp_path):
    layout, reports, _git = _linked_harness_fixture(tmp_path)
    (layout.tests_repo_root / "sample.txt").write_text("uncommitted changes\n")
    with pytest.raises(RuntimeError, match="clean selected source"):
        linux_containers._runtime_source_snapshot(layout, reports)
    assert not (layout.output_root / "tmp/linux-source-snapshots").exists()


def test_runtime_harness_canonical_clone_keeps_existing_mount_path(tmp_path):
    source = tmp_path / "canonical"
    (source / ".git").mkdir(parents=True)
    layout = SimpleNamespace(tests_repo_root=source)
    assert linux_containers._runtime_source_snapshot(layout, tmp_path / "reports") == source.resolve()


@pytest.fixture
def hosted_context(monkeypatch):
    values = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "example/project",
              "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_WORKFLOW_SHA": "c" * 40}
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("GITHUB_TOKEN", "private-host-token")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "private-oidc-token")
    return values


@pytest.mark.parametrize("machine,architecture", [("x86_64", "amd64"), ("aarch64", "arm64")])
def test_hosted_linux_context_is_native_and_forwards_only_public_fields(monkeypatch, hosted_context, machine, architecture):
    monkeypatch.setattr(linux_containers.platform, "system", lambda: "Linux")
    monkeypatch.setattr(linux_containers.platform, "machine", lambda: machine)
    arguments = linux_containers._hosted_linux_environment(architecture, architecture)
    assert arguments[::2] == ["--env"] * len(hosted_context)
    assert set(arguments[1::2]) == {f"{name}={value}" for name, value in hosted_context.items()}
    assert not any("private-" in argument for argument in arguments)


@pytest.mark.parametrize("system,machine,target,engine", [
    ("Windows", "x86_64", "amd64", "amd64"), ("Linux", "unknown", "amd64", "amd64"),
    ("Linux", "x86_64", "arm64", "amd64"), ("Linux", "aarch64", "arm64", "amd64"),
])
def test_hosted_linux_rejects_emulation_cross_builds_and_remote_cpu_mismatch(monkeypatch, hosted_context, system, machine, target, engine):
    monkeypatch.setattr(linux_containers.platform, "system", lambda: system)
    monkeypatch.setattr(linux_containers.platform, "machine", lambda: machine)
    with pytest.raises(RuntimeError, match="matching native runner, Docker, and target CPUs"):
        linux_containers._hosted_linux_environment(target, engine)


def test_local_linux_does_not_claim_hosted_origin_or_disallow_cross_builds(monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assert linux_containers._hosted_linux_environment("arm64", "amd64") == []


@pytest.mark.parametrize("prefix", [[], ["wsl.exe", "-d", "Ubuntu", "--"]])
@pytest.mark.parametrize("uid,gid", [("1001", "1002"), ("0", "0")])
def test_builder_uses_the_selected_linux_operators_identity(monkeypatch, prefix, uid, gid):
    calls = []
    def identity(command, **kwargs):
        calls.append(command)
        return (uid if command[-1] == "-u" else gid) + "\n"
    monkeypatch.setattr(linux_containers.subprocess, "check_output", identity)
    assert linux_containers._builder_user(SimpleNamespace(prefix=prefix)) == f"{uid}:{gid}"
    assert calls == [[*prefix, "id", "-u"], [*prefix, "id", "-g"]]


@pytest.mark.parametrize("value", ["", "-1", "1000:0", "1000\n0", "root", "01"])
def test_builder_rejects_invalid_operator_identity_before_docker(monkeypatch, value):
    monkeypatch.setattr(linux_containers.subprocess, "check_output", lambda *args, **kwargs: value)
    with pytest.raises(RuntimeError, match="numeric operator UID and GID"):
        linux_containers._builder_user(SimpleNamespace(prefix=[]))


@pytest.mark.parametrize(("mirrors", "redirect", "persistence"), [
    (mirrors, redirect, None)
    for mirrors in (False, True)
    for redirect in (None, "leaf-before", "parent-before", "leaf-after", "junction-before")
] + [(False, None, "local"), (False, None, "hosted")])
def test_linux_build_prepares_user_owned_paths_and_never_runs_cargo_or_packaging_as_root(
    tmp_path, monkeypatch, request, capsys, mirrors, redirect, persistence,
):
    guarded = []

    def guard(layout, **kwargs):
        guarded.append(kwargs)
        if persistence:
            assert kwargs["prefetch"] is True
            kwargs["runner"](["fetch", "--locked"])
            kwargs["runner"](["metadata", "--offline", "--locked", "--no-deps", "--format-version", "1"])

    monkeypatch.setattr("emule_workspace.rust_source_cache.ensure_rust_source_cache", guard)
    from emule_workspace import release

    workspace, output = tmp_path / "workspace", tmp_path / "out"
    rust, tooling = workspace / "repos/rust", workspace / "repos/tooling"
    rust.mkdir(parents=True)
    docs = tooling / "docs/products/emulebb-rust"
    docs.mkdir(parents=True)
    (docs / "RELEASE-SCOPE.md").write_text("release scope")
    (rust / "Cargo.toml").write_text('[workspace.package]\nversion="0.1.0-beta.2"\n')
    (rust / "rust-toolchain.toml").write_text('[toolchain]\nchannel="1.101.0"\n')
    for name in ("Cargo.lock", "LICENSE", "emulebb-rust-settings.example.toml"):
        (rust / name).write_text("fixture")
    mini, pcp = workspace / "mini", workspace / "pcp"
    (mini / "miniupnpc").mkdir(parents=True)
    pcp.mkdir()
    (mini / "miniupnpc/LICENSE").write_text("mini license")
    (pcp / "COPYING").write_text("pcp license")
    webui = output / "webui"
    webui.mkdir(parents=True)
    (webui / "index.html").write_text("SPA")
    layout = SimpleNamespace(emule_workspace_root=workspace, output_root=output,
                             emulebb_rust_repo_root=rust, tooling_repo_root=tooling)
    libc = "gnu" if persistence else "musl"
    target = f"x86_64-unknown-linux-{libc}"
    target_directory = output / f"builds/rust/target-linux-{libc}-amd64-uid-1001-gid-1002"
    target_mapping = "/output/" + target_directory.relative_to(output).as_posix()
    calls, cargo_calls = [], []
    class Docker:
        prefix = []
        def path(self, value):
            assert value.is_dir()
            return value.as_posix()
        def run(self, *args, **kwargs):
            calls.append(args)
            if args[0] == "version":
                return SimpleNamespace(stdout="amd64")
            if args[0] == "build":
                assert target_directory.is_dir()
                assert (target_directory / "tmp/profile-ownership-tests").is_dir()
                assert (output / "cache/cargo-linux-registry/1001-1002").is_dir()
                assert (output / "cache/rust-linux-home/1001-1002").is_dir()
                assert "BUILD_UID=1001" in args and "BUILD_GID=1002" in args
            if "tar" in args:
                archive = output / args[args.index("-cf") + 1].removeprefix("/output/")
                assert not archive.exists()
                archive.write_bytes(b"archive")
            return SimpleNamespace(stdout="Machine: Advanced Micro Devices X86-64\nno dynamic section")
    def cargo(docker, arguments, *args, **kwargs):
        cargo_calls.append(arguments)
        assert f"CARGO_TARGET_DIR={target_mapping}" in arguments
        tool = arguments[arguments.index("cargo") + 1]
        if tool == "fetch":
            assert kwargs["timeout"] is None
            kwargs["observe"]("  Downloaded retained-input v1.2.3 (private detail)\n")
        elif tool == "metadata":
            assert kwargs["timeout"] == 120 and kwargs["capture"] is True
        else:
            assert kwargs["timeout"] is None and callable(kwargs["observe"])
        if tool == "build":
            assert ("persistence-qualification" in arguments) is bool(persistence)
            binary = target_directory / target / "release/emulebb-rust"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"ELF fixture")
            binary.with_name("emulebb-profile-init").write_bytes(b"initializer ELF fixture")
    def sbom(**kwargs):
        (kwargs["package_root"] / "SBOM.spdx.json").write_text('{"spdxVersion":"SPDX-2.3"}')
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    if persistence == "hosted":
        request.getfixturevalue("hosted_context")
        monkeypatch.setattr(linux_containers.platform, "system", lambda: "Linux")
        monkeypatch.setattr(linux_containers.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(linux_containers, "_builder_user", lambda docker: "1001:1002")
    monkeypatch.setattr(linux_containers, "run_owned_container", cargo)
    monkeypatch.setattr(release, "_emulebb_rust_package_provenance", lambda *args: {
        "source": {"emulebbRust": {"commit": "a" * 40}}})
    monkeypatch.setattr(release, "_assert_emulebb_rust_package_provenance", lambda *args: None)
    monkeypatch.setattr(release, "_emulebb_rust_native_source_roots", lambda *args: (mini, pcp))
    monkeypatch.setattr(release, "_write_emulebb_rust_linux_sbom", sbom)
    old_archive = output / "packages/rust-linux/0.1.0-beta.2/musl-amd64/emulebb-rust-v0.1.0-beta.2-linux-amd64-musl.tar.zst"
    old_archive.parent.mkdir(parents=True)
    old_archive.write_bytes(b"previous root-owned archive")
    scratch_path = target_directory / "tmp/profile-ownership-tests"
    original_link, original_mkdir = type(scratch_path).is_symlink, type(scratch_path).mkdir
    original_junction = getattr(type(scratch_path), "is_junction", lambda path: False)
    scratch_created = False
    def is_link(path):
        redirected = ((redirect == "leaf-before" and path == scratch_path)
                      or (redirect == "parent-before" and path == scratch_path.parent)
                      or (redirect == "leaf-after" and scratch_created and path == scratch_path))
        return redirected or original_link(path)
    def mkdir(path, *args, **kwargs):
        nonlocal scratch_created
        result = original_mkdir(path, *args, **kwargs)
        if path == scratch_path:
            scratch_created = True
        return result
    monkeypatch.setattr(type(scratch_path), "is_symlink", is_link)
    monkeypatch.setattr(type(scratch_path), "is_junction",
                        lambda path: (redirect == "junction-before" and path == scratch_path)
                        or original_junction(path), raising=False)
    monkeypatch.setattr(type(scratch_path), "mkdir", mkdir)
    if redirect:
        with pytest.raises(RuntimeError, match="Redirected workstream path"):
            linux_containers._build_linux_artifacts(layout, Docker(), libc="musl", architecture="amd64",
                                                    webui_dist=webui, release_version=None, test_scope="portable",
                                                    use_ci_image_mirrors=mirrors)
        assert not cargo_calls
        assert not any(arguments[0] == "build" for arguments in calls)
        return
    archive = linux_containers._build_linux_artifacts(layout, Docker(), libc=libc, architecture="amd64",
                                                      webui_dist=webui, release_version=None, test_scope="portable",
                                                      use_ci_image_mirrors=mirrors,
                                                      persistence_qualification=bool(persistence))
    assert guarded[0]["target"] == target_directory
    assert guarded[0]["execution_source"] == "/source"
    assert guarded[0]["execution_target"] == target_mapping
    assert guarded[0]["native_roots"] == (mini, pcp)
    assert cargo_calls
    for arguments in [*cargo_calls, *(args for args in calls if args[0] == "run")]:
        assert arguments[arguments.index("--user") + 1] == "1001:1002"
        image_index = next(index for index, value in enumerate(arguments) if value.startswith("local/emulebb-rust-builder:"))
        assert arguments.index("--user") < image_index
        assert arguments[arguments.index("--cap-drop") + 1] == "ALL"
    test_calls = [arguments for arguments in cargo_calls if arguments[arguments.index("cargo") + 1] == "test"]
    assert test_calls
    if persistence:
        assert any("download_admission::tests" in arguments for arguments in test_calls)
        console = capsys.readouterr().out
        assert "downloaded retained-input" in console
        assert "private detail" not in console
    scratch = (f"{target_mapping}/tmp/profile-ownership-tests:rw,exec,nosuid,nodev,"
               "size=8g,uid=1001,gid=1002,mode=0700")
    for arguments in cargo_calls:
        if arguments in test_calls:
            assert arguments.count("--tmpfs") == 1
            assert arguments[arguments.index("--tmpfs") + 1] == scratch
            assert arguments.index("--tmpfs") < arguments.index("cargo")
        else:
            assert "--tmpfs" not in arguments
    assert (output / "cache/cargo-linux-registry/1001-1002").is_dir()
    assert all("type=bind,source=" + output.as_posix() + ",target=/output" in arguments for arguments in cargo_calls)
    manifest = json.loads(archive.with_name(archive.name + ".manifest.json").read_text())
    assert manifest["buildUser"] == "1001:1002"
    assert manifest["pathMapping"]["cargoTarget"] == target_mapping
    if persistence:
        assert manifest["schema"] == linux_containers.PERSISTENCE_ARCHIVE_SCHEMA
    expected = linux_containers.select_image(f"rust-{libc}", linux_containers.RUST_IMAGES[libc], mirrors)
    assert manifest["builderBase"] == expected
    assert "BASE_IMAGE=" + expected in next(args for args in calls if args[0] == "build")


@pytest.mark.parametrize("producer_run", ["123", "999"])
@pytest.mark.parametrize("host_uid", ["0", "1000"])
@pytest.mark.parametrize("mirrors", [False, True])
def test_hosted_runtime_launch_receives_only_this_runs_public_identity(monkeypatch, tmp_path, hosted_context, producer_run, host_uid, mirrors):
    output = tmp_path / "out"
    output.mkdir()
    archive = output / "emulebb-rust-v0.1.0-beta.2-linux-amd64-musl.tar.zst"
    archive.write_bytes(b"synthetic package")
    workflow = {"repository": "example/project", "runId": producer_run, "runAttempt": "1", "workflowSha": "c" * 40}
    manifest = {"origin": "github-actions", "workflow": workflow, "sourceDirty": False,
                "source": {"emulebbRust": {"commit": "a" * 40}}, "sha256": "b" * 64}
    archive.with_name(archive.name + ".manifest.json").write_text(json.dumps(manifest))
    layout = SimpleNamespace(output_root=output, emulebb_rust_repo_root=tmp_path / "rust",
                             tests_repo_root=tmp_path / "tests", tooling_repo_root=tmp_path / "tooling")
    monkeypatch.setattr(linux_containers, "git_output", lambda repo, *args: "a" * 40 if args == ("rev-parse", "HEAD") else "")
    monkeypatch.setattr(linux_containers.platform, "system", lambda: "Linux")
    monkeypatch.setattr(linux_containers.platform, "machine", lambda: "x86_64")
    calls = []
    class Docker:
        prefix = []
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def path(self, value):
            return value.as_posix()
        def run(self, *args, **kwargs):
            calls.append(args)
            return SimpleNamespace(stdout="amd64" if args[0] == "version" else "")
    launches = []
    monkeypatch.setattr(linux_containers, "LinuxDocker", Docker)
    monkeypatch.setattr(linux_containers.subprocess, "check_output", lambda *args, **kwargs: host_uid)
    def launch(docker, arguments, *args, **kwargs):
        assert kwargs["timeout"] is None
        launches.append(arguments)
    monkeypatch.setattr(linux_containers, "run_owned_container", launch)
    if producer_run != "123":
        with pytest.raises(RuntimeError, match="this GitHub run and workflow"):
            linux_containers.smoke_linux_archive(layout, archive=archive, libc="musl", architecture="amd64", use_ci_image_mirrors=mirrors)
        assert not calls and not launches
        return
    linux_containers.smoke_linux_archive(layout, archive=archive, libc="musl", architecture="amd64", use_ci_image_mirrors=mirrors)
    assert calls[0][0] == "version"
    expected = linux_containers.select_image("alpine-runtime", linux_containers.RUNTIME_IMAGES["musl"], mirrors)
    assert "BASE_IMAGE=" + expected in next(args for args in calls if args[0] == "build")
    command = launches[0]
    image_index = command.index("local/emulebb-rust-runtime:musl-amd64")
    assert command.index(linux_containers.RUNTIME_OPENAPI_ENV) < image_index
    assert f"type=bind,source={layout.tooling_repo_root.as_posix()},target=/workspace/repos/emulebb-tooling,readonly" in command
    assert command[command.index("--user") + 1] == ("65534:65534" if host_uid == "0" else "1000:1000")
    for setting in ("GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory",
                    "GIT_CONFIG_VALUE_0=/workspace/repos/emulebb-build-tests"):
        assert command.index(setting) < image_index
    assert all(command.index(f"{name}={value}") < image_index for name, value in hosted_context.items())
    assert not any("private-" in argument for argument in command)


def test_local_musl_nightly_channel_is_source_bound_and_independent_of_hosted_provenance(monkeypatch):
    sha = "a" * 40
    version = f"0.1.0-beta.2.nightly.20000101.g{sha}"
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("RELEASE_CHANNEL", "candidate")
    assert linux_containers._linux_release_channel(libc="musl", source=sha, version=version,
                                                   requested=None) == "development"
    assert linux_containers._linux_release_channel(libc="musl", source=sha, version=version,
                                                   requested="nightly") == "nightly"
    for libc, source in (("gnu", sha), ("musl", "b" * 40)):
        with pytest.raises(RuntimeError, match="nightly version bound to the exact Rust source"):
            linux_containers._linux_release_channel(libc=libc, source=source, version=version, requested="nightly")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert linux_containers._linux_release_channel(libc="musl", source=sha, version=version,
                                                   requested=None) == "candidate"
    with pytest.raises(RuntimeError, match="local musl release"):
        linux_containers._linux_release_channel(libc="musl", source=sha, version=version, requested="nightly")


def test_ci_linux_entrypoint_rejects_local_invocation(monkeypatch):
    from click.testing import CliRunner
    from emule_workspace.cli import main
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    result = CliRunner().invoke(main, ["package-emulebb-rust-linux-ci", "--libc", "musl",
                                      "--architecture", "amd64", "--release-version", "0.1.0-beta.2"])
    assert result.exit_code != 0
    assert "requires GitHub Actions" in result.output


@pytest.fixture
def ci_linux_producer(tmp_path, monkeypatch, hosted_context):
    from click.testing import CliRunner
    from emule_workspace.cli import main

    output = tmp_path / "output"
    output.mkdir()
    for name in ("EMULEBB_RUST_REPO", "EMULEBB_TOOLING_REPO", "MINIUPNP_ROOT",
                 "PCPNATPMP_ROOT", "EMULEBB_BUILD_TESTS_REPO"):
        source = tmp_path / name.lower()
        source.mkdir()
        monkeypatch.setenv(name, str(source))
    monkeypatch.setenv("EMULEBB_WORKSPACE_OUTPUT_ROOT", str(output))
    archive = output / "synthetic-musl.tar.zst"
    archive.write_bytes(b"Synthetic package")
    receipt = output / "reports" / "package-smoke.json"
    receipt.parent.mkdir()
    receipt.write_bytes(b'{"schema":"emulebb.rust.package-smoke/3","status":"passed"}\n')
    builds, smokes = [], []

    def build(layout, **kwargs):
        builds.append((layout, kwargs))
        return archive

    def smoke(layout, **kwargs):
        smokes.append((layout, kwargs))
        return receipt

    shared_smoke = linux_containers.smoke_linux_archive
    monkeypatch.setattr(linux_containers, "build_linux_artifacts", build)
    monkeypatch.setattr(linux_containers, "smoke_linux_archive", smoke)

    def invoke(*extra, qualification=False, architecture="amd64"):
        inputs = (["--libc", "gnu", "--persistence-qualification"] if qualification else
                  ["--libc", "musl", "--release-version", "0.1.0-beta.2"])
        return CliRunner().invoke(main, [
            "package-emulebb-rust-linux-ci", "--architecture", architecture, *inputs, *map(str, extra),
        ])

    return SimpleNamespace(output=output, archive=archive, receipt=receipt,
                           builds=builds, smokes=smokes, invoke=invoke, shared_smoke=shared_smoke)


@pytest.mark.parametrize("architecture,machine,missing", [
    ("amd64", "x86_64", False), ("arm64", "aarch64", False), ("arm64", "aarch64", True),
])
def test_mirrored_ci_builds_runtime_once_before_package_and_launches_by_id(
    ci_linux_producer, monkeypatch, architecture, machine, missing,
):
    producer = ci_linux_producer
    base = linux_containers.select_image("alpine-runtime", linux_containers.RUNTIME_IMAGES["musl"], True)
    image = "sha256:" + "e" * 64
    calls = []

    def docker(self, *args, **kwargs):
        calls.append(args)
        if args[0] == "version":
            return SimpleNamespace(stdout=architecture)
        if args[0] == "image":
            return SimpleNamespace(stdout=f"{image} linux/{architecture}\n")
        if args[0] == "run" and missing:
            raise RuntimeError("Local image disappeared")

    def package(layout, **kwargs):
        assert kwargs["use_ci_image_mirrors"] and not kwargs["smoke"]
        calls.append(("package",))
        archive = producer.output / f"emulebb-rust-v0.1.0-beta.2-linux-{architecture}-musl.tar.zst"
        archive.write_bytes(b"synthetic package")
        manifest = {"origin": "github-actions", "sourceDirty": False, "sha256": "b" * 64,
                    "workflow": {"repository": "example/project", "runId": "123", "runAttempt": "2",
                                 "workflowSha": "c" * 40}, "source": {"emulebbRust": {"commit": "a" * 40}}}
        archive.with_name(archive.name + ".manifest.json").write_text(json.dumps(manifest))
        return archive

    def launch(docker, arguments, log, **kwargs):
        calls.append(("lifecycle", *arguments))
        (log.parent / "package-smoke.json").write_bytes(producer.receipt.read_bytes())

    monkeypatch.setattr(linux_containers.platform, "system", lambda: "Linux")
    monkeypatch.setattr(linux_containers.platform, "machine", lambda: machine)
    monkeypatch.setattr(LinuxDocker, "path", lambda self, path: path.as_posix())
    monkeypatch.setattr(LinuxDocker, "run", docker)
    monkeypatch.setattr(linux_containers, "git_output", lambda repo, action, *_: "a" * 40 if action == "rev-parse" else "")
    monkeypatch.setattr(linux_containers.subprocess, "check_output", lambda *args, **kwargs: "1000")
    monkeypatch.setattr(linux_containers, "build_linux_artifacts", package)
    monkeypatch.setattr(linux_containers, "smoke_linux_archive", producer.shared_smoke)
    monkeypatch.setattr(linux_containers, "run_owned_container", launch)
    target = producer.output / "retained.json"
    result = producer.invoke("--use-ci-image-mirrors", "--smoke", "--smoke-report-path", target, architecture=architecture)
    if missing:
        assert result.exit_code != 0 and "Local image disappeared" in result.output
        assert [args[0] for args in calls] == ["version", "build", "image", "package", "version", "run"]
        assert "--pull=never" in calls[-1] and image in calls[-1] and not target.exists()
        return
    assert result.exit_code == 0, result.output
    assert [args[0] for args in calls] == ["version", "build", "image", "package", "version", "run", "lifecycle"]
    build, inspect = calls[1:3]
    assert f"BASE_IMAGE={base}" in build and build[build.index("--file") + 1].endswith("/Dockerfile.runtime")
    assert build[build.index("--platform") + 1] == f"linux/{architecture}"
    assert inspect[1] == "inspect" and inspect[-1] == build[build.index("--tag") + 1]
    for arguments, command in zip(calls[-2:], ("chmod", "python3")):
        assert arguments.index("--pull=never") < arguments.index(image) == arguments.index(command) - 1
        assert arguments[arguments.index("--platform") + 1] == f"linux/{architecture}"
    inputs, = (producer.output / "reports/rust-linux").glob("**/runtime-inputs.json")
    runtime = json.loads(inputs.read_text())
    assert runtime["runtimeBase"] == base and runtime["preparedImageId"] == image
    assert target.read_bytes() == producer.receipt.read_bytes()


@pytest.mark.parametrize("failure,steps", [
    ("wrong-engine", ["version"]),
    ("unavailable", ["version", "build"]),
    ("wrong-platform", ["version", "build", "image"]),
    ("mutable-tag", ["version", "build", "image"]),
])
def test_mirrored_ci_rejects_unusable_runtime_before_compile(ci_linux_producer, monkeypatch, failure, steps):
    calls = []

    def docker(self, *args, **kwargs):
        calls.append(args[0])
        if args[0] == "version":
            return SimpleNamespace(stdout="arm64" if failure == "wrong-engine" else "amd64")
        if failure == "unavailable":
            raise subprocess.CalledProcessError(1, args)
        image = "local:latest" if failure == "mutable-tag" else "sha256:" + "e" * 64
        arch = "arm64" if failure == "wrong-platform" else "amd64"
        return SimpleNamespace(stdout=f"{image} linux/{arch}")

    monkeypatch.setattr(linux_containers.platform, "system", lambda: "Linux")
    monkeypatch.setattr(linux_containers.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(LinuxDocker, "path", lambda self, path: path.as_posix())
    monkeypatch.setattr(LinuxDocker, "run", docker)
    target = ci_linux_producer.output / "retained.json"
    result = ci_linux_producer.invoke("--use-ci-image-mirrors", "--smoke", "--smoke-report-path", target)
    assert result.exit_code != 0 and calls == steps
    assert not ci_linux_producer.builds and not ci_linux_producer.smokes and not target.exists()


def test_mirrored_ci_without_smoke_skips_runtime_preparation(ci_linux_producer, monkeypatch):
    monkeypatch.setattr(LinuxDocker, "run", lambda *_args, **_kwargs: pytest.fail("unexpected Docker call"))
    result = ci_linux_producer.invoke("--use-ci-image-mirrors")
    assert result.exit_code == 0, result.output
    assert ci_linux_producer.builds[0][1]["use_ci_image_mirrors"] is True
    assert not ci_linux_producer.smokes


def test_ci_linux_retains_exact_receipt_from_shared_native_smoke(ci_linux_producer):
    producer = ci_linux_producer
    target = producer.output / "evidence" / "emulebb-rust-package-smoke-linux-x64-musl.json"
    result = producer.invoke("--smoke", "--test-scope", "full", "--smoke-report-path", target)
    assert result.exit_code == 0, result.output
    assert target.read_bytes() == producer.receipt.read_bytes()
    assert len(producer.builds) == len(producer.smokes) == 1
    assert producer.builds[0][1]["test_scope"] == "full"
    assert producer.builds[0][1]["smoke"] is False
    assert producer.smokes[0][1] == {"archive": producer.archive, "libc": "musl", "architecture": "amd64"}


def test_ci_linux_persistence_qualification_uses_the_private_recipe(ci_linux_producer):
    producer = ci_linux_producer
    result = producer.invoke(qualification=True)
    assert result.exit_code == 0, result.output
    assert producer.builds[0][1] == {
        "libc": "gnu", "architecture": "amd64", "webui_dist": None, "release_version": None,
        "smoke": False, "test_scope": "portable", "persistence_qualification": True,
    }
    assert producer.smokes == []
    rejected = producer.invoke("--smoke", qualification=True)
    assert rejected.exit_code != 0 and "requires GNU/AMD64 portable qualification inputs" in rejected.output
    assert len(producer.builds) == 1


def test_ci_linux_report_option_requires_runtime_smoke(ci_linux_producer):
    producer = ci_linux_producer
    result = producer.invoke("--smoke-report-path", producer.output / "receipt.json")
    assert result.exit_code != 0 and "requires --smoke" in result.output
    assert not producer.builds and not producer.smokes


@pytest.mark.parametrize("kind", ["outside-output", "existing-file", "symlink"])
def test_ci_linux_report_target_is_checked_before_build(ci_linux_producer, tmp_path, kind):
    producer = ci_linux_producer
    target = producer.output / "retained.json"
    original = b"Synthetic existing receipt"
    if kind == "outside-output":
        target = tmp_path / "outside.json"
    elif kind == "existing-file":
        target.write_bytes(original)
    else:
        source = producer.output / "existing.json"
        source.write_bytes(original)
        try:
            target.symlink_to(source)
        except (NotImplementedError, OSError):
            pytest.skip("This host does not permit creation of a test symlink")
    result = producer.invoke("--smoke", "--smoke-report-path", target)
    assert result.exit_code != 0 and "new regular path below" in result.output
    assert not producer.builds and not producer.smokes
    if target.exists():
        assert target.read_bytes() == original


def test_ci_linux_failed_smoke_cannot_create_a_pass_receipt(ci_linux_producer, monkeypatch):
    producer = ci_linux_producer
    target = producer.output / "retained.json"

    def fail(*args, **kwargs):
        raise RuntimeError("Synthetic lifecycle failure")

    monkeypatch.setattr(linux_containers, "smoke_linux_archive", fail)
    result = producer.invoke("--smoke", "--smoke-report-path", target)
    assert result.exit_code != 0 and "Synthetic lifecycle failure" in result.output
    assert not target.exists()


def test_ci_linux_retention_never_replaces_a_racing_producer(ci_linux_producer, monkeypatch):
    producer = ci_linux_producer
    target = producer.output / "retained.json"
    original = b"Synthetic racing receipt"

    def race(*args, **kwargs):
        target.write_bytes(original)
        return producer.receipt

    monkeypatch.setattr(linux_containers, "smoke_linux_archive", race)
    result = producer.invoke("--smoke", "--smoke-report-path", target)
    assert result.exit_code != 0 and target.read_bytes() == original


def test_ci_linux_smoke_without_retention_keeps_the_shared_owner(ci_linux_producer):
    producer = ci_linux_producer
    result = producer.invoke("--smoke")
    assert result.exit_code == 0, result.output
    assert len(producer.builds) == len(producer.smokes) == 1


def test_full_native_suite_uses_candidate_definitions_and_cross_compiles_both(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "rust_quality_gate.py").write_text('''
def test_workspace_step():
    return "workspace", ["cargo", "test", "--workspace", "--locked"]
def test_vpn_leak_step():
    return "egress", ["cargo", "test", "--features", "egress-audit", "--test", "vpn_leak_egress", "--locked", "--", "--test-threads=1"]
''')
    native = linux_test_plan("full", cross=False, rust_root=tmp_path)
    assert native == [("workspace-tests", ["--workspace"]), ("vpn-egress-tests", [
        "--features", "egress-audit", "--test", "vpn_leak_egress", "--", "--test-threads=1"])]
    cross = linux_test_plan("full", cross=True, rust_root=tmp_path)
    assert cross[0] == ("workspace-tests-build", ["--workspace", "--no-run"])
    assert cross[1][1][-3:] == ["--no-run", "--", "--test-threads=1"]
    assert [label for label, _ in cross[2:]] == ["native-library-tests", "tracker-tests", "durability-tests", "container-profile-tests"]
    assert cross[3][1] == ["--lib", "-p", "emulebb-kad-net", "tracker::tests"]
    assert linux_test_plan("portable", cross=False) == cross[2:]
    portable = cross[2][1]
    assert "emulebb-kad-proto" in portable and "emulebb-kad-routing" in portable and "emulebb-index" in portable
    assert "emulebb-core" not in portable and "emulebb-kad-dht" not in portable
    with pytest.raises(ValueError):
        linux_test_plan("skip", cross=False)
    with pytest.raises(ValueError, match="candidate Rust"):
        linux_test_plan("full", cross=False)


def test_changed_canonical_egress_definition_is_not_silently_replaced(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "rust_quality_gate.py").write_text('''
def test_workspace_step():
    return "workspace", ["cargo", "test", "--workspace", "--locked"]
def test_vpn_leak_step():
    return "unsafe drift", ["cargo", "test", "--test", "different-test"]
''')
    with pytest.raises(RuntimeError, match="locked Cargo test"):
        linux_test_plan("full", cross=False, rust_root=tmp_path)


def test_linux_lint_and_diagnostics_preserve_candidate_flags_and_cargo_target_boundary(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    definition = tools / "rust_quality_gate.py"
    definition.write_text('''
def clippy_step():
    return "lint", ["cargo", "clippy", "--workspace", "--all-targets", "--features", "candidate-feature", "--locked", "--", "-D", "warnings"]
def diagnostics_step():
    return "diagnostics", ["cargo", "check", "--bin", "candidate-diagnostics", "--features", "packet-diagnostics", "--locked"]
''')
    target = "aarch64-unknown-linux-musl"
    plan = linux_quality_plan(tmp_path, target)
    assert plan == [
        ("clippy", ["clippy", "--workspace", "--all-targets", "--features", "candidate-feature", "--locked", "--target", target, "--", "-D", "warnings"]),
        ("packet-diagnostics", ["check", "--bin", "candidate-diagnostics", "--features", "packet-diagnostics", "--locked", "--target", target]),
    ]
    collected = linux_quality_plan(tmp_path, target, diagnostics_only=True)
    diagnostic_arguments = list(plan[0][1])
    separator = diagnostic_arguments.index("--")
    diagnostic_arguments[separator:separator] = ["--message-format", "json"]
    assert collected == [("clippy-diagnostics", [*diagnostic_arguments, "--cap-lints", "warn"])]
    assert linux_quality_plan(tmp_path, target) == plan
    definition.write_text(definition.read_text().replace(', "--locked"', ""))
    with pytest.raises(RuntimeError, match="locked Cargo clippy"):
        linux_quality_plan(tmp_path, target)


def test_linux_cargo_stage_reports_progress_without_cutting_off_cargo(tmp_path, monkeypatch, capsys):
    log = tmp_path / "workspace-tests.log"
    command = ["--rm", "image", "cargo", "test"]
    docker = object()
    private_output = "error: /workspace/private/source.rs\n"

    def run(engine, arguments, path, *, timeout, observe=None):
        assert (engine, arguments, path) == (docker, command, log)
        assert timeout is None
        lines = ["   Compiling project-core v0.1.0 (/workspace/private)\n",
                 "    Checking dependency v1.0.0\n",
                 "test ignored::example ... FAILED\n",
                 "test result: ok. 18 passed; 0 failed; 2 ignored\n", private_output]
        log.write_text("".join(lines))
        for line in lines:
            observe(line)

    monkeypatch.setattr(linux_containers, "run_owned_container", run)
    linux_containers.run_linux_cargo_stage(docker, command, log, lane="Linux amd64/musl")
    assert private_output.strip() in log.read_text()
    assert capsys.readouterr().out.splitlines() == [
        "Linux amd64/musl workspace-tests compiling project-core",
        "Linux amd64/musl workspace-tests checking dependency",
        "Linux amd64/musl workspace-tests test suite ok: 18 passed, 0 failed",
    ]


@pytest.mark.parametrize("stage", ["workspace-tests", "vpn-egress-tests"])
def test_linux_cargo_failure_reports_only_bounded_libtest_identities(tmp_path, monkeypatch, capsys, stage):
    log = tmp_path / f"{stage}.log"
    name = "tests::download_endgame::original_endgame_copy_wins_and_drains_replacement_peer"
    panic = f"thread '{name}' (13263) panicked at "
    invalid = [
        "tests::bad:name", "tests::9bad", "tests::bad\x1b[0m", "tests::bad\x00name", "tests::caf\u00e9",
        "tests::ghp_example", "github_pat_example", "tests::NPM_example", "x" * 193, "x" * 1100,
    ]
    lines = [
        *(f"test {identity} ... FAILED\n" for identity in invalid),
        *(f"test suite::passing_{index} ... ok\n" for index in range(1155)),
        f"test {name} ... FAILED\n", f"test {name} ... FAILED\n",
        *(f"test suite::case_{index} ... FAILED\n" for index in range(9)),
        "thread 'worker' panicked at crates/core/src/private.rs:1:2:\n",
        panic + "/workspace/private/source.rs:1:2:\n",
        panic + "crates/core/src/ghs_example.rs:1:2:\n",
        panic + "crates/core/src/unsafe.rs:1:2: private reason\n",
        panic + "crates/core/src/unsafe.rs:1:2:\x1b[0m\n",
        "thread 'suite::case_6' panicked at crates/core/tests/final.rs:20:3:\n",
        panic + "crates/emulebb-core/src/tests/download_endgame.rs:419:35:\n",
        panic + "crates/core/src/secondary.rs:11:2:\n",
        "private bind error\n",
        "test result: FAILED. 1155 passed; 10 failed; 0 ignored\n",
    ]
    failure = RuntimeError("Linux container check failed")

    def run(engine, arguments, path, *, timeout, observe):
        assert timeout is None
        path.write_text("".join(lines), encoding="utf-8")
        for line in lines:
            observe(line)
        raise failure

    monkeypatch.setattr(linux_containers, "run_owned_container", run)
    with pytest.raises(RuntimeError) as caught:
        linux_containers.run_linux_cargo_stage(object(), ["test"], log, lane="Linux amd64/musl")
    assert caught.value is failure
    assert log.read_text(encoding="utf-8") == "".join(lines)
    label = f"Linux amd64/musl {stage}"
    assert capsys.readouterr().out.splitlines() == [
        f"{label} test suite failed: 1155 passed, 10 failed",
        f"error: {label} test {name} failed at download_endgame.rs:419",
        *(f"error: {label} test suite::case_{index} failed" for index in range(6)),
        f"error: {label} test suite::case_6 failed at final.rs:20",
    ]


@pytest.mark.parametrize("stage,exception", [("workspace-tests", KeyboardInterrupt), ("build", RuntimeError)])
def test_linux_cargo_skips_failure_summary_on_cancel_or_non_test_stage(tmp_path, monkeypatch, capsys, stage, exception):
    def run(engine, arguments, path, *, timeout, observe):
        observe("test example ... FAILED\n")
        raise exception()

    monkeypatch.setattr(linux_containers, "run_owned_container", run)
    with pytest.raises(exception):
        linux_containers.run_linux_cargo_stage(object(), [], tmp_path / f"{stage}.log", lane="Linux amd64/musl")
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("outcome", ["success", "failed", "timeout", "remaining"])
def test_owned_container_removes_only_its_invocation_and_retains_log(tmp_path, monkeypatch, outcome):
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        if "--name" in command:
            kwargs["stdout"].write("retained container output\n")
            if outcome == "timeout":
                raise subprocess.TimeoutExpired(command, 1)
            if outcome == "failed":
                raise subprocess.CalledProcessError(3, command)
        return SimpleNamespace(stdout="remaining-owned-container" if outcome == "remaining" and "ps" in command else "")
    monkeypatch.setattr("emule_workspace.linux_containers.subprocess.run", run)
    docker = LinuxDocker()
    path = tmp_path / "build.log"
    ownership = {}
    if outcome == "success":
        run_owned_container(docker, ["--rm", "image", "cargo", "test"], path, timeout=1, ownership=ownership)
    else:
        with pytest.raises(RuntimeError, match="survived" if outcome == "remaining" else "inspect"):
            run_owned_container(docker, ["--rm", "image", "cargo", "test"], path, timeout=1, ownership=ownership)
    name = calls[0][calls[0].index("--name") + 1]
    assert calls[-2][-3:] == ["rm", "--force", name]
    assert f"name={name}" in calls[-1]
    assert ownership == {"name": name, "absent": outcome != "remaining"}
    retained = path.read_text()
    assert retained.startswith("retained container output\n")
    if outcome in {"failed", "timeout"}:
        failure = json.loads(retained.split("containerFailure: ", 1)[1])
        assert failure == ({"error": "TimeoutExpired", "timeoutSeconds": 1} if outcome == "timeout" else
                           {"error": "CalledProcessError", "exitCode": 3})
    else:
        assert retained == "retained container output\n"


@pytest.mark.parametrize(("outcome", "inspect_output"), [
    ("success", "exited false false false 0"),
    ("oom", "exited false true false 137"),
    ("timeout", "running true false false 0"),
    ("oom", "private Docker text"),
    ("oom", None),
])
def test_owned_campaign_container_reads_only_safe_state_before_cleanup(tmp_path, monkeypatch, outcome, inspect_output):
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if "--name" in command:
            if outcome == "timeout":
                raise subprocess.TimeoutExpired(command, 1)
            if outcome == "oom":
                raise subprocess.CalledProcessError(137, command)
        if "inspect" in command:
            assert "--type=container" in command
            assert "State.Error" not in command[command.index("--format") + 1]
            if inspect_output is None:
                raise subprocess.TimeoutExpired(command, 30)
            return SimpleNamespace(stdout=inspect_output, returncode=0)
        return SimpleNamespace(stdout="")

    monkeypatch.setattr(linux_containers.subprocess, "run", run)
    ownership = {}
    log = tmp_path / "campaign.log"
    options = {"timeout": 1, "ownership": ownership, "inspect_state": True}
    if outcome == "success":
        run_owned_container(LinuxDocker(), ["image", "workload"], log, **options)
    else:
        with pytest.raises(RuntimeError, match="Linux container check failed") as failure:
            run_owned_container(LinuxDocker(), ["image", "workload"], log, **options)
        if outcome == "oom":
            assert failure.value.__cause__.returncode == 137
        else:
            assert isinstance(failure.value.__cause__, subprocess.TimeoutExpired)
    name = calls[0][calls[0].index("--name") + 1]
    assert "--rm" not in calls[0]
    assert calls[1][-1] == name and "inspect" in calls[1]
    assert calls[2][-3:] == ["rm", "--force", name]
    assert ownership["absent"] is True and ownership["name"] == name
    if inspect_output and inspect_output.startswith(("exited ", "running ")):
        assert ownership["state"] == {"Status": "running" if outcome == "timeout" else "exited",
                                     "Running": outcome == "timeout", "OOMKilled": outcome == "oom",
                                     "Dead": False, "ExitCode": 137 if outcome == "oom" else 0}
    else:
        assert ownership["stateReadback"] == "unavailable"
        assert "state" not in ownership
    assert "private Docker text" not in log.read_text()


def test_owned_containers_expose_each_retained_progress_line_while_running(tmp_path, monkeypatch):
    from emule_workspace import process

    log = tmp_path / "campaign.log"
    lines = ["regression-256: startup\n", "regression-256: transfer-resume\n"]

    def progress(command, stream, *, observe, env):
        assert "run" in command and env is None
        for index, line in enumerate(lines):
            stream.write(line)
            observe(line)
            assert log.read_text(encoding="utf-8") == "".join(lines[:index + 1])

    def cleanup(command, **kwargs):
        assert "rm" in command
        return SimpleNamespace(stdout="")

    monkeypatch.setattr(process, "run_logged_progress", progress)
    monkeypatch.setattr(linux_containers.subprocess, "run", cleanup)
    observed = []
    run_owned_container(SimpleNamespace(prefix=[]), ["image", "workload"], log, timeout=None, observe=observed.append)
    assert observed == lines


def test_hosted_persistence_progress_preserves_private_log_and_filters_console(tmp_path, capsys):
    from emule_workspace.process import run_logged_progress

    lines = [
        'coupledTransfer: {"presentBytes":128,"verifiedBytes":64,"activeHashCount":true,"preparing":2,'
        '"path":"/private/transfer","residentMemory":{"usedBytes":12}}',
        'fixtureMemory: {"phase":"writing","preparedFiles":1000,"counters":{"memory.current":42,'
        '"memory.peak":99,"memory.events":{"oom":0,"oom_kill":1,"other":77},"path":"/private/memory"}}',
        'bestEffortInitial: scanned=1000 hashed=100 active=2 readBytes=4096',
        'path=/private/scan: scanned=1000 hashed=100 active=2 readBytes=4096',
        'fixtureMemory: {"phase":"/private/phase","preparedFiles":2000}',
        'coupledTransfer: {"presentBytes":-1,"verifiedBytes":"64","active":18446744073709551616}',
        'coupledTransfer: ' + 'a' * 2048,
        "private raw line",
    ]
    log = tmp_path / "campaign.log"
    command = [sys.executable, "-c", f"print('\\n'.join({lines!r})); raise SystemExit(137)"]
    with log.open("w", encoding="utf-8") as stream, pytest.raises(subprocess.CalledProcessError) as error:
        run_logged_progress(command, stream, observe=linux_containers._report_persistence_progress)
    assert error.value.returncode == 137
    assert log.read_text(encoding="utf-8").splitlines() == lines
    assert capsys.readouterr().out.splitlines() == [
        'Persistence coupledTransfer {"preparing":2,"presentBytes":128,"verifiedBytes":64}',
        'Persistence fixtureMemory writing {"memoryCurrentBytes":42,"memoryPeakBytes":99,"oomEvents":0,'
        '"oomKills":1,"preparedFiles":1000}',
        'Persistence bestEffortInitial {"active":2,"hashed":100,"readBytes":4096,"scanned":1000}',
    ]


@pytest.mark.parametrize("counts", [(0, 0, 0), (1, 0, 0), (2, 0, 0), (1, 1, 0), (1, 0, 1)])
def test_profile_scratch_proof_runs_exact_fixed_library_cases_and_rejects_wrong_counts(tmp_path, monkeypatch, counts):
    scratch, logs = tmp_path / "scratch", tmp_path / "logs"
    scratch.mkdir()
    logs.mkdir()
    cargo = ["--tmpfs", "fixed-native-scratch", "--user", "1001:1002", "image", "cargo"]
    calls = []
    def run(docker, arguments, log, **kwargs):
        calls.append(arguments)
        kwargs["ownership"].update(name=f"owned-{len(calls)}", absent=True)
        assert arguments[:len(cargo) - 1] == cargo[:-1]
        if "python3" in arguments:
            assert kwargs["capture"] is True and kwargs["timeout"] == 120
            return '{"filesystem":"tmpfs","uid":1001,"gid":1002,"directoryMode":"0700","fileMode":"0600"}'
        assert kwargs["timeout"] is None
        assert "--lib" in arguments and "--bin" not in arguments
        assert arguments[-2:] == ["--", "--exact"]
        case = arguments[arguments.index("--lib") + 1]
        passed, failed, ignored = counts
        log.write_text(f"test {case} ... ok\ntest result: ok. {passed} passed; {failed} failed; {ignored} ignored;\n")
        return ""
    monkeypatch.setattr(linux_containers, "run_owned_container", run)
    receipt = {"tests": [], "containers": []}
    arguments = (object(), cargo, "x86_64-unknown-linux-gnu", "/output/target", scratch,
                 "1001:1002", logs, (logs / "proof.json", receipt))
    if counts == (1, 0, 0):
        assert linux_containers._prove_profile_test_scratch(*arguments) == logs / "proof.json"
        assert [test["name"] for test in receipt["tests"]] == [
            "tests::retargeted_profile_alias_keeps_io_in_the_leased_directory",
            "tests::load_rejects_group_or_world_readable_bootstrap_settings"]
        assert len(calls) == 3
    else:
        with pytest.raises(RuntimeError, match="exactly one passing case"):
            linux_containers._prove_profile_test_scratch(*arguments)
        assert len(calls) == 2
    assert receipt["hostScratchUnchanged"] is True


@pytest.mark.parametrize("fault", ["mode", "host-leak"])
def test_profile_scratch_proof_does_not_hide_mode_failure_or_host_leak(tmp_path, monkeypatch, fault):
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    def run(docker, arguments, log, **kwargs):
        kwargs["ownership"].update(name="owned", absent=True)
        if "python3" in arguments:
            if fault == "host-leak":
                (scratch / "unexpected").write_text("synthetic leak")
            raise RuntimeError("synthetic mode probe failure")
    monkeypatch.setattr(linux_containers, "run_owned_container", run)
    receipt = {"tests": [], "containers": []}
    with pytest.raises(RuntimeError, match="leaked" if fault == "host-leak" else "mode probe failure"):
        linux_containers._prove_profile_test_scratch(object(), ["image", "cargo"], "target", "/output/target",
                                                    scratch, "1001:1002", tmp_path, (tmp_path / "proof.json", receipt))
    assert receipt["hostScratchUnchanged"] is (fault != "host-leak")


@pytest.mark.parametrize("outcome", ["passed", "changed", "empty", "cleanup"])
def test_fixed_profile_proof_fences_sources_and_retains_honest_receipt(tmp_path, monkeypatch, outcome):
    workspace, output = tmp_path / "workspace", tmp_path / "output"
    output.mkdir()
    layout = SimpleNamespace(emule_workspace_root=workspace, output_root=output, build_repo_root=workspace / "builder",
                             emulebb_rust_repo_root=workspace / "rust", tooling_repo_root=workspace / "tooling",
                             tests_repo_root=workspace / "harness")
    snapshots = []
    def snapshot(sources, **kwargs):
        assert kwargs == {"clean": True}
        snapshots.append(sources)
        return {"revision": "changed" if outcome == "changed" and len(snapshots) > 1 else "fixed"}
    class Docker:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
    def prove(*args, **kwargs):
        assert kwargs["libc"] == "gnu" and kwargs["architecture"] == "amd64"
        report, value = kwargs["profile_scratch_proof"]
        if outcome != "empty":
            value.update(tests=[{}, {}], containers=[{"absent": outcome != "cleanup"}] * 3,
                         hostScratchUnchanged=True)
        return report
    monkeypatch.setattr("emule_workspace.local_checks._source_snapshot", snapshot)
    monkeypatch.setattr("emule_workspace.release._emulebb_rust_native_source_roots",
                        lambda layout: (workspace / "mini", workspace / "pcp"))
    monkeypatch.setattr(linux_containers, "LinuxDocker", Docker)
    monkeypatch.setattr(linux_containers, "_build_linux_artifacts", prove)
    if outcome == "passed":
        report = linux_containers.verify_linux_profile_scratch(layout)
    else:
        with pytest.raises(RuntimeError):
            linux_containers.verify_linux_profile_scratch(layout)
        report = next((output / "reports/linux-profile-scratch").glob("*/results.json"))
    value = json.loads(report.read_text())
    assert value["qualification"] == "focused-profile-scratch-only"
    assert value["status"] == ("passed" if outcome == "passed" else "failed")


def test_fixed_profile_proof_cli_uses_the_existing_lock_without_arbitrary_filters(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from emule_workspace import cli

    options = SimpleNamespace(workspace_root=tmp_path, output_root=tmp_path / "output", workspace_name="workspace")
    selected = object()
    events = []
    monkeypatch.setattr(cli, "resolve_workspace_options", lambda **kwargs: options)
    monkeypatch.setattr(cli, "load_layout", lambda *args, **kwargs: selected)
    monkeypatch.setattr(linux_containers, "verify_linux_profile_scratch", lambda layout: events.append(("proof", layout)))
    def locked(name, function):
        def invoke(**kwargs):
            events.append(("lock", name))
            return function(**kwargs)
        return invoke
    monkeypatch.setattr(cli, "_locked", locked)
    result = CliRunner().invoke(cli.main, ["verify-linux-profile-scratch"])
    assert result.exit_code == 0, result.output
    assert events == [("lock", "verify Linux profile scratch"), ("proof", selected)]
    events.clear()
    result = CliRunner().invoke(cli.main, ["verify-linux-profile-scratch", "--case", "arbitrary"])
    assert result.exit_code != 0 and not events


def test_arm64_build_is_native_on_ci_and_cross_compiled_locally():
    assert build_configuration("musl", "arm64", "arm64") == (RUST_IMAGES["musl"], "arm64", False)
    assert build_configuration("musl", "arm64", "amd64") == (MUSL_CROSS_IMAGE, "amd64", True)
    assert build_configuration("gnu", "arm64", "amd64") == (RUST_IMAGES["gnu"], "amd64", True)
    with pytest.raises(ValueError):
        build_configuration("musl", "armv7", "amd64")


def test_static_musl_audit_rejects_interpreter_shared_dependencies_and_wrong_cpu():
    validate_elf_audit("Machine: AArch64\nThere is no dynamic section", libc="musl", architecture="arm64")
    for audit in ("Machine: AArch64\nINTERP", "Machine: AArch64\nNEEDED libgcc_s.so", "Machine: X86-64"):
        with pytest.raises(RuntimeError):
            validate_elf_audit(audit, libc="musl", architecture="arm64")


@pytest.mark.parametrize("build_arch", ["arm64", "amd64"])
def test_gnu_deb_uses_verified_linux_payload_and_private_native_modes(tmp_path, monkeypatch, build_arch):
    from emule_workspace import release

    output = tmp_path / "out"
    root = output / "packages/gnu-arm64"
    stage = root / "staging/emulebb-rust"
    (stage / "webui").mkdir(parents=True)
    (stage / "licenses").mkdir()
    (stage / "emulebb-rust").write_bytes(b"verified Linux ELF payload")
    (stage / "emulebb-profile-init").write_bytes(b"verified Linux initializer")
    (stage / "webui/index.html").write_text("bundled SPA")
    (stage / "licenses/native-LICENSE").write_text("native notice")
    rust = tmp_path / "rust"
    rust.mkdir()
    for name in ("LICENSE", "emulebb-rust-settings.example.toml"):
        (rust / name).write_text("fixture")
    icons = rust / "resources/icons"
    icons.mkdir(parents=True)
    for size in (16, 24, 32, 48, 64, 128, 256, 512):
        (icons / f"donkey-{size}.png").write_bytes(f"synthetic icon {size}".encode("ascii"))
    tooling = tmp_path / "tooling"
    docs = tooling / "docs/products/emulebb-rust"
    docs.mkdir(parents=True)
    (docs / "RELEASE-SCOPE.md").write_text("scope")
    layout = SimpleNamespace(output_root=output, emulebb_rust_repo_root=rust, tooling_repo_root=tooling)
    version = "0.1.0-beta.2"
    deb = root / f"emulebb-rust-v{version}-linux-arm64.deb"
    deb.write_bytes(b"previous root-owned DEB")
    calls = []
    dependencies = "libc6 (>= 2.34), libgcc-s1 (>= 3.0)"
    def package(docker, arguments, log, **kwargs):
        assert kwargs["timeout"] is None
        calls.append(arguments)
        if kwargs.get("capture"):
            assert log.name == "deb-dependencies.log"
            return "shlibs:Depends=" + dependencies + "\n"
        assert not deb.exists()
        deb.write_bytes(b"DEB fixture")
    def sbom(**kwargs):
        (kwargs["package_root"] / "SBOM.spdx.json").write_text('{"spdxVersion":"SPDX-2.3"}')
    monkeypatch.setattr("emule_workspace.linux_containers.run_owned_container", package)
    monkeypatch.setattr(release, "_write_emulebb_rust_linux_sbom", sbom)
    docker = SimpleNamespace(path=lambda path: "/output/" + path.relative_to(output).as_posix())
    files = _package_gnu_deb(layout, docker, root=root, stage=stage, version=version,
                             architecture="arm64", build_arch=build_arch, builder="test-builder",
                             base="selected-target-image", user="1000:1000",
                             mounts=[], manifest={"sourceDirty": False, "target": "aarch64-unknown-linux-gnu"},
                             log_root=root)
    assert (root / "deb/usr/lib/emulebb-rust/emulebb-rust").read_bytes() == (stage / "emulebb-rust").read_bytes()
    assert (root / "deb/usr/lib/emulebb-rust/emulebb-profile-init").read_bytes() == (stage / "emulebb-profile-init").read_bytes()
    assert set(path.name for path in (root / "deb").iterdir()) == {"usr", "DEBIAN"}
    control = (root / "deb/DEBIAN/control").read_text()
    assert "Architecture: arm64" in control and f"Depends: {dependencies}, ca-certificates" in control
    resolution, packaging = calls
    assert resolution[resolution.index("--platform") + 1] == "linux/arm64"
    assert resolution[resolution.index("--user") + 1] == "1000:1000"
    assert resolution[resolution.index("--network") + 1] == "none" and "--read-only" in resolution
    assert resolution[resolution.index("--mount") + 1].endswith("/usr/lib/emulebb-rust,target=/payload,readonly")
    assert resolution[resolution.index("sh") - 1] == ("test-builder" if build_arch == "arm64" else "selected-target-image")
    assert resolution[-4:] == ["dpkg-shlibdeps", "-O", "-e/payload/emulebb-rust", "-e/payload/emulebb-profile-init"]
    assert "dpkg --print-architecture" in resolution[resolution.index("sh") + 2]
    assert "--tmpfs" in packaging
    assert packaging[packaging.index("--user") + 1] == "1000:1000"
    assert "uid=1000,gid=1000,mode=0700" in packaging[packaging.index("--tmpfs") + 1]
    script = packaging[-1]
    assert "--root-owner-group" in script and "chmod 0644" in script
    assert script.index("chmod 0644") < script.index("chmod 0600") < script.index("dpkg-deb --build")
    assert script.index("desktop-file-validate ") < script.index("dpkg-deb --build")
    assert script.index("appstreamcli validate-tree --no-net ") < script.index("dpkg-deb --build")
    assert len(list((root / "deb/usr/share/metainfo").glob("*.xml"))) == 1
    manifest = json.loads(files[1].read_text())
    assert manifest["sha256"] == release._sha256(deb)
    assert manifest["runtimeDependencies"] == dependencies + ", ca-certificates"
    assert manifest["target"] == "aarch64-unknown-linux-gnu"
    assert manifest["sbomSha256"] == release._sha256(files[2])


@pytest.mark.parametrize("platforms,machine", [("linux/amd64", "aarch64"), ("linux/amd64, linux/arm64", "x86_64")])
def test_preflight_requires_available_and_executable_arm64(tmp_path, monkeypatch, platforms, machine):
    docker = LinuxDocker()
    def run(*args, **kwargs):
        if args[0] == "version":
            return SimpleNamespace(stdout=json.dumps({"Server": {"Arch": "amd64", "Version": "test"}}))
        return SimpleNamespace(stdout=f"Platforms: {platforms}" if args[0] == "buildx" else machine)
    monkeypatch.setattr(docker, "run", run)
    with pytest.raises(RuntimeError):
        docker.preflight(tmp_path)
    assert not (tmp_path / "reports/linux-containers/preflight.json").exists()


def test_linux_cross_package_checks_arm64_execution_before_build(tmp_path, monkeypatch):
    from emule_workspace import release

    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    rust = tmp_path / "workspace/rust"
    rust.mkdir(parents=True)
    (rust / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0-beta.2"\n')
    (rust / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.101.0"\n')
    layout = SimpleNamespace(emulebb_rust_repo_root=rust, emule_workspace_root=rust.parent,
                             output_root=tmp_path / "output")
    monkeypatch.setattr(release, "_emulebb_rust_package_provenance", lambda *args: {
        "source": {"emulebbRust": {"commit": "a" * 40}}})
    calls = []

    def run(*args, **kwargs):
        calls.append(args)
        if args[0] == "version":
            return SimpleNamespace(stdout="amd64")
        assert args[:6] == ("run", "--rm", "--network", "none", "--platform", "linux/arm64")
        raise subprocess.CalledProcessError(126, args, stderr="exec format error")

    docker = LinuxDocker()
    monkeypatch.setattr(docker, "run", run)
    with pytest.raises(RuntimeError, match="linux-containers --setup-arm64"):
        linux_containers._build_linux_artifacts(layout, docker, libc="gnu", architecture="arm64",
                                               webui_dist=None, release_version=None, test_scope="portable")
    assert [call[0] for call in calls] == ["version", "run"]
    assert not layout.output_root.exists()


def test_setup_registers_only_pinned_arm64_and_retains_proof(tmp_path, monkeypatch):
    docker = LinuxDocker()
    commands = []
    def run(*args, **kwargs):
        commands.append(args)
        if args[0] == "version":
            return SimpleNamespace(stdout=json.dumps({"Server": {"Arch": "amd64", "Version": "test"}}))
        return SimpleNamespace(stdout="Platforms: linux/amd64, linux/arm64" if args[0] == "buildx" else "aarch64")
    monkeypatch.setattr(docker, "run", run)
    docker.preflight(tmp_path, setup_arm64=True)
    assert ("run", "--privileged", "--rm", BINFMT_IMAGE, "--install", "arm64") in commands
    assert json.loads((tmp_path / "reports/linux-containers/preflight.json").read_text())["arm64_execution"] == "aarch64"


def test_untraversable_windows_mount_uses_same_directory_and_cleans_alias(tmp_path, monkeypatch):
    commands = []
    monkeypatch.setattr("emule_workspace.linux_containers.subprocess.check_output", lambda *a, **k: "/unavailable\n")
    def run(command, **kwargs):
        commands.append(command)
        return SimpleNamespace(returncode=1 if "test" in command else 0)
    monkeypatch.setattr("emule_workspace.linux_containers.subprocess.run", run)
    with LinuxDocker() as docker:
        docker.prefix = ["wsl.exe", "-d", "Ubuntu", "--"]
        mapped = docker.path(tmp_path)
        assert mapped.startswith("/mnt/emulebb-build-")
        assert docker.path(tmp_path / "cache") == mapped + "/cache"
    assert any("mount" in cmd and tmp_path.resolve().as_posix() in cmd for cmd in commands)
    assert commands[-2][-2:] == ["umount", mapped]
    assert commands[-1][-2:] == ["rmdir", mapped]


@pytest.fixture
def owned_wsl_lifetime(tmp_path, monkeypatch):
    """Use real host children while modelling only the Linux identity boundary."""
    harness = tmp_path / "harness"
    harness.mkdir()
    helper = harness / "helper.py"
    helper.write_text("# Synthetic selected lifecycle input.\n")
    state = {"boot": "00000000-0000-4000-8000-000000000001", "birth": "1234",
             "ignore_eof": False, "pid_ready": True}
    children, stopped = [], []

    def start(executable, arguments, log_path, pid_path, **kwargs):
        assert executable.name == "cat" and arguments == []
        assert kwargs["stdin"] == subprocess.PIPE
        program = "import time; time.sleep(60)" if state["ignore_eof"] else "import sys; sys.stdin.buffer.read()"
        proxy = subprocess.Popen([sys.executable, "-c", program], stdin=kwargs["stdin"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        children.append(proxy)
        if state["pid_ready"]:
            pid_path.write_text("73\n", encoding="ascii")
        return SimpleNamespace(proxy=proxy, pid_path=pid_path, poll=proxy.poll)

    def stop(process):
        assert process.pid_path.read_text(encoding="ascii").strip() == "73"
        stopped.append(process.proxy.pid)
        process.proxy.terminate()
        process.proxy.wait(timeout=5)

    api = SimpleNamespace(start_wsl_managed_executable=start, stop_process=stop)
    monkeypatch.setattr(linux_containers, "_load_wsl_process_api", lambda path: (api, (helper,)))
    session = linux_containers.WslValidationSession(harness, tmp_path / "evidence")
    # This fixture models identities and real host proxies without launching WSL.
    session.docker.prefix = []

    def read(path):
        if path.endswith("boot_id"):
            return state["boot"]
        if not children or children[-1].poll() is not None:
            raise subprocess.CalledProcessError(1, ["cat", path])
        return "73 (sleep) " + " ".join(["S", *["0"] * 18, state["birth"]])

    monkeypatch.setattr(session, "_read_linux", read)
    monkeypatch.setattr(session, "_pid_exists", lambda pid: bool(children) and children[-1].poll() is None)
    monkeypatch.setattr(session.docker, "run", lambda *args, **kwargs:
                        SimpleNamespace(stdout=json.dumps({"Server": {"Arch": "amd64", "Version": "synthetic"}})))
    yield session, state, stopped, children, helper
    for child in children:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)


@pytest.mark.parametrize("outcome", ["success", "failure", "cancel"])
def test_wsl_lifetime_reaps_only_its_owned_proxy_on_every_plan_exit(owned_wsl_lifetime, outcome):
    session, _state, stopped, children, _helper = owned_wsl_lifetime
    foreign = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if outcome == "success":
            with session:
                session.check("host-stage")
        else:
            error = KeyboardInterrupt if outcome == "cancel" else RuntimeError
            with pytest.raises(error):
                with session:
                    raise error("Synthetic check interruption")
        assert stopped == []
        assert children[0].poll() is not None
        assert foreign.poll() is None
        receipt = json.loads((session.evidence / "wsl-session.json").read_text())
        assert receipt["status"] == "stopped"
        assert receipt["planOutcome"] == {"success": "completed", "failure": "failed", "cancel": "interrupted"}[outcome]
        assert receipt["helperSources"] == {"helper.py": linux_containers.hashlib.sha256(_helper.read_bytes()).hexdigest()}
    finally:
        foreign.terminate()
        foreign.wait(timeout=5)


@pytest.mark.parametrize("change", ["boot", "birth"])
def test_wsl_restart_or_pid_reuse_never_signals_the_new_linux_identity(owned_wsl_lifetime, monkeypatch, change):
    session, state, stopped, children, _helper = owned_wsl_lifetime
    state["ignore_eof"] = True
    monkeypatch.setattr(linux_containers, "_WSL_STOP_TIMEOUT", 0.05)
    with pytest.raises(RuntimeError, match="restarted|identity changed"):
        with session:
            state[change] = "00000000-0000-4000-8000-000000000002" if change == "boot" else "9999"
            session.check("before-linux")
    assert stopped == []
    assert children[0].poll() is not None
    assert session.receipt["linuxCleanup"] == ("previous-kernel-ended-no-linux-signals" if change == "boot"
                                               else "owned-identity-ended-no-linux-signals")


def test_wsl_plan_survives_a_long_check_while_the_owned_pipe_is_open(owned_wsl_lifetime, monkeypatch):
    session, _state, stopped, children, _helper = owned_wsl_lifetime
    with session:
        later = time.monotonic() + 86400
        monkeypatch.setattr(linux_containers, "time", SimpleNamespace(monotonic=lambda: later))
        session.check("after-linux")
        assert session.receipt["lifetimeSeconds"] is None
        assert children[0].poll() is None
    assert stopped == [] and children[0].poll() == 0


def test_wsl_missing_pid_still_times_out_and_closes_the_owned_pipe(owned_wsl_lifetime, monkeypatch):
    session, state, stopped, children, _helper = owned_wsl_lifetime
    state["pid_ready"] = False
    clock = iter([0, 31])
    monkeypatch.setattr(linux_containers, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    with pytest.raises(RuntimeError, match="before its PID was ready"):
        with session:
            pytest.fail("The plan must not start without an owned PID")
    assert stopped == [] and children[0].poll() == 0


def test_wsl_early_exit_blocks_the_next_stage_and_tears_down(owned_wsl_lifetime):
    session, _state, stopped, children, _helper = owned_wsl_lifetime
    with pytest.raises(RuntimeError, match="ended unexpectedly"):
        with session:
            children[0].stdin.close()
            children[0].wait(timeout=5)
            session.check("before-linux")
    assert stopped == [] and children[0].poll() is not None


def test_wsl_early_docker_failure_reaps_lifetime_before_host_work(owned_wsl_lifetime, monkeypatch):
    session, _state, stopped, children, _helper = owned_wsl_lifetime
    def unavailable(*args, **kwargs):
        raise RuntimeError("Synthetic Docker unavailable")
    monkeypatch.setattr(session.docker, "run", unavailable)
    with pytest.raises(RuntimeError, match="Docker unavailable"):
        with session:
            pytest.fail("Host work must not start")
    assert stopped == [] and children[0].poll() is not None


def test_wsl_selected_helper_bytes_cannot_change_during_the_plan(owned_wsl_lifetime):
    session, _state, stopped, children, helper = owned_wsl_lifetime
    with pytest.raises(RuntimeError, match="helper sources changed"):
        with session:
            helper.write_text("# Changed selected helper.\n")
            session.check("before-linux")
    assert stopped == []


@pytest.mark.parametrize("name,relative", [
    ("emule_test_harness", "emule_test_harness/__init__.py"),
    ("emulebb_campaign_scenario_catalog", "emule_test_harness/campaign_scenarios.py"),
    ("emule_live_profile_common_rust_ed2k", "scripts/emule-live-profile-common.py"),
    ("cached_script_alias", "scripts/emule-live-profile-common.py"),
])
def test_wsl_loader_refuses_foreign_cached_packages_and_script_helpers(tmp_path, monkeypatch, name, relative):
    selected = tmp_path / "selected"
    foreign = ModuleType(name)
    foreign.__file__ = str(tmp_path / "foreign/emulebb-build-tests" / relative)
    monkeypatch.setitem(sys.modules, name, foreign)
    def must_not_import(*args, **kwargs):
        pytest.fail("A foreign cache must fail before importing selected code")
    monkeypatch.setattr(linux_containers.importlib, "import_module", must_not_import)
    with pytest.raises(RuntimeError, match="foreign"):
        linux_containers._load_wsl_process_api(selected)
    assert sys.modules[name] is foreign


def test_wsl_loader_refuses_same_path_cached_function_objects(tmp_path, monkeypatch):
    selected = tmp_path / "selected"
    cached = ModuleType("emule_test_harness")
    cached.__file__ = str(selected / "emule_test_harness/__init__.py")
    monkeypatch.setitem(sys.modules, "emule_test_harness", cached)
    with pytest.raises(RuntimeError, match="fresh process"):
        linux_containers._load_wsl_process_api(selected)
    assert sys.modules["emule_test_harness"] is cached


@pytest.mark.parametrize("foreign_dependency,owned_stdin", [(False, True), (True, True), (False, False)])
def test_wsl_loader_binds_all_new_material_modules_and_restores_search_path(tmp_path, monkeypatch,
                                                                         foreign_dependency, owned_stdin):
    selected = tmp_path / "selected"
    api_path = selected / "emule_test_harness/rust_ed2k.py"
    api_path.parent.mkdir(parents=True)
    parameters = "*, stdin=None" if owned_stdin else ""
    source = f"def start_wsl_managed_executable({parameters}): pass\ndef stop_process(): pass\n"
    api_path.write_text(source)
    (api_path.parent / "wsl_managed_process.sh").write_text("#!/bin/sh\nexec \"$@\"\n")
    api = ModuleType("emule_test_harness.rust_ed2k")
    api.__file__ = str(api_path)
    exec(compile(source, str(api_path), "exec"), api.__dict__)
    script = ModuleType("emule_live_profile_common_rust_ed2k")
    script_path = (tmp_path / "foreign/emulebb-build-tests/scripts/emule-live-profile-common.py"
                   if foreign_dependency else selected / "scripts/emule-live-profile-common.py")
    script_path.parent.mkdir(parents=True)
    script_path.write_text("# Synthetic script dependency.\n")
    script.__file__ = str(script_path)
    original_path = list(sys.path)
    def selected_import(name):
        assert sys.path[0] == str(selected)
        sys.path.insert(0, str(selected / "scripts"))
        monkeypatch.setitem(sys.modules, api.__name__, api)
        monkeypatch.setitem(sys.modules, script.__name__, script)
        return api
    monkeypatch.setattr(linux_containers.importlib, "import_module", selected_import)
    if foreign_dependency:
        with pytest.raises(RuntimeError, match="foreign"):
            linux_containers._load_wsl_process_api(selected)
    elif not owned_stdin:
        with pytest.raises(RuntimeError, match="lacks owned-stdin"):
            linux_containers._load_wsl_process_api(selected)
    else:
        loaded, material = linux_containers._load_wsl_process_api(selected)
        assert loaded is api
        assert set(material) == {api_path, script_path, api_path.parent / "wsl_managed_process.sh"}
    assert sys.path == original_path


def test_failed_linux_teardown_still_reaps_the_owned_windows_proxy(owned_wsl_lifetime, monkeypatch):
    session, state, _stopped, children, _helper = owned_wsl_lifetime
    state["ignore_eof"] = True
    monkeypatch.setattr(linux_containers, "_WSL_STOP_TIMEOUT", 0.05)
    def failed_stop(process):
        raise RuntimeError("Synthetic Linux cleanup failure")
    with pytest.raises(RuntimeError, match="lifetime cleanup failed"):
        with session:
            session.api.stop_process = failed_stop
    assert children[0].poll() is not None
    assert session.receipt["status"] == "cleanup-failed"


def test_changed_pid_file_cannot_redirect_teardown_to_an_unrelated_pid(owned_wsl_lifetime, monkeypatch):
    session, state, stopped, children, _helper = owned_wsl_lifetime
    state["ignore_eof"] = True
    monkeypatch.setattr(linux_containers, "_WSL_STOP_TIMEOUT", 0.05)
    with pytest.raises(RuntimeError, match="identity changed"):
        with session:
            session.process.pid_path.write_text("999\n", encoding="ascii")
            session.check("before-linux")
    assert stopped == [children[0].pid]
    assert children[0].poll() is not None
    assert (session.evidence / "wsl-owned-stop.pid").read_text(encoding="ascii") == "73\n"


@pytest.mark.parametrize("requires_alias", [False, True])
def test_wsl_pid_path_preserves_regular_output_and_maps_owned_mount_alias(owned_wsl_lifetime, monkeypatch, requires_alias):
    session, _state, _stopped, _children, _helper = owned_wsl_lifetime
    session.docker.prefix = ["wsl.exe", "-d", "Ubuntu", "--"]
    mapped = "/mnt/owned-output" if requires_alias else "/mnt/c/output"
    def map_directory(path):
        assert path == session.evidence
        if requires_alias:
            session.docker.aliases.append((path.resolve(), mapped))
        return mapped
    monkeypatch.setattr(session.docker, "path", map_directory)
    result = session._shared_pid_path()
    expected = (f"//wsl.localhost/Ubuntu{mapped}/wsl-session.pid" if requires_alias
                else (session.evidence / "wsl-session.pid").as_posix())
    assert result.as_posix() == expected
    assert session.receipt["pathMapping"]["evidence"] == mapped


def test_wsl_owned_alias_closes_after_child_and_proxy_teardown(owned_wsl_lifetime):
    session, _state, _stopped, children, _helper = owned_wsl_lifetime
    events = []
    with session:
        def close_alias():
            assert children[0].poll() is not None
            events.append("close-alias")
        session.docker.cleanup.callback(close_alias)
    assert events == ["close-alias"]


def test_wsl_alias_is_closed_when_launch_fails_before_a_process_is_returned(owned_wsl_lifetime, monkeypatch):
    session, _state, _stopped, children, _helper = owned_wsl_lifetime
    session.docker.prefix = ["wsl.exe", "-d", "Ubuntu", "--"]
    events = []
    def map_directory(path):
        session.docker.aliases.append((path.resolve(), "/mnt/owned-output"))
        session.docker.cleanup.callback(lambda: events.append("close-alias"))
        return "/mnt/owned-output"
    monkeypatch.setattr(session.docker, "path", map_directory)
    api, _material = linux_containers._load_wsl_process_api(session.harness)
    def failed_start(*args, **kwargs):
        raise RuntimeError("Synthetic launch failure")
    api.start_wsl_managed_executable = failed_start
    with pytest.raises(RuntimeError, match="Synthetic launch failure"):
        with session:
            pytest.fail("The check plan must not start")
    assert not children and events == ["close-alias"]
    assert session.receipt["planOutcome"] == "startup-failed"
    assert session.receipt["linuxCleanup"] == "not-started"


@pytest.mark.parametrize("phase", ["pid-readiness", "birth-capture"])
def test_startup_cancellation_closes_owned_input_before_identity_is_ready(owned_wsl_lifetime, monkeypatch, phase):
    session, state, stopped, children, _helper = owned_wsl_lifetime
    state["pid_ready"] = phase != "pid-readiness"
    def cancel(*args):
        raise KeyboardInterrupt("Synthetic startup cancellation")
    monkeypatch.setattr(session, "_wait_for_pid" if phase == "pid-readiness" else "_pid_birth", cancel)
    foreign = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        with pytest.raises(KeyboardInterrupt, match="startup cancellation"):
            with session:
                pytest.fail("The plan must not run after startup cancellation")
        assert children[0].stdin.closed and children[0].poll() == 0
        assert foreign.poll() is None and stopped == []
        assert session.receipt["status"] == "stopped"
        assert session.receipt["linuxCleanup"] == "stdin-eof-stopped"
        assert session.receipt["planOutcome"] == "interrupted"
    finally:
        foreign.terminate()
        foreign.wait(timeout=5)


def test_unverifiable_startup_teardown_is_failed_even_after_proxy_reaping(owned_wsl_lifetime, monkeypatch):
    session, state, stopped, children, _helper = owned_wsl_lifetime
    state.update(ignore_eof=True, pid_ready=False)
    monkeypatch.setattr(linux_containers, "_WSL_STOP_TIMEOUT", 0.05)
    def cancel():
        raise KeyboardInterrupt("Synthetic startup cancellation")
    monkeypatch.setattr(session, "_wait_for_pid", cancel)
    with pytest.raises(RuntimeError, match="lifetime cleanup failed"):
        with session:
            pytest.fail("The plan must not run")
    assert children[0].stdin.closed and children[0].poll() is not None
    assert stopped == [] and session.receipt["status"] == "cleanup-failed"
    assert "identity is incomplete" in session.receipt["cleanupError"]


@pytest.fixture
def library_container_inputs(tmp_path, monkeypatch):
    import hashlib
    output = tmp_path / "output"
    output.mkdir()
    roots = [tmp_path / name for name in ("rust", "harness", "tooling", "builder")]
    for root in roots:
        root.mkdir()
    layout = SimpleNamespace(output_root=output, emulebb_rust_repo_root=roots[0],
                             tests_repo_root=roots[1], tooling_repo_root=roots[2], build_repo_root=roots[3])
    archive = output / "emulebb-rust-v0.1.0-beta.2-linux-amd64-gnu.tar.zst"
    archive.write_bytes(b"synthetic archive")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_name(archive.name + ".manifest.json").write_text(json.dumps({
        "schema": "emulebb.rust.package/2", "version": "0.1.0-beta.2", "asset": archive.name,
        "sha256": digest, "sourceDirty": False, "target": "x86_64-unknown-linux-gnu",
        "source": {"emulebbRust": {"commit": "a" * 40}},
    }))
    monkeypatch.setattr(linux_containers, "git_output", lambda repo, *args: "" if args[0] == "status" else "a" * 40)
    monkeypatch.setattr(linux_containers, "_runtime_source_snapshot", lambda selected, reports, **kwargs:
                        kwargs.get("source", selected.tests_repo_root))
    return layout, archive, digest


def test_hosted_library_requires_its_workflow_and_companion_pins(library_container_inputs, hosted_context):
    from emule_workspace import release

    layout, archive, digest = library_container_inputs
    path = archive.with_name(archive.name + ".manifest.json")
    manifest = json.loads(path.read_text())
    manifest.update(schema=linux_containers.PERSISTENCE_ARCHIVE_SCHEMA,
                    **release._emulebb_rust_artifact_origin())
    manifest["source"].update(emulebbBuild={"commit": "a" * 40}, emulebbTooling={"commit": "a" * 40})
    path.write_text(json.dumps(manifest))
    assert linux_containers._library_inputs(layout, archive, persistence_qualification=True, hosted=True)[-1] == digest

    manifest["source"]["emulebbBuild"]["commit"] = "b" * 40
    path.write_text(json.dumps(manifest))
    with pytest.raises(RuntimeError, match="different builder checkout"):
        linux_containers._library_inputs(layout, archive, persistence_qualification=True, hosted=True)
    manifest["workflow"]["runId"] = str(int(manifest["workflow"]["runId"]) + 1)
    path.write_text(json.dumps(manifest))
    with pytest.raises(RuntimeError, match="this GitHub run and workflow"):
        linux_containers._library_inputs(layout, archive, persistence_qualification=True, hosted=True)


@pytest.fixture
def hosted_arm64_library(library_container_inputs, hosted_context):
    from emule_workspace import release

    layout, amd64_archive, digest = library_container_inputs
    archive = amd64_archive.with_name(amd64_archive.name.replace("amd64", "arm64"))
    archive.write_bytes(amd64_archive.read_bytes())
    manifest = json.loads(amd64_archive.with_name(amd64_archive.name + ".manifest.json").read_text())
    manifest.update(asset=archive.name, target="aarch64-unknown-linux-gnu", channel="development",
                    **release._emulebb_rust_artifact_origin())
    manifest["source"].update(emulebbBuild={"commit": "a" * 40}, emulebbTooling={"commit": "a" * 40})
    archive.with_name(archive.name + ".manifest.json").write_text(json.dumps(manifest))
    return layout, archive, digest


def test_hosted_arm64_library_requires_regression_and_exact_attempt(hosted_arm64_library, monkeypatch):
    layout, archive, digest = hosted_arm64_library
    with pytest.raises(RuntimeError, match="GNU/AMD64 archive"):
        linux_containers._library_inputs(layout, archive, hosted=True)
    assert linux_containers._library_inputs(layout, archive, hosted=True, allow_arm64=True)[-2:] == ("arm64", digest)
    origin = json.loads(archive.with_name(archive.name + ".manifest.json").read_text())["workflow"]
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", str(int(origin["runAttempt"]) + 1))
    with pytest.raises(RuntimeError, match="this exact run attempt"):
        linux_containers._library_inputs(layout, archive, hosted=True, allow_arm64=True)


def test_hosted_arm64_library_rejects_amd64_engine_before_runtime(hosted_arm64_library, monkeypatch):
    layout, archive, _ = hosted_arm64_library
    monkeypatch.setattr(linux_containers.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(linux_containers.platform, "system", lambda: "Linux")

    class Docker:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def run(self, *args, **kwargs): return SimpleNamespace(stdout="amd64")

    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda *_args: Docker())
    monkeypatch.setattr(linux_containers, "_library_runtime", lambda *_a, **_k: pytest.fail("Admitted wrong CPU"))
    with pytest.raises(RuntimeError, match="matching native runner, Docker, and target CPUs"):
        linux_containers.run_library_resource_campaign(layout, archive=archive, resource_profile="regression-256", hosted=True)


def test_library_warm_reuse_rejects_low_resource_fixture(tmp_path):
    with pytest.raises(ValueError, match="full library campaign"):
        linux_containers.run_library_resource_campaign(
            None, archive=tmp_path / "unused", resource_profile="regression-256", verify_warm_reuse=True,
        )


@pytest.mark.parametrize(("fault", "library_files", "policy", "larger_host", "hosted"), [
    (fault, files, None, False, False)
    for files in (50_000, 100_000)
    for fault in ("none", "kernel", "cleanup", "partial-campaign", "source-drift", "wrong-tier", "wrong-files", "wrong-jobs")
] + [
    ("warm-missing", 50_000, None, False, False),
    ("warm-rebuilt", 100_000, None, False, False),
    ("none", 50_000, "fixed", False, False),
    ("none", 50_000, "adaptive", False, False),
    ("none", 100_000, "adaptive", False, False),
    ("none", 100_000, "candidate-eight", True, False),
    ("wrong-policy", 100_000, "scaled-bytes", True, False),
    ("missing-usage", 100_000, "adaptive", True, False),
    ("none", 50_000, "fixed", False, True),
    ("none", 100_000, "adaptive", False, True),
])
def test_library_campaign_requires_full_workload_budget_cleanup_and_frozen_source(
    library_container_inputs, monkeypatch, request, fault, library_files, policy, larger_host, hosted,
):
    from emule_workspace import process

    layout, archive, digest = library_container_inputs
    if policy is not None:
        with pytest.raises(RuntimeError, match="Archive qualification flavor"):
            linux_containers._library_inputs(layout, archive, persistence_qualification=True)
        manifest_path = archive.with_name(archive.name + ".manifest.json")
        manifest = json.loads(manifest_path.read_text())
        manifest["schema"] = linux_containers.PERSISTENCE_ARCHIVE_SCHEMA
        if hosted:
            from emule_workspace import release

            request.getfixturevalue("hosted_context")
            manifest.update(**release._emulebb_rust_artifact_origin())
            manifest["source"].update(emulebbBuild={"commit": "a" * 40}, emulebbTooling={"commit": "a" * 40})
        manifest_path.write_text(json.dumps(manifest))
        with pytest.raises(RuntimeError, match="Archive qualification flavor"):
            linux_containers._library_inputs(layout, archive)
    verify = fault.startswith("warm-") or (policy == "adaptive" and not hosted and not larger_host)
    memory_mib = 4096 if larger_host else 512 if library_files == 50_000 else 1024
    memory_bytes = memory_mib * 1024 * 1024
    capacity = {"libraryFiles": library_files, "memoryBytes": memory_bytes, "retainedJobs": 100_000}
    commands = []
    revisions = 0
    def git(repo, *arguments):
        nonlocal revisions
        if arguments[0] == "status": return ""
        if repo == layout.emulebb_rust_repo_root:
            revisions += 1
            if revisions > 1 and fault == "source-drift": return "b" * 40
        return "a" * 40
    monkeypatch.setattr(linux_containers, "git_output", git)
    class Docker:
        prefix = []
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def path(self, value): return value.as_posix()
        def run(self, *args, **kwargs):
            commands.append(args)
            if args[0] == "build":
                assert policy is None and kwargs.get("timeout") is None
            if args[:2] == ("volume", "inspect"):
                value = json.dumps([{"Name": args[2], "Driver": "local", "Options": None,
                    "Labels": {"emulebb.scope": "shared-library-io", "emulebb.run": args[2].removeprefix("emulebb-library-")}}])
            elif args[:2] == ("image", "inspect"):
                value = "fixture-image"
            else: value = "amd64" if args[0] == "version" else ""
            return SimpleNamespace(stdout=value, stderr="")
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda *_args: Docker())

    def stream_image(command, stream, *, observe):
        assert policy is not None and command[:3] == ["docker", "build", "--progress=plain"]
        commands.append(command)
        line = "#1 [1/1] RUN install runtime packages\n"
        stream.write(line)
        observe(line)

    monkeypatch.setattr(process, "run_logged_progress", stream_image)

    def owned(_docker, arguments, _log, **kwargs):
        commands.append(arguments)
        initialization = "container-run" not in arguments
        kwargs["ownership"].update(absent=initialization or fault != "cleanup")
        assert kwargs.get("inspect_state", False) is (not initialization and policy is not None)
        assert ("--rm" in arguments) is (initialization or policy is None)
        if initialization: return ""
        assert kwargs["timeout"] is None
        assert kwargs["observe"] is (linux_containers._report_persistence_progress if policy is not None else None)
        assert ("--hosted-disk-preflight" in arguments) is hosted
        root = arguments[arguments.index("--report-root") + 1]
        host = layout.output_root / root.removeprefix("/output/")
        campaign = host / "campaign/full.json"
        assert ("--verify-warm-reuse" in arguments) is verify
        evidence = {}
        if verify and fault != "warm-missing":
            evidence = {"warmReuseWitness": {
                "completionSource": "structuredLog", "acceptance": {"ok": True},
                "progress": {"scannedCount": library_files, "reloadExecution": {
                    "catalogReused": fault != "warm-rebuilt", "inventoryStaged": True,
                }},
            }}
        campaign.write_text(json.dumps({"schema": "emulebb.rust-shared-library-io.v8", "status": "passed",
            "capacityTarget": capacity if fault != "wrong-tier" else {**capacity, "memoryBytes": memory_bytes * 2},
            "fixture": {"fileCount": library_files if fault != "wrong-files" else library_files // 2},
            "retainedDownloadFixture": {"downloadJobs": 100_000 if fault != "wrong-jobs" else 1000},
            **evidence, "acceptance": {"ok": True, "globalChecks": {"warmCatalogReuse": verify}},
            "qualificationScope": {"fullCampaign": fault != "partial-campaign",
                "physicalLibrary": True, "initialPayloadHashing": True, "containerLimitsEnforced": True,
                "downloadHistory": "metadata-only"}}))
        result = {"status": "passed", "capacityTarget": capacity, "sourceSha": "a" * 40,
            "archiveSha256": digest, "acceptance": {"ok": True}, "campaignReport": root + "/campaign/full.json",
            "qualificationScope": {"containerLimitsEnforced": fault != "kernel"}}
        if hosted:
            result["hostedDiskPreflight"] = {"admitted": True}
        if policy is not None:
            result["persistencePolicy"] = {"requested": policy, "verified": True,
                                           "observed": {"policy": "adaptive" if fault == "wrong-policy" else policy}}
            if fault != "missing-usage":
                result["persistencePolicy"]["usage"] = {"peakChargedBytes": 1024, "peakOccupiedWorkers": 1}
        (host / "container-result.json").write_text(json.dumps(result))
        return ""
    monkeypatch.setattr(linux_containers, "run_owned_container", owned)
    options = {"archive": archive, "library_files": library_files, "verify_warm_reuse": verify,
               "persistence_policy": policy, "larger_host": larger_host, "hosted": hosted}
    if fault == "none":
        receipt = linux_containers.run_library_resource_campaign(layout, **options)
    else:
        with pytest.raises(RuntimeError, match="not proved|changed during|did not prove"):
            linux_containers.run_library_resource_campaign(layout, **options)
        receipt = next((layout.output_root / "reports/linux-containers/library").glob("*/report.json"))
    result = json.loads(receipt.read_text())
    assert result["runtimeImageId"] == "fixture-image"
    assert any(command[:3] == ["docker", "build", "--progress=plain"] for command in commands) is (policy is not None)
    if policy is not None:
        assert (receipt.parent / "image.log").read_text() == "#1 [1/1] RUN install runtime packages\n"
    assert result["workloadQualified"] is (fault == "none")
    assert result.get("verifyWarmReuse") is (True if verify else None)
    assert result["volume"]["retained"] is True
    assert result["status"] == ("passed" if fault == "none" else "failed")
    arguments = next(args for args in commands if "container-run" in args)
    preflight = next(args for args in commands if "--help" in args)
    for command in (preflight, arguments):
        assert command.index(linux_containers.RUNTIME_OPENAPI_ENV) < command.index("python3")
        assert "EMULEBB_WORKSPACE_OUTPUT_ROOT=/output" in command
    for option, value in (("--memory", str(memory_bytes)), ("--memory-swap", str(memory_bytes)),
                          ("--library-files", str(library_files)),
                          ("--cpus", "8" if larger_host else "1"), ("--user", "65534:65534"),
                          ("--network", "none"), ("--cgroupns", "private")):
        assert arguments[arguments.index(option) + 1] == value
    assert ("--larger-host" in arguments) is larger_host
    if policy is None:
        assert "--persistence-policy" not in arguments
    else:
        assert arguments[arguments.index("--persistence-policy") + 1] == policy
    assert "--tmpfs" not in arguments
    assert any("type=volume" in value for value in arguments)
    assert sum("readonly" in value for value in arguments) == 3


@pytest.mark.parametrize(("profile", "status", "qualified"), [
    ("regression-256", "passed", True), ("regression-256", "advisoryFailed", False),
    ("regression-256", "arm64Passed", True),
    ("advisory-128", "passed", False), ("advisory-128", "advisoryFailed", False),
    ("advisory-128", "controllerOom", False), ("regression-256", "controllerOom", False),
    ("advisory-128", "controllerOomWrongSource", False), ("advisory-128", "controllerOomNoAdmission", False),
    ("advisory-128", "controllerOomUnconfirmed", False), ("advisory-128", "controllerOomCleanupFailed", False),
    ("advisory-128", "controllerOomFinalExists", False),
])
def test_small_library_profile_distinguishes_gate_and_advisory(
    library_container_inputs, monkeypatch, request, profile, status, qualified,
):
    hosted = status == "arm64Passed"
    expected_architecture = "arm64" if hosted else "amd64"
    layout, archive, digest = request.getfixturevalue("hosted_arm64_library") if hosted else library_container_inputs
    if hosted:
        monkeypatch.setattr(linux_containers.platform, "machine", lambda: "aarch64")
        monkeypatch.setattr(linux_containers.platform, "system", lambda: "Linux")
        status = "passed"
    memory, files, unfinished, seconds = linux_containers.LOW_LIBRARY_PROFILES[profile]
    memory_bytes = memory * 1024 ** 2
    gate = profile == "regression-256"
    dead_controller = status.startswith("controllerOom")
    monkeypatch.setattr(linux_containers, "_inspect_library_volume", lambda *args: None)
    def runtime(*args, architecture, stream_build):
        assert stream_build is True and architecture == expected_architecture
        return "runtime", "sha256:image"

    monkeypatch.setattr(linux_containers, "_library_runtime", runtime)
    monkeypatch.setattr(linux_containers, "_runtime_source_snapshot", lambda *a, **k: layout.tests_repo_root)

    class Docker:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def path(self, value): return value.as_posix()
        def run(self, *args, **kwargs): return SimpleNamespace(stdout=expected_architecture)

    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda *_args: Docker())
    def owned(_docker, arguments, _log, **kwargs):
        kwargs["ownership"].update(absent=True)
        if "container-run" not in arguments:
            return
        assert kwargs["timeout"] is None and kwargs["inspect_state"] is True
        assert ("--tmpfs" in arguments) is gate
        if gate:
            assert "size=4m,nr_inodes=64" in arguments[arguments.index("--tmpfs") + 1]
        assert "--library-files" not in arguments and "--rm" not in arguments
        if hosted:
            assert arguments[arguments.index("--platform") + 1] == "linux/arm64"
            assert arguments[arguments.index("--target") + 1] == "aarch64-unknown-linux-gnu"
            assert "--hosted-disk-preflight" in arguments
        for option, value in (("--resource-profile", profile), ("--memory", str(memory_bytes)),
                              ("--memory-swap", str(memory_bytes)), ("--cpus", "1"), ("--cgroupns", "private")):
            assert arguments[arguments.index(option) + 1] == value
        root = arguments[arguments.index("--report-root") + 1]
        receipt = layout.output_root / root.removeprefix("/output/") / "container-result.json"
        capacity = {"libraryFiles": files, "retainedJobs": files, "incompleteJobs": unfinished,
                    "memoryBytes": memory_bytes, "observationSeconds": seconds}
        if dead_controller:
            kwargs["observe"](f"{profile}: startup\n")
            kwargs["ownership"].update(
                absent=status != "controllerOomCleanupFailed",
                state={"Status": "exited", "Running": False, "Dead": False, "ExitCode": 137,
                       "OOMKilled": status != "controllerOomUnconfirmed"},
            )
            if status != "controllerOomNoAdmission":
                receipt.with_name("container-admission.json").write_text(json.dumps({
                    "schema": "emulebb.rust-low-resource-admission.v1", "profile": profile,
                    "capacityTarget": capacity, "archiveSha256": digest,
                    "sourceSha": "b" * 40 if status == "controllerOomWrongSource" else "a" * 40,
                    "kernelBudget": {"scope": "campaign-process-tree", "scopeIdentity": [1, 2],
                                     "memoryMaxBytes": memory_bytes, "swapMaxBytes": 0,
                                     "cpuPeriodMicros": 100000, "cpuQuotaMicros": 100000},
                }))
            if status == "controllerOomFinalExists":
                receipt.write_text(json.dumps({"status": "failed", "firstBlocker": "archive"}))
            raise RuntimeError("container failure") from subprocess.CalledProcessError(137, "fake docker")
        passed = status == "passed"
        receipt.write_text(json.dumps({
            "profile": profile, "gate": gate, "status": status, "sourceSha": "a" * 40,
            "target": "aarch64-unknown-linux-gnu" if hosted else "x86_64-unknown-linux-gnu",
            "hostedDiskPreflight": {"admitted": hosted},
            "archiveSha256": digest, "firstBlocker": None if passed else "startup",
            "qualificationScope": {"containerLimitsEnforced": True}, "acceptance": {"ok": passed},
            "capacityTarget": capacity,
            "observationSeconds": seconds, "rest": {"getCount": 12}, "kernelResourceBudget": {"ok": True},
            "transfer": {"delivery": {"verifiedSha256": "b" * 64}, "partialAfterRestart": {"verifiedBytes": 1},
                         "watcherDuringPayload": {"watcherRemovalVerified": True},
                         "libraryPaging": {"completedTraversals": 1}},
            "retainedAfterLowDisk": {"ok": True},
            "boundedFilesystem": {
                "schema": "emulebb.rust-low-disk-delivery.v1", "recovered": True, "expectedSha256": "c" * 64,
                "daemonFailure": {"errno": 28, "code": "DELIVERY_FAILED", "payloadVerified": True,
                                  "jobId": "1001", "hash": "d" * 32},
                "delivery": {"reusedJob": True, "jobId": "1001", "hash": "d" * 32, "sha256": "c" * 64},
            },
        }))

    monkeypatch.setattr(linux_containers, "run_owned_container", owned)
    recovered_oom = profile == "advisory-128" and status == "controllerOom"
    if (gate and status != "passed") or (dead_controller and not recovered_oom):
        with pytest.raises(RuntimeError, match="container failure" if dead_controller else "acceptance was not proved"):
            linux_containers.run_library_resource_campaign(layout, archive=archive, resource_profile=profile)
        receipt = next((layout.output_root / "reports/linux-containers/library").glob("*/report.json"))
    else:
        receipt = linux_containers.run_library_resource_campaign(layout, archive=archive, resource_profile=profile, hosted=hosted)
    report = json.loads(receipt.read_text())
    assert report["workloadQualified"] is qualified
    if recovered_oom:
        evidence = report["campaign"]
        assert report["status"] == "advisoryFailed" and report["container"]["state"]["OOMKilled"] is True
        assert evidence["firstBlocker"] == "startup" and evidence["failureKind"] == "controller-cgroup-oom"
        assert evidence["kernelResourceBudget"]["after"] is None
        assert evidence["qualificationScope"]["containerLimitsEnforced"] is False
    elif dead_controller:
        assert report["status"] == "failed"
        if status == "controllerOomFinalExists":
            assert report["campaign"]["firstBlocker"] == "archive"
        else:
            assert report["campaignReceipt"] == "unavailable"
    else:
        assert report["campaign"]["firstBlocker"] == (None if status == "passed" else "startup")


@pytest.mark.parametrize("fail", [False, True])
def test_low_resource_runtime_image_retains_live_log_and_reports_only_phases(tmp_path, monkeypatch, capsys, fail):
    from emule_workspace import process

    lines = [
        "#1 [internal] load metadata for upstream\n",
        "#2 [2/2] RUN install packages\n",
        "#2 344.4 Setting up a-package\n",
        "builder details stay in the log\n",
        "#3 exporting to image\n",
    ]
    log = tmp_path / "image.log"
    inspections = []

    class Docker:
        prefix = ["wsl", "--exec"]

        def path(self, value):
            return value.as_posix()

        def run(self, *options, **kwargs):
            inspections.append((options, kwargs))
            return SimpleNamespace(stdout="sha256:runtime\n")

    def progress(command, stream, *, observe):
        assert command[:5] == ["wsl", "--exec", "docker", "build", "--progress=plain"]
        assert "--platform" in command and "linux/amd64" in command
        for index, line in enumerate(lines):
            stream.write(line)
            observe(line)
            assert log.read_text(encoding="utf-8") == "".join(lines[:index + 1])
        if fail:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(process, "run_logged_progress", progress)
    if fail:
        with pytest.raises(RuntimeError, match="runtime image build failed"):
            linux_containers._library_runtime(Docker(), tmp_path, stream_build=True)
        assert inspections == []
    else:
        assert linux_containers._library_runtime(Docker(), tmp_path, stream_build=True) == (
            "local/emulebb-rust-runtime:gnu-amd64", "sha256:runtime",
        )
        assert inspections[0][0][:2] == ("image", "inspect")
        assert inspections[0][1]["timeout"] == 30
    assert log.read_text(encoding="utf-8") == "".join(lines)
    assert capsys.readouterr().out.splitlines() == [
        "Linux library runtime image: loading image inputs",
        "Linux library runtime image: installing runtime packages",
        "Linux library runtime image: exporting the runtime image",
    ]


@pytest.mark.parametrize("fault", ["none", "cleanup", "claims-qualification", "attached"])
def test_heap_replay_preserves_source_authority_and_never_qualifies(library_container_inputs, monkeypatch, fault):
    layout, archive, digest = library_container_inputs
    run_id = "c" * 32
    source_root = layout.output_root / "reports/linux-containers/library" / run_id
    source_root.mkdir(parents=True)
    source = source_root / "report.json"
    labels = {"emulebb.scope": "shared-library-io", "emulebb.run": run_id}
    source.write_text(json.dumps({"schema": linux_containers.LIBRARY_CONTAINER_SCHEMA,
        "runId": run_id, "status": "failed", "container": {"absent": True},
        "volume": {"name": f"emulebb-library-{run_id}", "labels": labels, "retained": True},
        "sourceRevisions": {"rust": "a" * 40}, "archiveSha256": digest}))
    before = source.read_bytes()
    commands = []
    class Docker:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def path(self, value): return value.as_posix()
        def run(self, *args, **kwargs):
            commands.append(args)
            if args[0] == "version": value = "amd64"
            elif args[:2] == ("volume", "inspect"):
                value = json.dumps([{"Name": f"emulebb-library-{run_id}", "Driver": "local", "Options": {}, "Labels": labels}])
            elif args[0] == "ps": value = "still-attached" if fault == "attached" else ""
            else: value = ""
            return SimpleNamespace(stdout=value, stderr="")
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda *_: Docker())
    def owned(_docker, arguments, log, **kwargs):
        commands.append(arguments)
        kwargs["ownership"].update(absent=fault != "cleanup")
        if "container-heap-profile" not in arguments: return
        assert kwargs["timeout"] is None
        root = arguments[arguments.index("--report-root") + 1]
        host = layout.output_root / root.removeprefix("/output/")
        (host / "heap-result.json").write_text(json.dumps({
            "schema": "emulebb.rust-library-heap.v1", "status": "diagnosticComplete",
            "workloadQualified": fault == "claims-qualification", "sourceSha": "a" * 40,
            "archiveSha256": digest, "traces": [{"bytes": 100}], "acceptance": {"ok": False},
            "qualificationScope": {"containerLimitsEnforced": False}, "kernelResourceBudget": {"ok": True}}))
    monkeypatch.setattr(linux_containers, "run_owned_container", owned)
    if fault == "none":
        report = linux_containers.run_library_heap_profile(layout, archive=archive, receipt=source)
    else:
        with pytest.raises(RuntimeError, match="not proved|still attached"):
            linux_containers.run_library_heap_profile(layout, archive=archive, receipt=source)
        report = next((layout.output_root / "reports/linux-containers/library-heap").glob("*/report.json"))
    result = json.loads(report.read_text())
    assert result["workloadQualified"] is False
    assert result["status"] == ("diagnosticComplete" if fault == "none" else "failed")
    assert source.read_bytes() == before
    if fault != "attached":
        arguments = next(command for command in commands if "container-heap-profile" in command)
        assert arguments[arguments.index("--memory") + 1] == "1073741824"
        assert arguments[arguments.index("--memory-swap") + 1] == "1073741824"
    assert not any(command[:2] in (("volume", "create"), ("volume", "rm")) for command in commands)


def test_library_campaign_rejects_changed_archive_before_container_allocation(library_container_inputs, monkeypatch):
    layout, archive, _digest = library_container_inputs
    archive.write_bytes(b"substituted archive")
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda *_args: pytest.fail("must reject before allocation"))
    with pytest.raises(RuntimeError, match="exact current clean"):
        linux_containers.run_library_resource_campaign(layout, archive=archive)


@pytest.mark.parametrize("fault", ["none", "foreign-label", "remote-options", "attached"])
def test_native_campaign_cleanup_requires_receipt_labels_and_unused_volume(tmp_path, monkeypatch, fault):
    run_id = "a" * 32
    output = tmp_path / "output"
    receipt = output / "reports/linux-containers/library" / run_id / "report.json"
    receipt.parent.mkdir(parents=True)
    volume = "emulebb-library-" + run_id
    labels = {"emulebb.scope": "shared-library-io", "emulebb.run": run_id}
    receipt.write_text(json.dumps({"schema": linux_containers.LIBRARY_CONTAINER_SCHEMA, "status": "running",
        "runId": run_id, "volume": {"name": volume, "labels": labels, "retained": True}}))
    calls = []
    class Docker:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def run(self, *args, **kwargs):
            calls.append(args)
            if args[:2] == ("volume", "inspect"):
                actual = labels if fault != "foreign-label" else {}
                value = json.dumps([{"Name": volume, "Labels": actual, "Driver": "local",
                    "Options": {"type": "nfs"} if fault == "remote-options" else None}])
            elif args[0] == "ps": value = "owned-active" if fault == "attached" else ""
            else: value = ""
            return SimpleNamespace(stdout=value)
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda *_args: Docker())
    if fault == "none":
        linux_containers.remove_library_campaign_volume(SimpleNamespace(output_root=output), receipt=receipt)
    else:
        with pytest.raises(RuntimeError, match="authority differ|still attached"):
            linux_containers.remove_library_campaign_volume(SimpleNamespace(output_root=output), receipt=receipt)
    assert any(args[:2] == ("volume", "rm") for args in calls) is (fault == "none")
    assert json.loads(receipt.read_text())["volume"]["retained"] is (fault != "none")


def test_library_volume_authority_is_checked_before_initialization(library_container_inputs, monkeypatch):
    layout, archive, _digest = library_container_inputs
    class Docker:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def path(self, value): return value.as_posix()
        def run(self, *args, **kwargs):
            return SimpleNamespace(stdout="amd64" if args[0] == "version" else "", stderr="")
    monkeypatch.setattr(linux_containers, "LinuxDocker", lambda *_args: Docker())
    def reject(*args):
        raise RuntimeError("foreign volume authority")
    monkeypatch.setattr(linux_containers, "_inspect_library_volume", reject)
    def preflight_only(_docker, arguments, _log, **kwargs):
        if "--help" not in arguments:
            pytest.fail("must verify before initialization")
        kwargs["ownership"]["absent"] = True
        return ""
    monkeypatch.setattr(linux_containers, "run_owned_container", preflight_only)
    with pytest.raises(RuntimeError, match="foreign volume authority"):
        linux_containers.run_library_resource_campaign(layout, archive=archive)
