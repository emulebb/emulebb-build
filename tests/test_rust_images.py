"""Bind image builds to exact source bytes and clean up owned workers on failure."""
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from emule_workspace import rust_images


PACKAGE_BUILDER_SHA = "9" * 40


@pytest.mark.parametrize("nat_pmp", [False, True])
def test_local_lease_exercises_tested_archive_and_rejects_mismatched_evidence(tmp_path, monkeypatch, nat_pmp):
    from zipfile import ZipFile
    from emule_workspace.ci_linux_images import PYTHON_IMAGE

    templates = tmp_path / "packaging/docker"
    templates.mkdir(parents=True)
    for name in ("compose.gluetun.example.yaml", "SETUP.md"):
        (templates / name).write_bytes(b"clean contents")
    manifest = {"image": "local/emulebb-rust:0.1.2-debian", "sourceSha": "c" * 40, "version": "0.1.2",
                "archiveSha256": "d" * 64}
    proof = {"platform": "linux/amd64", "imageManifestDigest": "sha256:" + "a" * 64, "imageConfigDigest": "sha256:" + "b" * 64}
    layout = SimpleNamespace(emulebb_rust_repo_root=tmp_path, tests_repo_root=tmp_path)
    docker = SimpleNamespace(prefix=[], path=str)

    def campaign(command, **kwargs):
        def arg(name):
            return command[command.index(name) + 1]

        assert kwargs["check"] and "timeout" not in kwargs
        assert arg("--expected-channel") == "development" and arg("--expected-source-sha") == manifest["sourceSha"]
        assert arg("--vpn-guard-mode") == "block" and arg("--image") == arg("--test-image") == manifest["image"]
        mode = "--local-nat-pmp" if nat_pmp else "--local-lease"
        assert command[-3:] == [mode, str(tmp_path) + "/image.oci.tar", PYTHON_IMAGE]
        with ZipFile(arg("--bundle")) as bundle:
            assert bundle.read(".env") == b"EMULEBB_IMAGE=local/emulebb-rust:0.1.2-debian\n"
            assert bundle.read("compose.gluetun.example.yaml") == b"clean contents"
        Path(arg("--report-path")).write_text(json.dumps({"status": "passed", "schema": "emulebb.rust.gluetun-controlled-smoke/2"}))

    monkeypatch.setattr(rust_images.subprocess, "run", campaign)
    with pytest.raises(RuntimeError, match="Controlled lease evidence"):
        rust_images._smoke_controlled_lease(layout, docker, "python3", tmp_path / "image.oci.tar", tmp_path, manifest, proof, None,
                                            nat_pmp=nat_pmp)


@pytest.mark.parametrize("fault", [
    None, "old", "internal", "tcp", "udp", "wrong_role", "withdrawal", "udp_only", "empty", "issuer", "port",
])
def test_controlled_nat_pmp_requires_independent_translated_and_renewed_ports(fault):
    addresses = ["10.77.0.240", "10.77.0.241", "10.77.0.242"]
    evidence = [
        dict(ed2kHighId=True, kadConnected=True, address=host, port=port, listener=45678, matchingListeners=True,
             public=f"198.51.100.{i + 7}", tcpRenewals=2, udpRenewals=1, kadContacts=10,
             matchedPort=["ed2kLogin", "helloAnswer", "inboundPong", "kadExchange"])
        for i, (host, port) in enumerate(zip(addresses, (45679, 45680, 45680), strict=True))
    ]
    resets = [
        dict(beforeIpv4=addresses[i], afterIpv4=addresses[i + 1], beforeIfindex=i + 4, afterIfindex=i + 5,
             ipv4Changed=True, kadExchange=True, ed2kHighId=True, sameDaemon=True, authenticatedRestContinuous=True,
             offTunnelPeerDnsPackets=0, tcpNatPmp=True, udpNatPmp=True)
        for i in (0, 1)
    ]
    withdrawals = [{"index": i + 4, "address": address} for i, address in enumerate(addresses)]

    def verify():
        rust_images._verify_gateway_assignments(evidence, resets, withdrawals)

    if fault is None:
        verify()
        return
    if fault == "withdrawal":
        withdrawals.pop()
    elif fault == "empty":
        evidence.clear()
    elif fault == "wrong_role":
        resets[0].update(udpNatPmp=False)
    elif fault == "udp_only":
        evidence[1]["matchedPort"].remove("helloAnswer")
    else:
        key, value = {"old": ("address", addresses[0]), "internal": ("listener", 45680),
                      "tcp": ("tcpRenewals", 0), "udp": ("udpRenewals", True),
                      "issuer": ("public", "198.51.100.7"), "port": ("port", 45679)}[fault]
        evidence[1][key] = value
    with pytest.raises(RuntimeError):
        verify()


@pytest.mark.parametrize("fault", [None, "prefix", "early", "overlap", "cold", "status", "stale", "identity", "missing"])
def test_vpn_transfer_requires_original_prefix_and_distinct_legs(fault):
    grants = [{}, {"address": "10.77.0.240", "port": 45679}, {"address": "10.77.0.241", "port": 45680}]
    legs = [dict(kind="heldTail", sentBytes=9_728_000, source="10.77.0.240", port=45679),
            dict(kind="transferTail", sentBytes=184_320, source="10.77.0.241", port=45680)]
    digest = "7dc3b40b760e472c7c318322356cb81c19ce0f7e263ad22bb4a3b3569fbfbc9e"
    proof = dict(jobId="7", fileHash="0dc7dd1252a06aaeb375715468c17bf4", fileBytes=9_912_320, lastState="completed",
                 initialVerifiedBytes=9_728_000, offlineVerifiedBytes=9_728_000,
                 deliveredSha256=digest, coldSha256=digest, legs=legs)
    if fault is None:
        rust_images._verify_local_transfer(proof, grants)
        return
    if fault == "prefix":
        proof["offlineVerifiedBytes"] -= 1
    elif fault == "early":
        legs.reverse()
    elif fault == "overlap":
        legs[1]["sentBytes"] += 1
    elif fault == "cold":
        proof["coldSha256"] = "0" * 64
    elif fault == "status":
        proof["lastState"] = "stopped"
    elif fault == "stale":
        legs[1]["port"] = 45679
    elif fault == "identity":
        proof["jobId"] = 7
    else:
        proof = None
    with pytest.raises(RuntimeError, match="Incomplete download"):
        rust_images._verify_local_transfer(proof, grants)


@pytest.mark.parametrize("fault", [
    None, "missing", "stale", "old_port", "repeated", "listener", "udp", "mixed", "rest", "restart", "competing",
    "ifindex", "different_host", "isolation", "dns_flags", "malformed", "high_id",
])
def test_local_gluetun_reader_requires_a_continuous_chain_of_witnesses(fault):
    addresses = ["10.77.0.240", "10.77.0.240", "10.77.0.241", "10.77.0.242"]
    ports = [45678, 45679, 45680, 45680]
    assignments = [
        dict(ed2kHighId=True, kadConnected=True, address=host, port=port,
             matchedPort=["ed2kLogin", "helloAnswer", "inboundPong", "kadExchange"])
        for host, port in zip(addresses, ports, strict=True)
    ]
    resets = [
        dict(beforeIpv4=addresses[i], afterIpv4=addresses[i + 1], beforeIfindex=i + 4, afterIfindex=i + 5,
             ipv4Changed=True, kadExchange=True, ed2kHighId=True, sameDaemon=True, authenticatedRestContinuous=True,
             offTunnelPeerDnsPackets=0, tcpNatPmp=False, udpNatPmp=False)
        for i in (1, 2)
    ]
    if fault is None:
        rust_images._verify_local_assignments(assignments, resets)
        return
    if fault == "missing":
        assignments.pop()
    elif fault == "mixed":
        resets[1]["beforeIfindex"] = 22
    elif fault == "ifindex":
        resets[0].pop("beforeIfindex")
    elif fault == "stale":
        assignments[2]["address"] = assignments[0]["address"]
    elif fault == "old_port":
        assignments[1]["port"] = assignments[0]["port"]
    elif fault == "repeated":
        assignments[3]["port"] += 1
    elif fault == "listener":
        assignments[2]["port"] = True
    elif fault == "udp":
        assignments[1]["matchedPort"].remove("inboundPong")
    elif fault == "malformed":
        assignments[1]["matchedPort"].append({})
    elif fault == "high_id":
        assignments[3]["ed2kHighId"] = 1
    else:
        key, value = {
            "restart": ("sameDaemon", False), "rest": ("authenticatedRestContinuous", False),
            "competing": ("udpNatPmp", True), "different_host": ("afterIpv4", "10.77.0.250"),
            "isolation": ("offTunnelPeerDnsPackets", 1), "dns_flags": ("offTunnelPeerDnsPackets", False),
        }[fault]
        resets[0][key] = value
    with pytest.raises(RuntimeError):
        rust_images._verify_local_assignments(assignments, resets)


@pytest.fixture
def image_inputs(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assets = tmp_path / "assets"
    assets.mkdir()
    name = "emulebb-rust-v0.1.0-beta.2-linux-amd64.deb"
    (assets / name).write_bytes(b"payload")
    (assets / "package.spdx.json").write_bytes(b"{}")
    manifest = {"schema": "emulebb.rust.package/2", "sourceDirty": False, "version": "0.1.0-beta.2",
                "origin": "local-development", "workflow": None,
                "asset": name, "sha256": hashlib.sha256(b"payload").hexdigest(),
                "sbom": "package.spdx.json", "sbomSha256": hashlib.sha256(b"{}").hexdigest(),
                "source": {"emulebbRust": {"commit": "a" * 40}}}
    path = assets / (name + ".manifest.json")
    path.write_text(json.dumps(manifest))
    monkeypatch.setattr(rust_images, "git_output", lambda repo, *args: "" if args[0] == "status" else "a" * 40)
    return assets, path, manifest


@pytest.mark.parametrize("mutation", ["payload", "revision", "dirty", "sbom", "sbom-path", "old-schema", "missing-clean", "version"])
def test_image_rejects_changed_bytes_or_provenance(image_inputs, tmp_path, mutation):
    assets, path, manifest = image_inputs
    assert rust_images.verified_packages(tmp_path, assets, "0.1.0-beta.2", ("amd64",))
    if mutation == "payload":
        (assets / manifest["asset"]).write_bytes(b"changed payload")
    elif mutation == "revision":
        manifest["source"]["emulebbRust"]["commit"] = "b" * 40
    elif mutation == "dirty":
        manifest["sourceDirty"] = True
    elif mutation == "sbom":
        (assets / manifest["sbom"]).write_bytes(b"changed inventory")
    elif mutation == "old-schema":
        manifest["schema"] = "emulebb.rust.package/1"
    elif mutation == "missing-clean":
        del manifest["sourceDirty"]
    elif mutation == "version":
        manifest["version"] = "0.1.0-beta.1"
    else:
        manifest["sbom"] = "../outside.spdx.json"
    path.write_text(json.dumps(manifest))
    with pytest.raises(RuntimeError):
        rust_images.verified_packages(tmp_path, assets, "0.1.0-beta.2", ("amd64",))


def test_image_rejects_dirty_checkout_and_missing_architecture(image_inputs, tmp_path, monkeypatch):
    assets, _, _ = image_inputs
    with pytest.raises(RuntimeError, match="missing"):
        rust_images.verified_packages(tmp_path, assets, "0.1.0-beta.2", ("amd64", "arm64"))
    monkeypatch.setattr(rust_images, "git_output", lambda *args: " M source.rs")
    with pytest.raises(RuntimeError, match="clean current"):
        rust_images.verified_packages(tmp_path, assets, "0.1.0-beta.2", ("amd64",))


@pytest.mark.parametrize("architecture,target", [("amd64", "x86_64"), ("arm64", "aarch64")])
def test_alpine_requires_matching_musl_package_provenance(image_inputs, tmp_path, architecture, target):
    assets, old_path, manifest = image_inputs
    name = rust_images.image_package_name("0.1.0-beta.2", architecture, "alpine")
    (assets / manifest["asset"]).rename(assets / name)
    old_path.unlink()
    manifest.update(asset=name, libc="musl", target=f"{target}-unknown-linux-musl")
    path = assets / (name + ".manifest.json")
    path.write_text(json.dumps(manifest))
    assert rust_images.verified_packages(tmp_path, assets, "0.1.0-beta.2", (architecture,), "alpine")
    for field, value in (("libc", "gnu"), ("target", "x86_64-unknown-linux-gnu")):
        invalid = {**manifest, field: value}
        path.write_text(json.dumps(invalid))
        with pytest.raises(RuntimeError, match="matching static musl target"):
            rust_images.verified_packages(tmp_path, assets, "0.1.0-beta.2", (architecture,), "alpine")
    with pytest.raises(RuntimeError, match="missing"):
        rust_images.verified_packages(tmp_path, assets, "0.1.0-beta.2", (architecture,), "debian")


@pytest.fixture
def hosted_image_inputs(image_inputs, monkeypatch):
    assets, path, manifest = image_inputs
    context = {"repository": "emulebb/emulebb-rust", "runId": "123", "runAttempt": "3", "workflowSha": "b" * 40}
    for name, value in {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": context["repository"],
                        "GITHUB_RUN_ID": context["runId"], "GITHUB_RUN_ATTEMPT": context["runAttempt"],
                        "GITHUB_WORKFLOW_SHA": context["workflowSha"]}.items():
        monkeypatch.setenv(name, value)
    manifest.update(origin="github-actions", workflow={**context, "runAttempt": "2"})
    manifest["source"]["emulebbBuild"] = {"commit": PACKAGE_BUILDER_SHA}
    path.write_text(json.dumps(manifest))
    return assets, path, manifest, context


def test_hosted_image_accepts_an_earlier_attempt_from_the_same_exact_run(hosted_image_inputs, tmp_path):
    assets, path, manifest, _ = hosted_image_inputs
    result = rust_images.verified_packages(tmp_path, assets, "0.1.0-beta.2", ("amd64",),
                                           package_builder_sha=PACKAGE_BUILDER_SHA)
    assert result[0]["source"]["emulebbBuild"]["commit"] == PACKAGE_BUILDER_SHA
    assert result[0]["workflow"]["runAttempt"] == "2"
    assert result[0]["manifestSha256"] == hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("pin, message", [(None, "explicit full package Builder"), ("main", "explicit full package Builder"),
                                          ("a" * 40, "pinned current package builder")])
def test_hosted_images_require_the_native_package_builder_pin(hosted_image_inputs, tmp_path, pin, message):
    assets, _, _, _ = hosted_image_inputs
    with pytest.raises(RuntimeError, match=message):
        rust_images.verified_packages(tmp_path, assets, "0.1.0-beta.2", ("amd64",), package_builder_sha=pin)


@pytest.mark.parametrize("fault", ["local-origin", "wrong-repo", "wrong-run", "wrong-workflow", "future-attempt",
                                  "invalid-attempt", "missing-workflow", "old-builder"])
def test_hosted_image_rejects_foreign_or_stale_production(hosted_image_inputs, tmp_path, fault):
    assets, path, manifest, _ = hosted_image_inputs
    if fault == "local-origin":
        manifest["origin"] = "local-development"
    elif fault == "old-builder":
        manifest["source"]["emulebbBuild"]["commit"] = "c" * 40
    elif fault == "missing-workflow":
        del manifest["workflow"]
    else:
        key, value = {"wrong-repo": ("repository", "example/other"), "wrong-run": ("runId", "124"),
                      "wrong-workflow": ("workflowSha", "c" * 40), "future-attempt": ("runAttempt", "4"),
                      "invalid-attempt": ("runAttempt", True)}[fault]
        manifest["workflow"][key] = value
    path.write_text(json.dumps(manifest))
    with pytest.raises(RuntimeError, match="Artifact must originate|pinned current package builder"):
        rust_images.verified_packages(tmp_path, assets, "0.1.0-beta.2", ("amd64",),
                                     package_builder_sha=PACKAGE_BUILDER_SHA)


def test_hosted_oci_digest_uses_only_the_clean_workflow_pinned_control_code(hosted_image_inputs, tmp_path, monkeypatch):
    _, _, _, context = hosted_image_inputs
    candidate = tmp_path / "candidate"
    control = tmp_path / "control"
    for root in (candidate, control):
        (root / "tools").mkdir(parents=True)
    (candidate / "tools/release_publish.py").write_text('raise AssertionError("candidate code must not execute")\n')
    (control / "tools/release_publish.py").write_text('def oci_archive_digest(path):\n    return "sha256:" + "c" * 64\n')
    monkeypatch.setattr(rust_images, "git_output", lambda repo, *args:
                        "" if args[0] == "status" else context["workflowSha"] if repo == control else "a" * 40)
    assert rust_images.archive_digest(candidate, tmp_path / "image", control_rust_root=control) == "sha256:" + "c" * 64
    with pytest.raises(RuntimeError, match="workflow SHA"):
        rust_images.archive_digest(candidate, tmp_path / "image", control_rust_root=candidate)
    with pytest.raises(RuntimeError, match="workflow SHA"):
        rust_images.archive_digest(candidate, tmp_path / "image")


@pytest.mark.parametrize("fault", ["build-failed", "builder-moved"])
@pytest.mark.parametrize("variant,mirrors", [("debian", False), ("alpine", True)])
def test_failed_image_build_invalidates_old_sidecars_and_removes_only_its_worker(tmp_path, monkeypatch, fault, variant, mirrors):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    rust = tmp_path / "rust"
    (rust / "packaging/docker").mkdir(parents=True)
    (rust / "packaging/docker/Dockerfile").write_text("FROM scratch\n")
    (rust / "packaging/docker/Dockerfile.alpine").write_text(
        "ARG ALPINE_UNPACK_IMAGE=synthetic\nFROM ${ALPINE_UNPACK_IMAGE} AS unpack\n")
    output = tmp_path / "output"
    assets = output / "assets"
    assets.mkdir(parents=True)
    previous_context = output / "packages/build" / f"emulebb-rust-image-{variant}"
    previous_context.mkdir(parents=True)
    (previous_context / "old").write_bytes(b"other staging")
    archive = output / f"artifacts/emulebb-rust-v0.1.0-beta.2-{variant}-multiarch.oci.tar"
    archive.parent.mkdir()
    previous = (archive, archive.with_name(archive.name + ".manifest.json"), archive.with_suffix(".digest"))
    for path in previous:
        path.write_text("stale successful candidate")
    calls = []
    revision = "a" * 40
    class Docker:
        prefix = ["wsl.exe", "-d", "Ubuntu", "--"]
        def __init__(self, *args):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def path(self, value):
            assert not value.is_file(), "The WSL directory mapper requires a parent directory"
            return str(value)
        def run(self, *arguments, **kwargs):
            calls.append(list(arguments))
    def build(command, stream, *, observe):
        nonlocal revision
        calls.append(command)
        stream.write("retained build diagnostics\n")
        observe("#2 DONE 3000.0s\n")
        if fault == "build-failed":
            raise subprocess.CalledProcessError(1, command)
        archive.write_bytes(b"new archive")
        revision = "b" * 40
    def run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)
    monkeypatch.setattr(rust_images, "LinuxDocker", Docker)
    monkeypatch.setattr(rust_images, "verified_packages", lambda *args, **kwargs: [])
    monkeypatch.setattr(rust_images, "git_output", lambda repo, *args: "" if args[0] == "status" else revision)
    monkeypatch.setattr(rust_images, "run_logged_progress", build)
    monkeypatch.setattr(rust_images.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="diagnostics"):
        rust_images.build_image(rust_root=rust, output_root=output, assets_dir=assets,
                                version="0.1.0-beta.2", image="local/test:beta", variant=variant,
                                use_ci_image_mirrors=mirrors)
    assert (previous_context / "old").read_bytes() == b"other staging"
    assert list(previous_context.parent.iterdir()) == [previous_context]
    context = Path(next(command for command in calls if "build" in command)[-1])
    assert context.parent.parent == output / "tmp"
    assert not context.parent.exists()
    name = calls[0][calls[0].index("--name") + 1]
    assert name.startswith("emulebb-image-")
    assert f"image={rust_images.BUILDKIT_IMAGE}" in calls[0]
    config = Path(calls[0][calls[0].index("--buildkitd-config") + 1])
    import tomllib
    assert tomllib.loads(config.read_text())["registry"]["ghcr.io"]["mirrors"] == ["lscr.io"]
    assert calls[-1][-3:] == ["rm", "--force", name]
    report_path = next((output / "reports/rust-image-build").glob("*/inputs.json"))
    assert json.loads(report_path.read_text())["status"] == "failed"
    assert report_path.with_name("build.log").read_text() == "retained build diagnostics\n"
    assert not any(path.exists() for path in previous[1:])
    build = next(command for command in calls if "--output" in command)
    assert "--no-cache" in build and "--cache-from" not in build
    if mirrors:
        from emule_workspace.ci_image_sources import UPSTREAM_ALPINE, select_image
        selected = select_image("alpine-runtime", UPSTREAM_ALPINE, True)
        assert "ALPINE_UNPACK_IMAGE=" + selected in build
        assert json.loads(report_path.read_text())["unpackBase"] == selected


def test_profile_check_rejects_mixed_architectures_before_opening_docker(tmp_path, monkeypatch):
    archive = tmp_path / "image.oci.tar"
    archive.write_bytes(b"test")
    manifest = {"schema": "emulebb.rust.image/2", "image": "local/fixture", "variant": "debian",
                "architectures": ["amd64", "arm64"], "version": "1.0.0", "sourceSha": "a" * 40,
                "archiveSha256": hashlib.sha256(b"test").hexdigest()}
    archive.with_name(archive.name + ".manifest.json").write_text(json.dumps(manifest))
    layout = SimpleNamespace(output_root=tmp_path, emulebb_rust_repo_root=tmp_path, tests_repo_root=tmp_path)
    monkeypatch.setattr(rust_images, "git_output", lambda repo, *args: "" if args[0] == "status" else "a" * 40)
    monkeypatch.setattr(rust_images, "LinuxDocker", lambda *args, **kw: pytest.fail("unexpected Docker invocation"))
    with pytest.raises(RuntimeError, match="one native"):
        rust_images.smoke_image(layout, archive=archive, image=manifest["image"], architectures=("amd64", "arm64"),
                                verify_profile_ownership=True)


@pytest.mark.parametrize(("expected_channel", "strict_shutdown", "verify_retry", "verify_profile", "fault"), [
    *[(None, False, False, False, fault) for fault in (None, "smoke-failed", "invalid-schema", "wrong-version", "root-daemon",
                                        "missing-temp-owner", "wrong-network-fixture", "missing-trust",
                                        "wrong-elf", "newer-glibc")],
    *[("stable", False, False, False, fault) for fault in (None, "missing-channel", "wrong-channel", "wrong-source")],
    *[(None, True, False, False, fault) for fault in (None, "missing-teardown", "missing-signal", "bad-exit")],
    (None, True, True, False, None),
    *[(None, False, True, False, fault) for fault in (
        None, "missing-retry", {"supervisor": "docker"}, {"cause": "other"},
        {"rejectionsBeforeCorrection": 1, "failedRetriesBeforeCorrection": 0},
        {"rejectionsBeforeCorrection": 2.0}, {"failedRetriesBeforeCorrection": True},
        {"failedRetriesBeforeCorrection": 2}, {"dockerRestarts": False}, {"dockerRestarts": 1},
        {"sameContainer": False}, {"oneAuthenticatedDaemonAfterCorrection": 1},
    )],
    *[pytest.param("stable", True, False, True, fault, id=f"profile-owner-{name}") for name, fault in (
        ("present", None), ("missing", "missing-selection"), ("different", {"observedRoot": "/tmp"}),
        ("missing-db", {"databaseOpen": False}), ("no-lock", {"leaseOpen": 1}),
        ("contender", {"profileBusy": False}), ("duplicate", {"outsideProfileFiles": True}),
        ("bad-type", {"outsideProfileFiles": 0}), ("absent-template", "missing-template"),
        ("altered-template", {"packagedTemplateSha256": "c" * 64}),
        ("bad-template-digest", {"packagedTemplateSha256": False}),
    )],
])
def test_fresh_wsl_smoke_requires_current_release_proof_and_removes_only_labeled_workloads(
        tmp_path, monkeypatch, fault, image_runtime_fields, expected_channel, strict_shutdown, verify_retry, verify_profile):
    output = tmp_path / "output"
    output.mkdir()
    archive = output / "image.oci.tar"
    archive.write_bytes(b"archive")
    version = "1.0.0" if expected_channel else "0.1.0-beta.2"
    image = f"local/test:{version}"
    architectures = ("amd64", "arm64") if verify_retry else ("arm64",) if verify_profile else ("amd64",)
    manifest = {"schema": "emulebb.rust.image/2", "image": image, "variant": "debian", "sourceSha": "a" * 40, "version": version,
                "architectures": architectures, "archiveSha256": hashlib.sha256(b"archive").hexdigest()}
    archive.with_name(archive.name + ".manifest.json").write_text(json.dumps(manifest))
    layout = SimpleNamespace(output_root=output, emulebb_rust_repo_root=tmp_path / "rust", tests_repo_root=tmp_path / "harness")
    template = b"# package bootstrap\n"
    if verify_profile:
        layout.emulebb_rust_repo_root.mkdir()
        (layout.emulebb_rust_repo_root / "emulebb-rust-settings.example.toml").write_bytes(template)
    calls = []
    class Docker:
        prefix = ["wsl.exe", "-d", "Ubuntu", "--"]
        def __init__(self, *args):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def path(self, value):
            return str(value)
        def run(self, *arguments, **kwargs):
            calls.append(list(arguments))
            return SimpleNamespace(stdout="a" * 12 + "\n" if arguments[0] == "ps" else
                                   "b" * 12 + "\n" if arguments[:2] == ("network", "ls") else "")
    def run(command, **kwargs):
        calls.append(command)
        assert "timeout" not in kwargs
        assert ("--require-daemon-shutdown-completion" in command) == strict_shutdown
        assert command.count("--verify-startup-retry") == int(verify_retry)
        assert command.count("--verify-profile-ownership") == int(verify_profile)
        identity_flags = ("--release-version", "--expected-channel", "--expected-source-sha")
        if expected_channel:
            assert tuple(command[command.index(flag) + 1] for flag in identity_flags) == (
                manifest["version"], expected_channel, manifest["sourceSha"],
            )
        else:
            assert not any(flag in command for flag in identity_flags)
        kwargs["stdout"].write("retained runtime diagnostics\n")
        if fault == "smoke-failed":
            raise subprocess.CalledProcessError(1, command)
        result = {"schema": "emulebb.rust.image-smoke/5", "status": "passed", "image": image, "archiveSha256": manifest["archiveSha256"],
                  "platforms": [{"platform": "linux/amd64", **image_runtime_fields("debian", "amd64"),
                                 "appVersion": manifest["version"], "appBuild": "release",
                                 "appPlatform": "x64", "authenticatedStatus": 200, "unauthenticatedStatus": 401,
                                 "firstRunProfile": True, "webui": True, "uid": 1234, "gid": 1235,
                                 "configOwner": "1234:1235", "incomingOwner": "1234:1235", "tempOwner": "1234:1235",
                                 "networkFixture": "saved-eth0-interface-before-s6", "publishedPorts": 0,
                                 "restAuthentication": True, "networkIsolation": "internal-bridge", "dns": "loopback-only",
                                 "imageManifestDigest": "sha256:" + "b" * 64, "imageConfigDigest": "sha256:" + "c" * 64,
                                 "daemonUid": 1234, "daemonGid": 1235, "gracefulShutdown": True}]}
        if strict_shutdown:
            result["platforms"][0]["daemonShutdown"] = {
                "containerExit": 1 if fault == "bad-exit" else 0,
                "teardownStarted": True,
                "teardownCompleted": fault != "missing-teardown",
                "sigtermObserved": fault != "missing-signal",
            }
        if expected_channel:
            runtime, = result["platforms"]
            runtime.update(appChannel=expected_channel, appSourceRevision=manifest["sourceSha"])
            if fault == "missing-channel":
                runtime.pop("appChannel")
            elif fault == "wrong-channel":
                runtime["appChannel"] = "nightly"
            elif fault == "wrong-source":
                runtime["appSourceRevision"] = "b" * 40
        if fault == "invalid-schema":
            result["schema"] = "invalid"
        elif fault == "wrong-version":
            result["platforms"][0]["appVersion"] = "0.1.0-beta.1"
        elif fault == "root-daemon":
            result["platforms"][0]["daemonUid"] = 0
        elif fault == "missing-temp-owner":
            del result["platforms"][0]["tempOwner"]
        elif fault == "wrong-network-fixture":
            result["platforms"][0]["networkFixture"] = "unproven"
        elif fault == "missing-trust":
            result["platforms"][0]["debianRuntime"]["caCertificates"] = 0
        elif fault in ("wrong-elf", "newer-glibc"):
            daemon = result["platforms"][0]["debianRuntime"]["binaries"]["emulebb-rust"]
            daemon.update({"elfMachine": "AArch64"} if fault == "wrong-elf" else {"minimumGlibc": "2.42"})
        if verify_retry or verify_profile:
            amd64, = result["platforms"]
            arm64 = {**amd64, **image_runtime_fields("debian", "arm64"), "platform": "linux/arm64", "appPlatform": "arm64"}
            if verify_retry:
                result["platforms"].append(arm64)
            elif verify_profile:
                result["platforms"] = [arm64]
                if fault != "missing-selection":
                    arm64["profileSelection"] = {
                        "observedRoot": "/config/emulebb-rust", "databaseOpen": True, "leaseOpen": True,
                        "profileBusy": True, "outsideProfileFiles": False,
                        "packagedTemplateSha256": hashlib.sha256(template).hexdigest(),
                    }
                    if fault == "missing-template":
                        del arm64["profileSelection"]["packagedTemplateSha256"]
                    else:
                        arm64["profileSelection"].update(fault or {})
        if verify_retry:
            amd64["startupRetry"] = {
                "supervisor": "s6", "cause": "invalid-settings", "rejectionsBeforeCorrection": 3,
                "failedRetriesBeforeCorrection": 2, "dockerRestarts": 0,
                "sameContainer": True, "oneAuthenticatedDaemonAfterCorrection": True,
            }
            if fault != "missing-retry":
                arm64["startupRetry"] = {**amd64["startupRetry"], "rejectionsBeforeCorrection": 2,
                                         "failedRetriesBeforeCorrection": 1, **(fault or {})}
        Path(command[command.index("--report-path") + 1]).write_text(json.dumps(result))
        return subprocess.CompletedProcess(command, 0)
    monkeypatch.setattr(rust_images, "git_output", lambda repo, *args: "" if args[0] == "status" else "a" * 40)
    monkeypatch.setattr(rust_images, "LinuxDocker", Docker)
    monkeypatch.setattr(rust_images.subprocess, "run", run)
    if fault is None:
        rust_images.smoke_image(layout, archive=archive, image=image, architectures=architectures,
                                verify_startup_retry=verify_retry, verify_profile_ownership=verify_profile,
                                expected_channel=expected_channel, require_daemon_shutdown_completion=strict_shutdown)
    else:
        with pytest.raises(RuntimeError, match="Image smoke failed"):
            rust_images.smoke_image(layout, archive=archive, image=image, architectures=architectures,
                                    verify_startup_retry=verify_retry, verify_profile_ownership=verify_profile,
                                    expected_channel=expected_channel, require_daemon_shutdown_completion=strict_shutdown)
    owner = calls[0][calls[0].index("--run-id") + 1]
    assert f"label=io.emulebb.ci.image-smoke-owner={owner}" in calls[1]
    assert ["rm", "--force", "a" * 12] in calls
    assert calls[-1] == ["network", "rm", "b" * 12]
    report = next((output / "reports/rust-image-smoke").glob("*/inputs.json"))
    assert json.loads(report.read_text())["status"] == ("failed" if fault else "passed")
    assert json.loads(report.read_text())["verifyStartupRetry"] is verify_retry
    assert json.loads(report.read_text())["verifyProfileOwnership"] is verify_profile
    if fault and verify_profile:
        assert "profile ownership evidence for linux/arm64" in json.loads(report.read_text())["error"]
    if fault and verify_retry:
        assert "startup retry evidence for linux/arm64" in json.loads(report.read_text())["error"]
    assert report.with_name("smoke.log").read_text() == "retained runtime diagnostics\n"


def test_local_deb_collection_requires_complete_current_source_inputs(image_inputs, tmp_path):
    assets, _, _ = image_inputs
    version = "0.1.0-beta.2"
    source = tmp_path / "packages/rust-linux" / version / "gnu-amd64"
    source.parent.mkdir(parents=True)
    assets.rename(source)
    layout = SimpleNamespace(output_root=tmp_path, emulebb_rust_repo_root=tmp_path / "rust")
    destination = rust_images.collect_linux_packages(layout, version=version, architectures=("amd64",))
    assert (destination / f"emulebb-rust-v{version}-linux-amd64.deb").read_bytes() == b"payload"
    assert rust_images.verified_packages(layout.emulebb_rust_repo_root, destination, version, ("amd64",))
    with pytest.raises(RuntimeError, match="missing"):
        rust_images.collect_linux_packages(layout, version=version, architectures=("amd64", "arm64"))
