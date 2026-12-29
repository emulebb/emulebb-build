import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from emule_workspace import local_release_prepared_linux as local
from emule_workspace import prepared_native_ci as prepared
from emule_workspace.release import _sha256, _write_sha256sums


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    workspace, output = tmp_path / "workspace", tmp_path / "output"
    roots = {name: workspace / "repos" / name for name in local.PACKAGE_MATERIALS}
    revisions = {name: character * 40 for name, character in zip(roots, "abcde", strict=True)}
    for root in roots.values():
        (root / ".git").mkdir(parents=True)
    output.mkdir()
    monkeypatch.setattr(local, "resolve_required_workspace_roots", lambda: (workspace, output))
    monkeypatch.setattr(prepared, "snapshot", lambda selected: dict(revisions) if selected == roots else pytest.fail("wrong roots"))
    image = prepared.PREPARED + "@sha256:" + "1" * 64
    pins = {pin: revisions[name] for name, pin in local.SOURCE_PINS.items()}
    pins["EMULEBB_LINUX_PREPARED_IMAGE"] = image
    rust = roots["rust"]
    workflow = rust / ".github/workflows/release.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(yaml.safe_dump({"env": pins}), encoding="utf-8")
    (rust / "Cargo.toml").write_text('[workspace.package]\nversion="0.1.0-beta.2"\n', encoding="utf-8")
    (rust / "rust-toolchain.toml").write_text('[toolchain]\nchannel="1.101.0"\n', encoding="utf-8")
    contract = roots["tooling"] / local.OPENAPI
    contract.parent.mkdir(parents=True)
    contract.write_bytes(b"openapi: 3.1.0\n")
    (rust / "tools").mkdir()
    (rust / "tools/ci-toolchain.json").write_text(json.dumps({"node": "26.15.0", "npm": "12.2.3", "python": "3.15.3",
        "openapi_sha256": _sha256(contract)}), encoding="utf-8")
    recipe = roots["build"] / prepared.RECIPE
    recipe.parent.mkdir(parents=True)
    recipe.write_text("FROM scratch\n", encoding="utf-8")
    recipe.with_name("toolchain.json").write_text(json.dumps({"node": {"version": "26.15.0"},
        "npm": {"version": "12.2.3"}}), encoding="utf-8")
    return output, roots, revisions, contract, image


@pytest.mark.parametrize("local_image", [False, True])
def test_local_prepared_linux_checks_and_packages_only_the_exact_native_image(inputs, monkeypatch, local_image):
    from emule_workspace import local_prepared_image

    output, roots, revisions, contract, image = inputs
    version = f"0.1.0-beta.2.nightly.20000101.g{revisions['rust']}"
    descriptor = {"digest": "sha256:" + "3" * 64, "size": 1234,
                  "mediaType": "application/vnd.oci.image.manifest.v1+json", "platform": {"os": "linux", "architecture": "amd64"}}
    execution = descriptor["digest"] if local_image else prepared.PREPARED + "@" + descriptor["digest"]
    local_proof = {"path": "reports/local-prepared-image/owned/image.json", "sha256": "f" * 64,
                   "architecture": "amd64", "sourceSha": revisions["build"],
                   "image": {"executionId": descriptor["digest"], "manifestDigest": descriptor["digest"]}}
    config_digest = "sha256:" + "2" * 64
    manifest = {"mediaType": descriptor["mediaType"], "config": {"digest": config_digest,
                "mediaType": "application/vnd.oci.image.config.v1+json", "size": 500}}
    labels = {"org.opencontainers.image.source": "https://github.com/emulebb/emulebb-build",
              "org.opencontainers.image.revision": revisions["build"],
              "io.emulebb.ci.recipe-sha256": _sha256(roots["build"] / prepared.RECIPE)}
    layers = ["sha256:" + "5" * 64]
    config = {"architecture": "amd64", "os": "linux", "config": {"Labels": labels}, "rootfs": {"type": "layers", "diff_ids": layers}}
    inspected = {"Architecture": "amd64", "Os": "linux", "Id": config_digest,
                 "RepoDigests": [execution], "Config": {"Labels": labels}, "RootFS": {"Type": "layers", "Layers": layers}}
    calls = []

    class Docker:
        prefix = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def path(self, path):
            return path.as_posix()

        def run(self, *arguments, **options):
            calls.append(arguments[0])
            if arguments[0] == "version":
                return SimpleNamespace(stdout="amd64\n")
            assert arguments[arguments.index("--platform") + 1] == "linux/amd64" and execution in arguments
            assert options["timeout"] == (None if arguments[0] == "pull" else 30)
            return SimpleNamespace(stdout=json.dumps(inspected))

    def attest(reference, sha, *, timeout):
        assert reference == image and sha == revisions["build"]
        calls.append("attest")
        return {"cryptographicallyVerified": True, "sourceSha": sha}

    def graph(reference, architecture, *, deadline):
        assert (reference, architecture) == (image, "amd64")
        calls.append("graph")
        return descriptor, manifest, config

    def verify_local(docker, managed_output, path, *, source_sha, architecture, builder_repo):
        assert (managed_output, path) == (output, output / local_proof["path"])
        assert (source_sha, architecture) == (revisions["build"], "amd64")
        assert builder_repo == roots["build"]
        calls.append("local-image")
        return local_proof

    def run_container(docker, arguments, log, *, timeout, capture=False, observe=None):
        assert arguments[arguments.index("--user") + 1] == "1000:1000"
        assert "--read-only" in arguments and execution in arguments
        if capture:
            assert timeout == 180 and observe is None
            calls.append("probe")
            assert "emule_workspace.ci_linux_image_probe" in arguments and "none" in arguments
            return json.dumps({"status": "passed", "architecture": "amd64", "uid": 1000})
        calls.append("package")
        assert timeout is None and observe is prepared._package_progress
        driver = "local_release_prepared_linux_driver.py"
        assert arguments[-5:] == ["python3", "-B", "/controls/" + driver, version, "x64"]
        assert f"EMULEBB_RELEASE_VERSION={version}" in arguments and "EMULEBB_RELEASE_CHANNEL=nightly" in arguments
        assert f"EMULEBB_SOURCE_REVISION={revisions['rust']}" in arguments
        assert not any(item.startswith(("GITHUB_", "GH_TOKEN=")) for item in arguments)
        controls = log.parent / "controls"
        assert f"type=bind,source={controls.as_posix()},target=/controls,readonly" in arguments
        assert (controls / driver).read_bytes() == Path(local.__file__).with_name(driver).read_bytes()
        assert "GIT_CONFIG_GLOBAL=/controls/gitconfig" in arguments
        gitconfig = (controls / "gitconfig").read_text(encoding="utf-8")
        for name, root in roots.items():
            assert f"type=bind,source={root.as_posix()},target=/sources/{name},readonly" in arguments
            assert f"\tdirectory = /sources/{name}\n" in gitconfig
        release = log.parent / "output" / "release" / f"rust-v{version}"
        assert f"type=bind,source={(log.parent / 'output').as_posix()},target=/output" in arguments
        release.mkdir(parents=True)
        assets = local.package_layout(version)["linux-x64"]
        for asset in assets:
            payload = release / asset
            payload.write_bytes(asset.encode())
            sbom = release / local.package_sbom(asset)
            sbom.write_text('{"spdxVersion":"SPDX-2.3"}', encoding="utf-8")
            payload.with_name(asset + ".manifest.json").write_text(json.dumps({
                "origin": "local-development", "workflow": None, "platform": "linux-x86_64", "schema": "emulebb.rust.package/2",
                "package": "emulebb-rust", "version": version, "sourceDirty": False, "asset": asset, "sha256": _sha256(payload),
                "sbom": sbom.name, "sbomSha256": _sha256(sbom), "source": {local.PACKAGE_MATERIALS[name]: {"commit": sha}
                                                                              for name, sha in revisions.items()},
            }), encoding="utf-8")
        _write_sha256sums(release / "SHA256SUMS", tuple(release / name for name in (
            *assets, *(asset + ".manifest.json" for asset in assets), *(local.package_sbom(asset) for asset in assets),
        )))
        return ""

    monkeypatch.setattr(local, "LinuxDocker", Docker)
    monkeypatch.setattr(local, "run_owned_container", run_container)
    monkeypatch.setattr(local, "_builder_user", lambda _: "1000:1000")
    monkeypatch.setattr(local.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(prepared, "verify_attestation", attest)
    monkeypatch.setattr(prepared, "native_image_graph", graph)
    monkeypatch.setattr(local_prepared_image, "verify_local_prepared_image", verify_local)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GH_TOKEN", "unforwarded-test-value")
    release = local.package_local_prepared_linux(output, roots, rust_sha=revisions["rust"], builder_sha=revisions["build"],
                                                image=image, version=version,
                                                local_image_proof=local_proof if local_image else None)
    expected = (["version", "local-image", "probe", "package", "local-image"] if local_image else
                ["version", "attest", "graph", "pull", "image", "probe", "package"])
    assert calls == expected
    receipt = json.loads((release.parents[2] / "execution.json").read_bytes())
    assert (receipt["origin"], receipt["workflow"], receipt["publicationEligible"]) == ("local-development", None, False)
    assert receipt["openapiSha256"] == _sha256(contract) and len(receipt["artifacts"]) == 7
    assert all(_sha256(release / item["name"]) == item["sha256"] for item in receipt["artifacts"])
    selection = {"pins": {pin: revisions[name] for name, pin in local.SOURCE_PINS.items()},
                 "preparedImage": image, "preparedImageAttestation": receipt.get("producerAttestation"),
                 "openapiSha256": _sha256(contract)}
    if local_image:
        assert receipt["localImageProof"] == local_proof and "producerAttestation" not in receipt
        selection["localPreparedImage"] = local_proof
        read_calls = []

        def read_image(managed_output, path, *, source_sha, architecture, builder_repo):
            read_calls.append((managed_output, path, source_sha, architecture, builder_repo))
            return local_proof

        monkeypatch.setattr(local_prepared_image, "read_local_prepared_image", read_image)
        linked = local.verify_local_image_packages(output, release, version=version, rust_sha=revisions["rust"],
                                                   inputs=selection, architecture="amd64", builder_repo=roots["build"])
        assert read_calls == [(output, output / local_proof["path"], revisions["build"], "amd64", roots["build"])]
        assert linked["imageProof"] == local_proof and linked["executionSha256"] == _sha256(output / linked["execution"])
        with pytest.raises(RuntimeError, match="Retained package execution does not match"):
            local.verify_local_image_packages(output, release, version=version, rust_sha=revisions["rust"],
                                             inputs=selection, architecture="arm64", builder_repo=roots["build"])
    assert local.verify_retained_packages(output, release, version=version, rust_sha=revisions["rust"],
                                          inputs=selection) == release
    with pytest.raises(RuntimeError, match="Retained prepared Linux package does not match"):
        local.verify_retained_packages(output, release, version=version, rust_sha="9" * 40, inputs=selection)

    (release / local.package_layout(version)["linux-x64"][0]).write_bytes(b"changed")
    with pytest.raises(RuntimeError, match="release identity"):
        local._check_packages(release, version, "amd64", revisions)


def test_local_prepared_linux_rejects_changed_contract_before_docker(inputs, monkeypatch):
    output, roots, revisions, contract, image = inputs
    contract.write_bytes(b"different mounted contract")
    monkeypatch.setattr(local, "LinuxDocker", lambda: pytest.fail("changed contract must fail before Docker"))
    with pytest.raises(RuntimeError, match="OpenAPI bytes"):
        local.package_local_prepared_linux(output, roots, rust_sha=revisions["rust"], builder_sha=revisions["build"], image=image,
                                          version=f"0.1.0-beta.2.nightly.20000101.g{revisions['rust']}")
