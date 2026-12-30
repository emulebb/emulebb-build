"""Local prepared-container proof is native, source-bound and unpublished."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import local_prepared_image as local


@pytest.mark.parametrize(("prefix", "expected_timeout"), [
    ([], 30),
    (["wsl.exe", "-d", "Ubuntu", "--"], 120),
])
def test_server_read_allows_wsl_startup_without_replaying_commands(prefix, expected_timeout):
    calls = []

    def version(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(stdout="amd64\n")

    docker = SimpleNamespace(prefix=prefix, run=version)
    assert local.docker_server_field(docker) == "amd64"
    assert calls == [(("version", "--format", "{{.Server.Arch}}"), {"capture": True, "timeout": expected_timeout})]


@pytest.mark.parametrize("fault", [None, "wrong-cpu", "wrong-image", "failed-probe"])
def test_local_prepared_image_uses_the_real_recipe_and_exact_loaded_id(tmp_path, monkeypatch, fault):
    checkout = tmp_path / "builder"
    output = tmp_path / "output"
    checkout.mkdir()
    output.mkdir()
    source = "a" * 40
    recipe = "b" * 64
    manifest = "sha256:" + "d" * 64
    descriptor = {"digest": manifest, "mediaType": "application/vnd.oci.image.manifest.v1+json", "size": 2590,
                  "platform": {"architecture": "amd64", "os": "linux"}}
    bases = local.images.prepared_bases(use_mirrors=False)
    mirrors = local.images.prepared_bases()
    calls = []
    checked = []

    def check(path, revision, label):
        checked.append((path, revision))
        return path

    class Docker:
        prefix = []

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def path(self, path):
            return path.as_posix()

        def run(self, *args, **kwargs):
            calls.append(args)
            if args[0] == "version":
                result = {"Version": "29.10.2", "Arch": "arm64" if fault == "wrong-cpu" else "amd64", "Os": "linux"}
                return SimpleNamespace(stdout=json.dumps(result))
            if args[:2] == ("buildx", "version"):
                return SimpleNamespace(stdout="github.com/docker/buildx v0.39.1 1234")
            if args[:2] == ("buildx", "build"):
                assert kwargs.get("timeout") is None
                assert "--progress=plain" in args
                assert "--load" in args and not any("push" in flag for flag in args)
                for name, base in bases.items():
                    assert f"{name}={base}" in args
                    assert f"{name}={mirrors[name]}" not in args
                    assert base.rsplit("@", 1)[1] == mirrors[name].rsplit("@", 1)[1]
                assert args[args.index("--file") + 1] == (checkout / local.images.RECIPE).as_posix()
                metadata = Path(args[args.index("--metadata-file") + 1])
                metadata.write_text(json.dumps({"containerimage.descriptor": descriptor,
                                                "containerimage.digest": manifest}), encoding="utf-8")
            if args[:2] == ("image", "inspect"):
                labels = {"org.opencontainers.image.source": "https://github.com/emulebb/emulebb-build",
                          "org.opencontainers.image.revision": source, "io.emulebb.ci.recipe-sha256": recipe}
                return SimpleNamespace(stdout=json.dumps([{"Architecture": "amd64", "Os": "linux",
                    "Id": "sha256:" + "f" * 64 if fault == "wrong-image" else manifest,
                    "Descriptor": descriptor, "Config": {"Labels": labels}}]))

    def probe(docker, args, report, **kwargs):
        assert manifest in args and "none" in args and "never" in args
        tools = {"nonrootAppImagePackaging": "passed", "appimageExtraction": "no-fuse", "nonrootDebPackaging": "passed"}
        return json.dumps({"status": "failed" if fault == "failed-probe" else "passed", "architecture": "amd64",
                           "uid": 10000, "packagingTools": tools})

    monkeypatch.setattr(local, "LinuxDocker", Docker)
    monkeypatch.setattr(local, "_checked_checkout", check)
    monkeypatch.setattr(local, "run_owned_container", probe)
    monkeypatch.setattr(local.images, "ROOT", checkout)
    monkeypatch.setattr(local.images, "material_hashes", lambda: {local.images.RECIPE: recipe})
    monkeypatch.setattr(local.platform, "machine", lambda: "AMD64")

    if fault is not None:
        with pytest.raises(RuntimeError):
            local.build_local_prepared_image(output, checkout, source)
        assert not list(output.rglob("image.json"))
        if fault == "wrong-cpu":
            assert not (output / "reports/local-prepared-image").exists()
    else:
        path = local.build_local_prepared_image(output, checkout, source)
        receipt = json.loads(path.read_bytes())
        assert receipt["builderSha"] == source and receipt["image"]["executionId"] == manifest
        assert receipt["publicationEligible"] is False and receipt["workflow"] is None
        assert receipt["bases"] == bases
        assert checked == [(checkout, source), (checkout, source)]
        verified = local.verify_local_prepared_image(Docker(), output, path, source_sha=source, architecture="amd64")
        assert verified["image"] == receipt["image"] and verified["path"].endswith("/image.json")
        with pytest.raises(RuntimeError, match="Local prepared image receipt does not match"):
            local.verify_local_prepared_image(Docker(), output, path, source_sha=source, architecture="arm64")
        receipt["bases"] = mirrors
        path.write_text(json.dumps(receipt), encoding="utf-8")
        local.verify_local_prepared_image(Docker(), output, path, source_sha=source, architecture="amd64")
        receipt["bases"] = bases | {"RUST_IMAGE": mirrors["RUST_IMAGE"]}
        path.write_text(json.dumps(receipt), encoding="utf-8")
        with pytest.raises(RuntimeError, match="Local prepared image receipt does not match"):
            local.verify_local_prepared_image(Docker(), output, path, source_sha=source, architecture="amd64")
    if fault != "wrong-cpu":
        assert ("image", "inspect", "--platform", "linux/amd64", manifest) in calls or fault is not None
        assert any(call[:2] == ("buildx", "rm") for call in calls)
