"""Local prepared-container proof is native, source-bound and unpublished."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import local_prepared_image as local


@pytest.mark.parametrize("fault", [None, "wrong-cpu", "wrong-image", "failed-probe"])
def test_local_prepared_image_uses_the_real_recipe_and_exact_loaded_id(tmp_path, monkeypatch, fault):
    checkout = tmp_path / "builder"
    output = tmp_path / "output"
    checkout.mkdir()
    output.mkdir()
    source = "a" * 40
    recipe = "b" * 64
    config = "sha256:" + "c" * 64
    manifest = "sha256:" + "d" * 64
    bases = {"RUST_IMAGE": "rust@sha256:" + "e" * 64}
    calls = []
    checked = []

    def check(path, revision, label):
        checked.append((path, revision))
        return path

    class Docker:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def path(self, path):
            return path.as_posix()

        def run(self, *args, **kwargs):
            calls.append(args)
            if args[0] == "version":
                result = {"Version": "29.6.1", "Arch": "arm64" if fault == "wrong-cpu" else "amd64", "Os": "linux"}
                return SimpleNamespace(stdout=json.dumps(result))
            if args[:2] == ("buildx", "version"):
                return SimpleNamespace(stdout="github.com/docker/buildx v0.35.0 1234")
            if args[:2] == ("buildx", "build"):
                assert "--load" in args and not any("push" in flag for flag in args)
                assert "RUST_IMAGE=" + bases["RUST_IMAGE"] in args
                assert args[args.index("--file") + 1] == (checkout / local.images.RECIPE).as_posix()
                metadata = Path(args[args.index("--metadata-file") + 1])
                metadata.write_text(json.dumps({"containerimage.config.digest": config,
                                                "containerimage.digest": manifest}), encoding="utf-8")
            if args[:2] == ("image", "inspect"):
                labels = {"org.opencontainers.image.source": "https://github.com/emulebb/emulebb-build",
                          "org.opencontainers.image.revision": source, "io.emulebb.ci.recipe-sha256": recipe}
                return SimpleNamespace(stdout=json.dumps([{"Architecture": "amd64", "Os": "linux",
                    "Id": "sha256:" + "f" * 64 if fault == "wrong-image" else config, "Config": {"Labels": labels}}]))

    def probe(docker, args, report, **kwargs):
        assert config in args and "none" in args and "never" in args
        tools = {"nonrootAppImagePackaging": "passed", "appimageExtraction": "no-fuse", "nonrootDebPackaging": "passed"}
        return json.dumps({"status": "failed" if fault == "failed-probe" else "passed", "architecture": "amd64",
                           "uid": 10000, "packagingTools": tools})

    monkeypatch.setattr(local, "LinuxDocker", Docker)
    monkeypatch.setattr(local, "_checked_checkout", check)
    monkeypatch.setattr(local, "run_owned_container", probe)
    monkeypatch.setattr(local.images, "ROOT", checkout)
    monkeypatch.setattr(local.images, "material_hashes", lambda: {local.images.RECIPE: recipe})
    monkeypatch.setattr(local.images, "prepared_bases", lambda: bases)
    monkeypatch.setattr(local.platform, "machine", lambda: "AMD64")

    if fault is not None:
        with pytest.raises(RuntimeError):
            local.build_local_prepared_image(output, checkout, source)
        assert not list(output.rglob("image.json"))
    else:
        receipt = json.loads(local.build_local_prepared_image(output, checkout, source).read_bytes())
        assert receipt["builderSha"] == source and receipt["image"]["executionId"] == config
        assert receipt["publicationEligible"] is False and receipt["workflow"] is None
        assert checked == [(checkout, source), (checkout, source)]
    if fault != "wrong-cpu":
        assert ("image", "inspect", "--platform", "linux/amd64", config) in calls or fault is not None
        assert calls[-1][:2] == ("buildx", "rm")
