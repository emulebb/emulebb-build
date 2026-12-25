"""F-Droid drafts bind production inputs and require separate publishing proof."""

from dataclasses import dataclass
import json
from pathlib import Path
from platform import python_version
import subprocess

import pytest
import yaml

from emule_workspace import android_fdroid, fdroid_provision
from emule_workspace.android_apk import APPLICATION_ID, public_names
from emule_workspace.android_inputs import tool_inputs
from emule_workspace.fdroid_preparation import prepare_fdroid_candidate, prepare_fdroid_source_recipe
from emule_workspace.release import _sha256

VERSION = "0.1.0-beta.2.nightly.20261208.gaaaaaaa"
SIGNER = "b" * 64


@pytest.mark.parametrize(("base", "version"), [
    ("0.1.0-beta.2", "0.1.0-beta.2.nightly.20261211.gabcdef10"),
    ("0.1.0", "0.1.0-nightly.20261211.gabcdef10"),
])
def test_android_diagnostics_agree_on_source_bound_nightly_version(tmp_path, monkeypatch, base, version):
    import yaml

    def workflow_step(workflow, job, step_id):
        path = Path(__file__).resolve().parents[1] / ".github/workflows" / workflow
        steps = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"][job]["steps"]
        step = next(step for step in steps if step.get("id") == step_id)
        assert step["env"]["PYTHONPATH"] == "${{ github.workspace }}/repos/emulebb-build"
        return step["run"]

    source = "abcdef10" * 5
    output = tmp_path / "outputs"
    monkeypatch.setenv("RUST_SHA", source)
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("PRODUCER", "native")
    monkeypatch.setenv("RELEASE_VERSION", version)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{base}"\n', encoding="utf-8")
    (tmp_path / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.101.0"\n', encoding="utf-8")
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools/ci-toolchain.json").write_text(json.dumps({
        "python": python_version(), "node": "26.15.0", "npm": "12.2.3",
        "inputs": {"emulebb-miniupnp": "1" * 40, "emulebb-libpcpnatpmp": "2" * 40},
    }), encoding="utf-8")
    monkeypatch.setattr(subprocess, "check_output", lambda args, **_: {
        ("git", "rev-parse", "HEAD"): source,
        ("git", "show", "-s", "--format=%ct", source): "1796947200",
    }.get(tuple(args), "--output-root"))

    producer = workflow_step("reusable-android-native-unsigned.yml", "build", "source")
    stock = workflow_step("android-debug-apk-smoke.yml", "stock-buildserver-probe", "stock_source")
    exec(producer, {})
    assert f"version={version}" in output.read_text(encoding="utf-8").splitlines()
    exec(stock, {})

    monkeypatch.setenv("RELEASE_VERSION", "0.1.0")
    if base == "0.1.0":
        exec(stock, {})
    else:
        with pytest.raises(SystemExit, match="source release version"):
            exec(stock, {})

    monkeypatch.setenv("RELEASE_VERSION", version.replace("abcdef10", "aaaaaaaa"))
    with pytest.raises(SystemExit, match="source release version"):
        exec(stock, {})


@dataclass
class Inputs:
    output: Path
    apk: Path
    manifest: Path
    data: dict

    def write(self):
        self.manifest.write_text(json.dumps(self.data), encoding="utf-8")

    def prepare(self, *, apk=False, source_checkout=None, **pins):
        expected = {"manifest_sha256": _sha256(self.manifest), "apk_sha256": self.data["apk"]["sha256"],
                    "signer_sha256": SIGNER, **pins}
        return prepare_fdroid_candidate(self.output, self.manifest, VERSION, apk=self.apk if apk else None,
                                        source_checkout=source_checkout, **expected)


@pytest.fixture
def inputs(tmp_path):
    names = public_names(VERSION)
    apk = tmp_path / names["apk"]
    apk.write_bytes(b"APK bytes")
    fixture = Inputs(tmp_path, apk, tmp_path / names["manifest"], {
        "schema": "emulebb.android.apk-package/2", "status": "passed", "applicationId": APPLICATION_ID,
        "debug": False, "origin": "github-actions", "workflow": {"repository": "emulebb/emulebb-rust"},
        "buildIdentity": {"version": VERSION, "sourceRevision": "a" * 40, "channel": "nightly"},
        "signerSha256": SIGNER, "versionCode": 218862629, "minSdk": 28, "targetSdk": 37,
        "abis": ["arm64-v8a", "x86_64", "armeabi-v7a"],
        "source": {name: {"commit": "a" * 40} for name in (
            "emulebbRust", "emulebbBuild", "emulebbLibpcpnatpmp", "emulebbMiniupnp", "emulebbTooling")},
        "toolInputs": {"schema": "emulebb.android-tool-inputs/1", "assets": {"ndk": {"version": "30.0.16248370"}}},
        "apk": {"path": apk.name, "sha256": _sha256(apk), "sizeBytes": apk.stat().st_size},
    })
    fixture.write()
    return fixture


@pytest.mark.parametrize("apk", [False, True])
def test_fdroid_draft_records_exact_build_and_always_stays_disabled(inputs, apk):
    output = inputs.prepare(apk=apk)
    draft_file = output / f"{APPLICATION_ID}.yml"
    document = draft_file.read_text(encoding="utf-8")
    metadata = yaml.safe_load(document)
    build, = metadata["Builds"]
    assert build["disable"] and build["subdir"] == "android"
    assert build["commit"] == inputs.data["buildIdentity"]["sourceRevision"]
    assert build["versionCode"] == inputs.data["versionCode"]
    assert build["binary"].endswith(f"/rust-v{VERSION}/{inputs.apk.name}")
    assert metadata["Categories"] == ["File Transfer"]
    assert "Categories:\n  - File Transfer\n" in document
    assert "Builds:\n  - versionName:" in document
    assert metadata["Name"] == "eMuleBB"
    assert "eD2K and Kad" in metadata["Summary"] and len(metadata["Summary"]) <= 80
    assert "Android TV" in metadata["Description"]
    assert metadata["AllowedAPKSigningKeys"] == [SIGNER]
    assert metadata["AutoUpdateMode"] == metadata["UpdateCheckMode"] == "None"
    receipt = json.loads((output / "candidate.json").read_text(encoding="utf-8"))
    assert receipt["status"] == "disabled-draft" and receipt["publicationEligible"] is False
    assert receipt["apk"]["localBytesVerified"] is apk
    assert receipt["metadata"]["sha256"] == _sha256(draft_file)
    assert receipt["manifest"]["sha256"] == _sha256(inputs.manifest)
    assert any("signature reuse" in item for item in receipt["remainingChecks"])
    assert any("downloaded production APK" in item for item in receipt["remainingChecks"]) is not apk


@pytest.mark.parametrize("pin", ["manifest_sha256", "apk_sha256", "signer_sha256"])
def test_fdroid_draft_requires_independent_pins(inputs, pin):
    with pytest.raises(RuntimeError, match="trusted pin|required release identity"):
        inputs.prepare(**{pin: "0" * 64})
    assert not (inputs.output / "artifacts").exists()


@pytest.mark.parametrize(("field", "value"), [("debug", True), ("origin", "local-development"),
                                            ("applicationId", "org.emulebb.debug"), ("versionCode", True),
                                            ("abis", ["arm64-v8a"])])
def test_fdroid_draft_rejects_wrong_production_identity(inputs, field, value):
    inputs.data[field] = value
    inputs.write()
    with pytest.raises(RuntimeError, match="required release identity|positive integer"):
        inputs.prepare()
    assert not (inputs.output / "artifacts").exists()


def test_fdroid_draft_rejects_changed_local_apk(inputs):
    inputs.apk.write_bytes(b"bad bytes")
    with pytest.raises(ValueError, match="Local APK differs"):
        inputs.prepare(apk=True)


@pytest.fixture
def recipe(tmp_path, monkeypatch):
    root = tmp_path / "buildserver"
    root.mkdir()
    paths = {name: root / name for name in ("source", "builder", "miniupnp", "pcpnatpmp", "tool_cache", "rust_toolchain")}
    for path in paths.values():
        path.mkdir()
    source = paths["source"]
    (source / "android").mkdir()
    (source / "tools").mkdir()
    (source / "tools/build_webui.py").write_text('parser.add_argument("--output-root")\n', encoding="utf-8")
    (source / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0-beta.2"\n', encoding="utf-8")
    (source / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.101.0"\n', encoding="utf-8")
    pins = {"emulebbRust": "a" * 40, "emulebbBuild": "b" * 40, "emulebbMiniupnp": "c" * 40,
            "emulebbLibpcpnatpmp": "d" * 40}
    tools = {"python": "3.15.3", "node": "26.15.0", "npm": "12.2.3"}
    settings = {**tools, "inputs": {"emulebb-miniupnp": pins["emulebbMiniupnp"],
                                   "emulebb-libpcpnatpmp": pins["emulebbLibpcpnatpmp"]}}
    (source / "tools/ci-toolchain.json").write_text(json.dumps(settings), encoding="utf-8")
    expected_pins = dict(zip(("source", "builder", "miniupnp", "pcpnatpmp"), pins.values()))

    def exact_checkout(path, sha):
        if expected_pins[path.name] != sha:
            raise RuntimeError("Native APK needs a clean exact checkout")
        return sha

    monkeypatch.setattr(android_fdroid, "BUILDER", paths.pop("builder"))
    monkeypatch.setattr(android_fdroid, "_source", exact_checkout)
    arguments = {**paths, "version": VERSION, "version_code": 218862629, "rust_sha": pins["emulebbRust"],
                 "builder_sha": pins["emulebbBuild"]}
    return arguments, pins, {**tools, "rust": "1.101.0"}


@pytest.mark.parametrize("version", [VERSION, "0.1.0"])
def test_fdroid_source_recipe_stays_disabled_and_binds_all_inputs(tmp_path, recipe, version):
    args, pins, tools = recipe
    metadata_args = {name: args[name] for name in ("source", "version", "version_code", "rust_sha", "builder_sha")}
    if version == "0.1.0":
        (args["source"] / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n', encoding="utf-8")
    metadata_args["version"] = version
    folder = prepare_fdroid_source_recipe(tmp_path, **metadata_args)
    metadata_path = folder / "metadata" / f"{APPLICATION_ID}.yml"
    metadata = yaml.safe_load(metadata_path.read_text(encoding="utf-8"))
    build, = metadata["Builds"]
    assert "AllowedAPKSigningKeys" not in metadata and "binary" not in build
    assert build["disable"] and build["output"] == android_fdroid.RECIPE_APK
    assert build["versionName"] == version
    assert build["commit"] == pins["emulebbRust"]
    assert build["prebuild"] == ["rm -f ../local.properties local.properties"]
    assert build["sudo"] == ["apt-get update", "apt-get install -y --no-install-recommends build-essential"]
    command, = build["build"]
    assert ' -m emule_workspace.android_fdroid' in command and "$$VERCODE$$" in command
    receipt = json.loads((folder / "recipe.json").read_bytes())
    assert receipt["publicationEligible"] is False and receipt["status"] == "disabled-draft"
    assert receipt["sourceCommits"] == pins and receipt["tools"] == tools
    assert receipt["metadata"]["sha256"] == _sha256(metadata_path)
    for library, revision in (entry.split("@") for entry in build["srclibs"]):
        identity, repo = android_fdroid.SOURCE_LIBRARIES[library]
        assert revision == pins[identity]
        path = folder / "srclibs" / f"{library}.yml"
        assert yaml.safe_load(path.read_text(encoding="utf-8")) == {
            "RepoType": "git", "Repo": f"https://github.com/emulebb/{repo}.git",
        }
        assert receipt["sourceLibraries"][library]["sha256"] == _sha256(path)


@pytest.mark.parametrize("version", ["0.0.0", "0.01.2", "0.1.1000", "0.1000.0", "2100.0.1", "0.1.2-beta", VERSION])
def test_fdroid_code_rejects_aliases_overflow_and_nightlies(version):
    with pytest.raises(ValueError, match="F-Droid"):
        android_fdroid.fdroid_version_code(version)


def test_fdroid_source_build_pins_all_public_dependencies_without_upstream_signing(tmp_path, recipe):
    args, pins, tools = recipe
    source = args["source"]
    (source / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.2"\n', encoding="utf-8")
    options = dict(source=source, version="0.1.2", rust_sha=pins["emulebbRust"], builder_sha=pins["emulebbBuild"],
                   fdroid_signing=True)
    codes = [android_fdroid.fdroid_version_code(v) for v in ("0.1.2", "0.1.3", "0.2.0", "1.0.0")]
    assert codes == [1002, 1003, 2000, 1000000]
    with pytest.raises(ValueError, match="versionCode"):
        prepare_fdroid_source_recipe(tmp_path, **options, version_code=args["version_code"])
    recipe_dir = prepare_fdroid_source_recipe(tmp_path, **options, version_code=1002)
    data = json.loads((recipe_dir / "recipe.json").read_bytes())
    assert data["status"] == "source-rehearsal" and data["publicationEligible"] is False
    assert data["signing"] == "fdroid" and data["abis"] == ["arm64-v8a"]
    assert data["sourceCommits"] == pins and data["tools"] == tools
    assert data["buildserverInputs"]["rustTarget"] == "aarch64-linux-android"
    assert data["buildserverInputs"]["npm"]["version"] == tools["npm"]
    metadata = yaml.safe_load((recipe_dir / "metadata" / f"{APPLICATION_ID}.yml").read_bytes())
    absent = {"Binaries", "AllowedAPKSigningKeys", "Disabled", "AntiFeatures", "Name", "Summary", "Description"}
    assert absent.isdisjoint(metadata)
    assert metadata["CurrentVersion"] == "0.1.2" and metadata["CurrentVersionCode"] == 1002
    assert metadata["AuthorName"] and metadata["Repo"] == "https://github.com/emulebb/emulebb-rust.git"
    build, = metadata["Builds"]
    assert {"disable", "binary", "scanignore", "scandelete"}.isdisjoint(build)
    assert build["versionCode"] == 1002 and build["commit"] == pins["emulebbRust"]
    assert "rustup" in build["sudo"][-1] and build["output"] == android_fdroid.RECIPE_APK
    assert "emule_workspace.fdroid_provision" in build["build"] and "FDROID_EMULEBB_" not in build["build"]
    assert build["srclibs"] == [f"{name}@{pins[key]}" for name, (key, _) in android_fdroid.SOURCE_LIBRARIES.items()]
    for library, (_, repo) in android_fdroid.SOURCE_LIBRARIES.items():
        path = recipe_dir / "srclibs" / f"{library}.yml"
        assert yaml.safe_load(path.read_bytes())["Repo"] == f"https://github.com/emulebb/{repo}.git"


def test_fdroid_provisioning_requires_explicit_complete_preloads_and_reviewed_pins(tmp_path, recipe):
    _, _, tools = recipe
    assert fdroid_provision._preloaded({}) is None
    with pytest.raises(ValueError, match="all three"):
        fdroid_provision._preloaded({"FDROID_EMULEBB_PYTHON": str(tmp_path)})
    paths = {name: str(tmp_path / name) for name in fdroid_provision.PRELOADED}
    assert fdroid_provision._preloaded(paths) == tuple(map(Path, paths.values()))
    with pytest.raises(RuntimeError, match="frontend mismatch"):
        fdroid_provision.provisioning_inputs({**tools, "npm": "11.21.3"})
    with pytest.raises(ValueError, match="Python pins"):
        fdroid_provision.provisioning_inputs({**tools, "python": "3.11.0"})


def test_fdroid_public_tools_are_installed_into_scratch_from_source_pins(tmp_path, recipe, monkeypatch):
    args, _, tools = recipe
    root = tmp_path / "isolated"
    root.mkdir()
    env = {"PATH": "system"}
    commands = []

    def run(argv, *, cwd, env, check):
        assert check and cwd in (fdroid_provision.BUILD_ROOT, root)
        commands.append(argv)

    def sysroot(argv, *, cwd, env, text):
        assert argv == ["rustup", "run", tools["rust"], "rustc", "--print", "sysroot"]
        return str(root / "sysroot") + "\n"

    monkeypatch.setattr(fdroid_provision, "_install_frontend", lambda directory, _pins: directory / "bin")
    monkeypatch.setattr(fdroid_provision, "ensure_uv", lambda directory: directory / "uv")
    monkeypatch.setattr(fdroid_provision.subprocess, "run", run)
    monkeypatch.setattr(fdroid_provision.subprocess, "check_output", sysroot)
    python, cache, rust = fdroid_provision._provision(root, args["source"], env)
    assert env["UV_PROJECT_ENVIRONMENT"] == str(root / "venv")
    assert env["RUSTUP_HOME"] == str(root / "rustup") and env["NPM_CONFIG_CACHE"] == str(root / "npm-cache")
    assert commands[0] == [str(root / "uv"), "python", "install", "--no-bin", tools["python"]]
    assert "--locked" in commands[1] and "--managed-python" in commands[1]
    assert commands[2][:4] == ["rustup", "toolchain", "install", tools["rust"]]
    assert commands[2][-2:] == ["--target", "aarch64-linux-android"]
    assert commands[3] == [str(python), "-B", "-m", "emule_workspace.android_toolchain", "--output-root", str(root)]
    assert cache == root / "cache/android-tool-inputs" and rust == root / "sysroot"


@pytest.mark.parametrize("fault", [None, "missing-apk", "source-pin", "sdk-pin"])
def test_complete_catalog_draft_reuses_recipe_and_binds_published_apk(inputs, recipe, fault):
    args, pins, tools = recipe
    inputs.data["source"].update({name: {"commit": sha} for name, sha in pins.items()})
    inputs.data["toolInputs"] = tool_inputs()
    if fault == "source-pin":
        inputs.data["source"]["emulebbMiniupnp"]["commit"] = "f" * 40
    if fault == "sdk-pin":
        inputs.data["toolInputs"]["assets"]["ndk"]["sha256"] = "f" * 64
    inputs.write()
    if fault:
        with pytest.raises((RuntimeError, ValueError), match="local production APK|source pins|tool inputs"):
            inputs.prepare(apk=fault != "missing-apk", source_checkout=args["source"])
        assert not (inputs.output / "artifacts").exists()
        return

    folder = inputs.prepare(apk=True, source_checkout=args["source"])
    receipt = json.loads((folder / "candidate.json").read_bytes())
    metadata_path = folder / receipt["metadata"]["path"]
    metadata = yaml.safe_load(metadata_path.read_bytes())
    build, = metadata["Builds"]
    assert metadata["AllowedAPKSigningKeys"] == [SIGNER]
    assert build["disable"] and build["output"] == android_fdroid.RECIPE_APK
    assert build["binary"].endswith(f"/rust-v{VERSION}/{inputs.apk.name}")
    assert receipt["tools"] == tools and receipt["publicationEligible"] is False
    assert receipt["metadata"]["sha256"] == _sha256(metadata_path)
    assert receipt["apk"]["localBytesVerified"] is True
    for library, (identity, _) in android_fdroid.SOURCE_LIBRARIES.items():
        assert f"{library}@{pins[identity]}" in build["srclibs"]
        assert receipt["sourceLibraries"][library]["sha256"] == _sha256(folder / "srclibs" / f"{library}.yml")


def test_fdroid_source_recipe_rejects_wrong_checkout_pin(tmp_path, recipe):
    args, _, _ = recipe
    metadata_args = {name: args[name] for name in ("source", "version", "version_code", "rust_sha")}
    with pytest.raises(RuntimeError, match="exact checkout"):
        prepare_fdroid_source_recipe(tmp_path, **metadata_args, builder_sha="0" * 40)
    assert not (tmp_path / "artifacts").exists()


def test_fdroid_source_recipe_requires_native_webui_support(tmp_path, recipe):
    args, _, _ = recipe
    (args["source"] / "tools/build_webui.py").unlink()
    metadata_args = {name: args[name] for name in ("source", "version", "version_code", "rust_sha", "builder_sha")}
    with pytest.raises(ValueError, match="external WebUI staging"):
        prepare_fdroid_source_recipe(tmp_path, **metadata_args)
    assert not (tmp_path / "artifacts").exists()


@pytest.mark.parametrize("outcome", ["verified", "invalid-receipt", "cargo-failed", "fdroid", "wrong-abi"])
def test_fdroid_exports_only_the_verified_unsigned_apk(recipe, monkeypatch, outcome):
    args, pins, tools = recipe
    if outcome in {"fdroid", "wrong-abi"}:
        args.update(fdroid_signing=True, version="0.1.2", version_code=1002)
        (args["source"] / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.2"\n', encoding="utf-8")
    monkeypatch.setattr(android_fdroid.platform, "system", lambda: "Linux")
    monkeypatch.setattr(android_fdroid.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(android_fdroid.platform, "python_version", lambda: tools["python"])
    monkeypatch.setattr(android_fdroid.os, "getuid", lambda: 1000, raising=False)
    monkeypatch.delenv("EMULEBB_WORKSPACE_ROOT", raising=False)
    calls = []

    def install(cache, tools):
        assert cache == args["tool_cache"]
        assert not tools.is_relative_to(args["source"])
        tools.mkdir()
        calls.append("install")

    def register(command, **options):
        assert command[3] == "emule_workspace.android_sdk"
        assert options["env"]["JAVA_HOME"].endswith("/jdk") or options["env"]["JAVA_HOME"].endswith("\\jdk")
        calls.append("register")

    def build(**options):
        assert options["miniupnp"] == (args["miniupnp"], pins["emulebbMiniupnp"])
        assert options["pcpnatpmp"] == (args["pcpnatpmp"], pins["emulebbLibpcpnatpmp"])
        assert options["rust_toolchain"] == args["rust_toolchain"]
        assert options["fdroid_signing"] == args.get("fdroid_signing", False)
        stage = options["output"]
        stage.mkdir()
        calls.append("build")
        if outcome == "cargo-failed":
            logs = stage / "logs"
            logs.mkdir()
            (logs / "arm64-v8a-jni.log").write_bytes(b"discarded prefix\n" + 8192 * b"x" + b"\nsynthetic compiler error")
            raise android_fdroid.subprocess.CalledProcessError(101, ["cargo", "build"])
        apk = stage / "app-release-unsigned.apk"
        apk.write_bytes(b"unsigned fixture")
        (stage / "build.json").write_text(json.dumps({
            "schema": "emulebb.android.native-source-build/1", "status": "passed", "sourceCommits": pins,
            "unsignedSha256": "0" * 64 if outcome == "invalid-receipt" else _sha256(apk),
            "native": {"x86_64": {}} if outcome == "wrong-abi" else {"arm64-v8a": {}},
            "version": args["version"], "versionCode": args["version_code"], "publicationEligible": False,
        }), encoding="utf-8")
        return apk

    monkeypatch.setattr(android_fdroid, "install_inputs", install)
    monkeypatch.setattr(android_fdroid.subprocess, "run", register)
    monkeypatch.setattr(android_fdroid, "build_native_apk", build)
    destination = args["source"] / "android" / android_fdroid.RECIPE_APK
    if outcome in {"verified", "fdroid"}:
        assert android_fdroid.build_recipe_apk(**args) == destination
        assert destination.read_bytes() == b"unsigned fixture"
        assert list(destination.parent.iterdir()) == [destination]
    elif outcome in {"invalid-receipt", "wrong-abi"}:
        with pytest.raises(RuntimeError, match="source build receipt"):
            android_fdroid.build_recipe_apk(**args)
        assert not destination.parent.exists()
    else:
        with pytest.raises(android_fdroid.subprocess.CalledProcessError) as failure:
            android_fdroid.build_recipe_apk(**args)
        note, = failure.value.__notes__
        assert note.startswith("arm64-v8a-jni.log") and note.endswith("synthetic compiler error")
        assert "discarded prefix" not in note
        assert not destination.parent.exists()
    assert calls == ["install", "register", "build"]
