import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from emule_workspace import local_release_inputs as local
from emule_workspace.android_release_contract import _apk_manifest_schemas, _harness_schema, check_apk_manifest_contract


@pytest.mark.parametrize("windows", [False, True])
def test_local_release_drivers_wait_for_the_producer_and_propagate_failure(tmp_path, monkeypatch, windows):
    from emule_workspace import config

    source = "a" * 40
    rust, output = tmp_path / "rust", tmp_path / "output"
    rust.mkdir()
    (rust / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.101.0"\n')
    inputs = {"pins": dict.fromkeys(local.PIN_REPOS, "b" * 40), "openapiSha256": "c" * 64}
    monkeypatch.setattr(local, "_git", lambda repo, action, *_: source.encode() if action == "rev-parse" else b"")
    monkeypatch.setattr(local, "_checkout", lambda *args, **options: None)
    monkeypatch.setattr(local, "_file_sha256", lambda _path: inputs["openapiSha256"])
    monkeypatch.setattr(local, "_local_release_version", lambda *_: "1.0.0")
    monkeypatch.setattr(config, "resolve_required_cargo_target_dir", lambda root: root)
    monkeypatch.setattr(local.platform, "system", lambda: "Windows")
    monkeypatch.setattr(local.platform, "machine", lambda: "AMD64")
    calls = []

    def run(command, **options):
        assert options["check"] and options.get("timeout") is None
        calls.append(Path(command[2]).name)
        if calls[-1] != "local_release_native_driver.py":
            raise local.subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(local.subprocess, "run", run)
    with pytest.raises(local.subprocess.CalledProcessError):
        if windows:
            local.qualify_windows(tmp_path, output, output / "report.json", inputs, source, "workspace", rust)
        else:
            local.build_local_linux(tmp_path, output, inputs, source, "workspace", rust)
    assert calls == (["local_release_native_driver.py", "smoke-rust-release-package.py"] if windows else
                     ["local_release_linux_driver.py"])


@pytest.fixture
def coordinated_callers():
    builder, harness = (digit * 40 for digit in "ab")
    image = local.prepared_native_ci.PREPARED + "@sha256:" + "c" * 64
    env = {
        "EMULEBB_BUILD_REF": builder, "EMULEBB_OCI_BUILD_REF": builder,
        "EMULEBB_RELEASE_VALIDATOR_REF": builder, "EMULEBB_APK_BUILD_REF": builder,
        "EMULEBB_BUILD_TESTS_REF": harness, "EMULEBB_APK_BUILD_TESTS_REF": harness,
        "EMULEBB_LINUX_PREPARED_IMAGE": image,
    }
    jobs = {
        "prepare": {"outputs": {"harness_ref": "${{ env.EMULEBB_BUILD_TESTS_REF }}"}},
        "optional-windows-x86-package": {"env": {"EMULEBB_BUILD_REF": builder}},
    }
    workflows = {
        "optional-distributions": "rust-distribution-qualification",
        "optional-nas": "rust-nas-candidate",
        "optional-compose": "rust-nas-candidate",
        "gluetun-controlled": "rust-nas-candidate",
        "optional-scoop": "release-scoop",
        "ibm-z-guest": "rust-ibm-z-diagnostic",
        "loongarch-guest": "rust-loongarch-install",
        **{f"gnu-{cpu}-guest": "rust-gnu-port-guest" for cpu in ("armv7", "riscv64", "ppc64le", "i686")},
        "bsd-packages": "rust-bsd-stable-candidates",
    }
    for job, workflow in workflows.items():
        inputs = {"builder_ref": builder, "harness_ref": "${{ needs.prepare.outputs.harness_ref }}"}
        if job.endswith("-guest") or job == "bsd-packages":
            inputs = {"builder_sha": builder, "harness_sha": harness}
        jobs[job] = {"uses": f"emulebb/emulebb-build/.github/workflows/{workflow}.yml@{builder}", "with": inputs}
    steps = [{"uses": "actions/checkout@" + "d" * 40, "with": {"path": role, "repository": repo, "ref": sha}}
             for role, repo, sha in (("builder", "emulebb/emulebb-build", builder),
                                    ("harness", "emulebb/emulebb-build-tests", harness))]
    return (builder, harness, image), {
        "release.yml": {"env": env, "jobs": jobs},
        "release-fedora.yml": {"jobs": {job: {"steps": steps} for job in ("installed-rpm", "retained-diagnostic")}},
    }


@pytest.mark.parametrize(("fault", "message"), [
    ("fedora", "release-fedora.yml installed-rpm builder checkout"),
    ("apk", "EMULEBB_APK_BUILD_TESTS_REF"),
    ("oci", "EMULEBB_OCI_BUILD_REF"),
    ("native-image", "EMULEBB_LINUX_PREPARED_IMAGE"),
    ("missing-slot", "loongarch-guest.with.harness_sha"),
    ("missing-gnu", "gnu-armv7-guest.uses"),
    ("gnu-harness", "gnu-riscv64-guest.with.harness_sha"),
    ("missing-fedora-slot", "release-fedora.yml retained-diagnostic harness checkout"),
])
def test_coordinated_provider_gate_rejects_omissions(coordinated_callers, fault, message):
    expected, callers = coordinated_callers
    release = callers["release.yml"]
    fedora = callers["release-fedora.yml"]["jobs"]
    if fault == "fedora":
        fedora["installed-rpm"]["steps"][0]["with"]["ref"] = "d" * 40
    elif fault == "apk":
        release["env"]["EMULEBB_APK_BUILD_TESTS_REF"] = "d" * 40
    elif fault == "oci":
        release["env"]["EMULEBB_OCI_BUILD_REF"] = "d" * 40
    elif fault == "native-image":
        release["env"]["EMULEBB_BUILD_REF"] = "d" * 40
        release["env"]["EMULEBB_LINUX_PREPARED_IMAGE"] = expected[2].replace("c" * 64, "d" * 64)
    elif fault == "missing-slot":
        del release["jobs"]["loongarch-guest"]["with"]["harness_sha"]
    elif fault == "missing-gnu":
        del release["jobs"]["gnu-armv7-guest"]
    elif fault == "gnu-harness":
        release["jobs"]["gnu-riscv64-guest"]["with"]["harness_sha"] = "d" * 40
    else:
        fedora["retained-diagnostic"]["steps"] = fedora["retained-diagnostic"]["steps"][:1]
    with pytest.raises(RuntimeError, match=message):
        local.check_coordinated_provider_refresh(release, callers["release-fedora.yml"],
                                                 builder=expected[0], harness=expected[1], image=expected[2])


@pytest.fixture
def matched_profiles(monkeypatch):
    """Isolate artifact tests whose Git doubles omit the profile blobs."""
    monkeypatch.setattr(local, "_check_profile_fixtures", lambda *args, **kwargs: None)


def test_coordinated_refresh_binds_expected_intent_and_both_caller_blobs(
        tmp_path, monkeypatch, coordinated_callers, matched_profiles):
    expected, callers = coordinated_callers
    sha = "1" * 40

    def git(repo, command, *args):
        if command == "show":
            return yaml.safe_dump(callers[args[0].split("/")[-1]]).encode()
        if command in {"merge-base", "diff"}:
            return b""
        return b"2" * 40

    monkeypatch.setattr(local, "_git", git)
    monkeypatch.setattr(local, "_identity", lambda *_: {"baseSha": "2" * 40})
    monkeypatch.setattr(local, "_check_inputs", lambda *_: {"pins": {}})
    report = local.check_inputs(tmp_path, tmp_path, sha, coordinated_refresh=expected)
    data = json.loads(report.read_text())
    assert local.verify_receipt(tmp_path, tmp_path, sha, report, None, coordinated_refresh=expected) == (
        local.verify_receipt(tmp_path, tmp_path, sha, report, None)
    )
    assert data["coordinatedRefresh"]["expected"] == list(expected)
    assert set(data["coordinatedRefresh"]["callerSha256"]) == {"release.yml", "release-fedora.yml"}
    with pytest.raises(RuntimeError, match="does not match the selected coordinated refresh intent"):
        local.verify_receipt(tmp_path, tmp_path, sha, report, None,
                             coordinated_refresh=("d" * 40, *expected[1:]))
    callers["release-fedora.yml"]["name"] = "Rerendered Fedora"
    with pytest.raises(RuntimeError, match="does not match the exact coordinated caller inputs"):
        local.verify_receipt(tmp_path, tmp_path, sha, report, None)

    # Legacy split inputs continue to use the existing checker and receipt.
    callers["release.yml"]["env"]["EMULEBB_OCI_BUILD_REF"] = "e" * 40
    split = local.check_inputs(tmp_path, tmp_path, sha)
    assert "coordinatedRefresh" not in json.loads(split.read_text())
    assert local.verify_receipt(tmp_path, tmp_path, sha, split, None) is None
    with pytest.raises(RuntimeError, match="lacks the selected coordinated refresh intent"):
        local.verify_receipt(tmp_path, tmp_path, sha, split, None, coordinated_refresh=expected)


def test_rest_preflight_uses_outgoing_pins_and_rejects_digest_or_metadata_drift(tmp_path, monkeypatch):
    import hashlib

    rust, harness, tooling = "1" * 40, "2" * 40, "3" * 40
    contract = b"openapi: 3.1.0\n"
    digest = hashlib.sha256(contract).hexdigest()
    manifest = {"inputs": {"emulebb-tooling": tooling, "emulebb-build-tests": harness},
                "openapi_sha256": digest}

    def git(repo, *args):
        return {
            ("emulebb-rust", "show", f"{rust}:tools/ci-toolchain.json"): json.dumps(manifest).encode(),
            ("emulebb-build-tests", "cat-file", "-t", harness): b"commit",
            ("emulebb-tooling", "cat-file", "-t", tooling): b"commit",
            ("emulebb-tooling", "show", f"{tooling}:{local.OPENAPI}"): contract,
        }[repo.name, *args]

    def checkout(repo, revision, destination):
        if repo.name == "emulebb-rust":
            assert revision == rust
            destination.mkdir()
            return
        assert revision == harness
        checker = destination / "scripts/check-rust-openapi-routes.py"
        checker.parent.mkdir(parents=True)
        checker.write_text("import sys\nfrom pathlib import Path\n"
                           f"assert Path(sys.argv[sys.argv.index('--openapi')+1]).read_bytes() == {contract!r}\n"
                           f"print({json.dumps(report)!r})\n", encoding="utf-8")

    monkeypatch.setattr(local, "_git", git)
    monkeypatch.setattr(local, "_checkout", checkout)
    report = {"missingPaths": []}
    assert local.check_rest_inputs(tmp_path, tmp_path, rust)["openapiSha256"] == digest
    report["missingPaths"].append("/bans")
    with pytest.raises(RuntimeError, match="missingPaths.*bans"):
        local.check_rest_inputs(tmp_path, tmp_path, rust)
    manifest["openapi_sha256"] = "a" * 64
    with pytest.raises(RuntimeError, match=digest):
        local.check_rest_inputs(tmp_path, tmp_path, rust)
    manifest["inputs"]["emulebb-tooling"] = "main"
    with pytest.raises(RuntimeError, match="full emulebb-tooling"):
        local.check_rest_inputs(tmp_path, tmp_path, rust)
    assert not list((tmp_path / "tmp").iterdir())


def test_openapi_preflight_preserves_the_proposed_rust_source_layout(tmp_path, monkeypatch):
    rust_sha, harness_sha = "a" * 40, "b" * 40

    def checkout(repo, revision, destination):
        if repo.name == "emulebb-build-tests":
            assert revision == harness_sha
            script = destination / "scripts/check-rust-openapi-routes.py"
            script.parent.mkdir(parents=True)
            script.write_text(
                "import sys\n"
                "from pathlib import Path\n"
                "routes = Path(sys.argv[sys.argv.index('--rust-routes') + 1])\n"
                "assert routes.parent.name == 'src'\n"
                "assert routes.with_name('error_code.rs').read_text() == 'enum ErrorCode {}'\n"
                "print('{\"schemaComponentDrift\": []}')\n",
                encoding="utf-8",
            )
        else:
            assert repo.name == "emulebb-rust"
            assert revision == rust_sha
            code = destination / "crates/emulebb-rest/src/error_code.rs"
            code.parent.mkdir(parents=True)
            code.write_text("enum ErrorCode {}", encoding="utf-8")

    monkeypatch.setattr(local, "_checkout", checkout)
    result = local._check_openapi(tmp_path, tmp_path, rust_sha, harness_sha, b"openapi: 3.1.0")

    assert result["harnessSha"] == harness_sha
    assert result["checks"] == ["schemaComponentDrift"]


@pytest.mark.parametrize(("defect", "message"), [
    (None, None),
    ("wrong approval", "differs from the approved PR head"),
    ("missing evidence", "requires local evidence"),
    ("too many commits", "101 proposal commits"),
    ("empty target", "0 proposal commits"),
    ("empty companion", None),
    ("moved during verification", "changed during PR verification"),
    ("moved after verification", "changed during PR verification"),
])
def test_release_pr_creation_is_guarded_even_for_drafts(tmp_path, monkeypatch, defect, message):
    repository = "emulebb-build"
    rust_sha, approved_head, base = (digit * 40 for digit in "abc")
    branch = "refs/heads/chore/release-gate"
    proposals = {name: tmp_path / name for name in ("emulebb-rust", repository)}
    layout = SimpleNamespace(emule_workspace_root=tmp_path, output_root=tmp_path, tooling_repo_root=tmp_path)
    sources = {name: {"headSha": sha, "baseSha": base, "headRef": branch}
               for name, sha in (("emulebb-rust", rust_sha), (repository, approved_head))}
    receipt, body = tmp_path / "report.json", tmp_path / "body.md"
    expected_url = "https://github.com/emulebb/emulebb-build/pull/123"
    writes = []

    def git(repo, command, *args):
        if command == "rev-parse":
            assert args == ("HEAD",)
            return (rust_sha if defect == "wrong approval" else approved_head).encode()
        assert command == "rev-list" and args[0] == "--count"
        assert args[1] == f"{base}..{sources[repo.name]['headSha']}"
        if repo.name == repository:
            return b"0" if defect == "empty target" else b"100"
        return {"too many commits": b"101", "empty companion": b"0"}.get(defect, b"12")

    def verify(*args, **kwargs):
        assert defect not in {"too many commits", "empty target", "wrong approval"}
        assert args[2:4] == (rust_sha, receipt)
        assert kwargs == {"for_pr": True, "proposals": proposals}
        if defect == "missing evidence":
            raise RuntimeError("PR intake still requires local evidence")
        if defect == "moved during verification":
            return {"proposals": {repository: sources[repository]}}
        return {"proposals": sources}

    def remote(checkouts, sha, *, verify_remote):
        assert checkouts == proposals and sha == rust_sha
        return {} if verify_remote and defect == "moved after verification" else sources

    def run(command, **kwargs):
        writes.append(command)
        return SimpleNamespace(returncode=0, stdout=expected_url, stderr="")

    monkeypatch.setattr(local, "release_proposal_checkouts", lambda _: proposals)
    monkeypatch.setattr(local, "_git", git)
    monkeypatch.setattr(local, "verify_receipt", verify)
    monkeypatch.setattr(local, "_selected_sources", remote)
    monkeypatch.setattr(local.subprocess, "run", run)
    options = dict(repository=repository, approved_head=approved_head, rust_sha=rust_sha,
                   receipt=receipt, title="Release gate", body=body, draft=True)
    if message:
        with pytest.raises(RuntimeError, match=message):
            local.create_release_pull_request(layout, **options)
        assert writes == []
    else:
        assert local.create_release_pull_request(layout, **options) == expected_url
        assert writes == [["gh", "pr", "create", "--repo", "emulebb/emulebb-build", "--base", "main",
                           "--head", "chore/release-gate", "--title", "Release gate", "--body-file", str(body), "--draft"]]


@pytest.mark.parametrize("expression, declaration", [
    ('"emulebb.android.apk-package/1"', ""),
    ("APK_PACKAGE_SCHEMA", 'APK_PACKAGE_SCHEMA = "emulebb.android.apk-package/1"'),
])
def test_apk_schema_follows_signed_producer_and_harness(expression, declaration):
    producer = f'{declaration}\ndef package():\n    return {{"schema": {expression}}}\n'
    harness = '''
def admit_payload():
    return _admit_payload()

def _admit_payload():
    return receipt.get("schema") == "emulebb.android.apk-package/1"

def other():
    return "emulebb.android.apk-package/2"
'''
    assert _apk_manifest_schemas(producer.encode()) == {"emulebb.android.apk-package/1"}
    assert _harness_schema(harness.encode()) == "emulebb.android.apk-package/1"


def test_apk_release_validator_uses_its_own_pinned_package_schema():
    call = b'def verify_apk():\n    _fields(metadata, {"schema": APK_PACKAGE_SCHEMA}, "APK producer")\n'
    schema = "emulebb.android.apk-package/2"
    assert _apk_manifest_schemas(call, package_schema=schema) == set()
    assert _apk_manifest_schemas(b"from .android_apk import APK_PACKAGE_SCHEMA\n" + call,
                                 package_schema=schema) == {schema}


@pytest.mark.parametrize("fault", [None, "producer", "validator"])
def test_signed_apk_preflight_checks_the_three_independent_revisions(fault):
    one, two = "emulebb.android.apk-package/1", "emulebb.android.apk-package/2"
    producer, harness, validator = (digit * 40 for digit in "abc")
    builder, tests = "emulebb-build", "emulebb-build-tests"
    package = "emule_workspace/android_apk.py"
    inputs = {
        (builder, producer, package): repr({"schema": two if fault == "producer" else one}).encode(),
        (tests, harness, "emule_test_harness/android_apk_lifecycle.py"): f"def admit_payload():\n    return {one!r}\n".encode(),
        (builder, validator, package): repr({"schema": two if fault == "validator" else one}).encode(),
        (builder, validator, "emule_workspace/android_apk_candidate.py"):
            b'from .android_apk import APK_PACKAGE_SCHEMA\nvalue = {"schema": APK_PACKAGE_SCHEMA}\n',
    }

    def check():
        return check_apk_manifest_contract(producer_sha=producer, harness_sha=harness, validator_sha=validator,
                                           read=lambda *parts: inputs[parts])

    if fault is None:
        assert check() == one
    else:
        with pytest.raises(RuntimeError, match="APK release validator .*Builder"):
            check()


def _project_test_downloads(versions, *, legacy=False):
    data = {}
    for channel, version in versions.items():
        stem = f"emulebb-rust-v{version}"
        names = ["test.zip", f"{stem}-android-universal.apk", f"{stem}-android-arm64-v8a.tar.zst",
                 f"{stem}-android-x86_64.tar.zst", "SHA256SUMS"]
        if not legacy:
            names.extend(f"{stem}-android-{abi}.apk" for abi in ("arm64-v8a", "armeabi-v7a", "x86_64"))
        if not legacy or channel == "stable":
            names.append(f"RELEASE-{version}-CHANGELOG.md")
        data[channel] = {"names": names, "layout": {"windows-x64": ["test.zip"]}, "nativeBsdPackages": {}}
    return data


def test_download_renderer_exercises_the_pinned_format(monkeypatch, tmp_path):
    files = {
        "emule_workspace/release_candidate.py": b'def candidate_manifest():\n    return {"formatVersion": 4}\n',
        "Cargo.toml": b'[workspace.package]\nversion = "0.1.0-beta.2"\n',
        "tools/release_publish.py": b'''
def release_download_guidance(data, layout, name):
    if data["formatVersion"] != 5:
        raise RuntimeError("Release download guidance requires candidate format 5")
''',
    }

    def git_show(repo, command, object_path):
        assert command == "show"
        _, path = object_path.split(":", 1)
        return files[path]

    monkeypatch.setattr(local, "_git", git_show)
    monkeypatch.setattr(local, "_project_download_inventories", lambda *args: _project_test_downloads(args[-1]))
    with pytest.raises(RuntimeError, match="pinned validator .* format 4"):
        local._check_download_renderer(Path("rust"), "a" * 40, Path("builder"), "b" * 40, output=tmp_path)


@pytest.mark.parametrize(("legacy", "fault", "error"), [
    (False, None, None),
    (False, "package", "omitted the exact package link"),
    (False, "standalone", "omitted the exact package link"),
    (False, "wrong-release", "omitted the exact package link"),
    (False, "changelog", "omitted the exact changelog link"),
    (False, "validator-changelog", "omitted the exact changelog link"),
    (True, None, None),
    (True, "checksum", "legacy downloads omitted the checksum"),
    (True, "stable-guide", "Stable legacy downloads omitted the profile import"),
])
def test_download_renderer_checks_exact_public_links_and_previous_renderers(monkeypatch, tmp_path, legacy, fault, error):
    files = {
        "emule_workspace/release_candidate.py": b'def candidate_manifest():\n    return {"formatVersion": 5}\n',
        "Cargo.toml": b'[workspace.package]\nversion = "0.1.0-beta.2"\n',
    }
    rendered = []

    def render(data, _layout, _name):
        rendered.append((data["channel"], data["releaseVersion"], data["apkUniversalApi28"]))
        version = data["releaseVersion"]
        base = f"https://github.com/emulebb/emulebb-rust/releases/download/rust-v{version}"
        lines = ["<!-- emulebb-release-downloads:start -->"] if legacy else []
        for item in data["artifacts"]:
            name = item["name"]
            if name == "SHA256SUMS" and (not legacy or fault == "checksum"):
                continue
            if name.endswith("-CHANGELOG.md") and (legacy or fault == "changelog"):
                continue
            if name == "test.zip" and fault == "package":
                continue
            if name.endswith("-android-armeabi-v7a.apk") and fault == "standalone":
                continue
            release = base + "-wrong" if name == "test.zip" and fault == "wrong-release" else base
            lines.append(f"[{name}]({release}/{name})")
        if legacy:
            lines.append("[artifacts](https://github.com/emulebb/emulebb-rust/actions/runs/1#artifacts)")
            if fault != "stable-guide":
                lines.append("[import](/GUIDE-PROFILE-IMPORT/)")
            lines.append("[upgrade](/GUIDE-GETTING-STARTED/#shutdown-updates-and-rollback)")
        if fault == "validator-changelog":
            # A renderer cannot make a missing producer asset available by linking to it.
            lines.append(f"[Full changelog]({base}/RELEASE-{version}-CHANGELOG.md)")
        return "\n".join(lines)

    monkeypatch.setattr(local, "_git", lambda repo, command, path: files[path.split(":", 1)[1]])
    monkeypatch.setattr(local, "_project_download_inventories", lambda *args: _project_test_downloads(
        args[-1], legacy=legacy or fault == "validator-changelog",
    ))
    monkeypatch.setattr(local, "_release_renderer", lambda *args: render)
    pins = (Path("rust"), "a" * 40, Path("builder"), "b" * 40)
    if error is None:
        assert local._check_download_renderer(*pins, output=tmp_path, stable=True) == 5
        assert rendered == [
            ("nightly", "0.1.0-beta.2.nightly.20000101.gaaaaaaaa", True),
            ("stable", "0.1.0", True),
        ]
    else:
        with pytest.raises(RuntimeError, match=error):
            local._check_download_renderer(*pins, output=tmp_path, stable=True)


@pytest.fixture
def profile_blobs(monkeypatch):
    rust, harness = "a" * 40, "b" * 40
    pins = dict.fromkeys(local.PIN_REPOS, "c" * 40)
    pins["EMULEBB_BUILD_TESTS_REF"] = harness
    blobs = {
        ("emulebb-rust", f"{rust}:.github/workflows/release.yml"): yaml.safe_dump({"env": pins}).encode(),
        ("emulebb-rust", "refs/remotes/origin/main:.github/workflows/release.yml"): b"{}",
        ("emulebb-rust", f"{rust}:.github/workflows/nightly.yml"): b"{}",
        ("emulebb-rust", f"{rust}:crates/emulebb-metadata/src/schema.rs"): b"pub const SCHEMA_VERSION: i64 = 162;",
        ("emulebb-build-tests", f"{harness}:emule_test_harness/rust_metadata.py"): (
            b"UPGRADE_FIXTURE_SCHEMA = 162\nUPGRADE_FIXTURE_SOURCES = (161, 160, 159, 158, 157, 156, 155, "
            b"154, 153, 152, 151, 150, 149)\n"
        ),
    }

    def git(repo, command, *args):
        if command == "show":
            return blobs[repo.name, args[0]]
        return {"cat-file": b"commit", "rev-parse": b"d" * 40, "merge-base": b""}[command]

    monkeypatch.setattr(local, "_git", git)
    return rust, pins, blobs, ("emulebb-build-tests", f"{harness}:emule_test_harness/rust_metadata.py")


@pytest.mark.parametrize("old, new, message", [
    (b"162", b"160", "schema 162.*fixture 160"),
    (b"161, 160, ", b"", "exactly once"),
    (b"161, 160", b"160, 160", "exactly once"),
    (b"161, 160", b"162, 160", "exactly once"),
    (b"162", b"162\nUPGRADE_FIXTURE_SCHEMA = 162", "unique literal"),
    (b"162", b"int('162')", "unique literal"),
])
def test_profile_drift_stops_input_qualification(tmp_path, profile_blobs, old, new, message):
    rust, _, blobs, path = profile_blobs
    blobs[path] = blobs[path].replace(old, new)
    with pytest.raises(RuntimeError, match=message):
        local.check_inputs(tmp_path, tmp_path, rust, windows=lambda *_: pytest.fail("started qualification"))


@pytest.mark.parametrize("declaration", [
    b"", b"pub const SCHEMA_VERSION: i64 = 162;\npub const SCHEMA_VERSION: i64 = 161;",
])
def test_profile_target_requires_one_rust_declaration(tmp_path, profile_blobs, declaration):
    rust, pins, blobs, _ = profile_blobs
    blobs["emulebb-rust", f"{rust}:crates/emulebb-metadata/src/schema.rs"] = declaration
    with pytest.raises(RuntimeError, match="SCHEMA_VERSION"):
        local._check_profile_fixtures(tmp_path, rust, pins)


def test_plain_receipt_rechecks_pinned_profile_blobs(tmp_path, monkeypatch, profile_blobs):
    rust, pins, blobs, path = profile_blobs
    with monkeypatch.context() as mock:
        mock.setattr(local, "_check_inputs", lambda *_: {"pins": pins})
        report = local.check_inputs(tmp_path, tmp_path, rust)
    local.verify_receipt(tmp_path, tmp_path, rust, report, None)
    blobs[path] = blobs[path].replace(b"162", b"160")
    with pytest.raises(RuntimeError, match="schema 162.*fixture 160"):
        local.verify_receipt(tmp_path, tmp_path, rust, report, None)
    receipt = json.loads(report.read_bytes())
    receipt["stages"]["inputs"]["evidence"]["pins"]["EMULEBB_BUILD_TESTS_REF"] = "e" * 40
    local._write_receipt(report, receipt)
    with pytest.raises(RuntimeError, match="pinned profile Harness"):
        local.verify_receipt(tmp_path, tmp_path, rust, report, None)


@pytest.mark.parametrize("error, status", [
    (RuntimeError("smoke failed"), "failed"),
    (KeyboardInterrupt(), "interrupted"),
])
def test_release_receipt_never_passes_when_requested_runtime_did_not_pass(tmp_path, monkeypatch, error, status):
    monkeypatch.setattr(local, "_git", lambda *args: b"b" * 40)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {"pins": {"selected": "c" * 40}})

    def windows(report, inputs):
        saved = json.loads(report.read_bytes())
        assert saved["status"] == "running"
        assert saved["stages"]["inputs"]["evidence"] == inputs
        raise error

    with pytest.raises(type(error)):
        local.check_inputs(tmp_path, tmp_path, "a" * 40, windows=windows)
    report, = tmp_path.glob("reports/local-release-inputs/*/report.json")
    saved = json.loads(report.read_bytes())
    assert saved["status"] == status
    assert saved["stages"]["windows-x64"]["status"] == status
    assert saved["publicationEligible"] is False


def test_receipt_requires_requested_proof_and_rejects_stale_policy_or_bytes(tmp_path, monkeypatch, matched_profiles):
    monkeypatch.setattr(local, "_git", lambda *args: b"b" * 40)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {"pins": {"selected": "c" * 40}})
    policy = tmp_path / "policy.md"
    policy.write_text("Current policy")
    sha = "a" * 40
    static = local.check_inputs(tmp_path, tmp_path, sha, policy=policy)
    with pytest.raises(RuntimeError, match="Windows x64 package evidence"):
        local.verify_receipt(tmp_path, tmp_path, sha, static, policy, require_windows=True)

    asset = tmp_path / "release/fixture.zip"
    asset.parent.mkdir()
    asset.write_bytes(b"package")
    manifest = asset.with_name(asset.name + ".manifest.json")
    manifest.write_bytes(b"manifest")
    sbom = asset.with_name(local.package_sbom(asset.name))
    sbom.write_bytes(b"SBOM")

    def windows(report, inputs):
        smoke = report.with_name("windows-x64-smoke.json")
        smoke.write_bytes(b"processor smoke")
        return {"package": "release/fixture.zip", "sha256": local._file_sha256(asset),
                "smoke": smoke.name, "smokeSha256": local._file_sha256(smoke),
                "packageManifestSha256": local._file_sha256(manifest), "sbomSha256": local._file_sha256(sbom)}

    report = local.check_inputs(tmp_path, tmp_path, sha, policy=policy, windows=windows)
    local.verify_receipt(tmp_path, tmp_path, sha, report, policy, require_windows=True)
    for artifact in (asset, manifest, sbom, report.with_name("windows-x64-smoke.json")):
        original = artifact.read_bytes()
        artifact.write_bytes(b"changed bytes")
        with pytest.raises(RuntimeError, match="receipt bytes changed"):
            local.verify_receipt(tmp_path, tmp_path, sha, report, policy)
        artifact.write_bytes(original)
    policy.write_text("Revised policy")
    with pytest.raises(RuntimeError, match="receipt is stale"):
        local.verify_receipt(tmp_path, tmp_path, sha, report, policy)


def test_release_workflow_changes_require_real_artifact_evidence_at_pr_intake(tmp_path, monkeypatch):
    def git(repo, command, *args):
        if command == "diff":
            return b".github/workflows/release.yml\0webui/package-lock.json\0"
        return b"b" * 40

    monkeypatch.setattr(local, "_git", git)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {})
    policy = tmp_path / "policy.md"
    policy.write_text("Current policy")
    sha = "a" * 40
    plan = local.plan_release_checks(tmp_path, sha)
    assert plan["requiredEvidence"] == [
        "android-apk-admission", "android-apk-runtime", "android-native-shells", "candidate-assembly", "inputs",
        "native-release-packages", "oci-release-images", "windows-x64",
    ]
    receipt = local.check_inputs(tmp_path, tmp_path, sha, policy=policy)
    local.verify_receipt(tmp_path, tmp_path, sha, receipt, policy, for_pr=True)
    with pytest.raises(RuntimeError, match="Full local candidate still requires evidence for "
                       "android-apk-admission, android-apk-runtime, android-native-shells, candidate-assembly, native-release-packages, "
                       "oci-release-images, windows-x64"):
        local.verify_receipt(tmp_path, tmp_path, sha, receipt, policy, require_full_candidate=True)


COMPLETE_RELEASE = {"native-release-packages", "oci-release-images", "android-apk-admission",
                    "android-apk-runtime", "android-native-shells", "candidate-assembly"}


@pytest.mark.parametrize(("path", "required"), [
    ("tools/check_release_preflight.py", COMPLETE_RELEASE),
    ("tools/ci-toolchain.json", COMPLETE_RELEASE),
    ("tools/requirements-ci.txt", COMPLETE_RELEASE),
    ("tools/build_webui.py", COMPLETE_RELEASE),
    ("tools/package_release_zip.py", COMPLETE_RELEASE),
    (".github/workflows/ci-preflight.yml", COMPLETE_RELEASE),
    ("Cargo.lock", COMPLETE_RELEASE),
    ("crates/emulebb-core/src/lib.rs", COMPLETE_RELEASE),
    ("tools/new-release-input.py", COMPLETE_RELEASE),
    ("webui/package-lock.json", {"windows-x64", "android-apk-admission", "android-apk-runtime"}),
    ("README.md", set()),
])
def test_release_plan_covers_shared_packaged_inputs(tmp_path, monkeypatch, path, required):
    def git(repo, command, *args):
        if command == "diff":
            assert "--no-renames" in args
            return path.encode() + b"\0"
        return b"b" * 40

    monkeypatch.setattr(local, "_git", git)
    assert set(local.plan_release_checks(tmp_path, "a" * 40)["requiredEvidence"]) == {"inputs"} | required


@pytest.mark.parametrize("paths", [[], ["README.md", "docs/guide.md"]])
def test_provider_without_code_changes_needs_no_proposal_pin(tmp_path, monkeypatch, paths):
    sha = "a" * 40
    batch = {"emulebb-build": {"headSha": "b" * 40, "changedPaths": paths}}
    monkeypatch.setattr(local, "_selected_sources", lambda *args, **kwargs: batch)
    monkeypatch.setattr(local, "_paths_between", lambda *args: [])

    def git(repo, command, *args):
        assert command == "rev-parse"
        return sha.encode()

    monkeypatch.setattr(local, "_git", git)
    plan = local.plan_release_checks(tmp_path, sha, proposals={"emulebb-build": tmp_path})
    assert plan["requiredEvidence"] == ["inputs"]


def test_provider_selection_fails_before_receipt_and_accepts_split_roles(tmp_path, monkeypatch):
    sha, builder, harness, old = (digit * 40 for digit in "abcd")
    proposals = {name: tmp_path / name for name in ("emulebb-build", "emulebb-build-tests")}
    batch = {name: {"headSha": head, "changedPaths": ["script.py"]}
             for name, head in zip(proposals, (builder, harness), strict=True)}
    pins = {"EMULEBB_BUILD_REF": old, "EMULEBB_BUILD_TESTS_REF": old}

    def git(repo, command, *args):
        if command == "rev-parse":
            return sha.encode()
        assert command == "show" and args == (f"{sha}:.github/workflows/release.yml",)
        return yaml.safe_dump({"env": pins}).encode()

    monkeypatch.setattr(local, "_git", git)
    monkeypatch.setattr(local, "_selected_sources", lambda *args, **kwargs: batch)
    monkeypatch.setattr(local, "_paths_between", lambda *args: [])
    monkeypatch.setattr(local, "_check_inputs", lambda *args: pytest.fail("started input qualification"))
    for check, args in ((local.plan_release_checks, (tmp_path,)), (local.check_inputs, (tmp_path, tmp_path))):
        with pytest.raises(RuntimeError, match="absent from the release input pins") as error:
            check(*args, sha, proposals=proposals)
        message = str(error.value)
        assert f"emulebb-build: expected {builder}" in message and f"EMULEBB_BUILD_REF={old}" in message
        assert f"emulebb-build-tests: expected {harness}" in message and f"EMULEBB_BUILD_TESTS_REF={old}" in message
        assert "EMULEBB_RELEASE_VALIDATOR_REF=<missing>" in message
        assert not (tmp_path / "reports").exists()
    pins.update(EMULEBB_RELEASE_VALIDATOR_REF=builder, EMULEBB_APK_BUILD_TESTS_REF=harness)
    plan = local.plan_release_checks(tmp_path, sha, proposals=proposals)
    assert set(plan["requiredEvidence"]) == {"inputs"} | COMPLETE_RELEASE


@pytest.mark.parametrize(("command", "code"), [
    (("merge-base", "--is-ancestor", "base", "head"), 128),
    (("diff", "--exit-code"), 1),
    (("merge-base", "--is-ancestor", "missing-head"), 1),
])
def test_proposal_git_errors_keep_their_original_diagnostics(tmp_path, monkeypatch, command, code):
    result = SimpleNamespace(returncode=code, stderr=b"fixture error", stdout=b"")
    calls = []

    def run(repo, *args):
        calls.append(args)
        return result

    monkeypatch.setattr(local, "_git_result", run)
    with pytest.raises(RuntimeError, match="fixture error"):
        local._git(tmp_path, *command)
    assert calls == [command]


def test_release_planning_distinguishes_merged_companions_from_divergent_topics(tmp_path):
    repo = tmp_path / "emulebb-build-tests"
    repo.mkdir()

    def git(*args):
        return local._git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                          *args).decode().strip()

    git("init", "--quiet")
    tree = git("write-tree")
    base = git("commit-tree", tree, "-m", "Base")
    topic = git("commit-tree", tree, "-p", base, "-m", "Proposal")
    other = git("commit-tree", tree, "-p", base, "-m", "Separate work")
    merged = git("commit-tree", tree, "-p", base, "-p", topic, "-m", "Merge proposal")

    # Identical file content does not establish ancestry in either direction.
    with pytest.raises(RuntimeError, match="already contains proposal") as failure:
        local._paths_between(repo, merged, topic)
    assert all(value in str(failure.value) for value in
               (repo.name, merged, topic, "fast-forward", "new release input receipt"))
    with pytest.raises(RuntimeError, match="diverged from base"):
        local._paths_between(repo, merged, other)
    unrelated = git("commit-tree", tree, "-m", "Unrelated history")
    with pytest.raises(RuntimeError, match="diverged from base"):
        local._paths_between(repo, merged, unrelated)
    with pytest.raises(RuntimeError, match="git merge-base --is-ancestor"):
        local._paths_between(repo, merged, "f" * 40)
    assert local._paths_between(repo, merged, merged) == []
    assert local._paths_between(repo, base, topic) == []


def test_pr_intake_requires_the_same_pushed_batch_and_remote_base(tmp_path, monkeypatch):
    rust_sha, base_sha, harness_sha = (digit * 40 for digit in "abc")
    branch = "refs/heads/chore/release-gate"
    rust = tmp_path / "workstreams/emulebb-rust"
    harness = tmp_path / "workstreams/emulebb-build-tests"
    proposals = {repo.name: repo for repo in (rust, harness)}
    heads = {rust: rust_sha, harness: harness_sha}
    remote = {rust: (base_sha, rust_sha), harness: (base_sha, harness_sha)}

    def git(repo, command, *args):
        if command == "status":
            return b""
        if command == "symbolic-ref":
            return branch.encode()
        if command == "rev-parse":
            return (heads[repo] if args == ("HEAD",) else base_sha).encode()
        if command == "diff":
            return b"scripts/smoke-rust-release-package.py\0" if repo == harness else b"README.md\0"
        if command == "show":
            return yaml.safe_dump({"env": pins}).encode()
        if command == "ls-remote":
            remote_base, remote_head = remote[repo]
            return f"{remote_base}\trefs/heads/main\n{remote_head}\t{branch}\n".encode()
        assert command == "merge-base"
        return b""

    monkeypatch.setattr(local, "_git", git)
    pins = {"EMULEBB_BUILD_TESTS_REF": harness_sha, "EMULEBB_APK_BUILD_TESTS_REF": "d" * 40}
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {"pins": pins})
    plan = local.plan_release_checks(tmp_path, rust_sha, proposals=proposals)
    assert set(plan["requiredEvidence"]) == {"inputs"} | COMPLETE_RELEASE
    assert plan["proposals"][harness.name]["headSha"] == harness_sha
    receipt = local.check_inputs(tmp_path, tmp_path, rust_sha, proposals=proposals)
    assert local.verify_receipt(tmp_path, tmp_path, rust_sha, receipt, None, for_pr=True, proposals=proposals) == plan
    remote[harness] = ("d" * 40, harness_sha)
    with pytest.raises(RuntimeError, match="remote base or pushed proposal changed"):
        local.verify_receipt(tmp_path, tmp_path, rust_sha, receipt, None, for_pr=True, proposals=proposals)
    remote[harness] = (base_sha, "d" * 40)
    with pytest.raises(RuntimeError, match="remote base or pushed proposal changed"):
        local.verify_receipt(tmp_path, tmp_path, rust_sha, receipt, None, for_pr=True, proposals=proposals)
    heads[harness] = "d" * 40
    with pytest.raises(RuntimeError, match="does not match the selected batch revisions"):
        local.verify_receipt(tmp_path, tmp_path, rust_sha, receipt, None, for_pr=True, proposals=proposals)


@pytest.mark.parametrize("separate", [False, True])
def test_native_inventory_is_reverified_and_does_not_stand_for_candidate_assembly(
        tmp_path, monkeypatch, separate, matched_profiles):
    sha = "a" * 40
    version = f"1.2.3-nightly.20000101.g{sha}"
    release = tmp_path / "release" / f"rust-v{version}"
    release.mkdir(parents=True)
    policy = tmp_path / "policy.md"
    policy.write_text("policy", encoding="utf-8")
    pins = dict.fromkeys(("EMULEBB_BUILD_REF", "EMULEBB_BUILD_TESTS_REF", "EMULEBB_TOOLING_REF",
                         "MINIUPNP_REF", "PCPNATPMP_REF"), "b" * 40)

    def git(repo, command, *args):
        if command == "show":
            return b'[workspace.package]\nversion = "1.2.3"\n'
        if command == "diff":
            return b".github/workflows/release.yml\0"
        return b"b" * 40

    def verify(root, smoke, **identity):
        assert identity["version"] == version and identity["channel"] == "nightly"
        return [{"sha256": local._file_sha256(smoke)}]

    monkeypatch.setattr(local, "_git", git)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {"pins": pins})
    monkeypatch.setattr(local, "verify_local_native_packages", verify)
    platforms = tuple(local.package_layout(version))
    dirs = tuple((platform, tmp_path / "imported" / platform / release.name if separate else release)
                 for platform in platforms)
    smoke_paths = []
    for platform, directory in dirs:
        directory.mkdir(parents=True, exist_ok=True)
        smoke = directory / f"emulebb-rust-v{version}-package-smoke-{platform}.json"
        smoke.write_bytes(b"retained smoke")
        smoke_paths.append(smoke)
    options = {"native_platform_dirs": dirs} if separate else {"native_release_dir": release}
    if separate:
        for invalid in (dirs[:-1], dirs + (dirs[0],)):
            with pytest.raises(RuntimeError, match="one directory per supported platform"):
                local.check_inputs(tmp_path, tmp_path, sha, native_platform_dirs=invalid, policy=policy)
    report = local.check_inputs(tmp_path, tmp_path, sha, policy=policy, **options)
    local.verify_receipt(tmp_path, tmp_path, sha, report, policy, require_windows=True)
    with pytest.raises(RuntimeError, match="android-apk-admission, android-apk-runtime, android-native-shells, "
                       "candidate-assembly, oci-release-images$"):
        local.verify_receipt(tmp_path, tmp_path, sha, report, policy, require_full_candidate=True)
    smoke_paths[0].write_bytes(b"changed smoke")
    with pytest.raises(RuntimeError, match="native release package inventory bytes changed"):
        local.verify_receipt(tmp_path, tmp_path, sha, report, policy)


def test_local_prepared_inventory_requires_each_native_cpu_execution(tmp_path, monkeypatch):
    from emule_workspace import local_release_prepared_linux as prepared

    sha = "a" * 40
    version = "1.2.3-beta.2.nightly.20000101.g" + sha
    release = tmp_path / f"rust-v{version}"
    release.mkdir()
    pins = dict.fromkeys(("EMULEBB_BUILD_REF", "EMULEBB_BUILD_TESTS_REF", "EMULEBB_TOOLING_REF",
                         "MINIUPNP_REF", "PCPNATPMP_REF"), "b" * 40)
    inputs = {"pins": pins, "localPreparedImage": {"architecture": "amd64"}}
    monkeypatch.setattr(local, "_local_release_version", lambda *args: version)
    monkeypatch.setattr(local, "verify_local_native_packages", lambda *args, **kwargs: [])
    calls = []

    def verify(output, directory, **selection):
        assert output == tmp_path and directory == release
        assert selection["builder_repo"] == tmp_path / "repos/emulebb-build" and selection["inputs"] is inputs
        calls.append(selection["architecture"])
        return {"executionSha256": selection["architecture"]}

    monkeypatch.setattr(prepared, "verify_local_image_packages", verify)
    result = local.qualify_native_release_packages(tmp_path, tmp_path, sha, inputs, release)
    assert calls == ["amd64", "arm64"]
    assert result["localPreparedPackages"] == {"linux-x64": {"executionSha256": "amd64"},
                                                "linux-arm64": {"executionSha256": "arm64"}}


def test_oci_receipt_requires_native_inventory_and_rechecks_the_retained_paths(tmp_path, monkeypatch, matched_profiles):
    sha = "a" * 40
    native = {"releaseDirs": {"linux-x64": "native"}, "version": "1.2.3", "platforms": {}}
    native_dir = tmp_path / "native"
    archive = tmp_path / "debian.oci.tar"
    proof = tmp_path / "debian-amd64-security.json"
    archive.write_bytes(b"retained image")
    proof.write_bytes(b"retained smoke")
    archives = (("debian", archive),)
    reports = (("debian", "amd64", proof),)
    monkeypatch.setattr(local, "_git", lambda *args: b"b" * 40)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {})

    def verify_native(*args):
        assert args[-1] in (native_dir, (("linux-x64", native_dir),))
        return native

    def verify_oci(workspace, output, source, inputs, evidence, images, validations):
        assert (output, source, evidence, images, validations) == (tmp_path, sha, native, archives, reports)
        return {"images": {"debian": {"archive": archive.name, "archiveSha256": local._file_sha256(archive),
                "reports": {"amd64": {"path": proof.name, "sha256": local._file_sha256(proof)}}}}}

    monkeypatch.setattr(local, "qualify_native_release_packages", verify_native)
    monkeypatch.setattr(local, "qualify_oci_release_images", verify_oci)
    with pytest.raises(ValueError, match="exact native package inventory"):
        local.check_inputs(tmp_path, tmp_path, sha, oci_archives=archives, oci_reports=reports)
    report = local.check_inputs(tmp_path, tmp_path, sha, native_release_dir=native_dir,
                                oci_archives=archives, oci_reports=reports)
    local.verify_receipt(tmp_path, tmp_path, sha, report, None)
    proof.write_bytes(b"changed lifecycle report")
    with pytest.raises(RuntimeError, match="Local OCI release image or validation evidence bytes changed"):
        local.verify_receipt(tmp_path, tmp_path, sha, report, None)


def test_linux_receipt_requires_gnu_and_musl_and_rechecks_artifacts(tmp_path, monkeypatch, matched_profiles):
    sha = "a" * 40
    pins = dict.fromkeys(("EMULEBB_BUILD_REF", "EMULEBB_BUILD_TESTS_REF", "EMULEBB_TOOLING_REF",
                         "MINIUPNP_REF", "PCPNATPMP_REF"), "b" * 40)

    def git(repo, command, *args):
        if command == "show":
            return b'[workspace.package]\nversion = "1.2.3"\n' if args[0].endswith("Cargo.toml") else b"openapi"
        if command == "diff":
            return b".github/workflows/release.yml\0"
        return b"b" * 40

    def verify(output, archive, smoke, **options):
        assert options["contract"] == b"openapi"
        return {"architecture": options["architecture"], "libc": options["libc"], "version": options["version"],
                "archive": archive.name, "smoke": smoke.name, "archiveSha256": local._file_sha256(archive)}

    monkeypatch.setattr(local, "_git", git)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {"pins": pins, "openapiSha256": "c" * 64})
    monkeypatch.setattr(local, "verify_local_linux_archive", verify)
    proof = []
    for libc in ("gnu", "musl"):
        archive = tmp_path / f"emulebb-rust-v1.2.3-linux-amd64-{libc}.tar.zst"
        archive.write_bytes(libc.encode())
        proof.append((archive, tmp_path / f"{libc}-smoke.json"))
    policy = tmp_path / "policy.md"
    policy.write_text("policy")
    with pytest.raises(RuntimeError, match="requires one matching GNU/musl pair"):
        local.check_inputs(tmp_path, tmp_path, sha, policy=policy, linux=tuple(proof[:1]))
    receipt = local.check_inputs(tmp_path, tmp_path, sha, policy=policy, linux=tuple(proof))
    local.verify_receipt(tmp_path, tmp_path, sha, receipt, policy)
    with pytest.raises(RuntimeError, match="native-release-packages, oci-release-images$"):
        local.verify_receipt(tmp_path, tmp_path, sha, receipt, policy, require_full_candidate=True)
    proof[1][0].write_bytes(b"changed")
    with pytest.raises(RuntimeError, match="Local Linux release proof bytes changed"):
        local.verify_receipt(tmp_path, tmp_path, sha, receipt, policy)


def test_pr_receipt_rejects_changed_static_pin_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(local, "_git", lambda *args: b"b" * 40)
    expected = {"pins": {"EMULEBB_BUILD_REF": "a" * 40}}
    monkeypatch.setattr(local, "_check_inputs", lambda *args: expected)
    receipt = local.check_inputs(tmp_path, tmp_path, "c" * 40)
    expected["pins"]["EMULEBB_BUILD_REF"] = "d" * 40
    with pytest.raises(RuntimeError, match="input evidence differs from the selected sources and pins"):
        local.verify_receipt(tmp_path, tmp_path, "c" * 40, receipt, None, for_pr=True)


def test_android_native_shell_receipt_rechecks_retained_paths(tmp_path, monkeypatch, matched_profiles):
    sha = "a" * 40
    directories = tuple((abi, tmp_path / abi) for abi in local.android_package.TARGETS)
    for _abi, directory in directories:
        directory.mkdir()
        (directory / "payload").write_bytes(b"retained archive")
    monkeypatch.setattr(local, "_git", lambda *args: b"b" * 40)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: {})

    def verify(workspace, output, source, inputs, supplied):
        assert (workspace, output, source, supplied) == (tmp_path, tmp_path, sha, directories)
        return {"directories": {abi: path.name for abi, path in supplied},
                "packages": [local._file_sha256(path / "payload") for _abi, path in supplied]}

    monkeypatch.setattr(local, "qualify_android_shells", verify)
    receipt = local.check_inputs(tmp_path, tmp_path, sha, android_shell_dirs=directories)
    local.verify_receipt(tmp_path, tmp_path, sha, receipt, None)
    (directories[0][1] / "payload").write_bytes(b"changed")
    with pytest.raises(RuntimeError, match="native shell evidence bytes changed"):
        local.verify_receipt(tmp_path, tmp_path, sha, receipt, None)


@pytest.fixture
def staged_apk(tmp_path, monkeypatch, matched_profiles):
    output = tmp_path / "output"
    rust_sha = "a" * 40
    version = "0.1.0-beta.2.nightly.20000101.gaaaaaaa"
    pins = {
        "EMULEBB_APK_BUILD_REF": "b" * 40,
        "EMULEBB_APK_BUILD_TESTS_REF": "c" * 40,
        "EMULEBB_TOOLING_REF": "d" * 40,
        "MINIUPNP_REF": "e" * 40,
        "PCPNATPMP_REF": "f" * 40,
    }
    inputs = {"pins": pins, "apkSignerSha256": "0" * 64}
    release = output / "packages/rust-android-apk" / version
    release.mkdir(parents=True)
    names = local.android_apk.public_names(version)
    apk, manifest, sbom = (release / names[key] for key in ("apk", "manifest", "sbom"))
    apk.write_bytes(b"local APK fixture")
    sbom.write_text('{"spdxVersion": "SPDX-2.3"}', encoding="utf-8")
    payload = {
        "apk": {"path": apk.name, "sha256": local._file_sha256(apk)},
        "buildIdentity": {"sourceRevision": rust_sha, "version": version, "channel": "nightly"},
        "source": {name: {"commit": sha} for name, sha in local._release_materials(
            rust_sha, pins, "EMULEBB_APK_BUILD_REF",
        ).items()},
        "signerSha256": inputs["apkSignerSha256"], "sourceDirty": False,
        "origin": "local-development", "workflow": None, "runtimeExecution": "not-run",
        "versionCode": 123, "sbom": sbom.name, "sbomSha256": local._file_sha256(sbom),
    }
    expected_signer = inputs["apkSignerSha256"]

    def git(repo, command, *args):
        if command == "show":
            return b'[workspace.package]\nversion = "0.1.0-beta.2"\n'
        if command == "diff":
            return b"android/build.gradle.kts\0"
        return b"b" * 40

    def checkout(repo, revision, destination):
        assert repo == tmp_path / "repos/emulebb-build-tests"
        assert revision == pins["EMULEBB_APK_BUILD_TESTS_REF"]
        destination.mkdir()

    def load_harness(path):
        assert Path(path).is_relative_to(output / "tmp")
        assert Path(path).name == "android_apk_lifecycle.py"

        def admit(root, name, *, source_sha, manifest_sha256, expected_cert_sha256):
            assert root == release and name == manifest.name
            assert source_sha == rust_sha and expected_cert_sha256 == expected_signer
            assert manifest_sha256 == local._file_sha256(manifest)
            return json.loads(manifest.read_bytes())

        return {"admit_payload": admit}

    monkeypatch.setattr(local, "_git", git)
    monkeypatch.setattr(local, "_checkout", checkout)
    monkeypatch.setattr(local, "_checked_checkout", lambda root, revision, label: root)
    monkeypatch.setattr(local.runpy, "run_path", load_harness)
    monkeypatch.setattr(local, "_check_inputs", lambda *args: inputs)

    def admit(options, **overrides):
        nonlocal expected_signer
        expected_signer = options.get("localApkSignerSha256", inputs["apkSignerSha256"])
        manifest.write_text(json.dumps(payload), encoding="utf-8")
        expected = {"manifest": manifest, "manifest_sha256": local._file_sha256(manifest),
                    "apk_sha256": local._file_sha256(apk), "version_code": 123, **overrides}
        return local.admit_local_apk(tmp_path, output, rust_sha, options, **expected)

    return output, rust_sha, (apk, manifest, sbom), payload, admit


def test_unpublished_apk_is_bound_to_independent_candidate_signer(tmp_path, staged_apk, monkeypatch):
    output, sha, _, payload, admit = staged_apk
    production_inputs = local._check_inputs()
    production = production_inputs["apkSignerSha256"]
    local_signer = "c" * 64
    payload["signerSha256"] = local_signer
    with pytest.raises(RuntimeError, match="selected local release identity"):
        admit(production_inputs)
    calls = []

    def inputs(*args, local_apk_signer):
        calls.append(local_apk_signer)
        return {**production_inputs, "localApkSignerSha256": local_apk_signer}

    monkeypatch.setattr(local, "_check_inputs", inputs)
    receipt = local.check_inputs(tmp_path, output, sha, local_apk_signer=local_signer, apk=admit)
    local.verify_receipt(tmp_path, output, sha, receipt, None, require_apk=True)
    assert calls == [local_signer, local_signer]
    saved = json.loads(receipt.read_bytes())
    assert saved["publicationEligible"] is False
    assert saved["stages"]["inputs"]["evidence"]["apkSignerSha256"] == production
    assert saved["stages"]["android-apk-admission"]["evidence"]["signerSha256"] == local_signer


def test_apk_admission_rehashes_data_and_never_satisfies_android_runtime(tmp_path, staged_apk):
    output, sha, files, _, admit = staged_apk
    policy = tmp_path / "policy.md"
    policy.write_text("Current policy", encoding="utf-8")
    report = local.check_inputs(tmp_path, output, sha, policy=policy, apk=admit)
    saved = json.loads(report.read_bytes())
    assert saved["stages"]["android-apk-admission"]["evidence"]["runtimeExecution"] == "not-run"
    assert saved["publicationEligible"] is False
    local.verify_receipt(tmp_path, output, sha, report, policy, require_apk=True)
    with pytest.raises(RuntimeError, match="still requires evidence for android-apk-runtime, android-native-shells$"):
        local.verify_receipt(tmp_path, output, sha, report, policy, require_full_candidate=True)
    for file, name in zip(files, ("apk", "manifest", "sbom"), strict=True):
        original = file.read_bytes()
        file.write_bytes(b"changed after admission")
        with pytest.raises(RuntimeError, match=f"{name} bytes changed"):
            local.verify_receipt(tmp_path, output, sha, report, policy, require_apk=True)
        file.write_bytes(original)


def test_apk_runtime_rechecks_admission_and_retained_reports_at_pr_intake(tmp_path, staged_apk, monkeypatch):
    output, sha, files, _, admit = staged_apk
    policy = tmp_path / "policy.md"
    policy.write_text("Current policy", encoding="utf-8")
    guest = output / "guest-validation.json"
    guest.write_bytes(b"runtime evidence from fixture")

    def validate(workspace, managed_output, admission, reports):
        assert managed_output == output and reports == (guest,)
        assert admission["apkSha256"] == local._file_sha256(files[0])
        return {"reports": [{"path": guest.name, "sha256": local._file_sha256(guest)}]}

    monkeypatch.setattr(local, "qualify_apk_runtime", validate)
    report = local.check_inputs(tmp_path, output, sha, policy=policy, apk=admit, apk_runtime=(guest,))
    with pytest.raises(RuntimeError, match="still requires evidence for android-native-shells$"):
        local.verify_receipt(tmp_path, output, sha, report, policy, require_full_candidate=True)
    guest.write_bytes(b"changed guest evidence")
    with pytest.raises(RuntimeError, match="Local Android runtime evidence bytes changed"):
        local.verify_receipt(tmp_path, output, sha, report, policy, for_pr=True)


@pytest.mark.parametrize("key, value, message", [
    ("origin", "github-actions", "local-development provenance"),
    ("workflow", {"runId": "1"}, "local-development provenance"),
    ("runtimeExecution", "simulated", "selected local release identity"),
    ("sourceDirty", True, "selected local release identity"),
    ("sbomSha256", "0" * 64, "SBOM does not match"),
])
def test_apk_admission_rejects_wrong_origins_and_unbound_sidecars(staged_apk, key, value, message):
    _, _, _, payload, admit = staged_apk
    payload[key] = value
    with pytest.raises(RuntimeError, match=message):
        admit(local._check_inputs())


def test_apk_admission_rejects_moved_builder_pin_or_unbound_apk_bytes(staged_apk):
    _, _, _, payload, admit = staged_apk
    with pytest.raises(RuntimeError, match="independent payload digest"):
        admit(local._check_inputs(), apk_sha256="0" * 64)
    payload["source"]["emulebbBuild"]["commit"] = "0" * 40
    with pytest.raises(RuntimeError, match="pinned production sources"):
        admit(local._check_inputs())
