from copy import deepcopy
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

import pytest
import yaml

from emule_workspace.release_candidate import _DISTRIBUTION_HARNESS
from emule_workspace.bsd_candidate import _verify_openbsd_arm64_profile, native_bsd_release_lanes
from emule_workspace.qnap_native import QDK_REVISION
from emule_workspace.rust_release_version import matches_rust_nightly
from emule_workspace.release_workflow_contract import (
    APK_PREFLIGHT_ARGUMENTS, APK_PREFLIGHT_CHECKOUTS, CHECKOUTS, RELEASE_PREFLIGHT_CHECKOUTS, RELEASE_PREFLIGHT_COMMAND,
    RELEASE_BASE_INPUTS, RELEASE_READBACK_JOB, REQUIRED_DEPENDENCIES,
    _check_distribution_jobs, _check_release_readback, _check_stable_hold, check_nightly,
    WINDOWS_X86_CANDIDATE_CONDITION, WINDOWS_X86_CANDIDATE_JOB, check_workflow,
    WINDOWS_X86_GUEST_CHECKOUTS, WINDOWS_X86_GUEST_CONDITION, WINDOWS_X86_GUEST_JOB,
)


@pytest.mark.parametrize("workflow", [
    "rust-openbsd-install.yml", "rust-netbsd-toolchain.yml", "rust-dragonfly-toolchain.yml",
    "rust-freebsd-arm64-diagnostic.yml", "rust-ibm-z-diagnostic.yml", "rust-gnu-port-guest.yml",
])
def test_release_guest_setup_uses_only_the_signed_ubuntu_sources(workflow):
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    jobs = yaml.safe_load((root / workflow).read_bytes())["jobs"]
    commands = [shlex.split(line) for job in jobs.values() for step in job.get("steps", ())
                for line in step.get("run", "").replace("\\\n", " ").splitlines()
                if line.strip().startswith("sudo apt-get ")]
    assert commands
    for command in commands:
        assert "Dir::Etc::sourcelist=/etc/apt/sources.list.d/ubuntu.sources" in command
        assert "Dir::Etc::sourceparts=-" in command


@pytest.mark.parametrize("baseline", [False, True])
def test_bsd_freeze_selects_only_the_admitted_source_tools(tmp_path, baseline):
    builder = Path(__file__).resolve().parents[1]
    action = builder / ".github/actions/freeze-bsd-source/action.yml"
    steps = yaml.safe_load(action.read_bytes())["runs"]["steps"]
    admission = next(step["run"] for step in steps if step.get("id") == "pins")
    assert "git -C rust fetch --no-tags origin refs/archive/feature/distribution-phase-4-bsd-schema147" in admission
    assert "refs/heads/feature/" not in admission
    assert 'test "$(git -C rust rev-parse FETCH_HEAD)" = "$SOURCE_SHA"' in admission
    assert 'git -C rust fetch --no-tags origin "$GITHUB_REF"' in admission
    assert 'git -C rust merge-base --is-ancestor "$SOURCE_SHA" FETCH_HEAD' in admission
    selector = next(step for step in steps if step.get("id") == "tools")
    assert selector["shell"] == "python"
    assert selector["env"]["SCHEMA147_BASELINE"] == "${{ inputs.schema147_baseline }}"
    assert selector["env"]["SOURCE_SHA"] == "${{ inputs.source_sha }}"
    pin = "1279550349faca5fbad70d7273a91a7de556f700"
    source = tmp_path / "rust/tools/ci-toolchain.json"
    source.parent.mkdir(parents=True)
    output = tmp_path / "outputs"
    current = json.loads((builder / "emule_workspace/release_assets/ci_linux/toolchain.json").read_bytes())
    tools = {"python": (builder / ".python-version").read_text().strip(),
             "node": current["node"]["version"], "npm": current["npm"]["version"], "rust": "1.101.0"}
    previous = {"python": "3.15.2", "node": "26.13.0", "npm": "11.20.0", "rust": "1.98.1"}
    expected, other = (previous, tools) if baseline else (tools, previous)

    def select(pins, sha):
        pins = pins.copy()
        (tmp_path / "rust/rust-toolchain.toml").write_text(
            f'[toolchain]\nchannel = "{pins.pop("rust")}"\n', encoding="utf-8",
        )
        source.write_text(json.dumps(pins), encoding="utf-8")
        output.write_text("", encoding="utf-8")
        return subprocess.run([sys.executable, "-B", "-c", selector["run"]], cwd=tmp_path, capture_output=True,
                              env={**os.environ, "GITHUB_ACTION_PATH": str(action.parent), "GITHUB_OUTPUT": str(output),
                                   "SCHEMA147_BASELINE": str(baseline).lower(), "SOURCE_SHA": sha})

    sha = pin if baseline else "b" * 40
    result = select(expected, sha)
    assert result.returncode == 0, result.stderr
    assert dict(line.split("=", 1) for line in output.read_text().splitlines()) == expected
    for key in expected:
        assert select({**expected, key: other[key]}, sha).returncode != 0
        assert not output.read_text()
    if baseline:
        assert select(expected, "b" * 40).returncode != 0
    python = next(step for step in steps if step.get("id") == "baseline-python")
    assert python["if"] == "inputs.schema147_baseline == 'true'"
    assert python["with"] == {"python-version": "${{ steps.tools.outputs.python }}", "update-environment": False}
    node = next(step for step in steps if step.get("uses", "").startswith("actions/setup-node@"))
    assert node["with"]["node-version"] == "${{ steps.tools.outputs.node }}"
    prepare = steps[-1]
    assert prepare["env"]["SOURCE_PYTHON"] == "${{ steps.baseline-python.outputs.python-path }}"
    assert prepare["env"]["NPM_VERSION"] == "${{ steps.tools.outputs.npm }}"
    assert prepare["env"]["RUST_VERSION"] == "${{ steps.tools.outputs.rust }}"
    assert 'npm install --global "npm@$NPM_VERSION"' in prepare["run"]
    installs = [shlex.split(line) for line in prepare["run"].splitlines()
                if line.strip().startswith("rustup toolchain install ")]
    assert len(installs) == 1
    assert installs[0][3] == "$RUST_VERSION"
    assert "--no-self-update" in installs[0]
    assert '"$SOURCE_PYTHON" -B -m emule_workspace.bsd_native_source prepare' in prepare["run"]


def test_native_bsd_workflow_matches_explicit_openbsd_arm64_deferrals():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-bsd-stable-candidates.yml"
    jobs = yaml.safe_load(workflow.read_bytes())["jobs"]
    lanes = native_bsd_release_lanes("0.1.2")
    assert {lane for lane in lanes if "if" in jobs[lane]} == {"openbsd-arm64"}
    clauses = jobs["openbsd-arm64"]["if"].split(" && ")
    versions = []
    for clause in clauses:
        match = re.fullmatch(r"inputs\.release_version != '([0-9]+\.[0-9]+\.[0-9]+)'", clause)
        assert match is not None
        versions.append(match[1])
    assert versions == ["0.1.0"]
    assert native_bsd_release_lanes("0.1.1") == lanes
    for version in versions:
        assert set(lanes) - set(native_bsd_release_lanes(version)) == {"openbsd-arm64"}


@pytest.mark.parametrize(("platform", "workflow", "job", "artifacts"), [
    ("openbsd", "rust-openbsd-install.yml", "install",
     {"installed-guest", "native-toolchain", "guest-failure", "native-package"}),
    ("netbsd", "rust-netbsd-toolchain.yml", "native",
     {"kvm-no-serial", "native-toolchain", "native-package", "failure"}),
    ("dragonfly", "rust-dragonfly-toolchain.yml", "native", {"native-toolchain", "native-package"}),
])
def test_native_bsd_baseline_artifacts_preserve_both_numeric_ids(platform, workflow, job, artifacts):
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    calls = yaml.safe_load((root / "rust-bsd-stable-candidates.yml").read_bytes())["jobs"]
    worker = yaml.safe_load((root / workflow).read_bytes())
    lane = f"{platform}-x64"
    baseline = calls[f"{lane}-baseline"]
    selected = calls[lane]
    assert baseline["uses"] == selected["uses"] == f"./.github/workflows/{workflow}"
    assert baseline["with"]["schema147_baseline"] is True
    assert "schema147_baseline" not in selected["with"]
    assert selected["with"]["baseline_artifact_id"] == (
        "${{ needs." + lane + "-baseline.outputs.package_artifact_id }}")
    assert worker[True]["workflow_call"]["outputs"]["package_artifact_id"]["value"] == (
        "${{ jobs." + job + ".outputs.package_artifact_id }}")
    assert worker["jobs"][job]["outputs"]["package_artifact_id"] == "${{ steps.native-artifact.outputs.artifact-id }}"

    role = "${{ inputs.schema147_baseline && '-baseline' || '' }}"
    attempt = "${{ github.run_attempt }}"
    names = set()
    for step in worker["jobs"][job]["steps"]:
        if not step.get("uses", "").startswith("actions/upload-artifact@"):
            continue
        name = step["with"]["name"].replace("${{ inputs.architecture }}", "x64")
        if name == "openbsd-arm64-compile-host-" + attempt:
            assert step["if"] == "${{ !cancelled() && inputs.compile_probe }}"
            continue
        if name.startswith("netbsd-arm64-build-scratch"):
            assert role not in name
            continue
        names.add(name)
    assert names == {f"{lane}-{artifact}{role}-{attempt}" for artifact in artifacts}

    def latest_ids(entries):
        # download-artifact's ID path lists latest: true before matching IDs.
        # The toolkit deduplicates by name after sorting descending numeric ID.
        latest = {}
        for identifier, name in sorted(entries, reverse=True):
            latest.setdefault(name, identifier)
        return set(latest.values())

    selected_id, baseline_id = 17055224593, 17055278997
    common = next(name for name in names if "-native-package" in name).replace(attempt, "1")
    selected_name = common.replace(role, "")
    baseline_name = common.replace(role, "-baseline")
    legacy = [(selected_id, selected_name), (baseline_id, selected_name)]
    repaired = [(selected_id, selected_name), (baseline_id, baseline_name)]
    for entries in (legacy, list(reversed(legacy))):
        assert latest_ids(entries) == {baseline_id}
    for entries in (repaired, list(reversed(repaired))):
        assert latest_ids(entries) == {selected_id, baseline_id}


def test_openbsd_compiler_preparation_checks_the_pinned_builder_checkout():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-openbsd-install.yml"
    steps = yaml.safe_load(workflow.read_bytes())["jobs"]["install"]["steps"]
    builder = next(step for step in steps if step.get("with", {}).get("path") == "builder")
    harness = next(step for step in steps if step.get("with", {}).get("path") == "harness")
    selection = next(step for step in steps if step["name"] == "Select the admitted Builder and Harness revisions")
    preparation = next(step for step in steps if "emule_workspace.openbsd_native_inputs" in step.get("run", ""))

    assert builder["with"]["ref"] == (
        "${{ github.repository == 'emulebb/emulebb-build' && github.sha || 'refs/heads/main' }}")
    assert harness["with"]["ref"] == "refs/heads/main"
    for checkout in (builder, harness):
        assert checkout["with"]["fetch-depth"] == 0
        assert checkout["with"]["persist-credentials"] is False
        assert steps.index(checkout) < steps.index(selection)
    assert steps.index(selection) < steps.index(preparation)
    admission = steps[0]["run"]
    assert 'test "$BUILDER_SHA" = "$RESOLVED_BUILDER"' in admission
    script = selection["run"]
    builder_checkout = script.index('git -C builder checkout --detach --quiet "$BUILDER_SHA"')
    assert script.index('git -C builder merge-base --is-ancestor "$BUILDER_SHA" HEAD') < builder_checkout
    assert script.index('test "$(git -C builder rev-parse HEAD)" = "$BUILDER_SHA"') > builder_checkout
    harness_checkout = script.index('git -C harness checkout --detach --quiet "$HARNESS_SHA"')
    assert script.index('if [[ "$GITHUB_REPOSITORY" == emulebb/emulebb-build ]]') < script.index(
        'git -C harness fetch --no-tags origin "refs/heads/$GITHUB_REF_NAME"') < script.index(
        'git -C harness merge-base --is-ancestor "$HARNESS_SHA" FETCH_HEAD') < harness_checkout
    assert script.index('git -C harness merge-base --is-ancestor "$HARNESS_SHA" HEAD') < harness_checkout
    assert script.index('test "$(git -C harness rev-parse HEAD)" = "$HARNESS_SHA"') > harness_checkout
    assert preparation["working-directory"] == "builder"
    assert 'test "$(git rev-parse HEAD)" = "$BUILDER_SHA"' in preparation["run"].splitlines()


@pytest.mark.parametrize(("workflow", "job"), [
    ("rust-openbsd-install.yml", "install"),
    ("rust-freebsd-arm64-diagnostic.yml", "native-package"),
])
def test_bsd_producers_admit_trusted_cache_scope_before_starting_a_runner(workflow, job):
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    admission = yaml.safe_load((root / workflow).read_bytes())["jobs"][job]["if"]
    assert "github.event_name == 'workflow_dispatch'" in admission
    assert "github.ref_name != github.event.repository.default_branch" in admission
    assert "github.repository == 'emulebb/emulebb-build' && inputs.builder_sha == ''" in admission
    assert "github.repository == 'emulebb/emulebb-rust' && inputs.builder_sha != ''" in admission
    assert "github.workflow_ref == format('emulebb/emulebb-rust/.github/workflows/release.yml@{0}', github.ref)" in admission
    assert "(github.ref == 'refs/heads/main' || github.event.inputs.stable_rehearsal == 'true')" in admission


def test_openbsd_jobs_use_platform_limits_and_only_sample_the_explicit_probe():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-openbsd-install.yml"
    job = yaml.safe_load(workflow.read_bytes())["jobs"]["install"]
    guest = next(step["run"] for step in job["steps"] if step.get("id") == "guest")

    assert job["timeout-minutes"] == "${{ (inputs.trusted_self_hosted || inputs.rehearsal_self_hosted) && 7200 || 360 }}"
    assert all("timeout-minutes" not in step for step in job["steps"])
    assert "deadline=32400" not in guest and "deadline=20700" not in guest
    assert "deadline=3600" in guest.split('elif [[ "$COMPILE_PROBE" == true ]]; then', 1)[1]


def test_openbsd_arm64_capacity_is_admitted_before_checkouts_and_used_at_guest_boot():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-openbsd-install.yml"
    steps = yaml.safe_load(workflow.read_bytes())["jobs"]["install"]["steps"]
    capacity = next(step for step in steps if step.get("id") == "arm64-build-capacity")
    assert capacity["if"] == "inputs.architecture == 'arm64' && inputs.source_sha != ''"
    assert steps[0]["id"] == "authority"
    assert steps.index(capacity) < next(i for i, step in enumerate(steps) if step.get("uses"))
    assert 'host_cpus < guest_cpus || host_memory_kib <= guest_memory_kib' in capacity["run"]
    assert 'printf \'guest_cpus=%s\\n\'' in capacity["run"]
    guest = next(step for step in steps if step.get("id") == "guest")
    assert guest["env"]["ADMITTED_GUEST_CPUS"] == "${{ steps.arm64-build-capacity.outputs.guest_cpus }}"
    assert '--compile-probe "$ADMITTED_GUEST_CPUS"' in guest["run"]
    assert '--package-cpus "$ADMITTED_GUEST_CPUS"' in guest["run"]


@pytest.mark.parametrize(("trusted", "probe", "cpus", "memory_gib", "expected"), [
    (True, False, 8, 38, 6),
    (True, False, 7, 38, 4),
    (True, False, 8, 16, 4),
    (False, False, 8, 38, 4),
    (False, True, 8, 38, 3),
    (True, False, 3, 38, None),
    (True, False, 8, 10, None),
])
def test_openbsd_arm64_guest_profile_reserves_host_capacity(tmp_path, trusted, probe, cpus, memory_gib, expected):
    bash = shutil.which("bash")
    if not bash or (os.name == "nt" and not Path(bash).with_name("sh.exe").exists()):
        pytest.skip("requires Bash on the test host")
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-openbsd-install.yml"
    steps = yaml.safe_load(workflow.read_bytes())["jobs"]["install"]["steps"]
    capacity = next(step for step in steps if step.get("id") == "arm64-build-capacity")
    script = capacity["run"].replace('host_cpus="$(nproc)"', f"host_cpus={cpus}")
    script, replaced = re.subn(r"(?m)^host_memory_kib=.*$", f"host_memory_kib={memory_gib * 1024**2}", script)
    assert replaced == 1 and "nproc" not in script
    env = {**os.environ, "RUNNER_TEMP": ".", "GITHUB_OUTPUT": "capacity", "TRUSTED_SELF_HOSTED": str(trusted).lower(),
           "COMPILE_PROBE": str(probe).lower(), "HARNESS_SELECTION": "arm64-probe:fixture" if probe else "fixture"}
    result = subprocess.run([bash, "-c", script], env=env, cwd=tmp_path, capture_output=True, text=True)
    if expected is None:
        assert result.returncode != 0 and "requires its requested CPU" in result.stdout
        assert not (tmp_path / "capacity").exists()
    else:
        assert result.returncode == 0, result.stderr
        admission = (tmp_path / "capacity").read_text().strip()
        assert admission == f"guest_cpus={expected}"
        if not probe:
            _verify_openbsd_arm64_profile({"kernel": "GENERIC.MP", "onlineCpus": int(admission.split("=")[1])})
        guest_gib = 14 if expected == 6 else 10
        assert f"memory KiB={guest_gib * 1024**2}" in result.stdout


def test_openbsd_self_hosted_runners_are_opt_in_only_for_stable_arm64():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    stable = yaml.safe_load((root / "rust-bsd-stable-candidates.yml").read_bytes())["jobs"]
    arm64 = stable["openbsd-arm64"]["with"]
    assert arm64["architecture"] == "arm64" and arm64["release_channel"] == "stable"
    assert arm64["source_sha"] == "${{ inputs.source_sha }}"
    assert arm64["trusted_self_hosted"] == (
        "${{ github.workflow_ref == 'emulebb/emulebb-rust/.github/workflows/release.yml@refs/heads/main' && "
        "vars.EMULEBB_OPENBSD_ARM64_SELF_HOSTED == 'true' }}")
    reviewed = "vars.EMULEBB_OPENBSD_ARM64_REHEARSAL == format('{0}@{1}', github.ref, github.sha)"
    assert " ".join(arm64["rehearsal_self_hosted"].split()) == (
        "${{ github.ref != 'refs/heads/main' && github.event_name == 'workflow_dispatch' && "
        "github.event.inputs.stable_rehearsal == 'true' && github.event.inputs.platform_profile == 'full' && "
        "github.event.inputs.ref == github.sha && inputs.source_sha == github.sha && " + reviewed + " }}")
    workflow = yaml.safe_load((root / "rust-openbsd-install.yml").read_bytes())
    for flag in ("trusted_self_hosted", "rehearsal_self_hosted"):
        assert all(flag not in job["with"] for name, job in stable.items() if name != "openbsd-arm64")
        option = workflow[True]["workflow_call"]["inputs"][flag]
        assert option["type"] == "boolean" and option["default"] is False
    job = workflow["jobs"]["install"]
    for flag, group in (("trusted_self_hosted", "rust-release-openbsd-arm64"),
                        ("rehearsal_self_hosted", "rust-rehearsal-openbsd-arm64")):
        runner = json.dumps({"group": group, "labels": ["self-hosted", "linux", "x64"]}, separators=(",", ":"))
        assert f"inputs.{flag} && fromJSON('{runner}')" in job["runs-on"]
    assert "inputs.architecture == 'arm64' && 'ubuntu-24.04-arm' || 'ubuntu-24.04'" in job["runs-on"]
    # The job gate must reject an ineligible request before a dedicated worker is allocated.
    assert " ".join(job["if"].split()).endswith(
        "&& (!inputs.trusted_self_hosted || (github.ref == 'refs/heads/main' && "
        "github.workflow_ref == 'emulebb/emulebb-rust/.github/workflows/release.yml@refs/heads/main' && "
        "github.ref_protected && !inputs.rehearsal_self_hosted)) && "
        "(!inputs.rehearsal_self_hosted || ( !inputs.trusted_self_hosted && github.repository == 'emulebb/emulebb-rust' && "
        "(startsWith(github.ref, 'refs/heads/chore/') || startsWith(github.ref, 'refs/heads/feature/') || "
        "startsWith(github.ref, 'refs/heads/fix/')) && " + reviewed + " && "
        "github.event.inputs.ref == github.sha && github.event.inputs.stable_rehearsal == 'true' && "
        "github.event.inputs.platform_profile == 'full' && github.event.inputs.publish_stable == '' && "
        "github.event.inputs.branch_diagnostic_version == '')) && "
        "(!(inputs.trusted_self_hosted || inputs.rehearsal_self_hosted) || ( inputs.builder_sha != '' && "
        "inputs.architecture == 'arm64' && inputs.release_channel == 'stable' && inputs.source_sha == github.sha && "
        "!inputs.compile_probe && !inputs.schema147_baseline && inputs.baseline_artifact_id == '' && "
        "inputs.baseline_source_sha == '' && inputs.baseline_version == ''))")
    authority = job["steps"][0]["env"]
    assert authority["REHEARSAL_RUNNER"] == "${{ inputs.rehearsal_self_hosted }}"
    assert authority["REVIEWED_SOURCE"] == "${{ vars.EMULEBB_OPENBSD_ARM64_REHEARSAL }}"
    for variable, field in (("DISPATCH_SOURCE", "ref"), ("PLATFORM_PROFILE", "platform_profile"),
                            ("STABLE_REHEARSAL", "stable_rehearsal"), ("PUBLISH_STABLE", "publish_stable"),
                            ("DIAGNOSTIC_VERSION", "branch_diagnostic_version")):
        assert authority[variable] == "${{ github.event.inputs." + field + " }}"


@pytest.mark.parametrize(("branch", "overrides", "allowed"), [
    ("chore/guest", {}, True),
    ("feature/guest", {}, True),
    ("fix/guest", {}, True),
    ("fix/guest", {"REMOTE_HEAD": "b" * 40}, False),
    ("fix/nested/guest", {}, False),
    ("fix/.guest", {}, False),
    ("fix/guest.lock", {}, False),
    ("chore/guest", {"REVIEWED_SOURCE": "refs/heads/chore/Guest@" + "a" * 40}, False),
    ("main", {}, False),
    ("main", {"REHEARSAL_RUNNER": "false", "STABLE_REHEARSAL": "false", "PUBLISH_STABLE": "rust-v0.1.1"}, True),
    ("fix/guest", {"REHEARSAL_RUNNER": "false"}, False),
    ("fix/guest", {"REVIEWED_SOURCE": "refs/heads/chore/guest@" + "a" * 40}, False),
    ("fix/guest", {"REVIEWED_SOURCE": "refs/heads/fix/guest@" + "e" * 40}, False),
    ("fix/guest", {"DISPATCH_SOURCE": "d" * 40}, False),
    ("fix/guest", {"PLATFORM_PROFILE": "windows-linux"}, False),
    ("fix/guest", {"PUBLISH_STABLE": "rust-v0.1.1"}, False),
    ("fix/guest", {"DIAGNOSTIC_VERSION": "nightly"}, False),
    ("other/guest", {}, False),
    ("fix/guest", {"STABLE_REHEARSAL": "false"}, False),
    ("fix/guest", {"SOURCE_SHA": "e" * 40}, False),
    ("fix/guest", {"GITHUB_WORKFLOW_REF": "emulebb/emulebb-rust/.github/workflows/ci.yml@refs/heads/fix/guest"}, False),
    ("fix/guest", {"RUNNER_ENVIRONMENT": "github-hosted"}, False),
])
def test_openbsd_rehearsal_authority_before_checkout(tmp_path, branch, overrides, allowed):
    bash = shutil.which("bash")
    if not bash or (os.name == "nt" and not Path(bash).with_name("sh.exe").exists()):
        pytest.skip("requires Bash on the test host")
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-openbsd-install.yml"
    authority = yaml.safe_load(workflow.read_bytes())["jobs"]["install"]["steps"][0]
    assert authority["id"] == "authority"
    ref, source, builder, harness = f"refs/heads/{branch}", "a" * 40, "b" * 40, "c" * 40
    env = {
        **os.environ, "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF_TYPE": "branch",
        "GITHUB_REF": ref, "GITHUB_REF_NAME": branch, "GITHUB_SHA": source, "GITHUB_ENV": "admitted",
        "GITHUB_REPOSITORY": "emulebb/emulebb-rust",
        "GITHUB_WORKFLOW_REF": f"emulebb/emulebb-rust/.github/workflows/release.yml@{ref}",
        "RUNNER_TEMP": ".", "RUNNER_ENVIRONMENT": "self-hosted", "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64",
        "REQUESTED_BUILDER": builder, "RESOLVED_BUILDER": builder, "BUILDER_SHA": builder,
        "HARNESS_SELECTION": harness, "TRUSTED_SELF_HOSTED": "true", "OPENBSD_ARCH": "arm64",
        "RELEASE_CHANNEL": "stable", "RELEASE_VERSION": "0.1.1", "SOURCE_SHA": source, "STABLE_REHEARSAL": "true",
        "COMPILE_PROBE": "false", "BASELINE_BUILD": "false", "BASELINE_VERSION": "", "BASELINE_SOURCE": "",
        "BASELINE_ID": "", "REHEARSAL_RUNNER": "true", "REVIEWED_SOURCE": f"{ref}@{source}",
        "DISPATCH_SOURCE": source, "PLATFORM_PROFILE": "full", "PUBLISH_STABLE": "", "DIAGNOSTIC_VERSION": "",
        **overrides,
    }
    # Keep these fixtures offline while exercising the exact topic and remote-head comparison.
    git = r"""
    git() {
        test "$*" = "ls-remote --exit-code --refs https://github.com/emulebb/emulebb-rust.git $GITHUB_REF" || return 1
        printf '%s\t%s\n' "${REMOTE_HEAD:-$GITHUB_SHA}" "$GITHUB_REF"
    }
    """
    result = subprocess.run([bash, "-c", git + authority["run"]], env=env, cwd=tmp_path, capture_output=True, text=True)
    if allowed:
        assert result.returncode == 0, result.stderr
        assert f"HARNESS_SHA={harness}" in (tmp_path / "admitted").read_text().splitlines()
    else:
        assert result.returncode != 0 and not (tmp_path / "admitted").exists()


def test_openbsd_dedicated_runners_share_capacity_tools_and_guest_budget():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-openbsd-install.yml"
    job = yaml.safe_load(workflow.read_bytes())["jobs"]["install"]
    assert job["env"]["TRUSTED_SELF_HOSTED"] == "${{ inputs.trusted_self_hosted || inputs.rehearsal_self_hosted }}"
    assert "(inputs.trusted_self_hosted || inputs.rehearsal_self_hosted) && 7200" in job["timeout-minutes"]
    steps = {step["name"]: step for step in job["steps"]}
    hosted_tools = steps["Install QEMU from the signed Ubuntu package repositories"]
    assert hosted_tools["if"] == "${{ !inputs.trusted_self_hosted && !inputs.rehearsal_self_hosted }}"
    assert "sudo apt-get" in hosted_tools["run"]
    runner_tools = steps["Verify the dedicated ARM64 guest runner tools"]
    assert runner_tools["if"] == job["env"]["TRUSTED_SELF_HOSTED"]
    assert "sudo" not in runner_tools["run"]
    assert '"$(id -u)" == 0' in runner_tools["run"]
    assert "qemu-system-aarch64 qemu-img signify-openbsd jq rustup cargo git" in runner_tools["run"]
    assert 'python -m venv "$RUNNER_TEMP/openbsd-venv"' in runner_tools["run"]
    guest = next(step for step in job["steps"] if step.get("id") == "guest")
    assert guest["env"]["RUNNER_ENVIRONMENT"] == "${{ runner.environment }}"
    key = "EMULEBB_OPENBSD_ARM64_REHEARSAL"
    assert key not in job["env"]
    assert [step for step in job["steps"] if key in step.get("env", {})] == [guest]
    assert guest["env"][key] == "${{ inputs.rehearsal_self_hosted && vars.EMULEBB_OPENBSD_ARM64_REHEARSAL || '' }}"
    assert 'qemu="$(command -v "qemu-system-$guest_cpu")"' in guest["run"]
    assert ('if [[ "$TRUSTED_SELF_HOSTED" == true ]]; then '
            'build_mode=(--package-cpus "$ADMITTED_GUEST_CPUS" --trusted-release-budget) '
            'elif [[ "$COMPILE_PROBE" == true ]]') in " ".join(guest["run"].split())


def test_netbsd_full_build_uses_the_hosted_job_limit_and_preserves_boot_probe():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-netbsd-toolchain.yml"
    job = yaml.safe_load(workflow.read_bytes())["jobs"]["native"]
    guest = next(step["run"] for step in job["steps"] if step.get("id") == "native-guest")

    assert job.get("timeout-minutes", 360) == 360
    assert all("timeout-minutes" not in step for step in job["steps"])
    assert "deadline=850" in guest
    assert "deadline=20100" not in guest


def test_bsd_source_admission_is_a_read_only_dependency_for_source_diagnostics():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    jobs = yaml.safe_load((root / "rust-distribution-candidates.yml").read_bytes())["jobs"]
    check = jobs["bsd-source-admission"]
    assert check["permissions"] == {"contents": "read"}
    assert "github.ref_name != github.event.repository.default_branch" in check["if"]
    assert "inputs.freebsd_arm64_source_sha != ''" in check["if"]
    assert "inputs.freebsd_diagnostic_architecture != 'netbsd-arm64-scratch'" in check["if"]
    assert "inputs.freebsd_diagnostic_architecture != 'netbsd-arm64-scratch-toolchain'" in check["if"]
    step, = check["steps"]
    assert "uses" not in step
    assert step["env"]["SOURCE_SHA"] == "${{ inputs.freebsd_arm64_source_sha }}"
    run = step["run"]
    assert run.count("gh api --method GET") == 3
    assert '"$repository/git/ref/heads/$branch"' in run
    assert '"$repository/compare/$SOURCE_SHA...$tip?per_page=1"' in run
    assert ".behind_by == 0" in run and ".merge_base_commit.sha == $source" in run
    assert run.index(".merge_base_commit.sha == $source") < run.index(
        'if [[ "$OPENBSD_DIAGNOSTIC" == true ]]'
    ) < run.index('"$repository/contents/Cargo.toml?ref=$SOURCE_SHA"')
    assert step["env"]["OPENBSD_DIAGNOSTIC"] == "${{ inputs.openbsd_harness_sha != '' }}"
    assert step["env"]["RELEASE_VERSION"] == "${{ inputs.release_version }}"
    assert {name for name, job in jobs.items() if job.get("needs") == "bsd-source-admission"} == {
        "openbsd-install", "netbsd-toolchain",
    }
    for name in ("openbsd-install", "netbsd-toolchain"):
        condition = jobs[name]["if"]
        assert condition.startswith("!cancelled()")
        assert "github.ref_name != github.event.repository.default_branch" in condition
        assert "inputs.freebsd_arm64_source_sha == '' || needs.bsd-source-admission.result == 'success'" in condition
    assert "inputs.freebsd_diagnostic_architecture == 'netbsd-arm64-scratch' ||" in jobs["netbsd-toolchain"]["if"]
    assert "inputs.freebsd_diagnostic_architecture == 'netbsd-arm64-scratch-toolchain' ||" in jobs["netbsd-toolchain"]["if"]


@pytest.mark.parametrize(("cargo_version", "version", "accepted"), [
    ("0.1.0", "0.1.0-nightly.20261217.g12345678", True),
    ("0.1.0-beta.2", "0.1.0-beta.2.nightly.20261217.g12345678", True),
    ("0.1.0", "0.1.0-beta.2.nightly.20261217.g12345678", False),
    ("0.1.0-beta.2", "0.1.0-nightly.20261217.g12345678", False),
    ("0.1.0", "0.1.0.nightly.20261217.g12345678", False),
    ("0.1.0", "0.1.0-nightly.20261217.g12345679", False),
    ("0.1.0", "0.1.0-nightly.202612.g12345678", False),
    ("0.1.0", "0.1.0", False),
])
def test_openbsd_diagnostic_preflight_checks_the_exact_cargo_nightly_identity(
    tmp_path, cargo_version, version, accepted,
):
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-distribution-candidates.yml"
    run = yaml.safe_load(workflow.read_bytes())["jobs"]["bsd-source-admission"]["steps"][0]["run"]
    script = run.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    cargo = tmp_path / "Cargo.toml"
    cargo.write_text(f'[workspace.package]\nversion = "{cargo_version}"\n', encoding="utf-8")
    source = "12345678" + "0" * 32
    result = subprocess.run([sys.executable, "-c", script, str(cargo), source, version], capture_output=True)
    assert (result.returncode == 0) == accepted == matches_rust_nightly(version, base=cargo_version, source=source)


def test_netbsd_release_sized_scratch_probe_is_only_available_on_nondefault_diagnostics():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    dispatch = yaml.safe_load((root / "rust-distribution-candidates.yml").read_bytes())
    choices = dispatch[True]["workflow_dispatch"]["inputs"]["freebsd_diagnostic_architecture"]["options"]
    assert "netbsd-arm64-scratch" in choices
    caller = dispatch["jobs"]["netbsd-toolchain"]
    assert "github.ref != 'refs/heads/main'" in caller["if"]
    assert "github.ref_name != github.event.repository.default_branch" in caller["if"]
    assert caller["with"]["scratch_only"] == "${{ inputs.freebsd_diagnostic_architecture == 'netbsd-arm64-scratch' }}"
    assert "startsWith(inputs.freebsd_diagnostic_architecture, 'netbsd-arm64')" in caller["with"]["architecture"]
    assert "inputs.release_version != 'unused'" in caller["with"]["release_version"]
    assert caller["with"]["source_sha"] == "${{ inputs.freebsd_arm64_source_sha }}"

    callee = yaml.safe_load((root / "rust-netbsd-toolchain.yml").read_bytes())
    assert callee[True]["workflow_call"]["inputs"]["scratch_only"]["default"] is False
    native = callee["jobs"]["native"]
    assert native["runs-on"] == "${{ inputs.architecture == 'arm64' && 'ubuntu-24.04-arm' || 'ubuntu-24.04' }}"
    assert native["env"]["SCRATCH_ONLY"] == "${{ inputs.scratch_only }}"
    steps = native["steps"]
    guard = steps[0]["run"]
    assert 'test "$NETBSD_ARCH" = arm64' in guard
    assert 'test "$BASELINE_BUILD" = false' in guard
    assert 'test -z "$REQUESTED_BUILDER$SOURCE_SHA$RELEASE_VERSION$BASELINE_ID$BASELINE_SOURCE$BASELINE_VERSION"' in guard
    assert 'test "$GITHUB_WORKFLOW_REF" = "emulebb/emulebb-build/.github/workflows/rust-distribution-candidates.yml@$GITHUB_REF"' in guard
    media = next(step["run"] for step in steps if "emule_test_harness.bsd_install_media" in step.get("run", ""))
    assert media.index("emule_test_harness.bsd_install_media") < media.index('if [[ "$SCRATCH_ONLY" == true ]]')
    assert media.index('if [[ "$SCRATCH_ONLY" == true ]]') < media.index("download()")
    pkgsrc = next(step for step in steps if step.get("name") == "Stage the verified pkgsrc prerequisite closure")
    assert pkgsrc["if"] == "${{ !inputs.scratch_only }}"
    guest_step = next(step for step in steps if step.get("id") == "native-guest")
    assert " ".join(guest_step["name"].split()) == (
        "${{ inputs.scratch_only && 'Verify the release-sized NetBSD ARM64 scratch disk' "
        "|| inputs.scratch_toolchain && 'Verify the release-sized NetBSD ARM64 scratch disk and pinned toolchain' "
        "|| 'Install and run the pinned compiler on the isolated native guest' }}"
    )
    guest = guest_step["run"]
    scratch = guest.split('if [[ "$SCRATCH_ONLY" == true ]]; then\n', 1)[1].split("\nfi\n", 1)[0]
    assert "run_native tcg --probe-build-scratch-only" in scratch
    assert "deadline=850" in guest
    assert "34359738368" in scratch and '.scratch.unmounted == true' in scratch
    assert '.publicationEligible == false' in scratch
    assert 'has("nativeRust") or has("nativePackage")' in scratch
    assert "--rust-input-dir" not in scratch
    assert "exit 0" in scratch
    proof = next(step for step in steps if step.get("name") == "Retain the release-sized scratch-only validation")
    assert proof["if"] == "${{ inputs.scratch_only }}"
    assert proof["with"]["name"] == "netbsd-arm64-build-scratch-${{ github.run_attempt }}"
    assert proof["with"]["path"].endswith("/native/validation.json")
    native_artifact = next(step for step in steps if step.get("id") == "native-artifact")
    assert native_artifact["if"] == "inputs.source_sha != ''"
    failure = next(step for step in steps if step.get("name") == "Retain bounded guest failure stages")
    assert failure["with"]["path"].endswith("/native/failure.json")


def test_netbsd_scratch_toolchain_diagnostic_admits_only_tcg_native_toolchain_proof():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    dispatch = yaml.safe_load((root / "rust-distribution-candidates.yml").read_bytes())
    choices = dispatch[True]["workflow_dispatch"]["inputs"]["freebsd_diagnostic_architecture"]["options"]
    caller = dispatch["jobs"]["netbsd-toolchain"]
    stable = yaml.safe_load((root / "rust-bsd-stable-candidates.yml").read_bytes())
    assert "netbsd-arm64-scratch-toolchain" in choices
    assert caller["with"]["scratch_toolchain"] == (
        "${{ inputs.freebsd_diagnostic_architecture == 'netbsd-arm64-scratch-toolchain' }}"
    )
    assert "inputs.freebsd_diagnostic_architecture != 'netbsd-arm64-scratch-toolchain'" in caller["with"]["release_version"]
    assert all("scratch_toolchain" not in job.get("with", {}) for job in stable["jobs"].values())

    callee = yaml.safe_load((root / "rust-netbsd-toolchain.yml").read_bytes())
    assert callee[True]["workflow_call"]["inputs"]["scratch_toolchain"]["default"] is False
    native = callee["jobs"]["native"]
    assert native["env"]["SCRATCH_TOOLCHAIN"] == "${{ inputs.scratch_toolchain }}"
    steps = native["steps"]
    guard = steps[0]["run"]
    assert 'if [[ "$SCRATCH_ONLY" == true || "$SCRATCH_TOOLCHAIN" == true ]]; then' in guard
    assert 'test "$SCRATCH_ONLY:$SCRATCH_TOOLCHAIN" != true:true' in guard
    assert 'test "$BUILDER_SHA" = "$RESOLVED_BUILDER"' in guard
    assert any('git merge-base --is-ancestor "$HARNESS_SHA" FETCH_HEAD' in step.get("run", "") for step in steps)
    guest = next(step["run"] for step in steps if step.get("id") == "native-guest")
    combined = guest.split('if [[ "$SCRATCH_TOOLCHAIN" == true ]]; then\n', 1)[1].split("\nfi\n", 1)[0]
    assert guest.index(combined) < guest.index("/dev/kvm")
    assert '--rust-input-dir "$root/rust"' in guest
    assert 'pkgsrc_manifest="$root/pkgsrc/toolchain.json"' in guest
    assert 'pkgsrc_sha="$(hash "$pkgsrc_manifest")"' in guest
    assert '--pkgsrc "$pkgsrc_manifest" "$pkgsrc_sha"' in guest
    assert 'jq -e --arg pkgsrc "$pkgsrc_sha"' in combined
    assert 'run_native tcg --probe-build-scratch-with-toolchain "${toolchain_inputs[@]}"' in combined
    assert "source_inputs" not in combined and "exit 0" in combined
    for condition in (
        '.scratch.capacityBytes == 34359738368', '.scratch.unmounted == true',
        '.nativeRust.host == "aarch64-unknown-netbsd"', '.nativeRust.nativeLinkAndExecution == true',
        '.nativeRust.pkgsrc.inputsSha256 == $pkgsrc', '.nativeRust.pkgsrc.dependencyImportsVerified == true',
        '.publicationEligible == false', 'has("nativePackage") | not',
    ):
        assert condition in combined
    proof = next(step for step in steps if step.get("name") == "Retain the release-sized scratch and toolchain validation")
    assert proof["if"] == "${{ inputs.scratch_toolchain }}"
    assert proof["with"]["name"] == "netbsd-arm64-build-scratch-toolchain-${{ github.run_attempt }}"
    assert proof["with"]["path"].endswith("/native/validation.json")
    ordinary = next(step for step in steps if "-native-toolchain" in step.get("with", {}).get("name", ""))
    assert ordinary["if"] == "${{ !inputs.scratch_only && !inputs.scratch_toolchain }}"


def draft_release():
    jobs = {}
    for name, checkouts in CHECKOUTS.items():
        jobs[name] = {"steps": [
            {"uses": "actions/checkout@fixture", "with": {
                "repository": f"emulebb/{repo}", "path": path, "ref": "${{ env." + pin + " }}",
            }} for path, (repo, pin) in checkouts.items()
        ]}
    for name, needs in REQUIRED_DEPENDENCIES.items():
        jobs.setdefault(name, {})["needs"] = sorted(needs)
    jobs["android-apk-qualification"]["strategy"] = {"matrix": {"image": [f"apk{api}" for api in range(31, 38)]}}
    for name in ("publish-image", "publish-native"):
        jobs[name]["if"] = "github.event_name == 'push' || inputs.publish"
    jobs["publish-nightly-channel"]["if"] = "inputs.channel == 'nightly' && inputs.publish"
    return {"jobs": jobs, "on": {"push": {"tags": ["rust-v*"]}}}


def test_workflow_cross_checks_effective_artifact_roles_and_gates():
    workflow = draft_release()
    check_workflow(workflow)
    jobs = workflow["jobs"]
    # Distinct revisions are intentional. Substituting the release validator
    # for the image producer can pass SHA syntax checks and fail at assembly.
    producer = next(step for step in jobs["assemble-candidate"]["steps"]
                    if step["with"]["path"] == "emulebb-image-build")
    producer["with"]["ref"] = "${{ env.EMULEBB_RELEASE_VALIDATOR_REF }}"
    jobs["android-apk-qualification"]["needs"].remove("android-apk-package")
    jobs["android-apk-qualification"]["strategy"]["matrix"]["image"].remove("apk36")
    jobs["publish-native"]["if"] = "always()"
    with pytest.raises(RuntimeError) as error:
        check_workflow(workflow)
    assert "emulebb-image-build must check out emulebb/emulebb-build at EMULEBB_BUILD_REF" in str(error.value)
    assert "missing dependencies android-apk-package" in str(error.value)
    assert "expected every Android API" in str(error.value)
    assert "publish-native: publication condition" in str(error.value)


def test_numbered_stable_rejects_automatic_tag_publication():
    workflow = draft_release()
    events = workflow["on"]
    events["workflow_dispatch"] = {"inputs": {"publish_stable": {"type": "string"}}}
    events["push"]["tags"] = ["rust-v*-beta.*"]
    with pytest.raises(RuntimeError, match="numbered Stable release must be dispatched explicitly from main"):
        check_workflow(workflow)


def _approval_env():
    return {
        "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}", "GITHUB_WORKFLOW_SHA": "${{ github.workflow_sha }}",
        "SOURCE_SHA": "${{ needs.prepare.outputs.source_sha }}", "STABLE_TAG": "${{ inputs.publish_stable }}",
        "CANDIDATE_SHA": "${{ needs.seal-distributions.outputs.candidate_sha256 }}",
    }


def test_stable_hold_is_dispatch_only_and_bound_to_the_sealed_candidate():
    dispatch = {"await_stable_tag": {"type": "boolean", "default": False}}
    ports = {"id": "ports", "env": {"AWAIT_STABLE_TAG": "${{ inputs.await_stable_tag || false }}"},
             "run": "python -I -B tools/stable_tag_gate.py absent"}
    checkout = {"uses": "actions/checkout@" + "a" * 40,
                "with": {"ref": "${{ github.workflow_sha }}", "persist-credentials": False}}
    wait = {"name": "Wait for the bound Stable tag", "env": _approval_env(),
            "run": "python -I -B tools/stable_tag_gate.py await"}
    hold = {
        "name": "Hold the sealed Stable candidate for an approved tag",
        "needs": ["prepare", "seal-distributions"], "runs-on": "ubuntu-24.04", "timeout-minutes": 150,
        "permissions": {"contents": "read"}, "steps": [checkout, wait],
        "if": "!cancelled() && inputs.await_stable_tag && github.event_name == 'workflow_dispatch' && "
              "github.ref == 'refs/heads/main' && needs.prepare.result == 'success' && "
              "needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.publish == 'true' && "
              "needs.prepare.outputs.platform_profile == 'full' && needs.seal-distributions.result == 'success'",
    }

    def check(job, inputs=dispatch, reusable=None):
        errors = []
        jobs = {
            "prepare": {"steps": [ports]}, "hold-stable-candidate": job,
            "seal-distributions": {"outputs": {"candidate_sha256": "${{ steps.candidate.outputs.candidate_sha256 }}"}},
            "publish-image": {"outputs": {"candidate_sha256": "${{ steps.published.outputs.candidate_sha256 }}"}},
        }
        _check_stable_hold(jobs, inputs, reusable or {}, errors)
        return errors

    assert not check(hold)
    assert check(hold, {})
    assert check(hold, reusable=dispatch)
    assert check(hold, {"await_stable_tag": {"type": "boolean", "default": True}})
    for change in ({"needs": ["prepare"]}, {"runs-on": "self-hosted"}, {"permissions": {"contents": "write"}},
                   {"if": "always()"}, {"continue-on-error": True},
                   {"steps": [checkout | {"with": {"ref": "main"}}, wait]},
                   {"steps": [checkout, wait | {"continue-on-error": True}]},
                   {"steps": [checkout, wait | {"env": _approval_env() | {"CANDIDATE_SHA": "other"}}]}):
        assert check(hold | change)


def test_release_readback_binds_the_final_candidate_and_isolates_permissions():
    request = "!cancelled() && needs.prepare.outputs.publish == 'true'"
    release_dir = "${{ runner.temp }}/emulebb-rust-out/release/rust-v${{ env.RELEASE_VERSION }}"
    job = {
        "if": request + " && needs.prepare.result == 'success' && needs.assemble-candidate.result == 'success' && "
              "((needs.prepare.outputs.distributions == 'true' && needs.seal-distributions.result == 'success') || "
              "(needs.prepare.outputs.distributions == 'false' && needs.seal-distributions.result == 'skipped'))",
        "needs": ["prepare", "assemble-candidate", "seal-distributions"],
        "permissions": {"contents": "write", "actions": "read"},
        "steps": [
            {"uses": "actions/checkout@fixture", "with": {"ref": "${{ github.workflow_sha }}", "path": "emulebb-rust",
                                                           "persist-credentials": False}},
            {"uses": "actions/download-artifact@fixture", "with": {"name": "emulebb-rust-release-candidate", "path": release_dir}},
            {"run": 'python -B emulebb-rust/tools/release_publish.py release-assets --release-dir "$RELEASE_DIR" '
                    '--build-repo emulebb-build --producer-build-repo emulebb-native-build '
                    '--apk-harness-repo emulebb-apk-tests --verified-candidate-sha256 "$ASSEMBLED_CANDIDATE_SHA" '
                    '--phase before-upload',
             "env": {"RELEASE_DIR": release_dir, "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
                     "ASSEMBLED_CANDIDATE_SHA": "${{ (needs.prepare.outputs.distributions == 'false' && "
                                                "needs.assemble-candidate.outputs.candidate_sha256) || "
                                                "needs.seal-distributions.outputs.candidate_sha256 }}"}},
        ],
    }
    image_permissions = {"packages": "write", "contents": "read"}
    jobs = {RELEASE_READBACK_JOB: job, "publish-image": {"permissions": image_permissions}}
    errors = []
    _check_release_readback(jobs, request, errors)
    assert errors == []

    staged = deepcopy(jobs)
    staged["hold-stable-candidate"] = {}
    readback = staged[RELEASE_READBACK_JOB]
    readback["needs"].append("hold-stable-candidate")
    approval = ("((inputs.await_stable_tag && needs.hold-stable-candidate.result == 'success') || "
                "(!inputs.await_stable_tag && needs.hold-stable-candidate.result == 'skipped'))")
    readback["if"] = job["if"].replace(request, request + " && " + approval)
    readback["steps"].insert(-1, {
        "name": "Confirm the approved Stable candidate", "if": "${{ inputs.await_stable_tag }}",
        "env": _approval_env(), "run": "python -I -B emulebb-rust/tools/stable_tag_gate.py confirm",
    })
    _check_release_readback(staged, request, errors)
    assert errors == []
    for change in ({"needs": job["needs"]}, {"if": job["if"]}, {"steps": job["steps"]},
                   {"if": readback["if"].replace("!inputs.await_stable_tag && ", "")}):
        failures = []
        _check_release_readback({**staged, RELEASE_READBACK_JOB: readback | change}, request, failures)
        assert failures

    job["continue-on-error"] = True
    job["steps"][0]["with"]["ref"] = "main"
    job["steps"][1]["with"]["run-id"] = "${{ inputs.other_run }}"
    image_permissions["contents"] = "write"
    _check_release_readback(jobs, request, errors)
    assert any("exact publish request and final candidate" in error for error in errors)
    assert any("separate from registry write access" in error for error in errors)
    assert any("trusted workflow" in error for error in errors)
    assert any("verified same-run candidate" in error for error in errors)


def test_stable_workflow_rejects_independent_apk_and_validator_pins():
    workflow = draft_release()
    workflow["on"]["workflow_dispatch"] = {"inputs": {"stable_rehearsal": {"type": "boolean"}}}
    workflow["env"] = {"EMULEBB_APK_BUILD_REF": "a" * 40, "EMULEBB_RELEASE_VALIDATOR_REF": "b" * 40}
    with pytest.raises(RuntimeError, match="Stable Android shell packages require the same pinned APK Builder"):
        check_workflow(workflow)


def test_native_nas_requires_its_explicit_support_checkouts_and_stable_dependency():
    workflow = draft_release()
    jobs = workflow["jobs"]
    jobs["native-nas-package"] = {
        "needs": ["prepare", "musl-package"],
        "steps": [
            {"uses": "actions/checkout@fixture", "with": {
                "repository": "emulebb/emulebb-build", "path": ".ci/nas-builder",
                "ref": "${{ env.EMULEBB_RELEASE_VALIDATOR_REF }}", "persist-credentials": False,
            }},
            {"uses": "actions/checkout@fixture", "with": {
                "repository": "qnap-dev/QDK", "path": ".ci/qdk", "ref": QDK_REVISION,
                "persist-credentials": False,
            }},
        ],
    }
    assembly = jobs["assemble-candidate"]
    assembly["needs"].append("native-nas-package")
    assembly["if"] = "(needs.prepare.outputs.channel != 'stable' || needs.native-nas-package.result == 'success')"
    check_workflow(workflow)
    jobs["native-nas-package"]["steps"][1]["with"]["ref"] = "main"
    assembly["if"] = "always()"
    with pytest.raises(RuntimeError) as error:
        check_workflow(workflow)
    assert "reviewed QDK checkout" in str(error.value)
    assert "Stable must require the native NAS packages" in str(error.value)


def test_windows_x86_guest_requires_the_main_only_runner_and_pinned_checkouts():
    workflow = draft_release()
    workflow["on"]["workflow_call"] = {"inputs": {"require_phase3_ports": {"type": "boolean"}}}
    workflow["env"] = {pin: "a" * 40 for _, pin in WINDOWS_X86_GUEST_CHECKOUTS.values()}
    guest = {
        "if": WINDOWS_X86_GUEST_CONDITION,
        "needs": ["prepare", "verify-source", WINDOWS_X86_CANDIDATE_JOB],
        "runs-on": {"group": "rust-release-x86", "labels": ["self-hosted", "windows", "x64"]},
        "permissions": {"actions": "read", "contents": "read"},
        "steps": [{"uses": "actions/checkout@fixture", "with": {
            "repository": f"emulebb/{repo}", "path": path, "ref": "${{ env." + pin + " }}",
            "persist-credentials": False,
        }} for path, (repo, pin) in WINDOWS_X86_GUEST_CHECKOUTS.items()],
    }
    workflow["jobs"][WINDOWS_X86_GUEST_JOB] = guest
    check_workflow(workflow)
    guest["if"] = "inputs.require_phase3_ports"
    guest["steps"][0]["with"]["persist-credentials"] = True
    with pytest.raises(RuntimeError) as error:
        check_workflow(workflow)
    assert "require the dedicated read-only runner" in str(error.value)
    assert "without persisted credentials" in str(error.value)


@pytest.mark.parametrize("mutation", ["none", "wrong-producer", "step-shadow", "wrong-namespace"])
def test_windows_x86_candidate_keeps_its_producer_and_artifact_scope(mutation):
    workflow = draft_release()
    validator = "b" * 40
    workflow["env"] = {"EMULEBB_BUILD_REF": "a" * 40, "EMULEBB_RELEASE_VALIDATOR_REF": validator}
    jobs = workflow["jobs"]
    candidate = deepcopy(jobs["native-package"])
    candidate["if"] = WINDOWS_X86_CANDIDATE_CONDITION
    candidate["strategy"] = {"matrix": {"include": [
        {"os": "windows", "arch": "x86", "slug": "windows-x86", "runner": "windows-2025"},
    ]}}
    candidate["env"] = {"EMULEBB_BUILD_REF": validator, "NATIVE_PAYLOAD_PREFIX": "emulebb-rust-port-candidate"}
    jobs[WINDOWS_X86_CANDIDATE_JOB] = candidate
    if mutation == "wrong-producer":
        candidate["env"]["EMULEBB_BUILD_REF"] = "c" * 40
    elif mutation == "step-shadow":
        candidate["steps"][0]["env"] = {"EMULEBB_BUILD_REF": "c" * 40}
    elif mutation == "wrong-namespace":
        candidate["env"]["NATIVE_PAYLOAD_PREFIX"] = "emulebb-rust-native-payload"

    if mutation == "none":
        check_workflow(workflow)
    else:
        with pytest.raises(RuntimeError, match=WINDOWS_X86_CANDIDATE_JOB):
            check_workflow(workflow)


@pytest.mark.parametrize("wrong_role", [False, True])
def test_oci_release_uses_its_own_producer_and_separate_native_checkout(wrong_role):
    workflow = draft_release()
    authorities = workflow["env"] = {"EMULEBB_OCI_BUILD_REF": "c" * 40}
    jobs = workflow["jobs"]
    for name in ("image-candidate", "image-native-validation"):
        step = next(step for step in jobs[name]["steps"] if step["with"]["path"] == ".ci/emulebb-build")
        step["with"]["ref"] = "${{ env.EMULEBB_OCI_BUILD_REF }}"
    for name in ("assemble-candidate", "publish-image", "publish-native"):
        step = next(step for step in jobs[name]["steps"] if step["with"]["path"] == "emulebb-image-build")
        step["with"]["path"] = "emulebb-native-build"
        if name == "assemble-candidate":
            jobs[name]["steps"].append({
                **step, "with": {**step["with"], "path": "emulebb-oci-build", "ref": "${{ env.EMULEBB_OCI_BUILD_REF }}"},
            })
    if wrong_role:
        step = next(step for step in jobs["publish-image"]["steps"] if step["with"]["path"] == "emulebb-native-build")
        step["with"]["ref"] = "${{ env.EMULEBB_OCI_BUILD_REF }}"
        with pytest.raises(RuntimeError, match="emulebb-native-build must check out emulebb/emulebb-build at EMULEBB_BUILD_REF"):
            check_workflow(workflow)
        return
    check_workflow(workflow)
    authorities["EMULEBB_OCI_BUILD_REF"] = "main"
    with pytest.raises(RuntimeError, match="expected immutable EMULEBB_OCI_BUILD_REF"):
        check_workflow(workflow)


def test_nightly_requires_distribution_uses_and_checkout_to_advance_together():
    sha = "a" * 40
    workflow = {"jobs": {
        "package": {"uses": "./.github/workflows/release.yml", "needs": ["prepare", "verify-source"],
                    "with": {"source_ref": "${{ needs.prepare.outputs.sha }}"}},
        "distribution-candidates": {
            "uses": f"emulebb/emulebb-build/.github/workflows/rust-distribution-candidates.yml@{sha}",
            "with": {"builder_ref": sha}, "needs": ["prepare", "package"],
        },
    }}
    check_nightly(workflow)
    workflow["jobs"]["distribution-candidates"]["with"]["builder_ref"] = "b" * 40
    with pytest.raises(RuntimeError, match="Builder checkout must use the same SHA"):
        check_nightly(workflow)


@pytest.mark.parametrize("scheduled", [False, True])
def test_nightly_forwards_verified_prepublication_mode(scheduled):
    explicit = "${{ inputs.publish }}"
    automatic = "${{ github.event_name == 'schedule' || inputs.publish }}"
    package = {"uses": "./.github/workflows/release.yml", "needs": ["prepare", "verify-source"],
               "if": "${{ needs.verify-source.result == 'success' }}",
               "with": {"source_ref": "${{ needs.prepare.outputs.sha }}", "channel": "nightly",
                        "publish": automatic if scheduled else explicit,
                        "rehearse_optional_distributions": "${{ inputs.rehearse_optional_distributions || false }}"}}
    events = {"workflow_dispatch": {}}
    if scheduled:
        events["schedule"] = [{"cron": "17 2 * * *"}]
    workflow = {"on": events, "jobs": {"package": package}}
    check_nightly(workflow, prepublication_distributions=True)
    for invalid in (True, explicit if scheduled else automatic):
        package["with"]["publish"] = invalid
        with pytest.raises(RuntimeError, match="verified rehearsal and publication inputs"):
            check_nightly(workflow, prepublication_distributions=True)


@pytest.mark.parametrize("stable_mode", [False, True])
def test_catalog_workflows_require_same_run_base_and_read_only_permissions(stable_mode):
    validator, harness, separate = "a" * 40, "b" * 40, "c" * 40
    jobs = {"seal-distributions": {
        "permissions": {"actions": "read", "contents": "read"},
        "if": "${{ !cancelled() && needs.prepare.result == 'success' && "
              "needs.assemble-candidate.result == 'success' && "
              "needs.gluetun-controlled.result == 'success' && "
              "(inputs.rehearse_optional_distributions || (inputs.channel == 'nightly' && inputs.publish)) }}",
    }}
    for suffix, workflow in (("distributions", "rust-distribution-qualification"),
                             ("nas", "rust-nas-candidate"), ("scoop", "release-scoop")):
        builder = validator if suffix == "distributions" else separate
        job = jobs[f"optional-{suffix}"] = {
            "uses": f"emulebb/emulebb-build/.github/workflows/{workflow}.yml@{builder}",
            "needs": ["prepare", "assemble-candidate"],
            "if": "${{ !cancelled() && needs.assemble-candidate.result == 'success' && "
                  "inputs.channel == 'nightly' && (inputs.publish || inputs.rehearse_optional_distributions) }}",
            "with": {**RELEASE_BASE_INPUTS, "builder_ref": builder},
            "permissions": {"actions": "read", "contents": "read"},
        }
        if suffix != "distributions":
            job["with"]["harness_ref"] = harness
        if stable_mode:
            job["if"] = ("!cancelled() && needs.assemble-candidate.result == 'success' && "
                         "needs.prepare.outputs.distributions == 'true'")
            job["with"]["channel"] = "${{ needs.prepare.outputs.channel }}"
            job["with"]["harness_ref"] = "${{ needs.prepare.outputs.harness_ref }}"
    for name, distribution in (("optional-compose", "compose"), ("gluetun-controlled", "gluetun")):
        jobs[name] = {
            **jobs["optional-nas"],
            "with": {**jobs["optional-nas"]["with"], "distribution": distribution},
        }
    if stable_mode:
        jobs["seal-distributions"]["if"] = (
            "!cancelled() && needs.prepare.result == 'success' && "
            "needs.assemble-candidate.result == 'success' && needs.gluetun-controlled.result == 'success' && "
            "needs.prepare.outputs.distributions == 'true'"
        )
    errors = []
    _check_distribution_jobs(jobs, validator, harness, errors, split_oci=True, stable_mode=stable_mode)
    assert errors == []
    jobs["optional-nas"]["with"]["base_candidate_artifact_id"] = "1"
    jobs["optional-scoop"]["permissions"]["contents"] = "write"
    _check_distribution_jobs(jobs, validator, harness, errors, split_oci=True, stable_mode=stable_mode)
    assert len(errors) == 2
    assert errors[0].startswith("optional-nas:")
    assert errors[1].startswith("optional-scoop:")
    jobs["seal-distributions"]["if"] = jobs["seal-distributions"]["if"].replace(
        "needs.gluetun-controlled.result == 'success' && ", "")
    errors = []
    jobs["gluetun-controlled"]["with"]["builder_ref"] = validator
    _check_distribution_jobs(jobs, validator, harness, errors, split_oci=True, stable_mode=stable_mode)
    assert any(error.startswith("seal-distributions:") for error in errors)
    assert any(error.startswith("gluetun-controlled:") for error in errors)


def test_stable_gnu_additions_fail_closed_on_missing_selection_transfer_or_guest():
    from emule_workspace.linux_port_preflight import PORTS
    from emule_workspace.release_workflow_contract import _check_stable_gnu_additions

    builder, harness = "a" * 40, "b" * 40
    cpus = ("armv7", "riscv64", "ppc64le", "i686")
    targets = {port.asset_arch: target for target, port in PORTS.items()}
    dispatch = {"publish_stable": {"type": "string"}, "stable_rehearsal": {"type": "boolean"}}
    env = {"EMULEBB_RELEASE_VALIDATOR_REF": builder, "EMULEBB_BUILD_TESTS_REF": harness}
    ports = {
        "id": "ports",
        "env": {"GNU_ADDITIONS": ("${{ inputs.gnu_armv7 || inputs.gnu_riscv64 || "
                                  "inputs.gnu_ppc64le || inputs.gnu_i686 || false }}")},
        "run": 'if [[ "$GNU_ADDITIONS" == true ]]; then\n'
               '  if [[ "$VALIDATED_CHANNEL" != stable || "$RELEASE_PLATFORM_PROFILE" != full || '
               '"$APPROVED_SOURCE" != "$SOURCE_SHA" ]]; then exit 1; fi\nfi',
    }
    jobs = {
        "prepare": {"steps": [ports], "outputs": {"port_mode": "${{ steps.ports.outputs.mode }}"}},
        "seal-distributions": {"needs": [f"gnu-{cpu}-guest" for cpu in cpus]},
    }
    workflow = {"on": {"workflow_dispatch": {"inputs": dispatch}}, "env": env, "jobs": jobs}
    for cpu in cpus:
        dispatch["gnu_" + cpu] = {"type": "boolean", "default": False}
        env["EMULEBB_STABLE_GNU_" + cpu.upper()] = "${{ inputs.gnu_" + cpu + " || false }}"
        jobs[f"gnu-{cpu}-guest"] = {
            "uses": f"emulebb/emulebb-build/.github/workflows/rust-gnu-port-guest.yml@{builder}",
            "needs": ["prepare", "verify-source"],
            "if": (f"inputs.gnu_{cpu} && needs.prepare.outputs.channel == 'stable' && "
                   "needs.prepare.outputs.platform_profile == 'full' && needs.prepare.outputs.port_mode != 'none' && "
                   "needs.prepare.outputs.source_sha == github.sha"),
            "permissions": {"contents": "read", "actions": "read"},
            "with": {
                "source_sha": "${{ needs.prepare.outputs.source_sha }}",
                "release_version": "${{ needs.prepare.outputs.release_version }}",
                "release_channel": "${{ needs.prepare.outputs.channel }}",
                "exclusive": False, "target": targets[cpu], "builder_sha": builder, "harness_sha": harness,
            },
        }
    errors = []
    assert not _check_stable_gnu_additions({}, errors)
    assert _check_stable_gnu_additions(workflow, errors)
    assert not errors
    for fault in ("missing-job", "wrong-target", "wrong-guard", "omitted", "default", "secrets", "disabled"):
        broken = deepcopy(workflow)
        calls = broken["jobs"]
        if fault == "missing-job":
            del calls["gnu-armv7-guest"]
        elif fault == "wrong-target":
            calls["gnu-riscv64-guest"]["with"]["target"] = targets["i686"]
        elif fault == "wrong-guard":
            calls["gnu-ppc64le-guest"]["if"] = calls["gnu-riscv64-guest"]["if"]
        elif fault == "omitted":
            calls["seal-distributions"]["needs"].remove("gnu-i686-guest")
        elif fault == "default":
            broken["on"]["workflow_dispatch"]["inputs"]["gnu_armv7"]["default"] = True
        elif fault == "secrets":
            calls["gnu-armv7-guest"]["secrets"] = "inherit"
        else:
            calls["prepare"]["steps"][0]["env"]["GNU_ADDITIONS"] = "false"
        errors = []
        assert _check_stable_gnu_additions(broken, errors)
        assert len(errors) == 1, (fault, errors)


def test_gluetun_recovery_requires_both_same_run_native_reports():
    workflow_path = Path(__file__).resolve().parents[1] / ".github/workflows/rust-nas-candidate.yml"
    jobs = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))["jobs"]
    for name in ("stage", "native"):
        assert jobs[name]["continue-on-error"] == "${{ inputs.distribution != 'gluetun' }}"
    assert {entry["arch"] for entry in jobs["native"]["strategy"]["matrix"]["include"]} == {"amd64", "arm64"}
    gate = jobs["require-controlled-gluetun"]
    assert gate["needs"] == ["stage", "native"]
    assert gate["if"] == "${{ !cancelled() && inputs.distribution == 'gluetun' }}"
    assert not gate.get("continue-on-error")
    assert gate["steps"][0]["env"] == {
        "STAGE_RESULT": "${{ needs.stage.result }}",
        "NATIVE_RESULT": "${{ needs.native.result }}",
    }
    assert gate["steps"][1]["with"]["pattern"] == "emulebb-rust-gluetun-native-*"
    assert jobs["collect"]["if"] == (
        "${{ !cancelled() && inputs.distribution != 'gluetun' && needs.stage.outputs.input_id != '' }}"
    )


def test_candidate_assembly_requires_the_declared_conditional_readers():
    workflow = draft_release()
    workflow["env"] = {
        "EMULEBB_RELEASE_VALIDATOR_REF": "a" * 40,
        "EMULEBB_APK_BUILD_REF": "b" * 40,
        "EMULEBB_OPTIONAL_REHEARSAL_BUILDER_REF": "c" * 40,
    }
    workflow["on"]["workflow_call"] = {"inputs": {"rehearse_optional_distributions": {"type": "boolean"}}}
    with pytest.raises(RuntimeError, match="missing emulebb-apk-build support checkout"):
        check_workflow(workflow)

    steps = workflow["jobs"]["assemble-candidate"]["steps"]
    for path, pin, condition in (
        ("emulebb-apk-build", "EMULEBB_APK_BUILD_REF", "inputs.channel == 'nightly'"),
        ("optional-release-reader", "EMULEBB_OPTIONAL_REHEARSAL_BUILDER_REF",
         "inputs.rehearse_optional_distributions"),
    ):
        steps.append({"uses": "actions/checkout@fixture", "if": "${{ " + condition + " }}", "with": {
            "repository": "emulebb/emulebb-build", "path": path, "ref": "${{ env." + pin + " }}",
            "persist-credentials": False,
        }})
    check_workflow(workflow)

    steps[-2]["with"]["ref"] = "${{ env.EMULEBB_RELEASE_VALIDATOR_REF }}"
    steps[-1].pop("if")
    with pytest.raises(RuntimeError) as error:
        check_workflow(workflow)
    assert "emulebb-apk-build must check out emulebb/emulebb-build at EMULEBB_APK_BUILD_REF" in str(error.value)
    assert "optional-release-reader must use its declared condition" in str(error.value)


def test_existing_apk_admission_cannot_be_removed_from_a_proposed_workflow():
    workflow = draft_release()
    with pytest.raises(RuntimeError, match="android-apk-qualification: missing dependencies android-apk-admission"):
        check_workflow(workflow, require_apk_admission=True)


@pytest.mark.parametrize("apk_schema", [False, True])
def test_release_preflight_is_unconditional_and_consumes_the_effective_pins(apk_schema):
    workflow = draft_release()
    checkouts = dict(RELEASE_PREFLIGHT_CHECKOUTS)
    arguments = list(RELEASE_PREFLIGHT_COMMAND)
    if apk_schema:
        checkouts.update(APK_PREFLIGHT_CHECKOUTS)
        arguments.extend(APK_PREFLIGHT_ARGUMENTS)
    source = workflow["jobs"]["verify-source"] = {"needs": "prepare", "steps": [
        {"uses": "actions/checkout@fixture", "with": {
            "repository": f"emulebb/{repo}", "path": path, "ref": "${{ env." + pin + " }}",
            "persist-credentials": False,
        }} for path, (repo, pin) in checkouts.items()
    ]}
    command = {
        "run": " ".join(f'"{arg}"' if arg.startswith("$") else shlex.quote(arg)
                        for arg in arguments),
        "env": {"EXPECTED_SOURCE_SHA": "${{ needs.prepare.outputs.source_sha }}"},
    }
    source["steps"].append(command)
    check_workflow(workflow, require_release_preflight=True, require_apk_schema_preflight=apk_schema)
    if apk_schema:
        checkout = next(step["with"] for step in source["steps"]
                        if step.get("with", {}).get("path") == ".ci/emulebb-apk-builder")
        original = checkout["ref"]
        checkout["ref"] = "${{ env.EMULEBB_BUILD_REF }}"
        with pytest.raises(RuntimeError, match="APK_BUILD_REF"):
            check_workflow(workflow, require_apk_schema_preflight=True)
        checkout["ref"] = original
        original = command["run"]
        command["run"] = shlex.join(RELEASE_PREFLIGHT_COMMAND)
        with pytest.raises(RuntimeError, match="must run the exact release input gate"):
            check_workflow(workflow, require_apk_schema_preflight=True)
        command["run"] = original
    command["continue-on-error"] = True
    with pytest.raises(RuntimeError, match="must run the exact release input gate"):
        check_workflow(workflow, require_release_preflight=True)
    source["steps"].pop()
    with pytest.raises(RuntimeError, match="must run the exact release input gate"):
        check_workflow(workflow, require_release_preflight=True)

def test_manual_universal2_replay_is_isolated_and_keeps_both_native_checks():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    wrapper = yaml.safe_load((root / "rust-distribution-candidates.yml").read_bytes())
    inputs = wrapper[True]["workflow_dispatch"]["inputs"]
    modes = {"retained_linux_smoke": "linux-smoke", "servercore_x64_baseline": "servercore-x64-baseline",
             "macos_only": "macos-universal2"}
    assert inputs["retained_diagnostic"]["default"] == "none"
    assert inputs["retained_diagnostic"]["options"] == ["none", *modes.values()]
    assert wrapper["permissions"] == {"actions": "read", "contents": "read"}
    caller = wrapper["jobs"]["qualify"]
    for key, mode in modes.items():
        assert caller["with"][key] == "${{ inputs.retained_diagnostic == '" + mode + "' }}"
    assert "inputs.retained_diagnostic == 'macos-universal2' ||" in caller["if"]
    for name, job in wrapper["jobs"].items():
        if name in {"gnu-package", "gnu-runtime"}:
            assert "gnu-package-admission" in job["needs"]
        elif name != "qualify":
            assert "inputs.retained_diagnostic == 'none'" in job["if"], name
    worker = yaml.safe_load((root / "rust-distribution-qualification.yml").read_bytes())
    assert worker[True]["workflow_call"]["inputs"]["macos_only"]["default"] is False
    assert worker["permissions"] == {"contents": "read"}
    jobs = worker["jobs"]
    for name, job in jobs.items():
        if name == "nas-native-smoke":
            assert "nas" in job["needs"]
        elif name not in {"select-release", "macos-universal2", "macos-universal2-native-smoke"}:
            assert "!inputs.macos_only" in job["if"], name
    assert "inputs.base_candidate_artifact_id != ''" in jobs["macos-universal2-publication"]["if"]
    select = jobs["select-release"]
    assert select["outputs"]["macos_harness"] == "${{ steps.select.outputs.macos_harness }}"
    choose = next(s for s in select["steps"] if s.get("id") == "select")
    assert choose["env"]["MACOS_ONLY"] == "${{ inputs.macos_only }}"
    before, other = choose["run"].split("\nelse\n")
    assert 'if [[ "$MACOS_ONLY" == true ]]' in before and "published_macos_inputs(" in before
    assert '. == "nightly" or . == "beta" or . == "candidate"' in other and '"stable"' not in other
    package = jobs["macos-universal2"]
    assert package["runs-on"] == "macos-15-intel"
    assert package["needs"] == "select-release"
    check = next(s for s in package["steps"] if s.get("name") == "Verify matching Intel and Apple Silicon DMGs")
    for cpu in ("x64", "arm64"):
        assert all(f'--pattern "$stem-{cpu}.dmg{suffix}"' in check["run"] for suffix in ("", ".manifest.json"))
    assert "nativeVersionCheck" in next(s["run"] for s in package["steps"] if s.get("id") == "identity")
    smoke = jobs["macos-universal2-native-smoke"]
    assert smoke["strategy"] == {"fail-fast": False, "matrix": {"include": [
        {"runner": "macos-15-intel", "arch": "x64"}, {"runner": "macos-15", "arch": "ARM64"},
    ]}}
    assert smoke["runs-on"] == "${{ matrix.runner }}"
    harness, checkout, _, download, exercise, save = smoke["steps"]
    assert harness["env"]["HARNESS_SHA"] == (
        "${{ !inputs.macos_only && env.MACOS_SMOKE_HARNESS_SHA || needs.select-release.outputs.macos_harness }}")
    assert checkout["with"]["ref"] == "${{ steps.harness.outputs.ref }}"
    assert download["with"]["artifact-ids"] == "${{ needs.macos-universal2.outputs.artifact_id }}"
    assert exercise["env"]["DMG_SHA"] == "${{ needs.macos-universal2.outputs.sha256 }}"
    assert '--macos-universal2-sha256 "$DMG_SHA"' in exercise["run"]
    assert 'test -s "$RUNNER_TEMP/macos-universal2-smoke.json"' in exercise["run"]
    assert save["with"]["if-no-files-found"] == "error"


def test_universal2_replay_rejects_mixed_requests_and_nonmanual_inputs(tmp_path):
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    worker = yaml.safe_load((root / "rust-distribution-qualification.yml").read_bytes())
    gate = worker["jobs"]["select-release"]["steps"][0]
    assert gate["if"] == "${{ inputs.macos_only }}" and gate["shell"] == "python"
    ref = "refs/heads/feature/test"
    event = tmp_path / "event.json"
    env = {
        **os.environ, "GITHUB_EVENT_PATH": str(event), "GITHUB_REPOSITORY": "emulebb/emulebb-build",
        "GITHUB_REF": ref, "GITHUB_REF_TYPE": "branch", "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_WORKFLOW_REF": f"emulebb/emulebb-build/.github/workflows/rust-distribution-candidates.yml@{ref}",
        "REQUESTED_VERSION": "0.1.1", "HAS_PRODUCER": "false",
    }
    valid = {"release_version": "0.1.1", "retained_diagnostic": "macos-universal2", "gnu_port_preflight": "none",
             "freebsd_diagnostic_architecture": "arm64", "arch_arm_only": False, "nas_only": "false"}
    cases = [({}, {}), ({}, {"HAS_PRODUCER": "true"}), ({}, {"GITHUB_EVENT_NAME": "push"}),
             ({}, {"GITHUB_WORKFLOW_REF": "another/repo"}), ({"release_version": "0.1.1-beta.1"}, {"REQUESTED_VERSION": "0.1.1-beta.1"}),
             ({"retained_diagnostic": "none"}, {}), ({"gnu_port_preflight": "i686-package"}, {}),
             ({"freebsd_diagnostic_architecture": "x64"}, {}), ({"nas_only": "true"}, {}),
             ({"loongarch_media_run_id": "123"}, {}), ({"openbsd_harness_sha": "b" * 40}, {})]
    for changes, overrides in cases:
        event.write_text(json.dumps({"inputs": valid | changes}), encoding="utf-8")
        result = subprocess.run([sys.executable, "-B", "-c", gate["run"]], env=env | overrides,
                                cwd=tmp_path, text=True, capture_output=True)
        assert (result.returncode == 0) == (not changes and not overrides), (changes, overrides, result.stderr)


def test_retained_distributions_are_manual_and_arch_replay_is_a_single_guest():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    wrapper = yaml.safe_load((root / "rust-distribution-candidates.yml").read_text(encoding="utf-8"))
    modes = wrapper[True]
    assert set(modes) == {"workflow_dispatch"}
    assert modes["workflow_dispatch"]["inputs"]["release_version"]["required"] is True
    assert modes["workflow_dispatch"]["inputs"]["arch_arm_only"]["default"] is False
    assert wrapper["jobs"]["arch-arm-musl"]["env"]["RELEASE_CHANNEL"] == "nightly"
    guest = yaml.safe_load((root / "android-guest.yml").read_text(encoding="utf-8"))
    assert guest[True]["push"]["branches"] == ["main"]

    worker = yaml.safe_load((root / "rust-distribution-qualification.yml").read_text(encoding="utf-8"))
    for lane, pin in {
        "arch": "MUSL_RECIPE_HARNESS_SHA",
        "arch-arm": "ARCH_ARM_HARNESS_SHA",
        "alpine-x86_64": "MUSL_RECIPE_HARNESS_SHA",
        "alpine-aarch64": "MUSL_RECIPE_HARNESS_SHA",
        "macos-universal2": "MACOS_SMOKE_HARNESS_SHA",
        "openwrt": "P2P_SMOKE_HARNESS_SHA",
        "openwrt-arm64": "P2P_SMOKE_HARNESS_SHA",
    }.items():
        expected = "${{ inputs.channel == 'stable' && inputs.harness_ref || '" + _DISTRIBUTION_HARNESS[lane] + "' }}"
        assert worker["env"][pin] == expected, lane
    jobs = worker["jobs"]
    recipes = jobs["recipes"]
    lane_selector = recipes["strategy"]["matrix"]["include"]
    assert '"lane":"arch-arm"' in lane_selector.split("||", 1)[0]
    for name in ("windows-catalogs", "fedora", "deb", "openwrt-arm64-guest", "macos-universal2", "nas"):
        assert "!inputs.arch_arm_only" in jobs[name]["if"]

    steps = recipes["steps"]
    restore, verify, save = (next(step for step in steps if step.get("name") == title) for title in (
        "Restore the exact Arch Linux ARM rootfs", "Verify the original generic Arch Linux ARM rootfs",
        "Cache the verified Arch Linux ARM rootfs",
    ))
    assert steps.index(restore) < steps.index(verify) < steps.index(save)
    restore_action, restore_ref = restore["uses"].split("@")
    save_action, save_ref = save["uses"].split("@")
    assert (restore_action, save_action) == ("actions/cache/restore", "actions/cache/save")
    assert restore_ref == save_ref and re.fullmatch(r"[0-9a-f]{40}", restore_ref)
    assert restore["with"] == save["with"]
    assert "ARCH_ARM_ROOTFS_SHA256" in restore["with"]["key"]
    assert "sha256sum --check --strict" in verify["run"] and "verify-rootfs" in verify["run"]
    assert not any(step.get("with", {}).get("name") == "arch-arm-original-rootfs" for step in steps)

    build = next(step for step in steps if step.get("name") == "Build Arch Linux ARM package and freeze target smoke tools")
    plan = next(line for line in build["run"].splitlines() if "-Su --print" in line)
    assert "--needed" not in plan
    assert "-Syu --print --quiet --needed --noconfirm python git binutils ca-certificates" in build["run"]
    assert "python-psutil python-yaml python-jsonschema" in build["run"]
    assert "repo-add --include-sigs" in build["run"]
    guest = next(step for step in steps if step.get("name") == "Exercise the exact Arch or Alpine package in a full-system guest")
    assert '--rust-repo "$GITHUB_WORKSPACE/candidate-arch-rust"' in guest["run"]
    assert '--openapi-contract "$contract" --openapi-sha256 "$contract_sha"' in guest["run"]
    tooling = next(step for step in steps if step.get("name") == "Checkout the Arch ARM fixture contract at the package Tooling source")
    assert tooling["with"]["ref"] == "${{ steps.musl-source.outputs.tooling }}"


def test_manual_loongarch_install_is_isolated_from_distribution_qualification():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    wrapper = yaml.safe_load((root / "rust-distribution-candidates.yml").read_text(encoding="utf-8"))
    worker = yaml.safe_load((root / "rust-loongarch-install.yml").read_text(encoding="utf-8"))
    inputs = ("loongarch_iso_sha256", "loongarch_checksums_sha256", "loongarch_harness_sha", "loongarch_source_sha")
    jobs = wrapper["jobs"]
    for name in inputs:
        assert f"inputs.{name} != ''" in jobs["loongarch-install"]["if"]
        for job in ("ibm-z-diagnostic", "arch-arm-musl", "qualify"):
            assert f"inputs.{name} == ''" in jobs[job]["if"]
    assert worker["permissions"] == {"actions": "read", "contents": "read"}
    assert worker["jobs"]["package"]["with"]["target"] == "loongarch64-unknown-linux-gnu"
    assert "!inputs.preflight_only" in worker["jobs"]["package"]["if"]
    media = worker["jobs"]["media"]
    assert "needs" not in media
    assert worker["jobs"]["install"]["needs"] == ["media", "package"]
    assert "needs.media.result == 'success'" in worker["jobs"]["install"]["if"]
    assert "!inputs.preflight_only" in worker["jobs"]["install"]["if"]
    steps = worker["jobs"]["install"]["steps"]
    stage = next(step for step in media["steps"] if step.get("name") == "Fetch the selected signed Debian media and pinned firmware")
    restore = next(step for step in steps if step.get("name") == "Restore verified LoongArch media and tools")
    assert restore["with"]["artifact-ids"] == "${{ needs.media.outputs.artifact_id }}"
    assert restore["with"]["digest-mismatch"] == "error"
    tools = next(step for step in steps if step.get("name") == "Verify the installer runner uses the pinned QEMU tools")
    checkouts = [step for step in steps if step.get("with", {}).get("repository") in
                 {"emulebb/emulebb-rust", "emulebb/emulebb-tooling"}]
    package = next(step for step in steps if step.get("name") == "Verify the portable package from this workflow attempt")
    admission = next(step for step in steps if step.get("name") == "Admit the exact LoongArch package and prepare replay media")
    install = next(step for step in steps if step.get("name") == "Install Debian offline and boot the installed UEFI disk")
    replay = next(step for step in steps if step.get("name") == "Replay the exact package from the newly installed disk")
    assert len(checkouts) == 2
    positions = [steps.index(step) for step in (restore, tools, *checkouts, package, admission, install, replay)]
    assert positions == sorted(positions)
    for step in [*checkouts, package, admission, replay]:
        assert step["if"] == "inputs.source_sha != ''"
    assert "if" not in install
    assert "--iso \"$iso\" \"$ISO_SHA256\"" in stage["run"]
    assert "--media-receipt \"$receipt\" \"$receipt_sha\"" in install["run"]
    assert "prepare-loongarch-runtime-fixture.py" in admission["run"] and "--hosted-run" in admission["run"]
    assert "prepare-loongarch-replay-media.py" in admission["run"] and "--boot-proof" not in admission["run"]
    assert "smoke-loongarch-guest.py" in replay["run"] and "--base-disk-sha256" in replay["run"]
    assert "installed-proof.json" in replay["run"] and "--boot-proof-sha256" in replay["run"]
    assert steps[-1]["with"]["path"] == "${{ env.EMULEBB_WORKSPACE_OUTPUT_ROOT }}/evidence/"


def test_openwrt_arm64_guest_waits_for_its_producer_and_keeps_retained_replay():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-distribution-qualification.yml"
    jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
    recipes = jobs["recipes"]
    producer = jobs["openwrt-arm64-recipe"]
    guest = jobs["openwrt-arm64-guest"]
    assert '"lane":"openwrt-arm64"' not in recipes["strategy"]["matrix"]["include"]
    assert producer["needs"] == "select-release"
    assert producer["strategy"]["matrix"]["include"] == [
        {"lane": "openwrt-arm64", "machine": "aarch64", "runner": "ubuntu-24.04",
         "pattern": "*linux-arm64-musl.tar.zst*"},
    ]
    assert producer["steps"] is recipes["steps"]
    assert "!inputs.openwrt_arm64_replay" in producer["if"] and "!inputs.arch_arm_only" in producer["if"]
    assert guest["needs"] == ["select-release", "openwrt-arm64-recipe"]
    assert "inputs.openwrt_arm64_replay || needs.openwrt-arm64-recipe.result == 'success'" in guest["if"]
    download = next(step for step in guest["steps"] if step.get("with", {}).get("name") ==
                    "openwrt-arm64-recipes-candidate")
    assert download["if"] == "${{ !inputs.openwrt_arm64_replay }}"
    retained = next(step for step in guest["steps"] if step.get("name") ==
                    "Admit the exact retained ARM64 SDK artifact")
    assert retained["if"] == "${{ inputs.openwrt_arm64_replay }}"


def test_loongarch_media_and_guest_admit_the_same_signed_snapshot_host_packages():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    jobs = yaml.safe_load((root / "rust-loongarch-install.yml").read_text(encoding="utf-8"))["jobs"]
    for job in ("media", "install"):
        steps = jobs[job]["steps"]
        assert steps[0]["name"] == "Install the Debian x64 host tools"
        script = steps[0]["run"]
        source = next(line for line in script.splitlines() if "check-valid-until=no" in line)
        assert "[arch=amd64 signed-by=/usr/share/keyrings/debian-archive-keyring.gpg check-valid-until=no]" in source
        assert "https://snapshot.debian.org/archive/debian/20261129T103815Z/ trixie-backports main" in source
        assert script.count("check-valid-until=no") == 1
        assert "https://deb.debian.org/debian trixie-backports" not in script
        assert "allow-unauthenticated" not in script and "trusted=yes" not in script
        assert "apt-get -qq -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update" in script
        assert "version=1:11.1.3+ds-2~bpo13+1" in script
        assert 'packages=("qemu-system-misc=$version" "qemu-utils=$version" "qemu-system-common=$version" "qemu-system-data=$version")' in script
        simulate = 'apt-get --simulate install --no-install-recommends -t trixie-backports "${packages[@]}"'
        install = ('apt-get install -qq --yes --no-install-recommends \\'
                   '\n  -o Acquire::Retries=3 -t trixie-backports "${packages[@]}"')
        assert script.index(simulate) < script.index(install) < script.index("dpkg-query -W")
        assert "qemu-package-plan.txt" in script
    assert jobs["media"]["steps"][0] == jobs["install"]["steps"][0]


def test_retained_loongarch_intake_is_main_only_and_keeps_media_signature_gates():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    intake = yaml.safe_load((root / "rust-loongarch-media-intake.yml").read_text(encoding="utf-8"))
    worker = yaml.safe_load((root / "rust-loongarch-install.yml").read_text(encoding="utf-8"))
    job = intake["jobs"]["intake"]
    assert intake[True] == {"workflow_dispatch": None}
    assert job["runs-on"] == {"group": "rust-release-loongarch-media", "labels": ["self-hosted", "windows", "x64"]}
    assert intake["permissions"] == {"contents": "read"}
    assert "github.ref == 'refs/heads/main'" in job["if"] and "github.event_name == 'workflow_dispatch'" in job["if"]
    assert "emulebb/emulebb-build/.github/workflows/rust-loongarch-media-intake.yml@refs/heads/main" in job["if"]
    upload = next(step for step in job["steps"] if step.get("id") == "artifact")
    assert upload["with"]["path"].splitlines() == ["${{ env.LOONGARCH_MEDIA_ROOT }}/" + name for name in (
        "debian-testing-loong64-netinst.iso", "SHA256SUMS", "SHA256SUMS.sign",
    )]
    steps = worker["jobs"]["media"]["steps"]
    retained = next(step for step in steps if step.get("name") == "Verify and retrieve the selected retained Builder media")
    signed = next(step for step in steps if step.get("name") == "Fetch the selected signed Debian media and pinned firmware")
    assert worker[True]["workflow_call"]["secrets"] == {"retained_media_read_token": {"required": False}}
    assert retained["env"] == {"GH_TOKEN": "${{ secrets.retained_media_read_token || github.token }}"}
    assert retained["if"] == "inputs.media_artifact_id != ''"
    assert 'if [[ -z "$MEDIA_ARTIFACT_ID" ]]; then' in signed["run"]
    assert 'gpgv --status-fd 1' in signed["run"] and "sha256sum -c -" in signed["run"]
    readback = next(step for step in worker["jobs"]["verify"]["steps"] if step.get("id") == "readback")
    assert readback["env"]["EMULEBB_WORKSPACE_ROOT"] == "${{ github.workspace }}"
    assert readback["env"]["EMULEBB_WORKSPACE_OUTPUT_ROOT"] == "${{ runner.temp }}/loongarch-readback"
    assert 'media_member = "retained-media.json"' in readback["run"] and "verify-loongarch-guest.py" in readback["run"]


GNU_PACKAGE_ONLY_TARGETS = {
    "armv7-package": "armv7-unknown-linux-gnueabihf",
    "i686-package": "i686-unknown-linux-gnu",
    "ppc64le-package": "powerpc64le-unknown-linux-gnu",
    "riscv64-package": "riscv64gc-unknown-linux-gnu",
}
GNU_DIAGNOSTIC_TARGETS = {
    **GNU_PACKAGE_ONLY_TARGETS,
    "armv7-runtime": GNU_PACKAGE_ONLY_TARGETS["armv7-package"],
    "riscv64-runtime": GNU_PACKAGE_ONLY_TARGETS["riscv64-package"],
    "i686-runtime": GNU_PACKAGE_ONLY_TARGETS["i686-package"],
    "ppc64le-runtime": GNU_PACKAGE_ONLY_TARGETS["ppc64le-package"],
}


@pytest.mark.parametrize(("base", "suffix", "on_branch", "accepted"), [
    ("0.1.1", "-nightly.20261218.g{source}", True, True),
    ("0.1.1-beta.2", ".nightly.20261218.g{source}", True, True),
    ("0.1.1", ".nightly.20261218.g{source}", True, False),
    ("0.1.1-beta.2", "-nightly.20261218.g{source}", True, False),
    ("0.1.1", "-nightly.20261218.g{wrong_source}", True, False),
    ("0.1.1", "-nightly.20261218.g{source}", False, False),
])
def test_arch_arm_preview_binds_the_topic_ancestor_and_nightly_version(
    tmp_path, base, suffix, on_branch, accepted,
):
    workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
    jobs = yaml.safe_load((workflows / "rust-distribution-candidates.yml").read_bytes())["jobs"]
    producer = jobs["arch-arm-musl"]
    for guard in ("github.repository == 'emulebb/emulebb-build'", "github.ref_type == 'branch'",
                  "github.ref != 'refs/heads/main'", "github.ref_name != github.event.repository.default_branch"):
        assert guard in producer["if"]
    checkout = next(step for step in producer["steps"] if step.get("with", {}).get("path") == "repos/emulebb-rust")
    assert checkout["with"]["ref"] == "${{ github.ref }}"
    assert checkout["with"]["fetch-depth"] == 0
    builder_checkout = next(step for step in producer["steps"] if step.get("with", {}).get("path") == "repos/emulebb-build")
    assert builder_checkout["with"]["ref"] == "${{ github.sha }}"
    assert 'test "$GITHUB_SHA" = "$GITHUB_WORKFLOW_SHA"' in producer["steps"][0]["run"]
    assert '[[ "$RUST_SHA" =~ ^[0-9a-f]{40}$ ]]' in producer["steps"][0]["run"]
    package = next(step["run"] for step in producer["steps"] if step.get("id") == "package")
    assert ".source.emulebbBuild.commit == $builder and .workflow.workflowSha == $builder" in package
    bind = next(step["run"] for step in producer["steps"] if step.get("id") == "source")

    def git(*arguments):
        return subprocess.check_output(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *arguments],
            cwd=tmp_path, text=True,
        ).strip()

    cargo = tmp_path / "Cargo.toml"
    cargo.write_text(f'[workspace.package]\nversion = "{base}"\n', encoding="utf-8")
    release = tmp_path / ".github/workflows/release.yml"
    release.parent.mkdir(parents=True)
    release.write_text(yaml.safe_dump({"env": {key: "a" * 40 for key in (
        "EMULEBB_TOOLING_REF", "MINIUPNP_REF", "PCPNATPMP_REF",
    )}}), encoding="utf-8")
    git("init", "--quiet", "--initial-branch=feature/next-cycle")
    git("add", ".")
    git("commit", "--quiet", "-m", "Candidate")
    source = git("rev-parse", "HEAD")
    git("commit", "--quiet", "--allow-empty", "-m", "Topic tip")
    if not on_branch:
        git("checkout", "--quiet", "--detach", source)
        git("commit", "--quiet", "--allow-empty", "-m", "Off-topic candidate")
        source = git("rev-parse", "HEAD")
        git("checkout", "--quiet", "feature/next-cycle")

    version = base + suffix.format(source=source[:8], wrong_source=source[:7] + ("0" if source[7] != "0" else "1"))
    output = tmp_path / "output"
    result = subprocess.run([sys.executable, "-B", "-c", bind], cwd=tmp_path, capture_output=True, text=True,
                            env={**os.environ, "RUST_SHA": source, "RELEASE_VERSION": version, "GITHUB_OUTPUT": str(output)})
    assert (result.returncode == 0) == accepted, result.stderr
    assert output.is_file() == accepted
    if accepted:
        expected_pins = [f"{name}={'a' * 40}" for name in ("tooling", "miniupnp", "pcp")]
        assert output.read_text(encoding="utf-8").splitlines() == expected_pins

    qualification = yaml.safe_load((workflows / "rust-distribution-qualification.yml").read_bytes())["jobs"]
    admission = next(step for step in qualification["select-release"]["steps"] if step.get("id") == "diagnostic")
    version_pattern = next(line for line in admission["run"].splitlines() if line.startswith('[[ "$VERSION" =~ '))
    shape = re.fullmatch(version_pattern.removeprefix('[[ "$VERSION" =~ ').removesuffix(" ]]"), version)
    assert bool(shape and version.endswith(f".g{source[:8]}") and on_branch) == accepted


def test_gnu_readiness_dispatch_keeps_media_and_package_independent():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    preflight = yaml.safe_load((root / "rust-distribution-candidates.yml").read_text(encoding="utf-8"))
    assert preflight["permissions"] == {"actions": "read", "contents": "read"}
    assert preflight[True]["workflow_dispatch"]["inputs"]["gnu_port_preflight"]["options"] == [
        "none", "ibm-z", "loongarch64", "riscv64", "armv7", *GNU_DIAGNOSTIC_TARGETS,
    ]
    for job in ("ibm-z-diagnostic", "loongarch-install", "arch-arm-musl", "qualify"):
        assert "inputs.gnu_port_preflight == 'none'" in preflight["jobs"][job]["if"]
    for port, workflow in (("ibm-z", "rust-ibm-z-diagnostic.yml"), ("loongarch64", "rust-loongarch-install.yml")):
        job = "loongarch" if port == "loongarch64" else port
        call = preflight["jobs"][job + "-readiness"]
        assert call["if"].split(" && ")[0] == f"inputs.gnu_port_preflight == '{port}'"
        assert call["uses"] == f"./.github/workflows/{workflow}"
        assert call["with"]["preflight_only"] is True
        jobs = yaml.safe_load((root / workflow).read_text(encoding="utf-8"))["jobs"]
        assert "needs" not in jobs["media"] and "needs" not in jobs["package"]
        assert "!inputs.preflight_only" in jobs["package"]["if"]
    ibm_workflow = yaml.safe_load((root / "rust-ibm-z-diagnostic.yml").read_text(encoding="utf-8"))
    assert re.fullmatch(r"\$\{\{ inputs\.harness_sha \|\| '[0-9a-f]{40}' \}\}", ibm_workflow["env"]["HARNESS_SHA"])
    ibm_z = ibm_workflow["jobs"]
    for job in ("media", "guest", "verify"):
        harness, = (step["with"] for step in ibm_z[job]["steps"]
                    if step.get("with", {}).get("repository") == "emulebb/emulebb-build-tests")
        assert harness["ref"] == "${{ env.HARNESS_SHA }}"
    assert ibm_z["guest"]["needs"] == ["media", "package"]
    prepare = next(step for step in ibm_z["media"]["steps"] if step.get("name") == "Probe QEMU and fetch hash-pinned IBM Z media")
    assert "emule_workspace.ibm_z_media" in prepare["run"]
    restore = next(step for step in ibm_z["guest"]["steps"] if step.get("name") == "Restore verified IBM Z media")
    assert restore["with"]["artifact-ids"] == "${{ needs.media.outputs.artifact_id }}"
    assert restore["with"]["digest-mismatch"] == "error"


def test_gnu_package_diagnostic_keeps_exclusive_nonpublishing_callers():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    workflow = yaml.safe_load((root / "rust-distribution-candidates.yml").read_bytes())
    assert set(workflow[True]) == {"workflow_dispatch"}
    assert len(workflow[True]["workflow_dispatch"]["inputs"]) <= 25
    jobs = workflow["jobs"]
    admission, call = (jobs[name] for name in ("gnu-package-admission", "gnu-package"))
    assert admission["permissions"] == {"contents": "read"}
    assert admission["if"].startswith(
        "(endsWith(inputs.gnu_port_preflight, '-package') || endsWith(inputs.gnu_port_preflight, '-runtime')) &&"
    )
    assert "github.repository == 'emulebb/emulebb-build'" in admission["if"]
    assert "github.ref_type == 'branch'" in admission["if"]
    assert "github.ref != 'refs/heads/main'" in admission["if"]
    assert "github.ref_name != github.event.repository.default_branch" in admission["if"]
    assert call["needs"] == "gnu-package-admission"
    assert call["if"] == "needs.gnu-package-admission.outputs.runtime_port == ''"
    assert call["uses"] == "./.github/workflows/rust-gnu-port-diagnostic-package.yml"
    replay = jobs["gnu-runtime"]
    assert replay["if"] == "needs.gnu-package-admission.outputs.runtime_port != ''"
    assert replay["needs"] == call["needs"] and replay["with"] == call["with"]
    assert replay["uses"] == "./.github/workflows/rust-gnu-port-guest.yml"
    assert call["with"] == {
        "source_sha": "${{ needs.gnu-package-admission.outputs.source_sha }}",
        "release_version": "${{ needs.gnu-package-admission.outputs.release_version }}",
        "release_channel": "nightly",
        "target": "${{ needs.gnu-package-admission.outputs.target }}",
        "exclusive": True,
    }
    for name, other in jobs.items():
        if name not in {"gnu-package-admission", "gnu-package", "gnu-runtime"}:
            assert re.search(
                r"inputs\.gnu_port_preflight\s*==\s*'(none|ibm-z|loongarch64|riscv64|armv7)'"
                r"|!endsWith\(inputs\.gnu_port_preflight, '-package'\)", other["if"],
            ), name
    for name in ("freebsd-upgrade-baseline", "freebsd-arm64-diagnostic"):
        assert "!endsWith(inputs.gnu_port_preflight, '-package')" in jobs[name]["if"]
        assert "!endsWith(inputs.gnu_port_preflight, '-runtime')" in jobs[name]["if"]
    producer = yaml.safe_load((root / "rust-gnu-port-diagnostic-package.yml").read_bytes())
    step = next(item for item in producer["jobs"]["package"]["steps"] if item.get("id") == "target")
    assert "github.repository == 'emulebb/emulebb-build'" in step["env"]["DIAGNOSTIC"]
    assert "inputs.exclusive" in step["env"]["DIAGNOSTIC"]
    guard = step["run"].split("select_guest_port() {", 1)[1].split("\n}", 1)[0]
    assert 'if [[ "$mode" != diagnostic ||' in guard
    assert '"$GITHUB_WORKFLOW_REF" != "emulebb/emulebb-build/.github/workflows/rust-distribution-candidates.yml@$GITHUB_REF"' in guard
    assert 'local selector="${cpu}-package"' in guard
    assert 'if [[ "$mode" == stable ]]; then' in guard
    assert 'github.repository == \'emulebb/emulebb-rust\' && !inputs.exclusive' in step["env"]["STABLE"]
    assert "emulebb/emulebb-rust/.github/workflows/release.yml@" in step["env"]["STABLE"]
    assert '[[ "$SOURCE_SHA" == "$GITHUB_SHA" && "$SOURCE_SHA" == "$GITHUB_WORKFLOW_SHA" ]]' in step["run"]
    assert '[[ "$BUILDER_PIN" == "$BUILDER_WORKFLOW_SHA"' in step["run"]
    assert '--arg key "gnu_$cpu"' in guard and '$i[$key] == "true"' in guard
    assert '"$GNU_PACKAGE_SELECTION" == "${cpu}-runtime" ]]' in guard
    assert '"$GNU_PACKAGE_SELECTION" != "$selector"' in guard
    assert '"$GNU_PACKAGE_REQUEST" != "$RELEASE_VERSION@$SOURCE_SHA"' in guard
    assert "exit 1" in guard
    for selector, target in GNU_PACKAGE_ONLY_TARGETS.items():
        assert f"{target}) select_guest_port {selector.removesuffix('-package')} ;;" in step["run"]
    assert "s390x-unknown-linux-gnu) cpu=s390x; lane=ibm-z ;;" in step["run"]
    assert "loongarch64-unknown-linux-gnu) cpu=loong64; lane=loongarch ;;" in step["run"]


@pytest.mark.parametrize(("overrides", "source", "version", "expected_error"), [
    *(({"gnu_port_preflight": selector}, "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", None)
      for selector in GNU_DIAGNOSTIC_TARGETS),
    ({"freebsd_diagnostic_architecture": "arm64", "nas_only": "false", "ibm_z_source_sha": "", "retained_diagnostic": "none"},
     "a" * 40, "0.1.0-beta.2.nightly.20261218.gaaaaaaaa", None),
    ({"retained_diagnostic": "macos-universal2"}, "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "defaults"),
    ({"target": "riscv64gc-unknown-linux-gnu"}, "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "defaults"),
    ({"gnu_port_preflight": "armv7"}, "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "supported GNU package"),
    ({"gnu_port_preflight": "loongarch64-package"}, "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "supported GNU package"),
    ({"freebsd_diagnostic_architecture": "x64-upgrade-rebuild"}, "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "defaults"),
    ({"freebsd_arm64_source_sha": "b" * 40}, "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "defaults"),
    ({"freebsd_arm64_prepare_only": "true"}, "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "defaults"),
    ({"gnu_port_preflight": "armv7-runtime", "freebsd_arm64_prepare_only": "true"},
     "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "defaults"),
    ({"gnu_port_preflight": "riscv64-runtime", "nas_only": "true"},
     "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "defaults"),
    ({"gnu_port_preflight": "i686-runtime", "nas_only": "true"},
     "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "defaults"),
    ({"gnu_port_preflight": "s390x-runtime"},
     "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "supported GNU package"),
    ({"nas_only": True}, "a" * 40, "0.1.1-nightly.20261218.gaaaaaaaa", "defaults"),
    ({}, "short", "0.1.1-nightly.20261218.gaaaaaaaa", "full lowercase"),
    ({}, "a" * 40, "0.1.1-nightly.20261218.gbbbbbbbb", "exact Rust source"),
])
def test_gnu_exclusive_dispatch_rejects_wrong_target_mixed_and_mismatched_inputs(
    tmp_path, overrides, source, version, expected_error,
):
    import json
    import os

    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-distribution-candidates.yml"
    step = yaml.safe_load(workflow.read_bytes())["jobs"]["gnu-package-admission"]["steps"][0]
    assert step["shell"] == "python"
    inputs = {"gnu_port_preflight": "armv7-package", "release_version": f"{version}@{source}", **overrides}
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"inputs": inputs}), encoding="utf-8")
    output = tmp_path / "output"
    result = subprocess.run([sys.executable, "-B", "-c", step["run"]], capture_output=True, text=True,
                            env={**os.environ, "GITHUB_EVENT_PATH": str(event), "GITHUB_OUTPUT": str(output)})
    if expected_error:
        assert result.returncode == 1 and expected_error in result.stderr
        assert not output.exists()
    else:
        assert result.returncode == 0, result.stderr
        selector = inputs["gnu_port_preflight"]
        target = GNU_DIAGNOSTIC_TARGETS[selector]
        runtime_port = selector.removesuffix("-runtime") if selector.endswith("-runtime") else ""
        assert output.read_text(encoding="utf-8") == (
            f"source_sha={source}\nrelease_version={version}\ntarget={target}\nruntime_port={runtime_port}\n"
        )


@pytest.mark.parametrize("port", ["armv7", "riscv64", "ppc64le", "i686"])
@pytest.mark.parametrize("branch,publish", [("feature/guest", False), ("main", False), ("main", True)])
def test_gnu_producer_requires_the_matching_stable_dispatch(tmp_path, port, branch, publish):
    bash = shutil.which("bash")
    if not bash or not shutil.which("jq") or (os.name == "nt" and not Path(bash).with_name("sh.exe").exists()):
        pytest.skip("requires Bash and jq on the test host")
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-gnu-port-diagnostic-package.yml"
    steps = yaml.safe_load(workflow.read_bytes())["jobs"]["package"]["steps"]
    script = next(step["run"] for step in steps if step.get("id") == "target")
    source = "a" * 40
    env = {
        **os.environ, "SOURCE_SHA": source, "GITHUB_SHA": source, "GITHUB_WORKFLOW_SHA": source,
        "TARGET": GNU_PACKAGE_ONLY_TARGETS[f"{port}-package"], "BUILDER_PIN": "b" * 40, "BUILDER_WORKFLOW_SHA": "b" * 40,
        "HARNESS_PIN": "c" * 40, "DIAGNOSTIC": "false", "NIGHTLY": "false", "STABLE": "true",
        "RELEASE_VERSION": "0.1.2", "RELEASE_CHANNEL": "stable", "GITHUB_EVENT_PATH": "event.json",
        "GITHUB_REF": f"refs/heads/{branch}", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_ENV": "environment", "GITHUB_OUTPUT": "outputs",
    }
    inputs = {"ref": source, f"gnu_{port}": "true", "platform_profile": "full",
              "stable_rehearsal": "false" if publish else "true", "publish_stable": "rust-v0.1.2" if publish else ""}
    faults = [
        ({f"gnu_{port}": "false"}, {}), ({"ref": "e" * 40}, {}), ({"platform_profile": "windows-linux"}, {}),
        ({"publish_stable": "rust-v0.1.1"}, {}), ({"stable_rehearsal": "false", "publish_stable": ""}, {}),
        ({}, {"BUILDER_PIN": "d" * 40}), ({}, {"GITHUB_WORKFLOW_SHA": "d" * 40}),
        ({}, {"NIGHTLY": "true", "STABLE": "false", "RELEASE_CHANNEL": "nightly"}),
    ]
    if branch != "main":
        faults.append(({"stable_rehearsal": "false", "publish_stable": "rust-v0.1.2"}, {}))
    for changes, overrides in [*faults, ({}, {})]:
        (tmp_path / "event.json").write_text(json.dumps({"inputs": inputs | changes}), encoding="utf-8")
        result = subprocess.run([bash, "-c", script], cwd=tmp_path, env=env | overrides, capture_output=True, text=True)
        output = tmp_path / "outputs"
        if changes or overrides:
            assert result.returncode != 0 and not output.exists(), (changes, overrides)
        else:
            assert result.returncode == 0, result.stderr
            assert output.read_text().splitlines() == [f"cpu={port}", f"artifact_name={port}-stable-package-2",
                                                       f"builder_sha={env['BUILDER_PIN']}"]


@pytest.mark.parametrize("port", ["armv7", "riscv64", "i686", "ppc64le"])
@pytest.mark.parametrize("mode", ["diagnostic", "stable"])
def test_gnu_runtime_admits_only_the_matching_target_with_the_reviewed_harness(tmp_path, port, mode):
    bash = shutil.which("bash")
    if not bash or (os.name == "nt" and not Path(bash).with_name("sh.exe").exists()):
        pytest.skip("requires Bash on the test host")
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust-gnu-port-guest.yml"
    runtime = yaml.safe_load(workflow.read_bytes())["jobs"]["guest"]
    script = next(step["run"] for step in runtime["steps"] if step.get("id") == "authority")
    branch = "fix/gnu-replay"
    ref = f"refs/heads/{branch}"
    stable = mode == "stable"
    repo = "emulebb/emulebb-rust" if stable else "emulebb/emulebb-build"
    caller = "release.yml" if stable else "rust-distribution-candidates.yml"
    sha = "a" * 40 if stable else "b" * 40
    env = {
        **os.environ, "GITHUB_REPOSITORY": repo, "GITHUB_EVENT_NAME": "workflow_dispatch", "PORT_MODE": mode,
        "GITHUB_REF_TYPE": "branch", "GITHUB_REF": ref, "GITHUB_REF_NAME": branch, "DEFAULT_BRANCH": "main",
        "GITHUB_WORKFLOW_REF": f"{repo}/.github/workflows/{caller}@{ref}", "BUILDER_WORKFLOW_SHA": "b" * 40,
        "GITHUB_SHA": sha, "GITHUB_WORKFLOW_SHA": sha, "BUILDER_SHA": "b" * 40, "SELECTION": f"{port}-runtime",
        "EXCLUSIVE": "false" if stable else "true", "RELEASE_CHANNEL": "stable" if stable else "nightly",
        "SOURCE_SHA": "a" * 40, "HARNESS_SHA": "f" * 40, "TOOLING_SHA": "c" * 40,
        "MINIUPNP_SHA": "d" * 40, "PCP_SHA": "e" * 40, "GNU_RUNTIME_PORT": port,
        "ARTIFACT_NAME": f"{port}-{mode}-package-1", "GITHUB_RUN_ATTEMPT": "1", "ARTIFACT_ID": "123",
        "GITHUB_OUTPUT": "outputs", "GITHUB_ENV": "environment", "RUNNER_TEMP": ".",
        **{key: "f" * 64 for key in ("OPENAPI_SHA", "ARTIFACT_DIGEST", "PACKAGE_SHA", "MANIFEST_SHA")},
    }
    other = "i686" if port == "armv7" else "armv7"
    for changes in ({"ARTIFACT_NAME": f"{port}-{mode}-package-2"}, {"BUILDER_WORKFLOW_SHA": "e" * 40},
                    {"ARTIFACT_NAME": f"{port}-{'diagnostic' if stable else 'stable'}-package-1"}):
        altered = env | {"GNU_RUNTIME_TARGET": GNU_DIAGNOSTIC_TARGETS[f"{port}-runtime"]} | changes
        result = subprocess.run([bash, "-c", script], cwd=tmp_path, env=altered, capture_output=True, text=True)
        assert result.returncode != 0 and not (tmp_path / "outputs").exists()
    for selected in (other, port):
        env["GNU_RUNTIME_TARGET"] = GNU_DIAGNOSTIC_TARGETS[f"{selected}-runtime"]
        result = subprocess.run([bash, "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True)
        output = tmp_path / "outputs"
        if selected != port:
            assert result.returncode != 0 and not output.exists()
        else:
            assert result.returncode == 0, result.stderr
            assert output.read_text().splitlines() == [f"harness_sha={env['HARNESS_SHA']}"]


def test_gnu_runtime_is_opt_in_and_independently_reads_back_same_attempt_artifacts():
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    workflow = yaml.safe_load((root / "rust-gnu-port-guest.yml").read_bytes())
    ibm = yaml.safe_load((root / "rust-ibm-z-diagnostic.yml").read_bytes())
    assert set(workflow[True]) == {"workflow_call"}
    assert workflow[True]["workflow_call"]["outputs"] == ibm[True]["workflow_call"]["outputs"]
    assert workflow["permissions"] == {"actions": "read", "contents": "read"}
    jobs = workflow["jobs"]
    package, runtime, readback = jobs["package"], jobs["guest"], jobs["verify"]
    assert package["uses"] == "./.github/workflows/rust-gnu-port-diagnostic-package.yml"
    assert package["with"] == {
        key: "${{ inputs." + key + " }}" for key in (
            "target", "source_sha", "release_version", "release_channel", "exclusive", "builder_sha", "harness_sha",
        )
    }
    assert runtime["needs"] == "package"
    assert readback["needs"] == ["package", "guest"]
    for job in (runtime, readback):
        assert job["env"]["GNU_RUNTIME_PORT"] == "${{ needs.package.outputs.cpu }}"
        assert job["permissions"] == {"actions": "read", "contents": "read"}
        for checkout in (step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@")):
            assert checkout["with"]["persist-credentials"] is False
            if checkout["with"]["path"] == "builder":
                assert checkout["with"]["repository"] == "emulebb/emulebb-build"
                assert checkout["with"]["ref"] == "${{ env.BUILDER_SHA }}"
    assert runtime["env"]["HARNESS_SHA"] == (
        "${{ github.repository == 'emulebb/emulebb-build' && '9538b8c38b622e367b5a8df26565873d00c9cc2b' || inputs.harness_sha }}"
    )
    assert readback["env"]["HARNESS_SHA"] == "${{ needs.guest.outputs.harness_sha }}"
    assert readback["env"]["BASE_SHA"] == "${{ needs.guest.outputs.base_sha }}"
    assert readback["env"]["GUEST_DIGEST"] == "${{ needs.guest.outputs.artifact_digest }}"
    assert readback["outputs"]["receipt_sha"] == "${{ steps.verify.outputs.receipt_sha }}"
    steps = {step["name"]: step for step in runtime["steps"] if "name" in step}
    authority = steps["Admit the exact caller and immutable replay authorities"]["run"]
    assert 'test "$GITHUB_SHA" = "$GITHUB_WORKFLOW_SHA"' in authority
    assert "HARNESS_SHA=" not in authority
    assert 'test "$ARTIFACT_NAME" = "$GNU_RUNTIME_PORT-$PORT_MODE-package-$GITHUB_RUN_ATTEMPT"' in authority
    checkout = steps["Checkout the trusted Harness history"]["with"]
    assert checkout["ref"] == "refs/heads/main" and checkout["fetch-depth"] == 0
    selection = steps["Verify the pinned checkouts, Harness ancestry, and producer materials"]["run"]
    detach = selection.index('git -C harness checkout --detach --quiet "$HARNESS_SHA"')
    assert selection.index('git -C harness merge-base --is-ancestor "$HARNESS_SHA" refs/remotes/origin/main') < detach
    assert "git -C harness fetch" not in selection
    assert "FETCH_HEAD" not in selection
    assert selection.index('check_head harness "$HARNESS_SHA"') > detach
    artifact_name = "Verify the exact Actions archive and package against this run"
    assert list(steps).index(artifact_name) < list(steps).index("Prepare QEMU and filesystem tools from signed Ubuntu repositories")
    artifact = steps[artifact_name]["run"]
    for fragment in (".workflow_run.head_sha == $caller", "$ARTIFACT_DIGEST", "workflowSha:$caller", "emulebbBuild:$builder",
                     "sha256sum --check --strict", ".cargoLockSha256 == $cargo", 'publicationEligible:false'):
        assert fragment in artifact
    staging = steps["Assemble the signed GNU replay inputs"]["run"]
    assert "riscv64_media --retain-boot-firmware" in staging
    assert "riscv64_media --stage-storage-kernel" in staging
    assert "riscv64_media --stage-runtime-packages" in staging
    assert 'ubuntu_qemu_firmware "$port" --output "$root/firmware"' in staging
    replay = steps["Seal the GNU replay media and verify the full packaged lifecycle"]["run"]
    assert "armv7_package_media --mode full-smoke" in replay
    assert "riscv64_package_media" in replay
    assert '--hosted-storage-evidence-dir "$root/evidence/storage-proof"' in replay
    assert 'portable_guest_replay "$port"' in replay
    assert '--local-riscv64-diagnostic-receipt' not in replay
    assert 'pack-objects --stdout --revs' in replay and '--thin' not in replay
    assert 'signed_gnu_package_media "$port"' in replay
    assert '--hosted-signed-gnu-receipt "$media"' in replay
    assert '--firmware-receipt "$firmware_receipt"' in replay
    assert 'chmod a-w "$base"' in replay
    assert '--work-dir "$root/overlay" --output-dir "$root/evidence/runtime"' in replay
    verify = next(step["run"] for step in readback["steps"] if step.get("shell") == "python")
    assert 'package_name = f"{port}-{mode}-package-{attempt}"' in verify
    assert 'download("GUEST", f"{port}-{mode}-guest-{attempt}")' in verify
    assert 'verify_hosted_gnu_package(' in verify
    assert '("stable", ("emulebb/emulebb-rust", source["emulebbRust"], "stable"))' in verify
    assert 'int(workflow["runId"]), workflow["workflowSha"])' in verify
    assert 'receipt_sha={hashlib.sha256(payload).hexdigest()}' in verify
    assert 'cargo_lock_sha256=hashlib.sha256(cargo).hexdigest()' in verify
    assert 'openapi_sha256=config["openapi_sha256"]' in verify


@pytest.mark.parametrize(("target", "package"), [("riscv64", "qemu-system-misc"), ("armv7", "qemu-system-arm")])
def test_small_port_readiness_has_no_candidate_source_or_publish_path(target, package):
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    jobs = yaml.safe_load((root / "rust-distribution-candidates.yml").read_bytes())["jobs"]
    lane = jobs[f"{target}-readiness"]
    condition = lane["if"]
    assert condition.startswith(f"inputs.gnu_port_preflight == '{target}' &&")
    assert "github.ref_name != github.event.repository.default_branch" in condition
    assert "inputs.openbsd_harness_sha == ''" in condition
    assert "inputs.freebsd_arm64_source_sha == ''" in condition
    assert lane["permissions"] == {"contents": "read"}
    assert lane["env"] == {"GNU_MEDIA_TARGET": target}
    assert "needs" not in lane
    admission, checkout, install, verify, retain = lane["steps"]
    assert 'test "$GITHUB_EVENT_NAME" = workflow_dispatch' in admission["run"]
    assert 'test "$GITHUB_REF_NAME" != "$DEFAULT_BRANCH"' in admission["run"]
    assert '.release_version == "unused"' in admission["run"]
    assert checkout["with"] == {"ref": "${{ github.sha }}", "persist-credentials": False}
    assert "/etc/apt/sources.list.d/ubuntu.sources" in install["run"]
    assert f"{target}) package={package} ;;" in install["run"]
    assert '-m "emule_workspace.${GNU_MEDIA_TARGET}_media"' in verify["run"]
    assert retain["with"]["path"].endswith("/${{ env.GNU_MEDIA_TARGET }}-media-preflight.json")
    for name in ("freebsd-upgrade-baseline", "freebsd-arm64-diagnostic"):
        assert f"inputs.gnu_port_preflight != '{target}'" in jobs[name]["if"]


def test_manual_chocolatey_qualification_reuses_one_catalog_on_both_native_runners():
    from ast import FunctionDef, Module, parse
    import re

    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    wrapper = yaml.safe_load((root / "rust-distribution-candidates.yml").read_text(encoding="utf-8"))
    worker = yaml.safe_load((root / "rust-distribution-qualification.yml").read_text(encoding="utf-8"))
    option = {"type": "boolean", "default": False}
    for definition in (wrapper[True]["workflow_dispatch"], worker[True]["workflow_call"]):
        for name in ("chocolatey_only", "chocolatey_update_rollback"):
            choice = definition["inputs"][name]
            assert {key: choice[key] for key in option} == option
    assert wrapper["jobs"]["qualify"]["with"]["chocolatey_only"] == "${{ inputs.chocolatey_only || false }}"
    assert wrapper["jobs"]["qualify"]["with"]["chocolatey_update_rollback"] == (
        "${{ inputs.chocolatey_update_rollback || false }}"
    )

    jobs = worker["jobs"]
    guard = next(step for step in jobs["select-release"]["steps"] if step.get("name") ==
                 "Require manual published-release Chocolatey mode")
    assert guard["if"] == "${{ inputs.chocolatey_only || inputs.chocolatey_update_rollback }}"
    assert 'test "$CHOCOLATEY_ONLY" = true' in guard["run"]
    job = jobs["chocolatey-native"]
    assert "inputs.chocolatey_only && github.repository == 'emulebb/emulebb-build'" in job["if"]
    assert "github.event_name == 'workflow_dispatch'" in job["if"]
    assert job["needs"] == ["select-release", "windows-catalogs"]
    assert job["strategy"] == {"fail-fast": False, "matrix": {"include": [
        {"arch": "x64", "runner": "windows-2025"}, {"arch": "arm64", "runner": "windows-11-arm"},
    ]}}
    assert job["runs-on"] == "${{ matrix.runner }}"
    assert job["env"]["CHOCOLATEY_ARCH"] == "${{ matrix.arch }}"
    assert job["env"]["CATALOG_SHA256"] == "${{ needs.windows-catalogs.outputs.chocolatey_catalog_sha256 }}"
    assert next(step for step in job["steps"] if step.get("uses", "").startswith("actions/setup-python"))[
        "with"]["architecture"] == "${{ matrix.arch }}"
    assert next(step for step in job["steps"] if step.get("uses", "").startswith("actions/download-artifact"))[
        "with"]["artifact-ids"] == "${{ needs.windows-catalogs.outputs.chocolatey_id }}"
    baseline = next(step for step in job["steps"] if step.get("name") == "Download the exact qualified baseline package and payloads")
    assert baseline["if"] == "${{ inputs.chocolatey_update_rollback }}"
    assert baseline["with"]["run-id"] == "${{ env.CHOCOLATEY_BASELINE_RUN }}"
    assert baseline["with"]["artifact-ids"] == "${{ env.CHOCOLATEY_BASELINE_ARTIFACT }}"
    assert job["env"]["CHOCOLATEY_BASELINE_WORKFLOW"] == "434718126"
    assert job["env"]["CHOCOLATEY_BASELINE_ARTIFACT"] == "16150743593"
    assert job["env"]["CHOCOLATEY_BASELINE_PACKAGE_SHA256"] == (
        "e857b11ddc68c9b280479f0b8050a779a4bad3f6877d9b66a0537bcad873f204"
    )
    assert next(step for step in job["steps"] if step.get("uses", "").startswith("actions/upload-artifact"))[
        "with"]["name"] == ("chocolatey-${{ matrix.arch }}-"
                           "${{ inputs.chocolatey_update_rollback && 'update-rollback-proof' || 'proof' }}-"
                           "${{ github.run_attempt }}")

    stage = next(step for step in jobs["windows-catalogs"]["steps"] if step.get("id") == "chocolatey-inputs")
    assert "foreach ($arch in @('x64', 'arm64'))" in stage["run"]
    assert '"$stem.zip", "$stem.zip.manifest.json", "$stem.sbom.spdx.json"' in stage["run"]
    command = next(step["run"] for step in job["steps"] if step.get("shell") == "python")
    parsed = parse(command)
    ordering = next(node for node in parsed.body if isinstance(node, FunctionDef) and node.name == "nightly_order")
    namespace = {"re": re}
    exec(compile(Module(body=[ordering], type_ignores=[]), "Chocolatey workflow ordering", "exec"), namespace)
    order = namespace["nightly_order"]
    baseline_version = job["env"]["CHOCOLATEY_BASELINE_VERSION"]
    assert order("0.1.0-beta.2.nightly.20261209.g0000000") > order(baseline_version)
    assert order("0.1.0-beta.2.nightly.20261208.g9ffffff") < order(baseline_version)
    assert order("0.1.0-beta.10.nightly.20261208.g0000000") > order(baseline_version)
    assert order("0.1.0-rc.1.nightly.20261208.g0000000") > order(baseline_version)
    with pytest.raises(SystemExit, match="canonical Nightly"):
        order("0.1.0-rc.1")
    assert 'smoke.WINDOWS_MACHINES[arch]' in command
    assert '"--platform", arch' in command
    assert '"packageSha256": candidate.expected_package_sha256' in command
    assert 'fixture_args = ["--update-fixture", str(fixture)]' in command
    assert '"--release-version", initial.release_version' in command
    assert '(("update", candidate), ("rollback", initial))' in command
