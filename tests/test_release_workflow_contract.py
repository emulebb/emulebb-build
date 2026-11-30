import shlex

import pytest

from emule_workspace.release_workflow_contract import (
    CHECKOUTS, RELEASE_PREFLIGHT_CHECKOUTS, RELEASE_PREFLIGHT_COMMAND, REQUIRED_DEPENDENCIES, check_nightly,
    check_workflow,
)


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


def test_existing_apk_admission_cannot_be_removed_from_a_proposed_workflow():
    workflow = draft_release()
    with pytest.raises(RuntimeError, match="android-apk-qualification: missing dependencies android-apk-admission"):
        check_workflow(workflow, require_apk_admission=True)


def test_release_preflight_is_unconditional_and_consumes_the_effective_pins():
    workflow = draft_release()
    source = workflow["jobs"]["verify-source"] = {"needs": "prepare", "steps": [
        {"uses": "actions/checkout@fixture", "with": {
            "repository": f"emulebb/{repo}", "path": path, "ref": "${{ env." + pin + " }}",
            "persist-credentials": False,
        }} for path, (repo, pin) in RELEASE_PREFLIGHT_CHECKOUTS.items()
    ]}
    command = {
        "run": " ".join(f'"{arg}"' if arg.startswith("$") else shlex.quote(arg)
                        for arg in RELEASE_PREFLIGHT_COMMAND),
        "env": {"EXPECTED_SOURCE_SHA": "${{ needs.prepare.outputs.source_sha }}"},
    }
    source["steps"].append(command)
    check_workflow(workflow, require_release_preflight=True)
    command["continue-on-error"] = True
    with pytest.raises(RuntimeError, match="must run the exact release input gate"):
        check_workflow(workflow, require_release_preflight=True)
    source["steps"].pop()
    with pytest.raises(RuntimeError, match="must run the exact release input gate"):
        check_workflow(workflow, require_release_preflight=True)
