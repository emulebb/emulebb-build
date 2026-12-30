"""Cross-check hosted release checkout roles and qualification dependencies."""

from __future__ import annotations

from itertools import chain
import json
import re
import shlex


NATIVE_CODE = {
    ".ci/emulebb-miniupnp": ("emulebb-miniupnp", "MINIUPNP_REF"),
    ".ci/emulebb-libpcpnatpmp": ("emulebb-libpcpnatpmp", "PCPNATPMP_REF"),
}
PRODUCER = ("emulebb-build", "EMULEBB_BUILD_REF")
OCI_PRODUCER = ("emulebb-build", "EMULEBB_OCI_BUILD_REF")
VALIDATOR = ("emulebb-build", "EMULEBB_RELEASE_VALIDATOR_REF")
APK_BUILDER = ("emulebb-build", "EMULEBB_APK_BUILD_REF")
HARNESS = ("emulebb-build-tests", "EMULEBB_BUILD_TESTS_REF")
APK_HARNESS = ("emulebb-build-tests", "EMULEBB_APK_BUILD_TESTS_REF")
APK_SELECTED_REFS = {APK_BUILDER[1]: "apk_build_ref", APK_HARNESS[1]: "apk_harness_ref"}
TOOLING = ("emulebb-tooling", "EMULEBB_TOOLING_REF")
OPTIONAL_READER = ("emulebb-build", "EMULEBB_OPTIONAL_REHEARSAL_BUILDER_REF")
ASSEMBLY_CONDITIONS = {
    "emulebb-apk-build": "${{ inputs.channel == 'nightly' }}",
    "optional-release-reader": "${{ inputs.rehearse_optional_distributions }}",
}
RELEASE_PREFLIGHT_SCRIPT = "tools/check_release_preflight.py"
RELEASE_PREFLIGHT_CHECKOUTS = {".ci/emulebb-build": PRODUCER, ".ci/emulebb-build-tests": HARNESS,
                               ".ci/emulebb-tooling": TOOLING}
RELEASE_PREFLIGHT_COMMAND = [
    "python", "-B", RELEASE_PREFLIGHT_SCRIPT, "--source-sha", "$EXPECTED_SOURCE_SHA",
    "--builder-repo", ".ci/emulebb-build", "--builder-sha", "$EMULEBB_BUILD_REF",
    "--harness-repo", ".ci/emulebb-build-tests", "--harness-sha", "$EMULEBB_BUILD_TESTS_REF",
    "--tooling-repo", ".ci/emulebb-tooling", "--tooling-sha", "$EMULEBB_TOOLING_REF",
    "--prepared-image", "$EMULEBB_LINUX_PREPARED_IMAGE",
]
APK_PREFLIGHT_CHECKOUTS = {
    ".ci/emulebb-apk-builder": APK_BUILDER, ".ci/emulebb-apk-harness": APK_HARNESS,
    ".ci/emulebb-release-validator": VALIDATOR,
}
APK_PREFLIGHT_ARGUMENTS = [
    "--apk-builder-repo", ".ci/emulebb-apk-builder", "--apk-builder-sha", "$EMULEBB_APK_BUILD_REF",
    "--apk-harness-repo", ".ci/emulebb-apk-harness", "--apk-harness-sha", "$EMULEBB_APK_BUILD_TESTS_REF",
    "--validator-repo", ".ci/emulebb-release-validator", "--validator-sha", "$EMULEBB_RELEASE_VALIDATOR_REF",
]
NATIVE = {**NATIVE_CODE, ".ci/emulebb-build": PRODUCER, ".ci/emulebb-tooling": TOOLING}
WINDOWS_X86_CANDIDATE_JOB = "optional-windows-x86-package"
WINDOWS_X86_CANDIDATE_CONDITION = (
    "!inputs.android_api28_candidate && inputs.channel == 'nightly' && "
    "needs.prepare.outputs.platform_profile == 'full' && "
    "(inputs.publish || inputs.rehearse_optional_distributions)"
)
WINDOWS_X86_GUEST_JOB = "windows-x86-guest"
WINDOWS_X86_GUEST_CHECKOUTS = {"emulebb-build-tests": HARNESS, "emulebb-tooling": TOOLING}
WINDOWS_X86_GUEST_CONDITION = (
    "inputs.require_phase3_ports && inputs.publish && inputs.channel == 'nightly' && "
    "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && "
    "needs.prepare.outputs.source_sha == github.sha"
)
_PORT_MODE = "needs.prepare.outputs.port_mode"
_LOONG_ISO = "needs.prepare.outputs.loongarch_iso_sha256"
STABLE_WINDOWS_X86_CANDIDATE_CONDITION = (
    "!inputs.android_api28_candidate && needs.prepare.outputs.platform_profile == 'full' && "
    f"({_PORT_MODE} == 'full' || "
    f"(needs.prepare.outputs.channel == 'stable' && {_PORT_MODE} == 'rehearsal') || "
    "(inputs.channel == 'nightly' && (inputs.publish || inputs.rehearse_optional_distributions)))"
)
STABLE_WINDOWS_X86_GUEST_CONDITION = (
    f"github.repository == 'emulebb/emulebb-rust' && {_PORT_MODE} == 'full' && "
    "github.workflow_ref == 'emulebb/emulebb-rust/.github/workflows/release.yml@refs/heads/main' && "
    "needs.prepare.outputs.source_sha == github.sha"
)
SMOKE = {".ci/emulebb-build-tests": HARNESS, ".ci/emulebb-tooling": TOOLING}
APK = {**NATIVE, ".ci/emulebb-build": APK_BUILDER}
PUBLICATION = {
    "emulebb-build": VALIDATOR, "emulebb-image-build": PRODUCER, "emulebb-apk-tests": APK_HARNESS,
}
CHECKOUTS = {
    "native-package": NATIVE,
    "native-package-smoke": SMOKE,
    "optional-macos-package": NATIVE,
    "optional-macos-smoke": SMOKE,
    "musl-package": {**NATIVE, **SMOKE},
    "android-package": NATIVE,
    "android-apk-package": APK,
    "android-apk-qualification": {**APK, ".ci/emulebb-build-tests": APK_HARNESS},
    "image-candidate": {".ci/emulebb-build": PRODUCER},
    "image-native-validation": {".ci/emulebb-build": PRODUCER, ".ci/emulebb-build-tests": HARNESS},
    "assemble-candidate": {
        **PUBLICATION, **NATIVE_CODE, "emulebb-build-tests": HARNESS, "emulebb-tooling": TOOLING,
    },
    "publish-image": {**PUBLICATION, "emulebb-build-tests": HARNESS},
    "publish-native": PUBLICATION,
}
REQUIRED_DEPENDENCIES = {
    **{job: {"prepare", "verify-source"} for job in (
        "native-package", "optional-macos-package", "musl-package", "android-package", "android-apk-package",
    )},
    "native-package-smoke": {"prepare", "native-package"},
    "optional-macos-smoke": {"prepare", "optional-macos-package"},
    "android-apk-qualification": {"prepare", "android-apk-package", "android-package"},
    "image-candidate": {"prepare", "native-package", "musl-package"},
    "image-native-validation": {"prepare", "image-candidate"},
    "assemble-candidate": {
        "native-package-smoke", "musl-package", "image-native-validation",
        "android-package", "android-apk-package", "android-apk-qualification",
    },
    "publish-image": {"prepare", "image-candidate", "assemble-candidate"},
    "publish-native": {"prepare", "assemble-candidate", "publish-image"},
    "publish-nightly-channel": {"prepare", "publish-image", "publish-native"},
}
PUBLICATION_CONDITIONS = {
    "publish-image": "github.event_name == 'push' || inputs.publish",
    "publish-native": "github.event_name == 'push' || inputs.publish",
    "publish-nightly-channel": "inputs.channel == 'nightly' && inputs.publish",
}
_PUBLISH_REQUEST = "!cancelled() && (github.event_name == 'push' || inputs.publish)"
_BASE_READY = "needs.prepare.result == 'success' && needs.assemble-candidate.result == 'success'"
SEALED_PUBLICATION_CONDITIONS = {
    "publish-image": f"{_PUBLISH_REQUEST} && needs.prepare.result == 'success' && "
    "needs.image-candidate.result == 'success' && needs.assemble-candidate.result == 'success' && "
    "((inputs.channel == 'nightly' && needs.seal-distributions.result == 'success') || "
    "(inputs.channel != 'nightly' && needs.seal-distributions.result == 'skipped'))",
    "publish-native": f"{_PUBLISH_REQUEST} && {_BASE_READY} && needs.publish-image.result == 'success'",
    "publish-nightly-channel": "!cancelled() && inputs.channel == 'nightly' && inputs.publish && "
    "needs.prepare.result == 'success' && needs.publish-image.result == 'success' && "
    "needs.publish-native.result == 'success'",
}
SEALED_CHECKOUTS = {**PUBLICATION, "emulebb-build-tests": HARNESS}
RELEASE_BASE_INPUTS = {
    "release_version": "${{ needs.prepare.outputs.release_version }}",
    "base_candidate_artifact_id": "${{ needs.assemble-candidate.outputs.artifact_id }}",
    "base_candidate_manifest_sha256": "${{ needs.assemble-candidate.outputs.candidate_sha256 }}",
    "base_candidate_source_sha": "${{ needs.prepare.outputs.source_sha }}",
}
PRODUCTION_API28 = "${{ inputs.channel == 'nightly' && 'true' || 'false' }}"
STABLE_PRODUCTION_API28 = (
    "${{ (inputs.channel == 'nightly' || inputs.stable_rehearsal || "
    "(github.ref_type == 'tag' && !contains(github.ref_name, '-beta.'))) && 'true' || 'false' }}"
)
MAIN_STABLE_PRODUCTION_API28 = (
    "${{ (inputs.channel == 'nightly' || inputs.stable_rehearsal || inputs.publish_stable) && 'true' || 'false' }}"
)
STABLE_SHELL_REF = (
    "${{ needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.apk_build_ref "
    "|| env.EMULEBB_BUILD_REF }}"
)
DISTRIBUTIONS_REQUESTED = "needs.prepare.outputs.distributions == 'true'"
_STABLE_HOLD = "hold-stable-candidate"
_STABLE_APPROVAL_ENV = {
    "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
    "GITHUB_WORKFLOW_SHA": "${{ github.workflow_sha }}",
    "SOURCE_SHA": "${{ needs.prepare.outputs.source_sha }}",
    "STABLE_TAG": "${{ inputs.publish_stable }}",
    "CANDIDATE_SHA": "${{ needs.seal-distributions.outputs.candidate_sha256 }}",
}
RELEASE_READBACK_JOB = "verify-publication-release"
_DISTRIBUTIONS_READY = (f"(({DISTRIBUTIONS_REQUESTED} && needs.seal-distributions.result == 'success') || "
                        "(needs.prepare.outputs.distributions == 'false' && needs.seal-distributions.result == 'skipped'))")
_GNU_PORT_WORKFLOWS = {
    "ibm-z-guest": "rust-ibm-z-diagnostic",
    "loongarch-guest": "rust-loongarch-install",
}
_STABLE_GNU_ADDITIONS = {
    "armv7": "armv7-unknown-linux-gnueabihf",
    "riscv64": "riscv64gc-unknown-linux-gnu",
    "ppc64le": "powerpc64le-unknown-linux-gnu",
    "i686": "i686-unknown-linux-gnu",
}
_GNU_PORT_MEDIA = (
    "loongarch_iso_sha256", "loongarch_checksums_sha256", "loongarch_media_run_id",
    "loongarch_media_artifact_id", "loongarch_media_artifact_digest",
)
_LOONGARCH_MEDIA_SECRET = {"retained_media_read_token": "${{ secrets.EMULEBB_LOONGARCH_MEDIA_READ_TOKEN }}"}


def _condition(job: dict) -> str:
    return " ".join(str(job.get("if", "")).strip().removeprefix("${{").removesuffix("}}").split())


def _check_stable_hold(jobs: dict, dispatch: dict, reusable: dict, errors: list[str]) -> None:
    """@brief Bind opt-in approval to the successful seal and the trusted workflow revision."""
    option = dispatch.get("await_stable_tag", {})
    ports = [step for step in jobs.get("prepare", {}).get("steps", ()) if step.get("id") == "ports"]
    if (not isinstance(option, dict) or option.get("type") != "boolean" or option.get("default") is not False
            or "await_stable_tag" in reusable or len(ports) != 1
            or ports[0].get("env", {}).get("AWAIT_STABLE_TAG") != "${{ inputs.await_stable_tag || false }}"
            or "python -I -B tools/stable_tag_gate.py absent" not in ports[0].get("run", "")):
        errors.append("prepare: require a dispatch-only Stable tag wait with an absent-tag check")
    for name, producer in (("seal-distributions", "candidate"), ("publish-image", "published")):
        job = jobs.get(name, {})
        digest = "${{ steps." + producer + ".outputs.candidate_sha256 }}"
        if job.get("continue-on-error") or job.get("outputs", {}).get("candidate_sha256") != digest:
            errors.append(f"{name}: require the successful producer's candidate digest for approval")
    hold = jobs.get(_STABLE_HOLD, {})
    guard = ("!cancelled() && inputs.await_stable_tag && github.event_name == 'workflow_dispatch' && "
             "github.ref == 'refs/heads/main' && needs.prepare.result == 'success' && "
             "needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.publish == 'true' && "
             "needs.prepare.outputs.platform_profile == 'full' && needs.seal-distributions.result == 'success'")
    steps = hold.get("steps", ())
    if (set(hold.get("needs", ())) != {"prepare", "seal-distributions"} or _condition(hold) != guard
            or hold.get("permissions") != {"contents": "read"} or hold.get("runs-on") != "ubuntu-24.04"
            or hold.get("timeout-minutes") != 150
            or hold.get("name") != "Hold the sealed Stable candidate for an approved tag"
            or set(hold) - {"name", "if", "needs", "permissions", "runs-on", "timeout-minutes", "steps"}
            or len(steps) != 2 or not re.fullmatch(r"actions/checkout@[0-9a-f]{40}", steps[0].get("uses", ""))
            or set(steps[0]) - {"name", "uses", "with"}
            or steps[0].get("with") != {"ref": "${{ github.workflow_sha }}", "persist-credentials": False}
            or steps[1] != {"name": "Wait for the bound Stable tag", "env": _STABLE_APPROVAL_ENV,
                            "run": "python -I -B tools/stable_tag_gate.py await"}):
        errors.append(f"{_STABLE_HOLD}: require read-only approval of the sealed Stable candidate on main")


def _check_release_readback(jobs: dict, request: str, errors: list[str]) -> None:
    job = jobs[RELEASE_READBACK_JOB]
    image_permissions = jobs.get("publish-image", {}).get("permissions", {})
    needs = {"prepare", "assemble-candidate", "seal-distributions"}
    if _STABLE_HOLD in jobs:
        needs.add(_STABLE_HOLD)
        request += (" && ((inputs.await_stable_tag && needs.hold-stable-candidate.result == 'success') || "
                    "(!inputs.await_stable_tag && needs.hold-stable-candidate.result == 'skipped'))")
    if (set(job.get("needs", ())) != needs
            or _condition(job) != f"{request} && {_BASE_READY} && {_DISTRIBUTIONS_READY}"
            or job.get("continue-on-error")):
        errors.append(f"{RELEASE_READBACK_JOB}: require the exact publish request and final candidate before readback")
    if (job.get("permissions") != {"contents": "write", "actions": "read"}
            or image_permissions.get("contents") != "read" or image_permissions.get("packages") != "write"):
        errors.append(f"{RELEASE_READBACK_JOB}: keep the draft-readable token separate from registry write access")
    steps = job.get("steps", ())
    checkout = [{"ref": "${{ github.workflow_sha }}", "path": "emulebb-rust", "persist-credentials": False}]
    trusted = [step.get("with", {}) for step in steps
               if step.get("uses", "").startswith("actions/checkout@") and "repository" not in step.get("with", {})
               and not step.get("if") and not step.get("continue-on-error")]
    if trusted != checkout:
        errors.append(f"{RELEASE_READBACK_JOB}: check out the trusted workflow without persisted credentials")
    release_dir = "${{ runner.temp }}/emulebb-rust-out/release/rust-v${{ env.RELEASE_VERSION }}"
    artifact = {"name": "emulebb-rust-release-candidate", "path": release_dir}
    downloads = [step for step in steps if step.get("uses", "").startswith("actions/download-artifact@")]
    checks = [step for step in steps if "tools/release_publish.py" in step.get("run", "")]
    if _STABLE_HOLD in jobs:
        confirm = {"name": "Confirm the approved Stable candidate", "if": "${{ inputs.await_stable_tag }}",
                   "env": _STABLE_APPROVAL_ENV, "run": "python -I -B emulebb-rust/tools/stable_tag_gate.py confirm"}
        index = steps.index(checks[0]) if len(checks) == 1 else 0
        if not index or steps[index - 1] != confirm:
            errors.append(f"{RELEASE_READBACK_JOB}: confirm the sealed Stable approval immediately before readback")
    digest = ("${{ (needs.prepare.outputs.distributions == 'false' && needs.assemble-candidate.outputs.candidate_sha256) "
              "|| needs.seal-distributions.outputs.candidate_sha256 }}")
    command = ('python -B emulebb-rust/tools/release_publish.py release-assets --release-dir "$RELEASE_DIR" '
               '--build-repo emulebb-build --producer-build-repo emulebb-native-build --apk-harness-repo emulebb-apk-tests '
               '--verified-candidate-sha256 "$ASSEMBLED_CANDIDATE_SHA" --phase before-upload')
    if (len(downloads) != 1 or downloads[0].get("with") != artifact or len(checks) != 1
            or steps.index(downloads[0]) >= steps.index(checks[0])
            or any(step.get("if") or step.get("continue-on-error") for step in (*downloads, *checks))
            or " ".join(checks[0]["run"].split()) != command
            or checks[0].get("env") != {"RELEASE_DIR": release_dir, "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
                                         "ASSEMBLED_CANDIDATE_SHA": digest}):
        errors.append(f"{RELEASE_READBACK_JOB}: read back release state from the verified same-run candidate")


def _check_stable_gnu_additions(workflow: dict, errors: list[str]) -> bool:
    """Validate the independent opt-ins without retrofitting historical callers."""
    jobs = workflow.get("jobs", {})
    events = workflow.get("on", workflow.get(True, {}))
    dispatch = (events.get("workflow_dispatch") or {}).get("inputs") or {}
    reusable = (events.get("workflow_call") or {}).get("inputs") or {}
    env = workflow.get("env", {})
    needs = jobs.get("seal-distributions", {}).get("needs", ())
    if not any(f"gnu_{cpu}" in dispatch or f"gnu_{cpu}" in reusable or f"gnu-{cpu}-guest" in jobs
               or f"gnu-{cpu}-guest" in needs or f"EMULEBB_STABLE_GNU_{cpu.upper()}" in env
               for cpu in _STABLE_GNU_ADDITIONS):
        return False

    validator = env.get(VALIDATOR[1])
    harness = env.get(HARNESS[1])
    prepare = jobs.get("prepare", {})
    selected = " || ".join("inputs.gnu_" + cpu for cpu in _STABLE_GNU_ADDITIONS)
    steps = [step for step in prepare.get("steps", ()) if step.get("id") == "ports"]
    if (not {"publish_stable", "stable_rehearsal"} <= dispatch.keys() or "port_mode" not in prepare.get("outputs", {})
            or len(steps) != 1 or steps[0].get("env", {}).get("GNU_ADDITIONS") != "${{ " + selected + " || false }}"
            or 'if [[ "$GNU_ADDITIONS" == true ]]; then' not in steps[0].get("run", "")
            or '"$VALIDATED_CHANNEL" != stable || "$RELEASE_PLATFORM_PROFILE" != full || "$APPROVED_SOURCE" != "$SOURCE_SHA"'
            not in steps[0].get("run", "")):
        errors.append("prepare: additional GNU ports require a full Stable dispatch on the exact approved source")
    for cpu, target in _STABLE_GNU_ADDITIONS.items():
        option, name = f"gnu_{cpu}", f"gnu-{cpu}-guest"
        selection = dispatch.get(option, {})
        if (selection.get("type") != "boolean" or selection.get("default") is not False or option in reusable
                or env.get(f"EMULEBB_STABLE_GNU_{cpu.upper()}") != "${{ inputs." + option + " || false }}"):
            errors.append(f"{option}: require a dispatch-only opt-in bound to the release inventory")
        job = jobs.get(name, {})
        guard = (f"inputs.{option} && needs.prepare.outputs.channel == 'stable' && "
                 f"needs.prepare.outputs.platform_profile == 'full' && {_PORT_MODE} != 'none' && "
                 "needs.prepare.outputs.source_sha == github.sha")
        arguments = {
            "source_sha": "${{ needs.prepare.outputs.source_sha }}",
            "release_version": "${{ needs.prepare.outputs.release_version }}",
            "release_channel": "${{ needs.prepare.outputs.channel }}",
            "exclusive": False, "target": target, "builder_sha": validator, "harness_sha": harness,
        }
        if (name not in needs or set(job.get("needs", ())) != {"prepare", "verify-source"} or _condition(job) != guard
                or job.get("uses") != f"emulebb/emulebb-build/.github/workflows/rust-gnu-port-guest.yml@{validator}"
                or job.get("permissions") != {"contents": "read", "actions": "read"} or job.get("with") != arguments
                or "secrets" in job or "strategy" in job or job.get("continue-on-error")):
            errors.append(f"{name}: require its own pinned read-only Stable guest before sealing")
    return True


def _check_distribution_jobs(jobs: dict, validator: str | None, harness: str | None, errors: list[str],
                             *, stable_mode: bool = False, split_oci: bool = False,
                             gnu_ports: bool = False, stable_ports: bool = False,
                             gnu_additions: bool = False) -> None:
    producers = {
        "optional-distributions": ("rust-distribution-qualification", None),
        "optional-nas": ("rust-nas-candidate", None),
        "optional-scoop": ("release-scoop", None),
    }
    if split_oci:
        producers.update({
            "optional-compose": ("rust-nas-candidate", "compose"),
            "gluetun-controlled": ("rust-nas-candidate", "gluetun"),
        })
    for name, (workflow, distribution) in producers.items():
        job = jobs.get(name, {})
        # Split releases intentionally pin each reusable workflow independently
        # of the validator. Its checkout must still use the same immutable SHA.
        builder_ref = job.get("with", {}).get("builder_ref") if split_oci else validator
        arguments = {**RELEASE_BASE_INPUTS, "builder_ref": builder_ref}
        if distribution is not None:
            arguments["distribution"] = distribution
        if stable_mode:
            arguments["channel"] = "${{ needs.prepare.outputs.channel }}"
            arguments["harness_ref"] = "${{ needs.prepare.outputs.harness_ref }}"
        elif name != "optional-distributions":
            arguments["harness_ref"] = harness
        eligible = (DISTRIBUTIONS_REQUESTED if stable_mode else
                    "inputs.channel == 'nightly' && (inputs.publish || inputs.rehearse_optional_distributions)")
        if (not re.fullmatch(r"[0-9a-f]{40}", str(builder_ref))
                or job.get("uses") != f"emulebb/emulebb-build/.github/workflows/{workflow}.yml@{builder_ref}"
                or job.get("with") != arguments or job.get("permissions") != {"actions": "read", "contents": "read"}
                or set(job.get("needs", ())) != {"prepare", "assemble-candidate"}
                or _condition(job) != f"!cancelled() && needs.assemble-candidate.result == 'success' && {eligible}"):
            errors.append(f"{name}: require the trusted workflow and exact same-run base candidate")
    seal = jobs.get("seal-distributions", {})
    bsd = ""
    if "bsd-packages" in jobs or "bsd-packages" in seal.get("needs", ()):
        job = jobs.get("bsd-packages", {})
        guard = "needs.prepare.outputs.channel == 'stable'"
        arguments = {
            "source_sha": "${{ needs.prepare.outputs.source_sha }}",
            "release_version": "${{ needs.prepare.outputs.release_version }}",
            "builder_sha": validator,
            "harness_sha": harness,
        }
        if ("bsd-packages" not in seal.get("needs", ())
                or job.get("uses") != f"emulebb/emulebb-build/.github/workflows/rust-bsd-stable-candidates.yml@{validator}"
                or job.get("with") != arguments or job.get("permissions") != {"actions": "read", "contents": "read"}
                or set(job.get("needs", ())) != {"prepare", "verify-source"} or _condition(job) != guard):
            errors.append("bsd-packages: require the pinned read-only exact-source Stable native BSD producer")
        bsd = "(needs.prepare.outputs.channel != 'stable' || needs.bsd-packages.result == 'success') && "
        if stable_ports:
            bsd = ("(needs.prepare.outputs.channel != 'stable' || "
                   "(needs.bsd-packages.result == 'success' && "
                   "needs.optional-windows-x86-package.result == 'success')) && ")
            if WINDOWS_X86_CANDIDATE_JOB not in seal.get("needs", ()):
                errors.append("seal-distributions: Stable requires the exact Windows x86 build")
    gluetun = "needs.gluetun-controlled.result == 'success' && " if split_oci else ""
    ports = ""
    if gnu_ports:
        ports = (
            "(!inputs.require_phase3_ports || needs.windows-x86-guest.result == 'success') && "
            "(!(inputs.require_phase3_ports || inputs.rehearse_optional_distributions) || needs.ibm-z-guest.result == 'success') && "
            "(!(inputs.require_phase3_ports || (inputs.rehearse_optional_distributions && inputs.loongarch_iso_sha256 != '')) || "
            "needs.loongarch-guest.result == 'success') && "
        )
        if stable_ports:
            ports = (
                f"({_PORT_MODE} != 'full' || needs.windows-x86-guest.result == 'success') && "
                f"({_PORT_MODE} == 'none' || needs.ibm-z-guest.result == 'success') && "
                f"({_PORT_MODE} == 'none' || {_LOONG_ISO} == '' || needs.loongarch-guest.result == 'success') && "
            )
        if gnu_additions:
            ports += "".join(f"(!inputs.gnu_{cpu} || needs.gnu-{cpu}-guest.result == 'success') && "
                             for cpu in _STABLE_GNU_ADDITIONS)
        if not set(_GNU_PORT_WORKFLOWS) <= set(seal.get("needs", ())):
            errors.append("seal-distributions: both GNU verifiers must be upstream dependencies")
        exact_dispatch = "inputs.channel == 'nightly' && github.event_name == 'workflow_dispatch' && "
        exact_source = " && needs.prepare.outputs.source_sha == github.sha"
        rehearsal = "!inputs.publish && inputs.rehearse_optional_distributions"
        for name, filename in _GNU_PORT_WORKFLOWS.items():
            job = jobs.get(name, {})
            scope = ("((inputs.require_phase3_ports && inputs.publish && github.ref == 'refs/heads/main') || ("
                     + rehearsal + "))")
            if name == "loongarch-guest":
                scope += " && inputs.loongarch_iso_sha256 != '' && inputs.loongarch_checksums_sha256 != ''"
            guard = exact_dispatch + scope + exact_source
            arguments = {
                "source_sha": "${{ needs.prepare.outputs.source_sha }}",
                "release_version": "${{ needs.prepare.outputs.release_version }}",
                "exclusive": False, "builder_sha": validator, "harness_sha": harness,
            }
            if stable_ports:
                guard = f"{_PORT_MODE} != 'none'"
                if name == "loongarch-guest":
                    guard += f" && {_LOONG_ISO} != ''"
                guard += exact_source
                arguments["release_channel"] = "${{ needs.prepare.outputs.channel }}"
            if name == "loongarch-guest":
                origin = "needs.prepare.outputs." if stable_ports else "inputs."
                arguments.update({key.removeprefix("loongarch_"): "${{ " + origin + key + " }}"
                                  for key in _GNU_PORT_MEDIA})
                if job.get("secrets") != _LOONGARCH_MEDIA_SECRET:
                    errors.append(f"{name}: pass only the optional Builder media reader credential")
            if (job.get("uses") != f"emulebb/emulebb-build/.github/workflows/{filename}.yml@{validator}"
                    or job.get("with") != arguments or job.get("permissions") != {"actions": "read", "contents": "read"}
                    or set(job.get("needs", ())) != {"prepare", "verify-source"} or _condition(job) != guard):
                errors.append(f"{name}: require the pinned read-only exact-source GNU verifier")
    eligible = (DISTRIBUTIONS_REQUESTED if stable_mode else
                "(inputs.rehearse_optional_distributions || (inputs.channel == 'nightly' && inputs.publish))")
    if _condition(seal) != f"!cancelled() && {_BASE_READY} && {bsd}{gluetun}{ports}{eligible}":
        errors.append("seal-distributions: require successful base assembly and applicable recovery on an eligible run")
    if seal.get("permissions") != {"actions": "read", "contents": "read"}:
        errors.append("seal-distributions: must be read-only")


def check_coordinated_provider_refresh(release: dict, fedora: dict, *, builder: str, harness: str, image: str) -> None:
    """Require the explicitly selected provider revisions across both release callers."""
    builder_pins = {"EMULEBB_BUILD_REF", "EMULEBB_OCI_BUILD_REF",
                    "EMULEBB_RELEASE_VALIDATOR_REF", "EMULEBB_APK_BUILD_REF"}
    harness_pins = {"EMULEBB_BUILD_TESTS_REF", "EMULEBB_APK_BUILD_TESTS_REF"}
    pin_values = dict.fromkeys(builder_pins, builder) | dict.fromkeys(harness_pins, harness) | {
        "EMULEBB_LINUX_PREPARED_IMAGE": image,
    }
    launch_prefix = "emulebb/emulebb-build/.github/workflows/"
    # Role names are explicit because an omitted checkout or reusable input
    # must fail too. General split-pin releases keep independent authorities.
    launches = {
        "optional-distributions": ("rust-distribution-qualification.yml", "ref"),
        "optional-nas": ("rust-nas-candidate.yml", "ref"),
        "optional-compose": ("rust-nas-candidate.yml", "ref"),
        "gluetun-controlled": ("rust-nas-candidate.yml", "ref"),
        "optional-scoop": ("release-scoop.yml", "ref"),
        "ibm-z-guest": ("rust-ibm-z-diagnostic.yml", "sha"),
        "loongarch-guest": ("rust-loongarch-install.yml", "sha"),
        **{f"gnu-{cpu}-guest": ("rust-gnu-port-guest.yml", "sha") for cpu in _STABLE_GNU_ADDITIONS},
        "bsd-packages": ("rust-bsd-stable-candidates.yml", "sha"),
    }
    errors = []

    def require(path: str, actual: object, expected: object) -> None:
        if actual != expected:
            errors.append(f"{path}: expected {expected} in the coordinated release pin refresh")

    jobs = release.get("jobs", {})
    env = release.get("env", {})
    for key, expected in sorted(pin_values.items()):
        require(f"release.yml env.{key}", env.get(key), expected)
    require("release.yml optional-windows-x86-package env.EMULEBB_BUILD_REF",
            jobs.get("optional-windows-x86-package", {}).get("env", {}).get("EMULEBB_BUILD_REF"), builder)
    require("release.yml prepare outputs.harness_ref",
            jobs.get("prepare", {}).get("outputs", {}).get("harness_ref"), "${{ env.EMULEBB_BUILD_TESTS_REF }}")
    require("release.yml managed Builder jobs",
            sorted(name for name, job in jobs.items() if str(job.get("uses", "")).startswith(launch_prefix)),
            sorted(launches))
    for name, (filename, suffix) in launches.items():
        job = jobs.get(name, {})
        options = job.get("with", {})
        require(f"release.yml {name}.uses", job.get("uses"), f"{launch_prefix}{filename}@{builder}")
        require(f"release.yml {name}.with.builder_{suffix}", options.get(f"builder_{suffix}"), builder)
        require(f"release.yml {name}.with.harness_{suffix}", options.get(f"harness_{suffix}"),
                harness if suffix == "sha" else "${{ needs.prepare.outputs.harness_ref }}")

    refs = {"emulebb/emulebb-build": builder, "emulebb/emulebb-build-tests": harness}
    fedora_jobs = fedora.get("jobs", {})
    for name in ("installed-rpm", "retained-diagnostic"):
        steps = fedora_jobs.get(name, {}).get("steps", ())
        for repo, role in (("emulebb/emulebb-build", "builder"), ("emulebb/emulebb-build-tests", "harness")):
            selected = [
                step["with"].get("ref") for step in steps
                if str(step.get("uses", "")).startswith("actions/checkout@")
                and step.get("with", {}).get("repository") == repo and step["with"].get("path") == role
            ]
            require(f"release-fedora.yml {name} {role} checkout", selected, [refs[repo]])

    # Validate extra effective checkouts and pin overrides as well as the
    # required slots. The ordinary role checks validate the expression wiring.
    expressions = {
        "emulebb/emulebb-build": {"${{ env." + key + " }}" for key in builder_pins},
        "emulebb/emulebb-build-tests": {"${{ env." + key + " }}" for key in harness_pins},
    }
    expressions["emulebb/emulebb-build"].add(
        "${{ needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.apk_build_ref || env.EMULEBB_BUILD_REF }}",
    )
    for filename, workflow in (("release.yml", release), ("release-fedora.yml", fedora)):
        for name, job in workflow.get("jobs", {}).items():
            for node in (job, *job.get("steps", ())):
                node_env = node.get("env", {})
                for key in sorted(node_env.keys() & pin_values.keys()):
                    # Equalities using the same global env are already checked in the role contract.
                    if node_env[key] != "${{ env." + key + " }}":
                        require(f"{filename} {name} env.{key}", node_env[key], pin_values[key])
                options = node.get("with", {})
                repo = options.get("repository")
                if repo in refs and str(node.get("uses", "")).startswith("actions/checkout@"):
                    actual = options.get("ref")
                    if filename == "release.yml" and actual in expressions[repo]:
                        continue
                    require(f"{filename} {name} {repo} checkout", actual, refs[repo])
    if errors:
        raise RuntimeError("\n".join(dict.fromkeys(errors)))


def has_release_preflight(workflow: dict) -> bool:
    """Identify workflows that already introduced the shared input gate."""
    source = workflow.get("jobs", {}).get("verify-source", {})
    return any(RELEASE_PREFLIGHT_SCRIPT in step.get("run", "") for step in source.get("steps", ()))


def has_apk_schema_preflight(workflow: dict) -> bool:
    """Identify the common source gate's signed APK source contract."""
    source = workflow.get("jobs", {}).get("verify-source", {})
    return any(RELEASE_PREFLIGHT_SCRIPT in step.get("run", "") and "--apk-builder-repo" in step["run"]
               for step in source.get("steps", ()))


def has_stable_rehearsal(workflow: dict) -> bool:
    """Identify workflows with the numbered Stable qualification path."""
    events = workflow.get("on", workflow.get(True, {}))
    dispatch_inputs = (events.get("workflow_dispatch") or {}).get("inputs") or {}
    return "stable_rehearsal" in dispatch_inputs


def _check_api28_authorities(jobs: dict, authorities: dict, errors: list[str], *, production: bool) -> None:
    prepare = jobs.get("prepare", {})
    selectors = [step for step in prepare.get("steps", ()) if step.get("id") == "apk-authority"]
    for kind, legacy_pin in (("build", APK_BUILDER[1]), ("harness", APK_HARNESS[1])):
        pin = f"EMULEBB_APK_API28_{kind.upper()}_REF"
        variable = f"APK_{kind.upper()}_REF"
        expected = ("${{ env." + legacy_pin + " }}" if production else
                    "${{ inputs.android_api28_candidate && env." + pin + " || env." + legacy_pin + " }}")
        output = f"{kind}_ref"
        if (not production and not re.fullmatch(r"[0-9a-f]{40}", str(authorities.get(pin, "")))
                or not re.fullmatch(r"[0-9a-f]{40}", str(authorities.get(legacy_pin, "")))
                or prepare.get("outputs", {}).get("apk_" + output) != "${{ steps.apk-authority.outputs." + output + " }}"
                or len(selectors) != 1 or selectors[0].get("env", {}).get(variable) != expected
                or selectors[0].get("if") or selectors[0].get("continue-on-error")):
            errors.append(f"prepare: API 28 APK requires its explicit immutable {kind} authority")


def check_workflow(workflow: dict, *, require_apk_admission: bool = False,
                   require_release_preflight: bool = False, require_apk_schema_preflight: bool = False) -> None:
    """Require each support checkout to consume its intended immutable pin."""
    jobs = workflow.get("jobs", {})
    checkouts = CHECKOUTS
    dependencies = REQUIRED_DEPENDENCIES
    if require_apk_admission or "android-apk-admission" in jobs:
        checkouts = {**CHECKOUTS, "android-apk-admission": {".ci/emulebb-build-tests": APK_HARNESS}}
        dependencies = {
            **REQUIRED_DEPENDENCIES,
            "android-apk-admission": {"prepare", "android-apk-package"},
        }
        admission_steps = jobs.get("android-apk-admission", {}).get("steps", ())
        if any("--peer-payload" in step.get("run", "") for step in admission_steps):
            dependencies["android-apk-admission"].add("android-package")
        dependencies.update({
            "android-apk-qualification": REQUIRED_DEPENDENCIES["android-apk-qualification"] | {"android-apk-admission"},
            "assemble-candidate": REQUIRED_DEPENDENCIES["assemble-candidate"] | {"android-apk-admission"},
        })
    errors = []
    events = workflow.get("on", workflow.get(True, {}))
    authorities = workflow.get("env", {})
    call_inputs = ((events.get("workflow_call") or {}).get("inputs") or {})
    dispatch_inputs = ((events.get("workflow_dispatch") or {}).get("inputs") or {})
    stable_on_main = "publish_stable" in dispatch_inputs
    linux_upgrade_job = "linux-profile-upgrade"
    if linux_upgrade_job in jobs:
        checkouts = {**checkouts, linux_upgrade_job: SMOKE}
        dependencies = {**dependencies, linux_upgrade_job: {"prepare", "musl-package"},
                        "assemble-candidate": dependencies["assemble-candidate"] | {linux_upgrade_job}}
        if "(needs.prepare.outputs.channel != 'stable' || needs.linux-profile-upgrade.result == 'success')" not in _condition(
                jobs.get("assemble-candidate", {})):
            errors.append("assemble-candidate: Stable must require the Linux profile upgrade")
    profile_upgrade_job = "android-apk-profile-upgrade"
    if profile_upgrade_job in jobs or "android_profile_upgrade" in dispatch_inputs:
        checkouts = {**checkouts, profile_upgrade_job: checkouts["android-apk-qualification"]}
        dependencies = {**dependencies, profile_upgrade_job: dependencies["android-apk-qualification"],
                        "assemble-candidate": dependencies["assemble-candidate"] | {profile_upgrade_job}}
    native_nas_job = "native-nas-package"
    if native_nas_job in jobs or "native_nas_packages" in dispatch_inputs:
        checkouts = {**checkouts, native_nas_job: {".ci/nas-builder": VALIDATOR}}
        dependencies = {**dependencies, native_nas_job: {"prepare", "musl-package"},
                        "assemble-candidate": dependencies["assemble-candidate"] | {native_nas_job}}
        native_nas = jobs.get(native_nas_job, {})
        qdk = [step for step in native_nas.get("steps", ())
               if step.get("uses", "").startswith("actions/checkout@")
               and step.get("with", {}).get("path") == ".ci/qdk"]
        from .qnap_native import QDK_REVISION

        if (len(qdk) != 1 or qdk[0].get("with") != {
                "repository": "qnap-dev/QDK", "ref": QDK_REVISION, "path": ".ci/qdk", "persist-credentials": False,
        } or qdk[0].get("if") or qdk[0].get("continue-on-error")):
            errors.append("native-nas-package: requires the reviewed QDK checkout without persisted credentials")
        if (native_nas.get("continue-on-error") or
                "(needs.prepare.outputs.channel != 'stable' || needs.native-nas-package.result == 'success')"
                not in _condition(jobs.get("assemble-candidate", {}))):
            errors.append("assemble-candidate: Stable must require the native NAS packages")
    prepare = jobs.get("prepare", {})
    stable_ports = "port_mode" in prepare.get("outputs", {})
    if stable_ports:
        expected = {"port_mode": "${{ steps.ports.outputs.mode }}", **{
            key: "${{ steps.ports.outputs." + key.removeprefix("loongarch_") + " }}" for key in _GNU_PORT_MEDIA
        }}
        steps = [step for step in prepare.get("steps", ()) if step.get("id") == "ports"]
        source_checks = (
            'test "$GITHUB_EVENT_NAME" = workflow_dispatch',
            'test "$GITHUB_REF_TYPE" = branch',
            'if [[ "$VALIDATED_PUBLISH" == true ]]; then\n    test "$GITHUB_REF" = refs/heads/main',
            '"$STABLE_REHEARSAL" != true || "$APPROVED_SOURCE" != "$SOURCE_SHA"',
            '"$APPROVED_SOURCE" != "$SOURCE_SHA"',
            'fetch --no-tags origin "refs/tags/$STABLE_TAG"',
            'rev-parse \'FETCH_HEAD^{commit}\')" != "$SOURCE_SHA"',
        ) if stable_on_main else ('git -C .ci/candidate merge-base --is-ancestor "$SOURCE_SHA" FETCH_HEAD',)
        if (any(prepare["outputs"].get(key) != value for key, value in expected.items())
                or len(steps) != 1 or steps[0].get("if") or steps[0].get("continue-on-error")
                or any(check not in steps[0].get("run", "") for check in source_checks)):
            errors.append("prepare: extended ports require validated inputs and the approved Stable source")
    if stable_on_main:
        identity = next((step for step in prepare.get("steps", ()) if step.get("id") == "identity"), {})
        if (not stable_ports or dispatch_inputs["publish_stable"].get("type") != "string"
                or identity.get("env", {}).get("STABLE_TAG") != "${{ inputs.publish_stable }}"
                or '--stable-tag "$STABLE_TAG"' not in identity.get("run", "")
                or len(steps) != 1 or any(steps[0].get("env", {}).get(name) != expected for name, expected in {
                    "STABLE_TAG": "${{ inputs.publish_stable }}", "APPROVED_SOURCE": "${{ inputs.ref }}",
                    "STABLE_REHEARSAL": "${{ inputs.stable_rehearsal || false }}",
                }.items())):
            errors.append("prepare: main Stable publication requires the explicit tag and source inputs")
    if WINDOWS_X86_GUEST_JOB in jobs or "require_phase3_ports" in call_inputs:
        guest = jobs.get(WINDOWS_X86_GUEST_JOB, {})
        checkouts = {**checkouts, WINDOWS_X86_GUEST_JOB: WINDOWS_X86_GUEST_CHECKOUTS}
        if (call_inputs.get("require_phase3_ports", {}).get("type") != "boolean"
                or _condition(guest) != (STABLE_WINDOWS_X86_GUEST_CONDITION if stable_ports else WINDOWS_X86_GUEST_CONDITION)
                or set(guest.get("needs", ())) != {"prepare", "verify-source", WINDOWS_X86_CANDIDATE_JOB}
                or guest.get("runs-on") != {"group": "rust-release-x86", "labels": ["self-hosted", "windows", "x64"]}
                or guest.get("permissions") != {"actions": "read", "contents": "read"}
                or guest.get("continue-on-error")):
            errors.append(f"{WINDOWS_X86_GUEST_JOB}: require the dedicated read-only runner, exact main source, and same-run package")
        for _, pin in WINDOWS_X86_GUEST_CHECKOUTS.values():
            if not re.fullmatch(r"[0-9a-f]{40}", str(authorities.get(pin, ""))):
                errors.append(f"{WINDOWS_X86_GUEST_JOB}: expected immutable {pin}")
    split_oci = OCI_PRODUCER[1] in authorities
    x86_candidate = jobs.get(WINDOWS_X86_CANDIDATE_JOB)
    x86_producer = authorities.get(VALIDATOR[1])
    if x86_candidate is not None:
        checkouts = {**checkouts, WINDOWS_X86_CANDIDATE_JOB: NATIVE}
        dependencies = {**dependencies, WINDOWS_X86_CANDIDATE_JOB: {"prepare", "verify-source"}}
        matrix = {"include": [{"os": "windows", "arch": "x86", "slug": "windows-x86", "runner": "windows-2025"}]}
        if (not re.fullmatch(r"[0-9a-f]{40}", str(x86_producer))
                or x86_candidate.get("env", {}).get(PRODUCER[1]) != x86_producer
                or x86_candidate.get("env", {}).get("NATIVE_PAYLOAD_PREFIX") != "emulebb-rust-port-candidate"
                or x86_candidate.get("strategy", {}).get("matrix") != matrix
                or (stable_ports and x86_candidate.get("continue-on-error") !=
                    "${{ needs.prepare.outputs.channel != 'stable' }}")
                or _condition(x86_candidate) != (STABLE_WINDOWS_X86_CANDIDATE_CONDITION if stable_ports else WINDOWS_X86_CANDIDATE_CONDITION)):
            errors.append(f"{WINDOWS_X86_CANDIDATE_JOB}: require the pinned distribution producer and isolated Windows x86 candidate")
    sealed = "seal-distributions" in jobs
    gnu_additions = _check_stable_gnu_additions(workflow, errors)
    stable_mode = has_stable_rehearsal(workflow)
    # WHY: Historical workflows predate approval. A partial removal must not select the legacy path.
    if (_STABLE_HOLD in jobs or "await_stable_tag" in dispatch_inputs or "await_stable_tag" in call_inputs
            or any("stable_tag_gate.py" in step.get("run", "") for step in prepare.get("steps", ()))):
        if not (stable_on_main and stable_mode and sealed and RELEASE_READBACK_JOB in jobs):
            errors.append("Stable tag approval requires the sealed main workflow and publication readback")
        _check_stable_hold(jobs, dispatch_inputs, call_inputs, errors)
    expected_api28 = STABLE_PRODUCTION_API28 if stable_mode else PRODUCTION_API28
    if stable_on_main:
        expected_api28 = MAIN_STABLE_PRODUCTION_API28
    production_api28 = authorities.get("EMULEBB_APK_UNIVERSAL_API28") == expected_api28
    if stable_mode:
        if authorities.get(APK_BUILDER[1]) != authorities.get(VALIDATOR[1]):
            errors.append("Stable Android shell packages require the same pinned APK Builder and release validator")
        outputs = jobs.get("prepare", {}).get("outputs", {})
        for output in ("channel", "publish", "android", "distributions"):
            if outputs.get(output) != "${{ steps.identity.outputs." + output + " }}":
                errors.append(f"prepare: {output} must come from the validated release identity")
        if outputs.get("harness_ref") != "${{ env.EMULEBB_BUILD_TESTS_REF }}":
            errors.append("prepare: distribution harness must use the immutable profile harness pin")
    api28 = "android_api28_candidate" in ((events.get("workflow_call") or {}).get("inputs") or {})
    if api28:
        assembly_job = "assemble-android-api28-candidate"
        checkouts = {**checkouts, assembly_job: checkouts["android-apk-qualification"]}
        dependencies = {**dependencies, assembly_job: {
            "prepare", "android-apk-package", "android-apk-admission", "android-apk-qualification"}}
        _check_api28_authorities(jobs, authorities, errors, production=production_api28)
    assembly = dict(CHECKOUTS["assemble-candidate"])
    assembly_steps = jobs.get("assemble-candidate", {}).get("steps", ())
    # WHY: older releases assembled APK evidence from the same Builder used
    # for validation. A split validator needs the APK producer checkout.
    apk_build_ref = authorities.get(APK_BUILDER[1])
    if ((apk_build_ref is not None and apk_build_ref != authorities.get(VALIDATOR[1]))
            or any(step.get("with", {}).get("path") == "emulebb-apk-build" for step in assembly_steps)):
        assembly["emulebb-apk-build"] = APK_BUILDER
    if not sealed and any("rehearse_optional_distributions" in ((events.get(event) or {}).get("inputs") or {})
           for event in ("workflow_dispatch", "workflow_call")):
        assembly["optional-release-reader"] = OPTIONAL_READER
    checkouts = {**checkouts, "assemble-candidate": assembly}
    if split_oci:
        if not re.fullmatch(r"[0-9a-f]{40}", str(authorities[OCI_PRODUCER[1]])):
            errors.append(f"release: expected immutable {OCI_PRODUCER[1]}")
        for name in ("image-candidate", "image-native-validation"):
            checkouts[name] = {**checkouts[name], ".ci/emulebb-build": OCI_PRODUCER}
        for name in ("assemble-candidate", "publish-image", "publish-native"):
            roles = dict(checkouts[name])
            del roles["emulebb-image-build"]
            roles["emulebb-native-build"] = PRODUCER
            if name == "assemble-candidate":
                roles["emulebb-oci-build"] = OCI_PRODUCER
            checkouts[name] = roles
    if sealed:
        if not production_api28:
            errors.append("Sealed Nightly requires the production Android API 28 authority")
        checkouts["seal-distributions"] = (checkouts["publish-image"] if split_oci else SEALED_CHECKOUTS)
        required_lanes = {"optional-compose", "gluetun-controlled"} if split_oci else set()
        dependencies = {**dependencies,
                        "seal-distributions": {"prepare", "assemble-candidate", "optional-distributions",
                                               "optional-fedora", "optional-nas", "optional-scoop"} | required_lanes,
                        "publish-image": dependencies["publish-image"] | {"seal-distributions"}}
        _check_distribution_jobs(jobs, authorities.get(VALIDATOR[1]), authorities.get(HARNESS[1]), errors,
                                 stable_mode=stable_mode, split_oci=split_oci, stable_ports=stable_ports,
                                 gnu_additions=gnu_additions,
                                 gnu_ports=any(key in call_inputs for key in _GNU_PORT_MEDIA)
                                 or any(name in jobs for name in _GNU_PORT_WORKFLOWS))
    if RELEASE_READBACK_JOB in jobs:
        checkouts = {**checkouts, RELEASE_READBACK_JOB: checkouts["publish-native"]}
        dependencies = {**dependencies, "publish-image": dependencies["publish-image"] | {RELEASE_READBACK_JOB}}
    pin_names = {pin for roles in checkouts.values() for _, pin in roles.values()}
    if gnu_additions:
        pin_names.update(f"EMULEBB_STABLE_GNU_{cpu.upper()}" for cpu in _STABLE_GNU_ADDITIONS)
    for path in ASSEMBLY_CONDITIONS:
        if path not in assembly:
            continue
        pin = assembly[path][1]
        if not re.fullmatch(r"[0-9a-f]{40}", str(authorities.get(pin, ""))):
            errors.append(f"assemble-candidate: {path} requires immutable {pin}")
    apk_preflight = require_apk_schema_preflight or has_apk_schema_preflight(workflow)
    if apk_preflight or require_release_preflight or has_release_preflight(workflow):
        expected_checkouts = dict(RELEASE_PREFLIGHT_CHECKOUTS)
        expected_command = list(RELEASE_PREFLIGHT_COMMAND)
        if apk_preflight:
            expected_checkouts.update(APK_PREFLIGHT_CHECKOUTS)
            expected_command.extend(APK_PREFLIGHT_ARGUMENTS)
            if api28:
                replacements = {"$EMULEBB_APK_BUILD_REF": "$APK_BUILD_REF", "$EMULEBB_APK_BUILD_TESTS_REF": "$APK_HARNESS_REF"}
                expected_command = [replacements.get(item, item) for item in expected_command]
            if stable_mode:
                expected_command.extend(["--channel", "$RELEASE_CHANNEL"])
        checkouts = {**checkouts, "verify-source": expected_checkouts}
        dependencies = {**dependencies, "verify-source": {"prepare"}}
        pin_names.add("EMULEBB_LINUX_PREPARED_IMAGE")
        source = jobs.get("verify-source", {})
        commands = [step for step in source.get("steps", ()) if RELEASE_PREFLIGHT_SCRIPT in step.get("run", "")]
        if (source.get("if") or source.get("continue-on-error") or len(commands) != 1
                or not _matches_preflight(commands[0], expected_command)):
            errors.append("verify-source: must run the exact release input gate before packaging")
        elif api28 and any(commands[0].get("env", {}).get(name) != "${{ needs.prepare.outputs." + output + " }}"
                for name, output in (("APK_BUILD_REF", "apk_build_ref"), ("APK_HARNESS_REF", "apk_harness_ref"))):
            errors.append("verify-source: must use the selected APK authorities for preflight")
    selected_jobs = {"verify-source", "android-apk-package", "android-apk-admission",
                     "android-apk-qualification", "assemble-android-api28-candidate"}
    for name, job in jobs.items():
        steps = job.get("steps", ())
        expected = checkouts.get(name, {})
        found = set()
        for step in steps:
            if not step.get("uses", "").startswith("actions/checkout@"):
                continue
            options = step.get("with", {})
            if "repository" not in options:
                continue
            path = options.get("path")
            if name == native_nas_job and path == ".ci/qdk":
                continue
            if path not in expected or path in found:
                errors.append(f"{name}: unexpected or duplicate support checkout path {path!r}")
                continue
            found.add(path)
            repo, pin = expected[path]
            ref = "${{ env." + pin + " }}"
            if api28 and not production_api28 and name in selected_jobs and pin in APK_SELECTED_REFS:
                ref = "${{ needs.prepare.outputs." + APK_SELECTED_REFS[pin] + " }}"
            if stable_mode and name == "android-package" and path == ".ci/emulebb-build":
                ref = STABLE_SHELL_REF
            if options["repository"] != f"emulebb/{repo}" or options.get("ref") != ref:
                errors.append(f"{name}: {path} must check out emulebb/{repo} at {pin}")
            if name in {"verify-source", WINDOWS_X86_GUEST_JOB, native_nas_job} and (
                    step.get("if") or step.get("continue-on-error") or options.get("persist-credentials") is not False):
                errors.append(f"{name}: {path} must be a required checkout without persisted credentials")
            if name == "assemble-candidate" and path in ASSEMBLY_CONDITIONS:
                condition = ASSEMBLY_CONDITIONS[path]
                if stable_mode and path == "emulebb-apk-build":
                    condition = "${{ needs.prepare.outputs.android == 'true' }}"
                if (step.get("if") != condition or step.get("continue-on-error")
                        or options.get("persist-credentials") is not False):
                    errors.append(f"{name}: {path} must use its declared condition without persisted credentials")
        for path in sorted(set(expected) - found):
            errors.append(f"{name}: missing {path} support checkout")
        shadowed = pin_names.intersection(chain(job.get("env", ()), *(step.get("env", ()) for step in steps)))
        if (name == WINDOWS_X86_CANDIDATE_JOB and job.get("env", {}).get(PRODUCER[1]) == x86_producer
                and re.fullmatch(r"[0-9a-f]{40}", str(x86_producer))
                and not any(PRODUCER[1] in step.get("env", {}) for step in steps)):
            shadowed.discard(PRODUCER[1])
        if shadowed:
            errors.append(f"{name}: shadows release pins {', '.join(sorted(shadowed))}")

    for name, required in dependencies.items():
        needs = jobs.get(name, {}).get("needs", ())
        missing = required - set([needs] if isinstance(needs, str) else needs)
        if missing:
            errors.append(f"{name}: missing dependencies {', '.join(sorted(missing))}")
    matrix = jobs.get("android-apk-qualification", {}).get("strategy", {}).get("matrix")
    modern_images = [f"apk{api}" for api in range(31, 38)]
    expected_images = modern_images
    if production_api28:
        expected_images = [f"apk{api}" for api in range(28, 38)]
        for name, command in (
            ("android-apk-package", "package-rust-android-apk-ci"),
            ("android-apk-admission", "tools/check_release_apk.py"),
            ("android-apk-qualification", "qualify-rust-android-apk-ci"),
            ("assemble-candidate", "assemble-rust-android-apk-evidence-ci"),
        ):
            if not any(command in step.get("run", "") and "--universal-api28" in step["run"]
                       for step in jobs.get(name, {}).get("steps", ())):
                errors.append(f"{name}: the ordinary Nightly must use Android API 28 qualification")
    elif api28:
        expanded = [f"apk{api}" for api in range(28, 38)]
        modern_json = json.dumps(modern_images, separators=(",", ":"))
        expanded_json = json.dumps(expanded, separators=(",", ":"))
        expected_images = ("${{ fromJSON(inputs.android_api28_candidate && "
                           f"'{expanded_json}' || '{modern_json}'" + ") }}")
    if matrix != {"image": expected_images}:
        errors.append("android-apk-qualification: expected every Android API 31 through 37")
    publication_conditions = SEALED_PUBLICATION_CONDITIONS if sealed else PUBLICATION_CONDITIONS
    if stable_mode and sealed:
        request = "!cancelled() && needs.prepare.outputs.publish == 'true'"
        readback_guard = ""
        if RELEASE_READBACK_JOB in jobs:
            _check_release_readback(jobs, request, errors)
            readback_guard = f"needs.{RELEASE_READBACK_JOB}.result == 'success' && "
        publication_conditions = {
            **publication_conditions,
            "publish-image": f"{request} && needs.prepare.result == 'success' && "
            "needs.image-candidate.result == 'success' && needs.assemble-candidate.result == 'success' && "
            f"{readback_guard}{_DISTRIBUTIONS_READY}",
            "publish-native": f"{request} && {_BASE_READY} && needs.publish-image.result == 'success'",
        }
    elif RELEASE_READBACK_JOB in jobs:
        errors.append(f"{RELEASE_READBACK_JOB}: requires the sealed workflow's validated publication request")
    for name, condition in publication_conditions.items():
        if _condition(jobs.get(name, {})) != condition:
            errors.append(f"{name}: publication condition differs from the reviewed release condition")
    if stable_on_main:
        if "push" in events:
            errors.append("numbered Stable release must be dispatched explicitly from main")
    elif events.get("push") != {"tags": ["rust-v*"]}:
        errors.append("release push trigger must be limited to rust-v* tags")
    if errors:
        raise RuntimeError("Release workflow contract failed:\n" + "\n".join(errors))


def _matches_preflight(step: dict, expected: list[str]) -> bool:
    try:
        command = shlex.split(step["run"])
    except ValueError:
        return False
    return (command == expected and not step.get("if") and not step.get("continue-on-error")
            and step.get("env", {}).get("EXPECTED_SOURCE_SHA") == "${{ needs.prepare.outputs.source_sha }}")


def check_nightly(workflow: dict, *, prepublication_distributions: bool = False) -> None:
    """Bind optional distribution's implementation and declared checkout to the same SHA."""
    jobs = workflow.get("jobs", {})
    package = jobs.get("package", {})
    candidates = jobs.get("distribution-candidates", {})
    if (package.get("uses") != "./.github/workflows/release.yml"
            or package.get("with", {}).get("source_ref") != "${{ needs.prepare.outputs.sha }}"
            or not {"prepare", "verify-source"}.issubset(package.get("needs", ()))):
        raise RuntimeError("Nightly must call the release workflow with the actual verified source SHA")
    if prepublication_distributions:
        if "distribution-candidates" in jobs:
            raise RuntimeError("Nightly must qualify distributions inside the release workflow")
        inputs = package["with"]
        events = workflow.get("on", workflow.get(True, {}))
        publication = ("${{ github.event_name == 'schedule' || inputs.publish }}"
                       if "schedule" in events else "${{ inputs.publish }}")
        if (inputs.get("channel") != "nightly"
                or inputs.get("publish") != publication
                or inputs.get("rehearse_optional_distributions") != "${{ inputs.rehearse_optional_distributions || false }}"
                or "needs.verify-source.result == 'success'" not in _condition(package)):
            raise RuntimeError("Nightly must forward verified rehearsal and publication inputs")
        dispatch_inputs = ((events.get("workflow_dispatch") or {}).get("inputs") or {})
        if ("require_phase3_ports" in dispatch_inputs or "require_phase3_ports" in inputs) and (
                dispatch_inputs.get("require_phase3_ports", {}).get("type") != "boolean"
                or inputs.get("require_phase3_ports") != "${{ inputs.require_phase3_ports || false }}"):
            raise RuntimeError("Nightly must explicitly forward the optional Phase 3 release gate")
        if any(key in dispatch_inputs or key in inputs for key in _GNU_PORT_MEDIA):
            if any(dispatch_inputs.get(key, {}).get("type") != "string"
                   or inputs.get(key) != "${{ inputs." + key + " || '' }}" for key in _GNU_PORT_MEDIA):
                raise RuntimeError("Nightly must explicitly forward each selected LoongArch media authority")
            media_steps = [step for step in jobs.get("prepare", {}).get("steps", ())
                           if step.get("name") == "Validate LoongArch64 media for expanded publication or unpublished rehearsal"]
            if (len(media_steps) != 1 or media_steps[0].get("continue-on-error")
                    or any(media_steps[0].get("env", {}).get(key.removeprefix("loongarch_").upper())
                           != "${{ inputs." + key + " }}" for key in _GNU_PORT_MEDIA)
                    or 'if [[ "$PUBLISH_PORTS" == true || -n "$MEDIA_RUN_ID$MEDIA_ARTIFACT_ID$MEDIA_ARTIFACT_DIGEST" ]]; then'
                       not in media_steps[0].get("run", "")
                    or '[[ "$MEDIA_RUN_ID" =~ ^[1-9][0-9]*$ && "$MEDIA_ARTIFACT_ID" =~ ^[1-9][0-9]*$ && '
                       '"$MEDIA_ARTIFACT_DIGEST" =~ ^[0-9a-f]{64}$ ]]' not in media_steps[0].get("run", "")):
                raise RuntimeError("Nightly must require all retained LoongArch media selectors for expanded publication")
        return
    pattern = r"emulebb/emulebb-build/\.github/workflows/rust-distribution-candidates\.yml@([0-9a-f]{40})"
    ref = re.fullmatch(pattern, candidates.get("uses", ""))
    if ref is None or ref[1] != candidates.get("with", {}).get("builder_ref"):
        raise RuntimeError("Nightly distribution workflow and Builder checkout must use the same SHA")
    if not {"prepare", "package"}.issubset(candidates.get("needs", ())):
        raise RuntimeError("Nightly distribution candidates require the published package workflow")
