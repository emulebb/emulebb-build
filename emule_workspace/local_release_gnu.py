"""Produce and qualify the exact GNU Linux Debian and AppImage release assets."""

from __future__ import annotations

from pathlib import Path
import tempfile
from uuid import uuid4

from .linux_containers import LinuxDocker, RUNTIME_IMAGES, _builder_user, run_owned_container
from .local_release_inputs import (
    OPENAPI, PIN_REPOS, _check_inputs, _checkout, _file_sha256, _local_release_version, _release_materials,
)
from .release_candidate import _checked_checkout, verify_local_native_packages
from .workstreams import _safe_path


def qualify_local_gnu(layout, *, rust_sha: str, resume_release_dir: Path | None = None,
                      local_image: Path | None = None) -> Path:
    """Build and smoke both GNU formats with the exact release inputs on native Docker."""
    from .local_release_prepared_linux import package_local_prepared_linux, verify_retained_packages

    workspace, output = layout.emule_workspace_root.resolve(), layout.output_root.resolve()
    selected_rust = workspace / "repos/emulebb-rust"
    if resume_release_dir is None:
        selected_rust = _checked_checkout(layout.emulebb_rust_repo_root, rust_sha, "Local GNU Rust source")
    inputs = _check_inputs(workspace, output, rust_sha, local_image=local_image)
    names = {"build": "EMULEBB_BUILD_REF", "harness": "EMULEBB_BUILD_TESTS_REF", "tooling": "EMULEBB_TOOLING_REF",
             "miniupnp": "MINIUPNP_REF", "pcpnatpmp": "PCPNATPMP_REF"}
    pins = inputs["pins"]
    version = _local_release_version(selected_rust, rust_sha)
    scratch = output / "tmp"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="local-gnu-release-") as temporary:
        root = Path(temporary)
        sources = {name: root / name for name in (*names, "rust")}
        _checkout(workspace / "repos/emulebb-rust", rust_sha, sources["rust"], portable=True)
        for name, pin in names.items():
            _checkout(workspace / "repos" / PIN_REPOS[pin], pins[pin], sources[name], portable=True)
        if _file_sha256(sources["tooling"] / OPENAPI) != inputs["openapiSha256"]:
            raise RuntimeError("Local GNU release would mount a different OpenAPI contract")
        if resume_release_dir is None:
            release_dir = package_local_prepared_linux(
                output, {name: path for name, path in sources.items() if name != "harness"}, rust_sha=rust_sha,
                builder_sha=pins["EMULEBB_BUILD_REF"], image=inputs["preparedImage"], version=version,
                local_image_proof=inputs.get("localPreparedImage"),
            )
        else:
            release_dir = verify_retained_packages(output, resume_release_dir, version=version, rust_sha=rust_sha, inputs=inputs)
        return smoke_local_gnu(output, release_dir, sources, version=version, rust_sha=rust_sha, pins=pins,
                               openapi_sha256=inputs["openapiSha256"])


def smoke_local_gnu(output: Path, release_dir: Path, sources: dict[str, Path], *, version: str,
                    rust_sha: str, pins: dict[str, str], openapi_sha256: str) -> Path:
    """Run the pinned lifecycle Harness on both release packages as a native non-root user."""
    release_dir = _safe_path(output, release_dir)
    if release_dir.name != f"rust-v{version}":
        raise RuntimeError("Local GNU smoke requires the exact staged release directory")
    harness_sha = pins["EMULEBB_BUILD_TESTS_REF"]
    contract = sources["tooling"] / OPENAPI
    selected = {"rust": rust_sha, "harness": harness_sha, "tooling": pins["EMULEBB_TOOLING_REF"]}

    def check_sources() -> None:
        for name, sha in selected.items():
            _checked_checkout(sources[name], sha, "Local GNU smoke " + name)
        if _file_sha256(contract) != openapi_sha256:
            raise RuntimeError("Local GNU smoke OpenAPI digest changed")

    check_sources()
    reports = output / "reports/local-gnu-release" / uuid4().hex
    runtime_output = reports / "output"
    (runtime_output / "tmp/profile-ownership-package-smoke").mkdir(parents=True)
    staged = runtime_output / "package-smoke.json"
    controls = reports / "controls"
    controls.mkdir()
    (controls / "gitconfig").write_text("[safe]\n\tdirectory = /workspace/repos/emulebb-rust\n"
                                      "\tdirectory = /workspace/repos/emulebb-build-tests\n"
                                      "\tdirectory = /workspace/repos/emulebb-tooling\n", encoding="utf-8", newline="\n")
    with LinuxDocker() as docker:
        engine = docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip()
        platform = {"amd64": "x64", "arm64": "ARM64"}.get(engine)
        if platform is None:
            raise RuntimeError("Local GNU runtime requires a supported native Docker CPU")
        user = _builder_user(docker)
        uid, gid = user.split(":")
        if uid == "0":
            raise RuntimeError("Local GNU smoke requires the actual non-root Docker user")
        recipe = docker.path(sources["build"] / "emule_workspace/release_assets/rust_linux")
        runtime = f"local/emulebb-rust-release-smoke:{engine}-{pins['EMULEBB_BUILD_REF'][:12]}"
        docker.run("build", "--platform", f"linux/{engine}", "--build-arg", f"BASE_IMAGE={RUNTIME_IMAGES['gnu']}",
                   "--file", recipe + "/Dockerfile.runtime", "--tag", runtime, recipe, timeout=600)
        mounts = ["--mount", f"type=bind,source={docker.path(runtime_output)},target=/output",
                  "--mount", f"type=bind,source={docker.path(release_dir)},target=/input-release,readonly",
                  "--mount", f"type=bind,source={docker.path(controls)},target=/controls,readonly"]
        for name, target in (("rust", "emulebb-rust"), ("harness", "emulebb-build-tests"), ("tooling", "emulebb-tooling")):
            mounts.extend(("--mount", f"type=bind,source={docker.path(sources[name])},target=/workspace/repos/{target},readonly"))
        harness = "/workspace/repos/emulebb-build-tests"
        scratch = f"/output/tmp/profile-ownership-package-smoke:rw,exec,nosuid,nodev,size=8g,uid={uid},gid={gid},mode=0700"
        run_owned_container(docker, ["--rm", "--platform", f"linux/{engine}", "--user", user,
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", scratch,
            "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1g,mode=1777", *mounts,
            "--env", "EMULEBB_WORKSPACE_ROOT=/workspace", "--env", "EMULEBB_WORKSPACE_OUTPUT_ROOT=/output",
            "--env", "HOME=/output",
            "--env", "EMULEBB_REST_OPENAPI_CONTRACT_PATH=/workspace/repos/emulebb-tooling/" + OPENAPI,
            "--env", "GIT_CONFIG_GLOBAL=/controls/gitconfig", runtime,
            "python3", "-B", harness + "/scripts/smoke-rust-release-package.py",
            "--release-dir", "/input-release", "--release-version", version,
            "--target-os", "linux", "--platform", platform, "--expected-source-sha", rust_sha,
            "--expected-channel", "nightly", "--rust-repo", "/workspace/repos/emulebb-rust",
            "--verify-profile-ownership", "--report-path", "/output/package-smoke.json",
        ], reports / "runtime.log", timeout=60 * 60)
    check_sources()
    slug = "linux-x64" if engine == "amd64" else "linux-arm64"
    source = {**_release_materials(rust_sha, pins, "EMULEBB_BUILD_REF"), "emulebbBuildTests": harness_sha}
    verify_local_native_packages(release_dir, staged, platform=slug, version=version, source=source, channel="nightly")
    destination = _safe_path(release_dir, release_dir / f"emulebb-rust-v{version}-package-smoke-{slug}.json")
    return staged.replace(destination)
