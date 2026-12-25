"""Rehearse the public F-Droid source recipe in a clean local Debian container."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from uuid import uuid4

APP = "org.emulebb.android"


def _checkout(parent: Path, repo: str, sha: str) -> Path:
    if repo not in {"emulebb-rust", "emulebb-build"} or not re.fullmatch("[a-f0-9]{40}", sha):
        raise ValueError("Expected a public Rust or Builder revision")
    dest = parent / repo
    url = f"https://github.com/emulebb/{repo}.git"
    subprocess.run(["git", "init", "--quiet", str(dest)], check=True)
    subprocess.run(["git", "fetch", "--quiet", "--no-tags", "--depth=1", url, sha], cwd=dest, check=True)
    subprocess.run(["git", "checkout", "--quiet", "--detach", sha], cwd=dest, check=True)
    return dest


def _guest(rust_sha: str, builder_sha: str, version: str, code: str) -> None:
    """Run only inside the owned container. Leave all build inputs off the host mount."""
    if os.geteuid() == 0 or Path.home() != Path("/tmp/fdroid-home") or not Path("/export").is_mount():
        raise RuntimeError("Expected a non-root F-Droid rehearsal container")
    Path.home().mkdir(mode=0o700)
    work = Path("/tmp/fdroid-work")
    work.mkdir(mode=0o700)
    rust = _checkout(work, "emulebb-rust", rust_sha)
    builder = _checkout(work, "emulebb-build", builder_sha)
    # The stock Debian packages run the controller and the scanner. The app
    # recipe must independently acquire all of its pinned build tools.
    command = [sys.executable, "-B", "-m", "emule_workspace.android_fdroid_debian", "--fdroid-signing",
               "--source", str(rust), "--rust-sha", rust_sha, "--builder-sha", builder_sha,
               "--version", version, "--version-code", code, "--output", str(work)]
    evidence = work / "fdroid-debian-evidence"
    try:
        subprocess.run(command, cwd=builder, check=True)
    finally:
        if evidence.is_dir() and not evidence.is_symlink():
            if any(path.is_symlink() for path in evidence.rglob("*")):
                raise RuntimeError("Refusing a redirect in F-Droid evidence")
            shutil.copytree(evidence, "/export/fdroid-debian-evidence",
                            ignore=shutil.ignore_patterns("scanner-inputs"))


def _readback(evidence: Path, pins: dict, version: str, code: int) -> Path:
    from .release import _sha256

    record = json.loads((evidence / "rehearsal.json").read_bytes())
    apk = evidence / f"{APP}_{code}.apk"
    expected = {"schema": "emulebb.android.fdroid-debian-rehearsal/1", "status": "passed",
                "version": version, "versionCode": code, "sourceCommits": pins, "signing": "fdroid",
                "provisioning": "public", "abis": ["arm64-v8a"], "publicationEligible": False,
                "sourceScan": "passed", "binaryScan": "passed", "lint": "passed", "scanner": "passed"}
    if (any(record.get(key) != value for key, value in expected.items())
            or apk.is_symlink() or not apk.is_file() or not 0 < apk.stat().st_size <= 512 * 1024**2
            or _sha256(apk) != record.get("unsignedSha256")):
        raise RuntimeError("F-Droid public source rehearsal did not produce the expected unsigned APK")
    return apk


def rehearse(layout, *, rust_sha: str, builder_sha: str, version: str, version_code: int,
             wsl_distro: str = "Ubuntu") -> Path:
    """Use the registered source pins, without mounting source, SDKs, keys, or tool caches."""
    from .android_fdroid import recipe_inputs
    from .linux_containers import LinuxDocker, _builder_user, run_owned_container
    from .workstreams import _safe_path

    rust = layout.emulebb_rust_repo_root
    pins, _ = recipe_inputs(rust, rust_sha, builder_sha, version, version_code, fdroid_signing=True)
    output = layout.output_root.resolve(strict=True)
    report = _safe_path(output, output / "reports/android-fdroid" / uuid4().hex)
    report.mkdir(parents=True)
    control = report / "controller"
    control.mkdir()
    artifacts = report / "artifacts"
    artifacts.mkdir()
    shutil.copyfile(__file__, control / "run.py")
    recipe = Path(__file__).parent / "release_assets/android/Dockerfile.fdroid-debian"
    log = report / "controller.log"
    print(f"F-Droid public source rehearsal log {log}", flush=True)
    with LinuxDocker(wsl_distro) as docker:
        user = _builder_user(docker)
        if user.startswith("0:"):
            raise RuntimeError("F-Droid rehearsal requires an unprivileged Linux builder")
        with recipe.open("rb") as content, log.open("xb") as stream:
            result = subprocess.run([*docker.prefix, "docker", "build", "--platform", "linux/amd64", "--quiet", "-"],
                                    stdin=content, stdout=subprocess.PIPE, stderr=stream, check=True)
        image = result.stdout.decode("ascii").strip()
        if not re.fullmatch("sha256:[a-f0-9]{64}", image):
            raise RuntimeError("F-Droid OCI builder did not return a single image ID")
        # Keep the image's bootstrap Cargo and Rust installations out of the
        # build environment. The pinned metadata uses Debian's rustup.
        args = ["--rm", "--platform", "linux/amd64", "--user", user, "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--env", "USER=fdroid",
                "--env", "HOME=/tmp/fdroid-home", "--env", "PATH=/usr/bin:/bin",
                "--env", "RUSTUP_HOME=/tmp/fdroid-home/.rustup", "--env", "CARGO_HOME=/tmp/fdroid-home/.cargo",
                "--env", "GIT_TERMINAL_PROMPT=0", "--env", "PYTHONUNBUFFERED=1",
                "--mount", f"type=bind,source={docker.path(control)},target=/controller,readonly",
                "--mount", f"type=bind,source={docker.path(artifacts)},target=/export",
                image, "/usr/bin/python3", "-B", "/controller/run.py", rust_sha, builder_sha, version, str(version_code)]
        run_owned_container(docker, args, log, append=True, timeout=None)
    observed, _ = recipe_inputs(rust, rust_sha, builder_sha, version, version_code, fdroid_signing=True)
    if pins != observed:
        raise RuntimeError("F-Droid source pins changed during the local run")
    return _readback(artifacts / "fdroid-debian-evidence", observed, version, version_code)


if __name__ == "__main__":
    _guest(*sys.argv[1:])
