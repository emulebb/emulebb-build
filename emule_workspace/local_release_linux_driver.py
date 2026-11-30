"""Build and smoke portable Linux packages with the exact release producer."""

from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys


def main() -> None:
    builder, harness, version, workspace_name, report_path = sys.argv[1:]
    sys.path.insert(0, builder)
    from emule_workspace.layout import build_ci_layout
    from emule_workspace.linux_containers import LinuxDocker, build_linux_artifacts, smoke_linux_archive

    layout = replace(
        build_ci_layout(output_root=Path(os.environ["EMULEBB_WORKSPACE_OUTPUT_ROOT"])),
        emule_workspace_root=Path(os.environ["EMULEBB_WORKSPACE_ROOT"]).resolve(),
        workspace_name=workspace_name,
        emulebb_rust_repo_root=Path(os.environ["EMULEBB_RUST_REPO"]),
        tests_repo_root=Path(harness),
        tooling_repo_root=Path(os.environ["EMULEBB_TOOLING_REPO"]),
    )
    with LinuxDocker() as docker:
        architecture = docker.run("version", "--format", "{{.Server.Arch}}", capture=True, timeout=30).stdout.strip()
    if architecture not in {"amd64", "arm64"}:
        raise RuntimeError("Local Linux release proof requires native AMD64 or ARM64 Docker")

    # Reuse the same checked WebUI bytes for both libc packages and fail before Cargo.
    webui_dist = Path(report_path).with_name("linux-webui-dist")
    subprocess.run([sys.executable, "-B", str(layout.emulebb_rust_repo_root / "tools/build_webui.py"),
                    "--stage-dir", str(webui_dist)], check=True, timeout=600)
    artifacts = []
    for libc in ("gnu", "musl"):
        archive = build_linux_artifacts(layout, libc=libc, architecture=architecture,
                                        release_version=version, test_scope="full", webui_dist=webui_dist)
        smoke = smoke_linux_archive(layout, archive=archive, libc=libc, architecture=architecture)
        artifacts.append([str(archive), str(smoke)])
    Path(report_path).write_text(json.dumps(artifacts) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
