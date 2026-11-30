"""Run the pinned native package library inside the already locked local gate."""

from __future__ import annotations

import os
import sys
from dataclasses import replace
from pathlib import Path


def main() -> None:
    builder, version, workspace_name = sys.argv[1:]
    sys.path.insert(0, builder)
    from emule_workspace.config import WorkspaceOptions
    from emule_workspace.layout import build_ci_layout
    from emule_workspace.release import EmulebbRustPackageOptions, create_emulebb_rust_package

    layout = replace(
        build_ci_layout(output_root=Path(os.environ["EMULEBB_WORKSPACE_OUTPUT_ROOT"])),
        emule_workspace_root=Path(os.environ["EMULEBB_WORKSPACE_ROOT"]).resolve(),
        workspace_name=workspace_name,
        emulebb_rust_repo_root=Path(os.environ["EMULEBB_RUST_REPO"]),
        tooling_repo_root=Path(os.environ["EMULEBB_TOOLING_REPO"]),
    )
    options = WorkspaceOptions(
        workspace_root=layout.emule_workspace_root, output_root=layout.output_root,
        workspace_name=layout.workspace_name, configuration="Release", platform="x64",
    )
    create_emulebb_rust_package(
        layout, options, EmulebbRustPackageOptions(release_version=version, target_os="windows"),
    )


if __name__ == "__main__":
    main()
