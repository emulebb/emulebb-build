"""Run the exact package producer inside the verified local Linux image."""

from __future__ import annotations

import os
from pathlib import Path
import platform
import sys


def main() -> None:
    version, target = sys.argv[1:]
    source = Path.cwd()
    # WHY: the prepared image already has the verified Python and dependencies.
    # Select the mounted producer without a host bootstrap or hosted identity.
    sys.path.insert(0, str(source))
    from emule_workspace.cli import main as workspace_cli
    from emule_workspace.prepared_native_ci import seed_runtime
    from emule_workspace.python_runtime import python_version

    machine = {"x64": "x86_64", "ARM64": "aarch64"}[target]
    if platform.machine() != machine or platform.python_version() != python_version():
        raise RuntimeError("Prepared local execution requires the selected native CPU and pinned Python")
    output = Path(os.environ["EMULEBB_WORKSPACE_OUTPUT_ROOT"])
    seed_runtime(output, machine)
    workspace_cli(args=["package-emulebb-rust-ci", "--release-version", version,
                        "--target-os", "linux", "--platform", target])


if __name__ == "__main__":
    main()
