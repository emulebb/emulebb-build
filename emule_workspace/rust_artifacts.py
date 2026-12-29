"""Read test executables from the explicit Cargo artifact, never from a glob."""

from __future__ import annotations

import re
from pathlib import PurePosixPath


def matches_test_executable(executable: str, debug: PurePosixPath, *, package: str, target: str) -> bool:
    """Require an exact filename and the owned profile, package and Cargo unit."""
    artifact = PurePosixPath(executable)
    match = re.fullmatch(re.escape(target) + r"-([0-9a-f]{16})", artifact.name)
    if not match or artifact.as_posix() != executable:
        return False
    # Cargo 1.101 separates each unit's outputs. Require the same unit ID
    # in the directory and filename. Older Cargo reports a flat deps directory.
    return artifact.parent in (debug / "deps", debug / "build" / package / match[1] / "out")
