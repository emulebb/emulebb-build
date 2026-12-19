"""Checks for exact ARM64 Kad fixture selection from retained Cargo logs."""

import json
from pathlib import PurePosixPath

import pytest

from emule_workspace.arm64_kad_capsule import TARGET, _test_executable


def test_selects_only_the_reported_arm64_kad_test(tmp_path):
    root = "/output/builds/kad"
    binary = f"{root}/{TARGET}/debug/deps/kad_swarm-424242"
    message = {
        "reason": "compiler-artifact",
        "target": {"name": "kad_swarm", "kind": ["test"]},
        "manifest_path": "/source/crates/emulebb-core/Cargo.toml",
        "executable": binary,
    }
    log = tmp_path / "cargo.log"
    log.write_text("   Compiling emulebb-core v0.1.1\n" + json.dumps(message) + "\n", encoding="utf-8")
    assert _test_executable(log, root) == PurePosixPath(binary)

    log.write_text((json.dumps(message) + "\n") * 2, encoding="utf-8")
    with pytest.raises(RuntimeError, match="exactly one"):
        _test_executable(log, root)

    message["executable"] = binary.replace(TARGET, "x86_64-unknown-linux-gnu")
    log.write_text(json.dumps(message) + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="unexpected Kad fixture output path"):
        _test_executable(log, root)
