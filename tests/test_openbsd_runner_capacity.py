"""Execute the OpenBSD hosted capacity gate using controlled runner measurements."""

import os
from pathlib import Path
import subprocess

import pytest
import yaml

from test_ci_workflows import _native_bash


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/rust-openbsd-install.yml"
MEASUREMENT_STUBS = """
nproc() {
  test "$#" = 0 || return 99
  printf '%s\n' "$TEST_CPUS"
}
awk() {
  if [[ "$#" == 2 && "$2" == /proc/meminfo ]]; then
    printf 'MemAvailable: %s kB\n' "$TEST_MEMORY_KIB" | command awk "$1"
  else
    command awk "$@"
  fi
}
df() {
  [[ "$#" = 2 && "$1" = -Pk && "$2" = "$RUNNER_TEMP" ]] || return 99
  test "$TEST_DISK_STATUS" = 0 || return "$TEST_DISK_STATUS"
  printf 'Filesystem Blocks Used Available Capacity Mounted\n'
  printf 'runner 1000000 0 %s 0%% /runner\n' "$TEST_FREE_KIB"
}
"""


@pytest.mark.parametrize(
    ("probe", "selection", "cpus", "memory_kib", "free_kib", "disk_status", "outcome"),
    [
        ("false", "arm64:full", "4", "10485761", "1048576", "0", "4"),
        ("true", "arm64-probe:full", "3", "10485761", "1048576", "0", "3"),
        ("true", "arm64-probe-4:full", "4", "10485761", "1048576", "0", "4"),
        ("false", "arm64:full", "3", "10485761", "1048576", "0", "requires its requested CPU and memory"),
        ("true", "arm64-probe-4:full", "3", "10485761", "1048576", "0", "requires its requested CPU and memory"),
        ("false", "arm64:full", "4", "10485760", "1048576", "0", "requires its requested CPU and memory"),
        ("false", "arm64:full", "4", "10485761", "0", "0", "no free scratch space"),
        ("false", "arm64:full", "unknown", "10485761", "1048576", "0", "Could not measure"),
        ("false", "arm64:full", "4", "unknown", "1048576", "0", "Could not measure"),
        ("false", "arm64:full", "4", "10485761", "unknown", "0", "Could not measure"),
        ("false", "arm64:full", "4", "10485761", "1048576", "2", None),
    ],
)
def test_openbsd_runner_capacity_only_emits_cpu_output_after_admission(
    tmp_path, probe, selection, cpus, memory_kib, free_kib, disk_status, outcome
):
    steps = yaml.safe_load(WORKFLOW.read_bytes())["jobs"]["install"]["steps"]
    capacity = next(step for step in steps if step.get("id") == "arm64-build-capacity")
    output = tmp_path / "capacity.out"
    result = subprocess.run(
        [_native_bash(), "-c", MEASUREMENT_STUBS + capacity["run"]],
        cwd=tmp_path,
        env={
            **os.environ,
            "TRUSTED_SELF_HOSTED": "false",
            "COMPILE_PROBE": probe,
            "HARNESS_SELECTION": selection,
            "RUNNER_TEMP": "runner-scratch",
            "GITHUB_OUTPUT": output.name,
            "TEST_CPUS": cpus,
            "TEST_MEMORY_KIB": memory_kib,
            "TEST_FREE_KIB": free_kib,
            "TEST_DISK_STATUS": disk_status,
        },
        capture_output=True,
        text=True,
        timeout=15,
    )
    if outcome in {"3", "4"}:
        assert result.returncode == 0, result.stdout + result.stderr
        assert output.read_text(encoding="utf-8") == f"guest_cpus={outcome}\n"
    else:
        assert result.returncode == (2 if outcome is None else 1)
        assert not output.exists()
        if outcome is not None:
            assert outcome in result.stdout
