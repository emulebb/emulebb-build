from pathlib import Path

import pytest


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


@pytest.mark.parametrize("name, count", [
    ("rust-loongarch-install", 2), ("rust-ibm-z-diagnostic", 1), ("rust-gnu-port-guest", 1),
])
def test_port_artifact_streams_have_no_elapsed_deadline(name, count):
    workflow = (WORKFLOWS / f"{name}.yml").read_text(encoding="utf-8")
    downloads = [line for line in workflow.splitlines() if "{endpoint}/zip" in line]
    assert len(downloads) == count
    for download in downloads:
        assert "stdout=stream" in download and "timeout=" not in download
    assert 'subprocess.check_output(["gh", "api", endpoint], timeout=45)' in workflow


def test_loongarch_media_and_tools_bound_connection_stalls_and_size():
    workflow = (WORKFLOWS / "rust-loongarch-install.yml").read_text(encoding="utf-8")
    commands = workflow.replace("\\\n", " ").splitlines()
    downloads = [line for line in commands if "curl --fail" in line]
    assert len(downloads) == 2
    for download in downloads:
        assert "--max-time" not in download
        assert "--connect-timeout" in download and "--retry 3" in download
        assert "--speed-limit 1 --speed-time 90" in download
        assert '--max-filesize "$3"' in download
