from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import build


UPSTREAM_REVISION = "b" * 40


def test_current_server_fetches_only_official_default_head(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {
        ("remote", "get-url", "origin"): build.ED2K_SERVER_UPSTREAM_URL,
        ("ls-remote", "--symref", "origin", "HEAD"): f"ref: refs/heads/new\tHEAD\n{UPSTREAM_REVISION}\tHEAD",
        ("fetch", "--no-tags", "origin", f"+{UPSTREAM_REVISION}:refs/remotes/origin/new"): "",
        ("rev-parse", "--verify", "refs/remotes/origin/new^{commit}"): UPSTREAM_REVISION,
        ("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/new"): "",
    }
    monkeypatch.setattr(build, "git_output", lambda _repo, *args: calls.pop(args))
    layout = SimpleNamespace(ed2k_server_repo_root=tmp_path)
    assert build.resolve_current_ed2k_server(layout) == UPSTREAM_REVISION
    assert not calls


@pytest.mark.parametrize("resolve", [
    lambda repo: build.resolve_current_ed2k_server(SimpleNamespace(ed2k_server_repo_root=repo)),
    build.fetch_current_amule_revision,
])
def test_references_reject_a_different_origin_before_fetch(tmp_path, monkeypatch, resolve):
    def other_origin(_repo, *args):
        assert args == ("remote", "get-url", "origin")
        return "https://example.invalid/fork.git"

    monkeypatch.setattr(build, "git_output", other_origin)
    with pytest.raises(RuntimeError, match="origin must point"):
        resolve(tmp_path)


def test_current_server_binary_requires_matching_sources_and_digest(tmp_path: Path) -> None:
    binary = tmp_path / build.ED2K_SERVER_BINARY
    binary.parent.mkdir()
    binary.write_bytes(b"official server")
    with pytest.raises(RuntimeError, match="Missing managed ed2k-server build receipt"):
        build.verify_managed_ed2k_server(binary, upstream_tip=UPSTREAM_REVISION)

    receipt_path = tmp_path / "build-receipt.json"
    receipt = {
        "schema": build.ED2K_SERVER_MANAGED_BUILD,
        "sourceUrl": build.ED2K_SERVER_UPSTREAM_URL,
        "sourceRevision": UPSTREAM_REVISION,
        "upstreamUrl": build.ED2K_SERVER_UPSTREAM_URL,
        "upstreamTip": UPSTREAM_REVISION,
        "builderRevision": "c" * 40,
        "target": build.ED2K_SERVER_LINUX_TARGET,
        "binary": build.ED2K_SERVER_BINARY,
        "sha256": hashlib.sha256(b"official server").hexdigest(),
    }
    build.write_json(receipt_path, receipt)
    with pytest.raises(RuntimeError, match="does not match current sources"):
        build.verify_managed_ed2k_server(binary, upstream_tip="d" * 40)
    assert build.verify_managed_ed2k_server(
        binary, upstream_tip=UPSTREAM_REVISION,
    ) == receipt

    for field, value in (("sourceUrl", "https://example.invalid/fork.git"), ("sourceRevision", "a" * 40),
                         ("upstreamUrl", "https://example.invalid/other.git")):
        build.write_json(receipt_path, {**receipt, field: value})
        with pytest.raises(RuntimeError, match="does not match current sources"):
            build.verify_managed_ed2k_server(binary, upstream_tip=UPSTREAM_REVISION)
    build.write_json(receipt_path, receipt)
    binary.write_bytes(b"different server")
    with pytest.raises(RuntimeError, match="binary digest differs"):
        build.verify_managed_ed2k_server(binary, upstream_tip=UPSTREAM_REVISION)
