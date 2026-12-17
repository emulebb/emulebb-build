from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import build


FORK_REVISION = "a" * 40
UPSTREAM_REVISION = "b" * 40


def test_current_server_rejects_published_fork_without_current_upstream(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    remote_heads = {
        "origin": (build.ED2K_SERVER_FORK_URL, FORK_REVISION),
        "upstream": (build.ED2K_SERVER_UPSTREAM_URL, UPSTREAM_REVISION),
    }
    fetched = []
    ancestor = FORK_REVISION

    def git_output(repo: Path, command: str, *arguments: str) -> str:
        assert repo == tmp_path
        if command == "remote":
            return remote_heads[arguments[-1]][0]
        if command == "ls-remote":
            return f"{remote_heads[arguments[1]][1]}\tHEAD\n"
        if command == "fetch":
            fetched.append(arguments[-2:])
            return ""
        if command == "diff":
            assert arguments == ("--name-status", "--no-renames", "-z", UPSTREAM_REVISION, FORK_REVISION, "--")
            return "A\0.github/workflows/ci.yml\0"
        assert (command, *arguments) == ("merge-base", FORK_REVISION, UPSTREAM_REVISION)
        return ancestor

    monkeypatch.setattr(build, "git_output", git_output)
    layout = SimpleNamespace(ed2k_server_repo_root=tmp_path)
    with pytest.raises(RuntimeError, match="does not contain official upstream"):
        build.resolve_current_ed2k_server(layout)
    assert fetched == [("upstream", UPSTREAM_REVISION), ("origin", FORK_REVISION)]

    ancestor = UPSTREAM_REVISION
    assert build.resolve_current_ed2k_server(layout) == (FORK_REVISION, UPSTREAM_REVISION)


@pytest.mark.parametrize(("changes", "attributes", "error"), [
    ("", "", None),
    ("A\0.github/workflows/ci.yml\0A\0.gitattributes\0", "* text=auto eol=lf\n", None),
    ("M\0Cargo.lock\0", "", "Cargo.lock"),
    ("A\0src/fork.rs\0", "", "src/fork.rs"),
    ("M\0.github/workflows/ci.yml\0", "", "ci.yml"),
    ("D\0src/main.rs\0A\0tools/package_ci_artifact.py\0", "", "src/main.rs"),
    ("A\0.gitattributes\0", "src export-ignore\n", "archive attributes"),
])
def test_server_tree_only_allows_inert_fork_additions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changes: str, attributes: str, error: str | None,
) -> None:
    def git_output(repo: Path, command: str, *arguments: str) -> str:
        assert repo == tmp_path
        if command == "show":
            assert arguments == (f"{FORK_REVISION}:.gitattributes",)
            return attributes
        assert command == "diff"
        assert arguments == ("--name-status", "--no-renames", "-z", UPSTREAM_REVISION, FORK_REVISION, "--")
        return changes

    monkeypatch.setattr(build, "git_output", git_output)
    pins = {"fork_revision": FORK_REVISION, "upstream_tip": UPSTREAM_REVISION}
    if error is None:
        build.verify_ed2k_server_upstream_tree(tmp_path, **pins)
    else:
        with pytest.raises(RuntimeError, match=error):
            build.verify_ed2k_server_upstream_tree(tmp_path, **pins)


def test_current_server_binary_requires_matching_sources_and_digest(tmp_path: Path) -> None:
    binary = tmp_path / build.ED2K_SERVER_BINARY
    binary.parent.mkdir()
    binary.write_bytes(b"fork server")
    with pytest.raises(RuntimeError, match="Missing managed ed2k-server build receipt"):
        build.verify_managed_ed2k_server(binary, fork_revision=FORK_REVISION, upstream_tip=UPSTREAM_REVISION)

    receipt_path = tmp_path / "build-receipt.json"
    receipt = {
        "schema": build.ED2K_SERVER_MANAGED_BUILD,
        "sourceUrl": build.ED2K_SERVER_FORK_URL,
        "sourceRevision": FORK_REVISION,
        "upstreamUrl": build.ED2K_SERVER_UPSTREAM_URL,
        "upstreamTip": UPSTREAM_REVISION,
        "builderRevision": "c" * 40,
        "target": build.ED2K_SERVER_LINUX_TARGET,
        "binary": build.ED2K_SERVER_BINARY,
        "sha256": hashlib.sha256(b"fork server").hexdigest(),
    }
    build.write_json(receipt_path, receipt)
    with pytest.raises(RuntimeError, match="does not match current sources"):
        build.verify_managed_ed2k_server(binary, fork_revision=FORK_REVISION, upstream_tip="d" * 40)
    assert build.verify_managed_ed2k_server(
        binary, fork_revision=FORK_REVISION, upstream_tip=UPSTREAM_REVISION,
    ) == receipt

    binary.write_bytes(b"different server")
    with pytest.raises(RuntimeError, match="binary digest differs"):
        build.verify_managed_ed2k_server(binary, fork_revision=FORK_REVISION, upstream_tip=UPSTREAM_REVISION)
