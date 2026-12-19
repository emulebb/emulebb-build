"""Admit only reviewed FreeBSD CLI edits to the cheap Android scope check."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import subprocess


REPOSITORY = "emulebb/emulebb-build"
MAIN = "refs/heads/main"
CLI = "emule_workspace/cli.py"
COMMAND = "check_rust_freebsd_catalog"
# The hosted Android command imports neither these prepared-Linux and FreeBSD
# modules nor the independent workflows, manifests, or tests that use them.
INDEPENDENT_PATHS = {
    ".github/workflows/ci-linux-images.yml",
    ".github/workflows/rust-freebsd-arm64-diagnostic.yml",
    "emule_workspace/ci_linux_images.py",
    "emule_workspace/ci_linux_tools.py",
    "emule_workspace/freebsd_arm64_diagnostic.py",
    "emule_workspace/local_prepared_image.py",
    "emule_workspace/ubuntu_ci.py",
    "manifests/freebsd-arm64-locked-pkg-closure.json",
    "manifests/freebsd-x64-locked-pkg-closure.json",
    "tests/test_ci_linux_image_probe.py",
    "tests/test_ci_linux_images.py",
    "tests/test_ci_linux_tools.py",
    "tests/test_freebsd_arm64_diagnostic.py",
    "tests/test_local_prepared_image.py",
    "tests/test_ubuntu_ci.py",
}
INDEPENDENT_CONSUMERS = {
    "emule_workspace/ci_linux_image_probe.py",
    "emule_workspace/local_checks.py",
    "emule_workspace/local_release_inputs.py",
    "emule_workspace/local_release_prepared_linux.py",
    "emule_workspace/prepared_native_ci.py",
}
REFERENCES = (
    "ci_linux_images|ci_linux_tools|freebsd_arm64_diagnostic|local_prepared_image|"
    "ubuntu_ci|check_rust_freebsd_catalog|check-rust-freebsd-catalog"
)

LEGACY_HEADER = '''
@main.command("check-rust-freebsd-catalog")
@click.option("--architecture", type=click.Choice(["arm64", "x64"]), required=True)
def check_rust_freebsd_catalog(architecture: str) -> None:
    pass
'''
STAGED_HEADER = '''
@main.command("check-rust-freebsd-catalog")
@click.option("--architecture", type=click.Choice(["arm64", "x64"]), required=True)
@click.option("--stage-dir", type=click.Path(path_type=Path, file_okay=False),
              help="Retain the verified catalogue and packages for offline boot input preparation.")
def check_rust_freebsd_catalog(architecture: str, stage_dir: Path | None) -> None:
    pass
'''


def _sha(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{40}", value) or value == "0" * 40:
        raise ValueError("invalid commit SHA")
    return value


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        check=True, capture_output=True, timeout=20,
    ).stdout


def _event_base(repo: Path, event_name: str, event: dict, ref: str, tested: str) -> str:
    if event["repository"]["full_name"] != REPOSITORY:
        raise ValueError("unknown repository")
    if event_name == "push" and ref == event["ref"] == MAIN and _sha(event["after"]) == tested:
        base = _sha(event["before"])
        _git(repo, "merge-base", "--is-ancestor", base, tested)
        return base
    if event_name == "pull_request" and ref == f"refs/pull/{int(event['number'])}/merge":
        request = event["pull_request"]
        if request["base"]["ref"] == "main" and request["base"]["repo"]["full_name"] == REPOSITORY:
            base, head = _sha(request["base"]["sha"]), _sha(request["head"]["sha"])
            if _git(repo, "rev-list", "--parents", "-n", "1", tested).decode("ascii").split() == [tested, base, head]:
                return base
    raise ValueError("event is not bound to the tested tree")


def _command_parts(source: bytes) -> tuple[bytes, bytes]:
    tree = ast.parse(source, filename=CLI)
    compile(tree, CLI, "exec", dont_inherit=True)
    commands = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == COMMAND]
    if len(commands) != 1:
        raise ValueError("missing or duplicate FreeBSD command")
    command = commands[0]
    # Check the entire signature and decorator AST. The body is the only part
    # that may vary freely, because Android never calls this FreeBSD command.
    command.body = [ast.Pass()]
    headers = {ast.dump(ast.parse(text).body[0]) for text in (LEGACY_HEADER, STAGED_HEADER)}
    if ast.dump(command) not in headers:
        raise ValueError("unreviewed FreeBSD command registration")
    if any(isinstance(node, ast.Name) and node.id == COMMAND for node in ast.walk(tree)):
        raise ValueError("FreeBSD command is referenced elsewhere in the shared CLI")
    lines = source.splitlines(keepends=True)
    return b"".join(lines[:command.decorator_list[0].lineno - 1]), b"".join(lines[command.end_lineno:])


def admits_freebsd_cli(repo: Path, event_name: str, event: dict, ref: str, tested: str) -> bool:
    tested = _sha(tested)
    if _git(repo, "rev-parse", "HEAD").decode("ascii").strip() != tested:
        return False
    base = _event_base(repo, event_name, event, ref, tested)
    diff = _git(repo, "diff", "--name-status", "-z", "--no-renames", "--no-ext-diff", base, tested, "--")
    fields = diff.decode("utf-8").split("\0")
    if fields.pop() or len(fields) % 2:
        return False
    changes = dict(zip(fields[1::2], fields[0::2], strict=True))
    allowed = INDEPENDENT_PATHS | {CLI}
    if (len(changes) != len(fields) // 2 or changes.get(CLI) != "M"
            or changes.keys() - allowed or set(changes.values()) - {"A", "M"}):
        return False
    # A previously independent module becoming shared must reinstate the
    # matrix even when the new dependency was merged before this comparison.
    consumers = _git(repo, "grep", "-lzE", REFERENCES, tested, "--", "emule_workspace", ":(exclude)emule_workspace/release_assets")
    prefix = tested + ":"
    if any(not path.startswith(prefix) or path[len(prefix):] not in allowed | INDEPENDENT_CONSUMERS
           for path in consumers.decode("utf-8").split("\0") if path):
        return False
    for commit in (base, tested):
        cli_tree = _git(repo, "ls-tree", commit, "--", CLI)
        if re.fullmatch(rb"100644 blob [0-9a-f]{40}\t" + re.escape(CLI.encode()) + rb"\n", cli_tree) is None:
            return False
    return _command_parts(_git(repo, "show", f"{base}:{CLI}")) == _command_parts(
        _git(repo, "show", f"{tested}:{CLI}"),
    )


def main() -> None:
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        tested = os.environ["GITHUB_SHA"]
        admitted = admits_freebsd_cli(
            Path(os.environ["GITHUB_WORKSPACE"]), os.environ["GITHUB_EVENT_NAME"],
            event, os.environ["GITHUB_REF"], tested,
        )
    except (KeyError, OSError, subprocess.SubprocessError, SyntaxError, TypeError, ValueError):
        admitted = False
    if admitted:
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write(f"freebsd_only_sha={tested}\n")
    print("Android scope: reviewed FreeBSD CLI change" if admitted else "Android scope: full qualification")


if __name__ == "__main__":
    main()
