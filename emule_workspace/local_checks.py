"""Local equivalents of CI checks, shared by Git hooks and manual validation."""
from __future__ import annotations

import os
import ast
import hashlib
import json
import platform
import re
from pathlib import Path
import subprocess
import sys
import tomllib
from contextlib import nullcontext
from datetime import datetime, timezone
from uuid import uuid4
from time import perf_counter
from .git_environment import git_environment
from .locks import WORKSPACE_LOCK_TOKEN_ENV
from .release_support import _safe_path
from .toolchain import bind_rust_validation_tools, rust_validation_tools


def git(repo: Path, *args: str) -> str:
    """Run a read-only Git query, propagating errors."""
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True,
                                   env=git_environment()).rstrip("\r\n")


def local_toolchain(repo: Path, environment: dict[str, str] | None = None) -> dict[str, str | None]:
    """Record resolved tool versions for resume without invoking build steps."""
    versions = {}
    npm = "npm.cmd" if os.name == "nt" else "npm"
    for command in (("rustc", "-Vv"), ("cargo", "-V"), ("go", "version"),
                    (npm, "--version"), ("node", "--version"), ("wsl", "--version")):
        try:
            versions[command[0]] = subprocess.check_output(
                command, cwd=repo, env=environment if environment is not None else git_environment(),
                stderr=subprocess.DEVNULL, timeout=10,
            ).decode("utf-8", errors="replace").replace("\x00", "").strip()
        except (OSError, subprocess.SubprocessError):
            versions[command[0]] = None
    return versions


def outgoing_ranges(repo: Path, remote: str, updates: str | None) -> list[tuple[str, str]]:
    """Resolve every non-deleted outgoing ref to the committed range it changes."""
    head = git(repo, "rev-parse", "HEAD")
    ranges = []
    if updates is not None:
        for line in updates.splitlines():
            local_ref, local_sha, remote_ref, remote_sha = line.split()
            if set(local_sha) == {"0"}:
                continue
            if local_ref.startswith("refs/tags/"):
                local_sha = git(repo, "rev-parse", f"{local_sha}^{{commit}}")
            # WHY: build commands inspect the checkout; validating another ref
            # here would falsely certify code that was never tested.
            if local_sha != head:
                raise RuntimeError(f"Check out {local_ref} and push it separately; it differs from HEAD")
            ranges.append((None if set(remote_sha) == {"0"} else remote_sha, local_sha))
    else:
        ranges.append((None, head))
    resolved = []
    for base, tip in ranges:
        if base is None:
            default_ref = git(repo, "symbolic-ref", f"refs/remotes/{remote}/HEAD")
            base = git(repo, "merge-base", tip, default_ref)
        resolved.append((base, tip))
    return resolved


def changed_paths(repo: Path, stage: str, remote: str, updates: str | None) -> set[str]:
    """Select staged/outgoing paths, or the complete committed tree for full proof."""
    if stage == "full":
        return set(filter(None, git(repo, "ls-files", "-z", "--").split("\0")))
    if stage == "dev":
        base, _ = outgoing_ranges(repo, remote, None)[0]
        raw = git(repo, "diff", "--name-only", "--no-renames", "-z", base, "--") + git(
            repo, "ls-files", "--others", "--exclude-standard", "-z")
        return set(filter(None, raw.split("\0")))
    if stage == "commit":
        raw = git(repo, "diff", "--cached", "--name-only", "-z", "--")
        return set(filter(None, raw.split("\0")))
    paths: set[str] = set()
    for base, tip in outgoing_ranges(repo, remote, updates):
        paths.update(filter(None, git(repo, "diff", "--name-only", "--no-renames", "-z", base, tip, "--").split("\0")))
    return paths


def check_whitespace(repo: Path, stage: str, remote: str, updates: str | None) -> None:
    """Check the index at commit time and actual outgoing changes at push time."""
    if stage == "commit":
        git(repo, "diff", "--cached", "--check", "--")
    elif stage == "full":
        git(repo, "show", "--format=", "--check", "HEAD", "--")
    elif stage == "dev":
        base, _ = outgoing_ranges(repo, remote, None)[0]
        git(repo, "diff", "--check", base, "--")
    else:
        # WHY: HEAD versus a clean worktree is empty, even when outgoing commits
        # introduce whitespace errors. Use the same ranges as change selection.
        for base, tip in outgoing_ranges(repo, remote, updates):
            git(repo, "diff", "--check", base, tip, "--")


def linux_push_scope(paths: set[str], repo: Path | None = None) -> str:
    """Expand platform, dependency, and packaging changes to all available CPUs."""
    platform_owners = (
        ".github/workflows/", ".cargo/", "packaging/", "policy/",
        "crates/emulebb-miniupnpc", "crates/emulebb-pcpnatpmp",
        "crates/emulebb-kad-net/src/socket_opts", "crates/emulebb-ed2k/src/long_path",
        "crates/emulebb-ed2k/src/ed2k_transfer/fs_durability",
        "tools/ci-toolchain.json", "tools/rust_quality_gate.py", "tools/release_",
    )
    if any(path.startswith(platform_owners) or Path(path).name in {
        "Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain.toml",
    } for path in paths):
        return "full"
    if repo is not None:
        for path in paths:
            if not path.endswith(".rs"):
                continue
            source = repo / path
            # WHY: platform code can live outside known owners. Missing files
            # include deletions; neither case may escape cross-target checks.
            if not source.is_file() or re.search(
                r"\btarget_(?:os|arch|env|family|endian|pointer_width|vendor|feature)\s*="
                r"|\bcfg(?:_attr)?\s*!?\s*\([^;\]]*\b(?:windows|unix)\b"
                r"|\b(?:std|core)::os::(?:windows|unix)\b|\bwindows(?:_sys)?::",
                source.read_text(encoding="utf-8"),
            ):
                return "full"
    return "musl"


def _windows_host() -> bool:
    return os.name == "nt"


def wsl_validation_requirements(plan: list[tuple[Path, list[str]]]) -> bool | None:
    """Return ARM readiness needs, or None when the plan does not use WSL."""
    uses_wsl, arm64 = False, False
    for _cwd, command in plan:
        if "validate-emulebb-rust-linux" in command:
            uses_wsl = True
            arm64 |= command[command.index("--scope") + 1] in {"full", "image"}
        elif any(name in command for name in ("validate-rust-android", "prepare-rust-android-emulator")):
            uses_wsl = True
    return arm64 if uses_wsl else None


def _declared_harness_python_tests(repo: Path, paths: set[str]) -> set[str]:
    """Read the Harness-owned source-to-test declarations without importing its code."""
    config = repo / "pyproject.toml"
    if not config.is_file():
        return set()
    with config.open("rb") as stream:
        owners = tomllib.load(stream)
    for section in ("tool", "emulebb", "local-check", "python-owners"):
        owners = owners.get(section, {})
        if not isinstance(owners, dict):
            raise ValueError(f"Harness local-check configuration section {section!r} must be a TOML table.")

    tests = set()
    # A newly imported helper is absent from the old ownership map. Check
    # the declaration itself before the next helper edit silently misses it.
    inventory = "tests/python/test_test_inventory.py"
    if ("pyproject.toml" in paths or any(
        path.startswith("tests/python/test_") and path.endswith(".py") for path in paths
    )) and (repo / inventory).is_file():
        tests.add(inventory)
    for source, filenames in owners.items():
        if not re.fullmatch(r"(emule_test_harness|scripts)/[a-zA-Z0-9_/-]+\.py", source):
            raise ValueError(f"Invalid Harness local-check Python source: {source!r}")
        if not isinstance(filenames, list) or not filenames:
            raise ValueError(f"Harness local-check Python owner for {source} requires test filenames.")
        for filename in filenames:
            if not isinstance(filename, str) or not re.fullmatch(r"test_[a-zA-Z0-9_]+\.py", filename):
                raise ValueError(f"Invalid Harness local-check test filename for {source}: {filename!r}")
            test = f"tests/python/{filename}"
            if not (repo / test).is_file():
                raise ValueError(f"Harness local-check test for {source} is missing: {test}")
            if source in paths:
                tests.add(test)
    return tests


def _direct_python_tests(repo: Path, paths: set[str]) -> set[str]:
    """Select existing file-level test owners without expanding to a whole suite."""
    tests = set()
    prefix = "tests/python/" if repo.name == "emulebb-build-tests" else "tests/"
    for path in paths:
        if path.startswith(prefix) and path.endswith(".py"):
            candidate = path
        elif path.endswith(".py") and path.startswith(("emule_workspace/", "emule_test_harness/", "scripts/")):
            candidate = f"{prefix}test_{Path(path).stem.replace('-', '_')}.py"
        else:
            continue
        if (repo / candidate).is_file():
            tests.add(candidate)
    if repo.name == "emulebb-build":
        if "emule_workspace/topology.py" in paths:
            tests.update(path for path in ("tests/test_layout.py", "tests/test_materialize.py",
                         "tests/test_validation.py", "tests/test_setup_commands.py") if (repo / path).is_file())
        image_inputs = {"uv.lock", "pyproject.toml", "emule_workspace/release_assets/ci_linux/requirements.txt",
                        "emule_workspace/release_assets/ci_linux/toolchain.json"}
        if paths & image_inputs and (repo / "tests/test_ci_linux_tools.py").is_file():
            tests.add("tests/test_ci_linux_tools.py")
    elif repo.name == "emulebb-build-tests":
        tests.update(_declared_harness_python_tests(repo, paths))
    return tests


def require_runtime_stage_capabilities(sources: dict[str, Path]) -> dict[str, str]:
    """Admit #45's selected opt-in runtime interfaces without executing source code.

    Return exact interface-file hashes for the validation receipt. This is the
    existing registered build/REST contract, not a version or feature fallback.
    """
    from .workstreams import _safe_path

    contracts = (
        ("emulebb-build", "emule_workspace/rust_runtime_stage.py",
         {name: () for name in ("stage_root", "prepare_stage", "pending_bin_dir", "publish_stage", "verify_stage", "discard_stage")}, ()),
        ("emulebb-rust", "tools/rust_quality_gate.py",
         {name: ("registered_stage",) for name in ("commands_for_gate", "build_step", "rest_openapi_step")}, ("--registered-stage",)),
        ("emulebb-rust", "tools/fresh_rust_build.py", {"runtime_stage_request": ()}, ("--registered-stage", "--verify-stage")),
        ("emulebb-build-tests", "emule_test_harness/rust_client.py", {"verified_runtime_stage": ("rust_repo", "output_root")}, ()),
        ("emulebb-build-tests", "scripts/rust-rest-openapi-ci.py", {"run_campaign": ("registered_stage",)}, ("--registered-stage",)),
    )
    evidence = {}
    try:
        for repository, relative, required_functions, required_options in contracts:
            source = sources[repository]
            path = _safe_path(source, source / relative)
            content = path.read_bytes()
            tree = ast.parse(content, filename=str(path))
            functions = {node.name: node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
            for name, parameters in required_functions.items():
                function = functions.get(name)
                if function is None or not set(parameters).issubset(
                        {arg.arg for arg in (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs)}):
                    raise ValueError(f"{repository}/{relative} lacks {name}{parameters}")
            options = {argument.value for node in ast.walk(tree)
                       if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                       and node.func.attr == "add_argument" for argument in node.args
                       if isinstance(argument, ast.Constant) and isinstance(argument.value, str)}
            if not set(required_options).issubset(options):
                raise ValueError(f"{repository}/{relative} lacks registered-runtime CLI options")
            if repository == "emulebb-build":
                schema = next((ast.literal_eval(node.value) for node in tree.body
                               if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "SCHEMA"
                                                                       for target in node.targets)), None)
                if schema != "emulebb.rust-runtime-stage/1":
                    raise ValueError("Builder runtime-stage schema is unsupported")
            evidence[f"{repository}/{relative}"] = hashlib.sha256(content).hexdigest()
    except (KeyError, OSError, SyntaxError, ValueError, RuntimeError) as error:
        raise RuntimeError("Registered full validation requires Build #45 owned-runtime support in the selected "
                           f"Builder, Rust and Harness; integrate that prerequisite before running full validation: {error}") from error
    return evidence


def _pytest_command(tests: set[str], base_temp: Path) -> list[str]:
    """Keep pytest's destructive basetemp reset inside the current check's scratch."""
    return [sys.executable, "-B", "-m", "pytest", *sorted(tests), "-p", "no:cacheprovider",
            "--basetemp", str(base_temp)]


def _python_test_plan(repo: Path, tests: set[str], scratch: Path) -> list[tuple[Path, list[str]]]:
    """Check the selected schema before the suites that build isolated Rust profiles."""
    commands = []
    metadata = "tests/python/test_rust_metadata.py"
    profile_suites = {"tests/python", metadata, "tests/python/test_rust_client.py",
                      "tests/python/test_rust_shared_library_io.py"}
    if repo.name == "emulebb-build-tests" and tests & profile_suites and (repo / metadata).is_file():
        # Reuse the hosted upgrade check. A freshly created workstream may still
        # select the previous Stable schema until its companion Rust tree is aligned.
        node = f"{metadata}::test_upgrade_fixture_tracks_selected_rust_schema"
        commands.append((repo, [*_pytest_command({node}, scratch / "pytest-schema"), "-x"]))
    if tests:
        commands.append((repo, _pytest_command(tests, scratch / "pytest")))
    return commands


def _fast_push_plan(repo: Path, paths: set[str], tooling: Path, scratch: Path) -> list[tuple[Path, list[str]]]:
    """Run host-only static checks and direct Python owners; GitHub owns broad proof."""
    commands = []
    py = sys.executable
    if repo.name == "emulebb-rust":
        gate = "branch-ci" if any(path.startswith(".github/workflows/") for path in paths) else "branch-check"
        commands.append((repo, [py, "tools/rust_quality_gate.py", gate]))
    elif repo.name in {"emulebb-build", "emulebb-build-tests"}:
        commands.extend(_python_test_plan(repo, _direct_python_tests(repo, paths), scratch))
    elif repo.name == "emulebb-tooling":
        for path in sorted(paths):
            if not path.endswith(".py"):
                continue
            test = path if path.startswith("ci/tests/test_") else f"ci/tests/test_{Path(path).stem.replace('-', '_')}.py"
            if (repo / test).is_file():
                commands.append((repo, [py, "-m", "unittest", "discover", "-s", "ci/tests", "-p", Path(test).name]))
        if any(path.startswith("docs/") or path == "mkdocs.yml" for path in paths):
            commands.extend((repo, [py, script]) for script in (
                "scripts/docs-item-taxonomy-check.py", "scripts/docs-structure-check.py"))
    return commands


def check_plan(repo: Path, paths: set[str], stage: str, root: Path, output: Path,
               sources: dict[str, Path] | None = None, workstream: str | None = None,
               paths_file: Path | None = None) -> list[tuple[Path, list[str]]]:
    """Choose checks by repository and changed surface, without running them."""
    sources = sources or {}
    tooling = sources.get("emulebb-tooling", root / "repos" / "emulebb-tooling")
    builder = sources.get("emulebb-build", root / "repos" / "emulebb-build")
    py = sys.executable
    commands: list[tuple[Path, list[str]]] = []
    policy = repo / "manifests" / "privacy-guard" / "policy.v1.json"
    if not policy.is_file():
        policy = tooling / "manifests" / "privacy-guard" / "policy.v1.json"
    selected_paths = paths_file or output / "tmp" / "local-check" / f"{repo.name}-{stage}-paths.json"
    scratch = paths_file.parent if paths_file is not None else output / "tmp" / "local-check" / "plan"
    commands.append((repo, [py, str(tooling / "ci" / "guard-tracked-files.py"),
                            "--repo-root", str(repo), "--policy-path", str(policy),
                            "--paths-file", str(selected_paths)]))
    commands.append((repo, [py, str(tooling / "ci" / "check-basic-hygiene.py"),
                            "--repo-root", str(repo), "--repo-kind",
                            {"emulebb-build": "emulebb-build", "emulebb-tooling": "tooling"}.get(repo.name, "generic")]))
    # WHY: the Rust checkout owns the same lock selection as its branch checks.
    # Older baselines lack this entry point. Commit checks only inspect the index.
    locks = "tools/check_local_cargo_locks.py"
    if repo.name == "emulebb-rust" and stage != "commit" and ((repo / locks).is_file() or locks in paths):
        commands.append((repo, [py, "-B", locks, "--paths-file", str(selected_paths)]))
    if (repo.name == "emulebb-rust" and stage == "push" and (repo / "tools/check_rest_contract.py").is_file()
            and any(path.startswith(("crates/emulebb-rest/src/", "crates/emulebb-settings/src/"))
                    or path in {"tools/ci-toolchain.json", "tools/check_rest_contract.py",
                               "tools/check_release_preflight.py", ".github/workflows/ci-contracts.yml"}
                    for path in paths)):
        commands.append((builder, [py, "-B", "-m", "emule_workspace", "check-rust-rest-inputs",
                                   "--rust-sha", git(repo, "rev-parse", "HEAD"),
                                   *(["--workstream", workstream] if workstream else [])]))
    workflow_changed = any(p.startswith(".github/workflows/") for p in paths)
    preflight = tooling / "scripts" / "rust-delivery-preflight.py"
    if repo.name == "emulebb-rust" and (workflow_changed or stage == "full" or
                                       "tools/ci-toolchain.json" in paths) and preflight.is_file():
        commands.append((repo, [py, str(preflight), "--repo", str(repo), "--offline"]))
    if workflow_changed and repo.name != "emulebb-rust":
        commands.append((repo, ["go", "run", "github.com/rhysd/actionlint/cmd/actionlint@914e7df21a07ef503a81201c76d2b11c789d3fca"]))
    if stage in {"push", "dev"}:
        # WHY: ordinary upload must not acquire the heavy owner, compile product
        # code or overwrite a runtime. Full proof is an explicit locked stage.
        commands.extend(_fast_push_plan(repo, paths, tooling, scratch))
        if stage == "push":
            return commands
    if stage == "dev":
        code = {path for path in paths if not path.endswith(".md") and not path.startswith("docs/")}
        if repo.name == "emulebb-rust" and code:
            packages = set()
            for path in code:
                parts = Path(path).parts
                manifest = repo.joinpath(*parts[:2], "Cargo.toml")
                if len(parts) < 3 or parts[0] != "crates" or not manifest.is_file():
                    packages.clear()
                    break
                packages.add(tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["name"])
            kad_swarm_only = all(
                path == "crates/emulebb-core/tests/kad_swarm.rs"
                or path.startswith("crates/emulebb-core/tests/kad_swarm_support/") for path in code
            )
            commands.extend((builder, [py, "-B", "-m", "emule_workspace", "test", "rust-unit",
                                       *(["--package", package] if package else []),
                                       *(["--test-target", "kad_swarm"] if kad_swarm_only and package == "emulebb-core" else []),
                                       *(["--workstream", workstream] if workstream else [])])
                            for package in sorted(packages) or [None])
        return commands
    implementation = any(not (p.endswith(".md") or p.startswith("docs/")) for p in paths)
    if repo.name == "emulebb-rust":
        gate = "pre-push" if stage == "full" and implementation else "branch-ci" if workflow_changed else "branch-check"
        gate_command = [py, "tools/rust_quality_gate.py", gate]
        if workstream and stage == "full" and implementation:
            gate_command.append("--registered-stage")
            gate_command.extend(["--rest-harness-script", str(sources.get("emulebb-build-tests", root / "repos/emulebb-build-tests") / "scripts/rust-rest-openapi-ci.py"),
                                 "--rest-openapi-contract", str(tooling / "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml")])
        commands.append((repo, gate_command))
        if stage == "full" and implementation:
            commands.append((builder, [py, "-B", "-m", "emule_workspace",
                             "validate-emulebb-rust-linux", "--scope", linux_push_scope(paths, repo)]))
    if stage == "full" and repo.name == "emulebb-build" and implementation:
        tests = {"tests/test_local_checks.py", "tests/test_ci_workflows.py", "tests/test_locks.py"}
        for path in paths:
            if path.startswith("tests/") and path.endswith(".py") and (repo / path).is_file():
                tests.add(path)
            elif path.startswith("emule_workspace/") and path.endswith(".py"):
                if path == "emule_workspace/topology.py":
                    tests.update({"tests/test_layout.py", "tests/test_materialize.py", "tests/test_validation.py", "tests/test_setup_commands.py"})
                    continue
                test = f"tests/test_{Path(path).stem}.py"
                if (repo / test).is_file():
                    tests.add(test)
                else:
                    tests = {"tests"}
                    break
            elif path in {"pyproject.toml", "deps.json"}:
                tests = {"tests"}
                break
        commands.extend(_python_test_plan(repo, tests, scratch))
    if stage == "full" and repo.name == "emulebb-build-tests" and implementation:
        tests: set[str] = set()
        for path in paths:
            if path.startswith("tests/python/") and path.endswith(".py") and (repo / path).is_file():
                tests.add(path)
            elif path.endswith(".py") and path.startswith(("scripts/", "emule_test_harness/")):
                test = f"tests/python/test_{Path(path).stem.replace('-', '_')}.py"
                if (repo / test).is_file():
                    tests.add(test)
                else:
                    # Shared owners without a single test file can affect
                    # several suites. Pytest's normal live/native exclusions apply.
                    tests = {"tests/python"}
                    break
            elif path in {"pyproject.toml", "requirements.txt"} or path.startswith(".github/workflows/"):
                tests = {"tests/python"}
                break
        if tests != {"tests/python"}:
            tests.update(_declared_harness_python_tests(repo, paths))
        commands.extend(_python_test_plan(repo, tests, scratch))
    linux_owners = {
        "emulebb-build": ("emule_workspace/linux_containers.py", "emule_workspace/linux_validation.py",
                          "emule_workspace/release_assets/rust_linux/"),
        "emulebb-build-tests": ("scripts/smoke-rust-release-package.py",),
    }
    image_owners = {
        "emulebb-build": ("emule_workspace/rust_images.py", "emule_workspace/rust_image_vpn.py",
                          "emule_workspace/image_security.py",
                          "emule_workspace/release_assets/rust_images/"),
        "emulebb-build-tests": ("scripts/smoke-rust-container.py",),
    }
    full_linux = any(path.startswith(linux_owners.get(repo.name, ())) for path in paths)
    image_only = any(path.startswith(image_owners.get(repo.name, ())) for path in paths)
    if stage == "full" and (full_linux or image_only):
        commands.append((builder, [py, "-B", "-m", "emule_workspace",
                         "validate-emulebb-rust-linux", "--scope", "full" if full_linux else "image"]))
    android_tools_changed = repo.name == "emulebb-build" and any(path.startswith((
            "emule_workspace/android_inputs.py", "emule_workspace/android_install.py",
            "emule_workspace/android_probe.py", "emule_workspace/android_toolchain.py",
            "emule_workspace/android_validation.py", "emule_workspace/release_assets/android/")) for path in paths)
    if stage == "full" and (android_tools_changed or repo.name == "emulebb-rust" and implementation):
        commands.append((builder, [py, "-B", "-m", "emule_workspace", "validate-rust-android"]))
    emulator_tools_changed = repo.name == "emulebb-build" and any(path in {
        "emule_workspace/android_inputs.py", "emule_workspace/android_install.py", "emule_workspace/android_probe.py",
        "emule_workspace/android_toolchain.py", "emule_workspace/release_assets/android/Dockerfile",
        "emule_workspace/release_assets/android/Dockerfile.emulator", "emule_workspace/release_assets/android/toolchain.json",
        "emule_workspace/release_assets/android/emulator-inputs.json",
    } for path in paths)
    if stage == "full" and emulator_tools_changed:
        commands.append((builder, [py, "-B", "-m", "emule_workspace", "prepare-rust-android-emulator"]))
    if repo.name == "emulebb-tooling":
        if stage == "full":
            if implementation:
                commands.append((repo, [py, "-m", "unittest", "discover", "-s", "ci/tests"]))
            if any(p.startswith("docs/") or p in {
                "mkdocs.yml", "requirements-docs.txt", ".github/workflows/docs-site.yml",
                "helpers/public-presence.py", "manifests/public-presence.v1.json",
                "scripts/docs-item-taxonomy-check.py", "scripts/docs-structure-check.py",
                "scripts/github-roadmap-check.py", "scripts/docs-publish-check.py",
            } for p in paths):
                commands.append((repo, [py, "scripts/docs-publish-check.py"]))
    if stage == "full" and repo.name in {"emulebb-pages", "emulebb-org-profile"}:
        commands.append((builder, [py, "-B", "-m", "emule_workspace", "test", "public-presence",
                                   "--repo", repo.name]))
    if stage == "full" and _windows_host() and wsl_validation_requirements(commands) is True:
        # WHY: binfmt registration belongs to the current WSL kernel. Prepare
        # it explicitly inside the owned lifetime, before expensive host work.
        commands.insert(2, (builder, [py, "-B", "-m", "emule_workspace",
                                      "linux-containers", "--setup-arm64"]))
    if workstream:
        for _cwd, command in commands:
            if "emule_workspace" in command:
                command.extend(["--workstream", workstream])
    return commands


def _resolve_registration(root: Path, output: Path, repo: Path, workstream: str | None) -> dict | None:
    """Require registration for managed agent checkouts without changing roots."""
    if workstream or repo.is_relative_to(root / "workspaces" / "agents"):
        from .workstreams import resolve_workstream
        return resolve_workstream(root, output, repo=repo, workstream_id=workstream)
    return None


def _source_snapshot(sources: dict[str, Path], *, clean: bool) -> dict:
    """Capture actual revisions; require stable clean inputs for push/full evidence."""
    snapshot = {}
    for name, source in sources.items():
        revision = git(source, "rev-parse", "HEAD")
        dirty = git(source, "status", "--porcelain")
        if clean and dirty:
            raise RuntimeError(f"Source {name} requires a clean worktree for push validation")
        snapshot[name] = {"path": str(source), "revision": revision, "dirty": dirty}
        if dirty and not clean:
            from .rust_source_cache import _source_identity
            snapshot[name]["workingTree"] = _source_identity((source,))[0]
    return snapshot


def _workstream_sources(root: Path, output: Path, registration: dict | None,
                        repo_name: str | None = None) -> dict[str, Path]:
    """Resolve supporting sources from generated topology before applying selection."""
    from .layout import load_layout
    from .workstreams import CORE_REPOSITORY_FIELDS, OPTIONAL_REPOSITORY_FIELDS, REPOSITORY_FIELDS, apply_workstream_layout
    layout = load_layout(root, output_root=output)
    if registration:
        layout = apply_workstream_layout(layout, registration)
    # Optional public repositories consume their own content and authority,
    # never unrelated client sources or the other optional repository.
    names = ("emulebb-build", "emulebb-tooling", repo_name) if repo_name in OPTIONAL_REPOSITORY_FIELDS else CORE_REPOSITORY_FIELDS
    sources = {}
    for name in names:
        source = getattr(layout, REPOSITORY_FIELDS[name])
        if source is None:
            raise RuntimeError(f"Required validation repository is missing from topology: {name}")
        sources[name] = Path(source).resolve()
    return sources


def _has_rust_delivery_preflight(plan: list[tuple[Path, list[str]]]) -> bool:
    return any(len(command) > 1 and Path(command[1]).name == "rust-delivery-preflight.py"
               for _, command in plan)


def run_checks(*, repo: Path, stage: str, remote: str, updates: str | None, root: Path, output: Path,
               workstream: str | None = None, plan_only: bool = False, cargo_jobs: int | None = None,
               resume: Path | None = None) -> None:
    """Execute applicable checks; a missing tool or failed check blocks Git."""
    if stage not in {"commit", "push", "dev", "full"}:
        raise ValueError("Local check stage must be commit, push, dev or full")
    if stage == "full" and updates is not None:
        raise ValueError("Full validation selects the committed tree, not pre-push ref input")
    if resume is not None and (stage not in {"dev", "full"} or plan_only):
        raise ValueError("--resume requires a development or full execution")
    # WHY: a UTF-8 subprocess log can contain characters the Windows console
    # cannot encode. Preserve that log and report the original failing check.
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(errors="backslashreplace")
    repo = repo.resolve()
    if not any(repo.is_relative_to(root / boundary) for boundary in ("repos", "workspaces")):
        raise RuntimeError("Local checks require a repository inside repos or workspaces")
    if repo != Path(git(repo, "rev-parse", "--show-toplevel")).resolve():
        raise RuntimeError("--repo must identify the repository root")
    registration = _resolve_registration(root, output, repo, workstream)
    source_paths = {repo.name: repo}
    if registration or stage == "full" or repo.name in {"emulebb-pages", "emulebb-org-profile"}:
        source_paths = _workstream_sources(root, output, registration, repo.name)
        if source_paths.get(repo.name) != repo:
            raise RuntimeError("--repo is not the selected workstream checkout")
    checked_head = git(repo, "rev-parse", "HEAD") if stage != "commit" else None
    paths = changed_paths(repo, stage, remote, updates)
    if plan_only:
        commands = check_plan(repo, paths, stage, root, output, source_paths,
                              registration["id"] if registration else None)
        tools = (rust_validation_tools(repo, output, git_environment())
                 if paths and _has_rust_delivery_preflight(commands) else {})
        print(json.dumps({
            "stage": stage, "head": checked_head,
            "base": outgoing_ranges(repo, remote, updates)[0][0] if stage == "dev" else None,
            "sources": _source_snapshot(source_paths, clean=False), "paths": sorted(paths),
            "cargoJobs": cargo_jobs,
            "toolchainPins": {name: tool.report() for name, tool in tools.items()},
            "plan": [{"cwd": str(cwd), "command": command} for cwd, command in commands] if paths else [],
        }, indent=2))
        return
    if stage == "dev" and repo.name == "emulebb-rust" and not _windows_host():
        raise RuntimeError("The development plan requires native Windows")
    if not paths:
        if stage == "full":
            raise RuntimeError("Full validation requires tracked committed inputs")
        print("No outgoing file changes; no local checks needed.")
        return
    dirty = git(repo, "status", "--porcelain") if stage != "commit" else git(repo, "diff", "--name-only")
    if dirty and stage != "dev":
        raise RuntimeError("Local validation requires a clean worktree for push/full and no unstaged tracked edits for commit")
    if dirty and resume is not None:
        raise RuntimeError("Resume requires clean, immutable sources")
    check_whitespace(repo, stage, remote, updates)
    target = Path(os.environ.get("CARGO_TARGET_DIR", "")).resolve()
    if repo.name == "emulebb-rust" and target != output / "builds" / "rust" / "target":
        raise RuntimeError("CARGO_TARGET_DIR must equal EMULEBB_WORKSPACE_OUTPUT_ROOT/builds/rust/target")
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    scratch = _safe_path(output, output / "tmp" / "local-check" / run_id)
    reports = _safe_path(output, output / "reports" / "local-check" / repo.name / run_id)
    # Keep receipt-owned runs distinct from older checks inferred from a *-paths.json name.
    paths_file = scratch / "selected.json"
    plan = check_plan(repo, paths, stage, root, output, source_paths,
                      registration["id"] if registration else None, paths_file)
    owns_wsl = stage == "full" and _windows_host() and wsl_validation_requirements(plan) is not None
    if owns_wsl:
        # The imported lifecycle code is a selected validation input too.
        source_paths.setdefault("emulebb-build-tests", root / "repos/emulebb-build-tests")
    snapshot = _source_snapshot(source_paths, clean=stage not in {"commit", "dev"})
    if stage in {"push", "full"} and len(snapshot) > 1:
        # A successful check of one repository cannot release the remaining
        # participants of an in-progress cross-repository validation.
        selected = ", ".join(f"{name}@{row['revision'][:10]}" for name, row in sorted(snapshot.items()))
        print(f"Keep these checkouts unchanged until {repo.name} {stage} validation finishes: {selected}", flush=True)
    if resume is not None and any(source["dirty"] for source in snapshot.values()):
        raise RuntimeError("Resume requires clean, immutable companion sources")
    identity_environment = git_environment()
    tools = (rust_validation_tools(repo, output, identity_environment)
             if _has_rust_delivery_preflight(plan) else {})
    if tools:
        bind_rust_validation_tools(tools, identity_environment)
    toolchain_pins = {name: tool.report() for name, tool in tools.items()}
    child_env = identity_environment.copy()
    if cargo_jobs is not None:
        child_env["CARGO_BUILD_JOBS"] = str(cargo_jobs)
    elif stage in {"dev", "full"} and repo.name == "emulebb-rust":
        from .build_capacity import limit_native_jobs
        limit_native_jobs(child_env)
    child_env.update(TEMP=str(scratch), TMP=str(scratch), TMPDIR=str(scratch),
                     PYTHONDONTWRITEBYTECODE="1",
                     PYTHONPYCACHEPREFIX=str(output / "cache" / "pycache"),
                     GOPATH=str(output / "cache" / "go"), GOCACHE=str(output / "cache" / "go-build"))
    results = []
    identity_environment.pop(WORKSPACE_LOCK_TOKEN_ENV, None)
    identity = {
        "stage": stage, "head": checked_head, "sources": snapshot, "paths": sorted(paths),
        "platform": platform.platform(), "python": sys.version,
        "environmentSha256": hashlib.sha256(json.dumps(identity_environment, sort_keys=True).encode()).hexdigest(),
        "toolchain": local_toolchain(repo, identity_environment) if stage in {"dev", "full"} else {},
        "toolchainPins": toolchain_pins,
        "cargoJobs": child_env.get("CARGO_BUILD_JOBS"),
        "plan": [[str(cwd), [arg.replace(str(scratch), "<scratch>") for arg in command]] for cwd, command in plan],
    }
    reused = []
    if resume is not None:
        resume = resume.resolve()
        if resume.parent != reports.parent:
            raise RuntimeError("Resume receipt must belong to this repository's local validation reports")
        if json.loads((resume / "identity.json").read_text(encoding="utf-8")) != identity:
            raise RuntimeError("Resume receipt inputs differ from the current validation")
        for row in json.loads((resume / "results.json").read_text(encoding="utf-8"))[:len(plan)]:
            if row["returncode"] != 0:
                break
            reused.append(row)
    from .artifact_receipts import local_check_run
    with local_check_run(output, repo=repo.name, stage=stage, run_id=run_id,
                         workstream=registration["id"] if registration else None):
        (reports / "identity.json").write_text(json.dumps(identity, indent=2) + "\n", encoding="utf-8")
        (reports / "sources.json").write_text(json.dumps({"stage": stage, "head": checked_head,
                                                          "workstream": registration["id"] if registration else None,
                                                          "sources": snapshot,
                                                          "toolchainPins": toolchain_pins,
                                                          "plan": [{"cwd": str(cwd), "command": command} for cwd, command in plan]},
                                                         indent=2) + "\n", encoding="utf-8")
        if stage == "full" and registration and any(
                "tools/rust_quality_gate.py" in command and "--registered-stage" in command for _, command in plan):
            capabilities = require_runtime_stage_capabilities(source_paths)
            (reports / "runtime-capabilities.json").write_text(json.dumps(capabilities, indent=2) + "\n", encoding="utf-8")
        from .linux_containers import WslValidationSession
        lifetime = WslValidationSession(source_paths["emulebb-build-tests"], reports) if owns_wsl else nullcontext()
        with lifetime as wsl:
            paths_file.write_text(json.dumps(sorted(paths)), encoding="utf-8")
            if repo.name == "emulebb-rust" and stage == "full" and any(
                    not (path.endswith(".md") or path.startswith("docs/")) for path in paths):
                # WHY: the delegated Rust gate invokes Cargo directly. Fence its selected
                # checkout before the first Cargo freshness decision, under this owner.
                from .layout import load_layout
                from .workstreams import apply_workstream_layout
                from .rust_source_cache import ensure_rust_source_cache
                cargo_layout = load_layout(root, output_root=output)
                if registration:
                    cargo_layout = apply_workstream_layout(cargo_layout, registration)
                ensure_rust_source_cache(cargo_layout, prefetch=True)
            for index, (cwd, command) in enumerate(plan):
                if index < len(reused):
                    results.append({**reused[index], "reusedFrom": str(resume)})
                    (reports / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
                    print(f"Reused local {stage} check {index}", flush=True)
                    continue
                if wsl is not None:
                    wsl.check(f"before-check-{index}")
                print(f"Local {stage}: {' '.join(command)}", flush=True)
                log_path = reports / f"{index:02d}.log"
                started = perf_counter()
                result = None
                error = None
                try:
                    with log_path.open("w", encoding="utf-8") as log:
                        result = subprocess.run(command, cwd=cwd, env=child_env, stdout=log, stderr=subprocess.STDOUT)
                except OSError as exc:
                    error = str(exc)
                    raise RuntimeError(f"Cannot start required local check {command[0]}: {exc}") from exc
                finally:
                    results.append({"command": command, "returncode": result.returncode if result else None,
                                    "log": str(log_path), "elapsed_seconds": round(perf_counter() - started, 3),
                                    "error": error})
                    (reports / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
                print(f"Local check finished in {results[-1]['elapsed_seconds']:.3f}s", flush=True)
                if result.returncode:
                    print("\n".join(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-25:]))
                    raise RuntimeError(f"Local check failed ({result.returncode}); evidence: {log_path}")
                if wsl is not None:
                    wsl.check(f"after-check-{index}")
            if stage != "commit":
                # WHY: a clean commit made during validation changes the checked source
                # without leaving a dirty tree. Its gates must run before it can push.
                if git(repo, "rev-parse", "HEAD") != checked_head:
                    raise RuntimeError("HEAD changed during validation; validate the intended commit before pushing")
                if stage != "dev" and git(repo, "status", "--porcelain"):
                    raise RuntimeError("Validation changed the worktree; review changes before pushing")
                observed = _source_snapshot(source_paths, clean=stage != "dev")
                if observed != snapshot:
                    changed = sorted(name for name in snapshot.keys() | observed.keys()
                                     if snapshot.get(name) != observed.get(name))
                    raise RuntimeError("Participating sources changed during validation: "
                                       + ", ".join(changed) + ". Recheck the intended revisions before pushing.")
            if wsl is not None:
                wsl.check("plan-complete")
    print(f"Local checks passed; evidence: {reports}")
    print("Other OS builds, hosted CodeQL, permissions and publication still require GitHub.")
