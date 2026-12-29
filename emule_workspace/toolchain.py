"""Toolchain discovery for eMule workspace builds."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .process import find_tool, run_captured


@dataclass(frozen=True)
class RustValidationTool:
    """One reviewed tool pin and the executable that satisfies it."""

    expected: str
    path: Path | None
    detected: str | None
    origin: str | None

    @property
    def ready(self) -> bool:
        return self.path is not None and self.detected == self.expected

    def report(self) -> dict[str, object]:
        return {"expected": self.expected, "detected": self.detected, "path": str(self.path) if self.path else None,
                "origin": self.origin, "ready": self.ready}


def _probe_tool(path: Path, arguments: tuple[str, ...], repo: Path, environment: dict[str, str]) -> str:
    try:
        return subprocess.check_output(
            [str(path), *arguments], cwd=repo, env=environment, text=True, errors="replace",
            stderr=subprocess.DEVNULL, timeout=10,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _go_validation_tool(repo: Path, expected: str, environment: dict[str, str]) -> RustValidationTool:
    command = "go.exe" if os.name == "nt" else "go"
    found = shutil.which(command, path=environment.get("PATH", ""))
    if not found:
        return RustValidationTool(expected, None, None, None)
    path = Path(found).absolute()
    local = {**environment, "GOTOOLCHAIN": "local", "GOPROXY": "off"}

    def version(executable: Path) -> str | None:
        match = re.match(r"go version go(\S+)", _probe_tool(executable, ("version",), repo, local))
        return match[1] if match else None

    detected = version(path)
    if detected == expected:
        return RustValidationTool(expected, path, detected, "path")
    # WHY: the launcher may already have this toolchain in its offline cache.
    # Select the cached binary itself before hooks switch to their own GOPATH.
    cached = Path(_probe_tool(path, ("env", "GOROOT"), repo,
                              {**local, "GOTOOLCHAIN": f"go{expected}"}))
    if cached.is_absolute():
        executable = cached / "bin" / command
        if executable.is_file() and version(executable) == expected:
            return RustValidationTool(expected, executable, expected, "cached-go-toolchain")
    return RustValidationTool(expected, path, detected, "path")


def _versioned_tool(repo: Path, output: Path, name: str, expected: str,
                    environment: dict[str, str]) -> RustValidationTool:
    """Prefer the reviewed version directory, then an exact PATH match."""
    tool = name.replace("_", "-")
    command = tool + (".cmd" if name == "npm" else ".exe") if os.name == "nt" else tool
    managed = output / "tools" / tool / expected
    candidate = managed / command if os.name == "nt" else managed / "bin" / command
    if name == "npm":
        environment = {**environment, "NPM_CONFIG_OFFLINE": "true", "NPM_CONFIG_UPDATE_NOTIFIER": "false"}
    prefix = {"node": "v", "cargo_deny": "cargo-deny ", "npm": ""}[name]
    if candidate.is_file():
        if candidate.resolve() != candidate:
            raise RuntimeError(f"Redirected validation tool: {candidate}")
        path, origin = candidate, f"managed-{tool}"
    else:
        found = shutil.which(command, path=environment.get("PATH", ""))
        if not found:
            return RustValidationTool(expected, None, None, None)
        path, origin = Path(found).absolute(), "path"
    detected = _probe_tool(path, ("--version",), repo, environment).removeprefix(prefix)
    return RustValidationTool(expected, path, detected or None, origin)


def rust_validation_tools(
    repo: Path, output: Path, environment: dict[str, str],
    *, names: tuple[Literal["go", "node", "npm", "cargo_deny"], ...] = ("go", "node", "npm", "cargo_deny"),
) -> dict[str, RustValidationTool]:
    """Resolve selected validation pins without installing tools or changing the operator environment."""
    manifest = json.loads((repo / "tools" / "ci-toolchain.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise RuntimeError("tools/ci-toolchain.json must contain version pins")
    tools = {}
    child = environment.copy()
    for name in names:
        if not isinstance(manifest.get(name), str) or not re.fullmatch(r"\d+\.\d+\.\d+", manifest[name]):
            raise RuntimeError(f"Invalid {name} version in tools/ci-toolchain.json")
        tool = (_go_validation_tool(repo, manifest[name], child) if name == "go"
                else _versioned_tool(repo, output, name, manifest[name], child))
        tools[name] = tool
        if name == "node" and tool.ready:
            bind_rust_validation_tools({"node": tool}, child)
    return tools


def bind_rust_validation_tools(tools: dict[str, RustValidationTool], environment: dict[str, str]) -> None:
    """Bind a copied child environment to the validated executables."""
    problems = [f"{name} {tool.expected} required, found {tool.detected or 'unavailable'}"
                + (f" at {tool.path}" if tool.path else "")
                for name, tool in tools.items() if not tool.ready]
    if problems:
        raise RuntimeError("Rust validation tool pins are unavailable. " + "; ".join(problems)
                           + ". Select the pinned installations and retry.")
    directories = dict.fromkeys(str(tool.path.parent) for tool in tools.values() if tool.path)
    environment["PATH"] = os.pathsep.join((*directories, environment.get("PATH", "")))
    if "go" in tools:
        environment["GOTOOLCHAIN"] = "local"


@dataclass(frozen=True)
class VisualStudioInfo:
    """Resolved Visual Studio installation paths used by build orchestration."""

    root: Path
    msbuild: Path


def get_visual_studio_info() -> VisualStudioInfo | None:
    """Resolves Visual Studio 2022 with MSBuild."""

    install_path = _vswhere_install_path()
    if install_path is None:
        for base in _program_files_roots():
            root_2022 = base / "Microsoft Visual Studio" / "2022"
            if root_2022.is_dir():
                editions = sorted([path for path in root_2022.iterdir() if path.is_dir()])
                if editions:
                    install_path = editions[0]
                    break
    if install_path is None:
        return None
    msbuild = install_path / "MSBuild" / "Current" / "Bin" / "MSBuild.exe"
    return VisualStudioInfo(root=install_path.resolve(), msbuild=msbuild.resolve())


def get_msbuild_path() -> Path:
    """Returns the MSBuild executable path or raises an actionable error."""

    info = get_visual_studio_info()
    if info is None or not info.msbuild.is_file():
        raise RuntimeError("Visual Studio 2022 with MSBuild is required.")
    return info.msbuild


def get_cmake_path() -> Path:
    """Returns the CMake executable path."""

    path_cmake = find_tool(("cmake.exe", "cmake"))
    if path_cmake is not None:
        return path_cmake
    info = get_visual_studio_info()
    if info is not None:
        candidate = info.root / "Common7" / "IDE" / "CommonExtensions" / "Microsoft" / "CMake" / "CMake" / "bin" / "cmake.exe"
        if candidate.is_file():
            return candidate.resolve()
    raise RuntimeError("cmake.exe not found.")


def get_perl_path() -> Path:
    """Returns the Perl executable path used by the mbedTLS project."""

    path_perl = find_tool(("perl.exe", "perl"))
    if path_perl is not None:
        return path_perl
    for candidate in (
        Path("C:/Program Files/Git/usr/bin/perl.exe"),
        Path("C:/Program Files (x86)/Git/usr/bin/perl.exe"),
    ):
        if candidate.is_file():
            return candidate.resolve()
    raise RuntimeError("perl.exe not found.")


def get_dumpbin_path() -> Path:
    """Returns dumpbin.exe from PATH or the active Visual Studio toolchain."""

    path_dumpbin = find_tool(("dumpbin.exe", "dumpbin"))
    if path_dumpbin is not None:
        return path_dumpbin
    info = get_visual_studio_info()
    if info is None:
        raise RuntimeError("Visual Studio 2022 with dumpbin.exe is required.")
    msvc_root = info.root / "VC" / "Tools" / "MSVC"
    if not msvc_root.is_dir():
        raise RuntimeError(f"MSVC tools root not found: {msvc_root}")
    for toolset in sorted(msvc_root.iterdir(), reverse=True):
        # WHY: search both x64-hosted and native ARM64-hosted tool directories so
        # dumpbin (used for CFG verification) resolves on a native ARM64 build host
        # (e.g. the windows-11-arm CI runner), not only on x64 hosts. PATH lookup
        # above still takes priority.
        for relative in (
            Path("bin/Hostx64/x64/dumpbin.exe"),
            Path("bin/HostX64/x64/dumpbin.exe"),
            Path("bin/Hostx64/arm64/dumpbin.exe"),
            Path("bin/HostX64/arm64/dumpbin.exe"),
            Path("bin/HostARM64/arm64/dumpbin.exe"),
            Path("bin/Hostarm64/arm64/dumpbin.exe"),
            Path("bin/HostARM64/x64/dumpbin.exe"),
            Path("bin/Hostarm64/x64/dumpbin.exe"),
        ):
            candidate = toolset / relative
            if candidate.is_file():
                return candidate.resolve()
    raise RuntimeError("dumpbin.exe was not found in the active Visual Studio toolchain.")


def _vswhere_install_path() -> Path | None:
    vswhere = find_tool(("vswhere.exe", "vswhere"))
    if vswhere is None:
        for base in _program_files_roots():
            candidate = base / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
            if candidate.is_file():
                vswhere = candidate.resolve()
                break
    if vswhere is None:
        return None
    output = run_captured(
        [
            vswhere,
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.Component.MSBuild",
            "-property",
            "installationPath",
        ],
        label="vswhere",
        cwd=vswhere.parent,
    ).strip()
    if not output:
        return None
    return Path(output.splitlines()[0]).resolve()


def _program_files_roots() -> tuple[Path, ...]:
    roots = []
    for name in ("ProgramFiles", "ProgramFiles(x86)"):
        value = os.environ.get(name)
        if value:
            roots.append(Path(value))
    return tuple(roots)
