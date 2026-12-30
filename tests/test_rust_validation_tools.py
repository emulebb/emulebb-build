"""Exercise offline pin resolution and child-only tool selection."""

import json
import os

import pytest

from emule_workspace import toolchain


def test_cached_go_and_managed_npm_supply_the_pins_without_changing_parent(tmp_path, monkeypatch):
    repo = tmp_path / "rust"
    (repo / "tools").mkdir(parents=True)
    (repo / "tools/ci-toolchain.json").write_text(json.dumps({"go": "1.27.3", "npm": "11.20.0"}))
    output = tmp_path / "output"
    go_command = "go.exe" if os.name == "nt" else "go"
    npm_command = "npm.cmd" if os.name == "nt" else "npm"
    inherited_go = tmp_path / "path" / go_command
    inherited_npm = tmp_path / "path" / npm_command
    go_root = tmp_path / "cached"
    pinned_go = go_root / "bin" / go_command
    pinned_npm = output / "tools/npm/11.20.0"
    if os.name != "nt":
        pinned_npm /= "bin"
    pinned_npm /= npm_command
    for candidate in (pinned_go, pinned_npm):
        candidate.parent.mkdir(parents=True)
        candidate.touch()
    search = {go_command: str(inherited_go), npm_command: str(inherited_npm)}
    monkeypatch.setattr(toolchain.shutil, "which", lambda name, **kwargs: search.get(name))

    def probe(path, args, cwd, environment):
        assert cwd == repo
        if path == inherited_go:
            assert environment["GOPROXY"] == "off"
            if args == ("env", "GOROOT"):
                assert environment["GOTOOLCHAIN"] == "go1.27.3"
                return str(go_root)
            return "go version go1.27.4 windows/amd64"
        if path == pinned_go:
            assert environment["GOTOOLCHAIN"] == "local"
            return "go version go1.27.3 windows/amd64"
        if path == inherited_npm:
            return "12.2.3"
        assert path == pinned_npm and environment["NPM_CONFIG_OFFLINE"] == "true"
        return "11.20.0"

    monkeypatch.setattr(toolchain, "_probe_tool", probe)
    original = {"PATH": str(tmp_path / "path"), "EMULEBB_WORKSPACE_ROOT": str(tmp_path), "GOTOOLCHAIN": "auto"}
    prepared = original.copy()
    found = toolchain.rust_validation_tools(repo, output, prepared, names=("go", "npm"))
    assert found["go"].report() == {"expected": "1.27.3", "detected": "1.27.3", "path": str(pinned_go),
                                    "origin": "cached-go-toolchain", "ready": True}
    assert found["npm"].origin == "managed-npm"
    assert prepared == original
    toolchain.bind_rust_validation_tools(found, prepared)
    assert prepared["PATH"].split(os.pathsep) == [str(pinned_go.parent), str(pinned_npm.parent), original["PATH"]]
    assert prepared["EMULEBB_WORKSPACE_ROOT"] == original["EMULEBB_WORKSPACE_ROOT"]
    assert original["GOTOOLCHAIN"] == "auto" and prepared["GOTOOLCHAIN"] == "local"


def test_versioned_tools_select_private_node_before_probing_npm(tmp_path, monkeypatch):
    repo, output = tmp_path / "rust", tmp_path / "out"
    (repo / "tools").mkdir(parents=True)
    pins = {"node": "26.15.0", "npm": "12.2.3", "cargo_deny": "0.22.3"}
    (repo / "tools/ci-toolchain.json").write_text(json.dumps(pins))
    private = {}
    for key, version in pins.items():
        name = key.replace("_", "-")
        folder = output / "tools" / name / version
        if os.name != "nt":
            folder /= "bin"
        folder.mkdir(parents=True)
        private[key] = folder / (name + (".cmd" if key == "npm" else ".exe") if os.name == "nt" else name)
        private[key].touch()

    def probe(path, args, cwd, environment):
        if path == private["npm"]:
            assert environment["PATH"].split(os.pathsep)[0] == str(private["node"].parent)
        return {private["node"]: "v26.15.0", private["npm"]: "12.2.3", private["cargo_deny"]: "cargo-deny 0.22.3"}[path]

    monkeypatch.setattr(toolchain, "_probe_tool", probe)
    inherited = {"PATH": "original"}
    resolved = toolchain.rust_validation_tools(repo, output, inherited, names=tuple(pins))
    assert all(tool.ready for tool in resolved.values())
    assert inherited == {"PATH": "original"}


def test_unavailable_pins_do_not_mutate_the_child(tmp_path):
    environment = {"PATH": str(tmp_path)}
    tools = {"go": toolchain.RustValidationTool("1.27.3", None, None, None)}
    with pytest.raises(RuntimeError, match=r"go 1\.27\.3 required, found unavailable"):
        toolchain.bind_rust_validation_tools(tools, environment)
    assert environment == {"PATH": str(tmp_path)}
