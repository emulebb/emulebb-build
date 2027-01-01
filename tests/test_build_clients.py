from __future__ import annotations

import hashlib
import json
import subprocess
import tarfile
from dataclasses import replace
from pathlib import Path

import pytest

from emule_workspace import build
from emule_workspace.config import BuildClientsOptions, WorkspaceOptions
from emule_workspace.layout import TestTargets as LayoutTestTargets, WorkspaceLayout


def write_webui_sources(repo_root: Path) -> Path:
    webui = repo_root / "webui"
    webui.mkdir(parents=True)
    (webui / "package.json").write_text("{}", encoding="utf-8")
    fixture = repo_root / "crates/emulebb-settings/tests/fixtures/default-settings.json"
    fixture.parent.mkdir(parents=True)
    fixture.write_text('{"version": 1}', encoding="utf-8")
    return fixture


def test_resolve_msys2_root_honors_explicit_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "msys64"
    bash = root / "usr" / "bin" / "bash.exe"
    bash.parent.mkdir(parents=True)
    bash.write_bytes(b"")
    monkeypatch.setenv("EMULEBB_MSYS2_ROOT", str(root))

    assert build.resolve_msys2_root() == root.resolve()


def test_msys2_clang64_environment_prefers_clang_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", "C:\\Windows\\System32")

    env = build.msys2_clang64_environment(tmp_path / "msys64")

    assert env["MSYSTEM"] == "CLANG64"
    assert env["WINDOWS_MSYSTEM"] == "CLANG64"
    assert env["PATH"].startswith(str(tmp_path / "msys64" / "clang64" / "bin"))


def test_msys2_clang64_environment_forwards_workspace_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", "C:\\Windows\\System32")
    layout = make_layout(tmp_path, monkeypatch)

    env = build.msys2_clang64_environment(tmp_path / "msys64", layout)

    assert env["EMULEBB_WORKSPACE_ROOT"] == str(layout.emule_workspace_root)
    assert env["EMULEBB_WORKSPACE_OUTPUT_ROOT"] == str(layout.output_root)
    assert env["CARGO_TARGET_DIR"] == str(layout.output_rust_target_root)


def test_build_amule_msys2_command_enters_repo_and_runs_windows_recipe(tmp_path: Path) -> None:
    repo = tmp_path / "repos" / "amule"

    command = build.build_amule_msys2_command(repo)

    assert "pacman -Q" in command
    assert "mingw-w64-clang-x86_64-wxwidgets3.3-msw" in command
    assert "./packaging/windows/build.sh" in command
    assert "-DENABLE_ALL_EXPERIMENTAL=ON" in command
    assert "-DBUILD_FILEVIEW=ON" in command
    assert build.windows_path_to_msys(repo) in command


@pytest.mark.parametrize(("version", "revision"), [
    ("4.3", "e9b88125dc21393b3fd8d68e98083bdfb89778a8"),
    ("4.4", "8a37c0476b0399002f45c371bfafaea1c3176838"),
    ("4.40", None),
])
def test_amule_notices_only_supplement_known_packages_in_the_build_tree(tmp_path, monkeypatch, version, revision):
    layout = make_layout(tmp_path)
    msys = tmp_path / "msys"
    wx = msys / "clang64/share/licenses/wxWidgets3.3"
    wx.mkdir(parents=True)
    (wx / "licence.txt").write_text("installed")
    licenses = build.amule_build_source_root(layout) / "packaging/licenses"
    licenses.mkdir(parents=True)
    database = msys / "var/lib/pacman/local"
    calls = []

    def notice(url, cached, digest):
        assert cached.is_relative_to(layout.output_cache_root)
        calls.append((url, digest))
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_text("verified")

    monkeypatch.setattr(build, "download_verified", notice)
    for package in ("libx264-0.165.r3222.b35605a", f"x265-{version}"):
        entry = database / f"mingw-w64-clang-x86_64-{package}-1"
        entry.mkdir(parents=True)
        (entry / "desc").touch()
    (licenses / "libx264").mkdir()
    (licenses / "libx264/COPYING").write_text("upstream")
    build.prepare_amule_license_fallbacks(layout, msys)
    if revision:
        assert calls == [(
            f"https://raw.githubusercontent.com/Multicorewareinc/x265/{revision}/COPYING",
            "d8afb1bcc7a2cfc603683b168d6987ef0a48e59e0da3693bf55c5d33b67e2b49",
        )]
        assert (licenses / "x265/COPYING").read_text() == "verified"
    else:
        assert not calls
        assert not (licenses / "x265").exists()
    assert (licenses / "wxwidgets3.3-msw-libs/licence.txt").read_text() == "installed"
    assert (licenses / "libx264/COPYING").read_text() == "upstream"
    assert not (layout.amule_repo_root / "packaging/licenses").exists()


def test_verify_amule_experimental_build_requires_effective_compile_definitions(tmp_path: Path) -> None:
    build_root = tmp_path / "build-windows-x64"
    build_root.mkdir()
    (tmp_path / "cmake").mkdir()
    (tmp_path / "cmake/options.cmake").write_text(
        "set (AMULE_EXPERIMENTAL_OPTIONS\n ENABLE_KAD_NODE_PROTECTION\n)\n", encoding="utf-8",
    )
    (build_root / "CMakeCache.txt").write_text(
        "\n".join(f"{flag}:BOOL=ON" for flag in (
            "ENABLE_ALL_EXPERIMENTAL", "BUILD_FILEVIEW", "ENABLE_UTP", "ENABLE_QUIC",
            "ENABLE_NAT_TRAVERSAL", "ENABLE_IPV6",
        )), encoding="utf-8",
    )
    commands = build_root / "compile_commands.json"
    commands.write_text('[{"command":"clang++ -c test.cpp"}]\n', encoding="utf-8")
    with pytest.raises(RuntimeError, match="ENABLE_KAD_NODE_PROTECTION is missing"):
        build.verify_amule_experimental_build(tmp_path)
    commands.write_text('[{"command":"clang++ -DENABLE_KAD_NODE_PROTECTION -c test.cpp"}]\n', encoding="utf-8")
    assert build.verify_amule_experimental_build(tmp_path)["ENABLE_KAD_NODE_PROTECTION"] == "ON"

    options = tmp_path / "cmake/options.cmake"
    empty = "set (AMULE_EXPERIMENTAL_OPTIONS)\n"
    options.write_text(empty, encoding="utf-8")
    verified = build.verify_amule_experimental_build(tmp_path)
    assert verified["ENABLE_ALL_EXPERIMENTAL"] == "ON"
    assert "ENABLE_KAD_NODE_PROTECTION" not in verified
    for invalid in ("", empty * 2, "set (AMULE_EXPERIMENTAL_OPTIONS_OTHER)"):
        options.write_text(invalid, encoding="utf-8")
        with pytest.raises(RuntimeError, match="Cannot identify"):
            build.verify_amule_experimental_build(tmp_path)


@pytest.mark.parametrize("matches", [True, False])
def test_fetch_current_amule_revision_tracks_the_advertised_default_branch(
    monkeypatch: pytest.MonkeyPatch, matches: bool,
) -> None:
    revision = "a" * 40
    calls = {
        ("remote", "get-url", "origin"): build.AMULE_UPSTREAM_URL,
        ("ls-remote", "--symref", "origin", "HEAD"): f"ref: refs/heads/main\tHEAD\n{revision}\tHEAD",
        ("fetch", "--no-tags", "origin", f"+{revision}:refs/remotes/origin/main"): "",
        ("rev-parse", "--verify", "refs/remotes/origin/main^{commit}"): revision if matches else "b" * 40,
    }
    if matches:
        calls[("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")] = ""
    monkeypatch.setattr(build, "git_output", lambda _repo, *args: calls.pop(args))

    if matches:
        assert build.fetch_current_amule_revision(Path("amule")) == revision
    else:
        with pytest.raises(RuntimeError, match="differs from the advertised upstream commit"):
            build.fetch_current_amule_revision(Path("amule"))
    assert not calls


def test_linux_amule_archive_keeps_pinned_script_bytes_under_windows_git(tmp_path):
    repo = tmp_path / "upstream"
    repo.mkdir()
    git = build.git_output
    git(repo, "init")
    git(repo, "config", "core.autocrlf", "true")
    git(repo, "config", "core.eol", "crlf")
    script = repo / "collect-licenses.sh"
    data = b"#!/bin/sh\necho notice\n"
    script.write_bytes(data.replace(b"\n", b"\r\n"))
    git(repo, "add", "--chmod=+x", script.name)
    git(repo, "-c", "user.email=fixture@example.org", "-c", "user.name=Fixture",
        "-c", "commit.gpgsign=false", "commit", "-m", "fixture")
    revision = git(repo, "rev-parse", "HEAD").strip()
    script.write_bytes(b"not from the selected commit")
    target = tmp_path / "source.tar"
    build._archive_amule_linux(repo, revision, target)
    with tarfile.open(target, "r:") as files:
        assert files.getmember(script.name).mode & 0o111
        assert files.extractfile(script.name).read() == data
    assert git(repo, "config", "core.autocrlf").strip() == "true"
    assert script.read_bytes() == b"not from the selected commit"


def test_linux_amule_pins_follow_static_build_not_the_legacy_library():
    wrapper = '\nbuild_static() {\n --build-arg "ALPINE_STATIC_BASE=${ALPINE_STATIC_BASE}"\n' \
              ' --build-arg "NGTCP2_TARBALL_URL=${NGTCP2_LATEST_TARBALL_URL}"\n' \
              ' --build-arg "NGTCP2_SHA256=${NGTCP2_LATEST_SHA256}"\n}'
    versions = ("ALPINE_STATIC_BASE=3.25\nNGTCP2_VERSION=1.9.1\nNGTCP2_LATEST_VERSION=1.27.0\n"
                "NGTCP2_LATEST_TARBALL_URL=https://example.invalid/v${NGTCP2_LATEST_VERSION}/src\n"
                "NGTCP2_LATEST_SHA256=" + "c" * 64)
    recipe = "ARG ALPINE_STATIC_BASE\nARG NGTCP2_TARBALL_URL\nARG NGTCP2_SHA256\n"
    assert build._amule_static_inputs(versions, wrapper, recipe) == {
        "ALPINE_STATIC_BASE": "3.25", "NGTCP2_TARBALL_URL": "https://example.invalid/v1.27.0/src",
        "NGTCP2_SHA256": "c" * 64,
    }
    for bad in (versions[:-1], versions.replace("https://", "http://"), versions.replace("LATEST_VERSION=", "ABSENT=")):
        with pytest.raises(RuntimeError, match="static"):
            build._amule_static_inputs(bad, wrapper, recipe)
    with pytest.raises(RuntimeError, match="pins"):
        build._amule_static_inputs(versions, wrapper, recipe + "ARG ANOTHER_PIN\n")


@pytest.mark.parametrize(("only", "off"), [("utp", "QUIC"), ("quic", "UTP")])
def test_linux_transport_build_only_disables_the_other_supported_option(tmp_path, only, off):
    dockerfile = tmp_path / "Dockerfile"
    upstream = "FROM alpine\nRUN cmake \\\n" + "".join(
        f"    -DENABLE_{name}=ON \\\n" for name in ("UTP", "QUIC", "NAT_TRAVERSAL")
    ) + "    -DCMAKE_BUILD_TYPE=Release\n"
    archive = tmp_path / "official.tar"

    def pack(content):
        dockerfile.write_bytes(content.encode())
        with tarfile.open(archive, "w:") as files:
            files.add(dockerfile, arcname="packaging/linux/static/Dockerfile")
            files.add(dockerfile, arcname="src/test.cpp")

    pack(upstream)
    name = build._amule_transport_recipe(archive, only)
    with tarfile.open(archive, "r:") as files:
        assert files.extractfile("packaging/linux/static/Dockerfile").read() == upstream.encode()
        assert files.extractfile("src/test.cpp").read() == upstream.encode()
        assert files.extractfile(name).read() == upstream.replace(f"{off}=ON", f"{off}=OFF").encode()
    with pytest.raises(RuntimeError, match="input"):
        build._amule_transport_recipe(archive, only)
    with pytest.raises(ValueError, match="transport"):
        build._amule_transport_recipe(archive, "../")
    for changed in (upstream.replace("UTP=ON", "UTP=OFF"), upstream + "-DENABLE_QUIC=ON",
                    upstream.replace("NAT_TRAVERSAL=ON", "NAT_TRAVERSAL=NO")):
        pack(changed)
        with pytest.raises(RuntimeError, match="transport options"):
            build._amule_transport_recipe(archive, only)


def test_linux_amule_stage_requires_three_current_elfs(tmp_path):
    layout = make_layout(tmp_path)
    revision = "1" * 40
    export = tmp_path / "export"
    export.mkdir()
    tools = ("amuled", "amulecmd", "amule-media-probe")
    for name in tools:
        (export / name).write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + name.encode())
    build._stage_amule_linux(layout, revision, export)
    assert build.amule_stage_matches(layout, revision, linux=True)
    assert not build.amule_stage_matches(layout, revision)
    assert not build.amule_stage_matches(layout, "0" * 40, linux=True)
    stage = layout.output_tools_root / "amule-linux/bin"
    for name in tools:
        assert (stage / name).read_bytes() == (export / name).read_bytes()
        (stage / name).write_bytes(b"other")
        assert not build.amule_stage_matches(layout, revision, linux=True)
        build._stage_amule_linux(layout, revision, export)
    assert not build.amule_stage_matches(layout, revision, linux=True, only="quic")
    build._stage_amule_linux(layout, revision, export, only="quic")
    assert build.amule_stage_matches(layout, revision, linux=True, only="quic")
    assert not build.amule_stage_matches(layout, revision, linux=True, only="utp")
    assert build.amule_stage_matches(layout, revision, linux=True)
    alternate = build._amule_linux_bin(layout, "quic") / "amule-build.json"
    alternate.write_bytes((stage / "amule-build.json").read_bytes())
    assert not build.amule_stage_matches(layout, revision, linux=True, only="quic")
    with pytest.raises(ValueError, match="Linux"):
        build.amule_stage_matches(layout, revision, only="quic")
    # Rejected exports must leave the entire usable stage at the previous revision.
    (export / "amuled").write_bytes((export / "amuled").read_bytes() + b"new")
    for name in reversed(tools[1:]):
        source = export / name
        original = source.read_bytes()
        source.unlink()
        with pytest.raises(RuntimeError, match="Missing regular"):
            build._stage_amule_linux(layout, "2" * 40, export)
        source.write_bytes(b"MZ")
        with pytest.raises(RuntimeError, match="x86-64"):
            build._stage_amule_linux(layout, "2" * 40, export)
        assert build.amule_stage_matches(layout, revision, linux=True)
        source.write_bytes(original)


@pytest.mark.parametrize("os_name", ["windows", "linux"])
def test_amule_client_uses_the_requested_stage_only(tmp_path, monkeypatch, os_name):
    layout = make_layout(tmp_path, monkeypatch)
    options = WorkspaceOptions(workspace_root=layout.emule_workspace_root, platform="x64")
    calls = []
    monkeypatch.setattr(build, "build_amule_client", lambda _, *, clean: calls.append(("windows", clean)))
    monkeypatch.setattr(build, "build_amule_linux", lambda _, *, clean: calls.append(("linux", clean)))
    build.build_clients(layout, options, BuildClientsOptions(clients=("amule",), target_os=os_name, clean=False))
    assert calls == [(os_name, False)]


def test_stage_amule_runtime_receipt_matches_built_executables(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    layout = make_layout(tmp_path)
    source_root = build.amule_build_source_root(layout)
    daemon = source_root / "amule-portable-x64" / "bin" / "amuled.exe"
    control = daemon.parent / "amulecmd.exe"
    gui = daemon.parent / "amule.exe"
    probe = daemon.parent / build.AMULE_MEDIA_PROBE
    layout.output_tmp_root.mkdir(parents=True, exist_ok=True)
    for executable in (daemon, control, gui, probe):
        executable.parent.mkdir(parents=True, exist_ok=True)
        executable.write_bytes(executable.name.encode())
    revision = "a" * 40
    monkeypatch.setattr(build, "git_output", lambda _repo, command, *_args: revision if command == "rev-parse" else "src/client.cpp")

    with pytest.raises(RuntimeError, match="does not match"):
        build.stage_amule_runtime(layout, source_root=source_root, revision="b" * 40)

    with pytest.raises(RuntimeError, match="Tracked aMule source differs"):
        build.stage_amule_runtime(layout, source_root=source_root, revision=revision)

    monkeypatch.setattr(build, "git_output", lambda _repo, command, *_args: revision if command == "rev-parse" else "")
    def standalone(_layout, source, work):
        assert source == source_root
        helper = work / build.AMULE_MEDIA_PROBE
        helper.write_bytes(b"verified standalone")
        return helper

    monkeypatch.setattr(build, "_build_amule_media_probe", standalone)
    build.stage_amule_runtime(layout, source_root=source_root, revision=revision)

    stage = layout.output_tools_root / "amule" / "bin"
    assert build.amule_stage_matches(layout, revision)
    assert not build.amule_stage_matches(layout, "b" * 40)
    assert json.loads((stage / "amule-build.json").read_text(encoding="utf-8")) == {
        "schema": "emulebb.amule-build/1",
        "source_url": "https://github.com/amule-org/amule.git",
        "revision": revision,
        "target": "x86_64-pc-windows-gnu",
        "binaries": {
            executable.name: hashlib.sha256((stage / executable.name).read_bytes()).hexdigest()
            for executable in (daemon, control, gui, probe)
        },
    }
    staged_helper = stage / probe.name
    assert staged_helper.read_bytes() == b"verified standalone"
    assert probe.read_bytes() == probe.name.encode()
    staged_helper.write_bytes(b"changed")
    assert not build.amule_stage_matches(layout, revision)
    staged_helper.write_bytes(b"verified standalone")
    assert build.amule_stage_matches(layout, revision)
    (stage / "amulecmd.exe").write_bytes(b"changed")
    assert not build.amule_stage_matches(layout, revision)


def test_amule_media_probe_requires_upstream_sandbox_startup(tmp_path, monkeypatch):
    layout = make_layout(tmp_path)
    calls = []

    def run(args, **kwargs):
        assert kwargs["cwd"] == tmp_path
        assert kwargs["check"]
        calls.append(args)
        if args[0].name == "ctest.exe":
            raise subprocess.CalledProcessError(1, args)

    monkeypatch.setattr(build, "resolve_msys2_root", lambda: tmp_path)
    monkeypatch.setattr(build, "msys2_clang64_environment", lambda *_: {})
    monkeypatch.setattr(build.subprocess, "run", run)
    with pytest.raises(subprocess.CalledProcessError):
        build._build_amule_media_probe(layout, layout.amule_repo_root, tmp_path)
    assert "-DCMAKE_EXE_LINKER_FLAGS=-static" in calls[0]
    assert layout.amule_repo_root / "src" / "mediaprobe" in calls[0]
    assert "--no-tests=error" in calls[-1]
    assert "^MediaProbeStartup$" in calls[-1]


def test_amule_build_source_root_is_output_owned(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)

    source_root = build.amule_build_source_root(layout)

    assert source_root.is_relative_to(layout.output_root)
    assert not source_root.is_relative_to(layout.amule_repo_root)


def test_amule_cleanup_preserves_unregistered_output(tmp_path):
    layout = make_layout(tmp_path)
    source = build.amule_build_source_root(layout)
    source.mkdir(parents=True)
    marker = source / "operator-data"
    marker.touch()
    with pytest.raises(RuntimeError, match="Could not retire"):
        build.remove_amule_build_worktree(layout)
    assert marker.exists()


def test_amule_build_worktree_is_removed_after_use(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    repo = layout.amule_repo_root
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "--initial-branch=master", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test User"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
    (repo / "README.md").write_text("aMule test source\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"], check=True, capture_output=True)

    revision = build.git_output(repo, "rev-parse", "HEAD").strip()
    source_root = build.prepare_amule_build_worktree(layout, revision=revision)

    assert source_root.is_dir()
    assert (source_root / "README.md").is_file()

    build.remove_amule_build_worktree(layout)

    assert not source_root.exists()
    worktrees = subprocess.run(
        ["git", "-C", str(repo), "worktree", "list", "--porcelain"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert str(source_root) not in worktrees


def test_build_clients_defaults_to_emulebb_rust(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[bool, bool]] = []
    layout = make_layout(tmp_path, monkeypatch)
    options = WorkspaceOptions(workspace_root=layout.emule_workspace_root)
    monkeypatch.setattr(
        build,
        "build_emulebb_rust_client",
        lambda _session, *, clean, diagnostics=False, target_os="windows": calls.append((clean, diagnostics)),
    )

    build.build_clients(layout, options, BuildClientsOptions())

    assert calls == [(False, False)]


def test_mfc_build_fails_before_touching_outputs_in_rust_only_workspace(tmp_path: Path) -> None:
    layout = replace(make_layout(tmp_path), profiles=("core", "rust-only"), app_variants=())
    options = WorkspaceOptions(workspace_root=layout.emule_workspace_root)
    with pytest.raises(RuntimeError, match="sync --profile mfc-harness"):
        layout.get_app_variant("main")
    with pytest.raises(RuntimeError, match="sync --profile mfc-harness"):
        build.build_libs(layout, options, clean=False)


def test_build_clients_builds_emulebb_rust_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[bool, bool]] = []
    layout = make_layout(tmp_path, monkeypatch)
    options = WorkspaceOptions(workspace_root=layout.emule_workspace_root)
    monkeypatch.setattr(
        build,
        "build_emulebb_rust_client",
        lambda _session, *, clean, diagnostics=False, target_os="windows": calls.append((clean, diagnostics)),
    )

    build.build_clients(layout, options, BuildClientsOptions(clients=("emulebb-rust",), clean=True))

    assert calls == [(True, False)]


def test_build_clients_passes_emulebb_rust_diagnostics_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[bool, bool]] = []
    layout = make_layout(tmp_path, monkeypatch)
    options = WorkspaceOptions(workspace_root=layout.emule_workspace_root)
    monkeypatch.setattr(
        build,
        "build_emulebb_rust_client",
        lambda _session, *, clean, diagnostics=False, target_os="windows": calls.append((clean, diagnostics)),
    )

    build.build_clients(
        layout,
        options,
        BuildClientsOptions(clients=("emulebb-rust",), clean=True, diagnostics=True),
    )

    assert calls == [(True, True)]


def test_canonical_clean_refuses_existing_profile_before_cargo(tmp_path, monkeypatch):
    layout = make_layout(tmp_path, monkeypatch)
    layout.emulebb_rust_repo_root.mkdir(parents=True)
    root = layout.output_tools_root / "emulebb-rust/bin"
    root.mkdir(parents=True)
    config = root / "emulebb-rust-settings.toml"
    config.write_bytes(b"synthetic existing configuration")
    monkeypatch.setattr(build, "find_tool", lambda names: Path("cargo.exe"))
    monkeypatch.setattr(build.subprocess, "run", lambda *args, **kwargs: pytest.fail("Cargo must not execute"))
    session = build.BuildSession(layout=layout, options=WorkspaceOptions(workspace_root=layout.emule_workspace_root),
                                 command_name="build clients")
    with pytest.raises(RuntimeError, match="not proven disposable"):
        build.build_emulebb_rust_client(session, clean=True)
    assert config.read_bytes() == b"synthetic existing configuration"


def test_build_emulebb_rust_client_runs_cargo_and_stages_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("emule_workspace.rust_source_cache.ensure_rust_source_cache", lambda *args, **kwargs: None)
    layout = make_layout(tmp_path, monkeypatch)
    repo_root = layout.emulebb_rust_repo_root
    assert repo_root is not None
    settings_fixture = write_webui_sources(repo_root)
    cargo = tmp_path / "cargo.exe"
    cargo.write_bytes(b"")
    npm = tmp_path / "npm.cmd"
    npm.write_bytes(b"")
    commands: list[tuple[list[str], Path, dict[str, str]]] = []

    def fake_run(command, *, cwd, stdout, stderr, text, check, env):
        commands.append((list(command), Path(cwd), dict(env)))
        if command[0] == "cargo.exe":
            built = layout.output_rust_target_root / "x86_64-pc-windows-msvc" / "release"
            built.mkdir(parents=True)
            (built / "emulebb-rust.exe").write_bytes(b"exe")
            (built / "emulebb_rust.pdb").write_bytes(b"pdb")
        else:
            staged_fixture = (
                Path(cwd) / "tests/fixtures"
                / "../../../crates/emulebb-settings/tests/fixtures/default-settings.json"
            )
            assert staged_fixture.resolve().read_bytes() == settings_fixture.read_bytes()
            webui_dist = layout.output_build_root / "emulebb-rust" / "webui-dist"
            webui_dist.mkdir(parents=True, exist_ok=True)
            (webui_dist / "index.html").write_text("<div>webui</div>", encoding="utf-8")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(build, "find_tool", lambda names: npm if any(name.startswith("npm") for name in names) else cargo)
    monkeypatch.setattr(build.subprocess, "run", fake_run)
    session = build.BuildSession(
        layout=layout,
        options=WorkspaceOptions(workspace_root=layout.emule_workspace_root),
        command_name="build clients",
    )

    build.build_emulebb_rust_client(session, clean=True)

    command, cwd, env = commands[0]
    npm_ci_command, webui_cwd, _webui_env = commands[1]
    webui_command, webui_build_cwd, _webui_build_env = commands[2]
    assert cwd == repo_root
    assert command == [
        "cargo.exe",
        "build",
        "--locked",
        "-p",
        "emulebb-daemon",
        "--bin",
        "emulebb-rust",
        "--release",
        "--target",
        "x86_64-pc-windows-msvc",
    ]
    assert env["EMULEBB_WORKSPACE_OUTPUT_ROOT"] == str(layout.output_root)
    assert env["CARGO_TARGET_DIR"] == str(layout.output_rust_target_root)
    expected_webui_source = layout.output_build_root / "emulebb-rust" / "webui-source" / "webui"
    assert webui_cwd == expected_webui_source
    assert webui_build_cwd == expected_webui_source
    assert npm_ci_command == [str(npm), "ci", "--ignore-scripts"]
    assert webui_command == [
        str(npm),
        "run",
        "build",
        "--",
        "--outDir",
        str(layout.output_build_root / "emulebb-rust" / "webui-dist"),
    ]
    assert (layout.output_tools_root / "emulebb-rust" / "bin" / "emulebb-rust.exe").read_bytes() == b"exe"
    assert (layout.output_tools_root / "emulebb-rust" / "bin" / "emulebb-rust.pdb").read_bytes() == b"pdb"
    assert (layout.output_tools_root / "emulebb-rust" / "bin" / "emulebb_rust.pdb").read_bytes() == b"pdb"
    assert (layout.output_tools_root / "emulebb-rust" / "bin" / "webui" / "index.html").read_text(
        encoding="utf-8"
    ) == "<div>webui</div>"
    assert not (layout.output_rust_target_root / "x86_64-pc-windows-msvc" / "release" / "emulebb-rust.exe").exists()
    assert not (layout.output_rust_target_root / "x86_64-pc-windows-msvc" / "release" / "emulebb_rust.pdb").exists()
    assert not (layout.output_rust_target_root / "release" / "emulebb-rust.exe").exists()


def test_stage_emulebb_rust_runtime_copies_rustc_underscore_pdb_name(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    built = layout.output_rust_target_root / "x86_64-pc-windows-msvc" / "release"
    built.mkdir(parents=True)
    (built / "emulebb-rust-diagnostics.exe").write_bytes(b"diag")
    (built / "emulebb_rust_diagnostics.pdb").write_bytes(b"diag-pdb")
    stale = layout.output_rust_target_root / "release"
    stale.mkdir(parents=True)
    (stale / "emulebb-rust.exe").write_bytes(b"stale")
    stale_debug = layout.output_rust_target_root / "debug"
    stale_debug.mkdir(parents=True)
    (stale_debug / "emulebb-rust.exe").write_bytes(b"stale-debug")
    staged_bin = layout.output_tools_root / "emulebb-rust" / "bin"
    staged_bin.mkdir(parents=True)
    (staged_bin / "emulebb-rust-ui.exe").write_bytes(b"dead-ui")
    (staged_bin / "emulebb_rust_ui.pdb").write_bytes(b"dead-ui-pdb")

    build.stage_emulebb_rust_runtime(layout, "x86_64-pc-windows-msvc", diagnostics=True)

    assert (staged_bin / "emulebb-rust-diagnostics.exe").read_bytes() == b"diag"
    assert (staged_bin / "emulebb-rust-diagnostics.pdb").read_bytes() == b"diag-pdb"
    assert (staged_bin / "emulebb_rust_diagnostics.pdb").read_bytes() == b"diag-pdb"
    assert not (staged_bin / "emulebb-rust-ui.exe").exists()
    assert not (staged_bin / "emulebb_rust_ui.pdb").exists()
    assert not (built / "emulebb-rust-diagnostics.exe").exists()
    assert not (built / "emulebb_rust_diagnostics.pdb").exists()
    assert not (stale / "emulebb-rust.exe").exists()
    assert not (stale_debug / "emulebb-rust.exe").exists()


def test_rust_runtime_artifact_operation_retries_windows_sharing_violation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts = 0
    sleeps: list[float] = []

    def operation() -> None:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            error = PermissionError("locked")
            error.winerror = 32
            raise error

    monkeypatch.setattr(build.os, "name", "nt")
    monkeypatch.setattr(build, "WINDOWS_FILE_LOCK_RETRY_DELAYS", (0.05, 0.1))
    monkeypatch.setattr(build.time, "sleep", sleeps.append)

    build._retry_windows_file_lock(
        operation,
        path=tmp_path / "artifact.pdb",
        description="replace test artifact",
    )

    assert attempts == 3
    assert sleeps == [0.05, 0.1]


def test_rust_runtime_artifact_operation_names_persistent_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    locked = tmp_path / "artifact.pdb"

    def operation() -> None:
        error = PermissionError("locked")
        error.winerror = 32
        raise error

    monkeypatch.setattr(build.os, "name", "nt")
    monkeypatch.setattr(build, "WINDOWS_FILE_LOCK_RETRY_DELAYS", ())

    with pytest.raises(RuntimeError, match=str(locked).replace("\\", "\\\\")):
        build._retry_windows_file_lock(
            operation,
            path=locked,
            description="replace test artifact",
        )


def test_build_emulebb_rust_client_can_enable_packet_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("emule_workspace.rust_source_cache.ensure_rust_source_cache", lambda *args, **kwargs: None)
    layout = make_layout(tmp_path, monkeypatch)
    repo_root = layout.emulebb_rust_repo_root
    assert repo_root is not None
    write_webui_sources(repo_root)
    cargo = tmp_path / "cargo.exe"
    cargo.write_bytes(b"")
    npm = tmp_path / "npm.cmd"
    npm.write_bytes(b"")
    commands: list[list[str]] = []
    staged_bin = layout.output_tools_root / "emulebb-rust" / "bin"
    staged_bin.mkdir(parents=True)
    (staged_bin / "emulebb-rust.exe").write_bytes(b"plain")

    def fake_run(command, *, cwd, stdout, stderr, text, check, env):
        commands.append(list(command))
        if command[0] == "cargo.exe":
            built = layout.output_rust_target_root / "x86_64-pc-windows-msvc" / "release"
            built.mkdir(parents=True)
            (built / "emulebb-rust-diagnostics.exe").write_bytes(b"diag")
        else:
            webui_dist = layout.output_build_root / "emulebb-rust" / "webui-dist"
            webui_dist.mkdir(parents=True, exist_ok=True)
            (webui_dist / "index.html").write_text("<div>diagnostics webui</div>", encoding="utf-8")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(build, "find_tool", lambda names: npm if any(name.startswith("npm") for name in names) else cargo)
    monkeypatch.setattr(build.subprocess, "run", fake_run)
    session = build.BuildSession(
        layout=layout,
        options=WorkspaceOptions(workspace_root=layout.emule_workspace_root),
        command_name="build clients",
    )

    build.build_emulebb_rust_client(session, clean=False, diagnostics=True)

    assert "--bin" in commands[0]
    assert commands[0][commands[0].index("--bin") + 1] == "emulebb-rust-diagnostics"
    assert commands[0][-2:] == ["--features", "packet-diagnostics"]
    assert (staged_bin / "emulebb-rust.exe").read_bytes() == b"plain"
    assert (staged_bin / "emulebb-rust-diagnostics.exe").read_bytes() == b"diag"
    assert (staged_bin / "webui" / "index.html").read_text(encoding="utf-8") == "<div>diagnostics webui</div>"


def test_stage_emulebb_rust_runtime_requires_built_executable(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)

    with pytest.raises(RuntimeError, match="executable was not found"):
        build.stage_emulebb_rust_runtime(layout, "x86_64-pc-windows-msvc")


def test_rust_client_target_maps_workspace_platforms() -> None:
    assert build.rust_client_target("x86") == "i686-pc-windows-msvc"
    assert build.rust_client_target("x64") == "x86_64-pc-windows-msvc"
    assert build.rust_client_target("ARM64") == "aarch64-pc-windows-msvc"
    assert build.rust_client_target("x64", target_os="linux") == "x86_64-unknown-linux-gnu"
    assert build.rust_client_target("ARM64", target_os="linux") == "aarch64-unknown-linux-gnu"
    assert build.rust_client_target("x64", target_os="macos") == "x86_64-apple-darwin"
    assert build.rust_client_target("ARM64", target_os="macos") == "aarch64-apple-darwin"


@pytest.mark.parametrize("target_os", ("linux", "macos"))
def test_rust_client_target_rejects_x86_outside_windows(target_os: str) -> None:
    with pytest.raises(RuntimeError, match=f"Unsupported eMuleBB Rust client target {target_os}/x86"):
        build.rust_client_target("x86", target_os=target_os)


def test_stage_emulebb_rust_linux_runtime_uses_extensionless_binary(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)
    built = layout.output_rust_target_root / "x86_64-unknown-linux-gnu" / "release"
    built.mkdir(parents=True)
    (built / "emulebb-rust").write_bytes(b"linux")
    (built / "emulebb-profile-init").write_bytes(b"initializer")

    build.stage_emulebb_rust_runtime(
        layout,
        "x86_64-unknown-linux-gnu",
        target_os="linux",
    )

    assert (build.staged_emulebb_rust_root(layout) / "bin" / "emulebb-rust").read_bytes() == b"linux"
    assert (build.staged_emulebb_rust_root(layout) / "bin" / "emulebb-profile-init").read_bytes() == b"initializer"


def test_build_emulebb_rust_linux_client_uses_native_wsl_cargo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = make_layout(tmp_path, monkeypatch)
    override = tmp_path / "native pcp"
    monkeypatch.delenv("MINIUPNP_ROOT", raising=False)
    monkeypatch.setenv("PCPNATPMP_ROOT", str(override))

    def check_cache(selected, *, runner, native_roots, execution_identity, **kwargs):
        assert selected is layout
        assert native_roots == ((layout.emule_workspace_root / "repos/third_party/emulebb-miniupnp").resolve(),
                                override.resolve())
        assert execution_identity == {"miniupnp": "/mnt/c/emulebb-miniupnp", "pcpnatpmp": "/mnt/c/native pcp"}
        assert runner(["fetch", "--locked"]) == ""

    monkeypatch.setattr("emule_workspace.rust_source_cache.ensure_rust_source_cache", check_cache)
    repo_root = layout.emulebb_rust_repo_root
    assert repo_root is not None
    write_webui_sources(repo_root)
    npm = tmp_path / "npm.cmd"
    npm.write_bytes(b"")
    commands: list[list[str]] = []

    def fake_run(command, *, text, check, env, **kwargs):
        commands.append(list(command))
        if kwargs.get("capture_output"):
            return subprocess.CompletedProcess(command, 0, stdout="")
        if command[0] == "wsl.exe":
            built = layout.output_rust_target_root.parent / "target-wsl" / "x86_64-unknown-linux-gnu" / "release"
            built.mkdir(parents=True)
            (built / "emulebb-rust").write_bytes(b"linux")
            (built / "emulebb-profile-init").write_bytes(b"initializer")
        else:
            webui_dist = layout.output_build_root / "emulebb-rust" / "webui-dist"
            webui_dist.mkdir(parents=True, exist_ok=True)
            (webui_dist / "index.html").write_text("<div>linux webui</div>", encoding="utf-8")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(build, "wsl_path", lambda path: f"/mnt/c/{Path(path).name}")
    monkeypatch.setattr(build, "find_tool", lambda _names: npm)
    monkeypatch.setattr(build.subprocess, "run", fake_run)
    session = build.BuildSession(
        layout=layout,
        options=WorkspaceOptions(workspace_root=layout.emule_workspace_root),
        command_name="build clients",
    )

    build.build_emulebb_rust_client(session, clean=True, target_os="linux")

    cache, command = commands[:2]
    assert cache[-1].endswith("cargo fetch --locked")
    for invocation in (cache, command):
        assert "export MINIUPNP_ROOT=/mnt/c/emulebb-miniupnp && " in invocation[-1]
        assert "export PCPNATPMP_ROOT='/mnt/c/native pcp' && " in invocation[-1]
    assert command[0:4] == ["wsl.exe", "--", "bash", "-lc"]
    assert "cargo.exe" not in command
    assert "export CARGO_TARGET_DIR=/mnt/c/target-wsl" in command[-1]
    assert command[-1].endswith(
        "exec cargo build --locked -p emulebb-daemon --bin emulebb-rust --release --target x86_64-unknown-linux-gnu --bin emulebb-profile-init"
    )
    assert (build.staged_emulebb_rust_root(layout) / "bin" / "emulebb-rust").read_bytes() == b"linux"


def test_build_ed2k_server_uses_wsl_and_stages_only_output_root_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = make_layout(tmp_path, monkeypatch)
    monkeypatch.setenv("CARGO_BUILD_JOBS", "1")
    repo_root = layout.ed2k_server_repo_root
    repo_root.mkdir(parents=True)
    (repo_root / "Cargo.toml").write_text("[package]\nname = 'ed2k-server'\n", encoding="utf-8")
    commands: list[list[str]] = []

    def fake_run(command, *, cwd, stdout, stderr, text, check, env):
        commands.append(list(command))
        built = (
            layout.output_rust_target_root.parent
            / "target-wsl"
            / build.ED2K_SERVER_LINUX_TARGET
            / "release"
        )
        built.mkdir(parents=True)
        (built / "ed2k-server").write_bytes(b"linux-server")
        staged = build.staged_ed2k_server_root(layout) / "bin" / "ed2k-server"
        staged.parent.mkdir(parents=True, exist_ok=True)
        (built / "ed2k-server").replace(staged)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(build, "wsl_path", lambda path: f"/mnt/c/{Path(path).parent.name}/{Path(path).name}")
    monkeypatch.setattr(build.subprocess, "run", fake_run)
    session = build.BuildSession(
        layout=layout,
        options=WorkspaceOptions(
            workspace_root=layout.emule_workspace_root,
            output_root=layout.output_root,
            configuration="Release",
            platform="x64",
        ),
        command_name="build ed2k-server",
    )

    build.build_ed2k_server_service(session, clean=True)

    command = commands[0]
    assert command[0:4] == ["wsl.exe", "--", "bash", "-lc"]
    assert "export CARGO_TARGET_DIR=/mnt/c/rust/target-wsl" in command[-1]
    assert "rm -rf -- /mnt/c/tools/ed2k-server" in command[-1]
    assert "rm -f -- /mnt/c/release/ed2k-server" in command[-1]
    assert "mkdir -p -- /mnt/c/bin" in command[-1]
    assert "cargo build --locked --release --target x86_64-unknown-linux-gnu --jobs 1" in command[-1]
    assert command[-1].endswith(
        "if [ /mnt/c/release/ed2k-server -ef /mnt/c/bin/ed2k-server ]; "
        "then rm -f -- /mnt/c/release/ed2k-server; "
        "else mv -f -- /mnt/c/release/ed2k-server /mnt/c/bin/ed2k-server; fi"
    )
    staged = build.staged_ed2k_server_root(layout) / "bin" / "ed2k-server"
    assert staged.read_bytes() == b"linux-server"
    assert not (
        layout.output_rust_target_root.parent
        / "target-wsl"
        / build.ED2K_SERVER_LINUX_TARGET
        / "release"
        / "ed2k-server"
    ).exists()


def test_build_ed2k_server_rejects_invalid_cargo_build_jobs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = make_layout(tmp_path, monkeypatch)
    repo_root = layout.ed2k_server_repo_root
    repo_root.mkdir(parents=True)
    (repo_root / "Cargo.toml").write_text("[package]\nname = 'ed2k-server'\n", encoding="utf-8")
    monkeypatch.setenv("CARGO_BUILD_JOBS", "0")
    session = build.BuildSession(
        layout=layout,
        options=WorkspaceOptions(workspace_root=layout.emule_workspace_root),
        command_name="build ed2k-server",
    )

    with pytest.raises(RuntimeError, match="CARGO_BUILD_JOBS must be a positive integer"):
        build.build_ed2k_server_service(session, clean=False)


def test_build_ed2k_server_uses_native_cargo_on_linux(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = make_layout(tmp_path, monkeypatch)
    repo_root = layout.ed2k_server_repo_root
    repo_root.mkdir(parents=True)
    (repo_root / "Cargo.toml").write_text("[package]\nname = 'ed2k-server'\n", encoding="utf-8")
    cargo = tmp_path / "cargo"
    rustc = tmp_path / "rustc"
    commands: list[list[str]] = []

    def fake_find_tool(names):
        return rustc if any("rustc" in name for name in names) else cargo

    def fake_run(command, *, cwd, stdout, stderr, text, check, env):
        commands.append([str(part) for part in command])
        if "build" in command:
            built = layout.output_rust_target_root / build.ED2K_SERVER_LINUX_TARGET / "release"
            built.mkdir(parents=True)
            (built / "ed2k-server").write_bytes(b"native-linux-server")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(build, "find_tool", fake_find_tool)
    monkeypatch.setattr(build.subprocess, "run", fake_run)
    session = build.BuildSession(
        layout=layout,
        options=WorkspaceOptions(
            workspace_root=layout.emule_workspace_root,
            output_root=layout.output_root,
            configuration="Release",
            platform="x64",
        ),
        command_name="build ed2k-server",
    )

    build.build_ed2k_server_service(session, clean=False, use_wsl=False)

    assert commands[-1] == [
        str(cargo),
        "build",
        "--locked",
        "--release",
        "--target",
        build.ED2K_SERVER_LINUX_TARGET,
    ]
    assert (build.staged_ed2k_server_root(layout) / "bin" / "ed2k-server").read_bytes() == b"native-linux-server"


def test_upstream_ed2k_build_exports_only_the_selected_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    layout = make_layout(tmp_path, monkeypatch)
    managed = layout.ed2k_server_repo_root
    managed.mkdir(parents=True)
    git_output = build.git_output
    git_output(managed, "init")
    cargo = managed / "Cargo.toml"
    cargo.write_text("upstream source", encoding="utf-8")
    git_output(managed, "add", "Cargo.toml")
    git_output(managed, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
               "-c", "commit.gpgsign=false", "commit", "-m", "Upstream fixture")
    upstream = git_output(managed, "rev-parse", "HEAD").strip()
    monkeypatch.setattr(build, "resolve_current_ed2k_server", lambda _layout: upstream)
    cargo.write_text("managed overlay", encoding="utf-8")

    def read_git(repo, *args):
        if repo == managed:
            return git_output(repo, *args)
        return "a" * 40 if args == ("rev-parse", "HEAD") else ""

    monkeypatch.setattr(build, "git_output", read_git)
    managed_binary = build.staged_ed2k_server_root(layout) / "bin" / "ed2k-server"
    managed_binary.parent.mkdir(parents=True)
    managed_binary.write_bytes(b"managed")
    exported_source = None

    def stage_server(_session, *, clean, repo_root, staged_root):
        nonlocal exported_source
        exported_source = repo_root
        assert clean
        assert (repo_root / "Cargo.toml").read_text(encoding="utf-8") == "upstream source"
        binary = staged_root / "bin" / "ed2k-server"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"upstream")

    monkeypatch.setattr(build, "build_ed2k_server_service", stage_server)
    session = build.BuildSession(
        layout=layout, options=WorkspaceOptions(workspace_root=layout.emule_workspace_root),
        command_name="build ed2k-server",
    )
    build.build_upstream_ed2k_server(session, upstream)

    assert exported_source is not None and not exported_source.exists()
    assert cargo.read_text(encoding="utf-8") == "managed overlay"
    assert managed_binary.read_bytes() == b"managed"
    stage = session.log_directory / "ed2k-server"
    receipt = json.loads((stage / "build-receipt.json").read_text(encoding="utf-8"))
    assert receipt["sourceRevision"] == receipt["upstreamTip"] == upstream
    assert receipt["builderRevision"] == "a" * 40
    assert (stage / receipt["binary"]).read_bytes() == b"upstream"
    assert receipt["sha256"] == hashlib.sha256(b"upstream").hexdigest()


def test_build_ed2k_server_rejects_non_linux_service_matrix(tmp_path: Path) -> None:
    layout = make_layout(tmp_path)

    with pytest.raises(RuntimeError, match="only --config Release"):
        build.build_ed2k_server(
            layout,
            WorkspaceOptions(
                workspace_root=layout.emule_workspace_root,
                configuration="Debug",
                platform="x64",
            ),
            clean=False,
        )
    with pytest.raises(RuntimeError, match="only --platform x64"):
        build.build_ed2k_server(
            layout,
            WorkspaceOptions(
                workspace_root=layout.emule_workspace_root,
                configuration="Release",
                platform="ARM64",
            ),
            clean=False,
        )


def test_build_clients_rejects_emuleai_target() -> None:
    with pytest.raises(ValueError):
        BuildClientsOptions(clients=("emuleai",))  # type: ignore[arg-type]


def make_layout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch | None = None) -> WorkspaceLayout:
    emule_workspace_root = tmp_path / "workspace-root"
    workspace_root = emule_workspace_root / "workspaces" / "workspace"
    output_root = tmp_path / "workspace-output"
    emule_workspace_root.mkdir(parents=True, exist_ok=True)
    (output_root / "builds" / "rust" / "target").mkdir(parents=True, exist_ok=True)
    if monkeypatch is not None:
        monkeypatch.setenv("EMULEBB_WORKSPACE_ROOT", str(emule_workspace_root))
        monkeypatch.setenv("EMULEBB_WORKSPACE_OUTPUT_ROOT", str(output_root))
        monkeypatch.setenv("CARGO_TARGET_DIR", str(output_root / "builds" / "rust" / "target"))
    return WorkspaceLayout(
        emule_workspace_root=emule_workspace_root,
        workspace_name="workspace",
        workspace_root=workspace_root,
        build_repo_root=emule_workspace_root / "repos" / "emulebb-build",
        tests_repo_root=emule_workspace_root / "repos" / "emulebb-build-tests",
        tooling_repo_root=emule_workspace_root / "repos" / "emulebb-tooling",
        ed2k_server_repo_root=emule_workspace_root / "repos" / "ed2k-server",
        amule_repo_root=emule_workspace_root / "repos" / "amule",
        seed_repo_path=emule_workspace_root / "repos" / "emulebb",
        seed_repo_branch="main",
        dependencies=(),
        app_variants=(),
        test_targets=LayoutTestTargets(test_build_variant="main", test_run_variant="main", baseline_variant="community"),
        toolset_override_variable="EMULEBB_VS_PLATFORM_TOOLSET",
        emulebb_rust_repo_root=emule_workspace_root / "repos" / "emulebb-rust",
        output_root=output_root,
    )
