"""Prove the Scoop manifest against both native Windows ZIPs before publication."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import copy
import ctypes
from ctypes import wintypes
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import tempfile
import threading
import zipfile

from .release import _emulebb_rust_artifact_origin
from .release_candidate import (
    HASH, OPTIONAL_DISTRIBUTION_SCHEMA, _SCOOP_NATIVE_CHECKS, _base_distribution_context,
    _distribution_smoke_name, _fields, _hosted, _read, _record, _records, _regular_artifact,
    _same, _sha256,
)
from .rust_distribution import _scoop, _windows_payloads

SCOOP_REF = "e6aa3b366bdee8ed138c1e0f7b85192ebdd35d0f"
SCOOP_ARCH = {"x64": "64bit", "arm64": "arm64"}
WINDOWS_MACHINE = {"x64": "amd64", "arm64": "arm64"}
WINDOWS_PE_MACHINE = {"x64": 0x8664, "arm64": 0xAA64}
RUNNER = {"x64": "windows-2025", "arm64": "windows-11-arm"}
PROFILE_FILES = ("emulebb-rust-settings.toml", "emulebb-rust-metadata.db")
SMOKE_SCHEMA = "emulebb.rust.scoop-native/1"
BAD_ZIP = b"deliberately incorrect Scoop checksum probe"


def _write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _base_inputs(core, context, digest):
    _, base = _base_distribution_context(
        core, context.version, context.source["emulebbRust"], digest, context.workflow, channel=context.channel,
    )
    records = base.get("artifacts")
    if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
        raise RuntimeError("Scoop needs the original base candidate inventory")
    for arch in SCOOP_ARCH:
        asset = f"{context.stem}-windows-{arch}.zip"
        for name in (asset, asset + ".manifest.json"):
            selected = [row for row in records if row.get("name") == name]
            _same(selected, [_record(_regular_artifact(core, name))], f"Scoop input {name}")
    return _windows_inputs(core, context)


def _windows_inputs(core, context):
    try:
        payloads = _windows_payloads(core, context.version)
    except (KeyError, ValueError) as error:
        raise RuntimeError("Scoop Windows ZIPs failed exact package validation") from error
    if any(row["source"] != context.source["emulebbRust"] for row in payloads):
        raise RuntimeError("Scoop Windows ZIPs differ from the exact base Rust revision")
    return {row["arch"]: row for row in payloads}


def _public_manifest(output, context, payloads):
    with tempfile.TemporaryDirectory() as scratch:
        rendered = Path(scratch) / "rendered"
        _scoop(rendered, context.version, list(payloads.values()))
        shutil.copyfile(rendered / "emulebb-rust.json", output)


def _identity(context, digest, arch):
    return {
        "schema": SMOKE_SCHEMA, "status": "passed", "origin": "github-actions",
        "architecture": arch, "scoopArchitecture": SCOOP_ARCH[arch],
        "runner": RUNNER[arch], "runnerMachine": WINDOWS_MACHINE[arch],
        "windowsNativeMachine": WINDOWS_PE_MACHINE[arch], "windowsProcessMachine": 0,
        "runtimeExecution": "native", "scoopSha": SCOOP_REF, "version": context.version,
        "sourceSha": context.source["emulebbRust"], "harnessSha": context.source["emulebbBuildTests"],
        "baseCandidateManifestSha256": digest, "checks": list(_SCOOP_NATIVE_CHECKS),
    }


def _archive_members(asset):
    """Hash the complete payload before and after Scoop extraction."""
    members = {}
    with zipfile.ZipFile(asset) as archive:
        for member in archive.infolist():
            if member.is_dir():
                continue
            root, separator, relative = member.filename.partition("/")
            if (root != "emulebb-rust" or not separator or not relative or "\\" in relative or ":" in relative
                    or any(part in {"", ".", ".."} for part in relative.split("/"))
                    or relative.lower() in members):
                raise RuntimeError("Unsafe or duplicate Windows ZIP member for Scoop")
            with archive.open(member) as stream:
                members[relative.lower()] = (relative, hashlib.file_digest(stream, "sha256").hexdigest())
    if not {"emulebb-rust.exe", "webui/index.html"} <= members.keys():
        raise RuntimeError("Scoop Windows ZIP requires its daemon and packaged WebUI")
    return dict(members.values())


def _payload_proof(payload, archive_path, public):
    members = _archive_members(archive_path)
    return {
        "inputAsset": payload["asset"], "inputSha256": payload["sha256"],
        "manifestSha256": _sha256(public), "installedExeSha256": members["emulebb-rust.exe"],
        "installedFileCount": len(members), "localBucketUrlRemappingOnly": True,
        "checksumMismatchRejected": True, "scoopUninstallRemovedAppAndShim": True,
    }


def verify_scoop_distribution(root, core, context, *, base_manifest_sha256=None):
    """Raise RuntimeError unless the public manifest and both same-run native proofs agree."""
    if not isinstance(base_manifest_sha256, str) or not HASH.fullmatch(base_manifest_sha256):
        raise RuntimeError("Scoop requires the trusted original base candidate manifest digest")
    # Admission binds the base digest before sealing. The final candidate
    # reuses the manifest filename, so replay verifies the retained ZIPs.
    payloads = _windows_inputs(core, context)
    public = _regular_artifact(root, f"{context.stem}-scoop.json")
    with tempfile.TemporaryDirectory() as scratch:
        expected = Path(scratch) / public.name
        _public_manifest(expected, context, payloads)
        _same(_sha256(public), _sha256(expected), "Scoop public manifest")
    envelope = _read(_regular_artifact(root, f"{context.stem}-distribution-scoop.json"))
    _hosted(envelope, context, "Scoop distribution")
    for arch, payload in payloads.items():
        receipt = _read(_regular_artifact(root, _distribution_smoke_name(context, "scoop", arch)))
        _hosted(receipt, context, f"Scoop/{arch} native proof")
        _same(receipt["workflow"], envelope["workflow"], f"Scoop/{arch} proof workflow")
        _fields(receipt, {
            **_identity(context, base_manifest_sha256, arch),
            **_payload_proof(payload, core / payload["asset"], public),
            "appVersion": context.version, "appBuild": "release", "appPlatform": arch,
            "appChannel": context.channel, "appSourceRevision": context.source["emulebbRust"],
            "profile": "fresh-local-only", "unauthenticatedStatus": 401,
            "restStatus": True, "gracefulShutdown": True,
        }, f"Scoop/{arch} native proof")
        assets = receipt.get("webuiAssets")
        if type(assets) is not int or assets < 1:
            raise RuntimeError(f"Scoop/{arch} lacks served and verified WebUI assets")
        profile = receipt.get("externalProfile")
        if not isinstance(profile, dict) or set(profile) != set(PROFILE_FILES):
            raise RuntimeError(f"Scoop/{arch} lacks external profile survival")
        for filename, hashes in profile.items():
            if (not isinstance(hashes, dict) or set(hashes) != {"before", "after"}
                    or not isinstance(hashes["before"], str) or not HASH.fullmatch(hashes["before"])
                    or hashes["before"] != hashes["after"]):
                raise RuntimeError(f"Scoop/{arch} failed to preserve external profile file {filename}")


@contextmanager
def _local_zip_server(core, payloads, rejected_asset):
    by_route = {"/" + payload["asset"]: core / payload["asset"] for payload in payloads.values()}
    response = {"corrupt": True}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            self._send(include_body=False)

        def do_GET(self):
            self._send(include_body=True)

        def _send(self, *, include_body):
            asset = by_route.get(self.path)
            if asset is None:
                self.send_error(404)
                return
            self.send_response(200)
            corrupted = response["corrupt"] and asset.name == rejected_asset
            self.send_header("Content-Length", str(len(BAD_ZIP) if corrupted else asset.stat().st_size))
            self.end_headers()
            if not include_body:
                return
            if corrupted:
                self.wfile.write(BAD_ZIP)
            else:
                with asset.open("rb") as stream:
                    shutil.copyfileobj(stream, self.wfile)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", response
        finally:
            server.shutdown()
            thread.join()


def _git_head(repo):
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def _require_native_windows(arch):
    if platform.system() != "Windows" or platform.machine().lower() != WINDOWS_MACHINE[arch]:
        raise RuntimeError("Scoop requires native Windows and a native Python interpreter")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.IsWow64Process2.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(wintypes.USHORT), ctypes.POINTER(wintypes.USHORT),
    )
    kernel.IsWow64Process2.restype = wintypes.BOOL
    process_machine = wintypes.USHORT()
    native_machine = wintypes.USHORT()
    if not kernel.IsWow64Process2(kernel.GetCurrentProcess(), ctypes.byref(process_machine),
                                  ctypes.byref(native_machine)):
        raise ctypes.WinError(ctypes.get_last_error())
    if process_machine.value != 0 or native_machine.value != WINDOWS_PE_MACHINE[arch]:
        raise RuntimeError("Scoop refused an emulated qualification process")


def _native_smoke(args, core, output, context, payloads):
    arch = args.arch
    _require_native_windows(arch)
    if (args.harness_ref != context.source["emulebbBuildTests"] or _git_head(args.harness) != args.harness_ref
            or _git_head(args.scoop) != SCOOP_REF):
        raise RuntimeError("Scoop smoke requires exact Harness and Scoop checkouts")
    harness = runpy.run_path(str(args.harness / "scripts" / "smoke-rust-release-package.py"))
    public = output / f"{context.stem}-scoop.json"
    _public_manifest(public, context, payloads)
    payload = payloads[arch]
    asset = _regular_artifact(core, payload["asset"])
    with tempfile.TemporaryDirectory(prefix="scoop-native-", dir=os.environ["RUNNER_TEMP"]) as scratch:
        work = Path(scratch)
        scoop_home = work / "scoop"
        profile_root = work / "operator"
        profile_root.mkdir()
        installed = scoop_home / "apps" / "emulebb-rust" / "current"
        env = {**os.environ, "SCOOP": str(scoop_home), "SCOOP_GLOBAL": str(work / "global"),
               "SCOOP_CACHE": str(work / "cache"), "XDG_CONFIG_HOME": str(work / "config"),
               "NO_PROXY": "127.0.0.1,localhost"}
        scoop_core = scoop_home / "apps" / "scoop" / "current"
        shutil.copytree(args.scoop, scoop_core, ignore=shutil.ignore_patterns(".git"))
        command = ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                   "-File", str(scoop_core / "bin" / "scoop.ps1")]
        config = work / "config" / "scoop"
        config.mkdir(parents=True)
        (scoop_home / "shims").mkdir(parents=True)
        _write_json(config / "config.json", {"use_isolated_path": True})
        with _local_zip_server(core, payloads, payload["asset"]) as (url, response):
            repo = scoop_home / "buckets" / "emulebb-local"
            bucket = repo / "bucket"
            bucket.mkdir(parents=True)
            manifest = _read(public)
            local = copy.deepcopy(manifest)
            for cpu, row in payloads.items():
                local["architecture"][SCOOP_ARCH[cpu]]["url"] = f"{url}/{row['asset']}"
            _write_json(bucket / "emulebb-rust.json", local)
            # Scoop discovers the bucket in its disposable local bucket tree.
            subprocess.run(["git", "init", "--quiet", str(repo)], check=True, timeout=15)
            install = command + ["install", "--arch", SCOOP_ARCH[arch],
                                 "--no-cache", "--no-update-scoop", "emulebb-local/emulebb-rust"]
            rejected = subprocess.run(install, env=env, text=True, errors="replace",
                                      capture_output=True, timeout=120)
            failure = (rejected.stdout + rejected.stderr).lower()
            # Scoop 0.6.0 can return zero after reporting an aborted checksum check.
            if (installed.exists() or "hash check failed!" not in failure
                    or payload["sha256"] not in failure or hashlib.sha256(BAD_ZIP).hexdigest() not in failure):
                raise RuntimeError("Scoop did not reject the intentionally incorrect ZIP checksum")
            response["corrupt"] = False
            subprocess.run(install, env=env, check=True, timeout=180)
        members = _archive_members(asset)
        for relative, expected in members.items():
            _same(_sha256(_regular_artifact(installed, relative)), expected, f"Scoop installed ZIP entry {relative}")
        shims = scoop_home / "shims"
        if not (shims / "emulebb-rust.exe").is_file():
            raise RuntimeError("Scoop did not register the installed daemon shim")
        smoke = harness["_smoke_basic_startup"](
            installed / "emulebb-rust.exe", installed / "webui", profile_root,
            {"version": context.version, "build": "release", "platform": arch,
             "channel": context.channel, "sourceRevision": context.source["emulebbRust"]},
        )
        profile = profile_root / "profile"
        before = {name: _sha256(_regular_artifact(profile, name)) for name in PROFILE_FILES}
        subprocess.run(command + ["uninstall", "emulebb-rust"], env=env, check=True, timeout=120)
        if installed.exists() or any(installed.parent.glob("*/emulebb-rust.exe")) or list(shims.glob("emulebb-rust.*")):
            raise RuntimeError("Scoop uninstall left an installed daemon or shim")
        after = {name: _sha256(_regular_artifact(profile, name)) for name in PROFILE_FILES}
        _same(after, before, "Scoop external settings and metadata after removal")
    _write_json(output / _distribution_smoke_name(context, "scoop", arch), {
        **_identity(context, args.digest, arch), "workflow": context.workflow,
        **_payload_proof(payload, asset, public), **smoke,
        "externalProfile": {name: {"before": before[name], "after": after[name]} for name in PROFILE_FILES},
    })


def _seal(args, core, output, context, payloads):
    public = output / f"{context.stem}-scoop.json"
    _public_manifest(public, context, payloads)
    names = {public.name}
    platforms = {}
    for arch, payload in payloads.items():
        name = _distribution_smoke_name(context, "scoop", arch)
        proof = _regular_artifact(args.proofs / arch, name)
        _same(_read(proof).get("workflow"), context.workflow, f"Scoop/{arch} exact proof attempt")
        shutil.copyfile(proof, output / name)
        names.add(name)
        platforms[arch] = {
            "status": "passed", "inputDigest": payload["sha256"], "assetSha256": _sha256(public),
            "checks": list(_SCOOP_NATIVE_CHECKS), "runtimeExecution": "native",
        }
    _write_json(output / f"{context.stem}-distribution-scoop.json", {
        "schema": OPTIONAL_DISTRIBUTION_SCHEMA, "lane": "scoop", "version": context.version,
        "sourceSha": context.source["emulebbRust"], "harnessSha": context.source["emulebbBuildTests"],
        "origin": "github-actions", "workflow": context.workflow, "platforms": platforms,
        "baseCandidateManifestSha256": args.digest, "artifacts": _records(output, names),
    })
    verify_scoop_distribution(output, core, context, base_manifest_sha256=args.digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--channel", choices=("nightly", "stable"), default="nightly")
    parser.add_argument("--source", required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--harness-ref", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    smoke = commands.add_parser("smoke")
    smoke.add_argument("--arch", choices=SCOOP_ARCH, required=True)
    smoke.add_argument("--harness", type=Path, required=True)
    smoke.add_argument("--scoop", type=Path, required=True)
    seal = commands.add_parser("seal")
    seal.add_argument("--proofs", type=Path, required=True)
    args = parser.parse_args()
    origin = _emulebb_rust_artifact_origin()
    if origin["origin"] != "github-actions":
        raise RuntimeError("Scoop qualification requires a same-run GitHub Actions base")
    context, _ = _base_distribution_context(args.base, args.version, args.source, args.digest, origin["workflow"],
                                             channel=args.channel)
    _same(args.harness_ref, context.source["emulebbBuildTests"], "Scoop Harness pin")
    payloads = _base_inputs(args.base, context, args.digest)
    args.output.mkdir(parents=True)
    action = _native_smoke if args.command == "smoke" else _seal
    action(args, args.base, args.output, context, payloads)


if __name__ == "__main__":
    main()
