"""Boot an owned host emulator and smoke one retained debug APK."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
from runpy import run_path
import socket
import subprocess
import sys
import time
from typing import Iterator


AVD = "emulebb-smoke-x64"
SERIAL = "emulator-5580"
CONSOLE_PORT = 5580
GUESTS = {"min": (28, 4096), "x86-28": (28, 4096), "apk29": (29, 4096), "apk30": (30, 4096),
          "tv36": (36, 4096), "apk37": (37, 16384)}


@dataclass(frozen=True)
class OwnedEmulator:
    adb: Path
    serial: str
    server_port: int
    environment: dict[str, str]
    guest_facts: dict[str, int | str]


def run_smoke(harness: Path, *, environment=None, **inputs) -> None:
    """Use the shared APK admission and installation proof."""
    command = [sys.executable, "-B", str(harness / "scripts/smoke-android-debug-apk.py")]
    for flag in ("universal_tv", "tv_dpad", "schema_149_upgrade"):
        if inputs.pop(flag, False):
            command.append("--" + flag.replace("_", "-"))
    for name, value in inputs.items():
        command.extend(("--" + name.replace("_", "-"), str(value)))
    subprocess.run(command, env=environment, check=True)


@contextmanager
def _owned_process(command, environment, log):
    windows = os.name == "nt"
    with log.open("xb") as stream:
        process = subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL,
                                   stdout=stream, stderr=subprocess.STDOUT,
                                   creationflags=subprocess.CREATE_NO_WINDOW if windows else 0)
        try:
            yield process
        finally:
            if process.poll() is None:
                if windows:
                    # The Windows launcher owns a separate QEMU child.
                    subprocess.run(["taskkill", "/pid", str(process.pid), "/t", "/f"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
                else:
                    process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)


def _private_port() -> int:
    with ExitStack() as stack:
        for port in (CONSOLE_PORT, CONSOLE_PORT + 1):
            listener = stack.enter_context(socket.socket())
            if os.name == "nt":
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            listener.bind(("127.0.0.1", port))
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def prepare_hosted_emulator(output: Path, *, image: str = "apk37") -> tuple[Path, Path, Path]:
    """Install the reviewed Linux emulator and the selected guest pin."""
    from .android_inputs import emulator_inputs, emulator_subset
    from .android_install import emulator_layout, install_emulator_inputs
    from .android_toolchain import fetch_emulator_inputs

    api, _page_size = GUESTS[image]
    images = (image,)
    inputs = emulator_subset(emulator_inputs(), images)
    cache = fetch_emulator_inputs(images=images).parent
    sdk = output / "tools/android-debug-emulator"
    install_emulator_inputs(cache, sdk, images=images)
    user_home = output / "tmp/android-debug-emulator"
    avd_home = user_home / "avd"
    avd = avd_home / f"{AVD}.avd"
    avd.mkdir(parents=True)
    (avd_home / f"{AVD}.ini").write_text(f"path={avd}\ntarget=android-{api}\n", encoding="utf-8")
    image_dir = sdk / emulator_layout(inputs)["system-image-" + image][1]
    settings = {
        "AvdId": AVD, "avd.ini.encoding": "UTF-8", "abi.type": "x86_64",
        "hw.cpu.arch": "x86_64", "hw.lcd.width": "1080", "hw.lcd.height": "1920",
        "hw.lcd.density": "420", "hw.gpu.enabled": "yes",
        "image.sysdir.1": f"{image_dir}/", "disk.dataPartition.size": "8G",
    }
    if image == "tv36":
        settings.update({"tag.id": "android-tv", "hw.lcd.width": "1920", "hw.lcd.height": "1080",
                         "hw.lcd.density": "213", "hw.dPad": "yes", "hw.keyboard": "no",
                         "hw.screen": "no-touch"})
    (avd / "config.ini").write_text("".join(f"{key}={value}\n" for key, value in settings.items()),
                                   encoding="utf-8")
    return sdk, user_home, avd_home


@contextmanager
def owned_emulator(*, output: Path, sdk: Path, user_home: Path, avd_home: Path,
                   directory: Path, avd: str, expected_api: int,
                   expected_page_size: int,
                   parse_auxv: Callable[[bytes], int] | None = None) -> Iterator[OwnedEmulator]:
    """Yield an identified read-only AVD on an isolated loopback ADB session."""
    output = output.resolve()
    if not all(path.resolve().is_relative_to(output) for path in (user_home, avd_home, directory)):
        raise ValueError("Select isolated Android state and logs below the output root")
    if (re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", avd) is None
            or type(expected_api) is not int or expected_api <= 0
            or type(expected_page_size) is not int or expected_page_size not in {4096, 16384}):
        raise ValueError("Select an AVD name and its expected Android API and page size")

    suffix = ".exe" if os.name == "nt" else ""
    adb = sdk / ("platform-tools/adb" + suffix)
    emulator = sdk / ("emulator/emulator" + suffix)
    locator = avd_home / f"{avd}.ini"
    if not adb.is_file() or not emulator.is_file() or not locator.is_file():
        raise RuntimeError(f"Install Android Emulator and platform-tools in {sdk}, then create {avd} in {avd_home}")
    if locator.is_symlink():
        raise RuntimeError("The selected AVD must reside in the isolated Android AVD home")
    avd_paths = [Path(line.removeprefix("path="))
                 for line in locator.read_text(encoding="utf-8-sig").splitlines() if line.startswith("path=")]
    if (len(avd_paths) != 1 or not avd_paths[0].is_absolute()
            or not avd_paths[0].resolve().is_relative_to(avd_home.resolve()) or not avd_paths[0].is_dir()):
        raise RuntimeError("The selected AVD must reside in the isolated Android AVD home")
    environment = dict(os.environ)
    for key in ("ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS", "ANDROID_SERIAL"):
        environment.pop(key, None)
    port = _private_port()
    environment.update(ANDROID_HOME=str(sdk), ANDROID_SDK_ROOT=str(sdk),
                       ANDROID_USER_HOME=str(user_home), ANDROID_EMULATOR_HOME=str(user_home),
                       ANDROID_AVD_HOME=str(avd_home), ANDROID_ADB_SERVER_PORT=str(port),
                       ADB_USB="0", ADB_MDNS="0", ADB_MDNS_AUTO_CONNECT="")
    accel = subprocess.run([emulator, "-accel-check"], env=environment, check=True,
                           capture_output=True, text=True, timeout=15)
    acceleration = accel.stdout.splitlines()
    if len(acceleration) < 3 or acceleration[:2] != ["accel:", "0"]:
        raise RuntimeError("Android emulator hardware acceleration is unavailable")
    installed = sdk / "emulator-inputs.json"
    if installed.is_file():
        # WHY: the checksum-verified Linux installation already identifies
        # its build. The desktop version probe can load Qt on a headless host.
        version = json.loads(installed.read_text(encoding="utf-8"))["assets"]["emulator"]["version"]
    else:
        emulator_info = subprocess.run([emulator, "-version"], env=environment, check=True,
                                       capture_output=True, text=True, timeout=15)
        match = re.search(r"Android emulator version ([0-9.]+)", emulator_info.stdout + emulator_info.stderr)
        if match is None:
            raise RuntimeError("Android emulator version could not be identified")
        version = match[1]
    directory.mkdir(parents=True, exist_ok=True)

    def command(*args, binary: bool = False):
        return subprocess.run([adb, "-P", str(port), "-s", SERIAL, *args], env=environment,
                              capture_output=True, text=not binary, timeout=10)

    adb_command = [adb, "-P", str(port), "server", "nodaemon"]
    emulator_command = [emulator, "-avd", avd, "-port", str(CONSOLE_PORT), "-no-window",
                        "-no-audio", "-no-snapshot", "-no-boot-anim", "-read-only",
                        "-accel", "on", "-gpu", "software", "-cores", "2", "-memory", "3072"]
    with _owned_process(adb_command, environment, directory / "adb.log") as server:
        for _ in range(30):
            if server.poll() is not None:
                raise RuntimeError(f"Owned ADB server exited during startup. Logs: {directory}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError(f"Owned ADB server did not open its loopback socket. Logs: {directory}")
        with _owned_process(emulator_command, environment, directory / "emulator.log") as guest:
            deadline = time.monotonic() + 240
            while time.monotonic() < deadline:
                if server.poll() is not None or guest.poll() is not None:
                    raise RuntimeError(f"Owned ADB or Android emulator exited during boot. Logs: {directory}")
                # WHY: the ADB transport can stall briefly during guest startup.
                # The outer deadline still bounds boot and later probes fail normally.
                with suppress(subprocess.TimeoutExpired):
                    if command("shell", "getprop", "sys.boot_completed").stdout.strip() == "1":
                        break
                time.sleep(1)
            else:
                raise RuntimeError(f"Android emulator did not finish booting. Logs: {directory}")
            if command("emu", "avd", "name").stdout.splitlines()[:1] != [avd]:
                raise RuntimeError("ADB selected a different virtual device")
            try:
                api = command("shell", "getprop", "ro.build.version.sdk").stdout.strip()
                if parse_auxv is None:
                    page_size = command("shell", "getconf", "PAGE_SIZE").stdout.strip()
                else:
                    # WHY: Android 9 lacks getconf PAGE_SIZE. Read the kernel fact
                    # without saving the auxiliary vector's process addresses.
                    auxv = command("exec-out", "cat", "/proc/self/auxv", binary=True)
                    auxv.check_returncode()
                    page_size = str(parse_auxv(auxv.stdout))
                image = command("shell", "getprop", "ro.build.fingerprint").stdout.strip()
                if ((api, page_size) != (str(expected_api), str(expected_page_size))
                        or re.fullmatch(r"[A-Za-z0-9_./:+-]{1,180}", image) is None):
                    raise RuntimeError(f"Select the API {expected_api} emulator image with {expected_page_size // 1024} KiB pages")
                yield OwnedEmulator(adb, SERIAL, port, environment, {
                    "api": int(api), "pageSizeBytes": int(page_size), "systemImageFingerprint": image,
                    "emulatorVersion": version, "accelerator": acceleration[2],
                })
            finally:
                with suppress(subprocess.TimeoutExpired):
                    command("emu", "kill")
                    guest.wait(timeout=15)


def boot_and_smoke(harness: Path, *, output: Path, sdk: Path, user_home: Path,
                   avd_home: Path, manifest: Path, report: Path,
                   source_sha: str | None = None, manifest_sha256: str | None = None,
                   certificate_sha256: str | None = None, image: str = "apk37",
                   universal_tv: bool = False, avd: str | None = None,
                   schema_149_upgrade: bool = False, abi: str | None = None) -> Path:
    """Verify a retained debug APK on one disposable, loopback-owned ADB session."""
    output = output.resolve()
    if (manifest.is_symlink() or not manifest.resolve().is_relative_to(output)
            or not report.resolve().is_relative_to(output) or report.exists()
            or not user_home.resolve().is_relative_to(output)
            or not avd_home.resolve().is_relative_to(output)):
        raise ValueError("Select a retained manifest, isolated Android state and new report below the output root")
    if not manifest.is_file() or manifest.stat().st_size > 65536:
        raise ValueError("Select a bounded debug APK manifest")
    raw = manifest.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    metadata = json.loads(raw)
    if not isinstance(metadata, dict) or not isinstance(metadata.get("buildIdentity"), dict):
        raise ValueError("Select a debug manifest with its build identity")
    source = metadata["buildIdentity"].get("sourceRevision")
    certificate = metadata.get("signerSha256")
    expected_api, expected_page_size = GUESTS[image]
    if schema_149_upgrade and (image != "min" or universal_tv):
        raise ValueError("Select the single-ABI Android 9 debug smoke for the schema upgrade fixture")
    tv_dpad = image == "tv36"
    x86_diagnostic = image == "x86-28"
    default_abi = "x86" if x86_diagnostic else "x86_64"
    if abi is None:
        abi = default_abi
    elif abi != default_abi and not (image == "apk30" and universal_tv and abi in {"arm64-v8a", "armeabi-v7a"}):
        raise ValueError("Select the guest ABI, or use an ARM ABI with --image apk30 --universal-tv")
    if (universal_tv and (image == "apk37" or x86_diagnostic)) or (tv_dpad and not universal_tv):
        raise ValueError("Select the matching development guest and universal TV APK")
    min_sdk = 28 if expected_api < 31 or tv_dpad else 31
    expected_abis = ["arm64-v8a", "x86_64", "armeabi-v7a"] if universal_tv else [default_abi]
    if (metadata.get("debug") is not True or metadata.get("abis") != expected_abis
            or metadata.get("minSdk") != min_sdk
            or not isinstance(source, str) or re.fullmatch(r"[0-9a-f]{40}", source) is None
            or not isinstance(certificate, str) or re.fullmatch(r"[0-9a-f]{64}", certificate) is None
            or (source_sha is not None and source != source_sha)
            or (manifest_sha256 is not None and digest != manifest_sha256)
            or (certificate_sha256 is not None and certificate != certificate_sha256)):
        raise ValueError("Select the exact retained debug APK for the requested guest and ABI inventory")

    parse_auxv = None
    if expected_api < 31:
        parse_auxv = run_path(str(harness / "emule_test_harness/android_guest_properties.py"))["page_size_from_auxv"]
        if x86_diagnostic:
            parse_auxv = partial(parse_auxv, word_bytes=4)
    with owned_emulator(output=output, sdk=sdk, user_home=user_home, avd_home=avd_home,
                        directory=report.parent, avd=avd or ("emulebb-smoke-x86" if x86_diagnostic else AVD),
                        expected_api=expected_api,
                        expected_page_size=expected_page_size, parse_auxv=parse_auxv) as session:
        sdk_selection = {"min_sdk": min_sdk, "universal_tv": universal_tv,
                         "expected_api": expected_api} if min_sdk == 28 else {}
        if tv_dpad:
            sdk_selection["tv_dpad"] = True
        run_smoke(harness, environment=session.environment, adb=session.adb, serial=session.serial,
                  server_port=session.server_port, manifest=manifest, manifest_sha256=digest,
                  source_sha=source, certificate_sha256=certificate, abi=abi, report=report,
                  schema_149_upgrade=schema_149_upgrade, **sdk_selection)
        with (report.parent / "emulator.json").open("x", encoding="utf-8") as stream:
            json.dump(session.guest_facts, stream, indent=2)
            stream.write("\n")
    return report
