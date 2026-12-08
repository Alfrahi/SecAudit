"""Device management: emulator-first, physical device as fallback.

Policy (per operator instruction): use an emulator whenever the app runs on
one.  Fall back to a USB device only when the app refuses to run in an
emulator (emulator detection, Play Integrity hardware attestation, etc.).
"""
from __future__ import annotations

import filecmp
import re
import subprocess
import time
from pathlib import Path

from . import common as C

_ABI_CANONICAL = {
    "arm64-v8a": "arm64-v8a",
    "arm64_v8a": "arm64-v8a",
    "armeabi-v7a": "armeabi-v7a",
    "armeabi_v7a": "armeabi-v7a",
    "armeabi": "armeabi",
    "x86_64": "x86_64",
    "x86-64": "x86_64",
    "x86": "x86",
    "mips64": "mips64",
    "mips": "mips",
}
_SPLIT_ABI_RE = re.compile(
    r"(?:^|[._-])(arm64[-_]v8a|armeabi[-_]v7a|armeabi|x86_64|x86-64|x86|mips64|mips)\.apk$",
    re.IGNORECASE,
)

def adb(*args, serial: str | None = None, timeout: int = 120, check: bool = False):
    cmd = ["adb"]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    p = C.run(cmd, timeout=timeout)
    if check and p.returncode != 0:
        raise C.StageUnavailable(f"adb {' '.join(args)} failed: {p.stderr[-300:]}")
    return p


def list_devices() -> list[dict]:
    p = adb("devices", "-l")
    out = []
    for line in (p.stdout or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            out.append({"serial": parts[0], "raw": line})
    return out


def _emulator_bin() -> str | None:
    return C.find_sdk_tool("emulator")


def emulator_avds() -> list[str]:
    emu = _emulator_bin()
    if not emu or not Path(emu).exists():
        return []
    p = C.run([str(emu), "-list-avds"], timeout=60)
    return [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip()]


def is_emulator(serial: str) -> bool:
    return serial.startswith("emulator-")


def boot_emulator(avd: str, opts: list[str] | None = None, timeout: int = 300,
                  headless: bool = False) -> str | None:
    """Boot an AVD.

    NOTE: on this host the emulator binary segfaults whenever it is started
    with -no-window (headless), regardless of AVD.  Windowed boots work
    reliably, so that is the default; pass headless=True at your own risk.
    """
    emu = _emulator_bin()
    if not emu:
        raise C.StageUnavailable("emulator binary not found")
    extra = ["-no-snapshot-save", "-gpu", "guest", "-no-audio", "-memory", "4096"]
    if headless:
        extra.append("-no-window")
    cmd = [str(emu), "-avd", avd, *(opts or extra)]
    C.log(f"booting emulator: {avd} ({'headless' if headless else 'windowed'})")
    env = dict(os_environ())
    # Snapshot before launching: a serial that registers between Popen and the
    # first poll would look "not fresh" and we would probe the wrong device.
    before = {d["serial"] for d in list_devices()}
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, cwd=str(C.ROOT), env=env)
    # adb only hands out emulator-5554 when the port is free; if another
    # emulator already holds it the new one gets 5556+.  Watch for the serial
    # the freshly booted emulator actually received instead of assuming 5554.
    serial = None
    deadline = time.time() + timeout
    booted = False
    while time.time() < deadline:
        fresh = [d["serial"] for d in list_devices()
                 if is_emulator(d["serial"]) and d["serial"] not in before]
        if fresh:
            serial = fresh[0]
        elif serial is None and "emulator-5554" not in before:
            serial = "emulator-5554"
        if serial:
            p = adb("-s", serial, "shell", "getprop", "sys.boot_completed", timeout=30)
            if "1" in (p.stdout or ""):
                booted = True
                break
        time.sleep(3)
    if not booted:
        C.warn("emulator did not report boot completed")
        return None
    time.sleep(3)
    return serial


def os_environ() -> dict:
    import os

    return dict(os.environ)


def select_device(prefer_emulator: bool = True, avd: str = "Root") -> str | None:
    devices = list_devices()
    if devices:
        if prefer_emulator:
            for d in devices:
                if is_emulator(d["serial"]):
                    C.ok(f"using emulator {d['serial']}")
                    return d["serial"]
        for d in devices:
            C.ok(f"using device {d['serial']}")
            return d["serial"]
    if prefer_emulator:
        avds = emulator_avds()
        want = avd if avd in avds else (avds[0] if avds else None)
        if want:
            serial = boot_emulator(want)
            if serial:
                return serial
            C.warn("emulator boot failed")
    C.warn("no device/emulator available")
    return None


def root_state(serial: str) -> str:
    p = adb("-s", serial, "shell", "id", timeout=60)
    if "uid=0(" in (p.stdout or ""):
        return "root"
    p = adb("-s", serial, "shell", "su", "-c", "id", timeout=60)
    if "uid=0(" in (p.stdout or ""):
        return "su-root"
    return "no-root"


def run_root(serial: str, cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
    if root_state(serial) == "no-root":
        return adb("-s", serial, "shell", cmd, timeout=timeout)
    return adb("-s", serial, "shell", "su", "-c", cmd, timeout=timeout)


def install_flags(cfg: C.Config | dict | None = None) -> list[str]:
    """Read `adb install` flags from config.
    """
    import shlex

    raw = C.as_config(cfg).get("device", {}).get("install_flags", "-r -t")
    if isinstance(raw, str):
        return shlex.split(raw)
    if isinstance(raw, (list, tuple)):
        return [str(v) for v in raw if str(v).strip()]
    C.warn(f"invalid device.install_flags={raw!r}; using '-r -t'")
    return ["-r", "-t"]


def _split_abi(path: Path) -> str | None:
    m = _SPLIT_ABI_RE.search(path.name)
    if not m:
        return None
    return _ABI_CANONICAL.get(m.group(1).lower())


def _device_abis(serial: str) -> list[str]:
    for prop in ("ro.product.cpu.abilist", "ro.product.cpu.abi"):
        p = adb("-s", serial, "shell", "getprop", prop, timeout=15)
        if p.returncode == 0:
            raw = (p.stdout or "").strip()
            abis = [
                _ABI_CANONICAL[tok.strip().lower()]
                for tok in raw.split(",")
                if tok.strip().lower() in _ABI_CANONICAL
            ]
            if abis:
                return abis
    return []


def _filter_splits_for_device(serial: str, splits: list[Path]) -> list[Path]:
    """Filter out conflicting ABI splits when multiple ABIs exist in a split folder."""
    base, rest = splits[0], splits[1:]
    distinct_abis = {abi for p in rest if (abi := _split_abi(p)) is not None}
    if len(distinct_abis) <= 1:
        return splits
    dev_abis = _device_abis(serial)
    chosen = next((abi for abi in dev_abis if abi in distinct_abis), None)
    if chosen:
        filtered = [p for p in rest if _split_abi(p) in (None, chosen)]
        C.log(f"filtered multi-ABI splits for {serial} to {chosen}")
        return [base, *filtered]
    C.warn(
        f"multiple ABI splits found ({', '.join(sorted(distinct_abis))}) "
        "and device ABI could not be matched; passing all splits to adb"
    )
    return splits


def _split_apks_for(apk: Path) -> list[Path] | None:
    """Return split APKs for a single APK file, or ``None`` when none exist.

    For ``/path/to/foo.apk`` look for a sibling folder ``/path/to/foo/`` that
    holds the split APKs (e.g. from an app bundle or ``adb pull``).  Any base
    APK inside the sibling folder (``base.apk``, ``base-master.apk``, or
    ``foo.apk``) is excluded so *apk* itself is always used as the base APK
    without duplicating it.  ``None`` keeps callers on the plain ``adb install``
    path when no split APKs exist.
    """
    apk = Path(apk)
    if not apk.is_file() or apk.suffix.lower() != ".apk":
        return None
    split_dir = apk.with_name(apk.stem)
    if not split_dir.is_dir():
        return None
    dir_apks = sorted(
        p for p in split_dir.iterdir()
        if p.is_file() and p.suffix.lower() == ".apk" and p.resolve() != apk.resolve()
    )
    if not dir_apks:
        return None
    base_names = {"base.apk", "base-master.apk", apk.name.lower()}
    base_in_dir = [p for p in dir_apks if p.name.lower() in base_names]
    other_splits = [p for p in dir_apks if p.name.lower() not in base_names]
    if not other_splits:
        return None
    for b in base_in_dir:
        try:
            same = b.stat().st_size == apk.stat().st_size and filecmp.cmp(
                str(apk), str(b), shallow=False
            )
        except OSError:
            same = True
        if not same:
            C.warn(
                f"split folder {split_dir.name}/ contains {b.name} which differs from "
                f"{apk.name}; using caller target {apk.name} as base APK"
            )
    return [apk, *other_splits]


def install(serial: str, apk: Path, downgrade: bool | None = None,
            cfg: C.Config | dict | None = None, *, timeout: int = 300) -> bool:
    # NOTE: --allow-downgrade is a `pm install` flag, not an `adb install` one;
    # passing it here makes adb fail with a PackageManager stack trace.
    apk = Path(apk)
    flags = install_flags(cfg=cfg)
    if downgrade is True and "-d" not in flags:
        flags.append("-d")
    elif downgrade is False and "-d" in flags:
        flags = [f for f in flags if f != "-d"]
    step_timeout = max(1, int(timeout))
    splits = _split_apks_for(apk)
    if splits:
        splits = _filter_splits_for_device(serial, splits)
        C.log(f"installing {len(splits)} split APKs from {apk.with_name(apk.stem).name}/ on {serial}")
        p = adb("-s", serial, "install-multiple", *flags,
                *[str(s) for s in splits], timeout=step_timeout)
        verb = "install-multiple"
    else:
        p = adb("-s", serial, "install", *flags, str(apk), timeout=step_timeout)
        verb = "install"
    if p.returncode != 0 or "Success" not in (p.stdout or ""):
        detail = "\n".join(
            part for part in ((p.stdout or "").strip(), (p.stderr or "").strip()) if part
        )
        C.warn(f"adb {verb} failed: {detail[-300:]}")
        return False
    return True


def pkg_installed(serial: str, pkg: str, *, timeout: int = 60) -> bool:
    p = adb("-s", serial, "shell", "pm", "path", pkg, timeout=max(1, int(timeout)))
    return p.returncode == 0 and "package:" in (p.stdout or "")


def uninstall(serial: str, pkg: str) -> bool:
    p = adb("-s", serial, "uninstall", pkg, timeout=120)
    if p.returncode == 0:
        C.log(f"uninstalled {pkg}")
        return True
    C.warn(f"uninstall failed for {pkg}: {(p.stderr or p.stdout or '').strip()[:200]}")
    return False


def clear_data(serial: str, pkg: str) -> None:
    adb("-s", serial, "shell", "pm", "clear", pkg, timeout=120)


def screen(serial: str, out: Path) -> bool:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(out, "wb") as fh:
            r = subprocess.run(
                ["adb", "-s", serial, "exec-out", "screencap", "-p"],
                stdout=fh,
                stderr=subprocess.DEVNULL,
                timeout=60,
            )
        if r.returncode != 0:
            C.warn(f"screencap failed with exit code {r.returncode}")
            return False
        if not out.exists() or out.stat().st_size == 0:
            C.warn("screencap output file is empty")
            return False
        return True
    except Exception as exc:
        C.warn(f"screencap failed: {exc}")
        return False


def push_ca(serial: str, pem: Path, name: str = "9a5ba575.0") -> bool:
    """Install a CA into the emulator system trust store (requires writable
    system and root).  Only ever done on our own emulator."""
    if root_state(serial) == "no-root":
        C.warn("no root: cannot install system CA")
        return False
    remount_rw = run_root(serial, "mount -o rw,remount /")
    if remount_rw.returncode != 0:
        C.warn("CA install step failed: mount -o rw,remount /")
        return False
    for step in (f"push {pem} /system/etc/security/cacerts/{name}",
                 f"chmod 644 /system/etc/security/cacerts/{name}",
                 f"chown root:root /system/etc/security/cacerts/{name}"):
        if step.startswith("push "):
            p = adb("-s", serial, *step.split(), timeout=60)
        else:
            p = run_root(serial, step)
        if p.returncode != 0:
            C.warn(f"CA install step failed: {step}")
            return False
    remount_ro = run_root(serial, "mount -o ro,remount /")
    if remount_ro.returncode != 0:
        C.warn("CA install step failed: mount -o ro,remount /")
        return False
    return True
