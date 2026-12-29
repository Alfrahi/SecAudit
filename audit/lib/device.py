"""Device management: emulator-first, physical device as fallback.

Policy (per operator instruction): use an emulator whenever the app runs on
one.  Fall back to a USB device only when the app refuses to run in an
emulator (emulator detection, Play Integrity hardware attestation, etc.).
"""
from __future__ import annotations

import filecmp
import os
import re
import shlex
import signal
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

def adb(*args, serial: str | None = None, timeout: int = 120, check: bool = False,
        redact_output: bool = True):
    # adb joins everything after "shell" with spaces and the *device* shell
    # (mksh, or a toybox applet) re-interprets the joined line, so a value
    # interpolated into a shell command is shell syntax on the device, not a
    # plain argument.  Every APK-derived value (package, component, URI — a
    # crafted manifest can carry any string) must therefore be wrapped with
    # shlex.quote() at the call site: the single-quoted form it emits is
    # honoured by the device's mksh/toybox shells exactly like a POSIX shell
    # (inside single quotes nothing is interpreted; an embedded quote is
    # escaped as '\''), so metacharacters in an untrusted name can never
    # split the token or append a command.
    cmd = ["adb"]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    p = C.run(cmd, timeout=timeout, redact_output=redact_output)
    if check and p.returncode != 0:
        # Belt-and-braces: the wrapper already masks captured output by
        # default, and the failure text built here is operator-facing, so it
        # is masked again (idempotent) in case the caller opted out.
        raise C.StageUnavailable(
            f"adb {' '.join(args)} failed: {C.redact((p.stderr or '')[-300:])}")
    return p


def list_devices() -> list[dict]:
    # The listing is parsed positionally into serial/state values, so the
    # output must arrive byte-exact: opt out of boundary masking.
    p = adb("devices", "-l", redact_output=False)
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
    # AVD names are parsed line-by-line and drive boot selection, so the
    # output must arrive byte-exact: opt out of boundary masking.
    p = C.run([str(emu), "-list-avds"], timeout=60, redact_output=False)
    return [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip()]


def is_emulator(serial: str) -> bool:
    return serial.startswith("emulator-")


_BOOT_VALUE_FLAGS = ("-gpu", "-memory")


def _kill_pgid(pgid: int | None, proc: subprocess.Popen | None = None) -> None:
    """Kill a recorded process group (best-effort; POSIX kills the group).

    The pgid is captured right after Popen (``start_new_session`` makes the
    launcher its own group leader) so a *dead* leader's group members — e.g.
    a netsimd that outlived a SIGSEGV'd qemu — are still reached;
    re-deriving the pgid from the pid after the leader is reaped would not.
    On non-POSIX hosts there is no process-group kill (the same documented
    limitation as ``common.exec._kill_tree``): only the direct child is
    killed, when a proc handle was supplied.
    """
    if os.name == "posix":
        # start_new_session guarantees pgid == child pid, so a failed pgid
        # capture (reaped-leader race) can still target the child's group.
        target = pgid if pgid is not None else (proc.pid if proc is not None else None)
        if target is None:
            return
        try:
            os.killpg(target, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            pass
    elif proc is not None:  # pragma: no cover - non-POSIX
        try:
            proc.kill()
        except OSError:
            pass


def _raw_emulator_serial(before: set[str]) -> str | None:
    """Any emulator serial adb reports, regardless of state.

    ``list_devices()`` filters to state ``device``, but a booting emulator
    sits in adb's ``offline`` state first (measured ~8 s on this host) —
    for the cleanup decision that still counts as registered.  Raises
    ``C.StageUnavailable`` when the adb probe itself fails: the caller must
    distinguish "definitively absent" from "could not ask" — the probe only
    ever decides the fate of a live process, where the conservative action
    is to keep it.
    """
    p = adb("devices", timeout=10)
    if p.returncode != 0:
        # Operator-facing failure text: mask the tool tail (idempotent with
        # the wrapper boundary, so a caller opt-out cannot leak through).
        raise C.StageUnavailable(
            f"adb devices failed: {C.redact((p.stderr or '')[-200:])}")
    for line in (p.stdout or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("emulator-") and parts[0] not in before:
            return parts[0]
    return None


def _overlay_value(flags: list[str], key: str, value: str) -> None:
    """Replace ``key``'s value in ``flags`` in place (append the pair if absent)."""
    for j, flag in enumerate(flags):
        if flag == key and j + 1 < len(flags):
            flags[j + 1] = value
            return
    flags.extend([key, value])


def _merge_boot_flags(base: list[str], opts: list[str] | None,
                      headless: bool) -> tuple[list[str], bool]:
    """Merge caller ``opts`` over the default boot flags (pure; unit-tested).

    Returns ``(flags, effective_headless)``.  Defaults always survive: a
    caller flag with a value (``-gpu X``, ``-memory N``, or the
    ``-flag=value`` spelling) overlays the matching default's value instead
    of duplicating it; a *bare* value flag carries no information (the base
    pair always supplies one) and is dropped rather than shipped as invalid
    argv; unknown flags are appended verbatim; a default boolean re-supplied
    by the caller is not duplicated.  Everything after ``-qemu`` belongs to
    QEMU: it is appended verbatim *after* normalization, so the renderer
    guarantee never rewrites QEMU's own argv.  When the boot is effectively
    headless (``headless=True`` or ``-no-window`` supplied via opts), the
    guarantees hold regardless of argv shape: ``-no-window`` is present and
    every crashing ``-gpu guest`` occurrence is forced to ``host`` — never
    relying on the emulator's duplicate-flag precedence.  An explicit
    software renderer or ``-gpu auto`` is the caller's choice and is honored
    (only ``guest`` is the verified headless crasher on this build).
    """
    flags = list(base)
    unknown: list[str] = []
    qemu_tail: list[str] = []
    seen_bools: set = set()
    rest = list(opts or [])
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "-qemu":
            # Everything after -qemu is QEMU's own argv — never interpreted,
            # never normalized; appended after the guarantee passes below.
            qemu_tail.extend(rest[i:])
            break
        nxt = rest[i + 1] if i + 1 < len(rest) else None
        if tok in _BOOT_VALUE_FLAGS and nxt is not None and not nxt.startswith("-"):
            _overlay_value(flags, tok, nxt)
            i += 2
        elif tok.split("=", 1)[0] in _BOOT_VALUE_FLAGS and "=" in tok:
            key, _, val = tok.partition("=")
            if not val:
                # "-gpu=" / "-memory=" carry no value: the base pair already
                # supplies one — an empty overlay would ship invalid argv.
                i += 1
                continue
            _overlay_value(flags, key, val)
            i += 1
        elif tok in _BOOT_VALUE_FLAGS:
            # Bare value flag: the base pair already supplies the value.
            i += 1
        elif tok in ("-no-window", "-no-audio", "-no-snapshot-save"):
            # Booleans are idempotent: never ship a duplicate, whether the
            # occurrence comes from the defaults or from opts.
            if tok not in flags and tok not in seen_bools:
                seen_bools.add(tok)
                unknown.append(tok)
            i += 1
        else:
            unknown.append(tok)
            i += 1
    flags.extend(unknown)
    effective_headless = headless or "-no-window" in flags
    if effective_headless:
        if "-no-window" not in flags:
            flags.append("-no-window")
        j = 0
        while True:
            try:
                j = flags.index("-gpu", j)
            except ValueError:
                break
            if j + 1 < len(flags) and flags[j + 1] == "guest":
                flags[j + 1] = "host"
            j += 2
    flags.extend(qemu_tail)
    return flags, effective_headless


def boot_emulator(avd: str, opts: list[str] | None = None, timeout: int = 300,
                  headless: bool = False) -> str | None:
    """Boot an AVD.

    NOTE: on this host the emulator binary segfaults whenever it is started
    headless with SecAudit's ``-gpu guest`` renderer (the emulator's own
    documented modes are ``auto`` — its default — plus ``host``, ``software``,
    ``lavapipe``, ``swiftshader`` and ``swangle``; ``guest`` is this
    toolkit's explicit flag).  Headless boots need ``-gpu host`` — verified
    2026-12-16: boot completes in ~18 s, while ``-gpu guest -no-window``
    still SIGSEGVs, rc=139.  The defaults (``-no-snapshot-save``, ``-gpu``,
    ``-no-audio``, ``-memory``) always survive: custom ``opts`` overlay the
    matching default's value instead of replacing the flag set, and the
    headless guarantee is enforced on the merged argv (``-no-window``
    present, every ``-gpu guest`` forced to ``host`` — explicit software
    renderers and ``-gpu auto`` are the caller's choice and are not
    verified headless on this build).  Windowed boots work with either
    renderer and remain the default.  Returns the emulator serial on
    success; ``None`` when the emulator died or never registered with adb
    (that boot is killed — no orphans); or the serial of a *registered but
    not yet booted* emulator whose boot outlived ``timeout`` (a slow cold
    boot, left running) — the caller decides whether to wait on it.
    """
    emu = _emulator_bin()
    if not emu:
        raise C.StageUnavailable("emulator binary not found")
    extra = ["-no-snapshot-save", "-gpu", "guest", "-no-audio", "-memory", "4096"]
    flags, effective_headless = _merge_boot_flags(extra, opts, headless)
    cmd = [str(emu), "-avd", avd, *flags]
    C.log(f"booting emulator: {avd} "
          f"({'headless' if effective_headless else 'windowed'})")
    # Credential hygiene: the emulator's output is persisted to the boot log,
    # so its environment must not carry service credentials.  A headless
    # boot runs from a tight allowlist — which must still carry the display
    # session: `-gpu host` renders through the host GL stack and fails with
    # "Failed to open display" without DISPLAY/XAUTHORITY even in
    # -no-window mode (verified 2026-12-17).  A windowed boot keeps the host
    # session minus the credential variables.
    full_env = os_environ()
    if effective_headless:
        keep = ("PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL",
                "ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_SDK_HOME",
                "ANDROID_AVD_HOME", "ANDROID_USER_HOME", "ANDROID_PREFS_ROOT",
                # adb-server redirection (shared runners): without these the
                # child registers with the default server and the cleanup
                # probe would never see it.
                "ANDROID_ADB_SERVER_PORT", "ADB_SERVER_SOCKET",
                "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
                "XDG_SESSION_TYPE")
        env = {k: v for k, v in full_env.items() if k in keep}
    else:
        # Strip credential-shaped variables via the shared exec denylist: .env
        # is injected into os.environ, so any credential an operator adds must
        # not reach the emulator process either.
        env = {k: v for k, v in full_env.items() if not C.is_credential_env_key(k)}
    # Sanitise the AVD into a single safe path component (caller-supplied):
    # dots are folded too, so no ".." sequence can survive in the filename;
    # the time suffix keeps a same-process re-boot from truncating the log
    # of a previous boot whose emulator may still be running.
    safe_avd = re.sub(r"[^A-Za-z0-9_-]", "_", avd) or "avd"
    log_path = C.work_dir() / f"emulator-boot-{safe_avd}-{time.time_ns()}.log"
    # Snapshot before launching: a serial that registers between Popen and the
    # first poll would look "not fresh" and we would probe the wrong device.
    before = {d["serial"] for d in list_devices()}
    proc = None
    booted = False
    serial = None
    registered = False
    left_running = None
    pgid = None
    err_fh = None
    try:
        # The emulator's own output is the only diagnosable signal when a
        # renderer fails (e.g. -gpu host on a GPU-less host) — keep it.
        # Diagnosability is best-effort: an unwritable work dir degrades to
        # DEVNULL instead of failing the boot, and the file is operator-only
        # (0600) and never follows a pre-planted symlink.
        fd = None
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(log_path, open_flags, 0o600)
            err_fh = os.fdopen(fd, "wb")
        except (OSError, AttributeError):
            if fd is not None:
                os.close(fd)
            err_fh = None
            log_path = None
        proc = C.spawn_detached(
            cmd,
            stdout=err_fh if err_fh is not None else subprocess.DEVNULL,
            stderr=subprocess.STDOUT if err_fh is not None else subprocess.DEVNULL,
            cwd=str(C.ROOT),
            env=env,
            inherit_env=False,
        )
        # start_new_session makes the launcher its own group leader: record
        # the pgid now, while the pid is alive, so failure cleanup can kill
        # the whole group even after the leader is reaped.
        if os.name == "posix":
            try:
                pgid = os.getpgid(proc.pid)
            except OSError:
                pgid = None
        # adb only hands out emulator-5554 when the port is free; if another
        # emulator already holds it the new one gets 5556+.  Watch for the
        # serial the freshly booted emulator actually received instead of
        # assuming 5554.
        deadline = time.time() + timeout
        while time.time() < deadline:
            if proc.poll() is not None:
                # Dead (e.g. the renderer SIGSEGV — it kills the process in
                # about a second): stop polling adb for the rest of the
                # window; the finally reports the exit code.
                break
            fresh = [d["serial"] for d in list_devices()
                     if is_emulator(d["serial"]) and d["serial"] not in before]
            if fresh:
                serial = fresh[0]
                # adb actually sees the emulator: a slow boot is recoverable,
                # a hung one is not — this is the cleanup discriminator.
                registered = True
            elif serial is None and "emulator-5554" not in before:
                serial = "emulator-5554"
            if serial:
                p = adb("-s", serial, "shell", "getprop", "sys.boot_completed", timeout=30)
                if "1" in (p.stdout or ""):
                    booted = True
                    break
            time.sleep(3)
    finally:
        if err_fh is not None:
            err_fh.close()
        if not booted and proc is not None:
            where = f"; see {log_path}" if log_path else ""
            if proc.poll() is not None:
                # Died during boot — in-loop or inside the final poll window
                # (the old code lost that case silently).  POSIX signal
                # deaths report negative rc; show the conventional 128+n.
                # The group may still hold live members (e.g. netsimd): kill
                # it via the pgid recorded while the leader was alive.
                rc = proc.returncode
                rc_disp = 128 - rc if isinstance(rc, int) and rc < 0 else rc
                _kill_pgid(pgid, proc)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
                C.warn(f"emulator exited during boot (rc={rc_disp}){where}")
            else:
                # Still alive at the deadline: adb's offline state counts as
                # registered (a booting emulator sits offline first —
                # list_devices() would not see it yet).
                try:
                    seen = _raw_emulator_serial(before)
                    probe_ok = True
                except Exception:
                    # A transient adb failure (another job ran adb
                    # kill-server, say) must not decide a live process's
                    # fate: fail open and leave the emulator running.
                    seen, probe_ok = None, False
                    C.warn(f"cleanup probe failed; leaving the emulator "
                           f"running{where}")
                registered = registered or (probe_ok and seen is not None)
                # start_new_session makes the launcher its own group leader,
                # so Popen.terminate() would signal only that PID and leave
                # the QEMU child holding the serial/port: kill the group.
                if probe_ok and not registered:
                    # Never registered with adb (in any state) — a hung
                    # boot, no recoverable state: no orphans on a shared
                    # host.
                    _kill_pgid(pgid, proc)
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        pass
                    C.warn(f"emulator never registered with adb; killed{where}")
                else:
                    # Registered but outlived the boot window (or the probe
                    # could not tell) — likely a slow cold boot (§4), still
                    # recoverable: left running, and its serial is returned
                    # so select_device() can wait on that exact emulator.
                    left_running = serial or seen
                    who = left_running if left_running else \
                        "(serial unknown — check adb devices)"
                    C.warn(f"emulator {who} did not report boot "
                           "completed within the boot window; left running")
    if not booted:
        return left_running
    time.sleep(3)
    return serial


def os_environ() -> dict:
    import os

    return dict(os.environ)


def _wait_boot_completed(serial: str, grace: float) -> bool:
    """Poll ``sys.boot_completed`` for up to ``grace`` seconds."""
    deadline = time.time() + grace
    while time.time() < deadline:
        p = adb("-s", serial, "shell", "getprop", "sys.boot_completed", timeout=30)
        if "1" in (p.stdout or ""):
            return True
        C.log(f"waiting for emulator {serial} to finish booting "
              f"({max(0, int(deadline - time.time()))}s of grace left)")
        time.sleep(3)
    return False


def select_device(prefer_emulator: bool = True, avd: str = "Root",
                  cfg: C.Config | dict | None = None) -> str | None:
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
        c = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else C.load_config()))
        dev = c.get("device", {}) if isinstance(c.get("device"), dict) else {}
        try:
            boot_timeout = int(dev.get("boot_timeout_sec") or 300)
        except (TypeError, ValueError):
            boot_timeout = 300
        boot_timeout = max(30, min(boot_timeout, 900))
        # Config validation is warn-only: a mistyped value must degrade, not
        # crash device selection (same posture as install_flags() below).
        headless_raw = dev.get("emulator_headless", False)
        if isinstance(headless_raw, bool):
            headless = headless_raw
        elif isinstance(headless_raw, str) and headless_raw.strip().lower() in (
                "true", "1", "yes", "on"):
            headless = True
        elif isinstance(headless_raw, str) and headless_raw.strip().lower() in (
                "false", "0", "no", "off"):
            headless = False
        else:
            C.warn(f"invalid device.emulator_headless={headless_raw!r}; using false")
            headless = False
        gpu = dev.get("emulator_gpu")
        if not isinstance(gpu, str):
            if gpu is not None:
                C.warn(f"invalid device.emulator_gpu={gpu!r}; ignoring")
            gpu = ""
        if gpu.startswith("-"):
            # A renderer value is a plain name: a flag-shaped value would be
            # misparsed by the boot-flag merger (e.g. silently enabling
            # headless via -no-window).
            C.warn(f"ignoring device.emulator_gpu {gpu!r}: renderer names do not start with '-'")
            gpu = ""
        avds = emulator_avds()
        want = avd if avd in avds else (avds[0] if avds else None)
        if want:
            serial = boot_emulator(want, timeout=boot_timeout, headless=headless,
                                   opts=(["-gpu", gpu] if gpu else None))
            if serial and _wait_boot_completed(serial, min(boot_timeout, 60)):
                return serial
            if serial:
                # A left-running emulator that is still not booted after the
                # bounded recovery grace: kept for the next run, not killed.
                C.warn(f"emulator {serial} still booting after the recovery "
                       "window; left running")
            else:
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
        C.warn(f"adb {verb} failed: {C.redact(detail[-300:])}")
        return False
    return True


def pkg_installed(serial: str, pkg: str, *, timeout: int = 60) -> bool:
    # Pre-install probe: Android has not validated the package-name grammar
    # yet, so pkg here is untrusted APK-derived data reaching a device shell.
    p = adb("-s", serial, "shell", "pm", "path", shlex.quote(pkg),
            timeout=max(1, int(timeout)))
    return p.returncode == 0 and "package:" in (p.stdout or "")


def uninstall(serial: str, pkg: str) -> bool:
    p = adb("-s", serial, "uninstall", pkg, timeout=120)
    if p.returncode == 0:
        C.log(f"uninstalled {pkg}")
        return True
    C.warn(f"uninstall failed for {pkg}: "
           f"{C.redact((p.stderr or p.stdout or '').strip()[:200])}")
    return False


def clear_data(serial: str, pkg: str) -> None:
    adb("-s", serial, "shell", "pm", "clear", shlex.quote(pkg), timeout=120)


def screen(serial: str, out: Path) -> bool:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(out, "wb") as fh:
            r = C.run(
                ["adb", "-s", serial, "exec-out", "screencap", "-p"],
                stdout_file=fh,
                capture=False,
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


def emulator_status(avd: str | None = None) -> dict:
    """Return emulator binary, AVD list, target AVD validity, and connected devices."""
    emu_bin = _emulator_bin()
    avds = emulator_avds()
    target_avd = str(avd or "").strip()
    target_found = (target_avd in avds) if target_avd else bool(avds)
    devs = list_devices()
    emulators = [d["serial"] for d in devs if is_emulator(d["serial"])]
    return {
        "emulator_bin": emu_bin,
        "avds": avds,
        "target_avd": target_avd,
        "target_avd_found": target_found,
        "devices": [d["serial"] for d in devs],
        "running_emulators": emulators,
    }
