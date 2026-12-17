"""Android launch, process discovery, and Frida/Gadget attach helpers."""
from __future__ import annotations

import re
import shlex
import time
from pathlib import Path
from typing import Any

from .. import common as C
from .. import device as D
from .. import dynamic as DYN


def _launchable_activity(inv: dict) -> str | None:
    """The manifest's launchable-activity, as recorded by the inventory stage.

    `badging.lines` maps each `aapt dump badging` prefix to its remainders, so
    the value is `name='...'` *without* the `launchable-activity:` prefix.
    """
    lines = ((inv.get("badging") or {}).get("lines") or {})
    values = lines.get("launchable-activity") or []
    for line in values if isinstance(values, list) else [values]:
        m = re.search(r"name='([^']+)'", str(line))
        if m:
            return m.group(1)
    return None


def _launch_app(serial: str, package: str, activity: str | None) -> None:
    """Ensure the launch activity is running if process resume did not start it."""
    time.sleep(0.5)
    chk = D.adb("-s", serial, "shell", "dumpsys", "activity", "activities", timeout=30)
    if any(package in line and ("ResumedActivity" in line or "topResumedActivity" in line)
           for line in (chk.stdout or "").splitlines()):
        return
    if activity:
        D.adb("-s", serial, "shell", "am", "start", "-n",
              shlex.quote(f"{package}/{activity}"), timeout=60)
    else:
        # No launch activity in the inventory: let ActivityPicker decide.
        D.adb("-s", serial, "shell", "monkey", "-p", shlex.quote(package),
              "-c", "android.intent.category.LAUNCHER", "1", timeout=60)

def _discover_target_processes(serial: str, package: str) -> list[dict[str, Any]]:
    """List running processes belonging to ``package`` (companion/:remote/WebView sandboxes)."""
    out: list[dict[str, Any]] = []
    seen_pids: set[int] = set()
    try:
        ps_res = D.adb(
            "-s", serial, "shell", "ps", "-A", "-o", "UID,PID,PPID,NAME",
            timeout=15,
        )
        rows = (ps_res.stdout or "").splitlines() if getattr(ps_res, "returncode", 1) == 0 else []
    except Exception:
        rows = []

    parsed_rows: list[tuple[str, int, int | None, str]] = []
    target_uids: set[str] = set()
    for line in rows:
        parts = line.strip().split()
        if len(parts) < 4:
            continue
        uid, pid_s, ppid_s, name = parts[0], parts[1], parts[2], parts[-1]
        if not pid_s.isdigit():
            continue
        pid_i = int(pid_s)
        ppid_i = int(ppid_s) if ppid_s.isdigit() else None
        parsed_rows.append((uid, pid_i, ppid_i, name))
        if name == package or name.startswith(package + ":"):
            target_uids.add(uid)

    for uid, pid_i, ppid_i, name in parsed_rows:
        name_low = name.lower()
        is_target = (name == package or name.startswith(package + ":"))
        is_isolated_webview = "sandboxed_process" in name_low and (
            "webview" in name_low or package in name
        )
        is_uid_sandbox = (
            uid in target_uids
            and ("sandboxed_process" in name_low or "webview" in name_low)
        )
        if (is_target or is_uid_sandbox or is_isolated_webview) and pid_i not in seen_pids:
            seen_pids.add(pid_i)
            out.append({"pid": pid_i, "ppid": ppid_i, "uid": uid, "name": name})

    if not out:
        try:
            probe = D.adb("-s", serial, "shell", "pidof", shlex.quote(package), timeout=15)
            stdout = (probe.stdout or "").strip() if getattr(probe, "returncode", 1) == 0 else ""
            for tok in stdout.split():
                if tok.isdigit():
                    pid_i = int(tok)
                    if pid_i not in seen_pids:
                        seen_pids.add(pid_i)
                        out.append({"pid": pid_i, "ppid": None, "uid": "", "name": package})
        except Exception:
            pass
    return sorted(out, key=lambda r: int(r["pid"]))


def _resolve_process_identity(serial: str, pid: int) -> tuple[str, str] | None:
    """UID and NAME for one pid, via a bounded ``ps -p`` (None on any failure).

    Used by the child-added handler to classify a forked child before deciding
    whether to instrument it; a single-row query keeps the callback cheap.
    """
    try:
        res = D.adb(
            "-s", serial, "shell", "ps", "-p", str(int(pid)), "-o", "UID,NAME=",
            timeout=5,
        )
    except Exception:
        return None
    if getattr(res, "returncode", 1) != 0:
        return None
    parts = (res.stdout or "").strip().split(None, 1)
    if len(parts) != 2:
        return None
    return parts[0], parts[1].strip()


def _is_sandboxed_renderer(row: tuple[str, str] | None, ident: str = "") -> bool:
    """True when a child process is a WebView/Chromium sandboxed renderer.

    Attaching to these wedges frida-server (isolated-process ptrace never
    answers), freezing the app at WebView creation - so the child-added
    handler must resume them without instrumenting.  Name-based first
    (``sandboxed_process``), with the Android isolated-uid range (>= 99000)
    as the fallback; an unresolvable child is never classified as a renderer
    on a guess alone.
    """
    name = ((row[1] if row else "") or ident or "").lower()
    if "sandboxed_process" in name:
        return True
    if not row:
        return False
    try:
        return int(row[0]) >= 99000
    except ValueError:
        return False


def _merge_discovered_processes(
    observed: dict[int, dict[str, Any]],
    rows: list[dict[str, Any]],
) -> None:
    for row in rows:
        pid_i = int(row["pid"])
        prev = observed.get(pid_i)
        if prev is None:
            observed[pid_i] = dict(row)
        else:
            if row.get("name") and (not prev.get("uid") or ":" in str(row.get("name"))):
                prev["name"] = row["name"]
            if row.get("uid") and not prev.get("uid"):
                prev["uid"] = row["uid"]
            if row.get("ppid") is not None and prev.get("ppid") is None:
                prev["ppid"] = row["ppid"]


def _attach_android_target(
    frida_mod: Any,
    dev: Any,
    serial: str,
    package: str,
    activity: str | None,
    base: Path,
) -> tuple[Any, Any, int, int | None, int | None, tuple[Any, str] | None]:
    """Attach to an already-running Android app or Frida-Gadget without ``frida-server``."""
    gadget_meta = C.read_json(base / "gadget" / "gadget.json") or {}
    gadget_port = int(gadget_meta.get("port") or 27042)
    gadget_host = str(gadget_meta.get("listen_host") or "127.0.0.1").strip() or "127.0.0.1"
    if gadget_host != "127.0.0.1":
        C.warn(
            f"gadget.json listen_host is {gadget_host!r}; "
            f"adb forward connects to device 127.0.0.1:{gadget_port}"
        )
    forward_port: int | None = None
    remote_cleanup: tuple[Any, str] | None = None

    def _poll_pid(attempts: int = 8) -> int | None:
        for idx in range(attempts):
            probe = D.adb("-s", serial, "shell", "pidof", shlex.quote(package), timeout=15)
            tokens = [int(tok) for tok in (probe.stdout or "").strip().split() if tok.isdigit()]
            if tokens:
                return tokens[0]
            if idx + 1 < attempts:
                time.sleep(0.5)
        return None

    pid = _poll_pid(attempts=1)
    if pid is None:
        C.log(f"{package} not running on {serial}; launching before attach")
        DYN._launch_app(serial, package, activity)
        pid = _poll_pid(attempts=10)

    def _raw_sess_pid(sess_obj) -> int | None:
        raw_p = getattr(sess_obj, "pid", None)
        if isinstance(raw_p, int) and not isinstance(raw_p, bool):
            return int(raw_p)
        return None

    # 1. Try attaching on the selected Frida device first (works with frida-server or USB Gadget).
    if dev is not None:
        targets: list[int | str] = ([pid] if pid is not None else []) + [package, "Gadget"]
        for target in targets:
            try:
                if target == "Gadget" and pid is None:
                    C.warn(f"attaching by process name 'Gadget' on {serial}; ensure only {package} Gadget is active")
                sess = dev.attach(target)
                raw_pid = _raw_sess_pid(sess)
                eff_pid = int(pid) if (pid is not None and int(pid) > 0) else (raw_pid or 0)
                return dev, sess, eff_pid, raw_pid, None, None
            except Exception:
                continue

    # 2. Fall back to loopback adb-forwarded Frida-Gadget socket on non-rooted devices.
    fwd = D.adb("-s", serial, "forward", f"tcp:{gadget_port}", f"tcp:{gadget_port}", timeout=20)
    if getattr(fwd, "returncode", 1) == 0:
        forward_port = gadget_port
        remote_addr = f"127.0.0.1:{gadget_port}"
        try:
            mgr = frida_mod.get_device_manager()
            rdev = None
            added_remote = False
            enum_fn = getattr(mgr, "enumerate_devices", None)
            if callable(enum_fn):
                devs = enum_fn()
                if isinstance(devs, (list, tuple)):
                    for cand in devs:
                        cid = str(getattr(cand, "id", "") or "")
                        cname = str(getattr(cand, "name", "") or "")
                        if remote_addr in cid or cid == f"socket@{remote_addr}" or cname == remote_addr:
                            rdev = cand
                            break
            if rdev is None:
                rdev = mgr.add_remote_device(remote_addr)
                added_remote = True
                remote_cleanup = (mgr, remote_addr)
            for target in ("Gadget", package):
                try:
                    if target == "Gadget" and pid is None:
                        C.warn(f"attaching via forwarded Gadget on {remote_addr}; verify {package} foreground target")
                    sess = rdev.attach(target)
                    raw_pid = _raw_sess_pid(sess)
                    eff_pid = int(pid) if (pid is not None and int(pid) > 0) else (raw_pid or 0)
                    return rdev, sess, eff_pid, raw_pid, forward_port, remote_cleanup
                except Exception:
                    continue
            if added_remote and callable(getattr(mgr, "remove_remote_device", None)):
                try:
                    mgr.remove_remote_device(remote_addr)
                except Exception:
                    pass
                remote_cleanup = None
        except Exception:
            pass
    if forward_port is not None:
        try:
            D.adb("-s", serial, "forward", "--remove", f"tcp:{forward_port}", timeout=15)
        except Exception:
            pass
    raise RuntimeError(
        f"could not attach to {package} or Frida-Gadget on {serial} "
        "(launch the Gadget-patched APK or start frida-server)"
    )
