"""Preflight: verify every dependency before an audit starts."""
from __future__ import annotations

import os
import re
from pathlib import Path

from . import common as C
from . import device as D

CHECKS: list[tuple[str, str]] = []


def detect_tool_version(tool_name: str, path: Path | str, cfg: C.Config | dict | None = None) -> str | None:
    """Detect version string of a tools/-installed or system tool."""
    p = Path(path)
    if not p.exists():
        return None
    try:
        if tool_name == "apktool":
            java = C.java_bin()
            # Version banners are parsed for the recorded tool_versions, so
            # the capture must stay byte-exact (masking opt-out).
            res = C.run([java, "-jar", str(p), "--version"], timeout=15,
                        redact_output=False)
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip().splitlines()[-1].strip()
        elif tool_name == "jadx":
            res = C.run([str(p.resolve()), "--version"], timeout=15,
                        redact_output=False)
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip().splitlines()[-1].strip()
        elif tool_name == "dependency-check":
            res = C.run([str(p.resolve()), "--version"], timeout=15,
                        redact_output=False)
            m = re.search(r"version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", (res.stdout or "") + (res.stderr or ""))
            if m:
                return m.group(1)
        elif tool_name == "zap":
            zap_dir = p.parent if p.is_file() else p
            jars = list(zap_dir.glob("zap-*.jar"))
            if jars:
                m = re.search(r"zap-(\d+\.\d+\.\d+)\.jar", jars[0].name)
                if m:
                    return m.group(1)
    except Exception:
        pass
    return None


def check(name: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append((name, ("PASS" if ok else "FAIL"), detail))
    return ok


def _java_ok() -> bool:
    jdk = C.java_bin()
    if Path(jdk).exists():
        return check("java", True, jdk)
    return check("java", False, "not found (set JAVA_HOME or tools.java_jdk21)")


def _resolve_tools() -> None:
    """Resolve SDK tools through the inventory resolver."""
    from . import inventory as INV

    aapt = INV.aapt_bin()
    check("aapt", bool(aapt and Path(aapt).exists()), aapt or "not found (apktool fallback)")

    signer = INV.apksigner_bin()
    if signer and Path(signer).exists():
        check("apksigner", True, signer)
    else:
        kt = INV.keytool_bin()
        check("apksigner", bool(kt), f"fallback: {kt}" if kt else "not found")


def run(cfg: C.Config | dict | None = None) -> int:
    CHECKS.clear()
    c = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else C.load_config()))
    print(f"=== SecAudit preflight ({C.now_iso()}) ===\n")

    _java_ok()
    manifest_path = C.AUDIT / "tool_versions.json"
    manifest = C.read_json(manifest_path) if manifest_path.exists() else {}
    if not isinstance(manifest, dict):
        manifest = {}

    for label, path, key in (
        ("apktool", C.tool("apktool", cfg=c), "apktool"),
        ("jadx", C.tool("jadx", cfg=c), "jadx"),
        ("dependency-check", C.tool("dependency_check", cfg=c), "dependency-check"),
        ("zap", C.tool("zap_sh", cfg=c), "zap"),
    ):
        exists = bool(path and Path(path).exists())
        detail = str(path)
        if exists:
            detected = detect_tool_version(key, path, cfg=c)
            expected = manifest.get(key)
            if detected:
                if expected and detected != expected:
                    C.warn(f"tool version mismatch for {label}: expected {expected}, detected {detected}")
                    detail = f"{path} (v{detected}, expected v{expected})"
                else:
                    detail = f"{path} (v{detected})"
        check(label, exists, detail)
    _resolve_tools()

    check("adb", C.which("adb") is not None, C.which("adb") or "")
    check("docker", C.which("docker") is not None, C.which("docker") or "")

    # APK directory
    apks_dir = C.apks_dir(cfg=c)
    apks = sorted(apks_dir.glob("*.apk")) if apks_dir.exists() else []
    check("apks/ directory", bool(apks_dir.exists()), str(apks_dir))
    check("APKs present", bool(apks), f"{len(apks)} apk(s)")

    # device / emulator
    avds = D.emulator_avds()
    check("emulator AVDs", bool(avds), ", ".join(avds) or "none")
    devs = D.list_devices()
    check("adb devices", bool(devs), "; ".join(d["serial"] for d in devs) or "none")

    # frida
    frida_bin = C.venv_bin("frida")
    check("frida (venv)", Path(frida_bin).exists(), frida_bin)
    try:
        import frida  # noqa

        check("frida python module", True, "importable")
    except Exception as exc:
        check("frida python module", False, str(exc))

    # MobSF
    mob = c.get("mobsf", {})
    if mob.get("enabled"):
        try:
            from . import mobsf as M

            problem = M.digest_problem(c)
            if problem:
                C.warn(f"mobsf.image_digest is malformed ({problem}) - the "
                       f"image runs floating; fix the value or clear the key")
            elif not M.is_pinned(c):
                C.warn("MobSF image is floating (:latest moves under you) - "
                       "set mobsf.image_digest to pin the engine for "
                       "reproducible scans")
            code = M._api_status()
            hint = "" if code == 200 else " (start with: ./sec-audit mobsf start)"
            check("MobSF API", code == 200,
                  f"{mob.get('api_url')} -> "
                  f"{'HTTP ' + str(code) if code else 'unreachable'}{hint}")
        except Exception as exc:
            check("MobSF API", False, str(exc))

    # ZAP
    from . import zap as Z

    zap_host = Z.zap_host(cfg=c)
    zap_api_port = Z.api_port(cfg=c)
    zap_proxy_port = Z.proxy_port(cfg=c)
    try:
        import requests

        zap_key = Z._api_key(cfg=c)
        r = requests.get(
            Z._url("/core/view/version/", cfg=c),
            params={"apikey": zap_key},
            timeout=10,
        )
        api_ok = r.status_code == 200
        check("ZAP API", api_ok, r.text[:40])
        if zap_proxy_port == zap_api_port:
            if api_ok:
                check("ZAP proxy", True, f"{zap_host}:{zap_proxy_port} (shared API+proxy listener)")
            elif Z.is_proxy_reachable(zap_host, zap_proxy_port, cfg=c):
                check("ZAP proxy", False, f"TCP port {zap_proxy_port} open on {zap_host}, but ZAP API failed")
            else:
                check("ZAP proxy", False, f"not reachable on {zap_host}:{zap_proxy_port} (start with: ./sec-audit zap start)")
        else:
            proxy_tcp_ok = Z.is_proxy_reachable(zap_host, zap_proxy_port, cfg=c)
            if api_ok:
                try:
                    ls_r = requests.get(
                        Z._url("/network/view/getLocalServers/", cfg=c),
                        params={"apikey": zap_key},
                        timeout=10,
                    )
                    servers = (ls_r.json() or {}).get("getLocalServers", []) if ls_r.status_code == 200 else []
                except Exception:
                    servers = []
                configured = Z._has_proxy_listener(
                    servers if isinstance(servers, list) else [],
                    zap_host,
                    zap_proxy_port,
                )
                if configured and proxy_tcp_ok:
                    check("ZAP proxy", True, f"{zap_host}:{zap_proxy_port} (secondary proxy listener)")
                elif not configured:
                    check("ZAP proxy", False, f"not configured on ZAP ({zap_host}:{zap_proxy_port}; run: ./sec-audit zap start)")
                else:
                    check("ZAP proxy", False, f"not reachable on {zap_host}:{zap_proxy_port} (start with: ./sec-audit zap start)")
            elif proxy_tcp_ok:
                check("ZAP proxy", False, f"TCP port {zap_proxy_port} open on {zap_host}, but ZAP API on {zap_api_port} failed")
            else:
                check("ZAP proxy", False, f"not reachable on {zap_host}:{zap_proxy_port} (start with: ./sec-audit zap start)")
    except (Exception, SystemExit) as exc:
        if "invalid" in str(exc).lower():
            check("ZAP API", False, "invalid API key")
        elif isinstance(exc, C.StageUnavailable):
            check("ZAP API", False, str(exc))
        else:
            check("ZAP API", False, "not running (start with: audit zap start)")
        try:
            if Z.is_proxy_reachable(zap_host, zap_proxy_port, cfg=c):
                check("ZAP proxy", False, f"TCP port {zap_proxy_port} open on {zap_host}, but ZAP API failed")
            else:
                check("ZAP proxy", False, f"not reachable on {zap_host}:{zap_proxy_port} (start with: ./sec-audit zap start)")
        except Exception:
            check("ZAP proxy", False, "unknown (ZAP API check failed)")

    print()
    for name, status, detail in CHECKS:
        print(f"  [{status}] {name:<24} {detail}")
    _print_plugin_readiness(c)
    fails = [c for c in CHECKS if c[1] == "FAIL"]
    print(f"\n{len(CHECKS) - len(fails)}/{len(CHECKS)} checks passed")
    return 1 if fails else 0


_PLUGIN_CLI_BINS: dict[str, str | None] = {
    "apkid": "apkid",
    "semgrep": "semgrep",
    "rizin": "rizin",
    "osv_scanner": "osv-scanner",
    "syft": "syft",
    "mitmproxy": "mitmdump",
    "exodus": None,
    "androguard": "androguard-py",
    "objection": "objection",
    "r2frida": "r2",
    "flowdroid": "flowdroid",
    "capa": "capa",
    "ghidra": "analyzeHeadless",
}

_VENV_MANAGED_PLUGINS: frozenset[str] = frozenset({
    "apkid",
    "semgrep",
    "mitmproxy",
    "androguard",
    "objection",
})

_CONTAINER_MANAGED_PLUGINS: frozenset[str] = frozenset({
    "rizin",
    "osv_scanner",
    "syft",
})


def _resolve_cli_path(raw: str, *, allow_venv: bool = True) -> str | None:
    import shutil

    s = str(raw or "").strip()
    if not s:
        return None
    if os.sep in s or (os.altsep and os.altsep in s):
        p = Path(s) if Path(s).is_absolute() else (C.ROOT / s)
        return str(p) if p.is_file() and os.access(p, os.X_OK) else None
    found = shutil.which(s)
    if found:
        return found
    if allow_venv:
        return C.analyzers_venv_bin(s)
    return None


def plugin_readiness_summary(cfg: C.Config | dict | None = None) -> list[dict[str, str]]:
    """Return readiness status for each optional plugin without failing preflight."""
    import importlib.util
    import shutil
    import sys

    c = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else C.load_config()))
    analyzers = c.get("analyzers", {}) or {}
    rows: list[dict[str, str]] = []
    for name, default_bin in _PLUGIN_CLI_BINS.items():
        sec = analyzers.get(name, {}) if isinstance(analyzers, dict) else {}
        if not isinstance(sec, dict):
            sec = {}
        enabled = bool(sec.get("enabled", False))
        cli_status = "missing"
        cli_path = str(default_bin or "")

        if name == "exodus":
            db_rel = str(sec.get("trackers_file") or "").strip()
            db_path = (
                (Path(db_rel) if Path(db_rel).is_absolute() else (C.ROOT / db_rel))
                if db_rel
                else (C.AUDIT / "plugins" / "exodus" / "trackers.json")
            )
            if db_path.is_file():
                cli_status = "built-in"
                cli_path = str(db_path)
            else:
                cli_status = "missing"
                cli_path = "trackers.json"
        elif name == "androguard":
            def _probe_androguard(py_exec: str) -> bool:
                try:
                    # Compare without resolving symlinks: separate venvs (.venv vs
                    # .venv-analyzers) can symlink to the same underlying python3 binary.
                    if os.path.normpath(os.path.abspath(py_exec)) == os.path.normpath(os.path.abspath(sys.executable)):
                        return importlib.util.find_spec("androguard") is not None
                    pr = C.run_bounded(
                        [py_exec, "-c", "import importlib.util,sys;sys.exit(0 if importlib.util.find_spec('androguard') else 1)"],
                        timeout=5,
                    )
                    return (not pr.timed_out) and pr.returncode == 0
                except Exception:
                    return False

            py_raw = str(sec.get("python_bin") or sec.get("binary") or sec.get("bin") or "").strip()
            py_bin = _resolve_cli_path(py_raw, allow_venv=True) if py_raw else sys.executable
            has_ag = bool(py_bin and _probe_androguard(py_bin))
            if not has_ag and not py_raw:
                cand_bins: list[str] = []
                ag_venv_py = C.ROOT / ".venv-androguard" / "bin" / "python"
                if ag_venv_py.is_file() and os.access(ag_venv_py, os.X_OK):
                    cand_bins.append(str(ag_venv_py))
                alt_py = C.analyzers_venv_bin("python")
                if alt_py and alt_py not in cand_bins:
                    cand_bins.append(alt_py)
                for cand_py in cand_bins:
                    if _probe_androguard(cand_py):
                        py_bin = cand_py
                        has_ag = True
                        break
            cli_status = "installed" if has_ag else "missing"
            cli_path = f"{py_bin} (androguard)" if has_ag and py_bin else "python -m androguard"
        elif name == "flowdroid":
            cfg_bin = str(sec.get("binary") or "").strip()
            cfg_jar = str(sec.get("jar") or "").strip()
            resolved = _resolve_cli_path(cfg_bin, allow_venv=False) if cfg_bin else None
            if not resolved and cfg_jar:
                jp = Path(cfg_jar) if Path(cfg_jar).is_absolute() else (C.ROOT / cfg_jar)
                if jp.is_file() and shutil.which("java"):
                    resolved = str(jp)
            if not resolved:
                resolved = _resolve_cli_path("flowdroid", allow_venv=False) or _resolve_cli_path("soot-infoflow-cmd", allow_venv=False)
            cli_status = "installed" if resolved else "missing"
            cli_path = resolved or "flowdroid / jar"
        elif name == "ghidra":
            cfg_bin = str(sec.get("binary") or "").strip()
            resolved = _resolve_cli_path(cfg_bin, allow_venv=False) if cfg_bin else None
            if not resolved:
                gh = str(sec.get("ghidra_home") or "").strip()
                if gh:
                    gh_bin = Path(gh) / "support" / "analyzeHeadless"
                    if gh_bin.is_file() and os.access(gh_bin, os.X_OK):
                        resolved = str(gh_bin)
            if not resolved:
                resolved = _resolve_cli_path("analyzeHeadless", allow_venv=False)
            cli_status = "installed" if resolved else "missing"
            cli_path = resolved or "analyzeHeadless"
        else:
            use_venv = name in _VENV_MANAGED_PLUGINS
            cfg_bin = str(sec.get("binary") or sec.get("bin") or "").strip()
            resolved = _resolve_cli_path(cfg_bin, allow_venv=use_venv) if cfg_bin else None
            if not resolved and default_bin:
                resolved = _resolve_cli_path(default_bin, allow_venv=use_venv)
            if (
                not resolved
                and name in _CONTAINER_MANAGED_PLUGINS
                and (not cfg_bin or cfg_bin == default_bin)
            ):
                container_img = C.has_analyzer_container(c)
                if container_img:
                    # The pin state is part of the readiness fact: a floating
                    # sidecar can be rebuilt under the same tag, so the row
                    # says which posture the analyzer would run under.
                    posture = (
                        "digest-pinned"
                        if C.analyzer_container_digest(c)
                        else "floating tag"
                    )
                    resolved = f"docker:{container_img} ({default_bin}, {posture})"
            cli_status = "installed" if resolved else "missing"
            cli_path = resolved or str(default_bin or name)

        rows.append({
            "name": name,
            "enabled": "enabled" if enabled else "disabled",
            "cli_status": cli_status,
            "cli_path": cli_path,
        })
    return rows


def _print_plugin_readiness(cfg: C.Config | dict | None = None) -> None:
    rows = plugin_readiness_summary(cfg)
    ready = sum(1 for r in rows if r["cli_status"] in ("installed", "built-in"))
    print(f"\nOptional plugin CLIs ({ready}/{len(rows)} ready):")
    for r in rows:
        tag = "READY" if r["cli_status"] in ("installed", "built-in") else "MISSING"
        detail = r["cli_path"] if r["cli_path"] else r["cli_status"]
        print(f"  [{tag:<7}] {r['name']:<14} ({r['enabled']:<8}) {detail}")
