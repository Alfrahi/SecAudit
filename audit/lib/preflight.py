"""Preflight: verify every dependency before an audit starts."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from . import common as C
from . import device as D

CHECKS: list[tuple[str, str]] = []


def detect_tool_version(tool_name: str, path: Path | str, cfg: C.Config | dict | None = None) -> str | None:
    """Detect version string of a vendored or system tool."""
    p = Path(path)
    if not p.exists():
        return None
    try:
        if tool_name == "apktool":
            java = C.java_bin()
            res = C.run([java, "-jar", str(p), "--version"], timeout=15)
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip().splitlines()[-1].strip()
        elif tool_name == "jadx":
            res = C.run([str(p.resolve()), "--version"], timeout=15)
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip().splitlines()[-1].strip()
        elif tool_name == "dependency-check":
            res = C.run([str(p.resolve()), "--version"], timeout=15)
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

            code = M._api_status()
            hint = "" if code == 200 else " (start with: audit mobsf start)"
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
    fails = [c for c in CHECKS if c[1] == "FAIL"]
    print(f"\n{len(CHECKS) - len(fails)}/{len(CHECKS)} checks passed")
    return 1 if fails else 0
