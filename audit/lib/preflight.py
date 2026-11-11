"""Preflight: verify every dependency before an audit starts."""
from __future__ import annotations

import subprocess
from pathlib import Path

from . import common as C
from . import device as D

CHECKS: list[tuple[str, str]] = []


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


def run() -> int:
    C.load_config()
    print(f"=== SecAudit preflight ({C.now_iso()}) ===\n")

    _java_ok()
    for label, path in (
        ("apktool", C.tool("apktool")),
        ("jadx", C.tool("jadx")),
        ("dependency-check", C.tool("dependency_check")),
    ):
        check(label, Path(path).exists(), path)
    _resolve_tools()

    check("adb", C.which("adb") is not None, C.which("adb") or "")
    check("docker", C.which("docker") is not None, C.which("docker") or "")

    # APK directory
    apks = sorted(C.apks_dir().glob("*.apk")) if C.apks_dir().exists() else []
    check("apks/ directory", bool(C.apks_dir().exists()), str(C.apks_dir()))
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
    mob = C.CONFIG.get("mobsf", {})
    if mob.get("enabled"):
        import os
        import requests

        api_key = os.environ.get(mob.get("api_key_env", "MOBSF_API_KEY"), "") or mob.get("api_key", "")
        try:
            r = requests.get(f"{mob.get('api_url')}/api/v1/scans",
                             headers={"Authorization": api_key},
                             params={"page": 1, "page_size": 1}, timeout=10)
            check("MobSF API", r.status_code == 200,
                  f"{mob.get('api_url')} -> {r.status_code}")
        except Exception as exc:
            check("MobSF API", False, str(exc))

    # ZAP
    zap_cfg = C.CONFIG.get("zap", {})
    try:
        import os
        import requests

        zap_key = os.environ.get(zap_cfg.get("api_key_env", "ZAP_API_KEY"), "") or zap_cfg.get("api_key", "")
        r = requests.get(f"http://{zap_cfg.get('host', '127.0.0.1')}:{zap_cfg.get('port', 8090)}/JSON/core/view/version/",
                         params={"apikey": zap_key}, timeout=10)
        check("ZAP API", r.status_code == 200, r.text[:40])
    except Exception:
        check("ZAP API", False, "not running (start with: audit zap start)")

    print()
    for name, status, detail in CHECKS:
        print(f"  [{status}] {name:<24} {detail}")
    fails = [c for c in CHECKS if c[1] == "FAIL"]
    print(f"\n{len(CHECKS) - len(fails)}/{len(CHECKS)} checks passed")
    return 1 if fails else 0
