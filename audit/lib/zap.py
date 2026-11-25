"""ZAP passive-mode controller.

HARD POLICY: only the passive scanner is ever enabled, and only against
traffic from our own device/emulator with our own test accounts.  The API
never triggers activeScan, spider, fuzzer or break on any third-party host.
"""
from __future__ import annotations

import os
import re
import secrets
import subprocess
import time
from pathlib import Path

from . import common as C
from . import schema as SC

# OWASP ZAP core only accepts these modes.  "passive" is not a mode; passive
# scanning is controlled separately by the pscan API.
VALID_MODES = ("safe", "protect", "standard", "attack")
VALID_SCOPES = ("observed",)
VALID_KEY_RE = re.compile(r"^[0-9A-Za-z_\-]+$")

# When no operator key is configured we mint a per-session key instead of
# running an unauthenticated daemon.  It lives only in memory.
_EPHEMERAL_KEY = ""


def _configured_mode(cfg: C.Config | dict | None = None) -> str:
    raw = str(C.as_config(cfg).get("zap", {}).get("mode", "safe") or "safe").strip().lower()
    if raw in ("", "passive"):
        return "safe"
    if raw not in VALID_MODES:
        C.warn(f"zap.mode={raw!r} is not a ZAP mode; using 'safe' "
               f"(valid: {', '.join(VALID_MODES)})")
        return "safe"
    if raw in ("standard", "attack"):
        C.warn(f"zap.mode={raw!r} permits active actions; clamping to 'safe' "
               "because this toolkit is passive-only")
        return "safe"
    return raw


def configured_scope(cfg: C.Config | dict | None = None) -> str:
    """Declared observation boundary for passive capture.

    The local proxy has no ZAP context or scope, so passive alerts cover every
    host the app contacts.  Only ``observed`` describes that behaviour; any other
    value falls back to it.  `common.validate_config()` emits the warning for an
    unsupported configured value, so this resolver stays a pure normalizer.
    """
    z = C.as_config(cfg).get("zap")
    z_dict = z if isinstance(z, dict) else {}
    val = z_dict.get("scope")
    if val is None:
        return VALID_SCOPES[0]
    raw = str(val).strip().lower()
    return raw if raw in VALID_SCOPES else VALID_SCOPES[0]


def _url(path: str, cfg: C.Config | dict | None = None) -> str:
    z = C.as_config(cfg).get("zap", {})
    return f"http://{z.get('host', '127.0.0.1')}:{z.get('port', 8090)}/JSON{path}"


def key_file() -> Path:
    """Where a generated REST API key is kept for cross-process reuse."""
    return C.ROOT / ".zap" / "api-key"


def config_file() -> Path:
    """Where ZAP daemon configuration properties are stored."""
    return C.ROOT / ".zap" / "zap.properties"


def _write_key(key: str) -> None:
    kf = key_file()
    kf.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(kf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(key + "\n")
    except Exception:
        pass


def _api_key(cfg: C.Config | dict | None = None) -> str:
    global _EPHEMERAL_KEY

    z = C.as_config(cfg).get("zap", {})
    configured = (os.environ.get(z.get("api_key_env", "ZAP_API_KEY"), "") or "").strip()
    if configured:
        if not VALID_KEY_RE.fullmatch(configured):
            raise C.StageUnavailable("invalid ZAP API key: key must contain only alphanumeric characters, underscores, and hyphens")
        return configured
    kf = key_file()
    try:
        if kf.is_file():
            stored = kf.read_text(errors="replace").strip()
            if stored:
                if not VALID_KEY_RE.fullmatch(stored):
                    raise C.StageUnavailable("invalid ZAP API key in key file: key must contain only alphanumeric characters, underscores, and hyphens")
                return stored
    except OSError:
        pass
    if not _EPHEMERAL_KEY:
        _EPHEMERAL_KEY = secrets.token_hex(16)
    return _EPHEMERAL_KEY


def _params(extra: dict | None = None, cfg: C.Config | dict | None = None) -> dict:
    p = {"apikey": _api_key(cfg=cfg)}
    if extra:
        p.update(extra)
    return p


def start(cfg: C.Config | dict | None = None) -> int:
    import requests

    c = C.as_config(cfg)
    z = c.get("zap", {})
    port = z.get("port", 8090)

    # Reuse an already-running instance instead of starting a second daemon
    # that would fail to bind the port.
    try:
        r = requests.get(_url("/core/view/version/", cfg=c), params=_params(cfg=c), timeout=3)
        if r.status_code == 200:
            C.ok(f"ZAP {r.text.strip()} already running on 127.0.0.1:{port}")
            config_passive(cfg=c)
            return 0
    except Exception:
        pass

    script = Path(C.tool("zap_sh", cfg=c))
    if not script.exists():
        raise C.StageUnavailable(f"zap.sh not found at {script}")
    key = os.environ.get(z.get("api_key_env", "ZAP_API_KEY"), "").strip()
    if key and not VALID_KEY_RE.fullmatch(key):
        raise C.StageUnavailable("invalid ZAP API key: key must contain only alphanumeric characters, underscores, and hyphens")
    if not key:
        kf = key_file()
        if kf.is_file():
            key = kf.read_text(errors="replace").strip()
            if key and not VALID_KEY_RE.fullmatch(key):
                raise C.StageUnavailable("invalid ZAP API key in key file: key must contain only alphanumeric characters, underscores, and hyphens")
        if not key:
            key = secrets.token_hex(16)
            _write_key(key)
            globals()["_EPHEMERAL_KEY"] = key
            C.log(f"no ZAP API key configured; generated a local session key ({key_file()})")
    cfg_file = config_file()
    cfg_file.parent.mkdir(parents=True, exist_ok=True)
    # Both environment and generated keys are written to the 0600 config file
    # (.zap/zap.properties) because -configfile is the only argv-safe channel.
    cfg_props = (
        f"api.key={key}\n"
        "api.addrs.addr.name=127\\.0\\.0\\.1|::1|localhost\n"
        "api.addrs.addr.regex=true\n"
        "api.disablekey=false\n"
        "start.check=false\n"
    )
    fd = os.open(cfg_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(cfg_props)
    except Exception:
        pass
    cmd = [str(script), "-daemon", "-port", str(port),
           "-configfile", str(cfg_file)]
    C.log(f"starting ZAP daemon on 127.0.0.1:{port} (passive only)")
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, cwd=str(C.ROOT))

    for _ in range(60):
        try:
            r = requests.get(_url("/core/view/version/", cfg=c), params=_params(cfg=c), timeout=5)
            if r.status_code == 200:
                C.ok(f"ZAP {r.text.strip()} ready")
                config_passive(cfg=c)
                return 0
        except Exception:
            pass
        # Sleep on every iteration: while the port is closed the request raises
        # (caught above), but a reachable daemon that is not ready yet answers
        # non-200 without raising - without this sleep those 60 polls would
        # busy-spin in well under a second and give up on a healthy ZAP.
        time.sleep(2)
    C.warn("ZAP did not become ready")
    return 1


def config_passive(cfg: C.Config | dict | None = None) -> None:
    """Disable every active/unsafe component; keep passive scanning on."""
    import requests

    c = C.as_config(cfg)
    # Safe mode prevents dangerous actions even if an endpoint is called by
    # mistake.  All API paths below include ZAP's action/view component.
    for path, extra in (
        ("/core/action/setMode/", {"mode": _configured_mode(cfg=c)}),
        ("/pscan/action/enableAllScanners/", {}),
        ("/pscan/action/setEnabled/", {"enabled": "true"}),
        # A dedicated local proxy has no ZAP context/scope configured, so
        # restricting passive scanning to "in scope" URLs drops all traffic.
        ("/pscan/action/setScanOnlyInScope/", {"enabled": "false"}),
        ("/ascan/action/disableAllScanners/", {}),
    ):
        try:
            r = requests.get(_url(path, cfg=c), params=_params(extra, cfg=c), timeout=20)
            if r.status_code != 200:
                C.warn(f"zap config {path}: HTTP {r.status_code}")
                continue
            try:
                payload = r.json()
            except ValueError:
                payload = {}
            if isinstance(payload, dict) and payload.get("code") and payload.get("message"):
                C.warn(f"zap config {path}: {payload.get('message')}")
        except Exception as exc:
            C.warn(f"zap config {path}: {exc}")


def export(outdir: Path, cfg: C.Config | dict | None = None) -> bool:
    import requests

    c = C.as_config(cfg)
    outdir.mkdir(parents=True, exist_ok=True)
    try:
        r = requests.get(_url("/pscan/view/recordsToScan/", cfg=c), params=_params(cfg=c), timeout=30)
        r2 = requests.get(_url("/core/view/sites/", cfg=c), params=_params(cfg=c), timeout=30)
    except Exception as exc:
        C.warn(f"ZAP export failed (is the daemon running?): {exc}")
        return False
    if r2.status_code != 200:
        C.warn(f"ZAP sites request failed: HTTP {r2.status_code}")
        return False
    sites = r2.json().get("sites", [])
    alerts = []
    page_size = 500
    max_pages = 50
    for site in sites:
        start = 0
        for _ in range(max_pages):
            try:
                a = requests.get(
                    _url("/core/view/alerts/", cfg=c),
                    params=_params({"baseurl": site, "start": str(start), "count": str(page_size)}, cfg=c),
                    timeout=60,
                )
            except Exception as exc:
                C.warn(f"ZAP alerts request failed for {site} (start={start}): {exc}")
                break
            if a.status_code != 200:
                C.warn(f"ZAP alerts request returned HTTP {a.status_code} for {site}")
                break
            batch = a.json().get("alerts", [])
            alerts.extend(batch)
            if len(batch) < page_size:
                break
            start += page_size
    valid_alerts = []
    for a in alerts:
        try:
            SC.from_zap(a)
            valid_alerts.append(a)
        except SC.SchemaValidationError as exc:
            C.warn(f"ZAP: skipped invalid alert: {exc}")
    C.write_json(outdir / "zap_passive.json",
                 {"schema_version": SC.SCHEMA_VERSION,
                  "scanners": r.json() if r.status_code == 200 else {},
                  "sites": C.redact_data(sites),
                  "alerts": C.redact_data(valid_alerts),
                  "generated_at": C.now_iso()})
    C.ok(f"ZAP: {len(valid_alerts)} passive alert(s) exported")
    return True


def set_proxy_on_device(serial: str, host: str = "10.0.2.2", port: int = 8090) -> bool:
    """Point the emulator at the ZAP proxy (host is the emulator's alias for
    the host loopback)."""
    from . import device as D

    p = D.adb("-s", serial, "shell", "settings", "put", "global", "http_proxy",
              f"{host}:{port}", timeout=60)
    if p.returncode == 0:
        C.ok(f"device proxy set to http://{host}:{port}")
        return True
    C.warn(f"failed to set device proxy: {p.stderr}")
    return False


def clear_proxy_on_device(serial: str) -> bool:
    """Clear global HTTP proxy on the device."""
    from . import device as D

    p = D.adb("-s", serial, "shell", "settings", "delete", "global", "http_proxy",
              timeout=60)
    C.ok("device proxy cleared")
    return p.returncode == 0

