"""ZAP passive-mode controller.

HARD POLICY: only the passive scanner is ever enabled, and only against
traffic from our own device/emulator with our own test accounts.  The API
never triggers activeScan, spider, fuzzer or break on any third-party host.
"""
from __future__ import annotations

import os
import re
import secrets
import socket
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
_VALID_PROXY_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._\-]+|\[[0-9A-Fa-f:.]+\])$")
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8090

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


def _zap_cfg(cfg: C.Config | dict | None = None) -> dict:
    z = C.as_config(cfg).get("zap")
    return z if isinstance(z, dict) else {}


def zap_host(cfg: C.Config | dict | None = None) -> str:
    """Configured loopback/bind host for the ZAP daemon (unbracketed)."""
    raw = str(_zap_cfg(cfg).get("host") or DEFAULT_HOST).strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1].strip()
    return raw or DEFAULT_HOST


def _parse_port(val: object, default: int, *, label: str) -> int:
    if val is None:
        return default
    if isinstance(val, (bool, float)):
        C.warn(f"invalid {label}={val!r}; using {default}")
        return default
    if isinstance(val, str):
        s = val.strip()
        if not s.isdigit():
            C.warn(f"invalid {label}={val!r}; using {default}")
            return default
        port = int(s)
    elif isinstance(val, int):
        port = val
    else:
        C.warn(f"invalid {label}={val!r}; using {default}")
        return default
    if not (1 <= port <= 65535):
        C.warn(f"{label}={port} out of range 1..65535; using {default}")
        return default
    return port


def api_port(cfg: C.Config | dict | None = None) -> int:
    """Configured ZAP REST API / mainProxy port (default: 8090)."""
    return _parse_port(_zap_cfg(cfg).get("port"), DEFAULT_PORT, label="zap.port")


def proxy_port(cfg: C.Config | dict | None = None) -> int:
    """Configured ZAP HTTP/HTTPS passive-proxy port.

    ZAP 2.17's ``mainProxy`` serves both the REST API and HTTP/HTTPS proxy on
    ``zap.port`` (``API_AND_PROXY`` mode).  When ``zap.proxy_port`` is omitted
    or ``None``, it defaults to ``api_port(cfg)`` so ``zap.start()`` and
    ``dynamic --proxy`` always agree on the listening port.
    """
    z = _zap_cfg(cfg)
    a_port = api_port(cfg=cfg)
    if "proxy_port" not in z or z.get("proxy_port") is None:
        return a_port
    return _parse_port(z.get("proxy_port"), a_port, label="zap.proxy_port")


def _probe_host(host: str) -> str:
    h = host.strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1].strip()
    return DEFAULT_HOST if h in ("0.0.0.0", "::", "") else h


def _url_host(host: str) -> str:
    h = _probe_host(host)
    return f"[{h}]" if ":" in h else h


def is_proxy_reachable(
    host: str | None = None,
    port: int | None = None,
    *,
    timeout: float = 2.0,
    cfg: C.Config | dict | None = None,
) -> bool:
    """Return True if a TCP connection succeeds to the configured ZAP proxy port."""
    h = _probe_host(host if host is not None else zap_host(cfg=cfg))
    p = proxy_port(cfg=cfg) if port is None else int(port)
    try:
        with socket.create_connection((h, p), timeout=timeout):
            return True
    except OSError:
        return False


def _wait_proxy_reachable(
    host: str,
    port: int,
    *,
    cfg: C.Config | dict | None = None,
    attempts: int = 8,
    delay: float = 0.25,
) -> bool:
    for idx in range(max(1, attempts)):
        if is_proxy_reachable(host, port, cfg=cfg):
            return True
        if idx + 1 < attempts:
            time.sleep(delay)
    return False


def _addresses_compatible(configured: str, expected: str) -> bool:
    c_low = configured.strip().strip("[]").lower()
    e_low = expected.strip().strip("[]").lower()
    if c_low == e_low:
        return True
    loopback_v4 = {"127.0.0.1", "localhost", "0.0.0.0"}
    loopback_v6 = {"::1", "::"}
    if e_low in loopback_v4 and (c_low in loopback_v4 or c_low == "::"):
        return True
    if e_low in loopback_v6 and c_low in loopback_v6:
        return True
    return False


def _has_proxy_listener(servers: list, host: str, port: int) -> bool:
    for entry in servers:
        if not isinstance(entry, dict):
            continue
        enabled = entry.get("enabled", True)
        if enabled is False or str(enabled).strip().lower() == "false":
            continue
        proxy_flag = entry.get("proxy", False)
        if proxy_flag is False or str(proxy_flag).strip().lower() == "false" or not proxy_flag:
            continue
        try:
            s_port = int(entry.get("port", 0))
        except (TypeError, ValueError):
            continue
        if s_port != port:
            continue
        addr = str(entry.get("address") or "")
        if not addr or _addresses_compatible(addr, host):
            return True
    return False


def ensure_proxy_listener(cfg: C.Config | dict | None = None, *, verify_tcp: bool = False) -> bool:
    """Ensure ZAP is serving passive proxy traffic on ``proxy_port(cfg)``.

    When ``proxy_port == api_port`` (the unified default), ZAP's ``mainProxy``
    already runs in ``API_AND_PROXY`` mode on ``zap.port``.  When they differ,
    this verifies an enabled proxy listener on ``zap.proxy_port`` via ZAP's
    Network API (adding it dynamically if missing) and optionally confirms TCP
    reachability.
    """
    import requests

    c = C.as_config(cfg)
    h = zap_host(cfg=c)
    a_port = api_port(cfg=c)
    p_port = proxy_port(cfg=c)
    if p_port == a_port:
        if verify_tcp and not _wait_proxy_reachable(h, p_port, cfg=c):
            C.warn(f"ZAP proxy port {h}:{p_port} is not reachable")
            return False
        return True

    try:
        r = requests.get(_url("/network/view/getLocalServers/", cfg=c),
                         params=_params(cfg=c), timeout=10)
    except Exception as exc:
        C.warn(f"ZAP local servers check failed: {exc}")
        return False
    if r.status_code != 200:
        C.warn(f"ZAP local servers check failed: HTTP {r.status_code}")
        return False
    try:
        servers = (r.json() or {}).get("getLocalServers", [])
    except ValueError:
        servers = []
    if not isinstance(servers, list):
        servers = []

    if _has_proxy_listener(servers, h, p_port):
        if verify_tcp and not _wait_proxy_reachable(h, p_port, cfg=c):
            C.warn(f"ZAP proxy port {h}:{p_port} is configured but not reachable")
            return False
        return True

    try:
        add_r = requests.get(
            _url("/network/action/addLocalServer/", cfg=c),
            params=_params(
                {"address": h, "port": str(p_port), "api": "false", "proxy": "true"},
                cfg=c,
            ),
            timeout=10,
        )
    except Exception as exc:
        C.warn(f"ZAP failed to add proxy listener on {h}:{p_port}: {exc}")
        return False
    if add_r.status_code != 200:
        detail = ""
        try:
            payload = add_r.json()
            if isinstance(payload, dict) and payload.get("message"):
                detail = f" ({payload['message']})"
        except ValueError:
            pass
        C.warn(f"ZAP failed to start proxy listener on {h}:{p_port}: HTTP {add_r.status_code}{detail}")
        return False
    try:
        payload = add_r.json()
    except ValueError:
        payload = {}
    if isinstance(payload, dict) and (
        payload.get("code")
        or ("Result" in payload and str(payload.get("Result") or "").strip().upper() != "OK")
    ):
        msg = payload.get("message") or payload.get("Result") or payload.get("code")
        C.warn(f"ZAP failed to start proxy listener on {h}:{p_port}: {msg}")
        return False
    if verify_tcp and not _wait_proxy_reachable(h, p_port, cfg=c):
        C.warn(f"ZAP proxy port {h}:{p_port} is not reachable after addLocalServer")
        return False
    return True


def _url(path: str, cfg: C.Config | dict | None = None) -> str:
    return f"http://{_url_host(zap_host(cfg=cfg))}:{api_port(cfg=cfg)}/JSON{path}"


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
    z = _zap_cfg(c)
    host = zap_host(cfg=c)
    port = api_port(cfg=c)
    p_port = proxy_port(cfg=c)

    # Reuse an already-running instance instead of starting a second daemon
    # that would fail to bind the port.
    try:
        r = requests.get(_url("/core/view/version/", cfg=c), params=_params(cfg=c), timeout=3)
        if r.status_code == 200:
            C.ok(f"ZAP {r.text.strip()} already running on {host}:{port}")
            config_passive(cfg=c)
            if p_port != port and not ensure_proxy_listener(cfg=c, verify_tcp=True):
                return 1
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

    if p_port != port and is_proxy_reachable(host, p_port, timeout=1.0, cfg=c):
        C.warn(f"configured zap.proxy_port {host}:{p_port} is already in use by another process")
        return 1

    cfg_file = config_file()
    cfg_file.parent.mkdir(parents=True, exist_ok=True)
    # Both environment and generated keys are written to the 0600 config file
    # (.zap/zap.properties) because -configfile is the only argv-safe channel.
    cfg_lines = [
        f"api.key={key}",
        "api.addrs.addr.name=127\\.0\\.0\\.1|::1|localhost",
        "api.addrs.addr.regex=true",
        "api.disablekey=false",
        "start.check=false",
        "start.checkForUpdates=false",
    ]
    if p_port != port:
        cfg_lines.extend([
            f"network.localServers.servers.server(0).address={host}",
            f"network.localServers.servers.server(0).port={p_port}",
            "network.localServers.servers.server(0).proxy=true",
            "network.localServers.servers.server(0).api=false",
            "network.localServers.servers.server(0).enabled=true",
        ])
    cfg_props = "\n".join(cfg_lines) + "\n"
    fd = os.open(cfg_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(cfg_props)
    except Exception:
        pass
    cmd = [str(script), "-daemon", "-host", host, "-port", str(port),
           "-configfile", str(cfg_file)]
    if p_port != port:
        C.log(f"starting ZAP daemon on {host}:{port} (API) and {host}:{p_port} (proxy, passive only)")
    else:
        C.log(f"starting ZAP daemon on {host}:{port} (passive only)")
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, cwd=str(C.ROOT))

    for _ in range(60):
        try:
            r = requests.get(_url("/core/view/version/", cfg=c), params=_params(cfg=c), timeout=5)
            if r.status_code == 200:
                C.ok(f"ZAP {r.text.strip()} ready")
                config_passive(cfg=c)
                if p_port != port and not ensure_proxy_listener(cfg=c, verify_tcp=True):
                    return 1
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
        # ZAP's parameter is "onlyInScope" - "enabled" is rejected with a 400
        # (missing_parameter), which would leave a stale session setting in
        # place instead of turning scope restriction off.
        ("/pscan/action/setScanOnlyInScope/", {"onlyInScope": "false"}),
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
    try:
        sites_doc = r2.json()
    except ValueError:
        C.warn("ZAP sites response was not JSON; export aborted")
        return False
    if not isinstance(sites_doc, dict):
        C.warn("ZAP sites response was valid JSON but not an object; export aborted")
        return False
    sites = sites_doc.get("sites")
    if sites is None:
        sites = []
    if not isinstance(sites, list):
        C.warn("ZAP sites response carried a non-list 'sites' field; export aborted")
        return False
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
            try:
                alerts_doc = a.json()
            except ValueError:
                C.warn(f"ZAP alerts response was not JSON for {site} (start={start}); skipping this page")
                break
            if not isinstance(alerts_doc, dict):
                C.warn(f"ZAP alerts response was valid JSON but not an object for {site}; skipping this page")
                break
            batch = alerts_doc.get("alerts")
            if batch is None:
                batch = []
            if not isinstance(batch, list):
                C.warn(f"ZAP alerts response carried a non-list 'alerts' field for {site}; skipping this page")
                break
            alerts.extend(batch)
            if len(batch) < page_size:
                break
            start += page_size
    valid_alerts = []
    try:
        scanners = r.json() if r.status_code == 200 else {}
    except ValueError:
        C.warn("ZAP pscan recordsToScan response was not JSON; recording an empty scanners block")
        scanners = {}
    if scanners is None:
        scanners = {}
    if not isinstance(scanners, dict):
        C.warn("ZAP pscan recordsToScan response was not an object; recording an empty scanners block")
        scanners = {}
    for a in alerts:
        try:
            SC.from_zap(a)
            valid_alerts.append(a)
        except SC.SchemaValidationError as exc:
            C.warn(f"ZAP: skipped invalid alert: {exc}")
    C.write_json(outdir / "zap_passive.json",
                 {"schema_version": SC.SCHEMA_VERSION,
                  "scanners": scanners,
                  "sites": C.redact_data(sites),
                  "alerts": C.redact_data(valid_alerts),
                  "generated_at": C.now_iso()})
    C.ok(f"ZAP: {len(valid_alerts)} passive alert(s) exported")
    return True


def _is_valid_proxy_val(val: str) -> bool:
    """Validate an ``adb settings get global http_proxy`` ``host:port`` value."""
    if not val or ":" not in val:
        return False
    host_part, port_part = val.rsplit(":", 1)
    if not host_part or not _VALID_PROXY_HOST_RE.fullmatch(host_part):
        return False
    if not port_part.isdigit():
        return False
    port = int(port_part)
    return 1 <= port <= 65535


def get_proxy_on_device(serial: str) -> str | None:
    """Return prior global ``http_proxy`` setting on the device.

    Returns ``""`` when genuinely unset (empty, ``null``, or ``:0``), a
    validated ``host:port`` string when set, or ``None`` when the setting could
    not be read or parsed reliably.
    """
    from . import device as D

    try:
        p = D.adb("-s", serial, "shell", "settings", "get", "global", "http_proxy",
                  timeout=20)
    except Exception:
        return None
    if getattr(p, "returncode", 1) != 0:
        return None
    val = str(getattr(p, "stdout", "") or "").strip()
    if not val or val.lower() == "null" or val == ":0":
        return ""
    return val if _is_valid_proxy_val(val) else None


def set_proxy_on_device(serial: str, host: str = "10.0.2.2", port: int = DEFAULT_PORT) -> bool:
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


def restore_proxy_on_device(serial: str, prev_proxy: str = "") -> bool:
    """Restore a prior global ``http_proxy`` setting, or clear it if none existed."""
    from . import device as D

    if prev_proxy and _is_valid_proxy_val(prev_proxy):
        p = D.adb("-s", serial, "shell", "settings", "put", "global", "http_proxy",
                  prev_proxy, timeout=60)
        if getattr(p, "returncode", 1) == 0:
            C.ok(f"device proxy restored to {prev_proxy}")
            return True
        C.warn(f"failed to restore device proxy: {getattr(p, 'stderr', '')}")
        return False
    return clear_proxy_on_device(serial)


def clear_proxy_on_device(serial: str) -> bool:
    """Clear global HTTP proxy on the device."""
    from . import device as D

    p = D.adb("-s", serial, "shell", "settings", "delete", "global", "http_proxy",
              timeout=60)
    if getattr(p, "returncode", 1) == 0:
        C.ok("device proxy cleared")
        return True
    C.warn(f"failed to clear device proxy: {getattr(p, 'stderr', '')}")
    return False

