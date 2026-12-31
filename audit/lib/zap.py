"""ZAP passive-mode controller.

HARD POLICY: only the passive scanner is ever enabled, and only against
traffic from our own device/emulator with our own test accounts.  The API
never triggers activeScan, spider, fuzzer or break on any third-party host.
"""
from __future__ import annotations

import copy
import ipaddress
import os
import re
import secrets
import socket
import subprocess
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from . import assessment_context as AC
from . import common as C
from . import schema as SC

# OWASP ZAP core only accepts these modes.  "passive" is not a mode; passive
# scanning is controlled separately by the pscan API.
VALID_MODES = ("safe", "protect", "standard", "attack")
VALID_SCOPES = ("observed",)
VALID_KEY_RE = re.compile(r"^[0-9A-Za-z_\-]+$")
_VALID_PROXY_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._\-]+|\[[0-9A-Fa-f:.]+\])$")
# Hostnames inside URL-shaped text (static evidence strings carry full URLs).
_URL_HOST_RE = re.compile(
    r"(?:https?|wss?|ftp)://([A-Za-z0-9._\-]+|\[[0-9A-Fa-f:.]+\])", re.IGNORECASE
)
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8090

# The ZAP daemon authenticates API requests with the key carried in the
# ``X-ZAP-API-Key`` request header.  Verified against the pinned distribution:
# ``tools/zap/zap-2.17.0.jar``'s ``org/zaproxy/zap/extension/api/API.class``
# reads ``HttpRequestHeader.getHeader("x-zap-api-key")`` first and only falls
# back to the ``apikey`` query parameter when that header is absent (HTTP
# header names are case-insensitive).  The key must never travel in a request
# URL, where local access logging and exception text would capture it.
API_KEY_HEADER = "X-ZAP-API-Key"

# Version of the additive ``capture`` metadata block written into
# zap_passive.json.  The block is optional for readers: an artefact without it
# loads exactly as before.
CAPTURE_SCHEMA_VERSION = 1

# Isolation modes under which alerts captured inside the window may be
# attributed to the target (after the host-join).  ``unisolated`` means the
# shared daemon could not be isolated, so nothing in the window is trusted as
# target-local; ``manual`` is a whole-session export outside any window.
ATTRIBUTABLE_MODES = ("clean_session", "quarantined")

# How many unattributed hostnames are listed in the capture metadata (counts
# are always exact; the list is a bounded sample).
_UNATTRIBUTED_HOSTS_SAMPLE = 20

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


def _validate_loopback_host(raw: object) -> str:
    """Validate that ``zap.host`` is a loopback address free of control chars or whitespace."""
    if not isinstance(raw, str):
        raise ValueError(f"invalid zap.host type: {type(raw).__name__}; expected loopback host string")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError("invalid zap.host: control characters and whitespace are forbidden")
    host = raw
    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        if ":" not in inner:
            raise ValueError(f"invalid zap.host: bracketed host must be an IPv6 literal (got {raw!r})")
        host = inner
    if not host:
        raise ValueError("invalid zap.host: empty host")
    if "%" in host:
        raise ValueError(f"invalid zap.host: IPv6 scope identifiers are forbidden (got {host!r})")
    if host.lower() == "localhost":
        return host
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"invalid zap.host: must be loopback-only (got {host!r})") from exc
    if getattr(addr, "scope_id", None) or not addr.is_loopback:
        raise ValueError(f"invalid zap.host: must be loopback-only (got {host!r})")
    return addr.compressed


def zap_host(cfg: C.Config | dict | None = None) -> str:
    """Configured loopback host for the ZAP daemon (unbracketed, validated)."""
    raw = _zap_cfg(cfg).get("host")
    if raw is None or raw == "":
        return DEFAULT_HOST
    return _validate_loopback_host(raw)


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
        r = _get("/network/view/getLocalServers/", cfg=c, timeout=10)
    except (requests.RequestException, OSError) as exc:
        C.warn(f"ZAP local servers check failed: {type(exc).__name__}: {C.redact(str(exc))}")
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
        add_r = _get(
            "/network/action/addLocalServer/",
            cfg=c,
            params={"address": h, "port": str(p_port), "api": "false", "proxy": "true"},
            timeout=10,
        )
    except (requests.RequestException, OSError) as exc:
        C.warn(f"ZAP failed to add proxy listener on {h}:{p_port}: "
               f"{type(exc).__name__}: {C.redact(str(exc))}")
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
    try:
        kf.parent.mkdir(parents=True, exist_ok=True)
        fd = C.open_nofollow_regular(
            kf,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
            verify_owner=True,
        )
        try:
            f = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        with f:
            f.write(key + "\n")
    except OSError as exc:
        C.warn(f"could not persist ZAP API key to {C.redact(str(kf))}: "
               f"{type(exc).__name__}: {C.redact(str(exc))}")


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


def _get(path: str, cfg: C.Config | dict | None = None, *,
         params: dict | None = None, timeout: int = 10):
    """GET one ZAP API endpoint, authenticating via the request header.

    Every daemon call in this module goes through here so the API key is
    always carried in the ``API_KEY_HEADER`` request header and can never
    reappear as a URL query parameter: URLs are captured by local access
    logging and interpolated into exception text when a request fails.
    """
    import requests

    return requests.get(_url(path, cfg=cfg), params=params,
                        headers={API_KEY_HEADER: _api_key(cfg=cfg)},
                        timeout=timeout)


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
        r = _get("/core/view/version/", cfg=c, timeout=3)
        if r.status_code == 200:
            C.ok(f"ZAP {r.text.strip()} already running on {host}:{port}")
            config_passive(cfg=c)
            if p_port != port and not ensure_proxy_listener(cfg=c, verify_tcp=True):
                return 1
            return 0
    except (requests.RequestException, OSError):
        # Expected when no ZAP daemon is listening yet.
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
    try:
        cfg_file.parent.mkdir(parents=True, exist_ok=True)
        fd = C.open_nofollow_regular(
            cfg_file,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
            verify_owner=True,
        )
        try:
            f = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        with f:
            f.write(cfg_props)
    except OSError as exc:
        C.warn(f"could not write ZAP config file {C.redact(str(cfg_file))}: "
               f"{type(exc).__name__}: {C.redact(str(exc))}")
        return 1
    cmd = [str(script), "-daemon", "-host", host, "-port", str(port),
           "-configfile", str(cfg_file)]
    if p_port != port:
        C.log(f"starting ZAP daemon on {host}:{port} (API) and {host}:{p_port} (proxy, passive only)")
    else:
        C.log(f"starting ZAP daemon on {host}:{port} (passive only)")
    C.spawn_detached(cmd, cwd=str(C.ROOT))

    for _ in range(60):
        try:
            r = _get("/core/view/version/", cfg=c, timeout=5)
            if r.status_code == 200:
                C.ok(f"ZAP {r.text.strip()} ready")
                config_passive(cfg=c)
                if p_port != port and not ensure_proxy_listener(cfg=c, verify_tcp=True):
                    return 1
                return 0
        except (requests.RequestException, OSError):
            # Expected while the newly spawned daemon is still binding its port.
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
            r = _get(path, cfg=c, params=extra, timeout=20)
            if r.status_code != 200:
                C.warn(f"zap config {path}: HTTP {r.status_code}")
                continue
            try:
                payload = r.json()
            except ValueError:
                payload = {}
            if isinstance(payload, dict) and payload.get("code") and payload.get("message"):
                C.warn(f"zap config {path}: {payload.get('message')}")
        except (requests.RequestException, OSError) as exc:
            C.warn(f"zap config {path}: {type(exc).__name__}: {C.redact(str(exc))}")


def _truncation_reason(meta: dict) -> str:
    """Build a concise redacted summary describing why a ZAP export is incomplete."""
    incomplete = meta.get("incomplete_sites") or []
    n_sites = len(incomplete)
    first = incomplete[0] if incomplete and isinstance(incomplete[0], dict) else {}
    first_reason = str(first.get("reason") or "pagination aborted")
    if n_sites <= 1:
        return C.redact(f"ZAP alerts export incomplete/truncated: {first_reason}")
    return C.redact(
        f"ZAP alerts export incomplete/truncated across {n_sites} site(s) (first: {first_reason})"
    )


def _fetch_passive_session_with_meta(
    cfg: C.Config | dict | None = None,
) -> tuple[bool, str, dict, list, list, dict]:
    """Fetch passive scanner state, sites, alerts, and pagination completeness metadata.

    Returns ``(ok, reason, scanners, sites, raw_alerts, meta)`` where ``meta``
    carries ``alerts_truncated``, ``pages_fetched``, and ``incomplete_sites``.
    """
    import requests

    c = C.as_config(cfg)
    meta: dict = {
        "alerts_truncated": False,
        "pages_fetched": 0,
        "incomplete_sites": [],
    }
    try:
        r = _get("/pscan/view/recordsToScan/", cfg=c, timeout=30)
        r2 = _get("/core/view/sites/", cfg=c, timeout=30)
    except (requests.RequestException, OSError) as exc:
        detail = f"{type(exc).__name__}: {C.redact(str(exc))}"
        C.warn(f"ZAP export failed (is the daemon running?): {detail}")
        return False, f"daemon unreachable: {detail}", {}, [], [], meta
    if r2.status_code != 200:
        C.warn(f"ZAP sites request failed: HTTP {r2.status_code}")
        return False, f"sites request failed: HTTP {r2.status_code}", {}, [], [], meta
    try:
        sites_doc = r2.json()
    except ValueError:
        C.warn("ZAP sites response was not JSON; export aborted")
        return False, "sites response was not JSON", {}, [], [], meta
    if not isinstance(sites_doc, dict):
        C.warn("ZAP sites response was valid JSON but not an object; export aborted")
        return False, "sites response was not an object", {}, [], [], meta
    sites = sites_doc.get("sites")
    if sites is None:
        sites = []
    if not isinstance(sites, list):
        C.warn("ZAP sites response carried a non-list 'sites' field; export aborted")
        return False, "sites field was not a list", {}, [], [], meta
    alerts = []
    page_size = 500
    max_pages = 50
    for site in sites:
        start = 0
        for page_idx in range(max_pages):
            try:
                a = _get(
                    "/core/view/alerts/",
                    cfg=c,
                    params={"baseurl": site, "start": str(start), "count": str(page_size)},
                    timeout=60,
                )
            except (requests.RequestException, OSError) as exc:
                err_reason = f"{type(exc).__name__}: {C.redact(str(exc))}"
                C.warn(f"ZAP alerts request failed for {C.redact(str(site))} (start={start}): "
                       f"{err_reason}")
                meta["alerts_truncated"] = True
                meta["incomplete_sites"].append({
                    "site": C.redact(str(site)),
                    "start": start,
                    "reason": err_reason,
                })
                break
            if a.status_code != 200:
                err_reason = f"HTTP {a.status_code}"
                C.warn(f"ZAP alerts request returned {err_reason} for {C.redact(str(site))}")
                meta["alerts_truncated"] = True
                meta["incomplete_sites"].append({
                    "site": C.redact(str(site)),
                    "start": start,
                    "reason": err_reason,
                })
                break
            try:
                alerts_doc = a.json()
            except ValueError:
                err_reason = "alerts response was not JSON"
                C.warn(f"ZAP alerts response was not JSON for {C.redact(str(site))} (start={start}); stopping pagination for site")
                meta["alerts_truncated"] = True
                meta["incomplete_sites"].append({
                    "site": C.redact(str(site)),
                    "start": start,
                    "reason": err_reason,
                })
                break
            if not isinstance(alerts_doc, dict):
                err_reason = "alerts response was not an object"
                C.warn(f"ZAP alerts response was valid JSON but not an object for {C.redact(str(site))}; stopping pagination for site")
                meta["alerts_truncated"] = True
                meta["incomplete_sites"].append({
                    "site": C.redact(str(site)),
                    "start": start,
                    "reason": err_reason,
                })
                break
            batch = alerts_doc.get("alerts")
            if batch is None:
                batch = []
            if not isinstance(batch, list):
                err_reason = "alerts field was not a list"
                C.warn(f"ZAP alerts response carried a non-list 'alerts' field for {C.redact(str(site))}; stopping pagination for site")
                meta["alerts_truncated"] = True
                meta["incomplete_sites"].append({
                    "site": C.redact(str(site)),
                    "start": start,
                    "reason": err_reason,
                })
                break
            meta["pages_fetched"] += 1
            alerts.extend(batch)
            if len(batch) < page_size:
                break
            if page_idx == max_pages - 1:
                err_reason = f"reached max_pages={max_pages} cap ({max_pages * page_size} alerts)"
                C.warn(
                    f"ZAP alerts pagination for {C.redact(str(site))} {err_reason}; export is truncated"
                )
                meta["alerts_truncated"] = True
                meta["incomplete_sites"].append({
                    "site": C.redact(str(site)),
                    "start": start + page_size,
                    "reason": err_reason,
                })
            start += page_size
    if meta["alerts_truncated"]:
        C.warn(_truncation_reason(meta))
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
    return True, "", scanners, sites, alerts, meta


def _fetch_passive_session(
    cfg: C.Config | dict | None = None,
) -> tuple[bool, str, dict, list, list]:
    """Fetch the passive scanner state, sites, and alerts from the daemon.

    Returns ``(ok, reason, scanners, sites, raw_alerts)``.  ``ok`` is False for
    every condition under which the historical export aborted (daemon
    unreachable, non-JSON or malformed sites body); the reason names what
    failed so the caller can record the failure instead of reading silence as
    "no traffic".  The raw alert list is unfiltered: segmentation and
    attribution happen in the caller.
    """
    ok, reason, scanners, sites, alerts, _meta = _fetch_passive_session_with_meta(cfg=cfg)
    return ok, reason, scanners, sites, alerts


def export(outdir: Path, cfg: C.Config | dict | None = None) -> bool:
    """Dump the whole passive session to ``outdir`` without capture metadata.

    Legacy whole-session export: every alert the daemon holds is written, with
    no capture identity and no attribution.  Capture-aware callers
    (``dynamic --proxy``, ``zap export --apk``) use :func:`export_capture`
    instead, which segments the session and records provenance.
    """
    c = C.as_config(cfg)
    outdir.mkdir(parents=True, exist_ok=True)
    ok, _reason, scanners, sites, alerts, fetch_meta = _fetch_passive_session_with_meta(cfg=c)
    if not ok:
        return False
    valid_alerts = []
    for a in alerts:
        try:
            SC.from_zap(a)
            valid_alerts.append(a)
        except SC.SchemaValidationError as exc:
            C.warn(f"ZAP: skipped invalid alert: {exc}")
    truncated = bool(fetch_meta.get("alerts_truncated", False))
    doc: dict = {
        "schema_version": SC.SCHEMA_VERSION,
        "scanners": scanners,
        "sites": C.redact_data(sites),
        "alerts": C.redact_data(valid_alerts),
        "alerts_truncated": truncated,
        "pages_fetched": int(fetch_meta.get("pages_fetched", 0)),
        "incomplete_sites": C.redact_data(fetch_meta.get("incomplete_sites") or []),
        "generated_at": C.now_iso(),
    }
    if truncated:
        doc["interrupted"] = _truncation_reason(fetch_meta)
    C.write_json(outdir / "zap_passive.json", doc)
    C.ok(f"ZAP: {len(valid_alerts)} passive alert(s) exported")
    return True


def new_capture_id() -> str:
    """A fresh opaque identifier (32 hex chars) for a capture window or a batch."""
    return uuid.uuid4().hex


def _normalize_host(val: str) -> str:
    """Lower-case host without brackets or a trailing ``:port`` (IPv4 only)."""
    h = str(val or "").strip().strip("[]").lower()
    if h.count(":") == 1 and h.rsplit(":", 1)[1].isdigit():
        h = h.rsplit(":", 1)[0]
    return h


def _alert_host(alert: dict) -> str:
    """Lower-case hostname of a ZAP alert, without port or brackets.

    The alert URL is the primary source (``urlsplit`` strips port and IPv6
    brackets); ZAP's own ``hostname`` field is the fallback.
    """
    url = str(alert.get("url") or "").strip()
    host = ""
    if "://" in url:
        try:
            host = (urlsplit(url).hostname or "").strip().lower()
        except ValueError:
            host = ""
    if not host:
        host = _normalize_host(alert.get("hostname"))
    return host


def _hosts_join(alert_host: str, evidence: set[str]) -> bool:
    """True when the alert's host is (or is a subdomain of) an evidence host.

    One-way dot-boundary suffix matching keeps ``api.example.com`` joined to
    ``example.com`` while ``notexample.com`` stays separate and an apex domain
    observed only as background traffic never joins a target that only
    references a subdomain.
    """
    if not alert_host or not evidence:
        return False
    if alert_host in evidence:
        return True
    return any(alert_host.endswith("." + h) for h in evidence if h)


def _target_evidence_hosts(base: Path | None) -> tuple[set[str], list[str]]:
    """Hosts the target itself is known to contact, from its own artefacts.

    Reads the target's runtime observations (``dynamic/events.json`` hook
    events carry structured ``host``/``url`` fields) and its static scan
    (URLs inside finding evidence/locations).  Both artefacts live under the
    target's work directory, so the join never reaches outside it.  Returns
    the host set and the sources that actually contributed, so the artefact
    can state what the attribution was based on.
    """
    hosts: set[str] = set()
    sources: list[str] = []
    if base is None:
        return hosts, sources
    base = Path(base)
    events = C.read_json(base / "dynamic" / "events.json")
    if isinstance(events, list):
        sources.append("dynamic/events.json")
        for ev in events:
            if not isinstance(ev, dict):
                continue
            d = ev.get("data")
            if not isinstance(d, dict):
                continue
            h = d.get("host")
            if isinstance(h, str) and h.strip():
                hosts.add(_normalize_host(h))
            u = d.get("url")
            if isinstance(u, str) and "://" in u:
                try:
                    hu = (urlsplit(u).hostname or "").strip().lower()
                except ValueError:
                    hu = ""
                if hu:
                    hosts.add(hu)
    static = C.read_json(base / "static.json")
    if isinstance(static, dict) and isinstance(static.get("findings"), list):
        sources.append("static.json")
        for f in static["findings"][:5000]:
            if not isinstance(f, dict):
                continue
            for key in ("location", "evidence"):
                val = f.get(key)
                if isinstance(val, str):
                    for m in _URL_HOST_RE.findall(val):
                        hosts.add(_normalize_host(m))
    return {h for h in hosts if h}, sources


def _daemon_alert_count(cfg: C.Config | dict | None = None) -> int | None:
    """Alerts currently held by the daemon, or None when it did not answer."""
    import requests

    try:
        r = _get("/core/view/numberOfAlerts/", cfg=cfg, timeout=10)
    except (requests.RequestException, OSError):
        return None
    if r.status_code != 200:
        return None
    try:
        doc = r.json()
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    try:
        return max(0, int(doc.get("numberOfAlerts")))
    except (TypeError, ValueError):
        return None


def _snapshot_session(cfg: C.Config | dict | None = None) -> tuple[bool, str]:
    """Snapshot the daemon's current session to disk (non-destructive)."""
    import requests

    try:
        r = _get("/core/action/snapshotSession/", cfg=cfg, timeout=60)
    except (requests.RequestException, OSError) as exc:
        return False, f"snapshot request failed: {type(exc).__name__}: {C.redact(str(exc))[:120]}"
    if r.status_code != 200:
        return False, f"snapshot failed: HTTP {r.status_code}"
    try:
        payload = r.json()
    except ValueError:
        payload = {}
    if isinstance(payload, dict) and payload.get("code"):
        return False, f"snapshot refused: {payload.get('message') or payload.get('code')}"
    return True, "snapshot written by the daemon"


def _new_session(label: str, cfg: C.Config | dict | None = None) -> tuple[bool, str]:
    """Start a fresh in-memory ZAP session, discarding the snapshotted one."""
    import requests

    try:
        r = _get("/core/action/newSession/", cfg=cfg,
                 params={"name": f"secaudit-capture-{label}"}, timeout=60)
    except (requests.RequestException, OSError) as exc:
        return False, f"session reset request failed: {type(exc).__name__}: {C.redact(str(exc))[:120]}"
    if r.status_code != 200:
        return False, f"session reset failed: HTTP {r.status_code}"
    try:
        payload = r.json()
    except ValueError:
        payload = {}
    if isinstance(payload, dict) and payload.get("code"):
        return False, f"session reset refused: {payload.get('message') or payload.get('code')}"
    return True, "fresh ZAP session started"


def begin_capture(
    cfg: C.Config | dict | None = None,
    *,
    target: dict | None = None,
    batch_id: str = "",
    proxy_requested: bool = False,
    proxy_applied: bool = False,
    listener_verified: bool | None = None,
) -> dict:
    """Open a per-target capture window on the shared passive daemon.

    The daemon is reused across targets and possibly across engagements, so a
    window is only trustworthy once the alerts already held by the daemon
    cannot bleed into it.  Foreign history is never destroyed: it is
    snapshotted to disk first and only then a fresh ZAP session is started
    (quarantine).  When the daemon refuses the snapshot or the reset, the
    capture is marked ``unisolated`` and :func:`export_capture` will refuse to
    attribute anything observed in the window to the target.

    ``target`` is the minimal target identity (``package`` plus the APK
    ``sha256`` when known) the persisted artefact carries for load-time
    verification.
    """
    capture: dict = {
        "capture_schema_version": CAPTURE_SCHEMA_VERSION,
        "capture_id": new_capture_id(),
        "batch_id": str(batch_id or ""),
        "target": dict(target) if isinstance(target, dict) else None,
        "started_at": C.now_iso(),
        "ended_at": None,
        "proxy": {
            "requested": bool(proxy_requested),
            "applied": bool(proxy_applied),
            "host": zap_host(cfg=cfg),
            "port": proxy_port(cfg=cfg),
        },
        "listener": {"verified": listener_verified},
        "isolation": {
            "mode": "unknown",
            "pre_existing_alerts": None,
            "snapshot": None,
            "reason": None,
        },
    }
    iso = capture["isolation"]
    pre = _daemon_alert_count(cfg=cfg)
    if pre is None:
        iso["mode"] = "unisolated"
        iso["reason"] = "daemon alert count could not be read; the window cannot be treated as isolated"
        C.warn("ZAP: could not read the daemon's alert count; no alert in this window "
               "will be attributed to the target")
        return capture
    iso["pre_existing_alerts"] = pre
    if pre == 0:
        # Ensure passive-scanner posture is configured even when this process
        # did not run start() itself.
        config_passive(cfg=cfg)
        iso["mode"] = "clean_session"
        return capture
    # Non-zero alerts: another target, an earlier run, or an operator's own
    # session.  Quarantine (snapshot, then reset) instead of clearing.
    snap_ok, snap_detail = _snapshot_session(cfg=cfg)
    iso["snapshot"] = {"ok": snap_ok, "detail": snap_detail}
    if not snap_ok:
        iso["mode"] = "unisolated"
        iso["reason"] = (f"pre-existing daemon alerts could not be snapshotted "
                         f"({snap_detail}); the shared session was not reset")
        C.warn(f"ZAP: {snap_detail}; refusing to reset the shared session, so no "
               "alert in this window will be attributed to the target")
        return capture
    reset_ok, reset_detail = _new_session(capture["capture_id"][:12], cfg=cfg)
    if not reset_ok:
        iso["mode"] = "unisolated"
        iso["reason"] = f"session reset refused ({reset_detail}); pre-existing alerts were preserved"
        C.warn(f"ZAP: {reset_detail}; no alert in this window will be attributed to the target")
        return capture
    # A fresh session must drop the passive-scanner posture nothing else sets
    # up if this process did not run start() itself.
    config_passive(cfg=cfg)
    after = _daemon_alert_count(cfg=cfg)
    if after != 0:
        iso["mode"] = "unisolated"
        iso["reason"] = "daemon still reports alerts after the session reset"
        C.warn("ZAP: session reset did not empty the daemon's alerts; no alert in "
               "this window will be attributed to the target")
        return capture
    iso["mode"] = "quarantined"
    C.warn(f"ZAP: quarantined {pre} pre-existing daemon alert(s) ({snap_detail}) before "
           "capturing this target; the pre-existing alerts are preserved, never attributed")
    return capture


def manual_capture(target: dict | None = None) -> dict:
    """A capture record for a whole-session export outside any capture window.

    Used by the standalone ``zap export`` CLI form: it dumps what the daemon
    holds without opening a window or touching the session.
    """
    return {
        "capture_schema_version": CAPTURE_SCHEMA_VERSION,
        "capture_id": new_capture_id(),
        "batch_id": "",
        "target": dict(target) if isinstance(target, dict) else None,
        "started_at": C.now_iso(),
        "ended_at": None,
        "proxy": None,
        "listener": None,
        "isolation": {
            "mode": "manual",
            "pre_existing_alerts": None,
            "snapshot": None,
            "reason": "whole-session export outside a capture window",
        },
    }


def _endpoint_observations(
    attributed: list,
    cap: dict,
) -> list[dict]:
    """Sanitized endpoint observations derived from *attributed* alerts only.

    Unattributed device/background traffic never becomes an endpoint record:
    the join policy attributes proxy evidence to the target through the same
    host-join the alerts themselves went through, so the endpoint list cannot
    grow an app attribution the alert list does not already carry.  Each
    record carries the capture window's identity; values (query, header,
    body) are withheld by the shared model.
    """
    from . import network_evidence as NE

    target = cap.get("target") if isinstance(cap.get("target"), dict) else None
    run_block = cap.get("run") if isinstance(cap.get("run"), dict) else {}
    run_id = str(run_block.get("run_id") or "")
    capture_id = str(cap.get("capture_id") or "")
    out: list[dict] = []
    for a in attributed:
        try:
            rec = NE.from_zap_alert(
                a, target=target, run_id=run_id, capture_id=capture_id,
            )
        except (TypeError, ValueError, KeyError, AttributeError) as exc:
            C.warn(f"ZAP: endpoint observation skipped: {type(exc).__name__}: {C.redact(str(exc))[:120]}")
            continue
        if rec is not None:
            out.append(rec)
    merged, _truncated = NE.merge_observations(out)
    return merged


def _write_capture_artefact(
    outdir: Path,
    cap: dict,
    scanners: dict,
    sites: list,
    attributed: list,
    unattributed: list,
    unattributed_hosts: list[str],
    join_sources: list[str],
    evidence_host_count: int,
    fetch_meta: dict | None = None,
) -> None:
    """Write zap_passive.json with the additive capture metadata block."""
    meta = fetch_meta if isinstance(fetch_meta, dict) else {}
    truncated = bool(meta.get("alerts_truncated", False))
    pages_fetched = int(meta.get("pages_fetched", 0))
    incomplete_sites = list(meta.get("incomplete_sites") or [])
    trunc_reason = _truncation_reason(meta) if truncated else None
    cap["ended_at"] = C.now_iso()
    cap["export"] = {
        "ok": not truncated,
        "partial": truncated,
        "reason": trunc_reason,
        "pages_fetched": pages_fetched,
        "alerts_truncated": truncated,
        "incomplete_sites": C.redact_data(incomplete_sites),
    }
    cap["counts"] = {
        "sites": len(sites),
        "raw_alerts": len(attributed) + len(unattributed),
        "attributed_alerts": len(attributed),
        "unattributed_alerts": len(unattributed),
    }
    cap["attribution"] = {
        "join_sources": join_sources,
        "evidence_hosts": evidence_host_count,
        "unattributed_hosts": unattributed_hosts[:_UNATTRIBUTED_HOSTS_SAMPLE],
    }
    # Additive endpoint view over the attributed alerts; an artefact reader
    # from before this block ignores it like any unknown key.
    endpoints = _endpoint_observations(attributed, cap)
    doc: dict = {
        "schema_version": SC.SCHEMA_VERSION,
        "scanners": scanners,
        "sites": C.redact_data(sites),
        "alerts": C.redact_data(attributed),
        "endpoints": C.redact_data(endpoints),
        "alerts_truncated": truncated,
        "pages_fetched": pages_fetched,
        "incomplete_sites": C.redact_data(incomplete_sites),
        "generated_at": C.now_iso(),
        "capture": C.redact_data(cap),
    }
    if truncated and trunc_reason:
        doc["interrupted"] = trunc_reason
    C.write_json(outdir / "zap_passive.json", doc)
    C.ok(
        f"ZAP: {len(attributed)} passive alert(s) attributed to the target "
        f"({cap['counts']['raw_alerts']} raw, {len(unattributed)} unattributed)"
        + (f", {len(endpoints)} endpoint(s)" if endpoints else "")
    )


def export_capture(
    capture: dict | None,
    outdir: Path,
    cfg: C.Config | dict | None = None,
    *,
    base: Path | None = None,
    listener_verified: bool | None = None,
    proxy_applied: bool | None = None,
) -> bool:
    """Write one target's passive-capture artefact with capture metadata.

    Returns True only when the daemon answered and the artefact was written;
    an aborted export persists nothing (a missing artefact reads as "no
    evidence was exported", never as "no traffic found") and the caller
    records the failure.  Re-exporting the same target replaces the artefact
    atomically.

    Attribution is deliberately narrow: alerts captured inside an isolated
    window (``clean_session``/``quarantined``) are attributed to the target
    only when their host also appears in the target's own runtime or static
    evidence under ``base``; everything else is counted as unattributed
    device/background traffic and kept out of the findings list.  A
    ``manual`` record without a target base keeps the legacy whole-session
    behaviour.  An ``unisolated`` window attributes nothing.
    """
    c = C.as_config(cfg)
    outdir = Path(outdir)
    # Deep copy: the artefact's copy is stamped with ended_at/counts and must
    # never alias the caller's capture record.
    cap = copy.deepcopy(capture) if isinstance(capture, dict) else manual_capture()
    iso = cap.get("isolation") if isinstance(cap.get("isolation"), dict) else {}
    mode = str(iso.get("mode") or "")
    # The capture already names its window and target; the run context ties
    # the artefact to the toolkit invocation that exported it.
    cap["run"] = AC.current_run(cfg=c).to_dict()
    if isinstance(cap.get("listener"), dict) and listener_verified is not None:
        cap["listener"]["verified"] = bool(listener_verified)
    if isinstance(cap.get("proxy"), dict) and proxy_applied is not None:
        cap["proxy"]["applied"] = bool(proxy_applied)

    ok, reason, scanners, sites, alerts, fetch_meta = _fetch_passive_session_with_meta(cfg=c)
    if not ok:
        C.warn(f"ZAP capture export failed: {reason}")
        return False
    valid_alerts = []
    for a in alerts:
        try:
            SC.from_zap(a)
            valid_alerts.append(a)
        except SC.SchemaValidationError as exc:
            C.warn(f"ZAP: skipped invalid alert: {exc}")

    attributable_window = mode in ATTRIBUTABLE_MODES
    # The host-join needs somewhere to read the target's own evidence from and
    # a target identity to attribute to; without either, the window-level
    # isolation above is the only attribution boundary.
    join_applies = (
        base is not None
        and isinstance(cap.get("target"), dict)
        and (attributable_window or mode == "manual")
    )
    in_window = attributable_window or mode == "manual"
    if not in_window and valid_alerts:
        # unisolated/unknown: the daemon holds history this window cannot be
        # separated from, so nothing is attributed to the target.  The alerts
        # stay in the unattributed counts so the artefact states that
        # something was observed and why it is not target evidence.
        C.warn(f"ZAP: {len(valid_alerts)} alert(s) were observed but the capture "
               "window was not isolated; none will be attributed to the target")

    evidence_hosts: set[str] = set()
    join_sources: list[str] = []
    if join_applies:
        evidence_hosts, join_sources = _target_evidence_hosts(base)

    attributed: list = []
    unattributed: list = []
    unattributed_hosts: set[str] = set()
    for a in valid_alerts:
        if in_window and (not join_applies or _hosts_join(_alert_host(a), evidence_hosts)):
            attributed.append(a)
        else:
            unattributed.append(a)
            host = _alert_host(a)
            if host:
                unattributed_hosts.add(host)
    if in_window and join_applies and unattributed:
        C.warn(f"ZAP: {len(unattributed)} alert(s) on {len(unattributed_hosts)} host(s) not seen "
               "in the target's own evidence were recorded as unattributed device/background "
               "traffic, not app findings")

    outdir.mkdir(parents=True, exist_ok=True)
    _write_capture_artefact(
        outdir, cap, scanners, sites, attributed, unattributed,
        sorted(unattributed_hosts), join_sources, len(evidence_hosts),
        fetch_meta=fetch_meta,
    )
    return True


def capture_export_incomplete_reason(artefact: Path) -> str:
    """The persisted capture's self-declared incompleteness reason, or "" when complete.

    ``dynamic/run.py`` consults this before recording the ``zap`` stage status
    so a truncated or interrupted export records ``partial`` on the marker
    instead of a clean ``ok``: the export call answered and wrote the
    artefact, but the capture covers its alert surface only in part.
    Reads the artefact's own completeness metadata (``alerts_truncated`` /
    ``interrupted`` / ``capture.export``); an unreadable or absent artefact
    reads as complete — the export call already reports that failure and the
    caller records it.
    """
    data = C.read_json(Path(artefact))
    if not isinstance(data, dict):
        return ""
    cap = data.get("capture") if isinstance(data.get("capture"), dict) else {}
    exp = cap.get("export") if isinstance(cap.get("export"), dict) else {}
    if not bool(data.get("alerts_truncated")) and not bool(exp.get("partial")):
        return ""
    for candidate in (data.get("interrupted"), exp.get("reason")):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return "ZAP alerts export incomplete/truncated"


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
    except (OSError, subprocess.SubprocessError) as exc:
        C.warn(f"could not read device http_proxy setting: {type(exc).__name__}: {C.redact(str(exc))}")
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


def check_reachability(cfg: C.Config | dict | None = None) -> dict:
    """Check ZAP API reachability, proxy listener TCP state, and API key presence."""
    a_port = api_port(cfg=cfg)
    p_port = proxy_port(cfg=cfg)
    zcfg = C.as_config(cfg).get("zap", {})
    key_env = str(zcfg.get("api_key_env") or "ZAP_API_KEY") if isinstance(zcfg, dict) else "ZAP_API_KEY"
    env_key_set = bool(os.environ.get(key_env, "").strip())
    kf = key_file()
    try:
        key_file_exists = kf.is_file() and bool(kf.read_text(encoding="utf-8", errors="ignore").strip())
    except OSError:
        key_file_exists = False
    try:
        host = zap_host(cfg=cfg)
    except ValueError as exc:
        return {
            "host": "<invalid>",
            "api_port": a_port,
            "proxy_port": p_port,
            "api_reachable": False,
            "api_version": "",
            "api_error": C.redact(str(exc)),
            "proxy_reachable": False,
            "api_key_env": key_env,
            "env_key_set": env_key_set,
            "key_file": str(kf),
            "key_file_exists": key_file_exists,
        }
    api_reachable = False
    api_error = ""
    version = ""
    try:
        r = _get("/core/view/version/", cfg=cfg, timeout=5)
        api_reachable = r.status_code == 200
        if api_reachable:
            try:
                version = str((r.json() or {}).get("version") or "")
            except Exception:
                version = ""
        else:
            api_error = f"HTTP {r.status_code}"
    except Exception as exc:
        api_error = C.redact(str(exc))
    proxy_tcp_ok = False
    try:
        proxy_tcp_ok = is_proxy_reachable(host, p_port, cfg=cfg)
    except Exception:
        proxy_tcp_ok = False
    return {
        "host": host,
        "api_port": a_port,
        "proxy_port": p_port,
        "api_reachable": api_reachable,
        "api_version": version,
        "api_error": api_error,
        "proxy_reachable": proxy_tcp_ok,
        "api_key_env": key_env,
        "env_key_set": env_key_set,
        "key_file": str(kf),
        "key_file_exists": key_file_exists,
    }

