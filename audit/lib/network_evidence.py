"""Sanitized shared endpoint-observation model and controlled TLS trust evidence.

Network endpoint evidence reaches SecAudit from three producers — the Frida
runtime hooks (``network``/``ssl``/``webview`` on Android,
``ios_network``/``ios_ssl``/``ios_webview`` on iOS), the ZAP passive proxy
(attributed alerts) and the optional read-only mitmproxy observer (normalized
flows) — and until now each encoded endpoints in its own artefact shape with
its own partial sanitization.  This module is the shared, additive model those
producers map into so endpoint evidence can be reviewed and reproduced
without query, authorization, cookie or request-body secrets:

- :func:`normalize_path_template` folds identifier-like path segments into
  ``{param}`` placeholders and drops query strings entirely, so two calls to
  the same endpoint collapse to one template that cannot carry a per-call
  secret.  Query/header/body *values* are never represented anywhere in the
  model; at most the sanitized producers' key *names* are kept.
- :func:`build_observation` builds one sanitized endpoint record carrying the
  identity an honest join needs — target, capture, run, PID/process, source
  engine and a content-derived evidence id — plus the request line and the
  observed outcome, and explicit redaction flags stating what was withheld.
- :func:`classify_trust` names the TLS trust behaviour an event actually
  exhibits (platform acceptance, custom-trust acceptance with unknown chain
  validity, hostname mismatch, platform rejection, pin validation, unpin-mode
  bypass, ...) instead of letting a proxy success or a cancelled challenge
  stand in for a pinning claim.
- :func:`pin_verdict` derives the controlled custom-pinning verdict from the
  evidence itself: direct pin validation events, or a baseline/unpin run pair
  against a chain whose public-trust validity is known.  An unpin-mode
  acceptance alone is never a pinning conclusion.
- :func:`session_gaps` names what a session did *not* measure (traffic the
  exerciser never drove, non-HTTP transports, a session whose hooks never
  fired) so absent evidence reads as a gap, not a pass; :func:`proxy_gaps`
  adds the proxy-lifecycle gaps from a run's final stamped proxy state.

This module is a leaf: it imports only ``lib.common`` and never any stage
driver, so both platform drivers and the report loader can use it without
creating import cycles.  Everything here is additive over the existing
artefacts; the existing finding ids, redaction policy and passive-only
posture are untouched.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import common as C

#: Version of the additive endpoint-observation records and artefacts.
ENDPOINT_SCHEMA_VERSION = 1

# Bounded rendering/artefact philosophy, mirroring the event and flow caps:
# a chatty app must not be able to inflate the artefact without bound.
MAX_ENDPOINTS = 1000
MAX_QUERY_KEYS = 30
MAX_SEGMENT_CHARS = 80
MAX_TEMPLATE_SEGMENTS = 12
MAX_TEMPLATE_CHARS = 300
MAX_EVIDENCE_ALTS = 5

# Transport classification for the explicit non-HTTP gap.
TRANSPORT_HTTP = "http"
TRANSPORT_TLS = "tls"
TRANSPORT_NON_HTTP = "non_http"

# Lifecycle phases carried over from the constructed/attempt/outcome model:
# a constructed request is intent, an attempt is a send that may never
# complete, and an outcome is a completion, failure or trust verdict.  A
# missing response never removes a detected attempt.
PHASE_CONSTRUCTED = "constructed"
PHASE_ATTEMPT = "attempt"
PHASE_OUTCOME = "outcome"

# Which run of a controlled pair produced the observation.  ``baseline`` is a
# session with the toolkit's TLS-neutralising hook mode off; ``unpin`` is one
# with it on (validation deliberately bypassed to observe traffic).
RUN_MODE_BASELINE = "baseline"
RUN_MODE_UNPIN = "unpin"

# Producer engines.  Each record states its engine so joins stay per-source:
# proxy evidence is never promoted into app attribution by the model itself.
SOURCE_FRIDA = "frida"
SOURCE_ZAP = "zap"
SOURCE_MITMPROXY = "mitmproxy"

# Redaction flags every record carries: they state what the model withholds
# by construction, so a reviewer can verify the sanitization contract without
# trusting the absence of a field.
REDACTION_FLAGS: dict[str, bool] = {
    "query_values": True,
    "header_values": True,
    "body_values": True,
}

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_INT_RE = re.compile(r"^[0-9]+$")
# Base64-ish opaque token: mixed case, digits and padding, long enough that a
# human-readable path segment never matches.
# Opaque token: long, identifier-charset, and carrying at least one digit —
# the discriminator that keeps natural-language and CamelCase route segments
# ("UserNotificationSettings") readable while folding machine-generated
# identifiers.  A pure-alpha opaque token staying literal costs a little
# normalization, never a secret.
_TOKEN_RE = re.compile(r"^(?=[A-Za-z0-9_\-]{20,}={0,2}$)(?=[A-Za-z0-9_\-]*\d)")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Path segments that are structural version markers, never identifiers: they
# stay literal so `/v1/users/{id}` does not become `/v{param}/users/{id}`.
_LITERAL_SEGMENTS = frozenset({"v1", "v2", "v3", "v4", "v5", "api", "rest"})


def _clean_str(val: Any, limit: int) -> str:
    """Sanitized single-line string, redacted and length-capped."""
    if val is None:
        return ""
    if isinstance(val, bool):
        return ""
    text = C.redact(str(val)).replace("\r", " ").replace("\n", " ").strip()
    return text[:limit]


def _clean_host(val: Any) -> str:
    """Lower-case host or IP literal without brackets, port or credentials."""
    raw = _clean_str(val, 255)
    if not raw:
        return ""
    if "://" in raw or "@" in raw:
        try:
            host = (urlsplit(f"//{raw}" if "://" not in raw else raw).hostname or "")
        except ValueError:
            host = ""
        raw = host
    host = raw.strip().strip("[]").lower()
    if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
        host = host.rsplit(":", 1)[0]
    return host[:255]


def _clean_port(val: Any) -> int | None:
    """Valid TCP port from untrusted JSON, or None (never a fake default)."""
    if isinstance(val, bool) or val is None:
        return None
    try:
        port = int(val)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _default_port(scheme: str) -> int | None:
    if scheme == "https":
        return 443
    if scheme in ("http", "ws"):
        return 80
    return None


def _clean_scheme(val: Any) -> str:
    scheme = _clean_str(val, 16).lower()
    return scheme if re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme or "") else ""


def _clean_method(val: Any) -> str:
    method = _clean_str(val, 16).upper()
    return method if re.fullmatch(r"[A-Z]+", method or "") else ""


def normalize_path_template(path: str) -> str:
    """Reduce one request path to a secret-free template.

    The query string and fragment are dropped entirely (values *and* names —
    callers that want parameter names record them separately via
    :func:`query_key_names`), and identifier-like segments are folded into
    ``{param}`` placeholders so two calls to the same REST resource normalize
    to one template that cannot carry a per-call secret:

    - UUIDs become ``{uuid}``, long hex strings ``{hash}``, integers ``{id}``,
      e-mail-like segments ``{email}``, and long opaque mixed-case tokens
      ``{token}``;
    - structural segments such as ``v1``/``api`` stay literal, and short
      human-readable segments (``users``, ``orders.json``) stay literal so
      the template remains readable;
    - the template is capped at :data:`MAX_TEMPLATE_SEGMENTS` segments and
      :data:`MAX_TEMPLATE_CHARS` characters, with a ``/{...}`` marker when
      tail segments were dropped, so an app-controlled path cannot inflate
      the artefact.

    Non-UTF8/hostile input degrades to a capped literal ``/``-rooted string;
    this function never raises on app-controlled text.
    """
    raw = str(path or "")
    # Strip query/fragment before anything else: a value must not survive
    # even when the path itself later fails normalization.
    raw = raw.split("?", 1)[0].split("#", 1)[0]
    if not raw.startswith("/"):
        if "://" in raw:
            try:
                raw = urlsplit(raw).path or "/"
            except ValueError:
                raw = "/" + raw
        else:
            raw = "/" + raw.lstrip("/")
    segments: list[str] = []
    truncated = False
    for seg in raw.split("/"):
        if not seg:
            continue
        if len(segments) >= MAX_TEMPLATE_SEGMENTS:
            truncated = True
            break
        seg = seg[:MAX_SEGMENT_CHARS]
        if _UUID_RE.match(seg):
            segments.append("{uuid}")
        elif _EMAIL_RE.match(seg):
            segments.append("{email}")
        elif _INT_RE.match(seg):
            segments.append("{id}")
        elif len(seg) >= 16 and _HEX_RE.match(seg):
            segments.append("{hash}")
        elif len(seg) >= 20 and _TOKEN_RE.match(seg):
            segments.append("{token}")
        elif seg.lower() in _LITERAL_SEGMENTS:
            segments.append(seg.lower())
        else:
            segments.append(_clean_str(seg, MAX_SEGMENT_CHARS) or "{segment}")
    template = "/" + "/".join(segments) if segments else "/"
    if truncated and len(template) < MAX_TEMPLATE_CHARS:
        template = template.rstrip("/") + "/{...}"
    return template[:MAX_TEMPLATE_CHARS]


def query_key_names(query: str) -> list[str]:
    """Parameter *names* from a query string, values withheld.

    Mirrors the bounded parsing the mitmproxy producer applies: at most 100
    fields are parsed and at most :data:`MAX_QUERY_KEYS` distinct redacted
    names are returned, so neither values nor key names can inflate a record.
    """
    if not query:
        return []
    try:
        fields = parse_qs(str(query), keep_blank_values=True, max_num_fields=100)
    except Exception:
        return []
    names: list[str] = []
    for key in fields:
        name = _clean_str(key, 128)
        if name and name not in names:
            names.append(name)
        if len(names) >= MAX_QUERY_KEYS:
            break
    return names


# TLS trust-behaviour vocabulary.  Each value names what the evidence
# actually shows; the distinction that matters for honesty is that a proxy
# exchange succeeding, or an app cancelling an authentication challenge, is
# never a custom-pinning conclusion — see ``pin_verdict``.
TRUST_PLATFORM_ACCEPTED = "chain_accepted_platform"
TRUST_CUSTOM_ACCEPTED = "chain_accepted_custom"
TRUST_PLATFORM_REJECTED = "chain_rejected_platform"
TRUST_CUSTOM_REJECTED = "chain_rejected_custom"
TRUST_HOSTNAME_MISMATCH = "hostname_mismatch_accepted"
TRUST_HOSTNAME_VERIFIED = "hostname_verified"
TRUST_PIN_ACTIVE = "pin_check_active"
TRUST_PIN_FAILED = "pin_check_failed"
TRUST_CHALLENGE_REJECTED = "app_challenge_rejected"
TRUST_VERIFICATION_DISABLED = "verification_disabled"
TRUST_BYPASSED_UNPIN = "bypassed_by_unpin"
TRUST_WEBVIEW_PROCEED = "webview_ssl_error_proceeded"
TRUST_WEBVIEW_CANCEL = "webview_ssl_error_cancelled"
TRUST_OBSERVED = "trust_observed"

# Ground truth for the presented chain's public-trust validity.  Producers
# record ``unknown`` unless the scenario controls it (a local test harness
# knows exactly which certificate was presented); the controlled pin verdict
# only derives from a known validity.
CHAIN_VALIDITY_UNKNOWN = "unknown"
CHAIN_VALIDITY_VALID = "valid"
CHAIN_VALIDITY_UNTRUSTED = "untrusted"

# How the custom-pinning verdict was established.  ``unpin_only`` is the
# explicit non-conclusion: an unpin-mode acceptance without its baseline pair
# proves the hook neutralised validation, nothing about pinning.
PIN_BASIS_DIRECT = "direct_pin_validation"
PIN_BASIS_CONTROLLED_PAIR = "controlled_baseline_unpin_pair"
PIN_BASIS_UNPIN_ONLY = "unpin_only"
PIN_BASIS_NONE = "not_established"

# Android trust managers the platform itself ships.  Acceptance by one of
# these is ordinary trust behaviour and never a trust-all or pinning signal;
# a *custom* manager accepting is worth review, but the chain's validity
# stays unknown unless a controlled scenario supplies it.
_PLATFORM_TRUST_PREFIXES = (
    "com.android.org.conscrypt", "com.android.okhttp", "okhttp3.internal",
    "sun.security", "org.apache.harmony", "javax.net.ssl",
    "android.security.net.config",
)


def _is_platform_trust_manager(name: str) -> bool:
    return any(name.startswith(prefix) for prefix in _PLATFORM_TRUST_PREFIXES)


def _trust_manager_label(d: dict[str, Any]) -> str:
    """Class name of the trust manager an event names, '' when unknown.

    The hook's own ``undefined``/``null`` strings mean the identity was lost,
    which is unknown rather than custom.
    """
    tm = _clean_str(d.get("trust_manager"), 160)
    if not tm or tm.lower() in ("undefined", "null"):
        return ""
    return tm


def classify_trust(
    d: dict[str, Any],
    *,
    platform: str,
    chain_validity: str = CHAIN_VALIDITY_UNKNOWN,
) -> dict[str, Any] | None:
    """Name the TLS trust behaviour one hook event exhibits.

    ``d`` is the raw event payload (an ``ssl`` event on Android, an
    ``ios_ssl`` event on iOS, or a WebView SSL-error event).  The returned
    dict carries ``behavior``, ``outcome`` (``accepted``/``rejected``/
    ``observed``), the chain-validity ground truth given by the caller, and
    the non-identifying facts the event supplies (trust-manager class name,
    chain length, pin count, hostname/peer-host comparison).  ``None`` means
    the event carries no trust decision worth recording (bootstrap or
    bookkeeping events).

    ``chain_validity`` records what the *scenario* knows about the presented
    chain.  It stays ``unknown`` in ordinary runs — a hook observes a
    decision, not the cryptographic truth behind it — which is exactly why a
    custom TrustManager accepting a chain is recorded for review and never
    promoted to a trust-all or pinning claim here.
    """
    ev_name = _clean_str(d.get("event"), 120)
    outcome = _clean_str(d.get("outcome"), 24).lower()
    tm = _trust_manager_label(d)
    facts: dict[str, Any] = {}
    if tm:
        facts["trust_manager"] = tm
    chain_len = d.get("chain_len")
    if isinstance(chain_len, int) and not isinstance(chain_len, bool):
        facts["chain_len"] = chain_len
    pins = d.get("pins_count")
    if isinstance(pins, int) and not isinstance(pins, bool) and pins >= 0:
        facts["pins_count"] = pins

    def _result(behavior: str, obs_outcome: str, **extra: Any) -> dict[str, Any]:
        out: dict[str, Any] = {
            "behavior": behavior,
            "outcome": obs_outcome,
            "chain_validity": chain_validity,
        }
        out.update(facts)
        out.update(extra)
        return out

    # Deliberate validation-neutralising hook mode: record the bypass and the
    # run mode so a later verdict can pair it with the baseline run.
    if "unpin" in ev_name.lower():
        if "hostname" in ev_name.lower():
            verdict = d.get("verdict")
            if verdict is True or outcome == "accepted":
                return _result(
                    TRUST_BYPASSED_UNPIN, "accepted",
                    hostname=_clean_host(d.get("host")),
                    note="hostname verification bypassed by the unpin hook mode",
                )
            return _result(TRUST_OBSERVED, "observed",
                           hostname=_clean_host(d.get("host")))
        return _result(TRUST_BYPASSED_UNPIN, "accepted",
                       hostname=_clean_host(d.get("host")))

    if platform == "ios":
        return _classify_ios_trust(d, ev_name, outcome, _result)
    return _classify_android_trust(d, ev_name, outcome, tm, _result)


def _classify_android_trust(
    d: dict[str, Any],
    ev_name: str,
    outcome: str,
    tm: str,
    result: Any,
) -> dict[str, Any]:
    if "checkServerTrusted" in ev_name or "checkTrustedRecursive" in ev_name:
        accepted = outcome == "accepted" or d.get("verified") is True
        rejected = outcome == "rejected" or d.get("verified") is False
        if accepted and tm and not _is_platform_trust_manager(tm):
            # Custom manager accepted: the chain's validity is unknown from
            # this observation alone, so this is review evidence, never a
            # trust-all conclusion.
            return result(TRUST_CUSTOM_ACCEPTED, "accepted")
        if accepted:
            return result(TRUST_PLATFORM_ACCEPTED, "accepted")
        if rejected and tm and not _is_platform_trust_manager(tm):
            return result(TRUST_CUSTOM_REJECTED, "rejected")
        if rejected:
            return result(TRUST_PLATFORM_REJECTED, "rejected")
        return result(TRUST_OBSERVED, "observed")
    if ev_name == "NetworkSecurityTrustManager.checkPins":
        if outcome == "accepted":
            return result(TRUST_PIN_ACTIVE, "accepted")
        if outcome == "rejected":
            return result(TRUST_PIN_FAILED, "rejected")
        return result(TRUST_OBSERVED, "observed")
    if ev_name == "pinning_active":
        pins = d.get("pins_count")
        if isinstance(pins, int) and not isinstance(pins, bool) and pins > 0:
            return result(TRUST_PIN_ACTIVE, "accepted")
        return result(TRUST_OBSERVED, "observed")
    if ev_name == "pinning_failure_observed":
        return result(TRUST_PIN_FAILED, "rejected")
    if "HostnameVerifier" in ev_name:
        host = _clean_host(d.get("host"))
        peer = _clean_host(d.get("peer_host"))
        verdict = d.get("verdict")
        if verdict is True:
            if host and peer and host != peer:
                return result(TRUST_HOSTNAME_MISMATCH, "accepted",
                              hostname=host, peer_host=peer)
            return result(TRUST_HOSTNAME_VERIFIED, "accepted",
                          hostname=host, peer_host=peer)
        if verdict is False:
            return result(TRUST_PLATFORM_REJECTED, "rejected",
                          hostname=host, peer_host=peer)
        return result(TRUST_OBSERVED, "observed",
                      hostname=host, peer_host=peer)
    if "SslErrorHandler.proceed" in ev_name:
        return result(TRUST_WEBVIEW_PROCEED, "accepted")
    if "SslErrorHandler.cancel" in ev_name:
        return result(TRUST_WEBVIEW_CANCEL, "rejected")
    if "SslError" in ev_name:
        return result(TRUST_OBSERVED, "observed",
                      error=_clean_str(d.get("error"), 120))
    if ev_name == "native_ssl_verify":
        obs = outcome or "observed"
        if obs == "accepted":
            return result(TRUST_PLATFORM_ACCEPTED, "accepted")
        if obs == "rejected":
            return result(TRUST_PLATFORM_REJECTED, "rejected")
        return result(TRUST_OBSERVED, "observed")
    return result(TRUST_OBSERVED, "observed")


def _classify_ios_trust(
    d: dict[str, Any],
    ev_name: str,
    outcome: str,
    result: Any,
) -> dict[str, Any] | None:
    host = _clean_host(d.get("host"))
    # Bootstrap/bookkeeping events carry no trust decision.
    if ev_name in ("native_ssl_hooked", "urlsession_delegate_hooked"):
        return None
    if ev_name == "Network.peer_auth_disabled" or d.get("peer_auth_required") is False:
        return result(TRUST_VERIFICATION_DISABLED, "accepted", hostname=host)
    if ev_name.startswith("BoringSSL.") and (
        outcome == "trust_disabled" or d.get("mode") == 0
    ):
        return result(TRUST_VERIFICATION_DISABLED, "accepted", hostname=host)
    if outcome == "trust_disabled":
        return result(TRUST_VERIFICATION_DISABLED, "accepted", hostname=host)
    if ev_name in ("URLSession.challenge", "NSURLConnection.challenge"):
        disposition = _clean_str(d.get("disposition"), 32).lower()
        if disposition in ("cancel", "rejectprotectionspace", "reject_protection_space"):
            # A cancelled challenge is genuine app-side enforcement, but on
            # its own it neither proves a pinned certificate nor that the
            # presented chain was untrusted: record the rejection as such.
            return result(TRUST_CHALLENGE_REJECTED, "rejected",
                          hostname=host, disposition=disposition)
        if disposition in ("usecredential", "performdefaulthandling"):
            return result(TRUST_PLATFORM_ACCEPTED, "accepted",
                          hostname=host, disposition=disposition)
        return result(TRUST_OBSERVED, "observed",
                      hostname=host, disposition=disposition)
    trusted = d.get("trusted")
    if ev_name.startswith("SecTrust") or "SecTrust" in ev_name:
        if trusted is True or outcome == "accepted":
            return result(TRUST_PLATFORM_ACCEPTED, "accepted", hostname=host)
        if trusted is False or outcome == "rejected":
            return result(TRUST_PLATFORM_REJECTED, "rejected", hostname=host)
        return result(TRUST_OBSERVED, "observed", hostname=host)
    if ev_name == "Network.min_tls_version":
        return result(TRUST_OBSERVED, "observed", hostname=host)
    if ev_name.startswith("BoringSSL."):
        if trusted is True or outcome == "accepted":
            return result(TRUST_PLATFORM_ACCEPTED, "accepted", hostname=host)
        if trusted is False or outcome == "rejected":
            return result(TRUST_PLATFORM_REJECTED, "rejected", hostname=host)
        return result(TRUST_OBSERVED, "observed", hostname=host)
    if trusted is True or outcome == "accepted":
        return result(TRUST_PLATFORM_ACCEPTED, "accepted", hostname=host)
    if trusted is False or outcome == "rejected":
        return result(TRUST_PLATFORM_REJECTED, "rejected", hostname=host)
    return result(TRUST_OBSERVED, "observed", hostname=host)


def _path_of(url: str) -> str:
    """Path+query of a URL string, '' when it is not URL-shaped."""
    if "://" not in url:
        return ""
    try:
        sp = urlsplit(url)
    except ValueError:
        return ""
    return sp.path or "/"


def _scheme_of(url: str) -> str:
    if "://" not in url:
        return ""
    try:
        return (urlsplit(url).scheme or "").lower()
    except ValueError:
        return ""


def _port_of(url: str) -> int | None:
    """The explicit port a URL names, None when absent or unparseable.

    The hook-stripped URLs keep an explicit ``:port`` when the app used one;
    dropping it would let the scheme default fabricate 443 for a request that
    actually went to 8443.
    """
    if "://" not in url:
        return None
    try:
        return urlsplit(url).port
    except (ValueError, TypeError):
        return None


def _evidence_id(*parts: Any) -> str:
    """Content-derived digest of the sanitized observation identity.

    The id hashes only sanitized fields (method/scheme/host/port/template/
    phase/trust/run mode/source), so it is stable across runs, independent of
    the work directory, and cannot leak a secret even in digest form.
    """
    raw = "\x1f".join(str(p or "") for p in parts)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def build_observation(
    *,
    source: str,
    method: str = "",
    scheme: str = "",
    host: Any = "",
    port: Any = None,
    path: str = "",
    query_keys: list[str] | tuple[str, ...] | None = None,
    phase: str = "",
    status_code: Any = None,
    outcome: str = "",
    error: str = "",
    tls_version: str = "",
    cleartext: bool = False,
    trust: dict[str, Any] | None = None,
    target: dict[str, Any] | None = None,
    run_id: str = "",
    capture_id: str = "",
    pid: Any = None,
    process: str = "",
    run_mode: str = "",
    observed_via: str = "",
    transport: str = "",
) -> dict[str, Any]:
    """Build one sanitized endpoint-observation record.

    Only sanitized fields enter the record: free-text inputs pass through the
    shared redactor, the host is normalized, the path becomes a template with
    the query dropped, and every record states the redaction contract
    explicitly.  Identity fields are recorded as the producer stated them —
    the model never invents a target, capture or process attribution.
    """
    scheme_clean = _clean_scheme(scheme)
    method_clean = _clean_method(method)
    host_clean = _clean_host(host)
    port_clean = _clean_port(port)
    if port_clean is None and scheme_clean:
        port_clean = _default_port(scheme_clean)
    keys = [k for k in (query_keys or []) if isinstance(k, str) and k.strip()]
    phase_clean = phase if phase in (
        PHASE_CONSTRUCTED, PHASE_ATTEMPT, PHASE_OUTCOME) else ""
    status = _clean_port(status_code)  # bounded 1..65535 int is fine for a status
    if status is not None and status < 100:
        status = None
    transport_clean = transport if transport in (
        TRANSPORT_HTTP, TRANSPORT_TLS, TRANSPORT_NON_HTTP) else ""
    if not transport_clean:
        transport_clean = TRANSPORT_NON_HTTP
        if scheme_clean in ("http", "ws"):
            transport_clean = TRANSPORT_HTTP
        elif scheme_clean in ("https", "wss") or (tls_version and not scheme_clean):
            transport_clean = TRANSPORT_TLS
    # An absent path stays absent: "/" would claim a root-path request the
    # producer never observed.
    template = normalize_path_template(path) if path else ""
    record: dict[str, Any] = {
        "schema_version": ENDPOINT_SCHEMA_VERSION,
        "source": source if source in (SOURCE_FRIDA, SOURCE_ZAP, SOURCE_MITMPROXY) else "",
        "evidence_id": _evidence_id(
            source, method_clean, scheme_clean, host_clean, port_clean,
            template, phase_clean, (trust or {}).get("behavior"), run_mode,
        ),
        "method": method_clean,
        "scheme": scheme_clean,
        "host": host_clean,
        "port": port_clean,
        "path_template": template,
        "query_keys": [C.redact(k)[:128] for k in keys[:MAX_QUERY_KEYS]],
        "phase": phase_clean,
        "transport": transport_clean,
        "cleartext": bool(cleartext),
        "redaction": dict(REDACTION_FLAGS),
    }
    if status is not None:
        record["status_code"] = status
    if outcome:
        record["outcome"] = _clean_str(outcome, 32)
    if error:
        record["error"] = _clean_str(error, 200)
    if tls_version:
        record["tls_version"] = _clean_str(tls_version, 32)
    if isinstance(trust, dict) and trust.get("behavior"):
        record["trust"] = trust
    tgt = target if isinstance(target, dict) else {}
    if tgt.get("package") or tgt.get("sha256"):
        record["target"] = {
            k: _clean_str(tgt.get(k), 128 if k == "package" else 64)
            for k in ("package", "sha256")
            if tgt.get(k)
        }
    if run_id:
        record["run_id"] = _clean_str(run_id, 64)
    if capture_id:
        record["capture_id"] = _clean_str(capture_id, 64)
    pid_val = pid if isinstance(pid, int) and not isinstance(pid, bool) else None
    if pid_val is not None and pid_val >= 0:
        record["pid"] = pid_val
    if process:
        record["process"] = _clean_str(process, 120)
    if run_mode in (RUN_MODE_BASELINE, RUN_MODE_UNPIN):
        record["run_mode"] = run_mode
    if observed_via:
        record["observed_via"] = _clean_str(observed_via, 80)
    return record


# ---------------------------------------------------------------------------
# Producer adapters: raw producer shapes -> sanitized observations.
# ---------------------------------------------------------------------------


def _run_mode_label(d: dict[str, Any], run_mode: str) -> str:
    """Effective run mode of one event: the driver's stamp, or what the
    event itself proves (unpin events only exist under the unpin mode)."""
    if run_mode in (RUN_MODE_BASELINE, RUN_MODE_UNPIN):
        return run_mode
    ev = _clean_str(d.get("event"), 120).lower()
    if "unpin" in ev:
        return RUN_MODE_UNPIN
    return ""


def from_frida_event(
    hook: str,
    d: dict[str, Any],
    *,
    target: dict[str, Any] | None = None,
    run_id: str = "",
    pid: Any = None,
    process: str = "",
    run_mode: str = "",
) -> list[dict[str, Any]]:
    """Map one runtime hook event into zero or more endpoint observations.

    Android ``network``/``ssl``/``webview`` and iOS
    ``ios_network``/``ios_ssl``/``ios_webview`` events carry the endpoint
    facts (method/scheme/host/port/url/phase/trust decision); every other
    hook maps to nothing.  Events whose URL was query-stripped by the hook
    keep their template; a socket-level endpoint with no HTTP request
    (``SSLSocketFactory.createSocket``, ``nw_endpoint_create_host``) is kept
    as a ``non_http`` transport record so unproxyable traffic stays visible
    as the explicit gap it is.
    """
    if not isinstance(d, dict):
        return []
    h = str(hook or "")
    out: list[dict[str, Any]] = []
    mode = _run_mode_label(d, run_mode)

    if h == "network":
        url = _clean_str(d.get("url"), 300)
        host = d.get("host")
        path = _path_of(url)
        scheme = _scheme_of(url) or _clean_scheme(d.get("scheme"))
        template = normalize_path_template(path) if path else ""
        qkeys = query_key_names(url.split("?", 1)[1]) if "?" in url else []
        phase = PHASE_ATTEMPT
        ev_name = _clean_str(d.get("event"), 120)
        if ev_name == "URL":
            phase = PHASE_CONSTRUCTED
        if ev_name == "SSLSocketFactory.createSocket":
            # Socket-level connection with no HTTP request object: the
            # transport is TLS intent at most, never an HTTP endpoint, so the
            # record keeps the explicit non-HTTP gap marker.
            out.append(build_observation(
                source=SOURCE_FRIDA, scheme="", host=host, port=None,
                path="", phase=PHASE_ATTEMPT, transport=TRANSPORT_NON_HTTP,
                target=target, run_id=run_id, pid=pid, process=process,
                run_mode=mode, observed_via=f"hook:{h}",
            ))
            return out
        if not host and not template:
            return out
        out.append(build_observation(
            source=SOURCE_FRIDA, method=d.get("method"), scheme=scheme,
            host=host, port=_port_of(url), path=template or path, query_keys=qkeys,
            phase=phase, cleartext=bool(d.get("cleartext")),
            target=target, run_id=run_id, pid=pid, process=process,
            run_mode=mode, observed_via=f"hook:{h}",
        ))
        return out

    if h == "ssl":
        trust = classify_trust(d, platform="android", chain_validity=CHAIN_VALIDITY_UNKNOWN)
        if trust is None:
            return []
        if trust.get("behavior") == TRUST_OBSERVED and not trust.get("outcome"):
            return []
        host = d.get("host")
        # Most ssl events name no host; the unpin/hostname-verifier ones do.
        # A trust decision observes a host, not a URL: no scheme or port is
        # fabricated for it (the endpoint column shows the bare host and the
        # transport stays TLS), because the checked connection may well not
        # have used the scheme default.
        if not host:
            return [build_observation(
                source=SOURCE_FRIDA, scheme="", host="", port=None,
                path="", phase=PHASE_OUTCOME, trust=trust,
                transport=TRANSPORT_TLS,
                target=target, run_id=run_id, pid=pid, process=process,
                run_mode=mode, observed_via=f"hook:{h}",
            )]
        return [build_observation(
            source=SOURCE_FRIDA, scheme="", host=host, port=None,
            path="", phase=PHASE_OUTCOME, trust=trust,
            transport=TRANSPORT_TLS,
            target=target, run_id=run_id, pid=pid, process=process,
            run_mode=mode, observed_via=f"hook:{h}",
        )]

    if h == "webview":
        if "loadUrl" not in _clean_str(d.get("event"), 120):
            return []
        url = _clean_str(d.get("url"), 300)
        host = d.get("host")
        template = normalize_path_template(_path_of(url)) if url else ""
        if not host and not template:
            return []
        return [build_observation(
            source=SOURCE_FRIDA, scheme=_scheme_of(url), host=host,
            port=_port_of(url), path=template or url, phase=PHASE_ATTEMPT,
            cleartext=bool(d.get("cleartext")),
            target=target, run_id=run_id, pid=pid, process=process,
            run_mode=mode, observed_via=f"hook:{h}",
        )]

    if h == "ios_network":
        url = _clean_str(d.get("url"), 300)
        host = d.get("host")
        phase = _clean_str(d.get("phase"), 16)
        if phase not in (PHASE_CONSTRUCTED, PHASE_ATTEMPT, PHASE_OUTCOME):
            phase = PHASE_CONSTRUCTED
        template = normalize_path_template(_path_of(url)) if url else ""
        qkeys = query_key_names(url.split("?", 1)[1]) if "?" in url else []
        if not host and not template and not _clean_str(d.get("port"), 8):
            return []
        status = d.get("status_code")
        error_code = d.get("error_code")
        outcome = ""
        error_text = ""
        if d.get("error") is True or isinstance(error_code, int):
            outcome = "failed"
            error_text = (
                f"exchange failed (code={error_code})"
                if isinstance(error_code, int) and not isinstance(error_code, bool)
                else "exchange failed"
            )
        elif phase == PHASE_OUTCOME:
            outcome = "completed"
        return [build_observation(
            source=SOURCE_FRIDA, scheme=_scheme_of(url), host=host,
            port=d.get("port") or _port_of(url), path=template or url,
            query_keys=qkeys,
            phase=phase, status_code=status, outcome=outcome,
            error=error_text, cleartext=bool(d.get("cleartext")),
            target=target, run_id=run_id, pid=pid, process=process,
            run_mode=mode, observed_via=f"hook:{h}",
        )]

    if h == "ios_ssl":
        trust = classify_trust(d, platform="ios", chain_validity=CHAIN_VALIDITY_UNKNOWN)
        if trust is None:
            return []
        # Same no-fabrication rule as the Android ssl records: a trust
        # decision names a host, never a scheme or port.
        return [build_observation(
            source=SOURCE_FRIDA, scheme="", host=d.get("host"),
            port=None, path="", phase=PHASE_OUTCOME, trust=trust,
            transport=TRANSPORT_TLS,
            target=target, run_id=run_id, pid=pid, process=process,
            run_mode=mode, observed_via=f"hook:{h}",
        )]

    if h == "ios_webview":
        url = _clean_str(d.get("url"), 300)
        host = d.get("host")
        if not url and not host:
            return []
        return [build_observation(
            source=SOURCE_FRIDA, scheme=_scheme_of(url), host=host,
            port=None, path=normalize_path_template(_path_of(url)) if url else "",
            phase=PHASE_ATTEMPT, cleartext=bool(d.get("cleartext")),
            target=target, run_id=run_id, pid=pid, process=process,
            run_mode=mode, observed_via=f"hook:{h}",
        )]

    return out


def from_zap_alert(
    alert: dict[str, Any],
    *,
    target: dict[str, Any] | None = None,
    run_id: str = "",
    capture_id: str = "",
) -> dict[str, Any] | None:
    """Map one attributed ZAP alert into a sanitized endpoint observation.

    Only the request line the alert names is recorded: scheme/host/port/path
    template plus the query parameter names (the alert's cited parameter name
    only when the URL itself carries a query — otherwise the name belongs to
    a header or body the model does not describe).  The alert's ``attack``
    field is never copied — it is an active-scan artifact and this pipeline
    is passive-only — and a parameter value never appears in an alert's
    ``param`` field, which is a name; that is all the model keeps.  Alerts
    that do not carry a usable URL produce nothing.
    """
    if not isinstance(alert, dict):
        return None
    url = _clean_str(alert.get("url"), 500)
    if "://" not in url:
        return None
    try:
        sp = urlsplit(url)
    except ValueError:
        return None
    host = (sp.hostname or "").lower()
    if not host:
        return None
    try:
        port = sp.port
    except ValueError:
        port = None
    method = _clean_method(alert.get("method"))
    qkeys = query_key_names(sp.query)
    params = alert.get("param")
    if isinstance(params, str) and params.strip() and not qkeys and sp.query:
        # A passive alert names at most one parameter; keep the name only.
        # The fallback applies only when the URL actually carries a query:
        # without one the cited parameter lives in a header or body, and
        # recording it under query keys would misplace it.
        name = _clean_str(params, 128)
        if name:
            qkeys = [name]
    return build_observation(
        source=SOURCE_ZAP, method=method, scheme=(sp.scheme or "").lower(),
        host=host, port=port, path=sp.path or "/", query_keys=qkeys,
        phase=PHASE_OUTCOME, outcome="completed",
        target=target, run_id=run_id, capture_id=capture_id,
        observed_via="proxy:zap",
    )


def from_mitmproxy_flow(
    flow: dict[str, Any],
    *,
    target: dict[str, Any] | None = None,
    run_id: str = "",
    capture_id: str = "",
) -> dict[str, Any] | None:
    """Map one normalized mitmproxy flow record into an endpoint observation.

    The flow dicts the observer plugin persists are already sanitized (query
    values, header values and body contents were withheld at capture time);
    this adapter re-derives the template from the recorded path and keeps the
    recorded key names, so the shared model carries the same guarantee.
    """
    if not isinstance(flow, dict):
        return None
    host = _clean_host(flow.get("host"))
    if not host:
        return None
    raw_path = _clean_str(flow.get("path"), 300) or "/"
    path_part = raw_path.split("?", 1)[0] or "/"
    qkeys = [k for k in (flow.get("query_keys") or []) if isinstance(k, str)]
    status = flow.get("status_code")
    err = flow.get("error")
    phase = PHASE_OUTCOME if status is not None else PHASE_ATTEMPT
    outcome = "failed" if err else ("completed" if status is not None else "")
    return build_observation(
        source=SOURCE_MITMPROXY, method=flow.get("method"),
        scheme=flow.get("scheme"), host=host, port=flow.get("port"),
        path=path_part, query_keys=qkeys, phase=phase,
        status_code=status, outcome=outcome, error=err,
        tls_version=flow.get("tls_version"), target=target,
        run_id=run_id, capture_id=capture_id,
        observed_via="proxy:mitmproxy",
    )


# ---------------------------------------------------------------------------
# Merge, controlled pin verdict, and explicit gap accounting.
# ---------------------------------------------------------------------------


def _hashable(val: Any) -> Any:
    """The value itself when it can sit in a merge key, else its string form.

    Records re-read from a persisted artefact are untrusted JSON: a mangled
    ``port`` (a list, a dict) must degrade to a coarse key, never raise.
    """
    try:
        hash(val)
    except TypeError:
        return str(val)
    return val


def _record_weight(rec: dict[str, Any]) -> int:
    """Occurrence count of one record, defensively coerced.

    Producer-written records carry a positive int; anything else (a mangled
    artefact field, a bool, a string) degrades to 1 so a single malformed
    record can never raise out of the merge and take the report with it.
    """
    raw = rec.get("occurrences")
    if isinstance(raw, bool) or raw is None:
        return 1
    try:
        weight = int(raw)
    except (TypeError, ValueError):
        return 1
    return weight if weight >= 1 else 1


def _merge_key(rec: dict[str, Any]) -> tuple:
    """Identity two observations must share to roll into one endpoint row.

    Source stays in the key: the model joins *per engine* — a Frida event and
    a proxy flow describe the same endpoint as two corroborating rows with
    their own provenance rather than one row that silently claims both.
    """
    trust = rec.get("trust") if isinstance(rec.get("trust"), dict) else {}
    return (
        str(rec.get("source") or ""),
        str(rec.get("method") or ""),
        str(rec.get("scheme") or ""),
        str(rec.get("host") or ""),
        _hashable(rec.get("port")),
        str(rec.get("path_template") or ""),
        str(rec.get("phase") or ""),
        str(trust.get("behavior") or ""),
        str(rec.get("run_mode") or ""),
    )


# Trust behaviours that are controlled evidence on their own, even when the
# event could not resolve the host it decided about.
_SIGNIFICANT_TRUST_BEHAVIORS = frozenset({
    TRUST_PLATFORM_ACCEPTED, TRUST_CUSTOM_ACCEPTED, TRUST_PLATFORM_REJECTED,
    TRUST_CUSTOM_REJECTED, TRUST_HOSTNAME_MISMATCH, TRUST_PIN_ACTIVE,
    TRUST_PIN_FAILED, TRUST_CHALLENGE_REJECTED, TRUST_VERIFICATION_DISABLED,
    TRUST_BYPASSED_UNPIN, TRUST_WEBVIEW_PROCEED, TRUST_WEBVIEW_CANCEL,
})


def merge_observations(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Roll repeated observations of the same endpoint into one record each.

    Repeats gain an ``occurrences`` count plus a bounded set of the distinct
    evidence ids that collapsed into the row (so a reviewer can trace how
    many independent observations agreed).  A record that already carries an
    ``occurrences`` count (a producer-merged row) contributes that count, so
    re-merging already-merged lists is idempotent instead of resetting every
    row to one occurrence.

    A record with no resolvable host is dropped — it names no endpoint —
    *unless* it carries a significant TLS trust behaviour: a pin check that
    failed or validated, a verification-disablement or an unpin-mode bypass
    is controlled trust evidence in its own right and must survive the merge
    (several of these events never learn the host they decided about), or the
    controlled pin verdict would silently lose its direct basis.  Returns the
    merged list capped at :data:`MAX_ENDPOINTS` and whether anything was
    dropped.
    """
    merged: dict[tuple, dict[str, Any]] = {}
    order: list[tuple] = []
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        if not rec.get("host"):
            trust = rec.get("trust") if isinstance(rec.get("trust"), dict) else {}
            if str(trust.get("behavior") or "") not in _SIGNIFICANT_TRUST_BEHAVIORS:
                continue
        weight = _record_weight(rec)
        key = _merge_key(rec)
        cur = merged.get(key)
        if cur is None:
            row = dict(rec)
            row["occurrences"] = weight
            # Seed the id trace with any ids an already-merged row carried, so
            # re-merging producer output never narrows the trace it recorded.
            seeded = [row.pop("evidence_ids", []) or []]
            alts: list[str] = [str(rec.get("evidence_id") or "")]
            for group in seeded:
                if isinstance(group, list):
                    alts.extend(str(e) for e in group if e and str(e) not in alts)
            row["_alts"] = alts[:MAX_EVIDENCE_ALTS]
            merged[key] = row
            order.append(key)
            continue
        cur["occurrences"] = _record_weight(cur) + weight
        ev = str(rec.get("evidence_id") or "")
        alts = cur["_alts"]
        if ev and ev not in alts and len(alts) < MAX_EVIDENCE_ALTS:
            alts.append(ev)
        # Strongest outcome wins for the rolled-up row: a completed outcome
        # is more specific than an attempt, a failure more than silence.
        rank = {"completed": 2, "failed": 2}.get(str(rec.get("outcome") or ""), 1)
        cur_rank = {"completed": 2, "failed": 2}.get(str(cur.get("outcome") or ""), 1)
        if rank > cur_rank:
            cur["outcome"] = rec.get("outcome")
            if rec.get("status_code") is not None:
                cur["status_code"] = rec.get("status_code")
    out: list[dict[str, Any]] = []
    for key in order:
        row = merged[key]
        alts = row.pop("_alts", [])
        if len(alts) > 1:
            row["evidence_ids"] = alts
        out.append(row)
    truncated = len(out) > MAX_ENDPOINTS
    return out[:MAX_ENDPOINTS], truncated


def pin_verdict(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Derive the controlled custom-pinning verdict from endpoint records.

    The verdict is honest by construction:

    - ``direct_pin_validation``: a pin check actually ran — a validated pin
      set or a pin rejection.  The classifier only names ``pin_check_active``
      when a pin evaluation with a non-empty set was observed, so the
      behaviour itself is the controlled evidence (a network-security-config
      ``checkPins`` acceptance carries no count and still qualifies).
    - ``controlled_baseline_unpin_pair``: a baseline-mode rejection **by the
      app's own trust logic** (a custom trust manager or a failed pin check)
      for a chain whose public-trust validity is known to be **valid**, whose
      same endpoint was accepted under the unpin mode.  The pair proves the
      rejection was the app's code, not ordinary platform validation.  A
      *platform* rejection never satisfies the pair even against a valid
      chain: the platform can refuse a valid chain for non-pin reasons
      (revocation, policy), and the unpin hook bypasses platform validation
      entirely, so its acceptance says nothing about why the platform said no.
      Each dynamic run overwrites the endpoint artefact with its own session,
      so the pair arises when records from a baseline and an unpin run
      coexist in the evidence (merged artefacts or a future accumulation);
      a single unpin run alone lands in ``unpin_only`` below.
    - ``unpin_only``: unpin-mode acceptances with no satisfying baseline
      pair — recorded explicitly as *not* a pinning conclusion, because the
      hook neutralises platform validation too, so an untrusted-chain
      acceptance is equally explained by plain platform validation being
      switched off.

    Without controlled evidence the verdict is ``not_established``: proxy
    success alone, an app cancelling a challenge, or a custom TrustManager
    accepting an unknown-validity chain never becomes a pinning claim here.
    """
    recs = [r for r in (records or []) if isinstance(r, dict)]
    trust_recs = [r for r in recs if isinstance(r.get("trust"), dict)]

    direct_active = [
        r for r in trust_recs
        if r["trust"].get("behavior") == TRUST_PIN_ACTIVE
    ]
    direct_failed = [
        r for r in trust_recs if r["trust"].get("behavior") == TRUST_PIN_FAILED
    ]
    if direct_active or direct_failed:
        enforced = bool(direct_active)
        return {
            "verdict": "custom_pinning_enforced" if enforced else "custom_pinning_failed",
            "basis": PIN_BASIS_DIRECT,
            "pin_hosts": sorted({str(r.get("host") or "") for r in direct_active + direct_failed if r.get("host")})[:20],
            "failed_only": bool(direct_failed) and not direct_active,
        }

    unpin_accepted = {
        str(r.get("host") or "")
        for r in trust_recs
        if r["trust"].get("behavior") == TRUST_BYPASSED_UNPIN
        and r.get("run_mode") == RUN_MODE_UNPIN and r.get("host")
    }
    paired_hosts: set[str] = set()
    for r in trust_recs:
        if r.get("run_mode") != RUN_MODE_BASELINE or not r.get("host"):
            continue
        behavior = r["trust"].get("behavior")
        if behavior not in (TRUST_CUSTOM_REJECTED, TRUST_PIN_FAILED):
            # Only an app-owned rejection proves custom enforcement: a
            # platform rejection of even a valid chain can be ordinary
            # platform policy, and the unpin acceptance cannot distinguish.
            continue
        if r["trust"].get("chain_validity") != CHAIN_VALIDITY_VALID:
            # Without known-valid chain ground truth the baseline rejection
            # is indistinguishable from ordinary platform validation.
            continue
        if str(r.get("host")) in unpin_accepted:
            paired_hosts.add(str(r.get("host")))
    if paired_hosts:
        return {
            "verdict": "custom_pinning_enforced",
            "basis": PIN_BASIS_CONTROLLED_PAIR,
            "pin_hosts": sorted(paired_hosts)[:20],
            "failed_only": False,
        }

    if unpin_accepted:
        return {
            "verdict": "not_established",
            "basis": PIN_BASIS_UNPIN_ONLY,
            "pin_hosts": sorted(unpin_accepted)[:20],
            "failed_only": False,
        }
    return {"verdict": "not_established", "basis": PIN_BASIS_NONE,
            "pin_hosts": [], "failed_only": False}


# Explicit gap vocabulary.  Each gap names something the run did *not*
# measure, so the report can say "not observed" instead of "not present".
GAP_NO_TRAFFIC = "no_traffic_observed"
GAP_NOT_MEASURED = "session_not_measured"
GAP_PROXY_NOT_APPLIED = "proxy_requested_not_applied"
GAP_PROXY_EXPORT_FAILED = "proxy_export_failed"
GAP_PROXY_UNATTRIBUTED = "proxy_traffic_unattributed"
GAP_NON_HTTP = "non_http_transport_observed"
GAP_NOT_EXERCISED = "traffic_not_exercised"

_GAP_LABELS: dict[str, str] = {
    GAP_NO_TRAFFIC: "the session measured the app but no endpoint traffic was observed; "
                    "absent evidence is not evidence of absence",
    GAP_NOT_MEASURED: "the instrumentation session did not install or fire its hooks, so no "
                      "endpoint was observable (capture failed, not clean)",
    GAP_PROXY_NOT_APPLIED: "a proxy was requested but never applied to the device, so proxied "
                           "traffic was bypassed and proxy-side endpoint coverage is empty",
    GAP_PROXY_EXPORT_FAILED: "the proxy capture could not be exported, so proxied observations "
                             "are missing from this evidence",
    GAP_PROXY_UNATTRIBUTED: "the proxy observed traffic on hosts this target's own evidence does "
                            "not name; it was kept as unattributed device/background traffic",
    GAP_NON_HTTP: "socket-level or non-HTTP(S) connections were observed; their application "
                  "protocol and content are unknown and no endpoint claim is made for them",
    GAP_NOT_EXERCISED: "the automated exerciser did not drive app flows (exercise mode none), so "
                       "the endpoint list reflects incidental traffic only",
}


def gap_label(gap: str) -> str:
    return _GAP_LABELS.get(str(gap or ""), str(gap))


def proxy_gaps(proxy_state: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Proxy-lifecycle gaps from the *final* proxy state of a run.

    ``proxy_state`` is the ``runtime.proxy`` block the driver stamps onto the
    dynamic findings document after the export attempt (the persist step runs
    before the export, so its in-flight view must never be the gap basis — a
    successful export would otherwise read as a failed one).  ``None``, an
    empty state, or a state that does not record a proxy request (a run
    without ``--proxy``, or no dynamic stage at all) yields no gap.
    """
    proxy = proxy_state if isinstance(proxy_state, dict) else {}
    if not proxy or not proxy.get("requested"):
        return []
    gaps: list[dict[str, Any]] = []
    if not proxy.get("applied"):
        gaps.append({"gap": GAP_PROXY_NOT_APPLIED,
                     "reason": _clean_str(proxy.get("error"), 160) or "proxy was not applied to the device"})
    elif proxy.get("exported") is False:
        gaps.append({"gap": GAP_PROXY_EXPORT_FAILED,
                     "reason": _clean_str(proxy.get("error"), 160) or "proxy export did not complete"})
    return gaps


def session_gaps(
    endpoints: list[dict[str, Any]],
    *,
    runtime_state: dict[str, Any] | None = None,
    exercise_coverage: dict[str, Any] | None = None,
    platform: str = "android",
) -> list[dict[str, Any]]:
    """Compute the explicit coverage gaps one dynamic session leaves behind.

    ``runtime_state`` is the driver's instrumentation record (attach/agent/
    hook states) and ``exercise_coverage`` the exerciser's record; both stay
    ``None``-tolerant.  Proxy-lifecycle gaps are deliberately *not* computed
    here: the proxy export completes after this persist step, so only the
    final stamped proxy state (consumed by the report loader) can say whether
    an export failed.  Every gap is grounded in a recorded state — none is
    inferred from silence alone, except the two whose meaning *is* silence
    (no traffic, unexercised) and those are only emitted when the states that
    qualify them are known.
    """
    rt = runtime_state if isinstance(runtime_state, dict) else {}
    gaps: list[dict[str, Any]] = []

    hooks_installed = rt.get("hooks_installed")
    hooks_fired = rt.get("hooks_fired")
    measured = hooks_installed is True and hooks_fired is True
    if not measured:
        # Unknown states render as an unknown-measurement gap too: a session
        # that cannot prove it measured anything must not read as a clean one.
        reason = (
            f"hooks_installed={hooks_installed}, hooks_fired={hooks_fired}"
        )
        gaps.append({"gap": GAP_NOT_MEASURED, "reason": reason})
    elif not endpoints:
        gaps.append({"gap": GAP_NO_TRAFFIC, "reason": "no endpoint event was classified"})

    if any(isinstance(e, dict) and e.get("transport") == TRANSPORT_NON_HTTP
           for e in endpoints):
        gaps.append({"gap": GAP_NON_HTTP,
                     "reason": "socket-level endpoints present in the endpoint list"})

    if platform == "android" and isinstance(exercise_coverage, dict):
        # Only a *recorded* none fires the gap: an absent exerciser record is
        # unknown, not unexercised, and must not read as a measured omission.
        if str(exercise_coverage.get("mode") or "") == "none":
            gaps.append({"gap": GAP_NOT_EXERCISED,
                         "reason": "dynamic.exercise=none; app flows were not driven"})
    return gaps


def collect_endpoint_observations(
    events: list[dict[str, Any]],
    *,
    target: dict[str, Any] | None = None,
    run_id: str = "",
    pid: Any = None,
    process: str = "",
    run_mode: str = "",
) -> list[dict[str, Any]]:
    """Derive all endpoint observations from one session's retained events.

    Per-event failures degrade to a skipped event (counted by the caller's
    classifier, never a lost artefact), and the merged list is capped so a
    chatty app cannot inflate the artefact.
    """
    raw: list[dict[str, Any]] = []
    for ev in events or []:
        if not isinstance(ev, dict):
            continue
        hook = str(ev.get("hook") or "")
        data = ev.get("data")
        if not isinstance(data, dict):
            continue
        try:
            raw.extend(from_frida_event(
                hook, data, target=target, run_id=run_id,
                pid=pid, process=process, run_mode=run_mode,
            ))
        except Exception as exc:
            C.warn(f"network_evidence: skipped malformed {hook} event: "
                   f"{C.redact(str(exc))[:120]}")
            continue
    merged, _truncated = merge_observations(raw)
    return merged
