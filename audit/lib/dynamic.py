"""Dynamic analysis driver: Frida instrumentation on emulator/physical device.

Passive by default.  Optional modes (documented in the report) let us observe
traffic when an app refuses to run on an emulator.

Never sends traffic to third-party services beyond what the app itself sends.
With --proxy the emulator's traffic is additionally mirrored through a local
ZAP instance running in PASSIVE mode (no scanning of any third party).
"""
from __future__ import annotations

import json
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import common as C
from . import device as D
from . import schema as SC

HOOK_DIR = Path(__file__).resolve().parents[1] / "frida"

DEFAULT_HOOKS: list[str] = [
    "01_crypto",
    "02_storage",
    "03_network",
    "04_ssl",
    "05_root",
    "06_webview",
    "07_ipc",
    "08_logs",
    "09_emulator",
    "10_privacy",
    "11_deviceprivacy",
    "12_sqlite",
    "13_provider_file",
    "14_ui_capture",
    "15_native_load",
    "16_analytics",
]


def _hook_opts(opts: dict | None) -> dict:
    """Frida script options for one APK: the CLI flags, copied per target."""
    return dict(opts or {})


def _normalize_component_name(name: str, package: str = "") -> str:
    s = str(name or "").strip()
    if not s:
        return ""
    if s.startswith(".") and package:
        return f"{package}{s}"
    if "." not in s and package:
        return f"{package}.{s}"
    return s


def _extract_manifest_components(workdir: Path, package: str = "") -> dict[str, list[str]]:
    """Load decoded manifest components from static.json or AndroidManifest.xml."""
    static_doc = C.read_json(workdir / "static.json")
    manifest = static_doc.get("manifest") if isinstance(static_doc, dict) else None
    comps = manifest.get("components") if isinstance(manifest, dict) else None
    if not isinstance(comps, list) or not comps:
        mf_path = workdir / "apktool" / "AndroidManifest.xml"
        if mf_path.is_file():
            try:
                from . import static_manifest as SM

                parsed = SM.parse_manifest(mf_path)
                comps = parsed.get("components") if isinstance(parsed, dict) else None
            except Exception:
                comps = None
    if not isinstance(comps, list) or not comps:
        return {}

    tag_to_bucket = {
        "activity": "activities",
        "activity-alias": "activities",
        "service": "services",
        "receiver": "receivers",
        "provider": "providers",
    }
    buckets: dict[str, list[str]] = {
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }
    seen: set[tuple[str, str]] = set()
    total = 0
    for item in comps:
        if not isinstance(item, dict):
            continue
        tag = str(item.get("tag") or "").strip().lower()
        bucket = tag_to_bucket.get(tag)
        if not bucket:
            continue
        for raw_name in (item.get("name"), item.get("targetActivity")):
            norm = _normalize_component_name(str(raw_name or ""), package=package)
            if not norm or (bucket, norm) in seen:
                continue
            seen.add((bucket, norm))
            buckets[bucket].append(norm)
            total += 1
            if total >= 500:
                return {k: v for k, v in buckets.items() if v}
    return {k: v for k, v in buckets.items() if v}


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
              f"{package}/{activity}", timeout=60)
    else:
        # No launch activity in the inventory: let ActivityPicker decide.
        D.adb("-s", serial, "shell", "monkey", "-p", package,
              "-c", "android.intent.category.LAUNCHER", "1", timeout=60)


# Frida 17 no longer auto-injects the Java bridge; frida-tools' REPL loads it
# lazily from this file.  We embed it up-front so plain scripts get `Java`.
BRIDGE = None
import importlib.util


def _find_bridge() -> Path | None:
    try:
        spec = importlib.util.find_spec("frida_tools")
        if spec and spec.submodule_search_locations:
            base = Path(list(spec.submodule_search_locations)[0])
            cand = base / "bridges" / "java.js"
            if cand.exists():
                return cand
    except Exception:
        pass
    for entry in sys.path:
        cand = Path(entry) / "frida_tools" / "bridges" / "java.js"
        if cand.exists():
            return cand
    return None


BRIDGE = _find_bridge()


def load_scripts(names: list[str], opts: dict | None = None) -> tuple[str, list[str]]:
    parts, loaded = [], []
    util = (HOOK_DIR / "_util.js").read_text()
    parts.append(util)
    # Options must exist before the hook scripts are evaluated.  The scripts
    # capture __SEC at module load time, so appending it after them silently
    # disabled --spoof/--hide-root/--unpin.
    parts.append("globalThis.__SEC = " + json.dumps(opts or {}) + ";\nfunction __opts() { return (typeof globalThis.__SEC === 'object' && globalThis.__SEC) || {}; }")
    if BRIDGE and BRIDGE.exists():
        parts.append("(function () {\n" + BRIDGE.read_text() +
                     "\nObject.defineProperty(globalThis, 'Java', {value: bridge});\n})();")
        loaded.append("java-bridge")
    else:
        parts.append("send({hook:'_util', data:{event:'java_bridge_missing'}});")
    for n in names:
        p = HOOK_DIR / f"{n}.js"
        if p.exists():
            parts.append(p.read_text())
            loaded.append(n)
        else:
            C.warn(f"hook not found: {p}")
    parts.append("\n// bootstrap (must run last)\n"
                 "try { __boot(); } catch (e) { send({hook:'_util', data:{event:'boot_error', msg:String(e)}}); }\n")
    return "\n;\n".join(parts), loaded


def _infer_dynamic_context(hook: str | None, d: dict, rule: str) -> dict[str, str]:
    """Derive hook target class/method and caller join context from an event payload."""
    ev_name = str(d.get("event") or "")
    raw_cls = str(d.get("cls") or "").strip()
    raw_method = str(d.get("method") or "").strip()
    caller_cls = str(d.get("caller_cls") or "").strip()
    caller_method = str(d.get("caller_method") or "").strip()

    hook_cls = raw_cls
    hook_method = "" if (hook == "network" and raw_method.upper() in SC.HTTP_VERBS and not raw_cls) else raw_method

    if not hook_cls and "." in ev_name and "(" not in ev_name:
        prefix, _, tail = ev_name.rpartition(".")
        if not hook_method and tail:
            hook_method = tail
        prefix_map = {
            "Cipher": "javax.crypto.Cipher",
            "MessageDigest": "java.security.MessageDigest",
            "SecretKeyFactory": "javax.crypto.SecretKeyFactory",
            "Mac": "javax.crypto.Mac",
            "Signature": "java.security.Signature",
            "SecureRandom": "java.security.SecureRandom",
            "KeyGenParameterSpec": "android.security.keystore.KeyGenParameterSpec$Builder",
            "SharedPreferences": "android.app.SharedPreferencesImpl$EditorImpl",
            "DataStore": "androidx.datastore.preferences.core.MutablePreferences",
            "MMKV": "com.tencent.mmkv.MMKV",
            "HttpURLConnection": "java.net.HttpURLConnection",
            "OkHttp": "okhttp3.internal.connection.RealCall",
            "SSLSocketFactory": "javax.net.ssl.SSLSocketFactory",
            "SslErrorHandler": "android.webkit.SslErrorHandler",
            "WebViewClient": "android.webkit.WebViewClient",
            "WebView": "android.webkit.WebView",
            "WebSettings": "android.webkit.WebSettings",
            "HostnameVerifier": "javax.net.ssl.HostnameVerifier",
            "Runtime": "java.lang.Runtime",
            "ProcessBuilder": "java.lang.ProcessBuilder",
            "PackageManager": "android.content.pm.PackageManager",
            "Activity": "android.app.Activity",
            "Service": "android.app.Service",
            "BroadcastReceiver": "android.content.BroadcastReceiver",
            "PendingIntent": "android.app.PendingIntent",
            "ContentResolver": "android.content.ContentResolver",
            "Log": "android.util.Log",
            "TelephonyManager": "android.telephony.TelephonyManager",
        }
        if prefix in prefix_map:
            hook_cls = prefix_map[prefix]
    elif ev_name in ("FileOutputStream", "FileOutputStream(File)"):
        hook_cls = hook_cls or "java.io.FileOutputStream"
        hook_method = hook_method or "<init>"
    elif ev_name == "URL":
        hook_cls = hook_cls or "java.net.URL"
        hook_method = hook_method or "<init>"
    elif ev_name == "checkServerTrusted":
        tm = str(d.get("trust_manager") or "").strip()
        if tm and tm not in ("undefined", "null"):
            hook_cls = hook_cls or tm
            if not caller_cls and not _platform_trust_manager(tm):
                caller_cls = tm
                caller_method = caller_method or "checkServerTrusted"
        hook_method = hook_method or "checkServerTrusted"
    elif ev_name == "native_root_probe":
        hook_cls = hook_cls or "libc.so"
        hook_method = hook_method or str(d.get("symbol") or "")
    elif ev_name in ("native_ssl_verify", "native_ssl_set_verify", "native_ssl_hook_unavailable"):
        hook_cls = hook_cls or str(d.get("module") or "libssl.so")
        hook_method = hook_method or str(d.get("symbol") or ev_name)
    elif ev_name == "addJavascriptInterface":
        # Hook runs on android.webkit.WebView; d["class"] is the exposed JS bridge
        # object class, not the caller registering it, so do not fabricate caller_cls.
        hook_cls = "android.webkit.WebView"
        hook_method = hook_method or "addJavascriptInterface"
    elif hook == "deviceprivacy":
        hook_cls = hook_cls or (
            "android.telephony.SmsManager" if ev_name == "sms_send"
            else "android.location.LocationManager" if ev_name == "location_request"
            else "android.telephony.TelephonyManager"
        )
    elif hook == "privacy":
        if ev_name == "clipboard_read":
            hook_cls = hook_cls or "android.content.ClipboardManager"
            hook_method = hook_method or "getPrimaryClip"
        elif ev_name == "account_token":
            hook_cls = hook_cls or "android.accounts.AccountManager"
            hook_method = hook_method or str(d.get("operation") or "getAuthToken")
        elif ev_name == "installed_packages_query":
            hook_cls = hook_cls or "android.content.pm.PackageManager"
            hook_method = hook_method or str(d.get("operation") or "getInstalledPackages")

    if ev_name in ("Activity.onCreate", "Service.onStartCommand", "BroadcastReceiver.onReceive") and d.get("component"):
        comp = str(d.get("component") or "").strip()
        if comp and not caller_cls:
            caller_cls = comp
            caller_method = caller_method or ev_name.rpartition(".")[2]

    if ev_name == "Runtime.exec[]":
        hook_cls = hook_cls or "java.lang.Runtime"
        hook_method = "exec"

    app_cls = caller_cls or (
        raw_cls if raw_cls and not SC.is_framework_class(raw_cls) else ""
    )
    app_method = caller_method or (raw_method if app_cls and raw_cls == app_cls else "")
    discriminator = ""
    if d.get("discriminator"):
        discriminator = str(d["discriminator"])
    elif app_cls and app_method:
        discriminator = f"{app_cls}#{app_method}"
    elif app_cls:
        discriminator = app_cls
    elif ev_name == "addJavascriptInterface" and d.get("class"):
        discriminator = str(d["class"]).strip()
    elif hook_cls and hook_method:
        discriminator = f"{hook_cls}#{hook_method}"
    elif hook_cls:
        discriminator = hook_cls
    elif raw_method:
        discriminator = raw_method
    else:
        discriminator = rule

    out_ctx: dict[str, str] = {}
    if hook_cls:
        out_ctx["hook_class"] = hook_cls
    if hook_method:
        out_ctx["hook_method"] = hook_method
    if caller_cls:
        out_ctx["caller_cls"] = caller_cls
    if caller_method:
        out_ctx["caller_method"] = caller_method
    if discriminator:
        out_ctx["discriminator"] = discriminator
    return out_ctx


def _events_to(findings: list[dict], lock: threading.Lock | None = None):
    def on_message(msg, data):
        payload = msg.get("payload") if isinstance(msg, dict) else None
        item: dict | None = None
        if payload and payload.get("hook"):
            item = payload
        elif isinstance(msg, dict) and msg.get("type") == "error":
            # Frida delivers script syntax errors, load() failures and agent
            # exceptions as `error` messages with no payload; dropping them
            # silently hid a broken hook from the report.  Route
            # them onto the _util channel, where they classify as
            # DYN-HOOK-ERROR, redacted and clipped like every other error.
            item = {"hook": "_util", "ts": 0, "data": {
                "event": "frida_error",
                "msg": C.redact(str(msg.get("description", ""))[:200]),
            }}
        if item is not None:
            if lock is not None:
                with lock:
                    findings.append(item)
            else:
                findings.append(item)
    return on_message


def _platform_trust_manager(name: str) -> bool:
    """True for the standard Android/OkHttp trust managers.

    A custom X509TrustManager is not automatically vulnerable, but it is the
    only case where an accepted chain is worth surfacing for review.  The
    standard managers accepting a valid chain is expected behaviour.
    """
    return any(name.startswith(prefix) for prefix in (
        "com.android.org.conscrypt", "com.android.okhttp", "okhttp3.internal",
        "sun.security", "org.apache.harmony", "javax.net.ssl",
        "android.security.net.config",
    ))


def _is_legacy_crypto_alg(alg: str | None) -> bool:
    s = str(alg or "").strip().upper()
    if not s:
        return False
    if s in ("MD5", "SHA-1", "SHA1", "HMACMD5", "HMACSHA1", "HMACSHA-1"):
        return True
    return s.startswith(("MD5WITH", "SHA1WITH", "SHA-1WITH", "NONEWITH"))


def _classify_unpin_event(ev_name: str, d: dict) -> tuple[str, str, str, str, str, str] | None:
    """Classify unpin_accept / unpin_hostname events consistently across ssl and emulator channels."""
    if "unpin_accept" in ev_name:
        ev = f"chain_len={d.get('chain_len')} auth={d.get('auth')}"
        if d.get("host"):
            ev += f" host={d.get('host')}"
        if d.get("module"):
            ev += f" module={d.get('module')}"
        if d.get("symbol"):
            ev += f" symbol={d.get('symbol')}"
        return (
            "high", "TLS validation bypassed by unpin mode", "confirmed",
            "MASVS-NETWORK-2", "DYN-SSL-UNPIN",
            ev,
        )
    if "unpin_hostname" in ev_name:
        # A hostname-verifier hook firing is only a real bypass when
        # the verdict is actually permissive; otherwise it is an
        # observation, mirroring the checkServerTrusted handling.
        verdict = d.get("verdict")
        if verdict is True or str(d.get("outcome", "")).lower() == "accepted":
            host = d.get("host")
            evidence = (
                f"HttpsURLConnection hostname verification bypassed (host={host})"
                if host else "HttpsURLConnection.setDefaultHostnameVerifier hooked"
            )
            return (
                "high", "TLS hostname verification bypassed by unpin mode", "confirmed",
                "MASVS-NETWORK-2", "DYN-SSL-UNPIN", evidence,
            )
        return (
            "info", "TLS hostname verification observed at runtime", "confirmed",
            "MASVS-NETWORK-2", "DYN-SSL-OBS",
            f"verdict={verdict} host={d.get('host')}",
        )
    return None


def _build_dynamic_record(
    h: str | None,
    d: dict,
    sev: str,
    title: str,
    confidence: str,
    masvs: str,
    rule: str,
    evidence: str,
) -> dict:
    """Build a canonical dynamic finding record with inferred hook/caller context."""
    rec = {
        "rule_id": rule, "title": title, "severity": sev, "masvs": masvs,
        "confidence": confidence, "evidence": C.redact(evidence), "location": "runtime",
        "snippet": "", "source": "dynamic",
    }
    if d.get("methods"):
        rec["extra"] = {"methods": d.get("methods")}
    # Discriminator for occurrence collapsing: hooked class/method plus
    # app-side caller context keeps distinct call sites as distinct findings.
    for k in ("method", "cls"):
        if d.get(k):
            rec[k] = str(d[k])
    if h == "_util" and d.get("process") and "cls" not in rec:
        rec["cls"] = str(d["process"])
    dyn_ctx = _infer_dynamic_context(h, d, rule)
    for k in ("hook_class", "hook_method", "caller_cls", "caller_method", "discriminator"):
        if dyn_ctx.get(k):
            rec[k] = dyn_ctx[k]
    if "cls" not in rec and dyn_ctx.get("caller_cls"):
        rec["cls"] = dyn_ctx["caller_cls"]
    if "method" not in rec and dyn_ctx.get("caller_method"):
        rec["method"] = dyn_ctx["caller_method"]
    return rec


def _collect_keys(findings: list[dict], cfg: dict | None = None) -> dict:
    """Turn raw hook events into structured dynamic findings.

    Each event is parsed inside its own try/except so a single malformed
    event can never discard the whole artefact. ``counts`` reports every
    event seen per hook (i.e. events *attempted*, including any that could
    not be classified); ``skipped`` reports per hook how many of those were
    dropped — a malformed event or an unrecognised hook name — and is what
    the ``skipped_events`` total sums. The skipped counts are the coverage
    note an operator needs to notice a degraded run.
    """
    out: list[dict] = []
    counts: dict[str, int] = {}
    skipped: dict[str, int] = {}
    _warned_unknown: set[str] = set()
    last_native_wrapper: tuple[str, str, str, str] | None = None
    config_dict = cfg if cfg is not None else (C.CONFIG if C.CONFIG else {})
    surface_unmatched = bool(config_dict.get("dynamic", {}).get("surface_unmatched_events", False))
    for ev in findings:
        h = ev.get("hook")
        d = ev.get("data") or {}
        counts[h] = counts.get(h, 0) + 1
        try:
            sev, title, evidence, masvs, rule = "info", h, "", "", "DYN-" + h
            confidence = "likely"
            if h == "crypto":
                ev_name = str(d.get("event", ""))
                if d.get("transformation", "").find("ECB") >= 0:
                    sev, title, confidence = "high", "ECB cipher mode used at runtime", "confirmed"
                    masvs, rule = "MASVS-CRYPTO-1", "DYN-CRYPTO-ECB"
                    evidence = f'Cipher.getInstance("{d["transformation"]}")'
                elif ev_name == "SecretKeyFactory.generateSecret" and (
                    d.get("low_iterations") is True
                    or (isinstance(d.get("iterations"), int) and not isinstance(d.get("iterations"), bool) and 0 < d["iterations"] < 10000)
                ):
                    sev, title, confidence = "medium", "Low PBKDF2 iteration count at runtime", "confirmed"
                    masvs, rule = "MASVS-CRYPTO-2", "DYN-CRYPTO-LOW-ITERATIONS"
                    evidence = (
                        f"{d.get('algorithm') or 'PBKDF2'} iterations={d.get('iterations')} "
                        f"key_len={d.get('key_len')} salt_len={d.get('salt_len')}"
                    )
                elif ev_name == "SecureRandom.setSeed":
                    sev, title, confidence = "high", "SecureRandom explicitly seeded at runtime", "likely"
                    masvs, rule = "MASVS-CRYPTO-1", "DYN-CRYPTO-PRNG-STATIC-SEED"
                    evidence = f"SecureRandom.{d.get('method') or 'setSeed'}(type={d.get('seed_type')}, len={d.get('seed_len')})"
                elif _is_legacy_crypto_alg(d.get("algorithm")) and (
                    not ev_name
                    or ev_name.startswith(("MessageDigest.", "Mac.", "Signature."))
                ):
                    alg = str(d.get("algorithm"))
                    sev, confidence = "medium", "confirmed"
                    masvs, rule = "MASVS-CRYPTO-2", "DYN-CRYPTO-LEGACY"
                    if not ev_name or ev_name == "MessageDigest.getInstance":
                        title = f"Legacy hash ({alg}) used at runtime"
                        evidence = f'MessageDigest.getInstance("{alg}")'
                    else:
                        title = f"Legacy cryptographic algorithm ({alg}) used at runtime"
                        evidence = f'{ev_name}("{alg}")'
                elif d.get("fromKeystore") is False and ev_name.startswith("Cipher.init"):
                    sev, title, confidence = "high", "Key material not held in Android Keystore", "potential"
                    masvs, rule = "MASVS-CRYPTO-1", "DYN-CRYPTO-KEYSTORE"
                    evidence = f'key algorithm={d.get("key")}, class outside AndroidKeyStore'
                elif ev_name == "KeyGenParameterSpec.Builder":
                    sev, title, confidence = "info", "KeyGenParameterSpec authentication binding configured", "confirmed"
                    masvs, rule = "MASVS-CRYPTO-1", "DYN-CRYPTO-KEY-BINDING"
                    evidence = f"user_auth={d.get('user_auth')} biometric_invalidation={d.get('biometric_invalidation')}"
                else:
                    sev, title, confidence = "info", f"Crypto: {d.get('event', d.get('algorithm', ''))}", "confirmed"
                    evidence = json.dumps(d)[:300]
            elif h == "storage":
                if d.get("sensitive"):
                    sev, title, confidence = "medium", "Sensitive value stored at runtime", "likely"
                    masvs, rule = "MASVS-STORAGE-1", "DYN-STORE-SENSITIVE"
                    evidence = f"{d.get('event')} key={d.get('key')}"
                elif d.get("in_external"):
                    sev, title, confidence = "medium", "Data written to external storage at runtime", "confirmed"
                    masvs, rule = "MASVS-STORAGE-1", "DYN-STORE-EXTERNAL"
                    evidence = f"{d.get('event')} path={d.get('path')}"
                else:
                    title, confidence = f"Storage: {d.get('event')}", "confirmed"
                    evidence = str(d)
            elif h == "network":
                if d.get("cleartext"):
                    if d.get("host_class") == "allowlisted":
                        sev, title, confidence = "info", f"Network: cleartext to allowlisted host ({d.get('host', '')})", "confirmed"
                        masvs, rule = "MASVS-NETWORK-1", "DYN-NET-OBS"
                        evidence = str(d.get("url"))
                    else:
                        sev, title, confidence = "high", "Cleartext HTTP request at runtime", "confirmed"
                        masvs, rule = "MASVS-NETWORK-1", "DYN-NET-CLEARTEXT"
                        evidence = str(d.get("url"))
                else:
                    sev, title, confidence = "info", f"Network: {d.get('event')}", "confirmed"
                    evidence = json.dumps(d)[:300]
            elif h == "ssl":
                ev_name = str(d.get("event", ""))
                unpin_cls = _classify_unpin_event(ev_name, d)
                if unpin_cls is not None:
                    sev, title, confidence, masvs, rule, evidence = unpin_cls
                elif "SslErrorHandler.proceed" in ev_name:
                    sev, title, confidence = "critical", "WebView proceeds through SSL error", "confirmed"
                    masvs, rule = "MASVS-NETWORK-2", "DYN-WEB-SSL"
                    evidence = "SslErrorHandler.proceed() invoked"
                elif "checkServerTrusted" in ev_name or "checkTrustedRecursive" in ev_name:
                    outcome = str(d.get("outcome", "observed"))
                    tm = str(d.get("trust_manager", "") or "")
                    # A *missing* identity is unknown, not custom: when a hook's
                    # `this` was lost the value comes back as "undefined", and
                    # calling that a custom TrustManager fired a false positive on
                    # every accepted chain.
                    tm_known = bool(tm) and tm not in ("undefined", "null")
                    if outcome == "accepted" and tm_known and not _platform_trust_manager(tm):
                        sev, title, confidence = "medium", "Custom TrustManager accepted a certificate", "potential"
                        masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-CUSTOM-TM"
                        evidence = f"trust_manager={tm} chain_len={d.get('chain_len')}"
                    else:
                        sev, title, confidence = "info", f"TLS trust check {outcome}", "confirmed"
                        masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-OBS"
                        host_note = f" host={d.get('host')}" if d.get("host") else ""
                        evidence = (f"trust_manager={tm or 'unknown'} "
                                    f"chain_len={d.get('chain_len')} subject={d.get('subject')}{host_note}")
                elif ev_name == "NetworkSecurityTrustManager.checkPins":
                    outcome = str(d.get("outcome", "observed"))
                    if outcome == "accepted":
                        sev, title, confidence = "info", "Network Security Config certificate pinning validated", "confirmed"
                        masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-PINNING-ACTIVE"
                    else:
                        sev, title, confidence = "info", f"Network Security Config checkPins {outcome}", "confirmed"
                        masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-OBS"
                    evidence = f"trust_manager={d.get('trust_manager')} chain_len={d.get('chain_len')}"
                elif "HostnameVerifier" in ev_name:
                    sev, title, confidence = "info", f"Hostname verification verdict={d.get('verdict')}", "confirmed"
                    masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-OBS"
                    evidence = f"host={d.get('host')} peer_host={d.get('peer_host')}"
                elif "SslError" in ev_name:
                    # Reaching onReceivedSslError is not itself a bypass; only a
                    # subsequent SslErrorHandler.proceed() is reported as critical.
                    sev, title, confidence = "info", f"WebView SSL error observed: {ev_name}", "confirmed"
                    masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-OBS"
                    evidence = str(d.get("error"))
                elif "unpin_okhttp" in ev_name:
                    sev, title, confidence = "high", "TLS validation bypassed by unpin mode (OkHttp)", "confirmed"
                    masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-UNPIN"
                    method = d.get("method")
                    cls_name = d.get("cls")
                    evidence = (
                        f"host={d.get('host')}"
                        + (f" cls={cls_name}" if cls_name else "")
                        + (f" method={method}" if method else "")
                    )
                elif "pinning_active" in ev_name:
                    if d.get("pins_count") == 0:
                        continue
                    sev, title, confidence = "info", "Certificate pinning validated at runtime", "confirmed"
                    masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-PINNING-ACTIVE"
                    method = d.get("method")
                    cls_name = d.get("cls")
                    evidence = (
                        f"host={d.get('host')}"
                        + (f" cls={cls_name}" if cls_name else "")
                        + (f" method={method}" if method else "")
                    )
                elif ev_name == "pinning_failure_observed":
                    sev, title, confidence = "info", "TLS certificate pinning rejection observed at runtime", "confirmed"
                    masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-OBS"
                    evidence = str(d.get("message") or "SSLPeerUnverifiedException")
                elif ev_name == "native_ssl_verify":
                    sev, title, confidence = "info", f"Native TLS verification {d.get('outcome', 'observed')}", "confirmed"
                    masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-OBS"
                    evidence = f"module={d.get('module')} symbol={d.get('symbol')} outcome={d.get('outcome')}"
                elif ev_name == "native_ssl_set_verify":
                    sev, title, confidence = "info", f"Native TLS verify callback configured (mode={d.get('mode')})", "confirmed"
                    masvs, rule = "MASVS-NETWORK-2", "DYN-SSL-OBS"
                    evidence = f"module={d.get('module')} symbol={d.get('symbol')} mode={d.get('mode')}"
                elif ev_name == "native_ssl_hook_unavailable":
                    sev, title, confidence = "info", f"Native TLS hook unavailable: {d.get('module')}", "confirmed"
                    masvs, rule = "", "DYN-COVERAGE-GAP"
                    evidence = f"module={d.get('module')} reason={d.get('reason')}"
                elif ev_name in ("conscrypt_hooked", "native_ssl_hooked", "okhttp_pinner_discovered"):
                    continue
                else:
                    title, confidence = f"TLS: {ev_name}", "confirmed"
                    evidence = json.dumps(d)[:200]
            elif h == "root":
                ev_name = str(d.get("event", ""))
                if ev_name in ("Runtime.exec", "Runtime.exec[]", "ProcessBuilder.start"):
                    sev, title, confidence = "high", "Native command executed at runtime", "confirmed"
                    masvs, rule = "MASVS-PLATFORM-1", "DYN-EXEC"
                    evidence = str(d.get("cmd"))
                elif d.get("event") == "detector_present":
                    sev, title, confidence = "info", f"Integrity detector: {d.get('library')}", "confirmed"
                    masvs, rule = "MASVS-RESILIENCE-1", "DYN-DETECTOR"
                    evidence = f"{d.get('class')} is present"
                elif ev_name in ("native_root_probe", "PackageManager.getPackageInfo", "PackageManager.getApplicationInfo"):
                    sev, title, confidence = "info", f"Root/anti-tamper probe observed ({ev_name})", "confirmed"
                    masvs, rule = "MASVS-RESILIENCE-1", "DYN-DETECTOR"
                    target = d.get("path") or d.get("prop") or d.get("package") or ""
                    sym = d.get("symbol") or d.get("method") or ev_name
                    evidence = f"{sym} target={target}" if target else sym
                elif (ev_name in ("RootBeer.isRooted", "RootBeerNative.checkForMagiskBinary") or
                      (ev_name.startswith("RootBeer") and "result" in d)):
                    if surface_unmatched:
                        sev, title, confidence = "info", f"Integrity detector verdict: {ev_name}", "confirmed"
                        masvs, rule = "MASVS-RESILIENCE-1", "DYN-DETECTOR-VERDICT"
                        evidence = f"result={d.get('result')}"
                    else:
                        title, confidence = f"Root: {ev_name}", "confirmed"
                        evidence = json.dumps(d)[:200]
                else:
                    title, confidence = f"Root: {ev_name}", "confirmed"
                    evidence = json.dumps(d)[:200]
            elif h == "webview":
                ev_name = str(d.get("event", ""))
                if d.get("value") is True and "URL" in ev_name:
                    sev, title, confidence = "high", f"WebView {ev_name}=true at runtime", "confirmed"
                    masvs, rule = "MASVS-PLATFORM-2", "DYN-WEBVIEW"
                    evidence = ev_name
                elif "javascriptinterface" in ev_name.lower():
                    sev, title, confidence = "high", "JS bridge attached at runtime", "confirmed"
                    masvs, rule = "MASVS-PLATFORM-2", "DYN-WEBVIEW-BRIDGE"
                    methods_list = d.get("methods", [])
                    methods_str = f" methods={','.join(methods_list)}" if methods_list else ""
                    evidence = f"bridge={d.get('bridge')}{methods_str}"
                elif "loadUrl" in ev_name and d.get("cleartext"):
                    if d.get("host_class") == "allowlisted":
                        sev, title, confidence = "info", f"WebView: cleartext to allowlisted host ({d.get('host', '')})", "confirmed"
                        masvs, rule = "MASVS-NETWORK-1", "DYN-WEB-OBS"
                        evidence = str(d.get("url"))
                    else:
                        sev, title, confidence = "high", "WebView loads cleartext URL", "confirmed"
                        masvs, rule = "MASVS-NETWORK-1", "DYN-WEBVIEW-HTTP"
                        evidence = str(d.get("url"))
                elif ev_name == "shouldOverrideUrlLoading" and (d.get("action") == "intent_redirect" or d.get("intent_scheme") or str(d.get("url", "")).startswith("intent:")):
                    sev, title, confidence = "medium", "WebView handles intent: scheme redirect", "confirmed"
                    masvs, rule = "MASVS-PLATFORM-2", "DYN-WEB-INTENT-REDIRECT"
                    evidence = str(d.get("url"))
                elif surface_unmatched and (ev_name.startswith("WebSettings.") or "setAllow" in ev_name or "setJavaScriptEnabled" in ev_name):
                    sev, title, confidence = "info", f"WebView setting: {ev_name}={d.get('value')}", "confirmed"
                    masvs, rule = "MASVS-PLATFORM-2", "DYN-WEBVIEW-SETTINGS"
                    evidence = f"{ev_name}={d.get('value')}"
                elif surface_unmatched and "loadUrl" in ev_name:
                    sev, title, confidence = "info", "WebView loaded URL at runtime", "confirmed"
                    masvs, rule = "MASVS-PLATFORM-2", "DYN-WEBVIEW-LOAD"
                    evidence = str(d.get("url"))
                else:
                    title, confidence = f"WebView: {ev_name}", "confirmed"
                    evidence = json.dumps(d)[:200]
            elif h == "ipc":
                ev_name = str(d.get("event", ""))
                if ev_name in ("Activity.onCreate", "Service.onStartCommand", "BroadcastReceiver.onReceive") and d.get("from_intent"):
                    fi = d["from_intent"]
                    comp_label = ev_name.partition(".")[0]
                    if fi.get("extras"):
                        sev, title, confidence = "medium", f"{comp_label} consumes Intent extras", "likely"
                        masvs, rule = "MASVS-PLATFORM-3", "DYN-IPC-EXTRAS"
                        evidence = json.dumps(fi["extras"])[:300]
                    else:
                        title, confidence = f"{comp_label} entry (no extras)", "confirmed"
                        evidence = json.dumps(fi)[:200]
                elif ev_name == "discovered_components":
                    sev, title, confidence = "info", f"Discovered {d.get('count')} app components", "confirmed"
                    masvs, rule = "MASVS-PLATFORM-1", "DYN-IPC-COMPONENTS"
                    kinds = d.get("kinds")
                    if isinstance(kinds, dict) and kinds:
                        kind_parts = ", ".join(f"{k}={v}" for k, v in sorted(kinds.items()) if v)
                        evidence = f"enumerateLoadedClasses ({kind_parts})" if kind_parts else "enumerateLoadedClasses"
                    else:
                        evidence = "enumerateLoadedClasses"
                elif ev_name == "PendingIntent.getActivity":
                    if surface_unmatched:
                        sev, title, confidence = "info", "PendingIntent created at runtime", "confirmed"
                        masvs, rule = "MASVS-PLATFORM-3", "DYN-IPC-PENDING"
                        evidence = f"flags={d.get('flags')} mutable={d.get('mutable')} target={d.get('target')}"
                    else:
                        title, confidence = f"IPC: {ev_name}", "confirmed"
                        evidence = json.dumps(d)[:200]
                elif ev_name == "ContentResolver.query":
                    if surface_unmatched:
                        sev, title, confidence = "info", "ContentResolver query executed at runtime", "confirmed"
                        masvs, rule = "MASVS-PLATFORM-1", "DYN-CONTENT-RESOLVER"
                        evidence = f"uri={d.get('uri')}"
                    else:
                        title, confidence = f"IPC: {ev_name}", "confirmed"
                        evidence = json.dumps(d)[:200]
                else:
                    title, confidence = f"IPC: {ev_name}", "confirmed"
                    evidence = json.dumps(d)[:200]
            elif h == "logs":
                noisy = str(d.get("tag", "")).lower()
                if any(noisy.startswith(p) for p in ("cr_", "chromium", "egl", "opengl",
                                                     "chatty", "inputdispatcher", "libc",
                                                     "art", "zygote", "system")):
                    continue
                if d.get("contains_sensitive"):
                    sev, title, confidence = "medium", f"Sensitive data in {d.get('level')} log", "likely"
                    masvs, rule = "MASVS-PRIVACY-1", "DYN-LOG-SENSITIVE"
                    evidence = f"tag={d.get('tag')} len={d.get('len')}"
                else:
                    title = f"Log {d.get('level')} (tag={d.get('tag')})"
                    evidence = ""
                    continue
            elif h == "privacy":
                ev_name = str(d.get("event", ""))
                if ev_name == "clipboard_read":
                    sev, title, confidence = "medium", "Clipboard contents read at runtime", "likely"
                    masvs, rule = "MASVS-PRIVACY-1", "DYN-PRIV-CLIPBOARD"
                    # the clip read reports the label length, the plain-text
                    # read reports the text length, and the oldest events carry
                    # the label itself; each keeps its own observed number
                    evidence = f"items={d.get('items', 1)}"
                    if isinstance(d.get("label_len"), int):
                        evidence += f" label_len={d['label_len']}"
                    elif isinstance(d.get("len"), int):
                        evidence += f" text_len={d['len']}"
                    else:
                        evidence += f" label_len={len(str(d.get('label', '') or ''))}"
                    if d.get("sensitive"):
                        evidence += " matched a sensitive keyword"
                elif ev_name == "biometric_authenticate":
                    # A crypto-bound biometric gate is the intended use; presence-only
                    # gating means a successful authentication releases no key.
                    if d.get("crypto_object"):
                        sev, title, confidence = "info", "Biometric gate bound to a CryptoObject", "confirmed"
                        masvs, rule = "MASVS-AUTH-2", "DYN-AUTH-BIOMETRIC-BOUND"
                        evidence = str(d.get("cls", ""))
                    else:
                        sev, title, confidence = "medium", "BiometricPrompt used without a CryptoObject", "potential"
                        masvs, rule = "MASVS-AUTH-2", "DYN-AUTH-BIOMETRIC"
                        evidence = f"authenticate() without CryptoObject ({d.get('cls', '')})"
                elif ev_name == "account_token":
                    sev, title, confidence = "medium", "Account token requested at runtime", "likely"
                    masvs, rule = "MASVS-AUTH-1", "DYN-AUTH-TOKEN"
                    # token_type names the account's token, never the token itself
                    evidence = (f"{d.get('operation')} type={d.get('token_type')} "
                                f"account={d.get('account_type')}")
                elif ev_name == "installed_packages_query":
                    sev, title, confidence = "info", "Installed applications enumerated at runtime", "likely"
                    masvs, rule = "MASVS-PRIVACY-2", "DYN-PRIV-PACKAGE-QUERY"
                    evidence = f"{d.get('operation')} returned {d.get('count')} entries"
                else:
                    title, confidence = f"Privacy: {ev_name}", "confirmed"
                    evidence = json.dumps(d)[:200]
            elif h == "deviceprivacy":
                ev_name = str(d.get("event", ""))
                if ev_name == "device_id_read":
                    sev, title, confidence = "medium", f"Device identifier read at runtime ({d.get('method')})", "confirmed"
                    masvs, rule = "MASVS-PRIVACY-2", "DYN-PRIV-DEVICE-ID"
                    evidence = f"TelephonyManager.{d.get('method')}()"
                elif ev_name == "sms_send":
                    sev, title, confidence = "high", f"SMS sent at runtime via {d.get('method')}", "confirmed"
                    masvs, rule = "MASVS-PRIVACY-2", "DYN-PRIV-SMS"
                    # destination reported as a length; the body is never read
                    evidence = f"dest_len={d.get('dest_len')}"
                elif ev_name == "location_request":
                    sev, title, confidence = "medium", f"Location requested at runtime ({d.get('method')})", "likely"
                    masvs, rule = "MASVS-PRIVACY-2", "DYN-PRIV-LOCATION"
                    evidence = f"provider={d.get('provider') or 'unknown'}"
                else:
                    title, confidence = f"DevicePrivacy: {ev_name}", "confirmed"
                    evidence = json.dumps(d)[:200]
            elif h == "sqlite":
                ev_name = str(d.get("event", ""))
                if ev_name in ("sqlite_query", "room_query"):
                    tbl = str(d.get("table") or "unknown")
                    sql_op = str(d.get("sql_op") or d.get("op") or "query")
                    args_cnt = int(d.get("args_count") or 0)
                    if d.get("inline_literal") and d.get("has_raw_sql"):
                        sev, title, confidence = "high", "Raw SQLite query built with unparameterized inline literal", "likely"
                        masvs, rule = "MASVS-CODE-4", "DYN-STORE-SQLI"
                        evidence = C.redact(f"{d.get('cls')}.{d.get('method')}() op={sql_op} table={tbl} args={args_cnt}")
                    else:
                        sev = "medium" if d.get("sensitive_hint") else "info"
                        title = "SQLite/Room storage query or read-back observed at runtime"
                        confidence = "confirmed"
                        masvs, rule = "MASVS-STORAGE-1", "DYN-STORE-READBACK"
                        rows = d.get("row_count")
                        row_str = f" rows={rows}" if rows is not None else ""
                        evidence = C.redact(f"{d.get('cls')}.{d.get('method')}() op={sql_op} table={tbl} args={args_cnt}{row_str}")
                else:
                    continue
            elif h == "provider_file":
                ev_name = str(d.get("event", ""))
                if ev_name == "provider_write":
                    sev = "medium" if d.get("sensitive_keys") else "info"
                    title = f"ContentResolver mutation at runtime ({d.get('method')})"
                    confidence = "likely" if d.get("sensitive_keys") else "confirmed"
                    masvs, rule = "MASVS-PLATFORM-1", "DYN-IPC-PROVIDER-WRITE"
                    uri = str(d.get("uri") or "")
                    evidence = C.redact(
                        f"ContentResolver.{d.get('method')}() scheme={d.get('scheme') or 'unknown'} "
                        f"keys={d.get('key_count', 0)} uri={uri}"
                    )
                elif ev_name == "open_file_output":
                    world = bool(d.get("world_readable") or d.get("world_writable"))
                    if world:
                        sev, title, confidence = "high", "World-accessible internal file opened via openFileOutput", "confirmed"
                        masvs, rule = "MASVS-STORAGE-1", "DYN-STORE-FILE-MODE"
                        evidence = C.redact(f"openFileOutput({d.get('name')}, mode={d.get('mode')}) world-accessible")
                    elif d.get("sensitive_hint"):
                        sev, title, confidence = "info", "Sensitive internal file opened via openFileOutput", "confirmed"
                        masvs, rule = "MASVS-STORAGE-1", "DYN-STORE-FILE-MODE"
                        evidence = C.redact(f"openFileOutput({d.get('name')}, mode={d.get('mode')})")
                    else:
                        continue
                else:
                    continue
            elif h == "ui_capture":
                ev_name = str(d.get("event", ""))
                if ev_name == "notification_post":
                    vis = d.get("visibility")
                    sens = bool(d.get("sensitive_hint"))
                    is_public = (vis == 1)
                    if is_public and sens:
                        sev, title, confidence = "medium", "Public notification posted with sensitive-looking extras key", "likely"
                    elif sens:
                        sev, title, confidence = "low", "Notification posted with sensitive-looking extras key", "likely"
                    else:
                        sev, title, confidence = "info", "Notification posted at runtime", "confirmed"
                    masvs, rule = "MASVS-PLATFORM-3", "DYN-PLAT-NOTIFICATION"
                    evidence = C.redact(
                        f"NotificationManager.notify(id={d.get('id')}, visibility={vis}, flags={d.get('flags', 0)}, sensitive_hint={sens})"
                    )
                elif ev_name == "clipboard_write":
                    sens = bool(d.get("sensitive"))
                    marked = bool(d.get("is_sensitive_flag"))
                    if sens and not marked:
                        sev, title, confidence = "medium", "Sensitive-labelled clip written to clipboard without EXTRA_IS_SENSITIVE", "likely"
                    elif sens and marked:
                        sev, title, confidence = "info", "Sensitive-labelled clip written to clipboard with EXTRA_IS_SENSITIVE", "confirmed"
                    else:
                        sev, title, confidence = "info", "Clipboard updated via setPrimaryClip", "confirmed"
                    masvs, rule = "MASVS-PRIVACY-1", "DYN-PRIV-CLIPBOARD-WRITE"
                    evidence = C.redact(
                        f"setPrimaryClip(items={d.get('items', 0)}, label_len={d.get('label_len', 0)}, "
                        f"sensitive={sens}, is_sensitive_flag={marked})"
                    )
                elif ev_name == "window_flag_secure":
                    secured = bool(d.get("flag_secure"))
                    sev = "info" if secured else "low"
                    title = ("Window FLAG_SECURE enabled at runtime"
                             if secured else "Window FLAG_SECURE cleared at runtime")
                    confidence = "confirmed"
                    masvs, rule = "MASVS-PLATFORM-3", "DYN-PLAT-SCREEN-CAPTURE"
                    evidence = f"Window.{d.get('op')}(FLAG_SECURE={secured})"
                elif ev_name in ("screen_capture_api", "virtual_display"):
                    sev = "medium" if ev_name == "screen_capture_api" else "low"
                    title = f"Screen-capture or virtual-display API invoked ({d.get('method')})"
                    confidence = "confirmed" if ev_name == "screen_capture_api" else "likely"
                    masvs, rule = "MASVS-PLATFORM-3", "DYN-PLAT-SCREEN-CAPTURE"
                    evidence = f"{d.get('cls')}.{d.get('method')}()"
                else:
                    continue
            elif h == "native_load":
                if d.get("event") == "native_library_load":
                    op = str(d.get("op") or "loadLibrary")
                    writable = bool(d.get("writable_path"))
                    target = d.get("lib_path") or d.get("lib_name") or "unknown"
                    nat_cls = str(d.get("cls") or "")
                    nat_method = str(d.get("method") or "")
                    nat_key = (
                        op,
                        str(target),
                        str(d.get("caller_cls") or ""),
                        str(d.get("caller_method") or ""),
                    )
                    if nat_cls == "java.lang.Runtime" and nat_method in ("loadLibrary0", "load0") and last_native_wrapper == nat_key:
                        last_native_wrapper = None
                        continue
                    if nat_method in ("loadLibrary", "load"):
                        last_native_wrapper = nat_key
                    else:
                        last_native_wrapper = None
                    if writable:
                        sev, title, confidence = "high", "Native shared library loaded from writable runtime path", "confirmed"
                    elif op == "load":
                        sev, title, confidence = "medium", "Native shared library loaded by explicit filesystem path", "confirmed"
                    else:
                        sev, title, confidence = "info", "Native shared library loaded via loadLibrary", "confirmed"
                    masvs, rule = "MASVS-CODE-4", "DYN-NATIVE-LOAD"
                    evidence = C.redact(f"{nat_cls}.{nat_method}({target})")
                else:
                    continue
            elif h == "analytics":
                if d.get("event") == "sdk_detected":
                    sev, title, confidence = "info", f"Analytics/advertising SDK active at runtime ({d.get('sdk')})", "confirmed"
                    masvs, rule = "MASVS-PRIVACY-2", "DYN-PRIV-ANALYTICS"
                    evidence = C.redact(f"sdk={d.get('sdk')} cls={d.get('cls')} method={d.get('method')}")
                else:
                    continue
            elif h == "_util":
                # Bootstrap/installed heartbeats are not findings; a hook that
                # never installed is a coverage gap and must be visible, not
                # silently dropped ("absent evidence is not evidence of absence").
                ev_name = str(d.get("event", ""))
                if ev_name in ("hook_unavailable", "java_never_available"):
                    sev, title, confidence = "info", f"Hook unavailable: {d.get('cls') or ev_name}", "confirmed"
                    masvs, rule = "", "DYN-COVERAGE-GAP"
                    evidence = (f"class {d.get('cls')} never loaded after retries; its hooks did not run"
                                if d.get("cls") else "Java bridge never became available")
                elif ev_name == "uninstrumented_child_process":
                    proc_name = str(d.get("process") or "unknown")
                    proc_pid = d.get("pid")
                    cg = bool(d.get("child_gating_enabled", False))
                    sev, title, confidence = "info", f"Uninstrumented target process observed: {proc_name}", "confirmed"
                    masvs, rule = "", "DYN-COVERAGE-GAP"
                    evidence = (
                        f"target spawned uninstrumented process '{proc_name}' (pid={proc_pid}); "
                        f"dynamic.enable_child_gating={cg} (Zygote-forked or post-spawn PID not attached)"
                    )
                elif ev_name in ("installer_error", "perform_error", "boot_error",
                         "java_bridge_missing", "frida_error"):
                    sev, title, confidence = "low", f"Hook error ({ev_name})", "confirmed"
                    masvs, rule = "", "DYN-HOOK-ERROR"
                    evidence = C.redact(json.dumps(d)[:200])
                else:
                    continue
            elif h == "emulator":
                ev_name = str(d.get("event", ""))
                # Older hook bundles emitted unpin telemetry on the emulator
                # channel; classify it as a TLS bypass even if it arrives here.
                unpin_cls = _classify_unpin_event(ev_name, d)
                if unpin_cls is not None:
                    sev, title, confidence, masvs, rule, evidence = unpin_cls
                else:
                    sev, title, confidence = "info", f"Environment control: {ev_name}", "confirmed"
                    evidence = json.dumps(d)[:200]
            elif isinstance(h, str) and h.startswith("ios_"):
                from .ios import dynamic_ios as IOS_DYN

                ios_items = IOS_DYN.classify_ios_events(h, d)
                if not ios_items:
                    continue
                for sev, title, confidence, masvs, rule, evidence in ios_items:
                    out.append(_build_dynamic_record(h, d, sev, title, confidence, masvs, rule, evidence))
                continue
            else:
                # An unrecognised hook name produces no finding; count it as a
                # skipped event (with a one-line note per hook) so a renamed or
                # mis-delivered hook shows up as a coverage gap instead of
                # vanishing without a trace.
                if h not in _warned_unknown:
                    _warned_unknown.add(h)
                    C.warn(f"dynamic: no classifier for hook {h!r}; events skipped")
                skipped[h] = skipped.get(h, 0) + 1
                continue
            out.append(_build_dynamic_record(h, d, sev, title, confidence, masvs, rule, evidence))
        except Exception as exc:
            skipped[h] = skipped.get(h, 0) + 1
            C.err(f"dynamic: skipped malformed {h} event: {C.redact(str(exc))[:160]}")
            continue

    return {"findings": _collapse_repeats(out), "counts": counts, "skipped": skipped,
            "skipped_events": sum(int(v) for v in skipped.values()) if skipped else 0}


_CONF_RANK = {"confirmed": 3, "likely": 2, "potential": 1, "info": 0}


def _collapse_repeats(findings: list[dict]) -> list[dict]:
    """Group runtime findings by (rule, method/cls, caller_cls, caller_method), mirroring scan_code.

    High-frequency hooks (location polls, clipboard reads, TLS observations)
    would otherwise emit one finding per event and flood the score.  The
    first occurrence is kept, strongest severity/confidence wins, and the
    evidence gains an occurrence count - plus a capped, redacted roll-up of
    the *distinct* other observations ("; also: ..."), so collapsing never
    hides a second host, provider or sensitive flag.
    """
    out: list[dict] = []
    by_key: dict[tuple, dict] = {}
    for f in findings:
        key = (
            str(f.get("rule_id") or ""),
            str(f.get("method") or f.get("cls") or ""),
            str(f.get("caller_cls") or ""),
            str(f.get("caller_method") or ""),
        )
        cur = by_key.get(key)
        if cur is None:
            g = dict(f)
            g["occurrences"] = 1
            g["_base"] = str(f.get("evidence") or "")
            g["_seen"] = {_norm_ev(g["_base"])}
            g["_alts"] = []
            g["_more"] = 0
            by_key[key] = g
            out.append(g)
            continue
        cur["occurrences"] = cur.get("occurrences", 1) + 1
        if C.SEV_ORDER.get(f.get("severity", "info"), 0) > C.SEV_ORDER.get(cur.get("severity", "info"), 0):
            cur["severity"] = f["severity"]
        if _CONF_RANK.get(f.get("confidence", ""), 0) > _CONF_RANK.get(cur.get("confidence", ""), 0):
            cur["confidence"] = f["confidence"]
        ev = str(f.get("evidence") or "")
        if _norm_ev(ev) not in cur["_seen"]:
            cur["_seen"].add(_norm_ev(ev))
            if len(cur["_alts"]) < 3:
                cur["_alts"].append(ev)
            else:
                # the roll-up is capped; count the dropped ones so the
                # evidence says the enumeration is incomplete
                cur["_more"] += 1
        text = f"{cur['_base']}; {cur['occurrences']} call(s) total"
        if cur["_alts"]:
            text += "; also: " + "; ".join(a[:80] for a in cur["_alts"])
        if cur["_more"]:
            text += f"; +{cur['_more']} more"
        cur["evidence"] = C.redact(text)
    for g in out:
        g.pop("_base", None)
        g.pop("_seen", None)
        g.pop("_alts", None)
        g.pop("_more", None)
    return out


def _norm_ev(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()[:120]


def collect_observations(events: list[dict]) -> list[dict]:
    """Derive control evidence observations from raw dynamic hook events.

    Observations record whether a defensive control or defect was observed at
    runtime on an instrumented execution path. Output is keyed by canonical
    rule id, aggregated across occurrences without leaking secret bytes.
    """
    aggregated: dict[tuple[str, str, str], dict] = {}

    for ev in events:
        if not isinstance(ev, dict):
            continue
        h = ev.get("hook")
        d = ev.get("data") or {}
        ts = ev.get("ts") or 0

        rule_id = None
        obs_state = None
        evidence = None

        if h == "crypto":
            ev_name = str(d.get("event", ""))
            param_cls = str(d.get("param_class", "") or "")
            iv_len = d.get("iv_len")
            iv_all_zero = d.get("iv_all_zero")

            if ev_name == "Cipher.init+params" or d.get("has_params") is True:
                if "IvParameterSpec" in param_cls:
                    if isinstance(iv_len, int) and iv_len > 0 and iv_all_zero is False:
                        rule_id = "CRYPTO-NOIV"
                        obs_state = "refuted_by_observation"
                        evidence = f"Cipher.init+params with IvParameterSpec({iv_len})"
                    elif iv_all_zero is True and isinstance(iv_len, int):
                        rule_id = "CRYPTO-STATICIV"
                        obs_state = "corroborated"
                        evidence = f"Cipher.init+params with all-zero IvParameterSpec({iv_len})"
                elif "GCMParameterSpec" in param_cls:
                    if isinstance(iv_len, int) and iv_len > 0 and iv_all_zero is False:
                        rule_id = "CRYPTO-NOIV"
                        obs_state = "refuted_by_observation"
                        evidence = f"Cipher.init+params with GCMParameterSpec({iv_len})"
            elif ev_name.startswith("Cipher.getInstance"):
                trans = str(d.get("transformation", ""))
                if "ECB" in trans:
                    rule_id = "CRYPTO-ECB"
                    obs_state = "corroborated"
                    evidence = f'Cipher.getInstance("{trans}")'
            elif ev_name == "SecretKeyFactory.generateSecret":
                iters = d.get("iterations")
                if d.get("low_iterations") is True or (
                    isinstance(iters, int) and not isinstance(iters, bool) and 0 < iters < 10000
                ):
                    rule_id = "CRYPTO-LOW-ITERATIONS"
                    obs_state = "corroborated"
                    evidence = f"{d.get('algorithm') or 'PBKDF2'} iterations={iters}"
                elif isinstance(iters, int) and not isinstance(iters, bool) and iters >= 100000 and d.get("has_salt") is True:
                    rule_id = "CRYPTO-LOW-ITERATIONS"
                    obs_state = "refuted_by_observation"
                    evidence = f"{d.get('algorithm') or 'PBKDF2'} iterations={iters} has_salt=True"
            elif ev_name == "SecureRandom.setSeed":
                rule_id = "CRYPTO-PRNG-STATIC-SEED"
                obs_state = "corroborated"
                evidence = f"SecureRandom.{d.get('method') or 'setSeed'}(type={d.get('seed_type')}, len={d.get('seed_len')})"
            elif ev_name.startswith(("MessageDigest.getInstance", "Mac.", "Signature.")):
                alg = str(d.get("algorithm", ""))
                if _is_legacy_crypto_alg(alg):
                    rule_id = "CRYPTO-LEGACY"
                    obs_state = "corroborated"
                    evidence = f'{ev_name}("{alg}")'

        elif h == "storage":
            ev_name = str(d.get("event", ""))
            if d.get("in_external"):
                rule_id = "STORE-EXTERNAL"
                obs_state = "corroborated"
                evidence = f"{ev_name} path={d.get('path')}"
            elif d.get("sensitive") and ev_name.startswith(("SharedPreferences.", "DataStore.", "MMKV.")):
                rule_id = "STORE-PLAINTEXT"
                obs_state = "corroborated"
                evidence = f"{ev_name} key={d.get('key')}"

        elif h == "ssl":
            ev_name = str(d.get("event", ""))
            action = str(d.get("action", "")).lower()

            if ev_name == "SslErrorHandler.proceed":
                rule_id = "WEB-SSL-ERROR"
                obs_state = "corroborated"
                evidence = "SslErrorHandler.proceed() invoked"
            elif ev_name == "SslErrorHandler.cancel":
                rule_id = "WEB-SSL-ERROR"
                obs_state = "refuted_by_observation"
                evidence = "SslErrorHandler.cancel() invoked on SSL error"
            elif "checkServerTrusted" in ev_name or "checkTrustedRecursive" in ev_name:
                outcome = str(d.get("outcome", ""))
                tm = str(d.get("trust_manager", "") or "")
                tm_known = bool(tm) and tm not in ("undefined", "null")
                if outcome == "accepted" and tm_known and not _platform_trust_manager(tm):
                    rule_id = "NET-TRUST-ALL"
                    obs_state = "corroborated"
                    evidence = f"Custom TrustManager accepted certificate: {tm}"
                elif (outcome == "rejected" or d.get("verified") is False) and tm_known and not _platform_trust_manager(tm):
                    rule_id = "NET-TRUST-ALL"
                    obs_state = "refuted_by_observation"
                    evidence = f"Custom TrustManager rejected invalid certificate: {tm}"
            elif "HostnameVerifier" in ev_name:
                verdict = d.get("verdict")
                host = str(d.get("host", ""))
                peer_host = str(d.get("peer_host", ""))
                if verdict is True and host and peer_host and host != peer_host:
                    rule_id = "NET-TRUST-ALL"
                    obs_state = "corroborated"
                    evidence = f"HostnameVerifier accepted mismatched host ({host} vs {peer_host})"

        elif h == "network":
            if d.get("cleartext"):
                host_class = str(d.get("host_class", ""))
                if host_class != "allowlisted":
                    rule_id = "NET-CLEARTEXT"
                    obs_state = "corroborated"
                    host = d.get("host") or d.get("url") or "cleartext endpoint"
                    evidence = f"Cleartext HTTP request to {host}"

        elif h == "webview":
            ev_name = str(d.get("event", ""))
            if "loadUrl" in ev_name and d.get("cleartext"):
                host_class = str(d.get("host_class", ""))
                if host_class != "allowlisted":
                    rule_id = "NET-CLEARTEXT"
                    obs_state = "corroborated"
                    host = d.get("host") or d.get("url") or "cleartext endpoint"
                    evidence = f"Cleartext HTTP request loaded in WebView: {host}"
        elif h == "sqlite":
            if d.get("inline_literal") and d.get("has_raw_sql"):
                rule_id = "STORE-SQLI"
                obs_state = "corroborated"
                evidence = f"{d.get('cls')}.{d.get('method')}() raw SQL inline literal on table={d.get('table') or 'unknown'}"
        elif h == "provider_file":
            if d.get("event") == "open_file_output" and (d.get("world_readable") or d.get("world_writable")):
                rule_id = "STORE-MODE"
                obs_state = "corroborated"
                evidence = f"openFileOutput({d.get('name')}, mode={d.get('mode')})"
        elif h == "ui_capture":
            if d.get("event") == "clipboard_write" and d.get("sensitive") and not d.get("is_sensitive_flag"):
                rule_id = "IPC-CLIPBOARD-LEAK"
                obs_state = "corroborated"
                evidence = f"ClipboardManager.setPrimaryClip sensitive label_len={d.get('label_len', 0)} without EXTRA_IS_SENSITIVE"
            elif d.get("event") == "notification_post" and d.get("visibility") == 1 and d.get("sensitive_hint"):
                rule_id = "PLAT-NOTIFICATION-VISIBILITY"
                obs_state = "corroborated"
                evidence = (
                    f"NotificationManager.notify(id={d.get('id')}, visibility=1, sensitive_hint=True)"
                )

        if rule_id and obs_state and evidence:
            redacted_ev = C.redact(evidence)
            obs_ctx = _infer_dynamic_context(h, d, rule_id)
            obs_cls = SC.normalize_class_name(obs_ctx.get("caller_cls") or "")
            hook_cls_norm = SC.normalize_class_name(obs_ctx.get("hook_class") or "")
            if not obs_cls and hook_cls_norm and not SC.is_framework_class(hook_cls_norm):
                obs_cls = hook_cls_norm
            allow_hook_method = bool(
                hook_cls_norm and not SC.is_framework_class(hook_cls_norm) and obs_cls == hook_cls_norm
            )
            obs_method = C.redact(
                obs_ctx.get("caller_method") or (obs_ctx.get("hook_method") if allow_hook_method else "")
            ).strip()
            key = (rule_id, obs_state, redacted_ev, obs_cls, obs_method)
            if key not in aggregated:
                entry: dict = {
                    "rule_id": rule_id,
                    "observation": obs_state,
                    "evidence": redacted_ev,
                    "first_seen": ts,
                    "count": 1,
                }
                if obs_cls:
                    entry["cls"] = obs_cls
                    entry["smali_class"] = SC.to_smali_class(obs_cls)
                    if obs_method:
                        entry["method"] = obs_method
                    entry["entities"] = [{
                        "cls": obs_cls,
                        "smali_class": entry["smali_class"],
                        **({"method": obs_method} if obs_method else {}),
                    }]
                aggregated[key] = entry
            else:
                aggregated[key]["count"] += 1
                if obs_cls:
                    entities = aggregated[key].setdefault("entities", [])
                    cand = {
                        "cls": obs_cls,
                        "smali_class": SC.to_smali_class(obs_cls),
                        **({"method": obs_method} if obs_method else {}),
                    }
                    if cand not in entities:
                        entities.append(cand)

    return list(aggregated.values())


def _persist(
    outdir: Path,
    events: list[dict],
    cfg: C.Config | dict | None = None,
    *,
    process_coverage: dict[str, Any] | None = None,
) -> dict:
    """Write the dynamic stage's result JSONs and return the finding summary.

    events.json is written first so a later failure never loses the raw
    events. findings.json and observations.json are then written best-effort:
    if either write (or the derivation of findings) fails, the run is marked
    partial and report.load_findings() still has a file to read.  ``partial``
    is therefore strictly a persistence-failure signal; malformed events that
    the per-event classifier skipped are recorded in ``skipped_events`` without
    marking the run partial, because the run itself completed.
    """
    outdir.mkdir(parents=True, exist_ok=True)
    partial = False
    summary: dict = {"schema_version": SC.SCHEMA_VERSION, "findings": [],
                     "counts": {}, "skipped_events": 0}
    try:
        C.write_json(outdir / "events.json", C.redact_data(events))
        summary = _collect_keys(events, cfg=cfg)
        skipped = summary.get("skipped", {}) or {}
        summary["schema_version"] = SC.SCHEMA_VERSION
        summary["findings"] = SC.adapt_findings(
            C.redact_data(summary.get("findings", [])),
            engine="dynamic",
        )
        summary["skipped_events"] = sum(int(v) for v in skipped.values()) if skipped else 0
        if process_coverage is not None:
            summary["process_coverage"] = process_coverage
        summary = C.redact_data(summary)
        C.write_json(outdir / "findings.json", summary)
    except Exception as exc:
        # findings.json is still written (degraded, then marked partial) so the
        # derived stage is never silently absent from the report; the skipped
        # count records how much of the run the summary failed to represent.
        partial = True
        summary["partial"] = True
        summary["skipped_events"] = summary.get("skipped_events") or len(events)
        C.err(f"dynamic: failed to persist findings: {C.redact(str(exc))[:160]}")
        try:
            C.write_json(outdir / "findings.json", summary)
        except Exception:
            pass
    try:
        observations = C.redact_data(collect_observations(events))
        C.write_json(outdir / "observations.json", observations)
    except Exception as exc:
        partial = True
        C.err(f"dynamic: failed to persist observations: {C.redact(str(exc))[:160]}")
    if partial:
        # findings.json may already be on disk from before this failure, so
        # rewrite it with the flag rather than letting the two disagree.
        summary["partial"] = True
        try:
            C.write_json(outdir / "findings.json", summary)
        except Exception:
            pass
    return summary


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
            probe = D.adb("-s", serial, "shell", "pidof", package, timeout=15)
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


def run(apks: list[Path], pkg: str | None = None, duration: int | None = None,
        opts: dict | None = None, via_proxy: bool = False,
        cfg: C.Config | dict | None = None) -> int:
    import frida  # type: ignore
    from . import frida_setup as FS
    from . import zap as Z

    c = C.as_config(cfg)
    dev_cfg = c.get("device", {})
    serial = D.select_device(
        prefer_emulator=dev_cfg.get("preference", "emulator") == "emulator",
        avd=dev_cfg.get("emulator_default", "Root"),
    )
    if not serial:
        raise C.StageUnavailable("no device available")
    if not FS.ensure_running(serial, cfg=c):
        raise C.StageUnavailable("frida-server unavailable")

    if not apks:
        C.warn(f"no APKs found in {C.apks_dir(cfg=c)}")
        return 1

    failed = False
    proxy_applied = False
    prev_proxy = ""
    try:
        if via_proxy:
            # Only ever passive: configure the proxy, verify its listener port
            # is actually reachable, then mirror what the app sends.
            try:
                rc = Z.start(cfg=c)
            except C.StageUnavailable as exc:
                C.warn(f"ZAP unavailable ({exc}); continuing without the proxy")
                via_proxy = False
                rc = 1
            if rc != 0:
                if via_proxy:
                    C.warn("ZAP unavailable; continuing without the proxy")
                    via_proxy = False
            else:
                Z.config_passive(cfg=c)
                p_host = Z.zap_host(cfg=c)
                p_port = Z.proxy_port(cfg=c)
                if not Z.is_proxy_reachable(p_host, p_port, cfg=c):
                    C.warn(
                        f"ZAP proxy port {p_host}:{p_port} is not reachable; "
                        "continuing without the proxy"
                    )
                    via_proxy = False
                else:
                    prev_proxy = Z.get_proxy_on_device(serial)
                    if prev_proxy is None:
                        C.warn(
                            f"could not read existing device http_proxy on {serial}; "
                            "continuing without modifying device proxy"
                        )
                        via_proxy = False
                    else:
                        proxy_applied = True
                        if not Z.set_proxy_on_device(serial, port=p_port):
                            if prev_proxy:
                                Z.restore_proxy_on_device(serial, prev_proxy)
                            proxy_applied = False
                            C.warn(
                                f"failed to set device proxy to 10.0.2.2:{p_port}; "
                                "continuing without the proxy"
                            )
                            via_proxy = False

        dev = frida.get_device(serial, timeout=10)
        for apk in apks:
            base = C.workdir_for(apk, cfg=c)
            inv = C.read_json(base / "inventory.json") or {}
            package = pkg or inv.get("package")
            if not package:
                # No inventory yet: read the package straight from the APK instead
                # of spawning "unknown.<stem>", which frida cannot resolve.
                from . import inventory as INV

                package = INV.package_of(apk, cfg=c) or f"unknown.{apk.stem}"
            outdir = base / "dynamic"
            outdir.mkdir(parents=True, exist_ok=True)

            run_opts = _hook_opts(opts)
            manifest_comps = _extract_manifest_components(base, package=package)
            if manifest_comps and "manifestComponents" not in run_opts:
                run_opts["manifestComponents"] = manifest_comps
            js, hooks = load_scripts(
                c.get("frida.hooks", DEFAULT_HOOKS),
                opts=run_opts,
            )
            C.log(f"loaded hooks: {', '.join(hooks)}")

            was_installed = D.pkg_installed(serial, package)
            installed_here = False
            if not was_installed:
                C.log(f"installing {apk.name} on {serial}")
                if not D.install(serial, apk, cfg=c):
                    C.warn("install failed, skipping")
                    failed = True
                    continue
                installed_here = True
            D.clear_data(serial, package)

            events: list[dict] = []
            events_lock = threading.Lock()
            child_lock = threading.Lock()
            saved = False
            enable_child_gating = bool(c.get("dynamic.enable_child_gating", False))
            instrumented_pids: set[int] = set()
            observed_processes: dict[int, dict[str, Any]] = {}
            child_sessions: list[tuple[Any, Any]] = []
            spawned_pid: int | None = None
            child_added_cb = None

            def _record_pidof_tokens(stdout: str) -> list[int]:
                pids: list[int] = []
                for tok in (stdout or "").strip().split():
                    if tok.isdigit():
                        pid_val = int(tok)
                        pids.append(pid_val)
                        with child_lock:
                            observed_processes.setdefault(
                                pid_val,
                                {"pid": pid_val, "ppid": None, "uid": "", "name": package},
                            )
                return pids

            def _finalize_process_coverage() -> dict[str, Any]:
                try:
                    discovered = _discover_target_processes(serial, package)
                    with child_lock:
                        _merge_discovered_processes(observed_processes, discovered)
                except Exception:
                    pass
                with child_lock:
                    inst_snapshot = sorted(instrumented_pids)
                    obs_list = sorted(observed_processes.values(), key=lambda r: int(r["pid"]))
                uninst = [
                    row for row in obs_list
                    if int(row["pid"]) not in inst_snapshot
                ]
                with events_lock:
                    seen_gap = {
                        (e.get("data") or {}).get("pid")
                        for e in events
                        if e.get("hook") == "_util"
                        and (e.get("data") or {}).get("event") == "uninstrumented_child_process"
                    }
                    for row in uninst:
                        if row["pid"] not in seen_gap:
                            events.append({
                                "hook": "_util",
                                "ts": 0,
                                "data": {
                                    "event": "uninstrumented_child_process",
                                    "pid": row["pid"],
                                    "process": row.get("name") or package,
                                    "child_gating_enabled": enable_child_gating,
                                },
                            })
                            seen_gap.add(row["pid"])
                return {
                    "spawned_pid": spawned_pid,
                    "child_gating_enabled": enable_child_gating,
                    "instrumented_pids": inst_snapshot,
                    "observed_processes": obs_list,
                    "uninstrumented_processes": uninst,
                }

            def _save_events() -> dict | None:
                """Persist the collected events exactly once.

                report reads findings.json/observations.json, and a missing file
                makes the whole dynamic stage look not-run, so an interrupt during
                the save retries once instead of discarding the run.  The retry
                never re-enters this helper, and the interrupt itself is always
                re-raised so the operator's stop is not swallowed.
                """
                nonlocal saved
                if saved:
                    return None
                proc_cov = _finalize_process_coverage() if spawned_pid is not None else None
                try:
                    summary = _persist(outdir, events, cfg=c, process_coverage=proc_cov)
                    saved = True
                    return summary
                except KeyboardInterrupt:
                    C.warn("interrupted while saving; retrying once")
                    summary = _persist(outdir, events, cfg=c, process_coverage=proc_cov)
                    saved = True
                    raise
                except Exception as exc:
                    C.warn(f"could not persist dynamic events: {exc}")
                    return None

            try:
                # Spawn suspended, attach, install hooks, then resume.  Because the Java
                # bridge is embedded in the script, the installers run as soon as ART is
                # initialised - i.e. before Activity.onCreate, giving full coverage.
                C.log(f"spawning {package} (suspended)")
                D.adb("-s", serial, "shell", "am", "force-stop", package, timeout=60)
                activity = _launchable_activity(inv)
                pid = dev.spawn([package])
                spawned_pid = int(pid)
                session = dev.attach(pid)
                with child_lock:
                    instrumented_pids.add(spawned_pid)

                if enable_child_gating:
                    def _on_child_added(child) -> None:
                        cpid = int(getattr(child, "pid", 0) or 0)
                        c_ident = str(getattr(child, "identifier", "") or "")
                        c_origin = str(getattr(child, "origin", "") or "")
                        c_ppid = int(getattr(child, "parent_pid", 0) or 0)
                        if cpid <= 0:
                            return
                        with child_lock:
                            if cpid in instrumented_pids:
                                return
                            if c_ppid and c_ppid not in instrumented_pids and package not in c_ident:
                                return
                        try:
                            csess = dev.attach(cpid)
                            if hasattr(csess, "enable_child_gating"):
                                csess.enable_child_gating()
                            cscript = csess.create_script(js)
                            cscript.on("message", _events_to(events, lock=events_lock))
                            cscript.load()
                            dev.resume(cpid)
                            with child_lock:
                                instrumented_pids.add(cpid)
                                child_sessions.append((csess, cscript))
                                observed_processes.setdefault(
                                    cpid,
                                    {"pid": cpid, "ppid": c_ppid or spawned_pid, "uid": "", "name": c_ident or package},
                                )
                            with events_lock:
                                events.append({
                                    "hook": "_util",
                                    "ts": 0,
                                    "data": {
                                        "event": "child_attached",
                                        "pid": cpid,
                                        "identifier": c_ident,
                                        "origin": c_origin,
                                    },
                                })
                        except Exception as exc:
                            with events_lock:
                                events.append({
                                    "hook": "_util",
                                    "ts": 0,
                                    "data": {
                                        "event": "installer_error",
                                        "cls": f"child_pid_{cpid}",
                                        "msg": C.redact(str(exc)[:160]),
                                    },
                                })

                    if callable(getattr(dev, "on", None)):
                        try:
                            dev.on("child-added", _on_child_added)
                            child_added_cb = _on_child_added
                        except Exception as exc:
                            C.warn(f"could not attach child-added handler: {exc}")
                    if callable(getattr(session, "enable_child_gating", None)):
                        try:
                            session.enable_child_gating()
                            C.log(f"enabled Frida child gating for {package}")
                        except Exception as exc:
                            C.warn(f"enable_child_gating failed: {exc}")

                script = session.create_script(js)
                script.on("message", _events_to(events, lock=events_lock))
                script.load()
                dev.resume(pid)
                # Deliver the launch intent if the activity was not started during spawn
                _launch_app(serial, package, activity)

                for _ in range(90):
                    time.sleep(1)
                    probe = D.adb("-s", serial, "shell", "pidof", package, timeout=30)
                    if probe.stdout.strip():
                        pids = _record_pidof_tokens(probe.stdout)
                        if pids:
                            pid = pids[0]
                        break
                else:
                    C.warn(f"{package} never appeared; hooks may not have fired")

                discovered_after_launch = _discover_target_processes(serial, package)
                with child_lock:
                    _merge_discovered_processes(observed_processes, discovered_after_launch)
                C.log(f"instrumented pid {pid} - exercising {package}")
                # Per-target wait: an interrupt on one target must not zero the
                # requested duration for the remaining targets.
                wait = duration
                if wait is None:
                    stdin = sys.__stdin__
                    try:
                        if not (stdin and stdin.isatty()):
                            wait = 60
                        else:
                            input("press Enter when finished with the app (or Ctrl-C to abort): ")
                    except (EOFError, KeyboardInterrupt):
                        C.warn("interrupted, detaching")
                        wait = 0
                try:
                    if wait:
                        if wait > 1800:
                            C.warn(f"observation window is {wait}s; observing for the full requested duration")
                        time.sleep(wait)
                except KeyboardInterrupt:
                    # Ctrl-C during the observation window must still detach and write
                    # the collected events/findings, not discard them.
                    C.warn("interrupted, detaching")
                discovered_pre_detach = _discover_target_processes(serial, package)
                with child_lock:
                    _merge_discovered_processes(observed_processes, discovered_pre_detach)
                if child_added_cb is not None and callable(getattr(dev, "off", None)):
                    try:
                        dev.off("child-added", child_added_cb)
                    except Exception:
                        pass
                with child_lock:
                    child_snap = list(child_sessions)
                for csess, _cscript in child_snap:
                    try:
                        csess.detach()
                    except Exception:
                        pass
                try:
                    session.detach()
                except KeyboardInterrupt:
                    C.warn("interrupted during detach; saving results")
                except Exception:
                    pass

                summary = _save_events()
                if summary:
                    if summary.get("partial"):
                        # persistence was degraded: findings.json or
                        # observations.json could not be written cleanly, so the
                        # stage must be recorded as an error in the manifest.
                        C.err(f"{package}: dynamic results were only partially persisted")
                        failed = True
                    total_ev = sum(summary["counts"].values())
                    C.ok(f"{package}: {len(summary['findings'])} dynamic finding(s), {total_ev} hook events")
                else:
                    C.err(f"{package}: no events could be persisted")
                    failed = True
                if via_proxy:
                    Z.export(outdir / "zap", cfg=c)
            except KeyboardInterrupt:
                # A Ctrl-C outside the guarded sections stops the whole stage, but
                # never without the evidence and the cleanup below.
                C.warn(f"interrupted during {package}; saving results")
                _save_events()
                raise
            except Exception as exc:
                # A per-target instrumentation failure (frida refused the attach,
                # an agent crash, a broken hook script) keeps its evidence, its
                # cleanup and its log line, and the remaining targets still run:
                # one uncooperative APK must not discard the whole batch.
                C.err(f"{package}: instrumentation failed: {exc}")
                _save_events()
                failed = True
            finally:
                # Whatever ended this target - success, interrupt or crash - the
                # audited app must not stay installed if it was present on device.
                if (was_installed or installed_here) and bool(c.get("dynamic.uninstall_after", True)):
                    if not D.uninstall(serial, package):
                        C.warn(f"{package} could not be removed from the device")
    # Single proxy cleanup for every exit path (success, interrupt, crash,
    # frida.get_device failure, or a target skipped before instrumentation):
    # restore any prior http_proxy or clear it if none existed.
    finally:
        if proxy_applied:
            Z.restore_proxy_on_device(serial, prev_proxy)
    return 1 if failed else 0
