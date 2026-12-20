"""Translate raw Android and iOS Frida events into findings and observations."""
from __future__ import annotations

import hashlib
import json
import re

from .. import common as C
from .. import dynamic as DYN
from .. import schema as SC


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
            if not caller_cls and not DYN._platform_trust_manager(tm):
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
    # Subject identity for occurrence collapsing: the name-like field the
    # hook already reports - a preference/DataStore key, a log tag, a JS
    # bridge name, a SQL table, an iOS keychain class.  Only strings qualify
    # (the hooks send names or null), and the identity is a short digest of
    # the *full* normalized name, so two distinct long keys sharing a prefix
    # cannot merge and lose the second exposure; the raw name stays in the
    # finding's own evidence.  Crypto transformations and IPC components
    # deliberately stay out of the identity set — as does the crypto hook's
    # `key`, which carries the key *algorithm* there, not a stored-secret
    # subject: the defect is the call site, and distinct algorithms stay
    # visible per-event in the evidence roll-up instead of splitting one
    # finding into one-per-algorithm.  Kept under a private key because
    # _collapse_repeats pops it again before the record leaves the event
    # classifier.
    subject_fields = ("tag", "bridge", "table", "sec_class") if h == "crypto" else (
        "key", "tag", "bridge", "table", "sec_class")
    for field in subject_fields:
        raw_subject = d.get(field)
        if not isinstance(raw_subject, str):
            continue
        subject = re.sub(r"\s+", " ", raw_subject).strip()
        if subject:
            rec["_payload_key"] = hashlib.sha256(subject.encode("utf-8", "replace")).hexdigest()[:16]
            break
    # Discriminator for occurrence collapsing: hooked class/method plus
    # app-side caller context keeps distinct call sites as distinct findings.
    for k in ("method", "cls"):
        if d.get(k):
            rec[k] = str(d[k])
    if h == "_util" and d.get("process") and "cls" not in rec:
        rec["cls"] = str(d["process"])
    dyn_ctx = DYN._infer_dynamic_context(h, d, rule)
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
    not be classified); ``skipped`` reports per hook how many events the
    classifier could not represent — a malformed event or an unrecognised
    hook name — and is what the ``skipped_events`` total sums. That is the
    coverage note an operator needs to notice a degraded run. ``filtered``
    reports per hook how often the log tag filter engaged — the non-sensitive
    framework chatter it dropped as well as the sensitive lines it kept and
    reported — so the by-design filter volume is measurable without
    inflating the dropped count; ``filtered_events`` sums it.
    """
    out: list[dict] = []
    counts: dict[str, int] = {}
    skipped: dict[str, int] = {}
    filtered: dict[str, int] = {}
    _warned_unknown: set[str] = set()
    _warned_provider: set[str] = set()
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
                elif DYN._is_legacy_crypto_alg(d.get("algorithm")) and (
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
                unpin_cls = DYN._classify_unpin_event(ev_name, d)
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
                    if outcome == "accepted" and tm_known and not DYN._platform_trust_manager(tm):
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
                elif ev_name == "emulator_probe":
                    sev, title, confidence = "info", f"Emulator-detection probe observed ({d.get('method') or ev_name})", "confirmed"
                    masvs, rule = "MASVS-RESILIENCE-1", "DYN-RES-EMULATOR-DETECT"
                    target = d.get("path") or d.get("prop") or ""
                    sym = d.get("symbol") or d.get("method") or ev_name
                    evidence = f"{sym} target={target}" if target else sym
                elif ev_name == "debugger_check":
                    sev, title, confidence = "info", f"Runtime debugger check observed (Debug.{d.get('method')})", "confirmed"
                    masvs, rule = "MASVS-RESILIENCE-4", "DYN-RES-DEBUGGER-DETECT"
                    evidence = f"android.os.Debug.{d.get('method')}()={bool(d.get('detected'))}"
                elif ev_name == "enforced_update_api":
                    sev, title, confidence = "info", "Play In-App Update API invoked at runtime", "confirmed"
                    masvs, rule = "MASVS-CODE-2", "DYN-CODE-ENFORCED-UPDATE"
                    evidence = f"{d.get('cls')}.{d.get('method')}()"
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
                if d.get("event") == "strictmode_policy":
                    sev, title, confidence = "low", f"StrictMode policy configured at runtime ({d.get('method')})", "confirmed"
                    masvs, rule = "MASVS-RESILIENCE-3", "DYN-RES-STRICTMODE"
                    evidence = f"android.os.StrictMode.{d.get('method')}()"
                else:
                    # The noisy-tag filter is evaluated as a boolean first so
                    # sensitivity can be checked BEFORE it drops anything: a
                    # sensitive payload logged under a framework-chatter tag
                    # ("chatty_io", "artGallery", "systemMetrics", "libconfig")
                    # used to be discarded before this branch ever saw it.
                    noisy = str(d.get("tag", "")).lower()
                    tag_noisy = any(noisy.startswith(p) for p in ("cr_", "chromium", "egl", "opengl",
                                                                  "chatty", "inputdispatcher", "libc",
                                                                  "art", "zygote", "system"))
                    if tag_noisy:
                        # The filter engaged.  Every engagement is counted in
                        # `filtered` - drops and rescued sensitive lines alike
                        # - and nowhere else: by-design chatter must not
                        # dilute skipped_events, the degraded-run signal for
                        # events the classifier could not represent.
                        filtered[h] = filtered.get(h, 0) + 1
                    if d.get("contains_sensitive"):
                        sev, title = "medium", f"Sensitive data in {d.get('level')} log"
                        masvs, rule = "MASVS-PRIVACY-1", "DYN-LOG-SENSITIVE"
                        if tag_noisy:
                            # The sensitive-keyword hit arrived under a
                            # framework-chatter tag, so whether the line is
                            # the app's own leakage is uncertain.  It is still
                            # reported (never silently dropped), but graded as
                            # a heuristic lead: potential findings cannot trip
                            # the default --fail-on-confidence gate on their
                            # own, which keeps framework chatter from gating a
                            # build on a broad regex match.
                            confidence = "potential"
                            evidence = f"tag={d.get('tag')} len={d.get('len')} noisy_tag=true"
                        else:
                            confidence = "likely"
                            evidence = f"tag={d.get('tag')} len={d.get('len')}"
                    elif tag_noisy:
                        # Framework chatter: dropped; its drop is already
                        # counted in `filtered` above.
                        continue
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
                elif ev_name == "device_lock_check":
                    sev, title, confidence = "info", f"Secure screen lock checked at runtime ({d.get('method')})", "confirmed"
                    masvs, rule = "MASVS-CRYPTO-2", "DYN-CRYPTO-DEVICE-LOCK"
                    evidence = f"KeyguardManager.{d.get('method')}()={bool(d.get('secure'))}"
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
                elif ev_name in ("objc_unavailable", "native_ssl_hook_unavailable",
                                 "sec_export_missing"):
                    # iOS bootstrap failures arrive on the shared _util channel
                    # (the ObjC bridge is gone, the native TLS module could not
                    # be hooked, a Security.framework export is absent): each
                    # names a surface whose hooks did not run, so they are
                    # coverage gaps rather than silence.
                    sev, title, confidence = "info", f"Hook unavailable: {ev_name}", "confirmed"
                    masvs, rule = "", "DYN-COVERAGE-GAP"
                    if ev_name == "objc_unavailable":
                        evidence = "Objective-C runtime unavailable; ObjC class hooks did not install"
                    elif ev_name == "native_ssl_hook_unavailable":
                        evidence = f"native TLS hooks unavailable: module={d.get('module')}"
                    else:
                        evidence = (
                            f"Security export {d.get('symbol') or 'unknown'} not found in "
                            f"module={d.get('module') or 'Security'}; its hooks did not run"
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
                unpin_cls = DYN._classify_unpin_event(ev_name, d)
                if unpin_cls is not None:
                    sev, title, confidence, masvs, rule, evidence = unpin_cls
                else:
                    sev, title, confidence = "info", f"Environment control: {ev_name}", "confirmed"
                    evidence = json.dumps(d)[:200]
            elif isinstance(h, str) and h.startswith("ios_"):
                # Resolved through the shared leaf's platform registry: the
                # ``ios_*`` classifier registers itself on import, so nothing
                # under ``lib/dynamic/`` ever imports ``lib.ios``.
                provider = DYN.platform_provider(h)
                if provider is None:
                    # Unresolvable classifier: count the events as skipped so a
                    # broken platform provider surfaces as a coverage gap
                    # instead of vanishing without a trace. Warned once per hook
                    # name (like the unrecognised-hook path below) so a long
                    # session cannot flood the log.
                    skipped[h] = skipped.get(h, 0) + 1
                    if h not in _warned_provider:
                        _warned_provider.add(h)
                        C.err(f"dynamic: iOS event classifier unavailable for hook {h!r}; events skipped")
                    continue
                ios_items = provider.classify_ios_events(h, d)
                if not ios_items:
                    continue
                for sev, title, confidence, masvs, rule, evidence in ios_items:
                    out.append(DYN._build_dynamic_record(h, d, sev, title, confidence, masvs, rule, evidence))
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
            out.append(DYN._build_dynamic_record(h, d, sev, title, confidence, masvs, rule, evidence))
        except Exception as exc:
            skipped[h] = skipped.get(h, 0) + 1
            C.err(f"dynamic: skipped malformed {h} event: {C.redact(str(exc))[:160]}")
            continue

    return {"findings": DYN._collapse_repeats(out), "counts": counts, "skipped": skipped,
            "skipped_events": sum(int(v) for v in skipped.values()) if skipped else 0,
            "filtered": filtered,
            "filtered_events": sum(int(v) for v in filtered.values()) if filtered else 0}


_CONF_RANK = {"confirmed": 3, "likely": 2, "potential": 1, "info": 0}


def _collapse_repeats(findings: list[dict]) -> list[dict]:
    """Group runtime findings by (rule, method+cls, caller_cls, caller_method,
    payload subject), mirroring scan_code.

    High-frequency hooks (location polls, clipboard reads, TLS observations)
    would otherwise emit one finding per event and flood the score.  The
    first occurrence is kept, strongest severity/confidence wins, and the
    evidence gains an occurrence count - plus a capped, redacted roll-up of
    the *distinct* other observations ("; also: ..."), so collapsing never
    hides a second host, provider or sensitive flag.

    The payload subject (the preference key / log tag / bridge name the hook
    reports, set by ``_build_dynamic_record``) is part of the key: three
    distinct sensitive keys written from one call site are three different
    exposures and used to collapse into a single ``occurrences=3`` finding
    whose distinct subjects survived only as capped alts.  Repeating the same
    subject at the same call site still rolls up as before.  Info-level
    observation branches keep the coarse call-site roll-up (thirty ordinary
    preference writes at one call site are one info observation, not thirty):
    the subject only separates *defect* findings, whose distinct subjects are
    distinct exposures.  Because that subject is app-controlled, the distinct
    subject groups per call site are capped (at twenty, mirroring the
    evidence roll-up's bounded-philosophy) and the remainder folds into one
    finding that names how many subjects were omitted - report size stays
    bounded whatever an app emits.  Info observations and subjectless defect
    groups are unique per call site by construction and never compete for
    the cap, so a benign observation can neither vanish into a folded defect
    finding nor spend one of its slots.

    A same-rule group may therefore split by severity (an info observation
    and a defect of one rule at one call site land in two groups - e.g. a
    sensitive-hint SQLite read-back next to benign read-backs of the same
    table): the defect is reported undiluted, which is the point of the
    subject split.
    """
    subject_cap = 20  # distinct subject findings per call site (see docstring)
    out: list[dict] = []
    by_key: dict[tuple, dict] = {}
    by_site: dict[tuple, list[dict]] = {}
    for f in findings:
        site = (
            str(f.get("rule_id") or ""),
            (str(f.get("method") or ""), str(f.get("cls") or "")),
            str(f.get("caller_cls") or ""),
            str(f.get("caller_method") or ""),
        )
        key = site + (str(f.get("_payload_key") or "") if f.get("severity") != "info" else "",)
        cur = by_key.get(key)
        if cur is None:
            g = dict(f)
            g["occurrences"] = 1
            g["_base"] = str(f.get("evidence") or "")
            g["_seen"] = {DYN._norm_ev(g["_base"])}
            g["_alts"] = []
            g["_more"] = 0
            by_key[key] = g
            out.append(g)
            # Only subject-bearing defect groups compete for the per-site
            # cap: info observations and subjectless defect groups are
            # unique per site by construction (their key component is the
            # empty subject), so they can never exceed it - and folding one
            # into a defect finding would both vanish a benign observation
            # and inflate the defect's occurrence count.
            if f.get("severity") != "info" and g.get("_payload_key"):
                by_site.setdefault(site, []).append(g)
            continue
        cur["occurrences"] = cur.get("occurrences", 1) + 1
        if C.SEV_ORDER.get(f.get("severity", "info"), 0) > C.SEV_ORDER.get(cur.get("severity", "info"), 0):
            cur["severity"] = f["severity"]
        if DYN._CONF_RANK.get(f.get("confidence", ""), 0) > DYN._CONF_RANK.get(cur.get("confidence", ""), 0):
            cur["confidence"] = f["confidence"]
        ev = str(f.get("evidence") or "")
        if DYN._norm_ev(ev) not in cur["_seen"]:
            cur["_seen"].add(DYN._norm_ev(ev))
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
    # App-controlled subject names must not be able to inflate the report
    # without bound: keep the first subject_cap subject groups per call site
    # and fold the remainder into one finding that says how many subjects
    # were omitted (all occurrences counted).  The representative is the
    # strongest group, not the first, so title/evidence always agree with
    # the severity the folded finding claims; with a single excess group no
    # omission note is added (there is nothing omitted).  Identity-based
    # removal: group dicts compare by value, and only the id is a safe
    # discriminator here.
    folded_findings: list[dict] = []
    drop_ids: set[int] = set()
    for groups in by_site.values():
        excess = groups[subject_cap:]
        if not excess:
            continue
        kept = max(excess, key=lambda g: (C.SEV_ORDER.get(g.get("severity", "info"), 0),
                                          DYN._CONF_RANK.get(g.get("confidence", ""), 0)))
        folded = dict(kept)
        folded["occurrences"] = sum(int(g.get("occurrences", 1)) for g in excess)
        if len(excess) > 1:
            # Build on the representative's *rolled-up* evidence (call total
            # and distinct-observation roll-up included), never its raw
            # first-occurrence text: the occurrence count below covers the
            # representative's own merged repeats, and the evidence must
            # agree with it.
            folded["evidence"] = C.redact(
                f"{kept.get('evidence') or kept.get('_base', '')}"
                f"; +{len(excess) - 1} more distinct subject(s) omitted"
                f" (capped at {subject_cap})"
            )
        folded.pop("_seen", None)
        folded.pop("_alts", None)
        folded.pop("_more", None)
        folded_findings.append(folded)
        drop_ids.update(id(g) for g in excess)
    if folded_findings:
        out = [g for g in out if id(g) not in drop_ids] + folded_findings
    for g in out:
        g.pop("_base", None)
        g.pop("_seen", None)
        g.pop("_alts", None)
        g.pop("_more", None)
        g.pop("_payload_key", None)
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

        candidates: list[tuple[str, str, str]] = []

        if h == "crypto":
            ev_name = str(d.get("event", ""))
            param_cls = str(d.get("param_class", "") or "")
            iv_len = d.get("iv_len")
            iv_all_zero = d.get("iv_all_zero")

            if ev_name == "Cipher.init+params" or d.get("has_params") is True:
                if "IvParameterSpec" in param_cls:
                    if isinstance(iv_len, int) and iv_len > 0 and iv_all_zero is False:
                        candidates.append(("CRYPTO-NOIV", "refuted_by_observation", f"Cipher.init+params with IvParameterSpec({iv_len})"))
                    elif iv_all_zero is True and isinstance(iv_len, int):
                        candidates.append(("CRYPTO-STATICIV", "corroborated", f"Cipher.init+params with all-zero IvParameterSpec({iv_len})"))
                elif "GCMParameterSpec" in param_cls:
                    if isinstance(iv_len, int) and iv_len > 0 and iv_all_zero is False:
                        candidates.append(("CRYPTO-NOIV", "refuted_by_observation", f"Cipher.init+params with GCMParameterSpec({iv_len})"))
            elif ev_name.startswith("Cipher.getInstance"):
                trans = str(d.get("transformation", ""))
                if "ECB" in trans:
                    candidates.append(("CRYPTO-ECB", "corroborated", f'Cipher.getInstance("{trans}")'))
            elif ev_name == "SecretKeyFactory.generateSecret":
                iters = d.get("iterations")
                if d.get("low_iterations") is True or (
                    isinstance(iters, int) and not isinstance(iters, bool) and 0 < iters < 10000
                ):
                    candidates.append(("CRYPTO-LOW-ITERATIONS", "corroborated", f"{d.get('algorithm') or 'PBKDF2'} iterations={iters}"))
                elif isinstance(iters, int) and not isinstance(iters, bool) and iters >= 100000 and d.get("has_salt") is True:
                    candidates.append(("CRYPTO-LOW-ITERATIONS", "refuted_by_observation", f"{d.get('algorithm') or 'PBKDF2'} iterations={iters} has_salt=True"))
            elif ev_name == "SecureRandom.setSeed":
                candidates.append(("CRYPTO-PRNG-STATIC-SEED", "corroborated", f"SecureRandom.{d.get('method') or 'setSeed'}(type={d.get('seed_type')}, len={d.get('seed_len')})"))
            elif ev_name.startswith(("MessageDigest.getInstance", "Mac.", "Signature.")):
                alg = str(d.get("algorithm", ""))
                if DYN._is_legacy_crypto_alg(alg):
                    candidates.append(("CRYPTO-LEGACY", "corroborated", f'{ev_name}("{alg}")'))

        elif h == "storage":
            ev_name = str(d.get("event", ""))
            if d.get("in_external"):
                candidates.append(("STORE-EXTERNAL", "corroborated", f"{ev_name} path={d.get('path')}"))
            elif d.get("sensitive") and ev_name.startswith(("SharedPreferences.", "DataStore.", "MMKV.")):
                candidates.append(("STORE-PLAINTEXT", "corroborated", f"{ev_name} key={d.get('key')}"))

        elif h == "ssl":
            ev_name = str(d.get("event", ""))

            if ev_name == "SslErrorHandler.proceed":
                candidates.append(("WEB-SSL-ERROR", "corroborated", "SslErrorHandler.proceed() invoked"))
            elif ev_name == "SslErrorHandler.cancel":
                candidates.append(("WEB-SSL-ERROR", "refuted_by_observation", "SslErrorHandler.cancel() invoked on SSL error"))
            elif "checkServerTrusted" in ev_name or "checkTrustedRecursive" in ev_name:
                outcome = str(d.get("outcome", ""))
                tm = str(d.get("trust_manager", "") or "")
                tm_known = bool(tm) and tm not in ("undefined", "null")
                if outcome == "accepted" and tm_known and not DYN._platform_trust_manager(tm):
                    candidates.append(("NET-TRUST-ALL", "corroborated", f"Custom TrustManager accepted certificate: {tm}"))
                elif (outcome == "rejected" or d.get("verified") is False) and tm_known and not DYN._platform_trust_manager(tm):
                    candidates.append(("NET-TRUST-ALL", "refuted_by_observation", f"Custom TrustManager rejected invalid certificate: {tm}"))
            elif "HostnameVerifier" in ev_name:
                verdict = d.get("verdict")
                host = str(d.get("host", ""))
                peer_host = str(d.get("peer_host", ""))
                if verdict is True and host and peer_host and host != peer_host:
                    candidates.append(("NET-TRUST-ALL", "corroborated", f"HostnameVerifier accepted mismatched host ({host} vs {peer_host})"))

        elif h == "network":
            if d.get("cleartext"):
                host_class = str(d.get("host_class", ""))
                if host_class != "allowlisted":
                    host = d.get("host") or d.get("url") or "cleartext endpoint"
                    candidates.append(("NET-CLEARTEXT", "corroborated", f"Cleartext HTTP request to {host}"))

        elif h == "webview":
            ev_name = str(d.get("event", ""))
            if "loadUrl" in ev_name and d.get("cleartext"):
                host_class = str(d.get("host_class", ""))
                if host_class != "allowlisted":
                    host = d.get("host") or d.get("url") or "cleartext endpoint"
                    candidates.append(("NET-CLEARTEXT", "corroborated", f"Cleartext HTTP request loaded in WebView: {host}"))
        elif h == "sqlite":
            if d.get("inline_literal") and d.get("has_raw_sql"):
                candidates.append(("STORE-SQLI", "corroborated", f"{d.get('cls')}.{d.get('method')}() raw SQL inline literal on table={d.get('table') or 'unknown'}"))
        elif h == "provider_file":
            if d.get("event") == "open_file_output" and (d.get("world_readable") or d.get("world_writable")):
                candidates.append(("STORE-MODE", "corroborated", f"openFileOutput({d.get('name')}, mode={d.get('mode')})"))
        elif h == "ui_capture":
            if d.get("event") == "clipboard_write" and d.get("sensitive") and not d.get("is_sensitive_flag"):
                candidates.append(("IPC-CLIPBOARD-LEAK", "corroborated", f"ClipboardManager.setPrimaryClip sensitive label_len={d.get('label_len', 0)} without EXTRA_IS_SENSITIVE"))
            elif d.get("event") == "notification_post" and d.get("visibility") == 1 and d.get("sensitive_hint"):
                candidates.append(("PLAT-NOTIFICATION-VISIBILITY", "corroborated", f"NotificationManager.notify(id={d.get('id')}, visibility=1, sensitive_hint=True)"))

        elif h and str(h).startswith("ios_"):
            # Same platform-provider contract as ``_collect_keys``: the iOS
            # translation module registers itself with ``dynamic.common``, so
            # this module never imports ``lib.ios`` (the old Android→iOS edge
            # of the dynamic import cycle).
            provider = DYN.platform_provider(h)
            if provider is not None:
                candidates.extend(provider.ios_event_observations(h, d))

        for rule_id, obs_state, evidence in candidates:
            if not (rule_id and obs_state and evidence):
                continue
            redacted_ev = C.redact(evidence)
            obs_ctx = DYN._infer_dynamic_context(h, d, rule_id)
            obs_cls = SC.normalize_class_name(obs_ctx.get("caller_cls") or "")
            hook_cls_norm = SC.normalize_class_name(obs_ctx.get("hook_class") or "")
            if not obs_cls and hook_cls_norm and not SC.is_framework_class(hook_cls_norm):
                obs_cls = hook_cls_norm
            allow_hook_method = bool(
                hook_cls_norm and not SC.is_framework_class(hook_cls_norm) and obs_cls == hook_cls_norm
            )
            obs_method = C.redact(
                obs_ctx.get("caller_method")
                or (obs_ctx.get("hook_method") if allow_hook_method else "")
                or ""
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
