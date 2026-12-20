"""iOS Frida event translation: findings and arbitration observations.

This module is the iOS half of the cross-platform dynamic event contract.
It is a **leaf**: it imports nothing from the Android dynamic driver, so
importing it (directly or through the platform-provider registry in
``lib.dynamic.common``) can never re-enter the Android driver and close the
import cycle that used to make ``lib.dynamic`` and ``lib.ios.dynamic_ios``
mutually dependent.

The Frida hooks, device acquisition and session driver live in
``lib.ios.dynamic_ios``; this module only turns ``ios_*`` event payloads into
the two shared shapes the Android dispatcher consumes:

- ``classify_ios_events``  -> ``(severity, title, confidence, masvs, rule_id, evidence)`` tuples
- ``ios_event_observations`` -> ``(rule_id, state, evidence)`` arbitration candidates

Both are resolved through ``lib.dynamic.common.platform_provider``, which is
the only thing on the Android side that knows this module's dotted path.
"""
from __future__ import annotations

import sys
from typing import Any

from .. import common as C
from ..dynamic import common as DYN_COMMON


# CoreFoundation four-character constants stored under kSecAttrAccessible ('pdmn'),
# plus normalized symbolic aliases.
_PDMN_MAP: dict[str, str] = {
    "dk": "kSecAttrAccessibleAlways",
    "dku": "kSecAttrAccessibleAlwaysThisDeviceOnly",
    "ck": "kSecAttrAccessibleAfterFirstUnlock",
    "cku": "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
    "ak": "kSecAttrAccessibleWhenUnlocked",
    "aku": "kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
    "akpu": "kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly",
    "always": "kSecAttrAccessibleAlways",
    "alwaysthisdeviceonly": "kSecAttrAccessibleAlwaysThisDeviceOnly",
    "afterfirstunlock": "kSecAttrAccessibleAfterFirstUnlock",
    "afterfirstunlockthisdeviceonly": "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
    "whenunlocked": "kSecAttrAccessibleWhenUnlocked",
    "whenunlockedthisdeviceonly": "kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
    "whenpasscodesetthisdeviceonly": "kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly",
}

_WEAK_ACCESSIBLE_MEDIUM: frozenset[str] = frozenset({
    "kSecAttrAccessibleAlways",
    "kSecAttrAccessibleAlwaysThisDeviceOnly",
})
_WEAK_ACCESSIBLE_LOW: frozenset[str] = frozenset({
    "kSecAttrAccessibleAfterFirstUnlock",
    "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
})

# SecAccessControlCreateFlags bitmask constants (Security/SecAccessControl.h).
# Combinator bits (or=0x4000, and=0x8000) are omitted so they are not treated as
# standalone security mechanisms.
_ACL_FLAG_BITS: tuple[tuple[int, str], ...] = (
    (0x1, "userPresence"),
    (0x2, "biometryAny"),
    (0x8, "biometryCurrentSet"),
    (0x10, "devicePasscode"),
    (0x20, "watch"),
    (0x40000000, "privateKeyUsage"),
    (0x80000000, "applicationPassword"),
)
_ACL_COMBINATOR_NAMES: frozenset[str] = frozenset({"or", "and"})
_STRICT_BIOMETRY_NAMES: frozenset[str] = frozenset({
    "biometryAny",
    "biometryCurrentSet",
    "touchIDAny",
    "touchIDCurrentSet",
})
_ACL_BIOMETRIC_FLAG_NAMES: frozenset[str] = _STRICT_BIOMETRY_NAMES | frozenset({"userPresence"})
_ACL_BIOMETRIC_MASK = 0x1 | 0x2 | 0x8  # userPresence | biometryAny | biometryCurrentSet

# Common Security.framework OSStatus results (SecBase.h). Only the widely
# stable codes are named; anything else is rendered as its raw number so a
# future OS release cannot silently mislabel a failure.
_KC_STATUS_NAMES: dict[int, str] = {
    0: "errSecSuccess",
    -50: "errSecParam",
    -128: "errSecUserCanceled",
    -909: "errSecBadReq",
    -25291: "errSecUnimplemented",
    -25293: "errSecAuthFailed",
    -25299: "errSecDuplicateItem",
    -25300: "errSecItemNotFound",
    -25308: "errSecInteractionNotAllowed",
    -26275: "errSecDecode",
    -34018: "errSecMissingEntitlement",
}

# LAPolicy raw values (LAContext.h).
_LA_POLICY_NAMES: dict[int, str] = {
    1: "LAPolicyDeviceOwnerAuthenticationWithBiometrics",
    2: "LAPolicyDeviceOwnerAuthentication",
}

# LAErrorDomain codes (LAError.h) -> outcome labels for the async reply.
_LA_ERROR_OUTCOMES: dict[int, str] = {
    1: "failed",
    2: "user_cancel",
    3: "user_fallback",
    4: "system_cancel",
    5: "passcode_not_set",
    6: "biometry_not_available",
    7: "biometry_not_enrolled",
    8: "biometry_lockout",
    9: "app_cancel",
    10: "invalid_context",
    11: "not_interactive",
}

# Event-name fragments that read as a send operation when a legacy payload
# predates lifecycle phases. Anything else is classified as the least-claim
# construction phase.
_NET_ATTEMPT_HINTS: tuple[str, ...] = (
    "resume",
    "sendSynchronousRequest",
    "sendAsynchronousRequest",
    "initWithRequest",
)


def _kc_status_label(status: Any) -> str:
    """Render a SecItem OSStatus with its well-known name when known."""
    val = int(status)
    name = _KC_STATUS_NAMES.get(val)
    return f"{val} ({name})" if name else str(val)


def _kc_outcome(d: dict[str, Any]) -> tuple[bool, str]:
    """Return ``(proven_success, status_label)`` for a SecItem call.

    Only a readable ``errSecSuccess`` proves stored state. The hook's own
    ``ok`` flag marks an unreadable OSStatus as unproven; legacy payloads
    carry neither field and keep their pre-lifecycle semantics.
    """
    status = d.get("status")
    if isinstance(status, int) and not isinstance(status, bool):
        return status == 0, _kc_status_label(status)
    if d.get("ok") is False:
        return False, "unreadable"
    return True, "unknown"


def _la_policy_label(d: dict[str, Any]) -> str:
    """Policy label for evidence: the hook-provided name when present, else
    derived from the raw value. An explicit null stays empty, never "None"."""
    name = str(d.get("policy_name") or "").strip()
    if name:
        return name
    policy = d.get("policy")
    if policy is None or policy == "":
        return ""
    try:
        return _LA_POLICY_NAMES.get(int(policy), str(policy))
    except (TypeError, ValueError):
        return str(policy)


def _la_reply_outcome(d: dict[str, Any], success: bool) -> str:
    """Outcome label for an evaluatePolicy reply; derived from the LAError
    code when the hook could not name it."""
    outcome = str(d.get("outcome") or "")
    if outcome:
        return outcome
    if success:
        return "success"
    try:
        return _LA_ERROR_OUTCOMES.get(int(d.get("error_code")), "failed")
    except (TypeError, ValueError):
        return "unknown_error"


def _normalize_accessible(raw_value: Any) -> str:
    """Normalize iOS ``pdmn`` four-character values or symbolic constants."""
    val = str(raw_value or "").strip()
    if not val:
        return ""
    low = val.lower().lstrip(".")
    if low in _PDMN_MAP:
        return _PDMN_MAP[low]
    if low.startswith("ksecattraccessible"):
        suffix = low[len("ksecattraccessible"):]
        if suffix in _PDMN_MAP:
            return _PDMN_MAP[suffix]
    return val


def _extract_acl_flags(d: dict[str, Any]) -> tuple[bool, list[str], bool, bool]:
    """Return ``(flags_known, flag_names, has_biometric, constraints_unrecognized)``."""
    raw_names = d.get("access_control_flag_names")
    raw_mask = d.get("access_control_flags")
    flags_known = False
    names: list[str] = []

    if isinstance(raw_names, (list, tuple)):
        flags_known = True
        for item in raw_names:
            s = str(item or "").strip()
            if s and s.lower() not in _ACL_COMBINATOR_NAMES and s not in names:
                names.append(s)

    mask_val: int | None = None
    if isinstance(raw_mask, int) and not isinstance(raw_mask, bool) and raw_mask >= 0:
        flags_known = True
        mask_val = raw_mask
        for bit, name in _ACL_FLAG_BITS:
            if (mask_val & bit) and name not in names:
                names.append(name)

    has_biometric = any(n in _ACL_BIOMETRIC_FLAG_NAMES for n in names) or (
        mask_val is not None and (mask_val & _ACL_BIOMETRIC_MASK) != 0
    )
    constraints_unrecognized = bool(d.get("access_control_unrecognized"))
    return flags_known, names, has_biometric, constraints_unrecognized


def classify_ios_events(
    hook: str,
    d: dict[str, Any],
) -> list[tuple[str, str, str, str, str, str]]:
    """Map an ``ios_*`` Frida event into zero or more finding tuples."""
    ev_name = str(d.get("event") or "")
    if hook == "ios_keychain":
        raw_acc = d.get("accessible") or d.get("accessible_raw") or ""
        accessible = _normalize_accessible(raw_acc)
        has_acl = bool(d.get("access_control"))
        flags_known, flag_names, has_biometric_acl, constraints_unrecognized = _extract_acl_flags(d)
        sec_class = d.get("sec_class")

        # Lifecycle gate: only errSecSuccess proves stored state. A failed
        # SecItemAdd/SecItemUpdate is an attempt whose requested attributes
        # never landed, and SecItemCopyMatching is a query, never proof of how
        # an item is stored. Events without any outcome field (legacy
        # payloads) keep the pre-lifecycle claim semantics.
        ok, status_label = _kc_outcome(d)
        failed = not ok
        is_query = ev_name == "SecItemCopyMatching"

        def _acl_desc() -> str:
            if flag_names and constraints_unrecognized:
                return ",".join(flag_names) + ",+unrecognized"
            if flag_names:
                return ",".join(flag_names)
            if constraints_unrecognized:
                return "unrecognized"
            return "none" if flags_known else "uninspected"

        if failed:
            # Failed (or unreadable) operation: record the attempt and what
            # was requested, without claiming any accessibility/ACL state
            # was stored.
            attempted_acc = accessible or "unspecified"
            attempted_acl = f" attempted_acl_flags={_acl_desc()}" if has_acl else ""
            outcome_desc = f"failed (status={status_label})" if status_label != "unreadable" else "outcome unreadable"
            return [(
                "info",
                f"iOS Keychain {ev_name} {outcome_desc}; no stored state proven",
                "confirmed",
                "MASVS-STORAGE-1",
                "DYN-IOS-KEYCHAIN",
                C.redact(
                    f"{ev_name} status={status_label} sec_class={sec_class} "
                    f"attempted_accessible={attempted_acc}{attempted_acl}"
                ),
            )]

        if is_query:
            # Query semantics: the query dict describes what was asked for,
            # not how an item is stored, so weak-accessibility severities and
            # the ACL positive control never fire from a lookup.
            if has_acl:
                acc_label = accessible or "unspecified"
                title = f"iOS Keychain {ev_name} query ({acc_label}; SecAccessControl flags={_acl_desc()})"
                ev_text = f"{ev_name} phase=query sec_class={sec_class} accessible={acc_label} acl_flags={_acl_desc()}"
            elif accessible:
                title = f"iOS Keychain {ev_name} query ({accessible})"
                ev_text = f"{ev_name} phase=query sec_class={sec_class} accessible={accessible}"
            else:
                title = f"iOS Keychain {ev_name} query (kSecAttrAccessible not specified)"
                ev_text = f"{ev_name} phase=query sec_class={sec_class} accessible=unspecified"
            return [(
                "info",
                title,
                "confirmed",
                "MASVS-STORAGE-1",
                "DYN-IOS-KEYCHAIN",
                C.redact(ev_text),
            )]

        if accessible in _WEAK_ACCESSIBLE_MEDIUM:
            sev = "medium"
        elif accessible in _WEAK_ACCESSIBLE_LOW:
            sev = "low"
        else:
            sev = "info"

        if has_acl:
            acl_desc = _acl_desc()
            acc_label = accessible or ("via-SecAccessControl" if ev_name == "SecItemAdd" else "unspecified")
            title = f"iOS Keychain {ev_name} ({acc_label}; SecAccessControl flags={acl_desc})"
            ev_text = f"{ev_name} sec_class={sec_class} accessible={acc_label} acl_flags={acl_desc}"
        elif accessible:
            title = f"iOS Keychain {ev_name} ({accessible})"
            ev_text = f"{ev_name} sec_class={sec_class} accessible={accessible}"
        elif ev_name == "SecItemAdd":
            title = (
                "iOS Keychain SecItemAdd "
                "(explicit kSecAttrAccessible omitted; defaults to kSecAttrAccessibleWhenUnlocked)"
            )
            ev_text = (
                f"{ev_name} sec_class={sec_class} "
                "accessible=omitted(default:kSecAttrAccessibleWhenUnlocked)"
            )
        else:
            title = f"iOS Keychain {ev_name} (kSecAttrAccessible not specified)"
            ev_text = f"{ev_name} sec_class={sec_class} accessible=unspecified"

        kc_finding = (
            sev,
            title,
            "confirmed",
            "MASVS-STORAGE-1",
            "DYN-IOS-KEYCHAIN",
            C.redact(ev_text),
        )

        if has_acl and ev_name == "SecItemAdd" and has_biometric_acl:
            acc_ev = accessible or "via-SecAccessControl"
            flag_str = ",".join(flag_names) + (",+unrecognized" if constraints_unrecognized else "")
            strict_bio = any(n in _STRICT_BIOMETRY_NAMES for n in flag_names)
            bio_title = (
                "iOS Keychain item protected by SecAccessControl biometric ACL gate"
                if strict_bio
                else "iOS Keychain item protected by SecAccessControl user-presence (biometry or passcode) ACL gate"
            )
            bio_finding = (
                "info",
                bio_title,
                "confirmed",
                "MASVS-AUTH-2",
                "DYN-IOS-AUTH-BIOMETRIC-BOUND",
                C.redact(
                    f"{ev_name} sec_class={sec_class} accessible={acc_ev} acl_flags={flag_str}"
                ),
            )
            # When weak accessibility (Always/AfterFirstUnlock) co-occurs with a
            # biometric ACL, keep both: emit the weak-accessibility defect first
            # (so single-tuple callers never miss it) alongside the ACL gate note.
            return [bio_finding] if sev == "info" else [kc_finding, bio_finding]

        return [kc_finding]

    if hook == "ios_network":
        url = str(d.get("url") or "")
        host = str(d.get("host") or "")
        host_class = str(d.get("host_class") or "")
        cleartext = bool(d.get("cleartext"))
        phase = str(d.get("phase") or "")
        if not phase:
            # Legacy payloads predate lifecycle phases: only event names that
            # are themselves send operations read as attempts; every other
            # event keeps the least-claim construction phase.
            phase = "attempt" if any(h in ev_name for h in _NET_ATTEMPT_HINTS) else "constructed"
        elif phase not in ("attempt", "outcome"):
            # An unrecognized phase is claimed as little as a bare construction.
            phase = "constructed"
        allowlisted = host_class == "allowlisted"
        target = url or host or ev_name

        if phase == "constructed":
            # A built URL/endpoint is intent only — never transmission proof,
            # even for a cleartext scheme or port 80.
            return [(
                "info",
                f"iOS network request constructed, not sent ({ev_name or 'NSURLSession'})",
                "confirmed",
                "MASVS-NETWORK-1",
                "DYN-IOS-NET-OBS",
                C.redact(f"{ev_name} phase=constructed cleartext={str(cleartext).lower()} {target}"),
            )]

        if phase == "outcome":
            if cleartext and not allowlisted:
                sc = d.get("status_code")
                failed = bool(d.get("error"))
                outcome_desc = "error" if failed else (f"status={sc}" if sc is not None else "completed")
                return [(
                    "high",
                    "iOS runtime cleartext HTTP request",
                    "confirmed",
                    "MASVS-NETWORK-1",
                    "DYN-IOS-NET-CLEARTEXT",
                    C.redact(f"{ev_name} phase=outcome {outcome_desc} url={url or host}"),
                )]
            if cleartext and allowlisted:
                return [(
                    "info",
                    f"iOS cleartext request to allowlisted loopback host ({host})",
                    "confirmed",
                    "MASVS-NETWORK-1",
                    "DYN-IOS-NET-OBS",
                    C.redact(f"{ev_name} phase=outcome {url or host or ev_name}"),
                )]
            failed = bool(d.get("error"))
            outcome_word = "failed (error)" if failed else "completed"
            return [(
                "info",
                f"iOS network exchange {outcome_word} ({ev_name or 'NSURLSession'})",
                "confirmed",
                "MASVS-NETWORK-1",
                "DYN-IOS-NET-OBS",
                C.redact(
                    f"{ev_name} phase=outcome url={url or host or ev_name}"
                    + (f" status={d.get('status_code')}" if d.get("status_code") is not None else "")
                    + (" error=true" if failed else "")
                ),
            )]

        # attempt: a resumed task or synchronous/asynchronous send. A failed
        # completion never retracts the attempt — DNS/ATS/proxy failure still
        # proves the app tried to send in cleartext.
        if cleartext and not allowlisted:
            return [(
                "high",
                "iOS runtime cleartext HTTP request",
                "confirmed",
                "MASVS-NETWORK-1",
                "DYN-IOS-NET-CLEARTEXT",
                C.redact(f"{ev_name} phase=attempt {url or host}"),
            )]
        if cleartext and allowlisted:
            return [(
                "info",
                f"iOS cleartext request to allowlisted loopback host ({host})",
                "confirmed",
                "MASVS-NETWORK-1",
                "DYN-IOS-NET-OBS",
                C.redact(f"{ev_name} phase=attempt {url or host or ev_name}"),
            )]
        return [(
            "info",
            f"iOS network request attempted ({ev_name or 'NSURLSession'})",
            "confirmed",
            "MASVS-NETWORK-1",
            "DYN-IOS-NET-OBS",
            C.redact(f"{ev_name} phase=attempt {url or host or ev_name}"),
        )]

    if hook == "ios_ssl":
        if ev_name == "native_ssl_hook_unavailable":
            # The BoringSSL/native TLS hooks did not install: that is a
            # coverage gap (absent evidence, not evidence of absence), not a
            # clean TLS observation.
            return [(
                "info",
                "Hook unavailable: native_ssl_hook_unavailable",
                "confirmed",
                "",
                "DYN-COVERAGE-GAP",
                C.redact(f"native TLS hooks unavailable: module={d.get('module')}"),
            )]
        if ev_name in {"native_ssl_hooked", "urlsession_delegate_hooked"}:
            return []
        if ev_name == "Network.peer_auth_disabled" or d.get("peer_auth_required") is False:
            return [(
                "high",
                "iOS Network.framework TLS peer authentication disabled",
                "confirmed",
                "MASVS-NETWORK-2",
                "DYN-IOS-SSL-TRUST-DISABLED",
                C.redact(f"{ev_name} peer_auth_required=false host={d.get('host', '')}"),
            )]
        if ev_name.startswith("BoringSSL.") and (str(d.get("outcome") or "") == "trust_disabled" or d.get("mode") == 0):
            return [(
                "high",
                "iOS BoringSSL TLS certificate verification disabled (SSL_VERIFY_NONE)",
                "confirmed",
                "MASVS-NETWORK-2",
                "DYN-IOS-SSL-TRUST-DISABLED",
                C.redact(f"{ev_name} mode={d.get('mode', 0)} module={d.get('module', '')}"),
            )]
        if str(d.get("outcome") or "") == "trust_disabled":
            return [(
                "high",
                "iOS TLS peer certificate verification disabled",
                "confirmed",
                "MASVS-NETWORK-2",
                "DYN-IOS-SSL-TRUST-DISABLED",
                C.redact(f"{ev_name} outcome=trust_disabled host={d.get('host', '')}"),
            )]
        if ev_name == "Network.min_tls_version" and d.get("weak_tls"):
            ver_label = str(d.get("version_name") or d.get("version") or "deprecated")
            return [(
                "medium",
                f"iOS Network.framework deprecated minimum TLS version ({ver_label})",
                "confirmed",
                "MASVS-NETWORK-2",
                "DYN-IOS-SSL-WEAK-TLS",
                C.redact(f"{ev_name} min_tls={ver_label}"),
            )]
        if "unpin" in ev_name:
            return [(
                "high",
                "iOS TLS validation bypassed by unpin mode",
                "confirmed",
                "MASVS-NETWORK-2",
                "DYN-IOS-SSL-UNPIN",
                C.redact(f"{ev_name} host={d.get('host', '')}"),
            )]
        if ev_name in ("URLSession.challenge", "NSURLConnection.challenge") and str(d.get("disposition") or "") in ("cancel", "rejectProtectionSpace"):
            # A cancelled challenge is genuine custom enforcement, but on its
            # own it neither proves a pinned certificate nor that the presented
            # chain was untrusted — word it as the rejection that was observed.
            return [(
                "info",
                "iOS TLS server-trust challenge cancelled by app",
                "confirmed",
                "MASVS-NETWORK-2",
                "DYN-IOS-SSL-PINNING-ACTIVE",
                C.redact(f"{ev_name} disposition={d.get('disposition')} host={d.get('host', '')}"),
            )]
        return [(
            "info",
            f"iOS TLS trust decision ({d.get('outcome') or ev_name})",
            "confirmed",
            "MASVS-NETWORK-2",
            "DYN-IOS-SSL-OBS",
            C.redact(f"{ev_name} trusted={d.get('trusted')} host={d.get('host', '')}"),
        )]

    if hook == "ios_auth":
        policy = str(d.get("policy") or "")
        policy_name = _la_policy_label(d)
        if ev_name == "LAContext.evaluatePolicy.reply":
            success = bool(d.get("success"))
            if success:
                return [(
                    "medium",
                    "LocalAuthentication biometric evaluation succeeded (local boolean check)",
                    "confirmed",
                    "MASVS-AUTH-2",
                    "DYN-IOS-AUTH-BIOMETRIC",
                    C.redact(f"LAContext.evaluatePolicy(policy={policy_name}) reply=success"),
                )]
            outcome = _la_reply_outcome(d, success)
            err_code = d.get("error_code")
            err_note = f" error_code={err_code}" if err_code is not None else ""
            return [(
                "info",
                f"LocalAuthentication biometric evaluation did not succeed ({outcome})",
                "confirmed",
                "MASVS-AUTH-2",
                "DYN-IOS-AUTH-BIOMETRIC",
                C.redact(
                    f"LAContext.evaluatePolicy(policy={policy_name}) reply outcome={outcome}{err_note}"
                ),
            )]
        # Invocation alone never proves successful authentication; the async
        # reply outcome is classified separately when the reply block fired.
        return [(
            "medium",
            "LocalAuthentication biometric evaluation invoked (outcome unknown)",
            "likely",
            "MASVS-AUTH-2",
            "DYN-IOS-AUTH-BIOMETRIC",
            C.redact(f"LAContext.evaluatePolicy(policy={policy_name or policy})"),
        )]

    if hook == "ios_webview":
        cls_name = str(d.get("cls") or "WKWebView")
        url = str(d.get("url") or "")
        host_class = str(d.get("host_class") or "")
        cleartext = bool(d.get("cleartext")) or url.lower().startswith("http://")
        if cls_name == "UIWebView":
            webview_finding = (
                "medium",
                "Deprecated UIWebView invoked at runtime",
                "confirmed",
                "MASVS-PLATFORM-2",
                "DYN-IOS-WEBVIEW",
                C.redact(f"UIWebView.{ev_name} url={url}"),
            )
        elif "addScriptMessageHandler" in ev_name:
            webview_finding = (
                "medium",
                "WKUserContentController script message handler registered",
                "confirmed",
                "MASVS-PLATFORM-2",
                "DYN-IOS-WEBVIEW",
                C.redact(f"handler={d.get('name', '')}"),
            )
        else:
            webview_finding = (
                "info",
                f"WKWebView navigation ({ev_name})",
                "confirmed",
                "MASVS-PLATFORM-2",
                "DYN-IOS-WEBVIEW",
                C.redact(f"url={url}"),
            )
        # A non-allowlisted cleartext WebView navigation is the same cleartext
        # defect the network hooks report, so emit it directly instead of only
        # as an arbitration observation.
        if cleartext and host_class != "allowlisted":
            net_finding = (
                "high",
                f"iOS cleartext WebView navigation ({cls_name})",
                "confirmed",
                "MASVS-NETWORK-1",
                "DYN-IOS-NET-CLEARTEXT",
                C.redact(f"{cls_name}.{ev_name} cleartext navigation url={url}"),
            )
            return [net_finding, webview_finding]
        return [webview_finding]

    if hook == "ios_privacy":
        if "pasteboard" in ev_name.lower():
            return [(
                "medium",
                f"UIPasteboard accessed at runtime ({ev_name})",
                "likely",
                "MASVS-PRIVACY-1",
                "DYN-IOS-PRIV-CLIPBOARD",
                C.redact(f"{ev_name} len={d.get('len', 0)} sensitive={bool(d.get('sensitive'))}"),
            )]
        return [(
            "medium",
            "Sensitive data matched in NSLog runtime call",
            "likely",
            "MASVS-PRIVACY-1",
            "DYN-IOS-LOG-SENSITIVE",
            C.redact(f"NSLog len={d.get('len', 0)} contains_sensitive={bool(d.get('contains_sensitive'))}"),
        )]

    return []


def classify_ios_event(
    hook: str,
    d: dict[str, Any],
) -> tuple[str, str, str, str, str, str] | None:
    """Map an ``ios_*`` Frida event into ``(sev, title, conf, masvs, rule_id, evidence)``."""
    items = classify_ios_events(hook, d)
    return items[0] if items else None


def ios_event_observations(hook: str, d: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Map an ``ios_*`` event into ``(rule_id, arbitration state, evidence)`` candidates.

    These are the runtime counterparts of the static iOS controls: they let the
    report say a control was *observed* (or explicitly refuted) on an
    instrumented execution path. Evidence is unredacted here — the shared
    observation loop redacts once, after the ``(rule_id, state, evidence)``
    contract is assembled.
    """
    out: list[tuple[str, str, str]] = []
    # ``or ""`` rather than ``get("event", "")``: an explicit null must not become
    # the literal string "None". Matches ``classify_ios_events`` above.
    ev_name = str(d.get("event") or "")
    if hook == "ios_keychain":
        raw_acc = d.get("accessible") or d.get("accessible_raw") or ""
        accessible = _normalize_accessible(raw_acc)
        has_acl = bool(d.get("access_control"))
        _, flag_names, has_biometric_acl, _ = _extract_acl_flags(d)
        sec_class = d.get("sec_class")
        ok, _status_label = _kc_outcome(d)
        failed = not ok
        is_query = ev_name == "SecItemCopyMatching"
        # Stored-state claims need a successful mutation: a failed operation
        # never landed and a query only describes what was asked for.
        if not failed and not is_query:
            if accessible in (_WEAK_ACCESSIBLE_MEDIUM | _WEAK_ACCESSIBLE_LOW):
                out.append((
                    "DYN-IOS-KEYCHAIN",
                    "corroborated",
                    f"{ev_name} sec_class={sec_class} accessible={accessible}",
                ))
            elif accessible or ev_name == "SecItemAdd":
                out.append((
                    "DYN-IOS-KEYCHAIN",
                    "refuted_by_observation",
                    f"{ev_name} sec_class={sec_class} accessible={accessible or 'kSecAttrAccessibleWhenUnlocked'}",
                ))
        if not failed and has_acl and ev_name == "SecItemAdd" and has_biometric_acl:
            flag_str = ",".join(flag_names)
            out.append((
                "DYN-IOS-AUTH-BIOMETRIC-BOUND",
                "corroborated",
                f"{ev_name} sec_class={sec_class} acl_flags={flag_str}",
            ))
            out.append((
                "DYN-IOS-AUTH-BIOMETRIC",
                "refuted_by_observation",
                f"Keychain item protected by SecAccessControl ACL ({flag_str})",
            ))
    elif hook == "ios_network":
        target = d.get("url") or d.get("host") or ev_name or "NSURLSession"
        host_class = str(d.get("host_class") or "")
        phase = str(d.get("phase") or "")
        if not phase:
            phase = "attempt" if any(h in ev_name for h in _NET_ATTEMPT_HINTS) else "constructed"
        elif phase not in ("attempt", "outcome"):
            phase = "constructed"
        if d.get("cleartext") and host_class != "allowlisted" and phase != "constructed":
            out.append((
                "DYN-IOS-NET-CLEARTEXT",
                "corroborated",
                f"Cleartext iOS HTTP request to {target}",
            ))
            out.append((
                "IOS-PLIST-ATS-ARBITRARY-LOADS",
                "corroborated",
                f"Runtime cleartext iOS HTTP request observed to {target}",
            ))
        elif target:
            out.append((
                "DYN-IOS-NET-OBS",
                "corroborated",
                f"iOS network request to {target}",
            ))
    elif hook == "ios_ssl":
        host = str(d.get("host") or "")
        if ev_name in ("native_ssl_hooked", "urlsession_delegate_hooked", "native_ssl_hook_unavailable"):
            pass
        elif ev_name == "Network.peer_auth_disabled" or d.get("peer_auth_required") is False:
            out.append((
                "DYN-IOS-SSL-TRUST-DISABLED",
                "corroborated",
                f"{ev_name} peer_auth_required=false host={host}",
            ))
        elif ev_name.startswith("BoringSSL.") and (str(d.get("outcome") or "") == "trust_disabled" or d.get("mode") == 0):
            out.append((
                "DYN-IOS-SSL-TRUST-DISABLED",
                "corroborated",
                f"{ev_name} mode={d.get('mode', 0)} module={d.get('module', '')}",
            ))
        elif str(d.get("outcome") or "") == "trust_disabled":
            out.append((
                "DYN-IOS-SSL-TRUST-DISABLED",
                "corroborated",
                f"{ev_name} outcome=trust_disabled host={host}",
            ))
        elif ev_name == "Network.min_tls_version" and d.get("weak_tls"):
            out.append((
                "DYN-IOS-SSL-WEAK-TLS",
                "corroborated",
                f"{ev_name} min_tls={d.get('version_name') or d.get('version')}",
            ))
        elif "unpin" in ev_name:
            out.append((
                "DYN-IOS-SSL-UNPIN",
                "corroborated",
                f"{ev_name} host={host}",
            ))
        elif ev_name in ("URLSession.challenge", "NSURLConnection.challenge") and str(d.get("disposition") or "") in ("cancel", "rejectProtectionSpace"):
            out.append((
                "DYN-IOS-SSL-PINNING-ACTIVE",
                "corroborated",
                f"{ev_name} disposition={d.get('disposition')} host={host}",
            ))
        elif d.get("trusted") is False or str(d.get("outcome") or "") == "rejected":
            out.append((
                "DYN-IOS-SSL-OBS",
                "refuted_by_observation",
                f"{ev_name} rejected untrusted cert host={host}",
            ))
        elif d.get("trusted") is True or str(d.get("outcome") or "") == "accepted":
            out.append((
                "DYN-IOS-SSL-OBS",
                "corroborated",
                f"{ev_name} trusted=True host={host}",
            ))
    elif hook == "ios_auth":
        policy = str(d.get("policy") or "")
        policy_name = _la_policy_label(d)
        if ev_name == "LAContext.evaluatePolicy.reply":
            success = bool(d.get("success"))
            outcome = _la_reply_outcome(d, success)
            out.append((
                "DYN-IOS-AUTH-BIOMETRIC",
                "corroborated",
                f"LAContext.evaluatePolicy(policy={policy_name}) reply outcome={outcome}",
            ))
        else:
            out.append((
                "DYN-IOS-AUTH-BIOMETRIC",
                "corroborated",
                f"LAContext.evaluatePolicy(policy={policy_name or policy})",
            ))
    elif hook == "ios_webview":
        cls_name = str(d.get("cls") or "WKWebView")
        url = str(d.get("url") or "")
        host_class = str(d.get("host_class") or "")
        cleartext = bool(d.get("cleartext")) or url.lower().startswith("http://")
        if cls_name == "UIWebView":
            out.append((
                "DYN-IOS-WEBVIEW",
                "corroborated",
                f"UIWebView.{ev_name} url={url}",
            ))
        elif "addScriptMessageHandler" in ev_name:
            out.append((
                "DYN-IOS-WEBVIEW",
                "corroborated",
                f"WKUserContentController.addScriptMessageHandler({d.get('name', '')})",
            ))
        elif cleartext and host_class != "allowlisted":
            out.append((
                "DYN-IOS-WEBVIEW",
                "corroborated",
                f"{cls_name} cleartext navigation url={url}",
            ))
            out.append((
                "DYN-IOS-NET-CLEARTEXT",
                "corroborated",
                f"{cls_name} cleartext navigation url={url}",
            ))
        elif cleartext:
            out.append((
                "DYN-IOS-WEBVIEW",
                "corroborated",
                f"{cls_name} cleartext navigation to allowlisted host url={url}",
            ))
    elif hook == "ios_privacy":
        ev_low = ev_name.lower()
        if "pasteboard" in ev_low:
            out.append((
                "DYN-IOS-PRIV-CLIPBOARD",
                "corroborated",
                f"{ev_name} len={d.get('len', 0)} sensitive={bool(d.get('sensitive'))}",
            ))
        elif "nslog" in ev_low or "os_log" in ev_low or d.get("contains_sensitive"):
            out.append((
                "DYN-IOS-LOG-SENSITIVE",
                "corroborated",
                f"NSLog len={d.get('len', 0)} contains_sensitive={bool(d.get('contains_sensitive'))}",
            ))
    return out


# Publish this module as the ``ios_*`` half of the cross-platform contract.
# Importing it is what populates the Android dispatcher's provider registry,
# so ``lib.dynamic`` never has to name ``lib.ios`` itself.
DYN_COMMON.register_platform_provider("ios", sys.modules[__name__])
