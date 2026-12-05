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

        if accessible in _WEAK_ACCESSIBLE_MEDIUM:
            sev = "medium"
        elif accessible in _WEAK_ACCESSIBLE_LOW:
            sev = "low"
        else:
            sev = "info"

        if has_acl:
            if flag_names and constraints_unrecognized:
                acl_desc = ",".join(flag_names) + ",+unrecognized"
            elif flag_names:
                acl_desc = ",".join(flag_names)
            elif constraints_unrecognized:
                acl_desc = "unrecognized"
            elif flags_known:
                acl_desc = "none"
            else:
                acl_desc = "uninspected"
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
        if d.get("cleartext") and host_class != "allowlisted":
            return [(
                "high",
                "iOS runtime cleartext HTTP request",
                "confirmed",
                "MASVS-NETWORK-1",
                "DYN-IOS-NET-CLEARTEXT",
                C.redact(url or host),
            )]
        if d.get("cleartext") and host_class == "allowlisted":
            return [(
                "info",
                f"iOS cleartext request to allowlisted loopback host ({host})",
                "confirmed",
                "MASVS-NETWORK-1",
                "DYN-IOS-NET-OBS",
                C.redact(url or host or ev_name),
            )]
        return [(
            "info",
            f"iOS network request ({ev_name or 'NSURLSession'})",
            "confirmed",
            "MASVS-NETWORK-1",
            "DYN-IOS-NET-OBS",
            C.redact(url or host or ev_name),
        )]

    if hook == "ios_ssl":
        if ev_name in {"native_ssl_hooked", "urlsession_delegate_hooked", "native_ssl_hook_unavailable"}:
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
            return [(
                "info",
                "iOS URLSession challenge cancelled untrusted certificate",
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
        return [(
            "medium",
            "LocalAuthentication biometric evaluation observed",
            "likely",
            "MASVS-AUTH-2",
            "DYN-IOS-AUTH-BIOMETRIC",
            C.redact(f"LAContext.evaluatePolicy({policy})"),
        )]

    if hook == "ios_webview":
        cls_name = str(d.get("cls") or "WKWebView")
        if cls_name == "UIWebView":
            return [(
                "medium",
                "Deprecated UIWebView invoked at runtime",
                "confirmed",
                "MASVS-PLATFORM-2",
                "DYN-IOS-WEBVIEW",
                C.redact(f"UIWebView.{ev_name} url={d.get('url', '')}"),
            )]
        if "addScriptMessageHandler" in ev_name:
            return [(
                "medium",
                "WKUserContentController script message handler registered",
                "confirmed",
                "MASVS-PLATFORM-2",
                "DYN-IOS-WEBVIEW",
                C.redact(f"handler={d.get('name', '')}"),
            )]
        return [(
            "info",
            f"WKWebView navigation ({ev_name})",
            "confirmed",
            "MASVS-PLATFORM-2",
            "DYN-IOS-WEBVIEW",
            C.redact(f"url={d.get('url', '')}"),
        )]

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
        if has_acl and ev_name == "SecItemAdd" and has_biometric_acl:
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
        if d.get("cleartext") and host_class != "allowlisted":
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
                f"{ev_name} cancelled untrusted cert host={host}",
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
        out.append((
            "DYN-IOS-AUTH-BIOMETRIC",
            "corroborated",
            f"LAContext.evaluatePolicy({policy})",
        ))
    elif hook == "ios_webview":
        cls_name = str(d.get("cls") or "WKWebView")
        url = str(d.get("url") or "")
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
        elif d.get("cleartext") or url.lower().startswith("http://"):
            out.append((
                "DYN-IOS-WEBVIEW",
                "corroborated",
                f"WKWebView cleartext navigation url={url}",
            ))
            out.append((
                "DYN-IOS-NET-CLEARTEXT",
                "corroborated",
                f"WKWebView cleartext navigation url={url}",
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
