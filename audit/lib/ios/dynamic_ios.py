"""iOS Frida runtime hook loader, event classifier, and session runner."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

from .. import common as C
from ..dynamic import common as DYN_COMMON
from . import ipa as IPA

IOS_HOOK_DIR = Path(__file__).resolve().parents[2] / "frida" / "ios"

IOS_DEFAULT_HOOKS: list[str] = [
    "01_keychain",
    "02_network_ios",
    "03_ssl_ios",
    "04_auth_ios",
    "05_webview_ios",
    "06_privacy_ios",
]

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


def _find_objc_bridge() -> Path | None:
    try:
        import frida_tools  # type: ignore
        p = Path(frida_tools.__file__).resolve().parent / "bridges" / "objc.js"
        if p.is_file():
            return p
    except Exception:
        pass
    return None


def load_ios_scripts(
    hooks: list[str] | None = None,
    opts: dict[str, Any] | None = None,
    *,
    include_objc_bridge: bool = True,
) -> tuple[str, list[str]]:
    """Assemble the iOS Frida JS payload in bootstrap order."""
    hooks = IOS_DEFAULT_HOOKS if hooks is None else hooks
    parts: list[str] = []
    loaded: list[str] = []

    util = IOS_HOOK_DIR / "_util_ios.js"
    if util.exists():
        parts.append(util.read_text(encoding="utf-8"))

    parts.append(
        "globalThis.__SEC = "
        + json.dumps(opts or {})
        + ";\nfunction __opts() { return (typeof globalThis.__SEC === 'object' && globalThis.__SEC) || {}; }"
    )

    if include_objc_bridge:
        objc_bridge = _find_objc_bridge()
        if objc_bridge is not None:
            try:
                parts.append(
                    "// --- frida-objc-bridge ---\n"
                    + objc_bridge.read_text(encoding="utf-8")
                )
                loaded.append("objc-bridge")
            except OSError as exc:
                C.warn(f"could not read ObjC bridge ({objc_bridge}): {exc}")

    for h in hooks:
        hp = IOS_HOOK_DIR / f"{h}.js"
        if hp.exists():
            parts.append(f"// --- {h} ---\n" + hp.read_text(encoding="utf-8"))
            loaded.append(h)

    parts.append(
        "// --- bootstrap (must run last) ---\n"
        "try { __boot(); } catch (e) { send({hook:'_util', data:{event:'boot_error', msg:String(e)}}); }"
    )
    return "\n\n".join(parts), loaded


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


def _acquire_ios_device(frida_mod, *, attach: bool = False):
    """Acquire a USB iOS device, or fall back to an enumerated local/remote Frida target."""
    try:
        return frida_mod.get_usb_device(timeout=10)
    except Exception as usb_exc:
        try:
            mgr = frida_mod.get_device_manager()
            devs = mgr.enumerate_devices() if mgr is not None else None
        except Exception:
            devs = None
        if isinstance(devs, (list, tuple)):
            for want_type in (("usb", "remote", "local") if attach else ("usb", "remote")):
                for d in devs:
                    if str(getattr(d, "type", "")).lower() == want_type:
                        return d
            if not attach:
                for d in devs:
                    if str(getattr(d, "type", "")).lower() == "local":
                        try:
                            procs = d.enumerate_processes()
                            if isinstance(procs, (list, tuple)) and any(
                                str(getattr(p, "name", "") or "").lower() == "gadget"
                                for p in procs
                            ):
                                return d
                        except Exception:
                            pass
        raise C.StageUnavailable(f"no USB iOS device / Frida Gadget available: {usb_exc}") from usb_exc


def _resolve_attach_pid(
    dev,
    *,
    bundle_id: str,
    app_name: str = "",
    executable: str = "",
) -> int | None:
    """Resolve an already-running process PID by bundle ID, app/binary name, or Frida ``Gadget``."""
    try:
        procs = dev.enumerate_processes()
    except Exception:
        return None
    if not isinstance(procs, (list, tuple)):
        return None

    # 1. Exact bundle identifier match via process parameters when Frida exposes it
    for proc in procs:
        params = getattr(proc, "parameters", None)
        ident = (
            params.get("identifier")
            if isinstance(params, dict)
            else getattr(proc, "identifier", None)
        )
        if ident and str(ident).strip() == bundle_id:
            return int(proc.pid)

    candidates = [
        c.strip()
        for c in (
            executable,
            app_name,
            bundle_id,
            bundle_id.rsplit(".", 1)[-1] if "." in bundle_id else "",
        )
        if c and c.strip()
    ]
    # 2. Exact process name match
    for cand in candidates:
        for proc in procs:
            if str(getattr(proc, "name", "") or "").strip() == cand:
                return int(proc.pid)
    # 3. Case-insensitive process name match
    lower_cands = [c.lower() for c in candidates]
    for cand_l in lower_cands:
        for proc in procs:
            if str(getattr(proc, "name", "") or "").strip().lower() == cand_l:
                return int(proc.pid)
    # 4. Non-jailbroken Frida-Gadget embedded builds expose process name "Gadget"
    for proc in procs:
        if str(getattr(proc, "name", "") or "").strip().lower() == "gadget":
            return int(proc.pid)
    return None


def run_ios_dynamic(
    ipas: list[Path],
    pkg: str | None = None,
    duration: int | None = None,
    opts: dict[str, Any] | None = None,
    cfg: C.Config | dict | None = None,
    *,
    attach: bool = False,
) -> int:
    """Attach Frida iOS hooks to USB/Simulator iOS device or Frida-Gadget and persist findings."""
    import frida  # type: ignore

    c = C.as_config(cfg)
    if not ipas and not pkg:
        C.warn("no IPAs or --pkg provided for iOS dynamic run")
        return 1

    use_attach = bool(attach or (opts or {}).get("attach"))
    dev = _acquire_ios_device(frida, attach=use_attach)

    targets_list: list[tuple[Path | None, str, str, str]] = []
    if ipas:
        for ipa_p in ipas:
            wd = C.workdir_for(ipa_p, cfg=c)
            inv = C.read_json(wd / "inventory.json") or {}
            bid = pkg or inv.get("bundle_id") or inv.get("package")
            app_name = str(inv.get("app_name") or "")
            executable = str(inv.get("executable") or "")
            if (not bid or not executable) and ipa_p.exists():
                try:
                    plist = IPA.inspect_ipa(ipa_p)["info_plist"]
                    bid = bid or str(plist.get("CFBundleIdentifier") or "")
                    app_name = app_name or str(plist.get("CFBundleDisplayName") or plist.get("CFBundleName") or "")
                    executable = executable or str(plist.get("CFBundleExecutable") or "")
                except Exception:
                    bid = bid or ""
            bid = bid or C.slugify(ipa_p.stem)
            targets_list.append((ipa_p, bid, app_name, executable))
    else:
        if not pkg:
            C.warn("no IPAs or --pkg provided for iOS dynamic run")
            return 1
        targets_list.append((None, pkg, "", ""))

    script_opts = {k: v for k, v in (opts or {}).items() if k != "attach"} or None
    js, hooks = load_ios_scripts(opts=script_opts)
    C.log(f"loaded iOS hooks: {', '.join(hooks)}")

    failed = False
    for ipa_p, bundle_id, app_name, executable in targets_list:
        slug = C.slugify(bundle_id)
        base = C.workdir_for(ipa_p, cfg=c) if ipa_p is not None else (C.work_dir(cfg=c) / slug)
        outdir = base / "dynamic"
        outdir.mkdir(parents=True, exist_ok=True)
        events: list[dict[str, Any]] = []
        try:
            spawned_pid: int | None = None
            resumed = False
            session = None
            if use_attach:
                pid = _resolve_attach_pid(
                    dev, bundle_id=bundle_id, app_name=app_name, executable=executable,
                )
                if pid is None:
                    raise RuntimeError(
                        f"attach failed: no running process matching {bundle_id!r} or 'Gadget'"
                    )
                C.log(f"{bundle_id} (iOS): attaching to running PID {pid}")
                session = dev.attach(pid)
            else:
                try:
                    pid = dev.spawn([bundle_id])
                    spawned_pid = pid
                except Exception as spawn_exc:
                    pid = _resolve_attach_pid(
                        dev, bundle_id=bundle_id, app_name=app_name, executable=executable,
                    )
                    if pid is None:
                        raise
                    C.info(
                        f"{bundle_id} (iOS): spawn failed ({C.redact(str(spawn_exc))}); "
                        f"attached to running PID {pid}"
                    )
                    session = dev.attach(pid)
                else:
                    try:
                        session = dev.attach(pid)
                    except Exception as attach_exc:
                        # Resume freshly spawned suspended PID before attempting attach fallback.
                        try:
                            dev.resume(spawned_pid)
                            resumed = True
                        except Exception:
                            pass
                        pid = _resolve_attach_pid(
                            dev, bundle_id=bundle_id, app_name=app_name, executable=executable,
                        )
                        if pid is None:
                            raise
                        C.info(
                            f"{bundle_id} (iOS): attach after spawn failed ({C.redact(str(attach_exc))}); "
                            f"attached to running PID {pid}"
                        )
                        session = dev.attach(pid)

            try:
                script = session.create_script(js)
                script.on("message", DYN_COMMON._events_to(events))
                script.load()
            except Exception:
                if spawned_pid is not None and not resumed:
                    try:
                        dev.resume(spawned_pid)
                        resumed = True
                    except Exception:
                        pass
                try:
                    session.detach()
                except Exception:
                    pass
                raise
            if spawned_pid is not None and not resumed:
                dev.resume(spawned_pid)
                resumed = True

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
                C.warn("interrupted, detaching")
            try:
                session.detach()
            except Exception:
                pass
            summary = DYN_COMMON._persist(outdir, events, cfg=c)
            if summary.get("partial"):
                failed = True
            C.ok(f"{bundle_id} (iOS): {len(summary['findings'])} dynamic finding(s)")
        except Exception as exc:
            C.err(f"{bundle_id} (iOS): instrumentation failed: {exc}")
            DYN_COMMON._persist(outdir, events, cfg=c)
            failed = True
    return 1 if failed else 0
