"""iOS Frida runtime hook loader, event classifier, and session runner."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

from .. import common as C
from .. import dynamic as DYN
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


def classify_ios_event(
    hook: str,
    d: dict[str, Any],
) -> tuple[str, str, str, str, str, str] | None:
    """Map an ``ios_*`` Frida event into ``(sev, title, conf, masvs, rule_id, evidence)``."""
    ev_name = str(d.get("event") or "")
    if hook == "ios_keychain":
        accessible = str(d.get("accessible") or "")
        has_acl = bool(d.get("access_control"))
        if has_acl and ev_name == "SecItemAdd":
            return (
                "info",
                "iOS Keychain item protected by SecAccessControl biometric/ACL gate",
                "confirmed",
                "MASVS-AUTH-2",
                "DYN-IOS-AUTH-BIOMETRIC-BOUND",
                C.redact(f"{ev_name} sec_class={d.get('sec_class')} accessible={accessible}"),
            )
        weak_acc = any(tok in accessible for tok in ("Always", "AfterFirstUnlock"))
        sev = "medium" if weak_acc and "Always" in accessible else ("low" if weak_acc else "info")
        conf = "confirmed"
        return (
            sev,
            f"iOS Keychain {ev_name} ({accessible or 'default accessibility'})",
            conf,
            "MASVS-STORAGE-1",
            "DYN-IOS-KEYCHAIN",
            C.redact(f"{ev_name} sec_class={d.get('sec_class')} accessible={accessible}"),
        )

    if hook == "ios_network":
        url = str(d.get("url") or "")
        if d.get("cleartext"):
            return (
                "high",
                "iOS runtime cleartext HTTP request",
                "confirmed",
                "MASVS-NETWORK-1",
                "DYN-IOS-NET-CLEARTEXT",
                C.redact(url or str(d.get("host") or "")),
            )
        return (
            "info",
            f"iOS network request ({ev_name or 'NSURLSession'})",
            "confirmed",
            "MASVS-NETWORK-1",
            "DYN-IOS-NET-OBS",
            C.redact(url or str(d.get("host") or ev_name)),
        )

    if hook == "ios_ssl":
        if "unpin" in ev_name:
            return (
                "high",
                "iOS TLS validation bypassed by unpin mode",
                "confirmed",
                "MASVS-NETWORK-2",
                "DYN-IOS-SSL-UNPIN",
                C.redact(f"{ev_name} host={d.get('host', '')}"),
            )
        if ev_name == "URLSession.challenge" and str(d.get("disposition") or "") == "cancel":
            return (
                "info",
                "iOS URLSession challenge cancelled untrusted certificate",
                "confirmed",
                "MASVS-NETWORK-2",
                "DYN-IOS-SSL-PINNING-ACTIVE",
                C.redact(f"host={d.get('host', '')}"),
            )
        return (
            "info",
            f"iOS TLS trust decision ({d.get('outcome') or ev_name})",
            "confirmed",
            "MASVS-NETWORK-2",
            "DYN-IOS-SSL-OBS",
            C.redact(f"{ev_name} trusted={d.get('trusted')} host={d.get('host', '')}"),
        )

    if hook == "ios_auth":
        policy = str(d.get("policy") or "")
        return (
            "medium",
            "LocalAuthentication biometric evaluation observed",
            "likely",
            "MASVS-AUTH-2",
            "DYN-IOS-AUTH-BIOMETRIC",
            C.redact(f"LAContext.evaluatePolicy({policy})"),
        )

    if hook == "ios_webview":
        cls_name = str(d.get("cls") or "WKWebView")
        if cls_name == "UIWebView":
            return (
                "medium",
                "Deprecated UIWebView invoked at runtime",
                "confirmed",
                "MASVS-PLATFORM-2",
                "DYN-IOS-WEBVIEW",
                C.redact(f"UIWebView.{ev_name} url={d.get('url', '')}"),
            )
        if "addScriptMessageHandler" in ev_name:
            return (
                "medium",
                "WKUserContentController script message handler registered",
                "confirmed",
                "MASVS-PLATFORM-2",
                "DYN-IOS-WEBVIEW",
                C.redact(f"handler={d.get('name', '')}"),
            )
        return (
            "info",
            f"WKWebView navigation ({ev_name})",
            "confirmed",
            "MASVS-PLATFORM-2",
            "DYN-IOS-WEBVIEW",
            C.redact(f"url={d.get('url', '')}"),
        )

    if hook == "ios_privacy":
        if "pasteboard" in ev_name.lower():
            return (
                "medium",
                f"UIPasteboard accessed at runtime ({ev_name})",
                "likely",
                "MASVS-PRIVACY-1",
                "DYN-IOS-PRIV-CLIPBOARD",
                C.redact(f"{ev_name} len={d.get('len', 0)} sensitive={bool(d.get('sensitive'))}"),
            )
        return (
            "medium",
            "Sensitive data matched in NSLog runtime call",
            "likely",
            "MASVS-PRIVACY-1",
            "DYN-IOS-LOG-SENSITIVE",
            C.redact(f"NSLog len={d.get('len', 0)} contains_sensitive={bool(d.get('contains_sensitive'))}"),
        )

    return None


def run_ios_dynamic(
    ipas: list[Path],
    pkg: str | None = None,
    duration: int | None = None,
    opts: dict[str, Any] | None = None,
    cfg: C.Config | dict | None = None,
) -> int:
    """Attach Frida iOS hooks to USB iOS device / Gadget and persist findings."""
    import frida  # type: ignore

    c = C.as_config(cfg)
    if not ipas and not pkg:
        C.warn("no IPAs or --pkg provided for iOS dynamic run")
        return 1

    try:
        dev = frida.get_usb_device(timeout=10)
    except Exception as exc:
        raise C.StageUnavailable(f"no USB iOS device / Frida Gadget available: {exc}") from exc

    targets_list: list[tuple[Path | None, str]] = []
    if ipas:
        for ipa_p in ipas:
            wd = C.workdir_for(ipa_p, cfg=c)
            inv = C.read_json(wd / "inventory.json") or {}
            bid = pkg or inv.get("bundle_id") or inv.get("package")
            if not bid and ipa_p.exists():
                try:
                    bid = str(IPA.inspect_ipa(ipa_p)["info_plist"].get("CFBundleIdentifier") or "")
                except Exception:
                    bid = ""
            bid = bid or C.slugify(ipa_p.stem)
            targets_list.append((ipa_p, bid))
    else:
        if not pkg:
            C.warn("no IPAs or --pkg provided for iOS dynamic run")
            return 1
        targets_list.append((None, pkg))

    js, hooks = load_ios_scripts(opts=opts)
    C.log(f"loaded iOS hooks: {', '.join(hooks)}")

    failed = False
    for ipa_p, bundle_id in targets_list:
        slug = C.slugify(bundle_id)
        base = C.workdir_for(ipa_p, cfg=c) if ipa_p is not None else (C.work_dir(cfg=c) / slug)
        outdir = base / "dynamic"
        outdir.mkdir(parents=True, exist_ok=True)
        events: list[dict[str, Any]] = []
        try:
            pid = dev.spawn([bundle_id])
            session = dev.attach(pid)
            script = session.create_script(js)
            script.on("message", DYN._events_to(events))
            script.load()
            dev.resume(pid)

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
            summary = DYN._persist(outdir, events, cfg=c)
            if summary.get("partial"):
                failed = True
            C.ok(f"{bundle_id} (iOS): {len(summary['findings'])} dynamic finding(s)")
        except Exception as exc:
            C.err(f"{bundle_id} (iOS): instrumentation failed: {exc}")
            DYN._persist(outdir, events, cfg=c)
            failed = True
    return 1 if failed else 0
