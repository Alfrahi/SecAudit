"""Static analysis: apktool decode, jadx decompile, rule scanning."""
from __future__ import annotations

import contextvars
import copy
import datetime
import hashlib
import json
import os
import re
import shutil
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from . import common as C
from . import native as NAT
from . import rules_code as RC
from . import rules_manifest as RM
from . import schema as SC
from . import secrets

NS = "{http://schemas.android.com/apk/res/android}"
_ACTIVE_COVERAGE: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    "_ACTIVE_COVERAGE", default=None
)
_ACTIVE_CFG: contextvars.ContextVar[C.Config | None] = contextvars.ContextVar(
    "_ACTIVE_CFG", default=None
)
_EXTERNAL_STAGE_RECORDER: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "_EXTERNAL_STAGE_RECORDER", default=False
)


def _cov_sink(explicit: dict | None) -> dict | None:
    return explicit if explicit is not None else _ACTIVE_COVERAGE.get()


def _effective_cfg(explicit: C.Config | dict | None = None) -> C.Config:
    if explicit is not None:
        return C.as_config(explicit)
    active = _ACTIVE_CFG.get()
    return active if active is not None else C.as_config(None)


def _java_env(cfg: C.Config | dict | None = None) -> dict:
    return C.java_env(cfg=cfg)


def decode(apk: Path, outdir: Path, *, coverage: dict | None = None,
           cfg: C.Config | dict | None = None) -> Path | None:
    active_cfg = _effective_cfg(cfg)
    jar = C.tool("apktool", cfg=active_cfg)
    if not Path(jar).exists():
        raise C.StageUnavailable(f"apktool not found at {jar}")
    java = C.java_bin(cfg=active_cfg)
    cmd = [java, "-jar", str(jar), "d", "-f", "-o", str(outdir), str(apk)]
    C.log(f"apktool decode -> {outdir}")
    static_budget = C.stage_budget("static", cfg=active_cfg, default=1800.0) or 1800.0
    decode_timeout = (
        600
        if abs(static_budget - 1800.0) < 1e-6
        else max(1, int(round(static_budget / 3.0)))
    )
    p = C.run(cmd, timeout=decode_timeout, env=_java_env(active_cfg), progress_label="apktool decode")
    cov = _cov_sink(coverage)
    if p.returncode != 0:
        C.warn(f"apktool failed: {(p.stderr or p.stdout or '')[-400:]}")
        if cov is not None:
            cov["decode"] = "failed"
            cov.setdefault("notes", []).append("apktool decode failed; manifest/resource coverage may be incomplete")
        return None
    if cov is not None:
        cov["decode"] = "ok"
    return outdir


def _has_jadx_errors(sources: list[Path], output_text: str) -> int:
    """Count source files carrying JADX decompilation error markers."""
    err_files = 0
    for src_file in sources:
        try:
            if "JADX ERROR:" in src_file.read_text(encoding="utf-8", errors="replace"):
                err_files += 1
        except OSError:
            continue
    if err_files == 0 and ("finished with errors" in output_text or "ERROR -" in output_text):
        return 1
    return err_files


def decompile(apk: Path, outdir: Path, *, coverage: dict | None = None,
              cfg: C.Config | dict | None = None) -> Path | None:
    active_cfg = _effective_cfg(cfg)
    jadx = C.tool("jadx", cfg=active_cfg)
    if not Path(jadx).exists():
        raise C.StageUnavailable(f"jadx not found at {jadx}")
    cmd = [str(Path(jadx).resolve()), "--no-debug-info", "--deobf", "-q",
           "-d", str(outdir), str(apk)]
    C.log(f"jadx decompile -> {outdir}")
    static_budget = C.stage_budget("static", cfg=active_cfg, default=1800.0) or 1800.0
    decompile_timeout = (
        1200
        if abs(static_budget - 1800.0) < 1e-6
        else max(1, int(round(static_budget * 2.0 / 3.0)))
    )
    p = C.run(cmd, timeout=decompile_timeout, env=_java_env(active_cfg), progress_label="jadx decompile")
    # jadx returns a non-zero status even on success (warnings, dex quirks),
    # so judge by the artefact, not the exit code.
    sources = [p for p in outdir.rglob("*.java") if not (p.name == "R.java" or p.name.startswith("R$") or p.name == "BuildConfig.java")]
    cov = _cov_sink(coverage)
    if not outdir.exists() or not sources:
        C.warn(f"jadx produced no sources (exit {p.returncode}): "
               f"{(p.stderr or p.stdout or '')[-300:]}")
        if cov is not None:
            cov["decompile"] = "failed"
        return None
    if cov is not None:
        combined_out = f"{p.stdout or ''}\n{p.stderr or ''}"
        err_files = _has_jadx_errors(sources, combined_out)
        if err_files > 0:
            cov["decompile"] = "partial"
            cov["decompile_error_files"] = err_files
            cov.setdefault("notes", []).append(
                f"jadx partial decompilation: {err_files} source file(s) had decompilation errors"
            )
        else:
            cov["decompile"] = "ok"
    return outdir


# --------------------------------------------------------------------------
# Manifest parsing
# --------------------------------------------------------------------------

def _attr(el, name):
    return el.get(NS + name)


def parse_manifest(manifest: Path) -> dict:
    data: dict = {
        "components": [],
        "permissions_declared": [],
        "uses_permissions": [],
        "deeplinks": [],
        "custom_perms": [],
        "flags": {},
        "unparsed": False,
    }
    try:
        root = ET.parse(manifest).getroot()
    except Exception as exc:
        data["unparsed"] = True
        data["error"] = str(exc)
        return data

    data["shared_user_id"] = _attr(root, "sharedUserId")

    app = root.find("application")
    if app is not None:
        for flag in ("debuggable", "allowBackup", "usesCleartextTraffic",
                     "networkSecurityConfig", "requestLegacyExternalStorage",
                     "fullBackupContent", "dataExtractionRules"):
            v = _attr(app, flag)
            if v is not None:
                data["flags"][flag] = v

    sdkel = root.find("uses-sdk")
    if sdkel is not None:
        data["sdk"] = {k: sdkel.get(NS + k) for k in ("minSdkVersion", "targetSdkVersion")}
    else:
        # Decoded manifests may omit uses-sdk; inventory badging fills this in.
        data["sdk"] = {"minSdkVersion": None, "targetSdkVersion": None}

    # Permission declarations are direct children of <manifest>.  Keep the
    # protection level because MANIFEST-CUSTOM-PERM needs it to decide whether
    # the permission is actually app-private (signature) or public (normal).
    for el in root.findall("permission"):
        name = _attr(el, "name")
        if not name:
            continue
        data["permissions_declared"].append({
            "name": name,
            "protectionLevel": _attr(el, "protectionLevel") or "",
            "label": _attr(el, "label") or "",
            "description": _attr(el, "description") or "",
        })
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for el in root.findall(tag):
            name = _attr(el, "name")
            if name and name not in data["uses_permissions"]:
                data["uses_permissions"].append(name)

    # components live under <application>, never directly under <manifest>
    app = root.find("application")
    comp_tags = ("activity", "activity-alias", "service", "receiver", "provider")
    # NB: ElementPath has no "|" union operator, so filter explicitly.
    comps = [el for el in (app if app is not None else root) if el.tag in comp_tags]
    for el in comps:
        exported_attr = _attr(el, "exported")
        filters = el.findall("intent-filter")
        exported = exported_attr == "true"
        if exported_attr is None and filters:
            # Manifest-declared default: before targetSdk 31 a filtered
            # component without android:exported really is reachable by other
            # apps; on 31+ the platform refuses the implicit default, which
            # MANIFEST-EXPLICIT-EXPORT reports.  `exported` here models the
            # declaration, not the platform-effective value.
            exported = True
        intent_filters = []
        for f in filters:
            actions = [_attr(a, "name") for a in f.findall("action") if _attr(a, "name")]
            categories = [_attr(cat, "name") for cat in f.findall("category") if _attr(cat, "name")]
            data_els = f.findall("data")
            schemes = [(_attr(d, "scheme"), _attr(d, "host")) for d in data_els]
            intent_filters.append({
                "actions": actions,
                "categories": categories,
                "schemes": schemes,
                "has_data": bool(data_els),
                "auto_verify": _attr(f, "autoVerify") == "true",
            })
        entry = {
            "tag": el.tag,
            "name": _attr(el, "name"),
            "exported": exported,
            "exported_attr": exported_attr,
            "has_filters": bool(filters),
            "intent_filters": intent_filters,
            "permission": _attr(el, "permission"),
            "grantUriPermissions": _attr(el, "grantUriPermissions"),
            "launchMode": _attr(el, "launchMode"),
            "taskAffinity": _attr(el, "taskAffinity"),
            "allowTaskReparenting": _attr(el, "allowTaskReparenting"),
            "foregroundServiceType": _attr(el, "foregroundServiceType"),
            "authorities": _attr(el, "authorities"),
            "schemes": [(_attr(d, "scheme"), _attr(d, "host")) for f in filters
                        for d in f.findall("data")],
        }
        if el.tag == "provider":
            # FileProvider declares its <paths> resource through meta-data, so
            # the manifest must expose it for the paths rule to cross-reference
            # which provider grants access to which directory tree.
            entry["metadata"] = [{"name": _attr(m, "name"), "value": _attr(m, "value")}
                                 for m in el.findall("meta-data")]
        data["components"].append(entry)
        if exported:
            data["deeplinks"].extend(
                {"component": entry["name"], "type": el.tag, "scheme": s, "host": h}
                for (s, h) in entry["schemes"] if s
            )
    data["custom_perms"] = data["permissions_declared"]
    data["package_attr"] = root.get("package") or _attr(root, "package")
    return data


def _netcfg_attr(el, name):
    """Resource XML uses un-namespaced attributes (unlike AndroidManifest)."""
    value = el.get(name)
    return value if value is not None else el.get(NS + name)


def _netcfg_findings(resroot: Path) -> list[dict]:
    out = []
    files = []
    if resroot.exists():
        for p in sorted(resroot.rglob("*.xml")):
            if "network_security_config" in p.name:
                files.append(p)
            elif p.parent.name == "xml":
                try:
                    r = ET.parse(p).getroot()
                    if r.tag == "network-security-config":
                        files.append(p)
                except Exception:
                    pass
    files = sorted(set(files))
    for f in files:
        try:
            root = ET.parse(f).getroot()
        except Exception:
            continue
        base = root.find("base-config")
        if base is not None and _netcfg_attr(base, "cleartextTrafficPermitted") == "true":
            out.append({"file": str(f), "issue": "base-config cleartextTrafficPermitted=true"})
        for dc in root.findall("domain-config"):
            for pinset in dc.findall("pin-set"):
                hosts = [d.text for d in dc.findall("domain") if d.text]
                expiration = _netcfg_attr(pinset, "expiration")
                pins = [(_netcfg_attr(p, "digest") or "", _netcfg_attr(p, "expiration"))
                        for p in pinset.findall("pin")]
                if pins or pinset.findall("pin"):
                    out.append({"file": str(f), "issue": "pin-set present",
                                "host": ",".join(hosts), "tag": "pinning",
                                "pins": len(pins)})
                    weaknesses = []
                    pin_digests = [d.upper() for (d, _) in pins if d]
                    if any(d in ("SHA-1", "SHA1") for d in pin_digests):
                        weaknesses.append("uses weak SHA-1 digest")
                    if len(pins) < 2:
                        weaknesses.append("missing backup pin (fewer than 2 pins)")
                    if not expiration:
                        weaknesses.append("pin-set lacks expiration date")
                    else:
                        exp_str = expiration.strip()
                        try:
                            exp_date = datetime.date.fromisoformat(exp_str)
                            today_utc = datetime.datetime.now(datetime.timezone.utc).date()
                            if exp_date < today_utc:
                                weaknesses.append(f"pin-set expired ({exp_str})")
                        except ValueError:
                            weaknesses.append(f"pin-set has invalid expiration date ({exp_str})")
                    if weaknesses:
                        has_weak_digest = any(d in ("SHA-1", "SHA1") for d in pin_digests)
                        has_expired = any("expired" in w or "invalid expiration" in w for w in weaknesses)
                        sev = "medium" if (has_weak_digest or has_expired) else "low"
                        out.append({
                            "file": str(f),
                            "issue": f"pin-set weakness ({'; '.join(weaknesses)})",
                            "host": ",".join(hosts),
                            "tag": "pin_strength",
                            "severity": sev,
                            "weaknesses": weaknesses,
                        })
            if _netcfg_attr(dc, "cleartextTrafficPermitted") == "true":
                out.append({"file": str(f), "issue": "domain-config cleartextTrafficPermitted=true",
                            "host": ",".join(d.text for d in dc.findall("domain") if d.text)})
        if root.findall("debug-overrides"):
            # Only honoured by the platform when the app is debuggable, so the
            # tag lets manifest_findings downgrade this on release builds.
            out.append({"file": str(f), "issue": "debug-overrides present",
                        "tag": "debug_overrides"})
        # <trust-anchors> is normally nested under <base-config> or a
        # <domain-config>, so a direct findall() misses it entirely.
        debug_nodes = {id(el) for do in root.findall("debug-overrides") for el in do.iter()}
        for tc in root.iter("trust-anchors"):
            for c in tc.findall("certificates"):
                sources = (_netcfg_attr(c, "src") or "").split("|")
                if "user" in sources:
                    # Only trust anchors declared under <debug-overrides> are
                    # debug-gated; a user anchor in base-config/domain-config
                    # re-enables user-CA trust on release builds too.
                    tagged = id(tc) in debug_nodes
                    out.append({"file": str(f), "issue": "trusts user-installed CAs",
                                "tag": "debug_overrides" if tagged else "user_trust_anchors"})
    return out


def is_release_build(mf: dict, inv: dict | None = None) -> bool:
    """True when the manifest is not debuggable and the APK is signed with a
    modern (v2+) scheme.

    Unknown signing state counts as *not* release so that netsec alerting
    stays conservative for direct callers that pass no inventory.
    """
    flags = (mf or {}).get("flags", {}) if isinstance(mf, dict) else {}
    if flags.get("debuggable") == "true":
        return False
    cert = (inv or {}).get("cert") or {}
    if cert.get("v1_only"):
        return False
    # Scheme names are matched as whole tokens ("v2", "v2+ (APK Sig Block)"),
    # never as substrings, so a future "v2-legacy" style name cannot pass.
    # Values that do not start with a word character (or are blank) contribute
    # no token instead of raising.
    tokens = []
    for s in cert.get("schemes") or []:
        m = re.match(r"[A-Za-z0-9]+", str(s).strip())
        if m:
            tokens.append(m.group(0).lower())
    return any(t in ("v2", "v3", "v4") for t in tokens)


_LAUNCHER_ACTIONS = frozenset({"android.intent.action.MAIN"})
_LAUNCHER_CATEGORIES = frozenset({
    "android.intent.category.LAUNCHER",
    "android.intent.category.LEANBACK_LAUNCHER",
    "android.intent.category.CAR_LAUNCHER",
    "android.intent.category.DEFAULT",
    "android.intent.category.INFO",
    "android.intent.category.MONKEY",
    "android.intent.category.MULTIWINDOW_LAUNCHER",
    "android.intent.category.LOCAL_INTERCEPTOR",
})
_LAUNCHER_TARGET_CATEGORIES = frozenset({
    "android.intent.category.LAUNCHER",
    "android.intent.category.LEANBACK_LAUNCHER",
    "android.intent.category.CAR_LAUNCHER",
})


def is_launcher_filter(filt: dict) -> bool:
    """Identify intent filters serving strictly as application entry points."""
    actions = set(filt.get("actions", []))
    if actions != _LAUNCHER_ACTIONS:
        return False
    categories = set(filt.get("categories", []))
    if not (categories & _LAUNCHER_TARGET_CATEGORIES):
        return False
    if not categories.issubset(_LAUNCHER_CATEGORIES):
        return False
    if filt.get("has_data"):
        return False
    schemes = filt.get("schemes", [])
    if any(s for s, _ in schemes):
        return False
    return True


def is_launcher_exempt(comp: dict) -> bool:
    """Check if component is an activity or alias legitimately exported for app entry."""
    if comp.get("tag") not in ("activity", "activity-alias"):
        return False
    return any(is_launcher_filter(f) for f in comp.get("intent_filters", []))


def manifest_findings(mf: dict, netcfg: list[dict], java_src: Path | None,
                      inv: dict | None = None) -> list[RM.Finding]:
    F: list[RM.Finding] = []
    flags = mf.get("flags", {})
    sdk = mf.get("sdk", {})
    try:
        target = int(sdk.get("targetSdkVersion") or 0)
    except ValueError:
        target = 0

    def _implicit_export(c: dict) -> bool:
        # On targetSdk 31+ a component with an intent-filter but no explicit
        # android:exported is reported once, by MANIFEST-EXPLICIT-EXPORT, not
        # a second time in the exported-components inventory.
        return target >= 31 and bool(c.get("has_filters")) and c.get("exported_attr") is None

    if flags.get("debuggable") == "true":
        F.append(_mk("MANIFEST-DEBUGGABLE", "confirmed", 'android:debuggable="true"'))
    if flags.get("allowBackup") == "true":
        F.append(_mk("MANIFEST-ALLOWBACKUP", "confirmed", 'android:allowBackup="true"'))
    if mf.get("shared_user_id"):
        F.append(_mk(
            "MANIFEST-SHARED-USER-ID",
            "confirmed",
            f'android:sharedUserId="{mf["shared_user_id"]}" declared on <manifest>',
            location="AndroidManifest.xml",
            extra={"shared_user_id": mf["shared_user_id"]},
        ))
    if flags.get("usesCleartextTraffic") == "true":
        F.append(_mk("MANIFEST-CLEARTEXT", "confirmed", 'android:usesCleartextTraffic="true"'))
    if flags.get("requestLegacyExternalStorage") == "true":
        if target and target >= 30:
            F.append(_mk(
                "MANIFEST-LEGACY-STORAGE",
                "confirmed",
                f'android:requestLegacyExternalStorage="true" is ignored on targetSdkVersion={target} (Scoped Storage enforced)',
                severity="low",
                impact="On Android 11+ (API 30+), Scoped Storage is enforced and requestLegacyExternalStorage is ignored by the OS.",
            ))
        else:
            F.append(_mk(
                "MANIFEST-LEGACY-STORAGE",
                "confirmed",
                f'android:requestLegacyExternalStorage="true" (targetSdkVersion={target or "legacy"})',
                severity="medium",
            ))

    pkg_manifest = str(mf.get("package_attr") or "").strip()
    exported = [c for c in mf.get("components", []) if c.get("exported")]
    unguarded = [
        c for c in exported
        if not c.get("permission") and not is_launcher_exempt(c)
    ]
    for c in unguarded:
        comp_cls = SC.normalize_class_name(str(c.get("name") or ""), package=pkg_manifest)
        comp_extra = {}
        if comp_cls:
            comp_extra = {
                "cls": comp_cls,
                "smali_class": SC.to_smali_class(comp_cls),
                "component": str(c.get("name") or ""),
            }
        F.append(_mk(
            "MANIFEST-EXPORTED-NO-PERM",
            "confirmed",
            f'{c.get("tag", "component")} {c.get("name", "unknown")} is exported and declares no android:permission',
            severity="high" if c.get("tag") in ("provider", "service") else "medium",
            location="AndroidManifest.xml",
            **({"extra": comp_extra} if comp_extra else {}),
        ))
    inv_exported = [c for c in exported if not _implicit_export(c)]
    if inv_exported:
        launcher_exempt = [
            c.get("name") for c in inv_exported
            if is_launcher_exempt(c) and c.get("name")
        ]

        def _comp_status(c: dict) -> str:
            if c.get("permission"):
                return "(guarded)"
            if is_launcher_exempt(c):
                return "(launcher-exempt)"
            return ""

        F.append(_mk(
            "MANIFEST-EXPORTED-COMPONENTS",
            "confirmed",
            "; ".join(f'{c.get("tag")}:{c.get("name")}{_comp_status(c)}'
                      for c in inv_exported),
            location="AndroidManifest.xml",
            extra={
                "components": inv_exported,
                "launcher_exempt": launcher_exempt,
            },
        ))

    deepl = [d for d in mf.get("deeplinks", [])]
    if deepl:
        F.append(_mk(
            "MANIFEST-DEEPLINK",
            "confirmed",
            "; ".join(f'{d["component"]} <- {d["scheme"]}://{d["host"] or "*"}' for d in deepl),
            location="AndroidManifest.xml",
            extra={"deeplinks": deepl},
        ))

    unverified_applinks = []
    for comp in mf.get("components", []):
        for f in comp.get("intent_filters", []):
            schemes = [s for (s, _) in f.get("schemes", []) if s in ("http", "https")]
            if schemes and not f.get("auto_verify"):
                hosts = [h for (_, h) in f.get("schemes", []) if h]
                unverified_applinks.append({
                    "component": comp.get("name", "unknown"),
                    "actions": f.get("actions", []),
                    "schemes": schemes,
                    "hosts": hosts,
                })
    if unverified_applinks:
        evidence = "; ".join(
            f"{a['component']} handles {','.join(a['schemes'])}://{','.join(a['hosts']) or '*'} without autoVerify"
            for a in unverified_applinks
        )
        F.append(_mk(
            "MANIFEST-AUTOVERIFY",
            "likely",
            evidence,
            location="AndroidManifest.xml",
            extra={"unverified_applinks": unverified_applinks},
        ))

    # Task hijacking needs a correlation of signals, not any single attribute:
    # an explicit allowTaskReparenting="true" (which lets an activity move
    # into a task launched by another app), or a custom taskAffinity combined
    # with a single-task launch mode.  Activities that simply omit the
    # attributes (the platform default) are not a defect.
    pkg_affinity = mf.get("package_attr")
    hijack = [
        c for c in mf.get("components", [])
        if c.get("tag", "").startswith("activity")
        and (c.get("allowTaskReparenting") == "true"
             or (c.get("taskAffinity") not in (None, "", pkg_affinity)
                 and c.get("launchMode") in ("singleTask", "singleInstance")))
    ]
    if hijack:
        F.append(_mk(
            "MANIFEST-TASKAFFINITY",
            "potential",
            "Activities with explicit allowTaskReparenting, or a custom taskAffinity combined with a single-task launch mode, are task-hijacking targets: "
            + "; ".join(
                f'{c.get("name")}(mode={c.get("launchMode")},affinity={c.get("taskAffinity")},'
                f'reparenting={c.get("allowTaskReparenting")})'
                for c in hijack),
            location="AndroidManifest.xml",
        ))

    weak = [p for p in mf["custom_perms"]
            if p and not (p.get("protectionLevel") or "").startswith("signature")]
    if weak:
        F.append(_mk(
            "MANIFEST-CUSTOM-PERM",
            "confirmed",
            "; ".join(f'{p["name"]} protectionLevel={p["protectionLevel"] or "default(normal)"}'
                      for p in weak),
            location="AndroidManifest.xml",
        ))

    bad = [n for n in netcfg if n["issue"] != "pin-set present" and n.get("tag") != "pin_strength"]
    pins = [n for n in netcfg if n["issue"] == "pin-set present"]
    if bad:
        release = is_release_build(mf, inv)
        # Only issues inside <debug-overrides> take effect in debuggable
        # builds; on a release-signed build they are inert and the finding
        # drops to info instead of alarming.  User trust anchors declared in
        # base-config/domain-config are honoured on release builds too and
        # never downgraded.
        gated = [n for n in bad if n.get("tag") == "debug_overrides"]
        hard = [n for n in bad if n.get("tag") != "debug_overrides"]
        if release and not hard:
            sev = "info"
        elif any("user" in n["issue"] or "cleartext" in n["issue"] for n in hard) or (gated and not release):
            sev = "high"
        elif hard:
            sev = "medium"
        else:
            sev = "info"
        overrides = {}
        if release and gated:
            overrides["extra"] = {"debug_only_issues": [n["issue"] for n in gated]}
        F.append(_mk(
            "MANIFEST-NETSEC-CFG",
            "confirmed",
            "; ".join(f'{n["issue"]} ({n["file"]})' for n in bad),
            severity=sev,
            location=bad[0].get("file", "res/xml/network_security_config.xml"),
            **overrides,
        ))
    if pins:
        F.append(_mk(
            "MANIFEST-PINNING",
            "confirmed",
            "; ".join(p.get("host") or "pinned" for p in pins),
            location="res/xml/",
            extra={"positive": True},
        ))
    elif java_src and not _has_code_pinning(
        java_src,
        app_package=str(mf.get("package_attr") or ""),
        cfg=None,
    ):
        F.append(_mk("MANIFEST-NO-PINNING", "potential",
                     "no pin-set in network_security_config and no CertificatePinner in code"))

    pin_strengths = [n for n in netcfg if n.get("tag") == "pin_strength"]
    for ps in pin_strengths:
        F.append(_mk(
            "NET-PIN-STRENGTH",
            "confirmed",
            f"{ps['file']}: host(s) [{ps.get('host', '*')}] {ps['issue']}",
            severity=ps.get("severity", "low"),
            location=ps.get("file", "res/xml/network_security_config.xml"),
            extra={"pin_strength": ps},
        ))

    if target and target < 33:
        F.append(_mk("MANIFEST-SDK", "confirmed", f"targetSdkVersion={target}"))

    if java_src and not _has_flag_secure(java_src):
        F.append(_mk("MANIFEST-FLAG-SECURE", "potential", "no FLAG_SECURE in decompiled sources"))

    bad_providers = [
        c for c in mf.get("components", [])
        if c.get("tag") == "provider" and c.get("exported") and c.get("grantUriPermissions") == "true" and not c.get("permission")
    ]
    for p in bad_providers:
        F.append(_mk(
            "MANIFEST-EXPORTED-PROVIDER-PATH",
            "confirmed",
            f'Provider {p.get("name", "unknown")} is exported with grantUriPermissions="true" and no permission guard',
            location="AndroidManifest.xml",
        ))

    a11y = [c for c in mf.get("components", [])
            if c.get("tag") == "service"
            and (c.get("permission") or "") == "android.permission.BIND_ACCESSIBILITY_SERVICE"]
    if a11y:
        F.append(_mk(
            "MANIFEST-ACCESSIBILITY-SERVICE",
            "confirmed",
            "AccessibilityService declared: "
            + "; ".join(str(c.get("name") or "unknown") for c in a11y),
            location="AndroidManifest.xml",
            extra={"accessibility_services": [c.get("name") for c in a11y]},
        ))

    # System-bound services are legitimate integrations, but the combination
    # is also the standard privilege set of stalkerware and fraud tooling.
    # Accessibility has its own rule above and is deliberately not repeated.
    PRIVILEGED_BINDINGS = {
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": "NotificationListenerService",
        "android.permission.BIND_INPUT_METHOD": "InputMethodService",
        "android.permission.BIND_DEVICE_ADMIN": "DeviceAdminService",
        "android.permission.BIND_VPN_SERVICE": "VpnService",
        "android.permission.BIND_AUTOFILL_SERVICE": "AutofillService",
        "android.permission.BIND_PRINT_SERVICE": "PrintService",
    }
    privileged = [
        c for c in mf.get("components", [])
        if c.get("tag") == "service" and c.get("permission") in PRIVILEGED_BINDINGS
    ]
    if privileged:
        F.append(_mk(
            "MANIFEST-PRIVILEGED-SERVICE",
            "confirmed",
            "Privileged platform services bound: " + "; ".join(
                f'{c.get("name") or "unknown"} ({PRIVILEGED_BINDINGS[c["permission"]]})'
                for c in privileged),
            location="AndroidManifest.xml",
            extra={"privileged_services": [
                {"name": c.get("name"), "binding": PRIVILEGED_BINDINGS[c["permission"]]}
                for c in privileged]},
        ))

    media_services = [
        c for c in mf.get("components", [])
        if c.get("tag") == "service"
        and "mediaprojection" in (c.get("foregroundServiceType") or "").lower()
    ]
    media_permission = (
        "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"
        in mf.get("uses_permissions", [])
    )
    if media_services or media_permission:
        evidence = []
        if media_services:
            evidence.append("services: " + "; ".join(
                str(c.get("name") or "unknown") for c in media_services))
        if media_permission:
            evidence.append("requests android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION")
        F.append(_mk(
            "PLAT-MEDIA-PROJECTION",
            "confirmed",
            "MediaProjection capability declared (" + ", ".join(evidence) + ")",
            location="AndroidManifest.xml",
            extra={"media_projection_services": [c.get("name") for c in media_services]},
        ))

    usage_perms = [
        p for p in mf.get("uses_permissions", [])
        if p in ("android.permission.PACKAGE_USAGE_STATS", "android.permission.GET_TASKS")
    ]
    if usage_perms:
        F.append(_mk(
            "PRIV-USAGE-STATS",
            "confirmed",
            "Requested usage-visibility permissions: " + "; ".join(usage_perms),
            location="AndroidManifest.xml",
            extra={"usage_permissions": usage_perms},
        ))

    HIGH_RISK_PERMS = (
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
    )
    ELEVATED_PERMS = (
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.RECORD_AUDIO",
    )
    req_high = [p for p in mf.get("uses_permissions", []) if p in HIGH_RISK_PERMS]
    if req_high:
        F.append(_mk(
            "MANIFEST-DANGEROUS-PERMS",
            "confirmed",
            "Requested high-risk permissions: " + "; ".join(req_high),
            severity="medium",
            location="AndroidManifest.xml",
            extra={"dangerous_permissions": req_high},
        ))
    if "android.permission.REQUEST_INSTALL_PACKAGES" in mf.get("uses_permissions", []):
        F.append(_mk(
            "MANIFEST-INSTALL-PACKAGES",
            "confirmed",
            "Application requests android.permission.REQUEST_INSTALL_PACKAGES",
            location="AndroidManifest.xml",
        ))
    req_elevated = [p for p in mf.get("uses_permissions", []) if p in ELEVATED_PERMS]
    if req_elevated:
        F.append(_mk(
            "MANIFEST-DANGEROUS-PERMS",
            "confirmed",
            "Requested elevated-privilege permissions: " + "; ".join(req_elevated),
            severity="low",
            impact="Permits system overlay display (SYSTEM_ALERT_WINDOW) or audio recording (RECORD_AUDIO); verify legitimate app functionality.",
            location="AndroidManifest.xml",
            extra={"dangerous_permissions": req_elevated},
        ))

    PRIVACY_PERMS = (
        "android.permission.QUERY_ALL_PACKAGES",
    )
    req_privacy = [p for p in mf.get("uses_permissions", []) if p in PRIVACY_PERMS]
    if req_privacy:
        F.append(_mk(
            "MANIFEST-APP-VISIBILITY",
            "confirmed",
            "Requested app-visibility permission: " + "; ".join(req_privacy),
            severity="low",
            impact="QUERY_ALL_PACKAGES lets the app enumerate every installed package - a device fingerprinting primitive that Play policy restricts.",
            location="AndroidManifest.xml",
            extra={"visibility_perms": req_privacy},
        ))

    if target >= 31:
        implicit_exported = [c for c in mf.get("components", []) if _implicit_export(c)]
        if implicit_exported:
            F.append(_mk(
                "MANIFEST-EXPLICIT-EXPORT",
                "confirmed",
                "Components declaring intent-filter without explicit android:exported: " +
                "; ".join(f'{c.get("tag", "component")}:{c.get("name", "unknown")}' for c in implicit_exported),
                location="AndroidManifest.xml",
                extra={"components": implicit_exported},
            ))

    return F


def _mk(rule_id, confidence, evidence, severity=None, **overrides):
    """Build a Finding carrying the rule's CWE and remediation metadata."""
    r = RM.lookup(rule_id)
    fields = {
        "title": r["title"],
        "severity": severity or r["severity"],
        "masvs": r["masvs"],
        "cwe": r.get("cwe", ""),
        "description": r.get("description", ""),
        "impact": r.get("impact", ""),
        "remediation": r.get("remediation", ""),
        "verify": r.get("verify", ""),
    }
    fields.update(overrides)
    return RM.Finding(
        rule_id=rule_id,
        confidence=confidence,
        evidence=evidence,
        **fields,
    )


_JAVA_COMMENT_OR_STR_RE = re.compile(
    r'"""[\s\S]*?"""'
    r'|"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r'|//[^\n]*'
    r'|/\*[\s\S]*?\*/'
)
_NON_NEWLINE_RE = re.compile(r'[^\n]')
_CODE_PINNING_RE = re.compile(
    r'\bCertificatePinner\b|\bTrustKit\b|Lokhttp3/CertificatePinner[;$]'
)


def _strip_comments_preserve_lines(text: str, *, smali: bool = False) -> str:
    """Blank out comments while preserving byte offsets, line numbers, and string literals."""
    if smali:
        return re.sub(r'#[^\n]*', lambda m: _NON_NEWLINE_RE.sub(' ', m.group(0)), text)

    def _repl(m: re.Match) -> str:
        tok = m.group(0)
        if tok.startswith('//') or tok.startswith('/*'):
            return _NON_NEWLINE_RE.sub(' ', tok)
        return tok

    return _JAVA_COMMENT_OR_STR_RE.sub(_repl, text)


def _blank_comments_and_strings(text: str) -> str:
    """Blank out comments and string literals while keeping structural tokens."""
    return _JAVA_COMMENT_OR_STR_RE.sub(lambda m: _NON_NEWLINE_RE.sub(" ", m.group(0)), text)


_PKG_DECL_RE = re.compile(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;?", re.MULTILINE)
_TYPE_DECL_RE = re.compile(
    r"\b(?:class|interface|object|enum(?:\s+class)?)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_COMPANION_DECL_RE = re.compile(r"\bcompanion\s+object(?:\s+([A-Za-z_][A-Za-z0-9_]*))?\b")
_ANON_TYPE_RE = re.compile(
    r"(?:\bnew\s+([A-Za-z_][A-Za-z0-9_.]*)(?:\s*<[^>]*>)?\s*\([^;{}]*\)"
    r"|\bobject\s*:\s*([A-Za-z_][A-Za-z0-9_.]*)(?:\s*<[^>]*>)?(?:\s*\([^;{}]*\))?)\s*$"
)
_KT_FUN_RE = re.compile(
    r"\bfun\s+(?:<[^>]+>\s*)?(?:[A-Za-z0-9_.<>?]+\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
_KT_EXPR_FUN_RE = re.compile(
    r"\bfun\s+(?:<[^>]+>\s*)?(?:[A-Za-z0-9_.<>?]+\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*(?::[^=\n]+)?="
)
_JAVA_METHOD_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:throws\b[^;{}]*)?$")
_SMALI_CLASS_RE = re.compile(r"^\s*\.class\b[^\n]*?\s(L[^;\s]+;)", re.MULTILINE)
_SMALI_METHOD_OR_END_RE = re.compile(
    r"^\s*(?:\.method\b[^\n]*?\s([A-Za-z0-9_$<>-]+)\(|\.end\s+method\b)",
    re.MULTILINE,
)
_CTRL_KEYWORDS = frozenset({
    "if", "else", "for", "while", "switch", "catch", "try", "finally",
    "synchronized", "when", "do", "new", "return", "throw", "super", "this",
    "assert", "class", "interface", "enum", "object",
})


def _classify_open_brace(header: str) -> tuple[str, str | None]:
    """Classify the Java/Kotlin construct opening at ``{``."""
    h = header.strip()
    if not h:
        return ("block", None)
    m_comp = _COMPANION_DECL_RE.search(h)
    if m_comp:
        return ("class", m_comp.group(1) or "Companion")
    if "=" in h.split("(", 1)[0]:
        m_anon_eq = _ANON_TYPE_RE.search(h)
        if m_anon_eq:
            return ("anon", (m_anon_eq.group(1) or m_anon_eq.group(2) or "").split(".")[-1])
        m_kt = _KT_FUN_RE.search(h)
        if m_kt:
            return ("method", m_kt.group(1))
        return ("block", None)
    m_type = _TYPE_DECL_RE.search(h)
    if m_type:
        return ("class", m_type.group(1))
    m_anon = _ANON_TYPE_RE.search(h)
    if m_anon:
        return ("anon", (m_anon.group(1) or m_anon.group(2) or "").split(".")[-1])
    m_kt = _KT_FUN_RE.search(h)
    if m_kt:
        return ("method", m_kt.group(1))
    m_jm = _JAVA_METHOD_RE.search(h)
    if m_jm:
        name = m_jm.group(1)
        prefix = h[:m_jm.start()].rstrip()
        if (
            name not in _CTRL_KEYWORDS
            and not prefix.endswith((".", "::", "new", "return", "throw"))
        ):
            return ("method", name)
    return ("block", None)


def _extract_java_kotlin_context(text: str, pos: int, rel_path: str) -> tuple[str, str, str]:
    """Extract enclosing ``(class_name, method_name, smali_class)`` at offset ``pos``."""
    masked = _blank_comments_and_strings(text[:pos])
    pkg_m = _PKG_DECL_RE.search(masked[:1000])
    pkg = pkg_m.group(1) if pkg_m else ""

    stack: list[tuple[str, str | None]] = []
    stmt_start = 0
    for i, ch in enumerate(masked):
        if ch in (";", "}"):
            if ch == "}" and stack:
                stack.pop()
            stmt_start = i + 1
        elif ch == "{":
            header = masked[max(stmt_start, i - 400):i]
            stack.append(_classify_open_brace(header))
            stmt_start = i + 1

    classes = [name for kind, name in stack if kind == "class" and name]
    if classes:
        cls_chain = "$".join(classes)
        cls_name = f"{pkg}.{cls_chain}" if pkg else cls_chain
    else:
        cls_name = SC.normalize_class_name(rel_path, package=pkg)

    method_name = ""
    for kind, name in reversed(stack):
        if kind == "method" and name:
            method_name = name
            break
    if not method_name:
        tail = masked[max(0, len(masked) - 240):]
        m_expr = _KT_EXPR_FUN_RE.search(tail)
        if m_expr:
            method_name = m_expr.group(1)

    smali_cls = SC.to_smali_class(cls_name) if cls_name else ""
    return cls_name, method_name, smali_cls


def _extract_smali_context(text: str, pos: int, rel_path: str) -> tuple[str, str, str]:
    """Extract enclosing ``(class_name, method_name, smali_class)`` from smali."""
    m_cls = _SMALI_CLASS_RE.search(text)
    if m_cls:
        smali_cls = m_cls.group(1)
        cls_name = SC.normalize_class_name(smali_cls)
    else:
        cls_name = SC.normalize_class_name(rel_path)
        smali_cls = SC.to_smali_class(cls_name) if cls_name else ""

    method_name = ""
    for m in _SMALI_METHOD_OR_END_RE.finditer(text, 0, pos):
        if m.group(1):
            method_name = m.group(1)
        else:
            method_name = ""
    return cls_name, method_name, smali_cls


def _scan_files_for_any(
    pattern: re.Pattern[str] | tuple[str, ...],
    path: Path,
    *,
    app_package: str = "",
    cfg: C.Config | dict | None = None,
    skip_thirdparty: bool = False,
    strip_comments: bool = False,
) -> bool:
    if not path or not path.exists():
        return False
    c = C.as_config(cfg) if skip_thirdparty else None
    skip = c.get("scan.skip_thirdparty_paths", []) if c is not None else []
    targets = (
        [path]
        if path.is_file()
        else [p for p in path.rglob("*") if p.is_file() and p.suffix in (".java", ".kt", ".smali")]
    )
    for f in targets:
        if skip_thirdparty and not path.is_file():
            rel = str(f.relative_to(path))
            origin, _ = RC.classify_path(rel, app_package=app_package, extra=skip)
            if origin in ("platform", "sdk"):
                continue
        try:
            content = f.read_text(encoding="utf-8", errors="replace")
            if strip_comments:
                content = _strip_comments_preserve_lines(content, smali=(f.suffix == ".smali"))
            if isinstance(pattern, re.Pattern):
                if pattern.search(content):
                    return True
            else:
                for pat in pattern:
                    if pat in content:
                        return True
        except Exception:
            continue
    return False


def _has_code_pinning(src: Path, app_package: str = "",
                      cfg: C.Config | dict | None = None) -> bool:
    return _scan_files_for_any(
        _CODE_PINNING_RE,
        src,
        app_package=app_package,
        cfg=cfg,
        skip_thirdparty=True,
        strip_comments=True,
    )


def _has_flag_secure(src: Path, app_package: str = "",
                     cfg: C.Config | dict | None = None) -> bool:
    return _scan_files_for_any(
        ("FLAG_SECURE",),
        src,
        app_package=app_package,
        cfg=cfg,
        skip_thirdparty=False,
        strip_comments=True,
    )


# --------------------------------------------------------------------------
# Framework fingerprinting
# --------------------------------------------------------------------------

# Checked in this order: a runtime's own bytecode markers are more specific
# than the plain "bundles a .so" case, so a Flutter app that also ships an
# incidental library is still reported as Flutter.
_FRAMEWORK_ORDER = ("flutter", "react-native", "unity", "xamarin", "cordova", "capacitor")

# Asset/director markers inside the apktool tree, per runtime.
_FRAMEWORK_ASSET_MARKERS = {
    "flutter": ("assets/flutter_assets", "assets/flutter_assets/kernel_blob.bin"),
    "react-native": ("assets/index.android.bundle",),
    "unity": ("assets/bin/Data",),
    "xamarin": ("assemblies", "assets/xamarin"),
    "cordova": ("assets/www", "assets/cordova.js", "assets/cordova-js-src"),
    "capacitor": ("assets/capacitor.config.json", "assets/public"),
}

# Native libraries that only a specific runtime ships.
_FRAMEWORK_NATIVE_LIBS = {
    "flutter": ("libflutter.so", "libapp.so"),
    "react-native": ("libreactnativejni.so", "libreactnativeblob.so",
                     "libhermes.so", "libjsc.so"),
    "unity": ("libunity.so", "libil2cpp.so"),
    "xamarin": ("libmonodroid.so", "libmonodroid_xamarin.so"),
}

# Language the app's real logic is written in - i.e. what Java rules cannot see.
_FRAMEWORK_LANGUAGE = {
    "flutter": "Dart",
    "react-native": "JavaScript",
    "cordova": "HTML/JavaScript",
    "capacitor": "HTML/JavaScript",
    "unity": "C#",
    "xamarin": "C#",
}


def detect_framework(ap: Path | None) -> dict:
    """Fingerprint the runtime framework of a decoded APK.

    Cross-platform apps ship their application logic as Dart/JS/C# bytecode,
    so Java-level rules only ever see the Android platform layer.  Rather
    than implying full coverage, the result names the detected runtime and
    the exact markers it was derived from; `analyse_apk` persists it in
    static.json/inventory.json and the report uses it for its coverage note.

    `opaque` is true only for those runtimes: a plain Java app that merely
    bundles a JNI library is `native`, which the native rule scan covers
    separately.
    """
    result = {"name": "java", "language": "Java/Kotlin", "opaque": False,
              "evidence": [], "native_libraries": 0}
    if not ap or not Path(ap).exists():
        result["name"] = "unknown"
        result["language"] = ""
        return result
    root = Path(ap)
    lib_files = sorted(str(p.relative_to(root)) for p in root.glob("lib/**/*.so") if p.is_file())
    result["native_libraries"] = len(lib_files)
    by_name = {Path(f).name: f for f in lib_files}
    for name in _FRAMEWORK_ORDER:
        found = [m for m in _FRAMEWORK_ASSET_MARKERS.get(name, ()) if (root / m).exists()]
        found += [by_name[m] for m in _FRAMEWORK_NATIVE_LIBS.get(name, ()) if m in by_name]
        if not found:
            continue
        result.update({"name": name, "language": _FRAMEWORK_LANGUAGE.get(name, ""),
                       "opaque": True, "evidence": found})
        return result
    if lib_files:
        result["name"] = "native"
        result["evidence"] = lib_files[:5]
    return result


def _framework_finding(framework: dict | None) -> RM.Finding | None:
    """Coverage note for a cross-platform runtime; nothing to report otherwise.

    Emitted from analyse_apk (not manifest_findings, which only ever sees the
    manifest) so the 3-argument signature stays intact for direct callers.
    """
    if not framework or not framework.get("opaque"):
        return None
    name = str(framework.get("name") or "unknown")
    markers = ", ".join(framework.get("evidence") or []) or "no marker"
    return _mk(
        "MANIFEST-FRAMEWORK",
        "confirmed",
        (f"{name} detected via {markers}; application logic is "
         f"{framework.get('language') or name}, so code-level rules covered "
         f"only the Android platform layer"),
        location="apktool/",
    )


# --------------------------------------------------------------------------
# FileProvider <paths> resources
# --------------------------------------------------------------------------

# <root-path> maps the whole filesystem; <external-path> maps all shared
# storage.  Both are broader than any app should share, and a path that is
# absolute or walks out with ".." escapes its declared directory.
_FP_BROAD_TAGS = ("root-path", "external-path")


def _fp_attr(el, name: str) -> str:
    """Attribute of a <paths> child element, tolerating a resource namespace."""
    value = el.get(name)
    return value if value is not None else (el.get(NS + name) or "")


def _paths_findings(root: Path | None) -> list[dict]:
    """FileProvider <paths> configurations that grant broad access.

    Matches files by their root element (<paths>), not by a ``*_paths.xml``
    filename glob, so a convention-led name is never trusted and an
    unconventionally named file is never missed.
    """
    out: list[dict] = []
    if not root or not Path(root).exists():
        return out
    for f in sorted(Path(root).glob("res/**/*.xml")):
        try:
            element = ET.parse(f).getroot()
        except Exception:
            continue
        if element.tag.split("}")[-1] != "paths":
            continue
        rel = str(f.relative_to(root))
        for child in element.findall("*"):
            tag = child.tag.split("}")[-1]
            path = _fp_attr(child, "path").strip()
            if tag == "root-path":
                severity, issue = "high", (f"{tag} maps the entire filesystem "
                                           f"into the provider")
            elif tag == "external-path":
                severity, issue = "high" if path in ("", "/") else "medium", (
                    f"{tag} maps shared external storage"
                    + (" (whole volume)" if path in ("", "/") else ""))
            elif path.startswith("/") or ".." in path:
                severity, issue = "high", f"{tag} path escapes its declared directory"
            else:
                continue
            out.append({"file": rel, "tag": tag, "path": path or "/",
                        "issue": issue, "severity": severity})
    return out


def _provider_paths_refs(mf: dict) -> dict[str, str]:
    """Map a provider's meta-data value (@xml/name) to its component name."""
    refs: dict[str, str] = {}
    for component in mf.get("components", []):
        for meta in component.get("metadata") or []:
            name = str(meta.get("name") or "")
            if "FILE_PROVIDER_PATHS" in name:
                refs[str(meta.get("value") or "")] = str(component.get("name") or "")
    return refs


def _paths_finding(root: Path | None, mf: dict) -> RM.Finding | None:
    """One finding describing every broad grant found in <paths> resources.

    Deliberately distinct from MANIFEST-EXPORTED-PROVIDER-PATH: that rule is
    about the component declaration (exported + grantUriPermissions + no
    guard), this one about the directory tree the provider exposes, whether or
    not the component is exported.
    """
    entries = _paths_findings(root)
    if not entries:
        return None
    refs = _provider_paths_refs(mf)
    lines = []
    for entry in entries:
        provider = refs.get(f"@xml/{Path(entry['file']).stem}")
        line = f"{entry['file']}: {entry['issue']} (path=\"{entry['path']}\")"
        if provider:
            line += f" — declared by {provider}"
        lines.append(line)
    return _mk(
        "MANIFEST-FILEPROVIDER-PATHS",
        "confirmed",
        "; ".join(lines),
        severity=C.max_sev([entry["severity"] for entry in entries]),
        location=entries[0]["file"],
        extra={"fileprovider_paths": entries},
    )


def _backup_rules_finding(root: Path | None, mf: dict) -> RM.Finding | None:
    if not root or not Path(root).exists():
        return None
    flags = mf.get("flags", {})
    candidates = []
    for k in ("fullBackupContent", "dataExtractionRules"):
        v = flags.get(k)
        if v and v.startswith("@xml/"):
            candidates.append((k, v.split("/")[-1].replace(".xml", "")))
    if not candidates:
        return None
    res_dir = Path(root) / "res"
    if not res_dir.exists():
        res_dir = Path(root)
    reports = []
    first_file = ""
    parsed_rules = []
    for attr_name, xml_stem in candidates:
        matches = list(res_dir.glob(f"**/{xml_stem}.xml"))
        for xml_file in matches:
            try:
                tree = ET.parse(xml_file)
                elem = tree.getroot()
            except Exception:
                continue
            rel_file = str(xml_file.relative_to(root))
            if not first_file:
                first_file = rel_file
            includes = []
            excludes = []
            for tag in elem.iter():
                clean_tag = tag.tag.split("}")[-1]
                if clean_tag in ("include", "exclude"):
                    dom = tag.get("domain") or tag.get(NS + "domain") or "all"
                    pth = tag.get("path") or tag.get(NS + "path") or "/"
                    target_list = includes if clean_tag == "include" else excludes
                    target_list.append(f"{dom}:{pth}")
            summary = (f"{rel_file} ({attr_name}): {len(includes)} includes [{', '.join(includes[:5])}], "
                       f"{len(excludes)} excludes [{', '.join(excludes[:5])}]")
            reports.append(summary)
            parsed_rules.append({
                "file": rel_file,
                "attribute": attr_name,
                "includes": includes,
                "excludes": excludes,
            })
    if not reports:
        return None
    return _mk(
        "MANIFEST-BACKUP-RULES",
        "confirmed",
        "; ".join(reports),
        severity="info",
        location=first_file or "res/xml/",
        extra={"backup_rules": parsed_rules},
    )


def _signing_scheme_finding(inv: dict) -> RM.Finding | None:
    cert = inv.get("cert") or {}
    if not cert:
        return None
    schemes = cert.get("schemes") or []
    all_schemes = " ".join(schemes).lower()
    if cert.get("v1_only"):
        return _mk(
            "MANIFEST-V1-ONLY-SIGNING",
            "confirmed",
            f"APK is signed with legacy v1 JAR scheme only; missing v2/v3 signature schemes (schemes: {', '.join(schemes) or 'v1'})",
            severity="medium",
            location="APK signature",
            extra={"schemes": schemes, "v1_only": True},
        )
    if any(s in all_schemes for s in ("v2", "v3", "v4")):
        return _mk(
            "MANIFEST-SIGNING-MODERN",
            "confirmed",
            f"APK is signed with modern signature schemes: {', '.join(schemes)}",
            severity="info",
            location="APK signature",
            positive=True,
            extra={"positive": True, "schemes": schemes, "v1_only": False},
        )
    return None


# --------------------------------------------------------------------------
# Code scanning (jadx sources)
# --------------------------------------------------------------------------

CRYPTO_LEGACY_NON_SECURITY_KEYWORDS = (
    "cache", "etag", "gravatar", "filename", "dedupe", "download",
    "thumbnail", "hashcode", "cachekey", "avatar", "glide", "picasso", "coil",
)


_evidence_locations_cap = C.evidence_locations_cap


def _extract_second_arg(text_after_key: str) -> str | None:
    """Extract second argument expression from method call after comma."""
    m = re.match(r'\s*,\s*', text_after_key)
    if not m:
        return None
    rest = text_after_key[m.end():]
    depth = 0
    in_quote = False
    quote_char = ''
    arg_chars = []
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if in_quote:
            arg_chars.append(ch)
            if ch == '\\' and i + 1 < n:
                i += 1
                arg_chars.append(rest[i])
            elif ch == quote_char:
                in_quote = False
        else:
            if ch in ('"', "'"):
                in_quote = True
                quote_char = ch
                arg_chars.append(ch)
            elif ch == '(':
                depth += 1
                arg_chars.append(ch)
            elif ch == ')':
                if depth == 0:
                    break
                depth -= 1
                arg_chars.append(ch)
            elif ch in (';', '\n') and depth == 0:
                break
            else:
                arg_chars.append(ch)
        i += 1
    return "".join(arg_chars).strip()


def _is_store_plaintext_metric_val(arg: str) -> bool:
    """Check if value expression is metric writing or simple numeric rather than credential."""
    if not arg:
        return False
    if re.search(r'\bString\.valueOf\s*\(', arg):
        return True
    if re.search(r'\bgetTime\s*\(\s*\)', arg):
        return True
    if re.search(r'\b(?:System\.currentTimeMillis|System\.nanoTime)\s*\(', arg):
        return True
    if re.search(r'\b(?:Integer|Long|Double|Float)\.toString\s*\(', arg):
        return True
    if re.fullmatch(r'["\']?(?:true|false)["\']?', arg, re.IGNORECASE):
        return True
    if re.fullmatch(r'["\']?\s*-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\s*["\']?', arg):
        return True
    if re.fullmatch(r'(?:-?\d+(?:\.\d+)?\s*\+\s*["\']\s*["\']|["\']\s*["\']\s*\+\s*-?\d+(?:\.\d+)?)', arg):
        return True
    if re.search(r'["\']\s*\+\s*|\+\s*["\']', arg):
        if any(term in arg.lower() for term in ("gettime", "currenttimemillis", "system.", "date", "time", "count")):
            return True
    return False


def _matching_paren(text: str, start: int) -> int:
    depth = 0
    in_quote = False
    quote_char = None
    escaped = False
    for i in range(start, min(len(text), start + 800)):
        ch = text[i]
        if in_quote:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == quote_char:
                in_quote = False
        else:
            if ch in ('"', "'"):
                in_quote = True
                quote_char = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return i
            elif ch == ";":
                break
    return -1


_METHOD_BOUNDARY_RE = re.compile(
    r'\n\s*(?:(?:public|private|protected|override|internal|suspend)\s+|fun\s+\w)'
)
_USER_AUTH_TRUE_RE = re.compile(r'setUserAuthenticationRequired\s*\(\s*true\s*\)')
_REALM_ENC_KEY_RE = re.compile(r'\.encryptionKey\s*\(')
_ROOM_HELPER_FACTORY_RE = re.compile(r'\.openHelperFactory\s*\(')
_CLIPBOARD_SENSITIVE_FLAG_RE = re.compile(
    r'(?:EXTRA_IS_SENSITIVE|"android\.content\.extra\.IS_SENSITIVE")[\s\S]{0,120}?\btrue\b'
)
_NOTIF_SENSITIVE_TERM_RE = re.compile(
    r'(?i)\b(?:otp|passcode|password|pin|token|verification|secret|balance|payment|2fa|auth_?code)\b'
)
_NOTIF_PRIVATE_VIS_RE = re.compile(
    r'\.set(?:Lockscreen)?Visibility\s*\(\s*(?:Notification(?:Compat)?\s*\.\s*)?VISIBILITY_(?:PRIVATE|SECRET)\s*\)'
)


def _method_window(text: str, pos: int, *, back: int = 800, forward: int = 3500) -> tuple[int, int]:
    """Return bounded [start, end] offsets limited to the enclosing method."""
    w_start = max(0, pos - back)
    last_boundary = None
    for bm in _METHOD_BOUNDARY_RE.finditer(text, w_start, pos):
        last_boundary = bm.start()
    if last_boundary is not None:
        w_start = last_boundary
    w_end = min(len(text), pos + forward)
    if pos + 10 < w_end:
        bm = _METHOD_BOUNDARY_RE.search(text, pos + 10, w_end)
        if bm:
            w_end = bm.start()
    return w_start, w_end


def _builder_lacks_config(text: str, match_start: int, required_re: re.Pattern[str]) -> bool:
    """Inspect a Builder invocation (single-statement or variable-split) for required configuration."""
    _, w_end = _method_window(text, match_start, back=0, forward=3500)
    stmt_end = text.find(";", match_start, w_end)
    single_limit = stmt_end if stmt_end != -1 else w_end
    build_re = re.compile(r'\.build\s*\(')
    m_build = build_re.search(text, match_start, single_limit)
    if m_build:
        return not bool(required_re.search(text, match_start, m_build.end()))

    # Split-statement variable assignment: Type b = new ...Builder(...); b.cfg(); b.build();
    w_start, _ = _method_window(text, match_start, back=1500, forward=0)
    stmt_start = max(
        text.rfind(";", w_start, match_start),
        text.rfind("{", w_start, match_start),
        text.rfind("}", w_start, match_start),
    )
    prefix = text[max(w_start, stmt_start + 1):match_start]
    m_var = re.search(
        r'(?:this\.)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=\s*(?:new\s+)?(?:[A-Za-z0-9_.]+\s*\.\s*)*$',
        prefix,
    )
    if not m_var:
        # Handle Kotlin scope blocks (.apply / .run / .also) on the builder expression.
        scope_end = text.find("\n\n", match_start, w_end)
        end_pos = scope_end if scope_end != -1 else w_end
        m_b = build_re.search(text, match_start, end_pos)
        if not m_b:
            return False
        return not bool(required_re.search(text, match_start, m_b.end()))

    var_name = m_var.group(1)
    m_var_build = re.search(
        rf'\b{re.escape(var_name)}\s*\.\s*build\s*\(',
        text[match_start:w_end],
    )
    if not m_var_build:
        return False
    return not bool(required_re.search(text, match_start, match_start + m_var_build.end()))


def _split_top_level_args(arg_text: str) -> list[str]:
    """Split comma-separated call arguments at bracket/quote depth 0."""
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    in_quote = False
    quote_char = ""
    escaped = False
    for ch in arg_text:
        if in_quote:
            cur.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote_char:
                in_quote = False
            continue
        if ch in ('"', "'"):
            in_quote = True
            quote_char = ch
            cur.append(ch)
        elif ch in ("(", "[", "{"):
            depth += 1
            cur.append(ch)
        elif ch in (")", "]", "}"):
            if depth > 0:
                depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail or args:
        args.append(tail)
    return args


def _mmkv_lacks_crypt_key(text: str, m: re.Match) -> bool:
    """Return True when MMKV.defaultMMKV / mmkvWithID omits a non-null cryptKey."""
    open_p = text.find("(", m.start())
    if open_p == -1:
        return False
    close_p = _matching_paren(text, open_p)
    if close_p == -1:
        return False
    call = text[m.start():close_p]
    args = _split_top_level_args(text[open_p + 1:close_p])
    key_idx = 2 if "mmkvWithID" in call else 1
    if len(args) <= key_idx:
        return True
    crypt_arg = args[key_idx].strip()
    return crypt_arg in ("", "null", '""', "''")


def _clipboard_lacks_sensitive_flag(text: str, m: re.Match) -> bool:
    """Return True when a clipboard write lacks EXTRA_IS_SENSITIVE=true in scope."""
    w_start, w_end = _method_window(text, m.start(), back=700, forward=700)
    return not bool(_CLIPBOARD_SENSITIVE_FLAG_RE.search(text, w_start, w_end))


def _notification_exposes_sensitive(text: str, m: re.Match) -> bool:
    """Return True for VISIBILITY_PUBLIC or un-restricted builders with sensitive notification content."""
    if "VISIBILITY_PUBLIC" in m.group(0):
        w_start, w_end = _method_window(text, m.start(), back=600, forward=600)
        return bool(_NOTIF_SENSITIVE_TERM_RE.search(text[w_start:w_end]))
    w_start, w_end = _method_window(text, m.start(), back=200, forward=1200)
    window = text[w_start:w_end]
    if _NOTIF_PRIVATE_VIS_RE.search(window):
        return False
    return bool(_NOTIF_SENSITIVE_TERM_RE.search(window))


def scan_code(src: Path, target_sdk: int | None = None,
              app_package: str = "",
              include_sdk_sources: bool | None = None,
              cfg: C.Config | dict | None = None) -> list[RM.Finding]:
    if not src.exists():
        return []
    c = C.as_config(cfg)
    if include_sdk_sources is None:
        include_sdk_sources = bool(c.get("scan.include_sdk_scan", False))
    skip = c.get("scan.skip_thirdparty_paths", [])
    findings: list[RM.Finding] = []
    files = sorted(p for p in src.rglob("*") if p.is_file() and p.suffix in (".java", ".kt"))
    C.log(f"scanning {len(files)} decompiled sources with {len(RC.COMPILED)} rules")
    hits: dict[tuple[str, str, str, str], list[dict]] = {}
    for f in files:
        rel = str(f.relative_to(src))
        origin, sdk_pkg = RC.classify_path(rel, app_package=app_package, extra=skip)
        if origin == "platform":
            continue
        if origin == "sdk" and not include_sdk_sources:
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        comment_mask = _strip_comments_preserve_lines(text)
        for entry in RC.COMPILED:
            min_sdk = entry.get("min_target_sdk")
            if min_sdk and target_sdk and target_sdk < min_sdk:
                # The rule only describes a defect on newer platforms; the
                # manifest's targetSdkVersion makes that decision, not a guess.
                continue
            glob_pat = entry.get("glob", "*")
            if glob_pat == "*.kt":
                is_kt_source = (f.suffix == ".kt") or ("compiled from: " in text and ".kt" in text) or ("@kotlin.Metadata" in text or "@Metadata" in text)
                if not is_kt_source:
                    continue
            elif glob_pat not in ("*", f"*{f.suffix}", f.suffix.lstrip(".")) and f.name != glob_pat:
                if not (glob_pat == "*.java" and f.suffix == ".kt"):
                    continue
            for m in entry["regex_c"].finditer(text):
                rule_id = entry["id"]
                in_comment = not comment_mask[m.start():m.end()].strip()
                if in_comment and rule_id in RC.POSITIVE:
                    continue
                sev = entry["severity"]
                context_bucket = ""
                key = None

                if rule_id == "STORE-PLAINTEXT":
                    key = next((g for g in (m.groups() if m.lastindex else ()) if g is not None), None)
                    if not key:
                        q_m = re.search(r'"([^"]*)"', m.group(0))
                        key = q_m.group(1) if q_m else ""
                    if m.group(0).startswith(".putString"):
                        arg2 = _extract_second_arg(comment_mask[m.end():m.end() + 1000])
                        if arg2 and _is_store_plaintext_metric_val(arg2):
                            continue

                elif rule_id == "CRYPTO-LEGACY":
                    w_start = max(0, m.start() - 300)
                    w_end = min(len(comment_mask), m.end() + 300)
                    window = comment_mask[w_start:w_end].lower()
                    if any(kw in window for kw in CRYPTO_LEGACY_NON_SECURITY_KEYWORDS):
                        context_bucket = "non_security_likely"
                        sev = "info"
                    else:
                        context_bucket = "unclassified"
                        sev = "medium"

                elif rule_id == "SECRET-ASSIGN":
                    key = m.group(1) if m.lastindex and m.lastindex >= 1 else ""
                    candidate = m.group(2) if m.lastindex and m.lastindex >= 2 else ""
                    min_ent, min_len, _, _ = _get_secrets_config()
                    kind, c_sev, c_conf, reason = secrets.classify(
                        candidate, key_hint=key, min_entropy=min_ent, min_length=min_len
                    )
                    if kind == "non_secret":
                        continue
                    if kind == "public_client_key":
                        sev = "info"
                        context_bucket = "public_client_key"
                    else:
                        sev = c_sev
                        context_bucket = "credential"

                elif rule_id == "IPC-PROVIDER-OPENFILE":
                    w_end = min(len(comment_mask), m.end() + 400)
                    window = comment_mask[m.start():w_end]
                    if any(safe in window for safe in ("canonicalPath", "getCanonicalPath", "normalize", "startsWith")):
                        continue

                elif rule_id == "CODE-ZIP-SLIP":
                    w_end = min(len(comment_mask), m.end() + 400)
                    window = comment_mask[m.start():w_end]
                    if any(safe in window for safe in ("canonicalPath", "getCanonicalPath", "normalize", "startsWith")):
                        continue

                elif rule_id == "CRYPTO-TIMING-COMPARE":
                    after_match = comment_mask[m.end():min(len(comment_mask), m.end() + 30)]
                    if re.match(r'\s*(?:==|!=)\s*null\b', after_match):
                        continue

                elif rule_id == "PRIV-BROADCAST":
                    w_start = max(0, m.start() - 120)
                    window = comment_mask[w_start:m.start()]
                    if "LocalBroadcastManager" in window:
                        continue

                elif rule_id in ("IPC-PENDING-BUILDER", "IPC-PENDING-MUTABLE"):
                    open_p = comment_mask.find("(", m.start())
                    close_p = _matching_paren(comment_mask, open_p) if open_p != -1 else -1
                    call_expr = comment_mask[m.start():close_p + 1] if close_p != -1 else m.group(0)
                    if "FLAG_IMMUTABLE" in call_expr:
                        continue
                    flags_arg = call_expr.rsplit(",", 1)[-1].rstrip(");").strip()
                    if re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', flags_arg):
                        prior = comment_mask[max(0, m.start() - 500):m.start()]
                        if re.search(r'\b' + re.escape(flags_arg) + r'\s*(?:\|=|=)[^;]*FLAG_IMMUTABLE', prior):
                            continue

                elif rule_id == "STORE-PLAINTEXT-DB":
                    w_start = max(0, m.start() - 300)
                    w_end = min(len(comment_mask), m.end() + 300)
                    window = comment_mask[w_start:w_end]
                    if any(sqlc in window or sqlc in comment_mask for sqlc in ("net.sqlcipher", "SQLiteDatabase.loadLibs", "SQLCipher")):
                        continue

                elif rule_id in ("CRYPTO-KEYSTORE-NO-AUTH", "CRYPTO-KEY-PROTECTION"):
                    if not _builder_lacks_config(comment_mask, m.start(), _USER_AUTH_TRUE_RE):
                        continue

                elif rule_id == "STORE-UNENCRYPTED-REALM":
                    if not _builder_lacks_config(comment_mask, m.start(), _REALM_ENC_KEY_RE):
                        continue

                elif rule_id == "STORE-UNENCRYPTED-ROOM":
                    if not _builder_lacks_config(comment_mask, m.start(), _ROOM_HELPER_FACTORY_RE):
                        continue

                elif rule_id == "STORE-UNENCRYPTED-MMKV":
                    if not _mmkv_lacks_crypt_key(comment_mask, m):
                        continue

                elif rule_id == "PRIV-CLIPBOARD-SENSITIVE":
                    if not _clipboard_lacks_sensitive_flag(comment_mask, m):
                        continue

                elif rule_id == "PLAT-NOTIFICATION-VISIBILITY":
                    if not _notification_exposes_sensitive(comment_mask, m):
                        continue

                start = text.rfind("\n", 0, m.start()) + 1
                end = text.find("\n", m.end())
                line_no = text.count("\n", 0, m.start()) + 1
                snippet = (text[start:end if end > 0 else None] or "").strip()[:300]
                ctx_cls, ctx_method, ctx_smali = _extract_java_kotlin_context(text, m.start(), rel)
                confidence = c_conf if rule_id == "SECRET-ASSIGN" else entry.get("confidence", "potential")
                hits.setdefault((rule_id, context_bucket, origin, sdk_pkg), []).append({
                    "rule": entry, "file": rel, "line": line_no,
                    "snippet": C.redact(snippet),
                    "match": C.redact(m.group(0))[:120],
                    "severity": sev,
                    "confidence": confidence,
                    "context_bucket": context_bucket,
                    "in_comment": in_comment,
                    "key": C.redact(key) if key else None,
                    "origin": origin,
                    "sdk_package": sdk_pkg,
                    "cls": ctx_cls,
                    "method": ctx_method,
                    "smali_class": ctx_smali,
                })
    for (rule_id, context_bucket, origin, sdk_pkg), locs in hits.items():
        rule = locs[0]["rule"]
        positive = (rule_id in RC.POSITIVE) or (context_bucket == "public_client_key")
        comment_only = all(l.get("in_comment") for l in locs)
        if positive:
            sev = "info"
        elif comment_only:
            sev = "info"
        else:
            live_sevs = [l.get("severity", rule["severity"]) for l in locs if not l.get("in_comment")]
            sev = C.max_sev(live_sevs) if live_sevs else locs[0].get("severity", rule["severity"])
        # group by file to keep evidence readable
        by_file: dict[str, list[dict]] = {}
        for loc in locs:
            by_file.setdefault(loc["file"], []).append(loc)
        first_file, first_locs = next(iter(by_file.items()))
        cap = _evidence_locations_cap(cfg=c)
        loc_entries = []
        for l in locs[:cap]:
            item = {"file": l["file"], "line": l["line"], "snippet": l["snippet"]}
            if l.get("cls"):
                item["cls"] = l["cls"]
            if l.get("method"):
                item["method"] = l["method"]
            if l.get("smali_class"):
                item["smali_class"] = l["smali_class"]
            loc_entries.append(item)
        extra = {
            "occurrences": len(locs),
            "locations": loc_entries,
            "locations_truncated": len(locs) > cap,
            "positive": positive,
            "origin": origin,
        }
        unique_cls = list(dict.fromkeys(l["cls"] for l in locs if l.get("cls")))
        unique_methods = list(dict.fromkeys(l["method"] for l in locs if l.get("method")))
        unique_smali = list(dict.fromkeys(l["smali_class"] for l in locs if l.get("smali_class")))
        if len(unique_cls) == 1:
            extra["cls"] = unique_cls[0]
        if len(unique_smali) == 1:
            extra["smali_class"] = unique_smali[0]
        if len(unique_methods) == 1:
            extra["method"] = unique_methods[0]
        if comment_only:
            extra["comment_only"] = True
        if sdk_pkg:
            extra["sdk_package"] = sdk_pkg
        if context_bucket:
            extra["context"] = context_bucket
        if rule_id == "STORE-PLAINTEXT":
            k = locs[0].get("key")
            if k:
                extra["key"] = k
        conf = "potential" if comment_only else (locs[0].get("confidence") or rule.get("confidence", "potential"))
        findings.append(RM.Finding(
            rule_id=rule_id,
            title=rule["title"],
            severity=sev,
            masvs=rule["masvs"],
            confidence=conf,
            evidence=(f"{len(locs)} occurrence(s) across {len(by_file)} file(s); "
                      f"impact: {rule.get('note', '')}"),
            location=f"{first_file}:{first_locs[0]['line']}",
            snippet=first_locs[0]["snippet"],
            cwe=rule.get("cwe", ""),
            description=rule.get("description") or rule.get("note", ""),
            impact=rule.get("impact") or rule.get("note", ""),
            remediation=rule.get("remediation") or RC.RULE_META.get(rule_id, {}).get("remediation", ""),
            verify=rule.get("verify") or RC.RULE_META.get(rule_id, {}).get("verify", ""),
            origin=origin,
            sdk_package=sdk_pkg,
            locations_truncated=(len(locs) > cap),
            extra=extra,
        ))
    return findings


def _smali_outer_class_stem(rel_smali: str) -> str:
    """Map smali/com/example/Foo$1.smali to outer class stem com/example/Foo."""
    stripped = re.sub(r'^smali(?:_classes\d+)?/', '', rel_smali.lstrip('/'))
    no_ext = stripped[:-6] if stripped.endswith('.smali') else stripped
    dir_part, _, cls_name = no_ext.rpartition('/')
    outer = cls_name.split('$', 1)[0]
    return f"{dir_part}/{outer}" if dir_part else outer


def _find_undecompiled_smali(ap_root: Path, java_root: Path) -> list[Path]:
    """Identify .smali classes omitted by jadx or whose .java output has decompilation errors."""
    if not ap_root.exists() or not java_root.exists():
        return []
    clean_java_stems: set[str] = set()
    for jf in java_root.rglob("*"):
        if not jf.is_file() or jf.suffix not in (".java", ".kt"):
            continue
        rel_j = str(jf.relative_to(java_root))
        rel_j = re.sub(r'^(?:jadx/)?sources/', '', rel_j.lstrip('/'))
        stem = rel_j.rsplit('.', 1)[0]
        try:
            head_text = jf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if ("Method not decompiled:" in head_text
                or "JADX INFO: Can't recover code" in head_text
                or "JADX ERROR:" in head_text):
            continue
        clean_java_stems.add(stem)

    missing: list[Path] = []
    for sm in sorted(p for p in ap_root.rglob("*.smali") if p.is_file()):
        name = sm.name
        if name == "R.smali" or name.startswith("R$") or name == "BuildConfig.smali":
            continue
        rel = str(sm.relative_to(ap_root))
        outer_stem = _smali_outer_class_stem(rel)
        if outer_stem not in clean_java_stems:
            missing.append(sm)
    return missing


def scan_smali(root: Path, app_package: str = "",
               include_sdk_sources: bool | None = None,
               cfg: C.Config | dict | None = None,
               files: list[Path] | None = None) -> list[RM.Finding]:
    """Scan apktool smali output.

    Used when jadx produces no Java sources, or selectively on `.smali` classes
    that failed or were omitted during partial jadx decompilation.  Findings
    reuse canonical rule ids so they merge with jadx findings without
    double-counting.
    """
    if not root.exists():
        return []
    target_files = sorted(files) if files is not None else sorted(p for p in root.rglob("*.smali") if p.is_file())
    if not target_files:
        return []
    c = C.as_config(cfg)
    if include_sdk_sources is None:
        include_sdk_sources = bool(c.get("scan.include_sdk_scan", False))
    skip = c.get("scan.skip_thirdparty_paths", [])
    C.log(f"scanning {len(target_files)} smali files with {len(RC.SMALI_COMPILED)} rules")
    hits: dict[tuple[str, str, str, str], list[dict]] = {}
    for f in target_files:
        rel = str(f.relative_to(root))
        origin, sdk_pkg = RC.classify_path(rel, app_package=app_package, extra=skip)
        if origin == "platform":
            continue
        if origin == "sdk" and not include_sdk_sources:
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        comment_mask = _strip_comments_preserve_lines(text, smali=True)
        for entry in RC.SMALI_COMPILED:
            for m in entry["regex_c"].finditer(text):
                rule_id = entry["id"]
                in_comment = not comment_mask[m.start():m.end()].strip()
                if in_comment and rule_id in RC.POSITIVE:
                    continue
                sev = entry["severity"]
                context_bucket = ""
                if rule_id == "CRYPTO-LEGACY":
                    w_start = max(0, m.start() - 300)
                    w_end = min(len(comment_mask), m.end() + 300)
                    window = comment_mask[w_start:w_end].lower()
                    if any(kw in window for kw in CRYPTO_LEGACY_NON_SECURITY_KEYWORDS):
                        context_bucket = "non_security_likely"
                        sev = "info"
                    else:
                        context_bucket = "unclassified"
                        sev = "medium"

                start = text.rfind("\n", 0, m.start()) + 1
                end = text.find("\n", m.end())
                line_no = text.count("\n", 0, m.start()) + 1
                snippet = (text[start:end if end > 0 else None] or "").strip()[:300]
                ctx_cls, ctx_method, ctx_smali = _extract_smali_context(text, m.start(), rel)
                hits.setdefault((rule_id, context_bucket, origin, sdk_pkg), []).append({
                    "rule": entry, "file": rel, "line": line_no,
                    "snippet": C.redact(snippet),
                    "severity": sev,
                    "context_bucket": context_bucket,
                    "in_comment": in_comment,
                    "origin": origin,
                    "sdk_package": sdk_pkg,
                    "cls": ctx_cls,
                    "method": ctx_method,
                    "smali_class": ctx_smali,
                })
    out: list[RM.Finding] = []
    for (rule_id, context_bucket, origin, sdk_pkg), locs in hits.items():
        rule = locs[0]["rule"]
        meta = RC.RULE_META.get(rule_id, {})
        positive = rule_id in RC.POSITIVE
        comment_only = all(l.get("in_comment") for l in locs)
        if positive or comment_only:
            sev = "info"
        else:
            live_sevs = [l.get("severity", rule["severity"]) for l in locs if not l.get("in_comment")]
            sev = C.max_sev(live_sevs) if live_sevs else locs[0].get("severity", rule["severity"])
        by_file = {loc["file"]: loc for loc in locs}
        first = next(iter(by_file.values()))
        cap = _evidence_locations_cap(cfg=c)
        loc_entries = []
        for l in locs[:cap]:
            item = {"file": l["file"], "line": l["line"], "snippet": l["snippet"]}
            if l.get("cls"):
                item["cls"] = l["cls"]
            if l.get("method"):
                item["method"] = l["method"]
            if l.get("smali_class"):
                item["smali_class"] = l["smali_class"]
            loc_entries.append(item)
        extra = {
            "occurrences": len(locs),
            "locations": loc_entries,
            "locations_truncated": len(locs) > cap,
            "engine": "smali",
            "positive": positive,
            "origin": origin,
        }
        unique_cls = list(dict.fromkeys(l["cls"] for l in locs if l.get("cls")))
        unique_methods = list(dict.fromkeys(l["method"] for l in locs if l.get("method")))
        unique_smali = list(dict.fromkeys(l["smali_class"] for l in locs if l.get("smali_class")))
        if len(unique_cls) == 1:
            extra["cls"] = unique_cls[0]
        if len(unique_smali) == 1:
            extra["smali_class"] = unique_smali[0]
        if len(unique_methods) == 1:
            extra["method"] = unique_methods[0]
        if comment_only:
            extra["comment_only"] = True
        if sdk_pkg:
            extra["sdk_package"] = sdk_pkg
        if context_bucket:
            extra["context"] = context_bucket
        conf = "potential" if comment_only else rule["confidence"]
        out.append(RM.Finding(
            rule_id=rule_id,
            title=rule["title"],
            # same schema as scan_code: positive rules are info and flagged
            severity=sev,
            masvs=rule["masvs"],
            confidence=conf,
            evidence=(f"{len(locs)} occurrence(s) in smali; impact: {rule.get('note', '')}"),
            location=f"{first['file']}:{first['line']}",
            snippet=first["snippet"],
            cwe=rule.get("cwe", ""),
            description=rule.get("note", ""),
            impact=rule.get("note", ""),
            remediation=meta.get("remediation", ""),
            verify=meta.get("verify", ""),
            origin=origin,
            sdk_package=sdk_pkg,
            locations_truncated=(len(locs) > cap),
            extra=extra,
        ))
    return out


# Native libraries are neither decompiled nor covered by manifest rules; cap
# the read so a huge .so cannot exhaust memory.
_NATIVE_MAX_BYTES = 96 * 1024 * 1024


def _ascii_strings(data: bytes, min_len: int = 8) -> list[str]:
    """Printable ASCII runs, the same heuristic `strings(1)` applies."""
    return [m.group().decode("ascii", "replace")
            for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data)]


def scan_native(lib_dir: Path, cfg: C.Config | dict | None = None,
                *, coverage: dict | None = None) -> list[RM.Finding]:
    """Scan bundled native libraries for ELF hardening, JNI exports, and literal indicators."""
    if not lib_dir or not lib_dir.exists():
        return []
    c = C.as_config(cfg)
    native_enabled = bool(c.get("native.enabled", True))
    libs = sorted(p for p in lib_dir.rglob("*.so") if p.is_file())
    if not libs:
        return []
    hits: dict[str, list[dict]] = {}
    skipped_cap: list[str] = []
    read_errors: list[str] = []
    elf_parsed = 0
    elf_unresolved_symbols = 0
    for lib in libs:
        try:
            if lib.stat().st_size > _NATIVE_MAX_BYTES:
                C.warn(f"skipping {lib.name}: larger than {_NATIVE_MAX_BYTES} bytes")
                skipped_cap.append(lib.name)
                continue
            rel = str(lib.relative_to(lib_dir.parent))
            if native_enabled:
                elf_info = NAT.parse_elf(lib, max_bytes=_NATIVE_MAX_BYTES, root_dir=lib_dir)
                if elf_info is not None:
                    elf_parsed += 1
                    if elf_info.has_dynamic and not elf_info.symbols_resolved:
                        elf_unresolved_symbols += 1
                    for hit in NAT.evaluate_elf(elf_info):
                        hits.setdefault(hit["rule_id"], []).append({
                            "lib": rel,
                            "string": hit["snippet"],
                            "abi": hit["abi"],
                            "detail": hit["detail"],
                            "facts": hit["facts"],
                        })
            data = lib.read_bytes()
        except OSError:
            read_errors.append(lib.name)
            continue
        for s in _ascii_strings(data):
            for entry in RC.NATIVE_COMPILED:
                if entry["regex_c"].search(s):
                    hits.setdefault(entry["id"], []).append({"lib": rel, "string": s})
    cov = _cov_sink(coverage)
    if cov is not None:
        native_cov: dict = {
            "libraries_total": len(libs),
            "libraries_scanned": len(libs) - len(skipped_cap) - len(read_errors),
            "libraries_skipped_cap": len(skipped_cap),
            "libraries_read_errors": len(read_errors),
            "max_bytes": _NATIVE_MAX_BYTES,
            "elf_enabled": native_enabled,
            "elf_parsed": elf_parsed,
            "elf_unresolved_symbols": elf_unresolved_symbols,
        }
        if skipped_cap:
            native_cov["skipped_libraries"] = skipped_cap
            cov.setdefault("notes", []).append(
                f"native scan skipped {len(skipped_cap)} library/libraries exceeding {_NATIVE_MAX_BYTES} bytes cap: {', '.join(skipped_cap)}"
            )
        if read_errors:
            native_cov["read_error_libraries"] = read_errors
            cov.setdefault("notes", []).append(
                f"native scan could not read {len(read_errors)} library/libraries: {', '.join(read_errors)}"
            )
        if elf_unresolved_symbols:
            cov.setdefault("notes", []).append(
                f"native scan could not resolve symbols for {elf_unresolved_symbols} ELF library/libraries; symbol-based hardening checks were skipped"
            )
        cov["native_scan"] = native_cov
    out: list[RM.Finding] = []
    for rule_id, locs in hits.items():
        rule = next((r for r in RC.NATIVE_RULES if r["id"] == rule_id), None)
        if rule is None:
            C.warn(f"skipping unknown native rule_id: {rule_id}")
            continue
        meta = RC.RULE_META.get(rule_id, {})
        libs_hit = sorted({l["lib"] for l in locs})
        first = C.redact(locs[0]["string"])[:300]
        cap = _evidence_locations_cap(cfg=c)
        is_elf_rule = any("facts" in l for l in locs)
        if is_elf_rule:
            abis = sorted({str(l["abi"]) for l in locs if l.get("abi")})
            elf_facts = [l["facts"] for l in locs[:cap] if "facts" in l]
            evidence = C.redact(
                f"{len(locs)} library binary(ies) across ABI(s) {', '.join(abis)}: "
                f"{locs[0]['detail']}; impact: {rule.get('note', '')}"
            )
            loc_items = [
                {
                    "file": l["lib"],
                    "abi": l.get("abi", ""),
                    "snippet": C.redact(l["string"])[:200],
                    "facts": l.get("facts", {}),
                }
                for l in locs[:cap]
            ]
            extra_payload = {
                "occurrences": len(locs),
                "libraries": libs_hit,
                "abis": abis,
                "elf_facts": elf_facts,
                "locations": loc_items,
                "locations_truncated": len(locs) > cap,
                "engine": "native",
            }
        else:
            evidence = (f"{len(locs)} literal(s) in {len(libs_hit)} library(ies); "
                        f"impact: {rule.get('note', '')}")
            extra_payload = {
                "occurrences": len(locs),
                "libraries": libs_hit,
                "locations": [{"file": l["lib"], "snippet": C.redact(l["string"])[:200]}
                              for l in locs[:cap]],
                "locations_truncated": len(locs) > cap,
                "engine": "native",
            }
        out.append(RM.Finding(
            rule_id=rule_id,
            title=rule["title"],
            severity=rule["severity"],
            masvs=rule["masvs"],
            confidence=rule["confidence"],
            evidence=evidence,
            location=libs_hit[0],
            snippet=first,
            cwe=rule.get("cwe", ""),
            description=rule.get("note", ""),
            impact=rule.get("note", ""),
            remediation=meta.get("remediation", ""),
            verify=meta.get("verify", ""),
            positive=(rule_id in RC.POSITIVE),
            locations_truncated=(len(locs) > cap),
            extra=extra_payload,
        ))
    return out


_BINARY_RESOURCE_EXTS = {
    ".so", ".dex", ".zip", ".jar", ".apk", ".aar",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico",
    ".ttf", ".otf", ".woff", ".woff2",
    ".mp3", ".mp4", ".ogg", ".wav", ".webm", ".avi", ".mov", ".flac",
    ".bin", ".dat", ".class", ".arsc",
}


def _get_secrets_config(cfg: C.Config | dict | None = None) -> tuple[float, int, int, int]:
    c = C.as_config(cfg)
    scan_cfg = c.get("scan") if isinstance(c, dict) else {}
    sec_cfg = scan_cfg.get("secrets") if isinstance(scan_cfg, dict) else {}
    if not isinstance(sec_cfg, dict):
        sec_cfg = {}
    try:
        min_ent = float(sec_cfg.get("min_entropy", 3.5))
    except (ValueError, TypeError):
        C.warn("invalid scan.secrets.min_entropy in config; using default 3.5")
        min_ent = 3.5
    try:
        min_len = int(sec_cfg.get("min_length", 16))
    except (ValueError, TypeError):
        C.warn("invalid scan.secrets.min_length in config; using default 16")
        min_len = 16
    try:
        max_file_bytes = int(sec_cfg.get("resource_file_max_bytes", 2 * 1024 * 1024))
    except (ValueError, TypeError):
        C.warn("invalid scan.secrets.resource_file_max_bytes in config; using default 2097152")
        max_file_bytes = 2 * 1024 * 1024
    try:
        max_total_bytes = int(sec_cfg.get("resource_total_max_bytes", 20 * 1024 * 1024))
    except (ValueError, TypeError):
        C.warn("invalid scan.secrets.resource_total_max_bytes in config; using default 20971520")
        max_total_bytes = 20 * 1024 * 1024
    return min_ent, min_len, max_file_bytes, max_total_bytes


def _is_binary_resource(path: Path) -> bool:
    if path.suffix.lower() in _BINARY_RESOURCE_EXTS:
        return True
    try:
        with open(path, "rb") as f:
            chunk = f.read(512)
        if not chunk:
            return False
        if chunk.startswith(b"PK\x03\x04") or chunk.startswith(b"\x7fELF") or chunk.startswith(b"dex\n"):
            return True
        if b"\x00" in chunk:
            return True
        chunk.decode("utf-8")
        return False
    except Exception:
        return True


def _resource_rule_id(candidate: str) -> str:
    if "sk_live_" in candidate or "pk_live_" in candidate:
        return "SECRET-STRIPE-KEY"
    if re.search(r'\bAKIA[0-9A-Z]{16}\b', candidate):
        return "SECRET-AWS-KEY"
    if re.search(r'\bAIza[0-9A-Za-z\-_]{35}\b', candidate):
        return "SECRET-GOOGLE-API"
    if "hooks.slack.com" in candidate:
        return "SECRET-SLACK-WEBHOOK"
    if "BEGIN" in candidate and "PRIVATE KEY" in candidate:
        return "SECRET-PRIVATEKEY"
    if secrets.is_jwt(candidate):
        return "SECRET-JWT-TOKEN"
    return "SECRET-ASSIGN"


def _mk_resource_finding(rule_id: str,
                         val: str,
                         key: str,
                         rel_path: str,
                         line_no: int,
                         snippet: str,
                         kind: str,
                         sev: str,
                         conf: str,
                         reason: str) -> RM.Finding:
    rule_info = next((r for r in RC.RULES if r["id"] == rule_id), {})
    if kind == "public_client_key":
        if rule_id == "SECRET-STRIPE-KEY" or val.startswith("pk_live_"):
            title = "Stripe publishable client key"
        elif rule_id == "SECRET-GOOGLE-API":
            title = "Hardcoded Google API key"
        elif rule_id == "SECRET-ASSIGN":
            title = "Public client configuration"
        else:
            title = rule_info.get("title") or "Public client configuration"
    else:
        title = rule_info.get("title") or "Hardcoded credential-shaped literal"
    meta = RC.RULE_META.get(rule_id, {})
    remediation = meta.get("remediation", "")
    verify = meta.get("verify", "")
    note = rule_info.get("note", "")

    positive = (kind == "public_client_key") or (rule_id in RC.POSITIVE)
    final_sev = "info" if positive else sev

    redacted_snippet = C.redact(snippet.strip())
    if kind == "credential" and val and val in redacted_snippet:
        redacted_snippet = redacted_snippet.replace(val, "[REDACTED]")

    return RM.Finding(
        rule_id=rule_id,
        title=title,
        severity=final_sev,
        masvs="MASVS-STORAGE-2",
        confidence=conf,
        evidence=f"Hardcoded {kind} in resource file ({reason}); surface: resource",
        location=f"{rel_path}:{line_no}",
        snippet=redacted_snippet[:300],
        cwe="CWE-798",
        description=note,
        impact=note,
        remediation=remediation,
        verify=verify,
        source="static",
        origin="app",
        extra={
            "surface": "resource",
            "positive": positive,
            "key": C.redact(key) if key else None,
            "origin": "app",
        },
    )


_RE_KV_QUOTED = re.compile(r'"([^"\\]{3,64})"\s*[,:]?\s*"?\s*[:=]\s*"([^"\\]{8,})"')
_RE_KV_UNQUOTED = re.compile(r'(?i)\b([A-Za-z0-9_.-]{3,64})\s*[:=]\s*([^\s"\'#;]{8,})')
_RE_FORMAT_SCAN = re.compile(
    r'\b(?:sk_live_[0-9a-zA-Z]{16,}|pk_live_[0-9a-zA-Z]{16,}|AKIA[0-9A-Z]{16}|'
    r'AIza[0-9A-Za-z\-_]{35}|gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,}|'
    r'xox[baprs]-[0-9A-Za-z\-]{10,})\b|'
    r'https://hooks\.slack\.com/services/T[0-9A-Z_]+/B[0-9A-Z_]+/[0-9A-Za-z]+|'
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|BEGIN [A-Z0-9 ]*PRIVATE KEY'
)


def _scan_json_obj(obj, rel_path: str, lines: list[str],
                   findings: list[RM.Finding], seen: set[tuple[str, str]],
                   min_ent: float, min_len: int):
    pairs: list[tuple[str, str]] = []

    def _walk(o, prefix=""):
        if isinstance(o, dict):
            for k, v in o.items():
                p = f"{prefix}.{k}" if prefix else str(k)
                if isinstance(v, str):
                    pairs.append((str(k), v))
                elif isinstance(v, (dict, list)):
                    _walk(v, p)
        elif isinstance(o, list):
            for item in o:
                if isinstance(item, str):
                    pairs.append(("", item))
                elif isinstance(item, (dict, list)):
                    _walk(item, prefix)

    _walk(obj)
    for key, val in pairs:
        kind, sev, conf, reason = secrets.classify(
            val, key_hint=key, min_entropy=min_ent, min_length=min_len
        )
        if kind == "non_secret":
            continue
        rule_id = _resource_rule_id(val)
        line_no = 1
        snippet = f'"{key}": "{val}"' if key else f'"{val}"'
        for idx, line in enumerate(lines, 1):
            if (key and f'"{key}"' in line) or (val in line):
                line_no = idx
                snippet = line
                break
        loc_key = (rule_id, f"{rel_path}:{line_no}")
        if loc_key not in seen:
            seen.add(loc_key)
            findings.append(_mk_resource_finding(
                rule_id, val, key, rel_path, line_no, snippet, kind, sev, conf, reason
            ))


def _scan_text_lines(lines: list[str], fpath: Path, rel_path: str,
                     findings: list[RM.Finding], seen: set[tuple[str, str]],
                     min_ent: float, min_len: int):
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        # Direct format checks
        for fm in _RE_FORMAT_SCAN.finditer(line):
            val = fm.group(0)
            kind, sev, conf, reason = secrets.classify(
                val, min_entropy=min_ent, min_length=min_len
            )
            if kind != "non_secret":
                rule_id = _resource_rule_id(val)
                loc_key = (rule_id, f"{rel_path}:{idx}")
                if loc_key not in seen:
                    seen.add(loc_key)
                    findings.append(_mk_resource_finding(
                        rule_id, val, "", rel_path, idx, line, kind, sev, conf, reason
                    ))
        # Key-value checks
        for m in _RE_KV_QUOTED.finditer(line):
            key, val = m.group(1), m.group(2)
            kind, sev, conf, reason = secrets.classify(
                val, key_hint=key, min_entropy=min_ent, min_length=min_len
            )
            if kind != "non_secret":
                rule_id = _resource_rule_id(val)
                loc_key = (rule_id, f"{rel_path}:{idx}")
                if loc_key not in seen:
                    seen.add(loc_key)
                    findings.append(_mk_resource_finding(
                        rule_id, val, key, rel_path, idx, line, kind, sev, conf, reason
                    ))
        for m in _RE_KV_UNQUOTED.finditer(line):
            key, val = m.group(1), m.group(2)
            kind, sev, conf, reason = secrets.classify(
                val, key_hint=key, min_entropy=min_ent, min_length=min_len
            )
            if kind != "non_secret":
                rule_id = _resource_rule_id(val)
                loc_key = (rule_id, f"{rel_path}:{idx}")
                if loc_key not in seen:
                    seen.add(loc_key)
                    findings.append(_mk_resource_finding(
                        rule_id, val, key, rel_path, idx, line, kind, sev, conf, reason
                    ))


def scan_resources(ap_root: Path, cfg: C.Config | dict | None = None,
                   *, coverage: dict | None = None) -> list[RM.Finding]:
    """Scan assets, raw resources, and XML values for hardcoded credentials.

    Skips binary files, archives, and files exceeding size thresholds.
    Emits findings with source: 'static' and extra['surface'] = 'resource'.
    Resources and assets are merged into a flat namespace during packaging and
    lack package ownership boundaries, so resource findings default to origin 'app'.
    Identical secrets declared across multiple resource variants or locales are
    deduplicated by key and value.
    """
    if not ap_root or not ap_root.exists():
        return []

    c = C.as_config(cfg)
    min_ent, min_len, max_file_bytes, max_total_bytes = _get_secrets_config(cfg=c)

    findings: list[RM.Finding] = []
    seen: set[tuple[str, str]] = set()
    seen_secrets: set[tuple[str, str, str]] = set()  # (rule_id, key, val)
    total_bytes = 0
    binary_skipped = 0
    file_size_skipped = 0

    # 1. Scan res/values*/*.xml (e.g. strings.xml across base, variants, and locales)
    res_dir = ap_root / "res"
    if res_dir.exists():
        xml_files = sorted(res_dir.glob("values*/*.xml"))
        for xml_path in xml_files:
            try:
                text = xml_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            rel_path = str(xml_path.relative_to(ap_root))
            lines = text.splitlines()
            try:
                tree = ET.fromstring(text)
            except Exception:
                continue
            for elem in tree.iter():
                key = elem.get("name") or ""
                val = (elem.text or "").strip()
                if not val:
                    continue
                kind, sev, conf, reason = secrets.classify(
                    val, key_hint=key, min_entropy=min_ent, min_length=min_len
                )
                if kind == "non_secret":
                    continue
                rule_id = _resource_rule_id(val)
                secret_key = (rule_id, key, val)
                if secret_key in seen_secrets:
                    continue
                seen_secrets.add(secret_key)
                line_no = 1
                snippet = f'<{elem.tag} name="{key}">{val}</{elem.tag}>'
                for idx, line in enumerate(lines, 1):
                    if (key and f'name="{key}"' in line) or (val in line):
                        line_no = idx
                        snippet = line
                        break
                loc_key = (rule_id, f"{rel_path}:{line_no}")
                if loc_key not in seen:
                    seen.add(loc_key)
                    findings.append(_mk_resource_finding(
                        rule_id, val, key, rel_path, line_no, snippet, kind, sev, conf, reason
                    ))

    # 2. Scan assets/** and res/raw/**
    scan_dirs = [ap_root / "assets", ap_root / "res" / "raw"]
    cap_reached = False
    for s_dir in scan_dirs:
        if not s_dir.exists() or cap_reached:
            continue
        for fpath in sorted(p for p in s_dir.rglob("*") if p.is_file()):
            rel_path = str(fpath.relative_to(ap_root))
            if _is_binary_resource(fpath):
                C.log(f"skipping binary resource: {rel_path}")
                binary_skipped += 1
                continue
            try:
                f_size = fpath.stat().st_size
            except OSError:
                continue
            if f_size > max_file_bytes:
                C.log(f"skipping resource {rel_path}: size {f_size} exceeds {max_file_bytes} bytes cap")
                file_size_skipped += 1
                continue
            if total_bytes + f_size > max_total_bytes:
                C.log(f"resource scan cap reached ({max_total_bytes} bytes); stopping resource scan")
                cap_reached = True
                break
            total_bytes += f_size
            try:
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue

            lines = content.splitlines()

            if fpath.suffix.lower() == ".json" or content.lstrip().startswith(("{", "[")):
                try:
                    data = json.loads(content)
                    _scan_json_obj(data, rel_path, lines, findings, seen,
                                   min_ent, min_len)
                    continue
                except Exception:
                    pass

            _scan_text_lines(lines, fpath, rel_path, findings, seen, min_ent, min_len)

    cov = _cov_sink(coverage)
    if cov is not None:
        cov["resource_scan"] = {
            "binary_skipped": binary_skipped,
            "file_size_skipped": file_size_skipped,
            "total_cap_reached": cap_reached,
            "file_bytes_limit": max_file_bytes,
            "total_bytes_limit": max_total_bytes,
        }
        if binary_skipped:
            cov.setdefault("notes", []).append(
                f"resource scan skipped {binary_skipped} binary or NUL-byte file(s)"
            )
        if file_size_skipped:
            cov.setdefault("notes", []).append(
                f"resource scan skipped {file_size_skipped} oversized file(s) (> {max_file_bytes} bytes cap)"
            )
        if cap_reached:
            cov.setdefault("notes", []).append(
                f"resource scan truncated at {max_total_bytes} bytes total cap"
            )

    return findings


def annotate_permission_reachability(
    findings: list[RM.Finding] | list[dict],
    declared_permissions: set[str] | list[str] | None,
) -> list[RM.Finding] | list[dict]:
    """Annotate findings whose sensitive API calls require permissions not declared by the app.

    For hard-gated requirements (where the Android platform throws SecurityException when
    the required permission is missing), demote the finding severity to info and record
    the reachability state and explanation. For soft-gated requirements, preserve severity
    and attach the reachability annotation.
    """
    declared = set(declared_permissions or [])
    for f in findings:
        if isinstance(f, dict):
            rule_id = f.get("rule_id")
            if rule_id in RC.PERMISSION_REQUIREMENTS:
                req_perms, gate_type = RC.PERMISSION_REQUIREMENTS[rule_id]
                if not any(p in declared for p in req_perms):
                    short_names = " or ".join(p.split(".")[-1] for p in req_perms)
                    f["reachability"] = "permission_not_declared"
                    f["reachability_annotation"] = f"(unreachable at runtime — no {short_names} declared)"
                    if gate_type == "hard":
                        f["severity"] = "info"
        elif isinstance(f, RM.Finding):
            rule_id = f.rule_id
            if rule_id in RC.PERMISSION_REQUIREMENTS:
                req_perms, gate_type = RC.PERMISSION_REQUIREMENTS[rule_id]
                if not any(p in declared for p in req_perms):
                    short_names = " or ".join(p.split(".")[-1] for p in req_perms)
                    f.reachability = "permission_not_declared"
                    f.reachability_annotation = f"(unreachable at runtime — no {short_names} declared)"
                    if gate_type == "hard":
                        f.severity = "info"
    return findings


def extract_declared_permissions(manifest_data: dict, badging_data: dict | None = None) -> set[str]:
    """Collect declared permissions from decoded manifest data and aapt badging lines."""
    declared = set(manifest_data.get("uses_permissions") or [])
    if badging_data:
        badging_lines = badging_data.get("lines", badging_data)
        if isinstance(badging_lines, dict):
            for key in ("uses-permission", "uses-permission:"):
                for line in (badging_lines.get(key) or []):
                    m = re.search(r"name='([^']+)'", line)
                    if m:
                        declared.add(m.group(1))
    return declared


# --------------------------------------------------------------------------
# Content-addressed artefact cache & analyzer versioning
# --------------------------------------------------------------------------

def _rules_digest() -> str:
    """Compute a short deterministic fingerprint over active static rule tables."""
    code_sig = [
        (
            r.get("id", ""),
            r.get("severity", ""),
            r.get("confidence", ""),
            r.get("glob", ""),
            r.get("regex", ""),
            r.get("min_target_sdk"),
        )
        for r in (RC.RULES + RC.NATIVE_RULES + RC.SMALI_RULES)
    ]
    manifest_sig = [
        (k, (v or {}).get("severity", ""), (v or {}).get("confidence", ""))
        for k, v in sorted(RM.MANIFEST_RULES.items())
    ]
    raw = json.dumps(
        {"code": code_sig, "manifest": manifest_sig},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]


ANALYZER_VERSION = "static/1.0"


def static_analyzer_version() -> str:
    """Return the version identifier included in static artefact cache keys."""
    return f"{ANALYZER_VERSION}+{C.package_version()}+{_rules_digest()}"


def _scan_config_digest(c: C.Config, *, include_sdk_scan: bool) -> str:
    """Hash scan configuration knobs that affect rule execution or finding output."""
    payload = {
        "include_sdk_scan": bool(include_sdk_scan),
        "native_enabled": bool(c.get("native.enabled", True)),
        "skip_thirdparty_paths": list(c.get("scan.skip_thirdparty_paths", []) or []),
        "thirdparty_weight": c.get("scan.thirdparty_weight", 0.5),
        "sdk_findings_cap": c.get("scan.sdk_findings_cap", 20),
        "secrets": dict(c.get("scan.secrets", {}) or {}),
        "evidence_locations": C.evidence_locations_cap(cfg=c),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _inv_cache_digest(inv: dict) -> str:
    """Hash inventory properties used by manifest/signing rules."""
    payload = {
        "sha256": str(inv.get("sha256") or ""),
        "package": str(inv.get("package") or ""),
        "cert": inv.get("cert") or {},
        "badging": inv.get("badging") or {},
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _tree_file_hashes(entry_dir: Path) -> tuple[dict[str, str], bool]:
    """Hash every regular file in cached ``apktool/`` and ``jadx/`` trees."""
    hashes: dict[str, str] = {}
    for sub in ("apktool", "jadx"):
        root = entry_dir / sub
        if root.is_symlink():
            return hashes, True
        if not root.is_dir():
            continue
        for cur_root, dirs, files in os.walk(root, followlinks=False):
            cur = Path(cur_root)
            for dname in sorted(dirs):
                if (cur / dname).is_symlink():
                    return hashes, True
            for fname in sorted(files):
                fp = cur / fname
                if fp.is_symlink():
                    return hashes, True
                if fp.is_file():
                    hashes[fp.relative_to(entry_dir).as_posix()] = C.sha256_file(fp)
    return dict(sorted(hashes.items())), False


def _cache_artefact_hashes(entry_dir: Path) -> dict[str, str]:
    """Compute SHA-256 digests for integrity-checked files inside a cache entry."""
    hashes: dict[str, str] = {}
    for rel in ("static.json", "apktool/AndroidManifest.xml", "tree.sha256"):
        p = entry_dir / rel
        if p.is_file():
            hashes[rel] = C.sha256_file(p)
    return hashes


def _verify_cache_trees(entry_dir: Path, cache_key: str) -> bool:
    """Verify every file under cached ``apktool/`` and ``jadx/`` matches ``tree.sha256``."""
    manifest = C.read_json(entry_dir / "tree.sha256")
    if not isinstance(manifest, dict) or any(
        not isinstance(k, str) or not isinstance(v, str) for k, v in manifest.items()
    ):
        C.warn(f"static cache integrity check failed for {cache_key[:16]}... (tree.sha256); invalidating")
        return False
    actual, saw_symlink = _tree_file_hashes(entry_dir)
    if saw_symlink:
        C.warn(f"static cache integrity check failed for {cache_key[:16]}... (symlink); invalidating")
        return False
    if set(actual.keys()) != set(manifest.keys()):
        C.warn(f"static cache integrity check failed for {cache_key[:16]}... (tree file set); invalidating")
        return False
    for rel, expected_digest in manifest.items():
        if actual.get(rel) != expected_digest:
            C.warn(f"static cache integrity check failed for {cache_key[:16]}... ({rel}); invalidating")
            return False
    return True


def _lookup_and_restore_cache(
    *,
    cache_root: Path,
    cache_key: str,
    apk_sha256: str,
    tool_versions: dict[str, str],
    analyzer_ver: str,
) -> dict | None:
    """Validate and load a cached entry under ``cache_lock`` without modifying app dir yet."""
    entry_dir = cache_root / cache_key
    with C.cache_lock(cache_root):
        meta_path = entry_dir / "meta.json"
        if not meta_path.is_file():
            return None
        meta = C.read_json(meta_path)
        if not isinstance(meta, dict):
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None
        if (
            meta.get("apk_sha256") != apk_sha256
            or meta.get("tool_versions") != tool_versions
            or meta.get("analyzer_version") != analyzer_ver
            or meta.get("decompile_status") == "skipped"
        ):
            return None

        art_hashes = meta.get("artefact_hashes")
        if (
            not isinstance(art_hashes, dict)
            or "static.json" not in art_hashes
            or "tree.sha256" not in art_hashes
        ):
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None
        resolved_entry = entry_dir.resolve()
        for rel, expected_digest in art_hashes.items():
            rel_s = str(rel)
            rel_p = Path(rel_s)
            if not rel_s or rel_p.is_absolute() or ".." in rel_p.parts:
                C.warn(f"static cache integrity check failed for {cache_key[:16]}... ({rel}); invalidating")
                shutil.rmtree(entry_dir, ignore_errors=True)
                return None
            f = entry_dir / rel_p
            cur_p = entry_dir
            symlink_parent = False
            for part in rel_p.parts[:-1]:
                cur_p = cur_p / part
                if cur_p.is_symlink():
                    symlink_parent = True
                    break
            try:
                inside_entry = f.resolve().is_relative_to(resolved_entry)
            except OSError:
                inside_entry = False
            if (
                symlink_parent
                or f.is_symlink()
                or not inside_entry
                or not f.is_file()
                or C.sha256_file(f) != expected_digest
            ):
                C.warn(f"static cache integrity check failed for {cache_key[:16]}... ({rel}); invalidating")
                shutil.rmtree(entry_dir, ignore_errors=True)
                return None

        if not _verify_cache_trees(entry_dir, cache_key):
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None

        if meta.get("has_apktool") and not (entry_dir / "apktool" / "AndroidManifest.xml").is_file():
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None
        if meta.get("has_jadx") and not (entry_dir / "jadx" / "sources").is_dir():
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None

        static_doc = C.read_json(entry_dir / "static.json")
        if not isinstance(static_doc, dict) or not isinstance(static_doc.get("findings"), list):
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None

        C.touch_cache_entry(entry_dir)
        return {"entry_dir": entry_dir, "meta": meta, "static": static_doc}


def _restore_cached_trees(entry_dir: Path, base: Path, meta: dict) -> bool:
    """Copy missing decoded/decompiled trees from cache entry into ``base``."""
    need_ap = bool(meta.get("has_apktool"))
    need_jd = bool(meta.get("has_jadx"))
    with C.cache_lock(entry_dir.parent):
        if not entry_dir.is_dir():
            return False
        cached_ap = entry_dir / "apktool"
        dest_ap = base / "apktool"
        if need_ap and not (dest_ap / "AndroidManifest.xml").is_file():
            if not cached_ap.is_dir() or not (cached_ap / "AndroidManifest.xml").is_file():
                return False
            if dest_ap.exists():
                shutil.rmtree(dest_ap, ignore_errors=True)
            shutil.copytree(cached_ap, dest_ap, symlinks=False, dirs_exist_ok=True)
        cached_jd = entry_dir / "jadx"
        dest_jd = base / "jadx"
        if need_jd and not (dest_jd / "sources").is_dir():
            if not cached_jd.is_dir() or not (cached_jd / "sources").is_dir():
                return False
            if dest_jd.exists():
                shutil.rmtree(dest_jd, ignore_errors=True)
            shutil.copytree(cached_jd, dest_jd, symlinks=False, dirs_exist_ok=True)
    if need_ap and not (base / "apktool" / "AndroidManifest.xml").is_file():
        return False
    if need_jd and not (base / "jadx" / "sources").is_dir():
        return False
    return True


def _store_static_cache(
    *,
    cache_root: Path,
    cache_key: str,
    cfg: C.Config,
    out: dict,
    base: Path,
    meta_extra: dict,
) -> None:
    """Atomically write decoded/decompiled trees and static results into ``work/.cache/<key>/``."""
    cache_root.mkdir(parents=True, exist_ok=True)
    stage_dir = cache_root / f".tmp_{cache_key}_{os.getpid()}_{threading.get_ident()}"
    shutil.rmtree(stage_dir, ignore_errors=True)
    stage_dir.mkdir(parents=True, exist_ok=True)
    try:
        src_ap = base / "apktool"
        has_apktool = False
        if (src_ap / "AndroidManifest.xml").is_file():
            shutil.copytree(src_ap, stage_dir / "apktool", symlinks=True, dirs_exist_ok=True)
            has_apktool = True

        src_jd = base / "jadx"
        has_jadx = False
        if meta_extra.get("decompile_status") in ("ok", "partial") and (src_jd / "sources").is_dir():
            shutil.copytree(src_jd, stage_dir / "jadx", symlinks=True, dirs_exist_ok=True)
            has_jadx = True

        C._atomic_write_json(stage_dir / "static.json", out)
        tree_hashes, saw_symlink = _tree_file_hashes(stage_dir)
        if saw_symlink:
            raise ValueError("refusing to cache tree containing symbolic links")
        C._atomic_write_json(stage_dir / "tree.sha256", tree_hashes)
        art_hashes = _cache_artefact_hashes(stage_dir)
        size_bytes = C._cache_tree_size(stage_dir)
        cc = C.cache_config(cfg=cfg)
        max_bytes = int(cc["max_bytes"])
        if max_bytes > 0 and size_bytes > max_bytes:
            C.warn(
                f"skipping static cache store ({cache_key[:16]}...): "
                f"entry size {size_bytes}B exceeds max_bytes {max_bytes}B"
            )
            shutil.rmtree(stage_dir, ignore_errors=True)
            return

        with C.cache_lock(cache_root):
            lru_ns = C._next_lru_ns(cache_root)
            meta = {
                "schema_version": "1.0",
                "cache_key": cache_key,
                "has_apktool": has_apktool,
                "has_jadx": has_jadx,
                "artefact_hashes": art_hashes,
                "size_bytes": size_bytes,
                "created_at": C.now_iso(),
                "last_accessed_at": C.now_iso(),
                "last_accessed_ns": lru_ns,
                **meta_extra,
            }
            C._atomic_write_json(stage_dir / "meta.json", C.redact_data(meta))
            dest = cache_root / cache_key
            trash = None
            if dest.exists():
                trash = cache_root / f".tmp_old_{cache_key}_{os.getpid()}_{threading.get_ident()}"
                shutil.rmtree(trash, ignore_errors=True)
                os.replace(str(dest), str(trash))
            os.replace(str(stage_dir), str(dest))
            if trash and trash.exists():
                shutil.rmtree(trash, ignore_errors=True)
            C._evict_cache_lru_unlocked(
                cache_root,
                max_entries=int(cc["max_entries"]),
                max_bytes=max_bytes,
                preserve={cache_key},
            )
    except Exception as exc:
        C.warn(f"could not store static cache entry ({cache_key[:16]}...): {exc}")
        shutil.rmtree(stage_dir, ignore_errors=True)


def _is_sha256_hex(val: object) -> bool:
    return isinstance(val, str) and bool(re.fullmatch(r"[0-9a-fA-F]{64}", val.strip()))


def _stale_hash_mismatch(dir_path: Path, apk_sha256: str) -> bool:
    if not apk_sha256:
        return False
    d_inv = C.read_json(dir_path / "inventory.json") or {}
    d_stat = C.read_json(dir_path / "static.json") or {}
    prev_sha = d_inv.get("sha256") or d_stat.get("hash") or ""
    return _is_sha256_hex(prev_sha) and str(prev_sha).strip().lower() != apk_sha256.lower()


def _wipe_stale_work_dir(
    dir_path: Path,
    *,
    cfg: C.Config,
    prev_path: str | None = None,
    unlink_marker: bool = True,
    unlink_static: bool = False,
) -> None:
    shutil.rmtree(dir_path / "apktool", ignore_errors=True)
    shutil.rmtree(dir_path / "jadx", ignore_errors=True)
    (dir_path / "inventory.json").unlink(missing_ok=True)
    if unlink_static:
        (dir_path / "static.json").unlink(missing_ok=True)
    if unlink_marker:
        (dir_path / "apk.path").unlink(missing_ok=True)
    if prev_path:
        C.remove_work_index_entry(prev_path, slug=dir_path.name, workdir=C.work_dir(cfg=cfg), cfg=cfg)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def analyse_apk(apk: Path, skip_decompile: bool = False,
                include_sdk_sources: bool | None = None,
                cfg: C.Config | dict | None = None) -> dict:
    cov_markers: dict = {"notes": []}
    cov_token = _ACTIVE_COVERAGE.set(cov_markers)
    cfg_token = _ACTIVE_CFG.set(C.as_config(cfg))
    try:
        return _analyse_apk_impl(
            apk,
            skip_decompile=skip_decompile,
            include_sdk_sources=include_sdk_sources,
            cfg=cfg,
            cov_markers=cov_markers,
        )
    finally:
        _ACTIVE_CFG.reset(cfg_token)
        _ACTIVE_COVERAGE.reset(cov_token)


def _record_static_manifest(
    base: Path,
    *,
    apk_sha256: str,
    started: float,
    cfg: C.Config,
    cache_info: dict,
    tool_versions: dict[str, str],
) -> None:
    if _EXTERNAL_STAGE_RECORDER.get():
        return
    duration = round(max(0.0, time.monotonic() - started), 6)
    budget = C.stage_budget("static", cfg=cfg, default=1800.0)
    artefacts = ["static.json", "inventory.json"]
    art_hashes = C.hash_stage_artefacts(base, artefacts)
    if apk_sha256:
        art_hashes["apk"] = apk_sha256
    C.record_stage_status(
        base,
        "static",
        "ok",
        artefacts=artefacts,
        duration_sec=duration,
        budget_sec=budget,
        budget_exceeded=bool(budget is not None and duration > budget),
        cache=cache_info,
        tool_versions=tool_versions,
        artefact_hashes=art_hashes,
        cfg=cfg,
    )


def _analyse_apk_impl(apk: Path, skip_decompile: bool = False,
                      include_sdk_sources: bool | None = None,
                      cfg: C.Config | dict | None = None,
                      cov_markers: dict | None = None) -> dict:
    started = time.monotonic()
    apk = Path(apk)
    if cov_markers is None:
        cov_markers = {"notes": []}
    c = C.as_config(cfg)
    if include_sdk_sources is None:
        effective_sdk_scan = bool(c.get("scan.include_sdk_scan", False))
    else:
        effective_sdk_scan = bool(include_sdk_sources)

    apk_sha256 = ""
    if apk.is_file():
        try:
            apk_sha256 = C.sha256_file(apk)
        except OSError:
            apk_sha256 = ""

    cc = C.cache_config(cfg=c)
    cache_enabled = (
        bool(cc["enabled"])
        and bool(apk_sha256)
        and int(cc["max_entries"]) != 0
        and int(cc["max_bytes"]) != 0
    )
    tool_versions = C.resolve_tool_versions(cfg=c, tools=("apktool", "jadx"))
    analyzer_ver = static_analyzer_version()
    scan_cfg_digest = _scan_config_digest(c, include_sdk_scan=effective_sdk_scan)
    cache_key = C.compute_cache_key(
        apk_sha256=apk_sha256 or "none",
        tool_versions=tool_versions,
        analyzer_version=analyzer_ver,
    )
    cache_root = C.cache_dir(cfg=c)

    cached_hit = None
    if cache_enabled and not skip_decompile:
        cached_hit = _lookup_and_restore_cache(
            cache_root=cache_root,
            cache_key=cache_key,
            apk_sha256=apk_sha256,
            tool_versions=tool_versions,
            analyzer_ver=analyzer_ver,
        )

    base = C.workdir_for(apk, cfg=c)
    stem_dir = C.work_dir(cfg=c) / C.slugify(apk.stem)
    resolved_apk = str(apk.resolve())
    # A directory last used for a *different* APK (different path or different
    # APK content hash at the same path) must not lend us its inventory,
    # decoded/decompiled trees, or package name: wipe the stale artefacts and
    # fall back to the stem dir so the package is re-learned from this APK's
    # own manifest (and results land under the new package's slug).
    prev_path = ""
    if (base / "apk.path").exists():
        prev_path = (base / "apk.path").read_text(encoding="utf-8", errors="replace").strip()
    base_path_mismatch = bool(prev_path and prev_path != resolved_apk)
    base_hash_mismatch = _stale_hash_mismatch(base, apk_sha256)
    if base_path_mismatch or base_hash_mismatch:
        _wipe_stale_work_dir(
            base,
            cfg=c,
            prev_path=(prev_path or resolved_apk),
            unlink_marker=True,
            unlink_static=base_hash_mismatch,
        )
        if base != stem_dir:
            base = stem_dir
    if stem_dir != base and _stale_hash_mismatch(stem_dir, apk_sha256):
        stem_prev = ""
        if (stem_dir / "apk.path").exists():
            stem_prev = (stem_dir / "apk.path").read_text(encoding="utf-8", errors="replace").strip()
        _wipe_stale_work_dir(
            stem_dir,
            cfg=c,
            prev_path=(stem_prev or resolved_apk),
            unlink_marker=True,
            unlink_static=True,
        )
    inv = C.read_json(base / "inventory.json") or C.read_json(stem_dir / "inventory.json") or {}
    pkg = inv.get("package")
    if not pkg and cached_hit is not None:
        cached_pkg = str(cached_hit["meta"].get("package") or "").strip()
        if cached_pkg and not cached_pkg.startswith("unknown."):
            pkg = cached_pkg
            inv = {**inv, "package": pkg}
    ap = None
    if not pkg and cached_hit is None:
        # decode first, learn package from the manifest, then populate inventory
        decoded0 = decode(apk, base / "apktool")
        if decoded0 is None and "decode" not in cov_markers:
            cov_markers["decode"] = "failed"
        ap = decoded0 or base / "apktool"
        md0 = parse_manifest(ap / "AndroidManifest.xml")
        pkg = md0.get("package_attr")
        if pkg:
            inv = {**inv, "package": pkg}
            new_base = C.work_dir(cfg=c) / C.slugify(pkg)
            if new_base != base:
                nb_prev = ""
                if (new_base / "apk.path").exists():
                    nb_prev = (new_base / "apk.path").read_text(encoding="utf-8", errors="replace").strip()
                nb_path_mismatch = bool(nb_prev and nb_prev != resolved_apk)
                nb_hash_mismatch = _stale_hash_mismatch(new_base, apk_sha256)
                if nb_path_mismatch or nb_hash_mismatch:
                    _wipe_stale_work_dir(
                        new_base,
                        cfg=c,
                        prev_path=(nb_prev or resolved_apk),
                        unlink_marker=True,
                        unlink_static=nb_hash_mismatch,
                    )
                    inv = {"package": pkg}
                new_base.mkdir(parents=True, exist_ok=True)
                if ap and ap.exists() and not (new_base / "apktool").exists():
                    try:
                        shutil.move(str(ap), str(new_base / "apktool"))
                        ap = new_base / "apktool"
                    except Exception:
                        old_ap = ap
                        decoded = decode(apk, new_base / "apktool")
                        if decoded is not None and old_ap != decoded and old_ap.exists():
                            shutil.rmtree(old_ap, ignore_errors=True)
                        ap = decoded or (new_base / "apktool")
                base = new_base
    slug = C.slugify(pkg or apk.stem)
    base = C.work_dir(cfg=c) / slug
    base.mkdir(parents=True, exist_ok=True)
    prev_path = ""
    if (base / "apk.path").exists():
        prev_path = (base / "apk.path").read_text(encoding="utf-8", errors="replace").strip()
    fin_path_mismatch = bool(prev_path and prev_path != resolved_apk)
    fin_hash_mismatch = _stale_hash_mismatch(base, apk_sha256)
    if fin_path_mismatch or fin_hash_mismatch:
        _wipe_stale_work_dir(
            base,
            cfg=c,
            prev_path=(prev_path or resolved_apk),
            unlink_marker=False,
            unlink_static=fin_hash_mismatch,
        )
        inv = {}
        # The inventory-derived package belongs to the previous APK too;
        # without this reset the fresh manifest's package is ignored below
        # and this run's results are mis-attributed to the old package.
        if cached_hit is None:
            pkg = None
            ap = None
    (base / "apk.path").write_text(resolved_apk, encoding="utf-8")
    C.update_work_index(apk, base, cfg=c)
    # full inventory (certs, badging) is required by the report stage
    if not inv.get("cert") or (apk_sha256 and inv.get("sha256") and inv.get("sha256") != apk_sha256):
        from . import inventory as INV

        try:
            full = INV.inventory(apk, cfg=c)
            inv = full or inv
        except Exception as exc:
            C.warn(f"inventory unavailable: {exc}")

    reused_decode = False
    reused_decompile = False
    reused_findings = False

    if cached_hit is not None:
        meta = cached_hit["meta"]
        if not _restore_cached_trees(cached_hit["entry_dir"], base, meta):
            C.warn(
                f"static cache entry ({cache_key[:16]}...) unavailable during restore; "
                "falling back to cold analysis"
            )
            cached_hit = None

    if cached_hit is not None:
        meta = cached_hit["meta"]
        if not pkg:
            pkg = str(meta.get("package") or "") or None
        if meta.get("decode_status") == "ok" or (base / "apktool" / "AndroidManifest.xml").is_file():
            cov_markers["decode"] = "ok"
            reused_decode = True
        else:
            cov_markers["decode"] = meta.get("decode_status", "ok")
            reused_decode = True

        dec_state = str(meta.get("decompile_status") or "ok")
        cov_markers["decompile"] = dec_state
        if meta.get("decompile_error_files"):
            cov_markers["decompile_error_files"] = meta["decompile_error_files"]
        if meta.get("decompile_notes"):
            cov_markers["notes"].extend(meta["decompile_notes"])
        reused_decompile = True

        if stem_dir != base and stem_dir.exists():
            try:
                stem_dir.rmdir()
            except OSError:
                pass

        inv_digest_now = _inv_cache_digest(inv)
        if (
            meta.get("scan_config_digest") == scan_cfg_digest
            and meta.get("inv_digest") == inv_digest_now
            and str(base.resolve()) == str(meta.get("base_dir") or "")
        ):
            reused_findings = True
            cached_static = copy.deepcopy(cached_hit["static"])
            cache_info = {
                "enabled": True,
                "hit": True,
                "reused_decode": True,
                "reused_decompile": True,
                "reused_findings": True,
                "key": cache_key,
                "tool_versions": tool_versions,
                "analyzer_version": analyzer_ver,
                "reason": "cache_hit",
            }
            cached_static["apk"] = str(apk)
            if pkg:
                cached_static["package"] = pkg
            if inv.get("sha256") and not cached_static.get("hash"):
                cached_static["hash"] = inv.get("sha256")
            cached_static["cache"] = cache_info
            cached_static["generated_at"] = C.now_iso()
            out = C.redact_data(cached_static)
            C.write_json(base / "static.json", out)
            framework_out = out.get("framework") or detect_framework(base / "apktool")
            C.write_json(base / "inventory.json", C.redact_data({**inv, "package": out.get("package", pkg), "framework": framework_out}))
            _record_static_manifest(
                base,
                apk_sha256=apk_sha256,
                started=started,
                cfg=c,
                cache_info=cache_info,
                tool_versions=tool_versions,
            )
            C.log(
                f"static cache hit ({cache_key[:16]}...): skipped decode+decompile, "
                f"reused {len(out.get('findings') or [])} finding(s)"
            )
            return out

        # Scan config, inventory, or base path changed: reuse decoded/decompiled trees
        # cleanly without re-running apktool or jadx, then refresh findings.
        ap = base / "apktool"
        jd = base / "jadx"
        C.log(f"static cache hit ({cache_key[:16]}...): skipped decode+decompile, re-scanning cached trees")
    else:
        if not ap or not (base / "apktool").exists():
            decoded1 = decode(apk, base / "apktool")
            if decoded1 is not None:
                cov_markers["decode"] = "ok"
            elif "decode" not in cov_markers:
                cov_markers["decode"] = "failed"
            ap = decoded1 or base / "apktool"
        else:
            ap = base / "apktool"
            if cov_markers.get("decode") != "failed":
                cov_markers["decode"] = "ok"
        if stem_dir != base and stem_dir.exists():
            try:
                stem_dir.rmdir()
            except OSError:
                pass
        jd = base / "jadx"

    md = parse_manifest(ap / "AndroidManifest.xml")
    if md.get("unparsed"):
        cov_markers["manifest_unparsed"] = True
        cov_markers["notes"].append("AndroidManifest.xml could not be parsed cleanly")
    if not pkg:
        pkg = md.get("package_attr") or f"unknown.{slug}"
    # SDK fallback from aapt badging when decoded manifest omits uses-sdk
    badging = (inv.get("badging") or {}).get("lines", {})
    if md.get("sdk") and not md["sdk"].get("targetSdkVersion") and badging.get("targetSdkVersion"):
        md["sdk"]["targetSdkVersion"] = badging["targetSdkVersion"][0]
    if md.get("sdk") and not md["sdk"].get("minSdkVersion") and badging.get("sdkVersion"):
        md["sdk"]["minSdkVersion"] = badging["sdkVersion"][0]
    netcfg = _netcfg_findings(ap / "res" if (ap / "res").exists() else ap)
    framework = detect_framework(ap)
    C.log(f"framework: {framework['name']}"
           + (f" ({framework['language']}, via {', '.join(framework['evidence'])})"
              if framework.get("evidence") else ""))
    findings: list[RM.Finding] = []
    if cached_hit is None:
        if not skip_decompile:
            dec_res = decompile(apk, jd)
            if dec_res is None and "decompile" not in cov_markers:
                cov_markers["decompile"] = "failed"
        else:
            cov_markers["decompile"] = "skipped"
    src = jd / "sources"
    # targetSdkVersion gates platform-specific rules (e.g. RECEIVER_NOT_EXPORTED)
    try:
        target_sdk = int(str(md.get("sdk", {}).get("targetSdkVersion") or 0) or 0)
    except ValueError:
        target_sdk = 0
    findings += manifest_findings(md, netcfg, src if src.exists() else None, inv=inv)
    framework_finding = _framework_finding(framework)
    if framework_finding:
        findings.append(framework_finding)
    paths_finding = _paths_finding(ap, md)
    if paths_finding:
        findings.append(paths_finding)
    backup_finding = _backup_rules_finding(ap, md)
    if backup_finding:
        findings.append(backup_finding)
        for f in findings:
            if f.rule_id == "MANIFEST-ALLOWBACKUP":
                f.evidence += f" (custom backup rules defined in {backup_finding.location})"
                f.extra["backup_rules_configured"] = True
    signing_finding = _signing_scheme_finding(inv)
    if signing_finding:
        findings.append(signing_finding)
    java_root = src if src.exists() else jd
    java_files = [p for p in java_root.rglob("*.java") if not (p.name == "R.java" or p.name.startswith("R$") or p.name == "BuildConfig.java")] if java_root.exists() else []
    if java_files:
        cov_markers["code_engine"] = "jadx"
        if cov_markers.get("decompile") == "skipped":
            cov_markers["decompile"] = "reused"
        code_findings = scan_code(
            java_root,
            target_sdk=target_sdk or None,
            app_package=pkg or "",
            include_sdk_sources=effective_sdk_scan,
            cfg=c,
        )
        findings += code_findings
        undecompiled_smali = _find_undecompiled_smali(ap, java_root)
        if undecompiled_smali:
            smali_extra = scan_smali(
                ap,
                app_package=pkg or "",
                include_sdk_sources=effective_sdk_scan,
                cfg=c,
                files=undecompiled_smali,
            )
            if smali_extra:
                cov_markers["code_engine"] = "jadx+smali"
                cov_markers["fallback"] = "partial_smali"
                cov_markers["partial_smali_files"] = len(undecompiled_smali)
                cov_markers["notes"].append(
                    f"scanned {len(undecompiled_smali)} undecompiled smali class(es) omitted from jadx output"
                )
                # Merge canonical rule findings by (rule_id, context, origin, sdk_package)
                # so partial smali fallback never double-counts findings already found in jadx.
                existing_by_key = {
                    (
                        f.rule_id,
                        f.extra.get("context", ""),
                        f.origin,
                        f.sdk_package,
                    ): f
                    for f in code_findings
                }
                cap = _evidence_locations_cap(cfg=c)
                for sf in smali_extra:
                    k = (sf.rule_id, sf.extra.get("context", ""), sf.origin, sf.sdk_package)
                    if k in existing_by_key:
                        target = existing_by_key[k]
                        prev_occ = int(target.extra.get("occurrences", 1) or 1)
                        add_occ = int(sf.extra.get("occurrences", 1) or 1)
                        target.extra["occurrences"] = prev_occ + add_occ
                        merged_locs = list(target.extra.get("locations") or []) + list(sf.extra.get("locations") or [])
                        target.extra["locations"] = merged_locs[:cap]
                        target.extra["locations_truncated"] = target.extra.get("locations_truncated", False) or (len(merged_locs) > cap)
                        target.locations_truncated = bool(target.extra["locations_truncated"])
                    else:
                        findings.append(sf)
    else:
        # jadx produced no Java sources (protected APK or decompile failure);
        # fall back to apktool smali so code coverage is not silently lost.
        C.warn(f"no decompiled Java sources under {java_root}; scanning smali instead")
        cov_markers["code_engine"] = "smali"
        cov_markers["fallback"] = "smali"
        cov_markers["notes"].append("jadx produced no Java sources; fell back to smali scan")
        smali_findings = scan_smali(
            ap,
            app_package=pkg or "",
            include_sdk_sources=effective_sdk_scan,
            cfg=c,
        )
        findings += smali_findings
        if not smali_findings:
            C.warn("smali scan produced nothing either; code-level rules did not run")
            cov_markers["smali_empty"] = True
            cov_markers["notes"].append("smali fallback produced no findings; code-level coverage may be incomplete")
    findings += scan_native(ap / "lib", cfg=c)
    findings += scan_resources(ap, cfg=c)
    declared_perms = extract_declared_permissions(md, inv.get("badging"))
    if md.get("unparsed") and not declared_perms:
        C.warn("manifest unparsed and no badging permissions available; skipping permission reachability gating")
    else:
        annotate_permission_reachability(findings, declared_perms)
    # flat dicts
    flat = [f.as_dict() for f in findings]
    for f in flat:
        f.update(f.pop("extra", {}) or {})
    flat = SC.adapt_findings(C.redact_data(flat), engine="static", apk_sha256=str(inv.get("sha256") or ""))
    # Deduplicate notes preserving order.
    cov_markers["notes"] = list(dict.fromkeys(cov_markers.get("notes") or []))

    if not cache_enabled:
        cache_reason = "disabled" if not cc["enabled"] or int(cc["max_entries"]) == 0 or int(cc["max_bytes"]) == 0 else "no_apk_file"
    elif skip_decompile:
        cache_reason = "skip_decompile"
    elif cached_hit is not None:
        cache_reason = "cache_hit_artefacts_rescan"
    else:
        cache_reason = "cold_miss"

    cache_info = {
        "enabled": cache_enabled,
        "hit": bool(cached_hit is not None),
        "reused_decode": reused_decode,
        "reused_decompile": reused_decompile,
        "reused_findings": False,
        "key": cache_key,
        "tool_versions": tool_versions,
        "analyzer_version": analyzer_ver,
        "reason": cache_reason,
    }
    out = json.loads(json.dumps(C.redact_data({
        "schema_version": SC.SCHEMA_VERSION,
        "package": pkg, "apk": str(apk), "hash": inv.get("sha256") or apk_sha256 or None,
        "framework": framework,
        "include_sdk_scan": effective_sdk_scan,
        "manifest": md, "netcfg": netcfg, "findings": flat,
        "counts": _tally(flat),
        "coverage": cov_markers,
        "cache": cache_info,
        "generated_at": C.now_iso(),
    }), default=str))
    C.write_json(base / "static.json", out)
    C.write_json(base / "inventory.json", C.redact_data({**inv, "package": pkg, "framework": framework}))

    if cache_enabled and not skip_decompile and (ap / "AndroidManifest.xml").is_file():
        decompile_notes = [
            n for n in (cov_markers.get("notes") or [])
            if "jadx partial decompilation" in n
        ]
        _store_static_cache(
            cache_root=cache_root,
            cache_key=cache_key,
            cfg=c,
            out=out,
            base=base,
            meta_extra={
                "apk_sha256": apk_sha256,
                "package": pkg,
                "tool_versions": tool_versions,
                "analyzer_version": analyzer_ver,
                "scan_config_digest": scan_cfg_digest,
                "inv_digest": _inv_cache_digest(inv),
                "base_dir": str(base.resolve()),
                "decode_status": cov_markers.get("decode", "ok"),
                "decompile_status": cov_markers.get("decompile", "ok"),
                "decompile_error_files": cov_markers.get("decompile_error_files", 0),
                "decompile_notes": decompile_notes,
            },
        )

    _record_static_manifest(
        base,
        apk_sha256=apk_sha256,
        started=started,
        cfg=c,
        cache_info=cache_info,
        tool_versions=tool_versions,
    )
    return out


def _tally(flat: list[dict]) -> dict:
    t: dict = {}
    for f in flat:
        sev = f.get("severity", "info")
        t[sev] = t.get(sev, 0) + 1
    return t
