"""AndroidManifest.xml parsing and manifest-driven detection.

Covers network-security-config parsing, release-build detection, launcher/
export analysis, framework fingerprinting, FileProvider paths, allowBackup
rules, and signing-scheme checks."""
from __future__ import annotations

import datetime
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from . import android_permissions as AP
from . import common as C
from . import rules_manifest as RM
from . import schema as SC

from .static_common import (
    NS,
    _effective_cfg,
    _file_has_screen_protection,
    _has_code_pinning,
    _has_flag_secure,
    _mk,
)


_SENSITIVE_ACTIVITY_RE = re.compile(
    r'(?:login|signin|sign_?in|auth|oauth|sso|otp|mfa|2fa|pin|passcode|password|pay|payment|checkout|wallet|card|bank|transfer|vault|secret|biometric)',
    re.I,
)


def _find_unprotected_sensitive_activities(
    mf: dict, java_src: Path | None, pkg: str,
) -> tuple[list[str], list[str]]:
    """Return (all_sensitive_activities, sensitive_activities_with_unprotected_source)."""
    all_sens: list[str] = []
    unprotected: list[str] = []
    for comp in mf.get("components", []):
        if not comp.get("tag", "").startswith("activity"):
            continue
        cname = str(comp.get("name") or "").strip()
        if not cname or not _SENSITIVE_ACTIVITY_RE.search(cname):
            continue
        all_sens.append(cname)
        if java_src and Path(java_src).exists():
            norm = SC.normalize_class_name(cname, package=pkg)
            rel_base = norm.replace(".", "/")
            for ext in (".java", ".kt"):
                cand = Path(java_src) / f"{rel_base}{ext}"
                if cand.is_file() and not _file_has_screen_protection(cand):
                    unprotected.append(cname)
                    break
    return all_sens, unprotected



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
        root = C.safe_xml_parse(manifest).getroot()
    except Exception as exc:
        data["unparsed"] = True
        data["error"] = str(exc)
        return data

    data["shared_user_id"] = _attr(root, "sharedUserId")

    app = root.find("application")
    data["app_permission"] = _attr(app, "permission") if app is not None else None
    if app is not None:
        for flag in ("debuggable", "allowBackup", "usesCleartextTraffic",
                     "networkSecurityConfig", "requestLegacyExternalStorage",
                     "fullBackupContent", "dataExtractionRules", "permission"):
            v = _attr(app, flag)
            if v is not None:
                data["flags"][flag] = v

    sdkel = root.find("uses-sdk")
    if sdkel is not None:
        sdk_vals: dict[str, str | None] = {
            k: sdkel.get(NS + k) for k in ("minSdkVersion", "targetSdkVersion")
        }
    else:
        # Decoded manifests may omit uses-sdk; inventory badging fills this in.
        sdk_vals = {"minSdkVersion": None, "targetSdkVersion": None}
    data["sdk"] = dict(sdk_vals)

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

    def _provider_default_exported() -> bool:
        # <provider> has its own export default, independent of intent
        # filters: the platform parser exports by default only while the
        # application's targetSdkVersion is below 17 (JELLY_BEAN_MR1); from
        # 17 on the default is not exported.  A missing, unparsable or
        # implausible target SDK (the platform never emits values outside the
        # positive version range) keeps the conservative not-exported reading
        # so reachability is never invented from a broken declaration.
        try:
            target = int(sdk_vals.get("targetSdkVersion") or 0)
        except (TypeError, ValueError):
            return False
        return 0 < target < 17

    comp_tags = ("activity", "activity-alias", "service", "receiver", "provider")
    # NB: ElementPath has no "|" union operator, so filter explicitly.
    comps = [el for el in (app if app is not None else root) if el.tag in comp_tags]
    for el in comps:
        enabled_attr = _attr(el, "enabled")
        enabled = enabled_attr != "false"
        exported_attr = _attr(el, "exported")
        filters = el.findall("intent-filter")
        if exported_attr is not None:
            exported = exported_attr == "true"
        elif el.tag == "provider":
            exported = _provider_default_exported()
        elif filters:
            # Manifest-declared default: before targetSdk 31 a filtered
            # component without android:exported really is reachable by other
            # apps; on 31+ the platform refuses the implicit default, which
            # MANIFEST-EXPLICIT-EXPORT reports.  `exported` here models the
            # declaration, not the platform-effective value.
            exported = True
        else:
            exported = False
        intent_filters = []
        for f in filters:
            actions = [_attr(a, "name") for a in f.findall("action") if _attr(a, "name")]
            categories = [_attr(cat, "name") for cat in f.findall("category") if _attr(cat, "name")]
            data_els = f.findall("data")
            _DATA_KEYS = (
                "scheme", "host", "port", "path", "pathPrefix", "pathPattern",
                "pathSuffix", "pathAdvancedPattern", "mimeType",
                "query", "queryPrefix", "queryPattern", "querySuffix", "queryAdvancedPattern",
                "fragment", "fragmentPrefix", "fragmentPattern", "fragmentSuffix", "fragmentAdvancedPattern",
            )
            data_entries = []
            for d in data_els:
                de = {}
                for k in _DATA_KEYS:
                    val = _attr(d, k)
                    if val is not None:
                        de[k] = val
                if de:
                    data_entries.append(de)
            uri_groups: list[dict[str, Any]] = []
            for g in f.findall("uri-relative-filter-group"):
                allow_attr = _attr(g, "allow")
                allow = (allow_attr or "true").lower() != "false"
                g_data = []
                for gd_el in g.findall("data"):
                    gde = {}
                    for k in _DATA_KEYS:
                        val = _attr(gd_el, k)
                        if val is not None:
                            gde[k] = val
                    if gde:
                        g_data.append(gde)
                uri_groups.append({"allow": allow, "data": g_data})
            schemes = [(_attr(d, "scheme"), _attr(d, "host")) for d in data_els]
            for ug in uri_groups:
                for gde in ug["data"]:
                    if gde.get("scheme"):
                        schemes.append((gde.get("scheme"), gde.get("host")))
            f_entry: dict[str, Any] = {
                "actions": actions,
                "categories": categories,
                "schemes": schemes,
                "data_entries": data_entries,
                "has_data": bool(data_els or uri_groups),
                "auto_verify": _attr(f, "autoVerify") == "true",
            }
            if uri_groups:
                f_entry["uri_relative_filter_groups"] = uri_groups
            intent_filters.append(f_entry)
        entry = {
            "tag": el.tag,
            "name": _attr(el, "name"),
            "exported": exported,
            "exported_attr": exported_attr,
            "has_filters": bool(filters),
            "intent_filters": intent_filters,
            "permission": _attr(el, "permission"),
            "readPermission": _attr(el, "readPermission"),
            "writePermission": _attr(el, "writePermission"),
            "targetActivity": _attr(el, "targetActivity"),
            "grantUriPermissions": _attr(el, "grantUriPermissions"),
            "launchMode": _attr(el, "launchMode"),
            "taskAffinity": _attr(el, "taskAffinity"),
            "allowTaskReparenting": _attr(el, "allowTaskReparenting"),
            "foregroundServiceType": _attr(el, "foregroundServiceType"),
            "authorities": _attr(el, "authorities"),
            "schemes": [s for f_it in intent_filters for s in f_it.get("schemes", [])],
        }
        if enabled_attr is not None:
            entry["enabled"] = enabled
            entry["enabled_attr"] = enabled_attr
        if el.tag == "provider":
            # FileProvider declares its <paths> resource through meta-data using
            # android:resource (standard) or android:value (synthetic/legacy),
            # so expose whichever is populated for <paths> cross-referencing.
            entry["metadata"] = [
                {"name": _attr(m, "name"), "value": _attr(m, "value") or _attr(m, "resource")}
                for m in el.findall("meta-data")
            ]
            path_perms = []
            for pp in el.findall("path-permission"):
                pp_doc = {
                    k: _attr(pp, k)
                    for k in ("path", "pathPrefix", "pathPattern", "permission", "readPermission", "writePermission")
                    if _attr(pp, k) is not None
                }
                if pp_doc:
                    path_perms.append(pp_doc)
            if path_perms:
                entry["path_permissions"] = path_perms
            grant_uris = []
            for gu in el.findall("grant-uri-permission"):
                gu_doc = {
                    k: _attr(gu, k)
                    for k in ("path", "pathPrefix", "pathPattern")
                    if _attr(gu, k) is not None
                }
                if gu_doc:
                    grant_uris.append(gu_doc)
            if grant_uris:
                entry["grant_uri_permissions"] = grant_uris
        else:
            metas = [{"name": _attr(m, "name"), "value": _attr(m, "value")}
                     for m in el.findall("meta-data")]
            if metas:
                entry["metadata"] = metas
        data["components"].append(entry)
        if exported and enabled:
            for f_it in entry["intent_filters"]:
                f_groups = f_it.get("uri_relative_filter_groups") or []
                for (s, h) in f_it.get("schemes", []):
                    if not s:
                        continue
                    dl_doc: dict[str, Any] = {"component": entry["name"], "type": el.tag, "scheme": s, "host": h}
                    if f_groups:
                        dl_doc["uri_relative_filter_groups"] = f_groups
                    data["deeplinks"].append(dl_doc)
    data["custom_perms"] = data["permissions_declared"]
    data["package_attr"] = root.get("package") or _attr(root, "package")
    return data


def _netcfg_attr(el, name):
    """Resource XML uses un-namespaced attributes (unlike AndroidManifest)."""
    value = el.get(name)
    return value if value is not None else el.get(NS + name)


def _pinset_issues(f: Path, pinset: ET.Element, hosts: list[str]) -> list[dict]:
    """Evaluate one <pin-set> element: presence plus digest/expiration weaknesses."""
    issues: list[dict] = []
    expiration = _netcfg_attr(pinset, "expiration")
    pins = [(_netcfg_attr(p, "digest") or "", _netcfg_attr(p, "expiration"))
            for p in pinset.findall("pin")]
    if not (pins or pinset.findall("pin")):
        return issues
    issues.append({"file": str(f), "issue": "pin-set present",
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
        issues.append({
            "file": str(f),
            "issue": f"pin-set weakness ({'; '.join(weaknesses)})",
            "host": ",".join(hosts),
            "tag": "pin_strength",
            "severity": sev,
            "weaknesses": weaknesses,
        })
    return issues


def _netcfg_findings(resroot: Path) -> list[dict]:
    out = []
    files = []
    if resroot.exists():
        for p in sorted(resroot.rglob("*.xml")):
            if "network_security_config" in p.name:
                files.append(p)
            elif p.parent.name == "xml":
                try:
                    r = C.safe_xml_parse(p).getroot()
                    if r.tag == "network-security-config":
                        files.append(p)
                except Exception:
                    pass
    files = sorted(set(files))
    for f in files:
        try:
            root = C.safe_xml_parse(f).getroot()
        except Exception:
            continue
        base = root.find("base-config")
        base_cleartext = _netcfg_attr(base, "cleartextTrafficPermitted") if base is not None else None
        if base_cleartext == "true":
            out.append({"file": str(f), "issue": "base-config cleartextTrafficPermitted=true"})
        if base is not None and base_cleartext == "false":
            # An explicit base-config prohibition can contradict a manifest
            # cleartext attribute; record it (tagged, never scored as a
            # weakness) so manifest_findings can resolve which value governs.
            out.append({"file": str(f), "issue": "base-config cleartextTrafficPermitted=false",
                        "tag": "cleartext_disabled"})
        if base is not None:
            # Pin-sets may guard the base config too, not only domain configs.
            for pinset in base.findall("pin-set"):
                out.extend(_pinset_issues(f, pinset, []))

        # domain-config elements nest: a child config inherits its parent's
        # cleartextTrafficPermitted unless it sets its own, and can carry its
        # own pin-set, so both are evaluated recursively per config.
        def _walk_domain(dc: ET.Element, inherited: str | None) -> None:
            own = _netcfg_attr(dc, "cleartextTrafficPermitted")
            effective = own if own is not None else inherited
            hosts = [d.text for d in dc.findall("domain") if d.text]
            if effective == "true":
                if own == "true":
                    out.append({"file": str(f), "issue": "domain-config cleartextTrafficPermitted=true",
                                "host": ",".join(hosts)})
                elif inherited == "true" and base_cleartext != "true":
                    # Inherited from a parent domain-config (a permissive
                    # base-config is already reported once, globally).
                    out.append({"file": str(f),
                                "issue": "domain-config inherits cleartextTrafficPermitted=true",
                                "host": ",".join(hosts)})
            for pinset in dc.findall("pin-set"):
                out.extend(_pinset_issues(f, pinset, hosts))
            for child in dc.findall("domain-config"):
                _walk_domain(child, effective)

        for dc in root.findall("domain-config"):
            _walk_domain(dc, base_cleartext if base_cleartext == "true" else None)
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


def debuggable_state(mf: dict | None) -> bool | None:
    """Tri-state debuggability of the build.

    ``True`` when the manifest explicitly sets ``android:debuggable="true"``,
    ``False`` when it sets ``"false"`` or omits the attribute (the platform
    default), and ``None`` when debuggability cannot be determined (an
    unparsed manifest or an unrecognised attribute value).  Debug-only
    network-security-config sections are honoured exactly when this is
    ``True``, independent of the APK's signing scheme.
    """
    if not isinstance(mf, dict) or mf.get("unparsed"):
        return None
    flags = mf.get("flags")
    if not isinstance(flags, dict):
        # An unreadable flags container is unknown, not the platform default:
        # claiming non-debuggability here could silence an active
        # debug-override finding.
        return None
    value = flags.get("debuggable")
    if value == "true":
        return True
    if value in (None, "false"):
        return False
    return None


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


def _filter_emits_deeplink(filt: dict) -> bool:
    """True when a filter carries scheme data, so MANIFEST-DEEPLINK covers its exposure."""
    return any(s for s, _ in (filt.get("schemes") or []))


def _has_hidden_secondary_filter(comp: dict) -> bool:
    """True when a launcher-exempt component also declares a separate filter
    that is neither a launcher filter nor a scheme-bearing deeplink filter.

    The launcher exemption covers only the MAIN/LAUNCHER entry point; a
    scheme-bearing sibling filter is reported by MANIFEST-DEEPLINK, but a
    secondary filter with neither a launcher role nor schemes makes the
    component invocable by other apps with no remaining exemption.
    """
    if not is_launcher_exempt(comp):
        return False
    return any(
        not is_launcher_filter(f) and not _filter_emits_deeplink(f)
        for f in (comp.get("intent_filters") or [])
    )


def _is_component_enabled(comp: dict) -> bool:
    """Return False when a manifest component explicitly sets ``android:enabled="false"``."""
    return comp.get("enabled") is not False and comp.get("enabled_attr") != "false"


def manifest_findings(mf: dict, netcfg: list[dict], java_src: Path | None = None,
                      inv: dict | None = None,
                      *, cfg: C.Config | dict | None = None,
                      code_roots: list[Path] | None = None) -> list[RM.Finding]:
    active_cfg = _effective_cfg(cfg)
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
    elif "allowBackup" not in flags and not mf.get("unparsed"):
        # The attribute's absence leaves the platform default (backup enabled)
        # in force, but whether data is actually extractable depends on the
        # device's backup transport, OEM backup policy and the user's backup
        # settings, none of which the manifest can prove - so this stays
        # informational/potential configuration context, never a medium
        # exposure claim.
        F.append(_mk(
            "MANIFEST-ALLOWBACKUP",
            "potential",
            "android:allowBackup is not declared; the platform default keeps "
            "backup enabled, but actual extraction additionally depends on the "
            "device backup transport, OEM backup policy and user backup "
            "settings (and on targetSdk>=31 on any dataExtractionRules the app "
            "configures), so extractable data is not proven",
            severity="info",
        ))
    if mf.get("shared_user_id"):
        F.append(_mk(
            "MANIFEST-SHARED-USER-ID",
            "confirmed",
            f'android:sharedUserId="{mf["shared_user_id"]}" declared on <manifest>',
            location="AndroidManifest.xml",
            extra={"shared_user_id": mf["shared_user_id"]},
        ))
    netsec_ref = str(flags.get("networkSecurityConfig") or "").strip()
    cleartext_disabled_by_cfg = any(n.get("tag") == "cleartext_disabled" for n in netcfg)
    if flags.get("usesCleartextTraffic") == "true":
        if netsec_ref and target >= 24 and cleartext_disabled_by_cfg:
            # On API 24+ the network security config overrides the manifest
            # attribute, and the config explicitly disables cleartext: record
            # the contradiction as configuration context instead of a
            # confirmed cleartext defect.
            F.append(_mk(
                "MANIFEST-CLEARTEXT",
                "potential",
                f'android:usesCleartextTraffic="true" is contradicted by '
                f'networkSecurityConfig ({netsec_ref}), which the platform honours instead '
                f'on targetSdkVersion={target} and which disables cleartext for its '
                f'configured domains; no cleartext traffic is proven',
                severity="info",
            ))
        else:
            F.append(_mk("MANIFEST-CLEARTEXT", "confirmed", 'android:usesCleartextTraffic="true"'))
    elif (
        target and target < 28
        and "usesCleartextTraffic" not in flags
        and not netsec_ref
        and not cleartext_disabled_by_cfg
    ):
        # Before API 28 cleartext HTTP is permitted by default; without any
        # configuring attribute or network security config this is effective
        # configuration context, not evidence that HTTP traffic occurs.  An
        # explicit android:usesCleartextTraffic="false" disables it at any
        # level, so it never reaches this branch.
        F.append(_mk(
            "MANIFEST-CLEARTEXT",
            "potential",
            f"targetSdkVersion={target} with no android:usesCleartextTraffic and no "
            f"networkSecurityConfig: the platform default permits cleartext HTTP "
            f"(configuration context; no cleartext traffic is proven)",
            severity="info",
        ))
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
    app_perm = str(flags.get("permission") or mf.get("app_permission") or "").strip() or None

    # Build the set of permissions that are actually declared or platform-known,
    # so an undeclared <application android:permission> is not treated as a
    # guard (which would silently suppress MANIFEST-EXPORTED-NO-PERM for all
    # exported components).  parse_manifest keeps permissions_declared and
    # custom_perms identical; direct callers may pass only the latter.
    _declared_perm_raw = mf.get("permissions_declared") or mf.get("custom_perms") or []
    _declared_perm_names = {
        str(p.get("name") or "").strip()
        for p in _declared_perm_raw
        if isinstance(p, dict) and str(p.get("name") or "").strip()
    }
    _declared_perm_names |= {
        str(p).strip() for p in (mf.get("uses_permissions") or [])
        if str(p).strip()
    }
    _app_perm_is_valid = (
        app_perm is not None
        and (
            app_perm in _declared_perm_names
            or app_perm.startswith("android.permission.")
        )
    )

    _declared_perm_levels = {
        str(p.get("name") or "").strip(): (str(p.get("protectionLevel") or "").strip().lower() or "normal")
        for p in _declared_perm_raw
        if isinstance(p, dict) and str(p.get("name") or "").strip()
    }

    def _guard_level(perm: str) -> str:
        """Protection level of a guard permission via the shared evaluator.

        The evaluator prefers the reviewed platform data over the app's own
        declarations, so a re-declared platform permission name cannot
        masquerade as a stronger guard than the platform defines.
        """
        return AP.classify(perm, _declared_perm_levels, set(), "")[0] or ""

    def _effective_guard(c: dict) -> str | None:
        if c.get("permission"):
            return str(c["permission"])
        if c.get("tag") == "provider" and c.get("readPermission") and c.get("writePermission"):
            r_perm = str(c["readPermission"]).strip()
            w_perm = str(c["writePermission"]).strip()
            # Match reachability graph semantics: any normal-level direction leaves the provider weakly guarded.
            if AP.is_weak_normal_level(_guard_level(r_perm)) or AP.is_weak_normal_level(_guard_level(w_perm)):
                return None
            return f"{r_perm}+{w_perm}"
        return app_perm if _app_perm_is_valid else None

    def _weak_split_provider(c: dict) -> tuple[str, str] | None:
        """(read, write) when a fully permission-split provider is weakly guarded.

        Mirrors the reachability graph: when both directions carry their own
        permission and any direction is normal-level, the provider is
        guarded but not strongly — the normal direction admits every
        requesting app.
        """
        if c.get("tag") != "provider":
            return None
        r_perm = str(c.get("readPermission") or "").strip()
        w_perm = str(c.get("writePermission") or "").strip()
        if not (r_perm and w_perm):
            return None
        if AP.is_weak_normal_level(_guard_level(r_perm)) or AP.is_weak_normal_level(_guard_level(w_perm)):
            return (r_perm, w_perm)
        return None

    def _platform_normal_guard(c: dict) -> str | None:
        """Guard name when a component's effective guard is a platform normal permission.

        Normal protectionLevel permissions are granted automatically at
        install time, so such a guard does not gate other apps.  Custom
        permissions are excluded here (their per-component linkage is
        reported by MANIFEST-WEAK-PERM-GUARD through _custom_normal_guard,
        while the declaration itself stays with MANIFEST-CUSTOM-PERM), and
        partially permission-guarded providers keep their own read/write
        handling.
        """
        perm = str(c.get("permission") or "").strip()
        if not perm:
            if c.get("tag") == "provider" and (c.get("readPermission") or c.get("writePermission")):
                return None
            perm = str(app_perm or "").strip()
        if not perm or not AP.is_platform(perm):
            return None
        return perm if AP.is_weak_normal_level(_guard_level(perm)) else None

    def _custom_normal_guard(c: dict) -> str | None:
        """Guard name when a component's effective guard is an app-declared
        normal-level custom permission.

        Such a guard is granted to every requesting app at install time, so
        the component is not gated by signer identity; the affected component
        is reported here instead of staying silent behind the declaration-level
        MANIFEST-CUSTOM-PERM finding (which is never duplicated).
        """
        perm = str(c.get("permission") or "").strip()
        if not perm:
            if c.get("tag") == "provider" and (c.get("readPermission") or c.get("writePermission")):
                return None
            perm = str(app_perm or "").strip()
        if not perm or AP.is_platform(perm):
            return None
        return perm if AP.is_weak_normal_level(_guard_level(perm)) else None

    exported = [c for c in mf.get("components", []) if c.get("exported") and _is_component_enabled(c)]
    unguarded = [
        c for c in exported
        if not _effective_guard(c)
        and (not is_launcher_exempt(c) or _has_hidden_secondary_filter(c))
        # A fully split provider with a normal-level direction is weakly
        # guarded, not unguarded — the weak-guard rule reports it.
        and not _weak_split_provider(c)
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
        evidence = (
            f'{c.get("tag", "component")} {c.get("name", "unknown")} is exported and '
            f'declares no android:permission'
        )
        if _has_hidden_secondary_filter(c):
            secondary_actions = sorted({
                a for f in c.get("intent_filters", [])
                if not is_launcher_filter(f) and not _filter_emits_deeplink(f)
                for a in (f.get("actions") or [])
            })
            action_note = f" ({', '.join(secondary_actions[:3])})" if secondary_actions else ""
            evidence += (
                f'; the launcher entry is exempt, but a secondary intent-filter'
                f'{action_note} is invocable by other apps without the launcher exemption'
            )
        F.append(_mk(
            "MANIFEST-EXPORTED-NO-PERM",
            "confirmed",
            evidence,
            severity="high" if c.get("tag") in ("provider", "service") else "medium",
            location="AndroidManifest.xml",
            **({"extra": comp_extra} if comp_extra else {}),
        ))
    for c in exported:
        weak_perm = _platform_normal_guard(c)
        weak_split = _weak_split_provider(c)
        custom_weak = (
            _custom_normal_guard(c) if not weak_perm and not weak_split else None
        )
        if not weak_perm and not weak_split and not custom_weak:
            continue
        if is_launcher_exempt(c) and not _has_hidden_secondary_filter(c):
            continue
        if weak_split:
            r_perm, w_perm = weak_split
            guard_desc = (
                f'separate read (`{r_perm}`) and write (`{w_perm}`) permissions including a '
                f'normal-level guard, which is granted automatically to every requesting app'
            )
        elif custom_weak:
            inherited_note = (
                " (inherited via <application android:permission>)"
                if not str(c.get("permission") or "").strip()
                else ""
            )
            guard_desc = (
                f'app-declared normal protectionLevel permission `{custom_weak}`{inherited_note}, '
                f'which is granted automatically to every requesting app; the declaration '
                f'itself is reported separately by the custom-permission finding'
            )
        else:
            inherited_note = (
                " (inherited via <application android:permission>)"
                if not str(c.get("permission") or "").strip()
                else ""
            )
            guard_desc = (
                f'normal protectionLevel permission `{weak_perm}`{inherited_note}, which is '
                f'granted automatically to every requesting app'
            )
        comp_cls = SC.normalize_class_name(str(c.get("name") or ""), package=pkg_manifest)
        comp_extra = {}
        if comp_cls:
            comp_extra = {
                "cls": comp_cls,
                "smali_class": SC.to_smali_class(comp_cls),
                "component": str(c.get("name") or ""),
            }
        F.append(_mk(
            "MANIFEST-WEAK-PERM-GUARD",
            "confirmed",
            f'{c.get("tag", "component")} {c.get("name", "unknown")} is exported and guarded by '
            f'{guard_desc}; callers are not gated by signer identity',
            severity="high" if c.get("tag") in ("provider", "service") else "medium",
            location="AndroidManifest.xml",
            **({"extra": comp_extra} if comp_extra else {}),
        ))
    inv_exported = [c for c in exported if not _implicit_export(c)]
    if inv_exported:
        launcher_exempt = [
            c.get("name") for c in inv_exported
            if is_launcher_exempt(c) and not _has_hidden_secondary_filter(c) and c.get("name")
        ]

        def _comp_status(c: dict) -> str:
            if _effective_guard(c):
                return "(guarded)"
            if is_launcher_exempt(c) and not _has_hidden_secondary_filter(c):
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

    applink_mismatches = []
    for comp in mf.get("components", []):
        cname = str(comp.get("name") or "unknown")
        for f in comp.get("intent_filters", []):
            if not f.get("auto_verify"):
                continue
            scheme_pairs = [(s or "", h or "") for (s, h) in f.get("schemes", []) if s]
            issues: list[str] = []
            if any(s == "http" for s, _ in scheme_pairs):
                issues.append("accepts cleartext http:// scheme under autoVerify=\"true\"")
            if any(s in ("http", "https") and h.strip() in ("", "*") for s, h in scheme_pairs):
                issues.append("missing or bare wildcard host under autoVerify=\"true\"")
            if scheme_pairs and not any(s in ("http", "https") for s, _ in scheme_pairs):
                issues.append("declares autoVerify=\"true\" on non-web scheme without HTTPS domain")
            if issues:
                applink_mismatches.append({
                    "component": cname,
                    "schemes": [s for s, _ in scheme_pairs],
                    "hosts": [h or "*" for _, h in scheme_pairs],
                    "issues": issues,
                })
    if applink_mismatches:
        F.append(_mk(
            "MANIFEST-APPLINK-MISMATCH",
            "confirmed",
            "; ".join(f"{m['component']}: {', '.join(m['issues'])}" for m in applink_mismatches),
            location="AndroidManifest.xml",
            extra={"applink_mismatches": applink_mismatches},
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

    bad = [
        n for n in netcfg
        if n["issue"] != "pin-set present"
        and n.get("tag") not in ("pin_strength", "cleartext_disabled")
    ]
    pins = [n for n in netcfg if n["issue"] == "pin-set present"]
    if bad:
        debug_state = debuggable_state(mf)
        # Only issues inside <debug-overrides> take effect, and only while the
        # app is actually debuggable — a property of the manifest flag, not of
        # the signing scheme.  User trust anchors declared in
        # base-config/domain-config are honoured on release builds too and
        # never downgraded.
        gated = [n for n in bad if n.get("tag") == "debug_overrides"]
        hard = [n for n in bad if n.get("tag") != "debug_overrides"]
        if hard:
            sev = "high" if any("user" in n["issue"] or "cleartext" in n["issue"] for n in hard) else "medium"
        elif debug_state is True:
            sev = "high"
        elif debug_state is False:
            sev = "info"
        else:
            # Debuggability undetermined: keep the previous conservative
            # pairing with the signing-based release estimate.
            sev = "info" if is_release_build(mf, inv) else "high"
        overrides = {}
        if debug_state is False and gated:
            overrides["extra"] = {"debug_only_issues": [n["issue"] for n in gated]}
        F.append(_mk(
            "MANIFEST-NETSEC-CFG",
            "confirmed",
            "; ".join(f'{n["issue"]} ({n["file"]})' for n in bad),
            severity=sev,
            location=bad[0].get("file", "res/xml/network_security_config.xml"),
            **overrides,
        ))
    # code_roots=None preserves direct-caller fallback to java_src; an explicit
    # empty list means no Java/Kotlin/Smali surface was scanned, so suppress
    # MANIFEST-NO-PINNING.
    pin_roots = (
        [r for r in code_roots if r is not None]
        if code_roots is not None
        else ([java_src] if java_src else [])
    )
    if pins:
        F.append(_mk(
            "MANIFEST-PINNING",
            "confirmed",
            "; ".join(p.get("host") or "pinned" for p in pins),
            location="res/xml/",
            extra={"positive": True},
        ))
    elif pin_roots and not any(
        _has_code_pinning(
            code_root,
            app_package=str(mf.get("package_attr") or ""),
            cfg=active_cfg,
        )
        for code_root in pin_roots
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
    if 0 < target < 24 and not flags.get("networkSecurityConfig"):
        F.append(_mk(
            "MANIFEST-USER-CA-LEGACY-SDK",
            "confirmed",
            f"targetSdkVersion={target} (< 24) trusts user-installed CAs without networkSecurityConfig",
            location="AndroidManifest.xml",
            extra={"target_sdk": target},
        ))

    if java_src:
        all_sens, unprotected_sens = _find_unprotected_sensitive_activities(mf, java_src, pkg_manifest)
        if not _has_flag_secure(
            java_src,
            app_package=str(mf.get("package_attr") or ""),
            cfg=active_cfg,
        ):
            ev = "no FLAG_SECURE in decompiled sources"
            extra_fs: dict = {}
            if all_sens:
                ev += f"; sensitive activities without screen-capture protection: {', '.join(all_sens)}"
                extra_fs["sensitive_activities"] = all_sens
            F.append(_mk("MANIFEST-FLAG-SECURE", "potential", ev, **({"extra": extra_fs} if extra_fs else {})))
        elif unprotected_sens:
            F.append(_mk(
                "MANIFEST-FLAG-SECURE",
                "likely",
                f"sensitive activities lack FLAG_SECURE or setRecentsScreenshotEnabled(false): {', '.join(unprotected_sens)}",
                extra={"sensitive_activities": unprotected_sens, "partial_coverage": True},
            ))

    bad_providers = [
        c for c in mf.get("components", [])
        if c.get("tag") == "provider"
        and c.get("exported")
        and _is_component_enabled(c)
        and c.get("grantUriPermissions") == "true"
        and not _effective_guard(c)
    ]
    for p in bad_providers:
        pname = str(p.get("name") or "")
        pcls = SC.normalize_class_name(pname, package=pkg_manifest)
        p_extra = {"component": pname, "cls": pcls} if pname else {}
        F.append(_mk(
            "MANIFEST-EXPORTED-PROVIDER-PATH",
            "confirmed",
            f'Provider {pname or "unknown"} is exported with grantUriPermissions="true" and no permission guard',
            location="AndroidManifest.xml",
            **({"extra": p_extra} if p_extra else {}),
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
        media_evidence = []
        if media_services:
            media_evidence.append("services: " + "; ".join(
                str(c.get("name") or "unknown") for c in media_services))
        if media_permission:
            media_evidence.append("requests android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION")
        F.append(_mk(
            "PLAT-MEDIA-PROJECTION",
            "confirmed",
            "MediaProjection capability declared (" + ", ".join(media_evidence) + ")",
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
            element = C.safe_xml_parse(f).getroot()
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

    Confirmed exposure requires a provider whose meta-data actually references
    the resource; a <paths> XML no provider points at is unreachable through
    any FileProvider and stays an informational lead instead.
    """
    entries = _paths_findings(root)
    if not entries:
        return None
    refs = _provider_paths_refs(mf)
    referenced: list[tuple[dict, str]] = []
    orphans: list[dict] = []
    for entry in entries:
        provider = refs.get(f"@xml/{Path(entry['file']).stem}")
        if provider:
            referenced.append((entry, provider))
        else:
            orphans.append(entry)
    lines = []
    for entry, provider in referenced:
        lines.append(
            f"{entry['file']}: {entry['issue']} (path=\"{entry['path']}\") — declared by {provider}"
        )
    for entry in orphans:
        lines.append(
            f"{entry['file']}: {entry['issue']} (path=\"{entry['path']}\") — "
            f"no provider references this resource"
        )
    if referenced:
        return _mk(
            "MANIFEST-FILEPROVIDER-PATHS",
            "confirmed",
            "; ".join(lines),
            severity=C.max_sev([entry["severity"] for entry, _ in referenced]),
            location=referenced[0][0]["file"],
            extra={
                "fileprovider_paths": entries,
                "unreferenced_paths": orphans,
                "provider_referenced": True,
            },
        )
    return _mk(
        "MANIFEST-FILEPROVIDER-PATHS",
        "potential",
        "; ".join(lines),
        severity="info",
        location=entries[0]["file"],
        extra={
            "fileprovider_paths": entries,
            "unreferenced_paths": orphans,
            "provider_referenced": False,
        },
    )


def _backup_rule_sections(elem: ET.Element) -> list[dict]:
    """Split one parsed backup-rules file into per-section include/exclude sets.

    ``<full-backup-content>`` has a single implicit section; a
    ``<data-extraction-rules>`` file is evaluated per transport
    (``<cloud-backup>``, ``<device-transfer>``), with any rule declared
    directly under the root kept as an unscoped section.  A section mode is
    ``allowlist`` when it declares ``<include>`` entries (only the listed data
    is backed up), ``denylist`` when it declares only ``<exclude>`` entries
    (everything except the listed data is backed up), and ``none`` when it
    declares nothing (the back up everything default).
    """

    def _collect(node: ET.Element) -> tuple[list[str], list[str]]:
        includes: list[str] = []
        excludes: list[str] = []
        for tag in node.iter():
            clean_tag = tag.tag.split("}")[-1]
            if clean_tag not in ("include", "exclude"):
                continue
            dom = (tag.get("domain") or tag.get(NS + "domain") or "").strip()
            pth = (tag.get("path") or tag.get(NS + "path") or "").strip()
            item = f"{dom or 'all'}:{pth or '/'}"
            (includes if clean_tag == "include" else excludes).append(item)
        return includes, excludes

    root_tag = elem.tag.split("}")[-1]
    sections: list[dict] = []
    if root_tag == "data-extraction-rules":
        for child in elem:
            child_tag = child.tag.split("}")[-1]
            if child_tag in ("cloud-backup", "device-transfer"):
                includes, excludes = _collect(child)
                sections.append({
                    "section": child_tag,
                    "mode": "allowlist" if includes else ("denylist" if excludes else "none"),
                    "includes": includes,
                    "excludes": excludes,
                })
        unscoped_includes, unscoped_excludes = [], []
        for child in elem:
            child_tag = child.tag.split("}")[-1]
            if child_tag in ("include", "exclude"):
                dom = (child.get("domain") or child.get(NS + "domain") or "").strip()
                pth = (child.get("path") or child.get(NS + "path") or "").strip()
                item = f"{dom or 'all'}:{pth or '/'}"
                if child_tag == "include":
                    unscoped_includes.append(item)
                else:
                    unscoped_excludes.append(item)
        if unscoped_includes or unscoped_excludes:
            sections.append({
                "section": "unscoped",
                "mode": "allowlist" if unscoped_includes else "denylist",
                "includes": unscoped_includes,
                "excludes": unscoped_excludes,
            })
        if not sections:
            sections.append({"section": "unspecified", "mode": "none",
                             "includes": [], "excludes": []})
    else:
        includes, excludes = _collect(elem)
        sections.append({
            "section": root_tag or "full-backup-content",
            "mode": "allowlist" if includes else ("denylist" if excludes else "none"),
            "includes": includes,
            "excludes": excludes,
        })
    return sections


def _backup_rules_finding(root: Path | None, mf: dict) -> RM.Finding | None:
    if not root or not Path(root).exists():
        return None
    flags = mf.get("flags", {})
    sdk = mf.get("sdk") or {}
    try:
        target = int(sdk.get("targetSdkVersion") or 0)
    except ValueError:
        target = 0
    allow_backup = flags.get("allowBackup") == "true"

    def _attr_ref(k: str) -> str | None:
        v = flags.get(k)
        return v.split("/")[-1].replace(".xml", "") if v and v.startswith("@xml/") else None

    candidates = []
    for k in ("fullBackupContent", "dataExtractionRules"):
        stem = _attr_ref(k)
        if stem:
            candidates.append((k, stem))
    if not candidates:
        return None

    # Which attribute actually governs the backup: on API 31+ the platform
    # honours dataExtractionRules and ignores fullBackupContent, and on older
    # targets dataExtractionRules does not exist yet.
    governing = None
    if target >= 31:
        governing = "dataExtractionRules" if _attr_ref("dataExtractionRules") else "fullBackupContent"
    else:
        governing = "fullBackupContent" if _attr_ref("fullBackupContent") else "dataExtractionRules"

    res_dir = Path(root) / "res"
    if not res_dir.exists():
        res_dir = Path(root)
    reports = []
    first_file = ""
    parsed_rules = []
    total_meaningful_excludes = 0
    by_attribute: dict[str, list[dict]] = {}
    for attr_name, xml_stem in candidates:
        matches = list(res_dir.glob(f"**/{xml_stem}.xml"))
        for xml_file in matches:
            try:
                tree = C.safe_xml_parse(xml_file)
                elem = tree.getroot()
            except Exception:
                continue
            rel_file = str(xml_file.relative_to(root))
            if not first_file:
                first_file = rel_file
            sections = _backup_rule_sections(elem)
            meaningful_excludes = [
                item
                for sec in sections
                for item in sec["excludes"]
                if item not in ("all:/",)
            ]
            total_meaningful_excludes += len(meaningful_excludes)
            summary = (
                f"{rel_file} ({attr_name}): "
                + "; ".join(
                    f"{sec['section']} [{sec['mode']}] "
                    f"{len(sec['includes'])} includes [{', '.join(sec['includes'][:5])}], "
                    f"{len(sec['excludes'])} excludes [{', '.join(sec['excludes'][:5])}]"
                    for sec in sections
                )
            )
            reports.append(summary)
            record: dict[str, Any] = {
                "file": rel_file,
                "attribute": attr_name,
                "governing": attr_name == governing,
                "includes": [i for sec in sections for i in sec["includes"]],
                "excludes": [e for sec in sections for e in sec["excludes"]],
                "meaningful_excludes": meaningful_excludes,
                "sections": sections,
            }
            parsed_rules.append(record)
            by_attribute.setdefault(attr_name, []).append(record)
    if not reports:
        return None

    # Hardening verdict per governing file and section: only an <include>
    # allowlist restricts the backup; a lone <exclude> leaves every unlisted
    # path extractable, and one section's restriction never covers another
    # transport's default.
    unhardened_reasons: list[str] = []
    governing_records = by_attribute.get(governing) or []
    if target >= 31 and governing == "fullBackupContent":
        unhardened_reasons.append(
            "targetSdk>=31 configures fullBackupContent without dataExtractionRules"
        )
    elif target < 31 and governing == "dataExtractionRules":
        unhardened_reasons.append(
            "dataExtractionRules requires targetSdk>=31; the platform ignores it"
        )
    elif not governing_records:
        unhardened_reasons.append(f"the governing {governing} resource could not be parsed")
    else:
        for record in governing_records:
            sections = record["sections"] or [{"section": "unspecified", "mode": "none"}]
            if governing == "dataExtractionRules":
                for transport in ("cloud-backup", "device-transfer"):
                    sec = next((s for s in sections if s["section"] == transport), None)
                    if sec is None:
                        unhardened_reasons.append(
                            f"{record['file']}: no <{transport}> section declared "
                            f"(that transport keeps the back up everything default)"
                        )
                    elif sec["mode"] != "allowlist":
                        unhardened_reasons.append(
                            f"{record['file']}: <{transport}> declares no <include> allowlist "
                            f"({sec['mode']}); data outside the rules remains extractable"
                        )
            else:
                sec = sections[0]
                if sec["mode"] != "allowlist":
                    unhardened_reasons.append(
                        f"{record['file']}: no <include> allowlist configured ({sec['mode']}); "
                        f"data outside the rules remains extractable"
                    )

    hardened = not unhardened_reasons
    sev = "info" if hardened else ("medium" if allow_backup else "info")
    evidence = "; ".join(reports)
    if unhardened_reasons:
        evidence += f" ({'; '.join(unhardened_reasons)})"

    return _mk(
        "MANIFEST-BACKUP-RULES",
        "confirmed",
        evidence,
        severity=sev,
        location=first_file or "res/xml/",
        positive=hardened,
        extra={
            "backup_rules": parsed_rules,
            "backup_hardening": "hardened" if hardened else "unrestricted",
            "governing_attribute": governing,
            "meaningful_excludes": total_meaningful_excludes,
            **({"positive": True} if hardened else {}),
        },
    )


def _signing_scheme_finding(inv: dict) -> RM.Finding | None:
    cert = inv.get("cert") or {}
    if not cert:
        return None
    # A scheme verdict requires a completed signature verification.  When
    # verification failed or no tool could run, the certificate record carries
    # the failure state and no scheme list, so neither a legacy nor a modern
    # signing finding may be inferred from it.
    if str(cert.get("verification") or "") not in ("", "verified"):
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
