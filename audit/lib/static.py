"""Static analysis: apktool decode, jadx decompile, rule scanning."""
from __future__ import annotations

import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM

NS = "{http://schemas.android.com/apk/res/android}"


def _java_env() -> dict:
    return C.java_env()


def decode(apk: Path, outdir: Path) -> Path | None:
    jar = C.tool("apktool")
    if not Path(jar).exists():
        C.die(f"apktool not found at {jar}")
    java = C.java_bin()
    cmd = [java, "-jar", str(jar), "d", "-f", "-o", str(outdir), str(apk)]
    C.log(f"apktool decode -> {outdir}")
    p = C.run(cmd, timeout=600, env=_java_env())
    if p.returncode != 0:
        C.warn(f"apktool failed: {(p.stderr or p.stdout)[-400:]}")
        return None
    return outdir


def decompile(apk: Path, outdir: Path) -> Path | None:
    jadx = C.tool("jadx")
    if not Path(jadx).exists():
        C.die(f"jadx not found at {jadx}")
    cmd = [str(Path(jadx).resolve()), "--no-debug-info", "--deobf", "-q",
           "-d", str(outdir), str(apk)]
    C.log(f"jadx decompile -> {outdir}")
    p = C.run(cmd, timeout=1200, env=_java_env())
    # jadx returns a non-zero status even on success (warnings, dex quirks),
    # so judge by the artefact, not the exit code.
    if not outdir.exists() or not list(outdir.rglob("*.java")):
        C.warn(f"jadx produced no sources (exit {p.returncode}): "
               f"{(p.stderr or p.stdout or '')[-300:]}")
        return None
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

    app = root.find("application")
    if app is not None:
        for flag in ("debuggable", "allowBackup", "usesCleartextTraffic",
                     "networkSecurityConfig", "requestLegacyExternalStorage"):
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
    files = sorted(resroot.glob("**/network_security_config*.xml")) if resroot.exists() else []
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
                hosts = [d.text for d in dc.findall("domain")]
                pins = [(_netcfg_attr(p, "digest"), _netcfg_attr(p, "expiration"))
                        for wrapper in pinset.findall("pin") for p in [wrapper]]
                if pins or pinset.findall("pin"):
                    out.append({"file": str(f), "issue": "pin-set present",
                                "host": ",".join(h for h in hosts if h), "tag": "pinning",
                                "pins": len(pinset.findall("pin"))})
            if _netcfg_attr(dc, "cleartextTrafficPermitted") == "true":
                out.append({"file": str(f), "issue": "domain-config cleartextTrafficPermitted=true",
                            "host": ",".join(d.text for d in dc.findall("domain") if d.text)})
        if root.findall("debug-overrides"):
            out.append({"file": str(f), "issue": "debug-overrides present"})
        # <trust-anchors> is normally nested under <base-config> or a
        # <domain-config>, so a direct findall() misses it entirely.
        for tc in root.iter("trust-anchors"):
            for c in tc.findall("certificates"):
                sources = (_netcfg_attr(c, "src") or "").split("|")
                if "user" in sources:
                    out.append({"file": str(f), "issue": "trusts user-installed CAs"})
    return out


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


def manifest_findings(mf: dict, netcfg: list[dict], java_src: Path | None) -> list[RM.Finding]:
    F: list[RM.Finding] = []
    flags = mf.get("flags", {})
    sdk = mf.get("sdk", {})
    try:
        target = int(sdk.get("targetSdkVersion") or 0)
    except ValueError:
        target = 0

    if flags.get("debuggable") == "true":
        F.append(_mk("MANIFEST-DEBUGGABLE", "confirmed", 'android:debuggable="true"'))
    if flags.get("allowBackup") == "true":
        F.append(_mk("MANIFEST-ALLOWBACKUP", "confirmed", 'android:allowBackup="true"'))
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

    exported = [c for c in mf.get("components", []) if c.get("exported")]
    unguarded = [
        c for c in exported
        if not c.get("permission") and not is_launcher_exempt(c)
    ]
    for c in unguarded:
        F.append(_mk(
            "MANIFEST-EXPORTED-NO-PERM",
            "confirmed",
            f'{c.get("tag", "component")} {c.get("name", "unknown")} is exported and declares no android:permission',
            severity="high" if c.get("tag") in ("provider", "service") else "medium",
            location="AndroidManifest.xml",
        ))
    if exported:
        launcher_exempt = [
            c.get("name") for c in exported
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
                      for c in exported),
            location="AndroidManifest.xml",
            extra={
                "components": exported,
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

    lacking_affinity = [
        f'{c.get("name")}(mode={c.get("launchMode")},affinity={c.get("taskAffinity")})'
        for c in mf.get("components", [])
        if c.get("taskAffinity") is None and c.get("tag", "").startswith("activity")
    ]
    if lacking_affinity:
        F.append(_mk(
            "MANIFEST-TASKAFFINITY",
            "potential",
            "Components lacking taskAffinity or using standard launchMode: "
            + "; ".join(lacking_affinity),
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

    bad = [n for n in netcfg if n["issue"] != "pin-set present"]
    pins = [n for n in netcfg if n["issue"] == "pin-set present"]
    if bad:
        F.append(_mk(
            "MANIFEST-NETSEC-CFG",
            "confirmed",
            "; ".join(f'{n["issue"]} ({n["file"]})' for n in bad),
            severity="high" if any("user" in n["issue"] or "cleartext" in n["issue"] for n in bad) else "medium",
            location="res/xml/network_security_config.xml",
        ))
    if pins:
        F.append(_mk(
            "MANIFEST-PINNING",
            "confirmed",
            "; ".join(p.get("host") or "pinned" for p in pins),
            location="res/xml/",
            extra={"positive": True},
        ))
    elif java_src and not _has_code_pinning(java_src):
        F.append(_mk("MANIFEST-NO-PINNING", "potential",
                     "no pin-set in network_security_config and no CertificatePinner in code"))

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

    HIGH_RISK_PERMS = (
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.REQUEST_INSTALL_PACKAGES",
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
        implicit_exported = [
            c for c in mf.get("components", [])
            if c.get("has_filters") and c.get("exported_attr") is None
        ]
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


def _scan_files_for_any(patterns: tuple[str, ...], path: Path) -> bool:
    if not path or not path.exists():
        return False
    targets = [path] if path.is_file() else [p for p in path.rglob("*") if p.is_file() and p.suffix in (".java", ".kt", ".smali")]
    for f in targets:
        try:
            content = f.read_text(encoding="utf-8", errors="replace")
            for pat in patterns:
                if pat in content:
                    return True
        except Exception:
            continue
    return False


def _has_code_pinning(src: Path) -> bool:
    return _scan_files_for_any(
        ("CertificatePinner", "pin-set", "TrustKit", "pinning", "sha256/", "sha1/"),
        src,
    )


def _has_flag_secure(src: Path) -> bool:
    return _scan_files_for_any(("FLAG_SECURE",), src)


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


# --------------------------------------------------------------------------
# Code scanning (jadx sources)
# --------------------------------------------------------------------------

CRYPTO_LEGACY_NON_SECURITY_KEYWORDS = (
    "cache", "etag", "gravatar", "filename", "dedupe", "download",
    "thumbnail", "hashcode", "cachekey", "avatar", "glide", "picasso", "coil",
)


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


def scan_code(src: Path, target_sdk: int | None = None,
              app_package: str = "",
              include_sdk_sources: bool | None = None) -> list[RM.Finding]:
    if not src.exists():
        return []
    if include_sdk_sources is None:
        include_sdk_sources = bool(C.CONFIG.get("scan", {}).get("include_sdk_scan", False))
    skip = C.CONFIG.get("scan", {}).get("skip_thirdparty_paths", [])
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
        for entry in RC.COMPILED:
            min_sdk = entry.get("min_target_sdk")
            if min_sdk and target_sdk and target_sdk < min_sdk:
                # The rule only describes a defect on newer platforms; the
                # manifest's targetSdkVersion makes that decision, not a guess.
                continue
            glob_pat = entry.get("glob", "*")
            if glob_pat not in ("*", f"*{f.suffix}", f.suffix.lstrip(".")) and f.name != glob_pat:
                if not (glob_pat == "*.java" and f.suffix == ".kt"):
                    continue
            for m in entry["regex_c"].finditer(text):
                rule_id = entry["id"]
                sev = entry["severity"]
                context_bucket = ""
                key = None

                if rule_id == "STORE-PLAINTEXT":
                    key = m.group(1) if m.lastindex and m.lastindex >= 1 else None
                    if not key:
                        q_m = re.search(r'"([^"]*)"', m.group(0))
                        key = q_m.group(1) if q_m else ""
                    arg2 = _extract_second_arg(text[m.end():m.end() + 1000])
                    if arg2 and _is_store_plaintext_metric_val(arg2):
                        continue

                elif rule_id == "CRYPTO-LEGACY":
                    w_start = max(0, m.start() - 300)
                    w_end = min(len(text), m.end() + 300)
                    window = text[w_start:w_end].lower()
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
                hits.setdefault((rule_id, context_bucket, origin, sdk_pkg), []).append({
                    "rule": entry, "file": rel, "line": line_no,
                    "snippet": C.redact(snippet),
                    "match": C.redact(m.group(0))[:120],
                    "severity": sev,
                    "context_bucket": context_bucket,
                    "key": C.redact(key) if key else None,
                    "origin": origin,
                    "sdk_package": sdk_pkg,
                })
    for (rule_id, context_bucket, origin, sdk_pkg), locs in hits.items():
        rule = locs[0]["rule"]
        positive = rule_id in RC.POSITIVE
        sev = "info" if positive else locs[0].get("severity", rule["severity"])
        # group by file to keep evidence readable
        by_file: dict[str, list[dict]] = {}
        for loc in locs:
            by_file.setdefault(loc["file"], []).append(loc)
        first_file, first_locs = next(iter(by_file.items()))
        extra = {
            "occurrences": len(locs),
            "locations": [{"file": l["file"], "line": l["line"], "snippet": l["snippet"]}
                          for l in locs[:15]],
            "positive": positive,
            "origin": origin,
        }
        if sdk_pkg:
            extra["sdk_package"] = sdk_pkg
        if context_bucket:
            extra["context"] = context_bucket
        if rule_id == "STORE-PLAINTEXT":
            k = locs[0].get("key")
            if k:
                extra["key"] = k
        findings.append(RM.Finding(
            rule_id=rule_id,
            title=rule["title"],
            severity=sev,
            masvs=rule["masvs"],
            confidence=rule["confidence"],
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
            extra=extra,
        ))
    return findings


def scan_smali(root: Path, app_package: str = "",
               include_sdk_sources: bool | None = None) -> list[RM.Finding]:
    """Scan apktool smali output.

    Only used when jadx produced no Java sources (decompilation failure or a
    heavily protected APK).  Findings reuse the canonical rule ids so they
    merge with - and never double-count against - jadx findings.
    """
    if not root.exists():
        return []
    files = sorted(p for p in root.rglob("*.smali") if p.is_file())
    if not files:
        return []
    if include_sdk_sources is None:
        include_sdk_sources = bool(C.CONFIG.get("scan", {}).get("include_sdk_scan", False))
    skip = C.CONFIG.get("scan", {}).get("skip_thirdparty_paths", [])
    C.log(f"scanning {len(files)} smali files with {len(RC.SMALI_COMPILED)} rules")
    hits: dict[tuple[str, str, str, str], list[dict]] = {}
    for f in files:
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
        for entry in RC.SMALI_COMPILED:
            for m in entry["regex_c"].finditer(text):
                rule_id = entry["id"]
                sev = entry["severity"]
                context_bucket = ""
                if rule_id == "CRYPTO-LEGACY":
                    w_start = max(0, m.start() - 300)
                    w_end = min(len(text), m.end() + 300)
                    window = text[w_start:w_end].lower()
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
                hits.setdefault((rule_id, context_bucket, origin, sdk_pkg), []).append({
                    "rule": entry, "file": rel, "line": line_no,
                    "snippet": C.redact(snippet),
                    "severity": sev,
                    "context_bucket": context_bucket,
                    "origin": origin,
                    "sdk_package": sdk_pkg,
                })
    out: list[RM.Finding] = []
    for (rule_id, context_bucket, origin, sdk_pkg), locs in hits.items():
        rule = locs[0]["rule"]
        meta = RC.RULE_META.get(rule_id, {})
        positive = rule_id in RC.POSITIVE
        sev = "info" if positive else locs[0].get("severity", rule["severity"])
        by_file = {loc["file"]: loc for loc in locs}
        first = next(iter(by_file.values()))
        extra = {
            "occurrences": len(locs),
            "locations": [{"file": l["file"], "line": l["line"], "snippet": l["snippet"]}
                          for l in locs[:15]],
            "engine": "smali",
            "positive": positive,
            "origin": origin,
        }
        if sdk_pkg:
            extra["sdk_package"] = sdk_pkg
        if context_bucket:
            extra["context"] = context_bucket
        out.append(RM.Finding(
            rule_id=rule_id,
            title=rule["title"],
            # same schema as scan_code: positive rules are info and flagged
            severity=sev,
            masvs=rule["masvs"],
            confidence=rule["confidence"],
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


def scan_native(lib_dir: Path) -> list[RM.Finding]:
    """Scan bundled native libraries for endpoints and secret literals."""
    if not lib_dir or not lib_dir.exists():
        return []
    libs = sorted(p for p in lib_dir.rglob("*.so") if p.is_file())
    if not libs:
        return []
    hits: dict[str, list[dict]] = {}
    for lib in libs:
        try:
            if lib.stat().st_size > _NATIVE_MAX_BYTES:
                C.warn(f"skipping {lib.name}: larger than {_NATIVE_MAX_BYTES} bytes")
                continue
            data = lib.read_bytes()
        except OSError:
            continue
        rel = str(lib.relative_to(lib_dir.parent))
        for s in _ascii_strings(data):
            for entry in RC.NATIVE_COMPILED:
                if entry["regex_c"].search(s):
                    hits.setdefault(entry["id"], []).append({"lib": rel, "string": s})
    out: list[RM.Finding] = []
    for rule_id, locs in hits.items():
        rule = next(r for r in RC.NATIVE_RULES if r["id"] == rule_id)
        meta = RC.RULE_META.get(rule_id, {})
        libs_hit = sorted({l["lib"] for l in locs})
        first = C.redact(locs[0]["string"])[:300]
        out.append(RM.Finding(
            rule_id=rule_id,
            title=rule["title"],
            severity=rule["severity"],
            masvs=rule["masvs"],
            confidence=rule["confidence"],
            evidence=(f"{len(locs)} literal(s) in {len(libs_hit)} library(ies); "
                      f"impact: {rule.get('note', '')}"),
            location=libs_hit[0],
            snippet=first,
            cwe=rule.get("cwe", ""),
            description=rule.get("note", ""),
            impact=rule.get("note", ""),
            remediation=meta.get("remediation", ""),
            verify=meta.get("verify", ""),
            extra={
                "occurrences": len(locs),
                "libraries": libs_hit,
                "locations": [{"file": l["lib"], "snippet": C.redact(l["string"])[:200]}
                              for l in locs[:15]],
                "engine": "native",
            },
        ))
    return out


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
# Entry point
# --------------------------------------------------------------------------

def analyse_apk(apk: Path, skip_decompile: bool = False,
                include_sdk_sources: bool | None = None) -> dict:
    base = C.workdir_for(apk)
    stem_dir = C.work_dir() / C.slugify(apk.stem)
    inv = C.read_json(base / "inventory.json") or C.read_json(stem_dir / "inventory.json") or {}
    pkg = inv.get("package")
    ap = None
    if not pkg:
        # decode first, learn package from the manifest, then populate inventory
        ap = decode(apk, base / "apktool") or base / "apktool"
        md0 = parse_manifest(ap / "AndroidManifest.xml")
        pkg = md0.get("package_attr")
        if pkg:
            inv = {**inv, "package": pkg}
            new_base = C.work_dir() / C.slugify(pkg)
            if new_base != base:
                new_base.mkdir(parents=True, exist_ok=True)
                if ap and ap.exists() and not (new_base / "apktool").exists():
                    try:
                        shutil.move(str(ap), str(new_base / "apktool"))
                        ap = new_base / "apktool"
                    except Exception:
                        ap = decode(apk, new_base / "apktool") or new_base / "apktool"
                base = new_base
    slug = C.slugify(pkg or apk.stem)
    base = C.work_dir() / slug
    base.mkdir(parents=True, exist_ok=True)
    # full inventory (certs, badging) is required by the report stage
    if not inv.get("cert"):
        from . import inventory as INV

        try:
            full = INV.inventory(apk)
            inv = full or inv
        except Exception as exc:
            C.warn(f"inventory unavailable: {exc}")
    # mark this directory as belonging to this APK
    (base / "apk.path").write_text(str(Path(apk).resolve()), encoding="utf-8")
    if not ap or not (base / "apktool").exists():
        ap = decode(apk, base / "apktool") or base / "apktool"
    else:
        ap = base / "apktool"
    if stem_dir != base and stem_dir.exists():
        try:
            stem_dir.rmdir()
        except OSError:
            pass
    md = parse_manifest(ap / "AndroidManifest.xml")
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
    jd = base / "jadx"
    findings: list[RM.Finding] = []
    if not skip_decompile:
        decompile(apk, jd)
    src = jd / "sources"
    # targetSdkVersion gates platform-specific rules (e.g. RECEIVER_NOT_EXPORTED)
    try:
        target_sdk = int(str(md.get("sdk", {}).get("targetSdkVersion") or 0) or 0)
    except ValueError:
        target_sdk = 0
    findings += manifest_findings(md, netcfg, src if src.exists() else None)
    framework_finding = _framework_finding(framework)
    if framework_finding:
        findings.append(framework_finding)
    paths_finding = _paths_finding(ap, md)
    if paths_finding:
        findings.append(paths_finding)
    java_root = src if src.exists() else jd
    java_files = list(java_root.rglob("*.java")) if java_root.exists() else []
    if include_sdk_sources is None:
        effective_sdk_scan = bool(C.CONFIG.get("scan", {}).get("include_sdk_scan", False))
    else:
        effective_sdk_scan = bool(include_sdk_sources)
    if java_files:
        findings += scan_code(
            java_root,
            target_sdk=target_sdk or None,
            app_package=pkg or "",
            include_sdk_sources=effective_sdk_scan,
        )
    else:
        # jadx produced no Java sources (protected APK or decompile failure);
        # fall back to apktool smali so code coverage is not silently lost.
        C.warn(f"no decompiled Java sources under {java_root}; scanning smali instead")
        smali_findings = scan_smali(
            ap,
            app_package=pkg or "",
            include_sdk_sources=effective_sdk_scan,
        )
        findings += smali_findings
        if not smali_findings:
            C.warn("smali scan produced nothing either; code-level rules did not run")
    findings += scan_native(ap / "lib")
    declared_perms = extract_declared_permissions(md, inv.get("badging"))
    if md.get("unparsed") and not declared_perms:
        C.warn("manifest unparsed and no badging permissions available; skipping permission reachability gating")
    else:
        annotate_permission_reachability(findings, declared_perms)
    # flat dicts
    flat = [f.as_dict() for f in findings]
    for f in flat:
        f.update(f.pop("extra", {}) or {})
    out = {
        "package": pkg, "apk": str(apk), "hash": inv.get("sha256"),
        "framework": framework,
        "include_sdk_scan": effective_sdk_scan,
        "manifest": md, "netcfg": netcfg, "findings": flat,
        "counts": _tally(flat),
        "generated_at": C.now_iso(),
    }
    C.write_json(base / "static.json", out)
    C.write_json(base / "inventory.json", {**inv, "package": pkg, "framework": framework})
    return out


def _tally(flat: list[dict]) -> dict:
    t: dict = {}
    for f in flat:
        sev = f.get("severity", "info")
        t[sev] = t.get(sev, 0) + 1
    return t
