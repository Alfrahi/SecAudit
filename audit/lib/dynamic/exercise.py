"""Bounded, package-confined Android component and UI exercising."""
from __future__ import annotations

import re
import shlex
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .. import common as C
from .. import device as D
from .. import dynamic as DYN


EXERCISE_MODES: tuple[str, ...] = ("none", "components", "ui", "full")
DEFAULT_EXERCISE_MAX_COMPONENTS = 25
DEFAULT_EXERCISE_UI_STEPS = 15
DEFAULT_EXERCISE_MONKEY_EVENTS = 25
MAX_EXERCISE_COMPONENTS = 200
MAX_EXERCISE_UI_STEPS = 100
MAX_EXERCISE_MONKEY_EVENTS = 500
INTERACTIVE_EXERCISE_TIMEOUT_SEC = 120.0
_UIDUMP_DEVICE_PATH = "/data/local/tmp/secaudit_uidump.xml"

_PKG_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$")
_COMP_NAME_RE = re.compile(r"^[A-Za-z0-9_.$]{1,256}$")
_ACTION_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,256}$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{0,63}$")
_MIME_RE = re.compile(r"^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+*-]+$")
_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
_UNSAFE_URI_CHARS = frozenset(" \t\r\n;|&`$<>\"'\\")
_DISALLOWED_URI_SCHEMES = frozenset({"javascript", "data", "vbscript", "about", "file", "content"})
_PROTECTED_SYSTEM_ACTION_PREFIXES = (
    "android.intent.action.",
    "android.net.",
    "android.os.",
    "android.bluetooth.",
    "android.provider.",
    "android.app.action.",
    "android.hardware.",
    "android.nfc.",
    "android.media.",
    "com.android.",
)
_UNSAFE_UI_LABEL_RE = re.compile(
    r"\b(?:log\s*out|sign\s*out|signout|delete\s*account|close\s*account|"
    r"deactivate(?:\s+account)?|uninstall|factory\s*reset|wipe\s*data|clear\s*data)\b",
    re.I,
)
_BOUNDS_RE = re.compile(r"^\[(\d+),(\d+)\]\[(\d+),(\d+)\]$")
_RESUMED_PKG_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)/")

def _resolve_exercise_mode(raw: Any) -> str:
    mode = str(raw or "none").strip().lower()
    if mode in DYN.EXERCISE_MODES:
        return mode
    C.warn(f"invalid dynamic.exercise={raw!r}; using 'none'")
    return "none"


def _positive_bound(
    raw: Any,
    default: int,
    *,
    minimum: int = 1,
    maximum: int | None = None,
    label: str | None = None,
) -> int:
    if isinstance(raw, bool):
        return default
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default
    if val < minimum:
        return default
    if maximum is not None and val > maximum:
        if label:
            C.warn(f"{label}={val} exceeds maximum {maximum}; clamping to {maximum}")
        return maximum
    return val


def _is_safe_package(pkg: str) -> bool:
    return bool(pkg and DYN._PKG_NAME_RE.fullmatch(pkg))


def _is_safe_component(name: str) -> bool:
    return bool(name and DYN._COMP_NAME_RE.fullmatch(name) and ".." not in name)


def _is_safe_action(action: str) -> bool:
    return bool(action and DYN._ACTION_RE.fullmatch(action))


def _is_safe_uri(uri: str) -> bool:
    return bool(uri and len(uri) <= 512 and not any(ch in DYN._UNSAFE_URI_CHARS for ch in uri))


def _is_protected_system_action(action: str) -> bool:
    low = action.strip().lower()
    return any(low.startswith(pref) for pref in DYN._PROTECTED_SYSTEM_ACTION_PREFIXES)


def _load_manifest_for_exercise(workdir: Path, inv: dict) -> tuple[dict, dict, int, str]:
    """Load extracted manifest/component-graph metadata for automated exercising."""
    static_doc = C.read_json(workdir / "static.json")
    manifest: dict = {}
    comp_graph: dict = {}
    source = "none"
    if isinstance(static_doc, dict):
        if isinstance(static_doc.get("manifest"), dict):
            manifest = static_doc["manifest"]
            source = "static.json"
        if isinstance(static_doc.get("component_graph"), dict):
            comp_graph = static_doc["component_graph"]
            source = "static.json"
    if not manifest.get("components"):
        mf_path = workdir / "apktool" / "AndroidManifest.xml"
        if mf_path.is_file():
            try:
                from .. import static_manifest as SM

                parsed = SM.parse_manifest(mf_path)
                if isinstance(parsed, dict) and parsed.get("components"):
                    manifest = parsed
                    if source == "none":
                        source = "AndroidManifest.xml"
            except Exception:
                pass
    if not comp_graph and (workdir / "component_graph.json").is_file():
        cg = C.read_json(workdir / "component_graph.json")
        if isinstance(cg, dict):
            comp_graph = cg
            if source == "none":
                source = "component_graph.json"
    if source == "none" and inv:
        source = "inventory.json"

    raw_sdk = (manifest.get("sdk") or {}).get("targetSdkVersion") if isinstance(manifest.get("sdk"), dict) else None
    if not raw_sdk:
        badging_lines = ((inv.get("badging") or {}).get("lines") or {})
        raw_vals = badging_lines.get("targetSdkVersion") or []
        raw_sdk = raw_vals[0] if isinstance(raw_vals, list) and raw_vals else raw_vals
    try:
        target_sdk = int(str(raw_sdk or 0) or 0)
    except (TypeError, ValueError):
        target_sdk = 0
    return manifest, comp_graph, target_sdk, source


def _is_component_effectively_exported(comp: dict, *, target_sdk: int) -> tuple[bool, str | None]:
    if comp.get("enabled") is False or str(comp.get("enabled_attr") or "").lower() == "false":
        return False, "disabled"
    exp_attr = comp.get("exported_attr")
    has_filters = bool(comp.get("has_filters") or comp.get("intent_filters"))
    if exp_attr == "false":
        return False, "not_exported"
    if exp_attr is None and has_filters and target_sdk >= 31:
        return False, "implicit_export_blocked_sdk31"
    if not comp.get("exported"):
        return False, "not_exported"
    return True, None


def _permission_skip_reason(comp: dict, app_perm: str, perm_levels: dict[str, str]) -> str | None:
    eff = str(comp.get("permission") or app_perm or "").strip()
    if not eff:
        return None
    lvl = perm_levels.get(eff, "").lower()
    if "signature" in lvl or "privileged" in lvl or eff.startswith("android.permission.BIND_"):
        return "permission_signature_protected"
    return None


def _sanitize_host(raw_host: str | None, scheme: str) -> str:
    h = str(raw_host or "").strip()
    if not h or h == "*":
        return "localhost.invalid" if scheme in ("http", "https") else "open"
    if h.startswith("*."):
        h = "sub." + h[2:]
    h = h.replace("*", "sub")
    if not DYN._HOST_RE.fullmatch(h):
        return ""
    return h


def _sanitize_path_hint(raw_path: str | None, *, is_pattern: bool = False, is_suffix: bool = False) -> str:
    p = str(raw_path or "").strip()
    if not p:
        return ""
    if is_pattern:
        p = p.lstrip("^").rstrip("$")
        p = p.replace("\\.", "\x00DOT\x00")
        p = re.sub(r"\[0-9\][+*?]*", "1", p)
        p = re.sub(r"\[[^\]]+\][+*?]*", "test", p)
        p = re.sub(r"\.\*", "test", p)
        p = re.sub(r"\.", "a", p)
        p = p.replace("\x00DOT\x00", ".")
        p = re.sub(r"[+*?{}()\[\]|\\]", "", p)
    if is_suffix:
        p = "/test/" + p.lstrip("/")
    if p and not p.startswith("/"):
        p = "/" + p
    return p


def _collect_filter_data_pools(filt: dict) -> dict[str, Any]:
    entries = [d for d in (filt.get("data_entries") or []) if isinstance(d, dict)]
    rel_entries: list[dict] = []
    for grp in (filt.get("uri_relative_filter_groups") or []):
        if isinstance(grp, dict) and grp.get("allow", True):
            rel_entries.extend(d for d in (grp.get("data") or []) if isinstance(d, dict))

    all_entries = entries + rel_entries
    hosts: list[str] = []
    ports: list[str] = []
    paths: list[str] = []
    queries: list[str] = []
    mimes: list[str] = []
    for de in all_entries:
        if de.get("host") and str(de["host"]) not in hosts:
            hosts.append(str(de["host"]))
        if de.get("port") and str(de["port"]) not in ports:
            ports.append(str(de["port"]))
        for pkey, is_pat, is_suf in (
            ("path", False, False),
            ("pathPrefix", False, False),
            ("pathPattern", True, False),
            ("pathAdvancedPattern", True, False),
            ("pathSuffix", False, True),
        ):
            if de.get(pkey):
                cand = DYN._sanitize_path_hint(de.get(pkey), is_pattern=is_pat, is_suffix=is_suf)
                if cand and cand not in paths:
                    paths.append(cand)
        for qkey in ("query", "queryPrefix", "queryPattern", "queryAdvancedPattern", "querySuffix"):
            if de.get(qkey):
                qval = re.sub(r"[*?{}()\[\]|^$\\]", "", str(de[qkey]).strip()).lstrip("?")
                if qval and qval not in queries:
                    queries.append(qval)
        if de.get("mimeType") and str(de["mimeType"]) not in mimes:
            mimes.append(str(de["mimeType"]))

    return {
        "entries": entries,
        "hosts": hosts,
        "ports": ports,
        "paths": paths,
        "queries": queries,
        "mimes": mimes,
    }


def _synthesize_uris_for_filter(filt: dict) -> tuple[list[dict[str, str]], list[str]]:
    """Synthesize safe, filter-matching deep-link URI specs from one <intent-filter>."""
    actions = [str(a).strip() for a in (filt.get("actions") or []) if str(a).strip()]
    action = "android.intent.action.VIEW"
    if action not in actions:
        safe_acts = [a for a in actions if a != "android.intent.action.MAIN" and DYN._is_safe_action(a)]
        if safe_acts:
            action = safe_acts[0]

    pools = DYN._collect_filter_data_pools(filt)
    candidates: list[dict[str, str]] = []
    disallowed: list[str] = []

    raw_items: list[dict] = [de for de in pools["entries"] if de.get("scheme")]
    if not raw_items:
        for s, h in (filt.get("schemes") or []):
            if s:
                raw_items.append({"scheme": s, "host": h})

    seen_uris: set[tuple[str, str, str]] = set()
    for de in raw_items:
        scheme = str(de.get("scheme") or "").strip().lower()
        if not scheme:
            continue
        if scheme in DYN._DISALLOWED_URI_SCHEMES:
            disallowed.append(f"{scheme}://")
            continue
        if not DYN._SCHEME_RE.fullmatch(scheme):
            disallowed.append(scheme)
            continue

        raw_host = de.get("host") or (pools["hosts"][0] if pools["hosts"] else None)
        host = DYN._sanitize_host(raw_host, scheme)
        if not host:
            disallowed.append(f"{scheme}://{raw_host}")
            continue

        port_raw = str(de.get("port") or (pools["ports"][0] if pools["ports"] else "") or "").strip()
        port_part = f":{int(port_raw)}" if port_raw.isdigit() and 1 <= int(port_raw) <= 65535 else ""

        path_candidates: list[str] = []
        for pkey, is_pat, is_suf in (
            ("path", False, False),
            ("pathPrefix", False, False),
            ("pathPattern", True, False),
            ("pathAdvancedPattern", True, False),
            ("pathSuffix", False, True),
        ):
            if de.get(pkey):
                cand = DYN._sanitize_path_hint(de.get(pkey), is_pattern=is_pat, is_suffix=is_suf)
                if cand:
                    path_candidates.append(cand)
                break
        if not path_candidates and pools["paths"]:
            path_candidates = list(pools["paths"][:5])
        if not path_candidates:
            path_candidates = ["/" if scheme in ("http", "https") else ""]

        query = f"?{pools['queries'][0]}" if pools["queries"] else ""
        mime = str(de.get("mimeType") or (pools["mimes"][0] if pools["mimes"] else "") or "").strip()
        if mime and not DYN._MIME_RE.fullmatch(mime):
            mime = ""

        for path in path_candidates:
            uri = f"{scheme}://{host}{port_part}{path}{query}"
            if not DYN._is_safe_uri(uri):
                disallowed.append(uri[:80])
                continue
            dedupe_k = (action, uri, mime)
            if dedupe_k not in seen_uris:
                seen_uris.add(dedupe_k)
                candidates.append({"action": action, "uri": uri, "mime_type": mime})
    return candidates, disallowed


def _build_exercise_plan(
    workdir: Path,
    inv: dict,
    package: str,
    *,
    max_components: int = DEFAULT_EXERCISE_MAX_COMPONENTS,
) -> dict[str, Any]:
    """Derive bounded, validated component/deeplink/broadcast exercise targets."""
    manifest, comp_graph, target_sdk, source = DYN._load_manifest_for_exercise(workdir, inv)
    main_raw = DYN._launchable_activity(inv)
    main_norm = DYN._normalize_component_name(main_raw or "", package=package) if main_raw else ""

    perm_levels: dict[str, str] = {}
    for p_item in (manifest.get("permissions_declared") or manifest.get("custom_perms") or []):
        if isinstance(p_item, dict) and p_item.get("name"):
            perm_levels[str(p_item["name"]).strip()] = str(p_item.get("protectionLevel") or "")
    app_perm = str(manifest.get("app_permission") or "").strip()

    activities: list[dict[str, str]] = []
    deeplinks: list[dict[str, str]] = []
    broadcasts: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []

    seen_act: set[str] = set()
    seen_dl: set[tuple[str, str, str, str]] = set()
    seen_bc: set[tuple[str, str, str]] = set()

    for comp in (manifest.get("components") or []):
        if not isinstance(comp, dict):
            continue
        tag = str(comp.get("tag") or "").strip().lower()
        if tag not in ("activity", "activity-alias", "receiver"):
            continue
        comp_name = DYN._normalize_component_name(str(comp.get("name") or ""), package=package)
        kind = "broadcast" if tag == "receiver" else "activity"
        if not DYN._is_safe_component(comp_name):
            skipped.append({"kind": kind, "target": str(comp.get("name") or "unknown")[:120], "reason": "unsafe_identifier"})
            continue

        exported_ok, exp_reason = DYN._is_component_effectively_exported(comp, target_sdk=target_sdk)
        if not exported_ok:
            skipped.append({"kind": kind, "target": comp_name, "reason": exp_reason or "not_exported"})
            continue

        perm_reason = DYN._permission_skip_reason(comp, app_perm, perm_levels)
        if perm_reason:
            skipped.append({"kind": kind, "target": comp_name, "reason": perm_reason})
            continue

        filters = [f for f in (comp.get("intent_filters") or []) if isinstance(f, dict)]
        if tag in ("activity", "activity-alias"):
            is_only_launcher = bool(filters) and all(
                set(f.get("actions") or []) == {"android.intent.action.MAIN"}
                and "android.intent.category.LAUNCHER" in (f.get("categories") or [])
                and not f.get("has_data")
                for f in filters
            )
            if main_norm and comp_name == main_norm and is_only_launcher:
                skipped.append({"kind": "activity", "target": comp_name, "reason": "main_launcher_already_running"})
            elif comp_name not in seen_act:
                seen_act.add(comp_name)
                activities.append({"kind": "activity", "component": comp_name})

            for filt in filters:
                uris, bad_uris = DYN._synthesize_uris_for_filter(filt)
                for bad in bad_uris:
                    skipped.append({"kind": "deeplink", "target": f"{comp_name}:{bad}", "reason": "unsupported_or_unsafe_uri"})
                for item in uris:
                    dk = (comp_name, item["action"], item["uri"], item["mime_type"])
                    if dk not in seen_dl:
                        seen_dl.add(dk)
                        deeplinks.append({
                            "kind": "deeplink",
                            "component": comp_name,
                            "action": item["action"],
                            "uri": item["uri"],
                            "mime_type": item["mime_type"],
                        })
        else:
            if not filters:
                bk = (comp_name, "", "")
                if bk not in seen_bc:
                    seen_bc.add(bk)
                    broadcasts.append({"kind": "broadcast", "component": comp_name, "action": "", "data_uri": ""})
            else:
                for filt in filters:
                    uris, _ = DYN._synthesize_uris_for_filter(filt)
                    data_uri = uris[0]["uri"] if uris else ""
                    acts = [str(a).strip() for a in (filt.get("actions") or []) if str(a).strip()]
                    if not acts:
                        bk = (comp_name, "", data_uri)
                        if bk not in seen_bc:
                            seen_bc.add(bk)
                            broadcasts.append({"kind": "broadcast", "component": comp_name, "action": "", "data_uri": data_uri})
                        continue
                    for act in acts:
                        if not DYN._is_safe_action(act):
                            skipped.append({"kind": "broadcast", "target": f"{comp_name}:{act[:80]}", "reason": "unsafe_identifier"})
                            continue
                        if DYN._is_protected_system_action(act):
                            skipped.append({"kind": "broadcast", "target": f"{comp_name}:{act}", "reason": "protected_system_action"})
                            continue
                        bk = (comp_name, act, data_uri)
                        if bk not in seen_bc:
                            seen_bc.add(bk)
                            broadcasts.append({
                                "kind": "broadcast",
                                "component": comp_name,
                                "action": act,
                                "data_uri": data_uri,
                            })

    # Fallback deep-links from manifest["deeplinks"] or component_graph when filters were omitted
    if not deeplinks:
        manifest_comp_map: dict[str, dict] = {}
        for comp in (manifest.get("components") or []):
            if isinstance(comp, dict) and comp.get("name"):
                cn = DYN._normalize_component_name(str(comp["name"]), package=package)
                if cn:
                    manifest_comp_map[cn] = comp
        cg_comp_map: dict[str, dict] = {}
        for cg_c in (comp_graph.get("components") or []):
            if isinstance(cg_c, dict) and cg_c.get("name"):
                cn = DYN._normalize_component_name(str(cg_c["name"]), package=package)
                if cn:
                    cg_comp_map[cn] = cg_c

        dl_sources: list[tuple[str, dict]] = []
        for dl in (manifest.get("deeplinks") or []):
            if isinstance(dl, dict) and str(dl.get("type") or "activity") in ("activity", "activity-alias"):
                dl_sources.append((str(dl.get("component") or ""), dl))
        for cg_c in (comp_graph.get("components") or []):
            if isinstance(cg_c, dict) and cg_c.get("effective_exported") and cg_c.get("tag") in ("activity", "activity-alias"):
                for dl in (cg_c.get("deeplinks") or []):
                    if isinstance(dl, dict):
                        dl_sources.append((str(cg_c.get("name") or ""), dl))
        for raw_c, dl in dl_sources:
            comp_name = DYN._normalize_component_name(raw_c, package=package)
            if not DYN._is_safe_component(comp_name):
                continue
            m_comp = manifest_comp_map.get(comp_name)
            if m_comp is not None:
                exp_ok, _exp_reason = DYN._is_component_effectively_exported(m_comp, target_sdk=target_sdk)
                if not exp_ok or DYN._permission_skip_reason(m_comp, app_perm, perm_levels):
                    continue
            else:
                cg_comp = cg_comp_map.get(comp_name)
                if cg_comp is not None:
                    if not cg_comp.get("effective_exported"):
                        continue
                    eff_perm = str(cg_comp.get("effective_permission") or "")
                    if DYN._permission_skip_reason({"permission": eff_perm}, app_perm, perm_levels):
                        continue
            scheme = str(dl.get("scheme") or "").strip().lower()
            if not scheme or scheme in DYN._DISALLOWED_URI_SCHEMES or not DYN._SCHEME_RE.fullmatch(scheme):
                continue
            host = DYN._sanitize_host(dl.get("host"), scheme)
            if not host:
                continue
            path = DYN._sanitize_path_hint(dl.get("path"), is_pattern=True)
            if not path and scheme in ("http", "https"):
                path = "/"
            uri = f"{scheme}://{host}{path}"
            if not DYN._is_safe_uri(uri):
                continue
            dk = (comp_name, "android.intent.action.VIEW", uri, "")
            if dk not in seen_dl:
                seen_dl.add(dk)
                deeplinks.append({
                    "kind": "deeplink",
                    "component": comp_name,
                    "action": "android.intent.action.VIEW",
                    "uri": uri,
                    "mime_type": "",
                })

    discovered_counts = {
        "activities": len(activities),
        "deeplinks": len(deeplinks),
        "broadcasts": len(broadcasts),
        "total": len(activities) + len(deeplinks) + len(broadcasts),
    }

    # Allocate cap round-robin across component types so large activity lists do
    # not starve deep-links or broadcast receivers.
    cap = min(DYN.MAX_EXERCISE_COMPONENTS, max(1, int(max_components)))
    capped_activities: list[dict[str, str]] = []
    capped_deeplinks: list[dict[str, str]] = []
    capped_broadcasts: list[dict[str, str]] = []
    buckets = (
        (activities, capped_activities),
        (deeplinks, capped_deeplinks),
        (broadcasts, capped_broadcasts),
    )
    cursors = [0, 0, 0]
    used = 0
    while used < cap:
        progressed = False
        for idx, (src_list, dst_list) in enumerate(buckets):
            if used >= cap:
                break
            cur = cursors[idx]
            if cur < len(src_list):
                dst_list.append(src_list[cur])
                cursors[idx] = cur + 1
                used += 1
                progressed = True
        if not progressed:
            break
    for item in activities[cursors[0]:]:
        skipped.append({"kind": "activity", "target": item["component"], "reason": "cap_reached"})
    for item in deeplinks[cursors[1]:]:
        skipped.append({"kind": "deeplink", "target": item["uri"], "reason": "cap_reached"})
    for item in broadcasts[cursors[2]:]:
        tgt = f"{item['component']}:{item['action'] or '*'}"
        skipped.append({"kind": "broadcast", "target": tgt, "reason": "cap_reached"})

    return {
        "source": source,
        "target_sdk": target_sdk,
        "main_activity": main_norm,
        "discovered": discovered_counts,
        "activities": capped_activities,
        "deeplinks": capped_deeplinks,
        "broadcasts": capped_broadcasts,
        "pre_skipped": skipped,
    }


def _am_error_reason(proc: Any) -> str | None:
    rc = getattr(proc, "returncode", 0)
    out = f"{getattr(proc, 'stdout', '') or ''}\n{getattr(proc, 'stderr', '') or ''}"
    low = out.lower()
    if "permission denial" in low or "securityexception" in low:
        return "permission_denied"
    if rc != 0 or "error:" in low or "exception" in low:
        return "am_failed"
    return None


def _current_resumed_package(serial: str) -> str | None:
    try:
        chk = D.adb("-s", serial, "shell", "dumpsys", "activity", "activities", timeout=20)
    except Exception:
        return None
    if getattr(chk, "returncode", 1) != 0:
        return None
    for line in (chk.stdout or "").splitlines():
        if "ResumedActivity" in line or "topResumedActivity" in line:
            m = DYN._RESUMED_PKG_RE.search(line)
            if m:
                return m.group(1)
    return None


def _recover_to_package(serial: str, package: str, activity: str | None) -> bool:
    if not DYN._is_safe_package(package):
        return False
    if activity and DYN._is_safe_component(activity):
        D.adb("-s", serial, "shell", "am", "start", "-n", shlex.quote(f"{package}/{activity}"), timeout=20)
    else:
        D.adb(
            "-s", serial, "shell", "monkey", "-p", shlex.quote(package),
            "-c", "android.intent.category.LAUNCHER", "1", timeout=20,
        )
    fg = DYN._current_resumed_package(serial)
    return fg is None or fg == package


def _is_unsafe_ui_label(text: str, desc: str, res_id: str) -> bool:
    for val in (text, desc):
        if val and DYN._UNSAFE_UI_LABEL_RE.search(val):
            return True
    rid_low = res_id.lower()
    return any(tok in rid_low for tok in ("logout", "log_out", "sign_out", "signout", "delete_account", "close_account"))


def _extract_safe_ui_targets(xml_text: str, package: str) -> list[dict[str, Any]]:
    """Extract clickable, package-confined UI elements from a uiautomator XML dump."""
    if not xml_text or "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        return []
    start = xml_text.find("<hierarchy")
    if start > 0:
        xml_text = xml_text[start:]
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    out: list[dict[str, Any]] = []
    for el in root.iter("node"):
        node_pkg = str(el.attrib.get("package") or "").strip()
        if node_pkg != package:
            continue
        if (el.attrib.get("enabled") or "true").lower() != "true":
            continue
        is_click = (el.attrib.get("clickable") or "false").lower() == "true"
        is_check = (el.attrib.get("checkable") or "false").lower() == "true"
        if not (is_click or is_check):
            continue
        res_id = str(el.attrib.get("resource-id") or "").strip()
        if res_id.startswith(("com.android.systemui:", "android:id/statusBar", "android:id/navigationBar")):
            continue
        text = str(el.attrib.get("text") or "").strip()
        desc = str(el.attrib.get("content-desc") or "").strip()
        cls_name = str(el.attrib.get("class") or "").strip()
        if DYN._is_unsafe_ui_label(text, desc, res_id):
            continue
        bounds_s = str(el.attrib.get("bounds") or "").strip()
        bm = DYN._BOUNDS_RE.fullmatch(bounds_s)
        if not bm:
            continue
        x1, y1, x2, y2 = (int(g) for g in bm.groups())
        if (x2 - x1) < 4 or (y2 - y1) < 4:
            continue
        cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
        is_secret_field = (
            (el.attrib.get("password") or "false").lower() == "true"
            or "edittext" in cls_name.lower()
        )
        safe_label = res_id or cls_name or bounds_s if is_secret_field else (res_id or text[:48] or desc[:48] or cls_name or bounds_s)
        sig = (res_id, "" if is_secret_field else text[:48], "" if is_secret_field else desc[:48], cls_name, cx, cy)
        out.append({
            "sig": sig,
            "label": safe_label,
            "bounds": bounds_s,
            "cx": cx,
            "cy": cy,
        })
    return out


def _empty_exercise_coverage(
    workdir: Path,
    inv: dict,
    package: str,
    *,
    mode: str = "none",
    clear_data: bool = True,
    max_components: int = DEFAULT_EXERCISE_MAX_COMPONENTS,
) -> dict[str, Any]:
    plan = DYN._build_exercise_plan(workdir, inv, package, max_components=max_components)
    return {
        "mode": mode,
        "clear_data": clear_data,
        "source": plan["source"],
        "targets_discovered": plan["discovered"],
        "exercised": [],
        "skipped": [],
        "counts": {
            "activities_exercised": 0,
            "activities_skipped": 0,
            "deeplinks_exercised": 0,
            "deeplinks_skipped": 0,
            "broadcasts_exercised": 0,
            "broadcasts_skipped": 0,
            "ui_steps": 0,
            "ui_taps": 0,
            "monkey_events": 0,
            "off_package_recoveries": 0,
            "exercised_total": 0,
            "skipped_total": 0,
        },
    }


def _run_component_exerciser(
    serial: str,
    package: str,
    activity: str | None,
    plan: dict[str, Any],
    *,
    deadline: float | None,
    step_delay: float,
    record_exercised: Any,
    record_skip: Any,
    check_fg: Any,
) -> None:
    """Invoke bounded exported activities, deep-link VIEW intents, and broadcasts."""
    def _expired() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    for s_item in plan["pre_skipped"]:
        record_skip(s_item["kind"], s_item["target"], s_item["reason"])

    for act in plan["activities"]:
        comp = act["component"]
        if _expired():
            record_skip("activity", comp, "duration_budget_reached")
            continue
        proc = D.adb("-s", serial, "shell", "am", "start", "-n", shlex.quote(f"{package}/{comp}"), timeout=30)
        err = DYN._am_error_reason(proc)
        if err:
            record_skip("activity", comp, err)
        else:
            record_exercised({"kind": "activity", "target": comp})
            if step_delay > 0 and not _expired():
                time.sleep(step_delay)
            check_fg()

    for dl in plan["deeplinks"]:
        uri, comp, act_name = dl["uri"], dl["component"], dl["action"]
        mime = dl.get("mime_type") or ""
        if _expired():
            record_skip("deeplink", uri, "duration_budget_reached")
            continue
        cmd = ["-s", serial, "shell", "am", "start", "-a", shlex.quote(act_name), "-d", shlex.quote(uri)]
        if mime:
            cmd.extend(["-t", shlex.quote(mime)])
        cmd.extend(["-n", shlex.quote(f"{package}/{comp}")] if comp else ["-p", shlex.quote(package)])
        proc = D.adb(*cmd, timeout=30)
        err = DYN._am_error_reason(proc)
        if err:
            record_skip("deeplink", uri, err)
        else:
            record_exercised({"kind": "deeplink", "target": uri, "component": comp, "action": act_name})
            if step_delay > 0 and not _expired():
                time.sleep(step_delay)
            check_fg()

    for bc in plan["broadcasts"]:
        comp = bc["component"]
        act_name = bc.get("action") or ""
        data_uri = bc.get("data_uri") or ""
        label = f"{comp}:{act_name or '*'}"
        if _expired():
            record_skip("broadcast", label, "duration_budget_reached")
            continue
        cmd = ["-s", serial, "shell", "am", "broadcast"]
        if act_name:
            cmd.extend(["-a", shlex.quote(act_name)])
        if data_uri:
            cmd.extend(["-d", shlex.quote(data_uri)])
        cmd.extend(["-n", shlex.quote(f"{package}/{comp}")])
        proc = D.adb(*cmd, timeout=30)
        err = DYN._am_error_reason(proc)
        if err:
            record_skip("broadcast", label, err)
        else:
            record_exercised({"kind": "broadcast", "target": label, "component": comp, "action": act_name})
            if step_delay > 0 and not _expired():
                time.sleep(step_delay)


def _run_ui_exerciser(
    serial: str,
    package: str,
    *,
    ui_steps_cap: int,
    monkey_cap: int,
    counts: dict[str, int],
    deadline: float | None,
    step_delay: float,
    record_exercised: Any,
    record_skip: Any,
    check_fg: Any,
) -> None:
    """Run bounded uiautomator tap traversal + constrained monkey confined to ``package``."""
    def _expired() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    if not check_fg():
        record_skip("ui", package, "failed_to_focus_target_package")
        return

    visited_nodes: set[tuple] = set()
    root_screen_sigs: frozenset[tuple] | None = None
    back_streak = 0
    try:
        for _step in range(ui_steps_cap):
            if _expired():
                record_skip("ui", "ui_traversal", "duration_budget_reached")
                break
            if not check_fg():
                record_skip("ui", "ui_traversal", "left_target_package")
                break
            counts["ui_steps"] += 1
            dump_p = D.adb("-s", serial, "shell", "uiautomator", "dump", DYN._UIDUMP_DEVICE_PATH, timeout=20)
            if getattr(dump_p, "returncode", 1) != 0:
                record_skip("ui", "uiautomator_dump", "ui_dump_unavailable")
                break
            cat_p = D.adb("-s", serial, "shell", "cat", DYN._UIDUMP_DEVICE_PATH, timeout=15)
            xml_txt = getattr(cat_p, "stdout", "") or ""
            if getattr(cat_p, "returncode", 1) != 0 or "<hierarchy" not in xml_txt:
                record_skip("ui", "uiautomator_dump", "ui_dump_empty")
                break
            candidates = DYN._extract_safe_ui_targets(xml_txt, package)
            screen_sigs = frozenset(c["sig"] for c in candidates)
            if root_screen_sigs is None:
                root_screen_sigs = screen_sigs
            picked = next((c for c in candidates if c["sig"] not in visited_nodes), None)
            if picked is None:
                # Only navigate back if we moved away from the initial screen;
                # pressing BACK on the root screen would exit the app.
                if back_streak >= 1 or counts["ui_taps"] == 0 or screen_sigs == root_screen_sigs:
                    break
                back_streak += 1
                D.adb("-s", serial, "shell", "input", "keyevent", "4", timeout=15)
                if step_delay > 0 and not _expired():
                    time.sleep(step_delay)
                check_fg()
                continue

            back_streak = 0
            visited_nodes.add(picked["sig"])
            tap_p = D.adb(
                "-s", serial, "shell", "input", "tap",
                str(picked["cx"]), str(picked["cy"]), timeout=15,
            )
            if getattr(tap_p, "returncode", 1) != 0:
                record_skip("ui", str(picked["label"]), "tap_failed")
                break
            record_exercised({"kind": "ui_tap", "target": picked["label"], "bounds": picked["bounds"]})
            if step_delay > 0 and not _expired():
                time.sleep(step_delay)
            check_fg()
    finally:
        D.adb("-s", serial, "shell", "rm", "-f", DYN._UIDUMP_DEVICE_PATH, timeout=10)

    if monkey_cap > 0 and not _expired():
        if not check_fg():
            record_skip("ui_monkey", package, "left_target_package")
        else:
            # Strictly package-constrained Monkey: zero system keys, zero app-switch
            # jumps, zero drag/motion swipes (cannot pull down status bar / Quick Settings),
            # and zero major nav keys.
            m_proc = D.adb(
                "-s", serial, "shell", "monkey",
                "-p", shlex.quote(package),
                "--pct-touch", "100",
                "--pct-appswitch", "0",
                "--pct-motion", "0",
                "--pct-trackball", "0",
                "--pct-nav", "0",
                "--pct-majornav", "0",
                "--pct-syskeys", "0",
                "--pct-anyevent", "0",
                "--throttle", "150",
                "--ignore-security-exceptions",
                str(monkey_cap),
                timeout=max(30, monkey_cap * 2),
            )
            if getattr(m_proc, "returncode", 1) == 0:
                counts["monkey_events"] += monkey_cap
                record_exercised({"kind": "ui_monkey", "target": package, "events": monkey_cap})
            else:
                record_skip("ui_monkey", package, "monkey_failed")
            check_fg()


def _exercise_target(
    serial: str,
    workdir: Path,
    inv: dict,
    package: str,
    activity: str | None,
    *,
    mode: str,
    clear_data: bool,
    cfg: C.Config,
    deadline: float | None = None,
    step_delay: float = 0.35,
) -> dict[str, Any]:
    """Run bounded component and/or UI exercising strictly scoped to ``package``."""
    max_comps = DYN._positive_bound(
        cfg.get("dynamic.exercise_max_components"),
        DYN.DEFAULT_EXERCISE_MAX_COMPONENTS,
        minimum=1,
        maximum=DYN.MAX_EXERCISE_COMPONENTS,
        label="dynamic.exercise_max_components",
    )
    ui_steps_cap = DYN._positive_bound(
        cfg.get("dynamic.exercise_ui_steps"),
        DYN.DEFAULT_EXERCISE_UI_STEPS,
        minimum=0,
        maximum=DYN.MAX_EXERCISE_UI_STEPS,
        label="dynamic.exercise_ui_steps",
    )
    monkey_cap = DYN._positive_bound(
        cfg.get("dynamic.exercise_monkey_events"),
        DYN.DEFAULT_EXERCISE_MONKEY_EVENTS,
        minimum=0,
        maximum=DYN.MAX_EXERCISE_MONKEY_EVENTS,
        label="dynamic.exercise_monkey_events",
    )

    if not DYN._is_safe_package(package):
        cov = DYN._empty_exercise_coverage(workdir, inv, package, mode=mode, clear_data=clear_data, max_components=max_comps)
        cov["skipped"].append({"kind": "package", "target": str(package)[:120], "reason": "unsafe_identifier"})
        cov["counts"]["skipped_total"] = 1
        return cov

    plan = DYN._build_exercise_plan(workdir, inv, package, max_components=max_comps)
    exercised: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    counts: dict[str, int] = {
        "activities_exercised": 0,
        "activities_skipped": 0,
        "deeplinks_exercised": 0,
        "deeplinks_skipped": 0,
        "broadcasts_exercised": 0,
        "broadcasts_skipped": 0,
        "ui_steps": 0,
        "ui_taps": 0,
        "monkey_events": 0,
        "off_package_recoveries": 0,
        "exercised_total": 0,
        "skipped_total": 0,
    }

    def _record_skip(kind: str, target: str, reason: str) -> None:
        if len(skipped) < 200:
            skipped.append({"kind": kind, "target": target, "reason": reason})
        counts["skipped_total"] += 1
        if kind == "activity":
            counts["activities_skipped"] += 1
        elif kind == "deeplink":
            counts["deeplinks_skipped"] += 1
        elif kind == "broadcast":
            counts["broadcasts_skipped"] += 1

    def _record_exercised(entry: dict[str, Any]) -> None:
        if len(exercised) < 200:
            exercised.append(entry)
        counts["exercised_total"] += 1
        kind = entry.get("kind")
        if kind == "activity":
            counts["activities_exercised"] += 1
        elif kind == "deeplink":
            counts["deeplinks_exercised"] += 1
        elif kind == "broadcast":
            counts["broadcasts_exercised"] += 1
        elif kind == "ui_tap":
            counts["ui_taps"] += 1

    def _check_foreground_and_recover() -> bool:
        fg = DYN._current_resumed_package(serial)
        if fg is not None and fg != package:
            counts["off_package_recoveries"] += 1
            return DYN._recover_to_package(serial, package, activity)
        return True

    if mode in ("components", "full"):
        DYN._run_component_exerciser(
            serial, package, activity, plan,
            deadline=deadline, step_delay=step_delay,
            record_exercised=_record_exercised,
            record_skip=_record_skip,
            check_fg=_check_foreground_and_recover,
        )

    if mode in ("ui", "full"):
        DYN._run_ui_exerciser(
            serial, package,
            ui_steps_cap=ui_steps_cap, monkey_cap=monkey_cap,
            counts=counts, deadline=deadline, step_delay=step_delay,
            record_exercised=_record_exercised,
            record_skip=_record_skip,
            check_fg=_check_foreground_and_recover,
        )

    return {
        "mode": mode,
        "clear_data": clear_data,
        "source": plan["source"],
        "targets_discovered": plan["discovered"],
        "exercised": exercised,
        "skipped": skipped,
        "counts": counts,
    }
