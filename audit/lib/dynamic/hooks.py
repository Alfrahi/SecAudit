"""Android Frida hook discovery, Java bridge resolution, and script assembly."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

from .. import common as C
from .. import dynamic as DYN


HOOK_DIR = Path(__file__).resolve().parents[2] / "frida"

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
                from .. import static_manifest as SM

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
            # Routed through the facade even though the helper lives in this
            # same module, so a monkeypatch of the historical module-level name
            # still changes what this parser sees.
            norm = DYN._normalize_component_name(str(raw_name or ""), package=package)
            if not norm or (bucket, norm) in seen:
                continue
            seen.add((bucket, norm))
            buckets[bucket].append(norm)
            total += 1
            if total >= 500:
                return {k: v for k, v in buckets.items() if v}
    return {k: v for k, v in buckets.items() if v}

# Frida 17 no longer auto-injects the Java bridge; frida-tools' REPL loads it
# lazily from this file.  We embed it up-front so plain scripts get `Java`.
BRIDGE = None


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


def load_scripts(names: list[str], opts: dict | None = None,
                 *, custom: list[dict] | None = None) -> tuple[str, list[str]]:
    """Assemble the Android Frida agent bundle in bootstrap order.

    ``custom`` carries records from ``DYN.resolve_custom_hooks`` (validated,
    already-read operator scripts); they are appended after every built-in
    hook and always before the ``__boot()`` bootstrap, so a custom script
    sees the same ``_util``/``__SEC``/Java-bridge environment the built-ins
    do and can never reorder the bootstrap.  The content comes from the
    resolver's single read, so the provenance hash recorded for the run is
    the hash of the bytes actually sent to the device.
    """
    parts, loaded = [], []
    util = (DYN.HOOK_DIR / "_util.js").read_text()
    parts.append(util)
    # Options must exist before the hook scripts are evaluated.  The scripts
    # capture __SEC at module load time, so appending it after them silently
    # disabled --spoof/--hide-root/--unpin.
    parts.append("globalThis.__SEC = " + json.dumps(opts or {}) + ";\nfunction __opts() { return (typeof globalThis.__SEC === 'object' && globalThis.__SEC) || {}; }")
    if DYN.BRIDGE and DYN.BRIDGE.exists():
        parts.append("(function () {\n" + DYN.BRIDGE.read_text() +
                     "\nObject.defineProperty(globalThis, 'Java', {value: bridge});\n})();")
        loaded.append("java-bridge")
    else:
        parts.append("send({hook:'_util', data:{event:'java_bridge_missing'}});")
    builtin_paths: set[str] = set()
    # The bootstrap utility is part of the built-in payload even though it is
    # not a hook *name*: re-evaluating it as a "custom" hook would reset its
    # top-level state (the installer registry) mid-bundle and leave the agent
    # reporting zero installers.
    util_p = DYN.HOOK_DIR / "_util.js"
    if util_p.exists():
        try:
            builtin_paths.add(str(util_p.resolve()))
        except OSError:
            pass
    for n in names:
        p = DYN.HOOK_DIR / f"{n}.js"
        if p.exists():
            parts.append(p.read_text())
            loaded.append(n)
            try:
                builtin_paths.add(str(p.resolve()))
            except OSError:
                pass
        else:
            C.warn(f"hook not found: {p}")
    for rec in custom or []:
        if not isinstance(rec, dict) or not str(rec.get("content") or ""):
            continue
        if str(rec.get("path") or "") in builtin_paths:
            C.info(f"custom hook {rec.get('name')} is already a built-in hook; skipped")
            continue
        parts.append(str(rec["content"]))
        loaded.append(f"custom:{rec.get('name')}")
    parts.append("\n// bootstrap (must run last)\n"
                 "try { __boot(); } catch (e) { send({hook:'_util', data:{event:'boot_error', msg:String(e)}}); }\n")
    return "\n;\n".join(parts), loaded
