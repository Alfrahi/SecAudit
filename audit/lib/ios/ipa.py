"""Bounded offline ``.ipa`` ZIP reader, ``Info.plist`` & entitlements checks."""
from __future__ import annotations

import json
import re
import stat
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import Any

from .. import common as C
from ..plist_safe import safe_plist_loads
from .rules_ios import IOS_RULE_META

IPA_MAX_ENTRIES = 10000
IPA_MAX_PLIST_BYTES = 4 * 1024 * 1024
IPA_MAX_BINARY_BYTES = 128 * 1024 * 1024
IPA_MAX_TOTAL_UNCOMPRESSED = 1024 * 1024 * 1024
IPA_MAX_SUBBUNDLES = 64
IPA_MAX_AUX_BINARY_BYTES = 128 * 1024 * 1024
IPA_MAX_XPLAT_FILES = 128

_XPLAT_WEB_EXTS = (".html", ".htm", ".js", ".json", ".xml")
_JB_PROBE_SCHEMES = frozenset({
    "cydia",
    "sileo",
    "zebra",
    "undecimus",
    "filza",
    "activator",
    "cycript",
    "frida",
    "ssh",
})
_URL_SCHEME_RISK_KEYWORDS = (
    "oauth",
    "auth",
    "login",
    "sso",
    "callback",
    "token",
    "pay",
    "wallet",
)
_SENSITIVE_USAGE_KEYS = frozenset({
    "NSLocationAlwaysUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    "NSUserTrackingUsageDescription",
    "NSContactsUsageDescription",
    "NSCameraUsageDescription",
    "NSMicrophoneUsageDescription",
    "NSPhotoLibraryUsageDescription",
    "NSHealthShareUsageDescription",
    "NSHealthUpdateUsageDescription",
    "NSLocalNetworkUsageDescription",
    "NSBluetoothAlwaysUsageDescription",
})
_HIGH_SENSITIVE_USAGE_PREFIXES = (
    "NSLocationAlways",
    "NSUserTrackingUsageDescription",
)
_WEAK_TLS_VERSIONS = frozenset({"TLSv1.0", "TLSv1.1", "SSLv3", "1.0", "1.1"})
_PRIVILEGED_SANDBOX_TRUE_KEYS = (
    "com.apple.private.security.no-sandbox",
    "task_for_pid-allow",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.allow-jit",
)
_CORDOVA_PLUGIN_ID_RE = re.compile(r"""["']?id["']?\s*:\s*["']([A-Za-z0-9_.@/-]{2,120})["']""")


def is_ipa(path: Path | str) -> bool:
    """True when ``path`` ends in ``.ipa`` or is a ZIP containing ``Payload/*.app/Info.plist``."""
    p = Path(path)
    if p.suffix.lower() == ".ipa":
        return True
    if not p.is_file():
        return False
    try:
        with zipfile.ZipFile(p, "r") as zf:
            for name in zf.namelist()[:200]:
                norm = name.replace("\\", "/")
                if norm.startswith("Payload/") and norm.endswith(".app/Info.plist") and norm.count("/") == 2:
                    return True
    except (OSError, zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error, EOFError):
        return False
    return False


def _validate_zip_member(info: zipfile.ZipInfo) -> str | None:
    """Return normalized POSIX path or raise ``ValueError`` on Zip Slip / symlink."""
    name = (info.filename or "").replace("\\", "/")
    if not name or "\x00" in name:
        raise ValueError(f"invalid archive entry name: {info.filename!r}")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        raise ValueError(f"absolute path in IPA archive: {info.filename!r}")
    mode = (info.external_attr >> 16) & 0o170000
    if mode == stat.S_IFLNK:
        raise ValueError(f"symlink entry rejected in IPA archive: {info.filename!r}")
    parts = PurePosixPath(name).parts
    if ".." in parts:
        raise ValueError(f"Zip Slip traversal rejected in IPA archive: {info.filename!r}")
    return name


def _read_member_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> bytes:
    if info.file_size > max_bytes:
        raise ValueError(f"IPA member {info.filename!r} exceeds cap ({info.file_size} > {max_bytes})")
    try:
        with zf.open(info, "r") as fh:
            data = fh.read(max_bytes + 1)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error, EOFError, OSError) as exc:
        # A structurally valid archive can still carry an unreadable member
        # (unsupported compression, patched/encrypted flag bits, corrupt
        # deflate stream, lying CRC/sizes).  The bounded reader's documented
        # failure type is ValueError, so every member-level read failure is
        # normalised to one instead of leaking the archive-internal exception.
        raise ValueError(f"IPA member {info.filename!r} is not readable: {exc}") from exc
    if len(data) > max_bytes:
        raise ValueError(f"IPA member uncompressed payload exceeded cap ({max_bytes} bytes)")
    return data


def _extract_mobileprovision_plist(blob: bytes) -> dict[str, Any]:
    start = blob.find(b"<plist")
    end = blob.find(b"</plist>")
    if start < 0 or end < start:
        return {}
    xml_slice = blob[start : end + len(b"</plist>")]
    try:
        parsed = safe_plist_loads(xml_slice)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _validate_bundle_executable(exe_name: Any, *, label: str = "CFBundleExecutable") -> str:
    """Validate that a bundle executable name is a clean single filename without traversal."""
    exe = str(exe_name or "").strip()
    if not exe:
        return ""
    if "\x00" in exe or "/" in exe or "\\" in exe or ".." in PurePosixPath(exe).parts:
        raise ValueError(f"unsafe {label} path rejected: {exe!r}")
    return exe


def _safe_decode_plist(blob: bytes) -> dict[str, Any]:
    """Safely decode an XML or binary plist dictionary; return ``{}`` if malformed."""
    try:
        parsed = safe_plist_loads(blob)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _detect_ios_framework(names: list[str], app_prefix: str) -> dict[str, Any]:
    rel_names = [n[len(app_prefix) :] for n in names if n.startswith(app_prefix)]
    markers: list[str] = []
    if any("Flutter.framework/" in r or r.startswith("Frameworks/App.framework") for r in rel_names):
        markers = [r for r in rel_names if "Flutter.framework/" in r or "App.framework/" in r][:4]
        return {"name": "flutter", "language": "Dart", "opaque": True, "evidence": markers}
    if any(r == "main.jsbundle" or r.endswith((".jsbundle", ".hbc")) for r in rel_names):
        markers = [r for r in rel_names if r.endswith((".jsbundle", ".hbc"))][:4]
        return {"name": "react-native", "language": "JavaScript", "opaque": True, "evidence": markers}
    if any("global-metadata.dat" in r or "UnityFramework.framework" in r for r in rel_names):
        markers = [r for r in rel_names if "global-metadata.dat" in r or "UnityFramework.framework" in r][:4]
        return {"name": "unity", "language": "C#", "opaque": True, "evidence": markers}
    if any(
        r.endswith((".dll", ".aotdata"))
        or r.startswith(("Assemblies/", "assemblies/"))
        or (PurePosixPath(r).name.startswith("assemblies") and r.endswith(".blob"))
        or ("Xamarin" in r and ".framework/" in r)
        or "Mono.framework/" in r
        or "libmonosgen" in r
        for r in rel_names
    ):
        markers = [
            r for r in rel_names
            if r.endswith((".dll", ".aotdata", ".blob")) or "Xamarin" in r or "Mono.framework" in r or "libmonosgen" in r
        ][:4]
        return {"name": "xamarin", "language": "C#/.NET", "opaque": True, "evidence": markers}
    if any(
        r in ("capacitor.config.json", "assets/capacitor.config.json")
        or "Capacitor.framework/" in r
        or "CapacitorCordova.framework/" in r
        or (r.startswith("Frameworks/Capacitor") and ".framework/" in r)
        for r in rel_names
    ):
        markers = [
            r for r in rel_names
            if "capacitor" in r.lower() or "Capacitor" in r
        ][:4]
        return {"name": "capacitor", "language": "JavaScript", "opaque": True, "evidence": markers}
    if any(
        r in ("config.xml", "res/xml/config.xml", "www/cordova.js", "www/cordova_plugins.js")
        or "Cordova.framework/" in r
        or (r.startswith("www/") and "cordova" in r.lower())
        for r in rel_names
    ):
        markers = [
            r for r in rel_names
            if r in ("config.xml", "res/xml/config.xml", "www/cordova.js", "www/cordova_plugins.js")
            or "Cordova" in r
        ][:4]
        return {"name": "cordova", "language": "JavaScript", "opaque": True, "evidence": markers}
    return {"name": "native", "language": "Swift/Objective-C", "opaque": False, "evidence": []}


def _extract_capacitor_plugins(bundle_assets: dict[str, bytes], rel_names: list[str]) -> list[str]:
    """Identify Capacitor and Cordova native plugins from config manifests and embedded bundles."""
    plugins: list[str] = []
    seen: set[str] = set()

    def _add_plugin(name: Any) -> None:
        s = str(name or "").strip()
        if s and s not in seen and len(plugins) < 64:
            seen.add(s)
            plugins.append(s)

    for cfg_rel in ("capacitor.config.json", "assets/capacitor.config.json"):
        raw = bundle_assets.get(cfg_rel)
        if not raw:
            continue
        try:
            doc = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            doc = None
        if isinstance(doc, dict):
            for cls in (doc.get("packageClassList") or [])[:64]:
                _add_plugin(cls)
            if isinstance(doc.get("plugins"), dict):
                for key in list(doc["plugins"].keys())[:64]:
                    _add_plugin(key)

    for r in rel_names:
        if r.startswith("Frameworks/Capacitor") and ".framework/" in r:
            fw = r.split("/")[1]
            if fw not in {"Capacitor.framework", "CapacitorCordova.framework"}:
                _add_plugin(fw)
        elif r.startswith(("public/plugins/", "www/plugins/")):
            parts = r.split("/")
            if len(parts) >= 3 and parts[2]:
                _add_plugin(parts[2])

    for js_rel in ("www/cordova_plugins.js", "public/cordova_plugins.js"):
        raw = bundle_assets.get(js_rel)
        if not raw:
            continue
        text = raw.decode("utf-8", errors="replace")[:256 * 1024]
        for m in _CORDOVA_PLUGIN_ID_RE.finditer(text):
            _add_plugin(m.group(1))
    return plugins


def _discover_subbundle_dirs(rel_names: list[str], prefix: str, suffix: str) -> list[str]:
    """Return sorted distinct sub-bundle directories (e.g., ``PlugIns/Ext.appex``)."""
    dirs: set[str] = set()
    for rel in rel_names:
        if not rel.startswith(prefix):
            continue
        parts = rel.split("/")
        for idx, part in enumerate(parts[1:], start=1):
            if part.endswith(suffix):
                dirs.add("/".join(parts[: idx + 1]))
                break
    return sorted(dirs)


def inspect_ipa(ipa_path: Path, *, max_binary_bytes: int = IPA_MAX_BINARY_BYTES) -> dict[str, Any]:
    """Validate and read bounded manifests, entitlements, main/sub-bundle Mach-Os, and xplat assets."""
    p = Path(ipa_path)
    info_plist: dict[str, Any] = {}
    provision_doc: dict[str, Any] = {}
    macho_bytes: bytes = b""
    macho_rel = ""
    macho_status = "skipped"
    macho_skip_reason = "CFBundleExecutable missing or invalid"
    framework = {"name": "native", "language": "Swift/Objective-C", "opaque": False, "evidence": []}
    bundle_assets: dict[str, bytes] = {}
    app_prefix = ""
    safe_names: list[str] = []
    app_extensions: list[dict[str, Any]] = []
    frameworks: list[dict[str, Any]] = []
    privacy_manifests: list[dict[str, Any]] = []
    has_main_privacy_manifest = False
    capacitor_plugins: list[str] = []
    subbundles_coverage: dict[str, Any] = {
        "extensions_total": 0,
        "extensions_inspected": 0,
        "frameworks_total": 0,
        "frameworks_inspected": 0,
        "privacy_manifests_total": 0,
        "privacy_manifests_inspected": 0,
        "aux_binary_bytes": 0,
        "skipped_subbundles": [],
    }

    try:
        zip_ctx = zipfile.ZipFile(p, "r")
    except (NotImplementedError, RuntimeError, zlib.error) as exc:
        # A zip-shaped file whose container headers declare unsupported
        # features (a too-new extract version, patched data, encryption)
        # raises outside zipfile's BadZipFile vocabulary.  The inspection
        # failure contract for malformed input is ValueError, so container
        # level open failures are normalised to match.
        raise ValueError(f"IPA archive is not readable: {exc}") from exc
    with zip_ctx as zf:
        infos = zf.infolist()
        if len(infos) > IPA_MAX_ENTRIES:
            raise ValueError(f"IPA entry count {len(infos)} exceeds {IPA_MAX_ENTRIES} cap")
        total_uncomp = 0
        by_name: dict[str, zipfile.ZipInfo] = {}
        for zi in infos:
            norm = _validate_zip_member(zi)
            if norm is None:
                raise ValueError(f"IPA contains unsafe zip member: {zi.filename!r}")
            total_uncomp += max(0, int(zi.file_size))
            if total_uncomp > IPA_MAX_TOTAL_UNCOMPRESSED:
                raise ValueError("IPA total uncompressed bytes exceed cap")
            by_name[norm] = zi
            safe_names.append(norm)

        plist_candidates = sorted(
            n for n in safe_names
            if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2
        )
        if not plist_candidates:
            raise ValueError("IPA missing Payload/<App>.app/Info.plist")
        plist_path = plist_candidates[0]
        app_prefix = plist_path[: -len("Info.plist")]
        app_bundle_name = Path(app_prefix[:-1]).name
        plist_blob = _read_member_bounded(zf, by_name[plist_path], IPA_MAX_PLIST_BYTES)
        try:
            parsed = safe_plist_loads(plist_blob)
        except Exception as exc:
            # A truncated or corrupt manifest is malformed input, not a parser
            # crash: the inspection failure contract for structural problems
            # elsewhere in this reader is ValueError, so the plist decoder's
            # own exception type is normalised to match.
            raise ValueError(f"Info.plist is not a readable property list: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("Info.plist root must be a dictionary")
        info_plist = parsed

        prov_path = app_prefix + "embedded.mobileprovision"
        if prov_path in by_name:
            prov_blob = _read_member_bounded(zf, by_name[prov_path], IPA_MAX_PLIST_BYTES)
            provision_doc = _extract_mobileprovision_plist(prov_blob)

        exe_name = _validate_bundle_executable(info_plist.get("CFBundleExecutable"), label="CFBundleExecutable")
        if exe_name:
            candidate_bin = app_prefix + exe_name
            zi_bin = by_name.get(candidate_bin)
            if zi_bin is None:
                macho_skip_reason = f"main binary {exe_name!r} not present in the archive"
            elif zi_bin.is_dir():
                macho_skip_reason = f"main binary {exe_name!r} is a directory entry"
            else:
                # A main binary rejected by the bounded size reader is recorded
                # as a skip (with its reason) instead of failing the whole
                # inspection; name/path validation for every archive member
                # already happened above.
                try:
                    macho_bytes = _read_member_bounded(zf, zi_bin, max_binary_bytes)
                    macho_rel = f"Payload/{app_bundle_name}/{exe_name}"
                    if macho_bytes:
                        macho_status = "read"
                        macho_skip_reason = ""
                    else:
                        macho_skip_reason = f"main binary {exe_name!r} is empty"
                except ValueError as exc:
                    macho_skip_reason = str(exc)

        rel_names = [n[len(app_prefix) :] for n in safe_names if n.startswith(app_prefix)]
        framework = _detect_ios_framework(safe_names, app_prefix)
        xplat_exact = (
            "main.jsbundle",
            "assets/main.jsbundle",
            "Frameworks/App.framework/App",
            "Frameworks/Flutter.framework/Flutter",
            "Frameworks/App.framework/flutter_assets/kernel_blob.bin",
            "flutter_assets/kernel_blob.bin",
            "Data/Managed/Metadata/global-metadata.dat",
            "Assets/bin/Data/Managed/Metadata/global-metadata.dat",
            "Frameworks/UnityFramework.framework/UnityFramework",
            "capacitor.config.json",
            "assets/capacitor.config.json",
            "config.xml",
            "res/xml/config.xml",
            "www/cordova.js",
            "www/cordova_plugins.js",
            "www/index.html",
            "public/cordova_plugins.js",
            "public/index.html",
            "assemblies.blob",
            "Assemblies/assemblies.blob",
            "assemblies/assemblies.blob",
            "assemblies.manifest",
            "Assemblies/assemblies.manifest",
        )
        xplat_rels: list[str] = []
        seen_xplat: set[str] = set()

        def _queue_xplat(rel_item: str) -> None:
            if rel_item not in seen_xplat and (app_prefix + rel_item) in by_name and not by_name[app_prefix + rel_item].is_dir():
                seen_xplat.add(rel_item)
                xplat_rels.append(rel_item)

        for cand_rel in xplat_exact:
            _queue_xplat(cand_rel)

        extra_bundles = sorted(
            r for r in rel_names
            if r not in seen_xplat and r.endswith((".jsbundle", ".hbc"))
        )[:16]
        for r in extra_bundles:
            _queue_xplat(r)

        def _xamarin_priority(rel_item: str) -> tuple[int, str]:
            name_low = PurePosixPath(rel_item).name.lower()
            if name_low.startswith("assemblies") and name_low.endswith(".blob"):
                return (0, rel_item)
            if name_low.startswith(("system.", "microsoft.", "mono.", "mscorlib.", "netstandard.")):
                return (2, rel_item)
            return (1, rel_item)

        extra_xamarin = sorted(
            (
                r for r in rel_names
                if r not in seen_xplat
                and (
                    r.endswith((".dll", ".aotdata"))
                    or (PurePosixPath(r).name.startswith("assemblies") and r.endswith(".blob"))
                )
            ),
            key=_xamarin_priority,
        )[:48]
        for r in extra_xamarin:
            _queue_xplat(r)

        extra_web = sorted(
            r for r in rel_names
            if r not in seen_xplat
            and (r.startswith(("www/", "public/")))
            and r.lower().endswith(_XPLAT_WEB_EXTS)
        )[:64]
        for r in extra_web:
            _queue_xplat(r)

        total_xplat_bytes = 0
        max_xplat_total = 128 * 1024 * 1024
        for cand_rel in xplat_rels[:IPA_MAX_XPLAT_FILES]:
            full = app_prefix + cand_rel
            zi = by_name.get(full)
            if zi is None or zi.is_dir():
                continue
            per_cap = min(max_binary_bytes, max_xplat_total - total_xplat_bytes)
            if per_cap <= 0:
                break
            try:
                blob = _read_member_bounded(zf, zi, per_cap)
            except ValueError:
                continue
            bundle_assets[cand_rel] = blob
            total_xplat_bytes += len(blob)

        aux_binary_bytes = 0

        def _read_aux_binary(rel_candidates: tuple[str, ...]) -> tuple[str, bytes, str]:
            nonlocal aux_binary_bytes
            for rel_cand in rel_candidates:
                if rel_cand in bundle_assets:
                    raw_cached = bundle_assets[rel_cand]
                    return f"Payload/{app_bundle_name}/{rel_cand}", raw_cached, ""
                zi_cand = by_name.get(app_prefix + rel_cand)
                if zi_cand is None or zi_cand.is_dir():
                    continue
                remaining = IPA_MAX_AUX_BINARY_BYTES - aux_binary_bytes
                per_cap = min(max_binary_bytes, remaining)
                if per_cap <= 0 or zi_cand.file_size > per_cap:
                    return (
                        f"Payload/{app_bundle_name}/{rel_cand}",
                        b"",
                        "aux_binary_cap_exceeded",
                    )
                try:
                    raw = _read_member_bounded(zf, zi_cand, per_cap)
                except ValueError as exc:
                    return f"Payload/{app_bundle_name}/{rel_cand}", b"", str(exc)
                aux_binary_bytes += len(raw)
                return f"Payload/{app_bundle_name}/{rel_cand}", raw, ""
            return "", b"", ""

        # Bounded inspection of embedded PlugIns/*.appex extensions
        ext_dirs = _discover_subbundle_dirs(rel_names, "PlugIns/", ".appex")
        subbundles_coverage["extensions_total"] = len(ext_dirs)
        if len(ext_dirs) > IPA_MAX_SUBBUNDLES:
            subbundles_coverage["skipped_subbundles"].append(
                f"extensions_capped:{len(ext_dirs)}>{IPA_MAX_SUBBUNDLES}"
            )
        for ext_dir in ext_dirs[:IPA_MAX_SUBBUNDLES]:
            ext_name = PurePosixPath(ext_dir).name
            ext_plist: dict[str, Any] = {}
            ext_plist_rel = f"{ext_dir}/Info.plist"
            if (app_prefix + ext_plist_rel) in by_name:
                try:
                    ext_plist = _safe_decode_plist(
                        _read_member_bounded(zf, by_name[app_prefix + ext_plist_rel], IPA_MAX_PLIST_BYTES)
                    )
                except ValueError as exc:
                    subbundles_coverage["skipped_subbundles"].append(f"{ext_dir}:{exc}")
            ext_prov: dict[str, Any] = {}
            ext_prov_rel = f"{ext_dir}/embedded.mobileprovision"
            if (app_prefix + ext_prov_rel) in by_name:
                try:
                    ext_prov = _extract_mobileprovision_plist(
                        _read_member_bounded(zf, by_name[app_prefix + ext_prov_rel], IPA_MAX_PLIST_BYTES)
                    )
                except ValueError:
                    ext_prov = {}
            ext_exe = _validate_bundle_executable(
                ext_plist.get("CFBundleExecutable"), label=f"{ext_name} CFBundleExecutable"
            ) or ext_name[:-len(".appex")]
            ext_macho_rel, ext_macho_bytes, skip_why = _read_aux_binary((f"{ext_dir}/{ext_exe}",))
            ns_ext = ext_plist.get("NSExtension") if isinstance(ext_plist.get("NSExtension"), dict) else {}
            app_extensions.append({
                "name": ext_name,
                "location": f"Payload/{app_bundle_name}/{ext_dir}",
                "rel_dir": ext_dir,
                "extension_point": str(ns_ext.get("NSExtensionPointIdentifier") or "").strip(),
                "info_plist": ext_plist,
                "mobileprovision": ext_prov,
                "entitlements": dict(ext_prov.get("Entitlements") or {}),
                "macho_rel": ext_macho_rel,
                "macho_bytes": ext_macho_bytes,
                "skipped_reason": skip_why,
            })
        subbundles_coverage["extensions_inspected"] = len(app_extensions)

        # Bounded inspection of embedded Frameworks/*.framework binaries & Info.plists
        fw_dirs = _discover_subbundle_dirs(rel_names, "Frameworks/", ".framework")
        subbundles_coverage["frameworks_total"] = len(fw_dirs)
        if len(fw_dirs) > IPA_MAX_SUBBUNDLES:
            subbundles_coverage["skipped_subbundles"].append(
                f"frameworks_capped:{len(fw_dirs)}>{IPA_MAX_SUBBUNDLES}"
            )
        for fw_dir in fw_dirs[:IPA_MAX_SUBBUNDLES]:
            fw_name = PurePosixPath(fw_dir).name
            fw_plist: dict[str, Any] = {}
            fw_plist_rel = f"{fw_dir}/Info.plist"
            if (app_prefix + fw_plist_rel) in by_name:
                try:
                    fw_plist = _safe_decode_plist(
                        _read_member_bounded(zf, by_name[app_prefix + fw_plist_rel], IPA_MAX_PLIST_BYTES)
                    )
                except ValueError as exc:
                    subbundles_coverage["skipped_subbundles"].append(f"{fw_dir}:{exc}")
            fw_exe = _validate_bundle_executable(
                fw_plist.get("CFBundleExecutable"), label=f"{fw_name} CFBundleExecutable"
            ) or fw_name[:-len(".framework")]
            fw_macho_rel, fw_macho_bytes, skip_why = _read_aux_binary(
                (f"{fw_dir}/{fw_exe}", f"{fw_dir}/Versions/A/{fw_exe}")
            )
            frameworks.append({
                "name": fw_name,
                "location": f"Payload/{app_bundle_name}/{fw_dir}",
                "rel_dir": fw_dir,
                "info_plist": fw_plist,
                "macho_rel": fw_macho_rel,
                "macho_bytes": fw_macho_bytes,
                "skipped_reason": skip_why,
            })
        subbundles_coverage["frameworks_inspected"] = len(frameworks)
        subbundles_coverage["aux_binary_bytes"] = aux_binary_bytes

        # Bounded inspection of PrivacyInfo.xcprivacy manifests across bundle & SDKs
        priv_rels = sorted(
            r for r in rel_names
            if r == "PrivacyInfo.xcprivacy" or r.endswith("/PrivacyInfo.xcprivacy")
        )
        has_main_privacy_manifest = "PrivacyInfo.xcprivacy" in priv_rels
        subbundles_coverage["privacy_manifests_total"] = len(priv_rels)
        for priv_rel in priv_rels[:IPA_MAX_SUBBUNDLES]:
            zi_priv = by_name.get(app_prefix + priv_rel)
            if zi_priv is None or zi_priv.is_dir():
                continue
            try:
                pm_doc = _safe_decode_plist(_read_member_bounded(zf, zi_priv, IPA_MAX_PLIST_BYTES))
            except ValueError as exc:
                subbundles_coverage["skipped_subbundles"].append(f"{priv_rel}:{exc}")
                continue
            scope = (
                "app" if priv_rel == "PrivacyInfo.xcprivacy"
                else "extension" if priv_rel.startswith("PlugIns/")
                else "framework" if priv_rel.startswith("Frameworks/")
                else "resource"
            )
            privacy_manifests.append({
                "location": f"Payload/{app_bundle_name}/{priv_rel}",
                "rel_path": priv_rel,
                "scope": scope,
                "manifest": pm_doc,
            })
        subbundles_coverage["privacy_manifests_inspected"] = len(privacy_manifests)

        capacitor_plugins = _extract_capacitor_plugins(bundle_assets, rel_names)

    return {
        "app_prefix": app_prefix,
        "info_plist": info_plist,
        "mobileprovision": provision_doc,
        "provision_entitlements": dict(provision_doc.get("Entitlements") or {}),
        "macho_rel": macho_rel,
        "macho_bytes": macho_bytes,
        "macho_status": macho_status,
        "macho_skip_reason": macho_skip_reason,
        "framework": framework,
        "bundle_assets": bundle_assets,
        "entries": len(safe_names),
        "app_extensions": app_extensions,
        "frameworks": frameworks,
        "privacy_manifests": privacy_manifests,
        "has_main_privacy_manifest": has_main_privacy_manifest,
        "capacitor_plugins": capacitor_plugins,
        "subbundles_coverage": subbundles_coverage,
    }


def _mk_ipa_finding(
    rule_id: str,
    confidence: str,
    evidence: str,
    *,
    location: str,
    severity: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta = IOS_RULE_META[rule_id]
    return {
        "rule_id": rule_id,
        "title": meta["title"],
        "severity": severity or meta["severity"],
        "confidence": confidence,
        "masvs": meta["masvs"],
        "cwe": meta.get("cwe", ""),
        "evidence": C.redact(str(evidence)),
        "location": location,
        "snippet": "",
        "source": "static",
        "description": meta["description"],
        "impact": meta["impact"],
        "remediation": meta["remediation"],
        "verify": meta["verify"],
        "extra": dict(extra or {}),
    }


def plist_findings(
    info_plist: dict[str, Any],
    location: str = "Info.plist",
    *,
    bundle_role: str = "app",
) -> list[dict[str, Any]]:
    """Evaluate iOS ``Info.plist`` security controls, ATS, extensions, documents, and privacy usage."""
    out: list[dict[str, Any]] = []
    if not isinstance(info_plist, dict):
        return out

    ats = info_plist.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        reasons: list[str] = []
        weak_tls_reasons: list[str] = []
        if ats.get("NSAllowsArbitraryLoads") is True:
            reasons.append("NSAllowsArbitraryLoads=true")
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            reasons.append("NSAllowsArbitraryLoadsInWebContent=true")
        if ats.get("NSAllowsArbitraryLoadsForMedia") is True:
            weak_tls_reasons.append("NSAllowsArbitraryLoadsForMedia=true")
        exc_domains = ats.get("NSExceptionDomains")
        if isinstance(exc_domains, dict):
            insecure_domains: list[str] = []
            for dom, cfg_d in sorted(exc_domains.items()):
                if not isinstance(cfg_d, dict):
                    continue
                dom_s = str(dom)
                if (
                    cfg_d.get("NSExceptionAllowsInsecureHTTPLoads") is True
                    or cfg_d.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads") is True
                ):
                    insecure_domains.append(dom_s)
                min_tls = str(
                    cfg_d.get("NSExceptionMinimumTLSVersion")
                    or cfg_d.get("NSThirdPartyExceptionMinimumTLSVersion")
                    or ""
                ).strip()
                if min_tls in _WEAK_TLS_VERSIONS:
                    weak_tls_reasons.append(f"{dom_s}:{min_tls}")
                if (
                    cfg_d.get("NSExceptionRequiresForwardSecrecy") is False
                    or cfg_d.get("NSThirdPartyExceptionRequiresForwardSecrecy") is False
                ):
                    weak_tls_reasons.append(f"{dom_s}:RequiresForwardSecrecy=false")
            if insecure_domains:
                reasons.append(f"NSExceptionDomains HTTP allowed for {', '.join(insecure_domains[:5])}")
        if reasons:
            out.append(
                _mk_ipa_finding(
                    "IOS-PLIST-ATS-ARBITRARY-LOADS",
                    "confirmed",
                    "; ".join(reasons),
                    location=location,
                    extra={"ats_reasons": reasons},
                )
            )
        if weak_tls_reasons:
            out.append(
                _mk_ipa_finding(
                    "IOS-PLIST-ATS-WEAK-TLS",
                    "confirmed",
                    "; ".join(weak_tls_reasons[:8]),
                    location=location,
                    extra={"weak_tls_reasons": weak_tls_reasons},
                )
            )

    url_types = info_plist.get("CFBundleURLTypes")
    if isinstance(url_types, list):
        schemes: list[str] = []
        high_risk_schemes: list[str] = []
        for entry in url_types:
            if isinstance(entry, dict):
                for sc in entry.get("CFBundleURLSchemes") or []:
                    s = str(sc).strip()
                    if s and s not in schemes:
                        schemes.append(s)
                        low_s = s.lower()
                        if (
                            low_s in {"http", "https", "file", "javascript", "data"}
                            or len(low_s) <= 2
                            or any(kw in low_s for kw in _URL_SCHEME_RISK_KEYWORDS)
                        ):
                            high_risk_schemes.append(s)
        if schemes:
            risk_note = f" (high-risk/auth/generic: {', '.join(high_risk_schemes[:5])})" if high_risk_schemes else ""
            out.append(
                _mk_ipa_finding(
                    "IOS-PLIST-URL-SCHEMES",
                    "confirmed",
                    f"Custom URL schemes declared: {', '.join(schemes[:10])}{risk_note}",
                    location=location,
                    severity="medium" if high_risk_schemes else None,
                    extra={"schemes": schemes, "high_risk_schemes": high_risk_schemes},
                )
            )

    queries = info_plist.get("LSApplicationQueriesSchemes")
    if isinstance(queries, list) and queries:
        clean_q = [str(x).strip() for x in queries if str(x).strip()]
        if clean_q:
            jb_probes = [q for q in clean_q if q.lower() in _JB_PROBE_SCHEMES]
            tags: list[str] = []
            if len(clean_q) > 50:
                tags.append("exceeds >50 queries")
            elif len(clean_q) >= 15:
                tags.append("broad >=15 queries")
            if jb_probes:
                tags.append(f"jailbreak-probes={','.join(jb_probes[:5])}")
            suffix = f" [{' ; '.join(tags)}]" if tags else ""
            out.append(
                _mk_ipa_finding(
                    "IOS-PLIST-QUERY-SCHEMES",
                    "confirmed",
                    f"{len(clean_q)} queried URL scheme(s): {', '.join(clean_q[:8])}{suffix}",
                    location=location,
                    severity="medium" if len(clean_q) > 50 else None,
                    extra={
                        "query_schemes": clean_q[:64],
                        "count": len(clean_q),
                        "jailbreak_probe_schemes": jb_probes,
                    },
                )
            )

    sharing_flags = []
    if info_plist.get("UIFileSharingEnabled") is True:
        sharing_flags.append("UIFileSharingEnabled=true")
    if info_plist.get("LSSupportsOpeningDocumentsInPlace") is True:
        sharing_flags.append("LSSupportsOpeningDocumentsInPlace=true")
    if info_plist.get("UISupportsDocumentBrowser") is True:
        sharing_flags.append("UISupportsDocumentBrowser=true")
    if sharing_flags:
        out.append(
            _mk_ipa_finding(
                "IOS-PLIST-FILE-SHARING",
                "confirmed",
                ", ".join(sharing_flags),
                location=location,
                extra={"flags": sharing_flags},
            )
        )

    doc_types = info_plist.get("CFBundleDocumentTypes")
    ut_exported = info_plist.get("UTExportedTypeDeclarations")
    declared_docs: list[str] = []
    if isinstance(doc_types, list):
        for entry in doc_types[:32]:
            if isinstance(entry, dict):
                name = str(entry.get("CFBundleTypeName") or "").strip()
                ctypes = [str(x).strip() for x in (entry.get("LSItemContentTypes") or []) if str(x).strip()]
                label = name or (ctypes[0] if ctypes else "")
                if label and label not in declared_docs:
                    declared_docs.append(label)
    if isinstance(ut_exported, list):
        for entry in ut_exported[:32]:
            if isinstance(entry, dict):
                uid = str(entry.get("UTTypeIdentifier") or entry.get("UTTypeDescription") or "").strip()
                if uid and uid not in declared_docs:
                    declared_docs.append(uid)
    if declared_docs:
        out.append(
            _mk_ipa_finding(
                "IOS-PLIST-DOCUMENT-TYPES",
                "confirmed",
                f"Document/UTI types declared: {', '.join(declared_docs[:8])}",
                location=location,
                extra={"document_types": declared_docs},
            )
        )

    if bundle_role == "app" and info_plist and info_plist.get("UIApplicationExitsOnSuspend") is not True:
        out.append(
            _mk_ipa_finding(
                "IOS-PLIST-BACKGROUND-SNAPSHOT",
                "potential",
                "UIApplicationExitsOnSuspend is absent/false; verify screen obscuring on resignActive",
                location=location,
            )
        )

    ns_ext = info_plist.get("NSExtension")
    if isinstance(ns_ext, dict):
        ext_point = str(ns_ext.get("NSExtensionPointIdentifier") or "").strip()
        principal = str(ns_ext.get("NSExtensionPrincipalClass") or ns_ext.get("NSExtensionMainStoryboard") or "").strip()
        if ext_point or principal:
            out.append(
                _mk_ipa_finding(
                    "IOS-PLIST-APP-EXTENSION",
                    "confirmed",
                    f"NSExtensionPointIdentifier={ext_point or 'unspecified'}",
                    location=location,
                    extra={"extension_point": ext_point, "principal": principal},
                )
            )
        ext_attrs = ns_ext.get("NSExtensionAttributes") if isinstance(ns_ext.get("NSExtensionAttributes"), dict) else {}
        if ext_point == "com.apple.keyboard-service" and (
            ext_attrs.get("RequestsOpenAccess") is True or info_plist.get("RequestsOpenAccess") is True
        ):
            out.append(
                _mk_ipa_finding(
                    "IOS-PLIST-KEYBOARD-OPEN-ACCESS",
                    "confirmed",
                    "com.apple.keyboard-service sets RequestsOpenAccess=true",
                    location=location,
                    extra={"extension_point": ext_point, "requests_open_access": True},
                )
            )

    usage_keys = sorted(
        k for k, v in info_plist.items()
        if isinstance(k, str)
        and k.startswith("NS")
        and k.endswith("UsageDescription")
        and str(v or "").strip()
    )
    if usage_keys:
        prioritized = [k for k in usage_keys if k in _SENSITIVE_USAGE_KEYS] + [
            k for k in usage_keys if k not in _SENSITIVE_USAGE_KEYS
        ]
        elevated = any(k.startswith(_HIGH_SENSITIVE_USAGE_PREFIXES) for k in usage_keys)
        out.append(
            _mk_ipa_finding(
                "IOS-PLIST-PRIVACY-PERMISSIONS",
                "confirmed",
                f"{len(usage_keys)} usage description(s): {', '.join(prioritized[:6])}",
                location=location,
                severity="low" if elevated else None,
                extra={"usage_keys": prioritized, "elevated_tracking_or_always_location": elevated},
            )
        )
    return out


def privacy_manifest_findings(manifest: dict[str, Any], location: str = "PrivacyInfo.xcprivacy") -> list[dict[str, Any]]:
    """Evaluate ``PrivacyInfo.xcprivacy`` tracking declarations, domains, and Required Reasons APIs."""
    out: list[dict[str, Any]] = []
    if not isinstance(manifest, dict) or not manifest:
        return out

    tracking_flag = manifest.get("NSPrivacyTracking") is True
    domains = [str(d).strip() for d in (manifest.get("NSPrivacyTrackingDomains") or []) if str(d).strip()]
    collected = manifest.get("NSPrivacyCollectedDataTypes") or []
    linked_or_tracking_types: list[str] = []
    if isinstance(collected, list):
        for entry in collected[:64]:
            if not isinstance(entry, dict):
                continue
            dtype = str(entry.get("NSPrivacyCollectedDataType") or "").strip()
            if entry.get("NSPrivacyCollectedDataTypeTracking") is True or entry.get("NSPrivacyCollectedDataTypeLinked") is True:
                if dtype:
                    linked_or_tracking_types.append(dtype)
    if tracking_flag or domains or linked_or_tracking_types:
        cleartext_domains = [d for d in domains if d.lower().startswith("http://")]
        parts: list[str] = []
        if tracking_flag:
            parts.append("NSPrivacyTracking=true")
        if domains:
            parts.append(f"domains={','.join(domains[:5])}")
        if linked_or_tracking_types:
            parts.append(f"linked/tracking={','.join(linked_or_tracking_types[:5])}")
        out.append(
            _mk_ipa_finding(
                "IOS-PRIVACY-MANIFEST-TRACKING",
                "confirmed",
                "; ".join(parts),
                location=location,
                severity="medium" if cleartext_domains else None,
                extra={
                    "tracking": tracking_flag,
                    "tracking_domains": domains,
                    "cleartext_tracking_domains": cleartext_domains,
                    "collected_types": linked_or_tracking_types,
                },
            )
        )

    api_types = manifest.get("NSPrivacyAccessedAPITypes")
    if isinstance(api_types, list) and api_types:
        api_pairs: list[str] = []
        for entry in api_types[:32]:
            if not isinstance(entry, dict):
                continue
            cat = str(entry.get("NSPrivacyAccessedAPIType") or "").strip()
            reasons = [str(r).strip() for r in (entry.get("NSPrivacyAccessedAPITypeReasons") or []) if str(r).strip()]
            if cat:
                api_pairs.append(f"{cat}({','.join(reasons) or 'no-reason'})")
        if api_pairs:
            out.append(
                _mk_ipa_finding(
                    "IOS-PRIVACY-MANIFEST-API",
                    "confirmed",
                    "; ".join(api_pairs[:6]),
                    location=location,
                    extra={"api_types": api_pairs},
                )
            )
    return out


def missing_privacy_manifest_finding(location: str = "Info.plist") -> dict[str, Any]:
    """Emit an informational finding when main ``PrivacyInfo.xcprivacy`` is absent."""
    return _mk_ipa_finding(
        "IOS-PRIVACY-MANIFEST-MISSING",
        "likely",
        "No root PrivacyInfo.xcprivacy found in Payload/<App>.app/",
        location=location,
    )


def capacitor_plugin_findings(plugins: list[str], location: str = "capacitor.config.json") -> list[dict[str, Any]]:
    """Emit an informational surface finding listing discovered Capacitor/Cordova plugins."""
    clean = [str(p).strip() for p in (plugins or []) if str(p).strip()]
    if not clean:
        return []
    return [
        _mk_ipa_finding(
            "IOS-XPLAT-CAPACITOR-PLUGINS",
            "confirmed",
            f"{len(clean)} native bridge plugin(s): {', '.join(clean[:8])}",
            location=location,
            extra={"plugins": clean},
        )
    ]


def entitlement_findings(entitlements: dict[str, Any], location: str = "entitlements") -> list[dict[str, Any]]:
    """Evaluate iOS entitlements from ``embedded.mobileprovision`` or ``LC_CODE_SIGNATURE``."""
    out: list[dict[str, Any]] = []
    if not isinstance(entitlements, dict) or not entitlements:
        return out

    if entitlements.get("get-task-allow") is True:
        out.append(
            _mk_ipa_finding(
                "IOS-ENT-DEBUGGABLE",
                "confirmed",
                f"get-task-allow=true in {location}",
                location=location,
            )
        )

    kc_groups = entitlements.get("keychain-access-groups")
    if isinstance(kc_groups, list) and kc_groups:
        groups = [str(g).strip() for g in kc_groups if str(g).strip()]
        if groups:
            wildcards = [g for g in groups if "*" in g]
            out.append(
                _mk_ipa_finding(
                    "IOS-ENT-KEYCHAIN-GROUPS",
                    "confirmed",
                    f"keychain-access-groups: {', '.join(groups[:8])}",
                    location=location,
                    severity="medium" if wildcards else None,
                    extra={"keychain_groups": groups, "wildcard_groups": wildcards},
                )
            )

    assoc = entitlements.get("com.apple.developer.associated-domains")
    if isinstance(assoc, list) and assoc:
        domains = [str(d).strip() for d in assoc if str(d).strip()]
        if domains:
            out.append(
                _mk_ipa_finding(
                    "IOS-ENT-ASSOCIATED-DOMAINS",
                    "confirmed",
                    f"associated-domains: {', '.join(domains[:8])}",
                    location=location,
                    extra={"associated_domains": domains},
                )
            )

    app_groups = entitlements.get("com.apple.security.application-groups")
    if isinstance(app_groups, list) and app_groups:
        ag_clean = [str(g).strip() for g in app_groups if str(g).strip()]
        if ag_clean:
            out.append(
                _mk_ipa_finding(
                    "IOS-ENT-APP-GROUPS",
                    "confirmed",
                    f"application-groups: {', '.join(ag_clean[:8])}",
                    location=location,
                    extra={"application_groups": ag_clean},
                )
            )

    icloud_vals: list[str] = []
    for key in (
        "com.apple.developer.icloud-container-identifiers",
        "com.apple.developer.icloud-services",
        "com.apple.developer.ubiquity-kvstore-identifier",
    ):
        val = entitlements.get(key)
        if isinstance(val, list) and val:
            icloud_vals.extend(f"{key}={','.join(str(x) for x in val[:4])}")
        elif isinstance(val, str) and val.strip():
            icloud_vals.append(f"{key}={val.strip()}")
    if icloud_vals:
        out.append(
            _mk_ipa_finding(
                "IOS-ENT-ICLOUD",
                "confirmed",
                "; ".join(icloud_vals[:6]),
                location=location,
                extra={"icloud_entitlements": icloud_vals},
            )
        )

    if str(entitlements.get("aps-environment") or "").strip().lower() == "development":
        out.append(
            _mk_ipa_finding(
                "IOS-ENT-DEV-APS",
                "confirmed",
                f"aps-environment=development in {location}",
                location=location,
            )
        )

    priv_hits = [k for k in _PRIVILEGED_SANDBOX_TRUE_KEYS if entitlements.get(k) is True]
    if entitlements.get("com.apple.security.app-sandbox") is False:
        priv_hits.append("com.apple.security.app-sandbox=false")
    if priv_hits:
        out.append(
            _mk_ipa_finding(
                "IOS-ENT-PRIVILEGED-SANDBOX",
                "confirmed",
                f"privileged/bypass entitlements: {', '.join(priv_hits)}",
                location=location,
                extra={"entitlement_keys": priv_hits},
            )
        )
    return out


def _entitlement_value_repr(value: Any) -> str:
    """Canonical string form of a plist entitlement value for comparison."""
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(value)


def entitlement_profile_mismatch_findings(
    prov_entitlements: dict[str, Any],
    signed_entitlements: dict[str, Any],
    *,
    location: str = "bundle",
    prov_location: str = "embedded.mobileprovision",
    signed_location: str = "LC_CODE_SIGNATURE",
) -> list[dict[str, Any]]:
    """Compare provisioning-profile and code-signature entitlement dictionaries.

    The embedded.mobileprovision Entitlements declare what the profile grants
    while the LC_CODE_SIGNATURE blob carries what the binary was actually
    signed with; a divergence (a key present in one source only, or a shared
    key carrying a different value) means the binary was re-signed outside the
    provisioned identity.  Values are compared canonically and rendered
    redacted; only key names enter structured extras.
    """
    if (
        not isinstance(prov_entitlements, dict)
        or not isinstance(signed_entitlements, dict)
        or not prov_entitlements
        or not signed_entitlements
    ):
        return []
    prov_keys = set(prov_entitlements)
    signed_keys = set(signed_entitlements)
    extra_in_signature = sorted(signed_keys - prov_keys)
    missing_from_signature = sorted(prov_keys - signed_keys)
    changed: list[dict[str, str]] = []
    for key in sorted(prov_keys & signed_keys):
        prov_repr = _entitlement_value_repr(prov_entitlements[key])
        signed_repr = _entitlement_value_repr(signed_entitlements[key])
        if prov_repr != signed_repr:
            changed.append({
                "key": key,
                "provisioning": C.redact(prov_repr)[:160],
                "signature": C.redact(signed_repr)[:160],
            })
    if not extra_in_signature and not missing_from_signature and not changed:
        return []
    parts: list[str] = []
    if extra_in_signature:
        parts.append(f"signed but not provisioned: {', '.join(extra_in_signature[:8])}")
    if missing_from_signature:
        parts.append(f"provisioned but not signed: {', '.join(missing_from_signature[:8])}")
    if changed:
        parts.append("value diverges: " + ", ".join(c["key"] for c in changed[:8]))
    return [
        _mk_ipa_finding(
            "IOS-ENT-PROFILE-MISMATCH",
            "confirmed",
            (
                f"code-signature entitlements ({signed_location}) diverge from provisioning "
                f"profile ({prov_location}): " + "; ".join(parts)
            ),
            location=location,
            extra={
                "extra_in_signature": extra_in_signature,
                "missing_from_signature": missing_from_signature,
                "changed_values": changed,
                "prov_location": prov_location,
                "signed_location": signed_location,
            },
        )
    ]
