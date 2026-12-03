"""Bounded offline ``.ipa`` ZIP reader, ``Info.plist`` & entitlements checks."""
from __future__ import annotations

import plistlib
import stat
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from .. import common as C
from .rules_ios import IOS_RULE_META

IPA_MAX_ENTRIES = 10000
IPA_MAX_PLIST_BYTES = 4 * 1024 * 1024
IPA_MAX_BINARY_BYTES = 128 * 1024 * 1024
IPA_MAX_TOTAL_UNCOMPRESSED = 1024 * 1024 * 1024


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
    except (OSError, zipfile.BadZipFile):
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
    with zf.open(info, "r") as fh:
        data = fh.read(max_bytes + 1)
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
        parsed = plistlib.loads(xml_slice)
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
    return {"name": "native", "language": "Swift/Objective-C", "opaque": False, "evidence": []}


def inspect_ipa(ipa_path: Path, *, max_binary_bytes: int = IPA_MAX_BINARY_BYTES) -> dict[str, Any]:
    """Validate and read bounded ``Info.plist``, entitlements, and main Mach-O bytes."""
    p = Path(ipa_path)
    info_plist: dict[str, Any] = {}
    provision_doc: dict[str, Any] = {}
    macho_bytes: bytes = b""
    macho_rel = ""
    framework = {"name": "native", "language": "Swift/Objective-C", "opaque": False, "evidence": []}
    bundle_assets: dict[str, bytes] = {}
    app_prefix = ""
    safe_names: list[str] = []

    with zipfile.ZipFile(p, "r") as zf:
        infos = zf.infolist()
        if len(infos) > IPA_MAX_ENTRIES:
            raise ValueError(f"IPA entry count {len(infos)} exceeds {IPA_MAX_ENTRIES} cap")
        total_uncomp = 0
        by_name: dict[str, zipfile.ZipInfo] = {}
        for zi in infos:
            norm = _validate_zip_member(zi)
            assert norm is not None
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
        plist_blob = _read_member_bounded(zf, by_name[plist_path], IPA_MAX_PLIST_BYTES)
        parsed = plistlib.loads(plist_blob)
        if not isinstance(parsed, dict):
            raise ValueError("Info.plist root must be a dictionary")
        info_plist = parsed

        prov_path = app_prefix + "embedded.mobileprovision"
        if prov_path in by_name:
            prov_blob = _read_member_bounded(zf, by_name[prov_path], IPA_MAX_PLIST_BYTES)
            provision_doc = _extract_mobileprovision_plist(prov_blob)

        exe_name = str(info_plist.get("CFBundleExecutable") or "").strip()
        if exe_name:
            if "/" in exe_name or "\\" in exe_name or ".." in PurePosixPath(exe_name).parts:
                raise ValueError(f"unsafe CFBundleExecutable path rejected: {exe_name!r}")
            candidate_bin = app_prefix + exe_name
            if candidate_bin in by_name and not by_name[candidate_bin].is_dir():
                macho_rel = f"Payload/{Path(app_prefix[:-1]).name}/{exe_name}"
                macho_bytes = _read_member_bounded(zf, by_name[candidate_bin], max_binary_bytes)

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
        )
        xplat_rels: list[str] = []
        seen_xplat: set[str] = set()
        for cand_rel in xplat_exact:
            if (app_prefix + cand_rel) in by_name and cand_rel not in seen_xplat:
                seen_xplat.add(cand_rel)
                xplat_rels.append(cand_rel)
        extra_bundles = sorted(
            n[len(app_prefix) :]
            for n in safe_names
            if n.startswith(app_prefix)
            and n[len(app_prefix) :] not in seen_xplat
            and n.endswith((".jsbundle", ".hbc"))
        )[:16]
        xplat_rels.extend(extra_bundles)

        total_xplat_bytes = 0
        max_xplat_total = 128 * 1024 * 1024
        for cand_rel in xplat_rels:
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

    return {
        "app_prefix": app_prefix,
        "info_plist": info_plist,
        "mobileprovision": provision_doc,
        "provision_entitlements": dict(provision_doc.get("Entitlements") or {}),
        "macho_rel": macho_rel,
        "macho_bytes": macho_bytes,
        "framework": framework,
        "bundle_assets": bundle_assets,
        "entries": len(safe_names),
    }


def _mk_ipa_finding(rule_id: str, confidence: str, evidence: str, *, location: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    meta = IOS_RULE_META[rule_id]
    return {
        "rule_id": rule_id,
        "title": meta["title"],
        "severity": meta["severity"],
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


def plist_findings(info_plist: dict[str, Any], location: str = "Info.plist") -> list[dict[str, Any]]:
    """Evaluate iOS ``Info.plist`` security controls (ATS, URL schemes, queries, file sharing)."""
    out: list[dict[str, Any]] = []
    ats = info_plist.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        reasons: list[str] = []
        if ats.get("NSAllowsArbitraryLoads") is True:
            reasons.append("NSAllowsArbitraryLoads=true")
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            reasons.append("NSAllowsArbitraryLoadsInWebContent=true")
        exc_domains = ats.get("NSExceptionDomains")
        if isinstance(exc_domains, dict):
            insecure_domains = [
                str(dom) for dom, cfg_d in exc_domains.items()
                if isinstance(cfg_d, dict) and (
                    cfg_d.get("NSExceptionAllowsInsecureHTTPLoads") is True
                    or cfg_d.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads") is True
                )
            ]
            if insecure_domains:
                reasons.append(f"NSExceptionDomains HTTP allowed for {', '.join(sorted(insecure_domains)[:5])}")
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

    url_types = info_plist.get("CFBundleURLTypes")
    if isinstance(url_types, list):
        schemes: list[str] = []
        for entry in url_types:
            if isinstance(entry, dict):
                for sc in entry.get("CFBundleURLSchemes") or []:
                    s = str(sc).strip()
                    if s and s not in schemes:
                        schemes.append(s)
        if schemes:
            out.append(
                _mk_ipa_finding(
                    "IOS-PLIST-URL-SCHEMES",
                    "confirmed",
                    f"Custom URL schemes declared: {', '.join(schemes[:10])}",
                    location=location,
                    extra={"schemes": schemes},
                )
            )

    queries = info_plist.get("LSApplicationQueriesSchemes")
    if isinstance(queries, list) and queries:
        clean_q = [str(x).strip() for x in queries if str(x).strip()]
        if clean_q:
            out.append(
                _mk_ipa_finding(
                    "IOS-PLIST-QUERY-SCHEMES",
                    "confirmed",
                    f"{len(clean_q)} queried URL scheme(s): {', '.join(clean_q[:8])}",
                    location=location,
                    extra={"query_schemes": clean_q[:50]},
                )
            )

    if info_plist.get("UIFileSharingEnabled") is True or info_plist.get("LSSupportsOpeningDocumentsInPlace") is True:
        flags = []
        if info_plist.get("UIFileSharingEnabled") is True:
            flags.append("UIFileSharingEnabled=true")
        if info_plist.get("LSSupportsOpeningDocumentsInPlace") is True:
            flags.append("LSSupportsOpeningDocumentsInPlace=true")
        out.append(
            _mk_ipa_finding(
                "IOS-PLIST-FILE-SHARING",
                "confirmed",
                ", ".join(flags),
                location=location,
                extra={"flags": flags},
            )
        )
    return out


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
            out.append(
                _mk_ipa_finding(
                    "IOS-ENT-KEYCHAIN-GROUPS",
                    "confirmed",
                    f"keychain-access-groups: {', '.join(groups[:8])}",
                    location=location,
                    extra={"keychain_groups": groups},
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
    return out
