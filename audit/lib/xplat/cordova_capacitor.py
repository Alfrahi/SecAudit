"""Cordova and Capacitor configuration and web asset extractors."""
from __future__ import annotations

import json
import os
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Callable

from .. import common as C
from .. import rules_manifest as RM
from .common import (
    XPLAT_CONFIG_MAX_BYTES,
    XPLAT_MAX_WEB_FILES,
    _SKIP_WEB_DIRS,
    _VENDOR_MINIFIED_NAME_RE,
    _WEB_ASSET_EXTS,
    _is_loopback_origin,
    _is_safe_regular_file,
    _mk_xplat,
    _read_bounded,
    _scan_text_secrets_and_urls,
    _stream_binary_scan,
    _stream_text_scan,
)

def _parse_xml_safely(text: str) -> ET.Element | None:
    """Parse XML while enforcing size limits and refusing DTD/entity declarations."""
    try:
        return C.safe_xml_fromstring(text)
    except ValueError as exc:
        C.warn(f"xplat XML parser skipped unsafe payload: {exc}")
        return None
    except ET.ParseError:
        return None


def _is_cordova_config_xml(path: Path, root: Path) -> bool:
    """True when ``path`` is a regular XML file with a ``<widget>`` root element."""
    if not _is_safe_regular_file(path, root):
        return False
    blob, _, _ = _read_bounded(path, XPLAT_CONFIG_MAX_BYTES)
    if not blob:
        return False
    elem = _parse_xml_safely(blob.decode("utf-8", errors="replace"))
    if elem is None:
        return False
    return elem.tag.split("}")[-1].lower() == "widget"


def _analyze_cordova_config(
    path: Path,
    *,
    rel_path: str,
    max_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> tuple[list[RM.Finding], int]:
    """Parse Cordova ``res/xml/config.xml`` for origin, navigation, intent, and cleartext risks."""
    blob, _, _ = _read_bounded(path, min(max_bytes, XPLAT_CONFIG_MAX_BYTES))
    if not blob:
        return [], 0
    text = blob.decode("utf-8", errors="replace")
    findings: list[RM.Finding] = []
    # Scan embedded preferences/values for hardcoded secret shapes without duplicating URL checks.
    findings += _scan_text_secrets_and_urls(
        text,
        rel_path=rel_path,
        cleartext_rule="XPLAT-CORDOVA-CLEARTEXT",
        secret_rule="XPLAT-CORDOVA-SECRET",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        scan_urls=False,
    )

    root_el = _parse_xml_safely(text)
    if root_el is None or root_el.tag.split("}")[-1].lower() != "widget":
        return findings, len(blob)

    issues: list[str] = []
    severities: list[str] = []

    def _add_issue(desc: str, sev: str) -> None:
        if desc not in issues:
            issues.append(desc)
            severities.append(sev)

    for el in root_el.iter():
        tag = el.tag.split("}")[-1].lower()
        if tag == "access":
            origin = (el.get("origin") or "").strip()
            o_low = origin.lower()
            if origin in ("*", "*://*", "*://*/*"):
                _add_issue(f"<access origin='{origin}'>", "medium")
            elif o_low in ("http://*", "http://*/*") or o_low.startswith("*://"):
                _add_issue(f"<access origin='{origin}'>", "high")
            elif o_low in ("https://*", "https://*/*"):
                _add_issue(f"<access origin='{origin}'>", "medium")
            elif o_low.startswith("http://") and not _is_loopback_origin(origin):
                _add_issue(f"<access origin='{origin}'>", "medium")

        elif tag == "allow-navigation":
            href = (el.get("href") or "").strip()
            h_low = href.lower()
            if href in ("*", "*://*", "*://*/*", "http://*", "http://*/*", "https://*", "https://*/*"):
                _add_issue(f"<allow-navigation href='{href}'>", "high")
            elif h_low.startswith("*://"):
                _add_issue(f"<allow-navigation href='{href}'>", "high")
            elif h_low.startswith("http://") and not _is_loopback_origin(href):
                _add_issue(f"<allow-navigation href='{href}'>", "high")

        elif tag == "allow-intent":
            href = (el.get("href") or "").strip()
            h_low = href.lower()
            if href in ("*", "*://*", "*://*/*") or h_low.startswith("*://"):
                _add_issue(f"<allow-intent href='{href}'>", "high")
            elif h_low.startswith(("intent:", "file:", "content:")):
                _add_issue(f"<allow-intent href='{href}'>", "medium")
            elif h_low.startswith("http://") and not _is_loopback_origin(href):
                _add_issue(f"<allow-intent href='{href}'>", "medium")
            elif h_low in ("https://*", "https://*/*") or h_low.startswith(("tel:", "sms:")):
                _add_issue(f"<allow-intent href='{href}'>", "low")

        elif tag == "content":
            src = (el.get("src") or "").strip()
            s_low = src.lower()
            if s_low.startswith("http://"):
                _add_issue(f"<content src='{src}'>", "high")
            elif s_low.startswith("https://"):
                _add_issue(f"<content src='{src}'>", "medium")

        elif tag == "preference":
            pname = (el.get("name") or "").strip()
            pval = (el.get("value") or "").strip()
            plow = pname.lower()
            vlow = pval.lower()
            if plow == "androidinsecurefilemodeenabled" and vlow == "true":
                _add_issue("preference AndroidInsecureFileModeEnabled=true", "high")
            elif plow == "allowuntrustedcerts" and vlow == "true":
                _add_issue("preference AllowUntrustedCerts=true", "high")
            elif plow in ("cleartexttrafficpermitted", "androidcleartexttrafficpermitted") and vlow == "true":
                _add_issue(f"preference {pname}=true", "high")
            elif plow == "scheme" and vlow == "http":
                _add_issue("preference Scheme=http", "medium")
            elif plow == "mixedcontentmode" and vlow in ("0", "always", "mixed_content_always_allow"):
                _add_issue(f"preference MixedContentMode={pval}", "high")

        elif tag in ("feature", "plugin"):
            fname = (el.get("name") or "").strip()
            fspec = (el.get("spec") or "").strip()
            param_vals = [
                (p.get("value") or "").strip()
                for p in el.findall("*")
                if p.tag.split("}")[-1].lower() == "param"
            ]
            if any("cleartext" in v.lower() for v in (fname, fspec, *param_vals) if v):
                _add_issue(f"cleartext plugin declared ({fname or fspec})", "high")

    if issues:
        worst_sev = C.max_sev(severities)
        findings.append(
            _mk_xplat(
                "XPLAT-CORDOVA-CONFIG",
                "confirmed",
                f"{len(issues)} insecure Cordova directive(s) in {rel_path}: {'; '.join(issues[:6])}",
                location=rel_path,
                severity=worst_sev,
                snippet="; ".join(issues[:3]),
                extra={"issues": issues[:cap_locs], "occurrences": len(issues)},
            )
        )
    return findings, len(blob)


def _analyze_capacitor_config(
    path: Path,
    *,
    rel_path: str,
    max_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> tuple[list[RM.Finding], int]:
    """Parse Capacitor ``assets/capacitor.config.json`` for insecure server/WebView settings."""
    blob, _, _ = _read_bounded(path, min(max_bytes, XPLAT_CONFIG_MAX_BYTES))
    if not blob:
        return [], 0
    text = blob.decode("utf-8", errors="replace")
    findings: list[RM.Finding] = []
    findings += _scan_text_secrets_and_urls(
        text,
        rel_path=rel_path,
        cleartext_rule="XPLAT-CAPACITOR-CLEARTEXT",
        secret_rule="XPLAT-CAPACITOR-SECRET",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        scan_urls=False,
    )

    try:
        doc = json.loads(text)
    except ValueError:
        return findings, len(blob)
    if not isinstance(doc, dict):
        return findings, len(blob)

    issues: list[str] = []
    severities: list[str] = []

    def _add_issue(desc: str, sev: str) -> None:
        if desc not in issues:
            issues.append(desc)
            severities.append(sev)

    server = doc.get("server")
    if isinstance(server, dict):
        cleartext = server.get("cleartext")
        if cleartext is True or str(cleartext).strip().lower() == "true":
            _add_issue("server.cleartext=true", "high")

        android_scheme = str(server.get("androidScheme") or "").strip().lower()
        if android_scheme == "http":
            _add_issue('server.androidScheme="http"', "medium")

        ios_scheme = str(server.get("iosScheme") or "").strip().lower()
        if ios_scheme == "http":
            _add_issue('server.iosScheme="http"', "medium")

        srv_url = str(server.get("url") or "").strip()
        if srv_url:
            if srv_url.lower().startswith("http://"):
                _add_issue(f'server.url="{srv_url}"', "high")
            elif srv_url.lower().startswith("https://"):
                _add_issue(f'server.url="{srv_url}"', "medium")
            else:
                _add_issue(f'server.url="{srv_url}"', "medium")

        allow_nav = server.get("allowNavigation")
        if isinstance(allow_nav, list):
            for pat in allow_nav:
                s = str(pat or "").strip()
                if not s:
                    continue
                s_low = s.lower()
                if s in ("*", "*://*", "*://*/*", "http://*", "http://*/*", "https://*", "https://*/*") or s_low.startswith(("http://", "*://")):
                    _add_issue(f'server.allowNavigation contains "{s}"', "high")
                elif "*" in s:
                    _add_issue(f'server.allowNavigation wildcard "{s}"', "medium")

    android = doc.get("android")
    if isinstance(android, dict):
        allow_mixed = android.get("allowMixedContent")
        if allow_mixed is True or str(allow_mixed).strip().lower() == "true":
            _add_issue("android.allowMixedContent=true", "high")
        web_debug = android.get("webContentsDebuggingEnabled")
        if web_debug is True or str(web_debug).strip().lower() == "true":
            _add_issue("android.webContentsDebuggingEnabled=true", "medium")

    if issues:
        worst_sev = C.max_sev(severities)
        findings.append(
            _mk_xplat(
                "XPLAT-CAPACITOR-CONFIG",
                "confirmed",
                f"{len(issues)} insecure Capacitor setting(s) in {rel_path}: {'; '.join(issues[:6])}",
                location=rel_path,
                severity=worst_sev,
                snippet="; ".join(issues[:3]),
                extra={"issues": issues[:cap_locs], "occurrences": len(issues)},
            )
        )
    return findings, len(blob)


def _iter_bounded_web_assets(
    base: Path,
    *,
    root: Path,
    max_depth: int = 6,
    max_entries: int = 2000,
    max_files: int = XPLAT_MAX_WEB_FILES,
) -> list[Path]:
    """Walk Cordova/Capacitor web directories while skipping ``node_modules`` and sourcemaps."""
    if not base.is_dir() or base.is_symlink():
        return []
    hits: list[Path] = []
    seen = 0
    base_parts = len(base.parts)
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        cur = Path(dirpath)
        depth = len(cur.parts) - base_parts
        dirnames[:] = sorted(
            d for d in dirnames
            if d.lower() not in _SKIP_WEB_DIRS and not (cur / d).is_symlink()
        )
        if depth >= max_depth:
            dirnames[:] = []
        for fn in sorted(filenames):
            seen += 1
            if seen > max_entries:
                break
            low = fn.lower()
            if low.endswith(".map") or _VENDOR_MINIFIED_NAME_RE.match(low):
                continue
            if not low.endswith(_WEB_ASSET_EXTS):
                continue
            fp = cur / fn
            if _is_safe_regular_file(fp, root):
                hits.append(fp)
        if seen > max_entries:
            break
    # Prioritize shallow app entrypoints (index.html, app.js, main.js) before deep chunks.
    hits.sort(key=lambda p: (len(p.relative_to(base).parts), p.as_posix()))
    return hits[:max_files]



def collect_cordova_artifacts(
    root: Path,
    fw_name: str,
    add: Callable[[str, Path], None],
) -> None:
    """Queue Cordova ``config.xml`` and corroborated ``www/`` web assets."""
    cordova_cfg_found = False
    for cordova_cfg in (root / "res" / "xml" / "config.xml", root / "config.xml"):
        if _is_cordova_config_xml(cordova_cfg, root):
            cordova_cfg_found = True
            add("cordova_config", cordova_cfg)
    for www_dir in (root / "assets" / "www", root / "www"):
        if www_dir.is_dir() and not www_dir.is_symlink():
            if not (
                cordova_cfg_found
                or fw_name == "cordova"
                or any((www_dir / shim).is_file() for shim in ("cordova.js", "cordova_plugins.js"))
            ):
                continue
            for p in _iter_bounded_web_assets(www_dir, root=root):
                add("cordova_web", p)


def collect_capacitor_artifacts(
    root: Path,
    fw_name: str,
    add: Callable[[str, Path], None],
) -> None:
    """Queue Capacitor ``capacitor.config.json`` and corroborated ``public/`` web assets."""
    capacitor_cfg_ok = False
    for cap_cfg in (root / "assets" / "capacitor.config.json", root / "capacitor.config.json"):
        if not _is_safe_regular_file(cap_cfg, root):
            continue
        add("capacitor_config", cap_cfg)
        if not capacitor_cfg_ok:
            blob, _, _ = _read_bounded(cap_cfg, XPLAT_CONFIG_MAX_BYTES)
            try:
                capacitor_cfg_ok = isinstance(json.loads(blob.decode("utf-8", errors="replace")), dict)
            except ValueError:
                capacitor_cfg_ok = False
    for public_dir in (root / "assets" / "public", root / "public"):
        if public_dir.is_dir() and not public_dir.is_symlink():
            if not (capacitor_cfg_ok or fw_name == "capacitor"):
                continue
            for p in _iter_bounded_web_assets(public_dir, root=root):
                add("capacitor_web", p)


def scan_web_artifact(
    path: Path,
    *,
    kind: str,
    rel_path: str,
    head: bytes,
    cap_for_file: int,
    chunk_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> tuple[list[RM.Finding], int, int, bool]:
    """Scan one Cordova or Capacitor web asset (text or binary fallback).

    Returns ``(findings, scanned_bytes, extracted_bytes, is_text)``.
    """
    is_cap = kind == "capacitor_web"
    c_rule = "XPLAT-CAPACITOR-CLEARTEXT" if is_cap else "XPLAT-CORDOVA-CLEARTEXT"
    s_rule = "XPLAT-CAPACITOR-SECRET" if is_cap else "XPLAT-CORDOVA-SECRET"
    st_rule = "XPLAT-CAPACITOR-STORAGE" if is_cap else "XPLAT-CORDOVA-STORAGE"
    if b"\x00" not in head:
        web_findings, scanned = _stream_text_scan(
            path,
            rel_path=rel_path,
            max_bytes=cap_for_file,
            chunk_bytes=chunk_bytes,
            cleartext_rule=c_rule,
            secret_rule=s_rule,
            storage_rule=st_rule,
            rn_asyncstorage=False,
            min_ent=min_ent,
            min_len=min_len,
            cap_locs=cap_locs,
        )
        return web_findings, scanned, scanned, True
    bstats: dict[str, int] = {}
    bin_findings, scanned, _ = _stream_binary_scan(
        path,
        rel_path=rel_path,
        max_bytes=cap_for_file,
        chunk_bytes=chunk_bytes,
        cleartext_rule=c_rule,
        secret_rule=s_rule,
        url_conf="potential",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        stats_out=bstats,
    )
    return bin_findings, scanned, bstats.get("extracted_bytes", 0), False
