#!/usr/bin/env python3
"""Isolated subprocess inspector using Androguard (Apache-2.0) for APK/DEX/ARSC analysis.

Executed only in a child process spawned by :mod:`lib.androguard_plugin` inside an
isolated plugin execution environment. Never imported by the SecAudit host process.
Supports both Androguard 4.x and 3.x module layouts and degrades cleanly to a
machine-readable ``unavailable`` status when ``androguard`` is not installed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

# Android ART/Dalvik auto-loads strictly lowercase root classes*.dex; case-sensitive
# matching ensures uppercase/nested archives like CLASSES2.DEX or assets/p.dex are flagged.
_STD_DEX_RE = re.compile(r"^classes\d*\.dex$")
_MAX_XREFS_TOTAL = 2500
_MAX_EMBEDDED_DEX = 100

_XREF_SINKS: tuple[tuple[str, str, str], ...] = (
    (
        "dynamic_dex_load",
        r"^Ldalvik/system/(DexClassLoader|InMemoryDexClassLoader|PathClassLoader|DelegateLastClassLoader);$",
        r"^<init>$",
    ),
    (
        "runtime_exec",
        r"^Ljava/lang/Runtime;$",
        r"^exec$",
    ),
    (
        "runtime_exec",
        r"^Ljava/lang/ProcessBuilder;$",
        r"^(<init>|start)$",
    ),
    (
        "dynamic_native_load",
        r"^Ljava/lang/System;$",
        r"^load$",
    ),
    (
        "webview_js_eval",
        r"^Landroid/webkit/WebView;$",
        r"^addJavascriptInterface$",
    ),
)


def _silence_androguard_logging() -> None:
    """Suppress noisy third-party debug/info logs so stderr remains clean."""
    try:
        from loguru import logger  # type: ignore[import-not-found]

        logger.disable("androguard")
    except Exception:
        pass
    import logging

    logging.getLogger("androguard").setLevel(logging.ERROR)


def _import_androguard() -> tuple[Any, Any, Any, str]:
    """Import APK, DEX/DalvikVMFormat, Analysis, and package version across Androguard 4.x/3.x."""
    _silence_androguard_logging()
    import androguard  # type: ignore[import-not-found]

    ver = str(getattr(androguard, "__version__", "") or "").strip()[:32]
    try:
        from androguard.core.analysis.analysis import Analysis  # type: ignore[import-not-found]
        from androguard.core.apk import APK  # type: ignore[import-not-found]
        from androguard.core.dex import DEX as DexClass  # type: ignore[import-not-found]

        return APK, DexClass, Analysis, ver
    except ImportError:
        from androguard.core.analysis.analysis import Analysis  # type: ignore[import-not-found]
        from androguard.core.bytecodes.apk import APK  # type: ignore[import-not-found]
        from androguard.core.bytecodes.dvm import DalvikVMFormat as DexClass  # type: ignore[import-not-found]

        return APK, DexClass, Analysis, ver


def _sanitize_error_text(exc_or_msg: Any, apk_path: Path, limit: int = 240) -> str:
    """Strip host filesystem paths from exception strings before persisting."""
    text = str(exc_or_msg or "")
    for needle, repl in (
        (str(apk_path), apk_path.name),
        (str(apk_path.resolve()), apk_path.name),
        (str(apk_path.parent), "<apk_dir>"),
        (str(apk_path.resolve().parent), "<apk_dir>"),
    ):
        if needle:
            text = text.replace(needle, repl)
    return text.strip()[:limit]


def _cert_algo_name(cert: Any) -> str:
    """Best-effort extraction of X.509 certificate signature hash algorithm name."""
    val = getattr(cert, "hash_algo", None)
    if isinstance(val, str) and val.strip():
        return val.strip().lower()
    sha = getattr(cert, "signature_hash_algorithm", None)
    if sha is not None and getattr(sha, "name", None):
        return str(sha.name).strip().lower()
    try:
        sig_alg = cert["signature_algorithm"]["algorithm"].native
        if isinstance(sig_alg, str) and sig_alg.strip():
            return sig_alg.strip().lower()
    except Exception:
        pass
    return ""


def _cert_subject_summary(cert: Any) -> str:
    """Return a concise, non-secret certificate subject string."""
    subj = getattr(cert, "subject", None)
    if subj is None:
        return ""
    for attr in ("human_friendly", "rfc4514_string"):
        fn_or_val = getattr(subj, attr, None)
        try:
            res = fn_or_val() if callable(fn_or_val) else fn_or_val
            if isinstance(res, str) and res.strip():
                return res.strip()[:160]
        except Exception:
            continue
    return str(subj)[:160]


def _inspect_signing(apk: Any) -> dict[str, Any]:
    """Extract APK signing scheme presence and paired cert algorithm/subject entries."""
    v1 = v2 = v3 = False
    for flag, meth in (("v1", "is_signed_v1"), ("v2", "is_signed_v2"), ("v3", "is_signed_v3")):
        try:
            val = bool(getattr(apk, meth)())
        except Exception:
            val = False
        if flag == "v1":
            v1 = val
        elif flag == "v2":
            v2 = val
        else:
            v3 = val

    certs: list[Any] = []
    for getter in ("get_certificates", "get_certificates_v2", "get_certificates_v3"):
        fn = getattr(apk, getter, None)
        if not callable(fn):
            continue
        try:
            got = fn() or []
            certs.extend(got)
        except Exception:
            continue

    algos: list[str] = []
    subjects: list[str] = []
    cert_entries: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    seen_algos: set[str] = set()
    seen_subj: set[str] = set()
    for cert in certs:
        algo = _cert_algo_name(cert)
        subj = _cert_subject_summary(cert)
        if algo and algo not in seen_algos:
            seen_algos.add(algo)
            algos.append(algo)
        if subj and subj not in seen_subj:
            seen_subj.add(subj)
            subjects.append(subj)
        if (algo or subj) and (algo, subj) not in seen_pairs and len(cert_entries) < 20:
            seen_pairs.add((algo, subj))
            cert_entries.append({"algorithm": algo, "subject": subj})

    return {
        "v1": v1,
        "v2": v2,
        "v3": v3,
        "cert_count": len(certs),
        "cert_algorithms": algos,
        "cert_subjects": subjects[:10],
        "cert_entries": cert_entries,
    }


def _collect_xrefs(dx: Any) -> tuple[list[dict[str, Any]], bool]:
    """Query bounded cross-references to sensitive Android/JVM API sinks."""
    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    truncated = False

    for kind, cls_re, meth_re in _XREF_SINKS:
        if len(hits) >= _MAX_XREFS_TOTAL:
            truncated = True
            break
        try:
            targets = list(dx.find_methods(classname=cls_re, methodname=meth_re))
        except Exception:
            continue
        for target in targets:
            target_cls = str(getattr(target, "class_name", "") or "")
            target_meth = str(getattr(target, "name", "") or "")
            target_desc = str(getattr(target, "descriptor", "") or "")
            target_sig = f"{target_cls}->{target_meth}{target_desc}"
            try:
                xrefs = list(target.get_xref_from())
            except Exception:
                continue
            for entry in xrefs:
                if isinstance(entry, (tuple, list)):
                    if len(entry) >= 2:
                        caller = entry[1]
                        offset = int(entry[2]) if len(entry) >= 3 and isinstance(entry[2], int) else 0
                    elif len(entry) == 1:
                        caller = entry[0]
                        offset = 0
                    else:
                        continue
                else:
                    caller = entry
                    offset = 0
                caller_cls = str(getattr(caller, "class_name", "") or "")
                caller_meth = str(getattr(caller, "name", "") or "")
                caller_desc = str(getattr(caller, "descriptor", "") or "")
                if not caller_cls or not caller_meth:
                    continue
                key = (kind, caller_cls, caller_meth + caller_desc, target_sig)
                if key in seen:
                    continue
                seen.add(key)
                hits.append(
                    {
                        "kind": kind,
                        "caller_class": caller_cls,
                        "caller_method": caller_meth,
                        "caller_descriptor": caller_desc,
                        "target": target_sig,
                        "offset": offset,
                    }
                )
                if len(hits) >= _MAX_XREFS_TOTAL:
                    truncated = True
                    break
            if truncated:
                break

    return hits, truncated


def inspect_apk(apk_path: Path) -> dict[str, Any]:
    """Inspect *apk_path* offline using Androguard and return a structured JSON dict."""
    try:
        APK, DexClass, Analysis, version = _import_androguard()
    except ImportError as exc:
        return {
            "status": "unavailable",
            "reason": f"androguard Python package not installed ({exc})",
        }

    if not apk_path.is_file():
        return {"status": "unavailable", "reason": f"APK file not found: {apk_path.name}"}

    try:
        apk = APK(str(apk_path))
    except Exception as exc:
        return {
            "status": "error",
            "reason": f"Androguard failed to parse APK ({_sanitize_error_text(exc, apk_path)})",
        }

    try:
        package = str(apk.get_package() or "")
    except Exception:
        package = ""

    try:
        zip_files = list(apk.get_files() or [])
    except Exception:
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                zip_files = zf.namelist()
        except Exception:
            zip_files = []

    embedded_dex = sorted(
        name
        for name in zip_files
        if isinstance(name, str) and name.lower().endswith(".dex") and not _STD_DEX_RE.match(name)
    )[:_MAX_EMBEDDED_DEX]

    has_arsc = "resources.arsc" in zip_files
    arsc_valid = True
    arsc_error = ""
    if has_arsc:
        try:
            arsc = apk.get_android_resources()
            if arsc is None:
                arsc_valid = False
                arsc_error = "resources.arsc present in APK but ARSC parser returned None"
        except Exception as exc:
            arsc_valid = False
            arsc_error = _sanitize_error_text(exc, apk_path)

    signing = _inspect_signing(apk)

    dex_names: list[str] = []
    try:
        dex_names = [str(n) for n in (apk.get_dex_names() or [])]
    except Exception:
        dex_names = [n for n in zip_files if isinstance(n, str) and _STD_DEX_RE.match(n)]

    dex_errors: list[str] = []
    dx = Analysis()
    dex_parsed = 0
    try:
        raw_dex_iter = list(apk.get_all_dex() or [])
    except Exception as exc:
        raw_dex_iter = []
        dex_errors.append(f"get_all_dex failed: {_sanitize_error_text(exc, apk_path)}")

    for idx, dex_item in enumerate(raw_dex_iter):
        label = dex_names[idx] if idx < len(dex_names) else f"classes{'' if idx == 0 else idx + 1}.dex"
        try:
            if isinstance(dex_item, (bytes, bytearray, memoryview)):
                dvm = DexClass(bytes(dex_item))
            elif callable(getattr(dex_item, "get_buff", None)):
                dvm = DexClass(dex_item.get_buff())
            else:
                dvm = dex_item
            dx.add(dvm)
            dex_parsed += 1
        except Exception as exc:
            dex_errors.append(f"{label}: {_sanitize_error_text(exc, apk_path)}")

    xrefs: list[dict[str, Any]] = []
    xrefs_truncated = False
    class_count = 0
    method_count = 0
    if dex_parsed > 0:
        try:
            dx.create_xref()
            class_count = len(list(dx.get_classes()))
            method_count = len(list(dx.get_methods()))
            xrefs, xrefs_truncated = _collect_xrefs(dx)
        except Exception as exc:
            dex_errors.append(f"xref analysis failed: {_sanitize_error_text(exc, apk_path)}")

    return {
        "status": "ok",
        "androguard_version": version,
        "package": package,
        "dex_count": len(raw_dex_iter) or len(dex_names),
        "dex_parsed": dex_parsed,
        "dex_files": dex_names[:64],
        "embedded_dex": embedded_dex,
        "dex_errors": dex_errors[:20],
        "has_arsc": has_arsc,
        "arsc_valid": arsc_valid,
        "arsc_error": arsc_error,
        "signing": signing,
        "stats": {
            "classes": class_count,
            "methods": method_count,
            "raw_xrefs": len(xrefs),
            "xrefs_truncated": xrefs_truncated,
        },
        "xrefs": xrefs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Isolated Androguard APK inspector")
    parser.add_argument("--apk", required=True, help="Path to target APK")
    parser.add_argument("--output", help="Optional path to write JSON summary")
    ns = parser.parse_args(argv)

    summary = inspect_apk(Path(ns.apk))
    payload = json.dumps(summary, indent=2)
    if ns.output:
        out_path = Path(ns.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload + "\n")
    return 0 if summary.get("status") in {"ok", "unavailable"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
