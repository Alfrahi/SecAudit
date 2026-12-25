"""APKiD packer, obfuscator, anti-analysis, and tracker SDK triage adapter.

APKiD (https://github.com/rednaga/APKiD) is dual-licensed under
``GPL-3.0-or-later`` and a commercial license. To preserve strict license and
process isolation boundaries, this module NEVER imports APKiD Python modules
or bundles APKiD YARA signatures. When installed and enabled via
``analyzers.apkid.enabled``, it invokes the ``apkid`` CLI strictly as an
external subprocess (``apkid -j <apk>``), validates and redacts the JSON output,
and writes ``work/<slug>/findings.apkid.json`` in the canonical schema.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from . import common as C
from . import schema as SC

PLUGIN_LICENSE_NOTE = (
    "APKiD (GPL-3.0-or-later / Commercial dual-license) is an optional external "
    "dependency invoked strictly via subprocess (`apkid -j`); no GPL-3.0 code or "
    "YARA rule files are bundled or imported."
)

APKID_RULES: list[dict[str, Any]] = [
    {
        "id": "PACKER-PROTECTED",
        "title": "APK packer or runtime protector detected",
        "severity": "medium",
        "masvs": "MASVS-RESILIENCE-3",
        "cwe": "CWE-693",
        "confidence": "confirmed",
        "categories": ("packer", "protector", "dropper"),
        "note": (
            "Packer or runtime protector signatures wrap DEX bytecode and limit "
            "static analysis visibility until unpacked."
        ),
        "remediation": (
            "Assess why bytecode packing is applied and verify security controls using "
            "unpacked build artefacts or dynamic runtime instrumentation."
        ),
        "verify": (
            "Re-run static checks against unpacked DEX/APK artefacts and confirm core "
            "security controls with runtime hooks."
        ),
    },
    {
        "id": "PACKER-OBFUSCATOR",
        "title": "Bytecode obfuscator or hardening tool detected",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-3",
        "cwe": "CWE-693",
        "confidence": "confirmed",
        "categories": ("obfuscator",),
        "note": (
            "Bytecode obfuscator signatures indicate identifier minification or control-flow "
            "hardening (informational triage indicator)."
        ),
        "remediation": (
            "Retain symbol mapping files for internal triage and verify obfuscation does not "
            "strip security-relevant checks."
        ),
        "verify": (
            "Inspect decompiled DEX classes and ProGuard/R8 mapping metadata to verify "
            "expected obfuscation coverage."
        ),
    },
    {
        "id": "PACKER-ANTI-ANALYSIS",
        "title": "Anti-debug or anti-analysis checks detected in binary",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "CWE-693",
        "confidence": "confirmed",
        "categories": ("anti_debug", "anti_vm", "anti_disassembly"),
        "note": (
            "Anti-debug, anti-VM, or anti-disassembly checks detect instrumentation and "
            "reverse-engineering environments."
        ),
        "remediation": (
            "Ensure anti-tamper and anti-debug protections fail closed and pair brittle "
            "environment heuristics with server-side integrity signals."
        ),
        "verify": (
            "Exercise dynamic instrumentation with anti-detection flags enabled and inspect "
            "the native or DEX check paths."
        ),
    },
    {
        "id": "TRACKER-SDK",
        "title": "Third-party tracker or analytics SDK signature detected",
        "severity": "info",
        "masvs": "MASVS-PRIVACY-2",
        "cwe": "CWE-359",
        "confidence": "confirmed",
        "categories": ("tracker", "adware", "analytics"),
        "note": (
            "Bundled tracker or advertising SDK signatures indicate third-party telemetry "
            "or attribution libraries that require user-consent and data-safety review."
        ),
        "remediation": (
            "Inventory all bundled tracker SDKs against store data-safety declarations, gate "
            "initialisation behind explicit user consent, and remove unused SDKs."
        ),
        "verify": (
            "Confirm detected SDK signatures match approved dependencies and verify no telemetry "
            "fires before consent during dynamic analysis."
        ),
    },
]

APKID_RULES_BY_ID: dict[str, dict[str, Any]] = {r["id"]: r for r in APKID_RULES}

_CATEGORY_TO_RULE: dict[str, dict[str, Any]] = {
    cat: rule
    for rule in APKID_RULES
    for cat in rule["categories"]
}

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _clean_text(value: Any, limit: int = 200) -> str:
    """Normalize and redact untrusted text returned by external APKiD output."""
    text = _CTRL_CHARS_RE.sub(" ", str(value or "")).strip()
    if len(text) > limit:
        text = text[:limit] + "..."
    return C.redact(text)


def _norm_member_name(raw_name: Any, apk_name: str = "") -> str:
    """Extract archive member reference without leaking host temp directories."""
    text = _clean_text(raw_name, limit=180)
    if "!" in text:
        text = text.split("!")[-1].lstrip("/")
    if apk_name and (text.startswith(apk_name + ":") or Path(text).name == apk_name):
        if text.startswith(apk_name + ":"):
            text = text[len(apk_name) + 1:].lstrip("/")
        else:
            text = apk_name
    return text or "classes.dex"


def _apkid_cfg(cfg: C.Config | dict | None = None) -> dict[str, Any]:
    c = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else C.load_config()))
    section = c.get("analyzers.apkid", {})
    return section if isinstance(section, dict) else {}


def is_enabled(cfg: C.Config | dict | None = None) -> bool:
    """Return True unless ``analyzers.apkid.enabled`` is explicitly false."""
    sec = _apkid_cfg(cfg)
    val = sec.get("enabled", True)
    return bool(val)


def apkid_bin(cfg: C.Config | dict | None = None) -> str | None:
    """Locate the external ``apkid`` CLI executable without importing Python libs."""
    sec = _apkid_cfg(cfg)
    configured = sec.get("bin")
    if isinstance(configured, str) and configured.strip():
        raw = configured.strip()
        p = Path(raw)
        if p.is_file():
            return str(p.resolve())
        if not p.is_absolute():
            repo_cand = C.ROOT / p
            if repo_cand.is_file():
                return str(repo_cand.resolve())
        resolved = shutil.which(raw) or C.analyzers_venv_bin(raw, require_executable=False)
        if resolved:
            return resolved
        return None
    venv_cand = Path(sys.executable).resolve().parent / "apkid"
    if venv_cand.is_file():
        return str(venv_cand)
    alt_cand = C.analyzers_venv_bin("apkid")
    if alt_cand:
        return alt_cand
    return shutil.which("apkid")


def parse_apkid_json(raw_stdout: str, *, apk_name: str = "") -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse ``apkid -j`` stdout into canonical-ready finding dicts and triage metadata."""
    try:
        doc = json.loads(raw_stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid APKiD JSON output: {exc}") from exc

    if not isinstance(doc, dict):
        raise ValueError("APKiD JSON root must be an object")

    files = doc.get("files")
    if files is None:
        files = []
    if not isinstance(files, list):
        raise ValueError("APKiD JSON 'files' must be a list")

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    compilers: set[str] = set()
    manipulators: set[str] = set()
    scanned_files: list[str] = []

    for entry in files:
        if not isinstance(entry, dict):
            continue
        member = _norm_member_name(entry.get("filename"), apk_name=apk_name)
        scanned_files.append(member)
        matches = entry.get("matches")
        if not isinstance(matches, dict):
            continue

        for raw_cat, raw_hits in matches.items():
            cat = _clean_text(raw_cat, limit=64).lower()
            if isinstance(raw_hits, (str, int, float)):
                hit_list = [raw_hits]
            elif isinstance(raw_hits, list):
                hit_list = raw_hits
            else:
                continue

            if cat == "compiler":
                for hit in hit_list:
                    label = _clean_text(hit, limit=120)
                    if label:
                        compilers.add(label)
                continue
            if cat == "manipulator":
                for hit in hit_list:
                    label = _clean_text(hit, limit=120)
                    if label:
                        manipulators.add(label)
                continue

            rule = _CATEGORY_TO_RULE.get(cat)
            if rule is None:
                continue

            for hit in hit_list:
                sig = _clean_text(hit, limit=160)
                if not sig:
                    continue
                gkey = (rule["id"], cat, sig)
                if gkey not in grouped:
                    grouped[gkey] = {
                        "rule": rule,
                        "category": cat,
                        "signature": sig,
                        "files": [member],
                    }
                elif member not in grouped[gkey]["files"] and len(grouped[gkey]["files"]) < 10:
                    grouped[gkey]["files"].append(member)

    findings: list[dict[str, Any]] = []
    for item in grouped.values():
        rule = item["rule"]
        cat = item["category"]
        sig = item["signature"]
        members = item["files"]
        location = members[0] if members else "classes.dex"
        file_note = location if len(members) == 1 else f"{location} (+{len(members) - 1} files)"
        evidence = _clean_text(f"APKiD [{cat}] matched '{sig}' in {file_note}", limit=240)
        findings.append({
            "rule_id": rule["id"],
            "title": rule["title"],
            "severity": rule["severity"],
            "masvs": rule["masvs"],
            "cwe": rule["cwe"],
            "confidence": rule["confidence"],
            "location": location,
            "file": location,
            "evidence": evidence,
            "snippet": _clean_text(f"{cat}: {sig}", limit=160),
            "impact": rule["note"],
            "remediation": rule["remediation"],
            "verify": rule["verify"],
            "source": "apkid",
            "occurrences": len(members),
            "extra": {
                "category": cat,
                "signature": sig,
                "files": members,
            },
        })

    meta = {
        "apkid_version": _clean_text(doc.get("apkid_version", ""), limit=32),
        "compilers": sorted(compilers)[:20],
        "manipulators": sorted(manipulators)[:20],
        "files_scanned": len(scanned_files),
    }
    return findings, meta


class ApkidStageError(C.StageUnavailable):
    """Structured APKiD stage failure carrying plugin-host outcome classification."""

    def __init__(self, message: str, *, outcome: str = "error") -> None:
        super().__init__(message)
        self.outcome = outcome


def scan_apk(
    apk: Path | str,
    *,
    cfg: C.Config | dict | None = None,
    workdir: Path | str | None = None,
) -> dict[str, Any]:
    """Run external ``apkid -j`` subprocess triage on ``apk`` and persist ``findings.apkid.json``."""
    started = time.monotonic()
    c = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else C.load_config()))
    apk_path = Path(apk)
    if not apk_path.is_file():
        raise FileNotFoundError(f"APK not found: {apk_path}")

    wd = Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)
    wd.mkdir(parents=True, exist_ok=True)
    budget_sec = C.stage_budget("apkid", cfg=c, default=60.0)

    def _elapsed() -> float:
        return round(max(0.0, time.monotonic() - started), 6)

    if not is_enabled(c):
        C.record_stage_status(
            wd,
            "apkid",
            "not_run",
            "disabled by config (analyzers.apkid.enabled=false)",
            duration_sec=_elapsed(),
            budget_sec=budget_sec,
            cfg=c,
        )
        return {"status": "not_run", "reason": "disabled", "findings": [], "counts": {}}

    binary = apkid_bin(c)
    if not binary:
        reason = (
            "apkid CLI not found on PATH; install external apkid or disable via "
            "analyzers.apkid.enabled=false"
        )
        C.record_stage_status(
            wd,
            "apkid",
            "unavailable",
            reason,
            duration_sec=_elapsed(),
            budget_sec=budget_sec,
            cfg=c,
        )
        raise ApkidStageError(reason, outcome="unavailable")

    timeout_sec = max(5, int(round(budget_sec or 60)))
    cmd = [binary, "-j", os.path.abspath(str(apk_path))]
    try:
        # -j emits the findings JSON parsed below, so the capture must stay
        # byte-exact (masking opt-out; parsed values are redacted downstream).
        proc = C.run(cmd, timeout=timeout_sec, redact_output=False)
    except subprocess.TimeoutExpired as exc:
        reason = f"apkid timed out after {timeout_sec}s"
        C.record_stage_status(
            wd,
            "apkid",
            "timeout",
            reason,
            duration_sec=_elapsed(),
            budget_sec=budget_sec,
            cfg=c,
        )
        raise ApkidStageError(reason, outcome="timeout") from exc
    except FileNotFoundError as exc:
        reason = f"apkid CLI not found: {C.redact(str(exc))}"
        C.record_stage_status(
            wd,
            "apkid",
            "unavailable",
            reason,
            duration_sec=_elapsed(),
            budget_sec=budget_sec,
            cfg=c,
        )
        raise ApkidStageError(reason, outcome="unavailable") from exc
    except OSError as exc:
        reason = f"apkid invocation failed: {C.redact(str(exc))}"
        C.record_stage_status(
            wd,
            "apkid",
            "error",
            reason,
            duration_sec=_elapsed(),
            budget_sec=budget_sec,
            cfg=c,
        )
        raise ApkidStageError(reason, outcome="error") from exc

    if proc.returncode == 124:
        reason = f"apkid timed out after {timeout_sec}s"
        C.record_stage_status(
            wd,
            "apkid",
            "timeout",
            reason,
            duration_sec=_elapsed(),
            budget_sec=budget_sec,
            cfg=c,
        )
        raise ApkidStageError(reason, outcome="timeout")

    stdout = proc.stdout or ""
    if proc.returncode != 0 and not stdout.strip():
        detail = _clean_text(proc.stderr or f"exit status {proc.returncode}", limit=160)
        reason = f"apkid exited with {proc.returncode}: {detail}"
        C.record_stage_status(
            wd,
            "apkid",
            "error",
            reason,
            duration_sec=_elapsed(),
            budget_sec=budget_sec,
            cfg=c,
        )
        raise ApkidStageError(reason, outcome="error")

    try:
        raw_findings, meta = parse_apkid_json(stdout, apk_name=apk_path.name)
    except ValueError as exc:
        reason = f"failed to parse apkid output: {C.redact(str(exc))}"
        C.record_stage_status(
            wd,
            "apkid",
            "error",
            reason,
            duration_sec=_elapsed(),
            budget_sec=budget_sec,
            cfg=c,
        )
        raise ApkidStageError(reason, outcome="error") from exc

    canonical_findings = SC.adapt_findings(
        C.redact_data(raw_findings),
        engine="apkid",
        artefact="findings.apkid.json",
    )
    counts: dict[str, int] = {}
    for item in canonical_findings:
        sev = str(item.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    payload = C.redact_data({
        "schema_version": SC.SCHEMA_VERSION,
        "engine": "apkid",
        "apk": apk_path.name,
        "license_note": PLUGIN_LICENSE_NOTE,
        "apkid_version": meta["apkid_version"],
        "compilers": meta["compilers"],
        "manipulators": meta["manipulators"],
        "files_scanned": meta["files_scanned"],
        "counts": counts,
        "findings": canonical_findings,
    })
    out_path = wd / "findings.apkid.json"
    C.write_json(out_path, payload)
    dur = _elapsed()
    exceeded = bool(budget_sec is not None and dur > budget_sec)
    if exceeded:
        C.warn(f"apkid exceeded runtime budget ({dur:.2f}s > {budget_sec:.1f}s)")
    tool_vers = {"apkid": meta["apkid_version"]} if meta.get("apkid_version") else None
    C.record_stage_status(
        wd,
        "apkid",
        "ok",
        artefacts=["findings.apkid.json"],
        duration_sec=dur,
        budget_sec=budget_sec,
        budget_exceeded=exceeded,
        tool_versions=tool_vers,
        cfg=c,
    )
    return payload


def run(apks: list[Path], cfg: C.Config | dict | None = None) -> int:
    """Run APKiD subprocess triage on one or more APKs."""
    c = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else C.load_config()))
    if not apks:
        C.warn("no APKs found in apks/")
        return 0
    for apk in apks:
        res = scan_apk(apk, cfg=c)
        if res.get("status") == "not_run":
            C.info(f"{apk.name}: apkid disabled by config")
        else:
            C.ok(f"{apk.name}: apkid {res.get('counts', {})}")
    return 0
