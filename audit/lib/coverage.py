"""Stage coverage: which engines actually produced result files for an app.

`report` renders whatever result JSON exists under ``work/<package>/``, so a
report produced after `static` alone used to read exactly like a full
assessment - the methodology prose listed every stage regardless of what ran.
This module derives a per-app *stage table* from the result files themselves
(the apktool/jadx trees are intermediates, but `clean` deliberately keeps
every JSON), so the reader - and a pipeline gating on `report --fail-on` -
can see which stages ran and how fresh their results are.

Pure data + pure functions: no subprocess, no device, no config side effects.
The output is prose only; it is never fed to scoring, the severity table or
the MASVS coverage table.
"""
from __future__ import annotations

import time
from pathlib import Path

from . import common as C

# Result artefact per core stage, relative to work/<package>/.  Every path
# listed is a JSON file that clean.py preserves (see its module docstring), so
# a stage that ran keeps reporting its coverage after `clean` reclaimed the
# apktool/jadx trees.  Optional external plugins (such as `findings.apkid.json`)
# are intentionally excluded from core STAGES so missing optional binaries do
# not alter the 6-stage coverage table or stage gate; control-level coverage in
# `coverage_engine.py` evaluates plugin status separately.
STAGE_ARTEFACTS = {
    "inventory": "inventory.json",
    "static": "static.json",
    "sca": "sca.json",
    "mobsf": "mobsf.json",
    "dynamic": "dynamic/findings.json",
    "zap": "dynamic/zap/zap_passive.json",
}

# Stable stage order for tables.  A dict literal is ordered, but being
# explicit keeps the rendered column order independent of the dict above.
STAGES = tuple(STAGE_ARTEFACTS)

# List key each artefact counts its items from.  ZAP exports ZAP-style
# "alerts" (report.load_findings reads the same key) so it needs an override.
COUNTS_KEY = {"zap": "alerts"}

# Stages whose artefact carries no findings list at all (inventory.json holds
# metadata only), so they count 0 instead of guessing a key.
NO_COUNTS = {"inventory"}

# Human-readable description of the surfaces each stage speaks for.  Pure
# data, mirroring the rules-module pattern.
STAGE_COVERS = {
    "inventory": "signer certificate + manifest metadata",
    "static": "code, manifest, resource and native .so rules",
    "sca": "bundled library CVEs",
    "mobsf": "second static engine cross-check",
    "dynamic": "runtime crypto/storage/network/TLS/WebView/IPC/logs/device privacy (IDs, SMS, location)",
    "zap": "passive proxy traffic alerts",
}


def _findings_count(stage: str, path: Path) -> int:
    """Number of items a result file reports for its stage."""
    if stage in NO_COUNTS:
        return 0
    key = COUNTS_KEY.get(stage, "findings")
    data = C.read_json(path)
    if not isinstance(data, dict):
        return 0
    items = data.get(key)
    return len(items) if isinstance(items, (list, tuple)) else 0


def stage_status(base: Path, stale_after_days: int = 30) -> dict:
    """Per-stage run/freshness status for one app's work directory.

    ``stale_after_days`` marks a result that ran but is old enough that it
    may no longer describe the APK (rebuilt app, expired engagement); it
    never changes the exit status, only what the report says.

    Markers with ``error``, ``timeout``, ``unavailable``, or ``not_run``
    status override a missing or older artefact by setting ``ran=False`` and
    pointing ``file`` at the status marker; ``partial`` keeps ``ran=True``.
    """
    base = Path(base)
    now = time.time()
    out: dict[str, dict] = {}
    for stage in STAGES:
        marker = base / f"{stage}.status.json"
        marker_data = C.read_json(marker) if marker.exists() else None

        path = base / STAGE_ARTEFACTS[stage]
        ran = path.exists()
        status_val = "ok" if ran else "not_run"
        reason = None

        if marker_data and isinstance(marker_data, dict):
            m_status = marker_data.get("status")
            if m_status in ("not_run", "partial"):
                if not ran or marker.stat().st_mtime >= path.stat().st_mtime:
                    ran = False if m_status == "not_run" else ran
                    status_val = m_status
                    reason = marker_data.get("reason")
            elif m_status in ("error", "timeout", "unavailable"):
                if not ran or marker.stat().st_mtime >= path.stat().st_mtime:
                    ran = False
                    status_val = m_status
                    reason = marker_data.get("reason")
            elif m_status == "ok":
                status_val = "ok" if ran else "not_run"

        entry = {
            "stage": stage,
            "file": str(path) if ran else (str(marker) if marker.exists() else None),
            "status": status_val,
            "reason": reason,
            "ran": ran,
            "age_days": None,
            "stale": False,
            "findings": 0,
            "covers": STAGE_COVERS.get(stage, ""),
        }
        if entry["ran"]:
            try:
                entry["age_days"] = round(max(0.0, now - path.stat().st_mtime) / 86400.0, 1)
            except OSError:
                entry["age_days"] = None
            entry["stale"] = entry["age_days"] is not None and entry["age_days"] > stale_after_days
            entry["findings"] = _findings_count(stage, path)
        out[stage] = entry
    return out


def _clean_reason(reason: object, *, escape_pipes: bool = True) -> str:
    """Redact and normalize stage reason prose for safe Markdown rendering."""
    text = C.redact(str(reason or "")).replace("\r", " ").replace("\n", " ").strip()
    if escape_pipes:
        text = text.replace("|", "\\|")
    return text


def missing_stages(status: dict, with_reasons: bool = False) -> list[str]:
    """Stages whose result artefact does not exist (never ran / cleaned away)."""
    out = []
    for s in status.values():
        if not s.get("ran"):
            if with_reasons and s.get("reason"):
                out.append(f"{s['stage']} ({_clean_reason(s['reason'])})")
            else:
                out.append(s["stage"])
    return out


def stale_stages(status: dict) -> list[str]:
    """Stages that ran but whose results are older than the staleness window."""
    return [s["stage"] for s in status.values() if s.get("stale")]


def ran_count(status: dict) -> int:
    return sum(1 for s in status.values() if s.get("ran"))


def _age_label(entry: dict) -> str:
    if not entry.get("ran") or entry.get("age_days") is None:
        return "—"
    days = entry["age_days"]
    return "today" if days == 0 else f"{days:g}d"


def _result_label(entry: dict) -> str:
    if not entry.get("ran"):
        status = entry.get("status")
        reason = _clean_reason(entry.get("reason")) if entry.get("reason") else ""
        if status in ("error", "timeout", "unavailable"):
            if reason:
                return f"{status} ({reason})"
            return f"**{status}**"
        if reason:
            return f"not run ({reason})"
        return "**not run**"
    if entry.get("status") == "partial":
        if entry.get("reason"):
            return f"partial ({_clean_reason(entry['reason'])})"
        return "partial"
    if entry.get("stale"):
        return f"stale ({_age_label(entry)})"
    return "ran"


def coverage_table(status: dict) -> str:
    """Markdown table of stage coverage, ready to drop into a report."""
    rows = ["| Stage | Result | Age | Findings | Covers |",
            "|---|---|---|---|---|"]
    for stage in STAGES:
        entry = status.get(stage) or {}
        rows.append(
            f"| {stage} | {_result_label(entry)} | {_age_label(entry)} "
            f"| {entry.get('findings', 0)} | {entry.get('covers', '')} |"
        )
    return "\n".join(rows)


def inline_summary(status: dict) -> str:
    """One-line "<n>/<total>" summary for cross-app tables."""
    ran = ran_count(status)
    text = f"{ran}/{len(STAGES)}"
    not_run_names: list[str] = []
    failed_labels: list[str] = []
    for s in status.values():
        if s.get("ran"):
            continue
        st = s.get("status")
        if st in ("error", "timeout", "unavailable"):
            failed_labels.append(f"{s['stage']} ({st})")
        else:
            not_run_names.append(s["stage"])
    parts: list[str] = []
    if not_run_names:
        parts.append(f"{', '.join(not_run_names)} not run")
    parts.extend(failed_labels)
    if parts:
        text += f" ({', '.join(parts)})"
    return text
