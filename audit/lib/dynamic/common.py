"""Shared Frida message collection and dynamic artefact persistence.

Both the Android and iOS drivers use this module instead of importing
each other. Persistence resolves event classifiers through the package
facade so the historical ``lib.dynamic`` monkeypatch seams keep working."""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from .. import common as C
from .. import dynamic as DYN
from .. import schema as SC


def _events_to(findings: list[dict], lock: threading.Lock | None = None):
    def on_message(msg, data):
        payload = msg.get("payload") if isinstance(msg, dict) else None
        item: dict | None = None
        if payload and payload.get("hook"):
            item = payload
        elif isinstance(msg, dict) and msg.get("type") == "error":
            # Frida delivers script syntax errors, load() failures and agent
            # exceptions as `error` messages with no payload; dropping them
            # silently hid a broken hook from the report.  Route
            # them onto the _util channel, where they classify as
            # DYN-HOOK-ERROR, redacted and clipped like every other error.
            item = {"hook": "_util", "ts": 0, "data": {
                "event": "frida_error",
                "msg": C.redact(str(msg.get("description", ""))[:200]),
            }}
        if item is not None:
            if lock is not None:
                with lock:
                    findings.append(item)
            else:
                findings.append(item)
    return on_message

def _persist(
    outdir: Path,
    events: list[dict],
    cfg: C.Config | dict | None = None,
    *,
    process_coverage: dict[str, Any] | None = None,
    exercise_coverage: dict[str, Any] | None = None,
) -> dict:
    """Write the dynamic stage's result JSONs and return the finding summary.

    events.json is written first so a later failure never loses the raw
    events. findings.json and observations.json are then written best-effort:
    if either write (or the derivation of findings) fails, the run is marked
    partial and report.load_findings() still has a file to read.  ``partial``
    is therefore strictly a persistence-failure signal; malformed events that
    the per-event classifier skipped are recorded in ``skipped_events`` without
    marking the run partial, because the run itself completed.
    """
    outdir.mkdir(parents=True, exist_ok=True)
    partial = False
    summary: dict = {"schema_version": SC.SCHEMA_VERSION, "findings": [],
                     "counts": {}, "skipped_events": 0}
    try:
        C.write_json(outdir / "events.json", C.redact_data(events))
        summary = DYN._collect_keys(events, cfg=cfg)
        skipped = summary.get("skipped", {}) or {}
        summary["schema_version"] = SC.SCHEMA_VERSION
        summary["findings"] = SC.adapt_findings(
            C.redact_data(summary.get("findings", [])),
            engine="dynamic",
        )
        summary["skipped_events"] = sum(int(v) for v in skipped.values()) if skipped else 0
        if process_coverage is not None:
            summary["process_coverage"] = process_coverage
        if exercise_coverage is not None:
            summary["exercise_coverage"] = exercise_coverage
        summary = C.redact_data(summary)
        C.write_json(outdir / "findings.json", summary)
    except Exception as exc:
        # findings.json is still written (degraded, then marked partial) so the
        # derived stage is never silently absent from the report; the skipped
        # count records how much of the run the summary failed to represent.
        partial = True
        summary["partial"] = True
        summary["skipped_events"] = summary.get("skipped_events") or len(events)
        C.err(f"dynamic: failed to persist findings: {C.redact(str(exc))[:160]}")
        try:
            C.write_json(outdir / "findings.json", summary)
        except Exception:
            pass
    try:
        observations = C.redact_data(DYN.collect_observations(events))
        C.write_json(outdir / "observations.json", observations)
    except Exception as exc:
        partial = True
        C.err(f"dynamic: failed to persist observations: {C.redact(str(exc))[:160]}")
    if partial:
        # findings.json may already be on disk from before this failure, so
        # rewrite it with the flag rather than letting the two disagree.
        summary["partial"] = True
        try:
            C.write_json(outdir / "findings.json", summary)
        except Exception:
            pass
    return summary
