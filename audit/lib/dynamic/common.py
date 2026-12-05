"""Shared Frida message collection, persistence, and the platform contract.

Both the Android and iOS drivers use this module instead of importing each
other:

- ``_events_to`` / ``_persist`` are the shared persistence contract; they
  resolve event classifiers through the package facade so the historical
  ``lib.dynamic`` monkeypatch seams keep working.
- ``PLATFORM_PROVIDERS`` / ``register_platform_provider`` / ``platform_provider``
  are the cross-platform **event-classification contract**. A platform module
  (``lib.ios.events``) registers itself here at import time; the Android event
  dispatcher resolves it from the registry, so no module under ``lib/dynamic/``
  imports ``lib.ios`` and neither direction of the old Android↔iOS import
  cycle can form.
"""
from __future__ import annotations

import importlib
import threading
from pathlib import Path
from types import ModuleType
from typing import Any

from .. import common as C
from .. import dynamic as DYN
from .. import schema as SC


# Hook-name prefix -> dotted module path of the classifier for that platform.
# Deliberately *data* rather than an import: importing it from here would put
# this shared leaf back on the Android→iOS edge of the cycle.
PLATFORM_PROVIDERS: dict[str, str] = {
    "ios": "lib.ios.events",
}

# Resolved provider modules, keyed by hook prefix. Populated by registration
# (preferred) and by the lazy fallback in ``platform_provider``.
_provider_cache: dict[str, ModuleType] = {}

# Hook prefixes whose provider failed to import. Remembered so one broken
# module costs one import attempt and one warning, not one per event: a long
# session delivers thousands of ``ios_*`` events, and both the findings and the
# observations derivation ask for the provider once per event.
_provider_failures: set[str] = set()


def register_platform_provider(prefix: str, module: ModuleType) -> None:
    """Register ``module`` as the event classifier for ``<prefix>*`` hook names.

    Called by the platform's own translation module (``lib.ios.events``) at
    import time, which is the only reason the Android dispatcher can classify
    its events without importing it.  The registry is read through the facade so
    ``mock.patch("lib.dynamic._provider_cache")`` keeps working.
    """
    DYN._provider_cache[prefix] = module


def platform_provider(hook: str | None) -> ModuleType | None:
    """Resolve the registered classifier module for a hook name.

    Returns ``None`` for an unregistered hook family. A miss falls back to
    importing the configured provider module (which registers itself on
    import), so an ``ios_*`` event is still classified when the caller only
    imported the Android driver.  Failures are remembered rather than retried
    per event; an optional platform provider must never fail the whole run.
    """
    if not isinstance(hook, str) or "_" not in hook:
        return None
    prefix = hook.split("_", 1)[0]
    module = DYN._provider_cache.get(prefix)
    if module is not None:
        return module
    if prefix in DYN._provider_failures:
        return None
    target = DYN.PLATFORM_PROVIDERS.get(prefix)
    if not target:
        return None
    try:
        module = importlib.import_module(target)
    except Exception as exc:
        # Broad on purpose: a provider that is syntactically broken, or whose
        # own imports are missing, is still an *optional* analyzer — it must
        # degrade to "no classifier", never take the dynamic stage down with
        # it.  KeyboardInterrupt/SystemExit are BaseException and still abort.
        DYN._provider_failures.add(prefix)
        C.warn(f"dynamic: platform provider {target} unavailable: {C.redact(str(exc))[:160]}")
        return None
    DYN.register_platform_provider(prefix, module)
    return DYN._provider_cache[prefix]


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
