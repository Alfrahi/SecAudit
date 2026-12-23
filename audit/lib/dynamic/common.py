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

import hashlib
import importlib
import threading
from pathlib import Path
from types import ModuleType
from typing import Any

from .. import common as C
from .. import dynamic as DYN
from .. import schema as SC


# Bounded raw-event collection.  A 60s session on a chatty app can emit far
# more hook events than the findings derivation can use (the derivation counts
# rule hits and dedupes, so the 501st identical event adds nothing), and every
# retained event is both memory and a line of events.json.  20k events total /
# 5k per hook family is far above any fixture session (the noisiest tracked
# fixture run stays in the low thousands) while capping the worst case.
DEFAULT_MAX_EVENTS = 20000
DEFAULT_MAX_EVENTS_PER_HOOK = 5000
# Hard ceiling on either cap, mirroring the 1..1000000 range validate_config
# enforces: the over-max warning promises "will be capped at 1000000", so the
# runtime has to keep that promise.
EVENT_CAP_LIMIT = 1_000_000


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


def hook_runtime_states(events: list[dict]) -> dict[str, Any]:
    """Derive hook installation/fire states from one session's retained events.

    The states answer "did the instrumentation actually measure anything" from
    the agent's own bookkeeping channel, so a driver that loaded a script but
    whose hooks never installed cannot read as a measured run:

    - ``hooks_installed``: True once an ``_util`` ``installed`` heartbeat with
      a positive installer count arrived; False when the bootstrap reported
      zero installers or the runtime bridge never became available
      (``java_never_available`` / ``objc_unavailable``); None when no
      bootstrap evidence was retained (the agent never loaded, or the
      collection was truncated before the heartbeat).
    - ``hooks_fired``: True when any retained event came from a hook channel
      other than ``_util``; None otherwise.
    - ``hook_unavailable`` / ``hook_errors``: retained counts of
      ``hook_unavailable`` events and of error-channel events respectively.

    All of these derive from the *retained* sample; ``event_truncation`` in
    the same summary is the record of how much of the session that sample
    covers.
    """
    # Hook channels that carry bookkeeping rather than a hook's own
    # observations: ``_util`` is the bootstrap/error channel on both platforms
    # and drives the install/fire states below. Every other channel —
    # including the Android ``emulator`` environment hook — is a real hook
    # whose events count as "fired".
    bookkeeping_channels = frozenset({"_util"})
    installed: bool | None = None
    unavailable = 0
    errors = 0
    fired: bool | None = None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        hook = ev.get("hook")
        data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
        if hook in bookkeeping_channels:
            ev_name = str(data.get("event") or "")
            if ev_name == "installed":
                count = data.get("count")
                count_val = count if isinstance(count, int) and not isinstance(count, bool) else 0
                # Latch: any positive heartbeat proves installation (child
                # sessions share this list and re-send the heartbeat); a zero
                # only marks False while nothing positive was seen.
                if count_val > 0:
                    installed = True
                elif installed is None:
                    installed = False
            elif ev_name in ("java_never_available", "objc_unavailable"):
                if installed is not True:
                    installed = False
            elif ev_name in ("hook_unavailable", "native_ssl_hook_unavailable",
                             "sec_export_missing"):
                unavailable += 1
            elif ev_name in ("installer_error", "perform_error", "boot_error",
                             "java_bridge_missing", "frida_error", "send_error"):
                errors += 1
        elif isinstance(hook, str) and hook:
            if str(data.get("event") or "") in (
                "hook_unavailable",
                "native_ssl_hook_unavailable",
                "sec_export_missing",
            ):
                unavailable += 1
            else:
                fired = True
    return {"hooks_installed": installed, "hooks_fired": fired,
            "hook_unavailable": unavailable, "hook_errors": errors}


def _events_to(findings: list[dict], lock: threading.Lock | None = None,
               counters: dict[str, Any] | None = None,
               caps: tuple[int, int] | None = None):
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
            append_event(findings, item, lock=lock, counters=counters, caps=caps)
    return on_message


def event_caps(cfg: Any = None) -> tuple[int, int]:
    """Return ``(total_cap, per_hook_cap)`` for one session's raw event list.

    The bounds exist because the collector is an unbounded ``list`` appended
    from Frida's message callback (and from the driver's own synthetic events):
    a chatty app - a busy logging hook, a polling ``getInstalledPackages``
    callback - can deliver hundreds of thousands of events inside a 60s
    session, and every one of them is held in memory *and* serialised into
    ``events.json``.  The cap is per hook family as well as total, so one noisy
    hook cannot starve the other fifteen of their budget.  The 1,000,000
    ceiling mirrors ``validate_config``'s upper bound, so the over-max
    config warning ("will be capped at 1000000") states what actually happens.
    """
    dyn = cfg.get("dynamic") if cfg is not None else None
    dyn = dyn if isinstance(dyn, dict) else {}
    total = min(_positive_int(dyn.get("max_events"), DEFAULT_MAX_EVENTS),
                EVENT_CAP_LIMIT)
    per_hook = min(_positive_int(dyn.get("max_events_per_hook"),
                                 DEFAULT_MAX_EVENTS_PER_HOOK), total)
    return total, per_hook


def _positive_int(val: Any, default: int) -> int:
    # A bool is rejected outright: ``int(True) == 1`` would otherwise let a
    # YAML/JSON ``"max_events": true`` silently truncate a session to a single
    # event instead of falling back to the default.
    if isinstance(val, bool) or not isinstance(val, int):
        return default
    return val if val > 0 else default


def append_event(
    events: list[dict],
    item: dict,
    *,
    lock: threading.Lock | None = None,
    counters: dict[str, Any] | None = None,
    caps: tuple[int, int] | None = None,
) -> bool:
    """Append one event under the bounded-collection contract.

    Returns ``True`` when the event was retained.  A dropped event is counted
    (by hook family) in ``counters`` so the persisted summary can state that
    the session was truncated and by how much - a silent drop would make a
    capped session indistinguishable from a clean one in the report.

    The bound check and the append are one atomic step: Frida delivers
    messages from its own thread, and a check-then-append across two threads
    lets both writers pass the same per-hook cap.  ``lock`` keeps the
    *caller's* list and counters consistent with the code around the append
    (and is what a driver already holding its own lock leaves as ``None``);
    ``_APPEND_LOCK``, taken innermost and always after ``lock``, is what makes
    the bound itself atomic.

    ``counters`` carries the *retained* counts, which is what keeps the
    per-hook bound O(1): a counterless caller falls back to counting the
    family in the list, which is correct but O(n) - every real driver passes
    counters, so the slow path is only a defensive one.
    """
    total_cap, per_hook_cap = caps if caps else (None, None)
    hook = str(item.get("hook") or "unknown")
    if lock is not None:
        with lock:
            with _APPEND_LOCK:
                return _append_locked(events, item, hook, counters, total_cap, per_hook_cap)
    with _APPEND_LOCK:
        return _append_locked(events, item, hook, counters, total_cap, per_hook_cap)


# Serialises the cap check with the append across every writer.  Held only for
# a handful of integer comparisons and/or one short list scan, so contention is
# irrelevant next to Frida's message delivery itself.  Taking it *inside* the
# caller's lock in both branches keeps a single lock order (caller lock ->
# _APPEND_LOCK), so the lock=None driver sites cannot deadlock against a
# locked one.  Deliberately NOT reentrant: nothing re-enters append_event, and
# a plain lock fails fast (instead of silently nesting) if a future callback
# path ever tries to.
_APPEND_LOCK = threading.Lock()


def _append_locked(
    events: list[dict],
    item: dict,
    hook: str,
    counters: dict[str, Any] | None,
    total_cap: int | None,
    per_hook_cap: int | None,
) -> bool:
    if total_cap is not None and len(events) >= total_cap:
        _count_drop(counters, hook)
        return False
    if per_hook_cap is not None:
        kept = _kept_for_hook(events, hook, counters)
        if kept >= per_hook_cap:
            _count_drop(counters, hook)
            return False
    events.append(item)
    if counters is not None:
        counters["_kept"] = int(counters.get("_kept") or 0) + 1
        counters.setdefault("_kept_by_hook", {})[hook] = \
            int(counters["_kept_by_hook"].get(hook) or 0) + 1
    return True


def _kept_for_hook(events: list[dict], hook: str,
                   counters: dict[str, Any] | None) -> int:
    """How many events of this hook family are already retained."""
    if counters is not None:
        return int(counters.setdefault("_kept_by_hook", {}).get(hook) or 0)
    return sum(1 for ev in events if str(ev.get("hook") or "unknown") == hook)


def _count_drop(counters: dict[str, Any] | None, hook: str) -> None:
    if counters is None:
        return
    counters["dropped"] = int(counters.get("dropped") or 0) + 1
    by_hook = counters.setdefault("by_hook", {})
    by_hook[hook] = int(by_hook.get(hook) or 0) + 1


def drop_summary(counters: dict[str, Any] | None) -> dict[str, Any]:
    """Public, persistable view of the truncation bookkeeping (empty when none)."""
    if not counters or not int(counters.get("dropped") or 0):
        return {}
    by_hook = {
        str(k): int(v)
        for k, v in sorted((counters.get("by_hook") or {}).items())
        if int(v or 0)
    }
    out: dict[str, Any] = {
        "dropped_events": int(counters.get("dropped") or 0),
        "retained_events": int(counters.get("_kept") or 0),
    }
    if by_hook:
        out["dropped_by_hook"] = by_hook
    return out


# Custom (operator-supplied) hook confinement defaults.  A custom hook is JS
# text concatenated into the Frida agent bundle delivered to the device, so the
# only host-side risk is *reading* the wrong file: the resolver confines every
# path to an operator-declared root, caps the script size and count, and reads
# each script exactly once so the recorded SHA-256 always describes the bytes
# that were sent.
MAX_CUSTOM_HOOK_BYTES = 262144
MAX_CUSTOM_HOOKS = 16
# Shipped trusted root (mirrored in default_config()); a partial config dict
# falls back to it like every other frida.* default, while an explicit empty
# list still disables custom hooks entirely.
DEFAULT_CUSTOM_HOOK_DIRS: list[str] = ["audit/frida"]


def custom_hook_settings(cfg: C.Config | dict | None = None) -> tuple[list[Path], int, int]:
    """The confined custom-hook policy from one config: ``(roots, max_bytes, max_count)``.

    Roots come from ``frida.custom_hook_dirs`` (relative entries resolve
    against the toolkit root, mirroring every other config-relative path) and
    are resolved up front so later containment checks compare resolved paths
    to resolved roots.  An absent key falls back to the shipped default root;
    an explicit empty list means "no trusted roots", which rejects every
    custom hook.
    """
    c = C.as_config(cfg)
    frida = c.get("frida") if isinstance(c.get("frida"), dict) else {}
    roots: list[Path] = []
    raw_roots = frida.get("custom_hook_dirs")
    if raw_roots is None:
        raw_roots = list(DEFAULT_CUSTOM_HOOK_DIRS)
    if isinstance(raw_roots, list):
        for raw in raw_roots:
            if not isinstance(raw, str) or not raw.strip():
                continue
            p = Path(raw).expanduser()
            if not p.is_absolute():
                p = C.ROOT / p
            roots.append(p.resolve())
    return (
        roots,
        _positive_int(frida.get("max_custom_hook_bytes"), MAX_CUSTOM_HOOK_BYTES),
        _positive_int(frida.get("max_custom_hooks"), MAX_CUSTOM_HOOKS),
    )


def resolve_custom_hooks(paths: Any, *, cfg: C.Config | dict | None = None) -> list[dict]:
    """Validate operator-supplied custom hook scripts and read them exactly once.

    Every requested path must be a regular ``.js`` file (symlinks are refused),
    resolve inside one of the configured ``frida.custom_hook_dirs`` roots, fit
    ``frida.max_custom_hook_bytes``, and the request must fit
    ``frida.max_custom_hooks``.  Any violation raises ``StageUnavailable``
    naming the path and the reason: the operator explicitly asked for this
    instrumentation, so silently running without it would misrepresent what
    the session measured.

    The returned records carry the script text plus its provenance
    (``name``/``path``/``sha256``/``bytes``); the script content is read here
    and only here, so the hash always describes the bytes later embedded into
    the device-side agent bundle — a file rewritten between resolution and
    assembly cannot change what the device executes.  The scripts are never
    executed on the host: this module only reads text and concatenates it into
    the Frida payload.
    """
    if isinstance(paths, str):
        # A bare string is one path, not an iterable of characters.
        paths = [paths]
    items: list[str] = []
    for raw in paths or []:
        s = str(raw or "").strip()
        if s:
            items.append(s)
    if not items:
        return []
    roots, max_bytes, max_count = custom_hook_settings(cfg)
    if not roots:
        raise C.StageUnavailable(
            "custom hooks requested but frida.custom_hook_dirs declares no trusted "
            "root directory; add the directory holding the scripts to config first")
    if len(items) > max_count:
        raise C.StageUnavailable(
            f"too many custom hooks requested ({len(items)}); "
            f"frida.max_custom_hooks is {max_count}")
    records: list[dict] = []
    seen: set[str] = set()
    for raw in items:
        p = Path(raw).expanduser()
        reason = ""
        rp: Path | None = None
        try:
            if p.is_symlink():
                reason = "symlinked hook paths are not accepted"
            else:
                rp = p.resolve()
                if not any(rp.is_relative_to(root) for root in roots):
                    reason = "path is outside every configured frida.custom_hook_dirs root"
                elif not rp.is_file():
                    reason = "hook script not found"
                elif rp.suffix.lower() != ".js":
                    reason = "hook script must have a .js suffix"
        except OSError as exc:
            reason = f"hook path could not be inspected: {C.redact(str(exc))[:120]}"
        if reason or rp is None:
            raise C.StageUnavailable(f"custom hook rejected ({raw}): {reason or 'unreadable path'}")
        key = str(rp)
        if key in seen:
            C.info(f"custom hook {rp.name} requested twice; loading it once")
            continue
        # The one bounded read: at most max_bytes+1 bytes are taken, so a file
        # that grew past the cap after the is_file check cannot be pulled into
        # memory whole, and the recorded SHA-256 and size describe exactly the
        # bytes this read returned.
        try:
            with rp.open("rb") as fh:
                raw_bytes = fh.read(max_bytes + 1)
        except OSError as exc:
            raise C.StageUnavailable(
                f"custom hook rejected ({raw}): not readable ({C.redact(str(exc))[:120]})"
            ) from exc
        if len(raw_bytes) > max_bytes:
            raise C.StageUnavailable(
                f"custom hook rejected ({raw}): hook script exceeds "
                f"frida.max_custom_hook_bytes (>{max_bytes} bytes)"
            )
        try:
            content = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise C.StageUnavailable(
                f"custom hook rejected ({raw}): not readable as UTF-8 text "
                f"({C.redact(str(exc))[:120]})"
            ) from exc
        if not content.strip():
            # An empty script would be recorded in the provenance but deliver
            # nothing to the device: reject it instead of letting the manifest
            # claim instrumentation the session never carried.
            raise C.StageUnavailable(
                f"custom hook rejected ({raw}): hook script is empty"
            )
        seen.add(key)
        records.append({
            "name": rp.name,
            "path": key,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "bytes": len(raw_bytes),
            "content": content,
        })
    return records


def custom_hook_provenance(records: Any) -> list[dict] | None:
    """The persistable provenance view of resolved custom hooks (content dropped).

    ``None`` when no custom hook was resolved, so work directories and run
    manifests stay byte-identical for runs that requested none.
    """
    out: list[dict] = []
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        sha = str(rec.get("sha256") or "")
        if not sha:
            continue
        entry: dict[str, Any] = {
            "name": str(rec.get("name") or ""),
            "path": str(rec.get("path") or ""),
            "sha256": sha,
        }
        size = rec.get("bytes")
        if isinstance(size, int) and not isinstance(size, bool):
            entry["bytes"] = size
        out.append(entry)
    return out or None


def _persist_endpoints(
    outdir: Path,
    events: list[dict],
    *,
    identity: dict[str, Any] | None = None,
    runtime_state: dict[str, Any] | None = None,
    exercise_coverage: dict[str, Any] | None = None,
) -> None:
    """Derive and write the session's sanitized endpoint observations.

    Best-effort and additive: a derivation or write failure is logged and
    leaves no file (the same stale-file discipline as observations.json, so a
    previous run's endpoint evidence can never read as this run's), but it
    never marks the run partial — findings.json remains the authoritative
    dynamic result, and the endpoint artefact is review evidence alongside it.
    The artefact carries the same identity block as findings.json, so the
    report loader verifies it against the current target before use.
    """
    # Imported here so the platform provider registry is populated before the
    # iOS translation leaf is needed, and so this shared leaf keeps its lazy
    # import contract with the facade.
    from .. import network_evidence as NE

    rt = runtime_state if isinstance(runtime_state, dict) else {}
    ident = identity if isinstance(identity, dict) else {}
    target_block = ident.get("target") if isinstance(ident.get("target"), dict) else {}
    run_block = ident.get("run") if isinstance(ident.get("run"), dict) else {}
    run_id = str(run_block.get("run_id") or "")
    run_mode = str(rt.get("hook_mode") or "")
    # Platform from the events themselves: iOS sessions carry ios_* hooks and
    # deliberately record no exerciser coverage, so the unexercised gap must
    # not fire there.
    platform = ("ios" if any(
        isinstance(ev, dict) and str(ev.get("hook") or "").startswith("ios_")
        for ev in events
    ) else "android")
    try:
        endpoints = NE.collect_endpoint_observations(
            events,
            target=target_block,
            run_id=run_id,
            pid=rt.get("pid"),
            process=str(rt.get("process") or ""),
            run_mode=run_mode,
        )
        gaps = NE.session_gaps(
            endpoints,
            runtime_state=rt,
            exercise_coverage=exercise_coverage,
            platform=platform,
        )
        by_transport: dict[str, int] = {}
        by_source: dict[str, int] = {}
        trust_behaviors: dict[str, int] = {}
        for rec in endpoints:
            by_transport[str(rec.get("transport") or "")] = \
                by_transport.get(str(rec.get("transport") or ""), 0) + 1
            by_source[str(rec.get("source") or "")] = \
                by_source.get(str(rec.get("source") or ""), 0) + 1
            behavior = ""
            if isinstance(rec.get("trust"), dict):
                behavior = str(rec["trust"].get("behavior") or "")
            if behavior:
                trust_behaviors[behavior] = trust_behaviors.get(behavior, 0) + 1
        doc = {
            "schema_version": NE.ENDPOINT_SCHEMA_VERSION,
            "source": "frida",
            "run_mode": run_mode or None,
            "endpoints": endpoints,
            "counts": {
                "endpoints": len(endpoints),
                "by_transport": by_transport,
                "by_source": by_source,
                "trust_behaviors": trust_behaviors,
            },
            "gaps": gaps,
            "generated_at": C.now_iso(),
        }
        if isinstance(identity, dict) and identity:
            doc = {**doc, "assessment": C.redact_data(identity)}
        C.write_json(outdir / "endpoints.json", C.redact_data(doc))
    except Exception as exc:
        try:
            (outdir / "endpoints.json").unlink(missing_ok=True)
        except OSError:
            pass
        C.err(f"dynamic: failed to persist endpoint evidence: {C.redact(str(exc))[:160]}")


def _persist(
    outdir: Path,
    events: list[dict],
    cfg: C.Config | dict | None = None,
    *,
    process_coverage: dict[str, Any] | None = None,
    exercise_coverage: dict[str, Any] | None = None,
    event_counters: dict[str, Any] | None = None,
    identity: dict[str, Any] | None = None,
    runtime_state: dict[str, Any] | None = None,
) -> dict:
    """Write the dynamic stage's result JSONs and return the finding summary.

    events.json is written first so a later failure never loses the raw
    events. findings.json and observations.json are then written best-effort:
    if either write (or the derivation of findings) fails, the run is marked
    partial and report.load_findings() still has a file to read.  ``partial``
    is therefore strictly a persistence-failure signal; events that the
    per-event classifier dropped are recorded in ``skipped_events`` without
    marking the run partial, because the run itself completed
    (``filtered_events`` counts every log-tag-filter engagement — drops as
    well as the sensitive lines it kept and reported).  Events dropped by the
    bounded-collection caps are recorded the same way
    (``dropped_events`` / ``dropped_by_hook``): the run completed, but the
    collected sample was truncated, and the report must say so.  When the
    derivation itself fails, the events the artefact fails to represent are
    recorded under ``unrepresented_events`` — never as classifier skips.

    ``identity`` is the assessment identity block (target + run context) the
    report loader verifies before the runtime evidence may corroborate or
    refute this target's findings; it is stamped onto findings.json, whose
    document pairs the observations written by this same persist step.
    ``runtime_state`` is the driver's instrumentation-state record (attach /
    agent-load / hook states, proxy health); when provided it is stamped onto
    findings.json under ``runtime`` so a session that attached but never
    measured cannot read as a complete one.
    events.json is an intermediate (reclaimed by ``clean``) and keeps its raw
    list shape.
    """
    outdir.mkdir(parents=True, exist_ok=True)
    def _stamped(doc: Any) -> Any:
        if isinstance(identity, dict) and isinstance(doc, dict):
            return {**doc, "assessment": C.redact_data(identity)}
        return doc
    partial = False
    derived = False
    summary: dict = {"schema_version": SC.SCHEMA_VERSION, "findings": [],
                     "counts": {}, "skipped_events": 0}
    try:
        C.write_json(outdir / "events.json", C.redact_data(events))
        summary = DYN._collect_keys(events, cfg=cfg)
        derived = True
        skipped = summary.get("skipped", {}) or {}
        summary["schema_version"] = SC.SCHEMA_VERSION
        summary["findings"] = SC.adapt_findings(
            C.redact_data(summary.get("findings", [])),
            engine="dynamic",
        )
        summary["skipped_events"] = sum(int(v) for v in skipped.values()) if skipped else 0
        truncation = drop_summary(event_counters)
        if truncation:
            summary["event_truncation"] = truncation
            dropped_by_hook = truncation.get("dropped_by_hook") or {}
            detail = ", ".join(f"{k}={v}" for k, v in dropped_by_hook.items())
            C.warn(
                f"dynamic: event collection hit its cap - "
                f"{truncation['dropped_events']} hook event(s) dropped"
                + (f" ({detail})" if detail else "")
                + ". Adjust dynamic.max_events / dynamic.max_events_per_hook to keep "
                  "more of the session.",
                module="dynamic",
            )
        if process_coverage is not None:
            summary["process_coverage"] = process_coverage
        if exercise_coverage is not None:
            summary["exercise_coverage"] = exercise_coverage
        if isinstance(runtime_state, dict) and runtime_state:
            summary["runtime"] = C.redact_data(runtime_state)
        summary = C.redact_data(summary)
        C.write_json(outdir / "findings.json", _stamped(summary))
    except Exception as exc:
        # findings.json is still written (degraded, then marked partial) so the
        # derived stage is never silently absent from the report; the lost
        # events are recorded under their own key — skipped_events means
        # "the classifier could not represent an event", and a persistence
        # failure must never read as one.  Only a failed *derivation* claims
        # the events: when derivation succeeded and a write failed, the
        # retry below still persists the real findings.
        partial = True
        summary["partial"] = True
        if not derived:
            summary["unrepresented_events"] = len(events)
        C.err(f"dynamic: failed to persist findings: {C.redact(str(exc))[:160]}")
        try:
            C.write_json(outdir / "findings.json", _stamped(summary))
        except Exception:
            pass
    try:
        observations = C.redact_data(DYN.collect_observations(events))
        C.write_json(outdir / "observations.json", observations)
    except Exception as exc:
        partial = True
        # A failed write must not leave the *previous* run's observations file
        # behind: the report loader pairs observations with this run's
        # findings document, and a stale file would read as this run's
        # arbitration evidence.
        try:
            (outdir / "observations.json").unlink(missing_ok=True)
        except OSError:
            pass
        C.err(f"dynamic: failed to persist observations: {C.redact(str(exc))[:160]}")
    _persist_endpoints(outdir, events, identity=identity, runtime_state=runtime_state,
                       exercise_coverage=exercise_coverage)
    if partial:
        # findings.json may already be on disk from before this failure, so
        # rewrite it with the flag rather than letting the two disagree.
        summary["partial"] = True
        try:
            C.write_json(outdir / "findings.json", _stamped(summary))
        except Exception:
            pass
    return summary
