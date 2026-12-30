"""Dynamic-coverage metrics: parsing from ``dynamic/findings.json`` and rendering.

Split out of ``coverage.py`` (module-layout decision recorded in its
docstring): that module owns stage-status resolution, the stage tables and
the assessment profiles, while everything that reads or presents the
dynamic driver's exercise/process/truncation metrics lives here as a
one-way leaf — ``coverage.py`` imports this module, never the reverse, so
the coverage import graph stays acyclic and the stage table cannot grow
artefact-parsing concerns.  ``_clean_reason`` is the coverage family's
shared reason-text helper and lives here beside its heaviest consumers;
``coverage.py`` re-exports it (and the two render entry points) so every
existing ``COV.*`` call site keeps resolving.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from . import common as C


def _safe_int(val: Any, default: int = 0) -> int:
    """Safely coerce an untrusted JSON integer, rejecting booleans and invalid values."""
    if isinstance(val, bool) or val is None:
        return default
    try:
        parsed = int(val)
    except (TypeError, ValueError):
        return default
    return parsed if parsed >= 0 else default


def _safe_list(val: Any) -> list:
    return val if isinstance(val, list) else []


def dynamic_coverage_details(path_or_base: Path) -> dict[str, Any] | None:
    """Extract redacted exercise and multi-process coverage metrics from ``dynamic/findings.json``."""
    p = Path(path_or_base)
    if p.is_dir():
        p = p / "dynamic" / "findings.json"
    if not p.is_file():
        return None
    data = C.read_json(p)
    if not isinstance(data, dict):
        return None
    ex = data.get("exercise_coverage")
    pc = data.get("process_coverage")
    trunc = data.get("event_truncation")
    rt = data.get("runtime")
    # The per-hook map is the primary data: the total is derived from it, so a
    # hand-edited artefact with a mismatched pair still renders one
    # internally-consistent number.  Only a map-less artefact (e.g. a
    # persistence-failure summary, whose lost events are recorded under
    # ``unrepresented_events`` instead) falls back to the recorded total.
    skipped_by_hook: dict[str, int] = {}
    skipped_val = data.get("skipped")
    skipped_raw = skipped_val if isinstance(skipped_val, dict) else {}
    for key, val in sorted(skipped_raw.items()):
        count = _safe_int(val)
        if count:
            skipped_by_hook[str(key)] = count
    skipped_total = sum(skipped_by_hook.values()) or _safe_int(data.get("skipped_events"))
    filter_by_hook: dict[str, int] = {}
    filter_val = data.get("filtered")
    filter_raw = filter_val if isinstance(filter_val, dict) else {}
    for key, val in sorted(filter_raw.items()):
        count = _safe_int(val)
        if count:
            filter_by_hook[str(key)] = count
    filter_total = sum(filter_by_hook.values()) or _safe_int(data.get("filtered_events"))
    if (
        not isinstance(ex, dict)
        and not isinstance(pc, dict)
        and not isinstance(trunc, dict)
        and not isinstance(rt, dict)
        and not skipped_total
        and not filter_total
    ):
        return None

    out: dict[str, Any] = {}
    if isinstance(ex, dict):
        counts_val = ex.get("counts")
        counts = counts_val if isinstance(counts_val, dict) else {}
        disc_val = ex.get("targets_discovered")
        disc = disc_val if isinstance(disc_val, dict) else {}
        ex_list = _safe_list(ex.get("exercised"))
        sk_list = _safe_list(ex.get("skipped"))
        out["exercise"] = {
            "mode": str(ex.get("mode") or "none"),
            "clear_data": bool(ex.get("clear_data", True)),
            "source": str(ex.get("source") or "none"),
            "targets_discovered": {
                "activities": _safe_int(disc.get("activities")),
                "deeplinks": _safe_int(disc.get("deeplinks")),
                "broadcasts": _safe_int(disc.get("broadcasts")),
                "total": _safe_int(disc.get("total")),
            },
            "counts": {
                "activities_exercised": _safe_int(counts.get("activities_exercised")),
                "activities_skipped": _safe_int(counts.get("activities_skipped")),
                "deeplinks_exercised": _safe_int(counts.get("deeplinks_exercised")),
                "deeplinks_skipped": _safe_int(counts.get("deeplinks_skipped")),
                "broadcasts_exercised": _safe_int(counts.get("broadcasts_exercised")),
                "broadcasts_skipped": _safe_int(counts.get("broadcasts_skipped")),
                "ui_steps": _safe_int(counts.get("ui_steps")),
                "ui_taps": _safe_int(counts.get("ui_taps")),
                "monkey_events": _safe_int(counts.get("monkey_events")),
                "off_package_recoveries": _safe_int(counts.get("off_package_recoveries")),
                "exercised_total": _safe_int(counts.get("exercised_total")),
                "skipped_total": _safe_int(counts.get("skipped_total")),
            },
            "exercised_sample": [
                C.redact_data(item) for item in ex_list[:25]
                if isinstance(item, dict)
            ],
            "skipped_sample": [
                C.redact_data(item) for item in sk_list[:25]
                if isinstance(item, dict)
            ],
        }
    if isinstance(pc, dict):
        inst = _safe_list(pc.get("instrumented_pids"))
        obs = _safe_list(pc.get("observed_processes"))
        uninst = _safe_list(pc.get("uninstrumented_processes"))
        proc_info: dict[str, Any] = {
            "child_gating_enabled": bool(pc.get("child_gating_enabled", False)),
            "child_gating_requested": bool(pc.get("child_gating_requested", pc.get("child_gating_enabled", False))),
            "instrumented_count": len(inst),
            "observed_count": len(obs),
            "uninstrumented_count": len(uninst),
        }
        if pc.get("child_gating_fallback_reason"):
            proc_info["child_gating_fallback_reason"] = C.redact(str(pc["child_gating_fallback_reason"]))
        if uninst:
            proc_info["uninstrumented_names"] = [
                C.redact(str(u.get("name") or "unknown"))
                for u in uninst[:10]
                if isinstance(u, dict)
            ]
        out["process"] = proc_info
    if isinstance(trunc, dict) and _safe_int(trunc.get("dropped_events")):
        # A capped session is not a complete one: the report says how much of
        # the run the retained events represent.
        by_hook: dict[str, int] = {}
        raw_by_hook = trunc.get("dropped_by_hook")
        if isinstance(raw_by_hook, dict):
            for key, val in raw_by_hook.items():
                count = _safe_int(val)
                if count:
                    by_hook[str(key)] = count
        out["event_truncation"] = {
            "dropped_events": _safe_int(trunc.get("dropped_events")),
            "retained_events": _safe_int(trunc.get("retained_events")),
            "dropped_by_hook": by_hook,
        }
    if skipped_total:
        # Events the classifier could not represent (malformed payloads,
        # unrecognised hooks, an unresolvable iOS event classifier).  Only a
        # non-zero count produces a section: a clean session must not invent
        # coverage notes.
        out["skipped_events"] = {"total": skipped_total, "by_hook": skipped_by_hook}
    if isinstance(rt, dict):
        # The driver's own instrumentation-state record: whether the session
        # attached, the agent loaded, and the hooks actually installed and
        # fired.  A tri-state (True/False/None) is rendered as-is so an
        # unknown state never reads as a confirmed one.
        rt_proxy = rt.get("proxy") if isinstance(rt.get("proxy"), dict) else None
        rt_out: dict[str, Any] = {
            "attached": rt.get("attached"),
            "agent_loaded": rt.get("agent_loaded"),
            "hooks_installed": rt.get("hooks_installed"),
            "hooks_fired": rt.get("hooks_fired"),
            "hook_unavailable": _safe_int(rt.get("hook_unavailable")),
        }
        if rt.get("mode"):
            rt_out["mode"] = str(rt["mode"])
        if rt_proxy:
            rt_out["proxy"] = {
                "requested": bool(rt_proxy.get("requested")),
                "engine": str(rt_proxy.get("engine") or ""),
                "applied": rt_proxy.get("applied"),
                "exported": rt_proxy.get("exported"),
                **({"error": C.redact(str(rt_proxy["error"]))} if rt_proxy.get("error") else {}),
            }
        out["runtime"] = rt_out
    if filter_total:
        # How often the log-tag filter engaged — including sensitive lines it
        # kept and reported — so its volume is measurable without inflating
        # the dropped count above.
        out["log_filter"] = {"engaged": filter_total, "by_hook": filter_by_hook}
    return C.redact_data(out)


def dynamic_coverage_summary(details: dict[str, Any] | None) -> str:
    """Format a compact, redacted one-line summary of dynamic exercise and process coverage."""
    if not isinstance(details, dict):
        return ""
    parts: list[str] = []
    ex = details.get("exercise")
    if isinstance(ex, dict):
        cnt_val = ex.get("counts")
        cnt = cnt_val if isinstance(cnt_val, dict) else {}
        disc_val = ex.get("targets_discovered")
        disc = disc_val if isinstance(disc_val, dict) else {}
        comp_ex = (
            _safe_int(cnt.get("activities_exercised"))
            + _safe_int(cnt.get("deeplinks_exercised"))
            + _safe_int(cnt.get("broadcasts_exercised"))
        )
        comp_tot = _safe_int(disc.get("total"))
        ex_str = (
            f"exercise={ex.get('mode', 'none')} "
            f"(components={comp_ex}/{comp_tot}, "
            f"activities={_safe_int(cnt.get('activities_exercised'))}/{_safe_int(disc.get('activities'))}, "
            f"deeplinks={_safe_int(cnt.get('deeplinks_exercised'))}/{_safe_int(disc.get('deeplinks'))}, "
            f"broadcasts={_safe_int(cnt.get('broadcasts_exercised'))}/{_safe_int(disc.get('broadcasts'))}, "
            f"ui_taps={_safe_int(cnt.get('ui_taps'))}, monkey={_safe_int(cnt.get('monkey_events'))}, "
            f"skipped={_safe_int(cnt.get('skipped_total'))})"
        )
        parts.append(ex_str)
        parts.append(f"clear_data={bool(ex.get('clear_data', True))}")
    pc = details.get("process")
    if isinstance(pc, dict):
        cg_label = f"child_gating={bool(pc.get('child_gating_enabled', False))}"
        if pc.get("child_gating_fallback_reason"):
            cg_label += f" (fallback: {pc['child_gating_fallback_reason']})"
        parts.append(cg_label)
        parts.append(f"pids={_safe_int(pc.get('instrumented_count'))}/{_safe_int(pc.get('observed_count'))}")
        if _safe_int(pc.get("uninstrumented_count")):
            parts.append(f"uninstrumented={_safe_int(pc.get('uninstrumented_count'))}")
    trunc = details.get("event_truncation")
    if isinstance(trunc, dict) and _safe_int(trunc.get("dropped_events")):
        parts.append(
            f"events_dropped={_safe_int(trunc.get('dropped_events'))} "
            f"(retained={_safe_int(trunc.get('retained_events'))})"
        )
    sk = details.get("skipped_events")
    if isinstance(sk, dict) and _safe_int(sk.get("total")):
        parts.append(f"events_skipped={_safe_int(sk.get('total'))}")
    lf = details.get("log_filter")
    if isinstance(lf, dict) and _safe_int(lf.get("engaged")):
        parts.append(f"tag_filter_engaged={_safe_int(lf.get('engaged'))}")
    rt = details.get("runtime")
    if isinstance(rt, dict):
        parts.append(
            f"runtime=attached:{rt.get('attached')} agent:{rt.get('agent_loaded')} "
            f"hooks_installed:{rt.get('hooks_installed')} hooks_fired:{rt.get('hooks_fired')}"
        )
        rp = rt.get("proxy")
        if isinstance(rp, dict):
            proxy_str = (
                f"proxy={rp.get('engine') or 'requested'} applied:{rp.get('applied')} "
                f"exported:{rp.get('exported')}"
            )
            if rp.get("error"):
                proxy_str += f" ({rp['error']})"
            parts.append(proxy_str)
    return C.redact("; ".join(parts))


def render_dynamic_coverage_section(details: dict[str, Any] | None) -> str:
    """Render a structured Markdown breakdown of dynamic exercise and process coverage."""
    if not isinstance(details, dict) or not details:
        return ""
    lines = ["\n#### Dynamic Runtime & Exercise Coverage\n", "| Metric | Value |", "|---|---|"]
    ex = details.get("exercise")
    if isinstance(ex, dict):
        cnt_val = ex.get("counts")
        cnt = cnt_val if isinstance(cnt_val, dict) else {}
        disc_val = ex.get("targets_discovered")
        disc = disc_val if isinstance(disc_val, dict) else {}
        lines.append(f"| Exerciser mode | `{_clean_reason(ex.get('mode', 'none'))}` |")
        lines.append(f"| Clear app data (`pm clear`) | `{bool(ex.get('clear_data', True))}` |")
        lines.append(
            f"| Exported activities exercised | {_safe_int(cnt.get('activities_exercised'))}/{_safe_int(disc.get('activities'))} "
            f"(skipped: {_safe_int(cnt.get('activities_skipped'))}) |"
        )
        lines.append(
            f"| Deep-link URIs exercised | {_safe_int(cnt.get('deeplinks_exercised'))}/{_safe_int(disc.get('deeplinks'))} "
            f"(skipped: {_safe_int(cnt.get('deeplinks_skipped'))}) |"
        )
        lines.append(
            f"| Exported broadcasts exercised | {_safe_int(cnt.get('broadcasts_exercised'))}/{_safe_int(disc.get('broadcasts'))} "
            f"(skipped: {_safe_int(cnt.get('broadcasts_skipped'))}) |"
        )
        lines.append(
            f"| UI traversal | steps={_safe_int(cnt.get('ui_steps'))}, taps={_safe_int(cnt.get('ui_taps'))}, "
            f"monkey={_safe_int(cnt.get('monkey_events'))}, recoveries={_safe_int(cnt.get('off_package_recoveries'))} |"
        )
    pc = details.get("process")
    if isinstance(pc, dict):
        cg_val = f"`{bool(pc.get('child_gating_enabled', False))}`"
        if pc.get("child_gating_fallback_reason"):
            cg_val += f" (fallback: {_clean_reason(pc['child_gating_fallback_reason'])})"
        lines.append(f"| Frida child gating | {cg_val} |")
        lines.append(
            f"| Target processes instrumented | {_safe_int(pc.get('instrumented_count'))}/{_safe_int(pc.get('observed_count'))} "
            f"(uninstrumented: {_safe_int(pc.get('uninstrumented_count'))}) |"
        )
    trunc = details.get("event_truncation")
    if isinstance(trunc, dict) and _safe_int(trunc.get("dropped_events")):
        by_hook_val = trunc.get("dropped_by_hook")
        by_hook = by_hook_val if isinstance(by_hook_val, dict) else {}
        worst = ", ".join(
            f"{_clean_reason(k)}={_safe_int(v)}"
            for k, v in sorted(by_hook.items(), key=lambda kv: -_safe_int(kv[1]))[:5]
        )
        lines.append(
            f"| Hook events dropped by the collection cap | {_safe_int(trunc.get('dropped_events'))} "
            f"(retained: {_safe_int(trunc.get('retained_events'))})"
            + (f" — loudest: {worst}" if worst else "")
            + " |"
        )
    sk = details.get("skipped_events")
    if isinstance(sk, dict) and _safe_int(sk.get("total")):
        sk_by_hook_val = sk.get("by_hook")
        sk_by_hook = sk_by_hook_val if isinstance(sk_by_hook_val, dict) else {}
        loudest = ", ".join(
            f"{_clean_reason(k)}={_safe_int(v)}"
            for k, v in sorted(sk_by_hook.items(), key=lambda kv: -_safe_int(kv[1]))[:5]
        )
        lines.append(
            f"| Hook events skipped by the classifier | {_safe_int(sk.get('total'))}"
            + (f" — loudest: {loudest}" if loudest else "")
            + " |"
        )
    lf = details.get("log_filter")
    if isinstance(lf, dict) and _safe_int(lf.get("engaged")):
        lf_by_hook_val = lf.get("by_hook")
        lf_by_hook = lf_by_hook_val if isinstance(lf_by_hook_val, dict) else {}
        loudest = ", ".join(
            f"{_clean_reason(k)}={_safe_int(v)}"
            for k, v in sorted(lf_by_hook.items(), key=lambda kv: -_safe_int(kv[1]))[:5]
        )
        lines.append(
            f"| Log-tag filter engagements (drops and sensitive lines reported) | {_safe_int(lf.get('engaged'))}"
            + (f" — loudest: {loudest}" if loudest else "")
            + " |"
        )
    rt = details.get("runtime")
    if isinstance(rt, dict):
        def _state_label(val: Any) -> str:
            if val is True:
                return "yes"
            if val is False:
                return "**no**"
            return "unknown"

        lines.append(f"| Session attached | {_state_label(rt.get('attached'))} |")
        lines.append(f"| Agent loaded | {_state_label(rt.get('agent_loaded'))} |")
        lines.append(f"| Hooks installed | {_state_label(rt.get('hooks_installed'))} |")
        lines.append(f"| Hooks fired | {_state_label(rt.get('hooks_fired'))} |")
        if _safe_int(rt.get("hook_unavailable")):
            lines.append(
                f"| Hook installers unavailable | {_safe_int(rt.get('hook_unavailable'))} |"
            )
        rp = rt.get("proxy")
        if isinstance(rp, dict):
            proxy_val = (
                f"requested ({_clean_reason(rp.get('engine') or 'unspecified engine')}), "
                f"applied: {_state_label(rp.get('applied'))}, "
                f"exported: {_state_label(rp.get('exported'))}"
            )
            if rp.get("error"):
                proxy_val += f" — {_clean_reason(rp['error'])}"
            lines.append(f"| Passive proxy | {proxy_val} |")

    if isinstance(ex, dict):
        cnt_val = ex.get("counts")
        cnt = cnt_val if isinstance(cnt_val, dict) else {}
        ex_sample = [i for i in _safe_list(ex.get("exercised_sample")) if isinstance(i, dict)]
        sk_sample = [i for i in _safe_list(ex.get("skipped_sample")) if isinstance(i, dict)]
        if ex_sample:
            preview = ", ".join(
                f"`{_clean_reason(i.get('kind'), escape_pipes=False)}:{_clean_reason(i.get('target'), escape_pipes=False)}`"
                for i in ex_sample[:10]
            )
            extra_n = max(0, _safe_int(cnt.get("exercised_total"), len(ex_sample)) - min(10, len(ex_sample)))
            suffix = f" (+{extra_n} more)" if extra_n else ""
            lines.append(f"\n- **Exercised targets:** {preview}{suffix}")
        if sk_sample:
            sk_preview = ", ".join(
                f"`{_clean_reason(i.get('kind'), escape_pipes=False)}:{_clean_reason(i.get('target'), escape_pipes=False)}` ({_clean_reason(i.get('reason'), escape_pipes=False)})"
                for i in sk_sample[:10]
            )
            extra_sk = max(0, _safe_int(cnt.get("skipped_total"), len(sk_sample)) - min(10, len(sk_sample)))
            suffix_sk = f" (+{extra_sk} more)" if extra_sk else ""
            lines.append(f"- **Skipped targets:** {sk_preview}{suffix_sk}")
    return "\n".join(lines) + "\n"


def _clean_reason(reason: object, *, escape_pipes: bool = True) -> str:
    """Redact and normalize stage reason prose for safe Markdown rendering."""
    text = C.redact(str(reason or "")).replace("\r", " ").replace("\n", " ").strip()
    if escape_pipes:
        text = text.replace("|", "\\|")
    return text
