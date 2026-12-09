"""Optional FlowDroid interprocedural taint plugin (LGPL-2.1, subprocess only).

FlowDroid is invoked strictly as an external subprocess (its CLI binary or jar);
no LGPL code is imported or bundled into the SecAudit process.  The plugin reads
the curated source/sink specification (``audit/data/flowspec.json``), maps
FlowDroid's JSON/XML taint results to canonical findings with rule ids of the
form ``FLOW-<SOURCE>-<SINK>``, and emits them at ``potential`` confidence only:
taint output corroborates static findings through the correlation engine but
never promotes confidence by itself.

This is an experimental (P3-style) capability: it is disabled by default and
additionally requires the ``SECAUDIT_EXPERIMENTAL=1`` environment switch, so
nothing here is ever default-on.  Taint paths are preserved as ``code_flows``
so the SARIF renderer can emit them as ``codeFlows``.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from . import common as C
from . import masvs_taxonomy as MT
from . import schema as SC

ARTEFACT_NAME = "findings.flowdroid.json"
DEFAULT_FLOWSPEC = "audit/data/flowspec.json"
DEFAULT_TIMEOUT_SEC = 300
DEFAULT_MAX_OUTPUT_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 200
EXPERIMENTAL_ENV = "SECAUDIT_EXPERIMENTAL"

PLUGIN_LICENSE_NOTE = (
    "FlowDroid (LGPL-2.1) is an optional external dependency invoked strictly via "
    "subprocess (CLI binary or jar via java); no LGPL-2.1 code is imported or "
    "bundled into SecAudit."
)

_ALLOWED_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_FLOW_RULE_RE = re.compile(r"^FLOW-[A-Z0-9]+(?:-[A-Z0-9]+)+$")


class FlowspecError(ValueError):
    """The flowspec document is malformed or references unknown taxonomy ids."""


class FlowdroidStageError(C.StageUnavailable):
    """Structured FlowDroid stage failure carrying plugin-host outcome classification."""

    def __init__(self, message: str, *, outcome: str = "error") -> None:
        super().__init__(message)
        self.outcome = outcome


def _section(cfg: C.Config | dict | None = None) -> dict[str, Any]:
    c = C.as_config(cfg)
    sec = c.get("analyzers", {}).get("flowdroid") if isinstance(c.get("analyzers"), dict) else None
    return sec if isinstance(sec, dict) else {}


def is_enabled(cfg: C.Config | dict | None = None) -> bool:
    """Config gate only (``analyzers.flowdroid.enabled``); the host adds the env gate."""
    val = _section(cfg).get("enabled", False)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def experimental_gate_ok() -> bool:
    """Second gate for experimental plugins: explicit env opt-in, never default-on."""
    return os.environ.get(EXPERIMENTAL_ENV, "").strip() == "1"


def flowspec_path(cfg: C.Config | dict | None = None) -> Path:
    raw = str(_section(cfg).get("flowspec") or DEFAULT_FLOWSPEC).strip() or DEFAULT_FLOWSPEC
    p = Path(raw)
    return p if p.is_absolute() else (C.ROOT / p)


def load_flowspec(cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """Load and validate the curated source/sink flowspec."""
    path = flowspec_path(cfg)
    if not path.is_file():
        raise FlowspecError(f"flowspec not found: {path}")
    doc = C.read_json(path)
    errors = validate_flowspec(doc)
    if errors:
        raise FlowspecError(f"invalid flowspec {path}: " + "; ".join(errors))
    return doc


def validate_flowspec(doc: Any) -> list[str]:
    """Structural + taxonomy validation of a flowspec document; returns error strings."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["flowspec must be a JSON object"]
    valid_maswe = MT.valid_maswe_ids()
    sources = doc.get("sources")
    sinks = doc.get("sinks")
    flows = doc.get("flows")
    if not isinstance(sources, list) or not sources:
        errors.append("flowspec.sources must be a non-empty list")
        sources = []
    if not isinstance(sinks, list) or not sinks:
        errors.append("flowspec.sinks must be a non-empty list")
        sinks = []
    if not isinstance(flows, list):
        errors.append("flowspec.flows must be a list")
        flows = []

    src_ids: set[str] = set()
    for i, src in enumerate(sources):
        if not isinstance(src, dict):
            errors.append(f"sources[{i}] must be an object")
            continue
        sid = str(src.get("id") or "").strip()
        if not sid or not re.match(r"^[A-Z0-9-]+$", sid):
            errors.append(f"sources[{i}].id invalid: {sid!r}")
        if sid in src_ids:
            errors.append(f"duplicate source id {sid!r}")
        src_ids.add(sid)
        if not isinstance(src.get("methods"), list) or not src["methods"]:
            errors.append(f"sources[{i}].methods must be a non-empty list")
        maswe = str(src.get("maswe") or "")
        if maswe and maswe not in valid_maswe:
            errors.append(f"sources[{i}].maswe unknown: {maswe}")

    snk_ids: set[str] = set()
    for i, snk in enumerate(sinks):
        if not isinstance(snk, dict):
            errors.append(f"sinks[{i}] must be an object")
            continue
        kid = str(snk.get("id") or "").strip()
        if not kid or not re.match(r"^[A-Z0-9-]+$", kid):
            errors.append(f"sinks[{i}].id invalid: {kid!r}")
        if kid in snk_ids:
            errors.append(f"duplicate sink id {kid!r}")
        snk_ids.add(kid)
        if not isinstance(snk.get("methods"), list) or not snk["methods"]:
            errors.append(f"sinks[{i}].methods must be a non-empty list")
        sev = str(snk.get("severity") or "")
        if sev and sev not in _ALLOWED_SEVERITIES:
            errors.append(f"sinks[{i}].severity invalid: {sev!r}")
        maswe = str(snk.get("maswe") or "")
        if maswe and maswe not in valid_maswe:
            errors.append(f"sinks[{i}].maswe unknown: {maswe}")

    seen_rules: set[str] = set()
    for i, flow in enumerate(flows):
        if not isinstance(flow, dict):
            errors.append(f"flows[{i}] must be an object")
            continue
        rid = str(flow.get("rule_id") or "")
        if not _FLOW_RULE_RE.match(rid):
            errors.append(f"flows[{i}].rule_id invalid: {rid!r}")
        if rid in seen_rules:
            errors.append(f"duplicate flow rule_id {rid!r}")
        seen_rules.add(rid)
        if str(flow.get("source") or "") not in src_ids:
            errors.append(f"flows[{i}].source unknown: {flow.get('source')!r}")
        if str(flow.get("sink") or "") not in snk_ids:
            errors.append(f"flows[{i}].sink unknown: {flow.get('sink')!r}")
        sev = str(flow.get("severity") or "")
        if sev not in _ALLOWED_SEVERITIES:
            errors.append(f"flows[{i}].severity invalid: {sev!r}")
        maswe = str(flow.get("maswe") or "")
        if maswe and maswe not in valid_maswe:
            errors.append(f"flows[{i}].maswe unknown: {maswe}")
        canon = str(flow.get("canonical_rule_id") or "").strip()
        if canon and not _known_rule_id(canon):
            errors.append(f"flows[{i}].canonical_rule_id unknown rule id: {canon}")
        for key in ("title", "remediation", "verify"):
            if not str(flow.get(key) or "").strip():
                errors.append(f"flows[{i}].{key} must be non-empty")

    conf = str(doc.get("confidence") or "potential")
    if conf != "potential":
        errors.append("flowspec.confidence must be 'potential' (taint never promotes confidence)")
    return errors


def _known_rule_id(rule_id: str) -> bool:
    """True when a canonical rule id exists in the vendored taxonomy or rule tables."""
    try:
        if rule_id in MT.rule_taxonomy():
            return True
        from . import rules_code as RC
        from . import rules_manifest as RM

        if rule_id in RC.RULE_META or rule_id in RM.MANIFEST_RULES:
            return True
        return any(str(r.get("id")) == rule_id
                   for r in RC.RULES + RC.NATIVE_RULES + RC.SMALI_RULES)
    except Exception:
        # A taxonomy/table import problem must not fail an otherwise valid flowspec.
        return True


def _clean_text(val: Any, limit: int = 300) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(val or ""))
    return C.redact(text).strip()[:limit]


_SIG_CLASS_RE = re.compile(r"^\s*([a-z0-9_$/.]+)\s*:\s*(.*)$", re.IGNORECASE)


def _sig_parts(sig: str) -> tuple[str, str]:
    """Split a FlowDroid signature ``com.foo.Bar: ret method(args)`` into (class, rest)."""
    sig = sig.lower()
    m = _SIG_CLASS_RE.match(sig)
    if m:
        return m.group(1), m.group(2)
    return "", sig


def _entry_matches_sig(method: str, cls: str, rest: str) -> bool:
    """Precise match of one flowspec method list entry against a parsed signature.

    - URI entries (``content://...``) match verbatim anywhere in the signature.
    - Class entries (last segment starts uppercase, per Java naming) require a
      class-boundary match: the signature's class equals the entry path or
      shares its final path segment, so a package merely *containing* the
      substring (``com.example.okhttp3helper``) does not match.
    - Method entries (last segment starts lowercase) additionally require the
      declaring class to correspond to the entry's class path and the method
      name to appear at an identifier boundary followed by ``(``.
    """
    m = method.lower().strip()
    if not m:
        return False
    if "://" in m:
        return m in (cls + rest)
    parts = [p for p in m.split(".") if p]
    last = parts[-1]
    # Class-vs-method is decided on the original spelling: Java simple class
    # names start uppercase, method names lowercase.
    class_entry = str(method).strip().split(".")[-1][:1].isupper()
    if class_entry or len(parts) < 2:
        # class path entry: exact path, or same final path segment
        return cls == m or last in cls.split(".")
    entry_class = ".".join(parts[:-1])
    simple = parts[-2]
    if cls != entry_class and not cls.endswith("." + simple):
        return False
    return re.search(r"(?<![a-z0-9_$])" + re.escape(last) + r"\(", rest) is not None


def _match_kind(method_sig: str, entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the most specific flowspec entry matching the given signature.

    Matching is exact on class and method name (never a bare substring), so
    unrelated classes whose method merely share a name cannot pull a taint
    finding into the wrong source/sink cluster.
    """
    cls, rest = _sig_parts(method_sig)
    best: dict[str, Any] | None = None
    best_specificity = -1
    for entry in entries:
        for meth in entry.get("methods") or []:
            m = str(meth).strip()
            if not m:
                continue
            parts = [p for p in m.split(".") if p]
            is_method = (
                "://" not in m and len(parts) >= 2
                and not str(meth).strip().split(".")[-1][:1].isupper()
            )
            # Method entries (long, class-qualified) win over broad class
            # entries, so a precise SmsManager sink beats a coarse LOG sink
            # when several entries could match one signature.
            specificity = len(m) if is_method else len(m) // 2
            if _entry_matches_sig(m, cls, rest) and specificity > best_specificity:
                best = entry
                best_specificity = specificity
    return best


def _entry_text(entry: Any) -> str:
    """Extract a readable method string from a FlowDroid source/sink node."""
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict):
        for key in ("definition", "signature", "method", "name", "statement"):
            val = entry.get(key)
            if isinstance(val, str) and val.strip():
                return val
            if isinstance(val, dict):
                sub = _entry_text(val)
                if sub:
                    return sub
    return ""


def _flow_steps(path: Any) -> list[dict[str, Any]]:
    """Normalize a FlowDroid taint path into code_flows steps (file/line/method/class).

    The ``line`` value is only kept when it parses as an integer: SARIF
    ``codeFlows`` locations require numeric region start lines, so a malformed
    line is dropped rather than serialized as a string.
    """
    steps: list[dict[str, Any]] = []
    if not isinstance(path, list):
        return steps
    for item in path:
        if not isinstance(item, dict):
            continue
        step: dict[str, Any] = {}
        for src_key, dst_key in (
            ("file", "file"), ("class", "class"), ("method", "method"),
            ("definition", "method"), ("signature", "method"),
            ("statement", "statement"),
        ):
            val = item.get(src_key)
            if val is not None and str(val).strip():
                step[dst_key] = _clean_text(val, limit=240)
        raw_line = item.get("line")
        if raw_line is not None and str(raw_line).strip():
            try:
                step["line"] = max(1, int(raw_line))
            except (TypeError, ValueError):
                pass  # non-numeric line: drop it (SARIF safety)
        if step:
            steps.append(step)
        if len(steps) >= 50:
            break
    return steps


def _flow_anchor_locations(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build normalized anchor dicts (file/line/cls/method) from FlowDroid steps."""
    anchors: list[dict[str, Any]] = []
    seen: set[tuple[str, Any, str, str]] = set()
    for step in steps:
        if not isinstance(step, dict):
            continue
        f_val = str(step.get("file") or "").strip()
        c_val = str(step.get("class") or "").strip()
        m_val = str(step.get("method") or "").strip()
        raw_line = step.get("line")
        line_val: int | None = None
        if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line > 0:
            line_val = raw_line
        elif isinstance(raw_line, str) and raw_line.strip().isdigit():
            parsed = int(raw_line.strip())
            if parsed > 0:
                line_val = parsed
        if not any((f_val, c_val, m_val)):
            continue
        key = (f_val, line_val, c_val, m_val)
        if key in seen:
            continue
        seen.add(key)
        entry: dict[str, Any] = {}
        if f_val:
            entry["file"] = f_val
        if line_val is not None:
            entry["line"] = line_val
        if c_val:
            entry["cls"] = c_val
        if m_val:
            entry["method"] = m_val
        if entry:
            anchors.append(entry)
        if len(anchors) >= 10:
            break
    return anchors


def _load_xml_results(payload: str) -> list[dict[str, Any]]:
    """Parse FlowDroid XML output, refusing DTD/entity payloads (untrusted tool output).

    stdlib ElementTree performs no entity-expansion cap, so a payload carrying
    DTD/entity declarations is rejected before parsing rather than expanded.
    """
    lowered = payload.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ValueError("XML payload contains DTD/entity declarations; refusing to parse")
    root = ET.fromstring(payload)
    results: list[dict[str, Any]] = []
    for res in root.iter("result"):
        item: dict[str, Any] = {}
        for child in res:
            tag = child.tag.lower()
            if tag in ("sink", "source"):
                item[tag] = child.get("definition") or (child.text or "")
            elif tag in ("path", "taintpath", "trace"):
                steps: list[dict[str, Any]] = []
                for step in child.iter("step"):
                    entry = {k: v for k, v in (step.attrib or {}).items()}
                    text = (step.text or "").strip()
                    if not entry and text:
                        entry = {"statement": text}
                    if entry:
                        steps.append(entry)
                if steps:
                    item["path"] = steps
        if item:
            results.append(item)
    return results


def parse_flowdroid_output(
    payload: Any,
    flowspec: dict[str, Any],
    *,
    max_findings: int = DEFAULT_MAX_FINDINGS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Map raw FlowDroid output (JSON dict/list or XML string) to raw findings + meta.

    Every emitted finding carries ``confidence: "potential"`` and a
    ``code_flows`` path so the SARIF renderer can emit ``codeFlows``.  A
    non-empty payload that parses to *zero* results raises ``ValueError`` so
    unrecognised output shape surfaces as an honest error instead of a silent
    ``ran_no_findings``.
    """
    sources = flowspec.get("sources") or []
    sinks = flowspec.get("sinks") or []
    flows = flowspec.get("flows") or []
    flow_by_pair = {(str(f.get("source")), str(f.get("sink"))): f for f in flows if isinstance(f, dict)}
    cap = max(1, int(max_findings or DEFAULT_MAX_FINDINGS))

    results: list[dict[str, Any]] = []
    if isinstance(payload, str) and payload.lstrip().startswith("<"):
        results = _load_xml_results(payload)
    elif isinstance(payload, dict):
        raw_results = payload.get("results")
        if not isinstance(raw_results, list):
            raw_results = payload.get("data") if isinstance(payload.get("data"), list) else None
        if raw_results is None:
            if payload:
                raise ValueError("unrecognized flowdroid output shape (no results/data list)")
            raw_results = []
        results = [r for r in raw_results if isinstance(r, dict)]
    elif isinstance(payload, list):
        results = [r for r in payload if isinstance(r, dict)]

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    deduped = 0
    ambiguous = 0
    hit_cap = False
    for res in results:
        src_sig = _entry_text(res.get("source"))
        snk_sig = _entry_text(res.get("sink"))
        src = _match_kind(src_sig, sources)
        snk = _match_kind(snk_sig, sinks)
        if src is None or snk is None:
            ambiguous += 1
            continue
        src_id, snk_id = str(src.get("id")), str(snk.get("id"))
        flow = flow_by_pair.get((src_id, snk_id))
        if flow is not None:
            rule_id = str(flow["rule_id"])
            severity = str(flow.get("severity") or snk.get("severity") or "medium")
            title = str(flow.get("title") or f"{src_id} tainted into {snk_id}")
            maswe = str(flow.get("maswe") or snk.get("maswe") or "")
            cwes = list(flow.get("cwe") or snk.get("cwe") or [])
            canonical = str(flow.get("canonical_rule_id") or "")
            remediation = str(flow.get("remediation") or "")
            verify = str(flow.get("verify") or "")
        else:
            rule_id = f"FLOW-{src_id}-{snk_id}"
            severity = str(snk.get("severity") or "medium")
            title = f"{src_id} data tainted into {snk_id} sink"
            maswe = str(snk.get("maswe") or src.get("maswe") or "")
            cwes = list(snk.get("cwe") or src.get("cwe") or [])
            canonical = str(snk.get("canonical_rule_id") or src.get("canonical_rule_id") or "")
            remediation = "Review the tainted path; do not forward sensitive data to this sink."
            verify = "Confirm the taint path in the flowdroid artefact."

        steps = _flow_steps(res.get("path") or res.get("taintPath") or res.get("trace"))
        sink_loc = ""
        for step in reversed(steps):
            if step.get("file"):
                sink_loc = str(step["file"])
                if step.get("line"):
                    sink_loc = f"{sink_loc}:{step['line']}"
                break
        if not sink_loc:
            sink_loc = _clean_text(snk_sig, limit=160) or f"sink:{snk_id}"

        key = (rule_id, sink_loc, _clean_text(src_sig, limit=160))
        if key in seen:
            deduped += 1
            continue
        seen.add(key)

        anchor_locs = _flow_anchor_locations(steps)
        src_step = next(
            (s for s in steps if isinstance(s, dict) and (s.get("file") or s.get("class") or s.get("method"))),
            {},
        )
        snk_step = next(
            (s for s in reversed(steps) if isinstance(s, dict) and (s.get("file") or s.get("class") or s.get("method"))),
            {},
        )
        source_loc = ""
        if src_step.get("file"):
            source_loc = str(src_step["file"])
            if src_step.get("line"):
                source_loc = f"{source_loc}:{src_step['line']}"

        masvs = ""
        if maswe:
            masvs = _maswe_to_masvs(maswe)
        extra_meta: dict[str, Any] = {
            "source_kind": src_id,
            "sink_kind": snk_id,
            "taint_steps": len(steps),
        }
        if source_loc:
            extra_meta["source_location"] = source_loc
        item_dict: dict[str, Any] = {
            "rule_id": rule_id,
            "canonical_rule_id": canonical or None,
            "title": _clean_text(title, limit=200),
            "severity": severity,
            "masvs": masvs,
            "cwe": cwes[0] if cwes else "",
            "cwes": [str(c) for c in cwes],
            "confidence": "potential",
            "location": sink_loc,
            "evidence": _clean_text(
                f"FlowDroid taint path: {src_id} ({src_sig}) -> {snk_id} ({snk_sig}) "
                f"via {len(steps)} step(s)", limit=300,
            ),
            "snippet": _clean_text(f"source: {src_sig} | sink: {snk_sig}", limit=240),
            "impact": _clean_text(
                f"Interprocedural flow from {src_id} to {snk_id} confirmed by taint analysis.",
                limit=240,
            ),
            "remediation": _clean_text(remediation, limit=400),
            "verify": _clean_text(verify, limit=400),
            "source": "flowdroid",
            "code_flows": steps,
            "extra": extra_meta,
        }
        if anchor_locs:
            item_dict["locations"] = anchor_locs
        if src_step.get("class"):
            item_dict["caller_cls"] = str(src_step["class"])
        if src_step.get("method"):
            item_dict["caller_method"] = str(src_step["method"])
        if snk_step.get("class"):
            item_dict["cls"] = str(snk_step["class"])
        if snk_step.get("method"):
            item_dict["method"] = str(snk_step["method"])
        if source_loc:
            item_dict["source_location"] = source_loc
        findings.append(item_dict)
        if len(findings) >= cap:
            hit_cap = True
            break

    meta = {
        "results_seen": len(results),
        "flows_matched": len(findings),
        "flowspec_flows": len(flows),
        # Only the cap truncates; unmatched/deduped are reported separately so a
        # run that simply matched nothing is not reported as truncated.
        "truncated": hit_cap,
        "unmatched": ambiguous,
        "deduped": deduped,
    }
    return findings, meta


def enforce_confidence_ceiling(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Taint analysis never promotes confidence: cap every finding at ``potential``."""
    for f in findings:
        if str(f.get("confidence") or "") not in ("", "potential"):
            f["confidence"] = "potential"
    return findings


def _maswe_to_masvs(maswe: str) -> str:
    """Best-effort MASVS control for a MASWE id from the vendored catalogue."""
    try:
        doc = MT.load_catalog("maswe_v1.json")
        for w in doc.get("weaknesses") or []:
            if isinstance(w, dict) and w.get("id") == maswe:
                controls = w.get("masvs") or []
                if controls:
                    return str(controls[0])
    except Exception:
        pass
    return ""


def flowdroid_command(cfg: C.Config | dict | None = None) -> list[str] | None:
    """Resolve the FlowDroid launcher: configured binary, jar via java, or PATH lookup.

    Relative paths resolve against the repository root (never the process CWD)
    and must be executable files, so a non-runnable path is reported as an
    unavailable tool instead of a confusing permission error at launch.
    """
    sec = _section(cfg)
    binary = str(sec.get("binary") or "").strip()
    if binary:
        found = shutil.which(binary)
        if not found:
            cand = Path(binary) if Path(binary).is_absolute() else (C.ROOT / binary)
            if cand.is_file() and os.access(cand, os.X_OK):
                found = str(cand)
        if found and os.access(found, os.X_OK):
            return [found]
        return None
    jar = str(sec.get("jar") or "").strip()
    if jar:
        jar_path = Path(jar) if Path(jar).is_absolute() else (C.ROOT / jar)
        java = shutil.which("java")
        if jar_path.is_file() and java:
            return [java, "-jar", str(jar_path)]
        return None
    found = shutil.which("flowdroid") or shutil.which("soot-infoflow-cmd")
    return [found] if found else None


def _timeout_sec(cfg: C.Config | dict | None = None) -> int:
    val = _section(cfg).get("timeout_sec", DEFAULT_TIMEOUT_SEC)
    try:
        return max(30, int(val))
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT_SEC


def _max_output_bytes(cfg: C.Config | dict | None = None) -> int:
    val = _section(cfg).get("max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)
    try:
        return max(1024, int(val))
    except (TypeError, ValueError):
        return DEFAULT_MAX_OUTPUT_BYTES


def _sanitized_env(c: C.Config) -> dict[str, str]:
    """Minimal environment for the FlowDroid child (shared posture via common.child_env).

    The experimental gate was already enforced in this process (the plugin
    entry checked it before launching the tool), so the tool child needs no
    extra variables.
    """
    return C.child_env(c)


def scan_apk(
    apk: Path | str,
    *,
    cfg: C.Config | dict | None = None,
    workdir: Path | str | None = None,
) -> dict[str, Any]:
    """Run FlowDroid as an external subprocess and persist the canonical artefact.

    ``workdir`` must be the plugin host's ``workdir_for()`` result (the runner
    entry validates containment against the configured work root).  Raises
    ``C.StageUnavailable`` when the plugin is disabled, the experimental env
    gate is not set, or the FlowDroid tool is unavailable (the host maps those
    to the honest ``unavailable``/``not_run`` contract statuses), and
    ``FlowspecError`` for a malformed flowspec.
    """
    c = C.as_config(cfg)
    if not is_enabled(c):
        raise FlowdroidStageError(
            "disabled by config (analyzers.flowdroid.enabled=false)",
            outcome="unavailable",
        )
    if not experimental_gate_ok():
        raise FlowdroidStageError(
            f"experimental gate not set (export {EXPERIMENTAL_ENV}=1 to opt in)",
            outcome="unavailable",
        )

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise FlowdroidStageError(f"target APK not found: {apk}", outcome="unavailable")

    cmd = flowdroid_command(c)
    if cmd is None:
        raise FlowdroidStageError(
            "flowdroid binary/jar not found (set analyzers.flowdroid.binary or .jar, or PATH)",
            outcome="unavailable",
        )

    flowspec = load_flowspec(c)

    base = (Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)).resolve()
    base.mkdir(parents=True, exist_ok=True)
    timeout = _timeout_sec(c)
    max_bytes = _max_output_bytes(c)
    try:
        cap = max(1, int(_section(c).get("max_findings") or DEFAULT_MAX_FINDINGS))
    except (TypeError, ValueError):
        cap = DEFAULT_MAX_FINDINGS

    with tempfile.TemporaryDirectory(prefix="secaudit-flowdroid-") as tmp_dir:
        out_file = Path(tmp_dir) / "flowdroid.json"
        run_cmd = [
            *cmd,
            "--apk", str(apk_path),
            "--output", str(out_file),
            "--outputFormat", "json",
            "--taintAnalysisEnabled", "true",
        ]
        try:
            proc = subprocess.run(
                run_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                errors="replace",
                timeout=timeout,
                env=_sanitized_env(c),
            )
        except subprocess.TimeoutExpired as exc:
            # subprocess.run kills only the direct java child on timeout; any
            # grandchild the JVM itself spawned is not reaped here.  The
            # process-group sweep currently lives in lib/plugins/runner.py,
            # so a timed-out FlowDroid worker may briefly outlive this stage.
            raise FlowdroidStageError(
                f"flowdroid timed out after {timeout}s",
                outcome="timeout",
            ) from exc
        except FileNotFoundError as exc:
            raise FlowdroidStageError(
                f"flowdroid launcher not found: {C.redact(str(exc))}",
                outcome="unavailable",
            ) from exc
        except OSError as exc:
            raise FlowdroidStageError(
                f"cannot run flowdroid: {C.redact(str(exc))}",
                outcome="error",
            ) from exc

        if proc.returncode == 124:
            raise FlowdroidStageError(
                f"flowdroid timed out after {timeout}s",
                outcome="timeout",
            )

        if proc.returncode != 0:
            detail = _clean_text(proc.stderr or proc.stdout or f"exit status {proc.returncode}", limit=200)
            raise FlowdroidStageError(
                f"flowdroid failed (exit {proc.returncode}): {detail}",
                outcome="error",
            )

        if out_file.is_file():
            out_size = out_file.stat().st_size
            if out_size > max_bytes:
                raise FlowdroidStageError(
                    f"flowdroid output exceeded {max_bytes} bytes ({out_size})",
                    outcome="error",
                )
            raw = out_file.read_text(encoding="utf-8", errors="replace")
        else:
            raw = proc.stdout or ""
            if len(raw.encode("utf-8", errors="replace")) > max_bytes:
                raise FlowdroidStageError(
                    "flowdroid output exceeded max_output_bytes",
                    outcome="error",
                )

    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        payload = raw  # XML string path handled by the parser

    try:
        raw_findings, meta = parse_flowdroid_output(payload, flowspec, max_findings=cap)
    except (ValueError, ET.ParseError) as exc:
        raise FlowdroidStageError(
            f"invalid flowdroid output: {C.redact(str(exc))}",
            outcome="error",
        ) from exc
    if isinstance(payload, dict):
        meta["flowdroid_version"] = _clean_text(
            payload.get("version") or payload.get("flowdroidVersion") or "", limit=32
        )

    inv = C.read_json(base / "inventory.json") or {}
    apk_sha = str(inv.get("sha256") or "") if isinstance(inv, dict) else ""

    redacted = C.redact_data(raw_findings)
    findings = SC.adapt_findings(
        redacted,
        engine="flowdroid",
        artefact=ARTEFACT_NAME,
        apk_sha256=apk_sha,
    )
    enforce_confidence_ceiling(findings)

    counts: dict[str, int] = {}
    for item in findings:
        sev = str(item.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    spec_path = flowspec_path(c)
    try:
        flowspec_ref = str(spec_path.relative_to(C.ROOT))
    except ValueError:
        flowspec_ref = str(spec_path)
    doc = {
        "schema_version": SC.SCHEMA_VERSION,
        "engine": "flowdroid",
        "apk": apk_path.name,
        "offline": True,
        "experimental": True,
        "confidence_ceiling": "potential",
        "license_note": PLUGIN_LICENSE_NOTE,
        "flowspec": flowspec_ref,
        "flowdroid_version": meta.get("flowdroid_version", ""),
        "counts": counts,
        "meta": meta,
        "findings": findings,
        "generated_at": C.now_iso(),
    }
    C.write_json(base / ARTEFACT_NAME, C.redact_data(doc))
    return doc
