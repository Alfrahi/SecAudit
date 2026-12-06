#!/usr/bin/env python3
"""Benchmark protocol for gated optional/experimental analyzer plugins.

Runs a plugin through the real plugin host (``lib.plugins.runner``) against the
labelled fixture APKs, measures wall-clock time and peak RSS per APK, and
computes the false-positive rate against the precision labels in
``tests/precision/``.  The result is a deterministic JSON measurement document;
a gate that cannot be measured (e.g. the external tool is not installed) is
recorded as such rather than assumed.

Usage:
    .venv/bin/python scripts/benchmark_protocol.py --plugin flowdroid
    .venv/bin/python scripts/benchmark_protocol.py --plugin capa --out bench.json
"""
from __future__ import annotations

import argparse
import json
import os
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402

DEFAULT_APKS = sorted((ROOT / "apks").glob("*.apk"))
LABELS_DIR = ROOT / "tests" / "precision"

# Gate thresholds for experimental analyzers (recorded, never forced).
GATES = {
    "max_minutes_per_apk": 5.0,
    "max_peak_rss_mb": 4096.0,
    "max_fp_rate": 0.20,
}


# Child payload: arguments are passed via argv (never interpolated into code).
_CHILD_MAIN = (
    "import json, sys;"
    "sys.path.insert(0, {root!r});"
    "from scripts.benchmark_protocol import _measure_child;"
    "print(json.dumps(_measure_child(*sys.argv[1:])))"
)


def _measure_child(plugin_name: str, apk: str, work_root: str, cfg_file: str) -> dict:
    """Run one plugin measurement in a fresh child; report its child-tree RSS peak.

    ``RUSAGE_CHILDREN`` here covers this child's own descendants (the plugin
    entry plus the external analyzer process it spawns), which is exactly the
    tree the gate cares about.
    """
    manifests = PR.discover()
    manifest = manifests.get(plugin_name)
    if manifest is None:
        return {"plugin": plugin_name, "apk": apk, "status": "unavailable",
                "reason": f"plugin manifest not discovered: {plugin_name}"}
    cfg = C.Config(C.read_json(Path(cfg_file)))
    started = time.monotonic()
    res = PR.run_plugin(
        manifest,
        apk=Path(apk),
        cfg=cfg,
        workdir=Path(work_root) / Path(apk).stem,
    )
    duration = round(time.monotonic() - started, 3)
    # ru_maxrss is KiB on Linux: peak RSS of this child's whole process tree.
    peak_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    out = dict(res)
    out["duration_sec"] = duration
    out["peak_rss_kb"] = peak_kb
    return out


def _load_labels() -> dict[str, dict[str, dict]]:
    """Load per-fixture precision labels, keyed by the labelled APK filename."""
    labels: dict[str, dict[str, dict]] = {}
    if not LABELS_DIR.is_dir():
        return labels
    for path in sorted(LABELS_DIR.glob("*.json")):
        if path.name == "BASELINE.md":
            continue
        doc = C.read_json(path)
        if not isinstance(doc, dict):
            continue
        apk_ref = str(doc.get("apk") or "").strip()
        if not apk_ref:
            continue
        by_rule: dict[str, dict] = {}
        rules = doc.get("rules") if isinstance(doc.get("rules"), dict) else doc.get("by_rule")
        if isinstance(rules, dict):
            for rid, entry in rules.items():
                if isinstance(entry, dict):
                    by_rule[str(rid)] = entry
        labels[Path(apk_ref).name] = by_rule
    return labels


def _fp_rate(findings: list[dict], fixture_labels: dict[str, dict]) -> dict:
    """False-discovery rate: fired rules the labels mark as expected-silent.

    With no labelled universe per fixture, the measured rate is over fired
    rules (a false-discovery rate); it is reported per APK so the recorded
    measurement is unambiguous.
    """
    fired = sorted({str(f.get("rule_id") or "") for f in findings if f.get("rule_id")})
    fp = []
    for rid in fired:
        entry = fixture_labels.get(rid) or {}
        expected = str(entry.get("expected") or entry.get("expect") or "").lower()
        if expected in ("silent", "absent", "no"):
            fp.append(rid)
    rate = (len(fp) / len(fired)) if fired else 0.0
    return {"fired": fired, "fp": fp, "fired_count": len(fired),
            "fp_rate": round(rate, 4)}


def run_benchmark(plugin_name: str, apks: list[Path], out_path: Path | None) -> dict:
    """Run the benchmark and return the measurement document."""
    manifests = PR.discover()
    manifest = manifests.get(plugin_name)
    if manifest is None:
        return {
            "tool": plugin_name,
            "measured_at": C.now_iso(),
            "status": "unavailable",
            "reason": f"plugin manifest not discovered: {plugin_name}",
            "gates": GATES,
            "verdict": "rejected (plugin not discoverable)",
        }

    base_cfg = C.load_config()
    enabled_cfg = C.Config(json.loads(json.dumps(dict(base_cfg))))
    key = str(manifest.get("config_key") or "")

    def _set_dotted(root: dict, dotted: str, value: Any) -> None:
        cur: dict = root
        parts = dotted.split(".")
        for part in parts[:-1]:
            nxt = cur.get(part)
            if not isinstance(nxt, dict):
                nxt = {}
                cur[part] = nxt
            cur = nxt
        cur[parts[-1]] = value

    _set_dotted(enabled_cfg, key, True)
    # Analyst-mode manifests require the explicit analyst switch too; the
    # benchmark harness opts in deliberately so the gates are measurable.
    if manifest.get("analyst_mode"):
        _set_dotted(enabled_cfg, f"analyzers.{manifest.get('name')}.analyst_mode", True)

    labels = _load_labels()
    results = []
    with tempfile.TemporaryDirectory(prefix="secaudit-bench-") as tmp:
        work_root = Path(tmp) / "work"
        work_root.mkdir(parents=True, exist_ok=True)
        # Point the child's work root at the temp tree so the runner's
        # workdir containment check accepts the per-APK work dirs below.
        enabled_cfg.setdefault("paths", {})["work"] = str(work_root)
        cfg_file = Path(tmp) / "cfg.json"
        cfg_file.write_text(json.dumps(dict(enabled_cfg)), encoding="utf-8")
        for apk in apks:
            child_code = _CHILD_MAIN.format(root=str(ROOT))
            env = dict(os.environ)
            env["SECAUDIT_EXPERIMENTAL"] = "1"  # benchmark harness opts in explicitly
            proc = subprocess.run(
                [sys.executable, "-c", child_code, plugin_name, str(apk),
                 str(work_root), str(cfg_file)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env=env, cwd=str(ROOT), timeout=900,
            )
            entry: dict = {"apk": apk.name}
            try:
                child = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else {}
                entry.update(child)
            except ValueError:
                entry["status"] = "error"
                entry["reason"] = C.redact((proc.stderr or proc.stdout or "")[-200:])
            # FP measurement when the plugin actually produced findings; labels
            # are keyed by the labelled APK filename (tests/precision/*.json).
            art = work_root / apk.stem / str(manifest.get("artefact") or "")
            if entry.get("status") in ("ok", "ran_no_findings") and art.is_file():
                doc = C.read_json(art) or {}
                findings = doc.get("findings") if isinstance(doc, dict) else []
                if isinstance(findings, list):
                    entry["fp"] = _fp_rate(findings, labels.get(apk.name, {}))
            results.append(entry)

    durations = [r.get("duration_sec") or 0 for r in results]
    rss_mb = [round((r.get("peak_rss_kb") or 0) / 1024.0, 1) for r in results]
    fp_rates = [r["fp"]["fp_rate"] for r in results if isinstance(r.get("fp"), dict)]
    statuses = sorted({str(r.get("status") or "unknown") for r in results})
    gates_met: dict[str, bool | None] = {
        "all_runs_ok": all(s in ("ok", "ran_no_findings") for s in statuses) and bool(results),
        "under_time": bool(durations) and max(durations) <= GATES["max_minutes_per_apk"] * 60,
        "under_rss": bool(rss_mb) and max(rss_mb) <= GATES["max_peak_rss_mb"],
        # None = unmeasured (no findings emitted, so no FP evidence either way).
        "fp_under": (max(fp_rates) < GATES["max_fp_rate"]) if fp_rates else None,
    }
    if not results or gates_met["all_runs_ok"] is not True:
        verdict = "rejected (tool unavailable or failed; measurement recorded, item stays optional and default-off)"
    elif any(v is False for v in gates_met.values()):
        verdict = "rejected (gate thresholds not met; measurement recorded, item stays optional and default-off)"
    elif gates_met["fp_under"] is None:
        verdict = "gates met (FP gate unmeasured: no findings emitted)"
    else:
        verdict = "gates met"

    doc = {
        "tool": plugin_name,
        "measured_at": C.now_iso(),
        "experimental": bool(manifest.get("experimental")),
        "config_key": key,
        "gates": GATES,
        "gate_results": gates_met,
        "apks": results,
        "max_duration_sec": max(durations) if durations else None,
        "max_peak_rss_mb": max(rss_mb) if rss_mb else None,
        "max_fp_rate": max(fp_rates) if fp_rates else None,
        "statuses": statuses,
        "verdict": verdict,
    }
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
    return doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark a gated plugin against labelled fixtures.")
    parser.add_argument("--plugin", required=True, help="plugin name (as discovered by the plugin host)")
    parser.add_argument("--apk", action="append", default=None, help="APK to benchmark (repeatable; default: apks/*.apk)")
    parser.add_argument("--out", default=None, help="write the JSON measurement document to this path")
    args = parser.parse_args(argv)

    apks = [Path(a) for a in (args.apk or [])] or DEFAULT_APKS
    doc = run_benchmark(args.plugin, apks, Path(args.out) if args.out else None)
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
