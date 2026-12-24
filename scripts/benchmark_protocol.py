#!/usr/bin/env python3
"""Benchmark protocol for gated optional/experimental analyzer plugins.

Runs one plugin through the real plugin host (``lib.plugins.runner``) against
the labelled fixture APKs and produces an adoption measurement document.  The
document separates what is reproducible from the committed inputs alone
(``deterministic``: gate thresholds, plugin manifest, command shape, fixture
and label hashes, plugin data-file hashes, environment) from what only this
run observed (``measured``: wall-clock durations, sampled memory, per-run
plugin status, the occurrence evaluation and the verdict).  The document as a
whole is *not* deterministic and must never be presented as such.

Adoption evidence is enforced, not assumed - a gate that cannot be measured
rejects the measurement instead of passing it:

- True positives, false positives and false negatives come only from the
  shared occurrence evaluator (``lib.quality_metrics``) over committed
  occurrence-schema label documents (``tests/precision/plugins/<plugin>/``).
  A benchmark without a labelled true positive satisfying the plugin's
  severity/package requirement cannot pass.
- Every benchmarked APK needs a label document whose pinned input hash matches
  the APK on disk, and every observed rule hit must be covered by that label
  universe: an unknown-label rate above the gate leaves the false-positive
  measurement unmeasured (rejected), never silently zero.
- A plugin that emits nothing on every fixture therefore always rejects: the
  true-positive gate measures zero.  ``ran_no_findings`` stays an honest
  per-run status; it is simply not adoption evidence.
- Time budgets follow each plugin's documented basis - per APK (FlowDroid) or
  per flagged native library (capa/Ghidra), with the library count read from
  the plugin's own artefact metadata.  A healthy run whose artefact does not
  report the library count leaves the time budget unmeasured.
- Peak memory is the summed RSS of the *live* child process tree, sampled
  from ``/proc`` while the run proceeds (concurrent tree peak).  The kernel's
  waited-children maximum (``RUSAGE_CHILDREN``) is recorded alongside as a
  floor: it reports the largest single descendant process, not the concurrent
  sum, so using it alone would understate a multi-process analyzer.  Both
  measures have limits the document records: sampling can miss a spike
  shorter than the interval, a process that exits between the ``/proc``
  listing and its read contributes nothing to that sample, and where
  ``/proc`` is unavailable the recorded number is a single-process floor.

The measurement is advisory evidence for the human adoption decision recorded
in a plugin's hand-written ``BENCHMARK.md``: this script never writes that
record, never edits config, and never enables a plugin.  The exit code is 0
for every completed measurement (including rejections); consumers must read
the ``verdict`` field, not the exit code.

Usage:
    .venv/bin/python scripts/benchmark_protocol.py --plugin flowdroid
    .venv/bin/python scripts/benchmark_protocol.py --plugin capa --out bench.json
"""
from __future__ import annotations

import argparse
import json
import os
import platform as _platform
import resource
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import quality_metrics as QM  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402

DEFAULT_APKS = sorted((ROOT / "apks").glob("*.apk"))
# Per-plugin occurrence label corpus: occurrence-expectations-v1 documents
# whose ``input.path`` pins the fixture APK (relative to the repository root)
# and whose ``input.sha256`` pins its bytes.  No label documents ship for a
# plugin until a real, hash-verified engine run is labelled by an analyst.
LABEL_CORPUS_ROOT = ROOT / "tests" / "precision" / "plugins"
DOCUMENT_SCHEMA = "plugin-benchmark-measurement-v2"

SAMPLER_INTERVAL_SEC = 0.1
_CHILD_TIMEOUT_FLOOR_SEC = 900.0
_CHILD_TIMEOUT_HEADROOM_SEC = 300.0

_PROC_AVAILABLE = os.path.isdir("/proc") and os.path.isfile("/proc/self/statm")
_PAGE_SIZE = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096

# Budget unit names for the two documented bases.
BUDGET_PER_APK = "per_apk"
BUDGET_PER_FLAGGED_LIBRARY = "per_flagged_library"


@dataclass(frozen=True)
class GateSpec:
    """Adoption gates for one plugin.

    ``documented`` marks gates that restate the plugin's own hand-written
    adoption record; the conservative default spec applies to plugins with no
    documented record yet (e.g. rizin today) and is labelled as such in the
    measurement document.
    """

    budget_basis: str = BUDGET_PER_APK
    max_minutes_per_apk: float | None = 5.0
    max_minutes_per_library: float | None = None
    max_peak_rss_mb: float = 4096.0
    max_fp_rate: float = 0.20
    max_unknown_label_rate: float = 0.0
    min_labelled_support: int = QM.DEFAULT_MIN_SUPPORT
    min_true_tp: int = 1
    tp_min_severities: tuple[str, ...] = ()
    tp_packages: tuple[str, ...] = ()
    data_files: tuple[str, ...] = ()
    documented: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "budget_basis": self.budget_basis,
            "max_minutes_per_apk": self.max_minutes_per_apk,
            "max_minutes_per_library": self.max_minutes_per_library,
            "max_peak_rss_mb": self.max_peak_rss_mb,
            "max_fp_rate": self.max_fp_rate,
            "max_unknown_label_rate": self.max_unknown_label_rate,
            "min_labelled_support": self.min_labelled_support,
            "min_true_tp": self.min_true_tp,
            "tp_min_severities": list(self.tp_min_severities),
            "tp_packages": list(self.tp_packages),
            "data_files": list(self.data_files),
            "documented": self.documented,
        }


# Gates restating each plugin's own adoption record
# (audit/plugins/<name>/BENCHMARK.md).  capa/Ghidra record no RSS ceiling of
# their own; the protocol's per-run default applies and is recorded as such.
GATE_REGISTRY: dict[str, GateSpec] = {
    # FlowDroid record: >=1 new true critical/high finding on the vulnerable
    # fixture, <5 min wall-clock per APK, <4 GB peak RSS, <20% FP on the
    # labelled fixtures.
    "flowdroid": GateSpec(
        budget_basis=BUDGET_PER_APK,
        max_minutes_per_apk=5.0,
        max_peak_rss_mb=4096.0,
        max_fp_rate=0.20,
        min_true_tp=1,
        tp_min_severities=("critical", "high"),
        tp_packages=("com.secaudit.fixture",),
        data_files=("audit/data/flowspec.json",),
        documented=True,
    ),
    # capa record: <10 min wall-clock per flagged native library.  The mapping
    # layer emits potential-confidence findings of mixed severity, so the
    # labelled-TP floor carries no severity restriction.
    "capa": GateSpec(
        budget_basis=BUDGET_PER_FLAGGED_LIBRARY,
        max_minutes_per_apk=None,
        max_minutes_per_library=10.0,
        max_peak_rss_mb=4096.0,
        min_true_tp=1,
        documented=True,
    ),
    # Ghidra record: <10 min wall-clock per flagged native library.
    "ghidra": GateSpec(
        budget_basis=BUDGET_PER_FLAGGED_LIBRARY,
        max_minutes_per_apk=None,
        max_minutes_per_library=10.0,
        max_peak_rss_mb=4096.0,
        min_true_tp=1,
        data_files=("audit/plugins/ghidra/scripts/SecAuditExports.py",),
        documented=True,
    ),
}

# Conservative protocol default for a plugin without its own documented
# adoption record: the same per-APK envelope the gated experimental analyzers
# use, plus the labelled-evidence floor every adoption measurement must clear.
DEFAULT_GATES = GateSpec()


def gates_for(plugin_name: str) -> GateSpec:
    """Return the adoption gates for ``plugin_name`` (documented or default)."""
    return GATE_REGISTRY.get(str(plugin_name), DEFAULT_GATES)


# Child payload: arguments are passed via argv (never interpolated into code).
_CHILD_MAIN = (
    "import json, sys;"
    "sys.path.insert(0, {root!r});"
    "from scripts.benchmark_protocol import _measure_child;"
    "print(json.dumps(_measure_child(*sys.argv[1:])))"
)


def _measure_child(plugin_name: str, apk: str, work_root: str, cfg_file: str,
                   plugins_root: str = "") -> dict:
    """Run one plugin measurement in a fresh child interpreter.

    Reports the kernel's waited-children RSS maximum (``ru_maxrss_kb``): the
    largest single descendant process this child waited for.  The concurrent
    sum across the tree is measured by the parent's sampler, which is the
    number the RSS gate uses; this value is the floor recorded next to it.
    """
    plugins_root = Path(plugins_root) if plugins_root else None
    manifests = PR.discover(plugins_root)
    manifest = manifests.get(plugin_name)
    if manifest is None:
        return {"plugin": plugin_name, "apk": Path(apk).name, "status": "unavailable",
                "reason": f"plugin manifest not discovered: {plugin_name}"}
    cfg = C.Config(C.read_json(Path(cfg_file)))
    started = time.monotonic()
    res = PR.run_plugin(
        manifest,
        apk=Path(apk),
        cfg=cfg,
        workdir=Path(work_root) / Path(apk).stem,
        plugins_root=plugins_root,
    )
    duration = round(time.monotonic() - started, 3)
    # ru_maxrss is KiB on Linux: the peak RSS of the largest single waited-for
    # descendant (the plugin entry or the external analyzer it spawned) - not
    # the concurrent sum over the tree.
    peak_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    out = dict(res)
    out["duration_sec"] = duration
    out["ru_maxrss_kb"] = peak_kb
    return out


def _proc_ppid(pid: int) -> int | None:
    """Parent pid from ``/proc/<pid>/stat``, or None when the process is gone."""
    try:
        data = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    rparen = data.rfind(b")")
    if rparen < 0:
        return None
    fields = data[rparen + 1:].split()
    if len(fields) < 2:
        return None
    try:
        return int(fields[1])
    except ValueError:
        return None


def _proc_rss_kb(pid: int) -> int | None:
    """Resident memory (KiB) from ``/proc/<pid>/statm``, or None when gone."""
    try:
        fields = Path(f"/proc/{pid}/statm").read_text().split()
    except OSError:
        return None
    if len(fields) < 2:
        return None
    try:
        pages = int(fields[1])
    except ValueError:
        return None
    return pages * _PAGE_SIZE // 1024


def _tree_rss_kb(root_pid: int) -> int | None:
    """Summed resident memory of the root pid and every live descendant.

    Returns None only when the root process is gone (the tree exited) or
    ``/proc`` cannot be listed; individual descendants that vanish between
    the listing and their read contribute nothing to that sample.
    """
    try:
        parents: dict[int, int] = {}
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            ppid = _proc_ppid(int(entry))
            if ppid is not None:
                parents[int(entry)] = ppid
    except OSError:
        return None
    if root_pid not in parents:
        return None
    children: dict[int, list[int]] = {}
    for pid, ppid in parents.items():
        children.setdefault(ppid, []).append(pid)
    total = 0
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        rss = _proc_rss_kb(pid)
        if rss is not None:
            total += rss
        stack.extend(children.get(pid, ()))
    return total


class _TreeRssSampler:
    """Sample the summed RSS of a child's live process tree until it exits.

    This is the concurrent-tree peak the RSS budget gate cares about; the
    kernel's waited-children maximum covers only the largest single process
    and would understate a multi-process analyzer.  Known limits, recorded in
    the measurement document: a spike shorter than the sampling interval can
    be missed, and a process that exits between the ``/proc`` listing and its
    read contributes nothing to that sample.
    """

    def __init__(self, root_pid: int, interval: float = SAMPLER_INTERVAL_SEC) -> None:
        self._root_pid = int(root_pid)
        self._interval = max(0.01, float(interval))
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None
        self.peak_kb = 0
        self.samples = 0

    def start(self) -> None:
        if not _PROC_AVAILABLE:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> dict[str, Any]:
        """Stop sampling and return the peak so far (None when nothing sampled)."""
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=self._interval * 20 + 5)
        return {
            "tree_peak_rss_kb": self.peak_kb if (self.samples and _PROC_AVAILABLE) else None,
            "rss_samples": self.samples,
        }

    def _loop(self) -> None:
        while not self._stop_evt.is_set():
            total = _tree_rss_kb(self._root_pid)
            if total is None:
                # Root gone (tree exited) or /proc unreadable: stop sampling.
                return
            self.samples += 1
            if total > self.peak_kb:
                self.peak_kb = total
            self._stop_evt.wait(self._interval)


def _parse_child_json(out: str | None) -> dict | None:
    """Parse the measurement child's single JSON result line (None on failure)."""
    text = (out or "").strip()
    if not text:
        return None
    try:
        child = json.loads(text.splitlines()[-1])
    except ValueError:
        return None
    return child if isinstance(child, dict) else None


def _load_label_corpus(plugin_name: str, labels_root: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Load one plugin's occurrence label corpus, failing closed on any problem.

    Returns ``(docs_by_package, problems)``; an empty mapping with problems
    means the FP/TP gates cannot be measured for this plugin.
    """
    base = Path(labels_root) / plugin_name
    if not base.is_dir():
        return {}, [f"no label corpus for plugin '{plugin_name}': {base} does not exist"]
    try:
        docs = QM.load_occurrence_label_docs(base)
    except ValueError as exc:
        return {}, [f"plugin label corpus unusable: {C.redact(str(exc))}"]
    return docs, []


def _label_provenance(
    docs_by_pkg: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, tuple[dict[str, Any], str]], list[str]]:
    """Verify every label doc's pinned input hash and map APK filename -> label doc.

    Returns ``(per-case provenance, apk-name -> (label entry, package),
    problems)``.  A label doc whose pinned input hash no longer matches the
    APK on disk is stale: its case must never contribute a measurement.  An
    input path that escapes the repository is refused outright: the label
    corpus pins fixture APKs inside this tree, and a path elsewhere can never
    be verified against the benchmarked target.
    """
    problems: list[str] = []
    cases: dict[str, Any] = {}
    by_apk: dict[str, tuple[dict[str, Any], str]] = {}
    if not docs_by_pkg:
        return cases, by_apk, problems
    # Refuse escaping input paths before any verification: the label corpus
    # pins fixture APKs inside this tree, and a path elsewhere can never be
    # verified against the benchmarked target.
    in_repo: dict[str, dict[str, Any]] = {}
    for pkg in sorted(docs_by_pkg):
        entry = docs_by_pkg[pkg]
        input_rel = str(entry["doc"]["input"]["path"])
        if not (ROOT / input_rel).resolve().is_relative_to(ROOT):
            problems.append(
                f"label package '{pkg}' input path escapes the repository: {C.redact(input_rel)}"
            )
            continue
        in_repo[pkg] = entry
    if not in_repo:
        return cases, by_apk, problems
    try:
        prov, stale = QM.verify_case_inputs(in_repo, ROOT)
    except ValueError as exc:
        return {}, {}, problems + [f"label input verification failed: {C.redact(str(exc))}"]
    cases = prov
    problems.extend(f"label input stale: {C.redact(msg)}" for msg in stale)
    for pkg in sorted(in_repo):
        entry = in_repo[pkg]
        input_rel = str(entry["doc"]["input"]["path"])
        apk_name = Path(input_rel).name
        if apk_name in by_apk:
            problems.append(
                f"label packages '{by_apk[apk_name][1]}' and '{pkg}' both pin APK "
                f"'{apk_name}'; attribution would be ambiguous"
            )
            continue
        by_apk[apk_name] = (entry, pkg)
    return cases, by_apk, problems


def _evaluate_run(entry_doc: dict[str, Any], findings: list[dict]) -> tuple[dict | None, int, str]:
    """Evaluate one run's findings through the shared occurrence evaluator.

    Returns ``(case result, observed observation count, error)``; a non-empty
    error means the case contributes no measurement (fail closed).
    """
    try:
        observed = len(QM.expand_observations(findings))
        case = QM.evaluate_case(entry_doc["doc"], findings)
    except ValueError as exc:
        return None, 0, f"occurrence evaluation failed: {C.redact(str(exc))}"
    return case, observed, ""


def _artefact_facts(art_path: Path) -> dict[str, Any]:
    """Engine version/library facts from the plugin's own artefact (best effort).

    ``libraries_analyzed`` is the run's budget unit for per-flagged-library
    plugins; a healthy run whose artefact does not report it leaves that
    budget unmeasured rather than assuming one.
    """
    facts: dict[str, Any] = {"versions": {}, "libraries": {}, "libraries_analyzed": None}
    if not art_path.is_file():
        return facts
    doc = C.read_json(art_path)
    if not isinstance(doc, dict):
        return facts
    versions: dict[str, str] = {}
    engine = str(doc.get("engine") or "").strip()
    version_keys = {"engine", "flowdroid_version", "rizin_version"}
    if engine:
        version_keys.add(f"{engine}_version")
    for key in version_keys:
        val = doc.get(key)
        if isinstance(val, str) and val.strip():
            versions[key] = C.redact(val.strip())
    facts["versions"] = versions
    meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
    if not meta and isinstance(doc.get("metadata"), dict):
        meta = doc["metadata"]
    for key in ("libraries_analyzed", "libraries_inspected", "libraries_flagged"):
        val = meta.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            continue
        facts["libraries"][key] = val
    analyzed = meta.get("libraries_analyzed")
    if isinstance(analyzed, bool) or not isinstance(analyzed, int) or analyzed < 0:
        analyzed = meta.get("libraries_inspected")
    if isinstance(analyzed, int) and not isinstance(analyzed, bool) and analyzed >= 0:
        facts["libraries_analyzed"] = analyzed
    return facts


def _run_measurement_child(plugin_name: str, apk: Path, work_root: Path, cfg_file: Path,
                           plugins_root: Path | None, child_timeout: float) -> dict:
    """Spawn one measurement child, sample its live process tree, return the run entry.

    The child runs the real plugin host in a fresh interpreter (so kernel RSS
    accounting covers exactly that tree) and prints one JSON result line.
    """
    child_code = _CHILD_MAIN.format(root=str(ROOT))
    env = dict(os.environ)
    # The harness opts in to the experimental env gate explicitly so the gates
    # are measurable; the opt-in is recorded in the measurement document.
    env[PR.EXPERIMENTAL_ENV] = "1"
    args = [
        sys.executable, "-c", child_code, plugin_name, str(apk), str(work_root),
        str(cfg_file), str(plugins_root) if plugins_root is not None else "",
    ]
    proc = subprocess.Popen(
        args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env=env, cwd=str(ROOT),
    )
    sampler = _TreeRssSampler(proc.pid)
    sampler.start()
    timed_out = False
    out = err = ""
    try:
        out, err = proc.communicate(timeout=child_timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        try:
            out, err = proc.communicate(timeout=30)
        except (subprocess.TimeoutExpired, ValueError):
            out = err = ""
    finally:
        sampled = sampler.stop()

    entry: dict[str, Any] = {"apk": apk.name}
    if timed_out:
        entry["status"] = "timeout"
        entry["reason"] = f"benchmark measurement child exceeded {int(child_timeout)}s"
    else:
        child = _parse_child_json(out)
        if child is None:
            entry["status"] = "error"
            entry["reason"] = C.redact((err or out or "")[-200:]) or "measurement child produced no result"
        else:
            entry.update(child)
    entry["apk"] = apk.name
    entry.update(sampled)
    # The RSS measure the gate consumes: the sampled live-tree sum when /proc
    # sampling produced data, otherwise the child's single-process floor.
    if entry.get("tree_peak_rss_kb") is not None:
        entry["rss_source"] = "proc_tree_sample"
    elif entry.get("ru_maxrss_kb") is not None:
        entry["rss_source"] = "rusage_children_floor"
    else:
        entry["rss_source"] = None
    return entry


def _rel_to_root(path: Path) -> str:
    """Repository-relative posix path when possible, absolute string otherwise."""
    try:
        return Path(path).resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def _apks_block(apks: list[Path]) -> list[dict[str, Any]]:
    """Deterministic provenance for every benchmarked APK (hash + size)."""
    block: list[dict[str, Any]] = []
    for apk in apks:
        entry: dict[str, Any] = {"apk": apk.name}
        if apk.is_file():
            entry.update({
                "sha256": C.sha256_file(apk),
                "bytes": apk.stat().st_size,
                "present": True,
            })
        else:
            entry.update({"sha256": None, "bytes": None, "present": False})
        block.append(entry)
    return block


_MANIFEST_KEYS = ("name", "version", "entry", "artefact", "stage", "command", "config_key",
                  "timeout_sec", "experimental", "analyst_mode", "network", "offline", "license")


def _manifest_block(manifest: dict) -> dict[str, Any]:
    """Deterministic plugin manifest facts the measurement relied on."""
    return {k: manifest.get(k) for k in _MANIFEST_KEYS if manifest.get(k) is not None}


def _command_shape(manifest: dict) -> list[str]:
    """The launch shape the plugin host actually used (never a real secret or path)."""
    return ["<venv-python>", str(manifest.get("entry") or ""), "--apk", "<apk>",
            "--workdir", "<workdir>"]


def _data_file_hashes(spec: GateSpec) -> list[dict[str, Any]]:
    """Hashes of the plugin-local data files (flowspec, post-script) the run used.

    capa's rules are embedded in the engine binary, so its list is empty and
    the engine version is recorded from the artefact when a real run happens.
    """
    block: list[dict[str, Any]] = []
    for rel in spec.data_files:
        path = ROOT / rel
        entry: dict[str, Any] = {"path": rel}
        if path.is_file():
            entry.update({
                "sha256": C.sha256_file(path),
                "bytes": path.stat().st_size,
                "present": True,
            })
        else:
            entry.update({"sha256": None, "bytes": None, "present": False})
        block.append(entry)
    return block


_RSS_NOTES = (
    "tree_peak_rss_kb is the summed RSS of the live child process tree, "
    "sampled from /proc every interval; the concurrent sum is the number the "
    "RSS gate consumes.",
    "ru_maxrss_kb (RUSAGE_CHILDREN) is the largest single waited-for "
    "descendant process - a floor under the tree peak, not the concurrent "
    "sum; using it alone would understate a multi-process analyzer.",
    "Sampling can miss a spike shorter than the interval, and a process that "
    "exits between the /proc listing and its read contributes nothing to "
    "that sample.",
    "Where /proc is unavailable, rss_source records that the number is the "
    "single-process floor rather than a tree peak.",
)


def _environment_block(manifest: dict, cfg: C.Config) -> dict[str, Any]:
    """Sanitized environment facts the measurement ran under."""
    analyzers = cfg.get("analyzers")
    section: Any = {}
    if isinstance(analyzers, dict):
        raw = analyzers.get(str(manifest.get("name")))
        if isinstance(raw, dict):
            section = C.redact_data(dict(raw))
    plugins_cfg = cfg.get("plugins")
    isolation = plugins_cfg.get("network_isolation") if isinstance(plugins_cfg, dict) else None
    return {
        "python_version": ".".join(str(p) for p in sys.version_info[:3]),
        "python_implementation": sys.implementation.name,
        "platform": _platform.platform(),
        # The harness always opts the measurement children into the
        # experimental env gate so the gates are measurable (recorded as a
        # fact of this protocol, never as an operator's ambient setting).
        "experimental_env_applied_to_children": True,
        "harness_enabled": {
            "config_key": str(manifest.get("config_key") or ""),
            "analyst_mode": bool(manifest.get("analyst_mode")),
        },
        "plugins_network_isolation": isolation if isolation is None else str(isolation),
        "plugin_config": section,
        "rss_measurement": {
            "method": "proc_tree_sampling" if _PROC_AVAILABLE else "unavailable",
            "interval_sec": SAMPLER_INTERVAL_SEC,
            "fallback": "rusage_children_max_single_process",
            "notes": list(_RSS_NOTES),
        },
    }


def _deterministic_block(
    manifest: dict,
    spec: GateSpec,
    apks: list[Path],
    cases: dict[str, Any],
    label_problems: list[str],
    labels_root: Path,
    cfg: C.Config,
) -> dict[str, Any]:
    """Input-derived, reproducible half of the measurement document."""
    return {
        "gates": spec.to_dict(),
        "plugin_manifest": _manifest_block(manifest),
        "command_shape": _command_shape(manifest),
        "apks": _apks_block(apks),
        "labels": {
            "corpus_root": _rel_to_root(labels_root),
            "occurrence_schema": QM.OCCURRENCE_SCHEMA_VERSION,
            "cases": cases,
            "problems": list(label_problems),
        },
        "data_files": _data_file_hashes(spec),
        "environment": _environment_block(manifest, cfg),
        "evaluator": {
            "module": "lib.quality_metrics",
            "occurrence_schema": QM.OCCURRENCE_SCHEMA_VERSION,
        },
    }


def _run_healthy(entry: dict) -> bool:
    """True when a run completed honestly: an accepted status and a complete scan.

    ``ran_no_findings`` stays an honest plugin-contract status (and is healthy
    for the run-quality gate); it simply cannot satisfy the labelled-TP gate.
    A run carrying the plugin host's ``partial_reason`` (the artefact declared
    an incomplete scan) is incomplete evidence, never a healthy run.
    """
    return (
        entry.get("status") in (PR.STATUS_OK, PR.STATUS_RAN_NO_FINDINGS)
        and not entry.get("partial_reason")
    )


def _count_qualified_tp(case_results: list[dict], spec: GateSpec) -> tuple[int, int]:
    """Labelled true positives satisfying the gate's severity/package scope.

    Returns ``(qualified, total_tp_in_scope)``.  Only evaluator-assigned TP
    outcomes count: a match that disagreed with its label (severity,
    confidence, polarity, review state) was parked ``unreviewed`` by the
    evaluator and is not adoption evidence.
    """
    want_sevs = {s.lower() for s in spec.tp_min_severities}
    want_pkgs = {str(p) for p in spec.tp_packages}
    qualified = 0
    in_scope = 0
    for case in case_results:
        if want_pkgs and str(case.get("package")) not in want_pkgs:
            continue
        for occ in case.get("occurrences") or []:
            if occ.get("outcome") != QM.OUTCOME_TP:
                continue
            in_scope += 1
            if want_sevs:
                sevs = {
                    str(m.get("severity") or "").lower()
                    for m in occ.get("matched_findings") or []
                }
                if not (sevs & want_sevs):
                    continue
            qualified += 1
    return qualified, in_scope


def _time_gate(spec: GateSpec, healthy_runs: list[dict]) -> dict[str, Any]:
    """Wall-clock budget on the spec's basis (per APK or per flagged library)."""
    if not healthy_runs:
        return {
            "passed": None,
            "basis": spec.budget_basis,
            "observed_max_sec": None,
            "over_budget_runs": [],
            "unmeasured_runs": [],
            "detail": "no healthy runs to measure",
        }
    over: list[str] = []
    unmeasured: list[str] = []
    measured: list[tuple[str, float]] = []
    limits: dict[str, float] = {}
    if spec.budget_basis == BUDGET_PER_FLAGGED_LIBRARY:
        per_lib = (
            spec.max_minutes_per_library * 60.0
            if spec.max_minutes_per_library is not None else None
        )
        for run in healthy_runs:
            units = run.get("libraries_analyzed")
            if per_lib is None or isinstance(units, bool) or not isinstance(units, int) or units < 1:
                unmeasured.append(str(run.get("apk")))
                continue
            limit = per_lib * units
            limits[str(run.get("apk"))] = round(limit, 1)
            duration = float(run.get("duration_sec") or 0.0)
            measured.append((str(run.get("apk")), duration))
            if duration > limit:
                over.append(str(run.get("apk")))
        if unmeasured and not measured:
            time_detail = "healthy run(s) whose artefact did not report an analyzed-library count"
        elif over:
            time_detail = f"per-library budget exceeded by: {', '.join(over)}"
        else:
            time_detail = "every healthy run is within its scaled per-library budget"
        return {
            "passed": (not over) if (measured and not unmeasured) else None,
            "basis": spec.budget_basis,
            "max_minutes_per_library": spec.max_minutes_per_library,
            "observed_max_sec": round(max((d for _, d in measured), default=0.0), 3) if measured else None,
            "per_run_limits_sec": limits,
            "over_budget_runs": over,
            "unmeasured_runs": unmeasured,
            "detail": time_detail,
        }
    limit = (
        spec.max_minutes_per_apk * 60.0
        if spec.max_minutes_per_apk is not None else None
    )
    for run in healthy_runs:
        if limit is None:
            unmeasured.append(str(run.get("apk")))
            continue
        duration = float(run.get("duration_sec") or 0.0)
        measured.append((str(run.get("apk")), duration))
        if duration > limit:
            over.append(str(run.get("apk")))
    return {
        "passed": (not over) if (measured and not unmeasured) else None,
        "basis": spec.budget_basis,
        "max_minutes_per_apk": spec.max_minutes_per_apk,
        "observed_max_sec": round(max((d for _, d in measured), default=0.0), 3) if measured else None,
        "over_budget_runs": over,
        "unmeasured_runs": unmeasured,
        "detail": (
            f"per-APK budget exceeded by: {', '.join(over)}" if over else
            "every healthy run is within the per-APK budget"
        ),
    }


def _rss_gate(spec: GateSpec, healthy_runs: list[dict]) -> dict[str, Any]:
    """Peak-memory budget over the concurrent tree sample (floor fallback)."""
    if not healthy_runs:
        return {
            "passed": None,
            "max_peak_rss_mb": spec.max_peak_rss_mb,
            "observed_max_mb": None,
            "per_run_source": {},
            "over_budget_runs": [],
            "unmeasured_runs": [],
            "detail": "no healthy runs to measure",
        }
    over: list[str] = []
    unmeasured: list[str] = []
    peaks: list[tuple[str, float, str]] = []
    for run in healthy_runs:
        peak_kb = run.get("tree_peak_rss_kb")
        source = "proc_tree_sample"
        if peak_kb is None:
            peak_kb = run.get("ru_maxrss_kb")
            source = "rusage_children_floor"
        if peak_kb is None:
            unmeasured.append(str(run.get("apk")))
            continue
        peak_mb = float(peak_kb) / 1024.0
        peaks.append((str(run.get("apk")), peak_mb, source))
        if peak_mb > spec.max_peak_rss_mb:
            over.append(str(run.get("apk")))
    return {
        "passed": (not over) if (peaks and not unmeasured) else None,
        "max_peak_rss_mb": spec.max_peak_rss_mb,
        "observed_max_mb": round(max((m for _, m, _ in peaks), default=0.0), 1) if peaks else None,
        "per_run_source": {apk: src for apk, _, src in peaks},
        "over_budget_runs": over,
        "unmeasured_runs": unmeasured,
        "detail": (
            f"peak-RSS budget exceeded by: {', '.join(over)}" if over else
            "every healthy run's sampled tree peak is within the budget"
        ),
    }


def run_benchmark(
    plugin_name: str,
    apks: list[Path],
    out_path: Path | None,
    *,
    plugins_root: Path | None = None,
    cfg: C.Config | dict | None = None,
    labels_root: Path | None = None,
) -> dict:
    """Run the benchmark and return the measurement document.

    ``plugins_root``/``cfg``/``labels_root`` exist so tests can point the
    protocol at synthetic fixtures; the CLI uses the repository defaults.
    """
    labels_base = Path(labels_root) if labels_root is not None else LABEL_CORPUS_ROOT
    spec = gates_for(plugin_name)
    measured_at = C.now_iso()
    apks = [Path(a) for a in apks]

    manifests = PR.discover(plugins_root)
    manifest = manifests.get(plugin_name)
    if manifest is None:
        gate_results = {
            "runs_healthy": {"passed": False, "detail": f"plugin manifest not discovered: {plugin_name}"},
            "labelled_true_positives": {"passed": None, "detail": "no runs measured"},
            "label_universe": {"passed": None, "detail": "no runs measured"},
            "labelled_false_positives": {"passed": None, "detail": "no runs measured"},
            "budget_time": {"passed": None, "detail": "no runs measured"},
            "budget_rss": {"passed": None, "detail": "no runs measured"},
        }
        doc = {
            "schema": DOCUMENT_SCHEMA,
            "tool": plugin_name,
            "measured_at": measured_at,
            "verdict": "rejected (plugin not discoverable)",
            "verdict_reasons": [f"plugin manifest not discovered: {plugin_name}"],
            "deterministic": {"gates": spec.to_dict(), "apks": _apks_block(apks)},
            "measured": {"runs": [], "statuses": [], "evaluation": None,
                         "gate_results": gate_results},
        }
        _write_document(doc, out_path)
        return doc

    base_cfg = C.as_config(cfg) if cfg is not None else C.load_config()
    enabled_cfg = C.Config(json.loads(json.dumps(
        {k: v for k, v in dict(base_cfg).items() if k != "_secrets"})))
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

    docs_by_pkg, corpus_problems = _load_label_corpus(plugin_name, labels_base)
    cases, by_apk, prov_problems = _label_provenance(docs_by_pkg)
    corpus_problems = corpus_problems + prov_problems

    child_timeout = max(
        _CHILD_TIMEOUT_FLOOR_SEC,
        PR.plugin_timeout(manifest, enabled_cfg) + _CHILD_TIMEOUT_HEADROOM_SEC,
    )

    results: list[dict] = []
    case_results: list[dict] = []
    binding_problems: list[str] = []
    with tempfile.TemporaryDirectory(prefix="secaudit-bench-") as tmp:
        work_root = Path(tmp) / "work"
        work_root.mkdir(parents=True, exist_ok=True)
        # Point the child's work root at the temp tree so the runner's
        # workdir containment check accepts the per-APK work dirs below.
        enabled_cfg.setdefault("paths", {})["work"] = str(work_root)
        cfg_file = Path(tmp) / "cfg.json"
        cfg_file.write_text(json.dumps(dict(enabled_cfg)), encoding="utf-8")
        for apk in apks:
            entry = _run_measurement_child(
                plugin_name, apk, work_root, cfg_file, plugins_root, child_timeout,
            )
            entry_doc = by_apk.get(apk.name)
            if entry_doc is not None:
                # Bind the label doc to the APK by its resolved path, not just
                # the basename: a same-named file elsewhere must never let
                # labels describe a different binary than the one measured.
                pinned = (ROOT / str(entry_doc[0]["doc"]["input"]["path"])).resolve()
                if pinned == apk.resolve():
                    entry["label_package"] = entry_doc[1]
                else:
                    binding_problems.append(
                        f"{apk.name}: label input path '{entry_doc[0]['doc']['input']['path']}' "
                        "does not resolve to the benchmarked APK"
                    )
                    entry_doc = None
            art = work_root / apk.stem / str(manifest.get("artefact") or "")
            facts = _artefact_facts(art)
            entry["engine_versions"] = facts["versions"]
            entry["libraries_reported"] = facts["libraries"]
            if facts["libraries_analyzed"] is not None:
                entry["libraries_analyzed"] = facts["libraries_analyzed"]
            if _run_healthy(entry):
                if entry_doc is None:
                    entry["evaluation_error"] = "no label document pins this APK"
                else:
                    raw_doc = C.read_json(art)
                    findings = raw_doc.get("findings") if isinstance(raw_doc, dict) else None
                    if not isinstance(findings, list):
                        entry["evaluation_error"] = "plugin artefact carries no readable findings list"
                    else:
                        case, observed, eval_err = _evaluate_run(entry_doc[0], findings)
                        if eval_err:
                            entry["evaluation_error"] = eval_err
                        else:
                            entry["evaluation"] = case
                            entry["observed_observations"] = observed
                            case_results.append(case)
            results.append(entry)

    healthy_runs = [r for r in results if _run_healthy(r)]
    aggregate = (
        QM.aggregate_cases(case_results, min_support=spec.min_labelled_support)
        if case_results else None
    )
    total_observed = sum(
        int(r.get("observed_observations") or 0) for r in results if r.get("evaluation")
    )
    total_unlabelled = int(aggregate["unlabelled_findings"]) if aggregate else 0
    unknown_rate = round(total_unlabelled / total_observed, 4) if total_observed else None

    gate_results: dict[str, dict[str, Any]] = {}

    # 1. Run quality: every benchmarked APK returned an honest, complete run.
    unhealthy = [str(r.get("apk")) for r in results if not _run_healthy(r)]
    gate_results["runs_healthy"] = {
        "passed": bool(results) and not unhealthy,
        "healthy_runs": len(results) - len(unhealthy),
        "total_runs": len(results),
        "detail": (
            f"unhealthy run(s): {', '.join(unhealthy)}" if unhealthy
            else "every run returned ok or ran_no_findings with a complete scan"
        ),
    }

    # 2. Labelled true positives, scoped by the documented severity/package gate.
    qualified_tp, scoped_tp = _count_qualified_tp(case_results, spec)
    tp_scope_packages = {str(p) for p in spec.tp_packages}
    tp_measured = any(
        not tp_scope_packages or str(c.get("package")) in tp_scope_packages
        for c in case_results
    )
    gate_results["labelled_true_positives"] = {
        "passed": (qualified_tp >= spec.min_true_tp) if tp_measured else None,
        "true_tp": qualified_tp,
        "labelled_tp_in_scope": scoped_tp,
        "required": spec.min_true_tp,
        "min_severities": list(spec.tp_min_severities),
        "packages": list(spec.tp_packages),
        "detail": (
            f"evaluated labelled case(s) produced {qualified_tp} qualifying true "
            f"positive(s) ({scoped_tp} labelled TP in scope)" if tp_measured else
            "no labelled case in the gate's package scope was evaluated"
        ),
    }

    # 3. Label universe: a verified label document for every benchmarked APK,
    # and every observed rule hit covered by the labels - an unknown-label
    # rate above the gate prevents FP measurement instead of reading zero.
    uncovered = [
        str(r.get("apk")) for r in results
        if _run_healthy(r) and r.get("label_package") is None
    ]
    eval_problems = [
        f"{r.get('apk')}: {r.get('evaluation_error')}" for r in results if r.get("evaluation_error")
    ]
    universe_problems = corpus_problems + binding_problems + [
        f"{apk}: no label document pins this APK" for apk in uncovered
    ] + eval_problems
    if universe_problems:
        universe_detail = "; ".join(universe_problems[:5])
        if len(universe_problems) > 5:
            universe_detail += f"; +{len(universe_problems) - 5} more"
    elif unknown_rate is not None and unknown_rate > spec.max_unknown_label_rate:
        universe_detail = (
            f"unknown-label rate {unknown_rate} exceeds {spec.max_unknown_label_rate}; "
            "unlabelled hits are not counted as false positives, they block the FP measurement"
        )
    elif unknown_rate is None:
        universe_detail = "no findings observed, so coverage of observed hits is vacuous"
    else:
        universe_detail = "every observed rule hit is covered by the label universe"
    gate_results["label_universe"] = {
        "passed": (
            not universe_problems
            and (unknown_rate is None or unknown_rate <= spec.max_unknown_label_rate)
        ),
        "labelled_apks": len({
            r.get("label_package") for r in healthy_runs if r.get("label_package")
        }),
        "benchmarked_apks": len(results),
        "unknown_label_rate": unknown_rate,
        "max_unknown_label_rate": spec.max_unknown_label_rate,
        "unlabelled_findings": total_unlabelled,
        "observed_observations": total_observed,
        "problems": universe_problems,
        "detail": universe_detail,
    }

    # 4. False positives over the labelled surface: the evaluator's aggregate
    # precision with its support floor; below the floor the rate is not
    # estimated and the gate stays unmeasured (never a spuriously exact 0.0).
    tp_count = int(aggregate["tp"]) if aggregate else 0
    fp_count = int(aggregate["fp"]) if aggregate else 0
    fn_count = int(aggregate["fn"]) if aggregate else 0
    tn_count = int(aggregate["tn"]) if aggregate else 0
    precision = aggregate.get("precision") if aggregate else None
    support = tp_count + fp_count
    fp_rate = round(fp_count / support, 4) if support else None
    if precision is not None:
        fp_detail = (
            f"false-discovery rate {fp_rate} exceeds {spec.max_fp_rate}"
            if fp_rate is not None and fp_rate > spec.max_fp_rate
            else "false-discovery rate over labelled hits is within the gate"
        )
    elif support:
        fp_detail = (
            f"precision not estimated: labelled support {support} is below the floor "
            f"{spec.min_labelled_support}"
        )
    else:
        fp_detail = "no labelled hits observed, so no FP rate exists either way"
    gate_results["labelled_false_positives"] = {
        "passed": (fp_rate <= spec.max_fp_rate) if precision is not None else None,
        "fp_rate": fp_rate,
        "max_fp_rate": spec.max_fp_rate,
        "precision": precision,
        "support": support,
        "min_labelled_support": spec.min_labelled_support,
        "tp": tp_count,
        "fp": fp_count,
        "fn": fn_count,
        "tn": tn_count,
        "detail": fp_detail,
    }

    # 5/6. Resource budgets on the plugin's documented basis.
    gate_results["budget_time"] = _time_gate(spec, healthy_runs)
    gate_results["budget_rss"] = _rss_gate(spec, healthy_runs)

    failures = sorted(n for n, g in gate_results.items() if g.get("passed") is False)
    unmeasured = sorted(n for n, g in gate_results.items() if g.get("passed") is None)
    reasons: list[str] = []
    for name in failures:
        reasons.append(f"gate '{name}' not met: {gate_results[name].get('detail') or 'threshold exceeded'}")
    for name in unmeasured:
        reasons.append(f"gate '{name}' unmeasured: {gate_results[name].get('detail') or 'no evidence'}")

    if not results or gate_results["runs_healthy"].get("passed") is not True:
        verdict = "rejected (tool unavailable or failed; measurement recorded, item stays optional and default-off)"
    elif failures:
        verdict = "rejected (gate thresholds not met; measurement recorded, item stays optional and default-off)"
    elif unmeasured:
        verdict = "rejected (adoption evidence incomplete: unmeasured gate(s))"
    else:
        verdict = ("gates met (complete labelled evidence recorded; the adoption decision "
                   "stays in the plugin's hand-written record)")

    evaluation_block: dict[str, Any] | None = None
    if aggregate is not None:
        evaluation_block = {
            **aggregate,
            "observed_observations": total_observed,
            "unknown_label_rate": unknown_rate,
        }

    doc = {
        "schema": DOCUMENT_SCHEMA,
        "tool": plugin_name,
        "measured_at": measured_at,
        "verdict": verdict,
        "verdict_reasons": reasons,
        "deterministic": _deterministic_block(
            manifest, spec, apks, cases, corpus_problems, labels_base, base_cfg,
        ),
        "measured": {
            "runs": results,
            # Plugin-contract statuses come from the host; a measurement child
            # that died before producing any plugin result surfaces as
            # "error"/"timeout" here - a benchmark failure, not a new status
            # in the host's vocabulary.
            "statuses": sorted({str(r.get("status") or "unknown") for r in results}),
            "evaluation": evaluation_block,
            "gate_results": gate_results,
        },
    }
    _write_document(doc, out_path)
    return doc


def _write_document(doc: dict, out_path: Path | None) -> None:
    """Write the measurement document when an output path was given."""
    if out_path is None:
        return
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    C.configure_tmp_dir()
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
