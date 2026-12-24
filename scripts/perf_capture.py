#!/usr/bin/env python3
"""Fixed-host performance capture and gate over declared app families.

The four-fixture operational snapshot (``scripts/observe_snapshot.py``)
records medians that are deliberately observational.  This script measures
what that snapshot does not, per app family declared in
``tests/performance/manifest.json``:

- five cold and five warm pipeline runs per app (the manifest documents the
  reset procedure; cold runs reset, warm runs reuse the previous state),
- per-stage and total wall-clock distributions (p50 / p95 / max),
- peak child process-tree RSS (sampled from ``/proc`` while the child runs),
- the end-of-run size of the target's work directory (bytes and file count;
  the shared decode cache is bounded and LRU-evicted, not attributed per
  run),
- scanned/opaque byte coverage extracted from the run's ``static.json``,
- timeout / partial / error / smali-fallback rates.

Everything here is measurement plumbing, not a performance claim:

- a family without a measured baseline has no gate — ``--check`` exits 0
  with an explicit "not armed" note instead of inventing numbers;
- the regression threshold is a *proposed* constant recorded next to the
  baseline it compares, never a measured current tolerance;
- a fresh capture whose host or toolchain identity differs from the
  committed baseline is refused (exit 2, re-capture) rather than compared,
  so foreign-host artifacts can never read as a false regression;
- a new stage ``timeout`` always blocks (exit 3), whatever the durations say;
- MobSF's server-side scan cache survives the work-tree reset, so its
  cold/warm medians are separated by construction *and* carry the same
  warm-cache caveat as the four-fixture perf baseline;
- the device-less pipeline never runs ``dynamic``; a capture that asks for
  it records the outcome under a separate, never-gated key.

Usage::

    python scripts/perf_capture.py                         # capture -> --out
    python scripts/perf_capture.py --against BASELINE.json # capture + gate
    python scripts/perf_capture.py --check FRESH BASELINE  # two-document gate

Exit codes mirror ``scripts/compare_runs.py`` and
``scripts/observe_snapshot.py``:

    0  clean, or no measured baseline to gate (nothing is invented)
    2  unusable input: corrupt manifest/document, failed capture, or a
       host/toolchain identity mismatch (re-capture, do not compare)
    3  regression: p95 beyond the proposed fraction, a new stage timeout,
       or an absolute budget violation
"""
from __future__ import annotations

import argparse
import math
import os
import platform
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
venv_py = ROOT / ".venv" / "bin" / "python"
if (
    __name__ == "__main__"
    and venv_py.exists()
    and os.environ.get("SECAUDIT_VENV_REEXEC") != "1"
    and Path(sys.executable).resolve() != venv_py.resolve()
):
    # Same hardened form as observe_snapshot.py: a non-executable venv
    # python or a failed execv must exit with a message, not raise
    # PermissionError/OSError from module scope.  The guard is
    # __main__-scoped because the suite imports this module.
    if not os.access(venv_py, os.X_OK):
        print(f"error: virtualenv python is not executable: {venv_py}", file=sys.stderr)
        sys.exit(1)
    os.environ["SECAUDIT_VENV_REEXEC"] = "1"
    try:
        os.execv(str(venv_py), [str(venv_py)] + sys.argv)
    except OSError as exc:
        print(f"error: failed to execute {venv_py}: {exc}", file=sys.stderr)
        sys.exit(1)

if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib import common as C  # noqa: E402
from lib.common.exec import is_credential_env_key  # noqa: E402
from scripts import observe_snapshot as OBS  # noqa: E402

SCHEMA_MANIFEST = "performance-manifest-v1"
SCHEMA_BASELINE = "performance-baseline-v1"
MANIFEST_PATH = ROOT / "tests" / "performance" / "manifest.json"
DEFAULT_OUT = ROOT / "tests" / "performance" / "baseline.json"

EXIT_OK = 0
EXIT_RECAPTURE = 2
EXIT_REGRESSION = 3

# PROPOSED regression threshold, not a measured current tolerance: after a
# baseline exists, a stage/total p95 above (1 + fraction) x the baseline p95
# is reported as a reviewed regression (exit 3).  The fraction is recorded
# inside every baseline the capture writes, so a gate always flags at the
# threshold the numbers themselves were committed with.
P95_REGRESSION_FRACTION = 0.2

# Wall clock for ONE pipeline invocation (cold or warm).  An invocation that
# outlives it cannot attest what ran, so the capture is unusable input
# (exit 2) rather than a silently partial measurement.
RUN_TIMEOUT_SEC = 2 * 60 * 60

# Process-tree RSS sampling cadence.  Known limits, recorded with every
# measurement: a spike shorter than the interval can be missed, and a process
# that exits between the /proc listing and its read contributes nothing to
# that sample.  When /proc is unavailable the recorded peak is None (never 0,
# which would read as a tiny process).
SAMPLER_INTERVAL_SEC = 0.1
PROC_AVAILABLE = os.path.isdir("/proc")

# Modes of the iteration plan, in execution order.
MODES = ("cold", "warm")

# Stage names the manifest may declare (the pipeline's core stages plus the
# plugin stages config.json can enable).  Anything else is refused so a typo
# cannot silently describe a stage that never runs.
KNOWN_STAGES = frozenset({
    "inventory", "static", "apkid", "sca", "sbom", "mobsf", "report",
    "dynamic", "zap",
    "osv_scanner", "semgrep", "androguard", "rizin", "exodus", "syft",
    "r2frida", "mitmproxy", "objection", "flowdroid", "capa", "ghidra",
})

FAMILY_STATUSES = ("pending", "measured")
DYNAMIC_MODES = ("excluded", "separate")


class PerfUnavailable(Exception):
    """A capture or gate cannot proceed; the documented exit-2 path."""


# ---------------------------------------------------------------------------
# Percentiles and distributions

def percentile(values, q: float) -> float | None:
    """Linear-interpolation percentile of a numeric list; ``None`` when empty.

    p50 equals :func:`statistics.median` for every count (one code path for
    both, so the aggregates cannot disagree), and p95 of five samples lands
    between the fourth and fifth (e.g. 4.8 for ``[1..5]``) instead of jumping
    to the max.  Booleans are not durations even though ``bool`` subclasses
    ``int``.
    """
    if not 0.0 <= q <= 1.0:
        raise ValueError(f"percentile q must be within [0, 1], got {q!r}")
    vals = sorted(
        v for v in (values or [])
        if isinstance(v, (int, float)) and not isinstance(v, bool)
    )
    if not vals:
        return None
    if len(vals) == 1:
        return float(vals[0])
    pos = (len(vals) - 1) * float(q)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(vals[lo])
    frac = pos - lo
    return float(vals[lo] + (vals[hi] - vals[lo]) * frac)


def _dist(values) -> dict:
    """p50/p95/max summary of one metric across runs (empty-safe)."""
    p50 = percentile(values, 0.5)
    p95 = percentile(values, 0.95)
    nums = [v for v in (values or [])
            if isinstance(v, (int, float)) and not isinstance(v, bool)]
    peak = max(nums) if nums else None
    return {
        "p50": None if p50 is None else round(p50, 2),
        "p95": None if p95 is None else round(p95, 2),
        "max": None if peak is None else round(float(peak), 2),
    }


def _median_or_none(values) -> float | None:
    """Median over the numeric entries only; ``None`` when nothing recorded.

    Metrics extracted from per-run artefacts (scanned/opaque bytes) are
    absent when the artefact never recorded them: ``None`` means "not
    measured", never 0 — a silent 0 would read as a tiny-but-real scan.
    """
    return percentile(values, 0.5)


# ---------------------------------------------------------------------------
# Host, toolchain and document identity

def host_identity() -> dict:
    """Fixed-host identity recorded with every capture (best-effort).

    Beyond :func:`scripts.observe_snapshot.host_class` (cores/CPU/RAM) this
    records the kernel, system/machine and Python version, because the gate
    refuses to compare a capture taken on a different one of any of them.
    Unreadable fields degrade to placeholders instead of failing the capture.
    """
    base = OBS.host_class()
    return {
        "cores": base.get("cores"),
        "cpu": base.get("cpu"),
        "ram_gb": base.get("ram_gb"),
        "kernel": platform.release() or "unknown",
        "system": f"{platform.system()} {platform.machine()}".strip() or "unknown",
        "python": platform.python_version() or "unknown",
    }


def tool_versions() -> dict:
    """Resolved toolchain versions recorded with every capture."""
    try:
        versions = C.resolve_tool_versions(
            cfg=C.load_config(), tools=("apktool", "jadx", "dependency-check", "zap")
        )
    except Exception as exc:  # noqa: BLE001 - identity must not crash the capture
        raise PerfUnavailable(f"tool versions unreadable: {C.redact(str(exc))}") from exc
    return dict(sorted(versions.items()))


def manifest_digest(manifest_path: Path) -> str:
    """SHA-256 of the manifest bytes a capture was planned from."""
    return C.sha256_file(Path(manifest_path))


def identity_block(doc: dict) -> dict:
    """The fields whose equality makes two measurement documents comparable."""
    return {
        "manifest_sha256": doc.get("manifest_sha256"),
        "iterations": doc.get("iterations"),
        "host": doc.get("host"),
        "tools": doc.get("tools"),
    }


def identity_mismatches(fresh: dict, baseline: dict) -> list[str]:
    """Human-readable identity differences (empty = comparable)."""
    out: list[str] = []
    a, b = identity_block(fresh), identity_block(baseline)
    for key in sorted(a):
        if a[key] != b[key]:
            out.append(
                f"{key} differs: fresh {a[key]!r} vs baseline {b[key]!r} "
                "- re-capture on the fixed host, do not compare"
            )
    return out


# ---------------------------------------------------------------------------
# Output sanitisation: the committed document carries no host paths and no
# credential-shaped values, whatever a tool-version string or identity field
# happens to contain on the measuring host.

def _sanitize(doc: dict, *, where: str) -> dict:
    """Redact every string, then refuse absolute host paths.

    ``C.redact`` is the canonical masker (the same pass every report text
    takes); the refusal turns a leaked path into unusable input instead of a
    committed artefact.  Keys are checked against the credential-name
    denylist shared with the child-environment filter.
    """

    def walk(value, key: str | None):
        if isinstance(value, dict):
            out: dict = {}
            for k, v in value.items():
                ks = str(k)
                if is_credential_env_key(ks):
                    raise PerfUnavailable(
                        f"{where}: credential-shaped key {ks!r} must never "
                        "enter a committed performance document"
                    )
                out[ks] = walk(v, ks)
            return out
        if isinstance(value, list):
            return [walk(v, key) for v in value]
        if isinstance(value, tuple):
            return [walk(v, key) for v in value]
        if isinstance(value, str):
            red = C.redact(value)
            if red.startswith("/") or red.startswith("\\"):
                raise PerfUnavailable(
                    f"{where}: absolute path in {key!r} must never enter a "
                    "committed performance document"
                )
            if str(ROOT) in red:
                raise PerfUnavailable(
                    f"{where}: repository host path in {key!r} must never "
                    "enter a committed performance document"
                )
            return red
        return value

    return walk(doc, None)


# ---------------------------------------------------------------------------
# Manifest loading and validation

_HEX64_RE = None


def _hex64(value) -> bool:
    global _HEX64_RE
    if _HEX64_RE is None:
        import re
        _HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
    return isinstance(value, str) and bool(_HEX64_RE.match(value))


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_num(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _check_no_host_paths(doc: dict, where: str) -> None:
    """Refuse absolute or traversing paths inside a committed manifest."""
    def walk(value, key):
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, str(k))
        elif isinstance(value, list):
            for v in value:
                walk(v, key)
        elif isinstance(value, str):
            if value.startswith("/") or value.startswith("~") or value.startswith("\\"):
                raise PerfUnavailable(
                    f"{where}: {key} must be repository-relative, got {value!r}"
                )
            parts = [p for p in value.replace("\\", "/").split("/") if p]
            if ".." in parts:
                raise PerfUnavailable(
                    f"{where}: {key} must not traverse upwards, got {value!r}"
                )

    walk(doc, "<manifest>")


def _validate_family(family, index: int) -> dict:
    if not isinstance(family, dict):
        raise PerfUnavailable(f"families[{index}] is not an object")
    name = family.get("name")
    if not isinstance(name, str) or not name.strip() or "/" in name or "\\" in name:
        raise PerfUnavailable(f"families[{index}].name must be a plain slug")
    status = family.get("status")
    if status not in FAMILY_STATUSES:
        raise PerfUnavailable(
            f"families[{name}].status must be one of {FAMILY_STATUSES}, got {status!r}"
        )
    stages = family.get("stages")
    if (
        not isinstance(stages, list)
        or not stages
        or not all(isinstance(s, str) and s.strip() for s in stages)
    ):
        raise PerfUnavailable(f"families[{name}].stages must be a non-empty string list")
    unknown = sorted(set(stages) - KNOWN_STAGES)
    if unknown:
        raise PerfUnavailable(
            f"families[{name}].stages names unknown stages: {', '.join(unknown)}"
        )
    if len(set(stages)) != len(stages):
        raise PerfUnavailable(f"families[{name}].stages contains duplicates")
    role = family.get("role")
    if not isinstance(role, str) or not role.strip():
        raise PerfUnavailable(f"families[{name}].role must describe the family")
    characteristics = family.get("characteristics", [])
    if not isinstance(characteristics, list) or not all(
        isinstance(c, str) and c.strip() for c in characteristics
    ):
        raise PerfUnavailable(
            f"families[{name}].characteristics must be a string list"
        )
    apps = family.get("apps", [])
    if not isinstance(apps, list):
        raise PerfUnavailable(f"families[{name}].apps must be a list")
    if status == "measured" and not apps:
        raise PerfUnavailable(
            f"families[{name}] is measured but declares no apps"
        )
    cleaned_apps: list[dict] = []
    packages: set[str] = set()
    for i, app in enumerate(apps):
        if not isinstance(app, dict):
            raise PerfUnavailable(f"families[{name}].apps[{i}] is not an object")
        apk = app.get("apk")
        sha = app.get("sha256")
        package = app.get("package")
        if not isinstance(apk, str) or not apk.strip():
            raise PerfUnavailable(f"families[{name}].apps[{i}].apk is required")
        if not _hex64(sha):
            raise PerfUnavailable(
                f"families[{name}].apps[{i}].sha256 must be a 64-hex lowercase digest"
            )
        if (
            not isinstance(package, str)
            or not package.strip()
            or "/" in package
            or "\\" in package
        ):
            raise PerfUnavailable(
                f"families[{name}].apps[{i}].package must be a plain package slug"
            )
        build = app.get("build")
        if not isinstance(build, dict) or not build:
            raise PerfUnavailable(
                f"families[{name}].apps[{i}].build metadata is required"
            )
        for b_key, b_val in sorted(build.items()):
            if not _is_num(b_val) and not isinstance(b_val, str):
                raise PerfUnavailable(
                    f"families[{name}].apps[{i}].build.{b_key} must be a "
                    "string or number"
                )
        path = ROOT / apk
        if path.is_file():
            actual = C.sha256_file(path)
            if actual != sha:
                raise PerfUnavailable(
                    f"families[{name}].apps[{i}]: sha256 pin does not describe "
                    f"{apk} (manifest {sha} != file {actual}) - update the pin "
                    "to the real bytes or remove the family"
                )
        elif status == "measured":
            raise PerfUnavailable(
                f"families[{name}].apps[{i}]: pinned APK is missing: {apk}"
            )
        cleaned_apps.append({
            "apk": apk,
            "sha256": sha,
            "package": package,
            "build": dict(sorted(build.items())),
        })
        if package in packages:
            # Two apps sharing one package slug would measure into the same
            # work directory and silently mix each other's artifacts.
            raise PerfUnavailable(
                f"families[{name}]: package {package!r} is declared by more "
                "than one app - one work directory per package"
            )
        packages.add(package)
    return {
        "name": name,
        "role": role,
        "status": status,
        "stages": list(stages),
        "characteristics": [str(c) for c in characteristics],
        "apps": cleaned_apps,
    }


def load_manifest(manifest_path: Path | str) -> dict:
    """Load and fully validate a performance manifest (fail closed).

    Every defect is unusable input (exit 2): the manifest is the measurement
    plan, and measuring a silently wrong plan would launder the numbers.
    """
    manifest_path = Path(manifest_path)
    if not manifest_path.is_file():
        raise PerfUnavailable(f"performance manifest not found: {manifest_path}")
    doc = C.read_json(manifest_path)
    if not isinstance(doc, dict):
        raise PerfUnavailable(f"performance manifest is not an object: {manifest_path}")
    if doc.get("schema") != SCHEMA_MANIFEST:
        raise PerfUnavailable(
            f"performance manifest schema {doc.get('schema')!r} is not "
            f"{SCHEMA_MANIFEST!r}"
        )
    if not isinstance(doc.get("description"), str) or not doc["description"].strip():
        raise PerfUnavailable("manifest.description must describe the plan")
    iterations = doc.get("iterations")
    if not isinstance(iterations, dict):
        raise PerfUnavailable("manifest.iterations must be an object")
    for mode in MODES:
        val = iterations.get(mode)
        if not _is_int(val) or val < 1:
            raise PerfUnavailable(
                f"manifest.iterations.{mode} must be an integer >= 1, got {val!r}"
            )
    reset = doc.get("reset_procedure")
    if (
        not isinstance(reset, list)
        or not reset
        or not all(isinstance(step, str) and step.strip() for step in reset)
    ):
        raise PerfUnavailable(
            "manifest.reset_procedure must be a non-empty list of step strings"
        )
    mobsf = doc.get("mobsf")
    if not isinstance(mobsf, dict) or mobsf.get("cold_warm_separated") is not True:
        raise PerfUnavailable(
            "manifest.mobsf.cold_warm_separated must be true: the MobSF "
            "warm-cache caveat only means something when the modes are separate"
        )
    if not isinstance(mobsf.get("note"), str) or not mobsf["note"].strip():
        raise PerfUnavailable("manifest.mobsf.note must carry the cache caveat")
    dynamic = doc.get("dynamic")
    if not isinstance(dynamic, dict) or dynamic.get("default") not in DYNAMIC_MODES:
        raise PerfUnavailable(
            f"manifest.dynamic.default must be one of {DYNAMIC_MODES}"
        )
    proposals = doc.get("proposals")
    if not isinstance(proposals, dict):
        raise PerfUnavailable("manifest.proposals must be an object")
    fraction = proposals.get("p95_regression_fraction")
    if not _is_num(fraction) or not 0 < fraction <= 1:
        raise PerfUnavailable(
            "manifest.proposals.p95_regression_fraction must be a number in (0, 1]"
        )
    families = doc.get("families")
    if not isinstance(families, list) or not families:
        raise PerfUnavailable("manifest.families must be a non-empty list")
    names = set()
    cleaned: list[dict] = []
    for i, family in enumerate(families):
        entry = _validate_family(family, i)
        if entry["name"] in names:
            raise PerfUnavailable(f"manifest declares family {entry['name']!r} twice")
        names.add(entry["name"])
        cleaned.append(entry)
    _check_no_host_paths(doc, "manifest")
    for key in sorted(doc):
        if is_credential_env_key(key):
            raise PerfUnavailable(
                f"manifest: credential-shaped key {key!r} must never enter a "
                "committed performance manifest"
            )
    out = dict(doc)
    out["families"] = cleaned
    return out


# ---------------------------------------------------------------------------
# Process-tree RSS sampling (same /proc contract as the plugin benchmark:
# the concurrent sum over the live tree, not the largest single process)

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
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
    except (ValueError, OSError):  # pragma: no cover - POSIX guarantees it
        page_size = 4096
    return pages * page_size // 1024


def _tree_rss_kb(root_pid: int) -> int | None:
    """Summed resident memory of the root pid and every live descendant.

    Returns None only when the root process is gone (the tree exited) or
    ``/proc`` cannot be listed; a descendant that vanishes between the
    listing and its read contributes nothing to that one sample.
    """
    try:
        parents: dict[int, int] = {}
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            try:
                data = Path(f"/proc/{pid}/stat").read_bytes()
            except OSError:
                continue
            rparen = data.rfind(b")")
            if rparen < 0:
                continue
            fields = data[rparen + 1:].split()
            if len(fields) < 2:
                continue
            try:
                parents[pid] = int(fields[1])
            except ValueError:
                continue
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

    The concurrent-tree peak is the number the RSS distribution records; the
    kernel's waited-children maximum covers only the largest single process
    and would understate a multi-process analyzer (a JVM spawning workers).
    The sampler never raises: when ``/proc`` is unavailable it stays idle and
    the run records ``peak_rss_kb: null``.
    """

    def __init__(self, root_pid: int, interval: float = SAMPLER_INTERVAL_SEC) -> None:
        self._root_pid = int(root_pid)
        self._interval = max(0.01, float(interval))
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None
        self.peak_kb = 0
        self.samples = 0

    def start(self) -> None:
        if not PROC_AVAILABLE:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> dict:
        """Stop sampling and return the peak (``None`` when nothing sampled)."""
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=self._interval * 20 + 5)
        return {
            "peak_rss_kb": self.peak_kb if (self.samples and PROC_AVAILABLE) else None,
            "rss_samples": self.samples,
        }

    def _loop(self) -> None:
        while not self._stop_evt.is_set():
            total = _tree_rss_kb(self._root_pid)
            if total is None:
                return
            self.samples += 1
            if total > self.peak_kb:
                self.peak_kb = total
            self._stop_evt.wait(self._interval)


# ---------------------------------------------------------------------------
# Per-run disk accounting

def _tree_disk(path: Path) -> dict:
    """End-of-run size of the target's work directory: ``{"bytes", "files"}``.

    Only the target's own directory is attributed per run — the shared decode
    cache (``work/.cache``) holds every target's entries side by side and is
    bounded by ``cache.max_bytes`` with LRU eviction, so it is a shared,
    capped resource rather than a per-run cost; attributing it to one run
    would misattribute whatever else the work tree happens to carry.
    Symlinks are never followed (a symlinked tree would double-count its
    target); unreadable entries contribute nothing instead of failing a
    measurement that is otherwise complete.
    """
    total = 0
    files = 0
    stack = [Path(path)]
    while stack:
        current = stack.pop()
        try:
            it = os.scandir(current)
        except OSError:
            continue
        with it:
            for entry in it:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
                        files += 1
                except OSError:
                    continue
    return {"bytes": total, "files": files}


# Byte-count fields extracted from the run's ``static.json`` coverage block.
# Missing keys record as None ("not measured"), never 0.
SCAN_BYTE_FIELDS: tuple[tuple[str, tuple[tuple[str, ...], str]], ...] = (
    ("crossplatform_scanned_bytes", (("coverage", "crossplatform_scan"), "scanned_bytes")),
    ("crossplatform_opaque_bytes", (("coverage", "crossplatform_scan"), "opaque_bytes")),
    ("crossplatform_total_bytes", (("coverage", "crossplatform_scan"), "total_bytes")),
    ("native_libraries_scanned", (("coverage", "native_scan"), "libraries_scanned")),
)


def _static_doc(work_dir: Path, slug: str) -> dict | None:
    """The run's ``static.json`` (None when absent or unshaped)."""
    doc = C.read_json(Path(work_dir) / slug / "static.json")
    return doc if isinstance(doc, dict) else None


def scan_byte_metrics(static: dict | None, slug: str) -> dict:
    """Scanned/opaque byte coverage for one run (None when not recorded)."""
    out: dict = {}
    for name, (parents, leaf) in SCAN_BYTE_FIELDS:
        node: object = static
        found = isinstance(static, dict)
        for parent in parents:
            node = node.get(parent) if isinstance(node, dict) else None  # type: ignore[union-attr]
            if not isinstance(node, dict):
                found = False
                break
        value = node.get(leaf) if found and isinstance(node, dict) else None
        if value is None:
            out[name] = None
        elif _is_num(value) and value >= 0:
            out[name] = value
        else:
            raise PerfUnavailable(
                f"{slug}: static.json coverage field {name} is not a "
                f"non-negative number: {value!r}"
            )
    return out


def _measure_pipeline_run(
    apk: Path,
    slug: str,
    *,
    work_dir: Path,
    reports_dir: Path,
    reset: bool,
    log=print,
) -> dict:
    """One cold or warm ``all --apk`` invocation, measured.

    Cold runs start from the documented reset (the same one the four-fixture
    perf capture uses, via :func:`scripts.observe_snapshot._reset_fixture_state`);
    warm runs reuse the previous run's state.  The child runs in its own
    session with its output streamed to a temp file (no pipe deadlock, no
    unbounded memory), the process tree is RSS-sampled while it runs, and the
    per-run record carries the stage times from the run manifest plus the
    sampler/disk/scan-bytes accounting.  A nonzero exit or an invocation that
    outlives ``RUN_TIMEOUT_SEC`` is unusable input — a killed run cannot
    attest what it measured.
    """
    apk = Path(apk)
    if reset:
        try:
            OBS._reset_fixture_state(slug, work_dir, apk)
        except OBS.SnapshotUnavailable as exc:
            raise PerfUnavailable(str(exc)) from exc
    argv = [
        str(ROOT / "sec-audit"), "all",
        "--apk", str(apk),
        "--work-dir", str(work_dir),
        "--reports-dir", str(reports_dir),
    ]
    sampler: _TreeRssSampler | None = None
    started = time.monotonic()
    timed_out = False
    with tempfile.TemporaryDirectory(prefix="secaudit-perf-") as td:
        out_path = Path(td) / "output.log"
        out_fh = None
        proc = None
        try:
            try:
                out_fh = open(out_path, "w", encoding="utf-8", errors="replace")
            except OSError as exc:
                raise PerfUnavailable(
                    f"{slug}: could not open run log: {exc}"
                ) from exc
            try:
                proc = subprocess.Popen(
                    argv, cwd=str(ROOT), stdout=out_fh, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    start_new_session=(os.name == "posix"),
                )
            except OSError as exc:
                raise PerfUnavailable(
                    f"{slug}: sec-audit could not be executed: {exc}"
                ) from exc
            sampler = _TreeRssSampler(proc.pid)
            sampler.start()
            try:
                proc.wait(timeout=RUN_TIMEOUT_SEC)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_tree(proc)
            finally:
                rss = sampler.stop()
        finally:
            if out_fh is not None:
                out_fh.close()
        duration = round(time.monotonic() - started, 3)
        if timed_out:
            raise PerfUnavailable(
                f"{slug}: pipeline invocation exceeded {RUN_TIMEOUT_SEC}s - "
                "unusable run (a killed run cannot attest what it measured)"
            )
        if proc is not None and proc.returncode != 0:
            tail = _file_tail(out_path)
            raise PerfUnavailable(
                f"{slug}: `all --apk {apk.name}` exited {proc.returncode}; "
                f"last output:\n{tail}"
            )

    manifest = C.read_json(Path(work_dir) / slug / "run_manifest.json")
    stages = OBS._manifest_stage_times(manifest, slug)
    total = manifest.get("total_duration_sec") if isinstance(manifest, dict) else None
    if total is None:
        raise PerfUnavailable(
            f"{slug}: manifest has no total_duration_sec - unusable manifest"
        )
    static = _static_doc(work_dir, slug)
    if static is None:
        log(f"perf: note {slug}: static.json absent or unshaped - scan bytes "
            "not recorded for this run")
    coverage = static.get("coverage") if isinstance(static, dict) else None
    smali_fallback = (
        isinstance(coverage, dict) and coverage.get("fallback") == "smali"
    )
    record = {
        "duration_sec": duration,
        "total_duration_sec": OBS._float_sec(total, slug, "total_duration_sec"),
        "stages": stages,
        "peak_rss_kb": rss["peak_rss_kb"],
        "rss_samples": rss["rss_samples"],
        "work_disk": _tree_disk(Path(work_dir) / slug),
        "scan_bytes": scan_byte_metrics(static, slug),
        "smali_fallback": smali_fallback,
    }
    log(f"perf: measured {slug}: total {record['total_duration_sec']:.2f}s, "
        f"{len(stages)} stages, rss {record['peak_rss_kb']}, "
        f"disk {record['work_disk']['bytes']}B")
    return record


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill the child and its whole process group (best-effort, as exec.py)."""
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:  # pragma: no cover - non-POSIX
            proc.kill()
    except (ProcessLookupError, OSError):
        try:
            proc.kill()
        except Exception:
            pass
    try:
        proc.wait(timeout=5)
    except (subprocess.TimeoutExpired, OSError):  # pragma: no cover - unkillable
        pass


def _file_tail(path: Path, limit: int = 2000) -> str:
    """Last ``limit`` characters of a run log for error messages."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text.strip()[-limit:]


# ---------------------------------------------------------------------------
# Aggregation: one mode's runs -> distributions

_TIMEOUT_STATUS = "timeout"


def aggregate_runs(runs: list[dict], *, label: str, log=None) -> dict:
    """Aggregate one mode's per-run records into the committed shape.

    Every stage seen across the runs is aggregated; a stage flapping in and
    out of the manifests is aggregated over the runs that contain it and
    warned about (a 1-sample distribution must not pass silently, mirroring
    the four-fixture perf capture's flapping warning).  MobSF is not treated
    specially here — cold and warm are separate ``aggregate_runs`` calls, so
    its cache-hit behaviour lands in its own mode's distribution.
    """
    if not runs:
        raise PerfUnavailable(f"{label}: no runs to aggregate")
    stage_names = sorted(set().union(*(set(r["stages"]) for r in runs)))
    stages: dict = {}
    for name in stage_names:
        present = [r for r in runs if name in r["stages"]]
        durations = [r["stages"][name]["duration"] for r in present]
        statuses = [r["stages"][name]["status"] for r in present]
        if len(present) < len(runs) and log is not None:
            log(f"perf: warning {label}: stage {name} present in only "
                f"{len(present)}/{len(runs)} runs")
        if len(set(map(str, statuses))) > 1 and log is not None:
            log(f"perf: warning {label}: stage {name} status flapped across "
                f"runs: {statuses}")
        stages[name] = {
            "durations": _dist(durations),
            "worst_status": OBS._worst_status(statuses),
        }
    scan_keys = sorted(
        set().union(*(set(r.get("scan_bytes") or {}) for r in runs))
    )
    scan_bytes: dict = {}
    for key in scan_keys:
        values = [
            r["scan_bytes"][key] for r in runs
            if isinstance(r.get("scan_bytes"), dict)
            and r["scan_bytes"].get(key) is not None
        ]
        scan_bytes[key] = _median_or_none(values)
    rates = {
        "timeout": sum(
            1 for r in runs
            if any(s["status"] == _TIMEOUT_STATUS for s in r["stages"].values())
        ),
        "partial": sum(
            1 for r in runs if any(s["status"] == "partial" for s in r["stages"].values())
        ),
        "error": sum(
            1 for r in runs if any(s["status"] == "error" for s in r["stages"].values())
        ),
        "smali_fallback": sum(1 for r in runs if r.get("smali_fallback") is True),
    }
    disk_values = [r["work_disk"]["bytes"] for r in runs if isinstance(r.get("work_disk"), dict)]
    return {
        "runs": len(runs),
        "stages": stages,
        "total_duration_sec": _dist([r["total_duration_sec"] for r in runs]),
        "peak_rss_kb": _dist([r.get("peak_rss_kb") for r in runs]),
        "work_disk_bytes": _dist(disk_values),
        "scan_bytes": scan_bytes,
        "rates": rates,
    }


# ---------------------------------------------------------------------------
# Capture

def capture(
    manifest_path: Path | str,
    *,
    out_path: Path | str,
    work_dir: Path | str,
    reports_dir: Path | str,
    iterations: dict | None = None,
    captured_at: str | None = None,
    host: dict | None = None,
    tools: dict | None = None,
    measure=None,
    log=print,
) -> dict:
    """Run the manifest's cold/warm plan and write the measurement document.

    Per app, all cold runs run first and then all warm runs: the documented
    reset before every cold run is what guarantees coldness, and keeping each
    app's warm runs directly after its own cold runs means a warm run reuses
    exactly the state the previous run of the same app left behind.  A
    pending family is recorded as pending — honestly unmeasured, never a
    number.  The written document carries the host/toolchain identity and the
    manifest digest the capture was planned from, and is sanitized (redacted
    strings, no host paths) before it touches disk.
    """
    manifest_path = Path(manifest_path)
    manifest = load_manifest(manifest_path)
    iterations = dict(iterations) if iterations is not None else {
        mode: manifest["iterations"][mode] for mode in MODES
    }
    for mode in MODES:
        val = iterations.get(mode)
        if not _is_int(val) or val < 1:
            raise PerfUnavailable(
                f"iterations.{mode} must be an integer >= 1, got {val!r}"
            )
    work_dir = Path(work_dir)
    reports_dir = Path(reports_dir)
    measure = measure if measure is not None else _measure_pipeline_run

    families_doc: dict = {}
    for family in manifest["families"]:
        if family["status"] != "measured":
            families_doc[family["name"]] = {
                "status": "pending",
                "role": family["role"],
                "reason": "no measured capture - gate not armed (a capture "
                          "must run this family on the fixed host first)",
            }
            continue
        apps_doc = {}
        collected: dict[str, list[dict]] = {mode: [] for mode in MODES}
        for app in family["apps"]:
            apk = ROOT / app["apk"]
            if not apk.is_file():
                raise PerfUnavailable(
                    f"{family['name']}: pinned APK is missing: {app['apk']}"
                )
            apps_doc[app["package"]] = {"apk": app["apk"], "sha256": app["sha256"]}
            for mode in MODES:
                for i in range(1, iterations[mode] + 1):
                    log(f"perf: {family['name']} {mode} run {i}/"
                        f"{iterations[mode]}: {app['apk']}")
                    record = measure(
                        apk, app["package"],
                        work_dir=work_dir, reports_dir=reports_dir,
                        reset=(mode == "cold"), log=log,
                    )
                    if not isinstance(record, dict) or "stages" not in record:
                        raise PerfUnavailable(
                            f"{family['name']}: run {mode} {i} of "
                            f"{app['apk']} returned no measurement record"
                        )
                    collected[mode].append(record)
        entry = {
            "status": "measured",
            "role": family["role"],
            "apps": apps_doc,
            "dynamic": manifest["dynamic"]["default"],
        }
        for mode in MODES:
            entry[mode] = aggregate_runs(
                collected[mode], label=f"{family['name']} {mode}", log=log
            )
        families_doc[family["name"]] = entry

    doc = {
        "schema": SCHEMA_BASELINE,
        "captured_at": captured_at or OBS._utc_now(),
        "manifest_sha256": manifest_digest(manifest_path),
        "manifest_iterations": {
            mode: manifest["iterations"][mode] for mode in MODES
        },
        "iterations": {mode: iterations[mode] for mode in MODES},
        "host": host if host is not None else host_identity(),
        "tools": tools if tools is not None else tool_versions(),
        "gate": {
            "p95_regression_fraction": manifest["proposals"][
                "p95_regression_fraction"
            ],
            "proposed": True,
        },
        "mobsf": {
            "cold_warm_separated": True,
            "note": manifest["mobsf"]["note"],
        },
        "dynamic": manifest["dynamic"]["default"],
        "families": families_doc,
    }
    doc = _sanitize(doc, where="capture")
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    C.write_json(out_path, doc, sort_keys=True)
    log(f"perf baseline written: {out_path}")
    return doc


# ---------------------------------------------------------------------------
# Measurement-document validation and the gate

def _validate_dist(dist, label: str) -> None:
    if not isinstance(dist, dict):
        raise PerfUnavailable(f"{label} is not a distribution object")
    for key in ("p50", "p95", "max"):
        value = dist.get(key)
        if value is not None and (not _is_num(value) or value < 0):
            raise PerfUnavailable(f"{label}.{key} must be a non-negative number or null")


def _validate_mode_entry(entry, label: str) -> None:
    if not isinstance(entry, dict):
        raise PerfUnavailable(f"{label} is not an object")
    stages = entry.get("stages")
    if not isinstance(stages, dict) or not stages:
        raise PerfUnavailable(f"{label}.stages must be a non-empty object")
    for name, stage in stages.items():
        if not isinstance(stage, dict):
            raise PerfUnavailable(f"{label}.stages[{name}] is not an object")
        _validate_dist(stage.get("durations"), f"{label}.stages[{name}].durations")
        worst = stage.get("worst_status")
        if worst not in OBS.STATUS_RANK:
            raise PerfUnavailable(
                f"{label}.stages[{name}].worst_status {worst!r} is not in the "
                "known status vocabulary"
            )
    _validate_dist(entry.get("total_duration_sec"), f"{label}.total_duration_sec")
    _validate_dist(entry.get("peak_rss_kb"), f"{label}.peak_rss_kb")
    _validate_dist(entry.get("work_disk_bytes"), f"{label}.work_disk_bytes")
    scan = entry.get("scan_bytes")
    if not isinstance(scan, dict):
        raise PerfUnavailable(f"{label}.scan_bytes must be an object")
    for key, value in scan.items():
        if value is not None and (not _is_num(value) or value < 0):
            raise PerfUnavailable(
                f"{label}.scan_bytes[{key}] must be a non-negative number or null"
            )
    rates = entry.get("rates")
    if not isinstance(rates, dict):
        raise PerfUnavailable(f"{label}.rates must be an object")
    for key, value in rates.items():
        if not _is_int(value) or value < 0:
            raise PerfUnavailable(f"{label}.rates[{key}] must be a non-negative integer")
    runs = entry.get("runs")
    if not _is_int(runs) or runs < 1:
        raise PerfUnavailable(f"{label}.runs must be an integer >= 1")


def validate_baseline(doc) -> None:
    """Shape-check a measurement document (fail closed, exit-2 path)."""
    if not isinstance(doc, dict):
        raise PerfUnavailable("measurement document is not an object")
    if doc.get("schema") != SCHEMA_BASELINE:
        raise PerfUnavailable(
            f"measurement schema {doc.get('schema')!r} is not {SCHEMA_BASELINE!r}"
        )
    if not isinstance(doc.get("captured_at"), str) or not doc["captured_at"]:
        raise PerfUnavailable("captured_at is missing or not a string")
    if not _hex64(doc.get("manifest_sha256")):
        raise PerfUnavailable("manifest_sha256 must be a 64-hex lowercase digest")
    iterations = doc.get("iterations")
    if not isinstance(iterations, dict) or any(
        not _is_int(iterations.get(m)) or iterations.get(m) < 1 for m in MODES
    ):
        raise PerfUnavailable("iterations must record integer cold/warm run counts")
    host = doc.get("host")
    if not isinstance(host, dict) or not host.get("cpu"):
        raise PerfUnavailable("host identity is missing or incomplete")
    tools = doc.get("tools")
    if (
        not isinstance(tools, dict)
        or not tools
        or not all(isinstance(v, str) and v for v in tools.values())
    ):
        raise PerfUnavailable("tools identity is missing or incomplete")
    gate = doc.get("gate")
    fraction = gate.get("p95_regression_fraction") if isinstance(gate, dict) else None
    if not _is_num(fraction) or not 0 < fraction <= 1:
        raise PerfUnavailable(
            "gate.p95_regression_fraction must be a number in (0, 1]"
        )
    mobsf = doc.get("mobsf")
    if not isinstance(mobsf, dict) or mobsf.get("cold_warm_separated") is not True:
        raise PerfUnavailable("mobsf.cold_warm_separated must be true")
    if doc.get("dynamic") not in DYNAMIC_MODES:
        raise PerfUnavailable("dynamic must be one of excluded/separate")
    families = doc.get("families")
    if not isinstance(families, dict) or not families:
        raise PerfUnavailable("families must be a non-empty object")
    for name, entry in families.items():
        if not isinstance(entry, dict) or entry.get("status") not in FAMILY_STATUSES:
            raise PerfUnavailable(f"families[{name}] has an unknown status")
        if entry["status"] == "measured":
            for mode in MODES:
                _validate_mode_entry(entry.get(mode), f"families[{name}].{mode}")
            if not isinstance(entry.get("apps"), dict) or not entry["apps"]:
                raise PerfUnavailable(f"families[{name}] is measured but names no apps")
        elif not isinstance(entry.get("reason"), str) or not entry["reason"]:
            raise PerfUnavailable(
                f"families[{name}] is pending and must say why it is unmeasured"
            )


def gate_unusable(fresh: dict, baseline: dict) -> list[str]:
    """Why the two documents must not be compared at all (exit 2).

    Identity mismatches and family-coverage gaps are *re-capture* requests,
    never regressions: comparing across hosts, toolchains, iteration plans or
    measurement-plan versions would read a different environment's numbers
    as this host's regression.
    """
    out: list[str] = []
    for label, doc in (("fresh", fresh), ("baseline", baseline)):
        try:
            validate_baseline(doc)
        except PerfUnavailable as exc:
            out.append(f"{label} measurement document malformed: {exc}")
    if out:
        return out
    out.extend(identity_mismatches(fresh, baseline))
    for name, entry in sorted(baseline["families"].items()):
        if entry.get("status") != "measured":
            continue
        fresh_entry = fresh["families"].get(name)
        if not isinstance(fresh_entry, dict) or fresh_entry.get("status") != "measured":
            out.append(
                f"family {name} is measured in the baseline but not in the "
                "fresh capture - re-capture, do not compare"
            )
    return out


def _p95(dist) -> float | None:
    """The p95 of a committed distribution (None when absent or malformed)."""
    value = (dist or {}).get("p95") if isinstance(dist, dict) else None
    return value if _is_num(value) else None


def gate_regressions(fresh: dict, baseline: dict, *, budgets=None) -> list[str]:
    """Reviewed-regression report (exit 3 items).

    Three rules, all evaluated per family and per mode (cold and warm never
    mix): a p95 beyond the baseline p95 plus the *proposed* fraction recorded
    in the baseline, any new stage timeout (a fresh timeout occurrence the
    baseline does not already carry always blocks, whatever the durations
    say), and an absolute budget violation (a stage p95 above its
    ``config.json`` budget — the enforcement ceiling).  Baseline stages that
    the fresh capture lacks were already refused as unusable input.
    """
    regs: list[str] = []
    fraction = baseline["gate"]["p95_regression_fraction"]
    budgets = budgets if isinstance(budgets, dict) else {}
    for name, b_entry in sorted(baseline["families"].items()):
        if b_entry.get("status") != "measured":
            continue
        f_entry = fresh["families"].get(name) or {}
        for mode in MODES:
            b_mode = b_entry.get(mode) if isinstance(b_entry.get(mode), dict) else {}
            f_mode = f_entry.get(mode) if isinstance(f_entry.get(mode), dict) else {}
            b_stages = b_mode.get("stages") if isinstance(b_mode.get("stages"), dict) else {}
            f_stages = f_mode.get("stages") if isinstance(f_mode.get("stages"), dict) else {}
            for stage in sorted(b_stages):
                b_dist = b_stages[stage].get("durations")
                f_dist = (f_stages.get(stage) or {}).get("durations")
                b_p95, f_p95 = _p95(b_dist), _p95(f_dist)
                if b_p95 is None or f_p95 is None:
                    regs.append(
                        f"{name} {mode} stage {stage}: p95 missing "
                        f"(baseline {b_p95}, fresh {f_p95})"
                    )
                    continue
                # The bound is rounded to 6 decimals so an exactly-at-threshold
                # p95 never trips on binary floating-point representation
                # noise (6.0 * 1.2 is not exactly 7.2 in IEEE-754 doubles).
                bound = round(b_p95 * (1.0 + fraction), 6)
                if f_p95 > bound:
                    regs.append(
                        f"{name} {mode} stage {stage} p95 {f_p95:g}s exceeds "
                        f"{b_p95:g}s + {fraction:.0%} = {bound:.2f}s "
                        "(proposed threshold) - review"
                    )
                budget = budgets.get(stage)
                if (
                    _is_num(budget) and budget > 0 and f_p95 > budget
                    and not any(
                        stage in r and r.startswith(f"{name} {mode} stage {stage} p95")
                        for r in regs
                    )
                ):
                    regs.append(
                        f"{name} {mode} stage {stage} p95 {f_p95:g}s exceeds "
                        f"its {budget:g}s config budget - review"
                    )
            b_total = _p95(b_mode.get("total_duration_sec"))
            f_total = _p95(f_mode.get("total_duration_sec"))
            if b_total is not None and f_total is not None:
                bound = round(b_total * (1.0 + fraction), 6)
                if f_total > bound:
                    regs.append(
                        f"{name} {mode} total p95 {f_total:g}s exceeds "
                        f"{b_total:g}s + {fraction:.0%} = {bound:.2f}s "
                        "(proposed threshold) - review"
                    )
            b_rates = b_mode.get("rates") if isinstance(b_mode.get("rates"), dict) else {}
            f_rates = f_mode.get("rates") if isinstance(f_mode.get("rates"), dict) else {}
            b_timeouts = b_rates.get("timeout", 0)
            f_timeouts = f_rates.get("timeout", 0)
            if _is_int(f_timeouts) and f_timeouts > (b_timeouts if _is_int(b_timeouts) else 0):
                regs.append(
                    f"{name} {mode}: {f_timeouts} stage timeout run(s) vs "
                    f"{b_timeouts} in the baseline - a new timeout always blocks"
                )
    return regs


def gate_notes(fresh: dict, baseline: dict) -> list[str]:
    """Non-failing drift: newly measured families and fresh-only stages."""
    out: list[str] = []
    base_fx = baseline.get("families") if isinstance(baseline.get("families"), dict) else {}
    fresh_fx = fresh.get("families") if isinstance(fresh.get("families"), dict) else {}
    for name in sorted(set(fresh_fx) - set(base_fx)):
        out.append(f"family {name} appears only in the fresh capture (addition)")
    for name in sorted(set(base_fx) & set(fresh_fx)):
        b_entry, f_entry = base_fx[name], fresh_fx[name]
        if not isinstance(b_entry, dict) or not isinstance(f_entry, dict):
            continue
        if b_entry.get("status") == "pending" and f_entry.get("status") == "measured":
            out.append(
                f"family {name} now has a measured capture - review the "
                "numbers and commit the baseline to arm the gate"
            )
        for mode in MODES:
            b_mode = b_entry.get(mode) if isinstance(b_entry.get(mode), dict) else {}
            f_mode = f_entry.get(mode) if isinstance(f_entry.get(mode), dict) else {}
            b_stages = b_mode.get("stages") if isinstance(b_mode.get("stages"), dict) else {}
            f_stages = f_mode.get("stages") if isinstance(f_mode.get("stages"), dict) else {}
            for stage in sorted(set(f_stages) - set(b_stages)):
                out.append(
                    f"{name} {mode}: stage {stage} appears only in the fresh "
                    "capture (addition)"
                )
    return out


def _config_budgets() -> dict:
    """``config.json`` budgets (the enforcement ceiling), best-effort."""
    try:
        loaded = C.load_config()
        if isinstance(loaded.get("budgets"), dict):
            return loaded["budgets"]
    except Exception as exc:  # noqa: BLE001 - the gate degrades, never crashes
        print(f"note: config budgets unreadable ({exc}) - no absolute-budget rule")
    return {}


def _load_doc(path: Path, *, label: str) -> dict:
    doc = C.read_json(path)
    if not isinstance(doc, dict):
        raise PerfUnavailable(f"{label} measurement document is not an object: {path}")
    return doc


def _print_gate(fresh: dict, baseline: dict, *, budgets: dict) -> int:
    """Shared gate printer; returns the process exit code."""
    unusable = gate_unusable(fresh, baseline)
    for line in unusable:
        print(f"recapture: {line}")
    if unusable:
        print(f"FAIL: {len(unusable)} reason(s) not to compare - re-capture")
        return EXIT_RECAPTURE
    regs = gate_regressions(fresh, baseline, budgets=budgets)
    for note in gate_notes(fresh, baseline):
        print(f"note: {note}")
    for reg in regs:
        print(f"regression: {reg}")
    if regs:
        print(f"FAIL: {len(regs)} regression(s) - review before committing")
        return EXIT_REGRESSION
    print("OK: no performance regressions against the measured baseline")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: capture (default) or the two-document ``--check`` gate."""
    C.configure_tmp_dir()
    parser = argparse.ArgumentParser(
        description=(
            "Capture fixed-host cold/warm performance distributions for the "
            "app families declared in tests/performance/manifest.json, or "
            "gate a fresh capture against a committed baseline."
        )
    )
    parser.add_argument(
        "--check", nargs=2, metavar=("FRESH", "BASELINE"),
        help="gate a fresh measurement document against a committed baseline",
    )
    parser.add_argument(
        "--manifest", type=Path, default=MANIFEST_PATH,
        help="performance manifest (default: tests/performance/manifest.json)",
    )
    parser.add_argument(
        "--out", type=Path, default=DEFAULT_OUT,
        help="capture output path (default: tests/performance/baseline.json)",
    )
    parser.add_argument(
        "--against", type=Path, default=None,
        help="after capturing, also gate the fresh document against this baseline",
    )
    parser.add_argument(
        "--iterations", type=int, default=None,
        help="override the manifest's cold/warm run count (the document "
             "records the actual count; a gate against a baseline recorded "
             "with a different count refuses to compare)",
    )
    parser.add_argument("--work-dir", type=Path, default=None,
                        help="work tree (default: resolved like the pipeline)")
    parser.add_argument("--reports-dir", type=Path, default=None,
                        help="reports tree (default: resolved like the pipeline)")
    parser.add_argument(
        "--fraction", type=float, default=None,
        help="override the baseline's recorded p95 regression fraction for this gate",
    )
    args = parser.parse_args(argv)

    if args.work_dir is None:
        args.work_dir = C.work_dir()
    if args.reports_dir is None:
        args.reports_dir = C.reports_dir()

    if args.check:
        fresh_path, baseline_path = args.check
        fresh_path, baseline_path = Path(fresh_path), Path(baseline_path)
        if not fresh_path.is_file():
            print(f"error: fresh measurement document not found: {fresh_path}")
            return EXIT_RECAPTURE
        if not baseline_path.is_file():
            # No measured baseline yet: the gate is not armed.  This is the
            # honest pre-measurement posture - exit 0 with a named note, not
            # an invented comparison and not a silent pass-as-compared.
            print(
                f"note: no measured baseline at {baseline_path} - gate not "
                "armed (capture on the fixed host, review the numbers, then "
                "commit the document to arm the gate)"
            )
            return EXIT_OK
        try:
            fresh = _load_doc(fresh_path, label="fresh")
            baseline = _load_doc(baseline_path, label="baseline")
            if args.fraction is not None:
                if not 0 < args.fraction <= 1:
                    print("error: --fraction must be within (0, 1]")
                    return EXIT_RECAPTURE
                baseline = dict(baseline)
                baseline["gate"] = dict(baseline.get("gate") or {})
                baseline["gate"]["p95_regression_fraction"] = args.fraction
            return _print_gate(fresh, baseline, budgets=_config_budgets())
        except PerfUnavailable as exc:
            print(f"error: {exc}")
            return EXIT_RECAPTURE

    try:
        iterations = (
            {"cold": args.iterations, "warm": args.iterations}
            if args.iterations is not None else None
        )
        doc = capture(
            args.manifest,
            out_path=args.out,
            work_dir=args.work_dir,
            reports_dir=args.reports_dir,
            iterations=iterations,
        )
    except (PerfUnavailable, OBS.SnapshotUnavailable) as exc:
        print(f"error: {exc}")
        return EXIT_RECAPTURE

    print(f"note: mobsf cold/warm medians are separated by construction; "
          f"{doc.get('mobsf', {}).get('note', '')}")
    for name, entry in sorted(doc["families"].items()):
        if entry.get("status") != "measured":
            print(f"  {name}: {entry.get('status')} - {entry.get('reason')}")
            continue
        for mode in MODES:
            mode_doc = entry.get(mode) or {}
            total = (mode_doc.get("total_duration_sec") or {}).get("p50")
            rss = (mode_doc.get("peak_rss_kb") or {}).get("max")
            print(f"  {name} {mode}: {mode_doc.get('runs')} runs, "
                  f"total p50 {total}s, peak tree RSS {rss} KB")
    if args.against is not None:
        if not args.against.is_file():
            print(
                f"note: no measured baseline at {args.against} - gate not "
                "armed (review the fresh capture, then commit it)"
            )
            return EXIT_OK
        try:
            baseline = _load_doc(args.against, label="baseline")
        except PerfUnavailable as exc:
            print(f"error: {exc}")
            return EXIT_RECAPTURE
        return _print_gate(doc, baseline, budgets=_config_budgets())
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
