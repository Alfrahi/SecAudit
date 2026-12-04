"""Shared helpers: paths, config, shell execution, logging, redaction."""
from __future__ import annotations

import atexit
from contextlib import contextmanager
import datetime
import difflib
try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None
from functools import lru_cache
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIB = Path(__file__).resolve().parent
AUDIT = Path(__file__).resolve().parents[1]


class Config(dict):
    """Configuration container supporting direct key and dot-path retrieval.

    Subclasses dict to maintain compatibility with dict operations
    and the module-level CONFIG shim, while enabling path-based access such as
    `cfg.get("report.evidence_locations", 15)`.

    Semantic note: when a key or path exists but resolves to `None`, `get()`
    treats it as unset and returns `default` rather than `None`.
    """

    def get(self, key_or_path, default=None):
        try:
            if dict.__contains__(self, key_or_path):
                val = dict.get(self, key_or_path, default)
                return val if val is not None else default
        except TypeError:
            pass

        if isinstance(key_or_path, str) and "." in key_or_path:
            parts = key_or_path.split(".")
            curr = self
            for part in parts:
                if isinstance(curr, dict) and part in curr:
                    curr = curr[part]
                else:
                    return default
            return curr if curr is not None else default

        if isinstance(key_or_path, (list, tuple)):
            curr = self
            for part in key_or_path:
                if isinstance(curr, dict) and part in curr:
                    curr = curr[part]
                else:
                    return default
            return curr if curr is not None else default

        try:
            return dict.get(self, key_or_path, default)
        except TypeError:
            return default

    def copy(self) -> Config:
        import copy
        return Config(copy.deepcopy(dict(self)))


# DEPRECATED: Module-level CONFIG retained as a backward-compatible shim.
# Prefer passing an explicit Config instance (cfg=) to stage and helper functions.
CONFIG: Config = Config()


def as_config(cfg: Config | dict | None = None) -> Config:
    """Ensure a configuration object is an instance of Config.

    Falls back to the module-level CONFIG shim if None is provided.
    """
    global CONFIG
    if cfg is None:
        if not isinstance(CONFIG, Config):
            CONFIG = Config(CONFIG)
        return CONFIG
    if isinstance(cfg, Config):
        return cfg
    if isinstance(cfg, dict):
        return Config(cfg)
    return Config()

SEV_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
SEV_LABEL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
}

# Values that must never appear verbatim in reports.
_KEY_NAMES = (
    r"(?:[A-Za-z0-9_]*?[ _-])?"
    r"(?:password|passwd|pwd|db[ _-]?password|secrets?|secret[ _-]?key|"
    r"api[ _-]?key|apikey|token|auth[ _-]?token|access[ _-]?token|"
    r"refresh[ _-]?token|client[ _-]?secret|bearer|private[ _-]?key|encryption[ _-]?key)"
)

# Key names that mark a SharedPreferences (or similar) write as secret-bearing.
# It starts from _KEY_NAMES so the two lists cannot drift, and adds the
# sink-specific names that are too broad for the generic assignment patterns.
_SINK_KEY_NAMES = (
    _KEY_NAMES[:-1]
    + r"|pin|otp|cvv|card|account|credential|passcode|jwt|session|cookie|signature|salt)"
)

# One argument of a Java/Kotlin call, parsed shallowly: quoted literals are
# opaque units (commas/parentheses/spaces inside them are safe), parentheses
# nest a couple of levels, and everything else is a plain character.  This lets
# the sink patterns mask a whole expression - `new String("secret")`,
# `"a" + "b"`, `token + suffix` - instead of stopping at the first space or
# quote, which is exactly how multi-word and concatenated secrets escaped.
_SINK_EXPR_ATOM = (
    r'(?:[^()"\'\\]|\\[\s\S]|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')'
)


def _sink_expr(depth: int, lazy: bool = False) -> str:
    """Build a regex fragment matching one sink argument.

    ``depth`` is how many levels of nested calls are accepted.  A lazy match is
    used for the first clipboard argument so the argument separator is found
    before the value, not inside a label expression.
    """
    inner = _SINK_EXPR_ATOM
    for _ in range(depth):
        inner = r"(?:" + _SINK_EXPR_ATOM + r"|\((?:" + inner + r")*\))"
    return r"(?:" + inner + r")" + ("+?" if lazy else "+")

# The `\\*` (any backslash depth) around quotes/separators lets the anchored
# patterns also match inside escaped JSON embedded in a Java/Kotlin string
# literal (String k = "{\"api_key\": \"secret\"}") - without it the backslashes
# break the anchor and the raw credential reaches the report unredacted.  The
# two "strict" patterns run first: they forbid escaped quotes inside the value,
# so the terminating quote is unambiguous and the surrounding JSON structure
# survives redaction.  The greedy pair after them still redacts values that
# *do* contain escaped quotes (no structure preservation there, but no leak).
_redact_patterns = [
    # Escaped-JSON wrapper, value without escaped quotes: "..."
    # Guards on the closing delimiter: the opening quote must be explicitly
    # escaped (\\+), the closing quote must NOT be preceded by an escape
    # backslash (so an interior \\\" cannot terminate the value), and the
    # match must end at JSON structure.  Anything else falls through to the
    # greedy pattern, which masks the whole value.
    (
        re.compile(
            r'(?i)(?:^|(?<=[^A-Za-z0-9]))('
            + r'\\+["\']?' + _KEY_NAMES + r'\\*["\']?\s*\\*[:=]\\*\s*\\+")'
            + r'((?:\\(?!")|[^"\\]){1,})((?<!\\)\\+")(?=[\s]*[}\],;:)\x27\x22]|$)'
        ),
        r"\1[REDACTED]\3",
    ),
    # Escaped-JSON wrapper, value without escaped quotes: '...'
    (
        re.compile(
            r"(?i)(?:^|(?<=[^A-Za-z0-9]))("
            + r'\\+["\']?' + _KEY_NAMES + r'\\*["\']?\s*\\*[:=]\\*\s*\\+\')'
            + r"((?:\\(?!')|[^'\\]){1,})((?<!\\)\\+')(?=[\s]*[}\],;:)\x27\x22]|$)"
        ),
        r"\1[REDACTED]\3",
    ),
    # Quoted with double-quotes: "..." (value may contain \" escapes; never
    # re-matches an already-redacted value, which keeps structure intact)
    (
        re.compile(
            r'(?i)(?:^|(?<=[^A-Za-z0-9]))('
            + r'\\*["\']?' + _KEY_NAMES + r'\\*["\']?\s*\\*[:=]\\*\s*\\*")'
            + r'((?!\[REDACTED\])(?:\\.|[^"\\]){1,})(\\*")'
        ),
        r"\1[REDACTED]\3",
    ),
    # Quoted with single-quotes: '...' (value may contain \' escapes)
    (
        re.compile(
            r"(?i)(?:^|(?<=[^A-Za-z0-9]))("
            + r'\\*["\']?' + _KEY_NAMES + r'\\*["\']?\s*\\*[:=]\\*\s*\\*\')'
            + r"((?!\[REDACTED\])(?:\\.|[^'\\]){1,})(\\*')"
        ),
        r"\1[REDACTED]\3",
    ),
    # Unquoted assignment: KEY = value (value may be a \"...\" escaped literal)
    (
        re.compile(
            r'(?i)(?:^|(?<=[^A-Za-z0-9]))('
            + _KEY_NAMES + r'\s*\\*[:=]\\*\s*)'
            + r'((?:\\.|[^\s"\'{]){1,})'
        ),
        r"\1[REDACTED]",
    ),
    # XML resource element content: <tag ... name="KEY" ...>value</tag>
    (
        re.compile(
            r'(?i)(<[A-Za-z0-9_.-]+[^>]*?\bname=["\']'
            + _KEY_NAMES
            + r'["\'][^>]*>)'
            + r'([^<]{4,})'
            + r'(</[A-Za-z0-9_.-]+>)'
        ),
        r"\1[REDACTED]\3",
    ),
    # XML resource attribute: <tag ... name="KEY" ... value="val" .../>
    (
        re.compile(
            r'(?i)(<[A-Za-z0-9_.-]+[^>]*?\b(?:android:)?name=["\']'
            + _KEY_NAMES
            + r'["\'][^>]*?\b(?:android:)?value=["\'])'
            + r'([^"\']{4,})'
            + r'(["\'])'
        ),
        r"\1[REDACTED]\3",
    ),
    # PEM private-key bodies have no assignment structure to anchor on; the
    # whole base64 block would otherwise reach a report verbatim.
    (re.compile(r'(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY-----)'), r'\1[REDACTED]\2'),
    (re.compile(r'(?i)(SecretKeySpec\s*\(\s*["\'])([^"\']+)(["\'])'), r"\1[REDACTED]\3"),
    (re.compile(r'(?i)(SecretKeySpec\s*\(\s*new\s+byte\s*\[\s*\]\s*\{)([^}]+)(\})'), r"\1[REDACTED]\3"),
    # SharedPreferences writes: mask the *whole* value argument.  The key is
    # still the anchor, but the value may be a quoted multi-word literal, a
    # concatenation, or a helper call with nested parentheses - so bind to the
    # balanced expression and the call's closing parenthesis rather than to the
    # first quote/space.  The receiver is optional (the lookbehind accepts the
    # start of a snippet as well as `editor.`), because truncated evidence can
    # begin at the method name.
    (
        re.compile(
            r"(?i)((?<![A-Za-z0-9_$])"
            r"(?:putStringSet|putString|putInt|putLong|putFloat|putBoolean|putBytes)"
            r"\s*\(\s*[\"'][^\"']*" + _SINK_KEY_NAMES + r"[^\"']*[\"']\s*,\s*)"
            r"(" + _sink_expr(2) + r")"
            r"(\s*\))"
        ),
        r"\1[REDACTED]\3",
    ),
    # Clipboard copies: mask everything after the label argument.  The label is
    # matched lazily as an opaque first argument, so a comma inside a quoted
    # label (`newPlainText("a,b", "secret")`) or a nested host call no longer
    # splits at the wrong comma and leaves the copied value in the clear.
    (
        re.compile(
            r"(?i)((?<![A-Za-z0-9_$])ClipData\s*\.\s*"
            r"(?:newPlainText|newHtmlText|newUri|newRawUri|newIntent)\s*\(\s*"
            + _sink_expr(1, lazy=True) + r"\s*,\s*)"
            r"(" + _sink_expr(2) + r")"
            r"(\s*\))"
        ),
        r"\1[REDACTED]\3",
    ),
    (re.compile(r'\b(sk_live_[0-9a-zA-Z]{4})[0-9a-zA-Z]{12,}\b'), r"\1[REDACTED]"),
    (re.compile(r'\b(pk_live_[0-9a-zA-Z]{4})[0-9a-zA-Z]{12,}\b'), r"\1[REDACTED]"),
    (re.compile(r'\b(AKIA)[0-9A-Z]{16}\b'), r"\1[REDACTED]"),
    # Provider API tokens keep their prefix so the reader can tell *which*
    # kind of credential leaked, never the secret itself.
    (re.compile(r'\b(AIza)[0-9A-Za-z\-_]{16,}'), r"\1[REDACTED]"),
    (re.compile(r'\b(gh[posur]|github_pat)_[0-9A-Za-z_]{16,}'), r"\1_[REDACTED]"),
    (re.compile(r'\b(xox[baprs]-)[0-9A-Za-z\-]{16,}'), r"\1[REDACTED]"),
    (re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\b'), r"[REDACTED_JWT]"),
    (re.compile(r'https://hooks\.slack\.com/services/T[0-9A-Z_]+/B[0-9A-Z_]+/[0-9A-Za-z]+'), r"https://hooks.slack.com/services/[REDACTED]"),
    # Bearer/Basic credentials.  The token class deliberately excludes
    # whitespace and newlines: an earlier "multi-word" variant consumed the
    # prose (and following lines) after the word "Bearer", corrupting evidence.
    # Base64 padding/specials are included so the whole credential is masked,
    # not just the part before the first '+' or '/'.
    (re.compile(r'(?i)\b(bearer[ \t]+)[A-Za-z0-9_.+/=%\-~]{8,}'), r'\1[REDACTED]'),
    (
        re.compile(
            r'(?i)\b(basic[ \t]+)(?=[A-Za-z0-9+/=]*[0-9+/=])[A-Za-z0-9+/=]{12,}'
        ),
        r'\1[REDACTED]',
    ),
    # Space- or '='-separated CLI credential flags (e.g. --nvdApiKey <key>)
    (
        re.compile(
            r'(?i)((?:^|\s)--?[A-Za-z0-9_-]*(?:api[ _-]?key|apikey|token|secret|password|passwd|pwd)(?:=|\s+))'
            r'(?:(["\'])(?:\\.|(?!\2)[^\\])+\2|(?!--)[^\s"\']+)'
        ),
        r'\1[REDACTED]',
    ),
]


def die(msg: str, code: int = 2):
    err(f"FATAL: {msg}")
    sys.exit(code)


class StageUnavailable(RuntimeError):
    """Raised when a pipeline stage cannot run due to missing prerequisites."""
    pass


def plugin_exit_code(exc: StageUnavailable) -> int:
    """Map a plugin ``StageUnavailable`` exception to a runner exit code.

    Plugins raising structured ``*StageError`` exceptions attach an ``outcome``
    attribute (``'unavailable'`` / ``'not_run'`` -> ``0``, ``'timeout'`` -> ``124``,
    ``'error'`` -> ``1``); generic ``StageUnavailable`` without ``outcome`` falls
    back conservatively to ``124`` on timeouts, ``0`` on missing-tool messages,
    and ``1`` otherwise.
    """
    outcome = str(getattr(exc, "outcome", "") or "").strip().lower()
    if outcome == "timeout":
        return 124
    if outcome in ("unavailable", "not_run"):
        return 0
    if outcome == "error":
        return 1
    msg = str(exc).lower()
    if "timed out" in msg:
        return 124
    if "not found" in msg and any(k in msg for k in ("path", "binary", "executable", "cli")):
        return 0
    return 1


DEFAULT_STAGE_BUDGETS: dict[str, float] = {
    "inventory": 120.0,
    "static": 1800.0,
    "apkid": 60.0,
    "semgrep": 180.0,
    "androguard": 180.0,
    "rizin": 180.0,
    "exodus": 120.0,
    "syft": 180.0,
    "r2frida": 180.0,
    "mitmproxy": 180.0,
    "objection": 180.0,
    "flowdroid": 300.0,
    "capa": 600.0,
    "ghidra": 600.0,
    "sca": 3600.0,
    "sbom": 300.0,
    "mobsf": 900.0,
    "dynamic": 600.0,
    "report": 300.0,
}

# Minimal child environment for external-tool subprocesses: enough to locate
# tools and run Python, but never host credentials (MOBSF_API_KEY, NVD_API_KEY,
# .env secrets, ...).  Opt back in to the full environment via config.
_TOOL_ENV_ALLOWLIST = (
    "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR",
    "SystemRoot", "SystemDrive", "windir",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
)


def child_env(cfg: "Config | dict | None" = None) -> dict[str, str]:
    """Minimal environment for an external-tool child process.

    Plugins and analyzer lib modules use this so every out-of-process tool
    inherits the same posture: only the allowlisted variables plus a marker
    isolating the child from ``.env`` reloading, unless
    ``plugins.inherit_env`` explicitly opts into the full environment.
    """
    if bool(as_config(cfg).get("plugins", {}).get("inherit_env", False)):
        return dict(os.environ)
    env = {k: os.environ[k] for k in _TOOL_ENV_ALLOWLIST if k in os.environ}
    env["SECAUDIT_PLUGIN_ISOLATED"] = "1"
    return env


_MANIFEST_LOCK = threading.RLock()
_INDEX_LOCK = threading.RLock()
_CACHE_LOCK = threading.RLock()
_HELD_FILE_LOCKS = threading.local()


@contextmanager
def _locked_op(lock_path: Path | None, thread_lock: threading.RLock):
    """Acquire a re-entrant in-process RLock and optional POSIX advisory file lock."""
    with thread_lock:
        if lock_path is None or fcntl is None:
            yield
            return
        resolved = str(Path(lock_path).resolve())
        held = getattr(_HELD_FILE_LOCKS, "paths", None)
        if held is None:
            held = set()
            _HELD_FILE_LOCKS.paths = held
        if resolved in held:
            yield
            return
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            held.add(resolved)
            try:
                yield
            finally:
                held.discard(resolved)
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@contextmanager
def cache_lock(cache_root: Path | None = None, *, cfg: Config | dict | None = None):
    """Synchronize cache reads/writes/evictions across threads and processes."""
    root = Path(cache_root) if cache_root is not None else cache_dir(cfg=cfg)
    lock_file = root.parent / ".cache.lock"
    with _locked_op(lock_file, _CACHE_LOCK):
        yield


def _atomic_write_json(path: Path, data) -> Path:
    """Atomically write JSON to ``path`` via a sibling temp file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, default=str)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.tmp.",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(str(tmp_path), str(target))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return target


def _parse_positive_budget(val: object) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        parsed = float(val)
        if parsed > 0 and parsed == parsed and parsed < float("inf"):
            return parsed
    except (TypeError, ValueError):
        pass
    return None


def stage_budget(
    stage: str,
    *,
    cfg: Config | dict | None = None,
    default: float | None = None,
) -> float | None:
    """Return configured runtime budget (in seconds) for a pipeline stage."""
    c = as_config(cfg)
    budgets = c.get("budgets")
    b_val = _parse_positive_budget(budgets.get(stage) if isinstance(budgets, dict) else None)
    if stage == "apkid":
        apkid_cfg = (c.get("analyzers") or {}).get("apkid")
        t_val = _parse_positive_budget(
            apkid_cfg.get("timeout_sec") if isinstance(apkid_cfg, dict) else None
        )
        default_apkid = DEFAULT_STAGE_BUDGETS["apkid"]
        if b_val is not None and t_val is not None:
            if abs(b_val - default_apkid) > 1e-9:
                return b_val
            if abs(t_val - default_apkid) > 1e-9:
                return t_val
            return b_val
        if b_val is not None:
            return b_val
        if t_val is not None:
            return t_val
    elif b_val is not None:
        return b_val
    if stage in DEFAULT_STAGE_BUDGETS:
        return DEFAULT_STAGE_BUDGETS[stage]
    return float(default) if default is not None and default > 0 else None


def hash_stage_artefacts(
    workdir: Path | str,
    artefacts: list[str] | None = None,
) -> dict[str, str]:
    """Compute SHA-256 hex digests for existing file artefacts under ``workdir``."""
    wd = Path(workdir)
    hashes: dict[str, str] = {}
    for rel in artefacts or ():
        if not rel:
            continue
        p = wd / rel
        if p.is_file():
            try:
                hashes[rel] = sha256_file(p)
            except OSError:
                continue
    return hashes


@dataclass
class StageResult:
    status: str = "ok"
    reason: str | None = None
    artefacts: list[str] = field(default_factory=list)
    duration_sec: float | None = None
    budget_sec: float | None = None
    budget_exceeded: bool | None = None
    cache: dict | None = None
    tool_versions: dict[str, str] | None = None
    artefact_hashes: dict[str, str] | None = None
    recorded_at: str | None = None

    def to_dict(self) -> dict:
        out: dict = {
            "status": self.status,
            "reason": self.reason,
            "artefacts": list(self.artefacts),
        }
        if self.duration_sec is not None:
            out["duration_sec"] = round(float(self.duration_sec), 6)
        if self.budget_sec is not None:
            out["budget_sec"] = float(self.budget_sec)
        if self.budget_exceeded is not None:
            out["budget_exceeded"] = bool(self.budget_exceeded)
        if self.recorded_at is not None:
            out["recorded_at"] = self.recorded_at
        if self.cache is not None:
            out["cache"] = redact_data(self.cache)
        if self.tool_versions is not None:
            out["tool_versions"] = dict(self.tool_versions)
        if self.artefact_hashes is not None:
            out["artefact_hashes"] = dict(self.artefact_hashes)
        return out


def _sync_consolidated_manifest(
    wd: Path,
    *,
    cfg: Config | dict | None = None,
) -> Path:
    """Persist ``workdir/run_manifest.json`` summarizing stage statuses and budgets."""
    stages = load_run_manifest(wd, fallback_to_summary=False)
    budgets_out: dict[str, float] = {}
    c = as_config(cfg)
    for st_name in DEFAULT_STAGE_BUDGETS:
        b = stage_budget(st_name, cfg=c)
        if b is not None:
            budgets_out[st_name] = b
    total_dur = 0.0
    has_dur = False
    for st_data in stages.values():
        if isinstance(st_data, dict) and isinstance(st_data.get("duration_sec"), (int, float)):
            total_dur += float(st_data["duration_sec"])
            has_dur = True
    doc: dict = {
        "schema_version": "1.0",
        "package_slug": wd.name,
        "budgets": budgets_out,
        "stages": stages,
        "updated_at": now_iso(),
    }
    if has_dur:
        doc["total_duration_sec"] = round(total_dur, 6)
    return _atomic_write_json(wd / "run_manifest.json", redact_data(doc))


def record_stage_status(
    workdir: Path | str,
    stage: str,
    status: str,
    reason: str | None = None,
    artefacts: list[str] | None = None,
    *,
    duration_sec: float | None = None,
    budget_sec: float | None = None,
    budget_exceeded: bool | None = None,
    cache: dict | None = None,
    tool_versions: dict[str, str] | None = None,
    artefact_hashes: dict[str, str] | None = None,
    cfg: Config | dict | None = None,
) -> Path:
    """Write a per-stage status marker and update the consolidated run manifest."""
    wd = Path(workdir)
    wd.mkdir(parents=True, exist_ok=True)
    marker = wd / f"{stage}.status.json"
    eff_budget = budget_sec if budget_sec is not None else stage_budget(stage, cfg=cfg)
    eff_exceeded = budget_exceeded
    if eff_exceeded is None and duration_sec is not None and eff_budget is not None:
        eff_exceeded = duration_sec > eff_budget
    eff_hashes = artefact_hashes
    if eff_hashes is None and artefacts:
        eff_hashes = hash_stage_artefacts(wd, artefacts)
    result = StageResult(
        status=status,
        reason=reason,
        artefacts=artefacts or [],
        duration_sec=duration_sec,
        budget_sec=eff_budget,
        budget_exceeded=eff_exceeded,
        cache=cache,
        tool_versions=tool_versions,
        artefact_hashes=eff_hashes,
        recorded_at=now_iso(),
    )
    with _locked_op(wd / ".manifest.lock", _MANIFEST_LOCK):
        _atomic_write_json(marker, result.to_dict())
        _sync_consolidated_manifest(wd, cfg=cfg)
    return marker


def clear_stage_status(workdir: Path | str, stage: str) -> None:
    """Remove a per-stage status marker if present."""
    wd = Path(workdir)
    marker = wd / f"{stage}.status.json"
    with _locked_op(wd / ".manifest.lock" if wd.is_dir() else None, _MANIFEST_LOCK):
        marker.unlink(missing_ok=True)
        manifest_path = wd / "run_manifest.json"
        if manifest_path.is_file():
            _sync_consolidated_manifest(wd)


def load_run_manifest(
    workdir: Path | str,
    *,
    fallback_to_summary: bool = True,
) -> dict[str, dict]:
    """Read all ``*.status.json`` stage markers from ``workdir``."""
    wd = Path(workdir)
    manifest: dict[str, dict] = {}
    if not wd.is_dir():
        return manifest
    for marker in sorted(wd.glob("*.status.json")):
        stage = marker.name[:-len(".status.json")]
        data = read_json(marker)
        if isinstance(data, dict):
            manifest[stage] = data
    if not manifest and fallback_to_summary:
        summary = read_json(wd / "run_manifest.json")
        if isinstance(summary, dict) and isinstance(summary.get("stages"), dict):
            for stage, data in summary["stages"].items():
                if isinstance(data, dict):
                    manifest[str(stage)] = data
    return manifest


def load_consolidated_run_manifest(
    workdir: Path | str,
    *,
    cfg: Config | dict | None = None,
) -> dict:
    """Load ``workdir/run_manifest.json``, synthesizing it from stage markers if absent."""
    wd = Path(workdir)
    summary = read_json(wd / "run_manifest.json")
    if isinstance(summary, dict) and isinstance(summary.get("stages"), dict):
        return summary
    stages = load_run_manifest(wd)
    c = as_config(cfg)
    budgets_out = {
        s: b for s in DEFAULT_STAGE_BUDGETS
        if (b := stage_budget(s, cfg=c)) is not None
    }
    return {
        "schema_version": "1.0",
        "package_slug": wd.name,
        "budgets": budgets_out,
        "stages": stages,
        "updated_at": now_iso(),
    }


def _deep_merge(base: dict, override: dict) -> dict:
    """Merge nested config dictionaries without dropping defaults."""
    if not isinstance(override, dict):
        return base
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def load_env(path: Path | str | None = None) -> None:
    """Load KEY=VALUE pairs from .env into os.environ.

    API credentials live only in .env (git-ignored) or the process environment;
    config.json carries names, never values.  Existing environment variables
    win, and empty placeholder values are ignored.
    """
    env_path = Path(path) if path else ROOT / ".env"
    if os.environ.get("SECAUDIT_PLUGIN_ISOLATED") == "1":
        return
    if not env_path.exists():
        return
    try:
        lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        warn(f"cannot read {env_path}: {exc}")
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and value and key not in os.environ:
            os.environ[key] = value


KNOWN_CONFIG_SCHEMA = {
    "project": {
        "name": (str,),
        "engagement": (str,),
        "authorization_ref": (str,),
    },
    "_secrets": (str,),
    "paths": {
        "apks": (str,),
        "work": (str,),
        "reports": (str,),
    },
    "tools": {
        "java_jdk21": (str,),
        "apktool": (str,),
        "jadx": (str,),
        "jadx_gui": (str,),
        "dependency_check": (str,),
        "zap_sh": (str,),
        "apksigner": (str,),
        "zipalign": (str,),
        "bundletool": (str,),
        "aapt": (str,),
        "aapt2": (str,),
        "emulator": (str,),
        "android_sdk": (str,),
        "sdkmanager": (str,),
    },
    "device": {
        "preference": (str,),
        "emulator_default": (str,),
        "emulator_noroot": (str,),
        "boot_timeout_sec": (int,),
        "install_flags": (str,),
    },
    "sbom": {
        "enabled": (bool,),
        "spdx": (bool,),
        "include_dex_fingerprints": (bool,),
        "dex_max_entry_bytes": (int,),
        "dex_max_total_bytes": (int,),
        "dex_max_entries": (int,),
    },
    "mobsf": {
        "container": (str,),
        "image": (str,),
        "api_url": (str,),
        "api_key_env": (str,),
        "data_dir": (str,),
        "mount_data_dir": (bool,),
        "startup_timeout_sec": (int,),
        "enabled": (bool,),
    },
    "zap": {
        "port": (int,),
        "proxy_port": (int,),
        "host": (str,),
        "mode": (str,),
        "scope": (str,),
        "api_key_env": (str,),
        "use_system_ca": (bool,),
    },
    "sca": {
        "include_dex_fingerprints": (bool,),
        "osv": (dict,),
    },
    "frida": {
        "checksums": (dict,),
        "hooks": (list,),
        "spawn_timeout_sec": (int,),
    },
    "scan": {
        "skip_thirdparty_paths": (list,),
        "thirdparty_weight": (int, float),
        "include_sdk_scan": (bool,),
        "sdk_findings_cap": (int,),
        "graph_enabled": (bool,),
        "graph_max_nodes": (int,),
        "graph_max_edges": (int,),
        "secrets": (dict,),
        "crossplatform": (dict,),
    },
    "native": {
        "enabled": (bool,),
    },
    "analyzers": {
        "apkid": (dict,),
        "osv_scanner": (dict,),
        "semgrep": (dict,),
        "androguard": (dict,),
        "rizin": (dict,),
        "exodus": (dict,),
        "syft": (dict,),
        "r2frida": (dict,),
        "mitmproxy": (dict,),
        "objection": (dict,),
        "flowdroid": (dict,),
        "capa": (dict,),
        "ghidra": (dict,),
        "ipsw": (dict,),
    },
    "ai": {
        "enabled": (bool,),
        "provider": (str,),
        "binary": (str,),
        "model": (str,),
        "endpoint": (str,),
        "timeout_sec": (int,),
        "max_leads": (int,),
        "max_prompt_chars": (int,),
    },
    "dynamic": {
        "surface_unmatched_events": (bool,),
        "uninstall_after": (bool,),
        "enable_child_gating": (bool,),
        "clear_data": (bool,),
        "exercise": (str,),
        "exercise_max_components": (int,),
        "exercise_ui_steps": (int,),
        "exercise_monkey_events": (int,),
    },
    "ios": {
        "enable_optional_tools": (bool,),
    },
    "cache": {
        "enabled": (bool,),
        "max_entries": (int,),
        "max_bytes": (int,),
    },
    "plugins": {
        "allow_network": (bool,),
        "inherit_env": (bool,),
        "ai": (dict,),
    },
    "budgets": {
        "inventory": (int, float),
        "static": (int, float),
        "apkid": (int, float),
        "semgrep": (int, float),
        "androguard": (int, float),
        "rizin": (int, float),
        "exodus": (int, float),
        "syft": (int, float),
        "r2frida": (int, float),
        "mitmproxy": (int, float),
        "objection": (int, float),
        "flowdroid": (int, float),
        "capa": (int, float),
        "ghidra": (int, float),
        "sca": (int, float),
        "sbom": (int, float),
        "mobsf": (int, float),
        "dynamic": (int, float),
        "report": (int, float),
    },
    "report": {
        "stale_after_days": (int,),
        "confidence_weights": (dict,),
        "dynamic_arbitration": (bool,),
        "correlation": (bool,),
        "evidence_locations": (int,),
        "baseline_v2": (bool,),
        "history_enabled": (bool,),
    },
}


INERT_CONFIG_KEYS: set[tuple[str, str]] = {
    ("device", "emulator_noroot"),
    ("device", "boot_timeout_sec"),
    ("frida", "spawn_timeout_sec"),
    ("tools", "jadx_gui"),
    ("tools", "sdkmanager"),
    ("zap", "use_system_ca"),
}


def validate_config(cfg: dict) -> list[str]:
    """Warn-only schema validator for SecAudit configuration.

    Checks for unknown sections, unexpected keys, and invalid types.
    Emits C.warn() for every issue found and returns the list of warnings.
    Never raises an exception or aborts execution.
    """
    warnings: list[str] = []
    if not isinstance(cfg, dict):
        msg = "root configuration must be a dictionary"
        warn(f"config schema warning: {msg}")
        return [msg]

    for section, sec_val in cfg.items():
        if section not in KNOWN_CONFIG_SCHEMA:
            warnings.append(f"unknown top-level section: '{section}'")
            continue

        schema_spec = KNOWN_CONFIG_SCHEMA[section]
        if schema_spec is None or isinstance(schema_spec, tuple):
            expected = schema_spec or (str,)
            if not isinstance(sec_val, expected):
                warnings.append(
                    f"'{section}' expected {expected[0].__name__}, got {type(sec_val).__name__}"
                )
            continue

        if not isinstance(sec_val, dict):
            warnings.append(f"section '{section}' must be an object/dict")
            continue

        for key, val in sec_val.items():
            if (section, key) in INERT_CONFIG_KEYS:
                warnings.append(f"'{section}.{key}' is documented but inert (has no effect)")
            if key not in schema_spec:
                warnings.append(f"unknown key in '{section}': '{key}'")
            else:
                expected_types = schema_spec[key]
                if isinstance(val, bool) and int in expected_types and bool not in expected_types:
                    warnings.append(
                        f"'{section}.{key}' expected int, got bool"
                    )
                elif not isinstance(val, expected_types):
                    warnings.append(
                        f"'{section}.{key}' expected {expected_types[0].__name__}, got {type(val).__name__}"
                    )

    scan = cfg.get("scan")
    if isinstance(scan, dict):
        skip_paths = scan.get("skip_thirdparty_paths")
        if isinstance(skip_paths, list):
            for entry in skip_paths:
                if isinstance(entry, str) and not entry.endswith("/"):
                    warnings.append(
                        f"scan.skip_thirdparty_paths entry '{entry}' must end in '/' (segment boundary)"
                    )
        tp_weight = scan.get("thirdparty_weight")
        if tp_weight is not None:
            if isinstance(tp_weight, bool) or not isinstance(tp_weight, (int, float)):
                warnings.append(
                    f"scan.thirdparty_weight expected float/int, got {type(tp_weight).__name__}"
                )
            elif not (0.0 <= float(tp_weight) <= 1.0):
                warnings.append(
                    f"scan.thirdparty_weight must be between 0.0 and 1.0, got {tp_weight}"
                )
        cap = scan.get("sdk_findings_cap")
        if cap is not None:
            if isinstance(cap, bool) or not isinstance(cap, int):
                warnings.append(
                    f"scan.sdk_findings_cap expected int, got {type(cap).__name__}"
                )
            elif cap < 1:
                warnings.append(
                    f"scan.sdk_findings_cap must be at least 1, got {cap}"
                )
        for gkey in ("graph_max_nodes", "graph_max_edges"):
            gval = scan.get(gkey)
            if gval is not None:
                if isinstance(gval, bool) or not isinstance(gval, int):
                    warnings.append(
                        f"scan.{gkey} expected int, got {type(gval).__name__}"
                    )
                elif gval < 1:
                    warnings.append(
                        f"scan.{gkey} must be at least 1, got {gval}"
                    )
        sec = scan.get("secrets")
        if isinstance(sec, dict):
            min_ent = sec.get("min_entropy")
            if min_ent is not None:
                if isinstance(min_ent, bool) or not isinstance(min_ent, (int, float)):
                    warnings.append(
                        f"scan.secrets.min_entropy expected float/int, got {type(min_ent).__name__}"
                    )
                elif min_ent < 0.0:
                    warnings.append(
                        f"scan.secrets.min_entropy must be non-negative, got {min_ent}"
                    )
            min_len = sec.get("min_length")
            if min_len is not None:
                if isinstance(min_len, bool) or not isinstance(min_len, int):
                    warnings.append(
                        f"scan.secrets.min_length expected int, got {type(min_len).__name__}"
                    )
                elif min_len < 1:
                    warnings.append(
                        f"scan.secrets.min_length must be at least 1, got {min_len}"
                    )
            file_max = sec.get("resource_file_max_bytes")
            if file_max is not None:
                if isinstance(file_max, bool) or not isinstance(file_max, int):
                    warnings.append(
                        f"scan.secrets.resource_file_max_bytes expected int, got {type(file_max).__name__}"
                    )
                elif file_max < 1:
                    warnings.append(
                        f"scan.secrets.resource_file_max_bytes must be at least 1, got {file_max}"
                    )
            total_max = sec.get("resource_total_max_bytes")
            if total_max is not None:
                if isinstance(total_max, bool) or not isinstance(total_max, int):
                    warnings.append(
                        f"scan.secrets.resource_total_max_bytes expected int, got {type(total_max).__name__}"
                    )
                elif total_max < 1:
                    warnings.append(
                        f"scan.secrets.resource_total_max_bytes must be at least 1, got {total_max}"
                    )

    zap = cfg.get("zap")
    if isinstance(zap, dict):
        if "host" in zap:
            zhost = zap["host"]
            if isinstance(zhost, str):
                h_norm = zhost.strip().strip("[]").lower()
                if not h_norm:
                    warnings.append("invalid zap.host ''; must be loopback-only")
                elif h_norm != "localhost":
                    import ipaddress
                    try:
                        is_lb = ipaddress.ip_address(h_norm).is_loopback
                    except ValueError:
                        is_lb = False
                    if not is_lb:
                        warnings.append(
                            f"invalid zap.host '{zhost}'; must be loopback-only"
                        )
        for pkey in ("port", "proxy_port"):
            if pkey in zap:
                pval = zap[pkey]
                if not isinstance(pval, bool) and isinstance(pval, int) and not (1 <= pval <= 65535):
                    warnings.append(
                        f"zap.{pkey} must be between 1 and 65535, got {pval}"
                    )
        if "mode" in zap:
            mode = zap["mode"]
            if mode not in ("safe", "protect", "standard", "attack"):
                warnings.append(
                    f"invalid zap.mode '{mode}'; expected one of safe|protect|standard|attack"
                )
        if "scope" in zap:
            scope = zap["scope"]
            if isinstance(scope, str) and scope.strip().lower() not in ("observed",):
                warnings.append(f"invalid zap.scope '{scope}'; expected observed")

    analyzers_cfg = cfg.get("analyzers")
    if isinstance(analyzers_cfg, dict):
        mitm = analyzers_cfg.get("mitmproxy")
        if isinstance(mitm, dict):
            mmode = mitm.get("mode")
            if mmode is not None:
                if not isinstance(mmode, str) or mmode.strip().lower() not in ("", "passive", "observe", "read-only"):
                    warnings.append(
                        f"invalid analyzers.mitmproxy.mode '{mmode}'; mitmproxy is strictly passive-only"
                    )
            mhost = mitm.get("listen_host")
            if mhost is not None:
                if not isinstance(mhost, str):
                    warnings.append(
                        f"analyzers.mitmproxy.listen_host expected str, got {type(mhost).__name__}"
                    )
                else:
                    h_norm = mhost.strip().lower()
                    if h_norm and h_norm != "localhost":
                        import ipaddress
                        try:
                            is_lb = ipaddress.ip_address(h_norm).is_loopback
                        except ValueError:
                            is_lb = False
                        if not is_lb:
                            warnings.append(
                                f"invalid analyzers.mitmproxy.listen_host '{mhost}'; must be loopback-only"
                            )
        obj = analyzers_cfg.get("objection")
        if isinstance(obj, dict):
            omode = obj.get("mode")
            if omode is not None:
                if not isinstance(omode, str) or omode.strip().lower() not in ("", "attach", "spawn"):
                    warnings.append(
                        f"invalid analyzers.objection.mode '{omode}'; expected attach or spawn"
                    )
            ocmds = obj.get("commands")
            if ocmds is not None:
                if not isinstance(ocmds, list):
                    warnings.append(
                        f"analyzers.objection.commands expected list, got {type(ocmds).__name__}"
                    )
                else:
                    from .plugin_allowlists import OBJECTION_ALLOWED_COMMAND_SET

                    for item in ocmds:
                        if not isinstance(item, str) or " ".join(item.strip().lower().split()) not in OBJECTION_ALLOWED_COMMAND_SET:
                            warnings.append(
                                f"disallowed analyzers.objection.commands entry {item!r}; read-only allowlist only"
                            )
            omax = obj.get("max_findings")
            if omax is not None:
                # Accept digit-strings (e.g. "5") to mirror _positive_int in
                # objection_plugin.py, but still reject booleans/non-numeric.
                _omax_ok = False
                if isinstance(omax, bool):
                    pass
                elif isinstance(omax, int):
                    _omax_ok = omax >= 1
                elif isinstance(omax, str) and omax.strip().isdigit() and int(omax.strip()) >= 1:
                    _omax_ok = True
                if not _omax_ok:
                    warnings.append(
                        f"analyzers.objection.max_findings must be a positive integer, got {omax!r}"
                    )

    sca = cfg.get("sca")
    if isinstance(sca, dict):
        osv = sca.get("osv")
        if isinstance(osv, dict):
            enabled = osv.get("enabled")
            if enabled is not None and not isinstance(enabled, bool):
                warnings.append(f"sca.osv.enabled expected bool, got {type(enabled).__name__}")
            url = osv.get("url")
            if url is not None:
                if not isinstance(url, str):
                    warnings.append(f"sca.osv.url expected str, got {type(url).__name__}")
                elif not url.startswith("https://"):
                    warnings.append(f"sca.osv.url must be an HTTPS URL, got '{url}'")
            timeout = osv.get("timeout_sec")
            if timeout is not None:
                if isinstance(timeout, bool) or not isinstance(timeout, int):
                    warnings.append(f"sca.osv.timeout_sec expected int, got {type(timeout).__name__}")
                elif timeout < 1:
                    warnings.append(f"sca.osv.timeout_sec must be at least 1, got {timeout}")
            max_b = osv.get("max_response_bytes")
            if max_b is not None:
                if isinstance(max_b, bool) or not isinstance(max_b, int):
                    warnings.append(f"sca.osv.max_response_bytes expected int, got {type(max_b).__name__}")
                elif max_b < 1:
                    warnings.append(f"sca.osv.max_response_bytes must be at least 1, got {max_b}")
            max_d = osv.get("max_details")
            if max_d is not None:
                if isinstance(max_d, bool) or not isinstance(max_d, int):
                    warnings.append(f"sca.osv.max_details expected int, got {type(max_d).__name__}")
                elif max_d < 1:
                    warnings.append(f"sca.osv.max_details must be at least 1, got {max_d}")
            off_db = osv.get("offline_db_path")
            if off_db is not None and not isinstance(off_db, str):
                warnings.append(f"sca.osv.offline_db_path expected str, got {type(off_db).__name__}")
            off_dir = osv.get("offline_db_dir")
            if off_dir is not None and not isinstance(off_dir, str):
                warnings.append(f"sca.osv.offline_db_dir expected str, got {type(off_dir).__name__}")
            max_db_b = osv.get("max_offline_db_bytes")
            if max_db_b is not None:
                if isinstance(max_db_b, bool) or not isinstance(max_db_b, int):
                    warnings.append(f"sca.osv.max_offline_db_bytes expected int, got {type(max_db_b).__name__}")
                elif max_db_b < 1:
                    warnings.append(f"sca.osv.max_offline_db_bytes must be at least 1, got {max_db_b}")

    rep = cfg.get("report")
    if isinstance(rep, dict):
        if "confidence_weights" in rep:
            cw = rep["confidence_weights"]
            if isinstance(cw, dict):
                for band, w_val in cw.items():
                    if band not in ("confirmed", "likely", "potential"):
                        warnings.append(
                            f"unknown confidence level '{band}' in report.confidence_weights; "
                            "expected confirmed|likely|potential"
                        )
                    elif isinstance(w_val, bool) or not isinstance(w_val, (int, float)):
                        warnings.append(
                            f"report.confidence_weights.{band} expected float/int, got {type(w_val).__name__}"
                        )
                    elif not (0.0 <= float(w_val) <= 1.0):
                        warnings.append(
                            f"report.confidence_weights.{band} must be between 0.0 and 1.0, got {w_val}"
                        )
        if "dynamic_arbitration" in rep:
            da = rep["dynamic_arbitration"]
            if not isinstance(da, bool):
                warnings.append(
                    f"report.dynamic_arbitration expected bool, got {type(da).__name__}"
                )
        if "correlation" in rep:
            corr = rep["correlation"]
            if not isinstance(corr, bool):
                warnings.append(
                    f"report.correlation expected bool, got {type(corr).__name__}"
                )
        if "evidence_locations" in rep:
            el = rep["evidence_locations"]
            if isinstance(el, bool) or not isinstance(el, int) or el <= 0:
                warnings.append(
                    f"report.evidence_locations expected positive integer, got {el!r}"
                )
        if "baseline_v2" in rep:
            bv2 = rep["baseline_v2"]
            if not isinstance(bv2, bool):
                warnings.append(
                    f"report.baseline_v2 expected bool, got {type(bv2).__name__}"
                )

    cache_cfg = cfg.get("cache")
    if isinstance(cache_cfg, dict):
        max_ent = cache_cfg.get("max_entries")
        if max_ent is not None:
            if isinstance(max_ent, bool) or not isinstance(max_ent, int):
                warnings.append(f"cache.max_entries expected int, got {type(max_ent).__name__}")
            elif max_ent < 0:
                warnings.append(f"cache.max_entries must be non-negative, got {max_ent}")
        max_b = cache_cfg.get("max_bytes")
        if max_b is not None:
            if isinstance(max_b, bool) or not isinstance(max_b, int):
                warnings.append(f"cache.max_bytes expected int, got {type(max_b).__name__}")
            elif max_b < 0:
                warnings.append(f"cache.max_bytes must be non-negative, got {max_b}")

    budgets_cfg = cfg.get("budgets")
    if isinstance(budgets_cfg, dict):
        for stage_k, budget_v in budgets_cfg.items():
            if stage_k not in KNOWN_CONFIG_SCHEMA["budgets"]:
                continue
            if isinstance(budget_v, bool) or not isinstance(budget_v, (int, float)):
                warnings.append(
                    f"budgets.{stage_k} expected number, got {type(budget_v).__name__}"
                )
            elif float(budget_v) <= 0.0:
                warnings.append(f"budgets.{stage_k} must be positive, got {budget_v}")

    scan_cfg = cfg.get("scan")
    if isinstance(scan_cfg, dict):
        xplat_cfg = scan_cfg.get("crossplatform")
        if isinstance(xplat_cfg, dict):
            for xk in ("max_file_bytes", "max_total_bytes", "chunk_bytes", "max_decompressed_bytes"):
                if xk in xplat_cfg and xplat_cfg[xk] is not None:
                    xv = xplat_cfg[xk]
                    if isinstance(xv, bool) or not isinstance(xv, int) or xv <= 0:
                        warnings.append(
                            f"scan.crossplatform.{xk} expected positive integer, got {xv!r}"
                        )

    dyn_cfg = cfg.get("dynamic")
    if isinstance(dyn_cfg, dict):
        if "exercise" in dyn_cfg and dyn_cfg["exercise"] is not None:
            ex_mode = dyn_cfg["exercise"]
            if isinstance(ex_mode, str) and ex_mode.strip().lower() not in ("none", "components", "ui", "full"):
                warnings.append(
                    f"invalid dynamic.exercise '{ex_mode}'; expected one of none|components|ui|full (falling back to 'none')"
                )
        for dkey, dmin, dmax in (
            ("exercise_max_components", 1, 200),
            ("exercise_ui_steps", 0, 100),
            ("exercise_monkey_events", 0, 500),
        ):
            if dkey in dyn_cfg and dyn_cfg[dkey] is not None:
                dval = dyn_cfg[dkey]
                if isinstance(dval, bool) or not isinstance(dval, int):
                    pass
                elif dval < dmin:
                    warnings.append(
                        f"dynamic.{dkey} must be at least {dmin}, got {dval} (falling back to default)"
                    )
                elif dval > dmax:
                    warnings.append(
                        f"dynamic.{dkey} must be at most {dmax}, got {dval} (will be capped at {dmax})"
                    )

    for w in warnings:
        warn(f"config schema warning: {w}")

    return warnings


DEFAULT_FRIDA_HOOKS: list[str] = [
    "01_crypto",
    "02_storage",
    "03_network",
    "04_ssl",
    "05_root",
    "06_webview",
    "07_ipc",
    "08_logs",
    "09_emulator",
    "10_privacy",
    "11_deviceprivacy",
    "12_sqlite",
    "13_provider_file",
    "14_ui_capture",
    "15_native_load",
    "16_analytics",
]


def load_config(path: Path | str | None = None) -> Config:
    global CONFIG
    load_env()
    cfg_path = Path(path) if path else AUDIT / "config.json"
    defaults = {
        "paths": {"apks": "apks", "work": "work", "reports": "reports"},
        "tools": {},
        "device": {"preference": "emulator", "emulator_default": "Root",
                   "install_flags": "-r -t"},
        "mobsf": {"enabled": False, "api_key_env": "MOBSF_API_KEY",
                  "image": "opensecurity/mobile-security-framework-mobsf:latest",
                  "data_dir": ".mobsf", "startup_timeout_sec": 180},
        "zap": {"port": 8090, "proxy_port": 8090, "mode": "safe", "scope": "observed"},
        "sca": {
            "include_dex_fingerprints": True,
            "osv": {
                "enabled": False,
                "url": "https://api.osv.dev/v1/querybatch",
                "timeout_sec": 10,
                "max_response_bytes": 5242880,
                "max_details": 50,
                "offline_db_path": "",
            }
        },
        "sbom": {
            "enabled": True,
            "spdx": True,
            "include_dex_fingerprints": True,
            "dex_max_entry_bytes": 67108864,
            "dex_max_total_bytes": 134217728,
            "dex_max_entries": 40,
        },
        "frida": {"checksums": {}, "hooks": list(DEFAULT_FRIDA_HOOKS)},
        "scan": {
            "skip_thirdparty_paths": [],
            "thirdparty_weight": 0.5,
            "include_sdk_scan": False,
            "sdk_findings_cap": 20,
            "graph_enabled": True,
            "graph_max_nodes": 500,
            "graph_max_edges": 2000,
            "secrets": {
                "min_entropy": 3.5,
                "min_length": 16,
                "resource_file_max_bytes": 2097152,
                "resource_total_max_bytes": 20971520,
            },
        },
        "native": {"enabled": True},
        "analyzers": {
            "apkid": {"enabled": True, "timeout_sec": 60},
            "osv_scanner": {
                "enabled": False,
                "binary": "osv-scanner",
                "offline_db_dir": "",
                "max_db_bytes": 2147483648,
                "timeout_sec": 120,
            },
            "semgrep": {
                "enabled": False,
                "binary": "semgrep",
                "rules_dir": "audit/plugins/semgrep/rules",
                "max_output_bytes": 16777216,
                "timeout_sec": 180,
            },
            "androguard": {
                "enabled": False,
                "python_bin": "",
                "max_output_bytes": 16777216,
                "max_findings": 500,
                "skip_thirdparty": True,
                "timeout_sec": 180,
            },
            "rizin": {
                "enabled": False,
                "binary": "rizin",
                "skip_thirdparty": True,
                "max_so_bytes": 100663296,
                "max_total_bytes": 268435456,
                "max_libraries": 40,
                "max_output_bytes": 16777216,
                "max_findings": 500,
                "timeout_sec": 180,
            },
            "exodus": {
                "enabled": False,
                "trackers_file": "",
                "match_network_signatures": False,
                "scan_workdir_sources": "auto",
                "max_db_bytes": 16777216,
                "max_dex_entry_bytes": 67108864,
                "max_dex_total_bytes": 268435456,
                "max_dex_entries": 40,
                "max_source_files": 50000,
                "max_findings": 500,
                "timeout_sec": 120,
            },
            "syft": {
                "enabled": False,
                "binary": "syft",
                "export_cyclonedx": True,
                "max_apk_bytes": 536870912,
                "max_output_bytes": 33554432,
                "max_findings": 500,
                "timeout_sec": 180,
            },
            "r2frida": {
                "enabled": False,
                "binary": "r2",
                "package": "",
                "serial": "",
                "mode": "spawn",
                "include_system_libs": False,
                "max_output_bytes": 16777216,
                "max_findings": 500,
                "timeout_sec": 180,
            },
            "mitmproxy": {
                "enabled": False,
                "binary": "mitmdump",
                "mode": "passive",
                "capture_file": "",
                "listen_host": "127.0.0.1",
                "listen_port": 8081,
                "duration_sec": 30,
                "serial": "",
                "package": "",
                "max_file_bytes": 67108864,
                "max_output_bytes": 16777216,
                "max_findings": 500,
                "timeout_sec": 180,
            },
            "objection": {
                "enabled": False,
                "binary": "objection",
                "mode": "attach",
                "session_file": "",
                "serial": "",
                "package": "",
                "commands": [
                    "env",
                    "android keystore list",
                    "android hooking list activities",
                    "android hooking list services",
                    "android hooking list receivers",
                    "memory list modules",
                ],
                "command_timeout_sec": 25,
                "max_file_bytes": 16777216,
                "max_output_bytes": 16777216,
                "max_findings": 500,
                "timeout_sec": 180,
            },
            "flowdroid": {
                "enabled": False,
                "binary": "",
                "jar": "",
                "flowspec": "audit/data/flowspec.json",
                "max_output_bytes": 33554432,
                "max_findings": 200,
                "timeout_sec": 300,
            },
            "capa": {
                "enabled": False,
                "analyst_mode": False,
                "binary": "capa",
                "max_libraries": 10,
                "max_output_bytes": 16777216,
                "max_findings": 300,
                "timeout_sec": 600,
            },
            "ghidra": {
                "enabled": False,
                "analyst_mode": False,
                "binary": "analyzeHeadless",
                "ghidra_home": "",
                "max_libraries": 5,
                "max_output_bytes": 33554432,
                "max_findings": 300,
                "timeout_sec": 600,
            },
        },
        "plugins": {
            "allow_network": False,
            "inherit_env": False,
            "ai": {"allow_remote": False},
        },
        "ai": {
            "enabled": False,
            "provider": "ollama",
            "binary": "ollama",
            "model": "",
            "endpoint": "http://127.0.0.1:11434",
            "timeout_sec": 120,
            "max_leads": 10,
            "max_prompt_chars": 4000,
        },
        "dynamic": {
            "surface_unmatched_events": False,
            "uninstall_after": True,
            "enable_child_gating": True,
            "clear_data": True,
            "exercise": "none",
            "exercise_max_components": 25,
            "exercise_ui_steps": 15,
            "exercise_monkey_events": 25,
        },
        "ios": {
            "enable_optional_tools": False,
        },
        "cache": {
            "enabled": True,
            "max_entries": 20,
            "max_bytes": 2147483648,
        },
        "budgets": {k: int(v) if float(v).is_integer() else v for k, v in DEFAULT_STAGE_BUDGETS.items()},
        "report": {
            "stale_after_days": 30,
            "confidence_weights": {"confirmed": 1.0, "likely": 0.75, "potential": 0.35},
            "dynamic_arbitration": True,
            "correlation": True,
            "evidence_locations": 15,
            "baseline_v2": True,
            "history_enabled": False,
        },
    }
    cfg = Config(json.loads(json.dumps(defaults)))
    if cfg_path.exists():
        try:
            file_data = json.loads(cfg_path.read_text(encoding="utf-8"))
            _deep_merge(cfg, file_data)
            # If the loaded config overrides zap.port without specifying
            # zap.proxy_port, keep proxy_port aligned with zap.port because
            # ZAP's mainProxy serves both API and proxy on one port by default.
            if (
                isinstance(file_data, dict)
                and isinstance(file_data.get("zap"), dict)
                and "port" in file_data["zap"]
                and "proxy_port" not in file_data["zap"]
                and isinstance(cfg.get("zap"), dict)
            ):
                port_val = file_data["zap"]["port"]
                if not isinstance(port_val, bool) and isinstance(port_val, int) and 1 <= port_val <= 65535:
                    cfg["zap"]["proxy_port"] = port_val
        except (OSError, ValueError) as exc:
            warn(f"cannot read {cfg_path}: {exc}; using defaults")
    validate_config(cfg)
    global CONFIG
    CONFIG.clear()
    CONFIG.update(cfg)
    return cfg


def P(rel: str) -> Path:
    """Resolve a path relative to project root."""
    p = Path(rel)
    return p if p.is_absolute() else ROOT / p


def baseline_path() -> Path:
    """Accepted-risk suppressions (tracked config, no secrets by policy)."""
    return AUDIT / "baseline.json"


def parse_iso_date(value) -> datetime.date | None:
    """Parse a ``YYYY-MM-DD`` (or ISO-8601 datetime prefix) string into a date."""
    if isinstance(value, datetime.datetime):
        return value.date()
    if isinstance(value, datetime.date):
        return value
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    head = raw[:10]
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", head):
        return None
    try:
        return datetime.date.fromisoformat(head)
    except ValueError:
        return None


def check_rule_id_typos(
    entries: list[dict],
    known_rules: set[str] | frozenset[str] | None,
) -> list[str]:
    """Return warning messages for baseline entries with unknown ``rule_id`` values."""
    if not known_rules:
        return []
    known_lower = {str(kr).lower(): str(kr) for kr in known_rules}
    known_upper = [str(kr).upper() for kr in known_rules]
    warnings: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        rid = str(entry.get("rule_id") or "").strip()
        if rid and rid not in known_rules and rid.lower() not in known_lower and not rid.upper().startswith("ZAP-"):
            suggestion = difflib.get_close_matches(rid.upper(), known_upper, n=1, cutoff=0.6)
            hint = f"; did you mean '{known_lower.get(suggestion[0].lower(), suggestion[0])}'?" if suggestion else ""
            warnings.append(f"baseline entry unknown rule_id '{rid}'{hint}")
    return warnings


def validate_baseline_data(
    data,
    *,
    known_rules: set[str] | frozenset[str] | None = None,
    today: datetime.date | str | None = None,
) -> list[str]:
    """Validate parsed baseline JSON data and return advisory warning messages.

    Checks root structure, schema version, per-entry scope keys, ``expires``
    dates, and optional ``rule_id`` membership against ``known_rules`` (with
    close-match typo suggestions).
    """
    warnings: list[str] = []
    if not isinstance(data, dict):
        return ["baseline root must be a JSON object"]

    ver = data.get("version", 1)
    if isinstance(ver, bool) or not isinstance(ver, int) or ver not in (1, 2):
        warnings.append(f"unsupported baseline version {ver!r}; expected 1 or 2")

    entries = data.get("suppressions")
    if entries is None:
        return warnings
    if not isinstance(entries, list):
        warnings.append("baseline 'suppressions' must be a JSON array")
        return warnings

    if today is not None:
        ref_date = parse_iso_date(today)
        if ref_date is None:
            warnings.append(f"invalid 'today' date {today!r}; falling back to current date for expiry checks")
            ref_date = datetime.date.today()
    else:
        ref_date = datetime.date.today()

    valid_entries: list[dict] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            warnings.append(f"baseline entry [{idx}] must be an object, got {type(entry).__name__}")
            continue
        fid = str(entry.get("finding_id") or "").strip()
        rid = str(entry.get("rule_id") or "").strip()
        ent = entry.get("entity")
        if not fid and not rid:
            if ent is not None and str(ent).strip():
                warnings.append(
                    f"baseline entry [{idx}] has 'entity' without 'finding_id' or 'rule_id' (ignored)"
                )
            else:
                warnings.append(f"baseline entry [{idx}] missing 'finding_id' and 'rule_id'")
            continue

        if ent is not None and isinstance(ent, dict) and not str(ent.get("id") or "").strip():
            warnings.append(f"baseline entry [{idx}] has 'entity' object without 'id'")

        valid_entries.append(entry)

        if not fid and not ent and rid:
            warnings.append(
                f"baseline entry [{idx}] for '{rid}' uses legacy rule-wide scope "
                "(legacy_scope=true); migrate to finding_id or entity scope"
            )

        exp_raw = entry.get("expires")
        if exp_raw is not None and str(exp_raw).strip() != "":
            exp_date = parse_iso_date(exp_raw)
            if exp_date is None:
                warnings.append(f"baseline entry [{idx}] invalid expires date '{exp_raw}'; expected YYYY-MM-DD")
            elif ref_date > exp_date:
                label = fid or rid or f"[{idx}]"
                warnings.append(f"baseline entry '{label}' expired on {exp_date.isoformat()} (not applied)")

    warnings.extend(check_rule_id_typos(valid_entries, known_rules))
    return warnings


def apks_dir(cfg: Config | dict | None = None) -> Path:
    c = as_config(cfg)
    return P(c.get("paths.apks", "apks"))


def _is_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path, prefix=".write_test_", delete=True):
            pass
        return True
    except (OSError, PermissionError):
        return False


_FALLBACK_DIRS: dict[str, Path] = {}
_TEMP_DIRS: set[Path] = set()


@contextmanager
def temp_dir(prefix: str = "secaudit-tmp-"):
    """Create a private (mode 0700) temporary directory and clean it up on exit."""
    d = Path(tempfile.mkdtemp(prefix=prefix, dir=tempfile.gettempdir()))
    _TEMP_DIRS.add(d)
    try:
        yield d
    finally:
        _TEMP_DIRS.discard(d)
        shutil.rmtree(d, ignore_errors=True)


def cleanup_temp_dirs(include_empty_fallbacks: bool = True) -> int:
    """Clean up process-owned ephemeral SecAudit temporary directories safely.

    Removes registered scratch directories in ``_TEMP_DIRS`` (never following
    symlinks).  Fallback ``work``/``reports`` directories in ``_FALLBACK_DIRS``
    are only removed when ``include_empty_fallbacks`` is true and the directory
    is empty, so generated reports and artefacts in unwritable-workspace
    environments are preserved and other concurrent processes are never touched.
    """
    removed = 0
    for path in list(_TEMP_DIRS):
        _TEMP_DIRS.discard(path)
        if path.exists() and not path.is_symlink():
            shutil.rmtree(path, ignore_errors=True)
            if not path.exists():
                removed += 1

    if include_empty_fallbacks:
        for kind, path in list(_FALLBACK_DIRS.items()):
            try:
                if path.is_dir() and not path.is_symlink() and not any(path.iterdir()):
                    path.rmdir()
                    _FALLBACK_DIRS.pop(kind, None)
                    removed += 1
            except OSError:
                pass

    return removed


atexit.register(cleanup_temp_dirs)


def _check_dir_ownership(path: Path) -> None:
    if path.exists() and hasattr(os, "getuid"):
        uid = os.getuid()
        if uid != 0:
            try:
                stat_info = path.stat()
                if stat_info.st_uid != uid:
                    die(f"refusing to use foreign-owned directory: {path} "
                        f"(owned by UID {stat_info.st_uid}, current UID {uid})")
            except OSError:
                pass


def _resolve_fallback_dir(kind: str, original: Path) -> Path:
    if kind in _FALLBACK_DIRS:
        return _FALLBACK_DIRS[kind]

    tmp = tempfile.gettempdir()
    fallback = Path(tempfile.mkdtemp(prefix=f"secaudit-{kind}-", dir=tmp))
    try:
        os.chmod(fallback, 0o700)
    except OSError:
        pass
    warn(f"unwritable {kind} directory '{original}', falling back to '{fallback}' (mode 0700)")

    if original.exists() and not (fallback / ".seeded").exists():
        try:
            for item in original.iterdir():
                dest = fallback / item.name
                if not dest.exists():
                    if item.is_dir():
                        shutil.copytree(str(item), str(dest))
                    else:
                        shutil.copy2(str(item), str(dest))
            (fallback / ".seeded").touch()
        except Exception:
            pass

    _FALLBACK_DIRS[kind] = fallback
    return fallback


def work_dir(cfg: Config | dict | None = None) -> Path:
    env_path = os.environ.get("SECAUDIT_WORK_DIR")
    if env_path:
        d = Path(env_path)
    else:
        c = as_config(cfg)
        d = P(c.get("paths.work", "work"))

    if d.exists():
        _check_dir_ownership(d)

    if _is_writable(d):
        return d

    return _resolve_fallback_dir("work", d)


def reports_dir(cfg: Config | dict | None = None) -> Path:
    env_path = os.environ.get("SECAUDIT_REPORTS_DIR")
    if env_path:
        d = Path(env_path)
    else:
        c = as_config(cfg)
        d = P(c.get("paths.reports", "reports"))

    if d.exists():
        _check_dir_ownership(d)

    if _is_writable(d):
        return d

    return _resolve_fallback_dir("reports", d)


def get_android_sdk(cfg: Config | dict | None = None) -> Path | None:
    """Find Android SDK root directory."""
    candidates = []
    c = as_config(cfg)
    cfg_sdk = c.get("tools.android_sdk")
    if cfg_sdk:
        candidates.append(Path(cfg_sdk))
    for env_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(env_var)
        if val:
            candidates.append(Path(val))
    candidates.extend([
        Path.home() / "Android" / "Sdk",
        Path.home() / "Apps" / "Android" / "sdk",
        Path("/opt/android-sdk"),
        Path("/usr/lib/android-sdk"),
    ])
    for cand in candidates:
        if cand.exists() and (cand / "build-tools").exists():
            return cand
    for cand in candidates:
        if cand.exists():
            return cand
    return None


def find_sdk_tool(tool_name: str, cfg: Config | dict | None = None) -> str | None:
    """Find an Android SDK build-tools binary (e.g. apksigner, aapt, aapt2, zipalign, emulator)."""
    c = as_config(cfg)
    cfg_val = c.get(f"tools.{tool_name}")
    if not cfg_val and c is not CONFIG:
        cfg_val = CONFIG.get(f"tools.{tool_name}")
    if cfg_val and Path(cfg_val).exists():
        return str(Path(cfg_val).resolve())

    sys_path = which(tool_name)
    if sys_path:
        return sys_path

    sdk = get_android_sdk(cfg=c)
    if sdk:
        bt = sdk / "build-tools"
        if bt.exists():
            matches = sorted(bt.glob(f"*/{tool_name}"), reverse=True)
            if matches:
                return str(matches[0])
        for sub in ("platform-tools", "cmdline-tools/latest/bin", "emulator"):
            cand = sdk / sub / tool_name
            if cand.exists():
                return str(cand)

    return None


def _is_safe_slug(slug: str) -> bool:
    """Validate that a directory slug is a single non-dot path component."""
    if not isinstance(slug, str) or not slug:
        return False
    if "/" in slug or "\\" in slug or slug in (".", "..") or slug.startswith("."):
        return False
    return True


def work_index_path(
    workdir: Path | str | None = None,
    *,
    cfg: Config | dict | None = None,
) -> Path:
    """Return path to ``work/index.json`` mapping resolved APK paths to package slugs."""
    wd = Path(workdir) if workdir is not None else work_dir(cfg=cfg)
    return wd / "index.json"


def _read_work_index_unlocked(index_file: Path) -> dict[str, str]:
    data = read_json(index_file)
    if not isinstance(data, dict):
        return {}
    raw_entries = data.get("entries") if isinstance(data.get("entries"), dict) else None
    if raw_entries is None:
        if "version" in data or "entries" in data:
            return {}
        raw_entries = data
    out: dict[str, str] = {}
    for k, v in raw_entries.items():
        if isinstance(k, str) and isinstance(v, str) and k and _is_safe_slug(v):
            out[k] = v
    return out


def load_work_index(
    workdir: Path | str | None = None,
    *,
    cfg: Config | dict | None = None,
) -> dict[str, str]:
    """Read ``work/index.json`` safely, returning ``{}`` when absent or corrupt."""
    index_file = work_index_path(workdir, cfg=cfg)
    if not index_file.is_file():
        return {}
    return _read_work_index_unlocked(index_file)


def update_work_index(
    apk: Path | str,
    target_dir: Path | str,
    *,
    workdir: Path | str | None = None,
    cfg: Config | dict | None = None,
) -> Path | None:
    """Record ``resolved_apk_path -> slug`` in ``work/index.json`` atomically."""
    slug = Path(target_dir).name
    if not _is_safe_slug(slug):
        return None
    wd = Path(workdir) if workdir is not None else work_dir(cfg=cfg)
    wd.mkdir(parents=True, exist_ok=True)
    index_file = wd / "index.json"
    apk_p = str(Path(apk).resolve())
    with _locked_op(wd / ".index.lock", _INDEX_LOCK):
        entries = _read_work_index_unlocked(index_file) if index_file.is_file() else {}
        entries[apk_p] = slug
        _atomic_write_json(
            index_file,
            {"version": 1, "entries": dict(sorted(entries.items())), "updated_at": now_iso()},
        )
    return index_file


def remove_work_index_entry(
    apk: Path | str | None = None,
    *,
    slug: str | None = None,
    workdir: Path | str | None = None,
    cfg: Config | dict | None = None,
) -> None:
    """Remove stale entry/entries matching ``apk`` or ``slug`` from ``work/index.json``."""
    wd = Path(workdir) if workdir is not None else work_dir(cfg=cfg)
    index_file = wd / "index.json"
    if not index_file.is_file():
        return
    apk_p = str(Path(apk).resolve()) if apk is not None else None
    with _locked_op(wd / ".index.lock", _INDEX_LOCK):
        entries = _read_work_index_unlocked(index_file)
        if not entries:
            return
        updated = {
            k: v for k, v in entries.items()
            if (apk_p is None or k != apk_p) and (slug is None or v != slug)
        }
        if len(updated) != len(entries):
            _atomic_write_json(
                index_file,
                {"version": 1, "entries": dict(sorted(updated.items())), "updated_at": now_iso()},
            )


def cache_config(cfg: Config | dict | None = None) -> dict[str, int | bool]:
    """Return normalized cache settings (enabled, max_entries, max_bytes)."""
    c = as_config(cfg)
    raw = c.get("cache")
    if not isinstance(raw, dict):
        raw = {}
    enabled = raw.get("enabled", True)
    enabled = bool(enabled) if isinstance(enabled, bool) else True

    def _non_neg_int(val, default: int) -> int:
        if isinstance(val, bool) or val is None:
            return default
        try:
            parsed = int(val)
            return parsed if parsed >= 0 else default
        except (TypeError, ValueError):
            return default

    return {
        "enabled": enabled,
        "max_entries": _non_neg_int(raw.get("max_entries"), 20),
        "max_bytes": _non_neg_int(raw.get("max_bytes"), 2147483648),
    }


def cache_dir(cfg: Config | dict | None = None) -> Path:
    """Return the content-addressed artefact cache root ``work/.cache``."""
    return work_dir(cfg=cfg) / ".cache"


def _tool_version_fast(tool_name: str, cfg: Config | dict | None = None) -> str:
    """Resolve tool version metadata cleanly without paying cold JVM startup costs."""
    manifest = read_json(AUDIT / "tool_versions.json")
    manifest_map = manifest if isinstance(manifest, dict) else {}

    cfg_key = "dependency_check" if tool_name == "dependency-check" else tool_name
    raw_path = tool(cfg_key, cfg=cfg)
    p = Path(raw_path)

    if tool_name == "apktool":
        if p.is_file():
            try:
                with zipfile.ZipFile(p) as z:
                    if "apktool.properties" in z.namelist():
                        props = z.read("apktool.properties").decode("utf-8", errors="replace")
                        m = re.search(r"^\s*application\.version\s*=\s*(.+?)\s*$", props, re.M)
                        if m and m.group(1):
                            return m.group(1).strip()
            except Exception:
                pass
            try:
                if p.stat().st_size <= 2_000_000:
                    return f"sha256:{sha256_file(p)[:16]}"
            except OSError:
                pass
        return str(manifest_map.get("apktool") or "unavailable")

    if tool_name == "jadx":
        lib_dir = p.parent.parent / "lib"
        if lib_dir.is_dir():
            for jar in sorted(lib_dir.glob("jadx-*.jar")):
                m = re.match(r"^jadx-([0-9][A-Za-z0-9._-]*?)(?:-all)?\.jar$", jar.name)
                if m:
                    return m.group(1)
        if p.is_file():
            try:
                if p.stat().st_size <= 2_000_000:
                    return f"sha256:{sha256_file(p)[:16]}"
            except OSError:
                pass
        return str(manifest_map.get("jadx") or "unavailable")

    if tool_name in manifest_map:
        return str(manifest_map[tool_name])
    if p.is_file():
        try:
            if p.stat().st_size <= 2_000_000:
                return f"sha256:{sha256_file(p)[:16]}"
        except OSError:
            pass
    return "unavailable"


def resolve_tool_versions(
    cfg: Config | dict | None = None,
    *,
    tools: tuple[str, ...] = ("apktool", "jadx"),
) -> dict[str, str]:
    """Return a deterministic mapping of tool names to resolved version strings."""
    return {name: _tool_version_fast(name, cfg=cfg) for name in tools}


def compute_cache_key(
    *,
    apk_sha256: str,
    tool_versions: dict[str, str] | None = None,
    analyzer_version: str = "",
    extra: dict | None = None,
) -> str:
    """Build content-addressed cache key from APK SHA-256, tool versions, and analyzer version."""
    sha_norm = str(apk_sha256 or "").strip().lower()
    payload: dict = {
        "apk_sha256": sha_norm,
        "tool_versions": {str(k): str(v) for k, v in sorted((tool_versions or {}).items())},
        "analyzer_version": str(analyzer_version or "").strip(),
    }
    if extra is not None:
        payload["extra"] = extra
    composite = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    prefix = re.sub(r"[^0-9a-f]", "", sha_norm)[:16] or "unknown"
    return f"{prefix}_{composite[:24]}"


def _cache_tree_size(path: Path) -> int:
    total = 0
    if not path.is_dir():
        return 0
    for item in path.rglob("*"):
        try:
            if item.is_file() and not item.is_symlink():
                total += item.stat().st_size
        except OSError:
            continue
    return total


def touch_cache_entry(entry_dir: Path) -> None:
    """Update LRU last-accessed metadata on an existing cache entry."""
    entry = Path(entry_dir)
    if not entry.is_dir():
        return
    meta_path = entry / "meta.json"
    with cache_lock(entry.parent):
        meta = read_json(meta_path)
        now_ns = _next_lru_ns(entry.parent)
        if isinstance(meta, dict):
            meta["last_accessed_at"] = now_iso()
            meta["last_accessed_ns"] = now_ns
            _atomic_write_json(meta_path, meta)
        try:
            os.utime(entry, None)
        except OSError:
            pass


def _next_lru_ns(cache_root: Path) -> int:
    """Return a strictly increasing nanosecond timestamp across entries in ``cache_root``."""
    now_ns = time.time_ns()
    max_seen = 0
    if cache_root.is_dir():
        for d in cache_root.iterdir():
            if not d.is_dir() or d.name.startswith("."):
                continue
            meta = read_json(d / "meta.json")
            if isinstance(meta, dict) and isinstance(meta.get("last_accessed_ns"), int):
                if meta["last_accessed_ns"] > max_seen:
                    max_seen = meta["last_accessed_ns"]
    return max(now_ns, max_seen + 1)


def _evict_cache_lru_unlocked(
    root: Path,
    *,
    max_entries: int,
    max_bytes: int,
    preserve: set[str] | None = None,
) -> list[str]:
    if not root.is_dir():
        return []
    keep_keys = set(preserve or ())
    records: list[tuple[int, str, int, Path]] = []
    for d in sorted(root.iterdir()):
        if not d.is_dir() or d.name.startswith("."):
            continue
        meta = read_json(d / "meta.json")
        if isinstance(meta, dict) and isinstance(meta.get("last_accessed_ns"), int):
            atime_ns = meta["last_accessed_ns"]
        else:
            try:
                atime_ns = d.stat().st_mtime_ns
            except OSError:
                atime_ns = 0
        if isinstance(meta, dict) and isinstance(meta.get("size_bytes"), int) and meta["size_bytes"] >= 0:
            sz = meta["size_bytes"]
        else:
            sz = _cache_tree_size(d)
        records.append((atime_ns, d.name, sz, d))

    records.sort(key=lambda r: (r[0], r[1]))
    total_count = len(records)
    total_bytes = sum(r[2] for r in records)
    evicted: list[str] = []

    for _, name, sz, path in records:
        if total_count <= max_entries and total_bytes <= max_bytes:
            break
        if name in keep_keys:
            continue
        trash = root / f".tmp_evict_{name}_{os.getpid()}_{threading.get_ident()}"
        try:
            os.replace(str(path), str(trash))
            shutil.rmtree(trash, ignore_errors=True)
        except OSError:
            shutil.rmtree(path, ignore_errors=True)
        evicted.append(name)
        total_count -= 1
        total_bytes = max(0, total_bytes - sz)
    return evicted


def evict_cache_lru(
    cache_root: Path | None = None,
    *,
    cfg: Config | dict | None = None,
    preserve: set[str] | None = None,
) -> list[str]:
    """Enforce configured LRU entry count and byte caps under ``work/.cache``."""
    cc = cache_config(cfg=cfg)
    root = Path(cache_root) if cache_root is not None else cache_dir(cfg=cfg)
    with cache_lock(root, cfg=cfg):
        return _evict_cache_lru_unlocked(
            root,
            max_entries=int(cc["max_entries"]),
            max_bytes=int(cc["max_bytes"]),
            preserve=preserve,
        )


def clear_cache(
    cache_root: Path | None = None,
    *,
    apk_sha256s: set[str] | None = None,
    cfg: Config | dict | None = None,
) -> int:
    """Delete cached entries (all when ``apk_sha256s`` is None, or matching APKs) and return freed bytes."""
    root = Path(cache_root) if cache_root is not None else cache_dir(cfg=cfg)
    if not root.is_dir():
        return 0
    freed = 0
    with cache_lock(root, cfg=cfg):
        if apk_sha256s is None:
            freed = _cache_tree_size(root)
            shutil.rmtree(root, ignore_errors=True)
            return freed
        targets = {s.strip().lower() for s in apk_sha256s if s}
        if not targets:
            return 0
        for d in sorted(root.iterdir()):
            if not d.is_dir() or d.name.startswith("."):
                continue
            meta = read_json(d / "meta.json")
            entry_sha = str((meta or {}).get("apk_sha256") or "").strip().lower()
            prefix_match = any(d.name.startswith(t[:16] + "_") for t in targets)
            if entry_sha in targets or (meta is None and prefix_match):
                freed += _cache_tree_size(d)
                shutil.rmtree(d, ignore_errors=True)
    return freed


def workdir_for(apk, cfg: Config | dict | None = None, *, update_index: bool = True) -> Path:
    """Canonical per-APK work directory.

    Looks up ``work/index.json`` first for O(1) resolution when a verified
    ``apk.path`` mapping is present, and falls back cleanly to on-disk
    ``apk.path`` markers, ``inventory.json`` package metadata, and stem
    resolution when the index is absent, corrupt, unverified, or stale.
    """
    apk_path_obj = Path(apk).resolve()
    apk_p = str(apk_path_obj)
    wd = work_dir(cfg=cfg)
    if wd.exists():
        try:
            rel_parts = apk_path_obj.relative_to(wd.resolve()).parts
        except ValueError:
            rel_parts = ()
        if (
            len(rel_parts) == 3
            and _is_safe_slug(rel_parts[0])
            and (
                (rel_parts[1] == "aab_extract" and (apk_path_obj.parent / "aab_meta.json").is_file())
                or (rel_parts[1] == "gadget" and (apk_path_obj.parent / "gadget.json").is_file())
            )
        ):
            return wd / rel_parts[0]
    if not wd.exists():
        return wd / slugify(Path(apk).stem)

    # 0. O(1) index lookup (verified against apk.path marker ownership)
    index_entries = load_work_index(wd, cfg=cfg)
    indexed_slug = index_entries.get(apk_p)
    if indexed_slug and _is_safe_slug(indexed_slug):
        cand = wd / indexed_slug
        marker = cand / "apk.path"
        if cand.is_dir() and marker.is_file():
            try:
                if marker.read_text(errors="replace").strip() == apk_p:
                    return cand
            except OSError:
                pass

    # 1. explicit apk.path markers
    for d in sorted(wd.iterdir()):
        if not d.is_dir() or d.name.startswith("."):
            continue
        marker = d / "apk.path"
        if marker.is_file():
            try:
                marker_txt = marker.read_text(errors="replace").strip()
            except OSError:
                continue
            if marker_txt == apk_p:
                if update_index:
                    try:
                        update_work_index(apk, d, workdir=wd, cfg=cfg)
                    except OSError:
                        pass
                return d

    # 2. inventory in a stem dir telling us the package
    stem = slugify(Path(apk).stem)
    for cand in (wd / stem,):
        inv = read_json(cand / "inventory.json")
        if inv and inv.get("package"):
            pkg_dir = wd / slugify(inv["package"])
            if (pkg_dir / "static.json").exists() or (pkg_dir / "findings.all.json").exists():
                return pkg_dir
            if pkg_dir.exists():
                return pkg_dir

    # 3. a dir whose inventory package slug matches the stem
    for d in sorted(wd.iterdir()):
        if not d.is_dir() or d.name.startswith("."):
            continue
        inv = read_json(d / "inventory.json")
        if inv and inv.get("package") and (slugify(inv["package"]) == stem or d.name == stem):
            return d

    # 4. stem dir if it holds anything
    if (wd / stem).exists():
        return wd / stem
    return wd / stem


def _committed_tool_paths() -> dict[str, str]:
    """Tool paths declared by the committed ``audit/config.json``.

    The module-level ``CONFIG`` is only populated by ``load_config()``, so a
    caller that passes a partial config (or none at all) must still resolve the
    vendored tools instead of falling back to a bare command name. The file is
    re-read on every call (it is small) so a changed or unreadable config can
    never poison resolution for the rest of the process; ``read_json`` swallows
    every read/parse failure and yields no defaults in that case.
    """
    data = read_json(AUDIT / "config.json", {})
    tools = data.get("tools") if isinstance(data, dict) else None
    if not isinstance(tools, dict):
        return {}
    return {
        str(k): str(v).strip()
        for k, v in tools.items()
        if isinstance(v, str) and v.strip()
    }


def _configured_tool(cfg: Config | dict, name: str) -> tuple[bool, str]:
    """Return ``(key_present, value)`` for ``tools.<name>`` in one config layer.

    Presence is checked directly instead of via truthiness: a declared empty
    string is the documented opt-out meaning "resolve this tool from PATH (or
    JAVA_HOME) instead of a configured path" (see README), so it must not fall
    through to the next layer.
    """
    tools = as_config(cfg).get("tools")
    if not isinstance(tools, dict) or name not in tools:
        return False, ""
    return True, str(tools[name] or "").strip()


def _tool_setting(name: str, cfg: Config | dict | None = None) -> tuple[bool, str]:
    """Resolve the raw ``tools.<name>`` setting across all config layers.

    Order: the supplied config, then the loaded global ``CONFIG`` (skipped when
    the caller passed that very object), then the committed
    ``audit/config.json`` defaults. Returns ``(present, raw)`` where ``present``
    is True when any layer declares the key, even as ``""``.
    """
    c = as_config(cfg)
    present, raw = _configured_tool(c, name)
    if not present and c is not CONFIG:
        present, raw = _configured_tool(CONFIG, name)
    if not present:
        committed = _committed_tool_paths()
        if name in committed:
            present, raw = True, committed[name]
    return present, raw


def tool(name: str, cfg: Config | dict | None = None) -> str:
    """Resolve a configured tool path.

    Bare command names are looked up on PATH (so a committed config never has
    to contain machine-specific absolute paths), while project-relative paths
    are anchored at the repository root. Resolution order is: the supplied
    config, the loaded global config, the committed ``audit/config.json``
    defaults, then PATH. A tool key explicitly set to ``""`` in the supplied
    config is an opt-out that forces the PATH lookup; passing the global
    ``CONFIG`` object itself as ``cfg`` skips the self-referential fallback.
    """
    _present, raw = _tool_setting(name, cfg)
    val = raw or name
    if os.path.isabs(val):
        return val
    if "/" in val or os.sep in val:
        return str(ROOT / val)
    return which(val) or val


def java_bin(cfg: Config | dict | None = None) -> str:
    """Locate a Java executable without hardcoding a distro-specific path."""
    # Same layering as tool(): supplied config -> global CONFIG -> committed
    # config.json. An explicit "" (or an absent key) means "no configured JDK":
    # fall through to JAVA_HOME, the usual JDK install dirs, then PATH.
    present, raw = _tool_setting("java_jdk21", cfg)
    candidates: list[str] = []
    if present and raw:
        candidates.append(tool("java_jdk21", cfg=cfg))

    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        candidates.append(str(Path(java_home) / "bin" / "java"))

    # Prefer a supported JDK when several are installed; Java 21 is what the
    # bundled apktool/dependency-check releases are tested against.
    for base in (Path("/usr/lib/jvm"), Path("/usr/lib64/jvm")):
        if not base.exists():
            continue
        for jdk in sorted(base.glob("java-21-*"), reverse=True):
            candidates.append(str(jdk / "bin" / "java"))
        for jdk in sorted(base.glob("java-*"), reverse=True):
            candidates.append(str(jdk / "bin" / "java"))

    found = which("java")
    if found:
        candidates.append(found)
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate))
    return "java"


def java_env(cfg: Config | dict | None = None) -> dict:
    """Environment overlay with JAVA_HOME derived from the resolved Java."""
    java = Path(java_bin(cfg=cfg))
    if java.is_file() and java.parent.name == "bin":
        return {"JAVA_HOME": str(java.parent.parent)}
    return {}


def venv_bin(name: str) -> str:
    return str(ROOT / ".venv" / "bin" / name)


def _log_ts() -> str:
    """Return an ``HH:MM:SS `` prefix when ``SECAUDIT_LOG_TS`` is truthy."""
    val = os.environ.get("SECAUDIT_LOG_TS", "").strip().lower()
    if val in ("1", "true", "yes", "on"):
        return time.strftime("%H:%M:%S ")
    return ""


def _emit_log(tag: str, msg: str = "", *, module: str = "", stream=None) -> None:
    """Format and flush a structured log line."""
    clean_mod = str(module).replace("\r", "").replace("\n", "").strip() if module else ""
    pfx = f"{clean_mod}: " if clean_mod else ""
    print(f"{_log_ts()}[{tag}] {pfx}{msg}", file=stream or sys.stdout, flush=True)


def log(msg: str = "", *, module: str = "") -> None:
    _emit_log("+", msg, module=module)


def ok(msg: str = "", *, module: str = "") -> None:
    _emit_log("ok", msg, module=module)


def warn(msg: str = "", *, module: str = "") -> None:
    _emit_log("!", msg, module=module)


def err(msg: str = "", *, module: str = "") -> None:
    _emit_log("x", msg, module=module, stream=sys.stderr)


def info(msg: str = "", *, module: str = "") -> None:
    _emit_log("i", msg, module=module)


def _coerce_output(val) -> str:
    """Normalise CapturedProcess/TimeoutExpired stdout or stderr to text."""
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def run(
    cmd,
    cwd=None,
    timeout=None,
    check=False,
    env=None,
    capture=True,
    progress_interval: float | None = None,
    progress_label: str | None = None,
) -> subprocess.CompletedProcess:
    """Run a command. Returns CompletedProcess; raises on timeout when check=True.

    Only the argv-list form is accepted.  A command string would be handed to
    a shell, so any untrusted value that reaches it (APK names, package ids,
    hosts from the app under test) could be interpreted as shell syntax.  A
    shell is genuinely needed only rarely; pass ["sh", "-c", ...] explicitly.

    When ``progress_interval`` is positive (or omitted on commands with
    ``timeout >= 60`` where it defaults to 30s), emits periodic ``info()``
    progress heartbeats while waiting.
    """
    if isinstance(cmd, str):
        raise TypeError("run() requires a list of argv entries, not a string; "
                        "pass ['sh', '-c', ...] when a shell is genuinely required")
    shown = " ".join(map(str, cmd))
    e = dict(os.environ)
    if env:
        e.update(env)

    if progress_interval is None:
        interval = 30.0 if (timeout is not None and timeout >= 60) else None
    elif progress_interval > 0:
        interval = float(progress_interval)
    else:
        interval = None

    stop_event: threading.Event | None = None
    hb_thread: threading.Thread | None = None
    if interval is not None:
        label = progress_label or (Path(str(cmd[0])).name if cmd else "command")
        started = time.monotonic()
        stop_event = threading.Event()

        def _heartbeat() -> None:
            while not stop_event.wait(interval):
                elapsed = max(1, int(round(time.monotonic() - started)))
                budget = f"/{int(timeout)}s" if timeout else ""
                info(f"still running: {label} ({elapsed}s{budget} elapsed)")

        hb_thread = threading.Thread(target=_heartbeat, daemon=True)
        hb_thread.start()

    try:
        p = subprocess.run(
            cmd,
            shell=False,
            cwd=cwd,
            timeout=timeout,
            env=e,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True,
            errors="replace",
        )
    except subprocess.TimeoutExpired as exc:
        if check:
            raise
        warn(f"timeout ({timeout}s): {redact(shown)}")
        raw_out = getattr(exc, "output", None)
        if raw_out is None:
            raw_out = getattr(exc, "stdout", None)
        out_str = redact(_coerce_output(raw_out))
        err_tail = redact(_coerce_output(getattr(exc, "stderr", None)).strip())
        timeout_msg = f"timeout after {timeout}s"
        err_str = f"{err_tail}\n{timeout_msg}" if err_tail else timeout_msg
        return subprocess.CompletedProcess(cmd, 124, out_str, err_str)
    finally:
        if stop_event is not None:
            stop_event.set()
        if hb_thread is not None:
            hb_thread.join(timeout=1.0)

    if check and p.returncode != 0:
        die(f"command failed ({p.returncode}): {redact(shown)}\n{redact((p.stderr or '')[-2000:])}")
    return p


def read_json(path: Path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return default


def write_json(path: Path, data) -> Path:
    """Write JSON atomically: serialize to a sibling temp file, then replace.

    A direct ``write_text`` leaves a truncated/invalid file if the process dies
    mid-write; readers (``read_json``) then see corruption.  The temp file lives
    in the destination directory so ``os.replace`` is an atomic same-filesystem
    rename, and every caller - durable histories included - gets the guarantee.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2, default=str))
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def sha256_file(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def slugify(value: str) -> str:
    parts = []
    for raw in value.replace("\\", "/").split("/"):
        p = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._")
        if p and p not in (".", ".."):
            parts.append(p)
    s = "_".join(parts)
    if not s or s in (".", ".."):
        return "_"
    return s


def max_sev(findings: list[str]) -> str:
    best = "info"
    for f in findings:
        s = str(f).lower()
        if SEV_ORDER.get(s, 0) > SEV_ORDER.get(best, 0):
            best = s
    return best


def evidence_locations_cap(cfg: Config | dict | None = None) -> int:
    """Return configured positive cap on sampled evidence locations per finding."""
    raw = as_config(cfg).get("report.evidence_locations", 15)
    if isinstance(raw, bool):
        return 15
    try:
        val = int(raw)
        return val if val > 0 else 15
    except (ValueError, TypeError):
        return 15


def redact(text: str) -> str:
    """Mask obviously sensitive literals so they never land in a report."""
    if not text:
        return text
    out = text
    for pat, repl in _redact_patterns:
        out = pat.sub(repl, out)
    return out


def redact_data(value, *, redact_keys: bool = True):
    """Recursively mask sensitive strings inside nested Python/JSON structures."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, bytes):
        return redact(value.decode("utf-8", errors="replace")).encode("utf-8")
    if isinstance(value, list):
        return [redact_data(v, redact_keys=redact_keys) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_data(v, redact_keys=redact_keys) for v in value)
    if isinstance(value, set):
        return {redact_data(v, redact_keys=redact_keys) for v in value}
    if isinstance(value, frozenset):
        return frozenset(redact_data(v, redact_keys=redact_keys) for v in value)
    if isinstance(value, dict):
        out: dict = {}
        for k, v in value.items():
            rk = redact(k) if (redact_keys and isinstance(k, str)) else k
            rv = redact_data(v, redact_keys=redact_keys)
            if isinstance(rk, str) and rk != k and rk in out:
                idx = 2
                while f"{rk}#{idx}" in out:
                    idx += 1
                rk = f"{rk}#{idx}"
            out[rk] = rv
        return out
    return value


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def which(bin_name: str) -> str | None:
    return shutil.which(bin_name)


def analyzers_venv_bin(bin_name: str, *, require_executable: bool = True) -> str | None:
    """Resolve a bare CLI executable from the optional ``.venv-analyzers/bin`` dir."""
    raw = str(bin_name or "").strip()
    if not raw or "/" in raw or os.sep in raw or (os.altsep and os.altsep in raw):
        return None
    cand = ROOT / ".venv-analyzers" / "bin" / raw
    try:
        if cand.is_file() and (not require_executable or os.access(cand, os.X_OK)):
            return str(cand)
    except OSError:
        return None
    return None


@lru_cache(maxsize=1)
def package_version() -> str:
    """Return the SecAudit package version from distribution metadata or pyproject.toml."""
    try:
        ver = importlib.metadata.version("secaudit")
        if ver:
            return str(ver)
    except importlib.metadata.PackageNotFoundError:
        pass
    except Exception:
        pass
    pyproject = ROOT / "pyproject.toml"
    try:
        if pyproject.is_file():
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            ver = str((data.get("project") or {}).get("version") or "").strip()
            if ver:
                return ver
    except Exception:
        pass
    return "0.0.0"


@lru_cache(maxsize=1)
def package_url() -> str:
    """Return a repository/homepage URL from pyproject.toml ``[project.urls]``, or '' if unset."""
    pyproject = ROOT / "pyproject.toml"
    try:
        if pyproject.is_file():
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            urls = (data.get("project") or {}).get("urls") or {}
            if isinstance(urls, dict):
                lower_map = {str(k).strip().lower(): str(v).strip() for k, v in urls.items() if isinstance(v, str)}
                for key in ("repository", "homepage", "source", "url", "documentation"):
                    val = lower_map.get(key, "")
                    if val.startswith(("http://", "https://")):
                        return val
                for val in lower_map.values():
                    if val.startswith(("http://", "https://")):
                        return val
    except Exception:
        pass
    return ""
