"""Shared helpers: paths, config, shell execution, logging, redaction."""
from __future__ import annotations

import atexit
from contextlib import contextmanager
import datetime
import difflib
from functools import lru_cache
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


@dataclass
class StageResult:
    status: str = "ok"
    reason: str | None = None
    artefacts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "reason": self.reason,
            "artefacts": list(self.artefacts),
        }


def record_stage_status(
    workdir: Path | str,
    stage: str,
    status: str,
    reason: str | None = None,
    artefacts: list[str] | None = None,
) -> Path:
    """Write a per-stage status marker into the work directory."""
    wd = Path(workdir)
    wd.mkdir(parents=True, exist_ok=True)
    marker = wd / f"{stage}.status.json"
    result = StageResult(status=status, reason=reason, artefacts=artefacts or [])
    write_json(marker, result.to_dict())
    return marker


def clear_stage_status(workdir: Path | str, stage: str) -> None:
    """Remove a per-stage status marker if present."""
    wd = Path(workdir)
    marker = wd / f"{stage}.status.json"
    marker.unlink(missing_ok=True)


def load_run_manifest(workdir: Path | str) -> dict[str, dict]:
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
    return manifest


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
        "host": (str,),
        "mode": (str,),
        "scope": (str,),
        "api_key_env": (str,),
        "use_system_ca": (bool,),
    },
    "sca": {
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
        "secrets": (dict,),
    },
    "native": {
        "enabled": (bool,),
    },
    "analyzers": {
        "apkid": (dict,),
    },
    "dynamic": {
        "surface_unmatched_events": (bool,),
        "uninstall_after": (bool,),
    },
    "report": {
        "stale_after_days": (int,),
        "confidence_weights": (dict,),
        "dynamic_arbitration": (bool,),
        "correlation": (bool,),
        "evidence_locations": (int,),
        "baseline_v2": (bool,),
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
    if isinstance(zap, dict) and "mode" in zap:
        mode = zap["mode"]
        if mode not in ("safe", "protect", "standard", "attack"):
            warnings.append(
                f"invalid zap.mode '{mode}'; expected one of safe|protect|standard|attack"
            )
    if isinstance(zap, dict) and "scope" in zap:
        scope = zap["scope"]
        if isinstance(scope, str) and scope.strip().lower() not in ("observed",):
            warnings.append(f"invalid zap.scope '{scope}'; expected observed")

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
        "zap": {"port": 8090, "mode": "safe", "scope": "observed"},
        "sca": {
            "osv": {
                "enabled": False,
                "url": "https://api.osv.dev/v1/querybatch",
                "timeout_sec": 10,
                "max_response_bytes": 5242880,
                "max_details": 50,
            }
        },
        "frida": {"checksums": {}, "hooks": list(DEFAULT_FRIDA_HOOKS)},
        "scan": {
            "skip_thirdparty_paths": [],
            "thirdparty_weight": 0.5,
            "include_sdk_scan": False,
            "sdk_findings_cap": 20,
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
        },
        "dynamic": {
            "surface_unmatched_events": False,
            "uninstall_after": True,
        },
        "report": {
            "stale_after_days": 30,
            "confidence_weights": {"confirmed": 1.0, "likely": 0.75, "potential": 0.35},
            "dynamic_arbitration": True,
            "correlation": True,
            "evidence_locations": 15,
            "baseline_v2": True,
        },
    }
    cfg = Config(json.loads(json.dumps(defaults)))
    if cfg_path.exists():
        try:
            _deep_merge(cfg, json.loads(cfg_path.read_text(encoding="utf-8")))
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


def workdir_for(apk, cfg: Config | dict | None = None) -> Path:
    """Canonical per-APK work directory.

    Stage output lives in work/<package>  while `inventory` also leaves
    work/<stem>/inventory.json with an `apk.path` marker.  We resolve by APK
    path first, then by package slug, then by stem, so every stage lands in
    the same directory regardless of how the package was discovered.

    Directory resolution is marker-based (relying on `apk.path` and package
    inventory rather than caller-supplied paths), containing any path
    traversal segments and ensuring hermetic directory identity.
    """
    apk_p = str(Path(apk).resolve())
    wd = work_dir(cfg=cfg)
    if not wd.exists():
        return wd / slugify(Path(apk).stem)

    # 1. explicit apk.path markers
    for d in sorted(wd.iterdir()):
        marker = d / "apk.path"
        if marker.exists():
            if marker.read_text(errors="replace").strip() == apk_p:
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
        inv = read_json(d / "inventory.json")
        if inv and inv.get("package") and (slugify(inv["package"]) == stem or d.name == stem):
            return d

    # 4. stem dir if it holds anything
    if (wd / stem).exists():
        return wd / stem
    return wd / stem


def tool(name: str, cfg: Config | dict | None = None) -> str:
    """Resolve a configured tool path.

    Bare command names are looked up on PATH (so a committed config never has
    to contain machine-specific absolute paths), while project-relative paths
    are anchored at the repository root.
    """
    c = as_config(cfg)
    val = str(c.get(f"tools.{name}", "") or name).strip()
    if not val:
        val = name
    if os.path.isabs(val):
        return val
    if "/" in val or os.sep in val:
        return str(ROOT / val)
    return which(val) or val


def java_bin(cfg: Config | dict | None = None) -> str:
    """Locate a Java executable without hardcoding a distro-specific path."""
    c = as_config(cfg)
    configured = str(c.get("tools.java_jdk21", "") or "").strip()
    candidates: list[str] = []
    if configured:
        candidates.append(tool("java_jdk21", cfg=c))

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


def java_env() -> dict:
    """Environment overlay with JAVA_HOME derived from the resolved Java."""
    java = Path(java_bin())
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
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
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
