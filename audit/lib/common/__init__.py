"""Shared helpers facade after the ``common`` god-module split.

The implementation is split into focused modules; this package re-exports their
surface so every existing ``from . import common as C`` import (and every
``mock.patch("lib.common.X")`` site) keeps working unchanged:

- ``config``       — Config container, .env loading, config schema/loading
- ``paths``        — filesystem paths, work index, per-APK work directories
- ``exec``         — argv-only subprocess execution and minimal child environments
- ``tools``        — tool/JDK/SDK discovery and version resolution
- ``log``          — structured logging primitives
- ``redact``       — secret-shape redaction for reports and artefacts
- ``stage``        — StageResult/manifest/budget stage contract
  (``StageUnavailable`` = could not run, ``StageFailure`` = ran and failed)
- ``cache``        — locks, atomic JSON writes, artefact cache
- ``baseline``     — accepted-risk baseline validation
- ``misc``         — small pure helpers (JSON IO, hashing, slugs, metadata)

Cross-module helpers are intentionally called through this facade
(``C.warn``, ``C.run``, ``C.CONFIG``, ...) so monkeypatching that tests rely on
still affects the split implementation, exactly as it did when all responsibilities
lived in one module.
"""
from __future__ import annotations

import atexit
import datetime
import difflib
from contextlib import contextmanager
from dataclasses import dataclass, field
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
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None

from .baseline import (
    baseline_path,
    check_rule_id_typos,
    parse_iso_date,
    validate_baseline_data,
)
from .cache import (
    _atomic_write_json,
    _CACHE_LOCK,
    _cache_tree_size,
    _evict_cache_lru_unlocked,
    _HELD_FILE_LOCKS,
    _INDEX_LOCK,
    _locked_op,
    _MANIFEST_LOCK,
    _next_lru_ns,
    cache_config,
    cache_dir,
    cache_lock,
    clear_cache,
    compute_cache_key,
    evict_cache_lru,
    touch_cache_entry,
)
from .config import (
    CONFIG,
    Config,
    DEFAULT_FRIDA_HOOKS,
    INERT_CONFIG_KEYS,
    KNOWN_CONFIG_SCHEMA,
    _deep_merge,
    as_config,
    default_config,
    load_config,
    load_env,
    validate_config,
)
from .exec import (
    _TOOL_ENV_ALLOWLIST,
    _coerce_output,
    child_env,
    run,
)
from .log import (
    _emit_log,
    _log_ts,
    die,
    err,
    info,
    log,
    ok,
    warn,
)
from .misc import (
    SEV_LABEL,
    SEV_ORDER,
    evidence_locations_cap,
    max_sev,
    now_iso,
    package_url,
    package_version,
    read_json,
    sha256_file,
    slugify,
    write_json,
)
from .paths import (
    _check_dir_ownership,
    _FALLBACK_DIRS,
    _is_safe_slug,
    _is_writable,
    _resolve_fallback_dir,
    _TEMP_DIRS,
    apks_dir,
    AUDIT,
    cleanup_temp_dirs,
    LIB,
    load_work_index,
    P,
    _read_work_index_unlocked,
    remove_work_index_entry,
    reports_dir,
    ROOT,
    temp_dir,
    update_work_index,
    work_dir,
    work_index_path,
    workdir_for,
)
from .redact import (
    _KEY_NAMES,
    _redact_patterns,
    _SINK_EXPR_ATOM,
    _SINK_KEY_NAMES,
    _sink_expr,
    redact,
    redact_data,
)
from .stage import (
    DEFAULT_STAGE_BUDGETS,
    _parse_positive_budget,
    _sync_consolidated_manifest,
    clear_stage_status,
    hash_stage_artefacts,
    load_consolidated_run_manifest,
    load_run_manifest,
    plugin_exit_code,
    record_stage_status,
    StageFailure,
    StageResult,
    StageUnavailable,
    stage_budget,
)
from .tools import (
    _committed_tool_paths,
    _configured_tool,
    _tool_setting,
    _tool_version_fast,
    analyzers_venv_bin,
    find_sdk_tool,
    get_android_sdk,
    java_bin,
    java_env,
    resolve_tool_versions,
    tool,
    venv_bin,
    which,
)


__all__ = [
    # Module-level constants and stdlib re-exports kept for compatibility.
    "ROOT", "LIB", "AUDIT", "CONFIG", "Config",
    "atexit", "datetime", "difflib", "contextmanager", "dataclass", "field",
    "lru_cache", "hashlib", "importlib", "json", "os", "re", "shutil",
    "subprocess", "sys", "tempfile", "threading", "time", "tomllib", "zipfile",
    "fcntl", "Path",
    # config
    "as_config", "load_env", "KNOWN_CONFIG_SCHEMA", "INERT_CONFIG_KEYS",
    "validate_config", "DEFAULT_FRIDA_HOOKS", "load_config", "default_config",
    # paths
    "P", "apks_dir", "work_dir", "reports_dir", "work_index_path",
    "load_work_index", "update_work_index", "remove_work_index_entry",
    "workdir_for", "temp_dir", "cleanup_temp_dirs",
    # exec
    "child_env", "run",
    # tools
    "get_android_sdk", "find_sdk_tool", "tool", "java_bin", "java_env",
    "venv_bin", "which", "analyzers_venv_bin", "resolve_tool_versions",
    # log
    "log", "ok", "warn", "err", "info", "die",
    # redact
    "redact", "redact_data",
    # stage
    "StageUnavailable", "StageFailure", "plugin_exit_code", "DEFAULT_STAGE_BUDGETS",
    "stage_budget", "hash_stage_artefacts", "StageResult", "record_stage_status",
    "clear_stage_status", "load_run_manifest", "load_consolidated_run_manifest",
    # cache
    "cache_lock", "cache_config", "cache_dir", "compute_cache_key",
    "touch_cache_entry", "evict_cache_lru", "clear_cache",
    # baseline
    "baseline_path", "parse_iso_date", "check_rule_id_typos",
    "validate_baseline_data",
    # misc
    "SEV_ORDER", "SEV_LABEL", "max_sev", "evidence_locations_cap",
    "read_json", "write_json", "sha256_file", "slugify", "now_iso",
    "package_version", "package_url",
    # Private names the suite pins for monkeypatch/compat purposes.
    "_KEY_NAMES", "_SINK_KEY_NAMES", "_SINK_EXPR_ATOM", "_sink_expr",
    "_redact_patterns", "_TOOL_ENV_ALLOWLIST", "_coerce_output",
    "_MANIFEST_LOCK", "_INDEX_LOCK", "_CACHE_LOCK", "_HELD_FILE_LOCKS",
    "_locked_op", "_atomic_write_json", "_parse_positive_budget",
    "_sync_consolidated_manifest", "_deep_merge", "_is_writable",
    "_FALLBACK_DIRS", "_TEMP_DIRS", "_check_dir_ownership",
    "_resolve_fallback_dir", "_is_safe_slug", "_read_work_index_unlocked",
    "_committed_tool_paths", "_configured_tool", "_tool_setting",
    "_tool_version_fast", "_cache_tree_size", "_next_lru_ns",
    "_evict_cache_lru_unlocked", "_log_ts", "_emit_log",
]
