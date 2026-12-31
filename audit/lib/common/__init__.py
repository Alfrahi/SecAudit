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
  (``StageUnavailable`` = could not run, ``StageFailure`` = ran and failed,
  ``StageTimeout`` = ran and hit its per-target deadline,
  ``StageDeadline`` = the absolute per-target deadline object)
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
    DYNAMIC_PLUGIN_ID_SHAPES,
    DYNAMIC_PLUGIN_RULE_ID_PREFIXES,
    PLUGIN_RULE_ID_PREFIXES,
    baseline_path,
    check_rule_id_typos,
    parse_iso_date,
    validate_baseline_data,
    validate_suppression_entry,
)
from .cache import (
    _atomic_write_json,
    _cache_tree_size,
    _evict_cache_lru_unlocked,
    _INDEX_LOCK,
    _locked_op,
    _MANIFEST_LOCK,
    _next_lru_ns,
    cache_config,
    is_incremental_hit,
    should_use_incremental,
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
    config_bool,
    default_config,
    load_config,
    load_env,
    validate_config,
)
from .exec import (
    BoundedResult,
    child_env,
    is_credential_env_key,
    kill_process_tree,
    run,
    run_bounded,
    spawn_detached,
)
from .log import (
    LOG_NORMAL,
    LOG_QUIET,
    LOG_VERBOSE,
    debug,
    die,
    err,
    get_log_format,
    get_verbosity,
    info,
    log,
    ok,
    set_log_format,
    set_verbosity,
    warn,
)
from .misc import (
    CONF_ORDER,
    SEV_LABEL,
    SEV_ORDER,
    evidence_locations_cap,
    finding_sort_key,
    fixed_now_iso,
    fixed_utc_now,
    max_sev,
    now_iso,
    package_url,
    package_version,
    read_json,
    sha256_file,
    slugify,
    source_date_epoch,
    TOOLKIT_VERSION,
    write_json,
)
from .paths import (
    _check_dir_ownership,
    _FALLBACK_DIRS,
    _is_writable,
    _resolve_fallback_dir,
    _TEMP_DIRS,
    apks_dir,
    AUDIT,
    cleanup_temp_dirs,
    configure_tmp_dir,
    LIB,
    load_work_index,
    open_nofollow_regular,
    P,
    remove_work_index_entry,
    reports_dir,
    ROOT,
    temp_dir,
    tmp_dir,
    update_work_index,
    work_dir,
    work_index_path,
    workdir_for,
)
from .redact import (
    _KEY_NAMES,
    _redact_patterns,
    redact,
    redact_data,
)
from .stage import (
    DEFAULT_STAGE_BUDGETS,
    _sync_consolidated_manifest,
    clear_stage_status,
    hash_stage_artefacts,
    load_consolidated_run_manifest,
    load_run_manifest,
    plugin_exit_code,
    record_stage_status,
    StageDeadline,
    StageFailure,
    StageResult,
    StageTimeout,
    StageUnavailable,
    stage_budget,
)
from .tools import (
    DEFAULT_ANALYZER_CONTAINER_IMAGE,
    _committed_tool_paths,
    _tool_version_fast,
    analyzer_container_digest,
    analyzer_container_digest_problem,
    analyzer_container_identity,
    analyzer_container_image,
    analyzers_venv_bin,
    docker_analyzer_run_cmd,
    docker_rm_force,
    find_sdk_tool,
    get_android_sdk,
    has_analyzer_container,
    java_bin,
    java_env,
    provenance_tool_versions,
    resolve_tool_versions,
    tool,
    venv_bin,
    which,
)
from .xml_safe import (
    DEFAULT_MAX_XML_BYTES,
    safe_xml_fromstring,
    safe_xml_parse,
)


__all__ = [
    # Module-level constants and stdlib re-exports kept for compatibility.
    "ROOT", "LIB", "AUDIT", "CONFIG", "Config",
    "atexit", "datetime", "difflib", "contextmanager", "dataclass", "field",
    "lru_cache", "hashlib", "importlib", "json", "os", "re", "shutil",
    "subprocess", "sys", "tempfile", "threading", "time", "tomllib", "zipfile",
    "fcntl", "Path",
    # config
    "as_config", "config_bool", "load_env", "KNOWN_CONFIG_SCHEMA", "INERT_CONFIG_KEYS",
    "validate_config", "DEFAULT_FRIDA_HOOKS", "load_config", "default_config",
    # paths
    "P", "apks_dir", "work_dir", "reports_dir", "work_index_path",
    "load_work_index", "update_work_index", "remove_work_index_entry",
    "workdir_for", "open_nofollow_regular", "temp_dir", "tmp_dir", "configure_tmp_dir", "cleanup_temp_dirs",
    # exec
    "child_env", "is_credential_env_key", "kill_process_tree", "run",
    "run_bounded", "spawn_detached",
    "BoundedResult",
    # tools
    "get_android_sdk", "find_sdk_tool", "tool", "java_bin", "java_env",
    "venv_bin", "which", "analyzers_venv_bin", "DEFAULT_ANALYZER_CONTAINER_IMAGE",
    "analyzer_container_image", "has_analyzer_container",
    "analyzer_container_digest", "analyzer_container_digest_problem",
    "analyzer_container_identity",
    "docker_analyzer_run_cmd", "docker_rm_force",
    "provenance_tool_versions",
    "resolve_tool_versions",
    # log
    "LOG_QUIET", "LOG_NORMAL", "LOG_VERBOSE",
    "set_log_format", "get_log_format", "set_verbosity", "get_verbosity",
    "debug", "log", "ok", "warn", "err", "info", "die",
    # redact
    "redact", "redact_data",
    # stage
    "StageUnavailable", "StageFailure", "StageTimeout", "StageDeadline",
    "plugin_exit_code", "DEFAULT_STAGE_BUDGETS",
    "stage_budget", "hash_stage_artefacts", "StageResult", "record_stage_status",
    "clear_stage_status", "load_run_manifest", "load_consolidated_run_manifest",
    # cache
    "cache_lock", "cache_config", "cache_dir", "compute_cache_key",
    "is_incremental_hit", "should_use_incremental",
    "touch_cache_entry", "evict_cache_lru", "clear_cache",
    # baseline
    "baseline_path", "parse_iso_date", "check_rule_id_typos",
    "validate_baseline_data", "validate_suppression_entry", "PLUGIN_RULE_ID_PREFIXES",
    "DYNAMIC_PLUGIN_RULE_ID_PREFIXES", "DYNAMIC_PLUGIN_ID_SHAPES",
    # misc
    "SEV_ORDER", "CONF_ORDER", "SEV_LABEL", "max_sev", "finding_sort_key", "evidence_locations_cap",
    "read_json", "write_json", "sha256_file", "slugify", "now_iso",
    "source_date_epoch", "fixed_utc_now", "fixed_now_iso",
    "package_version", "package_url", "TOOLKIT_VERSION",
    # xml_safe
    "DEFAULT_MAX_XML_BYTES", "safe_xml_fromstring", "safe_xml_parse",
    # Private names kept reachable through the facade: either something in
    # the tree reads them here (a live monkeypatch seam or a cross-module
    # call), or they are named dynamically somewhere and so cannot be proven
    # dead. `tests/test_split_modules.py` pins this set and the rules for it.
    "_KEY_NAMES",
    "_redact_patterns",
    "_MANIFEST_LOCK", "_INDEX_LOCK",
    "_locked_op", "_atomic_write_json",
    "_sync_consolidated_manifest", "_deep_merge", "_is_writable",
    "_FALLBACK_DIRS", "_TEMP_DIRS", "_check_dir_ownership",
    "_resolve_fallback_dir",
    "_committed_tool_paths",
    "_tool_version_fast", "_cache_tree_size", "_next_lru_ns",
    "_evict_cache_lru_unlocked",
]
