"""Dynamic analysis facade: Frida instrumentation on emulator/physical device.

The implementation is split into focused modules; this package re-exports their
surface so existing ``from lib import dynamic as D`` callers and
``mock.patch("lib.dynamic.X")`` sites keep working unchanged:

- ``hooks``    — hook discovery, Java bridge resolution, and script assembly
- ``events``   — raw event to finding/observation translation
- ``exercise`` — bounded component and UI exercising
- ``session``  — launch, process discovery, child-gating, and attach helpers
- ``run``      — Android dynamic-analysis stage driver
- ``common``   — shared Frida message collection, artefact persistence, and the
  cross-platform event-classification contract (``platform_provider``)

Every helper call resolves through this facade (``DYN``) — including calls
between two helpers that now live in the same submodule — so monkeypatching the
historical module-level names (``lib.dynamic._launch_app``, ``_persist``,
``_collect_keys``, ``load_scripts``, ...) still affects the split
implementation. The stdlib and shared-module aliases (``C``, ``D``, ``SC``,
``json``, ``importlib``, ...) are re-exported because the former god module bound
them at module level, so ``dynamic.<name>`` attribute access and
``from lib.dynamic import *`` keep working unchanged.

Import safety (guarded by ``tests/test_split_modules.py``): the submodules
import this facade but never touch ``DYN.<name>`` at module level, and no module
under ``lib/dynamic/`` imports ``lib.ios`` at all — not at module level and not
lazily. The Android↔iOS dynamic coupling is gone in both directions:

- the iOS driver (``lib.ios.dynamic_ios``) imports only the shared leaf
  ``dynamic.common`` for ``_events_to`` / ``_persist``;
- the iOS event translation (``lib.ios.events``) *registers itself* with that
  leaf, and ``dynamic.events`` resolves it through ``DYN.platform_provider``.

So the only Android-side knowledge of iOS is the dotted module path in
``dynamic.common.PLATFORM_PROVIDERS``, which is data, not an import edge.

Passive by default. Optional modes (documented in the report) let us observe
traffic when an app refuses to run on an emulator. Never sends traffic to
third-party services beyond what the app itself sends. With --proxy the
emulator's traffic is additionally mirrored through a local ZAP instance
running in PASSIVE mode (no scanning of any third party).
"""
from __future__ import annotations

import importlib.util
import json
import re
import shlex
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .. import common as C
from .. import device as D
from .. import schema as SC

from .common import (
    PLATFORM_PROVIDERS,
    DEFAULT_CUSTOM_HOOK_DIRS,
    DEFAULT_MAX_EVENTS,
    DEFAULT_MAX_EVENTS_PER_HOOK,
    EVENT_CAP_LIMIT,
    MAX_CUSTOM_HOOK_BYTES,
    MAX_CUSTOM_HOOKS,
    _APPEND_LOCK,
    _events_to,
    _persist,
    _provider_cache,
    _provider_failures,
    append_event,
    custom_hook_provenance,
    custom_hook_settings,
    drop_summary,
    event_caps,
    hook_runtime_states,
    platform_provider,
    register_platform_provider,
    resolve_custom_hooks,
)
from .events import (
    _CONF_RANK,
    _build_dynamic_record,
    _classify_unpin_event,
    _collapse_repeats,
    _collect_keys,
    _infer_dynamic_context,
    _is_legacy_crypto_alg,
    _norm_ev,
    _platform_trust_manager,
    collect_observations,
)
from .exercise import (
    _ACTION_RE,
    _BOUNDS_RE,
    _COMP_NAME_RE,
    _DISALLOWED_URI_SCHEMES,
    _HOST_RE,
    _MIME_RE,
    _PKG_NAME_RE,
    _PROTECTED_SYSTEM_ACTION_PREFIXES,
    _RESUMED_PKG_RE,
    _SCHEME_RE,
    _UIDUMP_DEVICE_PATH,
    _UNSAFE_UI_LABEL_RE,
    _UNSAFE_URI_CHARS,
    DEFAULT_EXERCISE_MAX_COMPONENTS,
    DEFAULT_EXERCISE_MONKEY_EVENTS,
    DEFAULT_EXERCISE_UI_STEPS,
    EXERCISE_MODES,
    INTERACTIVE_EXERCISE_TIMEOUT_SEC,
    MAX_EXERCISE_COMPONENTS,
    MAX_EXERCISE_MONKEY_EVENTS,
    MAX_EXERCISE_UI_STEPS,
    _am_error_reason,
    _build_exercise_plan,
    _collect_filter_data_pools,
    _current_resumed_package,
    _empty_exercise_coverage,
    _exercise_target,
    _extract_safe_ui_targets,
    _is_component_effectively_exported,
    _is_protected_system_action,
    _is_safe_action,
    _is_safe_component,
    _is_safe_package,
    _is_safe_uri,
    _is_unsafe_ui_label,
    _load_manifest_for_exercise,
    _permission_skip_reason,
    _positive_bound,
    _recover_to_package,
    _resolve_exercise_mode,
    _run_component_exerciser,
    _run_ui_exerciser,
    _sanitize_host,
    _sanitize_path_hint,
    _synthesize_uris_for_filter,
)
from .hooks import (
    BRIDGE,
    DEFAULT_HOOKS,
    HOOK_DIR,
    _extract_manifest_components,
    _hook_opts,
    _normalize_component_name,
    load_scripts,
)
from .run import run
from .session import (
    _attach_android_target,
    _discover_target_processes,
    _is_sandboxed_renderer,
    _launchable_activity,
    _launch_app,
    _merge_discovered_processes,
    _resolve_process_identity,
)


__all__ = [
    # Stdlib and shared-module aliases present on the former dynamic module.
    "Any", "C", "D", "ET", "Path", "SC", "importlib", "json", "re",
    "shlex", "sys", "threading", "time",
    # Hook loading.
    "BRIDGE", "DEFAULT_HOOKS", "HOOK_DIR", "load_scripts",
    # Event translation and persistence.
    "collect_observations",
    # Bounded raw-event collection.
    "append_event", "drop_summary", "event_caps",
    "DEFAULT_MAX_EVENTS", "DEFAULT_MAX_EVENTS_PER_HOOK", "EVENT_CAP_LIMIT",
    "_APPEND_LOCK",
    # Confined custom (operator-supplied) hook support.
    "MAX_CUSTOM_HOOK_BYTES", "MAX_CUSTOM_HOOKS", "DEFAULT_CUSTOM_HOOK_DIRS",
    "custom_hook_provenance", "custom_hook_settings", "resolve_custom_hooks",
    # Cross-platform event-classification contract.
    "PLATFORM_PROVIDERS", "platform_provider", "register_platform_provider",
    "_provider_cache", "_provider_failures",
    # Instrumentation-state derivation (attach/agent/hook states).
    "hook_runtime_states",
    # Exercise limits.
    "DEFAULT_EXERCISE_MAX_COMPONENTS", "DEFAULT_EXERCISE_MONKEY_EVENTS",
    "DEFAULT_EXERCISE_UI_STEPS", "EXERCISE_MODES",
    "INTERACTIVE_EXERCISE_TIMEOUT_SEC", "MAX_EXERCISE_COMPONENTS",
    "MAX_EXERCISE_MONKEY_EVENTS", "MAX_EXERCISE_UI_STEPS",
    # Stage driver.
    "run",
    # Private names retained for monkeypatch and caller compatibility.
    "_ACTION_RE", "_BOUNDS_RE", "_COMP_NAME_RE", "_CONF_RANK",
    "_DISALLOWED_URI_SCHEMES", "_HOST_RE", "_MIME_RE", "_PKG_NAME_RE",
    "_PROTECTED_SYSTEM_ACTION_PREFIXES", "_RESUMED_PKG_RE", "_SCHEME_RE",
    "_UIDUMP_DEVICE_PATH", "_UNSAFE_UI_LABEL_RE", "_UNSAFE_URI_CHARS",
    "_am_error_reason", "_attach_android_target", "_build_dynamic_record",
    "_build_exercise_plan", "_classify_unpin_event", "_collapse_repeats",
    "_collect_filter_data_pools", "_collect_keys", "_current_resumed_package",
    "_discover_target_processes", "_empty_exercise_coverage", "_events_to",
    "_exercise_target", "_extract_manifest_components", "_extract_safe_ui_targets",
    "_hook_opts", "_infer_dynamic_context",
    "_is_component_effectively_exported", "_is_legacy_crypto_alg",
    "_is_protected_system_action", "_is_safe_action", "_is_safe_component",
    "_is_safe_package", "_is_safe_uri", "_is_unsafe_ui_label",
    "_is_sandboxed_renderer", "_launch_app", "_launchable_activity",
    "_load_manifest_for_exercise",
    "_merge_discovered_processes", "_norm_ev", "_normalize_component_name",
    "_permission_skip_reason", "_persist", "_platform_trust_manager",
    "_positive_bound", "_recover_to_package", "_resolve_exercise_mode",
    "_resolve_process_identity",
    "_run_component_exerciser", "_run_ui_exerciser", "_sanitize_host",
    "_sanitize_path_hint", "_synthesize_uris_for_filter",
]
