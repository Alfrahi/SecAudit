"""Subprocess plugin host package.

External analyzers are out-of-process plugins discovered from
``audit/plugins/<name>/plugin.json``.  See ``runner`` for discovery, manifest
validation, process isolation, timeouts, and the failure contract.
"""
from __future__ import annotations

from .runner import (
    CONTRACT_STATUSES,
    STATUS_DENIED_NETWORK,
    STATUS_ERROR,
    STATUS_NOT_RUN,
    STATUS_OK,
    STATUS_RAN_NO_FINDINGS,
    STATUS_TIMEOUT,
    STATUS_UNAVAILABLE,
    PluginManifestError,
    discover,
    is_enabled,
    load_manifest,
    network_allowed,
    network_required,
    plugin_timeout,
    run_plugin,
    run_plugins,
    validate_manifest,
)
