"""Pure-data command allowlists shared by config validation and plugin adapters.

Kept free of heavy imports so ``common.validate_config()`` never introduces
circular imports or eager plugin loading.
"""
from __future__ import annotations

OBJECTION_ALLOWED_COMMANDS = (
    "env",
    "android keystore list",
    "android hooking list activities",
    "android hooking list services",
    "android hooking list receivers",
    "memory list modules",
)
OBJECTION_ALLOWED_COMMAND_SET = frozenset(OBJECTION_ALLOWED_COMMANDS)
