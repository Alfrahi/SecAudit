"""Code-pattern rules applied to jadx-decompiled Java/Kotlin sources.

Compatibility facade over the domain-modularized :mod:`lib.rules` package.
"""
from __future__ import annotations

from .rules import (
    COMPILED,
    NATIVE_COMPILED,
    NATIVE_RULES,
    NET_CLEARTEXT_DENYLIST,
    NON_NETWORK_HTTP_HOSTS,
    PERMISSION_REQUIREMENTS,
    PLATFORM_PREFIXES,
    POSITIVE,
    REDACT_RULES,
    RULES,
    RULE_META,
    SECRET_PUBLIC_PATTERNS,
    SKIP_PACKAGES,
    SMALI_COMPILED,
    SMALI_RULES,
    SMALI_UNCOVERED_CODE_RULES,
    THIRDPARTY_PREFIXES,
    _HOST_BOUNDARY,
    _NET_CLEARTEXT_LOOKAHEAD,
    _matches_prefix_boundary,
    classify_path,
    is_thirdparty,
)

__all__ = [
    "COMPILED",
    "NATIVE_COMPILED",
    "NATIVE_RULES",
    "NET_CLEARTEXT_DENYLIST",
    "NON_NETWORK_HTTP_HOSTS",
    "PERMISSION_REQUIREMENTS",
    "PLATFORM_PREFIXES",
    "POSITIVE",
    "REDACT_RULES",
    "RULES",
    "RULE_META",
    "SECRET_PUBLIC_PATTERNS",
    "SKIP_PACKAGES",
    "SMALI_COMPILED",
    "SMALI_RULES",
    "SMALI_UNCOVERED_CODE_RULES",
    "THIRDPARTY_PREFIXES",
    "_HOST_BOUNDARY",
    "_NET_CLEARTEXT_LOOKAHEAD",
    "_matches_prefix_boundary",
    "classify_path",
    "is_thirdparty",
]
