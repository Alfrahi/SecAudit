"""Unit tests for cross-run incremental cache configuration and validation."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_AUDIT = _ROOT / "audit"
if str(_AUDIT) not in sys.path:
    sys.path.insert(0, str(_AUDIT))

from lib import common as C  # noqa: E402


class TestIncrementalCacheHelpers(unittest.TestCase):
    """Tests for ``cache.incremental_enabled`` and ``is_incremental_hit()``."""

    def test_default_config_disables_incremental_mode(self):
        defaults = C.default_config()["cache"]
        self.assertTrue(defaults["enabled"])
        self.assertFalse(defaults["incremental_enabled"])
        self.assertFalse(C.should_use_incremental({}))

    def test_cache_config_strict_bool_gate(self):
        self.assertFalse(C.cache_config({"cache": {"incremental_enabled": "true"}})["incremental_enabled"])
        self.assertFalse(C.cache_config({"cache": {"incremental_enabled": 1}})["incremental_enabled"])
        self.assertTrue(C.cache_config({"cache": {"incremental_enabled": True}})["incremental_enabled"])
        self.assertTrue(C.should_use_incremental({"cache": {"enabled": True, "incremental_enabled": True}}))
        self.assertFalse(C.should_use_incremental({"cache": {"enabled": False, "incremental_enabled": True}}))

    def test_is_incremental_hit_accepts_exact_match(self):
        doc = {
            "hash": "abc123def456",
            "findings": [],
            "coverage": {},
            "cache": {
                "key": "abc123_deadbeef",
                "scan_config_digest": "cfg1",
                "inv_digest": "inv1",
            },
        }
        self.assertTrue(
            C.is_incremental_hit(
                doc,
                apk_sha256="ABC123DEF456",
                cache_key="abc123_deadbeef",
                scan_config_digest="cfg1",
                inv_digest="inv1",
            )
        )

    def test_is_incremental_hit_rejects_hash_key_config_or_inv_mismatch(self):
        base = {
            "hash": "abc123",
            "findings": [],
            "coverage": {},
            "cache": {
                "key": "k1",
                "scan_config_digest": "cfg1",
                "inv_digest": "inv1",
            },
        }
        self.assertFalse(C.is_incremental_hit(base, apk_sha256="other", cache_key="k1", scan_config_digest="cfg1", inv_digest="inv1"))
        self.assertFalse(C.is_incremental_hit(base, apk_sha256="", cache_key="k1", scan_config_digest="cfg1", inv_digest="inv1"))
        self.assertFalse(C.is_incremental_hit(base, apk_sha256="abc123", cache_key="k2", scan_config_digest="cfg1", inv_digest="inv1"))
        self.assertFalse(C.is_incremental_hit(base, apk_sha256="abc123", cache_key="k1", scan_config_digest="cfg2", inv_digest="inv1"))
        self.assertFalse(C.is_incremental_hit(base, apk_sha256="abc123", cache_key="k1", scan_config_digest="cfg1", inv_digest="inv2"))
        self.assertFalse(C.is_incremental_hit(base, apk_sha256="abc123", cache_key="k1", scan_config_digest="cfg1", inv_digest=""))
        skip_doc = {**base, "cache": {**base["cache"], "reason": "skip_decompile"}}
        self.assertFalse(C.is_incremental_hit(skip_doc, apk_sha256="abc123", cache_key="k1", scan_config_digest="cfg1", inv_digest="inv1"))

    def test_is_incremental_hit_rejects_interrupted_and_malformed_docs(self):
        interrupted = {
            "hash": "abc123",
            "findings": [],
            "coverage": {"interrupted": "deadline exceeded"},
            "cache": {"key": "k1", "scan_config_digest": "cfg1", "inv_digest": "inv1"},
        }
        self.assertFalse(C.is_incremental_hit(interrupted, apk_sha256="abc123", cache_key="k1", scan_config_digest="cfg1", inv_digest="inv1"))
        self.assertFalse(C.is_incremental_hit(None, apk_sha256="abc123", cache_key="k1", scan_config_digest="cfg1"))
        self.assertFalse(C.is_incremental_hit({"hash": "abc123", "cache": {}}, apk_sha256="abc123", cache_key="k1", scan_config_digest="cfg1"))

    def test_compute_cache_key_changes_with_apk_sha256(self):
        k1 = C.compute_cache_key(apk_sha256="a" * 64, tool_versions={"apktool": "2.9"}, analyzer_version="1")
        k2 = C.compute_cache_key(apk_sha256="b" * 64, tool_versions={"apktool": "2.9"}, analyzer_version="1")
        self.assertNotEqual(k1, k2)

    def test_static_rules_digest_tracks_skip_packages_and_positive(self):
        from unittest import mock

        from lib import rules_code as RC
        from lib import static_analyse as SA

        base_digest = SA._rules_digest()
        base_ver = SA.static_analyzer_version()

        reordered_skip = tuple(reversed(RC.SKIP_PACKAGES))
        with mock.patch.object(RC, "SKIP_PACKAGES", reordered_skip):
            self.assertEqual(SA._rules_digest(), base_digest)
            self.assertEqual(SA.static_analyzer_version(), base_ver)

        with mock.patch.object(RC, "SKIP_PACKAGES", (*RC.SKIP_PACKAGES, "com/example/skip/")):
            self.assertNotEqual(SA._rules_digest(), base_digest)
            self.assertNotEqual(SA.static_analyzer_version(), base_ver)

        reordered_pos = set(reversed(sorted(RC.POSITIVE)))
        with mock.patch.object(RC, "POSITIVE", reordered_pos):
            self.assertEqual(SA._rules_digest(), base_digest)
            self.assertEqual(SA.static_analyzer_version(), base_ver)

        with mock.patch.object(RC, "POSITIVE", set(RC.POSITIVE) | {"TEST-POSITIVE-CONTROL"}):
            self.assertNotEqual(SA._rules_digest(), base_digest)
            self.assertNotEqual(SA.static_analyzer_version(), base_ver)

        # The classification tables shape scan behavior, so the cache key
        # must track them; a pure reordering must not (sorted serialization).
        for table, mutation in (
            ("PERMISSION_REQUIREMENTS",
             {**RC.PERMISSION_REQUIREMENTS,
              "PRIV-SMS": (("android.permission.TEST",), "hard")}),
            ("PLATFORM_PREFIXES", (*RC.PLATFORM_PREFIXES, "com/example/test/")),
            ("THIRDPARTY_PREFIXES", (*RC.THIRDPARTY_PREFIXES, "com/example/test/")),
            ("SECRET_PUBLIC_PATTERNS",
             {**RC.SECRET_PUBLIC_PATTERNS, "test_pattern": r"\btest\b"}),
        ):
            with self.subTest(table=table):
                with mock.patch.object(RC, table, mutation):
                    self.assertNotEqual(SA._rules_digest(), base_digest)
                    self.assertNotEqual(SA.static_analyzer_version(), base_ver)
                reordered = (
                    tuple(reversed(RC.PLATFORM_PREFIXES))
                    if table == "PLATFORM_PREFIXES"
                    else tuple(reversed(RC.THIRDPARTY_PREFIXES))
                    if table == "THIRDPARTY_PREFIXES"
                    else dict(reversed(list(getattr(RC, table).items())))
                )
                with mock.patch.object(RC, table, reordered):
                    self.assertEqual(SA._rules_digest(), base_digest)
                    self.assertEqual(SA.static_analyzer_version(), base_ver)


if __name__ == "__main__":
    unittest.main()
