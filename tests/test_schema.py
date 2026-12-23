"""Canonical finding schema, identity stability, adapter, and validation tests."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jsonschema

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from lib import common as C
from lib import report as R
from lib import schema as SC


class TestCanonicalSchemaAndAdapters(unittest.TestCase):
    """Validate canonical schema, all 6 adapters, and round-trip conversions."""

    def test_schema_is_valid_draft_2020_12(self):
        schema = SC.load_schema()
        jsonschema.Draft202012Validator.check_schema(schema)
        self.assertEqual(schema.get("$schema"), "https://json-schema.org/draft/2020-12/schema")

    def test_per_engine_adapters_validate_against_schema(self):
        schema = SC.load_schema()
        samples = [
            ("static", SC.from_static, {
                "rule_id": "CRYPTO-ECB",
                "title": "Weak cipher mode (ECB / no IV)",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "1 occurrence(s) across 1 file(s)",
                "location": "sources/com/example/Crypto.java:42",
                "snippet": 'Cipher.getInstance("AES/ECB/PKCS5Padding")',
                "cwe": "CWE-327",
                "source": "static",
            }),
            ("sca", SC.from_sca, {
                "rule_id": "SCA-CVE",
                "title": "CVE-2023-1234 in okhttp-3.12.0.jar",
                "severity": "high",
                "masvs": "MASVS-CODE-3",
                "confidence": "confirmed",
                "evidence": "CVE-2023-1234: HTTP/2 issue",
                "location": "okhttp-3.12.0.jar",
                "dependency": "okhttp-3.12.0.jar",
                "version": "3.12.0",
                "cve": "CVE-2023-1234",
                "cvss": 7.5,
                "source": "sca",
            }),
            ("mobsf", SC.from_mobsf, {
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "Android aes ecb",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "AES ECB mode detected",
                "location": "com/example/Crypto.java",
                "snippet": "lines [42]",
                "cwe": "CWE-327",
                "source": "mobsf",
            }),
            ("dynamic", SC.from_dynamic, {
                "rule_id": "DYN-CRYPTO-ECB",
                "title": "Runtime AES ECB cipher",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "confirmed",
                "evidence": "Cipher.getInstance(AES/ECB)",
                "location": "runtime",
                "cls": "javax.crypto.Cipher",
                "method": "getInstance",
                "source": "dynamic",
            }),
            ("zap-raw", SC.from_zap, {
                "alert": "X-Content-Type-Options Header Missing",
                "risk": "low",
                "url": "https://api.example.test/v1/items",
                "evidence": "X-Content-Type-Options",
                "cweid": [693],
            }),
            ("plugin", lambda raw: SC.from_plugin(raw, engine="apkid"), {
                "rule_id": "APKID-OBFUSCATOR",
                "title": "Obfuscator detected",
                "severity": "info",
                "masvs": "MASVS-RESILIENCE-1",
                "confidence": "confirmed",
                "evidence": "ProGuard / R8 marker",
                "location": "classes.dex",
                "source": "apkid",
            }),
        ]
        for label, adapter, raw in samples:
            with self.subTest(engine=label):
                finding = adapter(raw)
                self.assertEqual(SC.validate_finding(finding), [])
                jsonschema.validate(instance=finding.to_dict(), schema=schema)

    def test_v2_and_v1_round_trips_preserve_data(self):
        raw = {
            "rule_id": "CRYPTO-ECB",
            "title": "Weak cipher mode (ECB / no IV)",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "ECB cipher usage",
            "location": "sources/com/example/Crypto.java:18",
            "snippet": 'Cipher.getInstance("AES/ECB/PKCS5Padding")',
            "cwe": "CWE-327",
            "source": "static",
            "occurrences": 3,
            "origin": "app",
            "suppressed": True,
            "suppressed_reason": "test fixture",
        }
        canonical = SC.from_static(raw)
        v2_round = SC.Finding.from_v2(canonical.to_v2())
        self.assertEqual(v2_round, canonical)

        v1_dict = canonical.to_v1()
        v1_round = SC.Finding.from_v1(v1_dict)
        self.assertEqual(v1_round.finding_id, canonical.finding_id)
        self.assertEqual(v1_round.rule_id, canonical.rule_id)
        self.assertEqual(v1_round.canonical_rule_id, canonical.canonical_rule_id)
        self.assertEqual(v1_round.taxonomy, canonical.taxonomy)
        self.assertEqual(v1_round.entity, canonical.entity)
        self.assertEqual(v1_round.evidence.sha256, canonical.evidence.sha256)
        self.assertEqual(v1_round.suppression, canonical.suppression)


class TestFindingIdStability(unittest.TestCase):
    """Verify content-derived finding_id stability and line-number invariance."""

    def test_finding_id_matches_formula(self):
        raw = {
            "rule_id": "CRYPTO-ECB",
            "title": "Weak cipher mode",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "ECB cipher usage",
            "location": "sources/com/example/Crypto.java:42",
            "snippet": 'Cipher.getInstance("AES/ECB/PKCS5Padding")',
            "source": "static",
        }
        f = SC.from_static(raw)
        expected_ev_sha = hashlib.sha256(
            b'ECB cipher usage\nCipher.getInstance("AES/ECB/PKCS5Padding")'
        ).hexdigest()
        expected_fid = hashlib.sha256(
            f"CRYPTO-ECB|sources/com/example/Crypto.java|{expected_ev_sha}".encode("utf-8")
        ).hexdigest()[:16]
        self.assertEqual(f.evidence.sha256, expected_ev_sha)
        self.assertEqual(f.finding_id, expected_fid)

    def test_changed_line_number_preserves_finding_id(self):
        base = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext HTTP endpoint",
            "severity": "high",
            "masvs": "MASVS-NETWORK-1",
            "confidence": "likely",
            "evidence": "1 occurrence(s) across 1 file(s)",
            "location": "sources/com/example/Net.java:14",
            "snippet": 'http://example.test/api',
            "source": "static",
        }
        moved = dict(base, location="sources/com/example/Net.java:289")
        f1 = SC.from_static(base)
        f2 = SC.from_static(moved)
        self.assertEqual(f1.finding_id, f2.finding_id)
        self.assertEqual(f1.location.line, 14)
        self.assertEqual(f2.location.line, 289)

    def test_identical_inputs_produce_identical_finding_ids(self):
        raw = {
            "rule_id": "STORE-PLAINTEXT",
            "title": "Unencrypted SharedPreferences",
            "severity": "medium",
            "masvs": "MASVS-STORAGE-1",
            "confidence": "likely",
            "evidence": "SharedPreferences write",
            "location": "sources/com/example/Prefs.java:77",
            "snippet": "prefs.edit().putString(\"token\", v)",
            "source": "static",
        }
        self.assertEqual(SC.from_static(raw).finding_id, SC.from_static(raw).finding_id)


class TestSchemaValidationAndRedaction(unittest.TestCase):
    """Verify invalid finding rejection and secret redaction across schema adapters."""

    def test_invalid_engine_outputs_are_rejected(self):
        invalid_cases = [
            {"title": "Missing rule id", "severity": "high", "confidence": "likely"},
            {"rule_id": "CRYPTO-ECB", "title": "", "severity": "high", "confidence": "likely"},
            {"rule_id": "CRYPTO-ECB", "title": "Bad sev", "severity": "extreme", "confidence": "likely"},
            {"rule_id": "CRYPTO-ECB", "title": "Bad conf", "severity": "high", "confidence": "certain"},
        ]
        for bad in invalid_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(SC.SchemaValidationError):
                    SC.from_static(bad)
        with self.assertRaises(SC.SchemaValidationError):
            SC.from_zap({"risk": "high"})

    def test_load_findings_rejects_invalid_and_keeps_valid(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            slug_dir = work / "com.example.schema"
            slug_dir.mkdir(parents=True)
            C.write_json(slug_dir / "inventory.json", {"package": "com.example.schema"})
            C.write_json(slug_dir / "static.json", {
                "findings": [
                    {
                        "rule_id": "CRYPTO-ECB",
                        "title": "Weak cipher",
                        "severity": "high",
                        "masvs": "MASVS-CRYPTO-1",
                        "confidence": "likely",
                        "evidence": "ECB",
                        "location": "A.java:10",
                    },
                    {
                        "rule_id": "",
                        "title": "Broken",
                        "severity": "bogus",
                    },
                ],
            })
            with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
                loaded = R.load_findings("com.example.schema")
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["rule_id"], "CRYPTO-ECB")
            self.assertEqual(loaded[0]["schema_version"], SC.SCHEMA_VERSION)
            self.assertRegex(loaded[0]["finding_id"], r"^[0-9a-f]{16}$")

    def test_adapters_redact_secret_values(self):
        secret_tok = "ghp_1234567890abcdef1234567890abcdef1234"
        f = SC.from_static({
            "rule_id": "SECRET-GITHUB-TOKEN",
            "title": "Hardcoded GitHub token",
            "severity": "critical",
            "masvs": "MASVS-STORAGE-2",
            "confidence": "confirmed",
            "evidence": f"Found {secret_tok} in config",
            "location": "sources/com/example/Config.java:5",
            "snippet": f'TOKEN = "{secret_tok}"',
            "custom_note": f"leaked {secret_tok}",
        })
        self.assertNotIn(secret_tok, f.evidence.text)
        self.assertNotIn(secret_tok, f.evidence.snippet)
        self.assertTrue(f.evidence.redacted)
        v1 = f.to_v1()
        self.assertNotIn(secret_tok, json.dumps(v1))

    def test_zap_handles_empty_and_none_cweid(self):
        f1 = SC.from_zap({"alert": "Test", "risk": "high", "cweid": [{"id": "CWE-79"}, {}]})
        self.assertEqual(f1.taxonomy.cwe, ["CWE-79"])
        self.assertNotIn("None", f1.taxonomy.cwe)

        f2 = SC.from_zap({"alert": "Test", "risk": "high", "cweid": [{"id": "CWE-79"}, None]})
        self.assertEqual(f2.taxonomy.cwe, ["CWE-79"])

    def test_zap_rule_ids_distinguish_alert_names(self):
        # Alert names sharing a prefix are distinct ZAP rules: their rule ids
        # must stay distinct (the old 24-character slug collapsed them, which
        # merged same-URL alerts downstream and lost severity/title), and the
        # same name must map to one stable id across runs (no timestamps).
        missing = SC.from_zap({
            "alert": "X-Content-Type-Options Header Missing",
            "risk": "Medium", "confidence": "Medium", "url": "https://x/",
        })
        not_set = SC.from_zap({
            "alert": "X-Content-Type-Options Header Not Set",
            "risk": "Low", "confidence": "Medium", "url": "https://x/",
        })
        self.assertNotEqual(missing.rule_id, not_set.rule_id)
        self.assertTrue(missing.rule_id.startswith("ZAP-"))
        self.assertTrue(not_set.rule_id.startswith("ZAP-"))
        self.assertEqual(missing.rule_id, SC.from_zap({
            "alert": "X-Content-Type-Options Header Missing",
            "risk": "Medium", "confidence": "Medium", "url": "https://other/",
        }).rule_id)
        self.assertEqual(missing.severity, "medium")
        self.assertEqual(not_set.severity, "low")
        self.assertEqual(missing.taxonomy.masvs, not_set.taxonomy.masvs)

    def test_zap_rule_id_is_length_bounded_and_truncation_safe(self):
        # A pathological alert name yields a bounded id, and names that slug
        # to the same bounded prefix still get distinct ids from the hash.
        long_name = ("Alert ") * 30
        f1 = SC.from_zap({"alert": long_name, "risk": "low"})
        f2 = SC.from_zap({"alert": long_name.strip() + " Variant", "risk": "low"})
        self.assertLessEqual(len(f1.rule_id), 5 + 48 + 1 + 8)
        self.assertNotEqual(f1.rule_id, f2.rule_id)
        self.assertTrue(f1.rule_id.startswith("ZAP-"))

    def test_from_zap_is_idempotent_on_raw_and_normalized_forms(self):
        # Feeding a from_zap result (which carries a rule_id) back through
        # from_zap must preserve the rule id rather than re-derive it, and
        # repeated raw adaptations must be stable.  Idempotency is
        # structural: the normalized branch consumes any dict carrying a
        # rule_id verbatim (short-circuiting derivation), so a divergent
        # input fails loudly through schema validation rather than silently
        # re-deriving a different id.
        raw = {
            "alert": "X-Content-Type-Options Header Missing",
            "risk": "Medium", "confidence": "Medium", "url": "https://x/",
            "evidence": "missing header",
        }
        first = SC.from_zap(raw)
        second = SC.from_zap(raw)
        self.assertEqual(first.rule_id, second.rule_id)
        normalized = dict(first.to_v1())
        self.assertIn("rule_id", normalized)
        again = SC.from_zap(normalized)
        self.assertEqual(again.rule_id, first.rule_id)

    def test_info_confidence_is_not_promoted_to_confirmed(self):
        f = SC.from_static({
            "rule_id": "WEB-JS-ENABLED",
            "title": "WebView JavaScript enabled",
            "severity": "medium",
            "masvs": "MASVS-PLATFORM-2",
            "confidence": "info",
            "evidence": "setJavaScriptEnabled(true)",
            "location": "A.java:10",
        })
        self.assertEqual(f.confidence, "potential")

    def test_adapt_findings_skips_invalid_without_crashing(self):
        items = [
            {"rule_id": "CRYPTO-ECB", "title": "Weak cipher", "severity": "high", "confidence": "likely"},
            {"rule_id": "", "title": "Bad", "severity": "bogus"},
        ]
        adapted = SC.adapt_findings(items, engine="static")
        self.assertEqual(len(adapted), 1)
        self.assertEqual(adapted[0]["rule_id"], "CRYPTO-ECB")

    def test_render_accepts_canonical_v2_findings(self):
        canonical = SC.from_static({
            "rule_id": "CRYPTO-ECB",
            "title": "Weak cipher mode",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "ECB mode",
            "location": "sources/com/example/Crypto.java:42",
        }).to_dict()
        md = R.render([canonical], fmt="markdown")
        self.assertIn("sources/com/example/Crypto.java:42", md)
        self.assertIn("MASVS-CRYPTO-1", md)
        sarif_doc = json.loads(R.render([canonical], fmt="sarif"))
        self.assertEqual(sarif_doc["runs"][0]["results"][0]["ruleId"], "CRYPTO-ECB")

    def test_canonical_aliases_shared_with_report(self):
        self.assertIs(R.DEDUPE_ALIASES, SC.CANONICAL_ALIASES)
        self.assertEqual(SC._canonical_rule_id("MOBSF-android_sha1"), "CRYPTO-LEGACY")
        self.assertEqual(R._canonical_rule_id("MOBSF-android_sha1"), "CRYPTO-LEGACY")


class TestGoldenJsonSchemaCompliance(unittest.TestCase):
    """Verify all 4 golden JSON reports carry schema_version and valid findings."""

    GOLDEN_FILES = (
        "com.secaudit.fixture-report.json",
        "com.secaudit.fixture.clean-report.json",
        "com.secaudit.fixture.v1only-report.json",
        "com.secaudit.fixture.obfuscated-report.json",
    )

    def test_golden_json_reports_validate_against_canonical_schema(self):
        schema = SC.load_schema()
        golden_dir = ROOT / "tests" / "golden"
        required_v1_keys = {"rule_id", "title", "severity", "masvs", "confidence", "evidence", "location"}
        for fname in self.GOLDEN_FILES:
            with self.subTest(golden=fname):
                doc = json.loads((golden_dir / fname).read_text(encoding="utf-8"))
                self.assertEqual(doc.get("schema_version"), SC.SCHEMA_VERSION)
                all_items = (
                    list(doc.get("findings") or [])
                    + list(doc.get("suppressed") or [])
                    + list(doc.get("leads") or [])
                )
                for item in all_items:
                    self.assertTrue(required_v1_keys.issubset(item.keys()))
                    self.assertEqual(item.get("schema_version"), SC.SCHEMA_VERSION)
                    self.assertRegex(item.get("finding_id", ""), r"^[0-9a-f]{16}$")
                    canonical = SC.Finding.from_v1(item)
                    jsonschema.validate(instance=canonical.to_dict(), schema=schema)


class TestCvssNormalization(unittest.TestCase):
    """Verify strict numeric CVSS parsing and schema normalization."""

    def test_valid_cvss_values(self):
        cases = [
            (0, 0.0),
            (0.0, 0.0),
            (7.5, 7.5),
            (10, 10.0),
            ("0", 0.0),
            ("9.8", 9.8),
            (" 4.2 ", 4.2),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(SC.normalize_cvss(raw), expected)

    def test_invalid_cvss_values_return_none(self):
        bad_values = [
            None,
            "N/A",
            "",
            "   ",
            "1_0",
            True,
            False,
            float("nan"),
            float("inf"),
            float("-inf"),
            "nan",
            "inf",
            -1.0,
            11.5,
            10**400,
            {},
            [],
        ]
        for bad in bad_values:
            with self.subTest(bad=bad):
                self.assertIsNone(SC.normalize_cvss(bad))

    def test_schema_adaptation_normalizes_cvss(self):
        base = {
            "rule_id": "SCA-CVE",
            "title": "Vulnerable dependency",
            "severity": "high",
            "masvs": "MASVS-CODE-3",
            "confidence": "likely",
            "evidence": "CVE-2026-0001",
            "location": "build.gradle",
            "source": "sca",
        }
        valid_finding = SC.from_sca({**base, "cvss": "9.8"})
        self.assertEqual(valid_finding.attributes["cvss"], 9.8)
        self.assertEqual(valid_finding.to_v1()["cvss"], 9.8)

        invalid_finding = SC.from_sca({**base, "cvss": "N/A"})
        self.assertIsNone(invalid_finding.attributes["cvss"])
        self.assertNotIn("cvss", invalid_finding.to_v1())
