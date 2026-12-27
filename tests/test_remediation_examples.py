"""Remediation-example catalog: registry-ID validation, snippet hygiene, and clean rendering across report formats."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
from lib import common as C
from lib import remediation_examples as REMEX
from lib import report as R
from lib import report_render as RR
from lib import rules_code as RC
from lib import rules_manifest as RM
from lib import static_crossplatform as SX
from lib.ios import rules_ios as IR


def _registered_rule_universe() -> set[str]:
    """Every rule id any first-party registry can emit, in one union.

    The Android code/native/smali tables and the manifest table, the iOS
    static+dynamic rule metadata, the cross-platform extractor metadata,
    and the rule-metadata table (which additionally carries the Android
    dynamic-collector and packer/tracker ids that have no code-rule row).
    """
    return (
        {r["id"] for r in RC.RULES}
        | {r["id"] for r in RC.NATIVE_RULES if isinstance(r, dict) and r.get("id")}
        | {r["id"] for r in RC.SMALI_RULES}
        | set(RM.MANIFEST_RULES)
        | set(IR.IOS_RULE_META)
        | set(SX.CROSSPLATFORM_RULE_META)
        | set(RC.RULE_META)
    )


def _finding(rid: str, **extra) -> dict:
    f = {
        "rule_id": rid,
        "title": rid,
        "severity": "high",
        "confidence": "likely",
        "masvs": "MASVS-CRYPTO-1",
        "cwe": "CWE-327",
        "evidence": f"evidence for {rid}",
        "location": f"src/{rid}.java:1",
    }
    f.update(extra)
    return f


class TestRemediationCatalogValidity(unittest.TestCase):
    """The catalog must reference real rules and stay inside its declared shape."""

    def setUp(self):
        self.examples = REMEX.load()

    def test_catalog_is_non_empty_and_validated(self):
        # Coverage floor: raised to the measured catalog size so coverage
        # cannot silently regress below the completed corpus.
        self.assertGreaterEqual(len(self.examples), 148)
        self.assertEqual(set(REMEX.known_example_ids()), set(self.examples))
        for rid, entry in self.examples.items():
            self.assertIn(entry["language"], REMEX.LANGUAGES, rid)
            self.assertTrue(entry["insecure"].strip(), rid)
            self.assertTrue(entry["secure"].strip(), rid)
            self.assertNotEqual(entry["insecure"], entry["secure"], rid)

    def test_every_catalog_id_exists_in_a_rule_registry(self):
        """Fail loudly when a catalog key drifts from the rule registries.

        Covers the Android code/native/smali tables, the manifest rule table,
        and the iOS static + dynamic rule metadata in one union.
        """
        android = (
            {r["id"] for r in RC.RULES}
            | {r["id"] for r in RC.NATIVE_RULES if isinstance(r, dict) and r.get("id")}
            | {r["id"] for r in RC.SMALI_RULES}
            | set(RM.MANIFEST_RULES)
        )
        ios = set(IR.IOS_RULE_META)
        xplat = set(SX.CROSSPLATFORM_RULE_META) | set(RC.RULE_META)
        unknown = sorted(set(self.examples) - android - ios - xplat)
        self.assertEqual(unknown, [], "catalog IDs missing from every rule registry")

    def test_every_registered_rule_is_covered_excluded_or_positive(self):
        """No registered rule is silently without an example.

        Every id in the registry universe is accounted for exactly once:
        covered by a catalog example, recorded as a positive control in a
        rule-table positive set, or listed in the adjacent exclusions
        manifest with a category and a reason.  A newly registered rule
        that lands in none of the three fails here until it is covered or
        deliberately excluded.
        """
        exclusions_path = REMEX.CATALOG_PATH.parent / "remediation_exclusions.json"
        doc = json.loads(exclusions_path.read_text(encoding="utf-8"))
        self.assertEqual(set(doc), {"schema_version", "excluded"})
        self.assertEqual(doc["schema_version"], 1)
        excluded = doc["excluded"]
        self.assertIsInstance(excluded, dict)
        self.assertTrue(excluded, "exclusions manifest must not be empty")
        categories = {
            "informational", "dynamic-collector", "native-library",
            "build-pipeline", "chain-correlation", "crossplatform-bundle",
            "plugin-triage",
        }
        for rid, entry in excluded.items():
            self.assertEqual(set(entry), {"category", "reason"}, rid)
            self.assertIn(entry["category"], categories, rid)
            self.assertTrue(str(entry["reason"]).strip(), rid)
        covered = set(self.examples)
        positives = set(RC.POSITIVE) | set(IR.IOS_POSITIVE_IDS)
        excluded_ids = set(excluded)
        self.assertEqual(covered & positives, set(), "covered/positive overlap")
        self.assertEqual(covered & excluded_ids, set(), "covered/excluded overlap")
        self.assertEqual(positives & excluded_ids, set(), "positive/excluded overlap")
        self.assertEqual(
            covered | excluded_ids | positives, _registered_rule_universe(),
            "registered rules missing from coverage accounting")

    def test_no_positive_control_rule_is_covered(self):
        positives = set(RC.POSITIVE) | set(IR.IOS_POSITIVE_IDS)
        covered = sorted(set(self.examples) & positives)
        self.assertEqual(
            covered, [], "positive controls describe good patterns, not remediations")

    def test_every_covered_rule_carries_remediation_guidance(self):
        for rid in self.examples:
            meta = RC.RULE_META.get(rid) or RM.MANIFEST_RULES.get(rid) \
                or IR.IOS_RULE_META.get(rid)
            self.assertIsNotNone(meta, f"no rule metadata for {rid}")
            source = meta if isinstance(meta, dict) else getattr(meta, "__dict__", {})
            guidance = str(source.get("remediation") or getattr(meta, "remediation", "") or "")
            self.assertTrue(guidance.strip(), f"rule {rid} has no remediation guidance")

    def test_snippets_survive_redaction_unchanged(self):
        """Deterministic rendering: no snippet may trip the secret-shape masker."""
        for rid, entry in self.examples.items():
            for key in ("insecure", "secure", "note"):
                self.assertEqual(
                    C.redact(entry[key]), entry[key],
                    f"{rid}.{key} is altered by redaction; rewrite the snippet")

    def test_snippets_carry_no_backtick_fence_lines(self):
        for rid, entry in self.examples.items():
            for key in ("insecure", "secure"):
                for line in entry[key].splitlines():
                    self.assertFalse(
                        line.strip() and set(line.strip()) == {"`"},
                        f"{rid}.{key} contains a backtick-only fence line")

    def test_snippets_stay_inside_the_documented_bound(self):
        for rid, entry in self.examples.items():
            for key in ("insecure", "secure"):
                self.assertLessEqual(len(entry[key]), REMEX._MAX_SNIPPET_CHARS, rid)

    def test_examples_lookup_canonicalises_engine_aliases(self):
        ex = REMEX.examples_for("MOBSF-android_aes_ecb")
        self.assertIsNotNone(ex)
        self.assertEqual(ex, REMEX.examples_for("CRYPTO-ECB"))

    def test_lookup_of_unknown_rule_returns_none(self):
        self.assertIsNone(REMEX.examples_for("TOTALLY-UNKNOWN-RULE"))
        self.assertIsNone(REMEX.examples_for(""))
        self.assertIsNone(REMEX.examples_for(None))

    def test_malformed_catalog_raises_from_load(self):
        with tempfile.TemporaryDirectory() as td:
            broken = Path(td) / "remediation_examples.json"
            broken.write_text('{"examples": {"X": {"language": "fortran"}}}', encoding="utf-8")
            REMEX._load_raw.cache_clear()
            with mock.patch.object(REMEX, "CATALOG_PATH", broken):
                with self.assertRaises(REMEX.RemediationCatalogError):
                    REMEX.load()
            REMEX._load_raw.cache_clear()

    def test_corrupt_catalog_degrades_lookup_without_raising(self):
        with tempfile.TemporaryDirectory() as td:
            broken = Path(td) / "remediation_examples.json"
            broken.write_text("not json at all", encoding="utf-8")
            REMEX._load_raw.cache_clear()
            with mock.patch.object(REMEX, "CATALOG_PATH", broken):
                self.assertIsNone(REMEX.examples_for("CRYPTO-ECB"))
            REMEX._load_raw.cache_clear()
        # The healthy catalog serves lookups again afterwards.
        self.assertIsNotNone(REMEX.examples_for("CRYPTO-ECB"))


class TestRemediationExampleRendering(unittest.TestCase):
    """The optional examples render cleanly in markdown, HTML, JSON, and SARIF."""

    def test_markdown_renders_example_block_for_covered_rule(self):
        md = R.render_markdown([_finding("CRYPTO-ECB")])
        self.assertIn("**Remediation example (Java):**", md)
        self.assertIn("Insecure pattern:", md)
        self.assertIn("Secure pattern:", md)
        self.assertIn("```java", md)
        self.assertIn('Cipher.getInstance("AES/GCM/NoPadding")', md)

    def test_markdown_omits_block_for_uncovered_rule(self):
        md = R.render_markdown([_finding("MANIFEST-FRAMEWORK")])
        self.assertNotIn("Remediation example", md)
        self.assertNotIn("Insecure pattern:", md)

    def test_markdown_examples_render_for_appendix_leads(self):
        # Appendix B itemises leads through the same _block builder as §4, so
        # a covered lead shows its example too.
        lead = _finding("NET-TRUST-ALL", confidence="potential")
        appendix = R._appendix_b([lead], {"potential": 0.35}, include_potential=False)
        self.assertIn("Remediation example (Java)", appendix)
        self.assertIn("Insecure pattern:", appendix)

    def test_html_collapses_examples_into_details_and_escapes_snippets(self):
        html = R.render_html([_finding("IOS-PLIST-ATS-ARBITRARY-LOADS")])
        self.assertIn('<details class="finding-details remediation-examples">', html)
        self.assertIn("<summary>Remediation example (XML)</summary>", html)
        self.assertIn('<p class="remex-label">Insecure pattern</p>', html)
        self.assertIn('<p class="remex-label">Secure pattern</p>', html)
        # XML snippet content is escaped, never emitted as raw markup.
        self.assertIn("&lt;key&gt;NSAppTransportSecurity&lt;/key&gt;", html)
        self.assertNotIn("<key>NSAppTransportSecurity</key>", html)

    def test_html_does_not_leak_marker_paragraphs(self):
        html = R.render_html([_finding("CRYPTO-ECB")])
        self.assertNotIn("<p>Insecure pattern:</p>", html)
        self.assertNotIn("insecure vs. secure pattern.", html)
        self.assertIn("<summary>Remediation example (Java)</summary>", html)

    def test_html_keeps_evidence_snippet_and_examples_as_separate_blocks(self):
        f = _finding("CRYPTO-ECB", snippet="Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\nreturn cipher;")
        html = R.render_html([f])
        self.assertIn("<summary>Evidence snippet", html)
        remex_open = '<details class="finding-details remediation-examples">'
        self.assertIn(remex_open, html)
        self.assertLess(html.index("<summary>Evidence snippet"), html.index(remex_open))

    def test_json_carries_top_level_examples_without_touching_findings(self):
        f = _finding("CRYPTO-ECB")
        doc = json.loads(R.render_json([f], context={"pkg": "com.example.probe"}))
        examples = doc.get("remediation_examples")
        self.assertIsInstance(examples, dict)
        self.assertIn("CRYPTO-ECB", examples)
        entry = examples["CRYPTO-ECB"]
        self.assertEqual(entry["language"], "java")
        self.assertIn("insecure", entry)
        self.assertIn("secure", entry)
        self.assertNotIn("remediation_examples", f)

    def test_json_omits_examples_when_no_rule_is_covered(self):
        doc = json.loads(R.render_json(
            [_finding("TOTALLY-UNKNOWN")], context={"pkg": "com.example.probe"}))
        self.assertNotIn("remediation_examples", doc)

    def test_json_examples_dedupe_by_canonical_rule_id(self):
        findings = [
            _finding("CRYPTO-ECB"),
            _finding("MOBSF-android_aes_ecb", evidence="mobsf evidence"),
        ]
        doc = json.loads(R.render_json(findings, context={"pkg": "com.example.probe"}))
        self.assertEqual(list(doc["remediation_examples"]), ["CRYPTO-ECB"])

    def test_compact_json_carries_examples_too(self):
        doc = json.loads(R.render_json(
            [_finding("CRYPTO-ECB")], context={"pkg": "com.example.probe"}, compact=True))
        self.assertIn("remediation_examples", doc)

    def test_sarif_help_carries_snippets_and_stays_schema_valid(self):
        f = _finding("CRYPTO-ECB", remediation="Use an authenticated cipher mode.")
        sarif = R.render_sarif([f], context={"pkg": "com.example.probe"})
        self.assertEqual(RR._validate_sarif(json.loads(sarif)), [])
        rule = json.loads(sarif)["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertIn("Insecure pattern:", rule["help"]["text"])
        self.assertIn("```java", rule["help"]["markdown"])
        self.assertIn("Use an authenticated cipher mode.", rule["help"]["text"])
        self.assertIn("Use an authenticated cipher mode.", rule["help"]["markdown"])

    def test_sarif_without_example_keeps_plain_help(self):
        f = _finding("MANIFEST-FRAMEWORK", remediation="Generate a fresh IV per record.")
        sarif = R.render_sarif([f], context={"pkg": "com.example.probe"})
        self.assertEqual(RR._validate_sarif(json.loads(sarif)), [])
        rule = json.loads(sarif)["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["help"], {"text": "Generate a fresh IV per record."})
        self.assertNotIn("markdown", rule["help"])

    def test_sarif_examples_render_for_swift_rules(self):
        f = _finding("DYN-IOS-KEYCHAIN")
        sarif = R.render_sarif([f], context={"pkg": "com.example.ios", "platform": "ios"})
        rule = json.loads(sarif)["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertIn("```swift", rule["help"]["markdown"])


if __name__ == "__main__":
    unittest.main()
