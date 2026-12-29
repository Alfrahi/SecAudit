"""Unit tests for the OWASP Mobile Top 10 catalog and report overlay."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_AUDIT = _ROOT / "audit"
if str(_AUDIT) not in sys.path:
    sys.path.insert(0, str(_AUDIT))

from lib import masvs_taxonomy as MT  # noqa: E402
from lib import report_render_common as RRC  # noqa: E402


class TestOwaspMobileTop10Catalog(unittest.TestCase):
    """Tests for ``owasp_mobile_top10.json``, taxonomy mapping, and rendering."""

    def test_top10_catalog_defines_m1_through_m10(self):
        doc = MT.load_catalog("owasp_mobile_top10.json")
        cats = doc["categories"]
        self.assertEqual([c["id"] for c in cats], [f"M{i}" for i in range(1, 11)])
        for cat in cats:
            self.assertTrue(cat["title"].strip())
            self.assertTrue(cat["description"].strip())

    def test_all_taxonomy_rules_have_valid_owasp_top10_category(self):
        valid_ids = {f"M{i}" for i in range(1, 11)}
        tax_doc = MT.load_catalog("rule_taxonomy.json")
        rules = tax_doc["rules"]
        self.assertGreater(len(rules), 0)
        for rid, entry in rules.items():
            cid = entry.get("owasp_top10_category")
            self.assertIn(cid, valid_ids, f"{rid} has invalid owasp_top10_category={cid!r}")

    def test_owasp_top10_overlay_disabled_by_default(self):
        self.assertFalse(RRC.owasp_top10_enabled({}))
        self.assertFalse(RRC.owasp_top10_enabled({"report": {"owasp_top10_enabled": "true"}}))
        self.assertEqual(
            RRC.render_owasp_top10_markdown([{"rule_id": "SECRET-AWS-KEY"}]),
            "",
        )

    def test_owasp_top10_summary_counts_findings(self):
        findings = [
            {"rule_id": "SECRET-AWS-KEY"},
            {"rule_id": "SECRET-STRIPE-KEY"},
            {"rule_id": "NET-CLEARTEXT"},
            {"rule_id": "NONEXISTENT-RULE"},
        ]
        rows = RRC.owasp_top10_summary(findings)
        by_id = {r["id"]: r["count"] for r in rows}
        self.assertEqual(len(rows), 10)
        self.assertEqual(by_id["M1"], 2)
        self.assertEqual(by_id["M5"], 1)
        self.assertEqual(by_id["M10"], 0)

    def test_owasp_top10_markdown_renders_when_enabled(self):
        md = RRC.render_owasp_top10_markdown(
            [{"rule_id": "NET-CLEARTEXT"}],
            cfg={"report": {"owasp_top10_enabled": True}},
        )
        self.assertIn("OWASP Mobile Top 10 (2024) Overview", md)
        self.assertIn("| `M5` | Insecure Communication | 1 |", md)


if __name__ == "__main__":
    unittest.main()
