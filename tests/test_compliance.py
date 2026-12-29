"""Unit tests for compliance framework catalogs, taxonomy mappings, and rendering."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent
_AUDIT = _ROOT / "audit"
if str(_AUDIT) not in sys.path:
    sys.path.insert(0, str(_AUDIT))

from lib import common as C  # noqa: E402
from lib import masvs_taxonomy as MT  # noqa: E402
from lib import report_render_common as RRC  # noqa: E402


class TestComplianceMappings(unittest.TestCase):
    """Tests for PCI-DSS, GDPR, and SOC 2 compliance catalogs and helpers."""

    def test_default_config_leaves_compliance_empty(self):
        self.assertEqual(C.default_config()["report"]["compliance_frameworks"], [])
        self.assertEqual(RRC.enabled_compliance_frameworks({}), [])
        self.assertEqual(RRC.render_compliance_markdown([{"rule_id": "SECRET-AWS-KEY"}]), "")

    def test_compliance_catalogs_are_versioned_and_well_formed(self):
        for fw in RRC.COMPLIANCE_FRAMEWORKS:
            doc = MT.load_catalog(f"compliance/{fw}.json")
            self.assertEqual(doc["framework"], fw)
            self.assertTrue(str(doc.get("title") or "").strip())
            self.assertTrue(str(doc.get("version") or "").strip())
            self.assertGreater(len(doc.get("controls") or []), 0)
            for ctrl in doc["controls"]:
                self.assertTrue(str(ctrl.get("id") or "").strip())
                self.assertTrue(str(ctrl.get("title") or "").strip())
                self.assertTrue(str(ctrl.get("description") or "").strip())

    def test_all_taxonomy_rules_map_to_valid_compliance_controls(self):
        valid_by_fw = {
            fw: {c["id"] for c in MT.load_catalog(f"compliance/{fw}.json")["controls"]}
            for fw in RRC.COMPLIANCE_FRAMEWORKS
        }
        tax_doc = MT.load_catalog("rule_taxonomy.json")
        rules = tax_doc["rules"]
        self.assertGreater(len(rules), 0)
        for rid, entry in rules.items():
            comp = entry.get("compliance")
            self.assertIsInstance(comp, dict, f"{rid} missing compliance mapping")
            for fw in RRC.COMPLIANCE_FRAMEWORKS:
                cids = comp.get(fw)
                self.assertIsInstance(cids, list, f"{rid} missing compliance[{fw}]")
                for cid in cids:
                    self.assertIn(cid, valid_by_fw[fw], f"{rid} has invalid {fw} control {cid!r}")

    def test_enabled_compliance_frameworks_validates_and_warns(self):
        with mock.patch.object(C, "warn") as warn_mock:
            out = RRC.enabled_compliance_frameworks({
                "report": {"compliance_frameworks": ["pci-dss", "PCI_DSS", "bogus", 123, "gdpr"]}
            })
            self.assertEqual(out, ["pci_dss", "gdpr"])
            self.assertGreaterEqual(warn_mock.call_count, 2)
        with mock.patch.object(C, "warn") as warn_mock:
            self.assertEqual(RRC.enabled_compliance_frameworks({"report": {"compliance_frameworks": "pci_dss"}}), [])
            warn_mock.assert_called()

    def test_compliance_summary_counts_findings_and_rejects_unknown(self):
        findings = [
            {"rule_id": "SECRET-AWS-KEY"},
            {"rule_id": "NET-CLEARTEXT"},
            {"rule_id": "NONEXISTENT-RULE"},
        ]
        pci = RRC.compliance_summary(findings, "pci_dss")
        by_id = {r["id"]: r["count"] for r in pci["controls"]}
        self.assertEqual(pci["version"], "4.0.1")
        self.assertEqual(by_id["3.6.1"], 1)
        self.assertEqual(by_id["4.2.1"], 1)
        with self.assertRaises(ValueError):
            RRC.compliance_summary(findings, "hipaa")

    def test_render_compliance_markdown_outputs_versioned_tables(self):
        md = RRC.render_compliance_markdown(
            [{"rule_id": "SECRET-AWS-KEY"}, {"rule_id": "NET-CLEARTEXT"}],
            cfg={"report": {"compliance_frameworks": ["pci_dss", "gdpr", "soc2"]}},
        )
        self.assertIn("### Compliance Mapping: PCI DSS (4.0.1)", md)
        self.assertIn("### Compliance Mapping: GDPR (EU 2016/679)", md)
        self.assertIn("### Compliance Mapping: SOC 2 (2017 (rev. 2022))", md)
        self.assertIn("| `3.6.1` |", md)
        self.assertIn("| `Art. 32` |", md)
        self.assertIn("| `CC6.1` |", md)


if __name__ == "__main__":
    unittest.main()
