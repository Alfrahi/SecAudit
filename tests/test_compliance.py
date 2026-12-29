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
        valid_owasp = {
            c["id"] for c in MT.load_catalog("owasp_mobile_top10.json")["categories"]
        }
        tax_doc = MT.load_catalog("rule_taxonomy.json")
        for section in ("rules", "ios_rules"):
            rules = tax_doc[section]
            self.assertGreater(len(rules), 0, f"{section} must not be empty")
            for rid, entry in rules.items():
                owasp = entry.get("owasp_top10_category")
                self.assertIn(owasp, valid_owasp, f"{section}.{rid} has invalid owasp_top10_category {owasp!r}")
                comp = entry.get("compliance")
                self.assertIsInstance(comp, dict, f"{section}.{rid} missing compliance mapping")
                for fw in RRC.COMPLIANCE_FRAMEWORKS:
                    cids = comp.get(fw)
                    self.assertIsInstance(cids, list, f"{section}.{rid} missing compliance[{fw}]")
                    for cid in cids:
                        self.assertIn(cid, valid_by_fw[fw], f"{section}.{rid} has invalid {fw} control {cid!r}")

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


class TestReportOverlaysWired(unittest.TestCase):
    """Tests for opt-in OWASP Top 10, compliance, and heuristic CVSS rendering."""

    def _base_context(self, *, platform: str = "") -> dict:
        ctx = {
            "pkg": "com.example.app",
            "version": "1.0",
            "apk": "app.apk",
            "sha": "0" * 64,
            "ts": "2026-01-01T00:00:00Z",
            "honesty_note": "note",
            "sev_table": "| High | 1 |",
            "score": 80,
            "rating": "good",
            "coverage": "| static | ran |",
            "masvs_table": "| MASVS-NETWORK-1 | 1 |",
            "positives": "- none",
            "zap_scope": "observed",
        }
        if platform:
            ctx["platform"] = platform
        return ctx

    def _sample_findings(self) -> list[dict]:
        return [
            {
                "rule_id": "NET-CLEARTEXT",
                "title": "Cleartext HTTP traffic allowed",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": "MASVS-NETWORK-1",
                "location": "AndroidManifest.xml:10",
                "evidence": "usesCleartextTraffic=true",
            },
            {
                "rule_id": "CUSTOM-NO-CVSS",
                "title": "Custom finding without upstream CVSS",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": "MASVS-STORAGE-1",
                "location": "Foo.java:12",
                "evidence": "sensitive data",
            },
            {
                "rule_id": "SECRET-AWS-KEY",
                "title": "Hardcoded AWS key",
                "severity": "critical",
                "confidence": "confirmed",
                "masvs": "MASVS-STORAGE-2",
                "location": "Main.java:5",
                "evidence": "AKIA...",
                "cvss": 9.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            },
        ]

    def test_defaults_omit_all_overlay_headings_and_fields(self):
        from lib import report_render as RR
        import json

        findings = self._sample_findings()
        ctx = self._base_context()
        cfg = {"report": {"cvss_enabled": False, "owasp_top10_enabled": False, "compliance_frameworks": []}}
        md = RR.render(findings, fmt="markdown", context=ctx, cfg=cfg)
        self.assertNotIn("OWASP Mobile Top 10 (2024) Overview", md)
        self.assertNotIn("Compliance Mapping:", md)
        self.assertNotIn("Heuristic CVSS v3.1", md)
        self.assertNotIn("heuristic", md)

        doc = json.loads(RR.render(findings, fmt="json", context=ctx, cfg=cfg))
        self.assertNotIn("owasp_top10", doc)
        self.assertNotIn("compliance", doc)
        self.assertNotIn("cvss_disclaimer", doc)
        for item in doc["findings"]:
            self.assertNotIn("cvss_heuristic", item)

        sarif = json.loads(RR.render(findings, fmt="sarif", context=ctx, cfg=cfg))
        self.assertNotIn("cvss_disclaimer", sarif["runs"][0]["properties"])
        for res in sarif["runs"][0]["results"]:
            self.assertNotIn("cvss_heuristic", res["properties"])

    def test_owasp_top10_and_compliance_render_in_md_html_and_json(self):
        from lib import report_render as RR
        import json

        findings = self._sample_findings()
        cfg = {
            "report": {
                "owasp_top10_enabled": True,
                "compliance_frameworks": ["pci_dss", "gdpr", "soc2"],
            }
        }
        for platform in ("", "ios"):
            ctx = self._base_context(platform=platform)
            md = RR.render(findings, fmt="markdown", context=ctx, cfg=cfg)
            self.assertIn("### OWASP Mobile Top 10 (2024) Overview", md)
            self.assertIn("### Compliance Mapping: PCI DSS (4.0.1)", md)
            self.assertIn("### Compliance Mapping: GDPR (EU 2016/679)", md)
            self.assertIn("### Compliance Mapping: SOC 2 (2017 (rev. 2022))", md)
            html = RR.render(findings, fmt="html", context=ctx, cfg=cfg)
            self.assertIn("OWASP Mobile Top 10 (2024) Overview", html)
            self.assertIn("Compliance Mapping: PCI DSS", html)

        doc = json.loads(RR.render(findings, fmt="json", context=self._base_context(), cfg=cfg))
        self.assertIsInstance(doc.get("owasp_top10"), list)
        self.assertGreater(len(doc["owasp_top10"]), 0)
        self.assertEqual(set(doc["compliance"].keys()), {"pci_dss", "gdpr", "soc2"})
        self.assertEqual(doc["compliance"]["pci_dss"]["version"], "4.0.1")

    def test_heuristic_cvss_preserves_upstream_and_never_mutates_input(self):
        from lib import report_render as RR
        from lib import report_score as RS
        import copy
        import json

        findings = self._sample_findings()
        before = copy.deepcopy(findings)
        cfg = {"report": {"cvss_enabled": True}}

        # Markdown: standalone and templated
        md = RR.render(findings, fmt="markdown", cfg=cfg)
        self.assertIn(RS.CVSS_HEURISTIC_DISCLAIMER, md)
        self.assertIn("heuristic", md)
        # Upstream finding retains exact score/vector without heuristic tag
        self.assertIn("CVSS 9.8, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`", md)
        self.assertEqual(md.count(RS.CVSS_HEURISTIC_DISCLAIMER), 1)

        # Executive summary priority items include heuristic tag when enabled
        es = RR.executive_summary(findings, 70, "acceptable", {}, cfg=cfg)
        self.assertIn("heuristic", es)
        self.assertIn("CVSS 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)", es)

        # JSON: emits heuristic flag on missing CVSS only, plus disclaimer
        doc = json.loads(RR.render(findings, fmt="json", context=self._base_context(), cfg=cfg))
        self.assertEqual(doc["cvss_disclaimer"], RS.CVSS_HEURISTIC_DISCLAIMER)
        by_rid = {f["rule_id"]: f for f in doc["findings"]}
        self.assertTrue(by_rid["CUSTOM-NO-CVSS"]["cvss_heuristic"])
        self.assertIsNotNone(by_rid["CUSTOM-NO-CVSS"]["cvss"])
        self.assertEqual(by_rid["SECRET-AWS-KEY"]["cvss"], 9.8)
        self.assertNotIn("cvss_heuristic", by_rid["SECRET-AWS-KEY"])
        # Taxonomy-derived CVSS from canonical adaptation is also preserved
        self.assertEqual(by_rid["NET-CLEARTEXT"]["cvss"], 7.4)
        self.assertNotIn("cvss_heuristic", by_rid["NET-CLEARTEXT"])

        # SARIF: schema-valid, flags heuristic only on missing upstream CVSS
        sarif_text = RR.render(findings, fmt="sarif", context=self._base_context(), cfg=cfg)
        sarif = json.loads(sarif_text)
        self.assertEqual(RR._validate_sarif(sarif), [])
        self.assertEqual(sarif["runs"][0]["properties"]["cvss_disclaimer"], RS.CVSS_HEURISTIC_DISCLAIMER)
        res_by_rid = {r["ruleId"]: r for r in sarif["runs"][0]["results"]}
        self.assertTrue(res_by_rid["CUSTOM-NO-CVSS"]["properties"]["cvss_heuristic"])
        self.assertTrue(res_by_rid["NET-CLEARTEXT"]["properties"]["cvss_heuristic"])
        self.assertEqual(res_by_rid["SECRET-AWS-KEY"]["properties"]["cvss"], 9.8)
        self.assertNotIn("cvss_heuristic", res_by_rid["SECRET-AWS-KEY"]["properties"])

        # Caller dicts untouched
        self.assertEqual(findings, before)

    def test_strict_boolean_opt_in_rejects_truthy_strings(self):
        from lib import report_render as RR
        import json

        findings = self._sample_findings()
        cfg = {"report": {"cvss_enabled": "true", "owasp_top10_enabled": "true"}}
        doc = json.loads(RR.render(findings, fmt="json", context=self._base_context(), cfg=cfg))
        self.assertNotIn("owasp_top10", doc)
        self.assertNotIn("cvss_disclaimer", doc)
        for item in doc["findings"]:
            self.assertNotIn("cvss_heuristic", item)

    def test_markdown_emits_disclaimer_for_sdk_only_heuristic_cvss(self):
        from lib import report_render as RR
        from lib import report_score as RS

        ctx = self._base_context()
        ctx["sdk_findings_list"] = [
            {
                "rule_id": "CUSTOM-SDK-NO-CVSS",
                "title": "SDK issue",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": "MASVS-STORAGE-1",
                "location": "Sdk.java:1",
                "evidence": "ev",
            }
        ]
        md = RR.render([], fmt="markdown", context=ctx, cfg={"report": {"cvss_enabled": True}})
        self.assertIn(RS.CVSS_HEURISTIC_DISCLAIMER, md)

    def test_sarif_descriptor_prefers_upstream_cvss_over_heuristic_on_tie(self):
        from lib import report_render as RR
        import json

        findings = [
            {
                "rule_id": "TIE-RULE",
                "title": "Tie rule upstream",
                "severity": "high",
                "confidence": "confirmed",
                "location": "A.java:1",
                "evidence": "a",
                "cvss": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            },
            {
                "rule_id": "TIE-RULE",
                "title": "Tie rule heuristic",
                "severity": "high",
                "confidence": "confirmed",
                "location": "B.java:2",
                "evidence": "b",
            },
        ]
        sarif = json.loads(RR.render(findings, fmt="sarif", context=self._base_context(), cfg={"report": {"cvss_enabled": True}}))
        self.assertEqual(RR._validate_sarif(sarif), [])
        rule_props = sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]
        self.assertEqual(rule_props["cvss"], 7.5)
        self.assertNotIn("cvss_heuristic", rule_props)


if __name__ == "__main__":
    unittest.main()
