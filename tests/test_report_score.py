"""Unit tests for heuristic CVSS v3.1 base-score computation and validation."""
from __future__ import annotations

import math
import sys
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_AUDIT = _ROOT / "audit"
if str(_AUDIT) not in sys.path:
    sys.path.insert(0, str(_AUDIT))

from lib import common as C  # noqa: E402
from lib import report_score as RS  # noqa: E402
from lib import schema as SC  # noqa: E402


def _cvss31_roundup(val: float) -> float:
    """Official CVSS v3.1 Roundup function (spec Appendix A)."""
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _official_cvss31_base(
    av: str, ac: str, pr: str, ui: str, s: str, c: str, i: str, a: str
) -> float:
    """Official CVSS v3.1 Base Score formula with exact Roundup."""
    av_w = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[av]
    ac_w = {"L": 0.77, "H": 0.44}[ac]
    pr_w = ({"N": 0.85, "L": 0.68, "H": 0.50} if s == "C" else {"N": 0.85, "L": 0.62, "H": 0.27})[pr]
    ui_w = {"N": 0.85, "R": 0.62}[ui]
    cia_w = {"N": 0.0, "L": 0.22, "H": 0.56}
    iss = 1.0 - (1.0 - cia_w[c]) * (1.0 - cia_w[i]) * (1.0 - cia_w[a])
    impact = 6.42 * iss if s == "U" else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av_w * ac_w * pr_w * ui_w
    raw = impact + exploitability if s == "U" else 1.08 * (impact + exploitability)
    return _cvss31_roundup(min(raw, 10.0))


class TestCvssBaseScoring(unittest.TestCase):
    """Pinned tests for CVSS_METRIC_MAP and heuristic CVSS v3.1 base scores."""

    def test_default_config_disables_cvss_and_top10(self):
        defaults = C.default_config()["report"]
        self.assertFalse(defaults["cvss_enabled"])
        self.assertFalse(defaults["owasp_top10_enabled"])

    def test_pinned_reference_vectors_match_official_formula(self):
        cases = [
            # (rule_id, severity, confidence, masvs, expected_vector, expected_score)
            (
                "SECRET-AWS-KEY", "critical", "confirmed", "MASVS-STORAGE-2",
                "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                _official_cvss31_base("L", "L", "N", "N", "U", "H", "N", "N"),
            ),
            (
                "NET-CLEARTEXT", "high", "likely", "MASVS-NETWORK-1",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
                _official_cvss31_base("N", "L", "N", "N", "U", "N", "H", "N"),
            ),
            (
                "IPC-CLIPBOARD-LEAK", "medium", "likely", "MASVS-PLATFORM-3",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                _official_cvss31_base("N", "L", "N", "R", "U", "L", "N", "N"),
            ),
            (
                "STORE-PLAINTEXT", "high", "potential", "MASVS-STORAGE-1",
                "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                _official_cvss31_base("L", "L", "N", "N", "U", "L", "N", "N"),
            ),
            (
                "PLAT-SCREEN-CAPTURE-DISABLED", "low", "confirmed", "MASVS-PLATFORM-3",
                "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                _official_cvss31_base("L", "L", "N", "N", "U", "N", "N", "N"),
            ),
        ]
        for rid, sev, conf, masvs, expected_vec, expected_score in cases:
            with self.subTest(rule_id=rid):
                res = RS.compute_cvss_base({
                    "rule_id": rid,
                    "severity": sev,
                    "confidence": conf,
                    "masvs": masvs,
                })
                self.assertIsNotNone(res)
                self.assertEqual(res["vector"], expected_vec)
                self.assertEqual(res["base_score"], expected_score)
                self.assertEqual(res["version"], "3.1")

    def test_determinism_identical_context(self):
        finding = {"rule_id": "WEB-JS-INTERFACE", "severity": "high", "confidence": "confirmed"}
        self.assertEqual(RS.compute_cvss_base(finding), RS.compute_cvss_base(finding))

    def test_unknown_family_defaults_network_av_and_c_impact(self):
        res = RS.compute_cvss_base({"rule_id": "CUSTOM-XYZ", "severity": "high", "confidence": "confirmed"})
        self.assertIsNotNone(res)
        self.assertEqual(res["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        self.assertEqual(res["base_score"], 7.5)

    def test_dos_family_maps_to_availability(self):
        res = RS.compute_cvss_base({"rule_id": "NET-DOS-FLOOD", "severity": "medium", "confidence": "likely"})
        self.assertIsNotNone(res)
        self.assertEqual(res["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L")
        with self.assertRaises(TypeError):
            RS.CVSS_METRIC_MAP["ac"] = "H"  # type: ignore[index]

    def test_ui_required_explicit_rules(self):
        for rid in RS.CVSS_METRIC_MAP["ui_required_rules"]:
            res = RS.compute_cvss_base({"rule_id": rid, "severity": "high", "confidence": "confirmed"})
            self.assertIsNotNone(res)
            self.assertIn("/UI:R/", res["vector"], rid)

    def test_heuristic_disclaimer_present(self):
        self.assertIn("heuristic", RS.CVSS_HEURISTIC_DISCLAIMER.lower())
        self.assertIn("not an authoritative", RS.CVSS_HEURISTIC_DISCLAIMER.lower())

    def test_schema_normalize_cvss_info(self):
        valid = SC.normalize_cvss_info({
            "base_score": 7.5,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "version": "3.1",
        })
        self.assertEqual(valid["base_score"], 7.5)
        self.assertEqual(valid["version"], "3.1")
        self.assertIsNone(SC.normalize_cvss_info({"base_score": 11.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}))
        self.assertIsNone(SC.normalize_cvss_info({"base_score": 7.5, "vector": "INVALID"}))
        self.assertIsNone(SC.normalize_cvss_info({"base_score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "version": "9.9"}))
        self.assertIsNone(SC.normalize_cvss_info({"base_score": 0.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "version": "3.1"}))
        self.assertIsNone(SC.normalize_cvss_info({"base_score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "version": "4.0"}))
        self.assertIsNone(SC.normalize_cvss_info("not-a-dict"))


if __name__ == "__main__":
    unittest.main()
