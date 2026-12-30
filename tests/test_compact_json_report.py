"""Tests for --compact-json report ergonomics and golden JSON invariance."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import report as R  # noqa: E402
from lib import report_diff as RD  # noqa: E402


class TestCompactJsonReport(unittest.TestCase):
    def _seed_app(self, root: Path) -> tuple[C.Config, Path]:
        work = root / "work"
        reports = root / "reports"
        pkg = "com.example.compact"
        wd = work / pkg
        wd.mkdir(parents=True)
        apk = root / "app.apk"
        apk.write_bytes(b"PK\x03\x04")
        (wd / "apk.path").write_text(str(apk), encoding="utf-8")

        fake_tok = "sk_live_" + "51H9xYzAbCdEfGhIjKlMnOpQrStUvWx"
        C.write_json(wd / "inventory.json", {
            "package": pkg,
            "version_name": "2.4.0",
            "sha256": "abcd1234" * 8,
            "framework": {"name": "react-native", "language": "JavaScript", "opaque": True, "evidence": ["assets/index.android.bundle"]},
        })
        C.write_json(wd / "static.json", {
            "package": pkg,
            "coverage": {"code_engine": "jadx"},
            "findings": [
                {
                    "rule_id": "CRYPTO-ECB",
                    "title": "AES ECB mode",
                    "severity": "high",
                    "confidence": "confirmed",
                    "masvs": "MASVS-CRYPTO-1",
                    "evidence": "AES/ECB/PKCS5Padding",
                    "location": "src/Crypto.java:10",
                    "origin": "app",
                },
                {
                    "rule_id": "MANIFEST-EXPORTED",
                    "title": "Exported SDK activity",
                    "severity": "medium",
                    "confidence": "likely",
                    "masvs": "MASVS-PLATFORM-1",
                    "evidence": "exported SDK receiver",
                    "location": "AndroidManifest.xml:20",
                    "origin": "sdk",
                    "sdk_package": "com.analytics.sdk",
                },
                {
                    "rule_id": "MANIFEST-PINNING",
                    "title": "Network Security Config certificate pinning",
                    "severity": "info",
                    "confidence": "confirmed",
                    "masvs": "MASVS-NETWORK-2",
                    "evidence": "pin-set configured",
                    "location": "res/xml/network_security_config.xml",
                },
                {
                    "rule_id": "SECRET-STRIPE-KEY",
                    "title": "Hardcoded Stripe key",
                    "severity": "critical",
                    "confidence": "confirmed",
                    "masvs": "MASVS-STORAGE-2",
                    "evidence": fake_tok,
                    "location": "src/Cfg.java:5",
                },
                {
                    "rule_id": "NET-TRUST-ALL",
                    "title": "Permissive TrustManager",
                    "severity": "high",
                    "confidence": "likely",
                    "masvs": "MASVS-NETWORK-2",
                    "evidence": "Custom TrustManager",
                    "location": "src/Pin.java:3",
                    "arbitration": {"state": "refuted_by_observation"},
                },
            ],
        })
        cfg = C.as_config({"paths": {"work": str(work), "reports": str(reports)}})
        return cfg, apk

    def test_compact_json_strips_markdown_metadata_and_exposes_structured_sections(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg, apk = self._seed_app(root)
            res_default = R.render_app(apk, cfg=cfg, fmt="json", compact_json=False)
            default_raw = res_default.path.read_text(encoding="utf-8")
            default_doc = json.loads(default_raw)
            self.assertNotIn("compact", default_doc)
            self.assertIn("findings", default_doc["metadata"])
            self.assertIn("masvs_table", default_doc["metadata"])
            # The third-party/refuted/positive buckets are part of every JSON
            # report (not only --compact-json) so a cross-run comparison of
            # default-format snapshots gates on the full population.
            self.assertIn("sdk_findings", default_doc)
            self.assertIn("refuted_findings", default_doc)
            self.assertIn("positives", default_doc)
            self.assertNotIn("coverage", default_doc)

            res_compact = R.render_app(apk, cfg=cfg, fmt="json", compact_json=True)
            compact_raw = res_compact.path.read_text(encoding="utf-8")
            compact_doc = json.loads(compact_raw)

            self.assertTrue(compact_doc["compact"])
            self.assertIsInstance(compact_doc.get("metadata"), dict)
            meta = compact_doc["metadata"]
            for md_key in ("findings", "masvs_table", "sev_table", "third_party", "appendix_b", "sbom_section"):
                self.assertNotIn(md_key, meta)
            self.assertLess(len(json.dumps(meta)), len(json.dumps(default_doc["metadata"])))
            self.assertIsInstance(meta.get("framework"), dict)
            self.assertEqual(meta["framework"]["name"], "react-native")
            self.assertEqual(meta["pkg"], "com.example.compact")
            self.assertTrue(meta.get("generated_at"))
            self.assertIn("Appendix B", str(meta.get("honesty_note") or ""))
            self.assertIn("total_penalty", meta.get("score_basis") or {})

            self.assertIn("sdk_findings", compact_doc)
            self.assertIn("refuted_findings", compact_doc)
            self.assertIn("positives", compact_doc)
            self.assertIn("coverage", compact_doc)
            self.assertIn("leads", compact_doc)
            self.assertIn("suppressed", compact_doc)
            self.assertEqual(len(compact_doc["sdk_findings"]), 1)
            self.assertEqual(compact_doc["sdk_findings"][0]["origin"], "sdk")
            self.assertEqual(len(compact_doc["refuted_findings"]), 1)
            self.assertEqual(compact_doc["refuted_findings"][0]["rule_id"], "NET-TRUST-ALL")
            self.assertEqual(len(compact_doc["positives"]), 1)
            self.assertEqual(compact_doc["positives"][0]["rule_id"], "MANIFEST-PINNING")
            # One population per number: the positive control is listed once —
            # in doc["positives"], never duplicated inside doc["findings"].
            listed_ids = ([f["rule_id"] for f in compact_doc["findings"]]
                          + [f["rule_id"] for f in compact_doc["positives"]])
            self.assertEqual(listed_ids.count("MANIFEST-PINNING"), 1)
            self.assertNotIn("MANIFEST-PINNING", [f["rule_id"] for f in compact_doc["findings"]])
            self.assertIn("stages", compact_doc["coverage"])
            self.assertIn("controls", compact_doc["coverage"])
            built = R.build_json_report_doc(apk, cfg=cfg, compact_json=True)
            self.assertEqual(len(built["sdk_findings"]), 1)
            self.assertEqual(len(built["refuted_findings"]), 1)
            self.assertEqual(len(built["positives"]), 1)
            self.assertEqual(built["metadata"].get("reachability"), meta.get("reachability"))
            # Redaction holds inside compact JSON too
            self.assertNotIn("51H9xYzAbCdEfGhIjKlMnOpQrStUvWx", compact_raw)

            # Differential comparison remains compatible between default/compact
            # JSON reports: both expose every bucket, so the mixed comparison is
            # clean instead of manufacturing new/fixed entries on a format change.
            diff = RD.compare_reports(compact_doc, default_doc)
            self.assertEqual(diff["current_package"], "com.example.compact")
            self.assertEqual(diff["previous_package"], "com.example.compact")
            self.assertEqual(diff["summary"], {
                "new": 0, "fixed": 0, "regressed": 0, "improved": 0, "unchanged": 5,
                "unmeasured": 0,
            })
            diff_rev = RD.compare_reports(default_doc, compact_doc)
            self.assertEqual(diff_rev["summary"], diff["summary"])

    def test_cli_compact_json_position_and_execution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg, apk = self._seed_app(root)
            cfg_file = root / "cfg.json"
            C.write_json(cfg_file, {"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})
            proc = subprocess.run(
                [
                    str(ROOT / "sec-audit"),
                    "report",
                    "--config", str(cfg_file),
                    "--apk", str(apk),
                    "--format", "json",
                    "--compact-json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            out_file = root / "reports" / "com.example.compact-report.json"
            doc = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertTrue(doc["compact"])
            self.assertIn("sdk_findings", doc)
            self.assertIn("coverage", doc)

    def test_build_json_report_doc_version_matches_badging_in_both_modes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg, apk = self._seed_app(root)
            wd = root / "work" / "com.example.compact"
            C.write_json(wd / "inventory.json", {
                "package": "com.example.compact",
                "sha256": "abcd1234" * 8,
                "badging": {
                    "lines": {
                        "package": ["package: name='com.example.compact' versionCode='7' versionName='9.8.7'"],
                    }
                },
            })
            default_doc = R.build_json_report_doc(apk, cfg=cfg, compact_json=False)
            compact_doc = R.build_json_report_doc(apk, cfg=cfg, compact_json=True)
            full_res = R.render_app(apk, cfg=cfg, fmt="json")
            full_doc = json.loads(full_res.path.read_text(encoding="utf-8"))
            self.assertEqual(full_doc["metadata"]["version"], "9.8.7")
            self.assertEqual(default_doc["metadata"]["version"], "9.8.7")
            self.assertEqual(compact_doc["metadata"]["version"], "9.8.7")


if __name__ == "__main__":
    unittest.main()
