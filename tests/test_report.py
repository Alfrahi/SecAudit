"""Report pipeline tests: baseline v2 scoping, expiry, warnings, and migration."""
from __future__ import annotations

import copy
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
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
from scripts import migrate_baseline as MB


class TestBaselineV2(unittest.TestCase):
    """Verify instance-scoped baseline v2 matching, ordering, expiry, and migration."""

    def setUp(self):
        self.old_config = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work_dir = self.root / "work"
        self.reports_dir = self.root / "reports"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.baseline_file = self.root / "baseline.json"
        self._env_patch = mock.patch.dict(os.environ, {
            "SECAUDIT_WORK_DIR": str(self.work_dir),
            "SECAUDIT_REPORTS_DIR": str(self.reports_dir),
        })
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()
        C.CONFIG = C.Config(self.old_config)
        self.td.cleanup()

    def _make_static_finding(self, file_path: str, snippet: str, line: int = 10, rule_id: str = "CRYPTO-ECB") -> dict:
        return SC.from_static({
            "rule_id": rule_id,
            "title": "Weak cipher mode (ECB / no IV)",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": f"1 occurrence in {file_path}",
            "location": f"{file_path}:{line}",
            "snippet": snippet,
            "source": "static",
        }).to_v1()

    def test_baseline_v2_schema_validates_repo_baseline(self):
        schema = json.loads((AUDIT_DIR / "schemas" / "baseline-v2.schema.json").read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(schema)
        baseline = json.loads((AUDIT_DIR / "baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(baseline.get("version"), 2)
        jsonschema.validate(instance=baseline, schema=schema)

    def test_new_instance_of_accepted_rule_is_not_suppressed(self):
        f1 = self._make_static_finding("sources/com/example/OldCrypto.java", 'Cipher.getInstance("AES/ECB/PKCS5Padding")', 12)
        f2 = self._make_static_finding("sources/com/example/NewCrypto.java", 'Cipher.getInstance("AES/ECB/NoPadding")', 45)

        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [{
                "finding_id": f1["finding_id"],
                "rule_id": "CRYPTO-ECB",
                "package": "com.example",
                "expires": "2027-06-01",
                "reason": "legacy module scheduled for removal",
                "by": "sec-lead",
                "date": "2026-11-01",
            }],
        }), encoding="utf-8")

        findings = [f1, f2]
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            R.apply_baseline(findings, package="com.example", today="2026-11-25")

        self.assertTrue(findings[0].get("suppressed"))
        self.assertFalse(findings[1].get("suppressed", False))
        self.assertEqual(findings[0]["suppression"]["scope_type"], "finding_id")
        self.assertFalse(findings[0]["suppression"]["legacy_scope"])
        score, _ = R._score(findings)
        self.assertLess(score, 100)

    def test_entity_scoped_suppression_with_package(self):
        f1 = self._make_static_finding("sources/com/example/A.java", "AES/ECB", 10)
        f2 = self._make_static_finding("sources/com/example/B.java", "AES/ECB", 20)

        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [{
                "rule_id": "CRYPTO-ECB",
                "entity": "sources/com/example/A.java",
                "package": "com.example",
                "expires": "2027-06-01",
                "reason": "accepted for A only",
            }],
        }), encoding="utf-8")

        findings = [f1, f2]
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            R.apply_baseline(findings, package="com.example", today="2026-11-25")

        self.assertTrue(findings[0].get("suppressed"))
        self.assertFalse(findings[1].get("suppressed", False))
        self.assertEqual(findings[0]["suppression"]["scope_type"], "entity")

    def test_pre_canonicalisation_alias_rule_id_matches_in_load_findings(self):
        slug = "com.example.alias"
        app_dir = self.work_dir / slug
        app_dir.mkdir(parents=True)
        (app_dir / "dynamic").mkdir(parents=True)
        C.write_json(app_dir / "inventory.json", {"package": slug})
        C.write_json(app_dir / "mobsf.json", {
            "findings": [{
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES ECB mode",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "AES/ECB detected",
                "location": "com/example/Legacy.java",
            }],
        })
        C.write_json(app_dir / "dynamic" / "findings.json", {
            "findings": [{
                "rule_id": "DYN-NET-CLEARTEXT",
                "title": "Cleartext HTTP",
                "severity": "high",
                "masvs": "MASVS-NETWORK-1",
                "confidence": "confirmed",
                "evidence": "http://api.example.test",
                "location": "runtime",
                "cls": "java.net.URL",
                "method": "openConnection",
            }],
        })

        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [
                {
                    "rule_id": "MOBSF-android_aes_ecb",
                    "entity": "com/example/Legacy.java",
                    "package": slug,
                    "expires": "2027-06-01",
                    "reason": "accepted mobsf alias",
                },
                {
                    "rule_id": "DYN-NET-CLEARTEXT",
                    "entity": "java.net.URL#openConnection",
                    "package": slug,
                    "expires": "2027-06-01",
                    "reason": "accepted dynamic alias",
                },
            ],
        }), encoding="utf-8")

        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            loaded = R.load_findings(slug)

        by_rule = {f["rule_id"]: f for f in loaded}
        self.assertIn("CRYPTO-ECB", by_rule)
        self.assertIn("NET-CLEARTEXT", by_rule)
        self.assertTrue(by_rule["CRYPTO-ECB"].get("suppressed"))
        self.assertTrue(by_rule["NET-CLEARTEXT"].get("suppressed"))

    def test_legacy_rule_wide_entry_works_with_warning(self):
        f1 = self._make_static_finding("sources/com/example/A.java", "AES/ECB", 10)
        self.baseline_file.write_text(json.dumps({
            "version": 1,
            "suppressions": [{
                "rule_id": "CRYPTO-ECB",
                "reason": "legacy rule-wide acceptance",
                "by": "owner",
                "date": "2026-01-10",
            }],
        }), encoding="utf-8")

        buf = io.StringIO()
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file), redirect_stdout(buf):
            R.apply_baseline([f1], package="com.example")

        self.assertTrue(f1.get("suppressed"))
        self.assertTrue(f1["suppression"]["legacy_scope"])
        self.assertIn("legacy_scope=true", buf.getvalue())

    def test_expiry_enforced_and_rendered_in_section_7(self):
        slug = "com.example.exp"
        app_dir = self.work_dir / slug
        app_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        apk.write_bytes(b"PK\x03\x04dummy")
        (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "abc123"})

        f_expired = self._make_static_finding("sources/com/example/Exp.java", "AES/ECB", 10, rule_id="CRYPTO-ECB")
        f_active = self._make_static_finding("sources/com/example/Act.java", "http://test.invalid", 20, rule_id="NET-CLEARTEXT")
        C.write_json(app_dir / "static.json", {"findings": [f_expired, f_active]})

        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [
                {
                    "finding_id": f_expired["finding_id"],
                    "rule_id": "CRYPTO-ECB",
                    "package": slug,
                    "expires": "2020-01-01",
                    "reason": "expired exception",
                    "by": "alice",
                    "date": "2019-06-01",
                },
                {
                    "finding_id": f_active["finding_id"],
                    "rule_id": "NET-CLEARTEXT",
                    "package": slug,
                    "expires": "2099-01-01",
                    "reason": "active exception",
                    "by": "bob",
                    "date": "2026-11-01",
                },
            ],
        }), encoding="utf-8")

        buf = io.StringIO()
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file), redirect_stdout(buf):
            res = R.render_app(apk, fmt="markdown")

        by_rule = {f["rule_id"]: f for f in res.findings}
        self.assertFalse(by_rule["CRYPTO-ECB"].get("suppressed", False))
        self.assertTrue(by_rule["NET-CLEARTEXT"].get("suppressed"))
        self.assertIn("expired on 2020-01-01", buf.getvalue())

        md = res.path.read_text(encoding="utf-8")
        self.assertIn("## 7. Suppressed findings (accepted risk)", md)
        self.assertIn("scope: `finding_id:", md)
        self.assertIn("expires: `2099-01-01`", md)
        self.assertIn("Expired baseline entries (not applied)", md)
        self.assertIn("2020-01-01", md)

    def test_invalid_expiry_date_fails_closed_with_warning(self):
        f1 = self._make_static_finding("sources/com/example/A.java", "AES/ECB", 10)
        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [{
                "finding_id": f1["finding_id"],
                "rule_id": "CRYPTO-ECB",
                "expires": "not-a-date",
                "reason": "bad date",
            }],
        }), encoding="utf-8")

        buf = io.StringIO()
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file), redirect_stdout(buf):
            R.apply_baseline([f1], package="com.example")

        self.assertFalse(f1.get("suppressed", False))
        self.assertIn("invalid expires", buf.getvalue())

    def test_typo_in_rule_id_and_unmatched_finding_id_emit_warnings(self):
        f1 = self._make_static_finding("sources/com/example/A.java", "AES/ECB", 10)
        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [
                {"rule_id": "CRYPTO-ECC", "reason": "typo rule"},
                {"finding_id": "0000000000000000", "rule_id": "CRYPTO-ECB", "package": "com.example", "reason": "typo id"},
            ],
        }), encoding="utf-8")

        buf = io.StringIO()
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file), redirect_stdout(buf):
            R.apply_baseline([f1], package="com.example")

        out = buf.getvalue()
        self.assertIn("unknown rule_id 'CRYPTO-ECC'", out)
        self.assertIn("CRYPTO-ECB", out)
        self.assertIn("matched no finding", out)

    def test_unmatched_rule_wide_entry_warns_even_for_prefix_accepted_families(self):
        # A rule-wide entry that matches nothing must never be a silent
        # no-op — for a runtime-generated id space (accepted by prefix, so
        # the typo check cannot flag it) the unmatched warning is the only
        # diagnostic a mistyped entry gets.
        mobsf_f = SC.from_mobsf({
            "rule_id": "MOBSF-android_aes_ecb",
            "title": "AES ECB",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "ECB",
            "location": "sources/com/example/Crypto.java",
        }).to_v1()
        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [
                {"rule_id": "MOBSF-PERMM", "reason": "typo of MOBSF-PERM"},
                {"rule_id": "MOBSF-PERM", "reason": "valid but absent from this app"},
                {"rule_id": "MOBSF-android_aes_ecb", "reason": "accepted"},
                {"rule_id": "NET-TRUST-ALL", "reason": "known rule, absent from this app"},
            ],
        }), encoding="utf-8")

        buf = io.StringIO()
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file), redirect_stdout(buf):
            out = R.apply_baseline([dict(mobsf_f)], package="com.example")

        self.assertTrue(out[0].get("suppressed"))
        # The typo'd MOBSF- id gets no unknown-rule_id warning (prefix
        # accepted), so the unmatched warning is its only diagnostic.
        self.assertIn("matched no finding", buf.getvalue())
        self.assertIn("MOBSF-PERMM", buf.getvalue())
        # A valid unaliased dynamic id is indistinguishable from a typo in
        # its runtime-generated space, so it warns too — deliberate and
        # fail-safe (silencing it would hide the typo case again).
        self.assertIn("MOBSF-PERM matched no finding", buf.getvalue())
        # The matching rule-wide entry stays quiet about matching.
        self.assertNotIn("MOBSF-android_aes_ecb matched no finding", buf.getvalue())
        # A known rule-wide id that simply did not fire in this app is not
        # a typo: no matched-no-finding noise for it either.
        self.assertNotIn("NET-TRUST-ALL matched no finding", buf.getvalue())

    def test_rerun_produces_identical_finding_id_set_across_line_shifts(self):
        slug = "com.example.rerun"
        app_dir = self.work_dir / slug
        app_dir.mkdir(parents=True)
        C.write_json(app_dir / "inventory.json", {"package": slug})

        raw1 = {
            "rule_id": "CRYPTO-ECB",
            "title": "Weak cipher mode",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "1 occurrence",
            "location": "sources/com/example/Crypto.java:14",
            "snippet": 'Cipher.getInstance("AES/ECB/PKCS5Padding")',
        }
        expected_id = SC.from_static(raw1).finding_id
        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [{
                "finding_id": expected_id,
                "rule_id": "CRYPTO-ECB",
                "package": slug,
                "expires": "2099-01-01",
                "reason": "accepted",
            }],
        }), encoding="utf-8")

        C.write_json(app_dir / "static.json", {"findings": [raw1]})
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            run1 = R.load_findings(slug)

        raw2 = dict(raw1, location="sources/com/example/Crypto.java:289")
        C.write_json(app_dir / "static.json", {"findings": [raw2]})
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            run2 = R.load_findings(slug)

        self.assertEqual([f["finding_id"] for f in run1], [f["finding_id"] for f in run2])
        self.assertTrue(run1[0].get("suppressed"))
        self.assertTrue(run2[0].get("suppressed"))

    def test_baseline_v2_disable_flag_falls_back_to_v1_semantics(self):
        f1 = self._make_static_finding("sources/com/example/A.java", "AES/ECB", 10)
        f2 = self._make_static_finding("sources/com/example/B.java", "http://test.invalid", 20, rule_id="NET-CLEARTEXT")
        self.baseline_file.write_text(json.dumps({
            "version": 1,
            "suppressions": [
                {"rule_id": "CRYPTO-ECB", "reason": "v1"},
                {"rule_id": "NET-CLEARTEXT", "expires": "2020-01-01", "reason": "expired even in v1"},
            ],
        }), encoding="utf-8")
        cfg = C.Config({"report": {"baseline_v2": False}})
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            R.apply_baseline([f1, f2], package="com.example", cfg=cfg, today="2026-11-25")
        self.assertTrue(f1.get("suppressed"))
        self.assertNotIn("legacy_scope", f1["suppression"])
        self.assertFalse(f2.get("suppressed", False))

    def test_migrate_baseline_v1_to_v2_and_cli(self):
        f1 = self._make_static_finding("sources/com/example/A.java", "AES/ECB", 10)
        f2 = self._make_static_finding("sources/com/example/B.java", "AES/ECB", 22)
        v1 = {
            "version": 1,
            "suppressions": [
                {"rule_id": "CRYPTO-ECB", "package": "com.example", "reason": "accepted", "by": "sec", "date": "2026-01-01"},
                {"rule_id": "NET-CLEARTEXT", "package": "com.other", "reason": "unseen"},
            ],
        }
        v2 = R.migrate_baseline(
            v1,
            findings={"com.example": [f1, f2]},
            expires_days=30,
            today="2026-11-25",
        )
        self.assertEqual(v2["version"], 2)
        schema = json.loads((AUDIT_DIR / "schemas" / "baseline-v2.schema.json").read_text(encoding="utf-8"))
        jsonschema.validate(instance=v2, schema=schema)

        fids = {e.get("finding_id") for e in v2["suppressions"] if e.get("finding_id")}
        self.assertEqual(fids, {f1["finding_id"], f2["finding_id"]})
        for e in v2["suppressions"]:
            self.assertEqual(e["expires"], "2026-12-25")
        unmatched = [e for e in v2["suppressions"] if not e.get("finding_id")]
        self.assertEqual(len(unmatched), 1)
        self.assertTrue(unmatched[0]["legacy_scope"])

        # CLI script round-trip
        app_dir = self.work_dir / "com.example"
        app_dir.mkdir(parents=True)
        C.write_json(app_dir / "inventory.json", {"package": "com.example"})
        C.write_json(app_dir / "findings.all.json", [f1, f2])
        in_path = self.root / "v1.json"
        out_path = self.root / "v2.json"
        in_path.write_text(json.dumps(v1), encoding="utf-8")
        rc = MB.main([
            "--baseline", str(in_path),
            "--out", str(out_path),
            "--work-dir", str(self.work_dir),
            "--expires", "2027-03-01",
        ])
        self.assertEqual(rc, 0)
        cli_doc = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(cli_doc["version"], 2)
        jsonschema.validate(instance=cli_doc, schema=schema)
        self.assertEqual({e.get("finding_id") for e in cli_doc["suppressions"] if e.get("finding_id")}, fids)

    def test_suppression_roundtrip_preserves_v2_metadata_in_schema(self):
        f1 = self._make_static_finding("sources/com/example/A.java", "AES/ECB", 10)
        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [{
                "finding_id": f1["finding_id"],
                "rule_id": "CRYPTO-ECB",
                "package": "com.example",
                "expires": "2027-06-01",
                "reason": "accepted risk",
                "by": "owner",
                "date": "2026-11-25",
            }],
        }), encoding="utf-8")
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            R.apply_baseline([f1], package="com.example", today="2026-11-25")

        canon = SC.Finding.from_v1(f1)
        self.assertEqual(canon.suppression["expires"], "2027-06-01")
        self.assertEqual(canon.suppression["scope_type"], "finding_id")
        v1_back = canon.to_v1()
        self.assertEqual(v1_back["suppressed_expires"], "2027-06-01")
        self.assertEqual(v1_back["suppressed_scope_type"], "finding_id")

    def test_suppression_preserved_across_merge_in_both_orders(self):
        static_f = self._make_static_finding("sources/com/example/Crypto.java", "AES/ECB", 10)
        mobsf_f = SC.from_mobsf({
            "rule_id": "MOBSF-android_aes_ecb",
            "title": "AES ECB",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "ECB",
            "location": "sources/com/example/Crypto.java",
        }).to_v1()

        # Case 1: mobsf suppressed, static unsuppressed, static listed first (src suppressed -> dst)
        s1 = dict(static_f)
        m1 = dict(mobsf_f, suppressed=True, suppression={"reason": "mobsf accepted", "legacy_scope": False})
        merged1 = R._merge_duplicates([s1, m1])
        self.assertEqual(len(merged1), 1)
        self.assertTrue(merged1[0].get("suppressed"))
        self.assertEqual(merged1[0]["suppression"]["reason"], "mobsf accepted")

        # Case 2: static suppressed, mobsf unsuppressed, mobsf listed first (dst unsuppressed <- src suppressed)
        s2 = dict(static_f, suppressed=True, suppression={"reason": "static accepted", "legacy_scope": False})
        m2 = dict(mobsf_f)
        merged2 = R._merge_duplicates([m2, s2])
        self.assertEqual(len(merged2), 1)
        self.assertTrue(merged2[0].get("suppressed"))
        self.assertEqual(merged2[0]["suppression"]["reason"], "static accepted")

    def test_migrate_baseline_canonicalises_alias_and_handles_flat_list(self):
        mobsf_f = SC.from_mobsf({
            "rule_id": "MOBSF-android_aes_ecb",
            "title": "AES ECB",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "ECB",
            "location": "com/example/Crypto.java",
        }).to_v1()
        v1 = {
            "version": 1,
            "suppressions": [{
                "rule_id": "MOBSF-android_aes_ecb",
                "package": "com.example",
                "reason": "accepted",
            }],
        }
        v2 = R.migrate_baseline(v1, findings=[mobsf_f], default_expires="2027-06-01")
        self.assertEqual(len(v2["suppressions"]), 1)
        entry = v2["suppressions"][0]
        self.assertEqual(entry["finding_id"], mobsf_f["finding_id"])
        self.assertEqual(entry["rule_id"], "CRYPTO-ECB")
        self.assertEqual(entry["package"], "com.example")

    def test_migrate_baseline_keeps_entity_scoped_siblings_and_stays_idempotent(self):
        # Entity scope participates in the migration dedupe key: three
        # entity-scoped entries sharing rule_id and package suppress three
        # different sites, so all three must survive (an exact duplicate
        # still folds to one).
        schema = json.loads((AUDIT_DIR / "schemas" / "baseline-v2.schema.json").read_text(encoding="utf-8"))
        entries = [
            {"rule_id": "NET-TRUST-ALL", "entity": {"id": f"com.app.Api.m{i}", "type": "method"},
             "package": "com.app", "reason": f"r{i}"}
            for i in (1, 2, 3)
        ]
        v2 = R.migrate_baseline({"version": 2, "suppressions": entries}, today="2026-12-13")
        self.assertEqual(len(v2["suppressions"]), 3)
        self.assertEqual({e["entity"]["id"] for e in v2["suppressions"]},
                         {f"com.app.Api.m{i}" for i in (1, 2, 3)})
        jsonschema.validate(instance=v2, schema=schema)

        # Re-migrating the v2 output neither duplicates nor drops entries.
        again = R.migrate_baseline(v2, today="2026-12-13")
        self.assertEqual(len(again["suppressions"]), 3)
        self.assertEqual({e["reason"] for e in again["suppressions"]}, {"r1", "r2", "r3"})

        dup = R.migrate_baseline(
            {"version": 2, "suppressions": [entries[0], dict(entries[0])]}, today="2026-12-13",
        )
        self.assertEqual(len(dup["suppressions"]), 1)

        # A dict entity and a string entity holding equivalent JSON text are
        # different scopes: the serialization is type-tagged so they can
        # never collide in the dedupe key.
        mixed = R.migrate_baseline({"version": 2, "suppressions": [
            {"rule_id": "NET-TRUST-ALL", "package": "com.app",
             "entity": {"id": "com.app.Api.m1", "type": "method"}, "reason": "r-dict"},
            {"rule_id": "NET-TRUST-ALL", "package": "com.app",
             "entity": '{"id": "com.app.Api.m1", "type": "method"}', "reason": "r-string"},
        ]}, today="2026-12-13")
        self.assertEqual(len(mixed["suppressions"]), 2)
        self.assertEqual({e["reason"] for e in mixed["suppressions"]}, {"r-dict", "r-string"})

        # Legacy rule-wide expansion over findings that carry no finding_id
        # keys each v2 entry by entity, so two matched sites both survive.
        f1 = {"rule_id": "WEB-SSL-ERROR", "cls": "com.example.A", "location": "sources/com/example/A.java"}
        f2 = {"rule_id": "WEB-SSL-ERROR", "cls": "com.example.B", "location": "sources/com/example/B.java"}
        v1 = {"version": 1, "suppressions": [{"rule_id": "WEB-SSL-ERROR", "reason": "acc"}]}
        expanded = R.migrate_baseline(v1, [f1, f2], today="2026-12-13")
        self.assertEqual(len(expanded["suppressions"]), 2)
        self.assertEqual({e["entity"] for e in expanded["suppressions"]},
                         {"sources/com/example/A.java", "sources/com/example/B.java"})
        jsonschema.validate(instance=expanded, schema=schema)

    def test_migrate_baseline_cli_preserves_entity_scoped_siblings(self):
        # The CLI wrapper drives the same in-memory migration: entity-scoped
        # siblings discovered from work-dir findings must all be written out.
        f1 = {"rule_id": "WEB-SSL-ERROR", "cls": "com.example.A",
              "location": "sources/com/example/A.java", "package": "com.example"}
        f2 = {"rule_id": "WEB-SSL-ERROR", "cls": "com.example.B",
              "location": "sources/com/example/B.java", "package": "com.example"}
        app_dir = self.work_dir / "com.example"
        app_dir.mkdir(parents=True)
        C.write_json(app_dir / "inventory.json", {"package": "com.example"})
        C.write_json(app_dir / "findings.all.json", [f1, f2])
        v1 = {"version": 1, "suppressions": [{"rule_id": "WEB-SSL-ERROR", "reason": "acc"}]}
        in_path = self.root / "v1-entities.json"
        out_path = self.root / "v2-entities.json"
        in_path.write_text(json.dumps(v1), encoding="utf-8")
        rc = MB.main([
            "--baseline", str(in_path),
            "--out", str(out_path),
            "--work-dir", str(self.work_dir),
            "--expires", "2027-03-01",
        ])
        self.assertEqual(rc, 0)
        cli_doc = json.loads(out_path.read_text(encoding="utf-8"))
        schema = json.loads((AUDIT_DIR / "schemas" / "baseline-v2.schema.json").read_text(encoding="utf-8"))
        jsonschema.validate(instance=cli_doc, schema=schema)
        self.assertEqual(len(cli_doc["suppressions"]), 2)
        self.assertEqual({e.get("entity") for e in cli_doc["suppressions"]},
                         {"sources/com/example/A.java", "sources/com/example/B.java"})

    def test_entity_id_strips_line_and_column_and_checks_type(self):
        raw = {"location": "sources/com/example/A.java:10:20"}
        eid, etype = R._entity_id_and_type(raw)
        self.assertEqual(eid, "sources/com/example/A.java")
        self.assertEqual(etype, "")
        self.assertFalse(R._entity_matches_entry({"type": "method", "id": "sources/com/example/A.java"}, raw))

    def test_invalid_today_falls_back_with_warning_not_disabling_expiry(self):
        f1 = self._make_static_finding("sources/com/example/A.java", "AES/ECB", 10)
        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [{
                "finding_id": f1["finding_id"],
                "rule_id": "CRYPTO-ECB",
                "expires": "2020-01-01",
                "reason": "expired",
            }],
        }), encoding="utf-8")
        buf = io.StringIO()
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file), redirect_stdout(buf):
            R.apply_baseline([f1], package="com.example", today="not-a-date")
        self.assertFalse(f1.get("suppressed", False))
        self.assertIn("invalid 'today' date", buf.getvalue())
        self.assertIn("expired on 2020-01-01", buf.getvalue())

    def test_entity_only_entry_emits_warning_on_load_and_apply(self):
        f1 = self._make_static_finding("sources/com/example/A.java", "AES/ECB", 10)
        self.baseline_file.write_text(json.dumps({
            "version": 2,
            "suppressions": [{"entity": "sources/com/example/A.java", "reason": "missing rule_id"}],
        }), encoding="utf-8")
        buf = io.StringIO()
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file), redirect_stdout(buf):
            loaded = R.load_baseline()
            R.apply_baseline([f1], package="com.example")
        self.assertEqual(loaded, [])
        self.assertIn("without 'finding_id' or 'rule_id'", buf.getvalue())


class TestSarifFingerprints(unittest.TestCase):
    """Verify SARIF partialFingerprints distinguish distinct dynamic findings."""

    def test_two_dynamic_findings_same_rule_produce_distinct_fingerprints(self):
        f1 = {
            "rule_id": "DYN-PRIV-DEVICE-ID",
            "title": "Device identifier read at runtime",
            "severity": "medium",
            "masvs": "MASVS-PRIVACY-2",
            "confidence": "confirmed",
            "evidence": "TelephonyManager.getDeviceId()",
            "location": "runtime",
            "source": "dynamic",
            "cls": "android.telephony.TelephonyManager",
            "method": "getDeviceId",
        }
        f2 = {
            "rule_id": "DYN-PRIV-DEVICE-ID",
            "title": "Device identifier read at runtime",
            "severity": "medium",
            "masvs": "MASVS-PRIVACY-2",
            "confidence": "confirmed",
            "evidence": "TelephonyManager.getImei()",
            "location": "runtime",
            "source": "dynamic",
            "cls": "android.telephony.TelephonyManager",
            "method": "getImei",
        }
        doc = json.loads(R.render_sarif([f1, f2]))
        results = doc["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        fp1 = results[0]["partialFingerprints"]["primaryLocationHash"]
        fp2 = results[1]["partialFingerprints"]["primaryLocationHash"]
        self.assertNotEqual(fp1, fp2)

    def test_dynamic_findings_without_method_still_disambiguated_by_evidence(self):
        f1 = {
            "rule_id": "DYN-NET-CLEARTEXT",
            "title": "Cleartext HTTP request at runtime",
            "severity": "high",
            "masvs": "MASVS-NETWORK-1",
            "confidence": "confirmed",
            "evidence": "http://one.example.test/a",
            "location": "runtime",
            "source": "dynamic",
        }
        f2 = dict(f1, evidence="http://two.example.test/b")
        doc = json.loads(R.render_sarif([f1, f2]))
        results = doc["runs"][0]["results"]
        self.assertNotEqual(
            results[0]["partialFingerprints"]["primaryLocationHash"],
            results[1]["partialFingerprints"]["primaryLocationHash"],
        )

    def test_canonicalised_dynamic_findings_keep_distinct_fingerprints(self):
        f1 = SC.from_dynamic({
            "rule_id": "DYN-CRYPTO-ECB",
            "title": "ECB cipher",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "confirmed",
            "evidence": "Cipher.getInstance(AES/ECB)",
            "location": "runtime",
            "cls": "com.example.CryptoA",
            "method": "encrypt",
            "source": "dynamic",
        }).to_v1()
        f2 = SC.from_dynamic({
            "rule_id": "DYN-CRYPTO-ECB",
            "title": "ECB cipher",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "confirmed",
            "evidence": "Cipher.getInstance(AES/ECB)",
            "location": "runtime",
            "cls": "com.example.CryptoB",
            "method": "decrypt",
            "source": "dynamic",
        }).to_v1()
        f1["rule_id"] = "CRYPTO-ECB"
        f2["rule_id"] = "CRYPTO-ECB"
        doc = json.loads(R.render_sarif([f1, f2]))
        results = doc["runs"][0]["results"]
        self.assertNotEqual(
            results[0]["partialFingerprints"]["primaryLocationHash"],
            results[1]["partialFingerprints"]["primaryLocationHash"],
        )

    def test_long_dynamic_evidence_beyond_120_chars_produces_distinct_fingerprints(self):
        prefix = "https://api.example.test/v1/" + ("a" * 110)
        f1 = {
            "rule_id": "DYN-NET-CLEARTEXT",
            "title": "Cleartext HTTP request at runtime",
            "severity": "high",
            "masvs": "MASVS-NETWORK-1",
            "confidence": "confirmed",
            "evidence": prefix + "/one",
            "location": "runtime",
            "source": "dynamic",
        }
        f2 = dict(f1, evidence=prefix + "/two")
        doc = json.loads(R.render_sarif([f1, f2]))
        results = doc["runs"][0]["results"]
        self.assertNotEqual(
            results[0]["partialFingerprints"]["primaryLocationHash"],
            results[1]["partialFingerprints"]["primaryLocationHash"],
        )

    def test_static_finding_with_method_keeps_distinct_fingerprints_and_line_shift_stability(self):
        f1 = {
            "rule_id": "CRYPTO-ECB",
            "title": "Weak cipher mode",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "1 occurrence",
            "location": "sources/com/example/Crypto.java:42",
            "source": "static",
            "cls": "com.example.Crypto",
            "method": "encrypt",
        }
        f2 = dict(f1, cls="com.example.Crypto", method="decrypt")
        f1_shifted = dict(f1, location="sources/com/example/Crypto.java:84")
        doc = json.loads(R.render_sarif([f1, f2, f1_shifted]))
        results = doc["runs"][0]["results"]
        self.assertNotEqual(
            results[0]["partialFingerprints"]["primaryLocationHash"],
            results[1]["partialFingerprints"]["primaryLocationHash"],
        )
        self.assertEqual(
            results[0]["partialFingerprints"]["primaryLocationHash"],
            results[2]["partialFingerprints"]["primaryLocationHash"],
        )
        self.assertNotEqual(
            results[0]["partialFingerprints"]["primaryLocationLineHash"],
            results[2]["partialFingerprints"]["primaryLocationLineHash"],
        )

    def test_sarif_normalizes_uris_suppresses_positives_and_includes_leads_as_review(self):
        findings = [
            {
                "rule_id": "MANIFEST-DEBUGGABLE",
                "title": "Debuggable",
                "severity": "high",
                "confidence": "confirmed",
                "location": "",
                "evidence": "debuggable=true",
            },
            {
                "rule_id": "MANIFEST-SIGNING-MODERN",
                "title": "Modern signing",
                "severity": "info",
                "confidence": "confirmed",
                "positive": True,
                "location": "APK signature",
                "evidence": "v2/v3",
            },
            {
                "rule_id": "MANIFEST-PINNING",
                "title": "Pinning",
                "severity": "info",
                "confidence": "confirmed",
                "positive": True,
                "location": "res/xml/",
                "evidence": "api.example.com",
            },
        ]
        leads = [
            {
                "finding_id": "abcd1234abcd1234",
                "rule_id": "CRYPTO-STATICIV",
                "title": "Static IV",
                "severity": "high",
                "confidence": "potential",
                "location": "A.java:10",
                "evidence": "new IvParameterSpec",
            }
        ]
        doc = json.loads(R.render_sarif(findings, context={
            "pkg": "com.example.test",
            "sha": "0" * 64,
            "score": 80,
            "rating": "good",
            "potential_leads": leads,
        }))
        schema = json.loads((AUDIT_DIR / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
        jsonschema.validate(instance=doc, schema=schema)
        run = doc["runs"][0]
        self.assertTrue(run["invocations"][0]["executionSuccessful"])
        self.assertEqual(run["properties"]["package"], "com.example.test")
        results = run["results"]
        self.assertEqual(len(results), 4)
        by_rule = {r["ruleId"]: r for r in results}
        self.assertEqual(by_rule["MANIFEST-DEBUGGABLE"]["kind"], "fail")
        self.assertEqual(by_rule["MANIFEST-DEBUGGABLE"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "AndroidManifest.xml")
        self.assertEqual(by_rule["MANIFEST-SIGNING-MODERN"]["kind"], "informational")
        self.assertEqual(by_rule["MANIFEST-SIGNING-MODERN"]["suppressions"][0]["kind"], "inSource")
        self.assertEqual(by_rule["MANIFEST-SIGNING-MODERN"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "META-INF/MANIFEST.MF")
        self.assertEqual(by_rule["MANIFEST-PINNING"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "res/xml/network_security_config.xml")
        self.assertEqual(by_rule["CRYPTO-STATICIV"]["kind"], "review")
        self.assertEqual(by_rule["CRYPTO-STATICIV"]["level"], "error")
        self.assertTrue(by_rule["CRYPTO-STATICIV"]["properties"]["lead"])
        self.assertEqual(by_rule["CRYPTO-STATICIV"]["properties"]["confidence"], "potential")
        for r in results:
            uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertNotIn(uri, ("unknown", "APK signature"))
            self.assertFalse(uri.endswith("/"))


class TestSarifEnrichment(unittest.TestCase):
    """Verify SARIF driver version, taxonomies, helpUri, tags, and schema compliance."""

    def test_sarif_enrichment_validates_against_schema(self):
        findings = [
            SC.from_static({
                "rule_id": "CRYPTO-ECB",
                "title": "Weak cipher mode (ECB / no IV)",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "1 occurrence",
                "location": "sources/com/example/Crypto.java:42",
                "cwe": "CWE-327",
                "remediation": "Use AES/GCM/NoPadding.",
                "source": "static",
            }).to_v1(),
            SC.from_dynamic({
                "rule_id": "DYN-NET-CLEARTEXT",
                "title": "Cleartext HTTP request at runtime",
                "severity": "high",
                "masvs": "MASVS-NETWORK-1",
                "confidence": "confirmed",
                "evidence": "http://api.example.test",
                "location": "runtime",
                "cls": "java.net.URL",
                "method": "openConnection",
                "source": "dynamic",
            }).to_v1(),
        ]
        sarif_doc = json.loads(R.render_sarif(findings))
        schema = json.loads((AUDIT_DIR / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
        jsonschema.validate(instance=sarif_doc, schema=schema)

        run = sarif_doc["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["version"], C.package_version())
        self.assertNotEqual(driver["version"], "1.0.0")
        self.assertIn("taxonomies", run)
        self.assertEqual(run["taxonomies"][0]["name"], "OWASP-MASVS")
        self.assertEqual(len(run["taxonomies"][0]["taxa"]), 24)

        rules_by_id = {r["id"]: r for r in driver["rules"]}
        crypto_rule = rules_by_id["CRYPTO-ECB"]
        self.assertEqual(crypto_rule["helpUri"], "https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-1")
        self.assertIn("MASVS-CRYPTO-1", crypto_rule["properties"]["tags"])
        self.assertIn("CWE-327", crypto_rule["properties"]["tags"])
        self.assertIn("security", crypto_rule["properties"]["tags"])
        self.assertEqual(crypto_rule["relationships"][0]["target"]["id"], "MASVS-CRYPTO-1")

    def test_sarif_malformed_taxonomy_degrades_with_warning(self):
        from lib import masvs_taxonomy as MT

        buf = io.StringIO()
        with mock.patch.object(MT, "load_catalog", side_effect=json.JSONDecodeError("bad", "{", 1)), \
             redirect_stdout(buf):
            sarif_doc = json.loads(R.render_sarif([{
                "rule_id": "CRYPTO-ECB",
                "title": "Weak cipher mode",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "e",
                "location": "A.java:1",
            }]))
        schema = json.loads((AUDIT_DIR / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
        jsonschema.validate(instance=sarif_doc, schema=schema)
        self.assertIn("unable to load MASVS taxonomy", buf.getvalue())
        self.assertNotIn("taxa", sarif_doc["runs"][0]["taxonomies"][0])

    def test_sarif_reports_suppressed_findings_as_external_suppressions(self):
        """A SARIF-only CI consumer used to read an accepted risk as *absent*:
        suppressed findings never reached render_sarif, so its suppressions
        block was unreachable for report output."""
        results = [
            {"rule_id": "SECRET-ASSIGN", "title": "Hardcoded key", "severity": "high",
             "confidence": "likely", "location": "A.java:1", "evidence": "token=..."},
        ]
        suppressed = [{
            "rule_id": "SECRET-ASSIGN", "title": "Hardcoded key", "severity": "critical",
            "confidence": "confirmed", "location": "B.java:2", "evidence": "token=...",
            "suppressed": True, "suppressed_reason": "documented accepted risk",
            "suppression": {"reason": "documented accepted risk", "by": "bob"},
        }]
        # Deduplication must not depend on finding_id being present: hand-built
        # findings without a canonical id still dedupe on (rule, location), so
        # a suppressed twin of an active finding is not emitted twice.
        same_site = [dict(a, finding_id="") for a in suppressed]
        doc_twice = json.loads(R.render_sarif(results, context={
            "suppressed_findings": suppressed + same_site,
        }))
        self.assertEqual(
            len([r for r in doc_twice["runs"][0]["results"] if r.get("suppressions")]), 1
        )
        shared_site = [dict(a, finding_id="") for a in suppressed]
        shared_site[0]["location"] = "A.java:1"
        doc_shared = json.loads(R.render_sarif(results, context={
            "suppressed_findings": shared_site,
        }))
        self.assertEqual(len(doc_shared["runs"][0]["results"]), 1)

        sarif_doc = json.loads(R.render_sarif(results, context={
            "suppressed_findings": suppressed,
        }))
        schema = json.loads((AUDIT_DIR / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
        jsonschema.validate(instance=sarif_doc, schema=schema)
        # Both instances are reported: the active one plain, the accepted one
        # externally suppressed with the baseline justification.
        sup_results = [r for r in sarif_doc["runs"][0]["results"] if r.get("suppressions")]
        self.assertEqual(len(sup_results), 1)
        self.assertEqual(sup_results[0]["ruleId"], "SECRET-ASSIGN")
        self.assertEqual(sup_results[0]["suppressions"][0]["kind"], "external")
        self.assertEqual(sup_results[0]["suppressions"][0]["justification"],
                         "documented accepted risk")
        active = [r for r in sarif_doc["runs"][0]["results"] if not r.get("suppressions")]
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["kind"], "fail")
        self.assertEqual(sarif_doc["runs"][0]["properties"]["suppressed_count"], 1)

    def test_sarif_keeps_every_distinct_suppression_and_its_justification(self):
        """Dedup is by *finding identity*, never by suppression record.

        Two accepted risks are separate findings (``finding_id`` hashes the
        evidence + location), so both must reach SARIF with their own
        justification - an analyst cannot tell which risk was signed off from
        one merged row.  Only an exact identity repeat collapses, and then one
        record is the same finding, not a lost authorisation.
        """
        suppressed = [
            {"finding_id": "aaaa1111aaaa1111", "rule_id": "NET-CLEARTEXT",
             "title": "Cleartext HTTP endpoint", "severity": "critical",
             "confidence": "confirmed", "location": "N.java:10", "evidence": "ev-1",
             "suppressed": True, "suppressed_reason": "Approved for test environment"},
            {"finding_id": "bbbb2222bbbb2222", "rule_id": "NET-CLEARTEXT",
             "title": "Cleartext HTTP endpoint", "severity": "high",
             "confidence": "likely", "location": "N.java:10", "evidence": "ev-2",
             "suppressed": True, "suppressed_reason": "Authorized for production"},
        ]
        doc = json.loads(R.render_sarif([], context={"suppressed_findings": suppressed}))
        schema = json.loads((AUDIT_DIR / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
        jsonschema.validate(instance=doc, schema=schema)
        rows = doc["runs"][0]["results"]
        self.assertEqual(len(rows), 2)
        reasons = {r["suppressions"][0]["justification"] for r in rows}
        self.assertEqual(reasons,
                         {"Approved for test environment", "Authorized for production"})
        # Distinct identities keep distinct fingerprints.
        self.assertEqual(
            len({json.dumps(r["partialFingerprints"], sort_keys=True) for r in rows}), 2
        )

    def test_sarif_rule_descriptor_uses_the_rules_worst_finding(self):
        """defaultConfiguration level / security-severity came from the
        first-seen finding of a rule, so a low example ahead of a critical one
        advertised a weaker descriptor than its own results."""
        results = [
            {"rule_id": "CRYPTO-STATICIV", "title": "Static IV", "severity": "low",
             "confidence": "likely", "location": "A.java:1", "evidence": "low"},
            {"rule_id": "CRYPTO-STATICIV", "title": "Static IV", "severity": "critical",
             "confidence": "likely", "location": "B.java:2", "evidence": "critical"},
        ]
        sarif_doc = json.loads(R.render_sarif(results))
        rules_by_id = {r["id"]: r for r in sarif_doc["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(rules_by_id["CRYPTO-STATICIV"]["defaultConfiguration"]["level"], "error")
        self.assertEqual(
            rules_by_id["CRYPTO-STATICIV"]["properties"]["security-severity"], "9.0"
        )
        # The same must hold for lead-only rules (leads do not pass through the
        # ``findings`` argument), and across severity *and* confidence tiers.
        lead_results = [
            {"finding_id": "aaaa1111aaaa1111", "rule_id": "LEAD-RULE", "title": "Lead low",
             "severity": "low", "confidence": "potential", "location": "A.java:1", "evidence": "low"},
            {"finding_id": "bbbb2222bbbb2222", "rule_id": "LEAD-RULE", "title": "Lead critical",
             "severity": "critical", "confidence": "potential", "location": "B.java:2", "evidence": "crit"},
        ]
        lead_doc = json.loads(R.render_sarif([], context={"potential_leads": lead_results}))
        lead_rules = {r["id"]: r for r in lead_doc["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(lead_rules["LEAD-RULE"]["defaultConfiguration"]["level"], "error")
        self.assertEqual(lead_rules["LEAD-RULE"]["properties"]["security-severity"], "9.0")
        # The order the renderer visits the results in must not matter for the rule
        # descriptor itself (results keep their encounter order by design).
        rev_doc = json.loads(R.render_sarif(list(reversed(results))))
        rev_rules = {r["id"]: r for r in rev_doc["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(rev_rules["CRYPTO-STATICIV"], rules_by_id["CRYPTO-STATICIV"])

    def test_sarif_and_markdown_surface_cvss_vector_cleanly(self):
        from lib import report_render as _RR
        from lib import correlate as _CORR

        vec = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
        finding = {
            "rule_id": "CRYPTO-ECB",
            "title": "Weak cipher mode",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "AES/ECB",
            "location": "A.java:10",
            "cvss": 7.4,
            "cvss_vector": vec,
        }
        md = R._block(finding, 1)
        self.assertIn(f"(CVSS 7.4, `{vec}`)", md)
        html_out = _RR._markdown_to_html(md)
        self.assertIn(f"<code>{vec}</code>", html_out)

        # Malformed cvss_vector is never emitted raw
        bad_vec_md = R._block({**finding, "cvss_vector": "INVALID\n- **Injected:** x"}, 1)
        self.assertNotIn("Injected", bad_vec_md)
        self.assertIn("(CVSS 7.4)", bad_vec_md)

        # SARIF output includes CVSS properties and stays schema-valid
        sarif_text = R.render_sarif([finding])
        sarif_doc = json.loads(sarif_text)
        self.assertEqual(_RR._validate_sarif(sarif_doc), [])
        rule_props = sarif_doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]
        self.assertEqual(rule_props["security-severity"], "7.4")
        self.assertEqual(rule_props["cvss"], 7.4)
        self.assertEqual(rule_props["cvss-vector"], vec)
        res_props = sarif_doc["runs"][0]["results"][0]["properties"]
        self.assertEqual(res_props["security-severity"], "7.4")
        self.assertEqual(res_props["cvss"], 7.4)
        self.assertEqual(res_props["cvss-vector"], vec)

        # Correlation merge keeps score and vector consistent
        dst = dict(finding)
        _CORR.merge_into(dst, {**finding, "cvss": 9.8, "cvss_vector": None})
        self.assertEqual(dst["cvss"], 9.8)
        self.assertNotIn("cvss_vector", dst)
        _CORR.merge_into(dst, {**finding, "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
        self.assertEqual(dst["cvss_vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

        # Correlation merge derives score from vector-only src and replaces invalid dst vector
        dst_empty = {**finding, "cvss": None, "cvss_vector": None}
        _CORR.merge_into(dst_empty, {**finding, "cvss": None, "cvss_vector": vec})
        self.assertEqual(dst_empty["cvss"], 7.4)
        self.assertEqual(dst_empty["cvss_vector"], vec)
        dst_bad = {**finding, "cvss": 7.4, "cvss_vector": "INVALID"}
        _CORR.merge_into(dst_bad, {**finding, "cvss": 7.4, "cvss_vector": vec})
        self.assertEqual(dst_bad["cvss_vector"], vec)

        # Correlation merge ignores vector when src cvss is non-None invalid and drops contradictory vector
        vec_98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        dst_keep = {**finding, "cvss": 5.0, "cvss_vector": None}
        _CORR.merge_into(dst_keep, {**finding, "cvss": "N/A", "cvss_vector": vec_98})
        self.assertEqual(dst_keep["cvss"], 5.0)
        self.assertNotIn("cvss_vector", dst_keep)
        dst_contra = {**finding, "cvss": 5.0, "cvss_vector": None}
        _CORR.merge_into(dst_contra, {**finding, "cvss": 7.4, "cvss_vector": vec_98})
        self.assertEqual(dst_contra["cvss"], 7.4)
        self.assertNotIn("cvss_vector", dst_contra)

        # Raw unadapted dicts with contradictory cvss + cvss_vector never render the contradicting vector
        contra_f = {**finding, "cvss": 2.0, "cvss_vector": vec_98}
        contra_md = R._block(contra_f, 1)
        self.assertIn("(CVSS 2.0)", contra_md)
        self.assertNotIn(vec_98, contra_md)
        contra_sarif = json.loads(R.render_sarif([contra_f]))
        self.assertNotIn("cvss-vector", contra_sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"])
        self.assertNotIn("cvss-vector", contra_sarif["runs"][0]["results"][0]["properties"])

        # Valid-prefix injection smuggling is rejected and invalid/bool/container cvss is suppressed
        smuggled = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/\n- **Injected:** x"
        self.assertNotIn("Injected", R._block({**finding, "cvss_vector": smuggled}, 1))
        for bad_raw in (False, True, "   ", "N/A", -1.0, 11.0, float("nan"), float("inf"), [], {}):
            with self.subTest(bad_raw=bad_raw):
                self.assertNotIn("(CVSS", R._block({**finding, "cvss": bad_raw, "cvss_vector": None}, 1))

        # Correlate scrubs stale contradictory/invalid dst vector even when src does not win
        dst_stale = {**finding, "cvss": 7.4, "cvss_vector": vec_98}
        _CORR.merge_into(dst_stale, {**finding, "cvss": 5.0, "cvss_vector": None})
        self.assertEqual(dst_stale["cvss"], 7.4)
        self.assertNotIn("cvss_vector", dst_stale)

        # SARIF derives score from vector-only finding deterministically regardless of order
        pair = [
            {**finding, "finding_id": "1111111111111111", "cvss": None, "cvss_vector": None},
            {**finding, "finding_id": "2222222222222222", "cvss": None, "cvss_vector": vec},
        ]
        s1 = json.loads(R.render_sarif(pair))
        s2 = json.loads(R.render_sarif(list(reversed(pair))))
        self.assertEqual(s1["runs"][0]["tool"]["driver"]["rules"], s2["runs"][0]["tool"]["driver"]["rules"])
        self.assertEqual(s1["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["cvss"], 7.4)
        self.assertEqual(s1["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["cvss-vector"], vec)

        # SARIF rule-level security-severity reflects worst severity even when worst finding lacks cvss
        mixed_sev = [
            {**finding, "finding_id": "3333333333333333", "severity": "high", "cvss": 7.4, "cvss_vector": vec},
            {**finding, "finding_id": "4444444444444444", "severity": "critical", "cvss": None, "cvss_vector": None},
        ]
        ms1 = json.loads(R.render_sarif(mixed_sev))
        ms2 = json.loads(R.render_sarif(list(reversed(mixed_sev))))
        self.assertEqual(ms1["runs"][0]["tool"]["driver"]["rules"], ms2["runs"][0]["tool"]["driver"]["rules"])
        self.assertEqual(ms1["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"], "9.0")

    def test_sarif_execution_successful_is_false_when_a_stage_did_not_run(self):
        """The headline completeness flag only flipped on error/timeout, so a
        run whose stages were not run still advertised a complete assessment."""
        results = [{"rule_id": "NET-CLEARTEXT", "title": "Cleartext", "severity": "high",
                    "confidence": "confirmed", "location": "runtime", "evidence": "http://a"}]
        coverage = {"stages": {
            "inventory": {"state": "ok"},
            "static": {"state": "ok"},
            "sca": {"state": "not_run", "ran": False},
            "mobsf": {"state": "not_run", "ran": False},
            "dynamic": {"state": "not_run", "ran": False},
            "zap": {"state": "not_run", "ran": False},
        }}
        doc = json.loads(R.render_sarif(results, context={"coverage_data": coverage}))
        self.assertFalse(doc["runs"][0]["invocations"][0]["executionSuccessful"])
        # A partial stage that ran keeps the flag honest-true.
        doc_partial = json.loads(R.render_sarif(results, context={"coverage_data": {
            "stages": {"static": {"state": "partial", "ran": True}, "sca": {"state": "ok", "ran": True}},
        }}))
        self.assertTrue(doc_partial["runs"][0]["invocations"][0]["executionSuccessful"])
        # A failed stage still flips it, as before.
        doc_err = json.loads(R.render_sarif(results, context={"coverage_data": {
            "stages": {"mobsf": {"state": "error", "ran": False}},
        }}))
        self.assertFalse(doc_err["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_sarif_execution_successful_is_false_when_stage_is_stale(self):
        results = [{"rule_id": "NET-CLEARTEXT", "title": "Cleartext", "severity": "high",
                    "confidence": "confirmed", "location": "runtime", "evidence": "http://a"}]
        doc_stale = json.loads(R.render_sarif(results, context={"coverage_data": {
            "stages": {
                "inventory": {"state": "ok", "ran": True, "stale": False},
                "static": {"state": "ok", "ran": True, "stale": True},
            },
        }}))
        self.assertFalse(doc_stale["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_sarif_emits_arbitration_for_corroborated_and_refuted(self):
        findings = [
            {
                "rule_id": "NET-CLEARTEXT",
                "title": "Corroborated",
                "severity": "high",
                "confidence": "confirmed",
                "location": "A.java:1",
                "evidence": "http://a.test",
                "arbitration": {"state": "corroborated"},
            },
            {
                "rule_id": "CRYPTO-ECB",
                "title": "Refuted",
                "severity": "high",
                "confidence": "confirmed",
                "location": "B.java:2",
                "evidence": "AES/ECB",
                "arbitration": {"state": "refuted_by_observation"},
            },
            {
                "rule_id": "STORE-EXTERNAL",
                "title": "Plain",
                "severity": "medium",
                "confidence": "likely",
                "location": "C.java:3",
                "evidence": "ext",
            },
        ]
        doc = json.loads(R.render_sarif(findings))
        by_rule = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
        self.assertEqual(by_rule["NET-CLEARTEXT"]["kind"], "fail")
        self.assertEqual(by_rule["NET-CLEARTEXT"]["properties"]["arbitration"], "corroborated")
        self.assertEqual(by_rule["CRYPTO-ECB"]["kind"], "review")
        self.assertEqual(by_rule["CRYPTO-ECB"]["properties"]["arbitration"], "refuted_by_observation")
        self.assertNotIn("arbitration", by_rule["STORE-EXTERNAL"]["properties"])

        # Non-string or whitespace-only arbitration.state values must not be
        # stringified into properties.arbitration.
        malformed = [
            {**findings[2], "rule_id": f"MAL-{i}", "arbitration": arb}
            for i, arb in enumerate((
                {"state": 123},
                {"state": True},
                {"state": ["corroborated"]},
                {"state": "   "},
                "corroborated",
            ))
        ]
        m_doc = json.loads(R.render_sarif(malformed))
        for res in m_doc["runs"][0]["results"]:
            self.assertNotIn("arbitration", res["properties"])


class TestExplicitConfigPropagation(unittest.TestCase):
    """Ensure render_app() and run() forward explicit cfg to every helper."""

    def test_render_app_and_summary_honor_explicit_cfg_without_global_config(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            custom_work = root / "custom-work"
            custom_reports = root / "custom-reports"
            unused_work = root / "unused-work"
            unused_reports = root / "unused-reports"
            slug = "com.example.cfgtest"
            app_dir = custom_work / slug
            app_dir.mkdir(parents=True)
            custom_reports.mkdir(parents=True)
            unused_work.mkdir(parents=True)
            unused_reports.mkdir(parents=True)

            apk = root / "cfgtest.apk"
            apk.write_bytes(b"PK\x03\x04dummy")
            (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(app_dir / "inventory.json", {
                "package": slug,
                "sha256": "abcd1234",
                "cert": {"sha256_cert": "ef56", "schemes": ["v2"]},
            })
            C.write_json(app_dir / "static.json", {
                "schema_version": SC.SCHEMA_VERSION,
                "package": slug,
                "framework": {
                    "name": "flutter",
                    "language": "Dart",
                    "evidence": ["lib/arm64-v8a/libflutter.so"],
                },
                "findings": [
                    SC.from_static({
                        "rule_id": "CRYPTO-ECB",
                        "title": "Weak cipher mode (ECB / no IV)",
                        "severity": "medium",
                        "masvs": "MASVS-CRYPTO-1",
                        "confidence": "likely",
                        "evidence": "1 occurrence",
                        "location": "sources/com/example/App.java:10",
                        "source": "static",
                    }).to_v1(),
                    SC.from_static({
                        "rule_id": "NET-CLEARTEXT",
                        "title": "Cleartext HTTP endpoint in code",
                        "severity": "high",
                        "masvs": "MASVS-NETWORK-1",
                        "confidence": "confirmed",
                        "evidence": "1 occurrence",
                        "location": "sources/com/thirdparty/Sdk.java:20",
                        "origin": "sdk",
                        "source": "static",
                    }).to_v1(),
                ],
            })
            C.write_json(app_dir / "sca.json", {
                "schema_version": SC.SCHEMA_VERSION,
                "findings": [],
                "dependencies": [{
                    "fileName": "custom-sdk-1.0.jar",
                    "group": "com.example",
                    "artifact": "custom-sdk",
                    "version": "1.0",
                    "sha1": "0" * 40,
                    "identifiers": [],
                }],
                "db_state": "osv: not run (offline/disabled)",
            })

            old_config = copy.deepcopy(C.CONFIG)
            env_clean = {
                k: v for k, v in os.environ.items()
                if k not in ("SECAUDIT_WORK_DIR", "SECAUDIT_REPORTS_DIR")
            }
            try:
                with mock.patch.dict(os.environ, env_clean, clear=True):
                    # Point global C.CONFIG at an empty directory with standard weights.
                    C.CONFIG = C.Config({
                        "paths": {"work": str(unused_work), "reports": str(unused_reports)},
                        "report": {"confidence_weights": {"confirmed": 1.0, "likely": 0.75, "potential": 0.35}},
                        "scan": {"thirdparty_weight": 0.5},
                    })
                    # Explicit cfg uses custom work/reports dirs and reduced likely/sdk weights.
                    explicit_cfg = C.Config({
                        "paths": {"work": str(custom_work), "reports": str(custom_reports)},
                        "report": {
                            "confidence_weights": {"confirmed": 1.0, "likely": 0.25, "potential": 0.35},
                            "stale_after_days": 7,
                        },
                        "scan": {"thirdparty_weight": 0.1},
                    })
                    self.assertEqual(C.validate_config(explicit_cfg), [])

                    rc = R.run([apk], cfg=explicit_cfg)
                    self.assertEqual(rc, 0)

                    md = (custom_reports / f"{slug}-report.md").read_text(encoding="utf-8")
                    summary = (custom_reports / "SUMMARY.md").read_text(encoding="utf-8")

                    # _framework_of() fallback and sca.json lookup used explicit_cfg work dir
                    self.assertIn("**Framework:** flutter (application logic in Dart)", md)
                    self.assertIn("custom-sdk-1.0.jar", md)
                    self.assertIn("osv: not run (offline/disabled)", md)

                    # Extract per-app score and SUMMARY.md row score; both must agree on explicit_cfg
                    import re
                    m_app = re.search(r"\*\*Risk score: (\d+)/100\*\*", md)
                    m_sum = re.search(rf"\|\s*{re.escape(slug)}\s*\|\s*(\d+)/100\b", summary)
                    self.assertIsNotNone(m_app)
                    self.assertIsNotNone(m_sum)
                    expected_score, _ = R._score(
                        R.load_findings(slug, cfg=explicit_cfg),
                        cfg=explicit_cfg,
                    )
                    global_score, _ = R._score(
                        R.load_findings(slug, cfg=explicit_cfg),
                        cfg=C.CONFIG,
                    )
                    self.assertNotEqual(expected_score, global_score)
                    self.assertEqual(int(m_app.group(1)), expected_score)
                    self.assertEqual(int(m_sum.group(1)), expected_score)
            finally:
                C.CONFIG = C.Config(old_config)


class TestReportRobustness(unittest.TestCase):
    """Defensive rendering/loading behaviour for partial or unvalidated inputs."""

    def setUp(self):
        self.old_config = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work_dir = self.root / "work"
        self.reports_dir = self.root / "reports"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self._env_patch = mock.patch.dict(os.environ, {
            "SECAUDIT_WORK_DIR": str(self.work_dir),
            "SECAUDIT_REPORTS_DIR": str(self.reports_dir),
        })
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()
        C.CONFIG = C.Config(self.old_config)
        self.td.cleanup()

    def test_block_renders_finding_without_title(self):
        # A raw, unvalidated finding (no title) must not crash the no-context renderer.
        out = R.render_markdown([{"rule_id": "CRYPTO-ECB", "severity": "high"}])
        self.assertIn("Untitled finding", out)

    def test_arbitration_section_renders_finding_without_title(self):
        refuted = [{
            "rule_id": "CRYPTO-ECB",
            "severity": "low",
            "arbitration": {
                "state": "refuted_by_observation",
                "original_severity": "high",
                "downgraded_severity": "low",
                "evidence": "defensive control observed",
            },
        }]
        section = R._arbitration_section(refuted)
        self.assertIn("Untitled finding", section)

    def test_load_findings_skips_finding_raising_non_schema_error(self):
        slug = "com.example.robust"
        app = self.work_dir / slug
        app.mkdir(parents=True)
        good = SC.from_static({
            "rule_id": "CRYPTO-ECB",
            "title": "Weak cipher mode",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "1 occurrence",
            "location": "sources/com/example/Crypto.java:10",
            "source": "static",
        }).to_v1()
        C.write_json(app / "static.json", {
            "package": "com.example.robust",
            "findings": [good, {"rule_id": "BOOM"}],
        })

        real_adapt = SC.adapt_finding

        def fake_adapt(finding, *args, **kwargs):
            if isinstance(finding, dict) and finding.get("rule_id") == "BOOM":
                raise KeyError("boom")
            return real_adapt(finding, *args, **kwargs)

        with mock.patch.object(SC, "adapt_finding", side_effect=fake_adapt):
            loaded = R.load_findings(slug)
        self.assertEqual([f["rule_id"] for f in loaded], ["CRYPTO-ECB"])

    def test_dual_observation_arbitration_preserves_confidence_across_correlation_toggle(self):
        """Dual corroborated + refuted observations avoid jumping to confirmed regardless of report.correlation."""
        base_finding = {
            "rule_id": "WEB-SSL-ERROR",
            "title": "WebView proceeds through TLS errors",
            "severity": "critical",
            "confidence": "likely",
            "source": "static",
        }
        dual_obs = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "refuted_by_observation",
                "evidence": "SslErrorHandler.cancel() invoked on SSL error",
                "count": 1,
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "SslErrorHandler.proceed() invoked",
                "count": 1,
            },
        ]

        # With correlation enabled: original confidence preserved, conflicting/needs_review annotated.
        with_corr = R.apply_arbitration(
            [dict(base_finding)],
            dual_obs,
            cfg={"report": {"dynamic_arbitration": True, "correlation": True}},
        )[0]
        self.assertEqual(with_corr["severity"], "critical")
        self.assertEqual(with_corr["confidence"], "likely")
        self.assertTrue(with_corr.get("needs_review"))
        self.assertEqual(with_corr["correlation"]["state"], "conflicting")
        self.assertEqual(with_corr["arbitration"]["state"], "corroborated")

        # With correlation disabled: original confidence still preserved, conflict correlation annotation omitted.
        no_corr = R.apply_arbitration(
            [dict(base_finding)],
            dual_obs,
            cfg={"report": {"dynamic_arbitration": True, "correlation": False}},
        )[0]
        self.assertEqual(no_corr["severity"], "critical")
        self.assertEqual(no_corr["confidence"], "likely")
        self.assertFalse(no_corr.get("needs_review"))
        self.assertNotIn("correlation", no_corr)
        self.assertEqual(no_corr["arbitration"]["state"], "corroborated")

        # Corroborated-only observation still elevates confidence to confirmed.
        corr_only = R.apply_arbitration(
            [dict(base_finding)],
            [dual_obs[1]],
            cfg={"report": {"dynamic_arbitration": True, "correlation": True}},
        )[0]
        self.assertEqual(corr_only["confidence"], "confirmed")
        self.assertFalse(corr_only.get("needs_review"))
        self.assertEqual(corr_only["arbitration"]["state"], "corroborated")


class TestReportSortingAndOrder(unittest.TestCase):
    """P1-1 deterministic severity -> confidence -> rule_id ordering."""

    def test_load_findings_and_appendix_b_sort_by_severity_then_confidence_then_rule(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = "com.example.sort"
            slug = C.slugify(pkg)
            wdir = root / "work" / slug
            wdir.mkdir(parents=True)
            cfg = C.Config({
                "paths": {"work": str(root / "work"), "reports": str(root / "reports")},
                "report": {"correlation": False},
            })
            C.write_json(wdir / "inventory.json", {"package": pkg})
            C.write_json(wdir / "static.json", {
                "findings": [
                    {
                        "rule_id": "WEB-SSL-ERROR",
                        "title": "Critical potential lead",
                        "severity": "critical",
                        "confidence": "potential",
                        "masvs": "MASVS-NETWORK-2",
                        "location": "A.java:1",
                        "evidence": "potential lead",
                    },
                    {
                        "rule_id": "NET-TRUST-ALL",
                        "title": "Critical likely finding",
                        "severity": "critical",
                        "confidence": "likely",
                        "masvs": "MASVS-NETWORK-2",
                        "location": "B.java:2",
                        "evidence": "likely finding",
                    },
                    {
                        "rule_id": "CRYPTO-HARDCODED-KEY",
                        "title": "Critical confirmed finding",
                        "severity": "critical",
                        "confidence": "confirmed",
                        "masvs": "MASVS-CRYPTO-1",
                        "location": "C.java:3",
                        "evidence": "confirmed finding",
                    },
                    {
                        "rule_id": "STORE-PLAINTEXT",
                        "title": "High potential B",
                        "severity": "high",
                        "confidence": "potential",
                        "masvs": "MASVS-STORAGE-1",
                        "location": "D.java:4",
                        "evidence": "high b",
                    },
                    {
                        "rule_id": "IPC-EXEC",
                        "title": "High potential A",
                        "severity": "high",
                        "confidence": "potential",
                        "masvs": "MASVS-CODE-4",
                        "location": "E.java:5",
                        "evidence": "high a",
                    },
                ],
            })
            loaded = R.load_findings(slug, cfg=cfg)
            self.assertEqual(
                [(f["rule_id"], f["severity"], f["confidence"]) for f in loaded],
                [
                    ("CRYPTO-HARDCODED-KEY", "critical", "confirmed"),
                    ("NET-TRUST-ALL", "critical", "likely"),
                    ("WEB-SSL-ERROR", "critical", "potential"),
                    ("IPC-EXEC", "high", "potential"),
                    ("STORE-PLAINTEXT", "high", "potential"),
                ],
            )
            leads = [
                loaded[4],  # STORE-PLAINTEXT high/potential
                loaded[3],  # IPC-EXEC high/potential
                loaded[2],  # WEB-SSL-ERROR critical/potential
            ]
            app_b = R._appendix_b(leads, R._active_weights(cfg=cfg), folded_lead_count=0)
            self.assertLess(app_b.index("WEB-SSL-ERROR"), app_b.index("IPC-EXEC"))
            self.assertLess(app_b.index("IPC-EXEC"), app_b.index("STORE-PLAINTEXT"))
            self.assertIn("### B1. Critical potential lead", app_b)

    def test_sprint3_presentation_dedup_truncation_sarif_and_html_toc(self):
        long_snip = "x" * 640
        f = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext endpoint",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-NETWORK-1",
            "location": "Net.java:10",
            "evidence": "Cleartext request",
            "description": "Same text here",
            "impact": "Same text here",
            "snippet": long_snip,
            "locations": [
                {"file": "Net.java", "line": 10, "snippet": long_snip},
                {"file": "Api.java", "line": 20, "snippet": 'new URL("http://alt.example.test")'},
            ],
        }
        blk = R._block(f, 1)
        self.assertIn("- **Description:** Same text here", blk)
        self.assertNotIn("- **Impact:**", blk)
        self.assertIn("... (truncated at 600 chars; 40 more)", blk)
        self.assertIn("`Api.java:20`: `new URL(\"http://alt.example.test\")`", blk)

        sarif = json.loads(R.render_sarif([f], context={"pkg": "com.example"}))
        res0 = sarif["runs"][0]["results"][0]
        self.assertEqual(res0["properties"]["sourceLanguage"], "java")
        self.assertIn("snippet", res0["locations"][0]["physicalLocation"]["region"])

        html_out = R.render_html([f], context={"pkg": "com.example", "findings": blk})
        self.assertIn('<nav class="toc">', html_out)
        self.assertIn('class="badge sev-high"', html_out)
        self.assertIn('<h2 id="', html_out)
        # The Contents nav precedes the report title instead of splitting the
        # title from the target metadata block.
        self.assertLess(html_out.index('<nav class="toc">'), html_out.index("<h1 "))

    def test_finding_prose_fields_cannot_mint_list_items(self):
        # description/impact/remediation/verify are app/plugin-derived prose:
        # like evidence, an embedded newline must be rendered as a visible
        # escape, never as a bespoke markdown list item inside the block.
        f = {
            "rule_id": "STORE-PLAINTEXT",
            "title": "Plaintext storage",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-STORAGE-1",
            "location": "Db.java:10",
            "evidence": "plaintext db",
            "description": "Data stored unencrypted\n- **Injected:** fake remediation",
            "remediation": "Encrypt at rest\n## Fake heading",
        }
        blk = R._block(f, 1)
        self.assertIn("- **Description:** Data stored unencrypted\\n- **Injected:** fake remediation", blk)
        self.assertIn("- **Remediation:** Encrypt at rest\\n## Fake heading", blk)
        body_lines = blk.splitlines()
        self.assertFalse(any(line.strip() == "- **Injected:** fake remediation" for line in body_lines))
        self.assertFalse(any(line.strip() == "## Fake heading" for line in body_lines))

        # Same one-line-bullet rule for the sibling identifier fields: the
        # CWE bullet, the ID bullet and the Location code span are all fed
        # analyzer/tool-derived text.
        f2 = {
            "rule_id": "STORE-PLAINTEXT\n- **Injected:** fake id",
            "title": "Plaintext storage",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-STORAGE-1",
            "location": "Db.java:10\n## Fake location heading",
            "evidence": "plaintext db",
            "cwe": "CWE-312\n- **Injected:** fake cwe",
        }
        blk2 = R._block(f2, 1)
        self.assertIn("- **ID:** STORE-PLAINTEXT\\n- **Injected:** fake id", blk2)
        self.assertIn("- **CWE:** CWE-312\\n- **Injected:** fake cwe", blk2)
        self.assertIn("- **Location:** `Db.java:10\\n## Fake location heading`", blk2)
        for marker in ("- **Injected:** fake id", "- **Injected:** fake cwe", "## Fake location heading"):
            self.assertFalse(any(line.strip() == marker for line in blk2.splitlines()), marker)

        # The remaining app/tool-derived fields share the same one-line-bullet
        # trust model (files[] entries are crafted-APK zip member names):
        # none of them may mint a standalone list item or heading.
        injected = "\n- **Injected:** fake"
        base = {
            "rule_id": "R-1",
            "title": "T",
            "severity": "high",
            "confidence": "likely",
            "evidence": "e",
            "location": "A.java:1",
        }
        cases = {
            "source": "static" + injected,
            "sources": [{"engine": "zap" + injected}],
            "cvss": "7.5" + injected,
            "files": ["lib/arm64/evil.so" + injected],
            "locations": [{"file": "A.java" + injected, "line": 10}],
            "arbitration": {"state": "refuted_by_observation", "evidence": "x" + injected,
                            "original_severity": "high" + injected},
            "corroboration": {"state": "taint_corroborated", "engine": "fd" + injected,
                              "rule_id": "FLOW" + injected, "flows": 1, "evidence": "e" + injected},
            "merged_evidence": [{"engine": "mobsf" + injected, "rule_id": "M" + injected,
                                 "evidence": "e" + injected}],
            "correlation": {"state": "conflicting", "reason": "why" + injected},
            "reachability": "exported" + injected,
            "reachability_annotation": "note" + injected,
            "trust_boundary": "remote" + injected,
            "trust_boundary_annotation": "note" + injected,
            "runtime_webview_urls": ["http://x" + injected],
            "runtime_webview_bridges": ["bridge" + injected],
        }
        for field, payload in cases.items():
            blk_n = R._block({**base, field: payload}, 1)
            self.assertFalse(
                any(line.strip().startswith("- **Injected:** fake") for line in blk_n.splitlines()),
                f"{field} minted a report line: {blk_n}",
            )

        # A snippet containing a ``` run must not close the code fence and
        # inject a heading (the fence grows past the payload's longest run).
        from lib import report_render as _RR

        fence_f = {**base, "snippet": "code\n```\n## Injected\n```"}
        html_f = _RR._markdown_to_html(R._block(fence_f, 1))
        self.assertNotIn("<h2", html_f)
        self.assertEqual(html_f.count("<pre><code>"), 1)

    def test_html_toc_lands_before_first_h1(self):
        f = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext endpoint",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-NETWORK-1",
            "location": "Net.java:10",
            "evidence": "Cleartext request",
        }
        html_out = R.render_html([f], context={"pkg": "com.example"})
        self.assertLess(html_out.index('<nav class="toc">'), html_out.index("<h1 "))

        lim = R._static_coverage_limit({
            "fallback": "smali",
            "code_rules_total": 109,
            "code_rules_smali_covered": 52,
            "code_rules_skipped_fallback": 57,
        })
        self.assertIn("52/109 code rules", lim)

    def test_html_literal_br_sentinel_is_escaped_not_injected(self):
        from lib import report_render as RR

        html_txt = RR._markdown_to_html("Paragraph text <br/> literal marker\n**Impact:** Second line")
        self.assertIn("&lt;br/&gt; literal marker", html_txt)
        self.assertIn("literal marker<br>\n<strong>Impact:</strong> Second line", html_txt)

    def test_render_html_includes_strict_csp_and_hashed_inline_script(self):
        import base64
        import hashlib
        import re as _re

        f = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext endpoint",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-NETWORK-1",
            "location": "Net.java:10",
            "evidence": "Cleartext request",
        }
        html_out = R.render_html([f], context={"pkg": "com.example"})

        m_csp = _re.search(
            r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">',
            html_out,
        )
        self.assertIsNotNone(m_csp)
        csp = m_csp.group(1)
        self.assertIn("default-src 'none'", csp)
        self.assertIn("base-uri 'none'", csp)
        self.assertIn("form-action 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("img-src data:", csp)

        m_script_src = _re.search(r"script-src ([^;]+)", csp)
        self.assertIsNotNone(m_script_src)
        script_src = m_script_src.group(1)
        self.assertNotIn("unsafe-inline", script_src)
        self.assertNotIn("unsafe-eval", script_src)
        self.assertNotIn("http:", script_src)
        self.assertNotIn("https:", script_src)
        self.assertNotIn("*", script_src)

        m_hash = _re.fullmatch(r"'sha256-([A-Za-z0-9+/=]+)'", script_src.strip())
        self.assertIsNotNone(m_hash, f"Expected single sha256 hash in script-src, got: {script_src}")

        scripts = _re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html_out, flags=_re.S | _re.I)
        self.assertEqual(len(scripts), 1)
        script_body = scripts[0]
        actual_hash = base64.b64encode(hashlib.sha256(script_body.encode("utf-8")).digest()).decode("ascii")
        self.assertEqual(m_hash.group(1), actual_hash)

        # Inline script must never use HTML-injection or dynamic-eval sinks.
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(forbidden, script_body)

        # Zero external network requests in document markup or stylesheet.
        self.assertNotIn("<link ", html_out.lower())
        self.assertNotIn("@import", html_out.lower())
        self.assertNotIn("<script src=", html_out.lower())
        m_style = _re.search(r"<style>\n(.*?)\n</style>", html_out, flags=_re.S)
        self.assertIsNotNone(m_style)
        self.assertIsNone(_re.search(r"url\(\s*['\"]?https?://", m_style.group(1), flags=_re.I))

    def test_render_html_escapes_xss_in_text_and_attributes(self):
        import re as _re

        payload = '"><img src=x onerror=alert(1)><script>alert(2)</script>'
        attr_payload = 'FOO" onmouseover="alert(3)'
        f = {
            "rule_id": attr_payload,
            "title": payload,
            "severity": "high",
            "confidence": "confirmed",
            "masvs": f'MASVS-NETWORK-1" data-evil="{payload}',
            "cwe": 'CWE-79"><svg onload=alert(4)>',
            "location": f"app/Main.java:10 {payload}",
            "evidence": payload,
            "snippet": f"</pre></code><script>alert(5)</script>{payload}",
            "remediation": f"Fix it {payload}",
        }
        html_out = R.render_html(
            [f],
            context={"pkg": f"com.evil.{payload}", "findings": R._block(f, 1)},
        )

        # Only our single hashed filter script tag may exist.
        scripts = _re.findall(r"<script(?:\s[^>]*)?>", html_out, flags=_re.I)
        self.assertEqual(len(scripts), 1)
        self.assertNotIn("<img src=x", html_out)
        self.assertNotIn("<svg onload=", html_out)
        self.assertNotIn('onmouseover="alert(3)"', html_out)
        self.assertNotIn("<script>alert(", html_out)

        # Escaped sequences are preserved cleanly in DOM text and data-search.
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_out)
        self.assertIn("&lt;script&gt;alert(5)&lt;/script&gt;", html_out)
        m_card = _re.search(r'<article class="finding-card" ([^>]+)>', html_out)
        self.assertIsNotNone(m_card)
        attrs = m_card.group(1)
        self.assertIn('data-severity="high"', attrs)
        self.assertIn('data-confidence="confirmed"', attrs)
        self.assertIn("&quot; onmouseover=&quot;alert(3)", attrs)

    def test_render_html_interactive_controls_badges_details_and_styles(self):
        long_snippet = "\n".join(f"line {i}: var x = {i};" for i in range(1, 8))
        f_long = {
            "rule_id": "CRYPTO-ECB",
            "title": "Weak cipher mode",
            "severity": "critical",
            "confidence": "confirmed",
            "masvs": "MASVS-CRYPTO-1",
            "cwe": "CWE-327",
            "location": "Crypto.java:12",
            "evidence": "AES/ECB used",
            "verification_state": "static_observed",
            "snippet": long_snippet,
            "remediation": "Use AES/GCM/NoPadding with a random IV.",
            "verify": "Inspect Cipher.getInstance calls.",
        }
        f_short = {
            "rule_id": "MANIFEST-EXPORTED-COMPONENTS",
            "title": "Exported component inventory",
            "severity": "info",
            "confidence": "likely",
            "masvs": "MASVS-PLATFORM-2",
            "location": "AndroidManifest.xml",
            "evidence": "1 exported activity",
            "snippet": "android:exported=\"true\"",
        }
        rendered_blocks = "\n".join([R._block(f_long, 1), R._block(f_short, 2)])
        html_out = R.render_html(
            [f_long, f_short],
            context={"pkg": "com.example.interactive", "findings": rendered_blocks},
        )

        # Filter toolbar & severity chips
        self.assertIn('<section class="report-controls"', html_out)
        for sev_id, label in (
            ("critical", "Critical"),
            ("high", "High"),
            ("medium", "Medium"),
            ("low", "Low"),
            ("informational", "Info"),
        ):
            self.assertIn(f'id="sev-filter-{sev_id}"', html_out)
            self.assertIn(f'for="sev-filter-{sev_id}">{label}<span class="chip-count"', html_out)
        self.assertIn('id="finding-search"', html_out)
        self.assertIn('id="filter-status"', html_out)
        self.assertIn('aria-live="polite"', html_out)
        self.assertIn("<noscript>", html_out)

        # CSS-only severity filtering fallback, dark mode, responsive & print styles
        self.assertIn("prefers-color-scheme: dark", html_out)
        self.assertIn("@media print", html_out)
        self.assertIn("@media (max-width: 640px)", html_out)
        self.assertIn("body:has(#sev-filter-critical:not(:checked))", html_out)
        self.assertIn('<div class="table-wrap">', html_out)

        # Confidence badges and normalized informational severity
        self.assertIn('class="badge conf-confirmed"', html_out)
        self.assertIn('class="badge conf-likely"', html_out)
        self.assertIn('data-severity="informational"', html_out)
        self.assertIn('class="badge sev-informational"', html_out)

        # Collapsible <details>: long snippet collapsed, short snippet open,
        # remediation & verification guidance collapsed, verification_state kept in core list.
        self.assertIn('<details class="finding-details evidence-details"><summary>Evidence snippet (7 lines,', html_out)
        self.assertIn('<details class="finding-details evidence-details" open><summary>Evidence snippet (1 line,', html_out)
        self.assertIn('<details class="finding-details remediation-details"><summary>Remediation &amp; verification guidance</summary>', html_out)
        # Verification state remains outside remediation-details
        rem_idx = html_out.index('class="finding-details remediation-details"')
        state_idx = html_out.index("<code>static_observed</code>")
        self.assertLess(state_idx, rem_idx)

    def test_render_html_wraps_third_party_and_appendix_b_cards(self):
        from lib import report_render as _RR

        md = (
            "# Security Assessment Report — com.example\n\n"
            "## 4. Findings\n\n"
            "### 4.1 Third-Party Dependencies\n\n"
            "#### com.vendor.sdk (1 finding(s) — 1 medium)\n\n"
            "##### 1. SDK tracking call\n\n"
            "- **ID:** SDK-TRACK\n"
            "- **Severity:** Medium\n"
            "- **MASVS:** MASVS-PRIVACY-2\n"
            "- **Confidence:** likely\n"
            "- **Location:** `sdk/Track.java:5`\n"
            "- **Evidence:** tracking call\n\n"
            "## Appendix B — Analyst triage (unverified leads)\n\n"
            "### B1. Heuristic lead\n\n"
            "- **ID:** LEAD-1\n"
            "- **Severity:** Low\n"
            "- **MASVS:** MASVS-CODE-4\n"
            "- **Confidence:** potential\n"
            "- **Location:** `app/Lead.java:9`\n"
            "- **Evidence:** heuristic hit\n"
        )
        html_out = _RR._markdown_to_html(md)
        self.assertEqual(html_out.count('<article class="finding-card"'), 2)
        self.assertIn('data-severity="medium"', html_out)
        self.assertIn('data-severity="low"', html_out)
        self.assertIn('data-confidence="potential"', html_out)
        self.assertIn('<h4 id="com-vendor-sdk-1-finding-s-1-medium">com.vendor.sdk', html_out)
        self.assertIn('<h5 id="1-sdk-tracking-call">1. SDK tracking call</h5>', html_out)
        self.assertIn('<h3 id="b1-heuristic-lead">B1. Heuristic lead</h3>', html_out)

    def test_render_html_edge_cases_files_more_trailing_and_post_snippet(self):
        from lib import report_render as _RR

        # 1. Both files and locations: **Files:** precedes **More:** in the same paragraph block.
        f_both = {
            "rule_id": "TEST-BOTH",
            "title": "Both files and locations",
            "severity": "high",
            "confidence": "confirmed",
            "masvs": "MASVS-STORAGE-1",
            "location": "Main.java:1",
            "evidence": "Multiple files and snippets",
            "files": ["AndroidManifest.xml", "res/xml/net.xml"],
            "locations": [
                {"file": "Foo.java", "line": 10, "snippet": "foo()"},
                {"file": "Bar.java", "line": 20, "snippet": "bar()"},
                {"file": "Baz.java", "line": 30, "snippet": "baz()"},
            ],
            "snippet": "primary()",
            "note": "Analyst triage note",
            "remediation": "Fix all occurrences.",
            "verify": "Re-scan.",
        }
        html_both = _RR._markdown_to_html(R._block(f_both, 1))
        self.assertIn("Additional locations (3)", html_both)
        # >2 additional snippets starts collapsed.
        self.assertIn('<details class="finding-details evidence-details"><summary>Additional locations (3)</summary>', html_both)
        # Files paragraph stays before Additional locations, and all locations are indexed in data-search.
        self.assertLess(html_both.index("<strong>Files:</strong>"), html_both.index("Additional locations (3)"))
        self.assertIn("Foo.java:10", html_both.split('data-search="', 1)[1].split('"', 1)[0])
        # Post-snippet note stays after the snippet block rather than hoisted above it.
        self.assertGreater(html_both.index("Analyst triage note"), html_both.index("primary()"))

        # 2. Trailing text after **Severity:** / **Confidence:** is preserved and escaped.
        from lib import report_render_html as _RH

        sev_li = _RH._render_list_item("**Severity:** High (downgraded <script>x</script>)")
        self.assertIn('<span class="badge sev-high">High</span>', sev_li)
        self.assertIn("(downgraded &lt;script&gt;x&lt;/script&gt;)", sev_li)
        conf_li = _RH._render_list_item("**Confidence:** confirmed (runtime verified)")
        self.assertIn('<span class="badge conf-confirmed">confirmed</span>', conf_li)
        self.assertIn("(runtime verified)", conf_li)

        # 3. **Verification:** after **Remediation:** collapses even if **Evidence:** is omitted.
        md_no_ev = (
            "### 1. Missing evidence bullet\n\n"
            "- **ID:** NO-EV\n"
            "- **Severity:** Low\n"
            "- **Remediation:** Patch it.\n"
            "- **Verification:** Confirm patched.\n"
        )
        html_no_ev = _RR._markdown_to_html(md_no_ev)
        rem_part = html_no_ev.split('class="finding-details remediation-details"', 1)[1]
        self.assertIn("Confirm patched.", rem_part)

        # 4. Unclosed fenced code block at EOF is flushed instead of silently dropped.
        md_unclosed = "### 1. Unclosed\n\n```text\nretained_payload_line\n"
        html_unclosed = _RR._markdown_to_html(md_unclosed)
        self.assertIn("retained_payload_line", html_unclosed)

        # 5. Double beforeprint guard exists in inline script.
        self.assertIn("if (printSnapshot)", R.render_html([], context={"pkg": "com.example"}))


# Mirror of the inline script's triage-state semantics.  The browser logic
# lives in the single CSP-pinned script; these helpers restate its contract
# (id shape, disposition whitelist, note bound, envelope form, merge rule)
# so the semantics are pinned by tests that run without a browser, while the
# structural tests below pin the emitted script to the same literals.
_TRIAGE_SPEC_DISPOSITIONS = ("reviewed", "fixed", "false_positive", "risk_accepted")
_TRIAGE_SPEC_NOTE_MAX = 500


def _triage_spec_normalize_entry(entry):
    if not isinstance(entry, dict):
        return None
    disposition = "" if entry.get("disposition") is None else entry.get("disposition")
    if not isinstance(disposition, str):
        return None
    if disposition != "" and disposition not in _TRIAGE_SPEC_DISPOSITIONS:
        return None
    note = "" if entry.get("note") is None else entry.get("note")
    if not isinstance(note, str):
        return None
    note = note[:_TRIAGE_SPEC_NOTE_MAX]
    updated = "" if entry.get("updated_at") is None else entry.get("updated_at")
    if not isinstance(updated, str):
        return None
    if not disposition and not note:
        return None
    return {"disposition": disposition, "note": note, "updated_at": updated}


def _triage_spec_normalize_state(raw):
    import re as _re

    state: dict = {}
    rejected = 0
    if not isinstance(raw, dict):
        return state, 1
    findings_val = raw.get("findings")
    entries = findings_val if isinstance(findings_val, (dict, list)) else raw
    if isinstance(entries, list):
        return {}, len(entries)
    for tid, entry in entries.items():
        if not _re.fullmatch(r"[0-9a-f]{16}(-\d+)?", str(tid)):
            rejected += 1
            continue
        normalized = _triage_spec_normalize_entry(entry)
        if normalized is None:
            rejected += 1
            continue
        state[tid] = normalized
    return state, rejected


def _triage_spec_merge(current, incoming):
    merged = dict(current)
    merged.update(incoming)
    return merged


class TestHtmlTriageWorkflow(unittest.TestCase):
    """Offline analyst triage controls in the HTML report."""

    def _finding(self, **overrides):
        f = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext endpoint",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-NETWORK-1",
            "location": "Net.java:10",
            "evidence": "Cleartext request",
        }
        f.update(overrides)
        return f

    def _render(self, findings, **context):
        blocks = "\n".join(R._block(f, i) for i, f in enumerate(findings, 1))
        return R.render_html(
            findings, context={"pkg": "com.example", "findings": blocks, **context}
        )

    def test_every_card_carries_controls_with_stable_content_ids(self):
        import re as _re

        f1 = self._finding()
        f2 = self._finding(location="Net.java:42", evidence="Second cleartext request")
        html_out = self._render([f1, f2])
        again = self._render([f1, f2])

        ids = _re.findall(r'data-triage-id="([^"]+)"', html_out)
        self.assertEqual(len(ids), 2)
        for tid in ids:
            self.assertIsNotNone(_re.fullmatch(r"[0-9a-f]{16}(-\d+)?", tid), tid)
        self.assertNotEqual(ids[0], ids[1])
        # Stable across re-renders of the same findings.
        self.assertEqual(ids, _re.findall(r'data-triage-id="([^"]+)"', again))
        # One control strip and one badge per card.
        self.assertEqual(html_out.count('class="triage-controls js-only"'), 2)
        self.assertEqual(html_out.count("data-triage-badge hidden"), 2)
        cards = html_out.split('<article class="finding-card"')[1:]
        self.assertEqual(len(cards), 2)
        for card in cards:
            self.assertIn('class="triage-disposition"', card)
            self.assertIn('class="triage-note"', card)
            self.assertIn('class="triage-save ctrl-btn"', card)
            for value in _TRIAGE_SPEC_DISPOSITIONS:
                self.assertIn(f'<option value="{value}">', card)

    def test_identical_cards_get_distinct_ordered_ids(self):
        import re as _re

        f = self._finding()
        blocks = "\n".join([R._block(f, 1), R._block(f, 2)])
        html_out = R.render_html(
            [f, f], context={"pkg": "com.example", "findings": blocks}
        )
        ids = _re.findall(r'data-triage-id="([^"]+)"', html_out)
        self.assertEqual(len(ids), 2)
        self.assertEqual(ids[1], f"{ids[0]}-2")

    def test_report_key_prefers_target_sha_then_pkg(self):
        import re as _re

        html_out = self._render([self._finding()], sha="0123456789abcdef" * 4)
        m = _re.search(r'data-triage-report="([^"]*)"', html_out)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "0123456789abcdef" * 4)

        html_pkg = self._render([self._finding()])
        m_pkg = _re.search(r'data-triage-report="([^"]*)"', html_pkg)
        self.assertEqual(m_pkg.group(1), "com.example")

        html_none = R.render_html([], context={})
        m_none = _re.search(r'data-triage-report="([^"]*)"', html_none)
        self.assertEqual(m_none.group(1), "report")

    def test_report_key_attribute_escapes_context_text(self):
        import re as _re

        payload = '"><img src=x onerror=alert(1)>'
        html_out = R.render_html([], context={"pkg": f"com.evil.{payload}"})
        m = _re.search(r'data-triage-report="([^"]*)"', html_out)
        self.assertIsNotNone(m)
        self.assertNotIn("<img", m.group(1))
        self.assertIn("&quot;", m.group(1))

    def test_triage_panel_export_and_import_markup(self):
        html_out = self._render([self._finding()])
        for fragment in (
            'id="triage-summary"',
            'id="triage-status"',
            'id="triage-export-btn"',
            '<div id="triage-export-wrap" class="triage-export-wrap" hidden>',
            'id="triage-export-box" rows="6" readonly',
            'id="triage-import-input"',
            'accept=".json,application/json"',
            'for="triage-import-input"',
        ):
            self.assertIn(fragment, html_out)

    def test_script_state_semantics_mirrored_literals(self):
        import re as _re

        html_out = self._render([self._finding()])
        scripts = _re.findall(r"<script>(.*?)</script>", html_out, flags=_re.S)
        self.assertEqual(len(scripts), 1)
        script = scripts[0]

        m = _re.search(r'var TRIAGE_DISPOSITIONS = \[([^\]]+)\];', script)
        self.assertIsNotNone(m)
        script_dispositions = tuple(_re.findall(r'"([^"]+)"', m.group(1)))
        self.assertEqual(script_dispositions, _TRIAGE_SPEC_DISPOSITIONS)

        m_max = _re.search(r"var TRIAGE_NOTE_MAX = (\d+);", script)
        self.assertIsNotNone(m_max)
        self.assertEqual(int(m_max.group(1)), _TRIAGE_SPEC_NOTE_MAX)
        self.assertIn(f'maxlength="{_TRIAGE_SPEC_NOTE_MAX}"', html_out)

        self.assertIn(r"/^[0-9a-f]{16}(-\d+)?$/", script)
        self.assertIn("secaudit-triage:", script)
        self.assertIn("localStorage", script)
        self.assertIn("FileReader", script)
        self.assertIn("normalizeTriageState", script)
        self.assertIn("mergeTriageState", script)
        self.assertIn("Array.isArray(entries)", script)
        # The badge's inline-block display would otherwise win over the
        # UA [hidden] rule and show an empty badge on every card.
        self.assertIn(".triage-badge[hidden] { display: none; }", html_out)

    def test_script_has_no_network_or_markup_sinks(self):
        import re as _re

        html_out = self._render([self._finding()])
        script = _re.search(r"<script>(.*?)</script>", html_out, flags=_re.S).group(1)
        for forbidden in (
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "sendBeacon",
            "http://",
            "https://",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
        ):
            self.assertNotIn(forbidden, script)
        # Untrusted note/import text is only ever assigned as text.
        self.assertIn("textContent", script)
        self.assertIn(".value =", script)

    def test_print_css_hides_triage_controls(self):
        html_out = self._render([self._finding()])
        print_block = html_out.split("@media print", 1)[1].split("</style>", 1)[0]
        self.assertIn(".triage-controls", print_block)
        self.assertIn(".triage-export-wrap", print_block)
        self.assertIn("display: none !important", print_block)

    def test_triage_state_spec_normalize_and_merge(self):
        valid_id = "0123456789abcdef"
        other_id = "fedcba9876543210-2"
        raw = {
            "format": "secaudit-triage",
            "version": 1,
            "report": "whatever",
            "findings": {
                valid_id: {
                    "disposition": "fixed",
                    "note": "patched in 1.2",
                    "updated_at": "2026-01-01T00:00:00.000Z",
                },
                other_id: {"disposition": "", "note": "note only", "updated_at": ""},
                "not-an-id": {"disposition": "reviewed", "note": "x"},
                "aaaaaaaaaaaaaaaa": {"disposition": "confirmed", "note": "bad disposition"},
                "bbbbbbbbbbbbbbbb": {"disposition": "reviewed", "note": 42},
                "cccccccccccccccc": {"disposition": "", "note": ""},
                "dddddddddddddddd": "not-an-entry",
                # Array disposition must not coerce through the whitelist.
                "eeeeeeeeeeeeeeee": {"disposition": ["reviewed"], "note": "x"},
                "ffffffffffffffff": {"disposition": "reviewed", "note": "x", "updated_at": 42},
            },
        }
        state, rejected = _triage_spec_normalize_state(raw)
        self.assertEqual(rejected, 7)
        self.assertEqual(set(state), {valid_id, other_id})
        self.assertEqual(state[valid_id]["disposition"], "fixed")
        self.assertEqual(state[other_id]["note"], "note only")

        # A bare map (no envelope) normalizes the same way.
        bare_state, bare_rejected = _triage_spec_normalize_state(
            {valid_id: {"disposition": "reviewed", "note": ""}}
        )
        self.assertEqual(bare_rejected, 0)
        self.assertEqual(bare_state[valid_id]["disposition"], "reviewed")

        # Overlong notes are truncated to the bound, not rejected.
        long_state, long_rejected = _triage_spec_normalize_state(
            {valid_id: {"disposition": "reviewed", "note": "x" * 600}}
        )
        self.assertEqual(long_rejected, 0)
        self.assertEqual(len(long_state[valid_id]["note"]), _TRIAGE_SPEC_NOTE_MAX)

        # Truncation counts Unicode code points, matching the script's
        # Array.from-based slice (astral characters count once).
        astral_state, _ = _triage_spec_normalize_state(
            {valid_id: {"disposition": "reviewed", "note": "😀" * 300}}
        )
        self.assertEqual(len(astral_state[valid_id]["note"]), 300)

        # An array envelope rejects per element, matching the script.
        arr_state, arr_rejected = _triage_spec_normalize_state(
            {"findings": [{"disposition": "reviewed", "note": "x"}, 7]}
        )
        self.assertEqual(arr_state, {})
        self.assertEqual(arr_rejected, 2)

        # Non-object input rejects as a whole.
        empty_state, whole_rejected = _triage_spec_normalize_state([1, 2, 3])
        self.assertEqual(empty_state, {})
        self.assertEqual(whole_rejected, 1)

        # Import merge: incoming wins per id, untouched ids survive.
        merged = _triage_spec_merge(
            state, {valid_id: {"disposition": "risk_accepted", "note": "", "updated_at": "t"}}
        )
        self.assertEqual(merged[valid_id]["disposition"], "risk_accepted")
        self.assertEqual(merged[other_id], state[other_id])
        self.assertEqual(state[valid_id]["disposition"], "fixed")
