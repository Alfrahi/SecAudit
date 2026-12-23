"""Taxonomy validity and pinned-catalogue recount tests for OWASP MASVS/MASWE/MASTG."""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))

from lib import dynamic as D
from lib import masvs_taxonomy as T
from lib import rules_code as RC
from lib import rules_manifest as RM
from lib import static_crossplatform as SX


class TestMasvsTaxonomyValidity(unittest.TestCase):
    """Validate that all emitted MASVS/MASWE/MASTG identifiers exist in pinned catalogues."""

    def test_catalog_recount_matches_pinned_counts(self):
        masvs = T.load_catalog("masvs_v2.json")
        self.assertEqual(masvs["version"], "2.1.0")
        self.assertEqual(masvs["control_count"], 24)
        self.assertEqual(len(masvs["controls"]), 24)
        self.assertEqual(len(T.valid_masvs_controls()), 24)

        expected_groups = {
            "MASVS-STORAGE": 2,
            "MASVS-CRYPTO": 2,
            "MASVS-AUTH": 3,
            "MASVS-NETWORK": 2,
            "MASVS-PLATFORM": 3,
            "MASVS-CODE": 4,
            "MASVS-RESILIENCE": 4,
            "MASVS-PRIVACY": 4,
        }
        for grp, count in expected_groups.items():
            for idx in range(1, count + 1):
                self.assertIn(f"{grp}-{idx}", T.valid_masvs_controls())
        self.assertNotIn("MASVS-PLATFORM-4", T.valid_masvs_controls())
        self.assertNotIn("MASVS-PLATFORM-5", T.valid_masvs_controls())

        maswe = T.load_catalog("maswe_v1.json")
        self.assertEqual(maswe["commit_sha"], "308b82b4")
        self.assertEqual(maswe["weakness_count"], 78)
        self.assertEqual(len(maswe["weaknesses"]), 78)
        self.assertEqual(len(T.valid_maswe_ids()), 78)
        self.assertIn("MASWE-0022", T.valid_maswe_ids())
        for i in range(1, 79):
            self.assertIn(f"MASWE-{i:04d}", T.valid_maswe_ids())

        mastg = T.load_catalog("mastg_v2_android.json")
        self.assertEqual(mastg["tag_commit_sha"], "990472dc")
        self.assertEqual(mastg["master_commit_sha"], "e8183038")
        self.assertEqual(mastg["test_count"], 114)
        self.assertEqual(mastg["active_count"], 100)
        self.assertEqual(mastg["placeholder_count"], 14)
        self.assertEqual(len(mastg["tests"]), 114)
        self.assertEqual(len(T.valid_mastg_tests()), 114)

    def test_rejects_invalid_control_ids(self):
        for bad in ("MASVS-PLATFORM-4", "MASVS-PLATFORM-5", "MASVS-CODE-5", "MASVS-PRIVACY-5", "INVALID"):
            self.assertFalse(T.is_valid_masvs(bad), f"{bad} must be rejected")
        self.assertFalse(T.is_valid_masvs(""))
        self.assertTrue(T.is_valid_masvs("", allow_empty=True))

    def test_no_invalid_platform_controls_in_audit_source(self):
        audit_dir = ROOT / "audit"
        pattern = re.compile(r"MASVS-PLATFORM-(?:0|[4-9]|\d{2,})\b")
        offenders: list[str] = []
        for path in sorted(audit_dir.rglob("*")):
            if not path.is_file() or path.suffix not in (".py", ".json", ".js", ".md"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if pattern.search(text):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [], f"Invalid MASVS-PLATFORM control found in: {offenders}")

    def test_every_static_and_manifest_rule_emits_valid_masvs(self):
        valid = T.valid_masvs_controls()
        for source_name, rules in (
            ("RULES", RC.RULES),
            ("NATIVE_RULES", RC.NATIVE_RULES),
            ("SMALI_RULES", RC.SMALI_RULES),
        ):
            for r in rules:
                self.assertIn(r["masvs"], valid, f"{source_name}:{r['id']} has invalid masvs={r['masvs']}")

        for rid, r in RM.MANIFEST_RULES.items():
            self.assertIn(r["masvs"], valid, f"MANIFEST_RULES:{rid} has invalid masvs={r['masvs']}")

        for cat, ctrl in RM.MASVS.items():
            self.assertIn(ctrl, valid, f"rules_manifest.MASVS[{cat!r}] has invalid masvs={ctrl}")

    def test_duplicate_rule_ids_have_consistent_masvs(self):
        seen: dict[str, str] = {}
        for r in list(RC.RULES) + list(RC.NATIVE_RULES) + list(RC.SMALI_RULES):
            rid = r["id"]
            if rid in seen:
                self.assertEqual(seen[rid], r["masvs"], f"Inconsistent masvs for {rid}")
            else:
                seen[rid] = r["masvs"]
        self.assertEqual(seen["IPC-EXEC"], "MASVS-PLATFORM-1")
        self.assertEqual(seen["CODE-DESERIALIZE"], "MASVS-CODE-4")
        self.assertEqual(RM.MANIFEST_RULES["MANIFEST-FILEPROVIDER-PATHS"]["masvs"], "MASVS-PLATFORM-1")

    def test_dynamic_rules_and_fallback_emit_valid_masvs(self):
        valid = T.valid_masvs_controls()
        dyn_src = (ROOT / "audit" / "lib" / "dynamic" / "events.py").read_text(encoding="utf-8")
        matches = list(re.finditer(r'masvs,\s*rule\s*=\s*"([^"]*)",\s*"(DYN-[A-Z0-9-]+)"', dyn_src))
        self.assertGreaterEqual(len(matches), 30, "Expected at least 30 dynamic rule assignments")
        for m in matches:
            masvs, rid = m.group(1), m.group(2)
            self.assertTrue(
                T.is_valid_masvs(masvs, allow_empty=True),
                f"dynamic/events.py rule {rid} has invalid masvs={masvs!r}",
            )

        out = D._collect_keys([
            {"hook": "emulator", "data": {"event": "custom_probe"}},
            {"hook": "_util", "data": {"event": "hook_unavailable", "cls": "com.example.Foo"}},
            {"hook": "_util", "data": {"event": "frida_error", "msg": "boom"}},
            {"hook": "root", "data": {"event": "Runtime.exec", "cmd": "id"}},
            {"hook": "webview", "data": {"event": "setAllowFileAccessFromFileURLs", "value": True}},
        ])
        by_id = {f["rule_id"]: f for f in out["findings"]}
        self.assertEqual(by_id["DYN-emulator"]["masvs"], "")
        self.assertEqual(by_id["DYN-COVERAGE-GAP"]["masvs"], "")
        self.assertEqual(by_id["DYN-HOOK-ERROR"]["masvs"], "")
        self.assertEqual(by_id["DYN-EXEC"]["masvs"], "MASVS-PLATFORM-1")
        self.assertEqual(by_id["DYN-WEBVIEW"]["masvs"], "MASVS-PLATFORM-2")
        for f in out["findings"]:
            self.assertIn(f["masvs"], valid | {""})

    def test_rule_taxonomy_entries_valid_against_catalogues(self):
        valid_maswe = T.valid_maswe_ids()
        valid_mastg = T.valid_mastg_tests()
        tax_doc = T.load_catalog("rule_taxonomy.json")
        tax = T.rule_taxonomy()
        self.assertEqual(tax_doc["rule_count"], len(tax))

        static_rules = list(RC.RULES) + list(RC.NATIVE_RULES) + list(RC.SMALI_RULES)
        static_by_id: dict[str, dict] = {}
        for r in static_rules:
            static_by_id[r["id"]] = r
            self.assertIn(r["id"], tax, f"Missing {r['id']} in rule_taxonomy.json")
            self.assertEqual(tax[r["id"]]["masvs"], r["masvs"], f"MASVS mismatch for {r['id']}")
            if r.get("cwe"):
                self.assertIn(r["cwe"], tax[r["id"]]["cwe"], f"CWE mismatch for {r['id']}")

        for rid, r in RM.MANIFEST_RULES.items():
            static_by_id[rid] = r
            self.assertIn(rid, tax, f"Missing {rid} in rule_taxonomy.json")
            self.assertEqual(tax[rid]["masvs"], r["masvs"], f"MASVS mismatch for {rid}")
            if r.get("cwe"):
                self.assertIn(r["cwe"], tax[rid]["cwe"], f"CWE mismatch for {rid}")

        from lib import apkid as APKID
        for r in APKID.APKID_RULES:
            rid = r["id"]
            static_by_id[rid] = r
            self.assertIn(rid, tax, f"Missing {rid} in rule_taxonomy.json")
            self.assertEqual(tax[rid]["masvs"], r["masvs"], f"MASVS mismatch for {rid}")
            if r.get("cwe"):
                self.assertIn(r["cwe"], tax[rid]["cwe"], f"CWE mismatch for {rid}")

        for rid, r in SX.CROSSPLATFORM_RULE_META.items():
            static_by_id[rid] = r
            self.assertIn(rid, tax, f"Missing {rid} in rule_taxonomy.json")
            self.assertEqual(tax[rid]["masvs"], r["masvs"], f"MASVS mismatch for {rid}")
            if r.get("cwe"):
                self.assertIn(r["cwe"], tax[rid]["cwe"], f"CWE mismatch for {rid}")
            self.assertTrue(r.get("impact"), f"Missing impact for {rid}")

        dyn_src = (ROOT / "audit" / "lib" / "dynamic" / "events.py").read_text(encoding="utf-8")
        dyn_by_id = {
            m.group(2): m.group(1)
            for m in re.finditer(r'masvs,\s*rule\s*=\s*"([^"]*)",\s*"(DYN-[A-Z0-9-]+)"', dyn_src)
        }
        for rid, masvs in dyn_by_id.items():
            self.assertIn(rid, tax, f"Missing {rid} in rule_taxonomy.json")
            self.assertEqual(tax[rid]["masvs"], masvs, f"MASVS mismatch for {rid}")

        sca_src = (ROOT / "audit" / "lib" / "sca.py").read_text(encoding="utf-8")
        sca_by_id = {"SCA-CVE": "MASVS-CODE-3"}
        for rid, masvs in sca_by_id.items():
            self.assertIn(f'"{rid}"', sca_src, f"Expected {rid} in sca.py")
            self.assertIn(rid, tax, f"Missing {rid} in rule_taxonomy.json")
            self.assertEqual(tax[rid]["masvs"], masvs, f"MASVS mismatch for {rid}")

        for rid, entry in tax.items():
            if rid.startswith("DYN-"):
                self.assertIn(rid, dyn_by_id, f"Orphaned dynamic taxonomy key {rid}")
            elif rid.startswith("SCA-"):
                self.assertIn(rid, sca_by_id, f"Orphaned SCA taxonomy key {rid}")
            else:
                self.assertIn(rid, static_by_id, f"Orphaned static taxonomy key {rid}")
            self.assertTrue(
                T.is_valid_masvs(entry["masvs"], allow_empty=True),
                f"rule_taxonomy.json:{rid} invalid masvs={entry['masvs']!r}",
            )
            for wid in entry.get("maswe", []):
                self.assertIn(wid, valid_maswe, f"rule_taxonomy.json:{rid} invalid maswe={wid}")
            for tid in entry.get("mastg_tests", []):
                self.assertIn(tid, valid_mastg, f"rule_taxonomy.json:{rid} invalid mastg={tid}")

    def test_readme_rule_tables_match_module_masvs(self):
        readme = (ROOT / "audit" / "README.md").read_text(encoding="utf-8")
        tax = T.rule_taxonomy()
        checked = 0
        for line in readme.splitlines():
            if not line.startswith("| `"):
                continue
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) < 4:
                continue
            rid = cells[0].strip("`")
            if rid not in tax:
                continue
            masvs_cell = next((c for c in cells[1:] if c.startswith("MASVS-") or c == "—"), None)
            if masvs_cell is None:
                continue
            expected = tax[rid]["masvs"] or "—"
            self.assertEqual(masvs_cell, expected, f"README row for {rid} has {masvs_cell}, expected {expected}")
            checked += 1
        self.assertGreaterEqual(checked, 60, "Expected README rule table check to cover >= 60 rules")

    def test_catalog_load_is_isolated_from_mutation(self):
        first = T.rule_taxonomy()
        first.pop("IPC-EXEC", None)
        second = T.rule_taxonomy()
        self.assertIn("IPC-EXEC", second)

        cat = T.load_catalog("masvs_v2.json")
        cat["controls"].clear()
        self.assertEqual(len(T.load_catalog("masvs_v2.json")["controls"]), 24)

    def test_domain_mappings_include_code_auth_resilience_privacy(self):
        emitted = {r["masvs"] for r in RC.RULES} | {r["masvs"] for r in RM.MANIFEST_RULES.values()}
        for expected in (
            "MASVS-CODE-1",
            "MASVS-CODE-4",
            "MASVS-RESILIENCE-1",
            "MASVS-RESILIENCE-2",
            "MASVS-PRIVACY-1",
            "MASVS-PRIVACY-2",
            "MASVS-PLATFORM-1",
            "MASVS-PLATFORM-2",
            "MASVS-PLATFORM-3",
        ):
            self.assertIn(expected, emitted)
        self.assertIn("MASVS-AUTH-1", {entry["masvs"] for entry in T.rule_taxonomy().values()})
        self.assertIn("MASVS-AUTH-2", {entry["masvs"] for entry in T.rule_taxonomy().values()})

    def test_catalog_coverage_meets_verified_thresholds(self):
        maswe = T.load_catalog("maswe_v1.json")["weaknesses"]
        mastg = T.load_catalog("mastg_v2_android.json")["tests"]
        tax = T.rule_taxonomy()
        mapped_we = {wid for entry in tax.values() for wid in entry.get("maswe", [])}
        mapped_tg = {tid for entry in tax.values() for tid in entry.get("mastg_tests", [])}
        active_tests = [t for t in mastg if t.get("status") != "placeholder"]
        mapped_active = [t for t in active_tests if t["id"] in mapped_tg]

        self.assertGreaterEqual(len(mapped_we), 62)
        self.assertEqual(len(mapped_active), 100)
        self.assertEqual(len(maswe), 78)
        self.assertEqual(len(active_tests), 100)

    def test_ios_catalog_and_rule_taxonomy_valid(self):
        from lib.ios import rules_ios as RI

        mastg_ios = T.load_catalog("mastg_v2_ios.json")
        self.assertEqual(mastg_ios["platform"], "ios")
        self.assertEqual(mastg_ios["test_count"], len(mastg_ios["tests"]))
        valid_ios_mastg = T.valid_ios_mastg_tests()
        self.assertEqual(len(valid_ios_mastg), mastg_ios["test_count"])
        # iOS test IDs should stay disjoint from Android MASTG test IDs
        self.assertEqual(valid_ios_mastg & T.valid_mastg_tests(), frozenset())

        valid_maswe = T.valid_maswe_ids()
        for t in mastg_ios["tests"]:
            self.assertTrue(t["maswe"], f"iOS test {t['id']} missing maswe")
            for wid in t["maswe"]:
                self.assertIn(wid, valid_maswe, f"mastg_v2_ios.json:{t['id']} invalid maswe={wid}")

        tax_doc = T.load_catalog("rule_taxonomy.json")
        ios_tax = T.rule_taxonomy(platform="ios")
        self.assertEqual(tax_doc["ios_rule_count"], len(ios_tax))
        self.assertEqual(set(ios_tax), set(RI.IOS_RULE_META))
        for rid, meta in RI.IOS_RULE_META.items():
            entry = ios_tax[rid]
            self.assertEqual(entry["masvs"], meta["masvs"])
            if meta.get("cwe"):
                self.assertIn(meta["cwe"], entry["cwe"])
            self.assertTrue(T.is_valid_masvs(entry["masvs"], allow_empty=False))
            for wid in entry.get("maswe", []):
                self.assertIn(wid, valid_maswe)
            for tid in entry.get("mastg_tests", []):
                self.assertIn(tid, valid_ios_mastg)
            looked_up = T.lookup_rule(rid)
            self.assertIsNotNone(looked_up)
            self.assertEqual(looked_up["masvs"], meta["masvs"])

    def test_rule_cvss_vectors_parse_and_match_policy(self):
        import math
        from lib import finding_semantics as FS
        from lib import report_common as RCOM
        from lib import versioning as VER
        from lib import apkid as APKID
        from lib.ios import rules_ios as RI

        tax_doc = T.load_catalog("rule_taxonomy.json")
        all_pos = set(RCOM.POSITIVE_IDS) | set(RC.POSITIVE) | set(RI.IOS_POSITIVE_IDS)
        obs_ids = set(FS.OBSERVATION_RULE_IDS)
        gap_ids = set(FS.COVERAGE_GAP_RULE_IDS)

        sev_map: dict[str, str] = {}
        for rules in (RC.RULES, RC.NATIVE_RULES, RC.SMALI_RULES):
            for r in rules:
                sev_map.setdefault(r["id"], r.get("severity") or r.get("sev"))
        for rid, r in RM.MANIFEST_RULES.items():
            sev_map[rid] = r.get("severity") or r.get("sev")
        for r in APKID.APKID_RULES:
            sev_map[r["id"]] = r.get("severity") or r.get("sev")
        for rid, r in SX.CROSSPLATFORM_RULE_META.items():
            sev_map[rid] = r.get("severity") or r.get("sev")
        for rid, r in RI.IOS_RULE_META.items():
            sev_map[rid] = r.get("severity") or r.get("sev")

        def _band(score: float) -> str:
            if score >= 9.0:
                return "critical"
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            if score > 0.0:
                return "low"
            return "none"

        scored_android = 0
        scored_ios = 0
        for section, rules_dict in (("rules", tax_doc["rules"]), ("ios_rules", tax_doc["ios_rules"])):
            for rid, entry in rules_dict.items():
                if "cvss_vector" not in entry:
                    continue
                vec = entry["cvss_vector"]
                if section == "rules":
                    scored_android += 1
                else:
                    scored_ios += 1
                self.assertIsInstance(vec, str, f"{section}:{rid} cvss_vector must be string")
                self.assertTrue(
                    vec.startswith("CVSS:3.1/"),
                    f"{section}:{rid} expected CVSS:3.1 vector, got {vec!r}",
                )
                score = VER.parse_cvss_vector(vec)
                self.assertIsNotNone(score, f"{section}:{rid} invalid vector {vec!r}")
                assert score is not None
                self.assertTrue(math.isfinite(score) and 0.0 <= score <= 10.0)
                self.assertNotIn(rid, all_pos, f"Positive control {rid} must not carry CVSS")
                self.assertNotIn(rid, obs_ids, f"Observation rule {rid} must not carry CVSS")
                self.assertNotIn(rid, gap_ids, f"Coverage-gap rule {rid} must not carry CVSS")
                self.assertFalse(rid.endswith("-TRUNCATED"), f"Truncation marker {rid} must not carry CVSS")
                self.assertFalse(rid.startswith("SCA-"), f"SCA rule {rid} must not carry default CVSS")
                expected_sev = sev_map.get(rid)
                self.assertNotEqual(expected_sev, "info", f"Info-only rule {rid} must not carry CVSS")
                if expected_sev in ("critical", "high", "medium", "low"):
                    self.assertEqual(
                        _band(score),
                        expected_sev,
                        f"{section}:{rid} score {score} ({_band(score)}) != declared severity {expected_sev}",
                    )

        self.assertGreaterEqual(scored_android, 180)
        self.assertGreaterEqual(scored_ios, 30)

        for un_scored in (
            "MANIFEST-PINNING",
            "NET-CERT-PINNING",
            "MANIFEST-FRAMEWORK",
            "DYN-SSL-OBS",
            "DYN-COVERAGE-GAP",
            "SCA-CVE",
        ):
            self.assertNotIn("cvss_vector", tax_doc["rules"][un_scored])
        for un_scored_ios in ("IOS-MACHO-ENCRYPTED", "IOS-MACHO-UNENCRYPTED", "IOS-PLIST-QUERY-SCHEMES"):
            self.assertNotIn("cvss_vector", tax_doc["ios_rules"][un_scored_ios])
