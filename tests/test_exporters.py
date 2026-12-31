"""Offline-first tracker payload exporters: schema shape, population guard, redaction, CVSS mapping, truncation markers, and deterministic identity keys."""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import audit as A  # noqa: E402
from lib import common as C  # noqa: E402
from lib import report as R  # noqa: E402
from lib import exporters as EXP  # noqa: E402
from lib.exporters import base, defectdojo, github_issues, jira  # noqa: E402


def _finding(**over):
    f = {
        "rule_id": "CRYPTO-ECB",
        "canonical_rule_id": "CRYPTO-ECB",
        "title": "Insecure ECB cipher mode",
        "severity": "high",
        "confidence": "likely",
        "masvs": "MASVS-CRYPTO-2",
        "cwe": "CWE-327",
        "evidence": "Cipher.getInstance(\"AES/ECB/PKCS5Padding\")",
        "location": "src/com/example/Crypto.java:42",
        "finding_id": "0123456789abcdef",
        "schema_version": "1.0",
        "description": "A symmetric cipher uses the ECB operating mode.",
        "impact": "Identical plaintext blocks encrypt to identical ciphertext.",
        "remediation": "Prefer an authenticated mode such as GCM.",
        "verify": "Confirm the cipher parameters at runtime.",
    }
    f.update(over)
    return f


_META = {
    "package": "com.example.app",
    "version": "1.2.3",
    "platform": "android",
    "sha256": "a" * 64,
    "generated_at": "2026-01-01T00:00:00Z",
}

_CVSS_V3_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_CVSS_V4_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


class TestSharedHelpers(unittest.TestCase):
    """Truncation markers, CVSS classification, and identity keys."""

    def test_truncate_under_limit_unchanged(self):
        self.assertEqual(base.truncate("short", 10, label="x"), "short")

    def test_truncate_marks_and_caps(self):
        value = "x" * 400
        out = base.truncate(value, 255, label="body")
        self.assertLessEqual(len(out), 255)
        self.assertIn("[truncated at 255 of 400 characters]", out)
        self.assertTrue(out.startswith("x"))

    def test_truncate_one_line_has_no_newline(self):
        out = base.truncate("t" * 400, 100, label="title", one_line=True)
        self.assertNotIn("\n", out)
        self.assertIn("[truncated at 100 of 400 characters]", out)

    def test_truncate_non_positive_limit_disables_cap(self):
        self.assertEqual(base.truncate("abc", 0, label="x"), "abc")
        self.assertEqual(base.truncate("abc", -1, label="x"), "abc")

    def test_prose_and_one_line_normalize_whitespace(self):
        self.assertEqual(base.prose("  a\r\nb\r "), "a\nb")
        self.assertEqual(base.one_line(" a\t b\nc "), "a b c")

    def test_fenced_escalates_past_embedded_fence(self):
        wrapped = base.fenced("code\n```\ninner\n```\n")
        self.assertTrue(wrapped.startswith("````\n"))
        self.assertTrue(wrapped.endswith("\n````"))
        self.assertEqual(base.fenced("plain"), "```\nplain\n```")

    def test_resolve_cvss_classifies_vector_versions(self):
        score, v3, v4 = base.resolve_cvss({"cvss_vector": _CVSS_V3_VECTOR})
        self.assertEqual((score, v3, v4), (9.8, _CVSS_V3_VECTOR, None))
        score, v3, v4 = base.resolve_cvss({"cvss_vector": _CVSS_V4_VECTOR})
        self.assertIsNone(v3)
        self.assertEqual(v4, _CVSS_V4_VECTOR)
        self.assertIsNone(base.resolve_cvss({})[0])
        # An invalid vector yields neither classification.
        self.assertEqual(base.resolve_cvss({"cvss_vector": "not-a-vector"}), (None, None, None))

    def test_resolve_cvss_keeps_consistent_explicit_score_with_v4_vector(self):
        # 9.3 is the vector's own base score, so the reconciliation keeps it.
        score, v3, v4 = base.resolve_cvss({"cvss": 9.3, "cvss_vector": _CVSS_V4_VECTOR})
        self.assertEqual(score, 9.3)
        self.assertIsNone(v3)
        self.assertEqual(v4, _CVSS_V4_VECTOR)

    def test_resolve_cvss_drops_vector_contradicting_explicit_score(self):
        # An explicit score wins; the contradicting vector is dropped whole
        # (schema reconciliation) rather than exported half-reconciled.
        self.assertEqual(
            base.resolve_cvss({"cvss": 7.2, "cvss_vector": _CVSS_V4_VECTOR}),
            (7.2, None, None))

    def test_location_parts_splits_and_skips_urls(self):
        self.assertEqual(base.location_parts({"location": "src/A.java:12"}), ("src/A.java", 12))
        self.assertEqual(base.location_parts({"location": "src/A.java"}), ("src/A.java", None))
        self.assertEqual(
            base.location_parts({"location": "https://example.com/x:1"}),
            ("https://example.com/x:1", None))
        self.assertEqual(base.location_parts({}), ("", None))

    def test_masvs_controls_dedupes_in_order(self):
        f = {"masvs": "MASVS-CRYPTO-1", "masvs_controls": ["MASVS-CRYPTO-2", "MASVS-CRYPTO-1"]}
        self.assertEqual(base.masvs_controls_of(f), ["MASVS-CRYPTO-1", "MASVS-CRYPTO-2"])
        self.assertEqual(base.masvs_controls_of({"masvs": "MASVS-RESILIENCE-1"}), ["MASVS-RESILIENCE-1"])
        self.assertEqual(base.masvs_controls_of({}), [])

    def test_identity_keys_are_deterministic(self):
        f = _finding()
        self.assertEqual(base.dedupe_key(f), base.dedupe_key(dict(f)))
        self.assertEqual(base.location_hash(f), base.location_hash(dict(f)))
        self.assertEqual(base.finding_id_of(f), "0123456789abcdef")
        self.assertTrue(base.dedupe_key(f).startswith("secaudit:CRYPTO-ECB:0123456789abcdef:"))
        self.assertNotEqual(base.dedupe_key(f), base.dedupe_key(_finding(rule_id="CRYPTO-GCM")))
        self.assertNotEqual(base.dedupe_key(f), base.dedupe_key(_finding(location="src/B.java:7")))

    def test_finding_id_derived_when_absent(self):
        f = _finding()
        del f["finding_id"]
        fid = base.finding_id_of(f)
        self.assertEqual(len(fid), 16)
        self.assertEqual(fid, base.finding_id_of(dict(f)))
        from lib import schema as SC
        self.assertEqual(fid, SC.make_finding_id(
            "CRYPTO-ECB", "src/com/example/Crypto.java:42",
            SC.make_evidence_sha256(str(f["evidence"]))))

    def test_canonical_rule_id_maps_aliases_and_falls_back(self):
        self.assertEqual(base.canonical_rule_id_of({"rule_id": "mobsf-android_aes_ecb"}), "CRYPTO-ECB")
        self.assertEqual(base.canonical_rule_id_of({}), "UNKNOWN")


class TestDefectsOnlyGuard(unittest.TestCase):
    """The export population excludes every non-defect, at the boundary."""

    def test_positive_controls_and_suppressed_and_refuted_are_dropped(self):
        population = [
            _finding(),
            _finding(rule_id="NET-CERT-PINNING", title="pinning present"),
            _finding(rule_id="SUP-1", title="accepted risk", suppressed=True),
            _finding(rule_id="REF-1", title="refuted",
                     arbitration={"state": "refuted_by_observation"}),
            _finding(rule_id="v1.1-refuted", title="refuted via verification_state",
                     verification_state="refuted_by_observation"),
            _finding(rule_id="REF-2", title="runtime refuted",
                     verification_state="runtime_refuted"),
            _finding(rule_id="REF-3", title="manually refuted",
                     verification_state="manually_refuted"),
            "not-a-finding",
            None,
        ]
        kept = base.defects_only(population)
        self.assertEqual([f["rule_id"] for f in kept], ["CRYPTO-ECB"])
        # Non-refuted verification states stay in the export population.
        for state in ("manually_validated", "runtime_corroborated",
                      "static_observed", "unverified", "needs_review"):
            kept = base.defects_only([_finding(verification_state=state)])
            self.assertEqual([f["rule_id"] for f in kept], ["CRYPTO-ECB"], state)

    def test_positive_flag_and_known_positive_ids_both_drop(self):
        self.assertEqual(base.defects_only([_finding(positive=True)]), [])
        self.assertEqual(
            base.defects_only([_finding(rule_id="DYN-SSL-PINNING-ACTIVE")]), [])

    def test_population_order_is_deterministic_worst_first(self):
        population = [
            _finding(rule_id="B-LOW", severity="low"),
            _finding(rule_id="A-CRIT", severity="critical"),
            _finding(rule_id="C-HIGH", severity="high"),
        ]
        kept = base.defects_only(population)
        self.assertEqual([f["rule_id"] for f in kept], ["A-CRIT", "C-HIGH", "B-LOW"])
        shuffled = base.defects_only(list(reversed(population)))
        self.assertEqual([f["rule_id"] for f in shuffled], ["A-CRIT", "C-HIGH", "B-LOW"])

    def test_dispatch_guard_applies_before_builder(self):
        payload = EXP.build_payload(
            "jira", [_finding(positive=True), _finding(suppressed=True)], _META)
        self.assertEqual(payload["issues"], [])


class TestDefectDojoPayload(unittest.TestCase):
    """DefectDojo Generic Findings Import field mapping."""

    def _payload(self, f=None):
        return defectdojo.build_payload([f or _finding()], _META)

    def test_document_shape(self):
        payload = self._payload()
        self.assertEqual(list(payload.keys()), ["findings"])
        self.assertEqual(len(payload["findings"]), 1)

    def test_core_fields(self):
        record = self._payload()["findings"][0]
        self.assertEqual(record["title"], "Insecure ECB cipher mode")
        self.assertEqual(record["severity"], "High")
        self.assertEqual(record["cwe"], 327)
        self.assertEqual(record["unique_id_from_tool"], "0123456789abcdef")
        self.assertEqual(record["file_path"], "src/com/example/Crypto.java")
        self.assertEqual(record["line"], 42)
        self.assertIs(record["active"], True)
        self.assertIs(record["verified"], False)
        self.assertEqual(
            record["tags"], ["secaudit", "android", "CRYPTO-ECB", "MASVS-CRYPTO-2"])
        self.assertIn("A symmetric cipher uses the ECB operating mode.", record["description"])
        self.assertIn("Evidence:\n```", record["description"])
        self.assertIn("Metadata: ", record["description"])
        self.assertIn("Rule: CRYPTO-ECB", record["description"])

    def test_cvss_v3_vector_and_score_mapped(self):
        record = self._payload(_finding(cvss=9.8, cvss_vector=_CVSS_V3_VECTOR))["findings"][0]
        self.assertEqual(record["cvssv3"], _CVSS_V3_VECTOR)
        self.assertEqual(record["cvssv3_score"], 9.8)

    def test_bare_score_maps_without_vector(self):
        record = self._payload(_finding(cvss=5.5))["findings"][0]
        self.assertNotIn("cvssv3", record)
        self.assertEqual(record["cvssv3_score"], 5.5)

    def test_cvss_v4_vector_never_lands_in_v3_fields(self):
        record = self._payload(_finding(cvss_vector=_CVSS_V4_VECTOR))["findings"][0]
        self.assertNotIn("cvssv3", record)
        self.assertNotIn("cvssv3_score", record)
        # The score stays discoverable in the description metadata instead.
        self.assertIn("CVSS: 9.3", record["description"])
        self.assertIn(_CVSS_V4_VECTOR, record["description"])

    def test_cwe_variants_and_absence(self):
        self.assertEqual(self._payload(_finding(cwe="CWE-79"))["findings"][0]["cwe"], 79)
        self.assertEqual(self._payload(_finding(cwe="79"))["findings"][0]["cwe"], 79)
        self.assertNotIn("cwe", self._payload(_finding(cwe=""))["findings"][0])
        self.assertNotIn("cwe", self._payload(_finding(cwe="n/a"))["findings"][0])

    def test_verified_only_for_confirmed(self):
        self.assertIs(
            self._payload(_finding(confidence="confirmed"))["findings"][0]["verified"], True)
        self.assertIs(
            self._payload(_finding(confidence="potential"))["findings"][0]["verified"], False)

    def test_mitigation_and_impact_fallbacks(self):
        record = self._payload(_finding(remediation="", impact=""))["findings"][0]
        # No recorded remediation: the mitigation is composed from the
        # finding's own description and verification prose.
        self.assertEqual(
            record["mitigation"],
            "Remediate the observed weakness: A symmetric cipher uses the ECB operating mode.\n\n"
            "Verify the fix: Confirm the cipher parameters at runtime.")
        self.assertEqual(record["impact"], "See description for the observed weakness.")

    def test_mitigation_composed_for_metaless_plugin_family(self):
        record = self._payload(_finding(
            rule_id="RIZIN-DYNAMIC-RESOLVE",
            remediation="",
            description="Native library resolves symbols dynamically at runtime.",
            impact="Imported behaviour is hidden from static review.",
            verify="Re-scan the rebuilt library and confirm the dynamic resolution is gone.",
        ))["findings"][0]
        self.assertNotEqual(
            record["mitigation"], "No remediation guidance recorded for this rule.")
        self.assertIn("Remediate the observed weakness: Native library resolves symbols dynamically at runtime.",
                      record["mitigation"])
        self.assertIn("Imported behaviour is hidden from static review.", record["mitigation"])
        self.assertIn("Verify the fix: Re-scan the rebuilt library and confirm the dynamic resolution is gone.",
                      record["mitigation"])

    def test_mitigation_placeholder_only_without_any_prose(self):
        record = self._payload(_finding(
            rule_id="RIZIN-DYNAMIC-RESOLVE", remediation="", description="",
            snippet="", title="", impact="", verify=""))["findings"][0]
        self.assertEqual(record["mitigation"], "No remediation guidance recorded for this rule.")

    def test_meta_bearing_rules_carry_remediation_after_loader_backfill(self):
        """Regression pin: loader-backfilled rules never export the placeholder.

        The report loader backfills directive remediation from the rule
        tables for every meta-bearing rule id, so a DefectDojo payload
        built from a loaded finding must carry that remediation — the
        placeholder (and the composed fallback) is reachable only for
        meta-less families.
        """
        from lib import report_load as RL
        from lib import rules_code as RC
        from lib import rules_manifest as RM
        from lib import static_crossplatform as SX
        from lib.ios import rules_ios as IR

        universe = (
            {r["id"] for r in RC.RULES}
            | {r["id"] for r in RC.NATIVE_RULES if isinstance(r, dict) and r.get("id")}
            | {r["id"] for r in RC.SMALI_RULES}
            | set(RM.MANIFEST_RULES)
            | set(IR.IOS_RULE_META)
            | set(SX.CROSSPLATFORM_RULE_META)
            | set(RC.RULE_META)
        )
        placeholder = "No remediation guidance recorded for this rule."
        for rid in sorted(universe):
            finding = {"rule_id": rid, "title": rid}
            RL._backfill_metadata(finding)
            record = defectdojo.build_payload([finding], _META)["findings"][0]
            self.assertTrue(record["mitigation"].strip(), rid)
            self.assertNotEqual(record["mitigation"], placeholder, rid)

    def test_unknown_severity_reported_as_medium_with_note(self):
        record = self._payload(_finding(severity="catastrophic"))["findings"][0]
        self.assertEqual(record["severity"], "Medium")
        self.assertIn("severity 'catastrophic'", record["description"])
        self.assertIn("reported as Medium", record["description"])

    def test_title_truncation_marker(self):
        record = self._payload(_finding(title="T" * 600))["findings"][0]
        self.assertIn("[truncated at 500 of 600 characters]", record["title"])
        self.assertLessEqual(len(record["title"]), 500)


class TestJiraPayload(unittest.TestCase):
    """Jira bulk-issue field mapping: summary, priority, labels, dedupe key."""

    def _payload(self, f=None):
        return jira.build_payload([f or _finding()], _META)

    def test_document_shape_and_fields(self):
        payload = self._payload()
        self.assertEqual(list(payload.keys()), ["issues"])
        issue = payload["issues"][0]
        self.assertEqual(
            set(issue.keys()), {"summary", "description", "priority", "labels", "dedupe_key"})
        self.assertEqual(issue["summary"], "[CRYPTO-ECB] Insecure ECB cipher mode")
        self.assertEqual(issue["priority"], {"name": "High"})
        self.assertEqual(issue["labels"], ["secaudit", "android", "CRYPTO-ECB", "MASVS-CRYPTO-2"])
        self.assertEqual(issue["dedupe_key"], EXP.dedupe_key(_finding()))

    def test_description_carries_body_sections(self):
        description = self._payload()["issues"][0]["description"]
        for section in ("## Summary", "## Evidence", "## Impact", "## Remediation", "## Metadata"):
            self.assertIn(section, description)
        self.assertIn("MASVS-CRYPTO-2", description)
        self.assertIn("CWE-327", description)
        self.assertIn("Target: com.example.app 1.2.3 (android)", description)
        self.assertIn("Dedupe key: ", description)

    def test_priority_mapping_table(self):
        cases = {"critical": "Highest", "high": "High", "medium": "Medium",
                 "low": "Low", "info": "Lowest"}
        for severity, priority in cases.items():
            self.assertEqual(jira.priority_name(severity, None), priority)
        # Unrecognized severity maps to Medium (never a silent demotion).
        self.assertEqual(jira.priority_name("catastrophic", None), "Medium")

    def test_priority_escalates_on_cvss_never_de_escalates(self):
        self.assertEqual(jira.priority_name("medium", 9.5), "Highest")
        self.assertEqual(jira.priority_name("low", 7.2), "High")
        self.assertEqual(jira.priority_name("low", 4.0), "Medium")
        self.assertEqual(jira.priority_name("low", 2.5), "Low")
        self.assertEqual(jira.priority_name("info", 1.0), "Low")
        # Severity wins when it is already the stricter band.
        self.assertEqual(jira.priority_name("critical", 2.0), "Highest")

    def test_summary_and_description_truncation_markers(self):
        issue = self._payload(_finding(title="T" * 400))["issues"][0]
        self.assertIn("[truncated at 255 of", issue["summary"])
        self.assertNotIn("\n", issue["summary"])
        long_body = _finding(description="D" * (jira.JIRA_DESCRIPTION_MAX + 500))
        description = self._payload(long_body)["issues"][0]["description"]
        self.assertIn(f"[truncated at {jira.JIRA_DESCRIPTION_MAX} of", description)

    def test_labels_are_sanitized_and_deduped(self):
        labels = jira._labels(_finding(), {"platform": "ios"})
        self.assertEqual(labels, ["secaudit", "ios", "CRYPTO-ECB", "MASVS-CRYPTO-2"])
        self.assertEqual(jira.sanitize_label("has spaces"), "has-spaces")
        self.assertEqual(jira.sanitize_label("weird!@#chars"), "weirdchars")
        self.assertEqual(jira.sanitize_label("   "), "")
        self.assertEqual(jira.sanitize_label("---"), "")

    def test_no_cvss_omits_score_from_metadata_but_keeps_priority(self):
        issue = self._payload(_finding())["issues"][0]
        self.assertNotIn("CVSS: ", issue["description"])
        self.assertEqual(issue["priority"], {"name": "High"})


class TestGithubPayload(unittest.TestCase):
    """GitHub Issues field mapping: title, body, labels, and caps."""

    def _payload(self, f=None):
        return github_issues.build_payload([f or _finding()], _META)

    def test_document_shape_and_fields(self):
        payload = self._payload()
        self.assertEqual(list(payload.keys()), ["issues"])
        issue = payload["issues"][0]
        self.assertEqual(set(issue.keys()), {"title", "body", "labels"})
        self.assertEqual(issue["title"], "[CRYPTO-ECB] Insecure ECB cipher mode")
        self.assertEqual(
            issue["labels"], ["secaudit", "android", "CRYPTO-ECB", "MASVS-CRYPTO-2"])

    def test_body_sections_and_metadata(self):
        body = self._payload()["issues"][0]["body"]
        for section in ("## Summary", "## Evidence", "## Impact", "## Remediation",
                        "## Verification", "## Metadata"):
            self.assertIn(section, body)
        self.assertIn("MASVS-CRYPTO-2", body)
        self.assertIn("CWE-327", body)
        self.assertIn("Dedupe key: secaudit:CRYPTO-ECB:0123456789abcdef:", body)
        self.assertIn("Target SHA-256: " + "a" * 64, body)

    def test_body_fence_escapes_embedded_fence(self):
        body = self._payload(_finding(evidence="see:\n```\nx\n```"))["issues"][0]["body"]
        self.assertIn("## Evidence\n\n````\nsee:\n```\nx\n```\n````", body)

    def test_title_and_body_caps(self):
        issue = self._payload(_finding(title="T" * 400))["issues"][0]
        self.assertIn("[truncated at 256 of 413 characters]", issue["title"])
        self.assertNotIn("\n", issue["title"])
        big = _finding(description="D" * (github_issues.GITHUB_BODY_MAX + 500))
        body = self._payload(big)["issues"][0]["body"]
        self.assertIn(f"[truncated at {github_issues.GITHUB_BODY_MAX} of", body)

    def test_labels_capped_in_count_and_length(self):
        controls = [f"MASVS-LONG-CONTROL-NAME-{i}" for i in range(30)]
        labels = github_issues._labels(_finding(masvs_controls=controls), {})
        self.assertLessEqual(len(labels), github_issues.GITHUB_LABEL_COUNT_MAX)
        self.assertTrue(all(len(x) <= github_issues.GITHUB_LABEL_MAX for x in labels))
        self.assertEqual(labels[0], "secaudit")


class TestExportWriteBoundary(unittest.TestCase):
    """The write path: whole-document redaction, determinism, atomic naming."""

    def _export(self, tmp: Path, tracker: str, findings=None):
        population = [_finding()] if findings is None else findings
        return EXP.export_tracker(
            tracker, population, slug="com.example.app", meta=dict(_META),
            cfg={"paths": {"reports": str(tmp)}})

    def test_payload_is_redacted_at_the_write_boundary(self):
        secret = _finding(
            title="Hardcoded credential",
            evidence="String api_key = 'SuperSecretValue123';",
            description="The api_key = 'SuperSecretValue123' literal ships in the APK.")
        with tempfile.TemporaryDirectory() as td:
            out = self._export(Path(td), "defectdojo", [secret])
            text = out.read_text(encoding="utf-8")
            self.assertNotIn("SuperSecretValue123", text)
            self.assertIn("[REDACTED]", text)

    def test_payload_written_atomically_with_sorted_keys(self):
        with tempfile.TemporaryDirectory() as td:
            out = self._export(Path(td), "jira")
            # No temp sibling survives the atomic replace.
            self.assertEqual([p.name for p in out.parent.iterdir()], [out.name])
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(list(doc.keys()), ["issues"])

    def test_reexport_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as td:
            first = self._export(Path(td), "github").read_bytes()
            second = self._export(Path(td), "github").read_bytes()
            self.assertEqual(first, second)

    def test_payload_path_naming_per_tracker(self):
        with tempfile.TemporaryDirectory() as td:
            expected = Path(td) / "com.example.app-jira.json"
            self.assertEqual(
                EXP.payload_path("jira", "com.example.app", cfg={"paths": {"reports": td}}),
                expected)
            self.assertEqual(self._export(Path(td), "github").name, "com.example.app-github.json")

    def test_empty_population_writes_an_empty_payload(self):
        with tempfile.TemporaryDirectory() as td:
            out = self._export(Path(td), "defectdojo", findings=[])
            self.assertEqual(json.loads(out.read_text(encoding="utf-8")), {"findings": []})

    def test_unknown_tracker_raises_value_error(self):
        for caller in (EXP.build_payload,):
            with self.assertRaises(ValueError) as ctx:
                caller("carrier-pigeon", [_finding()], _META)
            self.assertIn("defectdojo", str(ctx.exception))
            self.assertIn("github", str(ctx.exception))
        with tempfile.TemporaryDirectory() as td, \
                self.assertRaises(ValueError):
            self._export(Path(td), "not-a-tracker")

    def test_builders_registry_covers_every_tracker(self):
        self.assertEqual(set(EXP.BUILDERS), set(EXP.TRACKERS))
        self.assertEqual(set(EXP.TRACKERS), {"defectdojo", "jira", "github"})
        for tracker, builder in EXP.BUILDERS.items():
            self.assertEqual(
                set(builder([_finding()], _META).keys()),
                {"findings"} if tracker == "defectdojo" else {"issues"})


class TestReportRunWiring(unittest.TestCase):
    """``report.run`` export wiring on a fake per-app work directory."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.work, self.reports = root / "work", root / "reports"
        self.pkg = "com.example.export"
        pkg_dir = self.work / self.pkg
        pkg_dir.mkdir(parents=True)
        self.apk = root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(self.apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": self.pkg}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "CRYPTO-ECB", "title": "ECB mode", "severity": "high",
             "confidence": "likely", "evidence": "ecb", "location": "src/A.java:9",
             "cwe": "CWE-327", "remediation": "Use GCM", "masvs": "MASVS-CRYPTO-2"},
            {"rule_id": "LOG-SENSITIVE", "title": "logged secret", "severity": "medium",
             "confidence": "confirmed", "evidence": "log", "location": "src/B.java:3"},
            {"rule_id": "NET-CERT-PINNING", "title": "pinning present", "severity": "info",
             "confidence": "confirmed", "evidence": "pinned", "location": "src/C.java:5"},
        ]}))
        self.baseline = root / "baseline.json"
        self.baseline.write_text(json.dumps({"suppressions": [
            {"rule_id": "LOG-SENSITIVE", "reason": "accepted risk", "by": "op"},
        ]}))

    def _run(self, **kw):
        env = {"SECAUDIT_WORK_DIR": str(self.work), "SECAUDIT_REPORTS_DIR": str(self.reports)}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(C, "baseline_path", return_value=self.baseline):
            return R.run([self.apk], **kw)

    def test_export_writes_payloads_from_the_primary_population(self):
        rc = self._run(export_trackers=["defectdojo", "github"])
        self.assertEqual(rc, 0)
        dd = json.loads((self.reports / f"{self.pkg}-defectdojo.json").read_text("utf-8"))
        gh = json.loads((self.reports / f"{self.pkg}-github.json").read_text("utf-8"))
        # The §4 population: the first-party defect only — the positive
        # control and the baseline-suppressed finding never reach a payload.
        self.assertEqual(len(dd["findings"]), 1)
        self.assertEqual(dd["findings"][0]["title"], "ECB mode")
        self.assertEqual(len(gh["issues"]), 1)
        dump = json.dumps([dd, gh])
        self.assertNotIn("NET-CERT-PINNING", dump)
        self.assertNotIn("LOG-SENSITIVE", dump)

    def test_export_failure_exits_1_and_reports(self):
        with mock.patch("lib.exporters.export_tracker", side_effect=OSError("disk full")), \
                mock.patch.object(C, "err") as merr:
            rc = self._run(export_trackers=["jira"])
        self.assertEqual(rc, 1)
        self.assertTrue(any("tracker export failed" in str(c) for c in merr.call_args_list))

    def test_export_failure_keeps_the_strictly_worse_gate_exit(self):
        with mock.patch("lib.exporters.export_tracker", side_effect=OSError("disk full")):
            rc = self._run(export_trackers=["jira"], fail_on="high")
        self.assertEqual(rc, 3)

    def test_unknown_tracker_name_is_a_caller_error(self):
        with self.assertRaises(ValueError) as ctx:
            self._run(export_trackers=["carrier"])
        self.assertIn("carrier", str(ctx.exception))

    def test_repeated_tracker_flag_writes_the_payload_once(self):
        calls = []
        real = EXP.export_tracker

        def counting(tracker, findings, **kw):
            calls.append(tracker)
            return real(tracker, findings, **kw)

        with mock.patch("lib.exporters.export_tracker", side_effect=counting):
            rc = self._run(export_trackers=["jira", "jira"])
        self.assertEqual(rc, 0)
        self.assertEqual(calls, ["jira"])


class TestCliWiring(unittest.TestCase):
    """``--export-tracker`` CLI surface and its contract with the exporters."""

    def test_report_and_all_accept_repeatable_flag(self):
        parser = A.build_parser()
        ns = parser.parse_args(
            ["report", "--export-tracker", "jira", "--export-tracker", "defectdojo"])
        self.assertEqual(ns.export_trackers, ["jira", "defectdojo"])
        ns = parser.parse_args(["all", "--export-tracker", "github"])
        self.assertEqual(ns.export_trackers, ["github"])
        ns = parser.parse_args(["report"])
        self.assertIsNone(ns.export_trackers)

    def test_invalid_tracker_choice_is_rejected(self):
        parser = A.build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["report", "--export-tracker", "carrier"])

    def test_cli_choices_match_exporter_registry(self):
        self.assertEqual(tuple(A._EXPORT_TRACKERS), EXP.TRACKERS)

    def test_skip_report_warns_about_export_flag(self):
        args = argparse.Namespace(
            cmd="all", skip=["report"], compare=None, explain_score=False,
            bundle=None, export_trackers=["jira"], fail_on_regression=False)
        with mock.patch.object(C, "warn") as mwarn:
            A._validate_cli_args(args)
        messages = " | ".join(str(c.args[0]) for c in mwarn.call_args_list)
        self.assertIn("--export-tracker", messages)

    def test_no_warning_when_report_not_skipped(self):
        args = argparse.Namespace(
            cmd="all", skip=["sca"], compare=None, explain_score=False,
            bundle=None, export_trackers=["jira"], fail_on_regression=False)
        with mock.patch.object(C, "warn") as mwarn:
            A._validate_cli_args(args)
        self.assertFalse(any("--export-tracker" in str(c) for c in mwarn.call_args_list))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
