"""Finding-kind / verification-state / evidence-quality semantics tests.

Covers the optional finding-v1.1 metadata: family mapping for representative
rules, the special populations (positive controls, refuted rows, advisories,
coverage gaps, SDK origin), v1 compatibility (old findings load unchanged),
round-trips through JSON and SARIF, additive rendering, and the guarantees
that scoring/gates/baselines are unaffected and exploitability is never
inferred.
"""
from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from lib import finding_semantics as FS  # noqa: E402
from lib import report as R  # noqa: E402
from lib import report_baseline as RB  # noqa: E402
from lib import report_score as RS  # noqa: E402
from lib import schema as SC  # noqa: E402


def _static_raw(**over):
    raw = {
        "rule_id": "CRYPTO-ECB",
        "title": "Weak cipher mode (ECB / no IV)",
        "severity": "high",
        "masvs": "MASVS-CRYPTO-1",
        "confidence": "likely",
        "evidence": "ECB cipher usage",
        "location": "sources/com/example/Crypto.java:42",
        "snippet": 'Cipher.getInstance("AES/ECB/PKCS5Padding")',
        "cwe": "CWE-327",
        "source": "static",
    }
    raw.update(over)
    return raw


class TestKindMapping(unittest.TestCase):
    """Representative rules from each family map to a defensible kind."""

    def _kind(self, raw, engine="static"):
        return SC.adapt_finding(raw, engine=engine).finding_kind

    def test_code_rules_are_weakness(self):
        self.assertEqual(self._kind(_static_raw()), "weakness")
        self.assertEqual(
            self._kind(_static_raw(rule_id="SECRET-ASSIGN", title="Hardcoded secret")),
            "weakness",
        )
        self.assertEqual(
            self._kind(_static_raw(rule_id="DYN-CRYPTO-ECB", title="Runtime AES ECB"),
                       engine="dynamic"),
            "weakness",
        )

    def test_manifest_rules_are_configuration_issues(self):
        for rid in ("MANIFEST-DEBUGGABLE", "MANIFEST-ALLOWBACKUP", "MANIFEST-V1-ONLY-SIGNING"):
            self.assertEqual(
                self._kind(_static_raw(rule_id=rid, title=rid,
                                       location="AndroidManifest.xml")),
                "configuration_issue",
            )

    def test_static_ios_rules_are_configuration_issues(self):
        self.assertEqual(
            self._kind(_static_raw(rule_id="IOS-PLIST-ATS-ARBITRARY-LOADS",
                                   title="ATS allows arbitrary loads",
                                   location="Info.plist")),
            "configuration_issue",
        )

    def test_dependency_advisories(self):
        raw = _static_raw(
            rule_id="SCA-CVE", title="CVE-2023-1234 in okhttp", confidence="confirmed",
            dependency="okhttp-3.12.0.jar", version="3.12.0", cve="CVE-2023-1234",
        )
        self.assertEqual(self._kind(raw, engine="sca"), "dependency_advisory")
        self.assertEqual(
            self._kind(_static_raw(rule_id="SCA-OSV", title="OSV advisory"), engine="sca"),
            "dependency_advisory",
        )

    def test_coverage_gaps_and_measurement_markers(self):
        for rid in ("DYN-COVERAGE-GAP", "DYN-HOOK-ERROR", "RIZIN-FINDINGS-TRUNCATED",
                    "RIZIN-SCAN-INCOMPLETE", "ANDROGUARD-CORRUPT-DEX"):
            self.assertEqual(
                self._kind(_static_raw(rule_id=rid, title=rid, location="runtime"),
                           engine="dynamic"),
                "coverage_gap",
                rid,
            )

    def test_positive_controls(self):
        raw = _static_raw(rule_id="NET-CERT-PINNING", title="Certificate pinning in use",
                          severity="info")
        f = SC.from_static(raw)
        self.assertEqual(f.finding_kind, "positive_control")
        dyn = SC.from_dynamic(
            _static_raw(rule_id="DYN-SSL-PINNING-ACTIVE",
                        title="Certificate pinning validated at runtime", severity="info",
                        location="runtime", source="dynamic"),
        )
        self.assertEqual(dyn.finding_kind, "positive_control")
        # The explicit positive flag wins even for an unknown rule id.
        flagged = SC.from_static(_static_raw(rule_id="PLUGIN-UNKNOWN", positive=True))
        self.assertEqual(flagged.finding_kind, "positive_control")

    def test_observations_are_inventory_statements(self):
        for rid in ("MANIFEST-FRAMEWORK", "MANIFEST-EXPORTED-COMPONENTS",
                    "DYN-SSL-OBS", "SYFT-COMPONENT", "XPLAT-FLUTTER-METADATA"):
            self.assertEqual(
                self._kind(_static_raw(rule_id=rid, title=rid, severity="info",
                                       location="AndroidManifest.xml")),
                "observation",
                rid,
            )

    def test_proxy_and_fingerprint_families_are_indicators(self):
        for rid, engine in (("ZAP-CONTENT-SECURITY-POLICY-ABCD1234", "zap"),
                            ("MITM-CLEARTEXT-TRAFFIC", "mitmproxy"),
                            ("APKID-OBFUSCATOR", "apkid"),
                            ("EXODUS-TRACKER", "exodus"),
                            ("CAPA-ANTI-DEBUG-CAPABILITY", "capa")):
            self.assertEqual(
                self._kind(_static_raw(rule_id=rid, title=rid), engine=engine),
                "indicator",
                rid,
            )

    def test_unknown_plugin_rule_defaults_to_weakness(self):
        self.assertEqual(
            self._kind(_static_raw(rule_id="PLUGIN-UNKNOWN-0001", title="Unknown"),
                       engine="someplugin"),
            "weakness",
        )

    def test_sdk_origin_findings_keep_their_kind(self):
        # Third-party origin qualifies score weight (attributes.origin) but
        # must not reclassify the finding: an SDK-side weakness stays a
        # weakness, distinguishable through origin and evidence quality.
        raw = _static_raw(origin="sdk", sdk_package="com.thirdparty.lib")
        f = SC.from_static(raw)
        self.assertEqual(f.finding_kind, "weakness")
        self.assertEqual(f.verification_state, "static_observed")
        self.assertEqual(f.exploitability, "")
        self.assertEqual(f.attributes["origin"], "sdk")

    def test_producer_supplied_kind_is_honored_and_invalid_falls_back(self):
        f = SC.from_static(_static_raw(finding_kind="indicator"))
        self.assertEqual(f.finding_kind, "indicator")
        fallback = SC.from_static(_static_raw(finding_kind="not-a-kind"))
        self.assertEqual(fallback.finding_kind, "weakness")


class TestVerificationStateMapping(unittest.TestCase):
    """Verification state follows evidence provenance, never confidence."""

    def test_static_engines_are_static_observed(self):
        f = SC.from_static(_static_raw())
        self.assertEqual(f.verification_state, "static_observed")
        mobsf = SC.from_mobsf(_static_raw(rule_id="MOBSF-android_aes_ecb",
                                          title="AES ECB", source="mobsf"))
        self.assertEqual(mobsf.verification_state, "static_observed")

    def test_runtime_engines_are_runtime_corroborated(self):
        dyn = SC.from_dynamic(_static_raw(rule_id="DYN-CRYPTO-ECB", title="Runtime ECB",
                                          location="runtime", source="dynamic"))
        self.assertEqual(dyn.verification_state, "runtime_corroborated")
        zap = SC.from_zap({
            "alert": "X-Content-Type-Options Header Missing", "risk": "low",
            "url": "https://api.example.test/v1/items", "evidence": "missing header",
        })
        self.assertEqual(zap.verification_state, "runtime_corroborated")
        # A runtime instrumentation plugin is a runtime source too.
        r2 = SC.from_plugin(
            _static_raw(rule_id="R2FRIDA-RWX-MEMORY", title="RWX region", source="r2frida"),
            engine="r2frida",
        )
        self.assertEqual(r2.verification_state, "runtime_corroborated")

    def test_advisories_and_coverage_gaps_stay_unverified(self):
        sca = SC.from_sca(_static_raw(
            rule_id="SCA-CVE", title="CVE-2023-1234 in okhttp", confidence="confirmed",
            dependency="okhttp-3.12.0.jar", cve="CVE-2023-1234", source="sca",
        ))
        self.assertEqual(sca.verification_state, "unverified")
        gap = SC.from_dynamic(_static_raw(rule_id="DYN-COVERAGE-GAP", title="Hook unavailable",
                                          severity="info", location="runtime",
                                          source="dynamic"))
        self.assertEqual(gap.verification_state, "unverified")

    def test_needs_review_beats_runtime_sources(self):
        f = SC.from_static(_static_raw(needs_review=True))
        self.assertEqual(f.verification_state, "needs_review")

    def test_producer_manual_validation_survives_without_runtime_evidence(self):
        f = SC.from_static(_static_raw(verification_state="manually_validated"))
        self.assertEqual(f.verification_state, "manually_validated")
        bad = SC.from_static(_static_raw(verification_state=" eyeballed "))
        self.assertEqual(bad.verification_state, "static_observed")

    def test_refresh_reflects_merged_runtime_sources(self):
        f = SC.from_static(_static_raw()).to_v1()
        self.assertEqual(f["verification_state"], "static_observed")
        f["sources"] = ["static", "dynamic"]
        FS.refresh_verification_state(f, ["dynamic", "static"])
        self.assertEqual(f["verification_state"], "runtime_corroborated")

    def test_refresh_applies_arbitration_outcomes(self):
        f = SC.from_static(_static_raw()).to_v1()
        f["arbitration"] = {"state": "refuted_by_observation", "match_tier": "exact_method"}
        FS.refresh_verification_state(f, ["static"])
        self.assertEqual(f["verification_state"], "runtime_refuted")
        f2 = SC.from_static(_static_raw()).to_v1()
        f2["arbitration"] = {"state": "corroborated", "match_tier": "exact_method"}
        FS.refresh_verification_state(f2, ["static"])
        self.assertEqual(f2["verification_state"], "runtime_corroborated")

    def test_refresh_keeps_stored_state_without_new_evidence(self):
        f = SC.from_static(_static_raw(verification_state="manually_validated")).to_v1()
        FS.refresh_verification_state(f, ["static"])
        self.assertEqual(f["verification_state"], "manually_validated")


class TestExploitabilityBoundary(unittest.TestCase):
    """Exploitability is never inferred; absence is the default for defects."""

    def test_api_presence_indicator_never_becomes_exploitable(self):
        # A runtime "sensitive API was called" observation carries no
        # exploitability field, whatever its confidence, occurrence count,
        # or cross-engine merge count.
        raw = _static_raw(rule_id="DYN-PRIV-DEVICE-ID", title="Device identifier read",
                          severity="medium", confidence="confirmed",
                          location="runtime", source="dynamic", occurrences=7)
        f = SC.from_dynamic(raw)
        f = SC.Finding.from_v1(f.to_v1())
        self.assertEqual(f.finding_kind, "weakness")
        self.assertEqual(f.exploitability, "")
        self.assertNotIn("exploitability", f.to_v1())
        self.assertNotIn("exploitability", f.to_dict())

    def test_not_applicable_only_for_kinds_where_the_question_cannot_apply(self):
        pos = SC.from_static(_static_raw(rule_id="NET-CERT-PINNING", title="Pinning",
                                         severity="info"))
        self.assertEqual(pos.exploitability, "not_applicable")
        gap = SC.from_dynamic(_static_raw(rule_id="DYN-COVERAGE-GAP", title="Gap",
                                          severity="info", location="runtime"))
        self.assertEqual(gap.exploitability, "not_applicable")
        obs = SC.from_static(_static_raw(rule_id="MANIFEST-FRAMEWORK", title="Flutter",
                                         severity="info", location="AndroidManifest.xml"))
        self.assertEqual(obs.exploitability, "not_applicable")
        defect = SC.from_static(_static_raw())
        self.assertEqual(defect.exploitability, "")
        advisory = SC.from_sca(_static_raw(rule_id="SCA-CVE", title="CVE-2023-1234",
                                           confidence="confirmed",
                                           dependency="okhttp-3.12.0.jar", source="sca"))
        self.assertEqual(advisory.exploitability, "")

    def test_producer_values_honored_and_invalid_dropped(self):
        f = SC.from_static(_static_raw(exploitability="likely"))
        self.assertEqual(f.exploitability, "likely")
        bad = SC.from_static(_static_raw(exploitability="trivial"))
        self.assertEqual(bad.exploitability, "")


class TestEvidenceQuality(unittest.TestCase):
    """The evidence-quality summary is derived from engine provenance."""

    def test_levels_follow_provenance(self):
        single = SC.from_static(_static_raw())
        self.assertEqual(single.evidence_quality["level"], "single_engine_static")
        self.assertEqual(single.evidence_quality["engines"], ["static"])
        dyn = SC.from_dynamic(_static_raw(rule_id="DYN-CRYPTO-ECB", title="Runtime ECB",
                                          location="runtime", source="dynamic"))
        self.assertEqual(dyn.evidence_quality["level"], "runtime_observed")
        sca = SC.from_sca(_static_raw(rule_id="SCA-CVE", title="CVE-2023-1234",
                                      confidence="confirmed",
                                      dependency="okhttp-3.12.0.jar", source="sca"))
        self.assertEqual(sca.evidence_quality["level"], "database_match")

    def test_refresh_recomputes_after_merge(self):
        f = SC.from_static(_static_raw()).to_v1()
        f["sources"] = ["static", "mobsf"]
        FS.refresh_evidence_quality(f, ["mobsf", "static"])
        self.assertEqual(f["evidence_quality"]["level"], "multi_engine_static")
        self.assertEqual(f["evidence_quality"]["engine_count"], 2)

    def test_summary_is_redacted_and_shape_validated(self):
        f = SC.from_static(_static_raw())
        eq = f.evidence_quality
        self.assertEqual(set(eq.keys()),
                         {"engines", "engine_count", "level", "summary"})
        self.assertEqual(SC.validate_finding(f), [])


class TestV1CompatAndRoundTrip(unittest.TestCase):
    """v1 findings load unchanged; v1.1 fields validate and round-trip."""

    def test_v1_finding_without_new_fields_loads(self):
        f = SC.from_static(_static_raw())
        self.assertEqual(f.finding_kind, "weakness")
        self.assertEqual(f.verification_state, "static_observed")
        v1 = f.to_v1()
        self.assertIn("finding_kind", v1)
        self.assertIn("verification_state", v1)

    def test_ios_runtime_observation_rules_classify_as_observation(self):
        for rid in ("DYN-IOS-NET-OBS", "DYN-IOS-SSL-OBS"):
            f = SC.from_dynamic(_static_raw(
                rule_id=rid, title="iOS runtime observation",
                severity="info", location="runtime", source="dynamic",
            ))
            self.assertEqual(f.finding_kind, "observation", rid)

    def test_v1_document_still_validates_against_v1_schema(self):
        # A canonical finding (which now carries the optional metadata) must
        # remain valid under the unchanged v1 schema document, so existing
        # strict v1 readers keep accepting SecAudit output.
        schema = json.loads(SC.LEGACY_SCHEMA_PATH.read_text(encoding="utf-8"))
        canonical = SC.from_static(_static_raw()).to_dict()
        SC.validate_finding(canonical)
        import jsonschema

        jsonschema.validate(instance=canonical, schema=schema)

    def test_v11_fields_validate_and_reject_bad_values(self):
        good = SC.from_static(_static_raw()).to_dict()
        self.assertEqual(SC.validate_finding(good), [])
        bad = dict(good, finding_kind="banana")
        self.assertTrue(SC.validate_finding(bad))
        bad = dict(good, verification_state="vibes")
        self.assertTrue(SC.validate_finding(bad))
        bad = dict(good, exploitability="trivial")
        self.assertTrue(SC.validate_finding(bad))
        bad = dict(good, evidence_quality={"engines": ["static"], "engine_count": 1,
                                           "level": "banana", "summary": "x"})
        self.assertTrue(SC.validate_finding(bad))

    def test_v2_and_v1_round_trips_preserve_semantics(self):
        canonical = SC.from_static(_static_raw(finding_kind="indicator",
                                               verification_state="manually_validated",
                                               exploitability="unknown"))
        v2_round = SC.Finding.from_v2(canonical.to_v2())
        self.assertEqual(v2_round, canonical)
        v1 = canonical.to_v1()
        v1_round = SC.Finding.from_v1(v1)
        self.assertEqual(v1_round.finding_kind, "indicator")
        self.assertEqual(v1_round.verification_state, "manually_validated")
        self.assertEqual(v1_round.exploitability, "unknown")
        self.assertEqual(v1_round.evidence_quality, canonical.evidence_quality)
        # Re-serialization is stable (idempotent adaptation).
        self.assertEqual(v1_round.to_v1(), v1)

    def test_finding_id_ignores_semantics_metadata(self):
        base = SC.from_static(_static_raw())
        annotated = SC.from_static(_static_raw(finding_kind="indicator",
                                               verification_state="manually_validated",
                                               exploitability="proven"))
        self.assertEqual(base.finding_id, annotated.finding_id)


class TestRendering(unittest.TestCase):
    """Markdown/HTML/JSON/SARIF render the metadata additively and safely."""

    def _loaded(self, raw_over=None):
        raw = _static_raw(**(raw_over or {}))
        return SC.adapt_finding(raw, engine="static").to_v1()

    def test_markdown_renders_kind_verification_and_quality(self):
        md = R.render([self._loaded()], fmt="markdown")
        self.assertIn("- **Kind:** `weakness`", md)
        self.assertIn("- **Verification:** `static_observed`", md)
        self.assertIn("- **Evidence Quality:** `single_engine_static`", md)
        self.assertNotIn("Exploitability:", md)

    def test_markdown_renders_exploitability_only_when_recorded(self):
        raw = SC.adapt_finding(
            _static_raw(rule_id="NET-CERT-PINNING", title="Pinning", severity="info"),
            engine="static",
        ).to_v1()
        self.assertIn("- **Exploitability:** `not_applicable`", R.render([raw], fmt="markdown"))

    def test_html_escapes_semantics_values(self):
        raw = self._loaded()
        raw["evidence_quality"] = {
            "engines": ["static"], "engine_count": 1, "level": "single_engine_static",
            "summary": "single engine\n- injected list item",
        }
        html = R.render([raw], fmt="html")
        self.assertIn("single engine\\n- injected list item", html)
        self.assertNotIn("<li>injected list item", html)

    def test_json_report_carries_semantics(self):
        doc = json.loads(R.render([self._loaded()], fmt="json"))
        item = doc["findings"][0]
        self.assertEqual(item["finding_kind"], "weakness")
        self.assertEqual(item["verification_state"], "static_observed")
        self.assertEqual(item["evidence_quality"]["level"], "single_engine_static")
        self.assertNotIn("exploitability", item)

    def test_sarif_carries_semantics_properties(self):
        doc = json.loads(R.render([self._loaded()], fmt="sarif"))
        props = doc["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["findingKind"], "weakness")
        self.assertEqual(props["verificationState"], "static_observed")
        self.assertEqual(props["evidenceQuality"]["level"], "single_engine_static")
        self.assertNotIn("exploitability", props)


class TestScoreGateAndBaselineStability(unittest.TestCase):
    """Metadata never moves the score, the gates, the partition, or baselines."""

    def test_score_and_partition_unchanged_by_metadata(self):
        findings = [
            SC.from_static(_static_raw()).to_v1(),
            SC.from_sca(_static_raw(
                rule_id="SCA-CVE", title="CVE-2023-1234", confidence="confirmed",
                severity="high", dependency="okhttp-3.12.0.jar", cve="CVE-2023-1234",
                source="sca",
            )).to_v1(),
        ]
        before_score = RS._score(findings)
        before_buckets = [
            [f["finding_id"] for f in bucket]
            for bucket in RS.partition_app_findings(findings)
        ]
        annotated = [dict(f, finding_kind="indicator", verification_state="runtime_refuted",
                          exploitability="proven")
                     for f in copy.deepcopy(findings)]
        self.assertEqual(RS._score(annotated), before_score)
        after_buckets = [
            [f["finding_id"] for f in bucket]
            for bucket in RS.partition_app_findings(annotated)
        ]
        self.assertEqual(after_buckets, before_buckets)

    def test_baseline_matching_stable_with_metadata(self):
        findings = [SC.from_static(_static_raw(
            rule_id="CRYPTO-ECB",
            finding_kind="indicator",
            verification_state="manually_validated",
        )).to_v1()]
        entries = [{"rule_id": "CRYPTO-ECB", "reason": "accepted", "by": "tester",
                    "date": "2026-01-01"}]
        with mock.patch.object(RB, "load_baseline", return_value=entries):
            RB.apply_baseline(findings)
        self.assertTrue(findings[0].get("suppressed"))
        fid_scoped = [{"rule_id": "CRYPTO-ECB", "finding_id": findings[0]["finding_id"],
                       "reason": "accepted", "by": "tester", "date": "2026-01-01"}]
        findings2 = [SC.from_static(_static_raw(
            rule_id="CRYPTO-ECB", verification_state="manually_validated")).to_v1()]
        with mock.patch.object(RB, "load_baseline", return_value=fid_scoped):
            RB.apply_baseline(findings2)
        self.assertTrue(findings2[0].get("suppressed"))


class TestManualVerificationVocabulary(unittest.TestCase):
    """Tests for manual verification states and producer-only exploitability."""

    def test_manual_states_in_schema_and_semantics_vocabularies(self):
        import json
        for st in ("manually_validated", "manually_refuted", "needs_review", "unverified"):
            self.assertIn(st, SC.VALID_VERIFICATION_STATES)
            self.assertIn(st, FS.VERIFICATION_STATES)
        schema_doc = json.loads(
            (Path(__file__).resolve().parent.parent / "audit" / "schemas" / "finding-v1.1.schema.json").read_text()
        )
        enum_vals = set(schema_doc["properties"]["verification_state"]["enum"])
        self.assertIn("manually_validated", enum_vals)
        self.assertIn("manually_refuted", enum_vals)

    def test_cli_state_mapping_never_uses_runtime_observation_states(self):
        self.assertEqual(FS.resolve_cli_verification_state("verified"), "manually_validated")
        self.assertEqual(FS.resolve_cli_verification_state("refuted"), "manually_refuted")
        self.assertEqual(FS.resolve_cli_verification_state("needs-review"), "needs_review")
        for bad in ("", "   ", "corroborated_by_magic", "runtime_corroborated", "runtime_refuted", "static_observed", "unverified", "unknown"):
            with self.assertRaises(ValueError):
                FS.resolve_cli_verification_state(bad)

    def test_cli_exploitability_validation(self):
        self.assertEqual(FS.resolve_cli_exploitability("proven"), "proven")
        self.assertEqual(FS.resolve_cli_exploitability("likely"), "likely")
        self.assertEqual(FS.resolve_cli_exploitability("unknown"), "unknown")
        self.assertEqual(FS.resolve_cli_exploitability("not-applicable"), "not_applicable")
        self.assertEqual(FS.resolve_cli_exploitability("not_applicable"), "not_applicable")
        for bad in ("", "   ", "high", "confirmed", "trivial"):
            with self.assertRaises(ValueError):
                FS.resolve_cli_exploitability(bad)

    def test_set_verification_state_never_infers_exploitability(self):
        f = {"rule_id": "CRYPTO-ECB", "severity": "critical", "confidence": "confirmed", "occurrences": 99}
        FS.set_verification_state(f, "verified")
        self.assertEqual(f["verification_state"], "manually_validated")
        self.assertNotIn("exploitability", f)
        FS.set_verification_state(f, "refuted", "not-applicable")
        self.assertEqual(f["verification_state"], "manually_refuted")
        self.assertEqual(f["exploitability"], "not_applicable")

    def test_set_verification_state_rejects_invalid_without_mutation(self):
        f = {"rule_id": "CRYPTO-ECB", "verification_state": "unverified"}
        with self.assertRaises(ValueError):
            FS.set_verification_state(f, "bogus")
        self.assertEqual(f["verification_state"], "unverified")
        with self.assertRaises(ValueError):
            FS.set_verification_state(f, "verified", "invalid-exploitability")
        self.assertEqual(f["verification_state"], "unverified")
        self.assertNotIn("exploitability", f)


if __name__ == "__main__":
    unittest.main()
