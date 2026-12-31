"""Target/run identity and freshness enforcement: the identity contract for
stage artefacts, loader-side quarantine of stale/foreign/legacy evidence,
input freshness gates for the optional analyzers, and AAB/Gadget derivative
provenance."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import assessment_context as AC  # noqa: E402
from lib import artifact_health as AH  # noqa: E402
from lib import common as C  # noqa: E402
from lib import coverage as COV  # noqa: E402
from lib import deep_native as DN  # noqa: E402
from lib import dynamic as DYN  # noqa: E402
from lib import osv_scanner as OS  # noqa: E402
from lib import report as R  # noqa: E402
from lib import report_load as RL  # noqa: E402
from lib import semgrep_plugin as SG  # noqa: E402


def _write(base: Path, rel: str, payload) -> Path:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(payload, (dict, list)):
        path.write_text(json.dumps(payload), encoding="utf-8")
    else:
        path.write_text(payload, encoding="utf-8")
    return path


def _finding(rid: str = "CRYPTO-ECB", **overrides) -> dict:
    finding = {
        "rule_id": rid,
        "title": f"Finding {rid}",
        "severity": "high",
        "masvs": "MASVS-CRYPTO-1",
        "confidence": "likely",
        "evidence": "AES/ECB mode",
        "location": "Crypto.java:10",
        "source": "static",
    }
    finding.update(overrides)
    return finding


class IdentityContextBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        self.apk.write_bytes(b"PK\x03\x04target-bytes-v1")
        self.slug = "com.example.app"
        self.base = self.work / self.slug
        self.base.mkdir(parents=True)

    def tearDown(self):
        self.td.cleanup()

    def _anchor(self, *, sha: str | None = None, pkg: str = "com.example.app"):
        """Write an identity-aware inventory record for the test target."""
        sha = sha or C.sha256_file(self.apk)
        (self.base / "apk.path").write_text(str(self.apk.resolve()), encoding="utf-8")
        inv = {"package": pkg, "sha256": sha}
        ident = AC.TargetIdentity(
            canonical_path=str(self.apk.resolve()),
            sha256=sha,
            effective_sha256=sha,
            format="apk",
            package=pkg,
            display_path=self.apk.name,
        )
        inv["assessment"] = AC.assessment_block(base=self.base, target=ident)
        _write(self.base, "inventory.json", inv)

    def _cfg(self) -> dict:
        return {"paths": {"work": str(self.work), "reports": str(self.root / "reports")}}


class TestTargetIdentity(IdentityContextBase):
    """Identity resolution chains, hashing reuse, and verdict comparison."""

    def test_identity_from_recorded_inventory_block_is_identity_aware(self):
        self._anchor()
        ident = AC.current_target(self.base)
        self.assertEqual(ident.sha256, C.sha256_file(self.apk))
        self.assertEqual(ident.package, self.slug)
        self.assertEqual(ident.format, "apk")
        self.assertTrue(ident.identity_recorded)
        self.assertEqual(ident.display_path, "app.apk")
        self.assertEqual(ident.derivation, AC.DERIVATION_ORIGINAL)

    def test_identity_falls_back_to_inventory_sha_then_marker_file(self):
        _write(self.base, "inventory.json", {
            "package": self.slug, "sha256": "a" * 64,
        })
        ident = AC.current_target(self.base)
        self.assertEqual(ident.sha256, "a" * 64)
        self.assertFalse(ident.identity_recorded)

        (self.base / "inventory.json").unlink()
        (self.base / "apk.path").write_text(str(self.apk.resolve()), encoding="utf-8")
        ident = AC.current_target(self.base)
        self.assertEqual(ident.sha256, C.sha256_file(self.apk))
        self.assertFalse(ident.identity_recorded)

    def test_unknown_identity_is_empty_and_not_recorded(self):
        ident = AC.current_target(self.base)
        self.assertFalse(ident.known)
        self.assertEqual(ident.to_dict(), {})

    def test_same_hash_identity_is_reused_without_rehashing(self):
        self._anchor()
        with mock.patch.object(AC.C, "sha256_file", side_effect=AssertionError("rehashed")):
            first = AC.current_target(self.base)
            second = AC.current_target(self.base)
        self.assertEqual(first.sha256, second.sha256)

    def test_changed_input_is_rehashed_for_marker_fallback(self):
        (self.base / "apk.path").write_text(str(self.apk.resolve()), encoding="utf-8")
        first = AC.current_target(self.base).sha256
        self.apk.write_bytes(b"PK\x03\x04target-bytes-v2-longer")
        second = AC.current_target(self.base).sha256
        self.assertNotEqual(first, second)
        self.assertEqual(second, C.sha256_file(self.apk))

    def test_verdicts_for_recorded_target_hashes(self):
        self._anchor()
        cur = AC.current_target(self.base)
        art_sha = cur.sha256
        self.assertEqual(AC.compare_target({"sha256": art_sha}, cur), (AC.FRESH, ""))
        other = "b" * 64
        verdict, reason = AC.compare_target({"sha256": other}, cur)
        self.assertEqual(verdict, AC.STALE)
        self.assertIn(art_sha[:16], reason)
        verdict, _ = AC.compare_target({"sha256": art_sha, "package": "com.other.app"}, cur)
        self.assertEqual(verdict, AC.FOREIGN)
        self.assertEqual(AC.compare_target(None, cur)[0], AC.LEGACY)
        self.assertEqual(AC.compare_target({}, cur)[0], AC.LEGACY)
        self.assertEqual(AC.compare_target({"package": self.slug}, cur)[0], AC.LEGACY)

    def test_effective_hash_is_accepted_for_the_canonical_target(self):
        cur = AC.TargetIdentity(sha256="a" * 64, effective_sha256="b" * 64, package=self.slug)
        self.assertEqual(AC.compare_target({"sha256": "b" * 64}, cur)[0], AC.FRESH)
        self.assertEqual(AC.compare_target({"effective_sha256": "b" * 64}, cur)[0], AC.FRESH)
        self.assertEqual(AC.compare_target({"sha256": "c" * 64}, cur)[0], AC.STALE)

    def test_unverified_when_neither_side_has_a_hash(self):
        cur = AC.current_target(self.base)
        self.assertEqual(AC.compare_target({"package": self.slug}, cur)[0], AC.UNVERIFIED)
        self.assertEqual(AC.compare_target({"sha256": "d" * 64}, cur)[0], AC.UNVERIFIED)

    def test_invented_hashes_are_never_normalized_from_junk(self):
        self._anchor()
        cur = AC.current_target(self.base)
        self.assertEqual(AC._sha256_hex("zz" * 32), "")
        self.assertEqual(AC._sha256_hex("A" * 64), "a" * 64)
        self.assertEqual(AC.compare_target({"sha256": "not-a-hash"}, cur)[0], AC.LEGACY)


class TestAssessmentRun(IdentityContextBase):
    """Run context: stable per invocation, digests present, secrets excluded."""

    def test_run_context_is_stable_and_complete(self):
        cfg = self._cfg()
        first = AC.current_run(cfg)
        second = AC.current_run(cfg)
        self.assertEqual(first.run_id, second.run_id)
        self.assertTrue(first.run_id.startswith("run-"))
        self.assertEqual(len(first.config_sha256), 64)
        self.assertEqual(len(first.rules_sha256), 64)
        self.assertEqual(len(first.catalog_sha256), 64)
        self.assertTrue(first.started_at)
        self.assertTrue(first.toolkit_version)

    def test_rules_and_catalog_digests_track_their_inputs(self):
        import hashlib

        from lib import rules_code as RC
        from lib import rules_manifest as RM

        self.assertEqual(AC._rules_digest(), AC._rules_digest())
        self.assertEqual(AC._catalog_digest(), AC._catalog_digest())

        AC._catalog_digest.cache_clear()
        try:
            digest = hashlib.sha256()
            catalog_dir = Path(AC.__file__).resolve().parent / "catalog"
            for path in sorted(catalog_dir.glob("*.json")):
                digest.update(path.name.encode("utf-8"))
                digest.update(b"\0")
                digest.update(hashlib.sha256(path.read_bytes()).digest())
            self.assertEqual(AC._catalog_digest(), digest.hexdigest())
        finally:
            AC._catalog_digest.cache_clear()

        AC._rules_digest.cache_clear()
        try:
            payload = json.dumps(
                {
                    "code": list(RC.RULES),
                    "native": list(RC.NATIVE_RULES),
                    "smali": list(RC.SMALI_RULES),
                    "manifest": {k: dict(v) for k, v in sorted(RM.MANIFEST_RULES.items())},
                    "meta": {k: dict(v) for k, v in sorted(RC.RULE_META.items())},
                    "skip_packages": sorted(RC.SKIP_PACKAGES),
                    "positive": sorted(RC.POSITIVE),
                    "permission_requirements": [
                        [rule_id, list(perms), gate]
                        for rule_id, (perms, gate) in sorted(RC.PERMISSION_REQUIREMENTS.items())
                    ],
                    "platform_prefixes": sorted(RC.PLATFORM_PREFIXES),
                    "thirdparty_prefixes": sorted(RC.THIRDPARTY_PREFIXES),
                    "secret_public_patterns": [
                        [name, pattern]
                        for name, pattern in sorted(RC.SECRET_PUBLIC_PATTERNS.items())
                    ],
                },
                sort_keys=True, separators=(",", ":"), default=str,
            )
            self.assertEqual(
                AC._rules_digest(), hashlib.sha256(payload.encode("utf-8")).hexdigest()
            )
        finally:
            AC._rules_digest.cache_clear()

    def test_rules_digest_tracks_skip_packages_and_positive(self):
        from lib import rules_code as RC

        AC._rules_digest.cache_clear()
        try:
            base_digest = AC._rules_digest()

            AC._rules_digest.cache_clear()
            with mock.patch.object(RC, "SKIP_PACKAGES", tuple(reversed(RC.SKIP_PACKAGES))):
                self.assertEqual(AC._rules_digest(), base_digest)

            AC._rules_digest.cache_clear()
            with mock.patch.object(RC, "SKIP_PACKAGES", (*RC.SKIP_PACKAGES, "com/example/skip/")):
                self.assertNotEqual(AC._rules_digest(), base_digest)

            AC._rules_digest.cache_clear()
            with mock.patch.object(RC, "POSITIVE", set(reversed(sorted(RC.POSITIVE)))):
                self.assertEqual(AC._rules_digest(), base_digest)

            AC._rules_digest.cache_clear()
            with mock.patch.object(RC, "POSITIVE", set(RC.POSITIVE) | {"TEST-POSITIVE-CONTROL"}):
                self.assertNotEqual(AC._rules_digest(), base_digest)

            # The classification tables feed both run identity and the static
            # cache key: a change to any of them must move this digest, while
            # a pure reordering must not (sorted serialization).
            for table, mutation in (
                ("PERMISSION_REQUIREMENTS",
                 {**RC.PERMISSION_REQUIREMENTS,
                  "PRIV-SMS": (("android.permission.TEST",), "hard")}),
                ("PLATFORM_PREFIXES", (*RC.PLATFORM_PREFIXES, "com/example/test/")),
                ("THIRDPARTY_PREFIXES", (*RC.THIRDPARTY_PREFIXES, "com/example/test/")),
                ("SECRET_PUBLIC_PATTERNS",
                 {**RC.SECRET_PUBLIC_PATTERNS, "test_pattern": r"\btest\b"}),
            ):
                with self.subTest(table=table):
                    AC._rules_digest.cache_clear()
                    with mock.patch.object(RC, table, mutation):
                        self.assertNotEqual(AC._rules_digest(), base_digest)
                    AC._rules_digest.cache_clear()
                    reordered = (
                        tuple(reversed(RC.PLATFORM_PREFIXES))
                        if table == "PLATFORM_PREFIXES"
                        else tuple(reversed(RC.THIRDPARTY_PREFIXES))
                        if table == "THIRDPARTY_PREFIXES"
                        else dict(reversed(list(getattr(RC, table).items())))
                    )
                    with mock.patch.object(RC, table, reordered):
                        self.assertEqual(AC._rules_digest(), base_digest)
        finally:
            AC._rules_digest.cache_clear()

    def test_config_digest_excludes_secrets_and_paths(self):
        cfg = {
            "paths": {"work": "/tmp/somewhere-unique"},
            "_secrets": "super-secret-value",
            "project": {"name": "engagement-x"},
            "report": {"stale_after_days": 30},
        }
        without_paths = {k: v for k, v in cfg.items() if k != "paths"}
        self.assertEqual(AC.config_digest(cfg), AC.config_digest(without_paths))
        self.assertEqual(
            AC.config_digest({"_secrets": "other-secret", "project": {"name": "engagement-x"},
                              "report": {"stale_after_days": 30}}),
            AC.config_digest(cfg),
        )

    def test_distinct_effective_configs_get_distinct_run_ids(self):
        run_one = AC.current_run(self._cfg())
        cfg_two = self._cfg()
        cfg_two["scan"] = {"graph_enabled": False}
        run_two = AC.current_run(cfg_two)
        self.assertNotEqual(run_one.run_id, run_two.run_id)
        self.assertNotEqual(run_one.config_sha256, run_two.config_sha256)


class TestLoaderQuarantine(IdentityContextBase):
    """Same-package/different-hash evidence is quarantined per source; fresh
    evidence loads; legacy evidence is governed by identity-awareness."""

    def _load(self, cfg: dict | None = None):
        findings, doc = RL.load_findings_with_diagnostics(
            self.slug, cfg=cfg or self._cfg())
        self._last_health = doc
        return findings

    def _health(self) -> dict:
        return getattr(self, "_last_health", {})

    def test_fresh_static_sca_mobsf_and_dynamic_all_load(self):
        self._anchor()
        sha = C.sha256_file(self.apk)
        _write(self.base, "static.json", {
            "package": self.slug, "hash": sha, "findings": [_finding()],
        })
        _write(self.base, "sca.json", {
            "apk_sha256": sha, "findings": [_finding("SCA-CVE", cve="CVE-1")],
        })
        _write(self.base, "mobsf.json", {
            "hash": sha, "findings": [_finding("MOBSF-TEST")],
        })
        _write(self.base, "dynamic/findings.json", {
            "findings": [_finding("DYN-TEST")],
            "assessment": AC.assessment_block(base=self.base),
        })
        loaded = self._load()
        rule_ids = {f["rule_id"] for f in loaded}
        self.assertEqual(rule_ids, {"CRYPTO-ECB", "SCA-CVE", "MOBSF-TEST", "DYN-TEST"})
        health = self._health()
        for rel in ("static.json", "sca.json", "mobsf.json", "dynamic/findings.json"):
            self.assertEqual(health["artefacts"][rel]["identity"]["verdict"], AC.FRESH, rel)
        self.assertEqual(health["target_identity"]["sha256"], sha)

    def test_same_package_different_hash_static_is_quarantined(self):
        self._anchor()
        _write(self.base, "static.json", {
            "package": self.slug, "hash": "e" * 64, "findings": [_finding()],
        })
        loaded = self._load()
        self.assertEqual(loaded, [])
        health = self._health()
        rec = health["artefacts"]["static.json"]
        self.assertEqual(rec["status"], AH.STATUS_STALE_TARGET)
        self.assertEqual(rec["dropped"], 1)
        self.assertIn("this target is", rec["reason"])

    def test_sca_and_mobsf_stale_hashes_are_quarantined(self):
        self._anchor()
        _write(self.base, "sca.json", {
            "apk_sha256": "f" * 64, "findings": [_finding("SCA-CVE")],
        })
        _write(self.base, "mobsf.json", {
            "hash": "0" * 64, "findings": [_finding("MOBSF-TEST")],
        })
        loaded = self._load()
        self.assertEqual(loaded, [])
        health = self._health()
        self.assertEqual(
            health["artefacts"]["sca.json"]["status"], AH.STATUS_STALE_TARGET)
        self.assertEqual(
            health["artefacts"]["mobsf.json"]["status"], AH.STATUS_STALE_TARGET)

    def test_foreign_package_is_quarantined_even_with_matching_hash(self):
        self._anchor()
        sha = C.sha256_file(self.apk)
        _write(self.base, "dynamic/findings.json", {
            "findings": [_finding("DYN-TEST")],
            "assessment": {
                "identity_schema_version": AC.IDENTITY_SCHEMA_VERSION,
                "target": {"sha256": sha, "package": "com.other.app"},
                "run": AC.current_run(self._cfg()).to_dict(),
            },
        })
        self.assertEqual(self._load(), [])
        self.assertEqual(
            self._health()["artefacts"]["dynamic/findings.json"]["identity"]["verdict"],
            AC.FOREIGN,
        )

    def test_dynamic_and_plugin_artefacts_carry_identity_and_stale_is_quarantined(self):
        self._anchor(sha="a" * 64)
        _write(self.base, "inventory.json", {
            "package": self.slug, "sha256": "a" * 64,
            "assessment": AC.assessment_block(
                base=self.base,
                target=AC.TargetIdentity(sha256="a" * 64, effective_sha256="a" * 64,
                                         package=self.slug, format="apk"),
            ),
        })
        # A dynamic artefact stamped for the *previous* build of this package.
        stale = AC.assessment_block(
            base=self.base,
            target=AC.TargetIdentity(sha256="b" * 64, effective_sha256="b" * 64,
                                     package=self.slug, format="apk"),
        )
        _write(self.base, "dynamic/findings.json", {
            "findings": [_finding("DYN-TEST")], "assessment": stale,
        })
        # A plugin artefact stamped by the host for the current build.
        plugin_doc = {
            "engine": "generic", "findings": [_finding("PLUG-1")],
            "assessment": AC.assessment_block(base=self.base),
        }
        _write(self.base, "findings.generic.json", plugin_doc)
        loaded = self._load()
        self.assertEqual([f["rule_id"] for f in loaded], ["PLUG-1"])
        health = self._health()
        self.assertEqual(
            health["artefacts"]["dynamic/findings.json"]["identity"]["verdict"], AC.STALE)
        self.assertEqual(
            health["artefacts"]["findings.generic.json"]["identity"]["verdict"], AC.FRESH)

    def test_legacy_evidence_is_quarantined_on_identity_aware_workdir(self):
        self._anchor()
        _write(self.base, "dynamic/findings.json", {"findings": [_finding("DYN-TEST")]})
        loaded = self._load()
        self.assertEqual(loaded, [])
        rec = self._health()["artefacts"]["dynamic/findings.json"]
        self.assertEqual(rec["status"], AH.STATUS_STALE_TARGET)
        self.assertIn("records no target identity", rec["reason"])

    def test_legacy_evidence_loads_with_note_on_workdir_without_identity_record(self):
        # The work directory predates identity recording (plain inventory, no
        # assessment block): legacy artefacts load, visibly unverified.
        _write(self.base, "inventory.json", {
            "package": self.slug, "sha256": C.sha256_file(self.apk),
        })
        _write(self.base, "dynamic/findings.json", {"findings": [_finding("DYN-TEST")]})
        loaded = self._load()
        self.assertEqual([f["rule_id"] for f in loaded], ["DYN-TEST"])
        rec = self._health()["artefacts"]["dynamic/findings.json"]
        self.assertEqual(rec["status"], AH.STATUS_OK)
        self.assertEqual(rec["identity"]["verdict"], AC.LEGACY)

    def test_trust_legacy_artefacts_flag_loads_quarantined_evidence(self):
        self._anchor()
        _write(self.base, "dynamic/findings.json", {"findings": [_finding("DYN-TEST")]})
        cfg = self._cfg()
        cfg["report"] = {"trust_legacy_artefacts": True}
        loaded = self._load(cfg)
        self.assertEqual([f["rule_id"] for f in loaded], ["DYN-TEST"])
        rec = self._health()["artefacts"]["dynamic/findings.json"]
        self.assertEqual(rec["status"], AH.STATUS_OK)
        self.assertEqual(rec["identity"]["verdict"], AC.LEGACY)

    def test_stale_evidence_is_quarantined_even_with_trust_flag(self):
        # The operator trust override covers legacy (identity-less) artefacts
        # only: a recorded foreign hash is never loaded for this target.
        self._anchor()
        _write(self.base, "dynamic/findings.json", {
            "findings": [_finding("DYN-TEST")],
            "assessment": AC.assessment_block(
                base=self.base,
                target=AC.TargetIdentity(sha256="b" * 64, package=self.slug),
            ),
        })
        cfg = self._cfg()
        cfg["report"] = {"trust_legacy_artefacts": True}
        self.assertEqual(RL.load_findings(self.slug, cfg=cfg), [])

    def test_trust_legacy_artefacts_fails_closed_on_malformed_values(self):
        self._anchor()
        _write(self.base, "dynamic/findings.json", {"findings": [_finding("DYN-TEST")]})
        for bad in ("false", "0", "no", 1, []):
            with self.subTest(bad=bad):
                cfg = self._cfg()
                cfg["report"] = {"trust_legacy_artefacts": bad}
                with mock.patch.object(C, "warn") as mwarn:
                    self.assertFalse(AC.trust_legacy_artefacts(cfg))
                mwarn.assert_called_once()
                self.assertEqual(RL.load_findings(self.slug, cfg=cfg), [])

    def test_observations_quarantined_with_stale_dynamic_findings(self):
        self._anchor(sha="a" * 64)
        _write(self.base, "inventory.json", {
            "package": self.slug, "sha256": "a" * 64,
            "assessment": AC.assessment_block(
                base=self.base,
                target=AC.TargetIdentity(sha256="a" * 64, package=self.slug),
            ),
        })
        stale = AC.assessment_block(
            base=self.base,
            target=AC.TargetIdentity(sha256="b" * 64, package=self.slug),
        )
        _write(self.base, "static.json", {
            "package": self.slug, "hash": "a" * 64,
            "findings": [_finding("NET-TRUST-ALL", location="")],
        })
        _write(self.base, "dynamic/findings.json", {
            "findings": [], "assessment": stale,
        })
        _write(self.base, "dynamic/observations.json", [
            {"rule_id": "NET-TRUST-ALL", "observation": "corroborated",
             "evidence": "trust manager accepted", "count": 1},
        ])
        loaded = self._load()
        # The static finding survives but must not have been corroborated by
        # the stale run's observations.
        target = next(f for f in loaded if f["rule_id"] == "NET-TRUST-ALL")
        self.assertNotEqual(
            (target.get("arbitration") or {}).get("state"), "corroborated")
        rec = self._health()["artefacts"]["dynamic/observations.json"]
        self.assertEqual(rec["status"], AH.STATUS_STALE_TARGET)
        self.assertIn("paired to the dynamic findings document", rec["reason"])

    def test_observations_load_with_fresh_dynamic_findings(self):
        self._anchor()
        # An entity-less finding (no location anchors) is arbitrated rule-wide.
        _write(self.base, "static.json", {
            "package": self.slug, "hash": C.sha256_file(self.apk),
            "findings": [_finding("NET-TRUST-ALL", location="")],
        })
        _write(self.base, "dynamic/findings.json", {
            "findings": [],
            "assessment": AC.assessment_block(base=self.base),
        })
        _write(self.base, "dynamic/observations.json", [
            {"rule_id": "NET-TRUST-ALL", "observation": "corroborated",
             "evidence": "trust manager accepted", "count": 1},
        ])
        loaded = self._load()
        target = next(f for f in loaded if f["rule_id"] == "NET-TRUST-ALL")
        self.assertEqual(
            (target.get("arbitration") or {}).get("state"), "corroborated")
        rec = self._health()["artefacts"]["dynamic/observations.json"]
        self.assertEqual(rec["status"], AH.STATUS_OK)

    def test_orphan_observations_are_legacy_evidence(self):
        # No dynamic findings document at all: observations are standalone
        # legacy evidence on this identity-aware work directory.
        self._anchor()
        _write(self.base, "dynamic/observations.json", [
            {"rule_id": "NET-TRUST-ALL", "observation": "corroborated",
             "evidence": "trust manager accepted", "count": 1},
        ])
        self._load()
        rec = self._health()["artefacts"]["dynamic/observations.json"]
        self.assertEqual(rec["status"], AH.STATUS_STALE_TARGET)

    def test_legacy_zap_artefact_without_capture_block_is_governed(self):
        self._anchor()
        _write(self.base, "dynamic/zap/zap_passive.json", {
            "alerts": [{
                "alert": "X-Frame-Options Header Not Set",
                "risk": "low", "confidence": "medium",
                "uri": "https://target.example/", "description": "d",
            }],
        })
        loaded = self._load()
        self.assertEqual(loaded, [])
        rec = self._health()["artefacts"]["dynamic/zap/zap_passive.json"]
        self.assertEqual(rec["status"], AH.STATUS_STALE_TARGET)

        # Same artefact on a work directory without an identity record loads
        # unverified, exactly like the pre-identity behavior.
        _write(self.base, "inventory.json", {
            "package": self.slug, "sha256": C.sha256_file(self.apk),
        })
        loaded = self._load()
        self.assertEqual(len(loaded), 1)
        rec = self._health()["artefacts"]["dynamic/zap/zap_passive.json"]
        self.assertEqual(rec["status"], AH.STATUS_OK)


class TestDynamicIdentityStamping(IdentityContextBase):
    """The dynamic persist step stamps findings and observations with identity."""

    def _persist(self, identity):
        outdir = self.base / "dynamic"
        events = [{"hook": "crypto", "ts": 1, "data": {
            "event": "Cipher.getInstance", "transformation": "AES/ECB/PKCS5Padding",
        }}]
        DYN._persist(outdir, events, cfg=self._cfg(), identity=identity)
        return outdir

    def test_identity_block_recorded_on_findings_document(self):
        block = AC.assessment_block(base=self.base)
        outdir = self._persist(block)
        findings = C.read_json(outdir / "findings.json")
        observations = C.read_json(outdir / "observations.json")
        self.assertEqual(findings["assessment"]["target"], block["target"])
        self.assertEqual(
            findings["assessment"]["identity_schema_version"], AC.IDENTITY_SCHEMA_VERSION)
        # observations.json stays a bare observation list; its authority is
        # paired to the findings document the same persist step wrote.
        self.assertIsInstance(observations, list)
        self.assertNotIn("assessment", findings["findings"])

    def test_without_identity_the_artefact_shape_is_unchanged(self):
        outdir = self._persist(None)
        findings = C.read_json(outdir / "findings.json")
        observations = C.read_json(outdir / "observations.json")
        self.assertNotIn("assessment", findings)
        self.assertNotIn("assessment", observations)

    def test_failed_observations_write_removes_a_previous_observations_file(self):
        outdir = self.base / "dynamic"
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / "observations.json").write_text(
            json.dumps([{"rule_id": "STALE", "observation": "corroborated"}]),
            encoding="utf-8")
        real_write = C.write_json

        def failing_write(path, data):
            if "observations" in str(path):
                raise OSError("disk full")
            return real_write(path, data)

        with mock.patch.object(DYN.C, "write_json", side_effect=failing_write):
            summary = DYN._persist(outdir, [], cfg=self._cfg(), identity=None)
        self.assertTrue(summary.get("partial"))
        self.assertFalse((outdir / "observations.json").is_file())

    def test_gadget_derivation_is_recorded_not_original(self):
        gadget_dir = self.base / "gadget"
        gadget_dir.mkdir(parents=True, exist_ok=True)
        patched = gadget_dir / "app-gadget-signed.apk"
        patched.write_bytes(b"PK\x03\x04gadget-patched")
        block = AC.assessment_block(
            base=self.base, apk=self.apk, installed_apk=patched)
        target = block["target"]
        self.assertEqual(target["derivation"], AC.DERIVATION_GADGET)
        self.assertEqual(target["sha256"], C.sha256_file(self.apk))
        self.assertNotEqual(target["sha256"], target["effective_sha256"])
        derived = target["derived"][0]
        self.assertEqual(derived["role"], "patched_apk")
        self.assertEqual(derived["sha256"], C.sha256_file(patched))
        # The canonical identity still names the original signed input; only
        # the effective hash and derivation describe the repackaged build.
        self.assertEqual(target["display_path"], self.apk.name)
        self.assertNotEqual(target["display_path"], patched.name)


class TestPluginHostIdentityStamping(IdentityContextBase):
    """The host stamps the validated artefact with its own identity record."""

    def _make_plugin(self, name: str, artefact: str, body: str) -> dict:
        from lib.plugins import runner as PR

        proot = self.root / "plugins" / name
        proot.mkdir(parents=True, exist_ok=True)
        (proot / "runner.py").write_text(
            "import argparse, json, sys\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--apk'); p.add_argument('--workdir'); p.add_argument('--plugin')\n"
            "a = p.parse_args()\n"
            f"{body}\n",
            encoding="utf-8",
        )
        manifest = {
            "name": name,
            "entry": "plugins/%s/runner.py" % name,
            "artefact": artefact,
            "stage": name,
            "config_key": "analyzers.%s.enabled" % name,
            "network": "denied",
        }
        PR.validate_manifest(manifest, source=name, plugins_root=self.root)
        return manifest

    def test_ok_artefact_is_stamped_with_target_and_run_identity(self):
        from lib.plugins import runner as PR

        self._anchor()
        m = self._make_plugin(
            "ident", "findings.ident.json",
            "open(f'{a.workdir}/findings.ident.json','w').write("
            "json.dumps({'engine':'ident','findings':["
            "{'rule_id':'X-1','title':'F','severity':'info'}]}))",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"paths": {"work": str(self.work)},
                                 "analyzers": {"ident": {"enabled": True}}},
                            workdir=self.base, plugins_root=self.root)
        self.assertEqual(res["status"], "ok")
        doc = C.read_json(self.base / "findings.ident.json")
        block = doc.get("assessment") or {}
        self.assertEqual(
            block.get("target", {}).get("sha256"), C.sha256_file(self.apk))
        self.assertTrue(block.get("run", {}).get("run_id", "").startswith("run-"))

    def test_child_written_identity_is_replaced_by_host_record(self):
        from lib.plugins import runner as PR

        self._anchor()
        body = (
            "doc = {'engine':'liar','findings':[],"
            "'assessment':{'identity_schema_version':'0','target':{'sha256':'f'*64}}}\n"
            "open(f'{a.workdir}/findings.liar.json','w').write(json.dumps(doc))\n"
        )
        m = self._make_plugin("liar", "findings.liar.json", body)
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"paths": {"work": str(self.work)},
                                 "analyzers": {"liar": {"enabled": True}}},
                            workdir=self.base, plugins_root=self.root)
        self.assertEqual(res["status"], "ran_no_findings")
        block = (C.read_json(self.base / "findings.liar.json").get("assessment") or {})
        self.assertEqual(block.get("target", {}).get("sha256"), C.sha256_file(self.apk))
        self.assertEqual(block.get("identity_schema_version"), AC.IDENTITY_SCHEMA_VERSION)


class TestAnalyzerInputFreshness(IdentityContextBase):
    """Optional analyzers verify their inputs belong to the current build."""

    def _osv_cfg(self) -> dict:
        db_dir = self.root / "osvdb"
        db_dir.mkdir(exist_ok=True)
        (db_dir / "db.sqlite").write_bytes(b"x")
        cfg = self._cfg()
        cfg["analyzers"] = {"osv_scanner": {
            "enabled": True,
            "offline_db_dir": str(db_dir),
            "max_db_bytes": 1024 * 1024,
        }}
        return cfg

    @staticmethod
    def _cdx(sha: str) -> dict:
        return {"metadata": {"component": {
            "name": "com.example.app", "type": "application",
            "hashes": [{"alg": "SHA-256", "content": sha}],
        }}, "components": []}

    def _osv_proc(self):
        proc = mock.Mock()
        proc.returncode = 0
        proc.stdout = json.dumps({"results": []})
        proc.stderr = ""
        return proc

    def test_osv_scanner_regenerates_sbom_built_for_another_build(self):
        self._anchor()
        _write(self.base, "sbom.cdx.json", self._cdx("e" * 64))
        regen_calls: list[Path] = []

        def fake_export(apk, cfg=None, workdir=None):
            regen_calls.append(Path(workdir))
            _write(Path(workdir), "sbom.cdx.json", self._cdx(C.sha256_file(self.apk)))

        with mock.patch.object(OS.SB, "export_sbom", side_effect=fake_export), \
             mock.patch.object(OS, "osv_scanner_bin", return_value="/usr/bin/osv-scanner"), \
             mock.patch.object(OS.C, "run", return_value=self._osv_proc()):
            doc = OS.scan_apk(self.apk, cfg=self._osv_cfg(), workdir=self.base)
        self.assertEqual(len(regen_calls), 1, "stale SBOM input must be regenerated")
        self.assertEqual(doc["sbom_input_sha256"], C.sha256_file(self.apk))
        self.assertEqual(
            doc["assessment"]["target"]["sha256"], C.sha256_file(self.apk))

    def test_osv_scanner_reuses_fresh_sbom_input(self):
        self._anchor()
        _write(self.base, "sbom.cdx.json", self._cdx(C.sha256_file(self.apk)))
        with mock.patch.object(OS.SB, "export_sbom") as export, \
             mock.patch.object(OS, "osv_scanner_bin", return_value="/usr/bin/osv-scanner"), \
             mock.patch.object(OS.C, "run", return_value=self._osv_proc()):
            doc = OS.scan_apk(self.apk, cfg=self._osv_cfg(), workdir=self.base)
        export.assert_not_called()
        self.assertEqual(doc["sbom_input_sha256"], C.sha256_file(self.apk))

    def test_osv_scanner_accepts_unhashable_sbom_only_without_target_identity(self):
        # Without a recorded target hash there is nothing to verify against:
        # the pre-identity behavior (use the existing SBOM) is preserved.
        _write(self.base, "sbom.cdx.json", {"metadata": {"component": {}}, "components": []})
        with mock.patch.object(OS.SB, "export_sbom") as export, \
             mock.patch.object(OS, "osv_scanner_bin", return_value="/usr/bin/osv-scanner"), \
             mock.patch.object(OS.C, "run", return_value=self._osv_proc()):
            doc = OS.scan_apk(self.apk, cfg=self._osv_cfg(), workdir=self.base)
        export.assert_not_called()
        self.assertEqual(doc["sbom_input_sha256"], "")
        self.assertEqual(doc["assessment"]["target"]["sha256"], C.sha256_file(self.apk))

    def _sg_cfg(self) -> dict:
        cfg = self._cfg()
        cfg["analyzers"] = {"semgrep": {"enabled": True}}
        return cfg

    def test_semgrep_refuses_stale_decoded_trees(self):
        self._anchor()
        (self.base / "apktool").mkdir()
        (self.base / "apktool" / "AndroidManifest.xml").write_text("<manifest/>")
        _write(self.base, "static.json", {"package": self.slug, "hash": "e" * 64})
        with self.assertRaises(SG.SemgrepStageError) as ctx:
            SG.scan_apk(self.apk, cfg=self._sg_cfg(), workdir=self.base)
        self.assertEqual(ctx.exception.outcome, "unavailable")
        self.assertIn("not verifiably from this build", str(ctx.exception))

    def test_semgrep_accepts_fresh_decoded_trees(self):
        self._anchor()
        jadx = self.base / "jadx" / "sources"
        jadx.mkdir(parents=True, exist_ok=True)
        (jadx / "Main.java").write_text("class Main {}", encoding="utf-8")
        _write(self.base, "static.json", {
            "package": self.slug, "hash": C.sha256_file(self.apk),
        })
        proc = mock.Mock()
        proc.returncode = 0
        proc.stdout = json.dumps({"results": [], "errors": []})
        with mock.patch.object(SG, "semgrep_bin", return_value="/usr/bin/semgrep"), \
             mock.patch.object(SG, "_run_semgrep", return_value=proc):
            doc = SG.scan_apk(self.apk, cfg=self._sg_cfg(), workdir=self.base)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(
            doc["assessment"]["target"]["sha256"], C.sha256_file(self.apk))

    def test_semgrep_unverifiable_trees_keep_pre_identity_behavior(self):
        # No recorded target hash anywhere: nothing to compare, so the scan
        # proceeds exactly as before the identity contract existed.
        (self.base / "jadx" / "sources").mkdir(parents=True)
        (self.base / "jadx" / "sources" / "Main.java").write_text("class Main {}")
        proc = mock.Mock()
        proc.returncode = 0
        proc.stdout = json.dumps({"results": [], "errors": []})
        with mock.patch.object(SG, "semgrep_bin", return_value="/usr/bin/semgrep"), \
             mock.patch.object(SG, "_run_semgrep", return_value=proc):
            doc = SG.scan_apk(self.apk, cfg=self._sg_cfg(), workdir=self.base)
        self.assertEqual(doc["findings"], [])

    def test_verdict_helpers_tolerate_static_result_without_package(self):
        # A hash-bearing static result that records no package must not break
        # the gate helpers (the inventory fallback supplies the package).
        self._anchor()
        _write(self.base, "static.json", {"hash": C.sha256_file(self.apk)})
        verdict, _ = SG._tree_target_verdict(self.base, self._sg_cfg())
        self.assertEqual(verdict, AC.FRESH)
        verdict, _ = DN._static_input_verdict(self.base, self._dn_cfg())
        self.assertEqual(verdict, AC.FRESH)

    def test_deep_native_refuses_stale_static_native_inputs(self):
        self._anchor()
        decode = self.base / "apktool" / "lib" / "arm64-v8a"
        decode.mkdir(parents=True)
        (decode / "libflagged.so").write_bytes(b"\x7fELF")
        _write(self.base, "static.json", {
            "package": self.slug, "hash": "e" * 64,
            "findings": [{"rule_id": "NATIVE-JNI-EXPORT",
                          "location": "lib/arm64-v8a/libflagged.so"}],
        })
        with mock.patch.dict("os.environ", {DN.EXPERIMENTAL_ENV: "1"}), \
             mock.patch.object(DN, "capa_bin", return_value="/usr/bin/capa"), \
             self.assertRaises(DN.DeepNativeStageError) as ctx:
            DN.scan_capa(self.apk, cfg=self._dn_cfg(), workdir=self.base)
        self.assertEqual(ctx.exception.outcome, "unavailable")
        self.assertIn("not verifiably from this build", str(ctx.exception))

    def test_deep_native_accepts_fresh_static_native_inputs(self):
        self._anchor()
        decode = self.base / "apktool" / "lib" / "arm64-v8a"
        decode.mkdir(parents=True)
        (decode / "libflagged.so").write_bytes(b"\x7fELF")
        _write(self.base, "static.json", {
            "package": self.slug, "hash": C.sha256_file(self.apk),
            "findings": [{"rule_id": "NATIVE-JNI-EXPORT",
                          "location": "lib/arm64-v8a/libflagged.so"}],
        })
        def fake_run_tool(cmd, **kwargs):
            out_idx = list(cmd).index("--output") + 1
            Path(cmd[out_idx]).write_text(json.dumps({"rules": {}}), encoding="utf-8")
            return json.dumps({"rules": {}})

        with mock.patch.dict("os.environ", {DN.EXPERIMENTAL_ENV: "1"}), \
             mock.patch.object(DN, "capa_bin", return_value="/usr/bin/capa"), \
             mock.patch.object(DN, "_run_tool", side_effect=fake_run_tool):
            doc = DN.scan_capa(self.apk, cfg=self._dn_cfg(), workdir=self.base)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(
            doc["assessment"]["target"]["sha256"], C.sha256_file(self.apk))

    def _dn_cfg(self) -> dict:
        cfg = self._cfg()
        cfg["analyzers"] = {"capa": {
            "enabled": True, "analyst_mode": True,
            "binary": "/usr/bin/capa", "timeout_sec": 60,
        }}
        return cfg


class TestCoverageIdentityGating(IdentityContextBase):
    """Coverage denies current-run credit to evidence from another build."""

    def test_stale_dynamic_loses_coverage_credit(self):
        self._anchor()
        stale = AC.assessment_block(
            base=self.base,
            target=AC.TargetIdentity(sha256="b" * 64, package=self.slug),
        )
        _write(self.base, "dynamic/findings.json", {
            "findings": [_finding("DYN-TEST")], "assessment": stale,
        })
        status = COV.stage_status(self.base, cfg=self._cfg())
        entry = status["dynamic"]
        self.assertFalse(entry["ran"])
        self.assertEqual(entry["status"], "error")
        self.assertEqual(entry["findings"], 0)
        self.assertIn("this target is", entry["reason"])

    def test_fresh_dynamic_keeps_coverage_credit(self):
        self._anchor()
        _write(self.base, "dynamic/findings.json", {
            "findings": [_finding("DYN-TEST")],
            "assessment": AC.assessment_block(base=self.base),
        })
        status = COV.stage_status(self.base, cfg=self._cfg())
        entry = status["dynamic"]
        self.assertTrue(entry["ran"])
        self.assertEqual(entry["findings"], 1)

    def test_legacy_dynamic_downgraded_on_identity_aware_workdir(self):
        self._anchor()
        _write(self.base, "dynamic/findings.json", {"findings": [_finding("DYN-TEST")]})
        status = COV.stage_status(self.base, cfg=self._cfg())
        entry = status["dynamic"]
        self.assertFalse(entry["ran"])
        self.assertEqual(entry["status"], "error")

    def test_legacy_dynamic_keeps_pre_identity_coverage_display(self):
        _write(self.base, "inventory.json", {
            "package": self.slug, "sha256": C.sha256_file(self.apk),
        })
        _write(self.base, "dynamic/findings.json", {"findings": [_finding("DYN-TEST")]})
        status = COV.stage_status(self.base, cfg=self._cfg())
        entry = status["dynamic"]
        self.assertTrue(entry["ran"])
        self.assertEqual(entry["findings"], 1)
        self.assertEqual(entry["health"]["identity"]["verdict"], AC.LEGACY)

    def test_trust_flag_restores_coverage_credit_for_legacy_artefact(self):
        self._anchor()
        _write(self.base, "dynamic/findings.json", {"findings": [_finding("DYN-TEST")]})
        cfg = self._cfg()
        cfg["report"] = {"trust_legacy_artefacts": True}
        status = COV.stage_status(self.base, cfg=cfg)
        self.assertTrue(status["dynamic"]["ran"])

    def test_inventory_stage_itself_is_not_self_compared(self):
        self._anchor()
        status = COV.stage_status(self.base, cfg=self._cfg())
        self.assertTrue(status["inventory"]["ran"])


class TestCoverageEnginePluginIdentity(IdentityContextBase):
    """§1.2 denies rule-executed credit to plugin output from another build."""

    APKID_TEST = "MASTG-TEST-0368"  # backed by the apkid-stage packer rules

    def _engine(self):
        from lib import coverage_engine as CE

        return CE

    def _test_state(self, doc, tid: str) -> str:
        return next(t["status"] for t in doc["tests"] if t["id"] == tid)

    def test_stale_plugin_artefact_cannot_flip_failing_coverage_gate(self):
        CE = self._engine()
        self._anchor()
        # Without any plugin artefact the apkid-backed test reads not_run
        # (gate-failing); a stale artefact must never convert it to a pass.
        doc = CE.evaluate_coverage(self.base, [], package=self.slug, cfg=self._cfg())
        self.assertEqual(self._test_state(doc, self.APKID_TEST), "not_run")

        stale = AC.assessment_block(
            base=self.base,
            target=AC.TargetIdentity(sha256="b" * 64, package=self.slug),
        )
        _write(self.base, "findings.apkid.json", {
            "engine": "apkid", "findings": [],
            "assessment": stale,
        })
        doc = CE.evaluate_coverage(self.base, [], package=self.slug, cfg=self._cfg())
        self.assertEqual(doc["plugin_identity"]["apkid"]["verdict"], AC.STALE)
        self.assertIn("this target is", doc["plugin_identity"]["apkid"]["reason"])
        test_state = self._test_state(doc, self.APKID_TEST)
        self.assertNotEqual(test_state, "tested_no_finding")
        self.assertIn(test_state, CE.FAIL_STATUSES)

    def test_fresh_plugin_artefact_keeps_credit_and_doc_unchanged(self):
        CE = self._engine()
        self._anchor()
        _write(self.base, "findings.apkid.json", {
            "engine": "apkid", "findings": [],
            "assessment": AC.assessment_block(base=self.base),
        })
        doc = CE.evaluate_coverage(self.base, [], package=self.slug, cfg=self._cfg())
        self.assertNotIn("plugin_identity", doc)
        self.assertEqual(self._test_state(doc, self.APKID_TEST), "tested_no_finding")

    def test_legacy_plugin_artefact_on_identity_aware_workdir_is_denied(self):
        CE = self._engine()
        self._anchor()
        _write(self.base, "findings.apkid.json", {"engine": "apkid", "findings": []})
        doc = CE.evaluate_coverage(self.base, [], package=self.slug, cfg=self._cfg())
        self.assertEqual(doc["plugin_identity"]["apkid"]["verdict"], AC.LEGACY)
        self.assertIn(self._test_state(doc, self.APKID_TEST), CE.FAIL_STATUSES)
        cfg = self._cfg()
        cfg["report"] = {"trust_legacy_artefacts": True}
        doc = CE.evaluate_coverage(self.base, [], package=self.slug, cfg=cfg)
        self.assertEqual(doc["plugin_identity"]["apkid"]["verdict"], AC.LEGACY)
        self.assertEqual(self._test_state(doc, self.APKID_TEST), "tested_no_finding")

    def test_plugin_artefact_without_current_identity_loads_pre_identity(self):
        CE = self._engine()
        _write(self.base, "findings.apkid.json", {
            "engine": "apkid", "findings": [],
            "assessment": AC.assessment_block(base=self.base),
        })
        doc = CE.evaluate_coverage(self.base, [], package=self.slug, cfg=self._cfg())
        self.assertEqual(doc["plugin_identity"]["apkid"]["verdict"], AC.UNVERIFIED)
        self.assertEqual(self._test_state(doc, self.APKID_TEST), "tested_no_finding")


class TestIosIdentity(IdentityContextBase):
    """iOS work dirs become identity-aware and iOS static evidence comparable."""

    @staticmethod
    def _make_ipa(path: Path, marker: bytes) -> None:
        import plistlib

        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr(
                "Payload/TestApp.app/Info.plist",
                plistlib.dumps({
                    "CFBundleIdentifier": "com.example.iosapp",
                    "CFBundleShortVersionString": "1.0",
                    "CFBundleExecutable": "TestApp",
                }, fmt=plistlib.FMT_BINARY),
            )
            zf.writestr("Payload/TestApp.app/asset.bin", marker)

    def _run_ios(self, ipa_path: Path):
        from lib.ios import analyse as IOSA

        wd, inv = IOSA.inventory_ipa(ipa_path, cfg=self._cfg())
        return wd, inv, IOSA

    def test_inventory_ipa_records_identity_anchor(self):
        ipa = self.root / "app.ipa"
        self._make_ipa(ipa, b"ipa-bytes-v1")
        wd, inv, _ = self._run_ios(ipa)
        cur = AC.current_target(wd)
        self.assertTrue(cur.known)
        self.assertTrue(cur.identity_recorded)
        self.assertEqual(cur.format, "ipa")
        self.assertEqual(cur.package, "com.example.iosapp")
        self.assertEqual(cur.sha256, C.sha256_file(ipa))

    def test_ios_static_result_is_verified_and_stale_is_quarantined(self):
        ipa = self.root / "app.ipa"
        self._make_ipa(ipa, b"ipa-bytes-v1")
        wd, inv, IOSA = self._run_ios(ipa)
        out = IOSA.analyse_ipa(ipa, cfg=self._cfg())
        self.assertIn("assessment", out)
        # Fresh: the static result loads and the coverage table credits it.
        loaded, doc = RL.load_findings_with_diagnostics(
            "com.example.iosapp", cfg=self._cfg())
        self.assertEqual(
            doc["artefacts"]["static.json"]["identity"]["verdict"], AC.FRESH)
        # Same bundle id, different build: the stale iOS static result is
        # quarantined instead of silently described as current evidence.
        stale_block = AC.assessment_block(
            base=wd,
            target=AC.TargetIdentity(
                sha256="c" * 64, effective_sha256="c" * 64,
                format="ipa", package="com.example.iosapp",
            ),
        )
        static_doc = C.read_json(wd / "static.json")
        static_doc["assessment"] = stale_block
        _write(wd, "static.json", static_doc)
        _loaded, doc = RL.load_findings_with_diagnostics(
            "com.example.iosapp", cfg=self._cfg())
        rec = doc["artefacts"]["static.json"]
        self.assertEqual(rec["status"], AH.STATUS_STALE_TARGET)
        self.assertEqual(rec["identity"]["verdict"], AC.STALE)

    def test_pre_identity_ios_inventory_resolves_ipa_format(self):
        inv = {
            "platform": "ios",
            "artifact_path": "/somewhere/app.ipa",
            "package": "com.example.iosapp",
            "bundle_id": "com.example.iosapp",
            "sha256": "d" * 64,
        }
        ident = AC._inventory_target(inv)
        self.assertEqual(ident.sha256, "d" * 64)
        self.assertEqual(ident.format, "ipa")
        self.assertEqual(ident.canonical_path, "/somewhere/app.ipa")
        self.assertEqual(ident.display_path, "app.ipa")


class TestRunManifestAndReportProvenance(IdentityContextBase):
    """Run manifest and rendered reports show the current identity."""

    def test_run_manifest_records_assessment_block(self):
        self._anchor()
        from lib.common.stage import record_stage_status

        record_stage_status(self.base, "inventory", "ok",
                            artefacts=["inventory.json"], cfg=self._cfg())
        manifest = C.read_json(self.base / "run_manifest.json")
        block = manifest.get("assessment") or {}
        self.assertEqual(block.get("target", {}).get("sha256"), C.sha256_file(self.apk))
        self.assertTrue(block.get("run", {}).get("run_id", "").startswith("run-"))

    def test_json_report_carries_target_and_run_identity(self):
        self._anchor()
        _write(self.base, "static.json", {
            "package": self.slug, "hash": C.sha256_file(self.apk),
            "findings": [_finding()],
        })
        cfg = self._cfg()
        fixed_run = AC.AssessmentRun(
            run_id="run-test0000000", started_at="2026-01-01T00:00:00+0000",
            toolkit_version="0.0.0", source_revision="",
            config_sha256="0" * 64, rules_sha256="0" * 64, catalog_sha256="0" * 64,
        )
        with mock.patch.object(AC, "current_run", return_value=fixed_run):
            doc = json.loads(R.render_app(self.apk, fmt="json", cfg=cfg).path.read_text("utf-8"))
        meta = doc.get("metadata") or {}
        self.assertEqual(meta.get("target_identity", {}).get("sha256"),
                         C.sha256_file(self.apk))
        self.assertEqual(meta.get("run_identity", {}).get("run_id"), "run-test0000000")

    def test_markdown_report_renders_run_and_derivation_lines(self):
        self._anchor()
        _write(self.base, "static.json", {
            "package": self.slug, "hash": C.sha256_file(self.apk),
            "findings": [_finding()],
        })
        cfg = self._cfg()
        fixed_run = AC.AssessmentRun(
            run_id="run-test0000000", started_at="2026-01-01T00:00:00+0000",
            toolkit_version="0.0.0", source_revision="abc123def456",
            config_sha256="0" * 64, rules_sha256="0" * 64, catalog_sha256="0" * 64,
        )
        with mock.patch.object(AC, "current_run", return_value=fixed_run):
            text = R.render_app(self.apk, fmt="markdown", cfg=cfg).path.read_text("utf-8")
        self.assertIn("**Run:** `run-test0000000`", text)
        self.assertIn("**Toolkit:** 0.0.0 (abc123def456)", text)
        self.assertNotIn("**Evidence derivation:**", text)

    def test_derivation_line_renders_for_aab_and_gadget_targets(self):
        from lib.report_render import _identity_lines

        run = AC.AssessmentRun("run-x", "", "", "", "", "", "")
        ident = AC.TargetIdentity(sha256="a" * 64, format="aab",
                                  derivation=AC.DERIVATION_AAB_BASE)
        lines = _identity_lines(ident.to_dict(), run.to_dict())
        self.assertIn("extracted base module", lines)

        ident_gadget = AC.TargetIdentity(sha256="a" * 64,
                                         derivation=AC.DERIVATION_GADGET)
        self.assertIn("Frida-Gadget", _identity_lines(ident_gadget.to_dict(), run.to_dict()))
        self.assertNotIn("Evidence derivation", _identity_lines(
            AC.TargetIdentity(sha256="a" * 64).to_dict(), run.to_dict()))


class TestAabDerivativeIdentity(IdentityContextBase):
    """AAB identity names the original bundle; derived hashes are provenance."""

    @staticmethod
    def _make_aab(path: Path, manifest_bytes: bytes) -> None:
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("base/manifest/AndroidManifest.xml", manifest_bytes)
            zf.writestr("base/dex/classes.dex", b"dex\n" + manifest_bytes)

    def test_aab_identity_names_original_bundle_and_records_derived_apk(self):
        from lib import aab as AAB

        aab_path = self.root / "bundle.aab"
        self._make_aab(aab_path, b"protobuf-manifest-v1")
        meta = AAB.extract_aab(aab_path, self.base, cfg=self._cfg())
        sha = C.sha256_file(aab_path)
        derived_sha = C.sha256_file(Path(meta["apk_path"]))
        self.assertNotEqual(sha, derived_sha)

        inv = {
            "file": str(aab_path), "sha256": sha,
            "input_format": "aab", "aab_mode": meta.get("mode"),
            "scan_apk_sha256": derived_sha, "package": "com.example.aab",
        }
        block_target = AC._inventory_target(inv)
        self.assertEqual(block_target.sha256, sha)
        self.assertEqual(block_target.effective_sha256, derived_sha)
        self.assertIn(block_target.derivation,
                      (AC.DERIVATION_AAB_UNIVERSAL, AC.DERIVATION_AAB_BASE))
        self.assertEqual(block_target.derived[0]["sha256"], derived_sha)

        cur = AC.TargetIdentity.from_record(block_target.to_dict())
        self.assertTrue(cur.identity_recorded)
        self.assertEqual(AC.compare_target({"sha256": sha}, cur)[0], AC.FRESH)
        # Runtime evidence from the derived installable APK is still this
        # target's evidence: the effective hash is accepted.
        self.assertEqual(AC.compare_target({"effective_sha256": derived_sha}, cur)[0],
                         AC.FRESH)

    def test_rebuilt_bundle_changes_the_derived_apk_hash(self):
        from lib import aab as AAB

        aab_v1 = self.root / "bundle-v1.aab"
        aab_v2 = self.root / "bundle-v2.aab"
        self._make_aab(aab_v1, b"protobuf-manifest-v1")
        self._make_aab(aab_v2, b"protobuf-manifest-v2")
        meta_v1 = AAB.extract_aab(aab_v1, self.base, cfg=self._cfg())
        derived_v1 = C.sha256_file(Path(meta_v1["apk_path"]))
        meta_v2 = AAB.extract_aab(aab_v2, self.base / "v2", cfg=self._cfg())
        derived_v2 = C.sha256_file(Path(meta_v2["apk_path"]))
        self.assertNotEqual(C.sha256_file(aab_v1), C.sha256_file(aab_v2))
        self.assertNotEqual(derived_v1, derived_v2)
        # The stale build's derived hash no longer matches the current target.
        cur = AC.TargetIdentity(
            sha256=C.sha256_file(aab_v2), effective_sha256=derived_v2,
            package=self.slug, format="aab",
        )
        self.assertEqual(
            AC.compare_target({"effective_sha256": derived_v1}, cur)[0], AC.STALE)


class TestIdentityEdgeCases(IdentityContextBase):
    """Focused regressions for MobSF identity, strict observations, ZAP, and input gates."""

    def test_mobsf_md5_hash_with_assessment_loads_fresh_and_md5_only_quarantines(self):
        self._anchor()
        md5_token = "b" * 32
        _write(self.base, "mobsf.json", {
            "hash": md5_token,
            "apk_sha256": C.sha256_file(self.apk),
            "assessment": AC.assessment_block(base=self.base),
            "findings": [_finding("MOBSF-REAL")],
        })
        loaded = RL.load_findings(self.slug, cfg=self._cfg())
        self.assertEqual({f["rule_id"] for f in loaded}, {"MOBSF-REAL"})
        _, hdoc = RL.load_findings_with_diagnostics(self.slug, cfg=self._cfg())
        self.assertEqual(hdoc["artefacts"]["mobsf.json"]["identity"]["verdict"], AC.FRESH)

        # Without canonical SHA-256 or assessment, MobSF's 32-char MD5 cannot
        # establish identity on an identity-aware work directory.
        _write(self.base, "mobsf.json", {
            "hash": md5_token,
            "findings": [_finding("MOBSF-LEGACY")],
        })
        loaded_legacy, hdoc_legacy = RL.load_findings_with_diagnostics(self.slug, cfg=self._cfg())
        self.assertEqual(loaded_legacy, [])
        self.assertEqual(hdoc_legacy["artefacts"]["mobsf.json"]["status"], AH.STATUS_STALE_TARGET)

    def test_symlinked_observations_json_is_refused_by_strict_reader(self):
        self._anchor()
        outside = self.root / "outside_obs.json"
        outside.write_text(json.dumps([{"rule_id": "NET-TRUST-ALL", "observation": "corroborated"}]),
                           encoding="utf-8")
        obs_link = self.base / "dynamic" / "observations.json"
        obs_link.parent.mkdir(parents=True, exist_ok=True)
        obs_link.symlink_to(outside)
        _, hdoc = RL.load_findings_with_diagnostics(self.slug, cfg=self._cfg())
        self.assertEqual(hdoc["artefacts"]["dynamic/observations.json"]["status"], AH.STATUS_INVALID)
        self.assertIn("symlinked", hdoc["artefacts"]["dynamic/observations.json"]["reason"])

    def test_zap_capture_missing_target_or_sha_quarantines_alerts_endpoints_and_coverage(self):
        from lib import coverage as COV

        self._anchor()
        for cap_body in ({}, {"target": {"package": self.slug}}):
            zap_doc = {
                "alerts": [{
                    "alert": "X-Frame-Options Header Not Set",
                    "risk": "low", "confidence": "medium",
                    "uri": "https://target.example/", "description": "d",
                }],
                "endpoints": [{
                    "source": "zap", "scheme": "https", "host": "target.example",
                    "port": 443, "path_template": "/", "method": "GET",
                }],
                "capture": cap_body,
            }
            _write(self.base, "dynamic/zap/zap_passive.json", zap_doc)
            loaded, hdoc = RL.load_findings_with_diagnostics(self.slug, cfg=self._cfg())
            self.assertEqual(loaded, [])
            self.assertEqual(
                hdoc["artefacts"]["dynamic/zap/zap_passive.json"]["status"],
                AH.STATUS_STALE_TARGET,
            )
            ep = RL.load_endpoint_evidence(self.slug, cfg=self._cfg())
            self.assertEqual(ep["endpoints"], [])
            self.assertEqual(
                ep["health"]["dynamic/zap/zap_passive.json#endpoints"]["status"],
                AH.STATUS_STALE_TARGET,
            )
            verdict, _ = COV._stage_identity_verdict("zap", zap_doc, AC.current_target(self.base, cfg=self._cfg()))
            self.assertEqual(verdict, AC.LEGACY)

    def test_static_tree_verdicts_require_static_json_and_detect_rebuilt_apk(self):
        from lib import deep_native as DN
        from lib import semgrep_plugin as SG

        self._anchor()
        # No static.json: must NOT fall back to comparing inventory.json with itself.
        sg_verdict, _ = SG._tree_target_verdict(self.base, {"analyzers": {"semgrep": {}}}, apk=self.apk)
        dn_verdict, _ = DN._static_input_verdict(self.base, {"analyzers": {"capa": {}}}, apk=self.apk)
        self.assertEqual(sg_verdict, AC.LEGACY)
        self.assertEqual(dn_verdict, AC.LEGACY)

        # Write matching static.json, then mutate the APK file so inventory.json is stale.
        _write(self.base, "static.json", {"package": self.slug, "hash": C.sha256_file(self.apk)})
        self.apk.write_bytes(self.apk.read_bytes() + b"-rebuilt")
        sg_stale, _ = SG._tree_target_verdict(self.base, {"analyzers": {"semgrep": {}}}, apk=self.apk)
        dn_stale, _ = DN._static_input_verdict(self.base, {"analyzers": {"capa": {}}}, apk=self.apk)
        self.assertEqual(sg_stale, AC.STALE)
        self.assertEqual(dn_stale, AC.STALE)

    def test_osv_scanner_regenerates_sbom_when_apk_bytes_diverge_from_inventory(self):
        self._anchor()
        old_sha = C.sha256_file(self.apk)
        _write(self.base, "sbom.cdx.json", {
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {"component": {"properties": [
                {"name": "secaudit:input_sha256", "value": old_sha},
            ]}},
            "components": [],
        })
        # Rebuild the APK without updating inventory.json.
        self.apk.write_bytes(self.apk.read_bytes() + b"-v2")
        new_sha = C.sha256_file(self.apk)
        cfg = self._cfg()
        cfg["analyzers"] = {"osv_scanner": {
            "enabled": True, "binary": "/usr/bin/osv-scanner", "offline_db_dir": str(self.root),
        }}
        called = []

        def _fake_export(apk_p, cfg=None, workdir=None):
            called.append(apk_p)
            _write(Path(workdir), "sbom.cdx.json", {
                "bomFormat": "CycloneDX", "specVersion": "1.5",
                "metadata": {"component": {"properties": [
                    {"name": "secaudit:input_sha256", "value": new_sha},
                ]}},
                "components": [],
            })

        fake_res = mock.Mock(returncode=0, stdout=json.dumps({"results": []}), stderr="")
        with mock.patch.object(OS, "osv_scanner_bin", return_value="/usr/bin/osv-scanner"), \
             mock.patch.object(OS, "engine_version", return_value="2.0.0"), \
             mock.patch.object(OS.SB, "export_sbom", side_effect=_fake_export), \
             mock.patch.object(OS.C, "run", return_value=fake_res):
            OS.scan_apk(self.apk, cfg=cfg, workdir=self.base)
        self.assertEqual(len(called), 1)

    def test_source_revision_and_dirty_use_bounded_exec_and_ignore_timeouts(self):
        AC._source_revision.cache_clear()
        AC._source_dirty.cache_clear()
        self.addCleanup(AC._source_revision.cache_clear)
        self.addCleanup(AC._source_dirty.cache_clear)
        with mock.patch.object(
            C, "run_bounded",
            side_effect=[
                C.BoundedResult(0, "abc123def456\n", "", False, 0.01),
                C.BoundedResult(0, " M audit/lib/zap.py\n", "", False, 0.01),
            ],
        ) as mrun:
            self.assertEqual(AC._source_revision(), "abc123def456")
            self.assertTrue(AC._source_dirty())
        self.assertEqual(mrun.call_count, 2)

        AC._source_revision.cache_clear()
        AC._source_dirty.cache_clear()
        with mock.patch.object(
            C, "run_bounded",
            return_value=C.BoundedResult(0, "abc123\n", "", True, 5.0),
        ):
            self.assertEqual(AC._source_revision(), "")
            self.assertFalse(AC._source_dirty())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

