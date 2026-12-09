"""Golden-file report regression tests across all 4 fixture APKs and 4 formats."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import unittest
from pathlib import Path

from unittest import mock

import jsonschema

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import scripts.regen_golden_reports as regen_golden
from scripts.regen_golden_reports import (
    FIXTURES,
    FORMATS,
    GOLDEN_DIR,
    INPUTS_DIR,
    check_canary,
    render_fixture_report,
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class TestGoldenReports(unittest.TestCase):
    """Byte-exact golden report comparison for 4 fixtures x 4 output formats."""

    def _assert_fixture_bound(self, apk_name: str, slug: str) -> None:
        apk_path = ROOT / "apks" / apk_name
        self.assertTrue(
            apk_path.is_file(),
            f"Missing tracked fixture APK {apk_path}",
        )
        inv_path = INPUTS_DIR / slug / "inventory.json"
        self.assertTrue(
            inv_path.is_file(),
            f"Missing golden input {inv_path}; run ./scripts/regen_golden_reports.py --regen-golden",
        )
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
        self.assertEqual(
            inv.get("sha256"),
            _sha256_file(apk_path),
            f"Golden inputs for {slug} are out of date with {apk_name}; "
            "run ./scripts/regen_golden_reports.py --regen-golden",
        )

    def _assert_golden(self, apk_name: str, slug: str, fmt: str, ext: str) -> None:
        self._assert_fixture_bound(apk_name, slug)
        rendered = render_fixture_report(apk_name, slug, fmt)
        golden_path = GOLDEN_DIR / f"{slug}-report.{ext}"

        if os.environ.get("REGEN_GOLDEN") == "1":
            if os.environ.get("CI"):
                self.fail("REGEN_GOLDEN=1 must not be set in CI")
            existing = golden_path.read_text(encoding="utf-8") if golden_path.is_file() else None
            if existing != rendered:
                GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
                golden_path.write_text(rendered, encoding="utf-8")
                self.skipTest(
                    f"Regenerated {golden_path.name}; re-run without REGEN_GOLDEN=1 to verify"
                )

        self.assertTrue(
            golden_path.is_file(),
            f"Missing golden file {golden_path}; run ./scripts/regen_golden_reports.py --regen-golden",
        )
        expected = golden_path.read_text(encoding="utf-8")
        self.assertEqual(rendered, expected, f"Golden report mismatch for {slug} ({fmt})")

        if fmt == "json":
            doc = json.loads(rendered)
            self.assertIn("metadata", doc)
            self.assertIn("findings", doc)
        elif fmt == "sarif":
            doc = json.loads(rendered)
            self.assertEqual(doc.get("version"), "2.1.0")
            schema_path = ROOT / "audit" / "schemas" / "sarif-schema-2.1.0.json"
            self.assertTrue(schema_path.is_file(), f"Missing SARIF schema at {schema_path}")
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            jsonschema.validate(instance=doc, schema=schema)
        elif fmt == "html":
            self.assertTrue(rendered.startswith("<!DOCTYPE html>\n"))
            self.assertIn("</html>", rendered)
        elif fmt == "markdown":
            self.assertTrue(rendered.startswith("# Security Assessment Report"))

    def test_vuln_markdown(self):
        self._assert_golden("sec-fixture-vuln.apk", "com.secaudit.fixture", "markdown", "md")

    def test_vuln_json(self):
        self._assert_golden("sec-fixture-vuln.apk", "com.secaudit.fixture", "json", "json")

    def test_vuln_sarif(self):
        self._assert_golden("sec-fixture-vuln.apk", "com.secaudit.fixture", "sarif", "sarif")

    def test_vuln_html(self):
        self._assert_golden("sec-fixture-vuln.apk", "com.secaudit.fixture", "html", "html")

    def test_clean_markdown(self):
        self._assert_golden("sec-fixture-clean.apk", "com.secaudit.fixture.clean", "markdown", "md")

    def test_clean_json(self):
        self._assert_golden("sec-fixture-clean.apk", "com.secaudit.fixture.clean", "json", "json")

    def test_clean_sarif(self):
        self._assert_golden("sec-fixture-clean.apk", "com.secaudit.fixture.clean", "sarif", "sarif")

    def test_clean_html(self):
        self._assert_golden("sec-fixture-clean.apk", "com.secaudit.fixture.clean", "html", "html")

    def test_v1only_markdown(self):
        self._assert_golden("sec-fixture-v1only.apk", "com.secaudit.fixture.v1only", "markdown", "md")

    def test_v1only_json(self):
        self._assert_golden("sec-fixture-v1only.apk", "com.secaudit.fixture.v1only", "json", "json")

    def test_v1only_sarif(self):
        self._assert_golden("sec-fixture-v1only.apk", "com.secaudit.fixture.v1only", "sarif", "sarif")

    def test_v1only_html(self):
        self._assert_golden("sec-fixture-v1only.apk", "com.secaudit.fixture.v1only", "html", "html")

    def test_obfuscated_markdown(self):
        self._assert_golden("sec-fixture-obfuscated.apk", "com.secaudit.fixture.obfuscated", "markdown", "md")

    def test_obfuscated_json(self):
        self._assert_golden("sec-fixture-obfuscated.apk", "com.secaudit.fixture.obfuscated", "json", "json")

    def test_obfuscated_sarif(self):
        self._assert_golden("sec-fixture-obfuscated.apk", "com.secaudit.fixture.obfuscated", "sarif", "sarif")

    def test_obfuscated_html(self):
        self._assert_golden("sec-fixture-obfuscated.apk", "com.secaudit.fixture.obfuscated", "html", "html")

    def test_golden_files_have_no_host_paths(self):
        markers: list[str] = [
            "/home/",
            "/Users/",
            "/tmp/",
            "/var/tmp/",
            "/private/var/",
            "/root/",
            "/github/",
        ]
        for dynamic_path in (ROOT, ROOT.resolve(), Path.home(), Path.home().resolve()):
            s = str(dynamic_path)
            if len(s) > 1 and s not in markers:
                markers.append(s)

        all_files = sorted(p for p in GOLDEN_DIR.rglob("*") if p.is_file())
        expected_min = len(FIXTURES) * len(FORMATS) + len(FIXTURES) * 2
        self.assertGreaterEqual(len(all_files), expected_min)

        for path in all_files:
            content = path.read_text(encoding="utf-8")
            for marker in markers:
                self.assertNotIn(
                    marker,
                    content,
                    f"Host path marker {marker!r} leaked into {path.relative_to(ROOT)}",
                )


class TestCanaryAndCiWorkflow(unittest.TestCase):
    """Verify the live static-to-golden canary and CI job gating."""

    @unittest.skipUnless(
        os.environ.get("SECAUDIT_SMOKE") == "1",
        "opt-in integration smoke test; run with SECAUDIT_SMOKE=1",
    )
    def test_canary_passes_on_primary_fixture(self):
        self.assertEqual(check_canary(), [])

    def _run_canary_with_mutated_findings(self, mutate_fn):
        golden_path = GOLDEN_DIR / f"{FIXTURES[0][1]}-report.json"
        golden_doc = json.loads(golden_path.read_text(encoding="utf-8"))
        mutated_doc = dict(golden_doc)
        mutated_doc["findings"] = mutate_fn([dict(f) for f in (golden_doc.get("findings") or [])])

        def _fake_render(apk_rel, *, cfg=None, fmt="json"):
            out_path = Path(cfg["paths"]["reports"]) / "mutated.json"
            out_path.write_text(json.dumps(mutated_doc), encoding="utf-8")
            return mock.Mock(path=out_path)

        with mock.patch.object(regen_golden.S, "analyse_apk", return_value={}), \
             mock.patch.object(regen_golden.I, "inventory", return_value={}), \
             mock.patch.object(regen_golden.R, "render_app", side_effect=_fake_render):
            return check_canary(), regen_golden.main(["--canary"])

    def test_canary_detects_derived_finding_drift(self):
        # Removal
        mismatches, rc = self._run_canary_with_mutated_findings(lambda fs: fs[:-1])
        self.assertEqual(rc, 1)
        self.assertTrue(any("missing" in m.lower() for m in mismatches))

        # Addition
        mismatches, rc = self._run_canary_with_mutated_findings(
            lambda fs: fs + [{
                "finding_id": "deadbeef12345678",
                "rule_id": "NET-CLEARTEXT",
                "severity": "high",
                "confidence": "likely",
                "title": "Injected finding",
                "evidence": "cleartextTrafficPermitted=true",
                "location": "AndroidManifest.xml",
            }]
        )
        self.assertEqual(rc, 1)
        self.assertTrue(any("unexpected" in m.lower() for m in mismatches))

        # Content modification with identical id/rule/severity/confidence
        def _modify_evidence(fs):
            fs[0]["evidence"] = "tampered evidence"
            return fs

        mismatches, rc = self._run_canary_with_mutated_findings(_modify_evidence)
        self.assertEqual(rc, 1)
        self.assertTrue(any("unexpected or modified" in m.lower() for m in mismatches))

        # Duplicate multiplicity shift with identical set and total count
        def _shift_duplicates(fs):
            if len(fs) >= 2:
                fs[-1] = dict(fs[0])
            return fs

        mismatches, rc = self._run_canary_with_mutated_findings(_shift_duplicates)
        self.assertEqual(rc, 1)
        self.assertTrue(mismatches)

    def test_canary_all_flag_runs_every_fixture(self):
        # --canary-all must loop every fixture (the plain --canary only
        # re-derives FIXTURES[0]) and fail loudly on any mismatch.
        with mock.patch.object(regen_golden, "check_canary", return_value=[]) as mc:
            rc = regen_golden.main(["--canary-all"])
        self.assertEqual(rc, 0)
        self.assertEqual(
            [call.kwargs["slug"] for call in mc.call_args_list],
            [slug for _, slug in regen_golden.FIXTURES],
        )

    def test_canary_all_reports_mismatch_and_fails(self):
        with mock.patch.object(regen_golden, "check_canary", return_value=["boom"]) as mc:
            rc = regen_golden.main(["--canary-all"])
        self.assertEqual(rc, 1)
        self.assertEqual(mc.call_count, len(regen_golden.FIXTURES))

    def test_ci_workflow_runs_canary_and_parallel_smoke(self):
        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/regen_golden_reports.py --canary", ci_text)
        self.assertIn("scripts/regen_golden_reports.py --canary-all", ci_text)
        smoke_section = ci_text.split("\n  smoke:\n", 1)[1].split("\n  differential:\n", 1)[0]
        self.assertIn("needs: []", smoke_section)
        self.assertIn('SECAUDIT_SMOKE: "1"', smoke_section)
        self.assertIn("GITHUB_STEP_SUMMARY", ci_text)
