"""Regression tests for the defects found and fixed during the project-wide QA
audit (see QA_FAILURES.md). Each test pins the *fixed* behaviour and fails on
the pre-fix implementation, so a regression cannot silently return.

Conventions follow the existing suite: unittest.TestCase, ``mock.patch`` the
*owning* module, and temp dirs for filesystem side effects. No network, no
device, no real external analyzer binary.
"""
from __future__ import annotations

import io
import re
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for _p in (str(ROOT), str(AUDIT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import audit as A  # noqa: E402
from lib import common as C  # noqa: E402
from lib import correlate as CR  # noqa: E402
from lib import mitmproxy_plugin as MP  # noqa: E402
from lib import objection_plugin as OBJ  # noqa: E402
from lib import report_render as RR  # noqa: E402
from lib import semgrep_plugin as SG  # noqa: E402


# ---------------------------------------------------------------------------
# F-01: untrusted finding text must not control Markdown/HTML structure
# ---------------------------------------------------------------------------
class TestRenderEscapesUntrustedFindingText(unittest.TestCase):
    def _row_cell_counts(self, md: str) -> list[int]:
        # Count structural pipes only; _clean_cell escapes literal pipes as \|
        return [ln.replace("\\|", "").count("|")
                for ln in md.splitlines() if ln.lstrip().startswith("|")]

    def test_masvs_table_title_with_pipe_and_newline_cannot_split_rows(self):
        md = RR._masvs_table([{
            "rule_id": "CRYPTO-ECB",
            "title": "Benign\n| injected | row |",
            "severity": "high",
            "confidence": "likely",
        }])
        # Every data/header row must have the same cell count (5 cols => 6 pipes)
        counts = self._row_cell_counts(md)
        self.assertEqual(len(set(counts)), 1, f"ragged table cells: {md}")
        # The pipe must be escaped, never emitted raw, and no phantom heading
        self.assertIn("\\|", md)
        self.assertEqual([ln for ln in md.splitlines() if ln.lstrip().startswith("#")], [])

    def test_masvs_table_benign_title_is_unchanged(self):
        # The escaping must be a no-op on structured-but-clean titles (no golden churn).
        md = RR._masvs_table([{
            "rule_id": "CRYPTO-ECB", "title": "Weak cipher mode (ECB / no IV)",
            "severity": "high", "confidence": "likely",
        }])
        self.assertIn("| Weak cipher mode (ECB / no IV) |", md)
        self.assertNotIn("\\|", md)

    def test_block_heading_title_cannot_inject_a_new_heading(self):
        block = RR._block({
            "rule_id": "NET-CLEARTEXT", "title": "Cleartext\n## Injected heading",
            "severity": "high", "confidence": "likely", "location": "src/A.java:1",
        }, 1)
        headings = [ln for ln in block.splitlines() if ln.lstrip().startswith("#")]
        self.assertEqual(len(headings), 1, f"title injected extra heading(s): {block}")
        self.assertNotIn("\n##", block)

    def test_thirdparty_heading_flattens_injected_sdk_package(self):
        sec = RR._thirdparty_section([{
            "rule_id": "PRIV-DEVICE-ID", "title": "t", "severity": "medium",
            "confidence": "potential", "location": "x", "origin": "sdk",
            "sdk_package": "com.evil\n### Injected",
        }])
        lines = sec.splitlines()
        # The package heading's newline was flattened, so an injected
        # "### Injected" line never appears as its own heading at any level
        # (the flattened text may ride along inside the package heading).
        self.assertFalse(any(re.match(r"^#+\s*Injected\b", ln) for ln in lines),
                         f"sdk_package injected a heading line: {sec}")
        # The package heading is an exact h4 line (part of the §4 > package >
        # finding heading hierarchy) — level-pinned, not a loose substring.
        self.assertTrue(any(ln == "#### com.evil ### Injected (1 finding(s) — 1 medium)" for ln in lines),
                        f"package heading missing or wrong level: {sec}")


# ---------------------------------------------------------------------------
# F-02: locationless cross-engine dup must not escape the ambiguity scan
# ---------------------------------------------------------------------------
class TestCorrelateAmbiguityAfterAnchoredFold(unittest.TestCase):
    def test_locationless_mobsf_duplicate_is_flagged_and_not_independent(self):
        def F(**kw):
            d = dict(rule_id="CRYPTO-ECB", severity="high", confidence="likely", source="static")
            d.update(kw)
            return d
        findings = [
            F(location="src/A.java:1", cls="A", method="m", title="e1"),
            F(location="src/B.java:2", cls="B", method="m", title="e2"),
            # anchored MobSF copy folds into local #1 (its sources become static+mobsf)
            F(location="src/A.java:1", cls="A", method="m", title="e1",
              source="mobsf", confidence="confirmed"),
            # locationless MobSF copy: no single local can absorb it
            F(source="mobsf", confidence="confirmed", title="dup-no-loc"),
        ]
        merged = CR.correlate_findings([dict(f) for f in findings], log_summary=False)
        dup = [m for m in merged if CR.sources_of(m) == {"mobsf"} and not m.get("location")]
        self.assertEqual(len(dup), 1)
        corr = dup[0].get("correlation") or {}
        self.assertEqual(corr.get("state"), "ambiguous",
                         "locationless dup must be flagged needs_review/ambiguous, not scored")
        # The unambiguous local-only case (control) still flags for review too.
        self.assertTrue(dup[0].get("needs_review") or corr.get("needs_review"))


class TestCorrelateAmbiguityEligibilityDelta(unittest.TestCase):
    """Pins the exact eligibility delta of the ambiguity scan's candidate set.

    The scan was widened by exactly ONE case versus the original rule
    (``"mobsf" not in sources_of(m) and not _is_dynamic_only(m)``): a local that
    already absorbed an anchored MobSF copy now carries ``{"static","mobsf"}``
    provenance and counts as a candidate site.  These tests assert that this is
    the *only* delta — every other provenance combination keeps its original
    eligibility — so an unintended widening or narrowing cannot slip back in.
    (Folding is governed separately by ``_is_local_static_side`` and is
    unaffected by the ambiguity predicate.)
    """

    @staticmethod
    def _f(**kw):
        d = dict(rule_id="CRYPTO-ECB", severity="high", confidence="likely")
        d.update(kw)
        return d

    def _flagged_copy(self, findings):
        """Ambiguity state(s) of the locationless MobSF copy after correlation.

        ``_mark_ambiguous`` flags the copy *and* every candidate site (by
        design), so the outcome to assert is the copy's own state.
        """
        merged = CR.correlate_findings([dict(f) for f in findings], log_summary=False)
        copies = [m for m in merged
                  if CR.sources_of(m) == {"mobsf"} and not m.get("location")]
        self.assertEqual(len(copies), 1, "exactly one locationless MobSF copy expected")
        return (copies[0].get("correlation") or {}).get("state")

    def test_widened_case_mobsf_merged_local_counts_as_candidate(self):
        # The intentional widening: with two static locals where one absorbed an
        # anchored MobSF copy, the locationless copy must still be flagged.
        findings = [
            self._f(source="static", location="src/A.java:1", cls="A", method="m", title="e1"),
            self._f(source="static", location="src/B.java:2", cls="B", method="m", title="e2"),
            self._f(source="mobsf", location="src/A.java:1", cls="A", method="m", title="e1"),
            self._f(source="mobsf", title="dup-no-loc"),
        ]
        self.assertEqual(self._flagged_copy(findings), "ambiguous")

    def test_semgrep_only_findings_still_count_as_candidates(self):
        # Original behaviour preserved: unattributed Semgrep findings still count
        # toward the two-candidate threshold.
        findings = [
            self._f(source="semgrep", location="src/A.java:1", cls="A", method="m", title="e1"),
            self._f(source="semgrep", location="src/B.java:2", cls="B", method="m", title="e2"),
            self._f(source="mobsf", title="dup-no-loc"),
        ]
        self.assertEqual(self._flagged_copy(findings), "ambiguous")

    def test_mobsf_semgrep_provenance_stays_excluded(self):
        findings = [
            self._f(sources=["mobsf", "semgrep"], location="src/A.java:1",
                    cls="A", method="m", title="e1"),
            self._f(source="mobsf", title="dup-no-loc"),
        ]
        self.assertNotEqual(self._flagged_copy(findings), "ambiguous",
                            "MobSF-only provenance must stay excluded from the candidate set")

    def test_mobsf_only_provenance_stays_excluded(self):
        findings = [
            self._f(source="mobsf", location="src/A.java:1", cls="A", method="m", title="e1"),
            self._f(source="mobsf", location="src/B.java:2", cls="B", method="m", title="e2"),
            self._f(source="mobsf", title="dup-no-loc"),
        ]
        self.assertNotEqual(self._flagged_copy(findings), "ambiguous",
                            "MobSF-only provenance must stay excluded from the candidate set")


# ---------------------------------------------------------------------------
# F-03 / F-04: redaction coverage gaps
# ---------------------------------------------------------------------------
class TestRedactionShapeCoverage(unittest.TestCase):
    def test_aws_secret_access_key_assignment_is_masked(self):
        for sample in (
            "AWS_SECRET_ACCESS_KEY = wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY",
            "aws_secret_access_key = abc123def456",
        ):
            red = C.redact(sample)
            self.assertIn("[REDACTED]", red, sample)
            self.assertNotIn("wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY", red)
            self.assertNotIn("abc123def456", red)

    def test_stripe_test_mode_keys_are_masked_like_live(self):
        for sample in ("sk_test_4eC39HqLyjWDarjtT1zdp7dc", "pk_test_TYooMQauvdEDq54NiTphI7jx"):
            red = C.redact(sample)
            self.assertIn("[REDACTED]", red, sample)

    def test_url_userinfo_password_is_masked(self):
        for sample, leaked in (
            ("https://alice:hunter2@api.example.com/v1", "hunter2"),
            ("jdbc:mysql://root:pa55word@db:3306/app", "pa55word"),
            ("redis://:s3cr3t-token@cache:6379/0", "s3cr3t-token"),
        ):
            red = C.redact(sample)
            self.assertNotIn(leaked, red, sample)
            self.assertIn("[REDACTED]@", red, sample)
        # Host, path and username stay readable; a port is not a credential.
        self.assertEqual(
            C.redact("https://alice:hunter2@api.example.com:8443/v1"),
            "https://alice:[REDACTED]@api.example.com:8443/v1",
        )
        self.assertEqual(C.redact("https://example.com:8443/x"), "https://example.com:8443/x")

    def test_url_query_secret_name_is_not_a_backtracking_bomb(self):
        # The trailing segment group used to overlap its own separator
        # (`(?:[-_.][A-Za-z0-9_.~-]*)*`), which makes `?key___…!` backtrack
        # exponentially: 26 deps took 5s and 30 took >80s, stalling every
        # redact() call in the pipeline.  The classes are now disjoint.
        import time

        worst = 0.0
        for n in (16, 24, 40, 80, 200):
            sample = "https://example.com/?key_" + "_" * n + "!"
            t0 = time.monotonic()
            C.redact(sample)
            worst = max(worst, time.monotonic() - t0)
        self.assertLess(worst, 1.0,
                        f"redaction of a boundary-hard parameter name took {worst:.2f}s")

    def test_url_query_credentials_are_masked_without_eating_siblings(self):
        for sample, leaked in (
            ("https://api.example.com/x?signature=abc123&x=1", "abc123"),
            ("https://api.example.com/x?key=abcdef123&alt=json", "abcdef123"),
            ("https://storage.example.com/f?X-Amz-Signature=deadbeef&X-Amz-Expires=60", "deadbeef"),
            ("https://api.example.com/cb#access_token=fragment-secret", "fragment-secret"),
        ):
            red = C.redact(sample)
            self.assertNotIn(leaked, red, sample)
            self.assertIn("[REDACTED]", red)
        # Sibling parameters survive the mask (value replaced, not the query).
        self.assertEqual(
            C.redact("https://api.example.com/x?signature=abc123&x=1"),
            "https://api.example.com/x?signature=[REDACTED]&x=1",
        )
        # Whole-segment matching: key-like substrings in benign names stay put.
        self.assertEqual(
            C.redact("https://api.example.com/?monkey=banana&keywords=weather"),
            "https://api.example.com/?monkey=banana&keywords=weather",
        )
        # Redaction is idempotent on an already-masked value.
        once = C.redact("https://alice:hunter2@host/x?key=abcdef")
        self.assertEqual(C.redact(once), once)


# ---------------------------------------------------------------------------
# DEFECT 1: a crashing semgrep must not masquerade as `ok` / 0 findings
# ---------------------------------------------------------------------------
class TestSemgrepCrashIsNotSilentSuccess(unittest.TestCase):
    def setUp(self):
        self._old_cfg = __import__("copy").deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work" / "com.example.app"
        (self.work / "jadx" / "sources" / "com" / "example").mkdir(parents=True)
        (self.work / "jadx" / "sources" / "com" / "example" / "Main.java").write_text("class Main {}\n")
        self.apk = self.root / "app.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("AndroidManifest.xml", b"dummy")
        self.rules_dir = self.root / "local_rules"
        self.rules_dir.mkdir()
        (self.rules_dir / "custom.yaml").write_text("rules: []\n")
        self.cfg = {
            "paths": {"work": str(self.root / "work")},
            "analyzers": {"semgrep": {"enabled": True, "rules_dir": "local_rules"}},
        }

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._old_cfg)
        self.td.cleanup()

    def test_exit1_with_no_output_is_error_not_ok(self):
        crash = subprocess.CompletedProcess(
            args=["semgrep"], returncode=1, stdout="",
            stderr="ModuleNotFoundError: No module named 'pkg_resources'",
        )
        with mock.patch.object(SG, "semgrep_bin", return_value="/usr/bin/semgrep"), \
                mock.patch.object(SG, "_run_semgrep", return_value=crash):
            with self.assertRaises(SG.SemgrepStageError) as ctx:
                SG.scan_apk(self.apk, cfg=self.cfg, workdir=self.work, _rules_root=self.root)
        self.assertEqual(ctx.exception.outcome, "error")

    def test_exit1_with_a_results_payload_still_succeeds(self):
        # Positive control: semgrep exits 1 when it *found* matches, so exit 1
        # with a written output payload must remain a successful scan.
        def _write(cmd, *, timeout, max_output_bytes=None, cfg=None):
            Path(cmd[cmd.index("--output") + 1]).write_text(
                json.dumps({"version": "1.0", "results": [], "errors": []}))
            return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="")

        with mock.patch.object(SG, "semgrep_bin", return_value="/usr/bin/semgrep"), \
                mock.patch.object(SG, "_run_semgrep", side_effect=_write):
            doc = SG.scan_apk(self.apk, cfg=self.cfg, workdir=self.work, _rules_root=self.root)
        self.assertEqual(doc["findings"], [])


# ---------------------------------------------------------------------------
# DEFECT 2: osv-scanner crash (exit 1, no JSON) is not a silent `ok`
# ---------------------------------------------------------------------------
class TestOsvScannerCrashIsNotSilentSuccess(unittest.TestCase):
    def test_exit1_with_no_output_is_error_not_ok(self):
        from lib import osv_scanner as OSV
        from lib import sbom as SB

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work" / "com.example.app"
            work.mkdir(parents=True)
            # Pre-write a minimal but valid CDX SBOM so export_sbom is skipped.
            C.write_json(work / SB.CDX_FILENAME, {
                "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [],
            })
            apk = root / "app.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", b"dummy")
            db_dir = root / "osvdb"
            db_dir.mkdir()
            (db_dir / "all.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            cfg = {
                "analyzers": {"osv_scanner": {
                    "enabled": True, "binary": "osv-scanner",
                    "offline_db_dir": str(db_dir), "max_db_bytes": 1 << 30,
                }},
            }
            crash = subprocess.CompletedProcess(
                args=["osv-scanner"], returncode=1, stdout="",
                stderr="OSV-scanner could not load database",
            )
            # Mock the binary resolver (as the Semgrep test mocks semgrep_bin)
            # so this stays hermetic: it must not depend on an *executable*
            # file living in a temp mount, which os.access(X_OK) reports False
            # for on a noexec filesystem and would surface as `unavailable`.
            with mock.patch.object(OSV, "osv_scanner_bin", return_value="/usr/bin/osv-scanner"), \
                    mock.patch.object(C, "run", return_value=crash):
                with self.assertRaises(OSV.OsvScannerStageError) as ctx:
                    OSV.scan_apk(apk, cfg=cfg, workdir=work)
            self.assertEqual(ctx.exception.outcome, "error")


# ---------------------------------------------------------------------------
# DEFECT 3: the recorded mitmproxy reason must be one coherent line, not a
# mid-traceback fragment with internal venv paths
# ---------------------------------------------------------------------------
class TestMitmproxyReasonIsCoherent(unittest.TestCase):
    def test_concise_error_tail_picks_exception_line_not_frame(self):
        stderr = (
            "Traceback (most recent call last):\n"
            '  File "/abs/.venv-analyzers/lib/python3.13/site-packages/OpenSSL/crypto.py",'
            " line 867, in X509Extension\n"
            '    _lib.GEN_EMAIL: "email",\n'
            "AttributeError: module 'lib' has no attribute 'GEN_EMAIL'\n"
        )
        tail = MP._concise_error_tail(stderr)
        self.assertIn("AttributeError", tail)
        self.assertNotIn("crypto.py", tail, "internal venv path must not leak into the reason")

    def test_concise_error_tail_never_returns_the_traceback_header(self):
        # A traceback whose terminal line carries no "error"/"exception" token
        # must surface that line, not the "Traceback (most recent call last):"
        # header (which carries no diagnostic at all).
        stderr = (
            "Traceback (most recent call last):\n"
            '  File "/abs/.venv/lib/x.py", line 10, in main\n'
            "SystemExit: port already in use\n"
        )
        self.assertEqual(MP._concise_error_tail(stderr), "SystemExit: port already in use")

    def test_concise_error_tail_keeps_error_line_mentioning_a_py_path(self):
        # Only traceback *frames* are skipped; a genuine exception line that
        # names a .py file is diagnostic and must be kept.
        stderr = (
            "Traceback (most recent call last):\n"
            '  File "/abs/addon.py", line 12\n'
            "SyntaxError: invalid syntax (addon.py, line 12)\n"
        )
        self.assertEqual(
            MP._concise_error_tail(stderr), "SyntaxError: invalid syntax (addon.py, line 12)")

    def test_classify_unchanged_outcomes(self):
        self.assertEqual(MP._classify_run_error("permission denied", "m").outcome, "unavailable")
        self.assertEqual(MP._classify_run_error("random boom", "m").outcome, "error")


# ---------------------------------------------------------------------------
# DEFECT 4: objection stdout diagnostic must not be dropped
# ---------------------------------------------------------------------------
class TestObjectionDiagnosticSurfaces(unittest.TestCase):
    def test_stdout_only_failure_cause_is_in_reason(self):
        def fake_popen(cmd, **kwargs):
            proc = mock.MagicMock()
            proc.stdout = io.BytesIO(b"Unable to find target application.\n")
            proc.stderr = io.BytesIO(b"")
            proc.wait.return_value = 1
            return proc

        with mock.patch("subprocess.Popen", side_effect=fake_popen):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx:
                OBJ._run_single_command(
                    ["objection", "-S", "emulator-5554", "-g", "com.x", "run", "env"],
                    timeout=5, max_output=10000, cfg={"analyzers": {"objection": {}}},
                )
        self.assertIn("Unable to find target application", str(ctx.exception))
        # A targeting error is not an availability/connection error.
        self.assertEqual(ctx.exception.outcome, "error")

    def test_idund_stderr_noise_does_not_mask_stdout_failure(self):
        def fake_popen(cmd, **kwargs):
            proc = mock.MagicMock()
            proc.stdout = io.BytesIO(b"Unable to find target application.\n")
            proc.stderr = io.BytesIO(
                b"Unable to start idund: frida-server connection refused\n"
            )
            proc.wait.return_value = 1
            return proc

        with mock.patch("subprocess.Popen", side_effect=fake_popen):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx:
                OBJ._run_single_command(
                    ["objection", "-S", "emulator-5554", "-n", "com.x", "run", "env"],
                    timeout=5, max_output=10000, cfg={"analyzers": {"objection": {}}},
                )
        self.assertIn("Unable to find target application", str(ctx.exception))
        self.assertNotIn("idund", str(ctx.exception))
        # Filtered idund noise containing unavailable tokens must not misclassify stdout targeting errors.
        self.assertEqual(ctx.exception.outcome, "error")

    def test_idund_only_stderr_with_empty_stdout_returns_empty_detail(self):
        self.assertEqual(
            OBJ._extract_cli_error_detail(
                "",
                "\x1b[33m12:34:56 Unable to start idund: Error creating directory /usr/bin/frida-abc\x1b[0m\n",
            ),
            "",
        )


# ---------------------------------------------------------------------------
# D1 / D6: `zap export --out` must be validated like every other path flag
# ---------------------------------------------------------------------------
class TestZapExportOutValidation(unittest.TestCase):
    def _args(self, **kw):
        from types import SimpleNamespace
        base = dict(cmd="zap", zap_action="export", apk=None, pkg=None, duration=None,
                    jobs=None, config=None, compare=None, bundle=None, out=None,
                    gadget_so=None, mobsf_action=None)
        base.update(kw)
        return SimpleNamespace(**base)

    def test_out_pointing_at_a_file_dies_not_tracebacks(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "afile"
            f.write_text("x")
            args = self._args(out=str(f), config=None, compare=None, bundle=None,
                              gadget_so=None, pkg=None)
            with mock.patch("lib.common.die", side_effect=SystemExit(2)):
                with self.assertRaises(SystemExit):
                    A._validate_cli_args(args)

    def test_out_empty_string_dies(self):
        args = self._args(out="", config=None, compare=None, bundle=None,
                          gadget_so=None, pkg=None)
        died = []
        with mock.patch("lib.common.die", side_effect=lambda m: died.append(m)):
            A._validate_cli_args(args)
        self.assertTrue(any("--out" in d for d in died), died)

    def test_out_behind_a_dangling_symlink_dies(self):
        # A dangling symlink does not exist() but still blocks mkdir(parents=
        # True); the probe must treat it as a blocking non-directory instead of
        # walking past it and letting zap.export() raise a raw FileExistsError.
        with tempfile.TemporaryDirectory() as td:
            link = Path(td) / "dangling"
            os.symlink(str(Path(td) / "nowhere"), str(link))
            self.assertFalse(link.exists(), "precondition: the symlink must dangle")
            self.assertTrue(link.is_symlink())
            args = self._args(out=str(link / "sub"), config=None, compare=None,
                              bundle=None, gadget_so=None, pkg=None)
            died = []
            with mock.patch("lib.common.die", side_effect=lambda m: died.append(m)):
                A._validate_cli_args(args)
            self.assertTrue(
                any("blocked by an existing non-directory" in d for d in died), died)


# ---------------------------------------------------------------------------
# D7: patch-gadget must reject a non-ELF "gadget .so" and an empty --host
# ---------------------------------------------------------------------------
class TestPatchGadgetValidation(unittest.TestCase):
    def _args(self, **kw):
        from types import SimpleNamespace
        base = dict(cmd="patch-gadget", apk=None, pkg=None, duration=None, jobs=None,
                    config=None, compare=None, bundle=None, out=None, zap_action=None,
                    gadget_so=None, host="127.0.0.1", port=27042, mobsf_action=None)
        base.update(kw)
        return SimpleNamespace(**base)

    def test_non_elf_gadget_so_dies(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "gadget.so"
            f.write_text("not an elf")
            args = self._args(gadget_so=str(f), host="127.0.0.1", port=27042,
                              config=None, compare=None, bundle=None, out=None,
                              zap_action=None, pkg=None, list=False, name=None, skip=None)
            died = []
            with mock.patch("lib.common.die", side_effect=lambda m: died.append(m)):
                A._validate_cli_args(args)
            self.assertTrue(any("ELF" in d for d in died), died)

    def test_empty_host_dies(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "gadget.so"
            f.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 40)
            args = self._args(gadget_so=str(f), host="", port=27042,
                              config=None, compare=None, bundle=None, out=None,
                              zap_action=None, pkg=None, list=False, name=None, skip=None)
            died = []
            with mock.patch("lib.common.die", side_effect=lambda m: died.append(m)):
                A._validate_cli_args(args)
            self.assertTrue(any("--host" in d for d in died), died)


# ---------------------------------------------------------------------------
# D2: an explicitly-named optional plugin that turns out `not_run` must say so
# ---------------------------------------------------------------------------
class TestPluginNotRunIsAnnounced(unittest.TestCase):
    def test_optional_plugin_not_run_logs_a_console_line(self):
        fake_runner = mock.MagicMock()
        fake_runner.run_plugin.return_value = {"status": "not_run", "reason": "analyst mode off"}
        manifest = {"name": "capa", "stage": "capa", "artefact": "findings.capa.json",
                    "analyst_mode": True}
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            apk.write_bytes(b"x")
            with mock.patch("lib.common.info") as m_info:
                A._run_optional_plugin_stage(
                    fake_runner, apk, cfg=C.Config({}), strict=False, manifest=manifest,
                )
            joined = " ".join(str(c.args[0]) for c in m_info.call_args_list)
            self.assertIn("not run", joined, "a gated optional plugin must announce it did not run")
            self.assertIn("capa", joined)


# ---------------------------------------------------------------------------
# D3: dynamic --platform ios on a non-.ipa target must refuse, not destroy
# the Android dynamic results with a false-clean iOS document
# ---------------------------------------------------------------------------
class TestDynamicPlatformIosRefusesAndroidApk(unittest.TestCase):
    def setUp(self):
        # A.main() is a whole-process driver: it re-loads config, replaces the
        # global C.CONFIG and sets SECAUDIT_WORK_DIR from --work-dir. Snapshot
        # both so this integration regression cannot leak state into the tests
        # that run after it (the suite is one test process).
        self._cfg_snapshot = dict(C.CONFIG)
        self._env_snapshot = os.environ.copy()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env_snapshot)
        C.CONFIG.clear()
        C.CONFIG.update(self._cfg_snapshot)

    def test_dynamic_platform_ios_on_apk_is_refused(self):
        apk = str(ROOT / "apks" / "sec-fixture-vuln.apk")
        self.assertTrue(Path(apk).is_file(), "vuln fixture must exist for this regression test")
        with tempfile.TemporaryDirectory() as td:
            argv = ["dynamic", "--apk", apk, "--platform", "ios",
                    "--work-dir", str(Path(td) / "work")]
            with self.assertRaises(SystemExit):
                A.main(argv)


# ---------------------------------------------------------------------------
# Engine robustness (closes the audit's flagged "PARTIAL" malformed-input gap
# for the archive-extraction surface): zip-slip / absolute / backslash members
# and spoofed-size (zip-bomb) entries must be rejected/bounded, never escape.
# ---------------------------------------------------------------------------
class TestArchiveExtractionRobustness(unittest.TestCase):
    """Pins the *existing* archive-extraction safety guards in ``lib/aab.py``
    (``_safe_zip_member``, ``_read_bounded_zip_entry``).  These helpers were not
    changed by this audit: they are regression coverage from the robustness
    sweep, so a future edit cannot silently reintroduce zip-slip or an
    unbounded read.  They are not "fixed behaviour" tests.
    """

    def setUp(self):
        # A.main() is a whole-process driver that re-loads config and replaces the
        # global C.CONFIG; snapshot it so this class cannot leak state downstream.
        self._cfg_snapshot = dict(C.CONFIG)
        self._env_snapshot = os.environ.copy()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env_snapshot)
        C.CONFIG.clear()
        C.CONFIG.update(self._cfg_snapshot)

    def test_safe_zip_member_rejects_hostile_names(self):
        from lib import aab as AAB
        for hostile in ("../evil.txt", "/etc/passwd", "a\\b\\evil", "", "..",
                        "base/../../escape"):
            self.assertFalse(AAB._safe_zip_member(hostile), hostile)
        for safe in ("normal/base/classes.dex", "META-INF/MANIFEST.MF"):
            self.assertTrue(AAB._safe_zip_member(safe), safe)

    def test_bounded_zip_entry_rejects_oversize_declared_entry(self):
        from lib import aab as AAB
        with tempfile.TemporaryDirectory() as td:
            # zipfile.writestr() normalises ZipInfo.file_size to len(data), so
            # this exercises the declared-size cap (header check), not the
            # streaming guard.
            bomb = Path(td) / "bomb.zip"
            with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.bin", b"\x00" * 2_000_000)
            with zipfile.ZipFile(bomb, "r") as zf:
                with self.assertRaises(ValueError):
                    AAB._read_bounded_zip_entry(zf, zf.getinfo("big.bin"), max_bytes=1_048_576)
            ok = Path(td) / "ok.zip"
            with zipfile.ZipFile(ok, "w") as zf:
                zf.writestr("a/classes.dex", b"dex\n")
            with zipfile.ZipFile(ok, "r") as zf:
                self.assertEqual(
                    AAB._read_bounded_zip_entry(zf, zf.getinfo("a/classes.dex"), 1 << 20), b"dex\n")

    def test_bounded_zip_entry_streaming_guard_defence_in_depth(self):
        # Unit-pins the chunk-counting guard itself. A real zipfile caps reads
        # at ZipInfo.file_size and then fails the CRC check, so this guard is
        # unreachable through a genuine archive; it is defence-in-depth against
        # a reader whose size accounting is bypassed, which is why it is driven
        # here with a stream that outgrows the declared size.
        from lib import aab as AAB

        class _FakeInfo:
            file_size = 10  # what the header claims
            filename = "big.bin"

        class _FakeZip:
            def open(self, info, mode="r"):
                return io.BytesIO(b"\x00" * 2_000_000)  # outgrows the claim

        with self.assertRaises(ValueError) as ctx:
            AAB._read_bounded_zip_entry(_FakeZip(), _FakeInfo(), max_bytes=1_048_576)
        self.assertIn("during decompression", str(ctx.exception))

    def test_lying_size_zip_cannot_yield_undeclared_bytes(self):
        # A crafted ZIP whose central directory lies about the entry size must
        # not make the reader return more bytes than it declared: Python's
        # zipfile caps the read at file_size and then rejects the CRC, so the
        # unbounded read never happens.
        import struct
        import zlib
        from lib import aab as AAB

        def lying_zip(path: Path, *, declared_size: int, payload: bytes) -> None:
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            comp = co.compress(payload) + co.flush()
            crc = zlib.crc32(payload) & 0xFFFFFFFF
            name = b"big.bin"
            lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, crc,
                              len(comp), declared_size, len(name), 0) + name
            cdh = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 8, 0, 0,
                              crc, len(comp), declared_size, len(name), 0, 0, 0, 0, 0, 0) + name
            cd_offset = len(lfh) + len(comp)
            eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cdh), cd_offset, 0)
            path.write_bytes(lfh + comp + cdh + eocd)

        with tempfile.TemporaryDirectory() as td:
            lying = Path(td) / "lying.zip"
            lying_zip(lying, declared_size=10, payload=b"\x00" * 2_000_000)
            with zipfile.ZipFile(lying, "r") as zf:
                info = zf.getinfo("big.bin")
                self.assertEqual(info.file_size, 10, "crafted zip must lie about its size")
                try:
                    data = AAB._read_bounded_zip_entry(zf, info, max_bytes=1_048_576)
                except ValueError:
                    data = None  # bounded by the guard
                except zipfile.BadZipFile:
                    data = None  # Python refused the undeclared bytes
            self.assertTrue(data is None or len(data) <= 10,
                            "a lying ZIP must never yield undeclared bytes")

    def test_static_on_garbage_apk_fails_cleanly_no_traceback(self):
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "garbage.apk"
            apk.write_bytes(b"not an apk at all")
            with mock.patch("sys.stderr", err):
                try:
                    A.main(["static", "--apk", str(apk),
                            "--work-dir", str(Path(td) / "work")])
                except SystemExit:
                    pass
        self.assertNotIn("Traceback", err.getvalue(),
                         "a malformed APK must be handled, not raise a traceback")

    def test_apkid_norm_member_name_strips_host_dir(self):
        from lib import apkid as AK

        with tempfile.TemporaryDirectory() as td:
            sample_apk = Path(td) / "apks" / "target.apk"
            self.assertEqual(
                AK._norm_member_name(str(sample_apk), apk_name="target.apk"),
                "target.apk",
            )
            self.assertEqual(
                AK._norm_member_name(f"{sample_apk}!classes2.dex", apk_name="target.apk"),
                "classes2.dex",
            )


if __name__ == "__main__":
    unittest.main()
