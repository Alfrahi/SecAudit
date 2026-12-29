"""Unit tests for baseline suppression CRUD helpers and ``sec-audit suppress`` CLI."""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_AUDIT = _ROOT / "audit"
if str(_AUDIT) not in sys.path:
    sys.path.insert(0, str(_AUDIT))

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import report_baseline as RB  # noqa: E402


def _capture(fn, *args, **kwargs) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*args, **kwargs)
    return rc, buf.getvalue()


class TestBaselineSuppressionManagement(unittest.TestCase):
    """Tests for ``validate_suppression_entry``, CRUD helpers, and ``suppress`` CLI."""

    def test_validate_suppression_entry_checks_required_fields_and_dates(self):
        self.assertEqual(
            C.validate_suppression_entry({
                "finding_id": "0123456789abcdef",
                "rule_id": "CRYPTO-ECB",
                "reason": "accepted legacy test",
                "date": "2026-12-29",
                "expires": "2027-06-01",
            }, known_rules={"CRYPTO-ECB"}),
            [],
        )
        self.assertTrue(C.validate_suppression_entry("not-a-dict"))
        self.assertTrue(C.validate_suppression_entry({"reason": "missing scope"}))
        self.assertTrue(C.validate_suppression_entry({"rule_id": "CRYPTO-ECB", "reason": "   "}))
        self.assertTrue(C.validate_suppression_entry({
            "rule_id": "CRYPTO-ECB", "reason": "bad date", "expires": "2026-99-99"
        }))
        self.assertTrue(C.validate_suppression_entry({
            "rule_id": "CRYPTO-ECBB", "reason": "typo rule"
        }, known_rules={"CRYPTO-ECB"}))

    def test_add_list_remove_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            bp = Path(td) / "baseline.json"
            added = RB.add_suppression(
                bp,
                finding_id="0123456789abcdef",
                rule_id="CRYPTO-ECB",
                package="com.example.app",
                reason="accepted risk",
                by="sec-lead",
                expires="2099-01-01",
                date="2026-12-29",
            )
            self.assertEqual(added["rule_id"], "CRYPTO-ECB")
            self.assertEqual(len(RB.list_suppressions(bp)), 1)
            self.assertEqual(RB.validate_baseline_file(bp), [])
            # Duplicate entry rejected.
            with self.assertRaises(ValueError):
                RB.add_suppression(
                    bp,
                    finding_id="0123456789abcdef",
                    rule_id="CRYPTO-ECB",
                    package="com.example.app",
                    reason="duplicate",
                )
            self.assertEqual(RB.remove_suppression(bp, finding_id="0123456789abcdef", package="com.wrong"), 0)
            self.assertEqual(RB.remove_suppression(bp, finding_id="0123456789abcdef"), 1)
            self.assertEqual(RB.list_suppressions(bp), [])

    def test_remove_by_rule_id_and_package_filter(self):
        with tempfile.TemporaryDirectory() as td:
            bp = Path(td) / "baseline.json"
            RB.add_suppression(bp, rule_id="CRYPTO-ECB", package="com.a", reason="r1", finding_id="1111111111111111")
            RB.add_suppression(bp, rule_id="CRYPTO-ECB", package="com.b", reason="r2", finding_id="2222222222222222")
            self.assertEqual(RB.remove_suppression(bp, rule_id="CRYPTO-ECB", package="com.a"), 1)
            remaining = RB.list_suppressions(bp)
            self.assertEqual(len(remaining), 1)
            self.assertEqual(remaining[0]["package"], "com.b")
            with self.assertRaises(ValueError):
                RB.remove_suppression(bp)

    def test_validate_baseline_file_flags_missing_reason_and_corrupt_json(self):
        with tempfile.TemporaryDirectory() as td:
            bp = Path(td) / "baseline.json"
            bp.write_text(json.dumps({
                "version": 2,
                "suppressions": [{
                    "finding_id": "0123456789abcdef",
                    "rule_id": "CRYPTO-ECB",
                    "entity": {"id": "com.example.Foo", "type": "class"},
                    "date": "not-a-date",
                }],
            }), encoding="utf-8")
            issues = RB.validate_baseline_file(bp)
            self.assertTrue(any("reason" in i for i in issues))
            self.assertTrue(any("invalid date" in i for i in issues))
            # Dict-form entity duplicate detection.
            with self.assertRaises(ValueError):
                RB.add_suppression(bp, finding_id="0123456789abcdef", rule_id="CRYPTO-ECB", entity="com.example.Foo", reason="dup")
            missing = Path(td) / "does-not-exist.json"
            with self.assertRaises(ValueError):
                RB.validate_baseline_file(missing, must_exist=True)
            bp.write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(ValueError):
                RB.validate_baseline_file(bp)

    def test_refuses_symlinked_baseline_file(self):
        with tempfile.TemporaryDirectory() as td:
            real = Path(td) / "real.json"
            real.write_text(json.dumps({"version": 2, "suppressions": []}), encoding="utf-8")
            link = Path(td) / "link.json"
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                RB.list_suppressions(link)
            with self.assertRaises(ValueError):
                RB.add_suppression(link, rule_id="CRYPTO-ECB", reason="no")

    def test_cli_suppress_parser_global_position(self):
        p = CLI.build_parser()
        a1 = p.parse_args(["--strict", "suppress", "list"])
        a2 = p.parse_args(["suppress", "list", "--strict"])
        self.assertEqual(a1.cmd, "suppress")
        self.assertEqual(a1.suppress_action, "list")
        self.assertTrue(a1.strict)
        self.assertTrue(a2.strict)

    def test_cli_suppress_lifecycle(self):
        p = CLI.build_parser()
        with tempfile.TemporaryDirectory() as td:
            bp = Path(td) / "baseline.json"
            add_args = p.parse_args([
                "suppress", "add", "--file", str(bp),
                "--finding-id", "0123456789abcdef",
                "--rule-id", "CRYPTO-ECB",
                "--package", "com.example.demo",
                "--reason", "approved exception",
                "--expires", "2099-01-01",
            ])
            rc, _ = _capture(CLI._run_suppress, add_args)
            self.assertEqual(rc, 0)
            val_args = p.parse_args(["suppress", "validate", "--file", str(bp)])
            rc, _ = _capture(CLI._run_suppress, val_args)
            self.assertEqual(rc, 0)
            ls_args = p.parse_args(["suppress", "list", "--file", str(bp)])
            rc, out = _capture(CLI._run_suppress, ls_args)
            self.assertEqual(rc, 0)
            self.assertIn("0123456789abcdef", out)
            rm_args = p.parse_args([
                "suppress", "remove", "--file", str(bp),
                "--finding-id", "0123456789abcdef",
            ])
            rc, _ = _capture(CLI._run_suppress, rm_args)
            self.assertEqual(rc, 0)
            rc, _ = _capture(CLI._run_suppress, rm_args)
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
