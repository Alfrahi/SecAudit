"""Direct unit tests for split report_* and static_* modules and facade invariants."""
from __future__ import annotations

import ast
import importlib
import json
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

from lib import common as C  # noqa: E402
from lib import report as R  # noqa: E402
from lib import report_arbitrate  # noqa: E402
from lib import report_baseline  # noqa: E402
from lib import report_common  # noqa: E402
from lib import report_load  # noqa: E402
from lib import report_render  # noqa: E402
from lib import report_score  # noqa: E402
from lib import static as S  # noqa: E402
from lib import static_analyse  # noqa: E402
from lib import static_common  # noqa: E402
from lib import static_decode  # noqa: E402
from lib import static_manifest  # noqa: E402
from lib import static_scan_code  # noqa: E402
from lib import static_scan_native  # noqa: E402
from lib import static_scan_resources  # noqa: E402
from lib import static_scan_smali  # noqa: E402


def _public_top_level_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not node.name.startswith("_"):
                names.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and not t.id.startswith("_"):
                    names.add(t.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if not node.target.id.startswith("_"):
                names.add(node.target.id)
    return names


class TestFacadeSurfaceInvariants(unittest.TestCase):
    """Ensure split module exports and monkeypatch seams remain intact on both facades."""

    def test_report_facade_surface_invariant(self):
        for name in R.__all__:
            self.assertTrue(hasattr(R, name), f"report.__all__ entry missing from module: {name}")
        pub_names: set[str] = set()
        for sub in sorted((AUDIT_DIR / "lib").glob("report_*.py")):
            pub_names |= _public_top_level_names(sub)
        for name in sorted(pub_names):
            self.assertTrue(hasattr(R, name), f"public report symbol missing from facade: {name}")
            self.assertIn(name, R.__all__, f"public report symbol missing from __all__: {name}")

    def test_static_facade_surface_invariant(self):
        for name in S.__all__:
            self.assertTrue(hasattr(S, name), f"static.__all__ entry missing from module: {name}")
        pub_names: set[str] = set()
        for sub in sorted((AUDIT_DIR / "lib").glob("static_*.py")):
            pub_names |= _public_top_level_names(sub)
        for name in sorted(pub_names):
            self.assertTrue(hasattr(S, name), f"public static symbol missing from facade: {name}")
            self.assertIn(name, S.__all__, f"public static symbol missing from __all__: {name}")


class TestSplitReportModules(unittest.TestCase):
    """Direct unit tests for report_{common,baseline,arbitrate,load,score,render}."""

    def test_report_common_helpers(self):
        self.assertEqual(report_common._clean_cell("a|b`c\nd"), "a\\|b'c d")
        self.assertEqual(report_common._format_weight(1.0), "1.0")
        self.assertEqual(report_common._format_weight(0.75), "0.75")
        self.assertEqual(report_common._occurrence_count({"occurrences": 3}), 3)

    def test_report_baseline_and_arbitrate(self):
        findings = [
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "confirmed", "source": "static"},
        ]
        entries = [{"rule_id": "CRYPTO-ECB", "reason": "accepted"}]
        with mock.patch.object(report_baseline, "load_baseline", return_value=entries):
            report_baseline.apply_baseline(findings, package="com.example.app", cfg={})
        self.assertTrue(findings[0].get("suppressed"))

        arb_findings = [{
            "rule_id": "NET-CLEARTEXT",
            "severity": "high",
            "confidence": "likely",
            "source": "static",
            "location": "Net.java:10",
        }]
        obs = [{
            "category": "network",
            "status": "not_observed",
            "detail": "TLS only",
            "rule_id": "NET-CLEARTEXT",
        }]
        report_arbitrate.apply_arbitration(arb_findings, obs, cfg={"report": {"dynamic_arbitration": True}})
        self.assertIsInstance(report_arbitrate._arbitration_section(arb_findings), str)

    def test_report_load_backfill_and_all_rejected_warning(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            slug_dir = work / "com.example.bad"
            slug_dir.mkdir(parents=True)
            C.write_json(slug_dir / "inventory.json", {"package": "com.example.bad"})
            C.write_json(slug_dir / "static.json", {"findings": ["not-a-dict"]})
            with mock.patch.object(C, "warn") as m_warn:
                loaded = report_load.load_findings("com.example.bad", cfg={"paths": {"work": str(work)}})
            self.assertEqual(loaded, [])
            self.assertTrue(any("all 1 finding(s)" in str(call.args[0]) for call in m_warn.call_args_list))

        item = report_load._backfill_metadata({"rule_id": "DYN-PRIV-SMS"})
        self.assertTrue(item.get("remediation"))
        self.assertTrue(item.get("verify"))

    def test_report_score_and_render(self):
        items = [
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "confirmed", "source": "static"},
            {"rule_id": "PRIV-DEVICE-ID", "severity": "medium", "confidence": "potential", "source": "static"},
        ]
        primary, leads, refuted = report_score.partition_app_findings(items, include_potential=False)
        self.assertEqual(len(primary), 1)
        self.assertEqual(len(leads), 1)
        self.assertEqual(refuted, [])
        score, rating = report_score._score(items, include_potential=False, cfg={})
        self.assertLess(score, 100)
        self.assertTrue(rating)

        md = report_render.render_markdown(items)
        js = json.loads(report_render.render_json(items))
        sarif = json.loads(report_render.render_sarif(items))
        html_doc = report_render.render_html(items)
        self.assertIn("CRYPTO-ECB", md)
        self.assertIn("findings", js)
        self.assertIn("runs", sarif)
        self.assertIn("<html", html_doc.lower())


class TestSplitStaticModules(unittest.TestCase):
    """Direct unit tests for static_{common,decode,manifest,scan_*,analyse}."""

    def test_static_common_and_decode_helpers(self):
        cls_name, method, smali = static_common._extract_java_kotlin_context(
            "package com.demo;\nclass Foo { void bar() { x(); } }", 42, "Foo.java"
        )
        self.assertEqual(cls_name, "com.demo.Foo")
        self.assertEqual(method, "bar")
        self.assertEqual(smali, "Lcom/demo/Foo;")

        with tempfile.TemporaryDirectory() as td:
            jdir = Path(td) / "jadx" / "sources"
            jdir.mkdir(parents=True)
            (jdir / "Err.java").write_text("/* JADX ERROR: failed */", encoding="utf-8")
            self.assertEqual(static_decode._has_jadx_errors([jdir / "Err.java"], ""), 1)

    def test_static_manifest_and_code_and_smali_and_native(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "assets" / "flutter_assets").mkdir(parents=True)
            (root / "AndroidManifest.xml").write_text(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo">'
                '<application android:debuggable="true"/></manifest>',
                encoding="utf-8",
            )
            md = static_manifest.parse_manifest(root / "AndroidManifest.xml")
            self.assertEqual(md["package_attr"], "com.demo")
            self.assertEqual(static_manifest.detect_framework(root)["name"], "flutter")
            m_findings = static_manifest.manifest_findings(md, [], None)
            self.assertTrue(any(f.rule_id == "MANIFEST-DEBUGGABLE" for f in m_findings))

            src = root / "src"
            src.mkdir()
            (src / "Crypto.java").write_text(
                'package com.demo;\nclass Crypto { void f() { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }\n',
                encoding="utf-8",
            )
            self.assertTrue(any(f.rule_id == "CRYPTO-ECB" for f in static_scan_code.scan_code(src, app_package="com.demo")))

            sm = root / "smali" / "com" / "demo"
            sm.mkdir(parents=True)
            (sm / "S.smali").write_text(
                '.class public Lcom/demo/S;\n.method public f()V\nconst-string v0, "MD5"\nreturn-void\n.end method\n',
                encoding="utf-8",
            )
            self.assertTrue(any(f.rule_id == "CRYPTO-LEGACY" for f in static_scan_smali.scan_smali(root / "smali", app_package="com.demo")))

            cov = {}
            self.assertEqual(static_scan_native.scan_native(root / "no-libs", coverage=cov), [])
            self.assertTrue(cov["native_scan"]["no_library_dir"])

    def test_static_scan_resources_secret_shapes(self):
        with tempfile.TemporaryDirectory() as td:
            ap = Path(td)
            raw_dir = ap / "res" / "raw"
            raw_dir.mkdir(parents=True)
            fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
            (raw_dir / "secrets.txt").write_text(
                "aws_key=AKIAIOSFODNN7EXAMPLE\n"
                "slack=https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX\n"
                "-----BEGIN RSA PRIVATE KEY-----\n"
                f"jwt={fake_jwt}\n",
                encoding="utf-8",
            )
            res_findings = static_scan_resources.scan_resources(ap)
            rids = {f.rule_id for f in res_findings}
            self.assertIn("SECRET-AWS-KEY", rids)
            self.assertIn("SECRET-SLACK-WEBHOOK", rids)
            self.assertIn("SECRET-PRIVATEKEY", rids)
            self.assertIn("SECRET-JWT-TOKEN", rids)

    def test_static_analyse_cache_integrity_rejections(self):
        with tempfile.TemporaryDirectory() as td:
            cache_root = Path(td) / "cache"
            cache_key = "a" * 64
            entry = cache_root / cache_key
            entry.mkdir(parents=True)
            base_kw = dict(
                cache_root=cache_root,
                cache_key=cache_key,
                apk_sha256="b" * 64,
                tool_versions={"apktool": "1.0", "jadx": "1.0"},
                analyzer_ver="v1",
            )

            # 1. Corrupt meta.json -> invalidated and removed
            (entry / "meta.json").write_text("{bad json", encoding="utf-8")
            self.assertIsNone(static_analyse._lookup_and_restore_cache(**base_kw))
            self.assertFalse(entry.exists())

            # 2. Missing required artefact_hashes keys -> invalidated
            entry.mkdir(parents=True)
            C._atomic_write_json(entry / "meta.json", {
                "apk_sha256": "b" * 64,
                "tool_versions": {"apktool": "1.0", "jadx": "1.0"},
                "analyzer_version": "v1",
                "artefact_hashes": {},
            })
            self.assertIsNone(static_analyse._lookup_and_restore_cache(**base_kw))
            self.assertFalse(entry.exists())

            # 3. Symlinked cached artefact -> invalidated
            entry.mkdir(parents=True)
            outside = Path(td) / "outside.json"
            outside.write_text('{"findings": []}', encoding="utf-8")
            (entry / "static.json").symlink_to(outside)
            (entry / "tree.sha256").write_text("{}", encoding="utf-8")
            C._atomic_write_json(entry / "meta.json", {
                "apk_sha256": "b" * 64,
                "tool_versions": {"apktool": "1.0", "jadx": "1.0"},
                "analyzer_version": "v1",
                "artefact_hashes": {
                    "static.json": C.sha256_file(outside),
                    "tree.sha256": C.sha256_file(entry / "tree.sha256"),
                },
            })
            self.assertIsNone(static_analyse._lookup_and_restore_cache(**base_kw))
            self.assertFalse(entry.exists())

            # 4. Missing cached apktool tree when has_apktool=True -> invalidated
            entry.mkdir(parents=True)
            (entry / "static.json").write_text('{"findings": []}', encoding="utf-8")
            (entry / "tree.sha256").write_text("{}", encoding="utf-8")
            C._atomic_write_json(entry / "meta.json", {
                "apk_sha256": "b" * 64,
                "tool_versions": {"apktool": "1.0", "jadx": "1.0"},
                "analyzer_version": "v1",
                "has_apktool": True,
                "artefact_hashes": {
                    "static.json": C.sha256_file(entry / "static.json"),
                    "tree.sha256": C.sha256_file(entry / "tree.sha256"),
                },
            })
            self.assertIsNone(static_analyse._lookup_and_restore_cache(**base_kw))
            self.assertFalse(entry.exists())

            # 5. Corrupt static.json structure -> invalidated
            entry.mkdir(parents=True)
            (entry / "static.json").write_text('{"findings": "not-a-list"}', encoding="utf-8")
            (entry / "tree.sha256").write_text("{}", encoding="utf-8")
            C._atomic_write_json(entry / "meta.json", {
                "apk_sha256": "b" * 64,
                "tool_versions": {"apktool": "1.0", "jadx": "1.0"},
                "analyzer_version": "v1",
                "artefact_hashes": {
                    "static.json": C.sha256_file(entry / "static.json"),
                    "tree.sha256": C.sha256_file(entry / "tree.sha256"),
                },
            })
            self.assertIsNone(static_analyse._lookup_and_restore_cache(**base_kw))
            self.assertFalse(entry.exists())


class TestCommonFacadeSurfaceInvariants(unittest.TestCase):
    """Ensure the split common/ implementation still loads through one facade."""

    def test_common_facade_surface_invariant(self):
        for name in C.__all__:
            self.assertTrue(hasattr(C, name), f"common.__all__ entry missing from facade: {name}")
        pub_names: set[str] = set()
        for sub in sorted((AUDIT_DIR / "lib" / "common").glob("*.py")):
            if sub.name == "__init__.py":
                continue
            pub_names |= _public_top_level_names(sub)
        for name in sorted(pub_names):
            self.assertTrue(hasattr(C, name), f"public common symbol missing from facade: {name}")
            self.assertIn(name, C.__all__, f"public common symbol missing from __all__: {name}")

    def test_common_facade_reexports_identities(self):
        modules = tuple(
            importlib.import_module(f"lib.common.{name}")
            for name in (
                "baseline", "cache", "config", "exec", "log", "misc",
                "paths", "redact", "stage", "tools",
            )
        )
        for sub in modules:
            for name in _public_top_level_names(
                AUDIT_DIR / "lib" / "common" / f"{sub.__name__.split('.')[-1]}.py"
            ):
                facade_value = getattr(C, name)
                owner_value = getattr(sub, name)
                if callable(facade_value) or isinstance(facade_value, type):
                    self.assertIs(
                        facade_value,
                        owner_value,
                        f"{name} was re-bound rather than re-exported from {sub.__name__}",
                    )


if __name__ == "__main__":
    unittest.main()
