"""Tests for the component/permission reachability graph and WebView trust-boundary analyzer."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import jsonschema

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import report as R  # noqa: E402
from lib import report_load as RL  # noqa: E402
from lib import rules_manifest as RM  # noqa: E402
from lib import static as S  # noqa: E402
from lib import static_common as SC  # noqa: E402
from lib import static_graph as SG  # noqa: E402
from lib import static_webview as SW  # noqa: E402


def _write_tree(base: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


class TestComponentPermissionGraph(unittest.TestCase):
    """Component/permission inheritance, deep links, provider paths, and PendingIntent chains."""

    def setUp(self):
        self.old_cfg = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_cfg

    def test_application_permission_inheritance_and_protection_levels(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.app">\n'
                    '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                    '  <permission android:name="com.demo.app.SIG_PERM" android:protectionLevel="signature"/>\n'
                    '  <permission android:name="com.demo.app.OPEN_PERM" android:protectionLevel="normal"/>\n'
                    '  <application android:permission="com.demo.app.SIG_PERM">\n'
                    '    <activity android:name=".MainActivity" android:exported="true">\n'
                    '      <intent-filter>\n'
                    '        <action android:name="android.intent.action.MAIN"/>\n'
                    '        <category android:name="android.intent.category.LAUNCHER"/>\n'
                    '      </intent-filter>\n'
                    '    </activity>\n'
                    '    <provider android:name=".InternalDocsProvider" '
                    'android:authorities="com.demo.app.docs" android:exported="true" '
                    'android:grantUriPermissions="true">\n'
                    '      <meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:value="@xml/fp_paths"/>\n'
                    '    </provider>\n'
                    '    <service android:name=".WeakService" android:exported="true" '
                    'android:permission="com.demo.app.OPEN_PERM"/>\n'
                    '    <receiver android:name=".PrivReceiver" android:exported="false"/>\n'
                    '  </application>\n'
                    '</manifest>\n'
                ),
                "res/xml/fp_paths.xml": '<paths><root-path name="all" path="."/></paths>',
            })
            src.mkdir(parents=True)

            md = S.parse_manifest(ap / "AndroidManifest.xml")
            mf_findings = S.manifest_findings(md, [], src)
            no_perm_targets = [
                f.extra.get("component") for f in mf_findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"
            ]
            # Inherited <application android:permission> guards InternalDocsProvider
            self.assertNotIn(".InternalDocsProvider", no_perm_targets)
            self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-PROVIDER-PATH" for f in mf_findings))

            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            by_name = {c["name"]: c for c in graph["components"]}
            self.assertEqual(by_name[".InternalDocsProvider"]["reachability"], "same_signer")
            self.assertEqual(by_name[".InternalDocsProvider"]["inherited_permission"], "com.demo.app.SIG_PERM")
            self.assertEqual(by_name[".WeakService"]["reachability"], "weak_permission_guarded")
            self.assertEqual(by_name[".PrivReceiver"]["reachability"], "internal")
            self.assertEqual(graph["unresolved_edges"], [])

            chains = SG.graph_findings(md, graph=graph)
            self.assertFalse(any(f.rule_id == "CHAIN-EXPORTED-PROVIDER-TRAVERSAL" for f in chains))

    def test_exported_provider_traversal_and_openfile_chain(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.vuln">\n'
                    '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                    '  <application>\n'
                    '    <provider android:name=".TraversalProvider" '
                    'android:authorities="com.demo.vuln.files" android:exported="true" '
                    'android:grantUriPermissions="true">\n'
                    '      <meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:value="@xml/file_paths"/>\n'
                    '    </provider>\n'
                    '  </application>\n'
                    '</manifest>\n'
                ),
                "res/xml/file_paths.xml": '<paths><external-path name="ext" path=""/></paths>',
            })
            _write_tree(src, {
                "com/demo/vuln/TraversalProvider.java": (
                    "package com.demo.vuln;\n"
                    "import android.os.ParcelFileDescriptor;\n"
                    "import java.io.File;\n"
                    "public class TraversalProvider {\n"
                    "  public ParcelFileDescriptor openFile(Uri uri, String mode) {\n"
                    "    File f = new File(\"/data/local/tmp\", uri.getPath());\n"
                    "    return null;\n"
                    "  }\n"
                    "}\n"
                ),
            })
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            chains = SG.graph_findings(md, graph=graph)
            trav = [f for f in chains if f.rule_id == "CHAIN-EXPORTED-PROVIDER-TRAVERSAL"]
            self.assertEqual(len(trav), 1)
            self.assertEqual(trav[0].severity, "high")
            self.assertEqual(trav[0].confidence, "likely")
            self.assertEqual(trav[0].reachability, "any_app")
            self.assertGreaterEqual(len(trav[0].extra.get("code_flows") or []), 2)

    def test_pendingintent_hijack_chain_is_likely_and_respects_mitigations(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.pi">\n'
                    '  <application><activity android:name=".VulnAct" android:exported="true"/></application>\n'
                    '</manifest>\n'
                ),
            })
            _write_tree(src, {
                "com/demo/pi/VulnAct.java": (
                    "package com.demo.pi;\n"
                    "import android.app.PendingIntent;\n"
                    "import android.content.Intent;\n"
                    "class VulnAct {\n"
                    "  void bad() {\n"
                    "    Intent base = new Intent();\n"
                    "    PendingIntent.getActivity(this, 0, base, PendingIntent.FLAG_MUTABLE);\n"
                    "  }\n"
                    "  void safeImmutable() {\n"
                    "    Intent base = new Intent();\n"
                    "    PendingIntent.getActivity(this, 0, base, PendingIntent.FLAG_IMMUTABLE);\n"
                    "  }\n"
                    "  void safeExplicit() {\n"
                    "    Intent base = new Intent(this, TargetActivity.class);\n"
                    "    PendingIntent.getActivity(this, 0, base, PendingIntent.FLAG_MUTABLE);\n"
                    "  }\n"
                    "}\n"
                ),
            })
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            chains = SG.graph_findings(md, graph=graph)
            pi_findings = [f for f in chains if f.rule_id == "CHAIN-PENDINGINTENT-HIJACK"]
            self.assertEqual(len(pi_findings), 1)
            self.assertEqual(pi_findings[0].confidence, "likely")
            self.assertEqual(pi_findings[0].extra.get("occurrences"), 1)

    def test_pendingintent_unknown_owner_reachability_is_unknown(self):
        """A PendingIntent whose class maps to no manifest component has an
        unknown code owner; any-app reachability must not be invented, and
        per-occurrence reachability survives aggregation."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.piowner">\n'
                    '  <application>'
                    '<activity android:name=".KnownAct" android:exported="false"/>'
                    '</application>\n'
                    '</manifest>\n'
                ),
            })
            # PiHelper is not a manifest component: its owner is unknown.
            # KnownAct is a real (internal) component with the same defect.
            _write_tree(src, {
                "com/demo/piowner/PiHelper.java": (
                    "package com.demo.piowner;\n"
                    "import android.app.PendingIntent;\n"
                    "import android.content.Intent;\n"
                    "class PiHelper {\n"
                    "  static void fire() {\n"
                    "    PendingIntent.getBroadcast(null, 0, new Intent(), PendingIntent.FLAG_MUTABLE);\n"
                    "  }\n"
                    "}\n"
                ),
                "com/demo/piowner/KnownAct.java": (
                    "package com.demo.piowner;\n"
                    "import android.app.PendingIntent;\n"
                    "import android.content.Intent;\n"
                    "class KnownAct {\n"
                    "  void fire() {\n"
                    "    PendingIntent.getBroadcast(null, 0, new Intent(), PendingIntent.FLAG_MUTABLE);\n"
                    "  }\n"
                    "}\n"
                ),
            })
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            chains = [c for c in graph["chains"] if c["rule_id"] == "CHAIN-PENDINGINTENT-HIJACK"]
            by_cls = {c["cls"]: c for c in chains}
            self.assertEqual(by_cls["com.demo.piowner.PiHelper"]["reachability"], "unknown")
            self.assertEqual(by_cls["com.demo.piowner.KnownAct"]["reachability"], "internal")

            findings = SG.graph_findings(md, graph=graph)
            pi_finding = next(f for f in findings if f.rule_id == "CHAIN-PENDINGINTENT-HIJACK")
            # Mixed per-occurrence reachability: the grouped verdict is the
            # most-exposed observed value, and every location keeps its own.
            self.assertEqual(pi_finding.reachability, "unknown")
            locs = pi_finding.extra["locations"]
            by_loc = {ln["cls"]: ln for ln in locs}
            self.assertEqual(by_loc["com.demo.piowner.PiHelper"]["reachability"], "unknown")
            self.assertEqual(by_loc["com.demo.piowner.KnownAct"]["reachability"], "internal")
            self.assertIn("per-occurrence reachability", pi_finding.evidence)
            self.assertNotIn("any_app", pi_finding.evidence)
            # Component annotation must not re-label the mixed group with the
            # first member's component verdict.
            SG.annotate_component_reachability(findings, graph)
            self.assertEqual(pi_finding.reachability, "unknown")

    def test_pendingintent_uniform_unknown_group_reachability(self):
        """Occurrences whose owners are all unknown keep reachability unknown
        end to end — never silently re-labelled as any-app."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.piu">\n'
                    '  <application/>'
                    '</manifest>\n'
                ),
            })
            _write_tree(src, {
                "com/demo/piu/PiUtil.java": (
                    "package com.demo.piu;\n"
                    "import android.app.PendingIntent;\n"
                    "import android.content.Intent;\n"
                    "class PiUtil {\n"
                    "  static void a() { PendingIntent.getActivity(null, 0, new Intent(), PendingIntent.FLAG_MUTABLE); }\n"
                    "  static void b() { PendingIntent.getService(null, 0, new Intent(), PendingIntent.FLAG_MUTABLE); }\n"
                    "}\n"
                ),
            })
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            finding = next(
                f for f in SG.graph_findings(md, graph=graph)
                if f.rule_id == "CHAIN-PENDINGINTENT-HIJACK"
            )
            self.assertEqual(finding.reachability, "unknown")
            self.assertTrue(all(
                ln["reachability"] == "unknown" for ln in finding.extra["locations"]
            ))

    def test_applinks_local_assetlinks_and_method_scoped_helper_extras(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.links">\n'
                    '  <application>\n'
                    '    <activity android:name=".DeepActivity" android:exported="true">\n'
                    '      <intent-filter android:autoVerify="true">\n'
                    '        <action android:name="android.intent.action.VIEW"/>\n'
                    '        <category android:name="android.intent.category.DEFAULT"/>\n'
                    '        <category android:name="android.intent.category.BROWSABLE"/>\n'
                    '        <data android:scheme="https" android:host="app.example.com" android:pathPrefix="/open"/>\n'
                    '      </intent-filter>\n'
                    '    </activity>\n'
                    '    <service android:name=".WorkerService" android:exported="true"/>\n'
                    '  </application>\n'
                    '</manifest>\n'
                ),
                "assets/.well-known/assetlinks.json": json.dumps([
                    {"relation": ["delegate_permission/common.handle_all_urls"], "target": {"namespace": "android_app", "package_name": "com.demo.links"}}
                ]),
            })
            _write_tree(src, {
                "com/demo/links/DeepActivity.java": (
                    "package com.demo.links;\n"
                    "class DeepActivity { void onCreate() { new Helper().handleDeep(); } }\n"
                ),
                "com/demo/links/WorkerService.java": (
                    "package com.demo.links;\n"
                    "class WorkerService { void onStart() { new Helper().unrelatedMethod(); } }\n"
                ),
                "com/demo/links/Helper.java": (
                    "package com.demo.links;\n"
                    "class Helper {\n"
                    '  void handleDeep() { getIntent().getStringExtra("redirect_url"); }\n'
                    "  void unrelatedMethod() {}\n"
                    "}\n"
                ),
            })
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            by_name = {c["name"]: c for c in graph["components"]}
            self.assertEqual(by_name[".DeepActivity"]["applinks"][0]["status"], "verified_local")
            self.assertEqual(by_name[".DeepActivity"]["consumes_extras"], ["redirect_url"])
            # Unrelated Helper method must NOT bleed handleDeep's extras into WorkerService
            self.assertEqual(by_name[".WorkerService"]["consumes_extras"], [])

    def test_assetlinks_requires_a_url_handling_relation(self):
        """A matching package name alone must not report App Links as verified."""
        manifest = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.links">\n'
            '  <uses-sdk android:targetSdkVersion="34"/>\n'
            '  <application>\n'
            '    <activity android:name=".Deep" android:exported="true">\n'
            '      <intent-filter android:autoVerify="true">\n'
            '        <action android:name="android.intent.action.VIEW"/>\n'
            '        <category android:name="android.intent.category.BROWSABLE"/>\n'
            '        <data android:scheme="https" android:host="app.example.com"/>\n'
            '      </intent-filter>\n'
            '    </activity>\n'
            '  </application>\n'
            '</manifest>\n'
        )
        # (statement, expected status)
        cases = (
            # Correct: relation grants URL handling.
            (
                [{"relation": ["delegate_permission/common.handle_all_urls"],
                  "target": {"namespace": "android_app", "package_name": "com.demo.links"}}],
                "verified_local",
            ),
            # Package matches but the relation only grants credentials.
            (
                [{"relation": ["delegate_permission/common.get_login_creds"],
                  "target": {"namespace": "android_app", "package_name": "com.demo.links"}}],
                "local_assetlinks_no_url_relation",
            ),
            # Package matches, relation is fine, but no relation list at all.
            (
                [{"target": {"namespace": "android_app", "package_name": "com.demo.links"}}],
                "local_assetlinks_no_url_relation",
            ),
            # Relation grants URL handling but the web target excludes the host.
            (
                [{"relation": ["delegate_permission/common.handle_all_urls"],
                  "target": {"namespace": "android_app", "package_name": "com.demo.links"}},
                 {"relation": ["delegate_permission/common.handle_all_urls"],
                  "target": {"namespace": "web", "site": "https://other.example.org"}}],
                "local_assetlinks_no_url_relation",
            ),
        )
        for statement, expected in cases:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                ap = root / "apktool"
                src = root / "jadx"
                _write_tree(ap, {
                    "AndroidManifest.xml": manifest,
                    "assets/.well-known/assetlinks.json": json.dumps(statement),
                })
                src.mkdir(parents=True)
                md = S.parse_manifest(ap / "AndroidManifest.xml")
                graph = SG.build_component_graph(md, ap=ap, java_src=src)
                status = graph["components"][0]["applinks"][0]["status"]
                self.assertEqual(status, expected, json.dumps(statement))
                al = graph["assetlinks"]
                self.assertTrue(al["present"])
                self.assertEqual(al["packages"], ["com.demo.links"])
                # The counted "unverified App Links" summary includes the new status.
                if expected != "verified_local":
                    self.assertEqual(graph["summary"]["applinks_unverified"], 1)

    def test_assetlinks_hosts_are_collected_from_web_targets(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.links"/>\n'
                ),
                "assets/.well-known/assetlinks.json": json.dumps([
                    {"relation": ["delegate_permission/common.handle_all_urls"],
                     "target": {"namespace": "web", "site": "https://App.Example.com/"}},
                    {"relation": ["delegate_permission/common.handle_all_urls"],
                     "target": {"namespace": "android_app", "package_name": "com.demo.links"}},
                ]),
            })
            al = SG._read_local_assetlinks(ap)
            self.assertEqual(al["hosts"], ["app.example.com"])
            self.assertEqual(al["packages"], ["com.demo.links"])
            self.assertEqual(al["relations"], ["delegate_permission/common.handle_all_urls"])

    def test_assetlinks_mismatch_finding_uses_stored_path_and_local_consistency_note(self):
        """The bundled assetlinks file is stored under ``path``; the mismatch
        finding must locate it there, carry ``likely`` (never ``confirmed`` —
        the hosted statement and signer check were not performed), keep the
        rule's default severity, and say its evidence is local consistency
        only, never platform verification."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.otherapp">\n'
                    '  <application>\n'
                    '    <activity android:name=".Deep" android:exported="true">\n'
                    '      <intent-filter android:autoVerify="true">\n'
                    '        <action android:name="android.intent.action.VIEW"/>\n'
                    '        <category android:name="android.intent.category.BROWSABLE"/>\n'
                    '        <data android:scheme="https" android:host="app.example.com"/>\n'
                    '      </intent-filter>\n'
                    '    </activity>\n'
                    '  </application>\n'
                    '</manifest>\n'
                ),
                # Statement names a different package: a local mismatch.
                "assets/.well-known/assetlinks.json": json.dumps([
                    {"relation": ["delegate_permission/common.handle_all_urls"],
                     "target": {"namespace": "android_app", "package_name": "com.other.app"}},
                ]),
            })
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap)
            self.assertEqual(graph["assetlinks"]["path"], "assets/.well-known/assetlinks.json")
            findings = SG.graph_findings(md, graph=graph)
            al_finding = next(f for f in findings if f.rule_id == "MANIFEST-APPLINK-MISMATCH")
            self.assertEqual(al_finding.location, "assets/.well-known/assetlinks.json")
            self.assertEqual(al_finding.confidence, "likely")
            self.assertEqual(al_finding.severity, "medium")
            self.assertIn("local_assetlinks_mismatch", al_finding.evidence)
            self.assertIn("verified locally only", al_finding.evidence)
            self.assertIn("hosted statement", al_finding.evidence)
            self.assertIn("was not retrieved", al_finding.evidence)
            self.assertIn("verify-app-links", al_finding.evidence)

    def test_unresolved_edges_and_graph_caps(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.broken">\n'
                    '  <application>\n'
                    '    <activity-alias android:name=".GhostAlias" android:targetActivity=".MissingActivity" android:exported="true"/>\n'
                    '    <activity android:name=".GatedActivity" android:exported="true" android:permission="com.demo.broken.UNDECLARED"/>\n'
                    '    <provider android:name=".MissingPathsProvider" android:authorities="com.demo.broken.p" android:exported="true">\n'
                    '      <meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:value="@xml/missing_paths"/>\n'
                    '    </provider>\n'
                    '  </application>\n'
                    '</manifest>\n'
                ),
            })
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap)
            kinds = {e["kind"] for e in graph["unresolved_edges"]}
            self.assertEqual(
                kinds,
                {"missing_target_activity", "undeclared_permission", "missing_fileprovider_paths_xml"},
            )
            capped = SG.build_component_graph(md, ap=ap, cfg={"scan": {"graph_max_nodes": 1, "graph_max_edges": 1}})
            self.assertTrue(capped["summary"]["truncated"])
            self.assertEqual(len(capped["components"]), 1)
            self.assertLessEqual(len(capped["edges"]), 1)

    def test_multiple_classes_in_one_file_are_attributed_to_their_owner(self):
        """A file's IPC facts belong to the class that physically contains them.

        ``primary_cls`` is the file's *first* class declaration, so attributing
        every match to it moves one sibling class's IPC surface onto another.
        """
        src_java = (
            "package com.demo.multi;\n"
            "import android.content.Intent;\n"
            "class Helper { }\n"
            "class Dashboard {\n"
            "  void onResume(Object ctx) {\n"
            "    Intent i = new Intent();\n"
            "    String t = i.getStringExtra(\"admin_token\");\n"
            "  }\n"
            "}\n"
        )
        src_kt = (
            "package com.demo.multi\n"
            "import android.content.Intent\n"
            "class Other { fun peek(i: Intent) { i.getStringExtra(\"owner_id\") } }\n"
            "class Screen { fun idle() {} }\n"
        )
        for rel, text, consumer, bystander, key in (
            ("com/demo/multi/Dashboard.java", src_java, ".Dashboard", ".Helper", "admin_token"),
            ("com/demo/multi/Screen.kt", src_kt, ".Other", ".Screen", "owner_id"),
        ):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                ap = root / "apktool"
                src = root / "jadx"
                _write_tree(ap, {
                    "AndroidManifest.xml": (
                        '<?xml version="1.0" encoding="utf-8"?>\n'
                        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.multi">\n'
                        '  <uses-sdk android:targetSdkVersion="34"/>\n'
                        '  <application>\n'
                        f'    <activity android:name="{bystander}" android:exported="true"/>\n'
                        f'    <activity android:name="{consumer}" android:exported="true"/>\n'
                        '  </application>\n'
                        '</manifest>\n'
                    ),
                })
                (src / Path(rel).parent).mkdir(parents=True, exist_ok=True)
                (src / rel).write_text(text, encoding="utf-8")
                md = S.parse_manifest(ap / "AndroidManifest.xml")
                graph = SG.build_component_graph(md, ap=ap, java_src=src)
                by_name = {c["name"]: c for c in graph["components"]}
                self.assertEqual(by_name[consumer]["consumes_extras"], [key], rel)
                self.assertEqual(by_name[bystander]["consumes_extras"], [], rel)

    def test_openfile_facts_follow_the_declaring_class(self):
        """openFile() canonicalization is decided per class, never per file."""
        provider_src = (
            "package com.demo.of;\n"
            "import android.content.ContentProvider;\n"
            "import android.net.Uri;\n"
            "import android.os.ParcelFileDescriptor;\n"
            "import java.io.File;\n"
            "class Sibling {\n"
            "  ParcelFileDescriptor openFile(Uri uri, String mode) {\n"
            "    return open(new File(\"/data/local/tmp\", uri.getPath()));\n"
            "  }\n"
            "  ParcelFileDescriptor open(File f) { return null; }\n"
            "}\n"
            "public class RealProvider extends ContentProvider {\n"
            "  @Override public ParcelFileDescriptor openFile(Uri uri, String mode) {\n"
            "    File base = new File(getContext().getFilesDir(), \"docs\");\n"
            "    File f = new File(base, uri.getLastPathSegment()).getCanonicalFile();\n"
            "    return open(f);\n"
            "  }\n"
            "  @Override public boolean onCreate() { return true; }\n"
            "  @Override public android.database.Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; }\n"
            "  @Override public Uri insert(Uri u, android.content.ContentValues v) { return null; }\n"
            "  @Override public int update(Uri u, android.content.ContentValues v, String s, String[] a) { return 0; }\n"
            "  @Override public int delete(Uri u, String s, String[] a) { return 0; }\n"
            "  @Override public String getType(Uri u) { return null; }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.of">\n'
                    '  <uses-sdk android:targetSdkVersion="34"/>\n'
                    '  <application>\n'
                    '    <provider android:name=".RealProvider" android:authorities="com.demo.of.p" '
                    'android:exported="true" android:grantUriPermissions="true"/>\n'
                    '    <activity android:name=".Sibling" android:exported="true"/>\n'
                    '  </application>\n'
                    '</manifest>\n'
                ),
            })
            (src / "com/demo/of").mkdir(parents=True)
            (src / "com/demo/of/RealProvider.java").write_text(provider_src, encoding="utf-8")
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            by_name = {c["name"]: c for c in graph["components"]}
            # The provider's own canonicalizing body wins, and the line number
            # is the provider's declaration, not its sibling's.
            self.assertTrue(by_name[".RealProvider"]["open_file"]["present"])
            self.assertTrue(by_name[".RealProvider"]["open_file"]["canonicalized"])
            self.assertEqual(by_name[".RealProvider"]["open_file"]["line"], 13)
            # The sibling's unsafe body is recorded against the sibling alone.
            self.assertTrue(by_name[".Sibling"]["open_file"]["present"])
            self.assertFalse(by_name[".Sibling"]["open_file"]["canonicalized"])
            self.assertEqual(by_name[".Sibling"]["open_file"]["line"], 7)

    def test_chain_findings_fold_overlapping_base_rule_occurrences(self):
        """CHAIN-PENDINGINTENT-HIJACK supersedes IPC-PENDING-MUTABLE at the same call site."""
        src = (
            "package com.demo.fold;\n"
            "import android.app.PendingIntent;\n"
            "import android.content.Intent;\n"
            "class Sender {\n"
            "  void unsafe(android.content.Context ctx) {\n"
            "    Intent i = new Intent();\n"
            "    PendingIntent.getBroadcast(ctx, 0, i, PendingIntent.FLAG_MUTABLE);\n"
            "  }\n"
            "  void safe(android.content.Context ctx) {\n"
            "    Intent j = new Intent(Sender.class);\n"
            "    PendingIntent.getBroadcast(ctx, 0, j, PendingIntent.FLAG_MUTABLE);\n"
            "  }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src_dir = root / "jadx"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.fold">\n'
                    '  <uses-sdk android:targetSdkVersion="34"/>\n'
                    '  <application><activity android:name=".A" android:exported="true"/></application>\n'
                    '</manifest>\n'
                ),
            })
            (src_dir / "com/demo/fold").mkdir(parents=True)
            (src_dir / "com/demo/fold/Sender.java").write_text(src, encoding="utf-8")
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src_dir)
            webview_model = SW.analyze_webview_surfaces(
                src_dir, app_package="com.demo.fold", component_graph=graph
            )
            base = {
                f.rule_id: f
                for f in S.scan_code(src_dir, app_package="com.demo.fold", webview_model=webview_model)
            }
            self.assertIn("IPC-PENDING-MUTABLE", base)
            self.assertEqual(base["IPC-PENDING-MUTABLE"].extra.get("occurrences"), 2)
            findings = list(base.values()) + S.graph_findings(md, graph=graph, cfg=C.CONFIG)
            self.assertIn("CHAIN-PENDINGINTENT-HIJACK", {f.rule_id for f in findings})
            S._fold_chain_overlaps(findings, graph)

            by_id = {f.rule_id: f for f in findings}
            self.assertIn("CHAIN-PENDINGINTENT-HIJACK", by_id)
            self.assertIn("IPC-PENDING-MUTABLE", by_id)
            # The chained call site is reported once, by the chain rule.
            self.assertEqual(by_id["IPC-PENDING-MUTABLE"].extra.get("occurrences"), 1)
            self.assertEqual(
                [(ln.get("file"), ln.get("line")) for ln in by_id["IPC-PENDING-MUTABLE"].extra["locations"]],
                [("com/demo/fold/Sender.java", 11)],
            )
            # No location is reported by both rules.
            chained = {(ln.get("file"), ln.get("line")) for ln in by_id["CHAIN-PENDINGINTENT-HIJACK"].extra["locations"]}
            for loc in by_id["IPC-PENDING-MUTABLE"].extra["locations"]:
                self.assertNotIn((loc.get("file"), loc.get("line")), chained)

    def test_fold_drops_base_rule_when_every_occurrence_is_chained(self):
        """A fully chained mutable PendingIntent leaves only the chain finding."""
        src = (
            "package com.demo.full;\n"
            "import android.app.PendingIntent;\n"
            "import android.content.Intent;\n"
            "class Sender {\n"
            "  void send(android.content.Context ctx) {\n"
            "    Intent i = new Intent();\n"
            "    PendingIntent.getBroadcast(ctx, 0, i, PendingIntent.FLAG_MUTABLE);\n"
            "  }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src_dir = root / "jadx"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.full">\n'
                    '  <uses-sdk android:targetSdkVersion="34"/>\n'
                    '  <application><activity android:name=".A" android:exported="true"/></application>\n'
                    '</manifest>\n'
                ),
            })
            (src_dir / "com/demo/full").mkdir(parents=True)
            (src_dir / "com/demo/full/Sender.java").write_text(src, encoding="utf-8")
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src_dir)
            base = {
                f.rule_id: f
                for f in S.scan_code(src_dir, app_package="com.demo.full")
            }
            findings = list(base.values()) + S.graph_findings(md, graph=graph, cfg=C.CONFIG)
            self.assertIn("IPC-PENDING-MUTABLE", {f.rule_id for f in findings})
            S._fold_chain_overlaps(findings, graph)
            ids = {f.rule_id for f in findings}
            self.assertIn("CHAIN-PENDINGINTENT-HIJACK", ids)
            self.assertNotIn("IPC-PENDING-MUTABLE", ids)

    def test_smali_handler_facts_cover_multi_dex_roots_with_prefix(self):
        """Every smali_classesN root feeds handler facts, with prefixes intact.

        A multi-dex apktool tree decodes later dexes into smali_classes2/
        and beyond; scanning only smali/ made classes jadx could not
        decompile vanish from the graph entirely.  Reported file/location
        paths must keep the smali-root prefix so graph-derived locations
        match the apktool-relative form the smali rule scanner reports.
        """
        smali2 = (
            ".class public Lcom/demo/late/LateSender;\n"
            ".super Ljava/lang/Object;\n"
            ".method public send(Landroid/content/Context;)V\n"
            "    .locals 4\n"
            "    new-instance v0, Landroid/content/Intent;\n"
            "    invoke-direct {v0}, Landroid/content/Intent;-><init>()V\n"
            "    const/4 v2, 0x0\n"
            "    const/high16 v3, 0x2000000\n"
            "    invoke-static {p0, v2, v0, v3}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;\n"
            "    return-void\n"
            ".end method\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.mt">\n'
                    '  <uses-sdk android:targetSdkVersion="34"/>\n'
                    '  <application><activity android:name=".A" android:exported="true"/></application>\n'
                    '</manifest>\n'
                ),
                "smali/com/demo/keep/Keeper.smali": (
                    ".class public Lcom/demo/keep/Keeper;\n"
                    ".super Ljava/lang/Object;\n"
                ),
                "smali_classes2/com/demo/late/LateSender.smali": smali2,
            })
            facts, pis = SG._scan_smali_handler_facts([ap / "smali", ap / "smali_classes2"])
            self.assertIn("com.demo.keep.Keeper", facts)
            self.assertIn("com.demo.late.LateSender", facts)
            self.assertEqual(
                [p["file"] for p in pis],
                ["smali_classes2/com/demo/late/LateSender.smali"])
            self.assertTrue(pis[0]["location"].startswith("smali_classes2/"))
            # A single root still works (backward-compatible call form).
            facts1, pis1 = SG._scan_smali_handler_facts(ap / "smali_classes2")
            self.assertEqual(
                [p["file"] for p in pis1],
                ["smali_classes2/com/demo/late/LateSender.smali"])
            # build_component_graph discovers every root from the apktool tree.
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=None)
            self.assertEqual(
                [p["file"] for p in graph.get("pending_intents", [])],
                ["smali_classes2/com/demo/late/LateSender.smali"])
            self.assertIn(
                "CHAIN-PENDINGINTENT-HIJACK",
                {c["rule_id"] for c in graph.get("chains", [])})

    def test_fold_keeps_base_rule_when_location_sample_is_truncated(self):
        """Dropping the base rule requires a complete location sample.

        `locations` is capped at the evidence-locations cap: when every
        SAMPLED location is chain-covered but `occurrences` exceeds the
        sample, the un-sampled tail was never verified against the chain
        rule — dropping the finding would hide it.  The base finding stays
        with the covered sample folded out and the residual count noted in
        the evidence; a complete sample still drops outright.
        """
        covered = [{"file": f"com/demo/A{i}.java", "line": i + 1} for i in range(15)]
        chain = RM.Finding(
            rule_id="CHAIN-PENDINGINTENT-HIJACK", title="t", severity="high",
            masvs="MASVS-PLATFORM-3", confidence="likely", evidence="e",
            location="com/demo/A0.java:1", snippet="s",
            description="d", impact="d", remediation="r", verify="v",
            extra={"occurrences": 15, "locations": covered},
        )

        def mk_base(occ: int, locs: list[dict]) -> RM.Finding:
            return RM.Finding(
                rule_id="IPC-PENDING-MUTABLE", title="t", severity="medium",
                masvs="MASVS-PLATFORM-3", confidence="potential",
                evidence=SC._occurrence_prose(occ, len({ln["file"] for ln in locs})),
                location=f"{locs[0]['file']}:{locs[0]['line']}", snippet="s",
                description="d", impact="d", remediation="r", verify="v",
                extra={"occurrences": occ, "locations": list(locs)},
            )

        # Truncated sample: 20 occurrences, 15 sampled, all chain-covered.
        base = mk_base(20, covered)
        findings = [base, chain]
        S._fold_chain_overlaps(findings, {})
        self.assertIn("IPC-PENDING-MUTABLE", {f.rule_id for f in findings})
        self.assertEqual(base.extra["occurrences"], 5)
        self.assertEqual(base.extra["locations"], [])
        self.assertIn("5 occurrence(s) beyond the reported location sample", base.evidence)
        # A qualifier after the occurrence lead-in (test/mock marker) survives
        # the evidence rewrite.
        base_marked = mk_base(20, covered)
        base_marked.evidence += "; test/mock source path"
        base_marked.extra["test_code"] = True
        findings_marked = [base_marked, chain]
        S._fold_chain_overlaps(findings_marked, {})
        self.assertIn(
            "5 occurrence(s) beyond the reported location sample "
            "(sampled sites are chain-covered); test/mock source path",
            base_marked.evidence)
        # Boundary: a complete sample (occurrences == len(locations)) drops.
        base_complete = mk_base(15, covered)
        findings2 = [base_complete, chain]
        S._fold_chain_overlaps(findings2, {})
        self.assertNotIn("IPC-PENDING-MUTABLE", {f.rule_id for f in findings2})

    def test_partial_smali_merge_recomputes_evidence_prose(self):
        """The merged finding's occurrence prose must match its counts.

        The partial-smali merge adds smali occurrences and re-caps the
        location list; without recomputing the evidence lead-in it kept
        reading "2 occurrence(s) across 1 file(s)" above an
        "Occurrences: 3" extra.  Non-merged smali findings pass through
        for the caller to append.
        """
        jadx = RM.Finding(
            rule_id="IPC-PENDING-MUTABLE", title="t", severity="medium",
            masvs="MASVS-PLATFORM-3", confidence="potential",
            evidence="2 occurrence(s) across 1 file(s)",
            location="com/demo/A.java:1", snippet="s",
            description="d", impact="d", remediation="r", verify="v",
            extra={"occurrences": 2, "locations": [
                {"file": "com/demo/A.java", "line": 1},
                {"file": "com/demo/A.java", "line": 9},
            ]},
        )
        smali = RM.Finding(
            rule_id="IPC-PENDING-MUTABLE", title="t", severity="medium",
            masvs="MASVS-PLATFORM-3", confidence="potential",
            evidence="1 occurrence(s) in smali",
            location="smali/com/demo/A.smali:7", snippet="s",
            description="d", impact="d", remediation="r", verify="v",
            extra={"occurrences": 1, "locations": [
                {"file": "smali/com/demo/A.smali", "line": 7},
            ]},
        )
        passed = S._merge_partial_smali([jadx], [smali])
        self.assertEqual(passed, [])
        self.assertEqual(jadx.extra["occurrences"], 3)
        self.assertEqual(jadx.evidence, "3 occurrence(s) across 2 file(s)")
        self.assertEqual(len(jadx.extra["locations"]), 3)
        # The merged file count never drops below what the jadx prose stated:
        # that count was exact for the uncapped jadx hit list, while the
        # merged location sample may be capped.
        jadx2 = RM.Finding(
            rule_id="IPC-PENDING-MUTABLE", title="t", severity="medium",
            masvs="MASVS-PLATFORM-3", confidence="potential",
            evidence="2 occurrence(s) across 5 file(s)",
            location="com/demo/A.java:1", snippet="s",
            description="d", impact="d", remediation="r", verify="v",
            extra={"occurrences": 2, "locations": [
                {"file": "com/demo/A.java", "line": 1},
                {"file": "com/demo/B.java", "line": 9},
            ]},
        )
        smali2 = RM.Finding(
            rule_id="IPC-PENDING-MUTABLE", title="t", severity="medium",
            masvs="MASVS-PLATFORM-3", confidence="potential",
            evidence="1 occurrence(s) in smali",
            location="smali/com/demo/C.smali:7", snippet="s",
            description="d", impact="d", remediation="r", verify="v",
            extra={"occurrences": 1, "locations": [
                {"file": "smali/com/demo/C.smali", "line": 7},
            ]},
        )
        S._merge_partial_smali([jadx2], [smali2])
        self.assertEqual(jadx2.extra["occurrences"], 3)
        self.assertEqual(jadx2.evidence, "3 occurrence(s) across 5 file(s)")
        other = RM.Finding(
            rule_id="CRYPTO-ECB", title="t", severity="high",
            masvs="MASVS-CRYPTO-1", confidence="likely",
            evidence="e", location="x", snippet="s",
            description="d", impact="d", remediation="r", verify="v",
        )
        self.assertEqual(S._merge_partial_smali([], [other]), [other])

    def test_pipeline_folds_chain_rule_after_code_findings_exist(self):
        """_fold_chain_overlaps must run after scan_code, not before it.

        The graph and the WebView model are built earlier in the pipeline (so
        scan_code can be handed the model), which means the base rule's code
        findings are only in `findings` once scan_code has returned. Folding
        before that point silently does nothing.
        """
        import lib.inventory as INV

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            # _analyse_apk_impl reads the decoded/decompiled trees from
            # work/<slug>/{apktool,jadx/sources}, so plant them there.
            slug_dir = work / "com.demo.e2e"
            apktool = slug_dir / "apktool"
            jadx = slug_dir / "jadx"
            apktool.mkdir(parents=True)
            jadx.mkdir(parents=True)
            (apktool / "AndroidManifest.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.e2e">\n'
                '  <uses-sdk android:targetSdkVersion="34"/>\n'
                '  <application><activity android:name=".A" android:exported="true"/></application>\n'
                '</manifest>\n',
                encoding="utf-8",
            )
            src_root = jadx / "sources" / "com" / "demo" / "e2e"
            src_root.mkdir(parents=True)
            (src_root / "Sender.java").write_text(
                "package com.demo.e2e;\n"
                "import android.app.PendingIntent;\n"
                "import android.content.Intent;\n"
                "class Sender {\n"
                "  void unsafe(android.content.Context ctx) {\n"
                "    Intent i = new Intent();\n"
                "    PendingIntent.getBroadcast(ctx, 0, i, PendingIntent.FLAG_MUTABLE);\n"
                "  }\n"
                "  void safe(android.content.Context ctx) {\n"
                "    Intent j = new Intent(Sender.class);\n"
                "    PendingIntent.getBroadcast(ctx, 0, j, PendingIntent.FLAG_MUTABLE);\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            apk = root / "demo.apk"
            apk.write_bytes(b"PK\x03\x04")

            cfg = {
                "paths": {"work": str(work)},
                "cache": {"enabled": False},
                "budgets": {"static": 1800.0},
            }
            inv = {"package": "com.demo.e2e", "cert": {}, "badging": {}}
            with mock.patch.object(S, "decode", return_value=apktool), \
                 mock.patch.object(S, "decompile", return_value=jadx), \
                 mock.patch.object(INV, "inventory", return_value=inv):
                res = S.analyse_apk(apk, cfg=cfg, skip_decompile=True)

            by_id = {f["rule_id"]: f for f in res["findings"]}
            self.assertIn("CHAIN-PENDINGINTENT-HIJACK", by_id)
            self.assertIn("IPC-PENDING-MUTABLE", by_id)
            # The chained call site is not reported twice.
            ipc = by_id["IPC-PENDING-MUTABLE"]
            chained = {
                (ln.get("file"), ln.get("line"))
                for ln in by_id["CHAIN-PENDINGINTENT-HIJACK"].get("locations") or []
            }
            for loc in ipc.get("locations") or []:
                self.assertNotIn((loc.get("file"), loc.get("line")), chained)
            self.assertEqual(ipc.get("occurrences"), 1)
            self.assertEqual(by_id["CHAIN-PENDINGINTENT-HIJACK"]["severity"], "high")
            self.assertEqual(by_id["CHAIN-PENDINGINTENT-HIJACK"]["confidence"], "likely")


class TestWebViewTrustBoundary(unittest.TestCase):
    """WebView URL origin classification, bridge calibration, and dynamic corroboration."""

    def test_url_origin_classification(self):
        self.assertEqual(SW.classify_webview_url('"file:///android_asset/help.html"')[0], "local_asset")
        self.assertEqual(
            SW.classify_webview_url('"https://appassets.androidplatform.net/assets/app.html"', has_asset_loader=True)[0],
            "local_asset",
        )
        self.assertEqual(SW.classify_webview_url('"https://api.example.com/portal"')[0], "remote_https")
        self.assertEqual(SW.classify_webview_url('"http://legacy.example.com"')[0], "remote_http")
        self.assertEqual(SW.classify_webview_url('"file:///data/data/pkg/secret.html"')[0], "file_uri")
        self.assertEqual(SW.classify_webview_url('"content://com.other/item"')[0], "content_uri")
        self.assertEqual(SW.classify_webview_url('getIntent().getStringExtra("url")')[0], "dynamic_untrusted")
        self.assertEqual(SW.classify_webview_url('targetUrl', intent_vars={"targetUrl"})[0], "dynamic_untrusted")

    def test_uri_parse_unwrap_is_linear_on_long_unterminated_expr(self):
        self.assertEqual(
            SW.classify_webview_url('Uri.parse("https://api.example.com/portal")')[0], "remote_https"
        )
        self.assertEqual(
            SW.classify_webview_url('Uri.parse("file:///android_asset/help.html")')[0], "local_asset"
        )
        self.assertEqual(
            SW.classify_webview_url('Uri.parse( "javascript:alert(1)" )')[0], "javascript_or_data"
        )
        short = SW.classify_webview_url('Uri.parse("' + "a" * 20)[0]
        expr = 'Uri.parse("' + "a" * 10055
        t0 = time.perf_counter()
        result = SW.classify_webview_url(expr)[0]
        elapsed = time.perf_counter() - t0
        self.assertEqual(result, short)
        self.assertLess(elapsed, 0.050, f"Uri.parse classification took {elapsed:.3f}s")

    def test_local_asset_only_bridge_downgraded_not_high_severity(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/local/LocalHelpActivity.java": (
                    "package com.demo.local;\n"
                    "import android.webkit.WebView;\n"
                    "class LocalHelpActivity {\n"
                    "  void init(WebView wv) {\n"
                    "    // wv.loadUrl(\"https://commented-out.example.com\");\n"
                    "    wv.getSettings().setJavaScriptEnabled(true);\n"
                    "    wv.addJavascriptInterface(new LocalBridge(), \"localApi\");\n"
                    "    wv.loadUrl(\"file:///android_asset/help.html\");\n"
                    "  }\n"
                    "}\n"
                ),
            })
            findings = S.scan_code(src, app_package="com.demo.local")
            bridge = [f for f in findings if f.rule_id == "WEB-JS-BRIDGE"]
            self.assertEqual(len(bridge), 1)
            self.assertEqual(bridge[0].severity, "low")
            self.assertEqual(bridge[0].confidence, "potential")
            self.assertEqual(bridge[0].extra.get("trust_boundary"), "trusted_local_only")
            self.assertNotIn("high", {f.severity for f in findings if f.rule_id == "WEB-JS-BRIDGE"})

    def test_same_file_classes_keep_their_own_trust_boundary(self):
        """A hardened bridge class must not inherit a sibling class's remote URL.

        WebView facts are collected per class: with both classes in one file,
        the local-only bridge stays trusted_local_only (downgraded) while the
        sibling that loads a remote URL escalates — the per-file model
        attributed everything to the first class and escalated both.
        """
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/wvsplit/WebViewSplit.java": (
                    "package com.demo.wvsplit;\n"
                    "import android.webkit.WebView;\n"
                    "import androidx.webkit.WebViewAssetLoader;\n"
                    "class HardenedSplit {\n"
                    "  void init(WebView wv) {\n"
                    "    WebViewAssetLoader loader = new WebViewAssetLoader.Builder().build();\n"
                    "    wv.addJavascriptInterface(new SplitBridge(), \"splitApi\");\n"
                    "    wv.loadUrl(\"https://appassets.androidplatform.net/assets/index.html\");\n"
                    "  }\n"
                    "}\n"
                    "class RemoteSplit {\n"
                    "  void open(WebView wv) {\n"
                    "    wv.addJavascriptInterface(new SplitBridge2(), \"remoteApi\");\n"
                    "    wv.loadUrl(\"https://evil.example.test/render\");\n"
                    "  }\n"
                    "}\n"
                ),
            })
            wv_model = SW.analyze_webview_surfaces(src, app_package="com.demo.wvsplit")
            by_cls = wv_model["by_class"]
            self.assertEqual(
                sorted(by_cls.keys()),
                ["com.demo.wvsplit.HardenedSplit", "com.demo.wvsplit.RemoteSplit"],
            )
            hard = by_cls["com.demo.wvsplit.HardenedSplit"]
            remote = by_cls["com.demo.wvsplit.RemoteSplit"]
            self.assertEqual(hard["verdict"], "trusted_local_only")
            self.assertEqual(remote["verdict"], "remote_or_untrusted_to_bridge")
            self.assertEqual(
                [ld["origin_class"] for ld in remote["loads"]],
                ["remote_https"],
            )
            self.assertEqual(hard["loads"][0]["origin_class"], "local_asset")

            # scan_code merges same-rule occurrences into one finding spanning
            # both classes, so its annotation is honestly the worst verdict of
            # the classes its locations actually span.
            merged = next(
                f for f in S.scan_code(src, app_package="com.demo.wvsplit", webview_model=wv_model)
                if f.rule_id == "WEB-JS-BRIDGE"
            )
            self.assertEqual(merged.confidence, "likely")
            self.assertEqual(
                merged.extra.get("trust_boundary"), "remote_or_untrusted_to_bridge",
            )

            # The regression itself: a finding anchored only in the hardened
            # class must NOT inherit the sibling's remote URL — no escalation,
            # and the trusted_local_only downgrade applies.
            probe_base = {
                "rule_id": "WEB-JS-BRIDGE",
                "title": "JS bridge exposed",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": "MASVS-PLATFORM-2",
                "location": "com/demo/wvsplit/WebViewSplit.java:7",
                "evidence": "addJavascriptInterface call site",
                "source": "static",
            }
            hard_probe = dict(probe_base, cls="com.demo.wvsplit.HardenedSplit")
            out = SW.annotate_webview_findings([hard_probe], wv_model)[0]
            self.assertEqual(out["trust_boundary"], "trusted_local_only")
            self.assertEqual(out["severity"], "low")
            self.assertEqual(out["confidence"], "potential")
            self.assertIn("[trust boundary: trusted_local_only]", out["evidence"])

            remote_probe = dict(probe_base, cls="com.demo.wvsplit.RemoteSplit")
            out2 = SW.annotate_webview_findings([remote_probe], wv_model)[0]
            self.assertEqual(out2["trust_boundary"], "remote_or_untrusted_to_bridge")
            self.assertEqual(out2["severity"], "high")
            self.assertEqual(out2["confidence"], "likely")

    def test_ssl_proceed_and_override_attribution_per_class(self):
        """Every onReceivedSslError proceed() site is modelled, not just the first."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/ssl2/TwoSsl.java": (
                    "package com.demo.ssl2;\n"
                    "import android.webkit.WebView;\n"
                    "import android.webkit.WebViewClient;\n"
                    "class SslOne {\n"
                    "  void init(WebView wv) {\n"
                    "    wv.setWebViewClient(new WebViewClient() {\n"
                    "      public void onReceivedSslError(WebView v, Object h, Object e) { h.proceed(); }\n"
                    "    });\n"
                    "  }\n"
                    "}\n"
                    "class SslTwo {\n"
                    "  void init(WebView wv) {\n"
                    "    wv.setWebViewClient(new WebViewClient() {\n"
                    "      public void onReceivedSslError(WebView v, Object h, Object e) { h.proceed(); }\n"
                    "    });\n"
                    "  }\n"
                    "}\n"
                ),
            })
            by_cls = SW.analyze_webview_surfaces(src, app_package="com.demo.ssl2")["by_class"]
            self.assertEqual(by_cls["com.demo.ssl2.SslOne"]["ssl_error_proceed"], True)
            self.assertEqual(by_cls["com.demo.ssl2.SslTwo"]["ssl_error_proceed"], True)
            self.assertEqual(by_cls["com.demo.ssl2.SslTwo"]["verdict"], "remote_or_untrusted_no_bridge")

    def test_kotlin_object_bridge_is_its_own_boundary(self):
        """Kotlin object/interface/enum bodies are type boundaries like classes."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/ktobj/Container.kt": (
                    "package com.demo.ktobj\n"
                    "import android.webkit.WebView\n"
                    "class Container {\n"
                    "  fun local(wv: WebView) {\n"
                    "    wv.addJavascriptInterface(new Cb(), \"cb\")\n"
                    "    wv.loadUrl(\"https://appassets.androidplatform.net/assets/index.html\")\n"
                    "  }\n"
                    "}\n"
                    "object RemoteBridge {\n"
                    "  fun go(wv: WebView) {\n"
                    "    wv.loadUrl(\"https://evil.example.test/render\")\n"
                    "  }\n"
                    "}\n"
                ),
            })
            by_cls = SW.analyze_webview_surfaces(src, app_package="com.demo.ktobj")["by_class"]
            self.assertEqual(by_cls["com.demo.ktobj.Container"]["verdict"], "trusted_local_only")
            self.assertEqual(
                by_cls["com.demo.ktobj.RemoteBridge"]["verdict"],
                "remote_or_untrusted_no_bridge",
            )

    def test_nested_class_keys_use_the_full_chain(self):
        """Deeply nested classes key as Outer$Middle$Inner like the findings do."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/nested/Outer.java": (
                    "package com.demo.nested;\n"
                    "import android.webkit.WebView;\n"
                    "class Outer {\n"
                    "  class Middle {\n"
                    "    class Inner {\n"
                    "      void go(WebView wv) {\n"
                    "        wv.loadUrl(\"https://evil.example.test/r\");\n"
                    "      }\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
            })
            by_cls = SW.analyze_webview_surfaces(src, app_package="com.demo.nested")["by_class"]
            self.assertIn("com.demo.nested.Outer$Middle$Inner", by_cls)
            self.assertEqual(
                by_cls["com.demo.nested.Outer$Middle$Inner"]["verdict"],
                "remote_or_untrusted_no_bridge",
            )

    def test_class_tokens_inside_strings_are_not_boundaries(self):
        """A 'class X {' inside a string neither invents a class nor steals facts."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/strcls/Loggy.java": (
                    "package com.demo.strcls;\n"
                    "import android.webkit.WebView;\n"
                    "class Loggy {\n"
                    "  static final String TPL = \"class Fake { \";\n"
                    "  void init(WebView wv) {\n"
                    "    wv.addJavascriptInterface(new Object(), \"api\");\n"
                    "    wv.loadUrl(\"file:///android_asset/help.html\");\n"
                    "  }\n"
                    "}\n"
                ),
            })
            by_cls = SW.analyze_webview_surfaces(src, app_package="com.demo.strcls")["by_class"]
            self.assertEqual(sorted(by_cls.keys()), ["com.demo.strcls.Loggy"])
            self.assertEqual(by_cls["com.demo.strcls.Loggy"]["verdict"], "trusted_local_only")
            self.assertEqual(len(by_cls["com.demo.strcls.Loggy"]["bridges"]), 1)

    def test_top_level_helpers_land_on_a_file_level_entry(self):
        """Code outside every class body must not contaminate the first class."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/toplevel/Helpers.kt": (
                    "package com.demo.toplevel\n"
                    "import android.webkit.WebView\n"
                    "class Safe {\n"
                    "  fun init(wv: WebView) {\n"
                    "    wv.addJavascriptInterface(new Cb(), \"cb\")\n"
                    "    wv.loadUrl(\"https://appassets.androidplatform.net/a\")\n"
                    "  }\n"
                    "}\n"
                    "fun remoteHelper(wv: WebView) {\n"
                    "  wv.loadUrl(\"https://evil.example.test/r\")\n"
                    "}\n"
                ),
            })
            by_cls = SW.analyze_webview_surfaces(src, app_package="com.demo.toplevel")["by_class"]
            self.assertEqual(by_cls["com.demo.toplevel.Safe"]["verdict"], "trusted_local_only")
            file_entry = by_cls["com/demo/toplevel/Helpers.kt (file-level)"]
            self.assertEqual(file_entry["verdict"], "remote_or_untrusted_no_bridge")

    def test_cross_class_intent_flow_stays_tainted(self):
        """A helper class's seeded extra taints a consumer class's load."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/taintflow/Flow.java": (
                    "package com.demo.taintflow;\n"
                    "import android.content.Intent;\n"
                    "import android.webkit.WebView;\n"
                    "class Holder {\n"
                    "  void seed(Intent i) { String token = i.getStringExtra(\"t\"); Holder.token = token; }\n"
                    "  static String token;\n"
                    "}\n"
                    "class Consumer {\n"
                    "  void open(WebView wv) {\n"
                    "    wv.loadUrl(Holder.token);\n"
                    "  }\n"
                    "}\n"
                ),
            })
            by_cls = SW.analyze_webview_surfaces(src, app_package="com.demo.taintflow")["by_class"]
            consumer = by_cls["com.demo.taintflow.Consumer"]
            self.assertEqual(consumer["loads"][0]["origin_class"], "dynamic_untrusted")

    def test_asset_loader_import_does_not_seed_a_class(self):
        """An import line must not give its neighbour class an asset-loader fact."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/imp/Unrelated.java": (
                    "package com.demo.imp;\n"
                    "import androidx.webkit.WebViewAssetLoader;\n"
                    "import android.webkit.WebView;\n"
                    "class Unrelated {\n"
                    "  void open(WebView wv) {\n"
                    "    wv.loadUrl(\"https://example.test/page\");\n"
                    "  }\n"
                    "}\n"
                ),
            })
            by_cls = SW.analyze_webview_surfaces(src, app_package="com.demo.imp")["by_class"]
            self.assertFalse(by_cls["com.demo.imp.Unrelated"]["has_asset_loader"])

    def test_asset_loader_bridge_downgraded_and_remote_bridge_stays_high_with_flow(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/mixed/AssetBridgeActivity.java": (
                    "package com.demo.mixed;\n"
                    "import android.webkit.WebView;\n"
                    "import androidx.webkit.WebViewAssetLoader;\n"
                    "class AssetBridgeActivity {\n"
                    "  void init(WebView wv) {\n"
                    "    WebViewAssetLoader loader = new WebViewAssetLoader.Builder().build();\n"
                    "    wv.addJavascriptInterface(new SafeBridge(), \"safeApi\");\n"
                    "    wv.loadUrl(\"https://appassets.androidplatform.net/assets/index.html\");\n"
                    "  }\n"
                    "}\n"
                ),
            })
            local_findings = S.scan_code(src, app_package="com.demo.mixed")
            local_bridge = next(f for f in local_findings if f.rule_id == "WEB-JS-BRIDGE")
            self.assertEqual(local_bridge.severity, "low")
            self.assertEqual(local_bridge.extra.get("trust_boundary"), "trusted_local_only")

            _write_tree(src, {
                "com/demo/mixed/RemoteBridgeActivity.java": (
                    "package com.demo.mixed;\n"
                    "import android.webkit.WebView;\n"
                    "class RemoteBridgeActivity {\n"
                    "  void init(WebView wv) {\n"
                    "    wv.getSettings().setJavaScriptEnabled(true);\n"
                    "    wv.addJavascriptInterface(new AdminBridge(), \"adminBridge\");\n"
                    "    wv.loadUrl(\"https://untrusted.example.com/app\");\n"
                    "  }\n"
                    "}\n"
                ),
            })
            remote_findings = S.scan_code(src, app_package="com.demo.mixed")
            remote_bridge = next(f for f in remote_findings if f.rule_id == "WEB-JS-BRIDGE")
            self.assertEqual(remote_bridge.severity, "high")
            self.assertEqual(remote_bridge.confidence, "likely")
            self.assertEqual(remote_bridge.extra.get("trust_boundary"), "remote_or_untrusted_to_bridge")
            self.assertTrue(remote_bridge.extra.get("code_flows"))

    def test_dynamic_webview_corroboration_without_confidence_promotion(self):
        items = [
            {
                "rule_id": "WEB-JS-BRIDGE",
                "title": "JavaScript bridge exposed to WebView",
                "severity": "high",
                "confidence": "likely",
                "trust_boundary": "unverified_origin",
                "trust_boundary_annotation": "no static loadUrl() trace",
                "source": "static",
            },
            {
                "rule_id": "DYN-WEBVIEW-LOAD",
                "title": "WebView loaded URL at runtime",
                "severity": "info",
                "confidence": "confirmed",
                "evidence": "https://portal.example.com/dashboard",
                "source": "dynamic",
                "sources": ["dynamic"],
            },
        ]
        RL._corroborate_webview_trust(items)
        self.assertEqual(items[0]["trust_boundary"], "remote_or_untrusted_to_bridge")
        self.assertEqual(items[0]["confidence"], "likely")
        self.assertIn("https://portal.example.com/dashboard", items[0]["trust_boundary_annotation"])


class TestReportSection4AndGoldenInvariants(unittest.TestCase):
    """Report §4 reachability & trust-boundary rendering, SARIF validity, redaction, and clean fixture invariants."""

    def setUp(self):
        self.old_cfg = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_cfg

    def test_report_renders_section_4_annotations_and_tables_with_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            reports = root / "reports"
            slug = "com.demo.report"
            slug_dir = work / slug
            slug_dir.mkdir(parents=True)
            reports.mkdir(parents=True)
            apk = root / "demo.apk"
            apk.write_bytes(b"PK\x03\x04")
            (slug_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            (slug_dir / "inventory.json").write_text(json.dumps({"package": slug, "sha256": "a" * 64}), encoding="utf-8")

            secret_tok = "sk_live_9f2a7c41b6e3d5801abf"
            static_doc = {
                "package": slug,
                "component_graph": {
                    "schema_version": "1.0",
                    "package": slug,
                    "components": [
                        {
                            "id": f"{slug}.MainActivity",
                            "name": ".MainActivity",
                            "tag": "activity",
                            "effective_exported": True,
                            "effective_permission": None,
                            "protection_level": None,
                            "inherited_permission": None,
                            "reachability": "any_app",
                            "entrypoints": [f"myapp://open?token={secret_tok}"],
                            "consumes_extras": ["next_url"],
                            "open_file": {"present": False, "canonicalized": True},
                        }
                    ],
                    "unresolved_edges": [],
                    "summary": {"components_total": 1, "exported_total": 1, "unresolved_edges": 0},
                },
                "webview_trust": {
                    "entries": [
                        {
                            "cls": f"{slug}.MainActivity",
                            "verdict": "remote_or_untrusted_to_bridge",
                            "loads": [{"api": "loadUrl", "origin_class": "remote_https", "origin": "https://evil.example/a"}],
                            "bridges": [{"name": "nativeBridge"}],
                            "js_enabled": True,
                        }
                    ],
                },
                "findings": [
                    {
                        "rule_id": "WEB-JS-BRIDGE",
                        "title": "JavaScript bridge exposed to WebView",
                        "severity": "high",
                        "masvs": "MASVS-PLATFORM-2",
                        "confidence": "likely",
                        "evidence": "1 occurrence(s)",
                        "location": "MainActivity.java:20",
                        "reachability": "any_app",
                        "reachability_annotation": "reachable via deep link",
                        "trust_boundary": "remote_or_untrusted_to_bridge",
                        "trust_boundary_annotation": "https://evil.example/a reaches nativeBridge",
                        "code_flows": [
                            {"file": "MainActivity.java", "line": 18, "detail": "loadUrl"},
                            {"file": "MainActivity.java", "line": 20, "detail": "addJavascriptInterface"},
                        ],
                        "source": "static",
                    }
                ],
            }
            (slug_dir / "static.json").write_text(json.dumps(static_doc), encoding="utf-8")

            with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                cfg = C.load_config()
                cfg["paths"] = {"apks": str(root), "work": str(work), "reports": str(reports)}
                C.CONFIG = cfg

                md_text = R.render_app(apk, cfg=cfg, fmt="markdown").path.read_text(encoding="utf-8")
                sec4 = md_text.split("## 4. Findings")[1].split("## 5. Methodology")[0]
                self.assertIn("**Reachability:** `any_app`", sec4)
                self.assertIn("**Trust Boundary:** `remote_or_untrusted_to_bridge`", sec4)
                self.assertIn("Component Reachability & WebView Trust Boundaries", sec4)
                self.assertIn("WebView Trust-Boundary Model", sec4)
                self.assertNotIn(secret_tok, sec4)

                sarif_doc = json.loads(R.render_app(apk, cfg=cfg, fmt="sarif").path.read_text(encoding="utf-8"))
                schema = json.loads((ROOT / "audit" / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
                jsonschema.validate(instance=sarif_doc, schema=schema)
                res0 = sarif_doc["runs"][0]["results"][0]
                self.assertEqual(res0["properties"]["reachability"], "any_app")
                self.assertEqual(res0["properties"]["trustBoundary"], "remote_or_untrusted_to_bridge")
                self.assertIn("codeFlows", res0)

    def test_clean_golden_fixture_has_zero_unresolved_edges(self):
        clean_static = json.loads(
            (ROOT / "tests" / "golden" / "inputs" / "com.secaudit.fixture.clean" / "static.json").read_text(encoding="utf-8")
        )
        cg = clean_static["component_graph"]
        self.assertEqual(cg["unresolved_edges"], [])
        self.assertEqual(cg["summary"]["unresolved_edges"], 0)
        by_name = {c["name"]: c["reachability"] for c in cg["components"]}
        self.assertEqual(by_name[".MainActivity"], "launcher")
        self.assertEqual(by_name[".CleanService"], "internal")

    def test_graph_and_webview_edge_cases(self):
        # Undeclared <application android:permission> must not silence MANIFEST-EXPORTED-NO-PERM.
        mf_undeclared = {
            "package_attr": "com.example.undecl",
            "flags": {"permission": "com.example.undecl.NEVER_DECLARED"},
            "permissions_declared": [],
            "custom_perms": [],
            "uses_permissions": [],
            "sdk": {"targetSdkVersion": "34"},
            "components": [
                {"tag": "activity", "name": ".Open", "exported": True, "exported_attr": "true", "intent_filters": []},
                {"tag": "activity-alias", "name": ".EmptyAlias", "exported": True, "exported_attr": "true", "targetActivity": "", "intent_filters": []},
            ],
        }
        mf_findings = S.manifest_findings(mf_undeclared, [], None)
        self.assertTrue(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in mf_findings))
        g_undecl = SG.build_component_graph(mf_undeclared)
        self.assertTrue(any(e["kind"] == "missing_target_activity" for e in g_undecl["unresolved_edges"]))
        self.assertEqual(SG._positive_bound(True, 500), 500)

        # Provider fully guarded by signature <path-permission> downgrades reachability and suppresses chain.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            res_xml = root / "res" / "xml"
            res_xml.mkdir(parents=True)
            (res_xml / "paths.xml").write_text('<paths><root-path name="all" path="."/></paths>', encoding="utf-8")
            mf_pp = {
                "package_attr": "com.example.pp",
                "flags": {},
                "permissions_declared": [{"name": "com.example.pp.SIG", "protectionLevel": "signature"}],
                "uses_permissions": [],
                "sdk": {"targetSdkVersion": "34"},
                "components": [
                    {
                        "tag": "provider",
                        "name": ".DocsProvider",
                        "exported": True,
                        "exported_attr": "true",
                        "authorities": "com.example.pp.docs",
                        "metadata": [{"name": "android.support.FILE_PROVIDER_PATHS", "value": "@xml/paths"}],
                        "path_permissions": [{"pathPrefix": "/", "permission": "com.example.pp.SIG"}],
                        "intent_filters": [],
                    }
                ],
            }
            g_pp = SG.build_component_graph(mf_pp, ap=root)
            self.assertEqual(g_pp["components"][0]["reachability"], "same_signer")
            self.assertFalse(any(ch["rule_id"] == "CHAIN-EXPORTED-PROVIDER-TRAVERSAL" for ch in g_pp["chains"]))

            # Unslashed pathPrefix="shared/" and "shared" also match normalized exposed paths.
            for pp_prefix in ("shared/", "shared"):
                SG.build_component_graph(
                    {
                        "package_attr": "com.example.pp",
                        "flags": {},
                        "permissions_declared": [{"name": "com.example.pp.SIG", "protectionLevel": "signature"}],
                        "uses_permissions": [],
                        "sdk": {"targetSdkVersion": "34"},
                        "components": [
                            {
                                "tag": "provider",
                                "name": ".SubProvider",
                                "exported": True,
                                "exported_attr": "true",
                                "authorities": "com.example.pp.sub",
                                "path_permissions": [{"pathPrefix": pp_prefix, "permission": "com.example.pp.SIG"}],
                                "intent_filters": [],
                            }
                        ],
                    },
                    fileprovider_paths=[{"file": "res/xml/paths.xml", "tag": "external-path", "path": "shared/docs", "severity": "medium"}],
                )
                # Note: fileprovider_paths passed directly without @xml ref uses resolved_fp_by_provider only when referenced,
                # so test _classify_path_permissions directly as well as paired read/write permissions.
                res_pp = SG._classify_path_permissions(
                    [{"pathPrefix": pp_prefix, "permission": "com.example.pp.SIG"}],
                    [{"tag": "external-path", "path": "shared/docs"}],
                    custom_map={"com.example.pp.SIG": "signature"},
                    uses_perms=set(),
                    app_package="com.example.pp",
                )
                self.assertEqual(res_pp[0], "same_signer")

            # Paired readPermission (signature) + writePermission (normal) takes the weaker level.
            g_rw = SG.build_component_graph({
                "package_attr": "com.example.pp",
                "flags": {},
                "permissions_declared": [
                    {"name": "com.example.pp.SIG", "protectionLevel": "signature"},
                    {"name": "com.example.pp.NORM", "protectionLevel": "normal"},
                ],
                "uses_permissions": [],
                "sdk": {"targetSdkVersion": "34"},
                "components": [
                    {
                        "tag": "provider",
                        "name": ".MixedProvider",
                        "exported": True,
                        "exported_attr": "true",
                        "readPermission": "com.example.pp.SIG",
                        "writePermission": "com.example.pp.NORM",
                        "intent_filters": [],
                    }
                ],
            })
            self.assertEqual(g_rw["components"][0]["reachability"], "weak_permission_guarded")

            # AssetLinks reader falls back to res/raw/assetlinks.json when assets copy is invalid JSON.
            (root / "assets" / ".well-known").mkdir(parents=True)
            (root / "assets" / ".well-known" / "assetlinks.json").write_text("{not-json", encoding="utf-8")
            (root / "res" / "raw").mkdir(parents=True, exist_ok=True)
            (root / "res" / "raw" / "assetlinks.json").write_text(
                json.dumps([{"target": {"namespace": "android_app", "package_name": "com.example.pp"}}]),
                encoding="utf-8",
            )
            al = SG._read_local_assetlinks(root)
            self.assertTrue(al["present"])
            self.assertIsNone(al["error"])
            self.assertEqual(al["packages"], ["com.example.pp"])

            # PendingIntent immutable constant > 600 chars away & interface openFile() without body.
            src = root / "src" / "com" / "example" / "pp"
            src.mkdir(parents=True)
            padding = '    private static final String PAD = "' + ("x" * 700) + '";\n'
            (src / "Sender.java").write_text(
                "package com.example.pp;\n"
                "import android.app.PendingIntent;\n"
                "import android.content.Intent;\n"
                "interface DocApi { android.os.ParcelFileDescriptor openFile(android.net.Uri u, String m); }\n"
                "public class Sender {\n"
                "    private static final int PI_FLAGS = PendingIntent.FLAG_IMMUTABLE;\n"
                + padding +
                "    void send(android.content.Context ctx) {\n"
                "        Intent i = new Intent(\"com.example.ACT\");\n"
                "        PendingIntent.getActivity(ctx, 0, i, PI_FLAGS);\n"
                "    }\n"
                "    String helper() { return \"ok\"; }\n"
                "}\n",
                encoding="utf-8",
            )
            facts, pis = SG._collect_handler_facts(root / "src", app_package="com.example.pp")
            self.assertEqual(pis, [])
            self.assertFalse(facts["com.example.pp.Sender"]["open_file"])

        # Dynamic concatenation onto file:///android_asset/ with unknown variable is dynamic_unknown.
        self.assertEqual(SW.classify_webview_url('"file:///android_asset/" + BASE')[0], "dynamic_unknown")
        self.assertEqual(SW.classify_webview_url('"file:///android_res/" + pkg')[0], "dynamic_unknown")

        # Runtime bridge-only observation annotates WEB-JS-BRIDGE without promoting trust_boundary.
        bridge_items = [
            {
                "rule_id": "WEB-JS-BRIDGE",
                "title": "JavaScript bridge exposed to WebView",
                "severity": "high",
                "confidence": "likely",
                "trust_boundary": "unverified_origin",
                "source": "static",
            },
            {
                "rule_id": "DYN-WEBVIEW-BRIDGE",
                "title": "WebView bridge registered at runtime",
                "severity": "info",
                "confidence": "confirmed",
                "evidence": "AndroidBridge",
                "source": "dynamic",
                "sources": ["dynamic"],
            },
        ]
        RL._corroborate_webview_trust(bridge_items)
        self.assertEqual(bridge_items[0]["trust_boundary"], "unverified_origin")
        self.assertEqual(bridge_items[0]["runtime_webview_bridges"], ["AndroidBridge"])
        self.assertIn("AndroidBridge", bridge_items[0]["trust_boundary_annotation"])

        # Rendered markdown & SARIF surface runtime_webview_bridges and graph truncation caveat.
        md_block = R._block(bridge_items[0], 1)
        self.assertIn("Runtime WebView Bridges:", md_block)
        self.assertIn("AndroidBridge", md_block)
        sarif_out = json.loads(R.render_sarif([bridge_items[0]]))
        self.assertEqual(sarif_out["runs"][0]["results"][0]["properties"]["runtimeWebviewBridges"], ["AndroidBridge"])
        trunc_sec = R._reachability_section(
            {
                "components": [{"name": ".Main", "tag": "activity", "effective_exported": True, "reachability": "any_app"}],
                "summary": {"components_total": 1, "exported_total": 1, "unresolved_edges": 0, "truncated": True},
            }
        )
        self.assertIn("truncated at configured node/edge cap", trunc_sec)


class TestSharedParsingHelpers(unittest.TestCase):
    """``_matching_paren`` / ``_split_top_level_args`` moved from static_scan_code to
    static_common so all three consumers share one implementation; pin the
    boundary semantics they all rely on."""

    def test_matching_paren_quote_escape_and_depth(self):
        self.assertEqual(SC._matching_paren("f(a, b)", 1), 6)
        self.assertEqual(SC._matching_paren("f(g(a, b), c)", 1), 12)
        # A ')' inside a string literal is not the end of the call.
        self.assertEqual(SC._matching_paren("f(\"a)b\", c)", 1), 10)
        # Escaped quote inside a literal.
        self.assertEqual(SC._matching_paren("f(\"a\\\"b)\", c)", 1), 12)
        # Apostrophe-quoted char literal containing ')'.
        self.assertEqual(SC._matching_paren("f(')', b)", 1), 8)
        # Unbalanced input returns -1.
        self.assertEqual(SC._matching_paren("f(a, b", 1), -1)
        # Non-zero start index is honoured.
        self.assertEqual(SC._matching_paren("x = f(a, b) + g(c, d)", 4), 10)

    def test_matching_paren_cap_and_semicolon_at_depth_zero(self):
        helper = SC._split_top_level_args
        self.assertEqual(helper("a, b, c"), ["a", "b", "c"])
        self.assertEqual(helper("f(a, b), c"), ["f(a, b)", "c"])
        self.assertEqual(helper("a, \"b, c\", d"), ["a", "\"b, c\"", "d"])
        self.assertEqual(helper("new int[]{1, 2}, x"), ["new int[]{1, 2}", "x"])
        # Kotlin named arguments and lambdas keep their contents intact.
        self.assertEqual(
            helper("ctx, 0, i, PendingIntent.FLAG_MUTABLE or 0"),
            ["ctx", "0", "i", "PendingIntent.FLAG_MUTABLE or 0"],
        )
        self.assertEqual(helper("v) -> v, 2"), ["v) -> v", "2"])
        # Trailing comma / empty tail handling.
        self.assertEqual(helper("a,"), ["a", ""])
        self.assertEqual(helper(""), [])
        # A ';' nested inside brackets does not terminate the scan.
        self.assertEqual(SC._matching_paren("f(a; g(b, c))", 1), 12)
        # A ';' at bracket depth 0 does terminate it.
        self.assertEqual(SC._matching_paren("f(a, b; g(c", 1), -1)

        # The 1200-char cap: a call longer than that stops being resolvable.
        pad = "a" * 1300
        self.assertEqual(SC._matching_paren(f"f({pad})", 1), -1)
        short = "a" * 200
        self.assertEqual(SC._matching_paren(f"f({short})", 1), 2 + len(short))

    def test_pending_intent_method_scoped_creator_check_and_five_arg_variants(self):
        """Creator validation in another method must not mask an unguarded PendingIntent,
        and 5-arg getActivity / getActivities calls evaluate intent[] and flags accurately."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.piscope">\n'
                    '  <application><activity android:name=".SampleAct" android:exported="true"/></application>\n'
                    '</manifest>\n'
                ),
            })
            src_text = (
                    "package com.demo.piscope;\n"
                    "import android.app.PendingIntent;\n"
                    "import android.content.Intent;\n"
                    "import android.os.Binder;\n"
                    "import android.os.Bundle;\n"
                    "class SampleAct {\n"
                    "  void unrelatedCallerGuard() {\n"
                    "    if (Binder.getCallingUid() != 0 && getCallingPackage() != null) { return; }\n"
                    "  }\n"
                    "  void unsafeImplicit() {\n"
                    "    Intent base = new Intent();\n"
                    "    if (true) {\n"
                    "      PendingIntent.getActivity(this, 0, base, PendingIntent.FLAG_MUTABLE, new Bundle());\n"
                    "    }\n"
                    "  }\n"
                    "  void safeFiveArgVariableImmutable() {\n"
                    "    int flags = PendingIntent.FLAG_UPDATE_CURRENT;\n"
                    "    flags |= PendingIntent.FLAG_IMMUTABLE;\n"
                    "    PendingIntent.getActivity(this, 0, new Intent(), flags, new Bundle());\n"
                    "  }\n"
                    "  void guardedSameMethod(boolean flag) {\n"
                    "    Intent base = new Intent();\n"
                    "    if (flag) {\n"
                    "      PendingIntent.getActivity(this, 0, base, PendingIntent.FLAG_MUTABLE, null);\n"
                    "    }\n"
                    "    if (getCallingPackage() == null) { return; }\n"
                    "  }\n"
                    "  void explicitActivitiesFiveArg() {\n"
                    "    Intent[] intents = new Intent[]{new Intent(this, TargetA.class), new Intent(this, TargetB.class)};\n"
                    "    PendingIntent.getActivities(this, 0, intents, PendingIntent.FLAG_MUTABLE, new Bundle());\n"
                    "  }\n"
                    "  void mixedImplicitActivitiesFiveArg() {\n"
                    "    PendingIntent.getActivities(this, 0, new Intent[]{new Intent(this, TargetA.class), new Intent()}, PendingIntent.FLAG_MUTABLE, new Bundle());\n"
                    "  }\n"
                    "  void explicitBySetterAfterCtor() {\n"
                    "    Intent setIntent = new Intent();\n"
                    "    setIntent.setComponent(new ComponentName(this, \"com.demo.piscope.TargetA\"));\n"
                    "    PendingIntent.getActivity(this, 0, setIntent, PendingIntent.FLAG_MUTABLE);\n"
                    "  }\n"
                    "  void explicitByChainedPackage() {\n"
                    "    Intent chained = new Intent(\"com.demo.ACT\").setPackage(getPackageName());\n"
                    "    PendingIntent.getBroadcast(this, 0, chained, PendingIntent.FLAG_MUTABLE);\n"
                    "  }\n"
                    "}\n"
            )
            src_kt = (
                "package com.demo.piscope\n"
                "import android.app.PendingIntent\n"
                "import android.content.Context\n"
                "import android.content.Intent\n"
                "import android.os.Binder\n"
                "class KtSample {\n"
                "  fun exprBodyUnsafe(ctx: Context) = PendingIntent.getActivity(ctx, 0, Intent(), PendingIntent.FLAG_MUTABLE, null)\n"
                "  fun otherMethod() { Binder.getCallingUid() }\n"
                "  fun explicitArrayOf(ctx: Context) {\n"
                "    val intents = arrayOf(Intent(ctx, TargetA::class.java), Intent(ctx, TargetB::class.java))\n"
                "    PendingIntent.getActivities(ctx, 0, intents, PendingIntent.FLAG_MUTABLE, null)\n"
                "  }\n"
                "}\n"
            )
            _write_tree(src, {
                "com/demo/piscope/SampleAct.java": src_text,
                "com/demo/piscope/KtSample.kt": src_kt,
            })
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            by_method = {pi["method"]: pi for pi in graph.get("pending_intents", [])}

            # Unrelated creator check in sibling method must NOT set lacks_creator_check=False.
            self.assertIn("unsafeImplicit", by_method)
            self.assertTrue(by_method["unsafeImplicit"]["base_intent_implicit"])
            self.assertTrue(by_method["unsafeImplicit"]["lacks_creator_check"])

            # 5-arg variable FLAG_IMMUTABLE in flags (arg 3, before Bundle arg 4) must be filtered.
            self.assertNotIn("safeFiveArgVariableImmutable", by_method)
            safe_line = next(i + 1 for i, ln in enumerate(src_text.splitlines()) if "flags, new Bundle()" in ln)
            code_findings = S.scan_code(src)
            ipc_msgs = [f for f in code_findings if f.rule_id in ("IPC-PENDING-BUILDER", "IPC-PENDING-MUTABLE")]
            self.assertFalse(any(loc.get("line") == safe_line for f in ipc_msgs for loc in (f.extra.get("locations") or [])))

            # Creator check in the same enclosing method sets lacks_creator_check=False even across an inner if-block.
            self.assertIn("guardedSameMethod", by_method)
            self.assertTrue(by_method["guardedSameMethod"]["base_intent_implicit"])
            self.assertFalse(by_method["guardedSameMethod"]["lacks_creator_check"])

            # 5-arg getActivities with all-explicit array variable -> base_intent_implicit=False.
            self.assertIn("explicitActivitiesFiveArg", by_method)
            self.assertFalse(by_method["explicitActivitiesFiveArg"]["base_intent_implicit"])
            self.assertTrue(by_method["explicitActivitiesFiveArg"]["lacks_creator_check"])

            # 5-arg getActivities with any implicit element -> base_intent_implicit=True.
            self.assertIn("mixedImplicitActivitiesFiveArg", by_method)
            self.assertTrue(by_method["mixedImplicitActivitiesFiveArg"]["base_intent_implicit"])
            self.assertTrue(by_method["mixedImplicitActivitiesFiveArg"]["lacks_creator_check"])

            # Intent variables made explicit via post-ctor setter or chained modifier.
            self.assertIn("explicitBySetterAfterCtor", by_method)
            self.assertFalse(by_method["explicitBySetterAfterCtor"]["base_intent_implicit"])
            self.assertIn("explicitByChainedPackage", by_method)
            self.assertFalse(by_method["explicitByChainedPackage"]["base_intent_implicit"])

            chains = SG.graph_findings(md, graph=graph)
            pi_chains = [f for f in chains if f.rule_id == "CHAIN-PENDINGINTENT-HIJACK"]
            self.assertEqual(len(pi_chains), 1)
            self.assertEqual(pi_chains[0].extra.get("occurrences"), 3)
            chain_methods = {loc.get("method") for loc in (pi_chains[0].extra.get("locations") or [])}
            self.assertIn("unsafeImplicit", chain_methods)
            self.assertIn("mixedImplicitActivitiesFiveArg", chain_methods)
            self.assertIn("exprBodyUnsafe", chain_methods)
            self.assertNotIn("guardedSameMethod", chain_methods)
            self.assertNotIn("explicitActivitiesFiveArg", chain_methods)
            self.assertNotIn("explicitArrayOf", chain_methods)
            self.assertNotIn("explicitBySetterAfterCtor", chain_methods)
            self.assertNotIn("explicitByChainedPackage", chain_methods)

    def test_disabled_components_and_normal_read_write_provider_guards(self):
        """android:enabled=false excludes components from exported reachability, and a normal-level read/write direction reports a weak guard on both surfaces."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.guards">\n'
                    '  <permission android:name="com.demo.guards.SIG" android:protectionLevel="signature"/>\n'
                    '  <permission android:name="com.demo.guards.NORM" android:protectionLevel="normal"/>\n'
                    '  <application>\n'
                    '    <activity android:name=".DisabledAct" android:exported="true" android:enabled="false">\n'
                    '      <intent-filter>\n'
                    '        <action android:name="android.intent.action.VIEW"/>\n'
                    '        <category android:name="android.intent.category.DEFAULT"/>\n'
                    '        <data android:scheme="demo" android:host="open"/>\n'
                    '      </intent-filter>\n'
                    '    </activity>\n'
                    '    <provider android:name=".DisabledProvider" android:authorities="com.demo.guards.dis" '
                    'android:exported="true" android:enabled="false" android:grantUriPermissions="true"/>\n'
                    '    <provider android:name=".WeakSplitProvider" android:authorities="com.demo.guards.weak" '
                    'android:exported="true" android:grantUriPermissions="true" '
                    'android:readPermission="com.demo.guards.SIG" android:writePermission="com.demo.guards.NORM"/>\n'
                    '    <provider android:name=".StrongSplitProvider" android:authorities="com.demo.guards.strong" '
                    'android:exported="true" android:grantUriPermissions="true" '
                    'android:readPermission="com.demo.guards.SIG" android:writePermission="com.demo.guards.SIG"/>\n'
                    '  </application>\n'
                    '</manifest>\n'
                ),
            })
            src.mkdir(parents=True)

            md = S.parse_manifest(ap / "AndroidManifest.xml")
            mf_findings = S.manifest_findings(md, [], src)
            by_rule: dict[str, list] = {}
            for f in mf_findings:
                by_rule.setdefault(f.rule_id, []).append(f)

            self.assertNotIn("MANIFEST-DEEPLINK", by_rule)
            no_perm_comps = {f.extra.get("component") for f in by_rule.get("MANIFEST-EXPORTED-NO-PERM", [])}
            self.assertNotIn(".DisabledAct", no_perm_comps)
            self.assertNotIn(".DisabledProvider", no_perm_comps)
            # A fully split provider with a normal-level direction is weakly
            # guarded (a permission IS declared per direction), so the weak
            # guard rule carries it instead of the unguarded rule.
            self.assertNotIn(".WeakSplitProvider", no_perm_comps)
            self.assertNotIn(".StrongSplitProvider", no_perm_comps)
            weak_guard_comps = {f.extra.get("component") for f in by_rule.get("MANIFEST-WEAK-PERM-GUARD", [])}
            self.assertEqual(weak_guard_comps, {".WeakSplitProvider"})

            prov_path_comps = {f.extra.get("component") for f in by_rule.get("MANIFEST-EXPORTED-PROVIDER-PATH", [])}
            self.assertNotIn(".DisabledProvider", prov_path_comps)
            self.assertIn(".WeakSplitProvider", prov_path_comps)
            self.assertNotIn(".StrongSplitProvider", prov_path_comps)

            exp_comp = by_rule["MANIFEST-EXPORTED-COMPONENTS"][0]
            exported_names = {c["name"] for c in exp_comp.extra["components"]}
            self.assertNotIn(".DisabledAct", exported_names)
            self.assertNotIn(".DisabledProvider", exported_names)
            self.assertIn(".WeakSplitProvider", exported_names)
            self.assertNotIn(".WeakSplitProvider(guarded)", exp_comp.evidence)
            self.assertIn(".StrongSplitProvider(guarded)", exp_comp.evidence)

            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            g_by_name = {c["name"]: c for c in graph["components"]}
            self.assertEqual(g_by_name[".DisabledAct"]["reachability"], "internal")
            self.assertFalse(g_by_name[".DisabledAct"]["effective_exported"])
            self.assertFalse(g_by_name[".DisabledAct"]["enabled"])
            self.assertEqual(g_by_name[".DisabledProvider"]["reachability"], "internal")
            self.assertFalse(g_by_name[".DisabledProvider"]["effective_exported"])
            self.assertEqual(g_by_name[".WeakSplitProvider"]["reachability"], "weak_permission_guarded")
            self.assertEqual(g_by_name[".StrongSplitProvider"]["reachability"], "same_signer")

            # <path-permission> with normal writePermission does not masquerade as same_signer.
            pp_res = SG._classify_path_permissions(
                [{
                    "pathPrefix": "/",
                    "readPermission": "com.demo.guards.SIG",
                    "writePermission": "com.demo.guards.NORM",
                }],
                [{"tag": "files-path", "path": "."}],
                custom_map={"com.demo.guards.SIG": "signature", "com.demo.guards.NORM": "normal"},
                uses_perms=set(),
                app_package="com.demo.guards",
            )
            self.assertIsNotNone(pp_res)
            self.assertEqual(pp_res[0], "weak_permission_guarded")

            # Mixed signature + dangerous/custom <path-permission> must fall through to
            # permission_guarded rather than escalating to same_signer or privileged.
            pp_mixed_sig_danger = SG._classify_path_permissions(
                [{
                    "pathPrefix": "/",
                    "readPermission": "com.demo.guards.SIG",
                    "writePermission": "android.permission.CAMERA",
                }],
                [{"tag": "files-path", "path": "."}],
                custom_map={"com.demo.guards.SIG": "signature"},
                uses_perms=set(),
                app_package="com.demo.guards",
            )
            self.assertIsNotNone(pp_mixed_sig_danger)
            self.assertEqual(pp_mixed_sig_danger[0], "permission_guarded")

            pp_mixed_priv_custom = SG._classify_path_permissions(
                [{
                    "pathPrefix": "/",
                    "readPermission": "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    "writePermission": "com.other.CUSTOM_PERM",
                }],
                [{"tag": "files-path", "path": "."}],
                custom_map={},
                uses_perms=set(),
                app_package="com.demo.guards",
            )
            self.assertIsNotNone(pp_mixed_priv_custom)
            self.assertEqual(pp_mixed_priv_custom[0], "permission_guarded")

    def test_webview_loaddata_evaljs_content_access_and_message_listener(self):
        """static_webview handles loadData, evaluateJavascript, setAllowContentAccess, and addWebMessageListener cleanly."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "jadx" / "sources"
            pkg_dir = src / "com" / "demo" / "wv"
            pkg_dir.mkdir(parents=True)

            # 1. Hardened WebView using addWebMessageListener + static evaluateJavascript + AssetLoader
            (pkg_dir / "HardenedWv.kt").write_text(
                "package com.demo.wv\n"
                "import android.webkit.WebView\n"
                "import androidx.webkit.WebViewCompat\n"
                "import androidx.webkit.WebViewAssetLoader\n"
                "class HardenedWv {\n"
                "    fun init(wv: WebView) {\n"
                "        val s = wv.settings\n"
                "        s.javaScriptEnabled = false\n"
                "        s.setAllowFileAccess(false)\n"
                "        val loader = WebViewAssetLoader.Builder().build()\n"
                "        WebViewCompat.addWebMessageListener(wv, \"appBridge\", setOf(\"https://app.example.com\")) { _, _, _, _, _ -> }\n"
                "        wv.evaluateJavascript(\"window.ready()\", null)\n"
                "        wv.loadData(\"<html><body>Static</body></html>\", \"text/html\", \"UTF-8\")\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            # 2. Vulnerable loadData + default allowContentAccess + dynamic evaluateJavascript
            (pkg_dir / "VulnDataWv.java").write_text(
                "package com.demo.wv;\n"
                "import android.content.Intent;\n"
                "import android.webkit.WebView;\n"
                "class VulnDataWv {\n"
                "    class NativeApi { @android.webkit.JavascriptInterface public void ping() {} }\n"
                "    void open(WebView wv, Intent i) {\n"
                "        String html = i.getStringExtra(\"html\");\n"
                "        wv.addJavascriptInterface(new NativeApi(), \"nativeApi\");\n"
                "        wv.loadData(html, \"text/html\", \"UTF-8\");\n"
                "        wv.evaluateJavascript(\"render('\" + html + \"')\", null);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            wv_model = SW.analyze_webview_surfaces(src, app_package="com.demo.wv")
            by_cls = wv_model["by_class"]

            hard = by_cls["com.demo.wv.HardenedWv"]
            self.assertEqual(hard["verdict"], "trusted_local_only")
            self.assertTrue(hard["origin_scoped_messaging"])
            self.assertFalse(hard["content_access_exposed"])
            self.assertEqual(hard["js_injections"], [])
            self.assertEqual(hard["message_listeners"][0]["allowed_origins"], ["https://app.example.com"])

            vuln = by_cls["com.demo.wv.VulnDataWv"]
            self.assertEqual(vuln["verdict"], "remote_or_untrusted_to_bridge")
            self.assertTrue(vuln["content_access_exposed"])
            self.assertEqual(len(vuln["js_injections"]), 1)
            self.assertTrue(vuln["js_injections"][0]["tainted"])
            self.assertEqual(vuln["loads"][0]["api"], "loadData")

            code_findings = {
                f.rule_id: f
                for f in S.scan_code(src, app_package="com.demo.wv", webview_model=wv_model)
            }
            self.assertIn("WEB-EVALUATE-JS", code_findings)
            self.assertIn("WEB-CONTENT-ACCESS", code_findings)
            self.assertNotIn("HardenedWv.kt", code_findings["WEB-CONTENT-ACCESS"].location)
            self.assertNotIn("HardenedWv.kt", code_findings["WEB-EVALUATE-JS"].location)

    def test_unresolved_message_listener_origins_are_unknown_not_scoped(self):
        """An addWebMessageListener whose origin expression yields no literal
        origins is unresolved: it must not count as origin-scoped messaging."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/mlo/MlOrigin.java": (
                    "package com.demo.mlo;\n"
                    "import android.webkit.WebView;\n"
                    "import androidx.webkit.WebViewCompat;\n"
                    "class MlOrigin {\n"
                    "  void init(WebView wv, java.util.Set<String> rules) {\n"
                    "    WebViewCompat.addWebMessageListener(wv, \"bridge\", rules, null);\n"
                    "  }\n"
                    "}\n"
                ),
            })
            model = SW.analyze_webview_surfaces(src, app_package="com.demo.mlo")
            entry = model["by_class"]["com.demo.mlo.MlOrigin"]
            self.assertEqual(entry["message_listeners"][0]["origins_resolved"], False)
            self.assertFalse(entry["origin_scoped_messaging"])
            self.assertEqual(entry["verdict"], "unverified_origin")
            self.assertIn("unresolved origin rules", entry["reason"])

    def test_content_access_suppression_is_per_class_not_per_file(self):
        """One class's setAllowContentAccess(false) must not silence another
        class's hits in the same file."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/casplit/CaSplit.java": (
                    "package com.demo.casplit;\n"
                    "import android.webkit.WebView;\n"
                    "class Hardened {\n"
                    "  void init(WebView wv) {\n"
                    "    wv.getSettings().setAllowContentAccess(false);\n"
                    "  }\n"
                    "}\n"
                    "class Exposed {\n"
                    "  void init(WebView wv) {\n"
                    "    wv.loadUrl(\"https://t.example/page\");\n"
                    "  }\n"
                    "}\n"
                ),
            })
            findings = S.scan_code(src, app_package="com.demo.casplit")
            ca = [f for f in findings if f.rule_id == "WEB-CONTENT-ACCESS"]
            self.assertEqual(len(ca), 1, "the exposed class's untrusted load must still fire")
            # The hit anchors on the exposed class's loadUrl, not the hardened class.
            self.assertEqual(ca[0].location, "com/demo/casplit/CaSplit.java:10")

    def test_content_access_call_order_respects_disable_before_load(self):
        """A setAllowContentAccess(false) call placed before an untrusted load
        protects it; the same call placed after the load does not."""
        def _model(body: str):
            with tempfile.TemporaryDirectory() as td:
                src = Path(td)
                _write_tree(src, {"com/demo/caorder/Order.java": (
                    "package com.demo.caorder;\n"
                    "import android.webkit.WebView;\n"
                    "class Order {\n" + body + "}\n"
                )})
                return SW.analyze_webview_surfaces(src, app_package="com.demo.caorder")

        # Disable AFTER the load: the load ran with content access enabled.
        after = _model(
            "  void run(WebView wv) {\n"
            "    wv.loadUrl(\"https://t.example/page\");\n"
            "    wv.getSettings().setAllowContentAccess(false);\n"
            "  }\n"
        )["by_class"]["com.demo.caorder.Order"]
        self.assertTrue(after["content_access_exposed"])

        # Disable BEFORE the load: that load is protected.
        before = _model(
            "  void run(WebView wv) {\n"
            "    wv.getSettings().setAllowContentAccess(false);\n"
            "    wv.loadUrl(\"https://t.example/page\");\n"
            "  }\n"
        )["by_class"]["com.demo.caorder.Order"]
        self.assertFalse(before["content_access_exposed"])

        # Disabled then re-enabled before the load: not silently safe.
        reenabled = _model(
            "  void run(WebView wv) {\n"
            "    wv.getSettings().setAllowContentAccess(false);\n"
            "    wv.getSettings().setAllowContentAccess(true);\n"
            "    wv.loadUrl(\"https://t.example/page\");\n"
            "  }\n"
        )["by_class"]["com.demo.caorder.Order"]
        self.assertTrue(reenabled["content_access_exposed"])
        self.assertEqual(reenabled["allow_content_access"], "true")

    def test_grouped_confidence_is_the_weakest_defensible_occurrence(self):
        """A group holding one tainted (likely) and one untainted (potential)
        evaluateJavascript occurrence reports the weaker confidence, and every
        location keeps its own value — the first site never decides."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            _write_tree(src, {
                "com/demo/conf/Mixed.java": (
                    "package com.demo.conf;\n"
                    "import android.webkit.WebView;\n"
                    "import android.content.Intent;\n"
                    "class Mixed {\n"
                    "  private void tainted(WebView wv, Intent i) {\n"
                    "    wv.evaluateJavascript(\"cb('\" + i.getStringExtra(\"x\") + \"')\", null);\n"
                    "  }\n"
                    "  private void untainted(WebView wv) {\n"
                    "    String script = buildScript();\n"
                    "    wv.evaluateJavascript(script, null);\n"
                    "  }\n"
                    "}\n"
                ),
            })
            findings = [f for f in S.scan_code(src, app_package="com.demo.conf")
                        if f.rule_id == "WEB-EVALUATE-JS"]
            self.assertEqual(len(findings), 1)
            grouped = findings[0]
            self.assertEqual(grouped.extra.get("occurrences"), 2)
            self.assertEqual(grouped.confidence, "potential",
                             "one likely site must not upgrade the group")
            loc_confs = {ln.get("confidence") for ln in grouped.extra.get("locations") or []}
            self.assertEqual(loc_confs, {"likely", "potential"})

    def test_multihop_helper_resolution_and_cycle_guard(self):
        """static_graph resolves intra-package helpers up to depth 3, ignores unrelated methods, and breaks cycles."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.hops">\n'
                    '  <uses-sdk android:targetSdkVersion="35"/>\n'
                    '  <application>\n'
                    '    <activity android:name=".EntryActivity" android:exported="true">\n'
                    '      <intent-filter>\n'
                    '        <action android:name="android.intent.action.VIEW"/>\n'
                    '        <category android:name="android.intent.category.DEFAULT"/>\n'
                    '        <category android:name="android.intent.category.BROWSABLE"/>\n'
                    '        <data android:scheme="https" android:host="app.example.com"/>\n'
                    '        <uri-relative-filter-group android:allow="true">\n'
                    '          <data android:pathPattern=".*"/>\n'
                    '        </uri-relative-filter-group>\n'
                    '        <uri-relative-filter-group android:allow="false">\n'
                    '          <data android:pathPrefix="/admin"/>\n'
                    '        </uri-relative-filter-group>\n'
                    '      </intent-filter>\n'
                    '    </activity>\n'
                    '  </application>\n'
                    '</manifest>\n'
                ),
            })
            pkg_dir = src / "com" / "demo" / "hops"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "EntryActivity.java").write_text(
                "package com.demo.hops;\n"
                "import android.app.Activity;\n"
                "import android.content.Intent;\n"
                "public class EntryActivity extends Activity {\n"
                "    protected void onCreate() {\n"
                "        Intent i = getIntent();\n"
                "        String s1 = i.getStringExtra(\"hop0_key\");\n"
                "        HopOne.stepOne(i);\n"
                "        CycleA.ping(i);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (pkg_dir / "HopOne.java").write_text(
                "package com.demo.hops;\n"
                "import android.content.Intent;\n"
                "public class HopOne {\n"
                "    static void stepOne(Intent i) {\n"
                "        i.getStringExtra(\"hop1_key\");\n"
                "        HopTwo.stepTwo(i);\n"
                "    }\n"
                "    static void unrelated(Intent i) {\n"
                "        i.getStringExtra(\"unrelated_key\");\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (pkg_dir / "HopTwo.java").write_text(
                "package com.demo.hops;\n"
                "import android.content.Intent;\n"
                "public class HopTwo {\n"
                "    static void stepTwo(Intent i) {\n"
                "        i.getStringExtra(\"hop2_key\");\n"
                "        HopThree.stepThree(i);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (pkg_dir / "HopThree.java").write_text(
                "package com.demo.hops;\n"
                "import android.content.Intent;\n"
                "public class HopThree {\n"
                "    static void stepThree(Intent i) {\n"
                "        i.getStringExtra(\"hop3_key\");\n"
                "        i.getData();\n"
                "        HopFour.stepFour(i);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (pkg_dir / "HopFour.java").write_text(
                "package com.demo.hops;\n"
                "import android.content.Intent;\n"
                "public class HopFour {\n"
                "    static void stepFour(Intent i) {\n"
                "        i.getStringExtra(\"hop4_beyond_cap\");\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (pkg_dir / "CycleA.java").write_text(
                "package com.demo.hops;\n"
                "import android.content.Intent;\n"
                "public class CycleA {\n"
                "    static void ping(Intent i) {\n"
                "        i.getStringExtra(\"cycle_a\");\n"
                "        CycleB.pong(i);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (pkg_dir / "CycleB.java").write_text(
                "package com.demo.hops;\n"
                "import android.content.Intent;\n"
                "public class CycleB {\n"
                "    static void pong(Intent i) {\n"
                "        i.getStringExtra(\"cycle_b\");\n"
                "        CycleA.ping(i);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            entry_node = [c for c in graph["components"] if c["name"] == ".EntryActivity"][0]
            extras = set(entry_node["consumes_extras"])
            self.assertIn("hop0_key", extras)
            self.assertIn("hop1_key", extras)
            self.assertIn("hop2_key", extras)
            self.assertIn("hop3_key", extras)
            self.assertIn("cycle_a", extras)
            self.assertIn("cycle_b", extras)
            self.assertNotIn("hop4_beyond_cap", extras)
            self.assertNotIn("unrelated_key", extras)
            self.assertTrue(entry_node["uses_get_data"])

            # Verify <uri-relative-filter-group> propagation + shadowed deny rule check
            self.assertTrue(entry_node["deeplinks"][0].get("uri_relative_filter_groups"))
            self.assertIn(
                "uri_relative_filter_shadowed_deny",
                {u["kind"] for u in graph["unresolved_edges"]},
            )

    def test_smali_pending_intent_mutability_and_unsafe_implicit(self):
        """Smali fallback detects 0x2000000/0x0/0x1000000 mutable PendingIntents and respects 0x4000000 immutable."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            smali_dir = ap / "smali" / "com" / "demo" / "smalipi"
            smali_dir.mkdir(parents=True)
            (ap / "AndroidManifest.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.smalipi">\n'
                '  <uses-sdk android:targetSdkVersion="34"/>\n'
                '  <application><activity android:name=".PiActivity" android:exported="true"/></application>\n'
                '</manifest>\n',
                encoding="utf-8",
            )
            (smali_dir / "PiActivity.smali").write_text(
                ".class public Lcom/demo/smalipi/PiActivity;\n"
                ".super Landroid/app/Activity;\n"
                "\n"
                ".method public sendMutable(Landroid/content/Context;)V\n"
                "    const/4 v0, 0x0\n"
                "    new-instance v1, Landroid/content/Intent;\n"
                "    invoke-direct {v1}, Landroid/content/Intent;-><init>()V\n"
                "    const/high16 v2, 0x2000000\n"
                "    const/high16 v3, 0x1000000\n"
                "    or-int v2, v2, v3\n"
                "    invoke-static {p1, v0, v1, v2}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;\n"
                "    return-void\n"
                ".end method\n"
                "\n"
                ".method public sendImmutable(Landroid/content/Context;)V\n"
                "    const/4 v0, 0x0\n"
                "    new-instance v1, Landroid/content/Intent;\n"
                "    invoke-direct {v1}, Landroid/content/Intent;-><init>()V\n"
                "    const/high16 v2, 0x4000000\n"
                "    invoke-static {p1, v0, v1, v2}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;\n"
                "    return-void\n"
                ".end method\n",
                encoding="utf-8",
            )
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=None, smali_root=ap / "smali")
            pis = graph["pending_intents"]
            self.assertEqual(len(pis), 1)
            self.assertTrue(pis[0]["smali"])
            self.assertTrue(pis[0]["explicit_mutable_flag"])
            self.assertTrue(pis[0]["allow_unsafe_implicit_intent"])
            self.assertEqual(pis[0]["method"], "sendMutable")
            chains = [c for c in graph["chains"] if c["rule_id"] == "CHAIN-PENDINGINTENT-HIJACK"]
            self.assertEqual(len(chains), 1)
            self.assertTrue(chains[0]["allow_unsafe_implicit_intent"])

    def test_graph_var_flag_isolation_and_nested_json_quote_evaluate_js(self):
        """_var_has_flag stays within method scope & statement newlines; JSONObject.quote with nested parens is allowed unless single-quoted."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.variso">\n'
                    '  <uses-sdk android:targetSdkVersion="34"/>\n'
                    '  <application><activity android:name=".IsoAct" android:exported="true"/></application>\n'
                    '</manifest>\n'
                ),
            })
            pkg_dir = src / "com" / "demo" / "variso"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "IsoAct.kt").write_text(
                "package com.demo.variso\n"
                "import android.app.PendingIntent\n"
                "import android.content.Context\n"
                "import android.content.Intent\n"
                "import android.webkit.WebView\n"
                "import org.json.JSONObject\n"
                "class IsoAct {\n"
                "    fun safeMethod(ctx: Context) {\n"
                "        val flags = PendingIntent.FLAG_IMMUTABLE\n"
                "        PendingIntent.getActivity(ctx, 1, Intent(), flags)\n"
                "    }\n"
                "    fun crossMethodMutable(ctx: Context) {\n"
                "        val uninitialized = PendingIntent.FLAG_UPDATE_CURRENT\n"
                "        val flags = 0\n"
                "        val other = PendingIntent.FLAG_IMMUTABLE\n"
                "        PendingIntent.getBroadcast(ctx, 2, Intent(), flags)\n"
                "    }\n"
                "    fun safeEvalNestedQuote(wv: WebView, i: Intent) {\n"
                "        wv.evaluateJavascript(\"cb(\" + JSONObject.quote(i.getStringExtra(\"x\")) + \")\", null)\n"
                "    }\n"
                "    fun unsafeEvalSingleQuote(wv: WebView, i: Intent) {\n"
                "        wv.evaluateJavascript(\"cb('\" + JSONObject.quote(i.getStringExtra(\"x\")) + \"')\", null)\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            pis = graph["pending_intents"]
            self.assertEqual(len(pis), 1)
            self.assertEqual(pis[0]["method"], "crossMethodMutable")

            code_findings = {f.rule_id: f for f in S.scan_code(src, app_package="com.demo.variso")}
            self.assertIn("WEB-EVALUATE-JS", code_findings)
            eval_locs = code_findings["WEB-EVALUATE-JS"].extra["locations"]
            self.assertEqual(len(eval_locs), 1)
            self.assertIn("cb('", eval_locs[0]["snippet"])

    def test_exported_fileprovider_resource_xml_and_throws_openfile_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ap = t / "apktool"
            src = t / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.prov">\n'
                    '  <application>\n'
                    '    <provider android:name=".VulnContentProvider" android:authorities="com.demo.prov.files" android:exported="true">\n'
                    '      <meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/file_paths"/>\n'
                    '    </provider>\n'
                    '  </application>\n'
                    '</manifest>\n'
                ),
                "res/xml/file_paths.xml": '<paths><root-path name="root" path="."/></paths>\n',
            })
            _write_tree(src, {
                "com/demo/prov/VulnContentProvider.java": (
                    "package com.demo.prov;\n"
                    "import android.content.ContentProvider;\n"
                    "import android.net.Uri;\n"
                    "import android.os.ParcelFileDescriptor;\n"
                    "import java.io.File;\n"
                    "import java.io.FileNotFoundException;\n"
                    "public class VulnContentProvider extends ContentProvider {\n"
                    "    @Override\n"
                    "    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {\n"
                    "        return ParcelFileDescriptor.open(new File(uri.getLastPathSegment()), ParcelFileDescriptor.MODE_READ_ONLY);\n"
                    "    }\n"
                    "}\n"
                ),
            })
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            prov = next(c for c in md["components"] if c["tag"] == "provider")
            self.assertEqual(prov["metadata"][0]["value"], "@xml/file_paths")
            graph = SG.build_component_graph(md, ap=ap, java_src=src)
            chain_ids = {f.rule_id for f in SG.graph_findings(md, graph=graph)}
            self.assertIn("CHAIN-EXPORTED-PROVIDER-TRAVERSAL", chain_ids)

    def test_context_index_matches_single_call_context_extractor(self):
        java_src = (
            "package com.demo.ctx;\n"
            '/* fake { class Ignored { void decoy() {} } } */\n'
            "public class Outer {\n"
            '    private static final String NOISE = "class Fake { void nope() {} }";\n'
            "    public static class Inner {\n"
            "        public void run(android.webkit.WebView w) {\n"
            "            w.setWebViewClient(new android.webkit.WebViewClient() {\n"
            "                public void onPageFinished() {\n"
            "                    doWork();\n"
            "                }\n"
            "            });\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        j_idx = SC._JavaKotlinContextIndex(java_src, "com/demo/ctx/Outer.java")
        for needle in ("NOISE", "setWebViewClient", "doWork()"):
            pos = java_src.index(needle)
            self.assertEqual(
                j_idx.at(pos),
                SC._extract_java_kotlin_context(java_src, pos, "com/demo/ctx/Outer.java"),
                f"mismatch for Java needle {needle}",
            )

        kt_src = (
            "package com.demo.kt\n"
            "class Box {\n"
            "    companion object Factory {\n"
            '        fun build() = "http://insecure.example"\n'
            "    }\n"
            "    fun blockMethod(v: String) {\n"
            "        println(v)\n"
            "    }\n"
            "}\n"
        )
        k_idx = SC._JavaKotlinContextIndex(kt_src, "com/demo/kt/Box.kt")
        for needle in ("insecure.example", "println(v)"):
            pos = kt_src.index(needle)
            self.assertEqual(
                k_idx.at(pos),
                SC._extract_java_kotlin_context(kt_src, pos, "com/demo/kt/Box.kt"),
                f"mismatch for Kotlin needle {needle}",
            )

    def test_collect_handler_facts_scales_linearly_on_large_file(self):
        import time

        lines = [
            "package com.demo.scale;",
            "import android.app.PendingIntent;",
            "import android.content.Context;",
            "import android.content.Intent;",
            "public class Helper { public static void ping() {} public void work() {} }",
            "public class BigActivity {",
            "    private Helper h = new Helper();",
            "    public void big(Context ctx, Intent intent) {",
            '        String k = intent.getStringExtra("secret_extra");',
        ]
        for i in range(800):
            lines.append(f"        Helper.ping(); h.work(); int x{i} = {i};")
        lines.extend([
            "        PendingIntent.getActivity(ctx, 0, new Intent(\"com.demo.ACT\"), 0);",
            "    }",
            "}",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            pkg_dir = src / "com" / "demo" / "scale"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "BigActivity.java").write_text("\n".join(lines), encoding="utf-8")

            t0 = time.monotonic()
            facts, pis = SG._collect_handler_facts(src, app_package="com.demo.scale")
            elapsed = time.monotonic() - t0

        self.assertLess(elapsed, 5.0)
        self.assertIn("secret_extra", facts["com.demo.scale.BigActivity"]["extras"])
        self.assertIn(("com.demo.scale.Helper", "ping"), facts["com.demo.scale.BigActivity"]["helpers"])
        self.assertIn(("com.demo.scale.Helper", "work"), facts["com.demo.scale.BigActivity"]["helpers"])
        self.assertEqual(len(pis), 1)
        self.assertEqual(pis[0]["method"], "big")

    def test_modulate_reachability_severity_reduces_internal_and_preserves_exported(self):
        findings = [
            RM.Finding(
                rule_id="WEB-JS-BRIDGE",
                title="JavaScript bridge exposed",
                severity="high",
                masvs="MASVS-PLATFORM-2",
                confidence="likely",
                evidence="addJavascriptInterface inside internal screen",
                location="com/demo/InternalWebActivity.java:15",
                reachability="internal",
                reachability_annotation="component not exported",
            ),
            RM.Finding(
                rule_id="WEB-JS-BRIDGE",
                title="JavaScript bridge exposed",
                severity="high",
                masvs="MASVS-PLATFORM-2",
                confidence="likely",
                evidence="addJavascriptInterface inside exported screen",
                location="com/demo/ExportedWebActivity.java:15",
                reachability="any_app",
                reachability_annotation="exported without permission",
            ),
            RM.Finding(
                rule_id="IPC-EXEC",
                title="Command execution sink",
                severity="critical",
                masvs="MASVS-CODE-4",
                confidence="likely",
                evidence="Runtime.exec inside launcher activity",
                location="com/demo/LauncherActivity.java:22",
                reachability="launcher",
            ),
            RM.Finding(
                rule_id="WEB-JS-BRIDGE",
                title="Local WebView bridge",
                severity="low",
                masvs="MASVS-PLATFORM-2",
                confidence="potential",
                evidence="local asset bridge",
                location="com/demo/LocalWebActivity.java:12",
                reachability="internal",
                extra={"trust_boundary": "trusted_local_only"},
            ),
            RM.Finding(
                rule_id="WEB-ASSET-LOADER",
                title="WebViewAssetLoader used",
                severity="info",
                masvs="MASVS-PLATFORM-2",
                confidence="confirmed",
                evidence="WebViewAssetLoader present",
                location="com/demo/SafeWebActivity.java:9",
                reachability="internal",
                positive=True,
            ),
        ]
        S.modulate_reachability_severity(findings)

        internal_bridge, exported_bridge, launcher_exec, local_bridge, pos_loader = findings
        self.assertEqual(internal_bridge.severity, "medium")
        self.assertEqual(internal_bridge.extra.get("pre_reachability_severity"), "high")
        self.assertIn("severity reduced high->medium", internal_bridge.reachability_annotation)

        self.assertEqual(exported_bridge.severity, "high")
        self.assertNotIn("pre_reachability_severity", exported_bridge.extra)

        self.assertEqual(launcher_exec.severity, "high")
        self.assertEqual(launcher_exec.extra.get("pre_reachability_severity"), "critical")

        self.assertEqual(local_bridge.severity, "low")
        self.assertNotIn("pre_reachability_severity", local_bridge.extra)

        self.assertEqual(pos_loader.severity, "info")

        sarif = json.loads(R.render_sarif([internal_bridge.as_dict() | internal_bridge.extra], context={"pkg": "com.demo"}))
        props = sarif["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["severity"], "medium")
        self.assertEqual(props["preReachabilitySeverity"], "high")


if __name__ == "__main__":
    unittest.main()
