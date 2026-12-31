"""Focused component-to-sink flow evidence: source/sink/entity/location, potential confidence, clean negatives."""
from __future__ import annotations

import json
import os
import re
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
from lib import rules_manifest as RM  # noqa: E402
from lib import static as S  # noqa: E402
from lib import static_ast as SAST  # noqa: E402
from lib import static_flows as SF  # noqa: E402
from lib import static_scan_code as SCN  # noqa: E402


def _write_tree(base: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


DEEPLINK_ACTIVITY_MANIFEST = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}">\n'
    '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
    "  <application>\n"
    '    <activity android:name=".Main" android:exported="{exported}">\n'
    "      <intent-filter>\n"
    '        <action android:name="android.intent.action.VIEW"/>\n'
    '        <category android:name="android.intent.category.DEFAULT"/>\n'
    '        <category android:name="android.intent.category.BROWSABLE"/>\n'
    '        <data android:scheme="app" android:host="go"/>\n'
    "      </intent-filter>\n"
    "    </activity>\n"
    "  </application>\n"
    "</manifest>\n"
)


def _manifest(pkg: str = "com.demo.flows", exported: str = "true") -> str:
    return DEEPLINK_ACTIVITY_MANIFEST.format(pkg=pkg, exported=exported)


def _parse_manifest(ap: Path):
    return S.parse_manifest(ap / "AndroidManifest.xml")


def _graph_for(ap: Path, src: Path | None):
    md = _parse_manifest(ap)
    return S.build_component_graph(md, ap=ap, java_src=src)


class TestFocusedFlowEngine(unittest.TestCase):
    """Method-scoped untrusted-input -> sink flows for reachable components."""

    def _model(self, src_files: dict[str, str], *, exported: str = "true", pkg: str = "com.demo.flows"):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {"AndroidManifest.xml": _manifest(pkg=pkg, exported=exported)})
            _write_tree(src, src_files)
            graph = _graph_for(ap, src)
            model = SF.build_focused_flows(src, app_package=pkg, component_graph=graph)
            findings = SF.flow_findings(model)
            # Deep-copy out of the temp dir is unnecessary: the model is plain data.
            return model, findings

    def test_deeplink_extra_to_sql_and_webview_sinks(self):
        model, findings = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.app.Activity;\n"
                "import android.database.sqlite.SQLiteDatabase;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void onCreate(SQLiteDatabase db, WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "    db.rawQuery(\"SELECT * FROM t WHERE u='\" + u + \"'\", null);\n"
                "    wv.loadUrl(u);\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(model["summary"]["flows"], 2)
        kinds = {o["sink_kind"] for o in model["flows"]}
        self.assertEqual(kinds, {"sql_execution", "webview_load"})
        sql = next(o for o in model["flows"] if o["sink_kind"] == "sql_execution")
        # Source, sink, entity and both locations are preserved per occurrence.
        self.assertEqual(sql["input"]["read"], 'getStringExtra("url")')
        self.assertEqual(sql["input"]["var"], "u")
        self.assertEqual(sql["input"]["file"], "com/demo/flows/Main.java")
        self.assertEqual(sql["sink"]["method"], "onCreate")
        self.assertEqual(sql["cls"], "com.demo.flows.Main")
        self.assertEqual(sql["smali_class"], "Lcom/demo/flows/Main;")
        self.assertEqual(sql["reachability"], "any_app")
        self.assertEqual(sql["confidence"], "potential")
        self.assertLess(sql["input"]["line"], sql["sink"]["line"])

        by_kind = {f.extra["sink_kind"]: f for f in findings}
        self.assertEqual(set(by_kind), {"sql_execution", "webview_load"})
        sql_f = by_kind["sql_execution"]
        self.assertIsInstance(sql_f, RM.Finding)
        self.assertEqual(sql_f.rule_id, "CHAIN-EXPORTED-INPUT-SINK")
        self.assertEqual(sql_f.confidence, "potential")
        self.assertEqual(sql_f.severity, "high")
        self.assertEqual(sql_f.location, f"com/demo/flows/Main.java:{sql['sink']['line']}")
        self.assertEqual(sql_f.extra["occurrences"], 1)
        self.assertEqual(sql_f.extra["cls"], "com.demo.flows.Main")
        self.assertEqual(sql_f.extra["component"], ".Main")
        self.assertEqual(sql_f.extra["flow_scope"], "same_method")
        flows = sql_f.extra["code_flows"]
        self.assertEqual(len(flows), 2)
        self.assertIn("untrusted input read", flows[0]["detail"])
        self.assertIn("rawQuery(", flows[1]["detail"])
        self.assertEqual(flows[1]["line"], sql["sink"]["line"])
        # The deep-link entrypoint stays attached to the flow evidence.
        self.assertIn("app://go", sql_f.evidence)
        self.assertIn("app://go", sql_f.extra["entrypoints"])

    def test_parameterized_query_and_literal_sinks_stay_silent(self):
        model, findings = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.app.Activity;\n"
                "import android.database.sqlite.SQLiteDatabase;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void onCreate(SQLiteDatabase db, WebView wv) {\n"
                '    String u = getIntent().getStringExtra("u");\n'
                '    db.rawQuery("SELECT * FROM t WHERE u = ?", new String[]{u});\n'
                '    wv.loadUrl("https://static.example.test/page");\n'
                '    db.execSQL("CREATE TABLE IF NOT EXISTS t (u TEXT)");\n'
                "  }\n"
                "  void compare(WebView wv) {\n"
                '    String expected = "about:blank";\n'
                '    if (expected == getIntent().getStringExtra("k")) { return; }\n'
                "    wv.loadUrl(expected);\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(model["flows"], [])
        self.assertEqual(findings, [])

    def test_internal_component_is_not_a_flow_source(self):
        model, findings = self._model(
            {
                "com/demo/flows/Main.java": (
                    "package com.demo.flows;\n"
                    "import android.app.Activity;\n"
                    "import android.webkit.WebView;\n"
                    "public class Main extends Activity {\n"
                    "  void open(WebView wv) {\n"
                    '    wv.loadUrl(getIntent().getStringExtra("url"));\n'
                    "  }\n"
                    "}\n"
                ),
            },
            exported="false",
        )
        self.assertEqual(model["components_analyzed"], 0)
        self.assertEqual(model["flows"], [])
        self.assertEqual(findings, [])

    def test_inline_read_inside_sink_argument(self):
        model, findings = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    wv.loadUrl(getIntent().getStringExtra("url"));\n'
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(len(model["flows"]), 1)
        occ = model["flows"][0]
        self.assertEqual(occ["sink_kind"], "webview_load")
        self.assertEqual(occ["input"]["var"], "")
        self.assertIn("getStringExtra", occ["input"]["read"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].extra["occurrences"], 1)

    def test_command_exec_intent_parse_and_key_material(self):
        model, findings = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.app.Activity;\n"
                "import android.content.Intent;\n"
                "import javax.crypto.spec.SecretKeySpec;\n"
                "public class Main extends Activity {\n"
                "  void onCreate() throws Exception {\n"
                '    String u = getIntent().getStringExtra("cmd");\n'
                "    Runtime.getRuntime().exec(u);\n"
                "    Intent i = Intent.parseUri(u, Intent.URI_INTENT_SCHEME);\n"
                '    new SecretKeySpec(u.getBytes(), "AES");\n'
                "  }\n"
                "}\n"
            ),
        })
        kinds = {o["sink_kind"]: o["severity"] for o in model["flows"]}
        self.assertEqual(kinds, {"command_exec": "high", "intent_parse": "high", "key_material": "medium"})
        by_rule = {f.rule_id for f in findings}
        self.assertEqual(by_rule, {"CHAIN-EXPORTED-INPUT-SINK", "CHAIN-UNTRUSTED-KEY-MATERIAL"})
        key_f = next(f for f in findings if f.rule_id == "CHAIN-UNTRUSTED-KEY-MATERIAL")
        self.assertEqual(key_f.severity, "medium")
        self.assertEqual(key_f.confidence, "potential")
        self.assertEqual(key_f.extra["sink_kind"], "key_material")
        self.assertIn("SecretKeySpec", key_f.extra["code_flows"][1]["detail"])
        # An IV built from a tainted value is key-material provenance too.
        model2, findings2 = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.app.Activity;\n"
                "import javax.crypto.spec.IvParameterSpec;\n"
                "public class Main extends Activity {\n"
                "  byte[] go() throws Exception {\n"
                '    byte[] iv = getIntent().getStringArrayExtra("iv")[0].getBytes();\n'
                "    new IvParameterSpec(iv);\n"
                "    return iv;\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual([o["sink_kind"] for o in model2["flows"]], ["key_material"])
        self.assertEqual([f.rule_id for f in findings2], ["CHAIN-UNTRUSTED-KEY-MATERIAL"])

    def test_flow_is_method_scoped_not_file_wide(self):
        """A read in one method and a sink in a sibling method are not a flow."""
        model, findings = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void read() {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "  }\n"
                "  void sink(WebView wv) {\n"
                "    wv.loadUrl(u);\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(model["flows"], [])
        self.assertEqual(findings, [])

    def test_scheme_host_validation_between_read_and_sink_suppresses(self):
        model, findings = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.app.Activity;\n"
                "import android.net.Uri;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                '    if (!"https".equals(Uri.parse(u).getScheme())) { return; }\n'
                "    wv.loadUrl(u);\n"
                "  }\n"
                "  void open2(WebView wv) {\n"
                '    String v = getIntent().getStringExtra("url");\n'
                '    if (v == null || !v.startsWith("https://")) { return; }\n'
                "    wv.loadUrl(v);\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(model["flows"], [])
        self.assertEqual(findings, [])

    def test_helper_class_with_same_pattern_is_not_a_source(self):
        """Only manifest components carry untrusted-boundary flow evidence."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.helpers">\n'
                    '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                    '  <application><activity android:name=".Main" android:exported="true"/></application>\n'
                    "</manifest>\n"
                ),
            })
            _write_tree(src, {
                "com/demo/helpers/Main.java": (
                    "package com.demo.helpers;\n"
                    "import android.app.Activity;\n"
                    "public class Main extends Activity { void idle() {} }\n"
                ),
                "com/demo/helpers/Helper.java": (
                    "package com.demo.helpers;\n"
                    "import android.webkit.WebView;\n"
                    "public class Helper {\n"
                    "  void open(WebView wv) {\n"
                    '    wv.loadUrl(getIntent().getStringExtra("url"));\n'
                    "  }\n"
                    "}\n"
                ),
            })
            graph = _graph_for(ap, src)
            model = SF.build_focused_flows(src, app_package="com.demo.helpers", component_graph=graph)
            self.assertEqual(model["flows"], [])

    def test_subpackaged_component_class_is_attributed(self):
        """Components live in subpackages: attribution keys on the file's package."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.real.app">\n'
                    '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                    '  <application>'
                    '<activity android:name=".ui.MainActivity" android:exported="true">'
                    "<intent-filter>"
                    '<action android:name="android.intent.action.VIEW"/>'
                    '<category android:name="android.intent.category.BROWSABLE"/>'
                    '<data android:scheme="app" android:host="go"/>'
                    "</intent-filter>"
                    "</activity>"
                    "</application>\n"
                    "</manifest>\n"
                ),
            })
            _write_tree(src, {
                "com/real/app/ui/MainActivity.java": (
                    "package com.real.app.ui;\n"
                    "import android.app.Activity;\n"
                    "import android.webkit.WebView;\n"
                    "public class MainActivity extends Activity {\n"
                    "  void open(WebView wv) {\n"
                    '    String u = getIntent().getStringExtra("url");\n'
                    "    wv.loadUrl(u);\n"
                    "  }\n"
                    "}\n"
                ),
            })
            graph = _graph_for(ap, src)
            self.assertEqual(graph["components"][0]["id"], "com.real.app.ui.MainActivity")
            model = SF.build_focused_flows(src, app_package="com.real.app", component_graph=graph)
            self.assertEqual(len(model["flows"]), 1)
            self.assertEqual(model["flows"][0]["cls"], "com.real.app.ui.MainActivity")
            findings = SF.flow_findings(model)
            self.assertEqual(findings[0].extra["cls"], "com.real.app.ui.MainActivity")

    def test_renamed_class_still_matches_its_manifest_component(self):
        """An obfuscated manifest/component name is matched by its declaration.

        Manifest component names survive obfuscation (they must match the
        dex), so the decompiled declaration carries the same — possibly
        obfuscated — identifier.  Attribution keys on the declared class, not
        the file name.
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.obf">\n'
                    '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                    '  <application><activity android:name=".b" android:exported="true"/></application>\n'
                    "</manifest>\n"
                ),
            })
            _write_tree(src, {
                "com/demo/obf/x.java": (
                    "package com.demo.obf;\n"
                    "import android.app.Activity;\n"
                    "import android.webkit.WebView;\n"
                    "public class b extends Activity {\n"
                    "  void open(WebView wv) {\n"
                    '    wv.loadUrl(getIntent().getStringExtra("u"));\n'
                    "  }\n"
                    "}\n"
                ),
            })
            graph = _graph_for(ap, src)
            self.assertEqual(graph["components"][0]["id"], "com.demo.obf.b")
            model = SF.build_focused_flows(src, app_package="com.demo.obf", component_graph=graph)
            self.assertEqual(len(model["flows"]), 1)
            occ = model["flows"][0]
            self.assertEqual(occ["cls"], "com.demo.obf.b")
            self.assertEqual(occ["smali_class"], "Lcom/demo/obf/b;")
            findings = SF.flow_findings(model)
            self.assertEqual(findings[0].extra["cls"], "com.demo.obf.b")
            self.assertEqual(findings[0].extra["smali_class"], "Lcom/demo/obf/b;")

    def test_equals_inside_statement_literal_is_not_an_assignment(self):
        """A SQL fragment in the same statement cannot forge a taint variable."""
        model, findings = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.app.Activity;\n"
                "public class Main extends Activity {\n"
                "  void query() {\n"
                "    String q = \"SELECT * FROM t WHERE a='\" + getIntent().getStringExtra(\"q\") + \"'\";\n"
                "    db.execSQL(q);\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(len(model["flows"]), 1)
        self.assertEqual(model["flows"][0]["input"]["var"], "q")
        self.assertEqual(model["flows"][0]["sink_kind"], "sql_execution")
        self.assertEqual(len(findings), 1)

    def test_receiver_exec_flow(self):
        """An exported receiver passing an extra into command execution."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {
                "AndroidManifest.xml": (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.rcv">\n'
                    '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                    '  <application><receiver android:name=".Boot" android:exported="true"/></application>\n'
                    "</manifest>\n"
                ),
            })
            _write_tree(src, {
                "com/demo/rcv/Boot.java": (
                    "package com.demo.rcv;\n"
                    "import android.content.BroadcastReceiver;\n"
                    "import android.content.Context;\n"
                    "import android.content.Intent;\n"
                    "public class Boot extends BroadcastReceiver {\n"
                    "  @Override public void onReceive(Context c, Intent i) {\n"
                    '    String cmd = i.getStringExtra("cmd");\n'
                    "    try { Runtime.getRuntime().exec(cmd); } catch (Exception e) { }\n"
                    "  }\n"
                    "}\n"
                ),
            })
            graph = _graph_for(ap, src)
            model = SF.build_focused_flows(src, app_package="com.demo.rcv", component_graph=graph)
            self.assertEqual(len(model["flows"]), 1)
            occ = model["flows"][0]
            self.assertEqual(occ["sink_kind"], "command_exec")
            self.assertEqual(occ["sink"]["method"], "onReceive")
            self.assertEqual(occ["severity"], "high")
            findings = SF.flow_findings(model)
            self.assertEqual(findings[0].severity, "high")
            self.assertEqual(findings[0].confidence, "potential")

    def test_callback_body_reference_is_not_the_enclosing_sink_argument(self):
        """A value used inside a callback passed *as* a sink argument does not
        reach the enclosing call: the script argument is a literal here, and
        the reads feed the callback's own sinks instead."""
        model, findings = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends android.app.Activity {\n"
                "  void eval(WebView wv) {\n"
                '    String page = getIntent().getStringExtra("page");\n'
                '    wv.evaluateJavascript("init()", new android.webkit.ValueCallback<String>() {\n'
                "      @Override public void onReceiveValue(String v) {\n"
                '        String inner = getIntent().getStringExtra("inner");\n'
                "        other.loadUrl(inner);\n"
                "        other.loadUrl(page);\n"
                "      }\n"
                "    });\n"
                "  }\n"
                "}\n"
            ),
        })
        kinds = {(o["sink_kind"], o["sink"]["line"], o["input"]["line"]) for o in model["flows"]}
        # The callback's own loadUrl flows (inner read → its sink, captured
        # page → its sink) stay; the enclosing evaluateJavascript — whose
        # script argument is a literal — gets no flow for them.
        self.assertEqual(kinds, {("webview_load", 9, 8), ("webview_load", 10, 5)})
        self.assertFalse(any(o["sink_kind"] == "js_injection" for o in model["flows"]))
        # The still-reported flows keep the callback method as their sink site.
        for o in model["flows"]:
            self.assertEqual(o["sink"]["method"], "onReceiveValue")

    def test_validation_inside_a_callback_does_not_guard_a_straight_line_sink(self):
        """A scheme check in a callback body runs later, on a different
        invocation: it must not suppress the straight-line sink flow, while
        the same check in the sink's own nesting context still does."""
        model, findings = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.net.Uri;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends android.app.Activity {\n"
                "  void deferred(WebView wv, Runnable r) {\n"
                '    String u = getIntent().getStringExtra("u");\n'
                "    wv.post(new Runnable() {\n"
                "      public void run() {\n"
                "        if (Uri.parse(u).getScheme() == null) { return; }\n"
                "      }\n"
                "    });\n"
                "    wv.loadUrl(u);\n"
                "  }\n"
                "  void inline(WebView wv) {\n"
                '    String v = getIntent().getStringExtra("v");\n'
                "    if (Uri.parse(v).getScheme() == null) { return; }\n"
                "    wv.loadUrl(v);\n"
                "  }\n"
                "}\n"
            ),
        })
        kinds = {(o["input"]["line"], o["sink"]["line"]) for o in model["flows"]}
        # The deferred check does not guard the straight-line sink...
        self.assertIn((6, 12), kinds)
        # ...while the in-context check still suppresses its sink.
        self.assertNotIn((15, 17), kinds)
        self.assertEqual(len(model["flows"]), 1)

    def test_kotlin_deeplink_flow(self):
        model, findings = self._model({
            "com/demo/flows/Main.kt": (
                "package com.demo.flows\n"
                "import android.app.Activity\n"
                "import android.webkit.WebView\n"
                "class Main : Activity() {\n"
                "  fun open(wv: WebView) {\n"
                '    val u = intent.getStringExtra("url")\n'
                "    wv.loadUrl(u)\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(len(model["flows"]), 1)
        self.assertEqual(model["flows"][0]["sink_kind"], "webview_load")
        self.assertEqual(model["flows"][0]["input"]["var"], "u")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].confidence, "potential")

    def test_sinks_inside_anonymous_listeners_stay_in_the_component_scope(self):
        model, _findings = self._model({
            "com/demo/flows/Main.java": (
                "package com.demo.flows;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    final String u = getIntent().getStringExtra("url");\n'
                "    wv.setWebViewClient(new android.webkit.WebViewClient() {\n"
                "      public void onPageFinished(WebView view, String url) {\n"
                "        view.loadUrl(u);\n"
                "      }\n"
                "    });\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(len(model["flows"]), 1)
        occ = model["flows"][0]
        self.assertEqual(occ["sink"]["method"], "onPageFinished")
        self.assertEqual(occ["cls"], "com.demo.flows.Main")

    def test_empty_or_absent_graph_yields_empty_model(self):
        self.assertEqual(SF.build_focused_flows(None, component_graph={"components": []})["flows"], [])
        self.assertEqual(SF.build_focused_flows(Path("/nonexistent"), component_graph=None)["flows"], [])
        empty = SF.build_focused_flows(Path("/nonexistent"), component_graph=None)
        self.assertEqual(empty["schema_version"], SF.FLOWS_SCHEMA_VERSION)
        self.assertEqual(SF.flow_findings({}), [])
        self.assertEqual(SF.flow_findings(None), [])

    def test_occurrence_grouping_location_cap_and_reachability_annotation(self):
        body = (
            "package com.demo.flows;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
        )
        lines = []
        for i in range(6):
            lines.append(f"  void open{i}(WebView wv) {{")
            lines.append('    String u = getIntent().getStringExtra("url");')
            lines.append("    wv.loadUrl(u);")
            lines.append("  }")
        model, findings = self._model({
            "com/demo/flows/Main.java": body + "\n".join(lines) + "\n}\n",
        })
        self.assertEqual(model["summary"]["flows"], 6)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.extra["occurrences"], 6)
        self.assertLessEqual(len(f.extra["locations"]), 20)
        self.assertFalse(f.extra["locations_truncated"])
        # Every grouped occurrence keeps its own sink method.
        self.assertEqual(
            [loc["method"] for loc in f.extra["locations"]],
            [f"open{i}" for i in range(6)],
        )
        self.assertEqual(f.reachability, "any_app")
        self.assertIn("does not track aliasing", f.reachability_annotation)


class TestFlowPipelineIntegration(unittest.TestCase):
    """End-to-end: the flow model persists in static.json and codeFlows reach SARIF."""

    def setUp(self):
        self.old_cfg = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_cfg

    def test_analyse_apk_emits_flow_findings_and_persists_the_model(self):
        import lib.inventory as INV

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            slug_dir = work / "com.demo.e2eflow"
            apktool = slug_dir / "apktool"
            jadx = slug_dir / "jadx"
            apktool.mkdir(parents=True)
            jadx.mkdir(parents=True)
            (apktool / "AndroidManifest.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.e2eflow">\n'
                '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                "  <application>\n"
                '    <activity android:name=".Main" android:exported="true">\n'
                "      <intent-filter>\n"
                '        <action android:name="android.intent.action.VIEW"/>\n'
                '        <category android:name="android.intent.category.BROWSABLE"/>\n'
                '        <data android:scheme="app" android:host="go"/>\n'
                "      </intent-filter>\n"
                "    </activity>\n"
                "  </application>\n"
                "</manifest>\n",
                encoding="utf-8",
            )
            src_root = jadx / "sources" / "com" / "demo" / "e2eflow"
            src_root.mkdir(parents=True)
            (src_root / "Main.java").write_text(
                "package com.demo.e2eflow;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "    wv.loadUrl(u);\n"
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
            inv = {"package": "com.demo.e2eflow", "cert": {}, "badging": {}}
            with mock.patch.object(S, "decode", return_value=apktool), \
                 mock.patch.object(S, "decompile", return_value=jadx), \
                 mock.patch.object(INV, "inventory", return_value=inv):
                res = S.analyse_apk(apk, cfg=cfg, skip_decompile=True)

            model = res.get("focused_flows")
            self.assertIsInstance(model, dict)
            self.assertEqual(model["summary"]["flows"], 1)
            self.assertEqual(model["flows"][0]["sink_kind"], "webview_load")

            by_id = {f["rule_id"]: f for f in res["findings"]}
            self.assertIn("CHAIN-EXPORTED-INPUT-SINK", by_id)
            flow_f = by_id["CHAIN-EXPORTED-INPUT-SINK"]
            self.assertEqual(flow_f["confidence"], "potential")
            self.assertEqual(flow_f["severity"], "medium")
            self.assertEqual(len(flow_f.get("code_flows") or []), 2)
            self.assertEqual(flow_f.get("reachability"), "any_app")
            # Component reachability annotation joins the graph verdict.
            self.assertEqual(flow_f.get("component_reachability", {}).get("component"), ".Main")

            sarif_doc = json.loads(R.render_sarif([dict(flow_f)]))
            schema = json.loads(
                (ROOT / "audit" / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
            )
            jsonschema.validate(instance=sarif_doc, schema=schema)
            result = sarif_doc["runs"][0]["results"][0]
            self.assertIn("codeFlows", result)
            locations = result["codeFlows"][0]["threadFlows"][0]["locations"]
            self.assertEqual(len(locations), 2)
            self.assertEqual(
                locations[0]["location"]["physicalLocation"]["region"]["startLine"],
                6,
            )
            self.assertEqual(
                locations[1]["location"]["physicalLocation"]["region"]["startLine"],
                7,
            )

    def test_component_reachability_annotation_applies_to_flow_findings(self):
        items = [{
            "rule_id": "CHAIN-EXPORTED-INPUT-SINK",
            "title": "t",
            "severity": "high",
            "confidence": "potential",
            "evidence": "flow evidence",
            "location": "com/demo/Main.java:7",
            "extra": {"cls": "com.demo.app.Main", "component": ".Main"},
            "source": "static",
        }]
        graph = {
            "package": "com.demo.app",
            "components": [{
                "id": "com.demo.app.Main",
                "name": ".Main",
                "tag": "activity",
                "effective_exported": True,
                "reachability": "any_app",
                "reachability_reason": "Exported activity reachable by any third-party app",
                "consumes_extras": ["url"],
            }],
            "summary": {"components_total": 1, "exported_total": 1, "unresolved_edges": 0},
        }
        out = S.annotate_component_reachability(items, graph)[0]
        self.assertEqual(out["reachability"], "any_app")
        self.assertIn("Exported activity reachable", out["reachability_annotation"])
        self.assertEqual(out["component_reachability"]["component"], ".Main")


class TestFlowdroidBoundaries(unittest.TestCase):
    """FlowDroid stays mapping-only, double-gated and off by default."""

    def test_flowdroid_is_not_enabled_by_default(self):
        from lib import flowdroid_plugin as FP

        self.assertFalse(FP.is_enabled({}))
        self.assertFalse(FP.is_enabled(None))
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(FP.EXPERIMENTAL_ENV, None)
            self.assertFalse(FP.experimental_gate_ok())

    def test_mapping_only_adapter_shape_unchanged(self):
        """The adapter still launches its documented protocol: no engine integration."""
        from lib import flowdroid_plugin as FP

        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "flowdroid-fake"
            fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake.chmod(0o755)
            cmd = FP.flowdroid_command({"analyzers": {"flowdroid": {"binary": str(fake)}}})
            self.assertEqual(cmd, [str(fake)])
        cfg = {"analyzers": {"flowdroid": {"enabled": True, "binary": "definitely-not-on-path-xyz"}}}
        self.assertIsNone(FP.flowdroid_command(cfg))

    @unittest.skipUnless(
        os.environ.get("SECAUDIT_FLOWDROID_LIVE") == "1",
        "live FlowDroid conformance is opt-in: export SECAUDIT_FLOWDROID_LIVE=1 with a real, "
        "version-pinned flowdroid launcher on PATH (stock integration is unproven)",
    )
    def test_live_flowdroid_run(self):
        """Live conformance against a real FlowDroid: runs only when explicitly opted in.

        With a real engine installed this proves the end-to-end path (launch,
        parse, canonical artefact); without one the default suite never claims
        stock FlowDroid works.
        """
        from lib import flowdroid_plugin as FP

        cfg = {"analyzers": {"flowdroid": {"enabled": True}}}
        if FP.flowdroid_command(cfg) is None:
            self.skipTest("flowdroid launcher unavailable")
        apk = ROOT / "apks" / "sec-fixture-vuln.apk"
        if not apk.is_file():
            self.skipTest("fixture APK unavailable")
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {FP.EXPERIMENTAL_ENV: "1"}):
                doc = FP.scan_apk(apk, cfg=cfg, workdir=Path(td))
        self.assertEqual(doc["engine"], "flowdroid")
        self.assertEqual(doc["confidence_ceiling"], "potential")
        for f in doc["findings"]:
            self.assertEqual(f["confidence"], "potential")
            self.assertTrue(f["rule_id"].startswith("FLOW-"))


class TestMultiHopFocusedFlows(unittest.TestCase):
    """Bounded multi-hop intra-procedural propagation, cycles, and validation."""

    def _model(
        self,
        src_files: dict[str, str],
        *,
        max_hops: int = SF.DEFAULT_MAX_FLOW_HOPS,
    ):
        pkg = "com.demo.multihop"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {"AndroidManifest.xml": _manifest(pkg=pkg, exported="true")})
            _write_tree(src, src_files)
            graph = _graph_for(ap, src)
            model = SF.build_focused_flows(
                src, app_package=pkg, component_graph=graph, max_hops=max_hops,
            )
            findings = SF.flow_findings(model)
            return model, findings

    def test_two_three_and_four_hop_chains_and_code_flows(self):
        java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void twoHops(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    String b = a.trim();\n"
            "    String c = buildUrl(b);\n"
            "    wv.loadUrl(c);\n"
            "  }\n"
            "  void fourHops(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    String b = a.trim();\n"
            "    String c = buildUrl(b);\n"
            '    String d = c.replace(" ", "%20");\n'
            "    String e = wrap(d);\n"
            "    wv.loadUrl(e);\n"
            "  }\n"
            "}\n"
        )
        model, findings = self._model({"com/demo/multihop/Main.java": java})
        self.assertEqual(model["summary"]["flows"], 2)
        by_method = {o["sink"]["method"]: o for o in model["flows"]}
        self.assertEqual(by_method["twoHops"]["hops"], 2)
        self.assertEqual(by_method["fourHops"]["hops"], 4)
        self.assertEqual(len(by_method["fourHops"]["chain"]), 4)
        for occ in model["flows"]:
            self.assertEqual(occ["confidence"], "potential")
            self.assertEqual(occ["input"]["var"], "a")

        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.confidence, "potential")
        steps = f.extra["code_flows"]
        self.assertTrue(any("propagated a -> b" in s["detail"] for s in steps))
        self.assertTrue(any("propagated d -> e" in s["detail"] for s in steps))

        # Five hops exceed the default cap of 4, staying silent until raised.
        five_hop_java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void fiveHops(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    String b = a.trim();\n"
            "    String c = buildUrl(b);\n"
            "    String d = normalize(c);\n"
            "    String e = wrap(d);\n"
            "    String f = finalizeUrl(e);\n"
            "    wv.loadUrl(f);\n"
            "  }\n"
            "}\n"
        )
        m_default, f_default = self._model({"com/demo/multihop/Main.java": five_hop_java})
        self.assertEqual(m_default["flows"], [])
        self.assertEqual(f_default, [])
        m_raised, _ = self._model({"com/demo/multihop/Main.java": five_hop_java}, max_hops=5)
        self.assertEqual(len(m_raised["flows"]), 1)
        self.assertEqual(m_raised["flows"][0]["hops"], 5)

    def test_cycle_and_diamond_propagation_terminate_cleanly(self):
        java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void cyclic(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    String b = a;\n"
            "    a = b;\n"
            "    b = a;\n"
            "    wv.loadUrl(b);\n"
            "  }\n"
            "  void diamond(WebView wv) {\n"
            '    String s = getIntent().getStringExtra("d");\n'
            "    String t = s + s;\n"
            "    String u = t + t;\n"
            "    String v = u + u;\n"
            "    String w = v + v;\n"
            "    wv.loadUrl(w);\n"
            "  }\n"
            "}\n"
        )
        model, findings = self._model({"com/demo/multihop/Main.java": java})
        self.assertEqual(len(model["flows"]), 2)
        by_method = {o["sink"]["method"]: o for o in model["flows"]}
        self.assertEqual(by_method["cyclic"]["hops"], 1)
        self.assertEqual(by_method["diamond"]["hops"], 4)
        self.assertEqual(findings[0].confidence, "potential")

    def test_validation_along_chain_suppresses_while_callback_validation_does_not(self):
        java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.net.Uri;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void validatedEarly(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            '    if (!"https".equals(Uri.parse(a).getScheme())) { return; }\n'
            "    String b = a.trim();\n"
            "    String c = buildUrl(b);\n"
            "    wv.loadUrl(c);\n"
            "  }\n"
            "  void validatedMidChain(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    String b = a.trim();\n"
            '    if (b == null || !b.startsWith("https://")) { return; }\n'
            "    String c = buildUrl(b);\n"
            "    wv.loadUrl(c);\n"
            "  }\n"
            "  void deferredValidation(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    wv.post(new Runnable() {\n"
            "      public void run() {\n"
            "        if (Uri.parse(a).getScheme() == null) { return; }\n"
            "      }\n"
            "    });\n"
            "    String b = a.trim();\n"
            "    wv.loadUrl(b);\n"
            "  }\n"
            "}\n"
        )
        model, _ = self._model({"com/demo/multihop/Main.java": java})
        self.assertEqual(len(model["flows"]), 1)
        self.assertEqual(model["flows"][0]["sink"]["method"], "deferredValidation")

    def test_parameterized_sql_and_member_names_stay_silent(self):
        java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.database.sqlite.SQLiteDatabase;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void paramSql(SQLiteDatabase db) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    String b = a.trim();\n"
            "    String c = b.toLowerCase();\n"
            '    db.rawQuery("SELECT * FROM users WHERE name = ?", new String[]{c});\n'
            "  }\n"
            "  void unrelatedMember(WebView wv, Helper helper) {\n"
            '    String u = getIntent().getStringExtra("u");\n'
            "    String b = helper.u;\n"
            "    String c = helper.u();\n"
            '    String d = "u";\n'
            "    wv.loadUrl(b);\n"
            "    wv.loadUrl(c);\n"
            "    wv.loadUrl(d);\n"
            "  }\n"
            "}\n"
        )
        model, findings = self._model({"com/demo/multihop/Main.java": java})
        self.assertEqual(model["flows"], [])
        self.assertEqual(findings, [])

    def test_retaint_after_validation_and_callback_local_isolation(self):
        java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.net.Uri;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void retaint(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    String b = a;\n"
            '    if (!"https".equals(Uri.parse(b).getScheme())) { return; }\n'
            "    b = a;\n"
            "    wv.loadUrl(b);\n"
            "  }\n"
            "  void retaint2hop(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    String b = a;\n"
            '    if (!"https".equals(Uri.parse(b).getScheme())) { return; }\n'
            "    String c = a;\n"
            "    b = c;\n"
            "    wv.loadUrl(b);\n"
            "  }\n"
            "  void callbackShadow(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    wv.post(new Runnable() {\n"
            "      public void run() {\n"
            "        String b = a;\n"
            "      }\n"
            "    });\n"
            '    String b = "https://safe.example.com";\n'
            "    wv.loadUrl(b);\n"
            "  }\n"
            "}\n"
        )
        model, _ = self._model({"com/demo/multihop/Main.java": java})
        methods = {o["sink"]["method"] for o in model["flows"]}
        self.assertEqual(methods, {"retaint", "retaint2hop"})

    def test_max_hops_rejects_bool_and_negative(self):
        for bad in (True, False, -1, "4"):
            with self.subTest(max_hops=bad):
                with self.assertRaises(ValueError):
                    SF.build_focused_flows(None, max_hops=bad)  # type: ignore[arg-type]

    def test_anon_rhs_callback_bang_bang_this_chained_and_multiline_validation(self):
        java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  String u;\n"
            "  void anonRhs(WebView wv) {\n"
            '    final String a = getIntent().getStringExtra("u");\n'
            "    Runnable r = new Runnable() {\n"
            "      public void run() {\n"
            "        String b = a.trim();\n"
            "        wv.loadUrl(b);\n"
            "      }\n"
            "    };\n"
            "  }\n"
            "  void argCallback(WebView wv) {\n"
            '    final String a = getIntent().getStringExtra("u");\n'
            "    wv.post(new Runnable() {\n"
            "      public void run() {\n"
            "        String b = a.trim();\n"
            "        wv.loadUrl(b);\n"
            "      }\n"
            "    });\n"
            "  }\n"
            "  void thisField(WebView wv) {\n"
            '    this.u = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(this.u);\n"
            "  }\n"
            "  void chainedSeed(WebView wv) {\n"
            "    String b;\n"
            '    String a = b = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(a);\n"
            "  }\n"
            "  void multilineValidated(WebView wv) {\n"
            '    String u = getIntent().getStringExtra("u");\n'
            "    if (!u\n"
            "      .trim()\n"
            '      .startsWith("https://")) { return; }\n'
            "    wv.loadUrl(u);\n"
            "  }\n"
            "}\n"
        )
        kt = (
            "package com.demo.multihop\n"
            "import android.app.Activity\n"
            "import android.webkit.WebView\n"
            "class Main : Activity() {\n"
            "  fun bangBang(wv: WebView) {\n"
            '    val a = intent.getStringExtra("u")!!\n'
            "    val b = a.trim()\n"
            "    val c = b.toLowerCase()\n"
            "    wv.loadUrl(c)\n"
            "  }\n"
            "}\n"
        )
        model_j, _ = self._model({"com/demo/multihop/Main.java": java})
        self.assertEqual(
            {o["sink"]["method"] for o in model_j["flows"]},
            {"run", "thisField", "chainedSeed"},
        )
        model_k, _ = self._model({"com/demo/multihop/Main.kt": kt})
        self.assertEqual(len(model_k["flows"]), 1)
        self.assertEqual(model_k["flows"][0]["hops"], 2)

    def test_strict_chain_seeds_string_lines_spaced_member_and_wrapped_callback(self):
        java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void multiDecl(WebView wv) {\n"
            '    String safe = "https://safe.example.com", u = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(safe);\n"
            "  }\n"
            "  void callWrapped(WebView wv) {\n"
            '    String b;\n'
            '    boolean ok = check(b = getIntent().getStringExtra("u"));\n'
            "    wv.loadUrl(ok);\n"
            "  }\n"
            "  void spacedMember(WebView wv, Helper helper) {\n"
            '    String u = getIntent().getStringExtra("u");\n'
            "    String b = helper . u;\n"
            "    wv.loadUrl(b);\n"
            "  }\n"
            "  void wrappedArg(WebView wv) {\n"
            '    String tainted = getIntent().getStringExtra("u");\n'
            "    String s = helper(new Runnable() { public void run() { int q = 1; } }, tainted);\n"
            "    wv.loadUrl(s);\n"
            "  }\n"
            "  void multilineTernary(WebView wv, boolean cond) {\n"
            '    String tA = getIntent().getStringExtra("a");\n'
            "    String s = cond\n"
            "        ? tA\n"
            '        : "https://safe.example.com";\n'
            "    wv.loadUrl(s);\n"
            "  }\n"
            "}\n"
        )
        kt = (
            "package com.demo.multihop\n"
            "import android.app.Activity\n"
            "import android.webkit.WebView\n"
            "class Main : Activity() {\n"
            "  fun literalLines(wv: WebView) {\n"
            '    val a = intent.getStringExtra("u")\n'
            '    val b = "https://safe.example.com"\n'
            "    val c = a.trim()\n"
            "    wv.loadUrl(b)\n"
            "    wv.loadUrl(c)\n"
            "  }\n"
            "  fun safeBeforeRead(wv: WebView) {\n"
            '    val safe = "https://safe.example.com"\n'
            '    val u = intent.getStringExtra("u")\n'
            "    wv.loadUrl(safe)\n"
            "  }\n"
            "}\n"
        )
        model_j, _ = self._model({"com/demo/multihop/Main.java": java})
        self.assertEqual(
            {o["sink"]["method"] for o in model_j["flows"]},
            {"wrappedArg", "multilineTernary"},
        )
        model_k, _ = self._model({"com/demo/multihop/Main.kt": kt})
        self.assertEqual(len(model_k["flows"]), 1)
        self.assertEqual(model_k["flows"][0]["input"]["var"], "a")

        # Lambda-local and block-local declarations must not leak into outer scope,
        # while Outer.this.field and chained this.b seeds remain tracked.
        scope_java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  String u;\n"
            "  void javaLambdaLeak(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    wv.post(() -> { String b = a; });\n"
            '    String b = "https://safe.example.com";\n'
            "    wv.loadUrl(b);\n"
            "  }\n"
            "  void blockLocalLeak(WebView wv, boolean cond) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            "    if (cond) { String b = a; log(b); }\n"
            '    String b = "https://safe.example.com";\n'
            "    wv.loadUrl(b);\n"
            "  }\n"
            "  void outerThisField(WebView wv) {\n"
            '    this.u = getIntent().getStringExtra("u");\n'
            "    wv.post(new Runnable() {\n"
            "      public void run() { wv.loadUrl(Main.this.u); }\n"
            "    });\n"
            "  }\n"
            "  void chainedThisSeed(WebView wv) {\n"
            '    String a = this.u = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(a);\n"
            "  }\n"
            "}\n"
        )
        scope_kt = (
            "package com.demo.multihop\n"
            "import android.app.Activity\n"
            "import android.webkit.WebView\n"
            "class Main : Activity() {\n"
            "  fun ktLambdaLeak(wv: WebView) {\n"
            '    val a = intent.getStringExtra("u")\n'
            "    wv.post { val b = a }\n"
            '    val b = "https://safe.example.com"\n'
            "    wv.loadUrl(b)\n"
            "  }\n"
            "}\n"
        )
        ms_j, _ = self._model({"com/demo/multihop/Main.java": scope_java})
        self.assertEqual({o["sink"]["method"] for o in ms_j["flows"]}, {"run", "chainedThisSeed"})
        ms_k, _ = self._model({"com/demo/multihop/Main.kt": scope_kt})
        self.assertEqual(ms_k["flows"], [])

        # Non-this receiver seeds, Outer.this chained seeds, escaped text block,
        # and code_flows truncation retaining the final sink step.
        member_java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  String u;\n"
            "  void nonThisSeed(WebView wv, Helper helper) {\n"
            '    helper.u = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(u);\n"
            "    wv.loadUrl(this.u);\n"
            "  }\n"
            "  void chainThroughNonThis(WebView wv, Helper helper) {\n"
            '    String a = helper.u = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(a);\n"
            "  }\n"
            "  void chainThroughOuterThis(WebView wv) {\n"
            '    String a = Main.this.u = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(a);\n"
            "  }\n"
            "  void escapedTextBlock(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            '    String tb = """\n'
            '      \\"""\n'
            "      String b = a;\n"
            '    """;\n'
            "    wv.loadUrl(b);\n"
            "  }\n"
            "}\n"
        )
        mm, _ = self._model({"com/demo/multihop/Main.java": member_java})
        self.assertEqual(
            {o["sink"]["method"] for o in mm["flows"]},
            {"chainThroughNonThis", "chainThroughOuterThis"},
        )
        trunc_group = [{
            "file": "A.java",
            "line": 10,
            "input": {"file": "A.java", "line": 1, "var": "a", "read": "getStringExtra()"},
            "sink": {"file": "A.java", "line": 10, "call": "loadUrl(", "method": "f"},
            "chain": [
                {"file": "A.java", "line": 2, "var": "b", "from_var": "a", "expr": "a"},
                {"file": "A.java", "line": 3, "var": "c", "from_var": "b", "expr": "b"},
                {"file": "A.java", "line": 4, "var": "d", "from_var": "c", "expr": "c"},
            ],
        }]
        t_steps = SF._code_flow_steps(trunc_group, limit=4)
        self.assertEqual(len(t_steps), 4)
        self.assertTrue(t_steps[-1]["detail"].startswith("sink:"))

        # Generic multi-declarator and complex multi-segment non-this receiver chains.
        chain_java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void genericMulti(WebView wv) {\n"
            '    String u = getIntent().getStringExtra("u");\n'
            '    Map<String, Integer> m1 = safe, m2 = wrap(u);\n'
            "    wv.loadUrl(m2);\n"
            "  }\n"
            "  void deepObjChain(WebView wv, Obj obj) {\n"
            '    String a = obj.inner.b = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(a);\n"
            "  }\n"
            "  void thisHelperChain(WebView wv) {\n"
            '    String a = this.helper.b = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(a);\n"
            "  }\n"
            "  void callRecvChain(WebView wv) {\n"
            '    String a = getHelper().b = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(a);\n"
            "  }\n"
            "  void indexedRecvChain(WebView wv, Obj[] arr) {\n"
            '    String a = arr[0].b = getIntent().getStringExtra("u");\n'
            "    wv.loadUrl(a);\n"
            "  }\n"
            "}\n"
        )
        mc, _ = self._model({"com/demo/multihop/Main.java": chain_java})
        self.assertEqual(
            {o["sink"]["method"] for o in mc["flows"]},
            {"genericMulti", "deepObjChain", "thisHelperChain", "callRecvChain", "indexedRecvChain"},
        )
        # Ternary receiver chain and multi-level Outer.Inner.this qualifier.
        self.assertEqual(
            SF._tainted_vars_for('String a = (flag ? h1 : h2).b = getIntent().getStringExtra("k");', 0, 32),
            ["a"],
        )
        self.assertEqual(
            SF._tainted_vars_for('String a = Outer.Inner.this.u = getIntent().getStringExtra("k");', 0, 32),
            ["u", "a"],
        )
        # Comma inside a parenthesized lambda block must not terminate blanking early.
        lam_comma_java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void lambdaComma(WebView wv) {\n"
            '    String a = getIntent().getStringExtra("u");\n'
            '    String b = foo(x -> { int y = 1, z = 2; return a; }, "safe");\n'
            '    String c = foo(x -> { int[] arr = {1, 2}; return a; }, "safe");\n'
            "    wv.loadUrl(b);\n"
            "    wv.loadUrl(c);\n"
            "  }\n"
            "}\n"
        )
        mlc, _ = self._model({"com/demo/multihop/Main.java": lam_comma_java})
        self.assertEqual(mlc["flows"], [])
        # Outer$Inner.this qualifier and multiline expression lambda RHS.
        self.assertEqual(
            SF._tainted_vars_for('String a = Outer$Inner.this.u = getIntent().getStringExtra("k");', 0, 32),
            ["u", "a"],
        )
        ml_lam_java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void mlLambda(WebView wv) {\n"
            '    String u = getIntent().getStringExtra("url");\n'
            "    Runnable r = () ->\n"
            "        log(u);\n"
            "    wv.loadUrl(String.valueOf(r));\n"
            "  }\n"
            "}\n"
        )
        mll, _ = self._model({"com/demo/multihop/Main.java": ml_lam_java})
        self.assertEqual(mll["flows"], [])

    def test_lambda_capture_rhs_never_mints_a_propagation_hop(self):
        """A variable only captured inside a deferred lambda body is not a
        value copy: ``Runnable r = () -> log(a);`` must not record ``a`` into
        ``r`` as a propagation hop, directly or through a second variable,
        while a top-level reference in the same RHS stays tracked."""
        java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            "  void oneHop(WebView wv) {\n"
            '    final String a = getIntent().getStringExtra("u");\n'
            "    Runnable r = () -> log(a);\n"
            "    wv.loadUrl(r.toString());\n"
            "  }\n"
            "  void twoHops(WebView wv) {\n"
            '    final String a = getIntent().getStringExtra("u");\n'
            "    Runnable r = () -> log(a);\n"
            "    String c = r.toString();\n"
            "    wv.loadUrl(c);\n"
            "  }\n"
            "  void topLevelRefNextToLambda(WebView wv) {\n"
            '    final String a = getIntent().getStringExtra("u");\n'
            '    String c = "" + list.stream().map(x -> x).count() + a;\n'
            "    wv.loadUrl(c);\n"
            "  }\n"
            "}\n"
        )
        model, findings = self._model({"com/demo/multihop/Main.java": java})
        # The lambda-capture methods are silent; only the genuine top-level
        # reference (whose value is copied at assignment time) still flows.
        self.assertEqual({o["sink"]["method"] for o in model["flows"]}, {"topLevelRefNextToLambda"})
        self.assertEqual(model["flows"][0]["hops"], 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].confidence, "potential")
        self.assertEqual(findings[0].extra["occurrences"], 1)

        # for-header untrusted declarations stay scoped to the loop body
        # (both braced and braceless) and never leak to an outer field/sink.
        for_scope_java = (
            "package com.demo.multihop;\n"
            "import android.app.Activity;\n"
            "import android.webkit.WebView;\n"
            "public class Main extends Activity {\n"
            '  String u = "https://safe.example";\n'
            "  void braced(WebView wv, boolean ok) {\n"
            '    for (String u = getIntent().getStringExtra("k"); ok; ok = false) {\n'
            "      log(u);\n"
            "    }\n"
            "    String safe = u;\n"
            "    wv.loadUrl(safe);\n"
            "  }\n"
            "  void braceless(WebView wv, boolean ok) {\n"
            '    for (String u = getIntent().getStringExtra("k"); ok; ok = false)\n'
            "      log(u);\n"
            "    wv.loadUrl(u);\n"
            "  }\n"
            "  void inside(WebView wv, boolean ok) {\n"
            '    for (String u = getIntent().getStringExtra("k"); ok; ok = false) {\n'
            "      wv.loadUrl(u);\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        m_for, _ = self._model({"com/demo/multihop/Main.java": for_scope_java})
        self.assertEqual({o["sink"]["method"] for o in m_for["flows"]}, {"inside"})


class TestSameClassFlowSummaries(unittest.TestCase):
    """One-level same-class helper summaries: depth 1, capped, potential only."""

    def _model(
        self,
        src_files: dict[str, str],
        *,
        pkg: str = "com.demo.summary",
    ):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            src = root / "jadx" / "sources"
            _write_tree(ap, {"AndroidManifest.xml": _manifest(pkg=pkg, exported="true")})
            _write_tree(src, src_files)
            graph = _graph_for(ap, src)
            model = SF.build_focused_flows(src, app_package=pkg, component_graph=graph)
            findings = SF.flow_findings(model)
            return model, findings

    def test_same_class_helper_sink_fires_at_callee_site(self):
        model, findings = self._model({
            "com/demo/summary/Main.java": (
                "package com.demo.summary;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "    loadHelper(wv, u);\n"
                "  }\n"
                "  void openThis(WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "    this.loadHelper(wv, u);\n"
                "  }\n"
                "  void loadHelper(WebView wv, String url) {\n"
                "    String v = url.trim();\n"
                "    wv.loadUrl(v);\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(len(model["flows"]), 2)
        for occ in model["flows"]:
            self.assertEqual(occ["confidence"], "potential")
            self.assertEqual(occ["flow_scope"], "same_class_helper")
            self.assertEqual(occ["via"], "same_class_summary")
            self.assertEqual(occ["sink"]["method"], "loadHelper")
            self.assertEqual(occ["line"], occ["sink"]["line"])
            self.assertEqual(occ["hops"], 2)
            chain = occ["helper_chain"][0]
            self.assertEqual(chain["callee_method"], "loadHelper")
            self.assertEqual(chain["param_index"], 1)
            self.assertEqual(chain["param_name"], "url")
        self.assertEqual(
            {o["helper_chain"][0]["caller_method"] for o in model["flows"]},
            {"open", "openThis"},
        )
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.confidence, "potential")
        self.assertEqual(finding.extra["flow_scope"], "same_class_helper")
        self.assertIn("open -> loadHelper -> loadUrl(", finding.evidence)
        self.assertIn("caller -> callee -> sink", finding.reachability_annotation)
        details = [s["detail"] for s in finding.extra["code_flows"]]
        self.assertTrue(any("same-class helper call: open -> loadHelper" in d for d in details))
        self.assertTrue(any(d.startswith("sink: loadUrl(") for d in details))
        self.assertEqual(finding.extra["locations"][0]["helper_chain"][0]["callee_method"], "loadHelper")

    def test_sanitized_helper_and_caller_validation_suppress(self):
        model, findings = self._model({
            "com/demo/summary/Main.java": (
                "package com.demo.summary;\n"
                "import android.app.Activity;\n"
                "import android.net.Uri;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "    guarded(wv, u);\n"
                "  }\n"
                "  void openValidated(WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                '    if (!"https".equals(Uri.parse(u).getScheme())) { return; }\n'
                "    plain(wv, u);\n"
                "  }\n"
                "  void guarded(WebView wv, String url) {\n"
                '    if (!"https".equals(Uri.parse(url).getScheme())) { return; }\n'
                "    wv.loadUrl(url);\n"
                "  }\n"
                "  void plain(WebView wv, String url) { wv.loadUrl(url); }\n"
                "}\n"
            ),
        })
        self.assertEqual(model["flows"], [])
        self.assertEqual(findings, [])
        # The guarded helper records a sanitized summary fact; neither
        # handoff is consumed as a sink flow.
        self.assertGreaterEqual(model["summary"]["same_class_summary_facts"], 1)

    def test_cross_class_and_sibling_class_helpers_stay_silent(self):
        model, findings = self._model({
            "com/demo/summary/Main.java": (
                "package com.demo.summary;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv, Helper h) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "    h.loadHelper(wv, u);\n"
                "    siblingLoad(wv, u);\n"
                "  }\n"
                "}\n"
                "class Helper {\n"
                "  void loadHelper(WebView wv, String url) { wv.loadUrl(url); }\n"
                "}\n"
                "class Sibling {\n"
                "  void siblingLoad(WebView wv, String url) { wv.loadUrl(url); }\n"
                "}\n"
            ),
        })
        self.assertEqual(model["flows"], [])
        self.assertEqual(findings, [])

    def test_depth_one_only_deep_chains_and_recursion_terminate(self):
        chain_lines = [
            "package com.demo.summary;",
            "import android.app.Activity;",
            "import android.webkit.WebView;",
            "public class Main extends Activity {",
            "  void open(WebView wv) {",
            '    String u = getIntent().getStringExtra("url");',
            "    c1(wv, u);",
            "  }",
        ]
        for i in range(1, 25):
            chain_lines.append(
                f"  void c{i}(WebView wv, String url) {{ c{i + 1}(wv, url); }}"
            )
        chain_lines.append("  void c25(WebView wv, String url) { wv.loadUrl(url); }")
        chain_lines.append("}")
        model, findings = self._model({
            "com/demo/summary/Main.java": "\n".join(chain_lines) + "\n",
        })
        # Summaries never compose: open -> c1 is one level, c1 has no
        # intra-procedural sink fact, so the deep chain stays silent.
        self.assertEqual(model["flows"], [])
        self.assertEqual(findings, [])
        self.assertFalse(model["summary"]["same_class_summaries_truncated"])

        recursive, rec_findings = self._model({
            "com/demo/summary/Main.java": (
                "package com.demo.summary;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "    rec(wv, u);\n"
                "  }\n"
                "  void rec(WebView wv, String url) {\n"
                "    rec(wv, url);\n"
                "    wv.loadUrl(url);\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(len(recursive["flows"]), 1)
        self.assertEqual(recursive["flows"][0]["sink"]["method"], "rec")
        self.assertEqual(len(rec_findings), 1)

    def test_sql_helper_first_argument_only_and_param_index(self):
        model, findings = self._model({
            "com/demo/summary/Main.java": (
                "package com.demo.summary;\n"
                "import android.app.Activity;\n"
                "import android.database.sqlite.SQLiteDatabase;\n"
                "public class Main extends Activity {\n"
                "  void open(SQLiteDatabase db) {\n"
                '    String u = getIntent().getStringExtra("q");\n'
                '    runQuery(db, "SELECT * FROM t WHERE x = " + u, new String[]{});\n'
                "  }\n"
                "  void openBound(SQLiteDatabase db) {\n"
                '    String u = getIntent().getStringExtra("q");\n'
                '    runQuery(db, "SELECT * FROM t WHERE x = ?", new String[]{u});\n'
                "  }\n"
                "  void runQuery(SQLiteDatabase db, String q, String[] args) {\n"
                "    db.rawQuery(q, args);\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(len(model["flows"]), 1)
        occ = model["flows"][0]
        self.assertEqual(occ["sink_kind"], "sql_execution")
        self.assertEqual(occ["severity"], "high")
        self.assertEqual(occ["helper_chain"][0]["caller_method"], "open")
        self.assertEqual(occ["helper_chain"][0]["param_index"], 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")

    def test_kotlin_helper_and_inline_read_argument(self):
        model, findings = self._model({
            "com/demo/summary/Main.kt": (
                "package com.demo.summary\n"
                "import android.app.Activity\n"
                "import android.webkit.WebView\n"
                "class Main : Activity() {\n"
                "  fun open(wv: WebView) {\n"
                '    val u = intent.getStringExtra("url")\n'
                "    loadHelper(wv, u)\n"
                "  }\n"
                "  fun loadHelper(wv: WebView, url: String) {\n"
                "    val v = url.trim()\n"
                "    wv.loadUrl(v)\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(len(model["flows"]), 1)
        self.assertEqual(model["flows"][0]["sink"]["method"], "loadHelper")
        self.assertEqual(model["flows"][0]["helper_chain"][0]["param_name"], "url")
        self.assertEqual(len(findings), 1)

        inline_model, inline_findings = self._model({
            "com/demo/summary/Main.java": (
                "package com.demo.summary;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    loadHelper(wv, getIntent().getStringExtra("url"));\n'
                "  }\n"
                "  void loadHelper(WebView wv, String url) { wv.loadUrl(url); }\n"
                "}\n"
            ),
        })
        self.assertEqual(len(inline_model["flows"]), 1)
        self.assertEqual(inline_model["flows"][0]["input"]["var"], "")
        self.assertEqual(len(inline_findings), 1)
        self.assertEqual(inline_findings[0].confidence, "potential")

    def test_many_methods_per_class_cap_truncates(self):
        lines = [
            "package com.demo.summary;",
            "import android.app.Activity;",
            "import android.webkit.WebView;",
            "public class Main extends Activity {",
        ]
        for i in range(70):
            lines.append(
                f"  void h{i}(WebView wv, String url) {{ wv.loadUrl(url); }}"
            )
        lines.append("  void open(WebView wv) {")
        lines.append('    String u = getIntent().getStringExtra("url");')
        lines.append("    h0(wv, u);")
        lines.append("    h69(wv, u);")
        lines.append("  }")
        lines.append("}")
        model, _findings = self._model({
            "com/demo/summary/Main.java": "\n".join(lines) + "\n",
        })
        # Helpers come first in source order: the first 64 summaries are
        # retained, h69 is beyond the per-class cap and stays silent.
        self.assertEqual(len(model["flows"]), 1)
        self.assertEqual(model["flows"][0]["helper_chain"][0]["callee_method"], "h0")
        self.assertEqual(model["summary"]["same_class_summaries"], 64)
        self.assertTrue(model["summary"]["same_class_summaries_truncated"])

    def test_summary_facts_cap_is_model_wide(self):
        sink_lines = "\n".join("    wv.loadUrl(url);" for _ in range(600))
        model, _findings = self._model({
            "com/demo/summary/Main.java": (
                "package com.demo.summary;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "    sinkAll(wv, u);\n"
                "  }\n"
                "  void sinkAll(WebView wv, String url) {\n"
                f"{sink_lines}\n"
                "  }\n"
                "}\n"
            ),
        })
        self.assertEqual(model["summary"]["same_class_summary_facts"], 512)
        self.assertTrue(model["summary"]["same_class_summaries_truncated"])
        self.assertLessEqual(len(model["flows"]), 200)

    def test_ambiguous_same_arity_overloads_are_dropped(self):
        model, findings = self._model({
            "com/demo/summary/Main.java": (
                "package com.demo.summary;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "    go(wv, u);\n"
                "  }\n"
                "  void go(WebView wv, String url) { wv.loadUrl(url); }\n"
                "  void go(String url, WebView wv) { wv.loadUrl(url); }\n"
                "}\n"
            ),
        })
        self.assertEqual(model["flows"], [])
        self.assertEqual(findings, [])

    def test_return_only_helper_carries_via_caller_intra_flow(self):
        model, findings = self._model({
            "com/demo/summary/Main.java": (
                "package com.demo.summary;\n"
                "import android.app.Activity;\n"
                "import android.webkit.WebView;\n"
                "public class Main extends Activity {\n"
                "  void open(WebView wv) {\n"
                '    String u = getIntent().getStringExtra("url");\n'
                "    String v = ident(u);\n"
                "    wv.loadUrl(v);\n"
                "  }\n"
                "  String ident(String x) { return x; }\n"
                "}\n"
            ),
        })
        self.assertEqual(len(model["flows"]), 1)
        self.assertEqual(model["flows"][0]["sink"]["method"], "open")
        self.assertNotIn("helper_chain", model["flows"][0])
        self.assertGreaterEqual(model["summary"]["same_class_summary_facts"], 1)
        self.assertEqual(findings[0].extra["flow_scope"], "same_method")


# ---------------------------------------------------------------------------
# Opt-in intra-procedural taint engine (scan.taint_analysis)
# ---------------------------------------------------------------------------


def _method_span(src: str, header: str) -> tuple[int, int]:
    """Body span (between the braces) of the method whose header contains *header*."""
    open_b = src.index("{", src.index(header))
    close_b = src.index("\n  }", open_b)
    return open_b + 1, close_b


def _ctx(src: str, header: str, needle: str, **kw):
    masked, blanked = SAST.prepare_views(src)
    start = src.index(needle)
    return SF.taint_context_for_match(
        src, _method_span(src, header), start, start + len(needle), rel="x.java", **kw
    )


class TestTaintEngine(unittest.TestCase):
    """Bounded intra-procedural taint tracking for opted-in rule matches."""

    def test_source_reaches_sink_within_method(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void f(android.database.sqlite.SQLiteDatabase db, android.content.Intent i) {\n"
            '    String u = i.getStringExtra("url");\n'
            '    String q = "SELECT * FROM t WHERE u=\'" + u + "\'";\n'
            "    db.rawQuery(q, null);\n"
            "  }\n"
            "}\n"
        )
        ctx = _ctx(src, "void f", "rawQuery")
        self.assertIsNotNone(ctx)
        self.assertTrue(ctx["is_tainted"])
        self.assertEqual(ctx["hops"], 1)
        self.assertEqual(ctx["source"]["var"], "u")
        self.assertEqual(ctx["source"]["read"], 'getStringExtra("url")')
        self.assertEqual(ctx["sink"]["kind"], "sql_execution")
        self.assertEqual(ctx["sink"]["line"], src.count("\n", 0, src.index("rawQuery")) + 1)
        steps = ctx["taint_path"]
        self.assertEqual([s["step"] for s in steps], ["source", "propagate"])
        self.assertEqual(steps[1]["from_var"], "u")
        self.assertEqual(steps[1]["var"], "q")

    def test_propagation_through_chained_and_call_return_assignments(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void f(android.database.sqlite.SQLiteDatabase db, android.content.Intent i) {\n"
            '    String u = i.getStringExtra("x");\n'
            "    String a = u;\n"
            "    String b = a.trim();\n"
            "    Log.d(\"TAG\", b);\n"
            "  }\n"
            "}\n"
        )
        ctx = _ctx(src, "void f", "Log.d")
        self.assertTrue(ctx["is_tainted"])
        self.assertEqual(ctx["hops"], 2)
        self.assertEqual([s["var"] for s in ctx["taint_path"]], ["u", "a", "b"])
        self.assertEqual(ctx["sink"]["kind"], "log_output")

    def test_propagation_stops_at_hop_limit(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void h(android.database.sqlite.SQLiteDatabase db, android.content.Intent i) {\n"
            '    String a = i.getStringExtra("x");\n'
            "    String b = a;\n"
            "    String c = b;\n"
            "    String d = c;\n"
            "    String e = d;\n"
            "    String g = e;\n"
            "    db.rawQuery(g, null);\n"
            "  }\n"
            "}\n"
        )
        self.assertFalse(_ctx(src, "void h", "rawQuery", max_hops=4)["is_tainted"])
        ctx = _ctx(src, "void h", "rawQuery", max_hops=5)
        self.assertTrue(ctx["is_tainted"])
        self.assertEqual(ctx["hops"], 5)

    def test_max_statements_bound_stops_derivation(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void h(android.database.sqlite.SQLiteDatabase db, android.content.Intent i) {\n"
            '    String a = i.getStringExtra("x");\n'
            "    String b = a;\n"
            "    db.rawQuery(b, null);\n"
            "  }\n"
            "}\n"
        )
        # Zero extractable statements: the seed variable is still matched by
        # direct reference, but no derived variable may carry the taint.
        self.assertFalse(_ctx(src, "void h", "rawQuery", max_hops=9, max_statements=0)["is_tainted"])
        self.assertTrue(_ctx(src, "void h", "rawQuery", max_hops=9, max_statements=2)["is_tainted"])

    def test_inline_untrusted_read_in_sink_arguments(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void f(android.content.Intent i) {\n"
            '    Log.d("TAG", i.getStringExtra("x"));\n'
            "  }\n"
            "}\n"
        )
        ctx = _ctx(src, "void f", "Log.d")
        self.assertTrue(ctx["is_tainted"])
        self.assertEqual(ctx["hops"], 0)
        self.assertEqual(ctx["source"]["read"], 'getStringExtra("x")')

    def test_non_tainted_flow_is_not_flagged(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void f(android.database.sqlite.SQLiteDatabase db, android.content.Intent i) {\n"
            '    String u = i.getStringExtra("x");\n'
            '    db.rawQuery("SELECT * FROM t", null);\n'
            "    Log.d(\"TAG\", \"plain literal\");\n"
            "  }\n"
            "}\n"
        )
        # Same method holds a seed, but the matched calls reference none.
        self.assertFalse(_ctx(src, "void f", "rawQuery")["is_tainted"])
        self.assertFalse(_ctx(src, "void f", "Log.d")["is_tainted"])

    def test_validated_flow_is_suppressed(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void f(android.webkit.WebView wv, android.content.Intent i) {\n"
            '    String u = i.getStringExtra("url");\n'
            '    if (u.startsWith("https://")) {\n'
            "      wv.loadUrl(u);\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        ctx = _ctx(src, "void f", "loadUrl")
        self.assertFalse(ctx["is_tainted"])

    def test_parameterized_sql_selection_args_stay_silent(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void f(android.database.sqlite.SQLiteDatabase db, android.content.Intent i) {\n"
            '    String u = i.getStringExtra("x");\n'
            '    db.rawQuery("SELECT * FROM t WHERE c=?", new String[]{u});\n'
            "  }\n"
            "}\n"
        )
        ctx = _ctx(src, "void f", "rawQuery")
        self.assertIsNotNone(ctx)
        self.assertFalse(ctx["is_tainted"])

    def test_match_without_method_or_seeds_returns_none(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  String field = String.valueOf(1);\n"
            "  void f() {\n"
            '    Log.d("TAG", "nothing untrusted here");\n'
            "  }\n"
            "}\n"
        )
        # A method with no untrusted read seeds no taint: None, not a verdict.
        self.assertIsNone(_ctx(src, "void f", "Log.d"))
        # A match outside every method body has no context either.
        masked, _blanked = SAST.prepare_views(src)
        start = src.index("String.valueOf")
        self.assertIsNone(SF.taint_context_for_match(
            src, (src.index("void f") + 7, src.index("Log.d")), start, start + 5, rel="x.java",
        ))

    def test_invalid_bounds_raise(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void f(android.content.Intent i) {\n"
            '    String u = i.getStringExtra("x");\n'
            "    Log.d(\"TAG\", u);\n"
            "  }\n"
            "}\n"
        )
        with self.assertRaises(ValueError):
            _ctx(src, "void f", "Log.d", max_hops=-1)
        with self.assertRaises(ValueError):
            _ctx(src, "void f", "Log.d", max_statements=-1)

    def test_settings_default_to_disabled_and_fall_back_on_bad_bounds(self):
        self.assertIsNone(SF.taint_engine_settings(C.Config({})))
        self.assertIsNone(SF.taint_engine_settings(C.Config({"scan": {"taint_analysis": {"enabled": False}}})))
        on = SF.taint_engine_settings(C.Config({
            "scan": {"taint_analysis": {"enabled": True, "max_hops": 2, "max_statements": 10}},
        }))
        self.assertEqual(on, {"enabled": True, "max_hops": 2, "max_statements": 10})
        malformed = SF.taint_engine_settings(C.Config({
            "scan": {"taint_analysis": {"enabled": True, "max_hops": "x", "max_statements": None}},
        }))
        self.assertEqual(
            malformed,
            {"enabled": True, "max_hops": SF.DEFAULT_TAINT_MAX_HOPS,
             "max_statements": SF.DEFAULT_TAINT_MAX_STATEMENTS},
        )


_TAINT_PROBE_RULE = {
    "id": "TAINT-PROBE",
    "title": "Taint probe",
    "severity": "medium",
    "masvs": "MASVS-PLATFORM-1",
    "cwe": "",
    "glob": "*",
    "confidence": "potential",
    "regex": r"\bmySink\s*\(",
    "note": "probe rule for engine integration",
    "taint": True,
}


def _probe_entry(**extra):
    entry = dict(_TAINT_PROBE_RULE)
    entry.update(extra)
    entry["regex_c"] = re.compile(entry["regex"])
    return entry


class TestTaintScanIntegration(unittest.TestCase):
    """scan_code plumbing: opted-in rules receive taint evidence, nothing else changes."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        src = self.root / "src" / "com" / "demo" / "t"
        src.mkdir(parents=True)
        (src / "Main.java").write_text(
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void f(android.content.Intent i) {\n"
            '    String u = i.getStringExtra("x");\n'
            "    mySink(u);\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )

    def _scan(self, cfg=None, entry=None):
        with mock.patch.object(SCN.RC, "COMPILED", [entry or _probe_entry()]):
            return S.scan_code(self.root / "src", app_package="com.demo.t", cfg=cfg)

    def _taint_cfg(self, enabled: bool):
        return C.Config({"scan": {"taint_analysis": {
            "enabled": enabled, "max_hops": 5, "max_statements": 200,
        }}})

    def test_opted_in_rule_receives_taint_context(self):
        findings = self._scan(cfg=self._taint_cfg(True))
        self.assertEqual(len(findings), 1)
        f = findings[0]
        t = f.extra.get("taint")
        self.assertIsInstance(t, dict)
        self.assertTrue(t["is_tainted"])
        self.assertEqual(t["occurrences_tainted"], 1)
        self.assertEqual(t["hops"], 0)
        self.assertTrue(t["taint_path"])
        self.assertEqual(t["taint_path"][0]["read"], 'getStringExtra("x")')
        loc = f.extra["locations"][0]
        self.assertTrue(loc["taint"]["is_tainted"])

    def test_disabled_by_default_produces_no_change(self):
        default_findings = self._scan()  # no taint config at all
        disabled_findings = self._scan(cfg=self._taint_cfg(False))
        self.assertEqual(len(default_findings), 1)
        self.assertEqual(len(disabled_findings), 1)
        # Identical findings, and neither carries taint evidence.
        self.assertNotIn("taint", default_findings[0].extra)
        self.assertNotIn("taint", disabled_findings[0].extra)
        self.assertEqual(default_findings[0].extra, disabled_findings[0].extra)
        self.assertNotIn("taint", disabled_findings[0].extra["locations"][0])

    def test_enabled_engine_without_opt_in_leaves_findings_unchanged(self):
        baseline = self._scan(cfg=self._taint_cfg(True), entry=_probe_entry(taint=False))
        self.assertEqual(len(baseline), 1)
        self.assertNotIn("taint", baseline[0].extra)
        self.assertNotIn("taint", baseline[0].extra["locations"][0])

    def test_engine_failure_degrades_to_regex_result(self):
        with mock.patch(
            "lib.static_flows.taint_context_for_match",
            side_effect=RuntimeError("boom"),
        ):
            with mock.patch("lib.common.warn") as warn_mock:
                findings = self._scan(cfg=self._taint_cfg(True))
        # The regex finding survives, without taint evidence.
        self.assertEqual(len(findings), 1)
        self.assertNotIn("taint", findings[0].extra)
        self.assertNotIn("taint", findings[0].extra["locations"][0])
        self.assertTrue(warn_mock.called)
        self.assertIn("taint analysis failed", str(warn_mock.call_args))

    def test_no_seed_method_yields_no_taint_block(self):
        src = self.root / "src" / "com" / "demo" / "t" / "Clean.java"
        src.write_text(
            "package com.demo.t;\n"
            "public class Clean {\n"
            "  void g() {\n"
            "    mySink(\"literal only\");\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        with mock.patch.object(SCN.RC, "COMPILED", [_probe_entry()]):
            findings = S.scan_code(self.root / "src", app_package="com.demo.t", cfg=self._taint_cfg(True))
        # Same rule, same bucket: both files' hits group into one finding.
        self.assertEqual(len(findings), 1)
        locs = {Path(loc["file"]).name: loc for loc in findings[0].extra["locations"]}
        self.assertEqual(set(locs), {"Main.java", "Clean.java"})
        self.assertTrue(locs["Main.java"]["taint"]["is_tainted"])
        # A match the engine has no context for adds no taint block at all.
        self.assertNotIn("taint", locs["Clean.java"])

    def test_receiver_chain_and_constructor_sinks_are_identified(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void run(android.content.Intent i) throws Exception {\n"
            '    String cmd = i.getStringExtra("cmd");\n'
            "    Runtime.getRuntime().exec(cmd);\n"
            "    new ProcessBuilder(cmd);\n"
            "  }\n"
            "}\n"
        )
        rt_ctx = _ctx(src, "void run", "exec")
        pb_ctx = _ctx(src, "void run", "ProcessBuilder")
        self.assertIsNotNone(rt_ctx)
        self.assertTrue(rt_ctx["is_tainted"])
        self.assertEqual(rt_ctx["sink"]["kind"], "command_exec")
        self.assertIsNotNone(pb_ctx)
        self.assertTrue(pb_ctx["is_tainted"])
        self.assertEqual(pb_ctx["sink"]["kind"], "command_exec")

    def test_cache_digests_track_taint_config_and_rule_opt_in(self):
        from lib import static_analyse as SA

        off_cfg = C.Config({"scan": {"taint_analysis": {"enabled": False, "max_hops": 5, "max_statements": 200}}})
        on_cfg = C.Config({"scan": {"taint_analysis": {"enabled": True, "max_hops": 5, "max_statements": 200}}})
        self.assertNotEqual(
            SA._scan_config_digest(off_cfg, include_sdk_scan=False),
            SA._scan_config_digest(on_cfg, include_sdk_scan=False),
        )
        base_rules = [dict(_TAINT_PROBE_RULE, taint=False)]
        opt_in_rules = [dict(_TAINT_PROBE_RULE, taint=True)]
        with mock.patch.object(SA.RC, "RULES", base_rules), \
             mock.patch.object(SA.RC, "NATIVE_RULES", []), \
             mock.patch.object(SA.RC, "SMALI_RULES", []):
            d_off = SA._rules_digest()
        with mock.patch.object(SA.RC, "RULES", opt_in_rules), \
             mock.patch.object(SA.RC, "NATIVE_RULES", []), \
             mock.patch.object(SA.RC, "SMALI_RULES", []):
            d_on = SA._rules_digest()
        self.assertNotEqual(d_off, d_on)

    def test_literal_only_and_zero_arg_calls_keep_boundary(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void f(android.webkit.WebView wv, android.content.Intent i) {\n"
            '    String u = i.getStringExtra("url");\n'
            '    wv.loadUrl("https://example.com");\n'
            "    foo(u, bar());\n"
            "  }\n"
            "}\n"
        )
        lit_ctx = _ctx(src, "void f", "loadUrl")
        self.assertIsNotNone(lit_ctx)
        self.assertFalse(lit_ctx["is_tainted"])
        self.assertEqual(lit_ctx["sink"]["kind"], "webview_load")
        zero_ctx = _ctx(src, "void f", "bar")
        self.assertIsNotNone(zero_ctx)
        self.assertFalse(zero_ctx["is_tainted"])
        self.assertEqual(zero_ctx["sink"], {})

    def test_string_literal_does_not_seed_taint(self):
        src = (
            "package com.demo.t;\n"
            "public class Main {\n"
            "  void f() {\n"
            '    String msg = "debug: getStringExtra(foo)";\n'
            '    Log.d("TAG", msg);\n'
            "  }\n"
            "}\n"
        )
        self.assertIsNone(_ctx(src, "void f", "Log.d"))

    def test_non_boolean_enabled_string_does_not_enable_engine(self):
        self.assertIsNone(
            SF.taint_engine_settings(C.Config({"scan": {"taint_analysis": {"enabled": "false"}}}))
        )
        self.assertIsNone(
            SF.taint_engine_settings(C.Config({"scan": {"taint_analysis": {"enabled": "true"}}}))
        )
        findings = self._scan(
            cfg=C.Config({"scan": {"taint_analysis": {"enabled": "false", "max_hops": 5, "max_statements": 200}}})
        )
        self.assertEqual(len(findings), 1)
        self.assertNotIn("taint", findings[0].extra)


class TestSummaryParamBracketScan(unittest.TestCase):
    """Trailing array-bracket stripping for parameter summaries stays linear."""

    def test_trailing_bracket_strip_is_linear_and_matches_valid_forms(self):
        self.assertEqual(SF._summary_param_info("String args[]")["name"], "args")
        self.assertEqual(SF._summary_param_info("String args[]")["type_sig"], "String")
        self.assertEqual(SF._summary_param_info("String[] args")["type_sig"], "String[]")
        self.assertEqual(SF._strip_trailing_bracket_pairs("String[][]"), "String")
        self.assertEqual(SF._strip_trailing_bracket_pairs("String[ ]"), "String")
        self.assertEqual(SF._strip_trailing_bracket_pairs("String[] []"), "String[] ")
        for decl in (
            "String " + "[" * 40001,
            "String [" + " " * 20000,
            "String " + "[ ]" * 10000,
        ):
            t0 = time.perf_counter()
            result = SF._summary_param_info(decl)
            elapsed = time.perf_counter() - t0
            self.assertIsNone(result["name"])
            self.assertLess(elapsed, 0.050, f"param scan took {elapsed:.3f}s for {len(decl)} chars")


