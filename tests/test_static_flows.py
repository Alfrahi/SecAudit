"""Focused component-to-sink flow evidence: source/sink/entity/location, potential confidence, clean negatives."""
from __future__ import annotations

import json
import os
import sys
import tempfile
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
from lib import static_flows as SF  # noqa: E402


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
