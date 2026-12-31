"""Tests for the optional strictly passive mitmproxy traffic analyzer plugin."""

from __future__ import annotations

import ast
import copy
import importlib.util
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import coverage_engine as CE  # noqa: E402
from lib import device as D  # noqa: E402
from lib import mitmproxy_plugin as MP  # noqa: E402
from lib import report_load as RL  # noqa: E402
from lib import report_render as RR  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib import zap as Z  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402


def _make_apk(path: Path, entries: dict[str, bytes] | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        for name, payload in (entries or {"AndroidManifest.xml": b"\x03\x00\x08\x00"}).items():
            z.writestr(name, payload)
    return path


class TestMitmproxyPlugin(unittest.TestCase):
    """Contract, passive-only policy, redaction, parsing, live capture, and CLI tests."""

    def setUp(self):
        self._old_cfg = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir()
        self.reports.mkdir()
        self.apk = _make_apk(self.root / "app.apk")

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._old_cfg)
        self.td.cleanup()

    def _cfg(self, extra: dict | None = None) -> dict:
        base = {
            "paths": {"work": str(self.work), "reports": str(self.reports)},
            "plugins": {"allow_network": False, "inherit_env": False},
            "analyzers": {
                "apkid": {"enabled": False},
                "osv_scanner": {"enabled": False},
                "semgrep": {"enabled": False},
                "androguard": {"enabled": False},
                "rizin": {"enabled": False},
                "exodus": {"enabled": False},
                "syft": {"enabled": False},
                "r2frida": {"enabled": False},
                "mitmproxy": {
                    "enabled": True,
                    "binary": "mitmdump",
                    "mode": "passive",
                    "listen_host": "127.0.0.1",
                    "listen_port": 8081,
                    "duration_sec": 5,
                    "timeout_sec": 60,
                },
            },
            "budgets": {"mitmproxy": 60},
        }
        if extra:
            base = C._deep_merge(base, extra)
        return base

    def test_discovery_disabled_by_default_and_no_host_import(self):
        manifests = PR.discover()
        self.assertIn("mitmproxy", manifests)
        m = manifests["mitmproxy"]
        self.assertEqual(m["name"], "mitmproxy")
        self.assertEqual(m["config_key"], "analyzers.mitmproxy.enabled")
        self.assertEqual(m["artefact"], "findings.mitmproxy.json")
        self.assertEqual(m["network"], "optional")
        self.assertFalse(m["offline"])

        res = PR.run_plugin(m, apk=self.apk, cfg={}, workdir=self.work / "com.example.off")
        self.assertEqual(res["status"], PR.STATUS_NOT_RUN)

        self.assertFalse(MP.is_enabled({"analyzers": {"mitmproxy": {"enabled": "false"}}}))
        self.assertFalse(MP.is_enabled({"analyzers": {"mitmproxy": {"enabled": "2"}}}))
        self.assertTrue(MP.is_enabled({"analyzers": {"mitmproxy": {"enabled": "true"}}}))

        # SecAudit host, lib/*, and runner.py must never import mitmproxy directly;
        # only the external mitmdump addon may reference it if needed.
        py_files = (
            [AUDIT_DIR / "audit.py"]
            + sorted((AUDIT_DIR / "lib").rglob("*.py"))
            + [AUDIT_DIR / "plugins" / "mitmproxy" / "runner.py"]
        )
        for py_path in py_files:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name.split(".")[0], "mitmproxy", str(py_path))
                elif isinstance(node, ast.ImportFrom):
                    mod = (node.module or "").split(".")[0]
                    self.assertNotEqual(mod, "mitmproxy", str(py_path))

    def test_passive_only_policy_and_loopback_validation(self):
        for bad_mode in ("active", "intercept", "replay", "modify", "fuzz"):
            with mock.patch.object(C, "warn") as m_warn:
                self.assertEqual(
                    MP.configured_mode({"analyzers": {"mitmproxy": {"mode": bad_mode}}}),
                    "passive",
                )
                m_warn.assert_called()
            cfg = {"analyzers": {"mitmproxy": {"mode": bad_mode, "listen_host": "0.0.0.0"}}}
            with mock.patch.object(C, "warn"):
                warns = C.validate_config(cfg)
            self.assertTrue(any("mitmproxy.mode" in w for w in warns))
            self.assertTrue(any("mitmproxy.listen_host" in w for w in warns))

        self.assertEqual(C.validate_config({"analyzers": {"mitmproxy": {"mode": "passive", "listen_host": "127.0.0.2"}}}), [])
        self.assertEqual(C.validate_config({"analyzers": {"mitmproxy": {"mode": "passive", "listen_host": "::1"}}}), [])

        with self.assertRaises(MP.MitmproxyStageError) as ctx:
            MP._validate_loopback_host("0.0.0.0")
        self.assertEqual(ctx.exception.outcome, "error")

        with self.assertRaises(MP.MitmproxyStageError):
            MP._validate_loopback_host("192.168.1.5")

        self.assertEqual(MP._validate_loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(MP._validate_loopback_host("::1"), "::1")
        self.assertEqual(MP._validate_loopback_host("localhost"), "127.0.0.1")
        with self.assertRaises(MP.MitmproxyStageError) as ctx_v6:
            MP._validate_loopback_host("::1", ipv4_only=True)
        self.assertEqual(ctx_v6.exception.outcome, "error")

        # Subdomain spoofing against IP literals or third-party schema domains must NOT be allowlisted
        self.assertTrue(MP._host_is_allowlisted("localhost"))
        self.assertTrue(MP._host_is_allowlisted("app.localhost"))
        self.assertTrue(MP._host_is_allowlisted("10.0.2.2"))
        self.assertTrue(MP._host_is_allowlisted("schemas.android.com"))
        self.assertFalse(MP._host_is_allowlisted("evil.schemas.android.com"))
        self.assertFalse(MP._host_is_allowlisted("attacker.w3.org"))
        self.assertFalse(MP._host_is_allowlisted("malicious.10.0.2.2"))
        self.assertFalse(MP._host_is_allowlisted("evil.127.0.0.1"))

    def test_binary_resolution_and_env_isolation(self):
        with self.assertRaises(MP.MitmproxyStageError) as ctx:
            MP.mitmdump_bin({"analyzers": {"mitmproxy": {"binary": "bad\x00bin"}}})
        self.assertEqual(ctx.exception.outcome, "error")

        with self.assertRaises(MP.MitmproxyStageError) as ctx:
            MP.mitmdump_bin({"analyzers": {"mitmproxy": {"binary": "../mitmdump"}}})
        self.assertEqual(ctx.exception.outcome, "error")

        with self.assertRaises(MP.MitmproxyStageError) as ctx:
            MP.mitmdump_bin({"analyzers": {"mitmproxy": {"binary": str(self.work)}}})
        self.assertEqual(ctx.exception.outcome, "error")

        with self.assertRaises(MP.MitmproxyStageError) as ctx:
            MP.mitmdump_bin({"analyzers": {"mitmproxy": {"binary": "/nonexistent/mitmdump"}}})
        self.assertEqual(ctx.exception.outcome, "unavailable")

        with mock.patch.object(C, "which", return_value="/usr/bin/mitmdump"), \
                mock.patch("os.access", return_value=True):
            self.assertEqual(MP.mitmdump_bin(self._cfg()), "/usr/bin/mitmdump")

        with mock.patch.dict(
            os.environ,
            {
                "PATH": "/usr/bin",
                "MOBSF_API_KEY": "mobsf-host-secret",
                "AWS_SECRET_ACCESS_KEY": "aws-secret",
                "MY_CUSTOM_TOKEN": "custom-tok",
            },
            clear=True,
        ):
            iso = MP._subprocess_env(self._cfg({"plugins": {"inherit_env": False}}))
            self.assertNotIn("MOBSF_API_KEY", iso)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", iso)
            self.assertEqual(iso["SECAUDIT_PLUGIN_ISOLATED"], "1")

            inh = MP._subprocess_env(self._cfg({"plugins": {"inherit_env": True}}))
            self.assertIn("PATH", inh)
            self.assertNotIn("MOBSF_API_KEY", inh)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", inh)
            self.assertNotIn("MY_CUSTOM_TOKEN", inh)

    def test_passive_addon_never_leaks_secrets_and_handles_tls_errors(self):
        addon_path = MP._passive_addon_path()
        spec = importlib.util.spec_from_file_location("mitm_passive_addon", addon_path)
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)

        # Ensure addon exposes strictly passive hooks (response/error/done) and no request/active mutation.
        self.assertFalse(hasattr(mod.PassiveAuditAddon, "request"))

        # Verify mirrored constants stay in exact sync between _passive_addon.py and mitmproxy_plugin.py
        self.assertEqual(mod._SENSITIVE_HEADERS, MP._SENSITIVE_HEADERS)
        self.assertEqual(mod._SAFE_SECURITY_HEADERS, MP._SAFE_SECURITY_HEADERS)
        self.assertEqual(mod._SENSITIVE_KEY_RE.pattern, MP._SENSITIVE_KEY_RE.pattern)
        self.assertEqual(mod._TLS_ERR_HINT_RE.pattern, MP._TLS_ERROR_HINT_RE.pattern)
        self.assertEqual(mod._MAX_JSON_DEPTH, MP._MAX_JSON_DEPTH)
        self.assertEqual(mod._MAX_KEYS_PER_FLOW, MP._MAX_KEYS_PER_FLOW)

        class FakeHeaders:
            def __init__(self, pairs):
                self.fields = [
                    (k.encode("latin-1"), v.encode("latin-1")) for k, v in pairs
                ]

            def get(self, key, default=None):
                for k, v in self.fields:
                    if k.decode("latin-1").lower() == key.lower():
                        return v.decode("latin-1")
                return default

        raw_secret = "SuperSecretCookieAndToken99999"
        raw_pw = "Hunter2Password!"
        req = SimpleNamespace(
            scheme="https",
            pretty_host="api.example.com",
            host="api.example.com",
            port=443,
            method="POST",
            path=f"//v1/auth/login?token={raw_secret}&page=2",
            http_version="HTTP/2.0",
            headers=FakeHeaders([
                ("Authorization", f"Bearer {raw_secret}"),
                ("Content-Type", "application/json"),
            ]),
            raw_content=json.dumps({"username": "alice", "password": raw_pw}).encode("utf-8"),
        )
        resp = SimpleNamespace(
            status_code=200,
            headers=FakeHeaders([
                ("Set-Cookie", f"session_id={raw_secret}; Path=/; SameSite=None"),
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Credentials", "true"),
            ]),
        )
        server_conn = SimpleNamespace(tls_version="TLSv1.0", address=("api.example.com", 443), sni="api.example.com")
        flow = SimpleNamespace(request=req, response=resp, server_conn=server_conn, client_conn=None, error=None)

        out_jsonl = self.root / "addon_out.jsonl"
        addon = mod.PassiveAuditAddon(out_path=out_jsonl)
        addon.response(flow)

        # Failed CONNECT TLS handshake before HTTP request exists
        tls_err_flow = SimpleNamespace(
            request=None,
            response=None,
            server_conn=SimpleNamespace(sni="pinned.example.com", address=("198.51.100.5", 443), tls_version=""),
            client_conn=None,
            error=SimpleNamespace(msg=f"Client Handshake failed for https://pinned.example.com?token={raw_secret}"),
        )
        addon.error(tls_err_flow)

        # HTTP on port 443 and empty scheme must NOT misclassify as https
        http_443_flow = SimpleNamespace(
            request=SimpleNamespace(
                scheme="http",
                pretty_host="odd443.example.com",
                host="odd443.example.com",
                port=443,
                method="GET",
                path="/plain",
                http_version="HTTP/1.1",
                headers=FakeHeaders([]),
                raw_content=b"",
            ),
            response=None,
            server_conn=SimpleNamespace(tls_version="", address=("odd443.example.com", 443), sni=""),
            client_conn=None,
            error=None,
        )
        empty_scheme_flow = SimpleNamespace(
            request=SimpleNamespace(
                scheme="",
                pretty_host="tlsfallback.example.com",
                host="tlsfallback.example.com",
                port=443,
                method="GET",
                path="/starttls",
                http_version="HTTP/1.1",
                headers=FakeHeaders([]),
                raw_content=b"",
            ),
            response=None,
            server_conn=SimpleNamespace(tls_version="TLSv1.2", address=("tlsfallback.example.com", 443), sni=""),
            client_conn=None,
            error=None,
        )
        addon.response(http_443_flow)
        addon.response(empty_scheme_flow)
        # Failed CONNECT/socket flows with no HTTP request must infer HTTPS on :443 / TLS and
        # must never fabricate false MITM-CLEARTEXT-TRAFFIC findings.
        conn_refused_443 = SimpleNamespace(
            request=None,
            response=None,
            server_conn=SimpleNamespace(sni="", address=("198.51.100.9", 443), tls_version=""),
            client_conn=None,
            error=SimpleNamespace(msg="connection refused"),
        )
        conn_reset_tls = SimpleNamespace(
            request=None,
            response=None,
            server_conn=SimpleNamespace(sni="", address=("198.51.100.10", 8443), tls_version="TLSv1.2"),
            client_conn=None,
            error=SimpleNamespace(msg="connection reset by peer"),
        )
        conn_refused_80 = SimpleNamespace(
            request=None,
            response=None,
            server_conn=SimpleNamespace(sni="", address=("198.51.100.11", 80), tls_version=""),
            client_conn=None,
            error=SimpleNamespace(msg="connection refused"),
        )
        addon.error(conn_refused_443)
        addon.error(conn_reset_tls)
        addon.error(conn_refused_80)
        addon.done()

        text = out_jsonl.read_text(encoding="utf-8")
        self.assertNotIn(raw_secret, text)
        self.assertNotIn(raw_pw, text)

        lines = [json.loads(line) for line in text.splitlines() if line.strip()]
        self.assertEqual(len(lines), 7)
        self.assertEqual(lines[0]["path"], "/v1/auth/login")
        self.assertEqual(lines[0]["query_keys"], ["token", "page"])
        self.assertIn("authorization", lines[0]["request_sensitive_headers"])
        self.assertIn("password", lines[0]["request_sensitive_body_keys"])
        self.assertEqual(lines[0]["cookies"], [{"name": "session_id", "secure": False, "httponly": False, "samesite": "none"}])
        self.assertEqual(lines[1]["host"], "pinned.example.com")
        self.assertEqual(lines[1]["scheme"], "https")
        self.assertEqual(lines[2]["scheme"], "http")
        self.assertEqual(lines[3]["scheme"], "http")
        self.assertEqual(lines[4]["scheme"], "https")
        self.assertEqual(lines[5]["scheme"], "https")
        self.assertEqual(lines[6]["scheme"], "http")

        # Verify no-request error flows produce zero cleartext HTTP findings
        no_req_findings, _ = MP.findings_from_flows(lines[4:])
        self.assertEqual([f for f in no_req_findings if f["rule_id"] == "MITM-CLEARTEXT-TRAFFIC"], [])

    def test_har_offline_scan_detects_rules_redacts_secrets_and_loads_in_report(self):
        pkg = "com.example.harapp"
        wd = self.work / pkg
        wd.mkdir(parents=True, exist_ok=True)
        C.write_json(wd / "inventory.json", {"package": pkg})

        raw_token = "ghp_RawSuperSecretTokenValue123456"
        raw_cookie = "SECRETCOOKIEVALUE888"
        raw_pass = "UltraSecretPass99"
        har_doc = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": f"http://legacy.example.com/api/login?access_token={raw_token}&keyboard=us",
                            "httpVersion": "HTTP/1.1",
                            "headers": [{"name": "Authorization", "value": f"Bearer {raw_token}"}],
                            "postData": {
                                "mimeType": "application/json",
                                "text": json.dumps({"user": "bob", "password": raw_pass}),
                            },
                        },
                        "response": {
                            "status": 200,
                            "headers": [],
                        },
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "http://api2.example.com/v1/public?author=jane",
                            "httpVersion": "HTTP/1.1",
                            "headers": [],
                        },
                        "response": {"status": 200, "headers": []},
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "http://10.0.2.2:8080/local-dev",
                            "httpVersion": "HTTP/1.1",
                            "headers": [],
                        },
                        "response": {"status": 200, "headers": []},
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://secure.example.com/v1/profile",
                            "httpVersion": "HTTP/2",
                            "headers": [],
                        },
                        "response": {
                            "status": 200,
                            "headers": [
                                {"name": "Set-Cookie", "value": f"sid={raw_cookie}; Path=/"},
                                {"name": "Access-Control-Allow-Origin", "value": "*"},
                                {"name": "Access-Control-Allow-Credentials", "value": "true"},
                            ],
                        },
                        "_tlsVersion": "TLSv1.0",
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://secure.example.com/v1/settings",
                            "httpVersion": "HTTP/2",
                            "headers": [],
                        },
                        "response": {
                            "status": 200,
                            "headers": [
                                {"name": "Strict-Transport-Security", "value": "max-age=31536000"},
                            ],
                        },
                        "_tlsVersion": "TLSv1.3",
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "http://badport.example.com:abc/invalid",
                            "headers": [],
                        },
                        "response": {"status": 200, "headers": []},
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "http://hugeport.example.com:99999/invalid",
                            "headers": [],
                        },
                        "response": {"status": 200, "headers": []},
                    },
                ],
            }
        }
        har_path = wd / "dynamic" / "mitmproxy" / "flows.har"
        har_path.parent.mkdir(parents=True, exist_ok=True)
        har_path.write_text(json.dumps(har_doc), encoding="utf-8")

        # Malformed ports in sanitize_url() must not raise ValueError and must still strip secrets
        self.assertEqual(
            MP.sanitize_url(f"http://user:pw@badport.example.com:abc/cb?token={raw_token}"),
            "http://badport.example.com/cb?token=[REDACTED]",
        )
        self.assertNotIn(raw_token, MP.sanitize_url(f"https://bad.example:99999/x?api_key={raw_token}"))

        res = MP.scan_apk(self.apk, wd, cfg=self._cfg())
        self.assertTrue(res["offline"])
        self.assertEqual(res["flows_analyzed"], 5)

        art_text = (wd / MP.ARTEFACT_NAME).read_text(encoding="utf-8")
        passive_text = (wd / MP.PASSIVE_RECORD_REL).read_text(encoding="utf-8")
        for blob in (art_text, passive_text):
            self.assertNotIn(raw_token, blob)
            self.assertNotIn(raw_cookie, blob)
            self.assertNotIn(raw_pass, blob)

        rids = {f["rule_id"] for f in res["findings"]}
        self.assertEqual(
            rids,
            {
                "MITM-CLEARTEXT-CREDENTIALS",
                "MITM-CLEARTEXT-TRAFFIC",
                "MITM-SENSITIVE-URL-QUERY",
                "MITM-DEPRECATED-TLS",
                "MITM-INSECURE-COOKIE",
                "MITM-MISSING-HSTS",
                "MITM-PERMISSIVE-CORS",
            },
        )
        # Allowlisted host 10.0.2.2 and benign query params ('keyboard', 'author') must not trigger
        for f in res["findings"]:
            self.assertNotIn("10.0.2.2", f["evidence"])
            if f["rule_id"] == "MITM-SENSITIVE-URL-QUERY":
                self.assertNotIn("keyboard", f["evidence"])
                self.assertNotIn("author", f["evidence"])
                self.assertIn("access_token", f["evidence"])
            SC.validate_finding(SC.from_plugin(f, engine="mitmproxy", artefact=MP.ARTEFACT_NAME))

        # Report ingestion, canonical fields, locations preservation, coverage stage, and provenance badge
        with mock.patch.dict(C.CONFIG, self._cfg()):
            loaded = RL.load_findings(pkg, cfg=self._cfg())
        mitm_loaded = [f for f in loaded if f.get("source") == "mitmproxy"]
        self.assertEqual(len(mitm_loaded), len(res["findings"]))
        for f in res["findings"]:
            self.assertTrue(f.get("finding_id"))
            self.assertTrue(f.get("canonical_rule_id"))
            self.assertTrue(f["locations"][0].get("snippet"))
            self.assertEqual(f["locations"][0]["facts"]["path"], f["locations"][0]["facts"]["path"])
        loaded_cred = next(x for x in mitm_loaded if x["rule_id"] == "MITM-CLEARTEXT-CREDENTIALS")
        self.assertTrue(loaded_cred["locations"][0].get("snippet"))
        self.assertEqual(loaded_cred["locations"][0]["facts"].get("path"), "/api/login")
        self.assertEqual(CE.rule_stage("MITM-CLEARTEXT-TRAFFIC"), "mitmproxy")
        self.assertIn("mitmproxy", RR._PROVENANCE_ICONS)
        self.assertIn("mitmproxy", RR._SOURCE_DISPLAY_ORDER)
        badge = RR._format_source({"source": "mitmproxy", "sources": ["static", "mitmproxy"]})
        self.assertIn("mitmproxy", badge)

        # Coverage engine evaluates mitmproxy stage state directly from artefact/manifest
        sample_wid = str(CE.MT.load_catalog("maswe_v1.json")["weaknesses"][0]["id"])
        with mock.patch.object(
            CE.MT,
            "rule_taxonomy",
            return_value={
                "MITM-CLEARTEXT-TRAFFIC": {
                    "masvs": "MASVS-NETWORK-1",
                    "maswe": [sample_wid],
                    "mastg_tests": [],
                }
            },
        ):
            cov_ok = CE.evaluate_coverage(wd, loaded, package=pkg)
            w_ok = next(w for w in cov_ok["weaknesses"] if w["id"] == sample_wid)
            self.assertEqual(w_ok["status"], "partial")
            cov_missing = CE.evaluate_coverage(self.work / "com.example.missing", [], package="com.example.missing")
            w_miss = next(w for w in cov_missing["weaknesses"] if w["id"] == sample_wid)
            self.assertEqual(w_miss["status"], "not_run")

        # Wildcard CORS paired with session Set-Cookie flags low finding; SameSite=None clarifies Secure;
        # negative HSTS max-age=-1 triggers MITM-MISSING-HSTS; allowlisted host TLS error stays quiet.
        cors_cookie_findings, _ = MP.findings_from_flows([
            {
                "scheme": "https",
                "host": "auth-cors.example.com",
                "port": 443,
                "method": "POST",
                "path": "/login",
                "query_keys": [],
                "status_code": 200,
                "security_headers": {"strict-transport-security": "max-age=-1", "access-control-allow-origin": "*"},
                "cookies": [{"name": "session_token", "secure": False, "httponly": False, "samesite": "none"}],
            },
            {
                "scheme": "https",
                "host": "10.0.2.2",
                "port": 443,
                "method": "",
                "path": "/",
                "error": "TLS handshake failed",
            },
        ])
        cors_by_id = {x["rule_id"]: x for x in cors_cookie_findings}
        self.assertIn("MITM-PERMISSIVE-CORS", cors_by_id)
        self.assertIn("MITM-INSECURE-COOKIE", cors_by_id)
        self.assertIn("MITM-MISSING-HSTS", cors_by_id)
        self.assertNotIn("MITM-TLS-HANDSHAKE-ERROR", cors_by_id)
        self.assertIn("SameSite=None", cors_by_id["MITM-INSECURE-COOKIE"]["evidence"])

    def test_capture_file_safety_guards(self):
        wd = self.work / "com.example.safe"
        wd.mkdir(parents=True, exist_ok=True)

        # Remote URL rejected
        with self.assertRaises(MP.MitmproxyStageError) as ctx:
            MP.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"mitmproxy": {"capture_file": "https://evil.test/flows.har"}}}),
            )
        self.assertEqual(ctx.exception.outcome, "error")

        # Missing explicit capture_file -> unavailable
        with self.assertRaises(MP.MitmproxyStageError) as ctx:
            MP.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"mitmproxy": {"capture_file": "/nonexistent/flows.har"}}}),
            )
        self.assertEqual(ctx.exception.outcome, "unavailable")

        # Symlink rejected
        real_har = self.root / "real.har"
        real_har.write_text(json.dumps({"log": {"entries": []}}), encoding="utf-8")
        sym_har = self.root / "sym.har"
        sym_har.symlink_to(real_har)
        with self.assertRaises(MP.MitmproxyStageError) as ctx:
            MP.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"mitmproxy": {"capture_file": str(sym_har)}}}),
            )
        self.assertEqual(ctx.exception.outcome, "error")

        # Non-workdir symlink ancestor rejected
        target_dir = self.root / "real_dir"
        target_dir.mkdir()
        (target_dir / "nested.har").write_text(json.dumps({"log": {"entries": []}}), encoding="utf-8")
        sym_dir = self.root / "sym_dir"
        sym_dir.symlink_to(target_dir)
        with self.assertRaises(MP.MitmproxyStageError) as ctx:
            MP.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"mitmproxy": {"capture_file": str(sym_dir / "nested.har")}}}),
            )
        self.assertEqual(ctx.exception.outcome, "error")

        # Size limit enforced
        big_har = self.root / "big.har"
        big_har.write_text("{" + (" " * 2048) + "}", encoding="utf-8")
        with self.assertRaises(MP.MitmproxyStageError) as ctx:
            MP.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"mitmproxy": {"capture_file": str(big_har), "max_file_bytes": 1024}}}),
            )
        self.assertEqual(ctx.exception.outcome, "error")

    def test_mitm_binary_decode_subprocess_paths(self):
        wd = self.work / "com.example.bin"
        mitm_dir = wd / "dynamic" / "mitmproxy"
        mitm_dir.mkdir(parents=True, exist_ok=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.bin"})
        mitm_file = mitm_dir / "flows.mitm"
        mitm_file.write_bytes(b"mock-mitm-binary")

        def fake_popen_ok(cmd, **kwargs):
            out_file = Path(kwargs["env"]["SECAUDIT_MITMPROXY_OUT"])
            out_file.write_text(
                json.dumps({
                    "scheme": "http",
                    "host": "plain.example.com",
                    "port": 80,
                    "method": "GET",
                    "path": "/config",
                    "query_keys": [],
                    "status_code": 200,
                    "tls_version": "",
                    "request_sensitive_headers": [],
                    "request_sensitive_body_keys": [],
                    "security_headers": {},
                    "cookies": [],
                    "error": "",
                }) + "\n",
                encoding="utf-8",
            )
            proc = mock.MagicMock()
            proc.stdout = io.BytesIO(b"")
            proc.stderr = io.BytesIO(b"")
            proc.returncode = 0
            proc.wait.return_value = 0
            return proc

        with mock.patch.object(MP, "mitmdump_bin", return_value="/usr/bin/mitmdump"), \
                mock.patch.object(MP, "mitmdump_version", return_value="12.3.1"), \
                mock.patch("subprocess.Popen", side_effect=fake_popen_ok) as m_pop:
            res = MP.scan_apk(self.apk, wd, cfg=self._cfg())
            argv = m_pop.call_args[0][0]
            child_env = m_pop.call_args[1]["env"]
            self.assertIn("-n", argv)
            self.assertIn("-r", argv)
            self.assertIn("secaudit-mitm-decode-", child_env["HOME"])
            self.assertEqual(child_env["HOME"], child_env["XDG_CONFIG_HOME"])
            self.assertEqual(res["mitmproxy_version"], "12.3.1")
            self.assertEqual(res["tool_versions"], {"mitmproxy": "12.3.1"})
            self.assertEqual(res["findings"][0]["rule_id"], "MITM-CLEARTEXT-TRAFFIC")

        # Timeout terminates process tree cleanly
        def fake_popen_timeout(cmd, **kwargs):
            proc = mock.MagicMock()
            proc.pid = 424242
            proc.stdout = io.BytesIO(b"")
            proc.stderr = io.BytesIO(b"")
            proc.wait.side_effect = [subprocess.TimeoutExpired(cmd, 1.0), 0]
            return proc

        with mock.patch.object(MP, "mitmdump_bin", return_value="/usr/bin/mitmdump"), \
                mock.patch.object(MP, "mitmdump_version", return_value="12.3.1"), \
                mock.patch("subprocess.Popen", side_effect=fake_popen_timeout), \
                mock.patch("lib.common.exec._kill_tree") as m_kill:
            with self.assertRaises(MP.MitmproxyStageError) as ctx:
                MP.scan_apk(self.apk, wd, cfg=self._cfg())
            self.assertEqual(ctx.exception.outcome, "timeout")
            m_kill.assert_called_once()

        # Non-zero exit redacts full stderr before clipping
        secret_tok = "Bearer SuperSecretMitmErrToken123456"

        def fake_popen_err(cmd, **kwargs):
            proc = mock.MagicMock()
            proc.stdout = io.BytesIO(b"")
            proc.stderr = io.BytesIO(f"{secret_tok} {'x' * 350} fatal parse error".encode("utf-8"))
            proc.returncode = 1
            proc.wait.return_value = 1
            return proc

        with mock.patch.object(MP, "mitmdump_bin", return_value="/usr/bin/mitmdump"), \
                mock.patch.object(MP, "mitmdump_version", return_value="12.3.1"), \
                mock.patch("subprocess.Popen", side_effect=fake_popen_err):
            with self.assertRaises(MP.MitmproxyStageError) as ctx:
                MP.scan_apk(self.apk, wd, cfg=self._cfg())
            self.assertEqual(ctx.exception.outcome, "error")
            self.assertNotIn("SuperSecretMitmErrToken123456", str(ctx.exception))

        # Malformed decoded JSON raises structured MitmproxyStageError(outcome='error')
        def fake_popen_bad_json(cmd, **kwargs):
            out_file = Path(kwargs["env"]["SECAUDIT_MITMPROXY_OUT"])
            out_file.write_text("[not valid json", encoding="utf-8")
            proc = mock.MagicMock()
            proc.stdout = io.BytesIO(b"")
            proc.stderr = io.BytesIO(b"")
            proc.returncode = 0
            proc.wait.return_value = 0
            return proc

        with mock.patch.object(MP, "mitmdump_bin", return_value="/usr/bin/mitmdump"), \
                mock.patch.object(MP, "mitmdump_version", return_value="12.3.1"), \
                mock.patch("subprocess.Popen", side_effect=fake_popen_bad_json):
            with self.assertRaises(MP.MitmproxyStageError) as ctx:
                MP.scan_apk(self.apk, wd, cfg=self._cfg())
            self.assertEqual(ctx.exception.outcome, "error")

    def test_live_capture_emulator_usb_and_proxy_cleanup(self):
        wd = self.work / "com.example.live"
        wd.mkdir(parents=True, exist_ok=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.live"})

        def fake_popen_live(cmd, **kwargs):
            out_file = Path(kwargs["env"]["SECAUDIT_MITMPROXY_OUT"])
            out_file.write_text(
                json.dumps({
                    "scheme": "http",
                    "host": "live.example.org",
                    "port": 80,
                    "method": "GET",
                    "path": "/ping",
                    "query_keys": [],
                    "status_code": 200,
                }) + "\n{\"incomplete_trailing",
                encoding="utf-8",
            )
            proc = mock.MagicMock()
            proc.pid = 51515
            proc.stdout = io.BytesIO(b"")
            proc.stderr = io.BytesIO(b"")
            proc.poll.return_value = None
            proc.wait.return_value = 0
            return proc

        fake_sock = mock.MagicMock()
        fake_sock.__enter__.return_value = fake_sock
        fake_sock.__exit__.return_value = False

        # 1) Emulator path without prior proxy uses 10.0.2.2, isolates HOME/XDG, and clears proxy
        def fake_adb_unset(*args, **kwargs):
            if "get" in args and "http_proxy" in args:
                return SimpleNamespace(returncode=0, stdout="null\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(MP, "mitmdump_bin", return_value="/usr/bin/mitmdump"), \
                mock.patch.object(MP, "mitmdump_version", return_value="12.3.1"), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "192.168.1.9:5555"}, {"serial": "emulator-5554"}]), \
                mock.patch.object(D, "is_emulator", side_effect=lambda s: s.startswith("emulator-")), \
                mock.patch.object(D, "pkg_installed", return_value=False), \
                mock.patch.object(D, "adb", side_effect=fake_adb_unset), \
                mock.patch("subprocess.Popen", side_effect=fake_popen_live) as m_pop, \
                mock.patch("socket.create_connection", return_value=fake_sock), \
                mock.patch.object(Z, "set_proxy_on_device", return_value=True) as m_set, \
                mock.patch.object(Z, "clear_proxy_on_device", return_value=True) as m_clr, \
                mock.patch("time.sleep", return_value=None):
            res = MP.scan_apk(self.apk, wd, cfg=self._cfg({"analyzers": {"mitmproxy": {"duration_sec": 1}}}))
            argv = m_pop.call_args[0][0]
            child_env = m_pop.call_args[1]["env"]
            self.assertIn("--mode", argv)
            self.assertIn("regular", argv)
            self.assertIn("secaudit-mitm-live-", child_env["HOME"])
            self.assertEqual(child_env["HOME"], child_env["XDG_CONFIG_HOME"])
            m_set.assert_called_once_with("emulator-5554", host="10.0.2.2", port=8081)
            m_clr.assert_called_once_with("emulator-5554")
            self.assertFalse(res["offline"])
            self.assertEqual(res["findings"][0]["rule_id"], "MITM-CLEARTEXT-TRAFFIC")

        # 1b) Pre-existing device proxy (e.g. ZAP at 10.0.2.2:8090) is restored rather than deleted,
        #     and listen_port=0 allocates an ephemeral free loopback port.
        restored_calls: list[tuple[str, ...]] = []

        def fake_adb_existing(*args, **kwargs):
            restored_calls.append(args)
            if "get" in args and "http_proxy" in args:
                return SimpleNamespace(returncode=0, stdout="10.0.2.2:8090\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(MP, "mitmdump_bin", return_value="/usr/bin/mitmdump"), \
                mock.patch.object(MP, "mitmdump_version", return_value="12.3.1"), \
                mock.patch.object(MP, "_pick_free_port", return_value=45123), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "emulator-5554"}]), \
                mock.patch.object(D, "is_emulator", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=False), \
                mock.patch.object(D, "adb", side_effect=fake_adb_existing), \
                mock.patch("subprocess.Popen", side_effect=fake_popen_live), \
                mock.patch("socket.create_connection", return_value=fake_sock), \
                mock.patch.object(Z, "set_proxy_on_device", return_value=True) as m_set2, \
                mock.patch.object(Z, "clear_proxy_on_device") as m_clr2, \
                mock.patch("time.sleep", return_value=None):
            MP.scan_apk(self.apk, wd, cfg=self._cfg({"analyzers": {"mitmproxy": {"duration_sec": 1, "listen_port": 0}}}))
            m_set2.assert_called_once_with("emulator-5554", host="10.0.2.2", port=45123)
            m_clr2.assert_not_called()
            self.assertTrue(any("put" in c and "10.0.2.2:8090" in c for c in restored_calls))

        # 2) USB physical device sets adb reverse + 127.0.0.1 and removes both even on crash
        adb_calls: list[tuple[str, ...]] = []

        def fake_adb(*args, **kwargs):
            adb_calls.append(args)
            if "get" in args and "http_proxy" in args:
                return SimpleNamespace(returncode=0, stdout="null\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(MP, "mitmdump_bin", return_value="/usr/bin/mitmdump"), \
                mock.patch.object(MP, "mitmdump_version", return_value="12.3.1"), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "R58M123ABC"}]), \
                mock.patch.object(D, "is_emulator", return_value=False), \
                mock.patch.object(D, "pkg_installed", return_value=False), \
                mock.patch.object(D, "adb", side_effect=fake_adb), \
                mock.patch("subprocess.Popen", side_effect=fake_popen_live), \
                mock.patch("socket.create_connection", return_value=fake_sock), \
                mock.patch.object(Z, "set_proxy_on_device", return_value=True) as m_set, \
                mock.patch.object(Z, "clear_proxy_on_device", return_value=True) as m_clr, \
                mock.patch("time.sleep", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                MP.scan_apk(self.apk, wd, cfg=self._cfg({"analyzers": {"mitmproxy": {"duration_sec": 1}}}))
            m_set.assert_called_once_with("R58M123ABC", host="127.0.0.1", port=8081)
            m_clr.assert_called_once_with("R58M123ABC")
            self.assertTrue(any("reverse" in c and "--remove" not in c for c in adb_calls))
            self.assertTrue(any("reverse" in c and "--remove" in c for c in adb_calls))

        # 3) Missing local devices -> unavailable
        with mock.patch.object(MP, "mitmdump_bin", return_value="/usr/bin/mitmdump"), \
                mock.patch.object(D, "list_devices", return_value=[]):
            with self.assertRaises(MP.MitmproxyStageError) as ctx:
                MP.scan_apk(self.apk, wd, cfg=self._cfg())
            self.assertEqual(ctx.exception.outcome, "unavailable")

        # 4) IPv6 ::1 listen_host rejected for live capture (10.0.2.2 / adb reverse target IPv4)
        with self.assertRaises(MP.MitmproxyStageError) as ctx_v6:
            MP.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"mitmproxy": {"listen_host": "::1"}}}),
            )
        self.assertEqual(ctx_v6.exception.outcome, "error")

        # 5) Ephemeral listen_port=0 retries cleanly once on startup bind race
        attempt_ports: list[int] = []

        def fake_popen_retry(cmd, **kwargs):
            port_idx = cmd.index("--listen-port") + 1
            chosen = int(cmd[port_idx])
            attempt_ports.append(chosen)
            if len(attempt_ports) == 1:
                proc = mock.MagicMock()
                proc.stdout = io.BytesIO(b"")
                proc.stderr = io.BytesIO(b"Address already in use")
                proc.poll.return_value = 1
                proc.wait.return_value = 1
                return proc
            return fake_popen_live(cmd, **kwargs)

        with mock.patch.object(MP, "mitmdump_bin", return_value="/usr/bin/mitmdump"), \
                mock.patch.object(MP, "mitmdump_version", return_value="12.3.1"), \
                mock.patch.object(MP, "_pick_free_port", side_effect=[45124, 45125]), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "emulator-5554"}]), \
                mock.patch.object(D, "is_emulator", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=False), \
                mock.patch.object(D, "adb", side_effect=fake_adb_unset), \
                mock.patch("subprocess.Popen", side_effect=fake_popen_retry), \
                mock.patch("socket.create_connection", return_value=fake_sock), \
                mock.patch.object(Z, "set_proxy_on_device", return_value=True), \
                mock.patch.object(Z, "clear_proxy_on_device", return_value=True), \
                mock.patch("time.sleep", return_value=None):
            MP.scan_apk(
                self.apk, wd, cfg=self._cfg({"analyzers": {"mitmproxy": {"duration_sec": 1, "listen_port": 0}}})
            )
            self.assertEqual(attempt_ports, [45124, 45125])
            passive_retry = C.read_json(wd / MP.PASSIVE_RECORD_REL)
            self.assertEqual(passive_retry["live"]["listen"], "127.0.0.1:45125")

        # 6) Cross-process flock guard blocks concurrent acquisition past short timeout
        if os.name == "posix":
            import fcntl

            lock_fd = os.open(wd.parent / ".mitmproxy-live.lock", os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(MP.MitmproxyStageError) as ctx_lock:
                    with MP._live_capture_guard(wd, wait_budget=0.15):
                        pass
                self.assertEqual(ctx_lock.exception.outcome, "timeout")
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)

    def test_runner_contract_timeout_cap_and_cli_integration(self):
        m = PR.discover()["mitmproxy"]
        runner_spec = importlib.util.spec_from_file_location(
            "mitmproxy_plugin_runner", ROOT / "audit" / "plugins" / "mitmproxy" / "runner.py"
        )
        runner_mod = importlib.util.module_from_spec(runner_spec)
        assert runner_spec and runner_spec.loader
        runner_spec.loader.exec_module(runner_mod)

        # Config timeout override respected in outer cap and always < configured timeout
        self.assertEqual(runner_mod._outer_timeout_cap(C.Config({"analyzers": {"mitmproxy": {"timeout_sec": 30}}})), 25)
        self.assertEqual(runner_mod._outer_timeout_cap(C.Config({"analyzers": {"mitmproxy": {"timeout_sec": 8}}})), 5)
        self.assertEqual(runner_mod._outer_timeout_cap(C.Config({"analyzers": {"mitmproxy": {"timeout_sec": 5}}})), 4)

        wd = self.work / "com.example.runner"
        wd.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            with mock.patch.object(MP, "scan_apk", side_effect=MP.MitmproxyStageError("unavailable", outcome="unavailable")):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 0)
            with mock.patch.object(MP, "scan_apk", side_effect=MP.MitmproxyStageError("timeout", outcome="timeout")):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 124)
            with mock.patch.object(MP, "scan_apk", side_effect=MP.MitmproxyStageError("bad har", outcome="error")):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 1)
            with mock.patch.object(MP, "scan_apk", side_effect=FileNotFoundError("mitmdump")):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 0)

        # Real plugin host end-to-end execution with an offline HAR file inside workdir
        mitm_dir = wd / "dynamic" / "mitmproxy"
        mitm_dir.mkdir(parents=True, exist_ok=True)
        (mitm_dir / "flows.har").write_text(
            json.dumps({
                "log": {
                    "version": "1.2",
                    "entries": [{
                        "request": {"method": "GET", "url": "http://api.example.test/ping", "headers": []},
                        "response": {"status": 200, "headers": []},
                    }],
                }
            }),
            encoding="utf-8",
        )
        res_ok = PR.run_plugin(
            m,
            apk=self.apk,
            cfg=self._cfg({"analyzers": {"mitmproxy": {"enabled": True}}}),
            workdir=wd,
        )
        self.assertEqual(res_ok["status"], PR.STATUS_OK)
        self.assertEqual(res_ok["findings"], 1)
        self.assertTrue((wd / MP.ARTEFACT_NAME).is_file())

        # Empty capture yields ran_no_findings
        wd_empty = self.work / "com.example.empty"
        (wd_empty / "dynamic" / "mitmproxy").mkdir(parents=True, exist_ok=True)
        (wd_empty / "dynamic" / "mitmproxy" / "flows.jsonl").write_text("", encoding="utf-8")
        res_empty = PR.run_plugin(
            m,
            apk=self.apk,
            cfg=self._cfg({"analyzers": {"mitmproxy": {"enabled": True}}}),
            workdir=wd_empty,
        )
        self.assertEqual(res_empty["status"], PR.STATUS_RAN_NO_FINDINGS)
        self.assertEqual(res_empty["findings"], 0)

        # Pretty-printed flows.json object parses cleanly
        pretty_flows = MP.parse_jsonl_flows(
            json.dumps({"flows": [{"scheme": "http", "host": "pretty.example.org", "path": "/v1?token=secret"}]}, indent=2)
        )
        self.assertEqual(len(pretty_flows), 1)
        self.assertEqual(pretty_flows[0]["query_keys"], ["token"])
        self.assertEqual(pretty_flows[0]["path"], "/v1")

        # String-typed query_keys/headers must not iterate character-by-character; metadata JSON ignored
        bad_types = MP._normalize_flow_record({
            "host": "a.example.com",
            "query_keys": "token",
            "request_sensitive_headers": "cookie",
            "request_sensitive_body_keys": "password",
            "cookies": "sid",
        })
        self.assertEqual(bad_types["query_keys"], [])
        self.assertEqual(bad_types["request_sensitive_headers"], [])
        self.assertEqual(bad_types["request_sensitive_body_keys"], [])
        self.assertEqual(bad_types["cookies"], [])
        with mock.patch.object(C, "warn") as m_warn:
            self.assertEqual(MP.parse_jsonl_flows(json.dumps({"version": 1, "note": "meta"})), [])
            m_warn.assert_called()

        # CLI integration: plugins --list and all --skip mitmproxy
        apks_dir = self.root / "apks"
        apks_dir.mkdir(exist_ok=True)
        _make_apk(apks_dir / "sample.apk")
        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(
            json.dumps(self._cfg({"paths": {"apks": str(apks_dir), "work": str(self.work), "reports": str(self.reports)}})),
            encoding="utf-8",
        )
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            self.assertEqual(CLI.main(["plugins", "--list", "--config", str(cfg_file)]), 0)
        self.assertIn("mitmproxy:", buf.getvalue())

        rc = CLI.main([
            "all",
            "--config", str(cfg_file),
            "--apk", str(apks_dir / "sample.apk"),
            "--skip", "inventory",
            "--skip", "static",
            "--skip", "apkid",
            "--skip", "sca",
            "--skip", "sbom",
            "--skip", "mobsf",
            "--skip", "mitmproxy",
            "--skip", "report",
        ])
        self.assertEqual(rc, 0)


class TestMitmproxyDeviceShellQuoting(unittest.TestCase):
    """The launch helper's package reaches the adb shell command quoted — and
    a package that fails the package-name grammar never reaches the shell at
    all.  The package can come from the APK's inventory, so a crafted
    manifest must not be able to append device-shell syntax to the command."""

    def test_hostile_package_never_reaches_the_shell(self):
        calls: list[list[str]] = []

        def fake_adb(*args, **kwargs):
            calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(D, "adb", side_effect=fake_adb):
            MP._best_effort_launch("emulator-5554", "com.ex;id")
            MP._best_effort_launch("emulator-5554", "com.ex$(id)")
        self.assertEqual(calls, [])

    def test_valid_package_launches_as_single_quoted_token(self):
        pkg = "com.example.app"
        calls: list[list[str]] = []

        def fake_adb(*args, **kwargs):
            calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(D, "adb", side_effect=fake_adb), \
                mock.patch.object(D, "pkg_installed", return_value=True):
            MP._best_effort_launch("emulator-5554", pkg)
        monkeys = [c for c in calls if "monkey" in c]
        self.assertEqual(len(monkeys), 1)
        self.assertEqual(monkeys[0][monkeys[0].index("-p") + 1],
                         shlex.quote(pkg))


class TestMitmproxyPlatformGate(unittest.TestCase):
    """Live capture is Android-only; iOS targets are refused explicitly and
    keep the platform-neutral offline analysis path."""

    def setUp(self):
        self._old_cfg = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir()

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._old_cfg)
        self.td.cleanup()

    def _cfg(self) -> dict:
        return {
            "paths": {"work": str(self.work), "reports": str(self.root / "reports")},
            "analyzers": {"mitmproxy": {"enabled": True, "duration_sec": 1, "timeout_sec": 30}},
        }

    def test_live_capture_refuses_ipa_target_without_touching_a_device(self):
        # An .ipa workdir must never reach the ADB/Monkey live path: the gate
        # fires before any device selection or subprocess, with an explicit
        # unavailable outcome naming the offline alternative.
        ipa = self.root / "app.ipa"
        ipa.write_bytes(b"PK\x03\x04ipa")
        wd = self.work / "com.example.iosapp"
        wd.mkdir(parents=True)
        C.write_json(wd / "inventory.json", {
            "platform": "ios", "package": "com.example.iosapp",
            "bundle_id": "com.example.iosapp",
        })
        with mock.patch.object(MP, "_select_device", side_effect=AssertionError("device selected")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("mitmdump started")):
            with self.assertRaises(MP.MitmproxyStageError) as ctx:
                MP.scan_apk(ipa, wd, cfg=self._cfg())
        self.assertEqual(ctx.exception.outcome, "unavailable")
        self.assertIn("Android", str(ctx.exception))
        self.assertIn("capture_file", str(ctx.exception))

    def test_live_capture_refuses_ios_inventory_for_apk_suffix(self):
        # The inventory record is authoritative even when the file suffix is
        # not .ipa (e.g. a renamed bundle in an existing workdir).
        apk = self.root / "app.apk"
        apk.write_bytes(b"PK\x03\x04apk")
        wd = self.work / "com.example.iosapp2"
        wd.mkdir(parents=True)
        C.write_json(wd / "inventory.json", {"platform": "ios", "package": "com.example.iosapp2"})
        with mock.patch.object(MP, "_select_device", side_effect=AssertionError("device selected")):
            with self.assertRaises(MP.MitmproxyStageError) as ctx:
                MP.scan_apk(apk, wd, cfg=self._cfg())
        self.assertEqual(ctx.exception.outcome, "unavailable")

    def test_android_inventory_is_not_rejected(self):
        # The gate must be narrow: an Android workdir proceeds past the
        # platform check (it then fails later on the missing mitmdump binary,
        # which is the pre-existing unavailable behaviour).
        apk = self.root / "app.apk"
        apk.write_bytes(b"PK\x03\x04apk")
        wd = self.work / "com.example.androidapp"
        wd.mkdir(parents=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.androidapp"})
        with mock.patch.object(MP, "mitmdump_bin",
                               side_effect=MP.MitmproxyStageError("mitmdump binary not found on PATH: mitmdump",
                                                                  outcome="unavailable")):
            with self.assertRaises(MP.MitmproxyStageError) as ctx:
                MP.scan_apk(apk, wd, cfg=self._cfg())
        self.assertEqual(ctx.exception.outcome, "unavailable")
        self.assertNotIn("Android device", str(ctx.exception))

    def test_offline_capture_still_parses_for_ios_target(self):
        # The platform-neutral offline analysis path is untouched: an iOS
        # workdir with a capture file parses it without any device.
        ipa = self.root / "app.ipa"
        ipa.write_bytes(b"PK\x03\x04ipa")
        wd = self.work / "com.example.iosapp"
        wd.mkdir(parents=True)
        C.write_json(wd / "inventory.json", {"platform": "ios", "package": "com.example.iosapp"})
        har = {
            "log": {"entries": [{
                "request": {"method": "GET", "url": "http://api.example.invalid/login",
                            "headers": [{"name": "Authorization", "value": "Bearer abc"}]},
                "response": {"status": 200, "headers": []},
            }]},
        }
        capture = wd / "dynamic" / "mitmproxy"
        capture.mkdir(parents=True)
        (capture / "flows.har").write_text(json.dumps(har), encoding="utf-8")
        res = MP.scan_apk(ipa, wd, cfg=self._cfg())
        self.assertTrue(res["offline"])
        self.assertEqual(res["findings"][0]["rule_id"], "MITM-CLEARTEXT-CREDENTIALS")

    def test_get_and_restore_device_http_proxy_refuse_clear_on_read_failure(self):
        from lib import device as D
        from lib import zap as Z

        # Read failure -> None
        with mock.patch.object(D, "adb", side_effect=OSError("adb offline")):
            self.assertIsNone(MP._get_device_http_proxy("emulator-5554"))
        # Unparseable value -> None
        bad = mock.MagicMock(returncode=0, stdout="not-a-proxy")
        with mock.patch.object(D, "adb", return_value=bad):
            self.assertIsNone(MP._get_device_http_proxy("emulator-5554"))
        # Explicitly unset -> ""
        unset = mock.MagicMock(returncode=0, stdout="null\n")
        with mock.patch.object(D, "adb", return_value=unset):
            self.assertEqual(MP._get_device_http_proxy("emulator-5554"), "")
        # Restore with None must NOT clear the operator's proxy
        with mock.patch.object(Z, "clear_proxy_on_device") as clear_mock, \
             mock.patch.object(C, "warn") as warn_mock:
            MP._restore_device_http_proxy("emulator-5554", None)
        clear_mock.assert_not_called()
        warn_mock.assert_called_once()
        # Restore with "" clears the proxy
        with mock.patch.object(Z, "clear_proxy_on_device") as clear_mock:
            MP._restore_device_http_proxy("emulator-5554", "")
        clear_mock.assert_called_once_with("emulator-5554")

    def test_live_capture_guard_refuses_symlink_and_uses_configure_tmp_dir(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wd = root / "work" / "app"
            wd.mkdir(parents=True)
            outside = root / "outside-lock"
            outside.write_text("keep\n", encoding="utf-8")
            lock_path = wd.parent / ".mitmproxy-live.lock"
            lock_path.symlink_to(outside)
            with self.assertRaises(MP.MitmproxyStageError):
                with MP._live_capture_guard(wd, wait_budget=0.2):
                    pass
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep\n")

            # Directory or FIFO at lock_path must also fail closed without falling back.
            lock_path.unlink()
            lock_path.mkdir()
            with mock.patch.object(C, "configure_tmp_dir") as m_cfg:
                with self.assertRaises(MP.MitmproxyStageError):
                    with MP._live_capture_guard(wd, wait_budget=0.2):
                        pass
            m_cfg.assert_not_called()
            lock_path.rmdir()
            if hasattr(os, "mkfifo"):
                os.mkfifo(lock_path)
                with mock.patch.object(C, "configure_tmp_dir") as m_cfg:
                    with self.assertRaises(MP.MitmproxyStageError):
                        with MP._live_capture_guard(wd, wait_budget=0.2):
                            pass
                m_cfg.assert_not_called()
                lock_path.unlink()

            # Missing workdir.parent falls back to C.configure_tmp_dir(), never bare /tmp.
            missing_wd = root / "nonexistent" / "app"
            safe_tmp = root / "safe_tmp"
            safe_tmp.mkdir(mode=0o700)
            with mock.patch.object(C, "configure_tmp_dir", return_value=safe_tmp) as m_cfg:
                with MP._live_capture_guard(missing_wd, wait_budget=0.2):
                    self.assertTrue((safe_tmp / ".mitmproxy-live.lock").is_file())
            m_cfg.assert_called_once()


if __name__ == "__main__":
    unittest.main()
