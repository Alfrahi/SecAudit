"""ZAP proxy: start/stop/scope/API behaviour, command-line surface, pagination, and the clean/zap target selection."""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
import audit as A  # noqa: E402
from lib import common as C
from lib import report as R
from lib import zap as Z


class _FakeZapDaemon:
    """A minimal in-memory stand-in for the ZAP daemon's HTTP surface.

    Models the views/actions the capture lifecycle touches: the alert count,
    per-site alerts (with message ids so pre-existing history is
    distinguishable), snapshotSession, and newSession.  ``requests.get`` is
    routed here so the capture code under test exercises its real
    request/response handling.
    """

    def __init__(self, alerts=None):
        # alerts: list of raw ZAP alert dicts (url/hostname carry the host)
        self.alerts = list(alerts or [])
        self.next_message_id = 1000
        for a in self.alerts:
            self.next_message_id += 1
            a.setdefault("messageId", self.next_message_id)
        self.snapshots = 0
        self.session_resets = 0

    def add_alert(self, alert):
        self.next_message_id += 1
        alert = dict(alert)
        alert["messageId"] = self.next_message_id
        self.alerts.append(alert)
        return alert

    def _sites(self):
        out = []
        for a in self.alerts:
            host = str(a.get("hostname") or "")
            if host and f"https://{host}" not in out:
                out.append(f"https://{host}")
        return out

    def handle(self, url, params=None):
        if "/core/view/numberOfAlerts/" in url:
            return {"numberOfAlerts": len(self.alerts)}
        if "/core/view/sites/" in url:
            return {"sites": self._sites()}
        if "/core/view/alerts/" in url:
            site = str((params or {}).get("baseurl") or "")
            host = site.replace("https://", "").replace("http://", "")
            batch = [a for a in self.alerts if str(a.get("hostname")) == host]
            return {"alerts": batch}
        if "/core/action/snapshotSession/" in url:
            self.snapshots += 1
            return {"Result": "OK"}
        if "/core/action/newSession/" in url:
            self.session_resets += 1
            self.alerts = []
            return {"Result": "OK"}
        if "/core/action/setMode/" in url or "/pscan/" in url or "/ascan/" in url:
            return {"Result": "OK"}
        return {}

    def requests_get(self, url, params=None, timeout=None):
        class _Resp:
            status_code = 200

            def __init__(self, payload):
                self._payload = payload

            def json(self):
                return self._payload

        return _Resp(self.handle(url, params))


class TestZapCaptureIsolation(unittest.TestCase):
    """Per-target capture identity, session quarantine, and attribution.

    The daemon is shared across sequential targets and possibly with an
    operator, so a capture window is only trustworthy after the daemon's
    pre-existing alerts are quarantined (snapshot + reset) or the window
    refuses to attribute anything.  No network is touched: requests are routed
    to an in-memory fake daemon.
    """

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.cfg = {"zap": {"port": 8090, "proxy_port": 8090,
                            "host": "127.0.0.1", "api_key_env": "TEST_ZAP_KEY"},
                    "paths": {"work": str(self.root / "work")}}

    def tearDown(self):
        self.td.cleanup()

    def _route(self, daemon, resp_calls=None):
        def fake_get(url, params=None, headers=None, timeout=None):
            if resp_calls is not None:
                resp_calls.append(url)
            return daemon.requests_get(url, params=params, timeout=timeout)
        return mock.patch("requests.get", side_effect=fake_get)

    def _workdir(self, package="com.example.app", events_hosts=(), static_hosts=()):
        base = self.root / "work" / package
        (base / "dynamic").mkdir(parents=True, exist_ok=True)
        C.write_json(base / "inventory.json",
                     {"package": package, "sha256": "cafe" * 16})
        events = [
            {"hook": "network", "ts": 1,
             "data": {"event": "request", "url": f"https://{h}/path", "host": h}}
            for h in events_hosts
        ]
        C.write_json(base / "dynamic" / "events.json", events)
        findings = [
            {"rule_id": "R", "severity": "low",
             "evidence": f"endpoint https://{h}/v1", "location": f"https://{h}/v1"}
            for h in static_hosts
        ]
        C.write_json(base / "static.json", {"package": package, "findings": findings})
        return base

    def test_begin_capture_clean_session_when_daemon_is_empty(self):
        daemon = _FakeZapDaemon()
        with self._route(daemon):
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.a"},
                                  batch_id="batch1", proxy_requested=True,
                                  proxy_applied=True)
        self.assertEqual(cap["isolation"]["mode"], "clean_session")
        self.assertEqual(cap["isolation"]["pre_existing_alerts"], 0)
        self.assertTrue(cap["capture_id"])
        self.assertEqual(cap["batch_id"], "batch1")
        self.assertEqual(cap["target"], {"package": "com.a"})
        self.assertTrue(cap["started_at"])
        self.assertIsNone(cap["ended_at"])
        self.assertEqual(daemon.session_resets, 0)
        self.assertEqual(daemon.snapshots, 0)

    def test_begin_capture_quarantines_foreign_history(self):
        daemon = _FakeZapDaemon([
            {"alert": "Foreign", "risk": "High", "url": "https://elsewhere.example/x",
             "hostname": "elsewhere.example"},
        ])
        with self._route(daemon):
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.a"})
        self.assertEqual(cap["isolation"]["mode"], "quarantined")
        self.assertEqual(cap["isolation"]["pre_existing_alerts"], 1)
        self.assertTrue(cap["isolation"]["snapshot"]["ok"])
        self.assertEqual(daemon.snapshots, 1)
        self.assertEqual(daemon.session_resets, 1)

    def test_begin_capture_never_resets_a_session_it_cannot_snapshot(self):
        daemon = _FakeZapDaemon([
            {"alert": "Foreign", "risk": "Low", "url": "https://elsewhere.example/x",
             "hostname": "elsewhere.example"},
        ])
        urls = []

        def failing_snapshot(url, params=None, headers=None, timeout=None):
            urls.append(url)
            if "/core/action/snapshotSession/" in url:
                class _R:
                    status_code = 500

                    def json(self):
                        return {}
                return _R()
            return daemon.requests_get(url, params=params, timeout=timeout)

        with mock.patch("requests.get", side_effect=failing_snapshot):
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.a"})
        self.assertEqual(cap["isolation"]["mode"], "unisolated")
        self.assertFalse(cap["isolation"]["snapshot"]["ok"])
        # A reset without a snapshot would destroy the daemon's only copy.
        self.assertEqual(daemon.session_resets, 0)

    def test_begin_capture_unisolated_when_reset_refused(self):
        daemon = _FakeZapDaemon([
            {"alert": "Foreign", "risk": "Low", "url": "https://elsewhere.example/x",
             "hostname": "elsewhere.example"},
        ])
        original_handle = daemon.handle

        def handle(url, params=None):
            if "/core/action/newSession/" in url:
                return {"code": "error", "message": "unsaved session"}
            return original_handle(url, params)

        daemon.handle = handle
        with self._route(daemon):
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.a"})
        self.assertEqual(cap["isolation"]["mode"], "unisolated")
        self.assertIn("refused", cap["isolation"]["reason"])
        # The foreign alert is still held by the daemon.
        self.assertEqual(len(daemon.alerts), 1)

    def test_begin_capture_unisolated_when_daemon_probe_fails(self):
        with mock.patch("requests.get", side_effect=OSError("no route")):
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.a"})
        self.assertEqual(cap["isolation"]["mode"], "unisolated")
        self.assertIsNone(cap["isolation"]["pre_existing_alerts"])

    def test_export_capture_writes_metadata_and_joins_target_hosts(self):
        base = self._workdir(
            package="com.example.app",
            events_hosts=("app.example.com",),
            static_hosts=("api.app.example.com",),
        )
        daemon = _FakeZapDaemon()
        with self._route(daemon):
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.example.app",
                                                        "sha256": "cafe" * 16},
                                  batch_id="batch-1", proxy_requested=True,
                                  proxy_applied=True, listener_verified=True)
            daemon.add_alert({"alert": "Cookie No HttpOnly", "risk": "Low",
                              "url": "https://app.example.com/login",
                              "hostname": "app.example.com"})
            # Subdomain of a static evidence host joins via dot-boundary.
            daemon.add_alert({"alert": "CSP Missing", "risk": "Medium",
                              "url": "https://cdn.api.app.example.com/a",
                              "hostname": "cdn.api.app.example.com"})
            # A host no runtime event or static endpoint ever showed.
            daemon.add_alert({"alert": "CSP Missing", "risk": "Medium",
                              "url": "https://tracker.example.net/pixel",
                              "hostname": "tracker.example.net"})
            outdir = base / "dynamic" / "zap"
            ok = Z.export_capture(cap, outdir, cfg=self.cfg, base=base,
                                  listener_verified=True, proxy_applied=True)
        self.assertTrue(ok)
        doc = C.read_json(outdir / "zap_passive.json")
        capture = doc["capture"]
        self.assertEqual(capture["capture_schema_version"], 1)
        self.assertEqual(capture["capture_id"], cap["capture_id"])
        self.assertEqual(capture["batch_id"], "batch-1")
        self.assertEqual(capture["target"],
                         {"package": "com.example.app", "sha256": "cafe" * 16})
        self.assertTrue(capture["started_at"])
        self.assertTrue(capture["ended_at"])
        self.assertEqual(capture["proxy"]["requested"], True)
        self.assertEqual(capture["proxy"]["applied"], True)
        self.assertEqual(capture["listener"]["verified"], True)
        self.assertEqual(capture["export"]["ok"], True)
        self.assertEqual(capture["isolation"]["mode"], "clean_session")
        self.assertEqual(capture["counts"]["raw_alerts"], 3)
        self.assertEqual(capture["counts"]["attributed_alerts"], 2)
        self.assertEqual(capture["counts"]["unattributed_alerts"], 1)
        self.assertEqual(capture["attribution"]["evidence_hosts"], 2)
        self.assertIn("dynamic/events.json", capture["attribution"]["join_sources"])
        self.assertIn("static.json", capture["attribution"]["join_sources"])
        hosts = capture["attribution"]["unattributed_hosts"]
        self.assertEqual(hosts, ["tracker.example.net"])
        self.assertEqual(len(doc["alerts"]), 2)
        joined_urls = {a["url"] for a in doc["alerts"]}
        self.assertIn("https://app.example.com/login", joined_urls)
        self.assertIn("https://cdn.api.app.example.com/a", joined_urls)
        # No alert body or query-bearing URL for the unattributed host is persisted.
        self.assertNotIn("tracker.example.net", json.dumps(doc["alerts"]))
        self.assertNotIn("/pixel", json.dumps(doc["alerts"]))

    def test_export_capture_joins_events_only_when_static_absent(self):
        base = self.root / "work" / "com.example.app"
        (base / "dynamic").mkdir(parents=True)
        C.write_json(base / "inventory.json", {"package": "com.example.app"})
        C.write_json(base / "dynamic" / "events.json",
                     [{"hook": "network", "ts": 1,
                       "data": {"event": "request", "host": "runtime.example.com"}}])
        daemon = _FakeZapDaemon()
        with self._route(daemon):
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.example.app"})
            daemon.add_alert({"alert": "A", "risk": "Low",
                              "url": "https://runtime.example.com/x",
                              "hostname": "runtime.example.com"})
            daemon.add_alert({"alert": "B", "risk": "Low",
                              "url": "https://noise.example.org/y",
                              "hostname": "noise.example.org"})
            ok = Z.export_capture(cap, base / "dynamic" / "zap", cfg=self.cfg,
                                  base=base)
        self.assertTrue(ok)
        doc = C.read_json(base / "dynamic" / "zap" / "zap_passive.json")
        self.assertEqual(doc["capture"]["counts"]["attributed_alerts"], 1)
        self.assertEqual(doc["capture"]["attribution"]["join_sources"],
                         ["dynamic/events.json"])

    def test_export_capture_unisolated_attributes_nothing(self):
        base = self._workdir(package="com.example.app",
                             events_hosts=("app.example.com",))
        daemon = _FakeZapDaemon()
        with self._route(daemon):
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.example.app"})
            daemon.add_alert({"alert": "A", "risk": "High",
                              "url": "https://app.example.com/x",
                              "hostname": "app.example.com"})
            # Simulate the isolation refusal the window would have recorded.
            cap["isolation"]["mode"] = "unisolated"
            cap["isolation"]["reason"] = "snapshot refused"
            ok = Z.export_capture(cap, base / "dynamic" / "zap", cfg=self.cfg,
                                  base=base)
        self.assertTrue(ok)
        doc = C.read_json(base / "dynamic" / "zap" / "zap_passive.json")
        self.assertEqual(doc["alerts"], [])
        self.assertEqual(doc["capture"]["counts"]["raw_alerts"], 1)
        self.assertEqual(doc["capture"]["counts"]["attributed_alerts"], 0)
        self.assertEqual(doc["capture"]["counts"]["unattributed_alerts"], 1)

    def test_export_capture_manual_without_target_keeps_whole_session(self):
        self._workdir(package="com.example.app",
                      events_hosts=("app.example.com",))
        daemon = _FakeZapDaemon()
        with self._route(daemon):
            daemon.add_alert({"alert": "A", "risk": "Low",
                              "url": "https://unrelated.example.org/x",
                              "hostname": "unrelated.example.org"})
            cap = Z.manual_capture()
            ok = Z.export_capture(cap, self.root / "raw_dump", cfg=self.cfg)
        self.assertTrue(ok)
        doc = C.read_json(self.root / "raw_dump" / "zap_passive.json")
        self.assertEqual(len(doc["alerts"]), 1)
        self.assertEqual(doc["capture"]["isolation"]["mode"], "manual")
        self.assertIsNone(doc["capture"]["target"])

    def test_repeated_capture_export_replaces_the_artefact(self):
        base = self._workdir(package="com.example.app",
                             events_hosts=("app.example.com",))
        daemon = _FakeZapDaemon()
        outdir = base / "dynamic" / "zap"
        with self._route(daemon):
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.example.app"})
            daemon.add_alert({"alert": "First", "risk": "Low",
                              "url": "https://app.example.com/1",
                              "hostname": "app.example.com"})
            self.assertTrue(Z.export_capture(cap, outdir, cfg=self.cfg, base=base))
            daemon.add_alert({"alert": "Second", "risk": "Medium",
                              "url": "https://app.example.com/2",
                              "hostname": "app.example.com"})
            self.assertTrue(Z.export_capture(cap, outdir, cfg=self.cfg, base=base))
        leftovers = [p.name for p in outdir.glob("*.json")
                     if p.name != "zap_passive.json" and not p.name.startswith(".")]
        self.assertEqual(leftovers, [], "re-export must replace, not duplicate")
        doc = C.read_json(outdir / "zap_passive.json")
        alerts = [a["alert"] for a in doc["alerts"]]
        self.assertEqual(alerts, ["First", "Second"])
        self.assertEqual(doc["capture"]["counts"]["raw_alerts"], 2)

    def test_failed_capture_export_returns_false_and_writes_nothing(self):
        base = self._workdir(package="com.example.app")
        daemon = _FakeZapDaemon()
        original_handle = daemon.handle

        def handle(url, params=None):
            if "/core/view/sites/" in url:
                class _R:
                    status_code = 503

                    def json(self):
                        return {}
                return _R()
            return original_handle(url, params)

        daemon.handle = handle
        with self._route(daemon):
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.example.app"})
            ok = Z.export_capture(cap, base / "dynamic" / "zap", cfg=self.cfg,
                                  base=base)
        self.assertFalse(ok)
        self.assertFalse((base / "dynamic" / "zap" / "zap_passive.json").exists(),
                         "an aborted export must not write an artefact that could "
                         "read as 'no traffic found'")

    def test_zap_confidence_is_never_promoted_above_likely(self):
        from lib import schema as SC

        for raw_conf in ("confirmed", "high", "medium", "low", "false positive"):
            f = SC.from_zap({"alert": "A", "risk": "High", "confidence": raw_conf,
                             "url": "https://a.test/x", "evidence": "e"}).to_v1()
            self.assertIn(f["confidence"], ("likely", "potential"), raw_conf)
            self.assertNotEqual(f["confidence"], "confirmed")

    def test_sequential_targets_require_the_capture_reset(self):
        """The isolation test would fail under the old shared-session behaviour.

        The negative half replays two sequential targets through the legacy
        whole-session ``export()`` against one shared accumulating daemon:
        target B's artefact inherits target A's alerts.  The positive half
        runs the same scenario through the capture lifecycle, which
        quarantines A's alerts before B's window opens.
        """
        base_a = self._workdir(package="com.a", events_hosts=("a.example.com",))
        base_b = self._workdir(package="com.b", events_hosts=("b.example.com",))

        # Old behaviour: one shared session, whole-session exports per target.
        daemon = _FakeZapDaemon()
        with self._route(daemon):
            daemon.add_alert({"alert": "A-only", "risk": "High",
                              "url": "https://a.example.com/x",
                              "hostname": "a.example.com"})
            self.assertTrue(Z.export(base_a / "dynamic" / "zap", cfg=self.cfg))
            daemon.add_alert({"alert": "B-only", "risk": "High",
                              "url": "https://b.example.com/y",
                              "hostname": "b.example.com"})
            self.assertTrue(Z.export(base_b / "dynamic" / "zap", cfg=self.cfg))
        doc_b = C.read_json(base_b / "dynamic" / "zap" / "zap_passive.json")
        names = [a["alert"] for a in doc_b["alerts"]]
        self.assertIn("A-only", names,
                      "without a per-target capture reset, target B inherits "
                      "target A's alerts")
        self.assertIn("B-only", names)

        # New behaviour: the capture lifecycle isolates the same scenario.
        daemon2 = _FakeZapDaemon()

        def export_window(base, alerts):
            cap = Z.begin_capture(cfg=self.cfg,
                                  target={"package": base.name},
                                  batch_id="batch-one")
            for a in alerts:
                daemon2.add_alert(a)
            return Z.export_capture(cap, base / "dynamic" / "zap", cfg=self.cfg,
                                    base=base)

        with self._route(daemon2):
            self.assertTrue(export_window(base_a, [
                {"alert": "A-only", "risk": "High",
                 "url": "https://a.example.com/x", "hostname": "a.example.com"}]))
            self.assertTrue(export_window(base_b, [
                {"alert": "B-only", "risk": "High",
                 "url": "https://b.example.com/y", "hostname": "b.example.com"}]))
        doc_a = C.read_json(base_a / "dynamic" / "zap" / "zap_passive.json")
        doc_b2 = C.read_json(base_b / "dynamic" / "zap" / "zap_passive.json")
        self.assertEqual([a["alert"] for a in doc_a["alerts"]], ["A-only"])
        self.assertEqual([a["alert"] for a in doc_b2["alerts"]], ["B-only"])
        self.assertEqual(doc_b2["capture"]["isolation"]["mode"], "quarantined")
        self.assertEqual(doc_b2["capture"]["isolation"]["pre_existing_alerts"], 1)
        self.assertNotEqual(doc_a["capture"]["capture_id"],
                            doc_b2["capture"]["capture_id"],
                            "each target gets its own capture identity")
        self.assertEqual(doc_a["capture"]["batch_id"],
                         doc_b2["capture"]["batch_id"],
                         "targets of one batch invocation share the batch id")


class TestCaptureExportCompletenessProbe(unittest.TestCase):
    """The persisted artefact's completeness metadata drives the stage marker.

    ``dynamic/run.py`` reads this probe before recording the ``zap`` stage
    status, so a truncated/interrupted export must read as incomplete and a
    clean export as complete — the marker can never say "ok" behind an
    artefact that self-declares an incomplete capture.
    """

    def _write(self, td, doc):
        path = Path(td) / "dynamic" / "zap" / "zap_passive.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        C.write_json(path, doc)
        return path

    def test_clean_export_reads_complete(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, {
                "schema_version": "1.0",
                "alerts": [],
                "alerts_truncated": False,
                "generated_at": "2026-01-01T10:00:00+0000",
                "capture": {"export": {"ok": True, "partial": False, "reason": None}},
            })
            self.assertEqual(Z.capture_export_incomplete_reason(path), "")

    def test_truncated_and_interrupted_exports_read_incomplete(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, {
                "schema_version": "1.0",
                "alerts": [],
                "alerts_truncated": True,
                "interrupted": "ZAP alerts export incomplete/truncated: pagination aborted",
                "generated_at": "2026-01-01T10:00:00+0000",
                "capture": {
                    "export": {
                        "ok": False,
                        "partial": True,
                        "reason": "ZAP alerts export incomplete/truncated: pagination aborted",
                    },
                },
            })
            self.assertEqual(
                Z.capture_export_incomplete_reason(path),
                "ZAP alerts export incomplete/truncated: pagination aborted",
            )

    def test_capture_export_block_alone_flags_incomplete(self):
        # An artefact whose top-level flags were written by an older build
        # but whose capture.export block self-declares partial still reads
        # as incomplete, with a generic reason when no detail survives.
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, {
                "schema_version": "1.0",
                "alerts": [],
                "capture": {"export": {"ok": False, "partial": True, "reason": ""}},
            })
            self.assertEqual(
                Z.capture_export_incomplete_reason(path),
                "ZAP alerts export incomplete/truncated",
            )

    def test_missing_or_malformed_artefact_reads_complete(self):
        # An unreadable artefact is the caller's export failure to record,
        # not an incompleteness reason.
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(
                Z.capture_export_incomplete_reason(Path(td) / "dynamic" / "zap" / "zap_passive.json"),
                "",
            )
            path = Path(td) / "zap_passive.json"
            path.write_text("{corrupt", encoding="utf-8")
            self.assertEqual(Z.capture_export_incomplete_reason(path), "")


class TestZapApiKeyTransport(unittest.TestCase):
    """The daemon API key is authenticated via the request header, never a URL.

    ZAP's daemon accepts the key as the ``X-ZAP-API-Key`` request header (its
    pinned 2.17 distribution reads that header before the ``apikey`` query
    parameter).  Request URLs are captured by local access logging and end up
    interpolated inside exception text, so every client request must carry the
    key in the header only.
    """

    KEY_ENV = "TEST_ZAP_KEY"
    KEY = "transport-key-tok"

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.cfg = {"zap": {"port": 8090, "proxy_port": 8090,
                            "host": "127.0.0.1", "api_key_env": self.KEY_ENV},
                    "paths": {"work": str(self.root / "work")}}

    def tearDown(self):
        self.td.cleanup()

    def _record_and_route(self, daemon):
        """Route requests through the fake daemon, recording every call."""
        calls = []

        def fake_get(url, params=None, headers=None, timeout=None):
            calls.append({"url": url, "params": params, "headers": headers})
            return daemon.requests_get(url, params=params, timeout=timeout)

        return calls, mock.patch("requests.get", side_effect=fake_get)

    def _assert_authenticated(self, calls):
        self.assertTrue(calls, "the scenario must issue at least one request")
        for call in calls:
            self.assertEqual(call["headers"], {Z.API_KEY_HEADER: self.KEY},
                             call["url"])
            self.assertNotIn("apikey=", call["url"])
            self.assertNotIn(self.KEY, call["url"])
            self.assertNotIn("apikey", (call["params"] or {}))

    def test_capture_lifecycle_authenticates_every_request_via_header(self):
        daemon = _FakeZapDaemon([
            {"alert": "Foreign", "risk": "Low", "url": "https://elsewhere.example/x",
             "hostname": "elsewhere.example"},
        ])
        base = self.root / "work" / "com.example.app"
        (base / "dynamic").mkdir(parents=True)
        C.write_json(base / "inventory.json",
                     {"package": "com.example.app", "sha256": "cafe" * 16})
        C.write_json(base / "dynamic" / "events.json",
                     [{"hook": "network", "ts": 1,
                       "data": {"event": "request", "host": "app.example.com"}}])
        calls, router = self._record_and_route(daemon)
        with mock.patch.dict(os.environ, {self.KEY_ENV: self.KEY}), router:
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.example.app"})
            daemon.add_alert({"alert": "A", "risk": "Low",
                              "url": "https://app.example.com/x",
                              "hostname": "app.example.com"})
            self.assertTrue(Z.export_capture(cap, base / "dynamic" / "zap",
                                             cfg=self.cfg, base=base))
        self._assert_authenticated(calls)
        # The scenario exercises the whole capture surface: alert-count probe,
        # snapshot, session reset, pscan state, sites, and per-site pages.
        paths = {call["url"].split("/JSON", 1)[1] for call in calls}
        for expected in ("/core/view/numberOfAlerts/", "/core/action/snapshotSession/",
                         "/core/action/newSession/", "/pscan/view/recordsToScan/",
                         "/core/view/sites/", "/core/view/alerts/"):
            self.assertIn(expected, paths)

    def test_config_passive_authenticates_every_request_via_header(self):
        calls = []

        class Response:
            status_code = 200

            def json(self):
                return {}

        def fake_get(url, params=None, headers=None, timeout=None):
            calls.append({"url": url, "params": params, "headers": headers})
            return Response()

        with mock.patch.dict(os.environ, {self.KEY_ENV: self.KEY}), \
             mock.patch("requests.get", side_effect=fake_get):
            Z.config_passive(cfg=self.cfg)
        self._assert_authenticated(calls)
        self.assertEqual(len(calls), 5)

    def test_ensure_proxy_listener_authenticates_every_request_via_header(self):
        cfg = {"zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085,
                       "api_key_env": self.KEY_ENV}}
        calls = []

        def fake_get(url, params=None, headers=None, timeout=None):
            calls.append({"url": url, "params": params, "headers": headers})
            resp = mock.MagicMock()
            resp.status_code = 200
            if url.endswith("/network/view/getLocalServers/"):
                resp.json.return_value = {"getLocalServers": []}
            else:
                resp.json.return_value = {"Result": "OK"}
            return resp

        with mock.patch.dict(os.environ, {self.KEY_ENV: self.KEY}), \
             mock.patch("requests.get", side_effect=fake_get):
            self.assertTrue(Z.ensure_proxy_listener(cfg))
        self._assert_authenticated(calls)
        self.assertEqual(len(calls), 2)

    def test_start_reuse_probe_authenticates_via_header(self):
        calls = []

        class FakeResp:
            status_code = 200
            text = '{"version":"2.17.0"}'

            def json(self):
                return {"version": "2.17.0"}

        def fake_get(url, params=None, headers=None, timeout=None):
            calls.append({"url": url, "params": params, "headers": headers})
            return FakeResp()

        with mock.patch.dict(os.environ, {self.KEY_ENV: self.KEY}), \
             mock.patch("requests.get", side_effect=fake_get):
            self.assertEqual(Z.start(cfg=self.cfg), 0)
        self._assert_authenticated(calls)
        self.assertTrue(any(call["url"].endswith("/core/view/version/")
                            for call in calls))

    def test_header_reaches_a_live_loopback_daemon(self):
        """End-to-end: the real HTTP stack emits the auth header on the wire."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        seen = {}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen["path"] = self.path
                seen["key"] = self.headers.get("X-ZAP-API-Key")
                body = b'{"version":"2.17.0"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cfg = {"zap": {"host": "127.0.0.1", "port": srv.server_address[1],
                           "api_key_env": self.KEY_ENV}}
            with mock.patch.dict(os.environ, {self.KEY_ENV: self.KEY}):
                r = Z._get("/core/view/version/", cfg=cfg, timeout=5)
            self.assertEqual(r.status_code, 200)
            self.assertEqual(seen["key"], self.KEY)
            self.assertNotIn("apikey=", seen["path"])
        finally:
            srv.shutdown()
            srv.server_close()


class TestZapProxy(unittest.TestCase):
    def test_set_and_clear_proxy(self):
        # Mock device.adb
        from lib import device as D

        adb_calls = []

        def mock_adb(*args, **kwargs):
            adb_calls.append(args)
            from subprocess import CompletedProcess
            return CompletedProcess(args, 0, "", "")

        orig_adb = D.adb
        try:
            D.adb = mock_adb
            # Test setting proxy
            success = Z.set_proxy_on_device("emulator-5554", host="10.0.2.2", port=8090)
            self.assertTrue(success)
            self.assertEqual(len(adb_calls), 1)
            self.assertIn("settings", adb_calls[0])
            self.assertIn("put", adb_calls[0])
            self.assertIn("10.0.2.2:8090", adb_calls[0])

            # Test clearing proxy
            adb_calls.clear()
            cleared = Z.clear_proxy_on_device("emulator-5554")
            self.assertTrue(cleared)
            self.assertEqual(len(adb_calls), 1)
            self.assertIn("settings", adb_calls[0])
            self.assertIn("delete", adb_calls[0])
        finally:
            D.adb = orig_adb

    def test_port_resolution_defaults_and_overrides(self):
        loaded = C.load_config()
        self.assertEqual(Z.api_port(loaded), 8090)
        self.assertEqual(Z.proxy_port(loaded), 8090)
        self.assertEqual(Z.api_port({}), 8090)
        self.assertEqual(Z.proxy_port({}), 8090)

        # Overriding only zap.port keeps proxy_port aligned on the same port.
        self.assertEqual(Z.api_port({"zap": {"port": 9090}}), 9090)
        self.assertEqual(Z.proxy_port({"zap": {"port": 9090}}), 9090)

        with tempfile.TemporaryDirectory() as td:
            custom_path = Path(td) / "custom.json"
            custom_path.write_text('{"zap": {"port": 9090}}', encoding="utf-8")
            custom_loaded = C.load_config(custom_path)
            self.assertEqual(Z.api_port(custom_loaded), 9090)
            self.assertEqual(Z.proxy_port(custom_loaded), 9090)

            split_path = Path(td) / "split.json"
            split_path.write_text('{"zap": {"port": 9090, "proxy_port": 9091}}', encoding="utf-8")
            split_loaded = C.load_config(split_path)
            self.assertEqual(Z.api_port(split_loaded), 9090)
            self.assertEqual(Z.proxy_port(split_loaded), 9091)

        # Default port of set_proxy_on_device matches default Z.proxy_port(loaded).
        from lib import device as D
        from subprocess import CompletedProcess

        adb_calls = []
        with mock.patch.object(D, "adb", side_effect=lambda *a, **k: (adb_calls.append(a), CompletedProcess(a, 0, "", ""))[1]):
            self.assertTrue(Z.set_proxy_on_device("emulator-5554"))
        self.assertIn(f"10.0.2.2:{Z.proxy_port(loaded)}", adb_calls[0])

    def test_get_and_restore_proxy_on_device(self):
        from lib import device as D
        from subprocess import CompletedProcess

        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, "null\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "")
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, ":0\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "")
        for malformed in ("10.0.2.2:8080;id\n", "10.0.2.2:99999\n", "10.0.2.2:0\n"):
            with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, malformed, "")):
                self.assertIsNone(Z.get_proxy_on_device("emulator-5554"), malformed)
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 1, "", "offline")):
            self.assertIsNone(Z.get_proxy_on_device("emulator-5554"))
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, "10.0.2.2:8888\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "10.0.2.2:8888")
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, "[::1]:8090\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "[::1]:8090")
        with mock.patch.object(D, "adb", side_effect=OSError("adb not found")), \
             mock.patch.object(C, "warn") as mock_warn:
            self.assertIsNone(Z.get_proxy_on_device("emulator-5554"))
        self.assertTrue(
            any("http_proxy" in str(c[0][0]) and "OSError" in str(c[0][0])
                for c in mock_warn.call_args_list),
            mock_warn.call_args_list,
        )

        adb_calls = []
        with mock.patch.object(D, "adb", side_effect=lambda *a, **k: (adb_calls.append(a), CompletedProcess(a, 0, "", ""))[1]):
            self.assertTrue(Z.restore_proxy_on_device("emulator-5554", "10.0.2.2:8888"))
            self.assertTrue(Z.restore_proxy_on_device("emulator-5554", ""))
            self.assertTrue(Z.restore_proxy_on_device("emulator-5554", "host:99999"))
        self.assertIn("put", adb_calls[0])
        self.assertIn("10.0.2.2:8888", adb_calls[0])
        self.assertIn("delete", adb_calls[1])
        self.assertIn("delete", adb_calls[2])

    def test_zap_ipv6_url_address_compat_and_float_port(self):
        self.assertFalse(Z._addresses_compatible("127.0.0.1", "::1"))
        self.assertFalse(Z._addresses_compatible("127.0.0.1", "::"))
        self.assertFalse(Z._addresses_compatible("::1", "127.0.0.1"))
        for addr in ("127.0.0.1", "localhost", "0.0.0.0", "::"):
            self.assertTrue(Z._addresses_compatible(addr, "127.0.0.1"), addr)
        for addr in ("::1", "[::1]", "::"):
            self.assertTrue(Z._addresses_compatible(addr, "::1"), addr)

        v6_cfg = {"zap": {"host": "[::1]", "port": 8090}}
        self.assertEqual(Z.zap_host(v6_cfg), "::1")
        self.assertEqual(Z._probe_host("[::1]"), "::1")
        self.assertEqual(Z._url("/core/view/version/", cfg=v6_cfg), "http://[::1]:8090/JSON/core/view/version/")

        for bad_port in (9090.5, True):
            with mock.patch.object(C, "warn") as mock_warn:
                self.assertEqual(Z.api_port({"zap": {"port": bad_port}}), 8090)
                self.assertEqual(Z.proxy_port({"zap": {"port": 9090, "proxy_port": bad_port}}), 9090)
                self.assertEqual(mock_warn.call_count, 2)

    def test_ensure_proxy_listener_rejects_result_fail_and_retries_tcp(self):
        cfg = {"zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "TEST_ZAP_KEY"}}

        def fake_get_fail(url, params=None, headers=None, timeout=None):
            resp = mock.MagicMock()
            resp.status_code = 200
            if url.endswith("/network/view/getLocalServers/"):
                resp.json.return_value = {"getLocalServers": []}
            elif url.endswith("/network/action/addLocalServer/"):
                resp.json.return_value = {"Result": "FAIL", "message": "port busy"}
            return resp

        with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "tok"}), \
             mock.patch("requests.get", side_effect=fake_get_fail), \
             mock.patch.object(C, "warn") as mock_warn:
            self.assertFalse(Z.ensure_proxy_listener(cfg))
            self.assertTrue(any("port busy" in str(a) for call in mock_warn.call_args_list for a in call[0]))

        def fake_get_present(url, params=None, headers=None, timeout=None):
            resp = mock.MagicMock()
            resp.status_code = 200
            resp.json.return_value = {
                "getLocalServers": [{"address": "127.0.0.1", "port": 8085, "proxy": True, "api": False, "enabled": True}]
            }
            return resp

        with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "tok"}), \
             mock.patch("requests.get", side_effect=fake_get_present), \
             mock.patch.object(Z, "is_proxy_reachable", side_effect=[False, True]) as mock_reach, \
             mock.patch("time.sleep"):
            self.assertTrue(Z.ensure_proxy_listener(cfg, verify_tcp=True))
            self.assertEqual(mock_reach.call_count, 2)

    def test_is_proxy_reachable_probes_tcp(self):
        import socket

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        bound_port = srv.getsockname()[1]
        try:
            self.assertTrue(Z.is_proxy_reachable("127.0.0.1", bound_port, timeout=1.0))
        finally:
            srv.close()
        self.assertFalse(Z.is_proxy_reachable("127.0.0.1", bound_port, timeout=0.5))

    def test_export_degrades_gracefully_on_non_json_200_bodies(self):
        # A 200 with a non-JSON body (API drift, proxy error page) must not
        # crash the export: a non-JSON sites body aborts with False, per-page
        # alert bodies skip, and the scanners block degrades to {}.
        class _Resp:
            _NULL = object()

            def __init__(self, payload=None, status=200, raw="<html>gateway error</html>"):
                self.status_code = status
                self.text = raw
                self._payload = payload

            def json(self):
                if self._payload is _Resp._NULL:
                    return None  # a valid JSON `null` body
                if self._payload is None:
                    raise ValueError("No JSON object could be decoded")
                return self._payload

        cfg = C.Config({"zap": {"port": 8090, "proxy_port": 8090, "host": "127.0.0.1",
                                 "mode": "safe", "api_key_env": "TEST_ZAP_KEY"}})
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td) / "zap"
            with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "testkey123"}), \
                 mock.patch("requests.get", side_effect=[_Resp(), _Resp()]):
                self.assertFalse(Z.export(outdir, cfg=cfg))
            self.assertFalse(outdir.is_dir() and (outdir / "zap_passive.json").exists(),
                             "aborted export must not write a partial artefact")
            # Valid JSON that is not an object, or a null/non-list field, must
            # also abort/skip cleanly instead of raising AttributeError/TypeError.
            with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "testkey123"}), \
                 mock.patch("requests.get", side_effect=[_Resp(), _Resp([])]):
                self.assertFalse(Z.export(outdir, cfg=cfg))
            with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "testkey123"}), \
                 mock.patch("requests.get", side_effect=[_Resp(), _Resp({"sites": None})]):
                self.assertTrue(Z.export(outdir, cfg=cfg))
            doc_null = json.loads((outdir / "zap_passive.json").read_text(encoding="utf-8"))
            self.assertEqual(doc_null["sites"], [])
            self.assertEqual(doc_null["alerts"], [])
            with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "testkey123"}), \
                 mock.patch("requests.get",
                            side_effect=[_Resp(), _Resp({"sites": ["h"]}), _Resp({"alerts": None})]):
                self.assertTrue(Z.export(outdir, cfg=cfg))
            with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "testkey123"}), \
                 mock.patch("requests.get",
                            side_effect=[_Resp(_Resp._NULL), _Resp({"sites": ["h"]}),
                                         _Resp({"alerts": []})]):
                self.assertTrue(Z.export(outdir, cfg=cfg))
            doc = json.loads((outdir / "zap_passive.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["scanners"], {})
        self.assertEqual(doc["alerts"], [])


class TestZapScopeMethodology(unittest.TestCase):
    """The report declares the passive proxy's observed-host boundary."""

    def setUp(self):
        self.old_config = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.p = Path(self.td.name)

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self.old_config)
        self.td.cleanup()

    def _render_markdown(self, zap_cfg=None):
        work = self.p / "work"
        reports = self.p / "reports"
        work.mkdir(exist_ok=True)
        reports.mkdir(exist_ok=True)
        app_dir = work / "com.example.scope"
        app_dir.mkdir(exist_ok=True)
        apk = self.p / "scope.apk"
        apk.write_bytes(b"PK")
        (app_dir / "apk.path").write_text(str(apk))
        C.write_json(app_dir / "inventory.json",
                     {"package": "com.example.scope", "sha256": "abc"})
        C.write_json(app_dir / "static.json",
                     {"package": "com.example.scope", "findings": []})
        cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)},
                        "zap": zap_cfg or {}})
        return R.render_app(apk, cfg=cfg, fmt="markdown").path.read_text(encoding="utf-8")

    def test_scope_defaults_to_observed(self):
        self.assertEqual(Z.configured_scope(cfg={}), "observed")
        self.assertEqual(Z.configured_scope(cfg={"zap": {}}), "observed")

    def test_scope_value_is_normalized(self):
        self.assertEqual(Z.configured_scope(cfg={"zap": {"scope": " Observed "}}),
                         "observed")
        self.assertEqual(Z.configured_scope(cfg={"zap": "not-a-section"}),
                         "observed")

    def test_methodology_renders_observed_host_scope(self):
        text = self._render_markdown({"scope": "observed"})
        self.assertIn("Observation scope: **observed hosts**", text)
        self.assertIn("not a pre-declared target list", text)

    def test_unsupported_scope_falls_back_to_observed(self):
        self.assertEqual(
            Z.configured_scope(cfg={"zap": {"scope": "target-list"}}),
            "observed",
        )


class TestZapCommandLine(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_parser_accepts_start_and_export(self):
        parser = A.build_parser()
        self.assertEqual(parser.parse_args(["zap", "start"]).zap_action, "start")
        args = parser.parse_args(["zap", "export", "--out", "/tmp/zap"])
        self.assertEqual(args.zap_action, "export")
        self.assertEqual(args.out, "/tmp/zap")

    def test_cli_ignores_the_zap_dispatch_token(self):
        with mock.patch.object(Z, "start", return_value=7) as start:
            self.assertEqual(A.main(["zap", "start"]), 7)
            start.assert_called_once()

    def test_cli_export_uses_optional_directory(self):
        with mock.patch.object(Z, "export_capture", return_value=True) as export:
            self.assertEqual(A.main(["zap", "export", "--out", "/tmp/out"]), 0)
            export.assert_called_once_with(mock.ANY, Path("/tmp/out"), cfg=mock.ANY, base=None)

    def test_passive_mode_is_not_sent_to_zap(self):
        C.CONFIG = {"zap": {"mode": "passive"}}
        self.assertEqual(Z._configured_mode(), "safe")
        C.CONFIG = {"zap": {"mode": "attack"}}
        self.assertEqual(Z._configured_mode(), "safe")
        C.CONFIG = {"zap": {"mode": "safe"}}
        self.assertEqual(Z._configured_mode(), "safe")

    def test_config_passive_sends_a_valid_zap_mode(self):
        calls = []

        class Response:
            status_code = 200

            def json(self):
                return {}

        def fake_get(url, params=None, headers=None, timeout=None):
            calls.append((url, params or {}))
            return Response()

        C.CONFIG = {"zap": {"host": "127.0.0.1", "port": 8090,
                            "api_key": "x", "mode": "passive"}}
        with mock.patch("requests.get", fake_get):
            Z.config_passive()
        mode_calls = [p for url, p in calls if url.endswith("/core/action/setMode/")]
        self.assertEqual(mode_calls[0]["mode"], "safe")

    def test_config_passive_disables_scan_only_in_scope(self):
        calls = []

        class Response:
            status_code = 200

            def json(self):
                return {}

        def fake_get(url, params=None, headers=None, timeout=None):
            calls.append((url, params or {}))
            return Response()

        C.CONFIG = {"zap": {"host": "127.0.0.1", "port": 8090,
                            "api_key": "x", "mode": "safe"}}
        with mock.patch("requests.get", fake_get):
            Z.config_passive()
        scope_calls = [p for url, p in calls
                       if url.endswith("/pscan/action/setScanOnlyInScope/")]
        self.assertEqual(len(scope_calls), 1)
        self.assertEqual(scope_calls[0]["onlyInScope"], "false")

    def test_start_uses_env_api_key_when_configured(self):
        cmd_run = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)

            class P:
                pass

            return P()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_KEY"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=requests.ConnectionError("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            Z.start()
            self.assertTrue(cmd_run)
            self.assertIn("-configfile", cmd_run[0])
            props = Z.config_file().read_text()
        self.assertIn("api.key=secret_zap_token", props)
        self.assertIn("api.disablekey=false", props)

    def test_start_strips_credentials_and_detaches_daemon(self):
        captured: dict = {}

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return mock.MagicMock()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_KEY"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=requests.ConnectionError("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {
                 "ZAP_TEST_KEY": "secret_zap_token",
                 "MOBSF_API_KEY": "mobsf-secret",
                 "NVD_API_KEY": "nvd-secret",
             }):
            Z.start()
        kw = captured["kwargs"]
        self.assertFalse(kw["shell"])
        self.assertTrue(kw["start_new_session"])
        self.assertIs(kw["stdin"], subprocess.DEVNULL)
        self.assertIs(kw["stdout"], subprocess.DEVNULL)
        self.assertIs(kw["stderr"], subprocess.DEVNULL)
        self.assertNotIn("MOBSF_API_KEY", kw["env"])
        self.assertNotIn("NVD_API_KEY", kw["env"])
        self.assertNotIn("ZAP_TEST_KEY", kw["env"])

    def test_start_without_key_generates_ephemeral_token_and_loopback_bind(self):
        cmd_run = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)

            class P:
                pass

            return P()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_MISSING"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch.object(Z, "_EPHEMERAL_KEY", ""), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=requests.ConnectionError("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {}, clear=True):
            Z.start()
            self.assertTrue(cmd_run)
            cmd = cmd_run[0]
            self.assertIn("-configfile", cmd)
            props = Z.config_file().read_text()
        self.assertIn("127\\.0\\.0\\.1|::1|localhost", props)
        self.assertIn("api.addrs.addr.regex=true", props)
        self.assertIn("api.disablekey=false", props)
        key_lines = [ln for ln in props.splitlines() if ln.startswith("api.key=")]
        self.assertEqual(len(key_lines), 1)
        self.assertEqual(len(key_lines[0].split("=", 1)[1]), 32)

    def test_start_with_invalid_key_containing_newline_aborts(self):
        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_BAD_KEY"}}
        with mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=requests.ConnectionError("not running")), \
             mock.patch.dict(os.environ, {"ZAP_TEST_BAD_KEY": "injected\napi.addrs.addr.name=.*"}):
            with self.assertRaises((SystemExit, C.StageUnavailable)):
                Z.start()

    def test_write_key_warns_when_key_file_unwritable(self):
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / ".zap" / "api-key"
            with mock.patch.object(Z, "key_file", return_value=kf), \
                 mock.patch.object(C, "warn") as mock_warn, \
                 mock.patch("os.open", side_effect=PermissionError("read-only")):
                Z._write_key("token123")
            self.assertTrue(
                any("could not persist ZAP API key" in str(c[0][0]) and "PermissionError" in str(c[0][0])
                    for c in mock_warn.call_args_list),
                mock_warn.call_args_list,
            )

    def test_start_aborts_and_warns_when_config_file_write_fails(self):
        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_KEY"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=requests.ConnectionError("not running")), \
             mock.patch("os.open", side_effect=PermissionError("disk readonly")), \
             mock.patch.object(C, "spawn_detached") as mock_spawn, \
             mock.patch.object(C, "warn") as mock_warn, \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            rc = Z.start()
        self.assertEqual(rc, 1)
        mock_spawn.assert_not_called()
        self.assertTrue(
            any("could not write ZAP config file" in str(c[0][0]) and "PermissionError" in str(c[0][0])
                for c in mock_warn.call_args_list),
            mock_warn.call_args_list,
        )

    def test_fetch_passive_session_redacts_request_error(self):
        secret_url = "http://127.0.0.1:8090/JSON/core/view/sites/?apikey=supersecretkeyvalue123"
        with mock.patch("requests.get", side_effect=requests.ConnectionError(secret_url)), \
             mock.patch.object(C, "warn") as mock_warn:
            ok, reason, _scanners, sites, alerts = Z._fetch_passive_session(
                cfg={"zap": {"port": 8090, "api_key_env": "TEST_ZAP_KEY"}}
            )
        self.assertFalse(ok)
        self.assertEqual(sites, [])
        self.assertEqual(alerts, [])
        self.assertIn("ConnectionError", reason)
        self.assertNotIn("supersecretkeyvalue123", reason)
        self.assertTrue(mock_warn.call_args_list)
        self.assertTrue(
            all("supersecretkeyvalue123" not in str(c[0][0]) for c in mock_warn.call_args_list),
            mock_warn.call_args_list,
        )

    def test_start_with_custom_proxy_port_configures_secondary_listener(self):
        cmd_run = []
        props_seen = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)
            props_seen.append(Z.config_file().read_text())
            return mock.MagicMock()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        class FakeResp:
            def __init__(self, status_code=200, text='{"version":"2.17.0"}', data=None):
                self.status_code = status_code
                self.text = text
                self._data = data if data is not None else {}

            def json(self):
                return self._data

        calls = {"ver": 0}

        def fake_get(url, params=None, headers=None, timeout=None):
            if url.endswith("/core/view/version/"):
                calls["ver"] += 1
                if calls["ver"] == 1:
                    raise ConnectionError("not running")
                return FakeResp(200, '{"version":"2.17.0"}')
            if url.endswith("/network/view/getLocalServers/"):
                return FakeResp(200, data={"getLocalServers": [
                    {"address": "127.0.0.1", "port": 8085, "proxy": True, "api": False, "enabled": True}
                ]})
            return FakeResp(200, data={})

        reach_seq = iter([False, True])
        C.CONFIG = {
            "tools": {"zap_sh": "/bin/zap.sh"},
            "zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "ZAP_TEST_KEY"},
        }
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=fake_get), \
             mock.patch.object(Z, "is_proxy_reachable", side_effect=lambda *a, **k: next(reach_seq)), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            rc = Z.start()
        self.assertEqual(rc, 0)
        self.assertEqual(len(cmd_run), 1)
        self.assertIn("-host", cmd_run[0])
        self.assertEqual(cmd_run[0][cmd_run[0].index("-port") + 1], "8090")
        props = props_seen[0]
        self.assertIn("network.localServers.servers.server(0).address=127.0.0.1", props)
        self.assertIn("network.localServers.servers.server(0).port=8085", props)
        self.assertIn("network.localServers.servers.server(0).proxy=true", props)
        self.assertIn("network.localServers.servers.server(0).api=false", props)
        self.assertIn("network.localServers.servers.server(0).enabled=true", props)

    def test_start_reusing_running_zap_adds_missing_proxy_listener(self):
        api_calls = []

        class FakeResp:
            def __init__(self, status_code=200, text='{"version":"2.17.0"}', data=None):
                self.status_code = status_code
                self.text = text
                self._data = data if data is not None else {}

            def json(self):
                return self._data

        def fake_get(url, params=None, headers=None, timeout=None):
            api_calls.append((url, params or {}))
            if url.endswith("/core/view/version/"):
                return FakeResp(200, '{"version":"2.17.0"}')
            if url.endswith("/network/view/getLocalServers/"):
                return FakeResp(200, data={"getLocalServers": []})
            if url.endswith("/network/action/addLocalServer/"):
                return FakeResp(200, data={"Result": "OK"})
            return FakeResp(200, data={})

        C.CONFIG = {
            "tools": {"zap_sh": "/bin/zap.sh"},
            "zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "ZAP_TEST_KEY"},
        }
        with mock.patch("subprocess.Popen") as mock_popen, \
             mock.patch("requests.get", side_effect=fake_get), \
             mock.patch.object(Z, "is_proxy_reachable", return_value=True), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            rc = Z.start()
        self.assertEqual(rc, 0)
        mock_popen.assert_not_called()
        add_calls = [p for u, p in api_calls if u.endswith("/network/action/addLocalServer/")]
        self.assertEqual(len(add_calls), 1)
        self.assertEqual(add_calls[0]["address"], "127.0.0.1")
        self.assertEqual(add_calls[0]["port"], "8085")
        self.assertEqual(add_calls[0]["proxy"], "true")
        self.assertEqual(add_calls[0]["api"], "false")

    def test_start_fails_when_proxy_port_already_occupied(self):
        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        warnings = []
        C.CONFIG = {
            "tools": {"zap_sh": "/bin/zap.sh"},
            "zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "ZAP_TEST_KEY"},
        }
        with mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("subprocess.Popen") as mock_popen, \
             mock.patch("requests.get", side_effect=ConnectionError("not running")), \
             mock.patch.object(Z, "is_proxy_reachable", return_value=True), \
             mock.patch.object(C, "warn", side_effect=warnings.append), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            rc = Z.start()
        self.assertEqual(rc, 1)
        mock_popen.assert_not_called()
        self.assertTrue(any("already in use" in w for w in warnings), warnings)

    def test_start_with_unified_port_does_not_add_secondary_listener(self):
        cmd_run = []
        props_seen = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)
            props_seen.append(Z.config_file().read_text())
            return mock.MagicMock()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 9090, "api_key_env": "ZAP_TEST_KEY"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=requests.ConnectionError("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            Z.start()
        self.assertEqual(cmd_run[0][cmd_run[0].index("-port") + 1], "9090")
        self.assertNotIn("network.localServers.servers.server(0)", props_seen[0])


class TestCleanAndZapTargets(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def test_zap_export_target_precedence(self):
        args = A.build_parser().parse_args(["zap", "export", "--out", "/tmp/zed"])
        self.assertEqual(A.zap_export_target(args), Path("/tmp/zed"))

    def test_zap_export_target_out_wins_over_apk(self):
        apk = self.root / "app.apk"
        args = A.build_parser().parse_args(["zap", "export", "--out", "/tmp/zed", "--apk", str(apk)])
        self.assertEqual(A.zap_export_target(args), Path("/tmp/zed"))

    def test_zap_export_target_auto_attribution_single(self):
        work = self.root / "work"
        (work / "com.app.one" / "dynamic").mkdir(parents=True)
        (work / "com.app.two").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export"])
            self.assertEqual(A.zap_export_target(args), work / "com.app.one" / "dynamic" / "zap")

    def test_zap_export_target_auto_attribution_ambiguous(self):
        work = self.root / "work"
        (work / "com.app.one" / "dynamic").mkdir(parents=True)
        (work / "com.app.two" / "dynamic").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export"])
            with self.assertRaises(SystemExit) as cm:
                A.zap_export_target(args)
            self.assertEqual(cm.exception.code, 2)

    def test_zap_export_target_auto_attribution_none(self):
        work = self.root / "work"
        (work / "com.app.one").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export"])
            with self.assertRaises(SystemExit) as cm:
                A.zap_export_target(args)
            self.assertEqual(cm.exception.code, 2)

    def test_zap_export_apk_uses_package_workdir(self):
        work = self.root / "work"
        pkg_dir = work / "com.example.app"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export", "--apk", str(apk)])
            self.assertEqual(A.zap_export_target(args), pkg_dir / "dynamic" / "zap")

    def test_all_with_dynamic_accepts_duration_and_opts(self):
        # The README documents `all --with-dynamic [--duration 30] [--proxy]`;
        # the parser must accept everything the handler reads.
        args = A.build_parser().parse_args(
            ["all", "--with-dynamic", "--duration", "45", "--proxy", "--spoof",
             "--hide-root", "--unpin"])
        self.assertEqual(args.duration, 45)
        self.assertTrue(args.with_dynamic and args.proxy)
        self.assertTrue(args.spoof and args.hide_root and args.unpin)
        args = A.build_parser().parse_args(["all", "--skip", "dynamic", "--with-dynamic"])
        self.assertIn("dynamic", args.skip)

    def test_report_and_all_parsers_accept_confidence_and_potential_flags(self):
        """CLI parsers for report and all commands accept confidence threshold and potential flags."""
        args_rep = A.build_parser().parse_args([
            "report", "--fail-on", "high", "--fail-on-confidence", "confirmed", "--include-potential"
        ])
        self.assertEqual(args_rep.fail_on, "high")
        self.assertEqual(args_rep.fail_on_confidence, "confirmed")
        self.assertTrue(args_rep.include_potential)

        args_all = A.build_parser().parse_args([
            "all", "--fail-on", "medium", "--fail-on-confidence", "potential", "--include-potential"
        ])
        self.assertEqual(args_all.fail_on, "medium")
        self.assertEqual(args_all.fail_on_confidence, "potential")
        self.assertTrue(args_all.include_potential)

    def test_clean_reclaims_only_intermediates(self):
        from lib import clean as CL

        pkg = self.root / "work" / "com.example"
        (pkg / "apktool").mkdir(parents=True)
        (pkg / "apktool" / "AndroidManifest.xml").write_text("x" * 1000)
        (pkg / "jadx" / "sources").mkdir(parents=True)
        (pkg / "jadx" / "sources" / "A.java").write_text("y" * 500)
        (pkg / "dynamic" / "zap").mkdir(parents=True)
        (pkg / "dynamic" / "events.json").write_text("z" * 1000)
        (pkg / "dynamic" / "findings.json").write_text('{"findings": []}')
        (pkg / "dynamic" / "zap" / "zap_passive.json").write_text("{}")
        for sca_dir in ("dc-apk", "jars", "dc-jars"):
            d = pkg / sca_dir
            d.mkdir(parents=True)
            (d / "scratch.bin").write_text("s" * 200)
        (pkg / "mobsf").mkdir(parents=True)
        (pkg / "mobsf" / "out").mkdir()
        (pkg / "mobsf" / "out" / "f.txt").write_text("m" * 100)
        (pkg / "static.json").write_text("{}")
        (pkg / "apk.path").write_text("/nowhere/app.apk")
        self.assertGreater(CL.size_of(pkg), 0)
        freed = CL.clean_dir(pkg)
        self.assertGreater(freed, 0)
        # Every intermediate the SCA stage creates is reclaimed - the three
        # scratch dirs are re-created by the next `sca` run.
        for gone in ("apktool", "jadx", "mobsf", "dc-apk", "jars", "dc-jars"):
            self.assertFalse((pkg / gone).exists(), gone)
        # Dynamic/ZAP results are findings, not intermediates: they survive
        self.assertTrue((pkg / "dynamic" / "findings.json").exists())
        self.assertTrue((pkg / "dynamic" / "zap" / "zap_passive.json").exists())
        # ...while the scratch the findings were derived from does not
        self.assertFalse((pkg / "dynamic" / "events.json").exists())
        # Results and the workdir marker survive so `report` still works
        self.assertTrue((pkg / "static.json").exists())
        self.assertTrue((pkg / "apk.path").exists())

    def test_clean_requires_yes_when_not_interactive(self):
        from lib import clean as CL

        pkg = self.root / "work" / "com.example"
        (pkg / "jadx").mkdir(parents=True)
        (pkg / "jadx" / "A.java").write_text("z" * 64)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(self.root / "work")}), \
             mock.patch.object(sys.__stdin__, "isatty", return_value=False):
            self.assertEqual(CL.run([], yes=False), 1)
            self.assertTrue((pkg / "jadx").exists())
            self.assertEqual(CL.run([], yes=True), 0)
            self.assertFalse((pkg / "jadx").exists())

    def test_clean_all_targets_every_workdir(self):
        from lib import clean as CL

        for name in ("com.a", "com.b"):
            (self.root / "work" / name / "apktool").mkdir(parents=True)
            (self.root / "work" / name / "apktool" / "f").write_text("q" * 32)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(self.root / "work")}):
            self.assertEqual(CL.run([], yes=True), 0)
            for name in ("com.a", "com.b"):
                self.assertFalse((self.root / "work" / name / "apktool").exists())


class TestZapPagination(unittest.TestCase):
    def test_paginated_export(self):
        from lib import zap as Z

        pages_requested = []

        class FakeResponse:
            def __init__(self, alerts, status_code=200):
                self._alerts = alerts
                self.status_code = status_code

            def json(self):
                return {"alerts": self._alerts, "sites": ["https://example.com"], "scanners": []}

        def fake_get(url, params=None, headers=None, timeout=None):
            if "/core/view/sites/" in url:
                return FakeResponse([])
            if "/pscan/view/recordsToScan/" in url:
                return FakeResponse([])
            if "/core/view/alerts/" in url:
                start = int(params.get("start", 0))
                pages_requested.append(start)
                if start == 0:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(500)])
                elif start == 500:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(500, 1000)])
                elif start == 1000:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(1000, 1500)])
                elif start == 1500:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(1500, 1620)])
            return FakeResponse([])

        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td) / "zap_out"
            with mock.patch("requests.get", side_effect=fake_get):
                ok = Z.export(outdir)
                self.assertTrue(ok)
                self.assertEqual(pages_requested, [0, 500, 1000, 1500])
                data = C.read_json(outdir / "zap_passive.json")
                self.assertEqual(len(data.get("alerts", [])), 1620)

    def test_hosts_join_rejects_reverse_suffix_apex_match(self):
        self.assertTrue(Z._hosts_join("api.example.com", {"example.com"}))
        self.assertTrue(Z._hosts_join("api.example.com", {"api.example.com"}))
        self.assertFalse(Z._hosts_join("example.com", {"api.example.com"}))
        self.assertFalse(Z._hosts_join("notexample.com", {"example.com"}))


class TestZapStubServerIntegration(unittest.TestCase):
    """The ZAP client against a real loopback HTTP server.

    Same principle as the MobSF stub suites: the capture lifecycle,
    paginated alert export and error mapping run as actual
    request/response conversations against an in-process stub of the ZAP
    daemon API (127.0.0.1, ephemeral port, no Docker or external network),
    with the auth-header transport asserted from the server side on every
    captured request.
    """

    KEY_ENV = "TEST_ZAP_KEY"
    KEY = "stub-integration-zap-key"

    def setUp(self):
        from tests import stubs

        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.addCleanup(self.td.cleanup)

        self.stub = stubs.ZapStub()
        self.stub.start()
        self.addCleanup(self.stub.stop)

        self.cfg = {"zap": {"host": "127.0.0.1", "port": self.stub.port,
                            "proxy_port": self.stub.port,
                            "api_key_env": self.KEY_ENV},
                    "paths": {"work": str(self.root / "work")}}
        key_env = mock.patch.dict(os.environ, {self.KEY_ENV: self.KEY})
        key_env.start()
        self.addCleanup(key_env.stop)

    def _capture_warns(self) -> list[str]:
        warns: list[str] = []
        patcher = mock.patch.object(
            C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg)))
        patcher.start()
        self.addCleanup(patcher.stop)
        return warns

    def _assert_header_auth(self):
        """Server-side proof: every captured request carries the key in the
        header only — never as a query parameter or inside the path."""
        self.assertTrue(self.stub.requests, "the scenario must issue requests")
        for req in self.stub.requests:
            self.assertEqual(req.headers.get("x-zap-api-key"), self.KEY, req.path)
            self.assertNotIn("apikey", req.query)
            self.assertNotIn(self.KEY, req.path)

    def test_paginated_export_traverses_every_page(self):
        from tests import stubs

        total = 700
        self.stub.sites = ["https://app.example.com"]
        self.stub.alerts = stubs.zap_alerts(total)
        outdir = self.root / "zap_out"

        self.assertTrue(Z.export(outdir, cfg=self.cfg))

        doc = C.read_json(outdir / "zap_passive.json")
        self.assertEqual([a["alert"] for a in doc["alerts"]],
                         [f"Alert-{i}" for i in range(total)])
        # Server side: the client walked every page and stopped on the short one.
        alert_reqs = self.stub.requests_to("/JSON/core/view/alerts/")
        self.assertEqual([r.query.get("start") for r in alert_reqs], ["0", "500"])
        for req in alert_reqs:
            self.assertEqual(req.query.get("count"), "500")
            self.assertEqual(req.query.get("baseurl"), "https://app.example.com")
        self._assert_header_auth()

    def test_capture_lifecycle_authenticates_every_request_server_side(self):
        self.stub.alerts = [{"alert": "Foreign", "risk": "Low",
                             "url": "https://elsewhere.example/x",
                             "hostname": "elsewhere.example"}]
        cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.example.app"})
        self.assertEqual(cap["isolation"]["mode"], "quarantined")
        self.assertEqual(cap["isolation"]["pre_existing_alerts"], 1)

        self.stub.alerts = [{"alert": "A", "risk": "Low",
                             "url": "https://app.example.com/x",
                             "hostname": "app.example.com"}]
        self.stub.sites = ["https://app.example.com"]
        base = self.root / "work" / "com.example.app"
        (base / "dynamic").mkdir(parents=True)
        C.write_json(base / "inventory.json",
                     {"package": "com.example.app", "sha256": "cafe" * 16})
        C.write_json(base / "dynamic" / "events.json",
                     [{"hook": "network", "ts": 1,
                       "data": {"event": "request", "host": "app.example.com"}}])
        outdir = base / "dynamic" / "zap"
        self.assertTrue(Z.export_capture(cap, outdir, cfg=self.cfg, base=base))
        doc = C.read_json(outdir / "zap_passive.json")
        self.assertEqual(doc["capture"]["counts"]["attributed_alerts"], 1)
        self.assertEqual(doc["capture"]["counts"]["unattributed_alerts"], 0)
        self._assert_header_auth()
        # The full lifecycle crossed the wire: alert-count probe, snapshot,
        # session reset, passive-scan config, pscan state, sites, alert page.
        paths = {req.path for req in self.stub.requests}
        for expected in ("/JSON/core/view/numberOfAlerts/",
                         "/JSON/core/action/snapshotSession/",
                         "/JSON/core/action/newSession/",
                         "/JSON/core/action/setMode/",
                         "/JSON/pscan/view/recordsToScan/",
                         "/JSON/core/view/sites/",
                         "/JSON/core/view/alerts/"):
            self.assertIn(expected, paths)

    def test_sites_abort_reasons_map_to_the_documented_vocabulary(self):
        cases = (
            ({"sites_payload": b"<html>not json</html>"},
             "sites response was not JSON"),
            ({"sites_payload": b"[1, 2, 3]"},
             "sites response was not an object"),
            ({"sites_status": 500},
             "sites request failed: HTTP 500"),
        )
        for idx, (overrides, reason) in enumerate(cases):
            with self.subTest(reason=reason):
                self.stub.sites_payload = None
                self.stub.sites_status = 200
                self.stub.sites = ["https://app.example.com"]
                for key, value in overrides.items():
                    setattr(self.stub, key, value)
                ok, got_reason, _scanners, _sites, _alerts = \
                    Z._fetch_passive_session(cfg=self.cfg)
                self.assertFalse(ok)
                self.assertEqual(got_reason, reason)
                outdir = self.root / f"out-{idx}"
                self.assertFalse(Z.export(outdir, cfg=self.cfg))
                self.assertFalse((outdir / "zap_passive.json").exists())

    def test_alerts_page_failure_stops_pagination_keeping_earlier_pages(self):
        from tests import stubs

        self.stub.sites = ["https://app.example.com"]
        self.stub.alerts = stubs.zap_alerts(600)
        self.stub.alerts_error_from = 500  # first page serves, second fails
        warns = self._capture_warns()
        outdir = self.root / "partial_out"
        self.assertTrue(Z.export(outdir, cfg=self.cfg))
        doc = C.read_json(outdir / "zap_passive.json")
        self.assertEqual(len(doc["alerts"]), 500)
        self.assertTrue(any("alerts request returned HTTP 500" in w for w in warns),
                        warns)
        self._assert_header_auth()

    def test_non_json_records_to_scan_records_empty_scanners(self):
        self.stub.sites = []
        self.stub.records_payload = b"<html>not json</html>"
        warns = self._capture_warns()
        outdir = self.root / "scanners_out"
        self.assertTrue(Z.export(outdir, cfg=self.cfg))
        doc = C.read_json(outdir / "zap_passive.json")
        self.assertEqual(doc["scanners"], {})
        self.assertTrue(any("recordsToScan response was not JSON" in w for w in warns),
                        warns)

    def test_proxy_port_reachability_and_listener_ensure(self):
        import socket

        # Positive reachability against the live stub port.
        self.assertTrue(Z.is_proxy_reachable("127.0.0.1", self.stub.port, timeout=2))
        # A closed loopback port is unreachable.
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()
        self.assertFalse(Z.is_proxy_reachable("127.0.0.1", closed_port, timeout=1))

        # A distinct proxy port is created through the network API when missing.
        proxy_port = 18123
        cfg = {"zap": {"host": "127.0.0.1", "port": self.stub.port,
                       "proxy_port": proxy_port, "api_key_env": self.KEY_ENV}}
        self.stub.local_servers = []
        self.assertTrue(Z.ensure_proxy_listener(cfg))
        add = self.stub.requests_to("/JSON/network/action/addLocalServer/")
        self.assertEqual(len(add), 1)
        self.assertEqual(add[0].query,
                         {"address": "127.0.0.1", "port": str(proxy_port),
                          "api": "false", "proxy": "true"})
        self._assert_header_auth()

    def test_begin_capture_clean_session_configures_passive_posture(self):
        self.stub.alerts = []
        with mock.patch.object(Z, "_daemon_alert_count", return_value=0), \
             mock.patch.object(Z, "config_passive", wraps=Z.config_passive) as cp:
            cap = Z.begin_capture(cfg=self.cfg, target={"package": "com.a"})
        self.assertEqual(cap["isolation"]["mode"], "clean_session")
        cp.assert_called_once_with(cfg=self.cfg)
        paths = [r.path for r in self.stub.requests]
        self.assertIn("/JSON/core/action/setMode/", paths)
        self.assertIn("/JSON/pscan/action/setEnabled/", paths)
        self.assertIn("/JSON/ascan/action/disableAllScanners/", paths)

    def test_export_discloses_mid_pagination_failures_as_truncated(self):
        from tests import stubs

        self.stub.sites = ["https://app.example.com"]
        self.stub.alerts = stubs.zap_alerts(600)
        self.stub.alerts_error_from = 500
        self.stub.alerts_payload = None
        outdir = self.root / "trunc_http"
        self.assertTrue(Z.export(outdir, cfg=self.cfg))
        doc = C.read_json(outdir / "zap_passive.json")
        self.assertTrue(doc["alerts_truncated"])
        self.assertEqual(len(doc["alerts"]), 500)
        self.assertEqual(len(doc["incomplete_sites"]), 1)
        self.assertTrue(doc.get("interrupted"))

        cap_dir = self.root / "trunc_http_cap"
        cap = Z.manual_capture(target={"package": "com.a"})
        self.assertTrue(Z.export_capture(cap, cap_dir, cfg=self.cfg))
        cdoc = C.read_json(cap_dir / "zap_passive.json")
        self.assertTrue(cdoc["alerts_truncated"])
        self.assertFalse(cdoc["capture"]["export"]["ok"])
        self.assertTrue(cdoc["capture"]["export"]["partial"])
        self.assertTrue(cdoc["capture"]["export"]["reason"])
        self.assertTrue(cdoc.get("interrupted"))

        # Mid-pagination non-JSON failure on page 2 (start=500).
        class _BadPage2Resp:
            def __init__(self, status, payload=None, bad_json=False):
                self.status_code = status
                self._payload = payload
                self._bad_json = bad_json

            def json(self):
                if self._bad_json:
                    raise ValueError("not json")
                return self._payload

        page1 = stubs.zap_alerts(500)

        def fake_get(path, cfg=None, *, params=None, timeout=10):
            if path == "/pscan/view/recordsToScan/":
                return _BadPage2Resp(200, {"recordsToScan": "0"})
            if path == "/core/view/sites/":
                return _BadPage2Resp(200, {"sites": ["https://app.example.com"]})
            if path == "/core/view/alerts/":
                if (params or {}).get("start") == "0":
                    return _BadPage2Resp(200, {"alerts": page1})
                return _BadPage2Resp(200, bad_json=True)
            return _BadPage2Resp(200, {})

        with mock.patch.object(Z, "_get", side_effect=fake_get):
            ok, _reason, _sc, _sites, alerts, meta = Z._fetch_passive_session_with_meta(cfg=self.cfg)
        self.assertTrue(ok)
        self.assertEqual(len(alerts), 500)
        self.assertEqual(meta["pages_fetched"], 1)
        self.assertTrue(meta["alerts_truncated"])
        self.assertEqual(meta["incomplete_sites"][0]["start"], 500)
        self.assertEqual(meta["incomplete_sites"][0]["reason"], "alerts response was not JSON")

    def test_export_discloses_max_pages_cap_truncation(self):
        class _FullPageResp:
            status_code = 200

            def __init__(self, payload):
                self._payload = payload

            def json(self):
                return self._payload

        page_alerts = [{"id": str(i), "alert": "X-Content-Type-Options Header Missing",
                        "risk": "Low", "url": "http://app.example.com/p"} for i in range(500)]

        def fake_get(path, cfg=None, *, params=None, timeout=10):
            if path == "/pscan/view/recordsToScan/":
                return _FullPageResp({"recordsToScan": "0"})
            if path == "/core/view/sites/":
                return _FullPageResp({"sites": ["http://app.example.com"]})
            if path == "/core/view/alerts/":
                return _FullPageResp({"alerts": page_alerts})
            return _FullPageResp({})

        with mock.patch.object(Z, "_get", side_effect=fake_get):
            ok, reason, _sc, _sites, alerts, meta = Z._fetch_passive_session_with_meta(cfg=self.cfg)
        self.assertTrue(ok)
        self.assertEqual(reason, "")
        self.assertEqual(meta["pages_fetched"], 50)
        self.assertEqual(len(alerts), 25000)
        self.assertTrue(meta["alerts_truncated"])
        self.assertEqual(len(meta["incomplete_sites"]), 1)
        self.assertIn("max_pages=50", meta["incomplete_sites"][0]["reason"])

    def test_zap_host_and_key_config_writes_reject_injection_and_symlinks(self):
        for bad_host in (
            "127.0.0.1\napi.disablekey=true",
            "127.0.0.1\r\napi.disablekey=true",
            "127.0.0.1 foo",
            " 127.0.0.1",
            "0.0.0.0",
            "::",
            "::1%foo\\",
            r"::1%\u000aapi.disablekey=true",
            "[127.0.0.1]",
            "[localhost]",
            "10.0.2.2",
            "evil.example",
            True,
        ):
            with self.subTest(bad_host=bad_host):
                with self.assertRaises(ValueError):
                    Z.zap_host({"zap": {"host": bad_host}})
                with self.assertRaises(ValueError):
                    Z.start(cfg={"zap": {"host": bad_host}})

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside-secret"
            outside.write_text("preserve\n", encoding="utf-8")
            kf = root / ".zap" / "api-key"
            kf.parent.mkdir()
            kf.symlink_to(outside)
            with mock.patch.object(Z, "key_file", return_value=kf):
                Z._write_key("deadbeef" * 4)
            self.assertEqual(outside.read_text(encoding="utf-8"), "preserve\n")

            cfg_file = root / ".zap" / "zap.properties"
            cfg_file.symlink_to(outside)
            fake_zap = root / "zap.sh"
            fake_zap.write_text("#!/bin/sh\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"ZAP_API_KEY": "valid_key_1234"}, clear=False), \
                 mock.patch.object(Z, "config_file", return_value=cfg_file), \
                 mock.patch.object(Z, "_get", side_effect=OSError("not running")), \
                 mock.patch.object(C, "tool", return_value=str(fake_zap)):
                self.assertEqual(
                    Z.start(cfg={"zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8090}}),
                    1,
                )
            self.assertEqual(outside.read_text(encoding="utf-8"), "preserve\n")
            reach = Z.check_reachability(cfg={"zap": {"host": "192.168.1.50"}})
            self.assertFalse(reach["api_reachable"])
            self.assertFalse(reach["proxy_reachable"])
            self.assertEqual(reach["host"], "<invalid>")
            self.assertIn("loopback", reach["api_error"])
            reach_inj = Z.check_reachability(cfg={"zap": {"host": "127.0.0.1\r\n[PASS] injected\x1b[31m"}})
            self.assertEqual(reach_inj["host"], "<invalid>")
            self.assertNotIn("\n", reach_inj["api_error"])
            self.assertNotIn("\r", reach_inj["api_error"])
            self.assertNotIn("\x1b", reach_inj["api_error"])


if __name__ == "__main__":
    unittest.main()
