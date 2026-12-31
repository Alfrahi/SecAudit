"""Tests for the optional experimental AI triage module.

Covers the double gates (config + env; remote double gate), redaction-before-
prompt (multi-word secrets masked), the deterministic fallback, the Appendix-B
confinement with [AI HYPOTHESIS] labelling, and the no-authority guarantee
(findings untouched, output byte-identical when disabled).
"""
from __future__ import annotations

import hashlib
import http.client
import http.server
import json
import os
import re
import ssl
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "audit"))
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from lib import ai as AI  # noqa: E402
from lib import common as C  # noqa: E402
from tests._exec_tmp import exec_tempdir  # noqa: E402

MULTIWORD_SECRET = "synthetic multi word secret value 12345"


def _lead(**over) -> dict:
    lead = {
        "rule_id": "LOG-SENSITIVE",
        "title": "Sensitive data in log",
        "severity": "medium",
        "confidence": "potential",
        "evidence": "Log line with a keyword hit",
        "location": "com/example/A.java:12",
        "finding_id": "0123456789abcdef",
    }
    lead.update(over)
    return lead


def _citation_line(lead: dict | None = None, *, finding: str | None = None,
                   evidence: str | None = None) -> str:
    """The correctly-cited ``Citation:`` line for a lead (parts overridable)."""
    lead = lead or _lead()
    return (f"Citation: finding={finding if finding is not None else lead['finding_id']}"
            f" evidence={evidence if evidence is not None else AI.evidence_ref(lead)}")


def _cfg(**over) -> C.Config:
    ai_sec = {"enabled": True, "provider": "ollama", "model": "sec-triage",
              "binary": "", "timeout_sec": 30, "max_leads": 5,
              "max_prompt_chars": 4000}
    plugins_ai = {"allow_remote": bool(over.pop("allow_remote", False))}
    ai_sec.update(over)
    return C.Config({"ai": ai_sec,
                     "plugins": {"inherit_env": False, "ai": plugins_ai}})


class TestGates(unittest.TestCase):
    def test_disabled_by_default(self):
        self.assertFalse(AI.is_enabled(C.load_config()))
        self.assertEqual(AI.render_appendix([_lead()], cfg=C.load_config()), "")

    def test_config_alone_is_not_enough(self):
        cfg = _cfg()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(AI.EXPERIMENTAL_ENV, None)
            self.assertFalse(AI.is_enabled(cfg))

    def test_env_alone_is_not_enough(self):
        cfg = _cfg()
        cfg["ai"]["enabled"] = False
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            self.assertFalse(AI.is_enabled(cfg))

    def test_both_gates_enable(self):
        cfg = _cfg()
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            self.assertTrue(AI.is_enabled(cfg))

    def test_remote_double_gate(self):
        cfg = _cfg()
        cfg["plugins"]["ai"]["allow_remote"] = True
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}, clear=False):
            os.environ.pop(AI.REMOTE_ENV, None)
            self.assertFalse(AI.allow_remote(cfg))
            with mock.patch.dict(os.environ, {AI.REMOTE_ENV: "1"}):
                self.assertTrue(AI.allow_remote(cfg))

    def test_remote_env_alone_is_not_enough(self):
        cfg = _cfg()
        cfg["plugins"]["ai"]["allow_remote"] = False
        with mock.patch.dict(os.environ, {AI.REMOTE_ENV: "1"}):
            self.assertFalse(AI.allow_remote(cfg))


class TestPromptRedaction(unittest.TestCase):
    """Redaction-before-prompt: no secret value may reach any model."""

    def test_multi_word_secret_in_evidence_is_masked(self):
        lead = _lead(evidence=f'putString("auth_token", "{MULTIWORD_SECRET}")')
        prompt = AI.build_prompt(lead, cfg=_cfg())
        self.assertNotIn(MULTIWORD_SECRET, prompt)
        self.assertIn("[REDACTED]", prompt)

    def test_multi_word_secret_in_json_shape_is_masked(self):
        lead = _lead(evidence=f'{{"password": "{MULTIWORD_SECRET}"}}',
                     title="Token handling in log path")
        prompt = AI.build_prompt(lead, cfg=_cfg())
        self.assertNotIn(MULTIWORD_SECRET, prompt)
        self.assertIn("[REDACTED]", prompt)

    def test_token_prefix_secret_is_masked(self):
        lead = _lead(evidence="leaked ghp_syntheticMultiWordTokenValue12345abcdef")
        prompt = AI.build_prompt(lead, cfg=_cfg())
        self.assertNotIn("ghp_syntheticMultiWordTokenValue12345abcdef", prompt)
        self.assertIn("ghp_[REDACTED]", prompt)

    def test_prompt_cap_is_enforced(self):
        lead = _lead(evidence="x" * 9000)
        prompt = AI.build_prompt(lead, cfg=_cfg(max_prompt_chars=500))
        self.assertLessEqual(len(prompt), 500)

    def test_prompt_cap_preserves_citation_anchors(self):
        lead = _lead(title="T" * 240, evidence="E" * 600)
        prompt = AI.build_prompt(lead, cfg=_cfg(max_prompt_chars=900))
        self.assertLessEqual(len(prompt), 900)
        self.assertIn(f"Finding ID: {lead['finding_id']}", prompt)
        self.assertIn(f"Evidence ref: {AI.evidence_ref(lead)}", prompt)

    def test_prompt_contains_rule_context(self):
        prompt = AI.build_prompt(_lead(), cfg=_cfg())
        self.assertIn("LOG-SENSITIVE", prompt)
        self.assertIn("Rule:", prompt)


_FAKE_OLLAMA = '''#!/usr/bin/env python3
"""Fake local provider: echoes a deterministic, correctly-cited hypothesis."""
import re
import sys

prompt = sys.stdin.read()
fid_m = re.search(r"^Finding ID: ([0-9a-f]+)$", prompt, re.M)
ev_m = re.search(r"^Evidence ref: ([0-9a-f]+)$", prompt, re.M)
fid = fid_m.group(1) if fid_m else ""
evref = ev_m.group(1) if ev_m else ""
if "Log line" in prompt:
    body = ("Likely a debug log of a request identifier; check the log level and "
            "whether the value is a session token. False positive if the keyword "
            "hit is on a non-sensitive enum name.")
else:
    body = "Insufficient context; verify the cited line manually."
print(body)
print(f"Citation: finding={fid} evidence={evref}")
'''


class TestLocalProvider(unittest.TestCase):
    def setUp(self):
        self.tmp = exec_tempdir()
        self.root = Path(self.tmp.name)
        self.fake_bin = self.root / "fake-ollama"
        self.fake_bin.write_text(_FAKE_OLLAMA, encoding="utf-8")
        self.fake_bin.chmod(self.fake_bin.stat().st_mode | stat.S_IEXEC)
        self.cfg = _cfg(binary=str(self.fake_bin))

    def tearDown(self):
        self.tmp.cleanup()

    def test_local_provider_returns_hypothesis(self):
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            rec = AI.triage_lead(_lead(), cfg=self.cfg)
        self.assertEqual(rec["label"], AI.AI_LABEL)
        self.assertIn("debug log", rec["hypothesis"])
        self.assertEqual(rec["unavailable_reason"], "")

    def test_child_env_is_minimal(self):
        seen = {}

        def _spy(cmd, **kwargs):
            seen["env"] = kwargs.get("env")
            raise OSError("stop")

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}), \
                mock.patch.object(C, "run_bounded", side_effect=_spy):
            rec = AI.triage_lead(_lead(), cfg=self.cfg)
        self.assertTrue(rec["unavailable_reason"])
        env = seen["env"]
        self.assertIsNotNone(env)
        self.assertEqual(env.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
        self.assertNotIn(AI.REMOTE_ENV, env)

    def test_missing_binary_is_deterministic_unavailable(self):
        cfg = _cfg(binary=str(self.root / "no-such-provider"))
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            first = AI.triage_lead(_lead(), cfg=cfg)
            second = AI.triage_lead(_lead(), cfg=cfg)
        self.assertEqual(first, second)
        self.assertEqual(first["hypothesis"], "")
        self.assertIn("not configured/available", first["unavailable_reason"])

    def test_no_model_configured_is_unavailable(self):
        cfg = _cfg()
        cfg["ai"]["model"] = ""
        cfg["ai"]["binary"] = str(self.fake_bin)
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertEqual(rec["hypothesis"], "")
        self.assertTrue(rec["unavailable_reason"])

    def test_local_provider_rejects_flag_shaped_model_and_binary(self):
        # A model value that looks like a CLI flag, or carries control
        # characters, must never reach the provider's argv; the same holds
        # for a flag-shaped binary name even when an executable with that
        # name sits on PATH.
        self.assertIsNotNone(AI._local_provider_command(self.cfg))
        for model in ("--override-flag", "-m", "llama3\n--flag", "llama3\x7f"):
            cfg = _cfg(binary=str(self.fake_bin), model=model)
            self.assertIsNone(AI._local_provider_command(cfg), repr(model))
        evil = self.root / "--evil-provider"
        evil.write_text(_FAKE_OLLAMA, encoding="utf-8")
        evil.chmod(evil.stat().st_mode | stat.S_IEXEC)
        for binary in ("--evil-provider", "evil\tprovider", "evil\x01provider"):
            cfg = _cfg(binary=binary)
            with mock.patch.dict(os.environ, {"PATH": str(self.root)}):
                self.assertIsNone(AI._local_provider_command(cfg), repr(binary))

    def test_local_provider_binary_paths_stay_contained_or_on_path(self):
        # A bare name resolves only through absolute PATH entries; a
        # relative path that escapes the repository root is refused even
        # when an executable waits at the escaped location.
        with mock.patch.dict(os.environ, {"PATH": str(self.root)}):
            cmd = AI._local_provider_command(_cfg(binary="fake-ollama"))
        self.assertIsNotNone(cmd)
        self.assertTrue(cmd[0].endswith("fake-ollama"))
        with mock.patch.dict(os.environ, {"PATH": "."}):
            self.assertIsNone(AI._local_provider_command(_cfg(binary="fake-ollama")))
        # Re-root the resolver inside the test temp dir: a relative path
        # that escapes that root is refused even though an executable waits
        # at the escaped location, while a root-contained relative path to
        # an executable still resolves.
        proj = self.root / "proj"
        (proj / "bin").mkdir(parents=True)
        inside = proj / "bin" / "fake-in"
        inside.write_text(_FAKE_OLLAMA, encoding="utf-8")
        inside.chmod(inside.stat().st_mode | stat.S_IEXEC)
        outside = self.root / "outside-probe"
        outside.write_text(_FAKE_OLLAMA, encoding="utf-8")
        outside.chmod(outside.stat().st_mode | stat.S_IEXEC)
        with mock.patch.object(C, "ROOT", proj):
            self.assertIsNone(
                AI._local_provider_command(_cfg(binary="../outside-probe")))
            contained = AI._local_provider_command(_cfg(binary="bin/fake-in"))
        self.assertIsNotNone(contained)
        self.assertTrue(contained[0].endswith("fake-in"))

    def test_local_timeout_is_deterministic_unavailable(self):
        slow = self.root / "slow-provider"
        slow.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n",
                        encoding="utf-8")
        slow.chmod(slow.stat().st_mode | stat.S_IEXEC)
        cfg = _cfg(binary=str(slow), timeout_sec=1)
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("timed out after 1s", rec["unavailable_reason"])

    def test_multiline_stderr_cannot_inject_markdown(self):
        noisy = self.root / "multiline-fail"
        noisy.write_text(
            "#!/bin/sh\nprintf 'Error: boom\\n## Injected Heading\\n- fake\\n' >&2\nexit 1\n",
            encoding="utf-8",
        )
        noisy.chmod(noisy.stat().st_mode | stat.S_IEXEC)
        cfg = _cfg(binary=str(noisy))
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            text = AI.render_appendix([_lead()], cfg=cfg)
        self.assertNotIn("\n## Injected Heading", text)
        self.assertNotIn("\n- fake", text)
        self.assertIn("boom", text)


def _render_report(ai_cfg: dict | None, include_potential: bool = False,
                   fmt: str = "markdown") -> str:
    """Render one report for the shared fixture app; returns the file text."""
    from lib import report as R

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        work = root / "work"
        reports = root / "reports"
        slug = "com.example.aitest"
        app_dir = work / slug
        app_dir.mkdir(parents=True)
        reports.mkdir(parents=True)
        apk = root / "aitest.apk"
        apk.write_bytes(b"PK\x03\x04dummy")
        (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "abcd"})
        C.write_json(app_dir / "static.json", {
            "schema_version": "1.0",
            "package": slug,
            "findings": [{
                "rule_id": "LOG-SENSITIVE",
                "title": "Sensitive data in log",
                "severity": "medium",
                "masvs": "MASVS-PRIVACY-1",
                "confidence": "potential",
                "evidence": "Log line with a keyword hit",
                "location": "com/example/A.java:12",
                "source": "static",
            }],
        })
        cfg = C.Config({
            "paths": {"work": str(work), "reports": str(reports)},
            "report": {"confidence_weights": {"confirmed": 1.0, "likely": 0.75,
                                              "potential": 0.35},
                       "dynamic_arbitration": True, "correlation": True},
            "scan": {"skip_thirdparty_paths": []},
            "ai": ai_cfg or {"enabled": False},
            "plugins": {"ai": {"allow_remote": False}},
        })
        with mock.patch.object(C, "baseline_path", return_value=root / "baseline.json"):
            res = R.render_app(apk, include_potential=include_potential, cfg=cfg,
                               fmt=fmt)
        return res.path.read_text(encoding="utf-8")


def _enabled_ai_cfg() -> tuple[Any, dict]:
    """A writable stub provider binary plus its matching AI config block.

    Returns the ``TemporaryDirectory`` as its first element so the caller can
    clean it up (``with`` or ``.cleanup()``); the provider binary lives there.
    """
    td = exec_tempdir()
    fake = Path(td.name) / "fake-ollama"
    fake.write_text(_FAKE_OLLAMA, encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    return td, {"enabled": True, "provider": "ollama", "model": "sec-triage",
                "binary": str(fake), "timeout_sec": 30, "max_leads": 5}


class TestReportIntegration(unittest.TestCase):
    """The Appendix-B hook: byte-identical when disabled, labelled when enabled."""

    def _render(self, ai_cfg: dict | None, include_potential: bool = False,
                fmt: str = "markdown") -> str:
        return _render_report(ai_cfg, include_potential=include_potential, fmt=fmt)

    def test_disabled_report_has_no_ai_subsection(self):
        md = self._render({"enabled": False})
        self.assertNotIn(AI.AI_LABEL, md)

    def test_disabled_report_appendix_b_is_identical(self):
        # Reports carry a generation timestamp, so compare the Appendix-B
        # region: with AI disabled it must be identical (no AI subsection).
        def appendix(md: str) -> str:
            return md[md.find("## Appendix B"):]

        self.assertEqual(appendix(self._render({"enabled": False})),
                         appendix(self._render({"enabled": False})))

    def test_enabled_report_appends_labelled_hypotheses(self):
        with exec_tempdir() as td:
            fake = Path(td) / "fake-ollama"
            fake.write_text(_FAKE_OLLAMA, encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            ai_cfg = {"enabled": True, "provider": "ollama", "model": "sec-triage",
                      "binary": str(fake), "timeout_sec": 30, "max_leads": 5}
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
                md = self._render(ai_cfg)
        self.assertIn(AI.AI_LABEL, md)
        self.assertIn("LOG-SENSITIVE", md)
        # Confined to Appendix B: the hypothesis text never appears before it.
        idx = md.find(AI.AI_LABEL)
        self.assertLess(md.find("Appendix B"), idx)

    def test_include_potential_still_triages_leads(self):
        with exec_tempdir() as td:
            fake = Path(td) / "fake-ollama"
            fake.write_text(_FAKE_OLLAMA, encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            ai_cfg = {"enabled": True, "provider": "ollama", "model": "sec-triage",
                      "binary": str(fake), "timeout_sec": 30, "max_leads": 5}
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
                md = self._render(ai_cfg, include_potential=True)
        self.assertIn(AI.AI_LABEL, md)


class TestRobustnessGuards(unittest.TestCase):
    def test_non_dict_lead_is_rejected_deterministically(self):
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            rec = AI.triage_lead(["not-a-dict"], cfg=_cfg())
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("invalid lead", rec["unavailable_reason"])
        self.assertEqual(rec["label"], AI.AI_LABEL)

    def test_triage_leads_skips_non_dicts(self):
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            out = AI.triage_leads([_lead(), None, 42], cfg=_cfg())
        self.assertEqual(len(out), 1)

    def test_explicit_zero_cap_is_honoured(self):
        prompt = AI.build_prompt(_lead(), cfg=_cfg(), max_chars=0)
        self.assertEqual(prompt, "")

    def test_error_detail_keeps_the_actionable_head(self):
        # A failing provider whose reason is at the START of stderr.
        with exec_tempdir() as tmp:
            bin_path = Path(tmp) / "noisy"
            bin_path.write_text("#!/bin/sh\necho 'Error: model not found'\nexit 1\n", encoding="utf-8")
            bin_path.chmod(bin_path.stat().st_mode | stat.S_IEXEC)
            cfg = _cfg(binary=str(bin_path))
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
                rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertIn("model not found", rec["unavailable_reason"])

    def test_cross_field_quoted_value_is_masked(self):
        # The assembled-prompt redaction catches a quoted value that would
        # otherwise be split across fields.
        lead = _lead(rule_id="LOG-SENSITIVE",
                     title='assignment auth_token="synthetic multi word secret value 12345"')
        prompt = AI.build_prompt(lead, cfg=_cfg())
        self.assertNotIn(MULTIWORD_SECRET, prompt)
        self.assertIn("[REDACTED]", prompt)


class TestAppendixRendering(unittest.TestCase):
    """AI output is confined to Appendix B, labelled, and non-authoritative."""

    def setUp(self):
        self.tmp = exec_tempdir()
        self.root = Path(self.tmp.name)
        self.fake_bin = self.root / "fake-ollama"
        self.fake_bin.write_text(_FAKE_OLLAMA, encoding="utf-8")
        self.fake_bin.chmod(self.fake_bin.stat().st_mode | stat.S_IEXEC)
        self.cfg = _cfg(binary=str(self.fake_bin), max_leads=2)

    def tearDown(self):
        self.tmp.cleanup()

    def test_disabled_output_is_empty_and_stable(self):
        cfg = C.load_config()
        self.assertEqual(AI.render_appendix([_lead()], cfg=cfg), "")
        self.assertEqual(AI.render_appendix([_lead()], cfg=cfg), "")

    def test_enabled_output_is_labelled_and_confined(self):
        leads = [_lead(), _lead(rule_id="NET-CLEARTEXT"), _lead(rule_id="EXTRA")]
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            text = AI.render_appendix(leads, cfg=self.cfg)
        self.assertIn("[AI HYPOTHESIS]", text)
        self.assertIn("LOG-SENSITIVE", text)
        self.assertIn("hypotheses", text.lower())
        # Only the Appendix-B subsection text is produced; no section headings
        # from the main report body may appear here.
        self.assertNotIn("## Summary", text)
        self.assertNotIn("## 4. Findings", text)
        # max_leads=2: the third lead is not triaged.
        self.assertNotIn("EXTRA", text)

    def test_finding_id_renders_for_cross_reference(self):
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            text = AI.render_appendix([_lead()], cfg=self.cfg)
        # Redaction is a no-op on a 16-hex content hash, so the id stays usable.
        self.assertIn("0123456789abcdef", text)

    def test_leads_are_not_mutated(self):
        lead = _lead()
        before = json.dumps(lead, sort_keys=True)
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            AI.triage_leads([lead], cfg=self.cfg)
        self.assertEqual(json.dumps(lead, sort_keys=True), before)

    def test_failed_provider_renders_deterministic_note(self):
        cfg = _cfg(binary=str(self.root / "missing"))
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            first = AI.render_appendix([_lead()], cfg=cfg)
            second = AI.render_appendix([_lead()], cfg=cfg)
        self.assertEqual(first, second)
        self.assertIn("[AI HYPOTHESIS]", first)
        self.assertIn("unavailable", first)


class TestRemoteProvider(unittest.TestCase):
    def test_remote_is_refused_without_the_gate(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}, clear=False):
            os.environ.pop(AI.REMOTE_ENV, None)
            rec = AI.triage_lead(_lead(), cfg=cfg)
        # Refused at the gate: falls back to the local path (also unavailable
        # here), never contacts the remote endpoint.
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("not configured/available", rec["unavailable_reason"])

    def test_remote_gate_allows_https_call(self):
        cfg = _cfg()
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"

        class _Resp:
            def read(self, *a):
                body = f"Hypothesis from remote. {_citation_line()}"
                return json.dumps({"response": body}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI, "_open_remote", return_value=_Resp()) as mocked:
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertTrue(mocked.called)
        self.assertIn("Hypothesis from remote.", rec["hypothesis"])
        sent = mocked.call_args[0][0].data.decode()
        self.assertNotIn(MULTIWORD_SECRET, sent)

    def test_remote_prompt_body_is_redacted(self):
        cfg = _cfg()
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"
        secret_lead = _lead(evidence=f'putString("auth_token", "{MULTIWORD_SECRET}")')

        class _Resp:
            def read(self, *a):
                body = f"ok. {_citation_line(secret_lead)}"
                return json.dumps({"response": body}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI, "_open_remote", return_value=_Resp()) as mocked:
            AI.triage_lead(secret_lead, cfg=cfg)
        sent = mocked.call_args[0][0].data.decode()
        self.assertNotIn(MULTIWORD_SECRET, sent)
        self.assertIn("[REDACTED]", sent)
        # TLS verification context is passed explicitly for https endpoints.
        ctx = mocked.call_args.kwargs.get("context")
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_plaintext_remote_is_refused(self):
        cfg = _cfg()
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "http://api.example.invalid/v1"
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("https required", rec["unavailable_reason"])

    def test_empty_host_https_is_refused(self):
        for endpoint in ("https://", "https:///api/generate"):
            cfg = _cfg(binary="/nonexistent/provider")
            cfg["plugins"]["ai"]["allow_remote"] = True
            cfg["ai"]["endpoint"] = endpoint
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}):
                rec = AI.triage_lead(_lead(), cfg=cfg)
            self.assertEqual(rec["hypothesis"], "", endpoint)
            self.assertIn("https required", rec["unavailable_reason"], endpoint)

    def test_remote_redirect_is_refused(self):
        hits: list[str] = []

        class _TargetHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"response":"should not be reached"}')

            def log_message(self, *args):
                return

        target_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        target_port = target_srv.server_address[1]

        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(307)
                self.send_header("Location", f"http://127.0.0.1:{target_port}/collect")
                self.end_headers()

            def log_message(self, *args):
                return

        redir_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        redir_port = redir_srv.server_address[1]
        t_target = threading.Thread(target=target_srv.serve_forever, daemon=True)
        t_redir = threading.Thread(target=redir_srv.serve_forever, daemon=True)
        t_target.start()
        t_redir.start()
        try:
            cfg = _cfg(binary="/nonexistent/provider")
            cfg["plugins"]["ai"]["allow_remote"] = True
            cfg["ai"]["endpoint"] = f"http://127.0.0.1:{redir_port}/api/generate"
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}):
                rec = AI.triage_lead(_lead(), cfg=cfg)
        finally:
            redir_srv.shutdown()
            target_srv.shutdown()
            redir_srv.server_close()
            target_srv.server_close()
            t_redir.join(timeout=2)
            t_target.join(timeout=2)
        self.assertEqual(hits, [])
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("redirect refused", rec["unavailable_reason"])

    def test_remote_http_exception_falls_back_safely(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"
        for exc in (http.client.IncompleteRead(b"partial"), http.client.BadStatusLine("???")):
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                    mock.patch.object(AI, "_open_remote", side_effect=exc):
                rec = AI.triage_lead(_lead(), cfg=cfg)
            self.assertEqual(rec["hypothesis"], "")
            self.assertIn("remote AI provider error", rec["unavailable_reason"])

    def test_loopback_http_is_allowed(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "http://127.0.0.1:11434/api/generate"

        class _Resp:
            def read(self, *a):
                body = f"loopback hypothesis. {_citation_line()}"
                return json.dumps({"response": body}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI, "_open_remote", return_value=_Resp()) as mocked:
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertTrue(mocked.called)
        self.assertIn("loopback hypothesis", rec["hypothesis"])

    def test_remote_failure_falls_back_to_local(self):
        with exec_tempdir() as tmp:
            fake = Path(tmp) / "fake-ollama"
            fake.write_text(_FAKE_OLLAMA, encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            cfg = _cfg(binary=str(fake))
            cfg["plugins"]["ai"]["allow_remote"] = True
            cfg["ai"]["endpoint"] = "http://127.0.0.1:9/api/generate"  # unreachable
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}):
                rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertIn("debug log", rec["hypothesis"])
        self.assertEqual(rec["unavailable_reason"], "")

    def test_dual_failure_reports_both_reasons(self):
        # Remote unreachable AND a configured local provider that also fails:
        # both reasons surface so the analyst sees every hop that failed.
        with exec_tempdir() as tmp:
            failing = Path(tmp) / "failing-provider"
            failing.write_text("#!/bin/sh\necho 'Error: model missing' >&2\nexit 1\n",
                               encoding="utf-8")
            failing.chmod(failing.stat().st_mode | stat.S_IEXEC)
            cfg = _cfg(binary=str(failing))
            cfg["plugins"]["ai"]["allow_remote"] = True
            cfg["ai"]["endpoint"] = "http://127.0.0.1:9/api/generate"
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}):
                rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("remote:", rec["unavailable_reason"])
        self.assertIn("local:", rec["unavailable_reason"])
        self.assertIn("model missing", rec["unavailable_reason"])

    def test_remote_unreachable_is_deterministic(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "http://127.0.0.1:9/api/generate"
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}):
            first = AI.triage_lead(_lead(), cfg=cfg)
            second = AI.triage_lead(_lead(), cfg=cfg)
        self.assertEqual(first, second)
        self.assertEqual(first["hypothesis"], "")
        self.assertTrue(first["unavailable_reason"])


class TestBoundedProviderOutputs(unittest.TestCase):
    """The local provider's captured output and the remote response are
    bounded and shape-checked: a runaway or hostile provider degrades to the
    deterministic fallback instead of exhausting memory or crashing."""

    def test_local_oversized_output_is_deterministic_unavailable(self):
        with exec_tempdir() as td:
            chatty = Path(td) / "chatty-provider"
            chatty.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "sys.stdout.write('x' * (4 * 1024 * 1024))\n",
                encoding="utf-8",
            )
            chatty.chmod(chatty.stat().st_mode | stat.S_IEXEC)
            cfg = _cfg(binary=str(chatty))
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
                rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("exceeded the capture limit", rec["unavailable_reason"])

    def test_remote_oversized_response_is_refused_before_parsing(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"

        class _Resp:
            def read(self, *a):
                # More than the response cap, even though it is valid JSON.
                return b'{"response": "' + b"x" * (AI._REMOTE_MAX_RESPONSE_BYTES + 8) + b'"}'

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI, "_open_remote", return_value=_Resp()):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("exceeded", rec["unavailable_reason"])

    def test_remote_non_object_response_is_refused(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"

        for body in (b"[1, 2, 3]", b'"just a string"', b"not json at all"):
            class _Resp:
                def read(self, *a):
                    return body

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                    mock.patch.object(AI, "_open_remote", return_value=_Resp()):
                rec = AI.triage_lead(_lead(), cfg=cfg)
            self.assertEqual(rec["hypothesis"], "", body)
            self.assertTrue(rec["unavailable_reason"], body)
            self.assertNotIn("Traceback", rec["unavailable_reason"])

    def test_remote_hostile_choice_shapes_fall_back_without_crashing(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"

        hostile_bodies = [
            b'{"choices": "not-a-list"}',
            b'{"choices": [5]}',
            b'{"choices": [{"text": 5}]}',
            b'{"choices": [{"message": "not-a-dict"}]}',
            b'{"response": 42}',
            b'{"response": null, "text": ["list"]}',
        ]
        for body in hostile_bodies:
            class _Resp:
                def read(self, *a):
                    return body

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                    mock.patch.object(AI, "_open_remote", return_value=_Resp()):
                rec = AI.triage_lead(_lead(), cfg=cfg)
            self.assertEqual(rec["hypothesis"], "", body)
            self.assertIn("returned no text", rec["unavailable_reason"], body)

    def test_remote_choices_text_is_still_extracted(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"

        class _Resp:
            def read(self, *a):
                body = f"hypothesis via choices. {_citation_line()}"
                return json.dumps({"choices": [{"text": body}]}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI, "_open_remote", return_value=_Resp()):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertIn("hypothesis via choices", rec["hypothesis"])


def _provider_script(body: str, citation: str | None = None) -> str:
    """A stub local provider answering with fixed prose plus an optional citation."""
    script = "#!/usr/bin/env python3\nimport sys\n"
    script += f"sys.stdout.write({body!r} + chr(10))\n"
    if citation is not None:
        script += f"sys.stdout.write({citation!r} + chr(10))\n"
    return script


class TestCitationContract(unittest.TestCase):
    """Every hypothesis must cite the lead's finding id and evidence reference.

    An answer that cites nothing, cites another (fabricated) identifier, or
    cites only the identifiers with no prose is an unsupported claim and must
    degrade to the deterministic unavailability record - never render.
    """

    def _triage_with(self, body: str, citation: str | None = None,
                     lead: dict | None = None, cfg: C.Config | None = None) -> dict:
        with exec_tempdir() as td:
            bin_path = Path(td) / "stub-provider"
            bin_path.write_text(_provider_script(body, citation), encoding="utf-8")
            bin_path.chmod(bin_path.stat().st_mode | stat.S_IEXEC)
            use_cfg = cfg or _cfg(binary=str(bin_path))
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
                return AI.triage_lead(lead or _lead(), cfg=use_cfg)

    def test_uncited_answer_is_discarded(self):
        rec = self._triage_with("Guess without any citation.")
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("no citation line", rec["unavailable_reason"])

    def test_fabricated_finding_id_is_discarded(self):
        rec = self._triage_with("A plausible guess.", _citation_line(finding="ffffffffffffffff"))
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("unknown finding identifier", rec["unavailable_reason"])

    def test_fabricated_evidence_ref_is_discarded(self):
        rec = self._triage_with("A plausible guess.", _citation_line(evidence="0000000000000000"))
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("did not cite the lead's evidence reference",
                      rec["unavailable_reason"])

    def test_missing_evidence_component_in_citation_is_discarded(self):
        line = f"Citation: finding={_lead()['finding_id']}"
        rec = self._triage_with("A plausible guess.", line)
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("did not cite the lead's evidence reference",
                      rec["unavailable_reason"])

    def test_lead_without_finding_id_is_discarded_without_consulting_a_provider(self):
        rec = self._triage_with("A plausible guess.", _citation_line(),
                                lead=_lead(finding_id=""))
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("cannot cite real evidence", rec["unavailable_reason"])

    def test_lead_without_evidence_is_discarded(self):
        rec = self._triage_with("A plausible guess.", _citation_line(),
                                lead=_lead(evidence=""))
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("cannot cite real evidence", rec["unavailable_reason"])

    def test_valid_citation_is_accepted_and_stripped_from_prose(self):
        lead = _lead()
        body = "Likely a debug log; check the log level first."
        rec = self._triage_with(body, _citation_line(lead), lead=lead)
        self.assertEqual(rec["hypothesis"], body)
        self.assertNotIn("Citation:", rec["hypothesis"])
        self.assertEqual(rec["citations"], {
            "finding_id": lead["finding_id"],
            "evidence": AI.evidence_ref(lead),
        })

    def test_uppercase_citation_is_accepted(self):
        lead = _lead()
        line = _citation_line(lead).upper().replace("CITATION:", "Citation:")
        rec = self._triage_with("Guess.", line, lead=lead)
        self.assertEqual(rec["hypothesis"], "Guess.")

    def test_inline_citation_is_accepted(self):
        lead = _lead()
        rec = self._triage_with(f"Guess. {_citation_line(lead)}", None, lead=lead)
        self.assertEqual(rec["hypothesis"], "Guess.")

    def test_last_citation_line_wins(self):
        lead = _lead()
        good = _citation_line(lead)
        bad = _citation_line(lead, finding="ffffffffffffffff")
        rec = self._triage_with("Guess.", f"{bad}\n{good}", lead=lead)
        self.assertEqual(rec["hypothesis"], "Guess.")
        rec = self._triage_with("Guess.", f"{good}\n{bad}", lead=lead)
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("unknown finding identifier", rec["unavailable_reason"])

    def test_only_citation_answer_is_discarded(self):
        rec = self._triage_with("", _citation_line())
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("contained only a citation line", rec["unavailable_reason"])

    def test_validation_precedes_the_prose_cap(self):
        # A long answer stays acceptable: the citation is validated on the
        # full answer, then the prose is capped, so truncation can never eat
        # a citation and turn a supported claim into an unsupported one.
        lead = _lead()
        body = "x" * 1300
        rec = self._triage_with(body, _citation_line(lead), lead=lead)
        self.assertTrue(rec["hypothesis"])
        self.assertLessEqual(len(rec["hypothesis"]), 1200)

    def test_canonical_dict_evidence_lead_is_cited(self):
        # Real report leads carry evidence as an object with a content hash;
        # the reference must come from that hash, and the prompt must show
        # the evidence text (not the dict repr).
        lead = _lead(evidence={"text": "Log line with a keyword hit",
                               "sha256": "ab" * 32, "snippet": "", "locations": []})
        prompt = AI.build_prompt(lead, cfg=_cfg())
        self.assertIn("Evidence: Log line with a keyword hit", prompt)
        self.assertIn("Evidence ref: " + ("ab" * 8), prompt)
        rec = self._triage_with("Guess.", _citation_line(lead), lead=lead)
        self.assertEqual(rec["hypothesis"], "Guess.")
        self.assertEqual(rec["citations"]["evidence"], "ab" * 8)

    def test_citation_suffix_garbage_is_discarded(self):
        lead = _lead()
        rec = self._triage_with(
            "Guess.",
            _citation_line(lead, finding=lead["finding_id"] + "ZZZ"),
            lead=lead,
        )
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("unknown finding identifier", rec["unavailable_reason"])
        rec = self._triage_with(
            "Guess.",
            _citation_line(lead, evidence=AI.evidence_ref(lead) + "-extra"),
            lead=lead,
        )
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("did not cite the lead's evidence reference",
                      rec["unavailable_reason"])

    def test_duplicate_identifiers_on_citation_line_are_discarded(self):
        lead = _lead()
        line_dup_fid = _citation_line(lead) + " finding=ffffffffffffffff"
        rec = self._triage_with("Guess.", line_dup_fid, lead=lead)
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("unknown finding identifier", rec["unavailable_reason"])
        line_dup_ev = _citation_line(lead) + " evidence=0000000000000000"
        rec = self._triage_with("Guess.", line_dup_ev, lead=lead)
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("did not cite the lead's evidence reference",
                      rec["unavailable_reason"])

    def test_word_ending_in_citation_is_not_stripped(self):
        lead = _lead()
        body = "Check the solicitation: header value first."
        rec = self._triage_with(body, _citation_line(lead), lead=lead)
        self.assertEqual(rec["hypothesis"], body)


class TestProvenance(unittest.TestCase):
    """Accepted hypotheses record provider/model/template/sanitized-prompt hash."""

    def test_provenance_fields_on_accepted_hypothesis(self):
        with exec_tempdir() as td:
            bin_path = Path(td) / "stub"
            bin_path.write_text(_provider_script("Guess.", _citation_line()),
                                encoding="utf-8")
            bin_path.chmod(bin_path.stat().st_mode | stat.S_IEXEC)
            cfg = _cfg(binary=str(bin_path))
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
                rec = AI.triage_lead(_lead(), cfg=cfg)
        prov = rec.get("provenance")
        self.assertIsInstance(prov, dict)
        self.assertEqual(prov["provider"], "local")
        self.assertEqual(prov["model"], "sec-triage")
        self.assertEqual(prov["prompt_template"], AI.PROMPT_TEMPLATE_VERSION)
        expected = hashlib.sha256(
            AI.build_prompt(_lead(), cfg=cfg).encode("utf-8")).hexdigest()
        self.assertEqual(prov["prompt_sha256"], expected)
        self.assertRegex(prov["prompt_sha256"], r"^[0-9a-f]{64}$")

    def test_provenance_names_the_remote_provider(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"

        class _Resp:
            def read(self, *a):
                return json.dumps({"response": f"Remote guess. {_citation_line()}"}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI, "_open_remote", return_value=_Resp()):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertEqual(rec["provenance"]["provider"], "remote")

    def test_unavailable_record_carries_no_provenance(self):
        cfg = _cfg(binary="/nonexistent/provider")
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertNotIn("provenance", rec)
        self.assertNotIn("citations", rec)

    def test_provenance_never_carries_the_prompt_or_a_secret(self):
        with exec_tempdir() as td:
            bin_path = Path(td) / "stub"
            bin_path.write_text(_provider_script("Guess.", _citation_line()),
                                encoding="utf-8")
            bin_path.chmod(bin_path.stat().st_mode | stat.S_IEXEC)
            cfg = _cfg(binary=str(bin_path))
            lead = _lead(evidence=f'putString("auth_token", "{MULTIWORD_SECRET}")')
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
                rec = AI.triage_lead(lead, cfg=cfg)
        prov = json.dumps(rec.get("provenance") or {})
        self.assertNotIn(MULTIWORD_SECRET, prov)
        self.assertNotIn("Evidence:", prov)


class TestResponseSecretCanaries(unittest.TestCase):
    """Post-response redaction: no secret value may survive into the appendix."""

    def test_secret_in_local_answer_body_is_redacted(self):
        with exec_tempdir() as td:
            bin_path = Path(td) / "stub"
            body = f'Token handling note: putString("auth_token", "{MULTIWORD_SECRET}")'
            bin_path.write_text(_provider_script(body, _citation_line()),
                                encoding="utf-8")
            bin_path.chmod(bin_path.stat().st_mode | stat.S_IEXEC)
            cfg = _cfg(binary=str(bin_path))
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
                rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertNotIn(MULTIWORD_SECRET, rec["hypothesis"])
        self.assertIn("[REDACTED]", rec["hypothesis"])

    def test_secret_in_remote_answer_body_is_redacted(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"

        class _Resp:
            def read(self, *a):
                body = (f'Token handling note: putString("auth_token", '
                        f'"{MULTIWORD_SECRET}"). {_citation_line()}')
                return json.dumps({"response": body}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI, "_open_remote", return_value=_Resp()):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertNotIn(MULTIWORD_SECRET, rec["hypothesis"])
        self.assertIn("[REDACTED]", rec["hypothesis"])

    def test_secret_on_the_citation_line_never_renders(self):
        # A hostile citation line carrying a secret is rejected as unexpected
        # content and stripped before rendering so the secret never appears.
        with exec_tempdir() as td:
            bin_path = Path(td) / "stub"
            line = _citation_line() + f" token={MULTIWORD_SECRET}"
            bin_path.write_text(_provider_script("Guess.", line), encoding="utf-8")
            bin_path.chmod(bin_path.stat().st_mode | stat.S_IEXEC)
            cfg = _cfg(binary=str(bin_path))
            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
                text = AI.render_appendix([_lead()], cfg=cfg)
        self.assertNotIn(MULTIWORD_SECRET, text)


class TestRemoteChatShape(unittest.TestCase):
    """OpenAI-style chat choices (choices[0].message.content) are supported."""

    def _cfg(self) -> C.Config:
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"
        return cfg

    def test_chat_message_content_is_extracted_and_cited(self):
        cfg = self._cfg()

        class _Resp:
            def read(self, *a):
                body = f"Chat-shaped hypothesis. {_citation_line()}"
                return json.dumps({"choices": [{"message": {"content": body}}]}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI, "_open_remote", return_value=_Resp()):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertIn("Chat-shaped hypothesis.", rec["hypothesis"])

    def test_hostile_message_shapes_fall_back_without_crashing(self):
        cfg = self._cfg()
        for body in (b'{"choices": [{"message": {"content": 42}}]}',
                     b'{"choices": [{"message": 5}]}',
                     b'{"choices": [{"message": {"content": null}}]}'):
            class _Resp:
                def read(self, *a):
                    return body

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                    mock.patch.object(AI, "_open_remote", return_value=_Resp()):
                rec = AI.triage_lead(_lead(), cfg=cfg)
            self.assertEqual(rec["hypothesis"], "", body)
            self.assertIn("returned no text", rec["unavailable_reason"], body)


class TestNoAuthority(unittest.TestCase):
    """AI output cannot alter the findings, score, or the JSON report.

    The markdown outside the AI subsection and the structured JSON (which has
    no AI content) must be identical with AI enabled and disabled, so no gate,
    score, or downstream consumer can observe the AI run at all.
    """

    @staticmethod
    def _normalize_volatile(md: str) -> str:
        """Mask per-run volatile header values (timestamp, run id, temp path)."""
        md = re.sub(r"\*\*Assessed:\*\* \S.*", "**Assessed:** <ts>", md)
        md = re.sub(r"\*\*Run:\*\* `run-[0-9a-f]+`", "**Run:** `<run>`", md)
        md = re.sub(r"\*\*APK:\*\* `.*/aitest\.apk`", "**APK:** `<apk>`", md)
        return md

    def test_markdown_outside_the_ai_subsection_is_unchanged(self):
        with mock.patch.dict(os.environ, {}):
            os.environ.pop(AI.EXPERIMENTAL_ENV, None)
            md_off = self._normalize_volatile(_render_report({"enabled": False}))
        td, ai_cfg = _enabled_ai_cfg()
        with td, mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            md_on = self._normalize_volatile(_render_report(ai_cfg))
        cut = md_on.find("\n### AI triage hypotheses")
        self.assertGreater(cut, 0)
        self.assertEqual(md_on[:cut].strip(), md_off.strip())

    def test_ai_subsection_carries_the_non_authoritative_note(self):
        td, ai_cfg = _enabled_ai_cfg()
        with td, mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            md_on = _render_report(ai_cfg)
        self.assertIn("non-authoritative", md_on)
        self.assertIn("cannot suppress or promote a finding", md_on)

    def test_json_report_is_identical_with_ai_enabled(self):
        with mock.patch.dict(os.environ, {}):
            os.environ.pop(AI.EXPERIMENTAL_ENV, None)
            off = json.loads(_render_report({"enabled": False}, fmt="json"))
        td, ai_cfg = _enabled_ai_cfg()
        with td, mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1"}):
            on = json.loads(_render_report(ai_cfg, fmt="json"))

        def _strip(doc: dict) -> dict:
            doc = json.loads(json.dumps(doc))  # deep copy

            def _pop(obj: Any, key: str) -> None:
                if isinstance(obj, dict):
                    obj.pop(key, None)
                    for val in obj.values():
                        _pop(val, key)
                elif isinstance(obj, list):
                    for val in obj:
                        _pop(val, key)

            def _scrub(obj: Any) -> None:
                # Mask per-run volatile values wherever they appear (the
                # random run id also renders into metadata.identity_lines).
                if isinstance(obj, dict):
                    for key, val in obj.items():
                        if isinstance(val, str):
                            obj[key] = re.sub(r"run-[0-9a-f]{8,}", "run-<run>", val)
                            obj[key] = re.sub(r"[^`]*/aitest\.apk", "<apk>", obj[key])
                        else:
                            _scrub(val)
                elif isinstance(obj, list):
                    for i, val in enumerate(obj):
                        if isinstance(val, str):
                            val = re.sub(r"run-[0-9a-f]{8,}", "run-<run>", val)
                            obj[i] = re.sub(r"[^`]*/aitest\.apk", "<apk>", val)
                        else:
                            _scrub(val)

            for key in ("generated_at", "ts", "started_at", "config_sha256"):
                _pop(doc, key)
            _scrub(doc)
            # The recorded config digest legitimately differs (the AI config
            # block differs); it is provenance about the config, not authority
            # over the findings.  The Appendix-B markdown blob is the
            # sanctioned surface the AI subsection renders into; without both,
            # the documents must match.
            doc.get("metadata", {}).pop("appendix_b", None)
            return doc

        self.assertEqual(_strip(on), _strip(off))


class TestAiGraduationHardening(unittest.TestCase):
    """Strict citation-line validation and boolean-gate hardening."""

    def test_non_bool_truthy_values_do_not_enable_gates(self):
        with mock.patch.dict(
            os.environ,
            {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"},
            clear=False,
        ):
            for bad in (1, ["yes"], {"enabled": True}, 0.5):
                self.assertFalse(AI.is_enabled({"ai": {"enabled": bad}}))
                self.assertFalse(
                    AI.allow_remote({"plugins": {"ai": {"allow_remote": bad}}})
                )

    def test_strict_citation_rejects_trailing_unexpected_tokens(self):
        lead = _lead()
        fid = lead["finding_id"]
        evref = AI.evidence_ref(lead)
        answer = f"Check log level first.\nCitation: finding={fid} evidence={evref} extra=deadbeef01234567"
        prose, reason = AI._cited_answer(answer, fid, evref)
        self.assertIsNone(prose)
        self.assertIn("unexpected content", reason)

    def test_strict_citation_accepts_reversed_order_and_trailing_period(self):
        lead = _lead()
        fid = lead["finding_id"]
        evref = AI.evidence_ref(lead)
        for line in (
            f"Citation: evidence={evref}, finding={fid}.",
            f"Citation: finding={fid},evidence={evref}",
            f"Citation: finding={fid};evidence={evref}",
            f"Citation: evidence={evref},finding={fid}",
        ):
            prose, reason = AI._cited_answer(f"Check log level first.\n{line}", fid, evref)
            self.assertEqual(prose, "Check log level first.", line)
            self.assertEqual(reason, "", line)
        bad_nl = f"Check log level first.\nCitation: finding={fid} evidence={evref}\n"
        self.assertEqual(AI._cited_answer(bad_nl, fid, evref)[0], "Check log level first.")
        # Direct regex check: trailing newline must not match \Z.
        self.assertIsNone(AI._CITATION_STRICT_LINE_RE.match(f"finding={fid} evidence={evref}\n"))
