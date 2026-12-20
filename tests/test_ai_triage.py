"""Tests for the optional experimental AI triage module.

Covers the double gates (config + env; remote double gate), redaction-before-
prompt (multi-word secrets masked), the deterministic fallback, the Appendix-B
confinement with [AI HYPOTHESIS] labelling, and the no-authority guarantee
(findings untouched, output byte-identical when disabled).
"""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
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

    def test_prompt_contains_rule_context(self):
        prompt = AI.build_prompt(_lead(), cfg=_cfg())
        self.assertIn("LOG-SENSITIVE", prompt)
        self.assertIn("Rule:", prompt)


_FAKE_OLLAMA = '''#!/usr/bin/env python3
"""Fake local provider: echoes a deterministic hypothesis to stdout."""
import sys

prompt = sys.stdin.read()
if "Log line" in prompt:
    print("Likely a debug log of a request identifier; check the log level and "
          "whether the value is a session token. False positive if the keyword "
          "hit is on a non-sensitive enum name.")
else:
    print("Insufficient context; verify the cited line manually.")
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


class TestReportIntegration(unittest.TestCase):
    """The Appendix-B hook: byte-identical when disabled, labelled when enabled."""

    def _render(self, ai_cfg: dict | None, include_potential: bool = False) -> str:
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
                                   fmt="markdown")
            return res.path.read_text(encoding="utf-8")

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
                return json.dumps({"response": "Hypothesis from remote."}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI.urllib.request, "urlopen", return_value=_Resp()) as mocked:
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
                return json.dumps({"response": "ok"}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI.urllib.request, "urlopen", return_value=_Resp()) as mocked:
            AI.triage_lead(secret_lead, cfg=cfg)
        sent = mocked.call_args[0][0].data.decode()
        self.assertNotIn(MULTIWORD_SECRET, sent)
        self.assertIn("[REDACTED]", sent)
        # TLS verification context is passed explicitly for https endpoints.
        self.assertIsNotNone(mocked.call_args.kwargs.get("context"))

    def test_plaintext_remote_is_refused(self):
        cfg = _cfg()
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "http://api.example.invalid/v1"
        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertEqual(rec["hypothesis"], "")
        self.assertIn("https required", rec["unavailable_reason"])

    def test_loopback_http_is_allowed(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "http://127.0.0.1:11434/api/generate"

        class _Resp:
            def read(self, *a):
                return json.dumps({"response": "loopback hypothesis"}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI.urllib.request, "urlopen", return_value=_Resp()) as mocked:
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
                mock.patch.object(AI.urllib.request, "urlopen", return_value=_Resp()):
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
                    mock.patch.object(AI.urllib.request, "urlopen", return_value=_Resp()):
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
                    mock.patch.object(AI.urllib.request, "urlopen", return_value=_Resp()):
                rec = AI.triage_lead(_lead(), cfg=cfg)
            self.assertEqual(rec["hypothesis"], "", body)
            self.assertIn("returned no text", rec["unavailable_reason"], body)

    def test_remote_choices_text_is_still_extracted(self):
        cfg = _cfg(binary="/nonexistent/provider")
        cfg["plugins"]["ai"]["allow_remote"] = True
        cfg["ai"]["endpoint"] = "https://api.example.invalid/v1"

        class _Resp:
            def read(self, *a):
                return b'{"choices": [{"text": "hypothesis via choices"}]}'

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.dict(os.environ, {AI.EXPERIMENTAL_ENV: "1", AI.REMOTE_ENV: "1"}), \
                mock.patch.object(AI.urllib.request, "urlopen", return_value=_Resp()):
            rec = AI.triage_lead(_lead(), cfg=cfg)
        self.assertIn("hypothesis via choices", rec["hypothesis"])
