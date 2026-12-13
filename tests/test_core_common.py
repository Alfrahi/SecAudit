"""Core library units: the common facade (config container, redaction, isolated child env, run/shell guards, slugify, mirror lists), consistent logging, and the work-directory resolvers."""

import copy
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)
import audit as A  # noqa: E402
from lib import common as C
from lib import report as R
from tests._suite_meta import _shadowed_test_methods, _suite_test_counts  # noqa: E402


class TestCommon(unittest.TestCase):
    def test_slugify(self):
        self.assertEqual(C.slugify("com.example.app-123!"), "com.example.app-123")
        self.assertEqual(C.slugify("My Test App"), "My_Test_App")

    def test_redact(self):
        sample = 'password = "SuperSecretPassword123!"'
        redacted = C.redact(sample)
        self.assertNotIn("SuperSecretPassword123!", redacted)

    def test_redact_masks_provider_api_tokens(self):
        # Native secret token shapes must never reach a report verbatim,
        # which is why the patterns live in common._redact_patterns.
        for token in ("ghp_" + "A" * 36, "github_pat_" + "B" * 22,
                      "xoxb-" + "c" * 18, "AIza" + "D" * 30):
            redacted = C.redact(token)
            self.assertIn("[REDACTED]", redacted)
            self.assertNotIn(token, redacted)

    def test_redact_masks_json_style_and_pem_secrets(self):
        """JSON key/value pairs, prefixed credentials, and PEM bodies are masked."""
        json_cases = [
            '{"api_key": "abcdef1234567890abcdef"}',
            "{'password': 'hunter2hunter2'}",
            'config: {"access_token": "eyJhbGciOiJIUzI1NiJ9"}',
            '{"client_secret": "abcdef1234567890"}',
            '  refresh_token: "abcdef1234567890abcdef"',
            '{"password": "it\'s-a-secret-value"}',
            '{"client_secret": "abc\\"def123456"}',
            'MOBSF_API_KEY=my_super_secret_mobsf_key',
            'ZAP_API_KEY = "zap-secret-token"',
            'NVD_API_KEY: \'nvd-token-123\'',
            'db_password = "it\'s-secret"',
            'secret_key = "abc\\"def123"',
            '{"db_password": "secret_db_pass"}',
            '{"secret_key": "secret_key_val"}',
            'password = "abc\'def-pass"',
            r'password = C:\secrets\path123',
            'token=abc,def123',
            'api_key: abc;def123',
        ]
        for sample in json_cases:
            out = C.redact(sample)
            self.assertIn("[REDACTED]", out, f"not redacted: {sample!r}")
            self.assertNotIn("secret_key_val", out)
            self.assertNotIn("my_super_secret", out)
            self.assertNotIn("zap-secret-token", out)
            self.assertNotIn("nvd-token-123", out)
            self.assertNotIn(r"C:\secrets\path123", out)
            self.assertNotIn("def123", out)
        pem = ("-----BEGIN RSA PRIVATE KEY-----\n"
               "MIIEowIBAAKCAQEAxyz1234567890\n"
               "-----END RSA PRIVATE KEY-----")
        out = C.redact(pem)
        self.assertIn("[REDACTED]", out)
        self.assertNotIn("MIIEowIBAAKCAQEAxyz1234567890", out)
        # the key type survives so a reader still knows what leaked
        self.assertIn("-----BEGIN RSA PRIVATE KEY-----", out)

    def test_redact_masks_escaped_json_secrets(self):
        """Credentials inside escaped JSON (a Java/Kotlin string literal) are
        masked too - the backslashes must not break the key anchor, and the
        surrounding structure must survive so the evidence stays readable."""
        wrapper = 'String k = "{\\"api_key\\": \\"top-secret-value\\"}";'
        out = C.redact(wrapper)
        self.assertIn("[REDACTED]", out)
        self.assertNotIn("top-secret-value", out)
        # structural evidence preserved (closing escaped quote and brace kept)
        self.assertIn('\\"[REDACTED]\\"}";', out)
        for sample in (
            'String b = "{\\\\"api_key\\\\": \\\\"top-secret-value\\\\"}";',
            'String s = "password=\\"hunter2secret\\"";',
            "val t = '{\"access_token\": \"tok_live_9988776655\"}'",
            ('password = "abc"'),
            ('{"api key":"top-secret-value"}'),
        ):
            red = C.redact(sample)
            self.assertIn("[REDACTED]", red, f"not redacted: {sample!r}")
        self.assertNotIn("hunter2secret", C.redact('String s = "password=\\"hunter2secret\\"";'))
        # values containing escaped quotes are still fully masked
        self.assertNotIn("def123456",
                         C.redact('{"client_secret": "abc\\"def123456"}'))
        # an unescaped string whose value holds an escaped quote must not be
        # split at the escaped quote (the strict pattern requires an escaped
        # opening quote; the greedy pattern masks the whole value)
        for sample in ('password = "abc\\" def123456"',
                       'password = "abc\\", def123456"',
                       'String k = "{\\"api_key\\": \\"abc\\\\\\" def123456\\"}";'):
            out = C.redact(sample)
            self.assertIn("[REDACTED]", out, f"not redacted: {sample!r}")
            self.assertNotIn("def123456", out)
        # single-quoted assignment values containing an escaped quote must be
        # masked in full, not split at the backslash and leaked after it
        for sample in (
            "password = 'abc\\'def-pass'",
            "db_password = 'it\\'s-secret'",
            "secret_key = 'abc\\'def123'",
        ):
            out = C.redact(sample)
            self.assertIn("[REDACTED]", out, f"not redacted: {sample!r}")
            self.assertNotIn("def-pass", out)
            self.assertNotIn("s-secret", out)
            self.assertNotIn("def123", out)

    @staticmethod
    def _child_env_report(env) -> dict:
        probe = (
            "import json, os;"
            "print(json.dumps({k: os.environ.get(k) for k in ("
            "'SECAUDIT_PLUGIN_ISOLATED', 'SAFE_CHILD_ONLY', 'MOBSF_API_KEY',"
            "'NVD_API_KEY', 'JAVA_HOME', 'HOST_MARKER')}))"
        )
        out = C.run([sys.executable, "-c", probe], env=env)
        return json.loads(out.stdout)

    def test_run_uses_isolated_child_env_verbatim(self):
        """A child_env()-built environment must not be re-merged over host secrets."""
        cfg = C.Config({"plugins": {"inherit_env": False}})
        isolated = C.child_env(cfg)
        isolated["SAFE_CHILD_ONLY"] = "1"
        with mock.patch.dict(os.environ, {"MOBSF_API_KEY": "host-secret-key",
                                          "NVD_API_KEY": "host-nvd-key"}):
            child_env = self._child_env_report(isolated)
        self.assertEqual(child_env.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
        self.assertEqual(child_env.get("SAFE_CHILD_ONLY"), "1")
        self.assertIsNone(child_env.get("MOBSF_API_KEY"))
        self.assertIsNone(child_env.get("NVD_API_KEY"))

        # A partial overlay keeps the historical overlay semantics.
        with mock.patch.dict(os.environ, {"HOST_MARKER": "1"}):
            partial_env = self._child_env_report({"JAVA_HOME": "/tmp/java"})
        self.assertEqual(partial_env.get("JAVA_HOME"), "/tmp/java")
        self.assertEqual(partial_env.get("HOST_MARKER"), "1")

    def test_redact_leaves_non_secret_json_alone(self):
        """Over-redaction is a real cost: ordinary keys keep their values."""
        for sample in ('{"app_name": "My Cool Application"}',
                       '{"count": 42, "enabled": true}',
                       '{"url": "https://example.com/api"}'):
            self.assertEqual(C.redact(sample), sample)

    def test_max_sev(self):
        self.assertEqual(C.max_sev(["info", "medium", "low"]), "medium")
        self.assertEqual(C.max_sev(["high", "critical", "medium"]), "critical")

    def test_sdk_tool_resolution(self):
        # Even if Android SDK is absent, find_sdk_tool should return None or string, not crash
        tool = C.find_sdk_tool("nonexistent_binary_xyz")
        self.assertIsNone(tool)

    def test_default_config_sets_dynamic_uninstall_after(self):
        with tempfile.TemporaryDirectory() as td:
            orig_config = copy.deepcopy(C.CONFIG)
            try:
                cfg = C.load_config(Path(td) / "missing.json")
                self.assertTrue(cfg["dynamic"]["uninstall_after"])
            finally:
                C.CONFIG.clear()
                C.CONFIG.update(orig_config)


    def test_baseline_typo_check_accepts_plugin_local_rule_ids(self):
        # Plugin-local and runtime-generated rule ids are valid baseline
        # scopes: none of them may warn as unknown.
        from lib import report_baseline as RB
        known = RB._known_rule_ids()
        valid = [
            "CAPA-NETWORK-CAPABILITY", "GHIDRA-JNI-EXPORTS", "RIZIN-CORRUPT-ELF",
            "MITM-MISSING-HSTS", "ANDROGUARD-WEAK-CERT-SIGNATURE", "SYFT-COMPONENT",
            "OBJECTION-KEYSTORE-ALIASES", "EXODUS-TRACKER", "IOS-MACHO-CLEARTEXT",
            "FLOW-CRYPTO-EXEC", "MOBSF-PERM", "R2FRIDA-RWX-MEMORY",
        ]
        self.assertEqual(C.check_rule_id_typos([{"rule_id": v} for v in valid], known), [])

    def test_baseline_typo_check_suggestions_stay_within_the_rule_family(self):
        # An unknown plugin-family id warns, but its suggestion must come
        # from its own family (a near-exact canonical match) — never a
        # cross-family lookalike; ordinary and ZAP ids keep their behavior.
        from lib import report_baseline as RB
        known = RB._known_rule_ids()
        warnings = C.check_rule_id_typos([
            {"rule_id": "GHIDRA-JNI-EXPORTZ"},
            {"rule_id": "CAPA-1"},
            {"rule_id": "IOS-KEYCHAIN-1"},
            {"rule_id": "NET-TRUST-ALLL"},
            {"rule_id": "FLOW-"},
            {"rule_id": "ZAP-X"},
        ], known)
        self.assertEqual(len(warnings), 5, warnings)
        joined = "\n".join(warnings)
        self.assertIn("unknown rule_id 'GHIDRA-JNI-EXPORTZ'; did you mean 'GHIDRA-JNI-EXPORTS'?", joined)
        capa_hint = next(w for w in warnings if "CAPA-1" in w)
        self.assertNotIn("did you mean", capa_hint)
        # The suggestion for an unknown IOS- id must be the in-family
        # near-exact match, never a cross-family lookalike (the pre-fix
        # global pool suggested DYN-IOS-KEYCHAIN here).
        ios_hint = next(w for w in warnings if "IOS-KEYCHAIN-1" in w)
        self.assertIn("did you mean 'IOS-ENT-KEYCHAIN-GROUPS'?", ios_hint)
        self.assertIn("unknown rule_id 'NET-TRUST-ALLL'; did you mean 'NET-TRUST-ALL'?", joined)
        # A degenerate dynamic-family shape (truncated FLOW-) still warns,
        # with no suggestion (the dynamic id space has no known members).
        self.assertIn("unknown rule_id 'FLOW-'", joined)
        flow_hint = next(w for w in warnings if "'FLOW-'" in w)
        self.assertNotIn("did you mean", flow_hint)
        # ZAP- ids stay exempt from the typo check entirely.
        self.assertFalse(any("ZAP-" in w for w in warnings), warnings)
        self.assertFalse("DYN-" in joined, warnings)

    def test_every_enumerable_plugin_family_has_a_harvest_source(self):
        # Each non-dynamic plugin family the typo check knows must have a
        # harvest source in report_baseline, otherwise that family's valid
        # ids warn as unknown; IOS- ids come from the MASVS taxonomy and
        # FLOW-/MOBSF- ids are runtime-generated (accepted by prefix).
        from lib import report_baseline as RB
        from lib.common import baseline as CB
        known = RB._known_rule_ids()
        self.assertTrue(any(str(k).startswith("IOS-") for k in known))
        enumerated = set(CB.PLUGIN_RULE_ID_PREFIXES) - set(CB.DYNAMIC_PLUGIN_RULE_ID_PREFIXES) - {"IOS-"}
        self.assertEqual(enumerated, {prefix for prefix, _ in RB._PLUGIN_RULE_SOURCES})
        # The harvest must actually land ids for every sourced family: if
        # the extraction regex rots or a source file goes unreadable, the
        # family silently reverts to false unknown-id warnings.
        self.addCleanup(RB._plugin_local_rule_ids.cache_clear)
        harvested = RB._plugin_local_rule_ids()
        for prefix, _ in RB._PLUGIN_RULE_SOURCES:
            self.assertTrue(any(i.startswith(prefix) for i in harvested), prefix)

    def test_every_plugin_rule_id_literal_is_known_or_dynamic(self):
        # Guardrail sweep: every uppercase-hyphenated id literal emitted
        # anywhere under audit/lib (all subpackages) and by the plugin
        # runners must be known to the baseline typo check (or belong to a
        # runtime-generated family).  This is the check that would have
        # caught the R2FRIDA- family being missing from every list; it also
        # flagged SCA-OSV as seed-only (until then covered by its lowercase
        # alias alone, now registered first-class).
        from lib import report_baseline as RB
        from lib.common import baseline as CB
        self.addCleanup(RB._plugin_local_rule_ids.cache_clear)
        known = RB._known_rule_ids()
        pattern = re.compile(r'"([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)"')
        literals: set[str] = set()
        for path in sorted(AUDIT_DIR.glob("lib/**/*.py")) + sorted(AUDIT_DIR.glob("plugins/*/runner.py")):
            # errors="ignore": the regex only needs ASCII id literals, and a
            # future non-UTF-8 source file must not turn this guardrail into
            # a decode error instead of a diagnostic failure.
            literals.update(pattern.findall(path.read_text(encoding="utf-8", errors="ignore")))
        # Non-rule-id metadata the tree legitimately carries: CWE/MASVS/
        # MASWE catalogue ids, hash/algorithm names, CycloneDX categories.
        metadata_prefixes = ("CWE-", "MASVS-", "MASWE-", "OWASP-", "SHA-", "HMACSHA-", "PACKAGE-")
        unaccounted = sorted(
            i for i in literals
            if i not in known
            and not i.startswith(CB.DYNAMIC_PLUGIN_RULE_ID_PREFIXES)
            and not i.startswith(metadata_prefixes)
        )
        self.assertEqual(unaccounted, [], unaccounted)

    def test_plugin_prefixes_agree_with_the_stage_router(self):
        # coverage_engine.rule_stage is the independent stage router: every
        # plugin-family prefix it routes must be known to the baseline typo
        # check (a family present in neither list is exactly the gap that
        # let valid plugin entries warn as unknown), and vice versa.
        from lib.common import baseline as CB
        router_src = (AUDIT_DIR / "lib" / "coverage_engine.py").read_text(encoding="utf-8")
        body = router_src[router_src.index("def rule_stage"):]
        body = body[:body.index("\ndef ")]
        routed = set(re.findall(r'"([A-Z0-9]+-)"', body))
        families = set(CB.PLUGIN_RULE_ID_PREFIXES) | set(CB.DYNAMIC_PLUGIN_RULE_ID_PREFIXES)
        # SEMGREP- routes defensively but emits no ids of its own (the
        # semgrep plugin passes the user's own rule ids through); the
        # core/DYN/ZAP/SCA families are not plugin-local.
        self.assertEqual(routed - families, {"SEMGREP-", "PACKER-", "TRACKER-", "DYN-", "ZAP-", "SCA-"})
        self.assertEqual(families - routed, {"IOS-"})

    def test_flow_shape_gate_matches_the_flowdroid_rule_regex(self):
        # The FLOW- shape gate mirrors the flowdroid plugin's own rule-id
        # regex: if the emitter tightens or loosens it, this test forces
        # the typo-check copy to follow.
        from lib.common import baseline as CB
        from lib.flowdroid_plugin import _FLOW_RULE_RE
        self.assertEqual(CB.DYNAMIC_PLUGIN_ID_SHAPES["FLOW-"], _FLOW_RULE_RE.pattern)


class TestRunShellGuard(unittest.TestCase):
    """common.run() must only ever receive an argv list."""

    def test_string_command_is_refused(self):
        with self.assertRaises(TypeError):
            C.run("echo hello")
        with self.assertRaises(TypeError):
            C.run("echo %s" % "sensitive")

    def test_list_command_still_executes(self):
        p = C.run(["echo", "hello"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("hello", p.stdout)

    def test_explicit_shell_form_works(self):
        # A shell is genuinely needed only rarely; when it is, the argv form
        # is the opt-in ("sh -c"), never a bare string.
        p = C.run(["sh", "-c", "echo hello"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("hello", p.stdout)

    def test_timeout_warning_renders_list_command(self):
        p = C.run(["sleep", "5"], timeout=1, check=False)
        self.assertEqual(p.returncode, 124)
        self.assertIn("timeout after 1s", p.stderr)

    def test_missing_binary_stops_the_heartbeat_thread(self):
        # A Popen() failure (ENOENT) must not leave the heartbeat logging for
        # the rest of the process lifetime.
        msgs: list[str] = []
        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: msgs.append(msg)):
            with self.assertRaises(FileNotFoundError):
                C.run(["/nonexistent/secaudit-tool-xyz"], timeout=600,
                      progress_interval=0.05, progress_label="dead tool")
        self.assertEqual(msgs, [], "no heartbeat may outlive a failed launch")

    def test_fine_grained_progress_interval_is_clamped(self):
        # A 1ms heartbeat would emit ~1000 log lines/second: spam, not progress.
        # The clamped floor caps it at ~20/s, so a 0.3s run logs a handful.
        msgs: list[str] = []
        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: msgs.append(msg)):
            C.run([sys.executable, "-c", "import time; time.sleep(0.3)"],
                  timeout=600, progress_interval=0.001, capture=False)
        self.assertGreaterEqual(len(msgs), 1, msgs)
        self.assertLessEqual(len(msgs), 12, f"heartbeat spam: {len(msgs)} lines")

    def test_stdin_is_detached_not_inherited(self):
        # A tool that reads stdin must get an immediate EOF (a clear failure),
        # never steal the operator's terminal or hang the stage.
        reader = ("import sys;"
                  "sys.stdout.write('read:' + sys.stdin.read())")
        p = C.run([sys.executable, "-c", reader])
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, "read:")  # EOF read as empty, no hang

    def test_capture_failure_warning_is_redacted(self):
        # The capture-failure and reader-thread warning paths log the command
        # line; a caller can put a CLI credential in argv (--nvdApiKey <key>),
        # so those paths must mask it exactly like the timeout/failure paths do.
        from lib.common.exec import _capture

        secret = "dc --nvdApiKey super-secret-nvd-key-value"
        warned: list[str] = []

        class _Broken:
            def read1(self, _n):
                raise OSError(f"boom while handling {secret}")

        with mock.patch.object(C, "warn", side_effect=warned.append):
            results: dict = {}
            _capture(_Broken(), results, "stdout", 1024, tail=False, label=secret)
        self.assertEqual(len(warned), 1)
        self.assertNotIn("super-secret-nvd-key-value", warned[0])
        self.assertIn("--nvdApiKey [REDACTED]", warned[0])
        # The retained text marks the stream as LOST, not empty.
        self.assertIn("capture of stdout failed", results["stdout"][0])

    def test_bounded_capture_retains_head_of_stdout_and_tail_of_stderr(self):
        # Direct unit-pin of the reader's byte accounting: stdout keeps the
        # deterministic head (parsers), stderr the diagnostic tail, and the
        # retained bytes are preserved exactly (plus a truncation note).
        from lib.common.exec import _pump

        data = (b"".join(bytes([c]) if c < 128 else b"?" for c in range(256))) * 8

        class _BinIO:
            def __init__(self, payload):
                self._payload = payload
                self._pos = 0

            def read1(self, n):
                chunk = self._payload[self._pos:self._pos + n]
                self._pos += len(chunk)
                return chunk

        head, trunc_h = _pump(_BinIO(data), 700, tail=False)
        self.assertTrue(trunc_h)
        self.assertTrue(head.startswith(data[:700].decode()))
        self.assertIn("output truncated at 700 bytes", head)

        tail, trunc_t = _pump(_BinIO(data), 700, tail=True)
        self.assertTrue(trunc_t)
        self.assertTrue(tail.endswith(data[-700:].decode()))
        self.assertTrue(tail.startswith("... (output truncated at 700 bytes; showing tail)"))

        # At or under the cap nothing is trimmed and no note is added.
        for tail_mode in (False, True):
            text, trunc = _pump(_BinIO(data), len(data), tail=tail_mode)
            self.assertFalse(trunc)
            self.assertEqual(text, data.decode())


class TestConfigSchemaValidation(unittest.TestCase):
    """Warn-only schema validation on config loading."""

    def test_default_config_has_zero_warnings(self):
        cfg = C.load_config()
        warnings = C.validate_config(cfg)
        self.assertEqual(warnings, [])

    def test_unknown_top_level_section_warns(self):
        cfg = {"unknown_section": {"foo": "bar"}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("unknown top-level section: 'unknown_section'" in w for w in warnings))
            mock_warn.assert_called()

    def test_unknown_subkey_warns(self):
        cfg = {"mobsf": {"enabled": True, "api_key": "secret", "typo_key": 123}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("unknown key in 'mobsf': 'api_key'" in w for w in warnings))
            self.assertTrue(any("unknown key in 'mobsf': 'typo_key'" in w for w in warnings))
            mock_warn.assert_called()

    def test_invalid_type_warns(self):
        cfg = {"mobsf": {"enabled": "not_a_bool"}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("expected bool, got str" in w for w in warnings))
            mock_warn.assert_called()

    def test_bool_for_int_warns(self):
        cfg = {"device": {"boot_timeout_sec": True}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("expected int, got bool" in w for w in warnings))
            mock_warn.assert_called()

    def test_deep_merge_non_dict_override_handled_safely(self):
        base = {"paths": {"apks": "apks"}}
        merged = C._deep_merge(base, [1, 2, 3])
        self.assertEqual(merged, base)

    def test_secrets_schema_validation_warnings(self):
        cfg = {
            "scan": {
                "secrets": {
                    "min_entropy": -1.0,
                    "min_length": 0,
                    "resource_file_max_bytes": -5,
                    "resource_total_max_bytes": "huge",
                }
            }
        }
        with mock.patch.object(C, "warn"):
            warnings = C.validate_config(cfg)
            self.assertTrue(any("scan.secrets.min_entropy must be non-negative" in w for w in warnings))
            self.assertTrue(any("scan.secrets.min_length must be at least 1" in w for w in warnings))
            self.assertTrue(any("scan.secrets.resource_file_max_bytes must be at least 1" in w for w in warnings))
            self.assertTrue(any("scan.secrets.resource_total_max_bytes expected int" in w for w in warnings))

    def test_event_cap_cross_field_relationship_is_validated(self):
        # A per-hook cap above the total cap can never bind on its own, so the
        # config must say so instead of silently clamping at runtime.
        cfg = {"dynamic": {"max_events": 100, "max_events_per_hook": 5000}}
        warnings = C.validate_config(cfg)
        self.assertTrue(
            any("max_events_per_hook (5000) is above dynamic.max_events (100)" in w
                for w in warnings),
            warnings,
        )
        # A sane pair, and a single-sided config, stay silent.
        self.assertEqual(C.validate_config(
            {"dynamic": {"max_events": 20000, "max_events_per_hook": 5000}}), [])
        self.assertEqual(C.validate_config({"dynamic": {"max_events": 100}}), [])

    def test_event_cap_bounds_are_validated_independently(self):
        for key in ("max_events", "max_events_per_hook"):
            warnings = C.validate_config({"dynamic": {key: 0}})
            self.assertTrue(any(f"dynamic.{key} must be at least 1" in w for w in warnings),
                            (key, warnings))
            warnings = C.validate_config({"dynamic": {key: 10_000_000}})
            self.assertTrue(any(f"dynamic.{key} must be at most 1000000" in w
                                for w in warnings),
                            (key, warnings))

    def test_invalid_zap_mode_warns(self):
        cfg = {"zap": {"mode": "extreme_attack"}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("invalid zap.mode" in w for w in warnings))
            mock_warn.assert_called()

    def test_invalid_zap_scope_warns(self):
        cfg = {"zap": {"scope": "target-list"}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("invalid zap.scope 'target-list'" in w for w in warnings))
            mock_warn.assert_called()

    def test_zap_scope_value_is_normalized_before_validation(self):
        self.assertEqual(C.validate_config({"zap": {"scope": " Observed "}}), [])

    def test_invalid_zap_ports_warn(self):
        cfg = {"zap": {"port": 0, "proxy_port": 70000}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("zap.port must be between 1 and 65535" in w for w in warnings))
            self.assertTrue(any("zap.proxy_port must be between 1 and 65535" in w for w in warnings))
            mock_warn.assert_called()

    def test_invalid_zap_host_warns_and_bad_port_not_copied(self):
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config({"zap": {"host": "192.168.1.50"}})
            self.assertTrue(any("invalid zap.host" in w and "loopback-only" in w for w in warnings))
            mock_warn.assert_called()
        with mock.patch.object(C, "warn"):
            self.assertTrue(any("invalid zap.host" in w for w in C.validate_config({"zap": {"host": ""}})))
            self.assertTrue(any("'zap.host' expected str" in w for w in C.validate_config({"zap": {"host": 123}})))
            self.assertTrue(any("'zap.port' expected int, got bool" in w for w in C.validate_config({"zap": {"port": True}})))
            self.assertTrue(any("'zap.proxy_port' expected int, got bool" in w for w in C.validate_config({"zap": {"proxy_port": True}})))
            self.assertTrue(any("'zap.port' expected int, got float" in w for w in C.validate_config({"zap": {"port": 9090.5}})))
        for lb in ("::1", "[::1]", "localhost"):
            self.assertEqual(C.validate_config({"zap": {"host": lb}}), [], lb)

        old_cfg = C.CONFIG
        try:
            with tempfile.TemporaryDirectory() as td:
                for raw_port, substr in (
                    (0, "zap.port must be between 1 and 65535"),
                    ("bad", "'zap.port' expected int"),
                    (True, "'zap.port' expected int, got bool"),
                ):
                    cfg_path = Path(td) / "cfg.json"
                    cfg_path.write_text(json.dumps({"zap": {"port": raw_port}}), encoding="utf-8")
                    with mock.patch.object(C, "warn") as mock_warn:
                        loaded = C.load_config(cfg_path)
                    msgs = [str(a) for call in mock_warn.call_args_list for a in call[0]]
                    self.assertTrue(any(substr in m for m in msgs), msgs)
                    self.assertFalse(any("proxy_port" in m for m in msgs), msgs)
                    self.assertEqual(loaded.get("zap.proxy_port"), 8090)
        finally:
            C.CONFIG = old_cfg

    def test_invalid_confidence_weights_warn(self):
        cfg = {"report": {"confidence_weights": {"confirmed": 1.0, "likely": "not_a_num", "invalid_band": 0.5, "potential": -0.2}}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("unknown confidence level 'invalid_band'" in w for w in warnings))
            self.assertTrue(any("expected float/int, got str" in w for w in warnings))
            self.assertTrue(any("must be between 0.0 and 1.0" in w for w in warnings))
            mock_warn.assert_called()

    def test_evidence_locations_schema_validation(self):
        cfg = {"report": {"evidence_locations": 20}}
        warnings = C.validate_config(cfg)
        self.assertEqual(warnings, [])

        for invalid_val in ("fifteen", True, False, 0, -5):
            cfg = {"report": {"evidence_locations": invalid_val}}
            with mock.patch.object(C, "warn") as mock_warn:
                warnings = C.validate_config(cfg)
                self.assertTrue(
                    any("report.evidence_locations expected positive integer" in w for w in warnings),
                    f"Expected warning for {invalid_val!r}",
                )
                mock_warn.assert_called()

    def test_inert_config_keys_warn(self):
        inert_samples = [
            ("device", "emulator_noroot", "Default"),
            ("device", "boot_timeout_sec", 180),
            ("frida", "spawn_timeout_sec", 60),
            ("tools", "jadx_gui", "tools/jadx/bin/jadx-gui"),
            ("tools", "sdkmanager", ""),
            ("zap", "use_system_ca", True),
        ]
        for sec, key, val in inert_samples:
            cfg = {sec: {key: val}}
            with mock.patch.object(C, "warn") as mock_warn:
                warnings = C.validate_config(cfg)
                expected_sub = f"'{sec}.{key}' is documented but inert"
                self.assertTrue(
                    any(expected_sub in w for w in warnings),
                    f"Expected inert warning for {sec}.{key}, got: {warnings}",
                )
                mock_warn.assert_called()

        # mobsf.container is an active config key and should not warn as inert
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config({"mobsf": {"container": "custom-container"}})
            self.assertFalse(any("is documented but inert" in w for w in warnings))


class TestWorkdirResolution(unittest.TestCase):
    """Regression tests for canonical work directory resolution."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.wd = Path(self.td.name)
        self.old_work_dir = os.environ.get("SECAUDIT_WORK_DIR")
        os.environ["SECAUDIT_WORK_DIR"] = str(self.wd)

    def tearDown(self):
        if self.old_work_dir is not None:
            os.environ["SECAUDIT_WORK_DIR"] = self.old_work_dir
        else:
            os.environ.pop("SECAUDIT_WORK_DIR", None)
        self.td.cleanup()

    def test_apk_path_marker_precedence(self):
        apk_a = self.wd / "app_alpha.apk"
        apk_a.write_bytes(b"dummy_a")
        app_dir = self.wd / "com.example.alpha"
        app_dir.mkdir(parents=True)
        (app_dir / "apk.path").write_text(str(apk_a.resolve()), encoding="utf-8")

        resolved = C.workdir_for(apk_a)
        self.assertEqual(resolved, app_dir)

    def test_cross_fixture_workdir_isolation(self):
        app_a_dir = self.wd / "com.example.alpha"
        app_a_dir.mkdir(parents=True)
        C.write_json(app_a_dir / "inventory.json", {"package": "com.example.alpha"})

        apk_b = self.wd / "beta_app.apk"
        apk_b.write_bytes(b"dummy_b")

        resolved_b = C.workdir_for(apk_b)
        self.assertNotEqual(resolved_b, app_a_dir)
        self.assertEqual(resolved_b, self.wd / "beta_app")

    def test_stem_fallback(self):
        apk = self.wd / "custom_target.apk"
        apk.write_bytes(b"dummy")
        resolved = C.workdir_for(apk)
        self.assertEqual(resolved, self.wd / "custom_target")


class TestWorkdirResolverSingle(unittest.TestCase):
    """Tests verifying single workdir resolution across path variants."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="secaudit-test-resolver-"))
        self.old_config = dict(C.CONFIG)
        C.CONFIG["paths"] = {
            "work": str(self.root / "work"),
            "reports": str(self.root / "reports"),
        }
        self.apk = self.root / "test-app.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("classes.dex", b"dummy")

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self.old_config)
        shutil.rmtree(self.root, ignore_errors=True)

    def test_relative_symlink_absolute_resolve_to_same_workdir(self):
        from lib import inventory

        symlink_apk = self.root / "symlink-app.apk"
        symlink_apk.symlink_to(self.apk)

        cwd = Path.cwd()
        rel_apk = self.apk.relative_to(cwd) if self.apk.is_relative_to(cwd) else Path(os.path.relpath(self.apk, cwd))
        inventory.inventory(rel_apk)

        resolved_workdir = C.workdir_for(self.apk)
        marker = resolved_workdir / "apk.path"
        self.assertTrue(marker.exists())
        self.assertEqual(marker.read_text(encoding="utf-8").strip(), str(self.apk.resolve()))

        dir_rel = C.workdir_for(rel_apk)
        dir_sym = C.workdir_for(symlink_apk)
        dir_abs = C.workdir_for(self.apk.resolve())
        self.assertEqual(dir_rel, resolved_workdir)
        self.assertEqual(dir_sym, resolved_workdir)
        self.assertEqual(dir_abs, resolved_workdir)


class TestWorkDirFallback(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        self.old_work = os.environ.get("SECAUDIT_WORK_DIR")
        self.old_reports = os.environ.get("SECAUDIT_REPORTS_DIR")
        self.old_fallback = dict(C._FALLBACK_DIRS)
        C._FALLBACK_DIRS.clear()

    def tearDown(self):
        C.CONFIG = self.old_config
        if self.old_work is not None:
            os.environ["SECAUDIT_WORK_DIR"] = self.old_work
        else:
            os.environ.pop("SECAUDIT_WORK_DIR", None)
        if self.old_reports is not None:
            os.environ["SECAUDIT_REPORTS_DIR"] = self.old_reports
        else:
            os.environ.pop("SECAUDIT_REPORTS_DIR", None)
        C._FALLBACK_DIRS.clear()
        C._FALLBACK_DIRS.update(self.old_fallback)

    def test_fallback_mode_0700_and_logging(self):
        with tempfile.TemporaryDirectory() as td:
            unwritable = Path(td) / "unwritable_work"
            os.environ["SECAUDIT_WORK_DIR"] = str(unwritable)
            captured_warnings = []
            with mock.patch.object(C, "_is_writable", return_value=False), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                fb = C.work_dir()
                self.assertTrue(fb.exists())
                mode = fb.stat().st_mode & 0o777
                self.assertEqual(mode, 0o700)
                self.assertTrue(any("unwritable work directory" in w and "mode 0700" in w for w in captured_warnings))

    def test_foreign_owned_preexisting_dir_refused(self):
        with tempfile.TemporaryDirectory() as td:
            foreign_dir = Path(td) / "foreign_work"
            foreign_dir.mkdir()
            os.environ["SECAUDIT_WORK_DIR"] = str(foreign_dir)

            class FakeStat:
                st_uid = (os.getuid() + 1000) if hasattr(os, "getuid") else 9999
                st_mode = 0o755

            with mock.patch("pathlib.Path.stat", return_value=FakeStat()):
                with self.assertRaises(SystemExit) as cm:
                    C.work_dir()
                self.assertEqual(cm.exception.code, 2)

    def test_root_permitted_on_foreign_dir(self):
        with tempfile.TemporaryDirectory() as td:
            foreign_dir = Path(td) / "foreign_work"
            foreign_dir.mkdir()
            os.environ["SECAUDIT_WORK_DIR"] = str(foreign_dir)

            class FakeStat:
                st_uid = 1000
                st_mode = 0o755

            with mock.patch("pathlib.Path.stat", return_value=FakeStat()), \
                 mock.patch("os.getuid", return_value=0), \
                 mock.patch.object(C, "_is_writable", return_value=True):
                wd = C.work_dir()
                self.assertEqual(wd, foreign_dir)


class TestSlugify(unittest.TestCase):
    def test_special_and_edge_cases(self):
        self.assertEqual(C.slugify(""), "_")
        self.assertEqual(C.slugify("."), "_")
        self.assertEqual(C.slugify(".."), "_")
        self.assertEqual(C.slugify("..."), "_")
        self.assertEqual(C.slugify(".hidden"), "hidden")
        self.assertEqual(C.slugify("./x"), "x")
        self.assertEqual(C.slugify("../../x"), "x")
        self.assertEqual(C.slugify("com.example.app"), "com.example.app")
        self.assertEqual(C.slugify("My Test App"), "My_Test_App")
        self.assertEqual(C.slugify("foo/bar/baz"), "foo_bar_baz")
        self.assertEqual(C.slugify("___"), "_")


class TestMirrorLists(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_hook_list_identity(self):
        from lib import dynamic as D

        cfg = C.load_config()
        config_hooks = cfg.get("frida", {}).get("hooks", [])
        self.assertEqual(config_hooks, C.DEFAULT_FRIDA_HOOKS)
        self.assertEqual(D.DEFAULT_HOOKS, C.DEFAULT_FRIDA_HOOKS)
        self.assertEqual(D.DEFAULT_HOOKS, config_hooks)

        frida_dir = C.AUDIT / "frida"
        on_disk = sorted(p.stem for p in frida_dir.glob("*.js") if p.name != "_util.js")
        self.assertEqual(sorted(C.DEFAULT_FRIDA_HOOKS), on_disk)
        self.assertEqual(sorted(D.DEFAULT_HOOKS), on_disk)

    def test_stage_artefacts_read_by_report(self):
        from lib import coverage as COV
        from lib import report as R
        import inspect

        source = inspect.getsource(R.load_findings)
        for stage, rel_path in COV.STAGE_ARTEFACTS.items():
            if stage == "inventory":
                continue
            fname = Path(rel_path).name
            self.assertIn(fname, source, f"{fname} should be referenced in load_findings")

        render_source = inspect.getsource(R.render_app)
        self.assertIn("inventory.json", render_source)

    def test_clean_preserves_all_report_artefacts(self):
        from lib import clean as CL
        from lib import coverage as COV

        preserved = set(COV.STAGE_ARTEFACTS.values()) | {"apk.path", "findings.all.json"}
        for art in preserved:
            parts = Path(art).parts
            top_dir = parts[0] if len(parts) > 1 else None
            fname = parts[-1]
            if top_dir:
                self.assertNotIn(top_dir, CL.RECLAIMABLE, f"{top_dir} should not be reclaimable")
            self.assertNotIn(fname, CL.DYNAMIC_SCRATCH, f"{fname} should not be dynamic scratch")

        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "com.example.test"
            pkg_dir.mkdir(parents=True)
            for art in preserved:
                fpath = pkg_dir / art
                fpath.parent.mkdir(parents=True, exist_ok=True)
                fpath.write_text("{}", encoding="utf-8")

            (pkg_dir / "apktool").mkdir()
            (pkg_dir / "apktool" / "temp.txt").write_text("reclaim me")
            (pkg_dir / "dynamic" / "events.json").write_text("scratch")

            CL.clean_dir(pkg_dir)

            for art in preserved:
                self.assertTrue((pkg_dir / art).exists(), f"clean deleted {art}")
            self.assertFalse((pkg_dir / "apktool").exists())
            self.assertFalse((pkg_dir / "dynamic" / "events.json").exists())

    def test_redact_rules_and_positive_exist_in_catalogue(self):
        from lib import rules_code as RC
        from lib import rules_manifest as RM
        from lib import report as R

        catalogue = (
            {r["id"] for r in RC.RULES}
            | {r["id"] for r in RC.NATIVE_RULES}
            | {r["id"] for r in RC.SMALI_RULES}
            | set(RM.MANIFEST_RULES.keys())
            | set(RC.RULE_META.keys())
        )
        for rid in RC.REDACT_RULES:
            self.assertIn(rid, catalogue, f"REDACT_RULES entry {rid} not in catalogue")
        for rid in RC.POSITIVE:
            self.assertIn(rid, catalogue, f"POSITIVE entry {rid} not in catalogue")
        for rid in R.POSITIVE_IDS:
            if not rid.startswith("DYN-"):
                self.assertIn(rid, catalogue, f"POSITIVE_IDS entry {rid} not in catalogue")

    def test_java_and_smali_cleartext_denylists_identical(self):
        from lib import rules_code as RC

        java_rule = next(r for r in RC.RULES if r["id"] == "NET-CLEARTEXT")
        smali_rule = next(r for r in RC.SMALI_RULES if r["id"] == "NET-CLEARTEXT")

        self.assertIn(RC._NET_CLEARTEXT_LOOKAHEAD, java_rule["regex"])
        self.assertIn(RC._NET_CLEARTEXT_LOOKAHEAD, smali_rule["regex"])

    def test_baseline_edge_cases(self):
        from lib import report as R

        with tempfile.TemporaryDirectory() as td:
            bpath = Path(td) / "baseline.json"
            with mock.patch.object(C, "baseline_path", return_value=bpath):
                self.assertEqual(R.load_baseline(), [])

            bpath.write_text('["not a dict"]', encoding="utf-8")
            with mock.patch.object(C, "baseline_path", return_value=bpath):
                self.assertEqual(R.load_baseline(), [])

            bpath.write_text('{"suppressions": "invalid"}', encoding="utf-8")
            with mock.patch.object(C, "baseline_path", return_value=bpath):
                self.assertEqual(R.load_baseline(), [])

            data = {
                "version": 1,
                "suppressions": [
                    {"rule_id": "CRYPTO-ECB", "package": "com.scoped.app", "reason": "legacy testing"},
                    {"rule_id": "NET-CLEARTEXT", "reason": "internal network only"},
                    "invalid-entry",
                    {"missing_rule_id": True},
                ]
            }
            C.write_json(bpath, data)
            with mock.patch.object(C, "baseline_path", return_value=bpath):
                entries = R.load_baseline()
                self.assertEqual(len(entries), 2)

                findings = [
                    {"rule_id": "CRYPTO-ECB", "title": "ECB Mode"},
                    {"rule_id": "NET-CLEARTEXT", "title": "Cleartext"},
                    {"rule_id": "UNKNOWN-RULE", "title": "Unknown"},
                ]

                R.apply_baseline(findings, package="com.other.app")
                self.assertFalse(findings[0].get("suppressed", False))
                self.assertTrue(findings[1].get("suppressed", False))
                self.assertFalse(findings[2].get("suppressed", False))

                findings[0].pop("suppressed", None)
                findings[0].pop("suppression", None)
                R.apply_baseline(findings, package="com.scoped.app")
                self.assertTrue(findings[0].get("suppressed", False))


class TestConfigObject(unittest.TestCase):
    """Configuration container tests for dot-path access, dict compatibility, and isolation."""

    def test_config_is_dict_subclass(self):
        cfg = C.Config({"key": "val"})
        self.assertIsInstance(cfg, dict)
        self.assertEqual(cfg["key"], "val")
        self.assertEqual(cfg.get("key"), "val")

    def test_config_get_dotted_path(self):
        cfg = C.Config({
            "report": {
                "evidence_locations": 15,
                "confidence_weights": {"confirmed": 1.0, "likely": 0.75},
            },
            "paths": {"work": "/custom/work"},
        })
        self.assertEqual(cfg.get("report.evidence_locations"), 15)
        self.assertEqual(cfg.get("report.confidence_weights.confirmed"), 1.0)
        self.assertEqual(cfg.get("paths.work"), "/custom/work")

    def test_config_get_dotted_path_default(self):
        cfg = C.Config({"report": {"evidence_locations": 15}})
        self.assertEqual(cfg.get("report.missing_key", "default_val"), "default_val")
        self.assertEqual(cfg.get("missing_section.missing_key", 42), 42)
        self.assertIsNone(cfg.get("missing_section.missing_key"))

    def test_config_get_iterable_path(self):
        cfg = C.Config({"report": {"evidence_locations": 15}})
        self.assertEqual(cfg.get(["report", "evidence_locations"]), 15)
        self.assertEqual(cfg.get(("report", "evidence_locations")), 15)
        self.assertEqual(cfg.get(["missing", "key"], "fallback"), "fallback")

    def test_config_get_none_value_returns_default(self):
        cfg = C.Config({"report": {"evidence_locations": None}})
        self.assertEqual(cfg.get("report.evidence_locations", 15), 15)

    def test_config_copy_is_independent(self):
        cfg = C.Config({"paths": {"work": "work1"}})
        copy_cfg = cfg.copy()
        copy_cfg["paths"]["work"] = "work2"
        self.assertEqual(cfg.get("paths.work"), "work1")
        self.assertEqual(copy_cfg.get("paths.work"), "work2")

    def test_as_config_utility(self):
        cfg = C.Config({"a": 1})
        self.assertIs(C.as_config(cfg), cfg)
        plain = {"b": 2}
        converted = C.as_config(plain)
        self.assertIsInstance(converted, C.Config)
        self.assertEqual(converted.get("b"), 2)
        from_none = C.as_config(None)
        self.assertIsInstance(from_none, C.Config)
        self.assertIs(from_none, C.CONFIG)

    def test_stage_run_accepts_explicit_config_instance(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "custom_work"
            reports = p / "custom_reports"
            work.mkdir()
            reports.mkdir()
            apk = p / "sample.apk"
            apk.write_bytes(b"PK...")
            app_work = work / "com.example.sample"
            app_work.mkdir()
            (app_work / "apk.path").write_text(str(apk))
            C.write_json(app_work / "inventory.json", {"package": "com.example.sample", "sha256": "123"})
            C.write_json(app_work / "static.json", {
                "package": "com.example.sample",
                "findings": [
                    {
                        "rule_id": "RULE-TEST",
                        "title": "Test Finding",
                        "severity": "high",
                        "confidence": "confirmed",
                        "locations": [{"file": f"com/example/Foo.java:{i}"} for i in range(1, 8)],
                    },
                    {
                        "rule_id": "RULE-TEST",
                        "title": "Test Finding",
                        "severity": "high",
                        "confidence": "confirmed",
                        "locations": [{"file": f"com/example/Bar.java:{i}"} for i in range(1, 8)],
                    },
                ],
            })

            explicit_cfg = C.Config({
                "paths": {"work": str(work), "reports": str(reports)},
                "report": {"evidence_locations": 7},
            })

            env_clean = {k: v for k, v in os.environ.items() if k not in ("SECAUDIT_WORK_DIR", "SECAUDIT_REPORTS_DIR")}
            with mock.patch.dict("os.environ", env_clean, clear=True):
                self.assertEqual(C.work_dir(cfg=explicit_cfg), work)
                self.assertEqual(C.reports_dir(cfg=explicit_cfg), reports)

                rc = R.run([apk], cfg=explicit_cfg)
                self.assertEqual(rc, 0)
                report_file = reports / "com.example.sample-report.md"
                self.assertTrue(report_file.exists())
                findings = R.load_findings(app_work.name, cfg=explicit_cfg)
                self.assertEqual(len(findings[0]["locations"]), 7)
                self.assertTrue(findings[0].get("locations_truncated"))

    def test_load_config_preserves_caller_mutations_and_returns_config(self):
        orig_config = copy.deepcopy(dict(C.CONFIG))
        try:
            C.CONFIG["caller_custom_key"] = "caller_custom_val"
            with mock.patch("lib.preflight.run", return_value=0):
                A.main(["preflight"])
            self.assertEqual(C.CONFIG.get("caller_custom_key"), "caller_custom_val")
        finally:
            C.CONFIG.clear()
            C.CONFIG.update(orig_config)

    def test_module_helpers_honor_explicit_config(self):
        from lib import device as D, frida_setup as FS, osv, zap as Z

        custom_cfg = C.Config({
            "device": {"install_flags": "-g -r -d"},
            "frida": {"checksums": {"custom-asset.xz": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
            "zap": {"mode": "protect", "port": 9999, "host": "192.168.1.100", "api_key_env": "CUSTOM_ZAP_KEY_ENV"},
            "sca": {"osv": {"enabled": False}},
        })

        # device install flags
        self.assertEqual(D.install_flags(cfg=custom_cfg), ["-g", "-r", "-d"])

        # frida setup checksums
        self.assertEqual(
            FS._configured_sha256("custom-asset.xz", cfg=custom_cfg),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )

        # zap url and mode
        self.assertEqual(Z._configured_mode(cfg=custom_cfg), "protect")
        self.assertEqual(Z._url("/version", cfg=custom_cfg), "http://192.168.1.100:9999/JSON/version")

        # osv query batch accepts custom config
        self.assertEqual(osv.query_batch([], cfg=custom_cfg), [])

    def test_doc_test_counts_match_suite(self):
        readme = (ROOT / "audit" / "README.md").read_text(encoding="utf-8")
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")

        # The documented counts are measured from the real suite at test time
        # (never hand-maintained); the baseline skip count is derived from
        # source, so the numbers stay stable under any pytest invocation.
        passed, skipped, _collected = _suite_test_counts()
        self.assertIn(f"{passed} passed, {skipped} skipped", readme)
        self.assertTrue(re.search(rf"{passed} passed,\s+{skipped} skipped", agents))
        self.assertIn("rule corpus verification", agents)
        self.assertIn("suite test coverage", agents)

    def test_no_test_method_is_shadowed(self):
        # A duplicate method name in one class silently overrides the other;
        # this runs outside the doc test so the failure names the culprit.
        self.assertEqual(_shadowed_test_methods(), [])


class TestConsistentLogging(unittest.TestCase):
    """Consistent structured logging format across levels and modules."""

    def test_all_levels_emit_expected_tags_and_streams(self):
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
             mock.patch("sys.stdout", out), \
             mock.patch("sys.stderr", err):
            C.log("starting")
            C.ok("done")
            C.warn("careful")
            C.info("note")
            C.err("boom")
        self.assertEqual(
            out.getvalue().splitlines(),
            ["[+] starting", "[ok] done", "[!] careful", "[i] note"],
        )
        self.assertEqual(err.getvalue().splitlines(), ["[x] boom"])

    def test_module_prefix_formatting(self):
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
             mock.patch("sys.stdout", out), \
             mock.patch("sys.stderr", err):
            C.log("running", module="static")
            C.err("failed", module="mobsf")
        self.assertEqual(out.getvalue().strip(), "[+] static: running")
        self.assertEqual(err.getvalue().strip(), "[x] mobsf: failed")

    def test_optional_timestamp_prefix(self):
        for truthy in ("1", "true", "yes", "on", "TRUE", "Yes"):
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": truthy}), \
                 mock.patch("sys.stdout", out):
                C.info("timed", module="static")
            self.assertRegex(out.getvalue().strip(), r"^\d{2}:\d{2}:\d{2} \[i\] static: timed$")

        for falsy in ("", "0", "false", "no", "off"):
            out_off = io.StringIO()
            with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": falsy}), \
                 mock.patch("sys.stdout", out_off):
                C.info("untimed")
            self.assertEqual(out_off.getvalue().strip(), "[i] untimed")

    def test_empty_message_and_module_sanitization(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
             mock.patch("sys.stdout", out):
            C.log("")
            C.warn("ok", module="stat\r\nic\n")
        lines = out.getvalue().splitlines()
        self.assertEqual(lines, ["[+] ", "[!] static: ok"])

    def test_message_control_chars_cannot_forge_log_lines(self):
        # APK/tool-derived text logged as a raw message must neither inject
        # terminal escapes nor forge a structured "[tag]" line: CR/LF render as
        # visible escapes and other C0 controls are neutralised.
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
             mock.patch("sys.stdout", out), \
             mock.patch("sys.stderr", err):
            C.warn("line1\n[ok] forged\r\x1b[31mred")
            C.err("multi\nline\tdetail")
        out_lines = out.getvalue().splitlines()
        self.assertEqual(len(out_lines), 1, out_lines)
        self.assertTrue(out_lines[0].startswith("[!] line1\\n[ok] forged\\r"))
        self.assertNotIn("\x1b", out.getvalue())
        self.assertIn("\\n[ok]", out.getvalue())
        self.assertEqual(err.getvalue().splitlines(), ["[x] multi\\nline\tdetail"])

    def test_emit_log_neutralises_module_control_chars(self):
        # The module prefix follows the same neutralisation as the message:
        # CR/LF removed, other C0 controls (incl. ANSI escapes) dropped.
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
             mock.patch("sys.stdout", out):
            C.info("x", module="sta\x1b[31mtic")
            C.info("y", module="stat\r\nic")
        self.assertEqual(out.getvalue().splitlines(),
                         ["[i] static: x", "[i] static: y"])

    def test_write_json_sort_keys_is_byte_deterministic(self):
        # Trend artefacts (compare diffs) embed dict order from an earlier read;
        # sort_keys restores byte-stable output for them.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "d.json"
            C.write_json(p, {"b": 1, "a": 2}, sort_keys=True)
            self.assertEqual(p.read_text(encoding="utf-8"), '{\n  "a": 2,\n  "b": 1\n}')
            C.write_json(p, {"b": 1, "a": 2})
            self.assertEqual(p.read_text(encoding="utf-8"), '{\n  "b": 1,\n  "a": 2\n}')

    def test_die_routes_through_err_format(self):
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
             mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                C.die("bad input", code=3)
        self.assertEqual(cm.exception.code, 3)
        self.assertEqual(err.getvalue().strip(), "[x] FATAL: bad input")


class TestSortingHelpers(unittest.TestCase):
    def test_finding_sort_key_orders_severity_confidence_rule_location(self):
        items = [
            {"rule_id": "Z-LOW", "severity": "low", "confidence": "confirmed", "location": "Z.java:1"},
            {"rule_id": "A-CRIT-POT", "severity": "critical", "confidence": "potential", "location": "A.java:2"},
            {"rule_id": "B-CRIT-LIK", "severity": "critical", "confidence": "likely", "location": "B.java:1"},
            {"rule_id": "C-CRIT-CONF", "severity": "critical", "confidence": "confirmed", "location": "C.java:9"},
            {"rule_id": "C-CRIT-CONF", "severity": "critical", "confidence": "confirmed", "location": "C.java:2"},
            {"rule_id": "INFO-POS", "severity": "info", "confidence": "confirmed", "location": "P.java:1"},
        ]
        ordered = sorted(items, key=C.finding_sort_key)
        self.assertEqual(
            [(i["rule_id"], i["location"]) for i in ordered],
            [
                ("C-CRIT-CONF", "C.java:2"),
                ("C-CRIT-CONF", "C.java:9"),
                ("B-CRIT-LIK", "B.java:1"),
                ("A-CRIT-POT", "A.java:2"),
                ("Z-LOW", "Z.java:1"),
                ("INFO-POS", "P.java:1"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
