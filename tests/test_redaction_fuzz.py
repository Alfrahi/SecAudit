"""Property/fuzz tests for redaction across all secret shapes and output paths."""
import copy
import json
import os
import random
import string
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C
from lib import coverage_engine as CE
from lib import dynamic as D
from lib import inventory as INV
from lib import mobsf as M
from lib import report as R
from lib import sca as SCA
from lib import schema as SC
from lib import static as S
from lib import zap as Z


class TestRedactionValueShapes(unittest.TestCase):
    """Exhaustive matrix of secret value shapes - every variant must be masked."""

    def test_putString_quoted_multiword(self):
        """putString with multi-word quoted literal."""
        self.assertIn('[REDACTED]', C.redact('ed.putString("token", "multi word secret")'))
        self.assertIn('[REDACTED]', C.redact("ed.putString('token', 'multi word secret')"))
        self.assertIn('[REDACTED]', C.redact('prefs.edit().putString("auth_token", "my secret value here").apply();'))

    def test_putString_quoted_singleword(self):
        """putString with single-word quoted literal."""
        self.assertIn('[REDACTED]', C.redact('ed.putString("token", "singleword")'))
        self.assertIn('[REDACTED]', C.redact("ed.putString('token', 'singleword')"))

    def test_putString_unquoted_variable(self):
        """putString with unquoted variable/expression value."""
        self.assertIn('[REDACTED]', C.redact('ed.putString("token", tokenVariable)'))
        self.assertIn('[REDACTED]', C.redact('ed.putString("pwd", somePassword)'))

    def test_putString_expression_values(self):
        """The whole value argument is masked, including nested calls and
        concatenated literals (previously only the first token was masked)."""
        samples = [
            'ed.putString("token", getToken())',
            'ed.putString("token", token + suffix)',
            'ed.putString("token", new String("literal secret"))',
            'ed.putString("token", String.format("%s", "my secret value"))',
            'ed.putString("token", "secret1" + "secret2")',
            'ed.putString("token", "a" + "b" + "c")',
        ]
        for s in samples:
            out = C.redact(s)
            self.assertIn('[REDACTED]', out, s)
            self.assertNotIn('secret', out, s)
            self.assertNotIn('literal', out, s)

    def test_putString_receiverless_call(self):
        """A snippet that starts at the method name is still redacted."""
        out = C.redact('putString("token", "secretvalue")')
        self.assertIn('[REDACTED]', out)
        self.assertNotIn('secretvalue', out)

    def test_putString_other_sinks(self):
        """putInt/putLong/putStringSet and friends mask their value argument."""
        for s in (
            'ed.putInt("pin", 123456)',
            'ed.putLong("token", 9876543210L)',
            'ed.putStringSet("tokens", values)',
            'ed.putBytes("api_key", keyBytes)',
        ):
            out = C.redact(s)
            self.assertIn('[REDACTED]', out, s)

    def test_putString_escaped_quotes_in_value(self):
        """putString with escaped quotes inside the value."""
        self.assertIn('[REDACTED]', C.redact('ed.putString("token", "value with \\"embedded\\" quotes")'))

    def test_putString_chained_calls(self):
        """Chained putString calls."""
        self.assertIn('[REDACTED]', C.redact('ed.putString("token", "secret1").putString("password", "secret2")'))

    def test_putString_various_key_names(self):
        """Various secret key name patterns should all trigger redaction."""
        key_names = [
            "token", "password", "pwd", "passwd", "secret", "pin", "otp", "cvv",
            "card", "account", "credential", "api_key", "apikey", "auth_token",
            "access_token", "refresh_token", "client_secret", "bearer",
            "private_key", "encryption_key", "db_password", "jwt", "session_id",
            "passcode", "cookie", "signature",
        ]
        for key in key_names:
            out = C.redact(f'ed.putString("{key}", "opaque secret value")')
            self.assertIn('[REDACTED]', out, f"key {key!r} not redacted: {out!r}")
            self.assertNotIn('opaque secret value', out, key)

    def test_putString_non_secret_keys_preserved(self):
        """Non-secret key names must not trigger redaction."""
        safe_keys = ["content_type", "user_name", "display_name", "preference", "setting"]
        for key in safe_keys:
            out = C.redact(f'ed.putString("{key}", "not a secret")')
            self.assertNotIn('[REDACTED]', out, f"safe key {key!r} incorrectly redacted: {out!r}")

    def test_setPrimaryClip_quoted_multiword(self):
        """Clipboard writes with multi-word quoted literal."""
        self.assertIn('[REDACTED]', C.redact('ClipData.newPlainText("label", "multi word secret")'))

    def test_setPrimaryClip_unquoted_variable(self):
        """Clipboard writes with unquoted variable."""
        self.assertIn('[REDACTED]', C.redact('ClipData.newPlainText("label", tokenVariable)'))

    def test_clipdata_label_with_comma(self):
        """A comma inside the label must not split the arguments."""
        for s in (
            'ClipData.newPlainText("a,b", "secret value")',
            'ClipData.newPlainText(fmt("a","b"), "secret value")',
        ):
            out = C.redact(s)
            self.assertIn('[REDACTED]', out, s)
            self.assertNotIn('secret value', out, s)

    def test_clipdata_other_constructors(self):
        """Other ClipData constructors mask their copied value/URI."""
        for s in (
            'ClipData.newUri(resolver, "label", uriWithSecret)',
            'ClipData.newRawUri("label", uriWithSecret)',
            'ClipData.newHtmlText("label", "text secret", "html secret")',
            'ClipData.newIntent("label", intentWithSecret)',
        ):
            out = C.redact(s)
            self.assertIn('[REDACTED]', out, s)
            self.assertNotIn('secret', out.lower(), s)

    def test_json_quoted_values(self):
        """JSON key/value pairs with quoted values."""
        self.assertIn('[REDACTED]', C.redact('{"password": "multi word secret"}'))
        self.assertIn('[REDACTED]', C.redact('{"api_key": "secret with spaces"}'))
        self.assertIn('[REDACTED]', C.redact('{"client_secret": "abc def ghi"}'))
        # nested
        self.assertIn('[REDACTED]', C.redact('{"auth": {"token": "multi word secret"}}'))

    def test_json_single_quoted(self):
        """JSON-like with single quotes."""
        self.assertIn('[REDACTED]', C.redact("{'password': 'multi word secret'}"))

    def test_xml_resource_content(self):
        """XML string resource element content."""
        self.assertIn('[REDACTED]', C.redact('<string name="password">multi word secret</string>'))
        self.assertIn('[REDACTED]', C.redact('<string name="pwd">top secret</string>'))

    def test_xml_attribute_value(self):
        """XML attribute with secret value."""
        self.assertIn('[REDACTED]', C.redact('<string name="password" value="multi word secret"/>'))
        self.assertIn('[REDACTED]', C.redact('<item name="password">multi word secret</item>'))

    def test_pem_private_key(self):
        """PEM private key blocks fully masked."""
        pem = ("-----BEGIN RSA PRIVATE KEY-----\n"
               "MIIEowIBAAKCAQEAxyz1234567890\n"
               "-----END RSA PRIVATE KEY-----")
        out = C.redact(pem)
        self.assertIn('[REDACTED]', out)
        self.assertIn('-----BEGIN RSA PRIVATE KEY-----', out)
        self.assertIn('-----END RSA PRIVATE KEY-----', out)
        self.assertNotIn('MIIEowIBAAKCAQEAxyz1234567890', out)

    def test_secretkeyspec_constructor(self):
        """SecretKeySpec with string literal."""
        self.assertIn('[REDACTED]', C.redact('new SecretKeySpec("hardcodedkey123", "AES")'))

    def test_secretkeyspec_byte_array(self):
        """SecretKeySpec with byte array literal."""
        self.assertIn('[REDACTED]', C.redact('new SecretKeySpec(new byte[]{1,2,3,4,5}, "AES")'))

    def test_stripe_keys(self):
        """Stripe API keys keep prefix (first 4 chars of key)."""
        self.assertEqual(C.redact('sk_live_abcd12345678901234'), 'sk_live_abcd[REDACTED]')
        self.assertEqual(C.redact('pk_live_abcd12345678901234'), 'pk_live_abcd[REDACTED]')

    def test_aws_keys(self):
        """AWS access keys."""
        self.assertEqual(C.redact('AKIAIOSFODNN7EXAMPLE'), 'AKIA[REDACTED]')

    def test_google_api_keys(self):
        """Google API keys keep AIza prefix."""
        self.assertEqual(C.redact('AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz12345678'), 'AIza[REDACTED]')

    def test_github_tokens(self):
        """GitHub tokens keep prefix."""
        self.assertEqual(C.redact('ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890'), 'ghp_[REDACTED]')
        self.assertEqual(C.redact('github_pat_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890'), 'github_pat_[REDACTED]')

    def test_slack_tokens(self):
        """Slack tokens keep prefix."""
        self.assertEqual(C.redact('xoxb-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890'), 'xoxb-[REDACTED]')

    def test_jwt_tokens(self):
        """JWT tokens fully masked."""
        self.assertEqual(C.redact('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'), '[REDACTED_JWT]')

    def test_slack_webhook_urls(self):
        """Slack webhook URLs masked."""
        self.assertIn('[REDACTED]', C.redact('https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX'))

    def test_bearer_tokens(self):
        """Bearer tokens are masked whole, including base64 padding/specials."""
        for token in (
            "AbCdEf12+GhIjKlMn==",
            "abcdefghijklmnop",
            "dXNlcjpwYXNzd29yZA==",
            "abcdefghijklmnopqrstuvwxyz123456",
        ):
            out = C.redact(f"Authorization: Bearer {token}")
            self.assertIn('[REDACTED]', out, token)
            self.assertNotIn(token, out, token)
        self.assertIn('[REDACTED]', C.redact('bearer secret123'))

    def test_bearer_prose_is_preserved(self):
        """The bearer pattern must not swallow following prose or lines."""
        for prose in (
            "The server expects a Bearer token in the Authorization header.",
            "The Bearer scheme is described in RFC 6750.",
        ):
            self.assertEqual(C.redact(prose), prose)
        multi = "Authorization: Bearer abcdef123456\nGET /api/v1/users HTTP/1.1"
        out = C.redact(multi)
        self.assertIn('[REDACTED]', out)
        self.assertIn('\nGET /api/v1/users HTTP/1.1', out)

    def test_basic_auth_credentials(self):
        """Basic credentials are masked; ordinary prose about Basic is not."""
        token = "dXNlcjpwYXNzd29yZA=="
        out = C.redact(f"Authorization: Basic {token}")
        self.assertIn('[REDACTED]', out)
        self.assertNotIn(token, out)
        prose = "Basic authentication is not enough."
        self.assertEqual(C.redact(prose), prose)

    def test_generic_long_token_near_bearer(self):
        """Generic long token near bearer auth."""
        self.assertIn('[REDACTED]', C.redact('Bearer abcdefghijklmnopqrstuvwxyz123456'))

    def test_escaped_json_in_java_string(self):
        """Escaped JSON inside a Java/Kotlin string literal."""
        wrapper = 'String k = "{\\"api_key\\": \\"multi word secret\\"}";'
        out = C.redact(wrapper)
        self.assertIn('[REDACTED]', out)
        # Structure preserved
        self.assertIn('\\"[REDACTED]\\"}";', out)

    def test_unquoted_assignment(self):
        """Unquoted assignment: key = value"""
        self.assertIn('[REDACTED]', C.redact('password = secretvalue'))
        self.assertIn('[REDACTED]', C.redact('api_key = abcdef123456'))
        self.assertIn('[REDACTED]', C.redact('secret= multiwordsecret'))


class TestRedactionIntegration(unittest.TestCase):
    """Redaction must hold through every output path."""

    def test_render_markdown_redacts(self):
        """Markdown report redacts findings."""
        findings = [{
            "rule_id": "TEST",
            "title": "Test",
            "severity": "high",
            "masvs": "MASVS-CODE-1",
            "confidence": "confirmed",
            "evidence": 'ed.putString("token", "multi word secret")',
            "location": "Test.java:10",
        }]
        # render_markdown uses the context's "findings" key which should contain
        # pre-rendered finding blocks (as done by render_app). We simulate that.
        rendered_block = R._block(findings[0], 1)
        ctx = {"pkg": "test", "version": "1.0", "apk": "test.apk", "sha": "x", "ts": "now",
               "sev_table": "| high | 1 |", "score": 50, "rating": "poor",
               "coverage": "", "coverage_notes": "", "framework": "",
               "framework_limit": "", "findings": rendered_block, "third_party": "",
               "third_party_limit": "", "suppressed": "", "suppressed_findings": [],
               "potential_leads": [], "arbitration_section": "", "sbom_section": "",
               "honesty_note": "", "appendix_b": "", "engagement": "",
               "masvs_table": "", "positives": ""}
        out = R.render(findings, "markdown", context=ctx)
        self.assertIn('[REDACTED]', out)
        self.assertNotIn('multi word secret', out)

    def test_render_json_redacts(self):
        """JSON report redacts findings."""
        findings = [{
            "rule_id": "TEST",
            "title": "Test",
            "severity": "high",
            "masvs": "MASVS-CODE-1",
            "confidence": "confirmed",
            "evidence": 'ed.putString("token", "multi word secret")',
        }]
        out = R.render(findings, "json")
        data = json.loads(out)
        self.assertIn('[REDACTED]', data["findings"][0]["evidence"])
        self.assertNotIn('multi word secret', data["findings"][0]["evidence"])

    def test_render_sarif_redacts(self):
        """SARIF report redacts findings."""
        findings = [{
            "rule_id": "TEST",
            "title": "Test",
            "severity": "high",
            "masvs": "MASVS-CODE-1",
            "confidence": "confirmed",
            "evidence": 'ed.putString("token", "multi word secret")',
            "location": "Test.java:10",
        }]
        out = R.render(findings, "sarif")
        data = json.loads(out)
        # SARIF message text should be redacted
        msg = data["runs"][0]["results"][0]["message"]["text"]
        self.assertIn('[REDACTED]', msg)
        self.assertNotIn('multi word secret', msg)

    def test_render_html_redacts(self):
        """HTML report redacts findings."""
        findings = [{
            "rule_id": "TEST",
            "title": "Test",
            "severity": "high",
            "masvs": "MASVS-CODE-1",
            "confidence": "confirmed",
            "evidence": 'ed.putString("token", "multi word secret")',
            "location": "Test.java:10",
        }]
        rendered_block = R._block(findings[0], 1)
        ctx = {"pkg": "test", "version": "1.0", "apk": "test.apk", "sha": "x", "ts": "now",
               "sev_table": "", "score": 50, "rating": "poor",
               "coverage": "", "coverage_notes": "", "framework": "",
               "framework_limit": "", "findings": rendered_block, "third_party": "",
               "third_party_limit": "", "suppressed": "", "suppressed_findings": [],
               "potential_leads": [], "arbitration_section": "", "sbom_section": "",
               "honesty_note": "", "appendix_b": "", "engagement": "",
               "masvs_table": "", "positives": ""}
        out = R.render(findings, "html", context=ctx)
        self.assertIn('[REDACTED]', out)
        self.assertNotIn('multi word secret', out)

    def test_findings_all_json_redacted(self):
        """findings.all.json written by render_app is redacted on disk."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_work = work / "com.test"
            app_work.mkdir()
            apk = p / "test.apk"
            apk.write_bytes(b"PK")
            (app_work / "apk.path").write_text(str(apk))
            C.write_json(app_work / "inventory.json", {"package": "com.test", "sha256": "abc"})
            C.write_json(app_work / "static.json", {
                "package": "com.test",
                "findings": [{
                    "rule_id": "STORE-PLAINTEXT",
                    "title": "Hardcoded secret",
                    "severity": "high",
                    "masvs": "MASVS-STORAGE-1",
                    "confidence": "confirmed",
                    "evidence": 'ed.putString("token", "multi word secret")',
                    "location": "A.java:1",
                }],
            })
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            R.render_app(apk, cfg=cfg)
            text = (app_work / "findings.all.json").read_text(encoding="utf-8")
            self.assertIn('[REDACTED]', text)
            self.assertNotIn('multi word secret', text)

    def _secret_report(self) -> dict:
        return {
            "code_analysis": {
                "findings": {
                    "hardcoded_secret": {
                        "metadata": {
                            "severity": "high",
                            "description": 'Secret found: ed.putString("token", "multi word secret")',
                        },
                        "files": {"Test.java": "10"},
                    }
                }
            }
        }

    def test_mobsf_raw_json_redacted(self):
        """_redact_payload masks the raw MobSF report payload."""
        redacted = M._redact_payload(self._secret_report())
        desc = redacted["code_analysis"]["findings"]["hardcoded_secret"]["metadata"]["description"]
        self.assertIn('[REDACTED]', desc)
        self.assertNotIn('multi word secret', desc)
        findings = M._normalise(self._secret_report())
        rendered = R.redact_finding(findings[0])
        self.assertIn('[REDACTED]', rendered["evidence"])
        self.assertNotIn('multi word secret', rendered["evidence"])

    def test_mobsf_artefacts_redacted_on_disk(self):
        """mobsf.run() writes both mobsf_raw.json and mobsf.json redacted."""
        rep = self._secret_report()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            apk = td / "app.apk"
            apk.write_bytes(b"PK")
            base = td / "work" / "com.test"
            cfg = C.Config({"mobsf": {"enabled": True, "api_url": "http://127.0.0.1:8000"}})
            with mock.patch.object(M, "_api", return_value=("http://x", {"Authorization": "k"})), \
                 mock.patch.object(M, "_api_status", return_value=200), \
                 mock.patch.object(M, "_upload", return_value="h" * 32), \
                 mock.patch.object(M, "_scan", return_value=True), \
                 mock.patch.object(M, "_report", return_value=rep), \
                 mock.patch.object(M.C, "workdir_for", return_value=base):
                self.assertEqual(M.run([apk], cfg=cfg), 0)
            for name in ("mobsf_raw.json", "mobsf.json"):
                text = (base / name).read_text(encoding="utf-8")
                self.assertIn('[REDACTED]', text, name)
                self.assertNotIn('multi word secret', text, name)


class TestRedactionIdempotent(unittest.TestCase):
    """Redaction is idempotent - running twice yields same result."""

    def test_idempotent(self):
        samples = [
            'putString("token", "multi word secret")',
            '{"password": "secret with spaces"}',
            '<string name="pwd">top secret</string>',
            'sk_live_abcd12345678901234',
            'credentials AKIAIOSFODNN7EXAMPLE / '
            'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        ]
        for s in samples:
            once = C.redact(s)
            twice = C.redact(once)
            self.assertEqual(once, twice, f"idempotence failed for {s!r}: {once!r} != {twice!r}")


class TestRedactionEdgeCases(unittest.TestCase):
    """Edge-case behavior, precision boundaries, and backtracking resilience."""

    def test_none_and_empty_string_handled_safely(self):
        self.assertIsNone(C.redact(None))
        self.assertEqual(C.redact(""), "")

    def test_unicode_secret_values_redacted(self):
        cases = [
            ('{"api_key": "cléf-secrète-🔑"}', "cléf-secrète-🔑"),
            ('password = "pässwörd-秘密-123"', "pässwörd-秘密-123"),
            ('ed.putString("token", "jeton-秘密-123")', "jeton-秘密-123"),
        ]
        for raw, secret in cases:
            out = C.redact(raw)
            self.assertIn("[REDACTED]", out, raw)
            self.assertNotIn(secret, out, raw)

    def test_multiple_pems_and_crlf_preserve_surrounding_text(self):
        pem_pair = (
            "-----BEGIN RSA PRIVATE KEY-----\r\n"
            "MIIEowIBAAKCAQEA111\r\n"
            "-----END RSA PRIVATE KEY-----\r\n"
            "INTERMEDIATE_SAFE_MARKER\r\n"
            "-----BEGIN EC PRIVATE KEY-----\r\n"
            "MHcCAQEEI222\r\n"
            "-----END EC PRIVATE KEY-----"
        )
        out = C.redact(pem_pair)
        self.assertNotIn("MIIEowIBAAKCAQEA111", out)
        self.assertNotIn("MHcCAQEEI222", out)
        self.assertIn("INTERMEDIATE_SAFE_MARKER", out)
        self.assertEqual(out.count("[REDACTED]"), 2)

    def test_multiple_json_secrets_preserve_valid_json(self):
        raw = '{"password": "first secret", "token": "second secret", "user": "alice"}'
        out = C.redact(raw)
        parsed = json.loads(out)
        self.assertEqual(parsed["password"], "[REDACTED]")
        self.assertEqual(parsed["token"], "[REDACTED]")
        self.assertEqual(parsed["user"], "alice")

    def test_xml_namespaced_attributes_and_minimum_length_threshold(self):
        xml_attr = '<item android:name="api_key" android:value="secret123"/>'
        out_attr = C.redact(xml_attr)
        self.assertIn("[REDACTED]", out_attr)
        self.assertNotIn("secret123", out_attr)

        # XML patterns intentionally require >=4 chars to avoid masking short placeholders (e.g. N/A).
        xml_4 = '<string name="api_key">abcd</string>'
        self.assertIn("[REDACTED]", C.redact(xml_4))

        xml_short = '<string name="api_key">abc</string>'
        self.assertEqual(C.redact(xml_short), xml_short)

    def test_cli_flag_and_query_string_boundaries(self):
        out_q = C.redact("https://api.example.com/v1?api_key=querySecret99")
        self.assertIn("[REDACTED]", out_q)
        self.assertNotIn("querySecret99", out_q)

        for cmd in (
            'tool --nvdApiKey secretVal123 --format json',
            'tool --nvdApiKey=secretVal123 --ok',
            'tool --password=secretVal123 --ok',
            'tool --token="quoted secret val" --ok',
            "tool --secret 'single quoted val' --ok",
        ):
            out = C.redact(cmd)
            self.assertIn("[REDACTED]", out, cmd)
            self.assertIn("--ok" if "--ok" in cmd else "--format json", out, cmd)
            self.assertNotIn("secretVal123", out)
            self.assertNotIn("quoted secret val", out)
            self.assertNotIn("single quoted val", out)

        flag_without_val = "tool --password --other-flag"
        self.assertEqual(C.redact(flag_without_val), flag_without_val)

    def test_redact_finding_handles_nested_structures_and_non_strings(self):
        finding = {
            "rule_id": "TEST-1",
            "severity": "high",
            "count": 3,
            "verified": False,
            "optional": None,
            "evidence": 'password="top secret value"',
            "extra": {
                "notes": ['{"token": "nested-token-val"}', 42, None],
                "ok": "safe text",
            },
        }
        snapshot = copy.deepcopy(finding)
        redacted = R.redact_finding(finding)
        self.assertEqual(finding, snapshot)
        self.assertEqual(redacted["count"], 3)
        self.assertFalse(redacted["verified"])
        self.assertIsNone(redacted["optional"])
        self.assertNotIn("top secret value", redacted["evidence"])
        self.assertNotIn("nested-token-val", redacted["extra"]["notes"][0])
        self.assertEqual(redacted["extra"]["ok"], "safe text")
        self.assertEqual(redacted, R.redact_finding(redacted))

    def test_long_adversarial_inputs_complete_without_backtracking_stall(self):
        inputs = [
            "a" * 50000,
            'password="' + ("a" * 10000),
            'ed.putString("token", ' + ("(" * 25) + ("a" * 500),
            '\\"api_key\\": \\"' + ("\\\\" * 500),
            # paired-id scans: many unpaired runs, many unpaired ids, many
            # pairs, and an id facing a base64 wall beyond the pairing window
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY " * 3000,
            "AKIAIOSFODNN7EXAMPLE " * 3000,
            "AKIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY " * 2000,
            "AKIAIOSFODNN7EXAMPLE " + "a" * 100000,
            "key" + "_" * 50000,
            "password_" * 5000,
            "api_key_" * 5000,
            "a_b_" * 12000,
            "api_key" + "_" * 50000 + "=",
            ".field public static final " + "A_" * 20000 + ':Ljava/lang/String; = "x"',
            # backslash runs targeting escaped-JSON and quoted assignment patterns
            "\\" * 2000 + 'api_key=' + "\\" * 2000 + 'x',
            'api_key' + "\\" * 2000 + ':' + "\\" * 2000 + '"x"',
            r'\"api_key\"=' + "\\" * 2000 + r'\"secret\"',
            r'\"api_key\": \"' + "\\" * 2000 + 'a',
            'api_key="' + "\\" * 2000 + '"',
        ]
        for sample in inputs:
            t0 = time.monotonic()
            _ = C.redact(sample)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 5.0, f"redaction took {elapsed:.2f}s for {len(sample)}-char input")

        prefixed = "password_" * 5000 + 'api_key = "SECRET_CANARY_123"'
        t0 = time.monotonic()
        out = C.redact(prefixed)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0)
        self.assertNotIn("SECRET_CANARY_123", out)
        self.assertIn("[REDACTED]", out)

    def test_camelcase_and_pascalcase_keys_redacted(self):
        cases = [
            ('googleApiKey = "SECRET_CAMEL_1"', "SECRET_CAMEL_1"),
            ('GoogleApiKey = "SECRET_CAMEL_2"', "SECRET_CAMEL_2"),
            ('{"myApiKey": "SECRET_CAMEL_3"}', "SECRET_CAMEL_3"),
            ('{"awsSecretKey": "SECRET_CAMEL_4"}', "SECRET_CAMEL_4"),
            ('{"dbPassword": "SECRET_CAMEL_5"}', "SECRET_CAMEL_5"),
            ('String k = "{\\"googleApiKey\\": \\"SECRET_CAMEL_6\\"}";', "SECRET_CAMEL_6"),
            ('<string name="awsSecretKey">SECRET_CAMEL_7</string>', "SECRET_CAMEL_7"),
            ('foo_barApiKey = "SECRET_CAMEL_8"', "SECRET_CAMEL_8"),
            ('mToken = "SECRET_CAMEL_9"', "SECRET_CAMEL_9"),
            ('user2Token = "SECRET_CAMEL_10"', "SECRET_CAMEL_10"),
        ]
        for sample, canary in cases:
            with self.subTest(sample=sample):
                out = C.redact(sample)
                self.assertIn("[REDACTED]", out)
                self.assertNotIn(canary, out)
                self.assertEqual(out, C.redact(out))

        for safe in (
            'secretary = "hello world"',
            'monkey = "hello world"',
            'myKeyword = "hello world"',
            'publicKey = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"',
        ):
            self.assertEqual(C.redact(safe), safe, safe)

    def test_redacted_marker_prefix_does_not_bypass_redaction(self):
        cases = [
            ('API_KEY = "[REDACTED]secret123"', "secret123"),
            ("API_KEY = '[REDACTED]secret123'", "secret123"),
            ('API_KEY:Ljava/lang/String; = "[REDACTED]secret123"', "secret123"),
            ('API_KEY:Ljava/lang/String; = \\"[REDACTED]secret123\\"', "secret123"),
            ('API_KEY = "[REDACTED]\\"secret123\\""', "secret123"),
            ('{"api_key": "[REDACTED]secret123", "other": "keep"}', "secret123"),
        ]
        for sample, canary in cases:
            with self.subTest(sample=sample):
                out = C.redact(sample)
                self.assertIn("[REDACTED]", out)
                self.assertNotIn(canary, out)
                self.assertEqual(out, C.redact(out))

        self.assertEqual(C.redact('API_KEY = "[REDACTED]"'), 'API_KEY = "[REDACTED]"')
        self.assertEqual(C.redact('API_KEY = "[REDACTED]" + "hello"'), 'API_KEY = "[REDACTED]" + "hello"')
        self.assertEqual(C.redact('API_KEY = "[REDACTED]" // comment'), 'API_KEY = "[REDACTED]" // comment')


class TestRedactionPropertyFuzz(unittest.TestCase):
    """Seeded property/fuzz tests across all secret value shapes, renderers, and artefact writers."""

    _KEY_NAMES = (
        "password", "passwd", "pwd", "secret", "api_key", "apikey",
        "token", "auth_token", "access_token", "refresh_token", "client_secret",
    )

    def _rand_token(self, rng: random.Random, length: int = 18) -> str:
        alphabet = string.ascii_letters + string.digits
        return "FZ_" + "".join(rng.choice(alphabet) for _ in range(length))

    def _rand_words(self, rng: random.Random, count: int = 3) -> str:
        return " ".join(self._rand_token(rng, 8) for _ in range(count))

    def _generate_shape_cases(self, rng: random.Random) -> list[tuple[str, str, str]]:
        """Return ``(shape_name, rendered_text, canary_substring)`` tuples."""
        key = rng.choice(self._KEY_NAMES)
        single = self._rand_token(rng, 16)
        multi = self._rand_words(rng, 3)
        b64_body = "".join(rng.choice(string.ascii_letters + string.digits + "+/") for _ in range(20)) + "=="
        aws_id = "AKIA" + "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(16))
        aws_secret = "".join(rng.choice(string.ascii_letters + string.digits + "+/") for _ in range(40))
        cases: list[tuple[str, str, str]] = [
            ("quoted_singleword", f'{key}="{single}"', single),
            ("quoted_multiword", f'{key}="{multi}"', multi),
            ("single_quoted_multiword", f"{key}='{multi}'", multi),
            ("unquoted_assignment", f"{key} = {single}", single),
            ("json_double_quoted", json.dumps({key: multi}), multi),
            ("json_single_quoted", f"{{'{key}': '{multi}'}}", multi),
            ("escaped_json_java", f'String k = "{{\\"{key}\\": \\"{multi}\\"}}";', multi),
            ("xml_element", f'<string name="{key}">{multi}</string>', multi),
            ("xml_attribute", f'<item name="{key}" value="{multi}"/>', multi),
            ("putString_multiword", f'ed.putString("{key}", "{multi}")', multi),
            ("clipdata_multiword", f'ClipData.newPlainText("lbl", "{multi}")', multi),
            ("pem_block", f"-----BEGIN RSA PRIVATE KEY-----\n{single}\n-----END RSA PRIVATE KEY-----", single),
            ("secretkeyspec", f'new SecretKeySpec("{single}", "AES")', single),
            ("stripe_live", f"sk_live_{single[3:]}", single[3:]),
            ("aws_key", f"AKIA{''.join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(16))}", ""),
            # unlabeled 40-char secret access key paired with its access-key id
            ("aws_secret_pair", f"credentials {aws_id} / {aws_secret}", aws_secret),
            ("google_api_key", f"AIza{''.join(rng.choice(string.ascii_letters + string.digits + '-_') for _ in range(35))}", ""),
            ("github_pat", f"ghp_{''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))}", ""),
            ("slack_bot", f"xoxb-{''.join(rng.choice(string.ascii_letters + string.digits + '-') for _ in range(20))}", ""),
            (
                "jwt",
                "eyJ" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(14))
                + ".eyJ" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(14))
                + "." + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(18)),
                "",
            ),
            ("bearer", f"Authorization: Bearer {b64_body}", b64_body),
            ("basic", f"Authorization: Basic {b64_body}", b64_body),
            ("query_param", f"https://api.example.test/v1?{key}={single}", single),
            ("cli_flag", f'tool --{key}="{multi}" --done', multi),
        ]
        # Fill full-token canary for prefixed/JWT patterns where suffix must not survive
        out: list[tuple[str, str, str]] = []
        for shape, text, canary in cases:
            if not canary:
                if shape == "aws_key":
                    canary = text[4:]
                elif shape == "google_api_key":
                    canary = text[4:]
                elif shape == "github_pat":
                    canary = text[4:]
                elif shape == "slack_bot":
                    canary = text[5:]
                elif shape == "jwt":
                    canary = text.split(".", 1)[1]
            out.append((shape, text, canary))
        return out

    def test_fuzz_all_value_shapes_direct_and_idempotent(self):
        rng = random.Random(20261125)
        for iteration in range(12):
            for shape, sample, canary in self._generate_shape_cases(rng):
                with self.subTest(iteration=iteration, shape=shape):
                    redacted = C.redact(sample)
                    self.assertIn("[REDACTED", redacted, f"{shape}: {redacted!r}")
                    self.assertNotIn(canary, redacted, f"{shape} leaked canary {canary!r}")
                    self.assertEqual(redacted, C.redact(redacted), f"{shape} not idempotent")

                    nested = {sample: [sample], "nested": {"v": sample}}
                    redacted_nested = C.redact_data(nested)
                    serialized = json.dumps(redacted_nested)
                    self.assertNotIn(canary, serialized)

    def test_fuzz_all_renderers_md_json_sarif_html(self):
        rng = random.Random(20261126)
        shape_cases = self._generate_shape_cases(rng)
        findings = []
        canaries = []
        for idx, (shape, sample, canary) in enumerate(shape_cases):
            canaries.append((shape, canary))
            findings.append({
                "rule_id": "SECRET-ASSIGN",
                "title": f"Hardcoded secret ({shape})",
                "severity": "high",
                "masvs": "MASVS-STORAGE-2",
                "confidence": "confirmed",
                "evidence": f"Matched {sample}",
                "location": f"sources/com/example/Fuzz{idx}.java:{idx + 1}",
                "snippet": sample,
                "source": "static",
            })

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            reports = root / "reports"
            slug = "com.example.fuzz"
            app_dir = work / slug
            app_dir.mkdir(parents=True)
            reports.mkdir(parents=True)
            apk = root / "fuzz.apk"
            apk.write_bytes(b"PK\x03\x04dummy")
            (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "deadbeef"})
            C.write_json(app_dir / "static.json", {"package": slug, "findings": findings})
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})

            for fmt in ("markdown", "json", "sarif", "html"):
                res = R.render_app(apk, cfg=cfg, fmt=fmt)
                rendered = res.path.read_text(encoding="utf-8")
                for shape, canary in canaries:
                    self.assertNotIn(canary, rendered, f"{fmt} report leaked {shape} canary")

            for artefact in (app_dir / "findings.all.json", reports / f"{slug}-findings.json"):
                text = artefact.read_text(encoding="utf-8")
                for shape, canary in canaries:
                    self.assertNotIn(canary, text, f"{artefact.name} leaked {shape} canary")

            # Also verify direct render() (both context-free and with context)
            for idx, (shape, sample, canary) in enumerate(shape_cases[:6]):
                f_sample = [findings[idx]]
                rendered_block = R._block(f_sample[0], 1)
                ctx = {
                    "pkg": f"com.example {sample}", "version": "1.0", "apk": "a.apk",
                    "sha": "x", "ts": "now", "sev_table": "", "score": 50, "rating": "poor",
                    "coverage": "", "coverage_notes": "", "framework": "",
                    "framework_limit": "", "findings": rendered_block, "third_party": "",
                    "third_party_limit": "", "static_limit": "", "suppressed": "",
                    "suppressed_findings": [], "potential_leads": [],
                    "arbitration_section": "", "sbom_section": "",
                    "honesty_note": "", "appendix_b": "", "engagement": "",
                    "masvs_table": "", "positives": "", "zap_scope": "observed hosts",
                }
                for fmt in ("markdown", "html", "json", "sarif"):
                    direct = R.render(f_sample, fmt=fmt, context=ctx)
                    self.assertNotIn(canary, direct, f"direct render({fmt}) leaked {shape}")
                    direct_bare = R.render(f_sample, fmt=fmt)
                    self.assertNotIn(canary, direct_bare, f"bare render({fmt}) leaked {shape}")

    def test_fuzz_artefact_writers_mobsf_dynamic_zap_static(self):
        rng = random.Random(20261127)
        cases = self._generate_shape_cases(rng)
        canaries = [(shape, canary) for shape, _, canary in cases]
        combined_payload = "\n".join(sample for _, sample, _ in cases)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk = root / "app.apk"
            apk.write_bytes(b"PK\x03\x04dummy")
            base = root / "work" / "com.example.artefacts"
            base.mkdir(parents=True)

            # 1. MobSF artefacts (mobsf_raw.json + mobsf.json), including key-embedded secret
            key_canary = cases[0][2]
            rep = {
                "code_analysis": {
                    "findings": {
                        "hardcoded_secret": {
                            "metadata": {"severity": "high", "description": combined_payload},
                            "files": {f"A.java?token={key_canary}": "1"},
                        }
                    }
                }
            }
            cfg = C.Config({"mobsf": {"enabled": True, "api_url": "http://127.0.0.1:8000"}})
            with mock.patch.object(M, "_api", return_value=("http://x", {"Authorization": "k"})), \
                 mock.patch.object(M, "_api_status", return_value=200), \
                 mock.patch.object(M, "_upload", return_value="h" * 32), \
                 mock.patch.object(M, "_scan", return_value=True), \
                 mock.patch.object(M, "_report", return_value=rep), \
                 mock.patch.object(M.C, "workdir_for", return_value=base):
                self.assertEqual(M.run([apk], cfg=cfg), 0)

            for fname in ("mobsf_raw.json", "mobsf.json"):
                text = (base / fname).read_text(encoding="utf-8")
                for shape, canary in canaries:
                    self.assertNotIn(canary, text, f"{fname} leaked {shape}")

            # 2. Dynamic artefacts (events.json + findings.json + observations.json)
            dyn_dir = base / "dynamic"
            dyn_dir.mkdir(parents=True)
            events = [{
                "hook": "_util",
                "ts": 1,
                "data": {"event": "frida_error", "msg": combined_payload},
            }]
            D._persist(dyn_dir, events, cfg=cfg)
            for fname in ("events.json", "findings.json", "observations.json"):
                text = (dyn_dir / fname).read_text(encoding="utf-8")
                for shape, canary in canaries:
                    self.assertNotIn(canary, text, f"dynamic/{fname} leaked {shape}")

            # 3. ZAP passive alerts artefact (zap_passive.json)
            zap_dir = dyn_dir / "zap"

            class FakeResp:
                def __init__(self, status_code, body):
                    self.status_code = status_code
                    self._body = body

                def json(self):
                    return self._body

            def fake_get(url, params=None, headers=None, timeout=None):
                if "/pscan/view/recordsToScan/" in url:
                    return FakeResp(200, {"recordsToScan": "0"})
                if "/core/view/sites/" in url:
                    return FakeResp(200, {"sites": ["https://api.example.test"]})
                if "/core/view/alerts/" in url:
                    if str((params or {}).get("start", "0")) == "0":
                        return FakeResp(200, {"alerts": [{
                            "alert": "Token in URL",
                            "risk": "high",
                            "url": f"https://api.example.test/v1?api_key={cases[0][2]}",
                            "evidence": combined_payload,
                        }]})
                    return FakeResp(200, {"alerts": []})
                return FakeResp(404, {})

            with mock.patch("requests.get", side_effect=fake_get):
                self.assertTrue(Z.export(zap_dir, cfg=cfg))
            zap_text = (zap_dir / "zap_passive.json").read_text(encoding="utf-8")
            for shape, canary in canaries:
                self.assertNotIn(canary, zap_text, f"zap_passive.json leaked {shape}")

            # 4. Canonical schema static adapter
            adapted = SC.adapt_findings([{
                "rule_id": "SECRET-ASSIGN",
                "title": "Hardcoded secret",
                "severity": "high",
                "masvs": "MASVS-STORAGE-2",
                "confidence": "confirmed",
                "evidence": combined_payload,
                "location": "sources/Config.java:5",
                "snippet": combined_payload,
                "custom_field": combined_payload,
            }], engine="static")
            adapted_text = json.dumps(adapted)
            for shape, canary in canaries:
                self.assertNotIn(canary, adapted_text, f"schema adapt_findings leaked {shape}")

    def test_fuzz_non_secret_controls_not_overmasked(self):
        rng = random.Random(20261128)
        safe_keys = ("display_name", "content_type", "user_label", "app_theme", "locale")
        for _ in range(25):
            k = rng.choice(safe_keys)
            v = "safe_" + "".join(rng.choice(string.ascii_lowercase) for _ in range(10))
            for benign in (
                f'ed.putString("{k}", "{v}")',
                json.dumps({k: v}),
                f'<string name="{k}">{v}</string>',
                "The Bearer scheme is defined in RFC 6750.",
                "Basic authentication should be avoided over HTTP.",
            ):
                self.assertEqual(C.redact(benign), benign, f"over-masked benign text: {benign!r}")
        # A 40-character base64 body with no credential context stays put:
        # hex digests, signatures and data-URI payloads share the shape.
        for benign in (
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
            "AAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
        ):
            self.assertEqual(C.redact(benign), benign, f"over-masked benign text: {benign!r}")

    def test_redact_data_handles_sets_bytes_and_key_collisions(self):
        secret_a = "password=SecretAlpha123"
        secret_b = "password=SecretBeta456"
        payload = {
            "api_key": b'token="BytesSecretValue99"',
            "tags": {secret_a, "benign_tag"},
            "frozen": frozenset([secret_b]),
            f"https://example.test/a?token={secret_a}": "one",
            f"https://example.test/a?token={secret_b}": "two",
        }
        red = C.redact_data(payload)
        self.assertIn("api_key", red)
        self.assertIsInstance(red["api_key"], bytes)
        self.assertNotIn(b"BytesSecretValue99", red["api_key"])
        self.assertIsInstance(red["tags"], set)
        self.assertIn("benign_tag", red["tags"])
        self.assertNotIn("SecretAlpha123", " ".join(red["tags"]))
        self.assertIsInstance(red["frozen"], frozenset)
        self.assertNotIn("SecretBeta456", " ".join(red["frozen"]))
        self.assertEqual(sorted(v for k, v in red.items() if k.startswith("https://")), ["one", "two"])

    def test_render_markdown_and_html_redact_non_section_context_fields(self):
        ctx = {
            "pkg": "com.example.my_secret_app",
            "engagement": 'Engagement password="ClientSecretValue"',
            "coverage_notes": 'Note: api_key="CoverageSecretValue"',
            "framework": 'Framework token="FrameworkSecretValue"',
            "findings": "None.",
        }
        md = R.render([], fmt="markdown", context=ctx)
        html = R.render([], fmt="html", context=ctx)
        for out in (md, html):
            self.assertIn("com.example.my_secret_app", out)
            self.assertNotIn("ClientSecretValue", out)
            self.assertNotIn("CoverageSecretValue", out)
            self.assertNotIn("FrameworkSecretValue", out)

    def test_fuzz_artefact_writers_static_inventory_sca_coverage_redact_metadata(self):
        rng = random.Random(20261129)
        cases = self._generate_shape_cases(rng)
        canaries = [(shape, canary) for shape, _, canary in cases]
        combined_payload = "\n".join(sample for _, sample, _ in cases)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            apk = root / "meta.apk"
            apk.write_bytes(b"PK\x03\x04dummy")
            slug = "com.example.metaredact"
            base = work / slug
            (base / "apktool").mkdir(parents=True)
            cfg = C.Config({"paths": {"work": str(work), "reports": str(root / "reports")}})
            env_clean = {
                k: v for k, v in os.environ.items()
                if k not in ("SECAUDIT_WORK_DIR", "SECAUDIT_REPORTS_DIR")
            }

            with mock.patch.dict(os.environ, env_clean, clear=True):
                # 1. inventory.json (cert/badging metadata)
                with mock.patch.object(INV, "aapt_bin", return_value=None), \
                     mock.patch.object(INV, "_cert_info", return_value={
                         "signer_dn": [f"CN=Test {combined_payload}"],
                         "raw_tail": combined_payload,
                     }):
                    INV.inventory(apk, cfg=cfg)
                inv_stem_text = (work / C.slugify(apk.stem) / "inventory.json").read_text(encoding="utf-8")
                for shape, canary in canaries:
                    self.assertNotIn(canary, inv_stem_text, f"inventory.json leaked {shape}")

                # 2. static.json + static inventory.json (manifest/netcfg/coverage non-finding fields)
                (base / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
                C.write_json(base / "inventory.json", {
                    "package": slug,
                    "sha256": "deadbeef",
                    "cert": {"sha256_cert": "00" * 32, "signer_dn": [combined_payload]},
                })
                manifest_data = {
                    "package_attr": slug,
                    "sdk": {"minSdkVersion": 24, "targetSdkVersion": 34},
                    "components": [{"type": "activity", "name": ".Main", "meta": combined_payload}],
                    "permissions_declared": [],
                    "uses_permissions": [],
                }
                with mock.patch.object(S, "parse_manifest", return_value=manifest_data), \
                     mock.patch.object(S, "_netcfg_findings", return_value=[{
                         "file": "res/xml/netcfg.xml",
                         "issue": combined_payload,
                         "severity": "medium",
                     }]), \
                     mock.patch.object(S, "scan_code", return_value=[]), \
                     mock.patch.object(S, "scan_native", return_value=[]), \
                     mock.patch.object(S, "scan_resources", return_value=[]), \
                     mock.patch.object(S, "manifest_findings", return_value=[]), \
                     mock.patch.object(S, "_paths_finding", return_value=None):
                    S.analyse_apk(apk, skip_decompile=True, cfg=cfg)

                for fname in ("static.json", "inventory.json"):
                    text = (base / fname).read_text(encoding="utf-8")
                    for shape, canary in canaries:
                        self.assertNotIn(canary, text, f"{fname} leaked {shape}")

                # 3. sca.json (dependencies + db_state); dependency-check
                # produced no report, so the stage declares the failure (the
                # artefact is written first and stays redaction-clean).
                with mock.patch.object(SCA, "_run_dc", return_value=None), \
                     mock.patch.object(SCA, "_extract_jars", return_value=[]), \
                     mock.patch.object(SCA, "_db_usable", return_value=(False, combined_payload)), \
                     mock.patch.object(SCA, "collect_dependencies", return_value=[{
                         "fileName": f"lib-token={cases[0][2]}.jar",
                         "description": combined_payload,
                     }]):
                    with self.assertRaises(C.StageFailure):
                        SCA.run([apk], cfg=cfg)
                sca_text = (base / "sca.json").read_text(encoding="utf-8")
                for shape, canary in canaries:
                    self.assertNotIn(canary, sca_text, f"sca.json leaked {shape}")

                # 4. coverage.json (package + stage reasons)
                CE.write_coverage(
                    base,
                    [],
                    package=slug,
                    stage_status={"static": {"stage": "static", "ran": False, "reason": combined_payload}},
                )
                cov_text = (base / "coverage.json").read_text(encoding="utf-8")
                for shape, canary in canaries:
                    self.assertNotIn(canary, cov_text, f"coverage.json leaked {shape}")

    def test_finding_id_hashes_redacted_entity_and_survives_secret_rotation(self):
        secret1 = "secret_rotation_alpha_11111"
        secret2 = "secret_rotation_beta_22222"

        # 1. Direct canonical adapters derive entity.id and finding_id from redacted entity fields.
        sca_f1 = SC.from_sca({
            "rule_id": "SCA-CVE",
            "title": "Vulnerable dependency",
            "severity": "high",
            "masvs": "MASVS-CODE-3",
            "confidence": "confirmed",
            "evidence": f"CVE-2026-0001 in lib-token={secret1}.jar",
            "location": f"lib-token={secret1}.jar",
            "dependency": f"lib-token={secret1}.jar",
            "sdk_package": f"com.example.sdk?api_key={secret1}",
            "cve": "CVE-2026-0001",
            "source": "sca",
        })
        sca_f2 = SC.from_sca({
            "rule_id": "SCA-CVE",
            "title": "Vulnerable dependency",
            "severity": "high",
            "masvs": "MASVS-CODE-3",
            "confidence": "confirmed",
            "evidence": f"CVE-2026-0001 in lib-token={secret2}.jar",
            "location": f"lib-token={secret2}.jar",
            "dependency": f"lib-token={secret2}.jar",
            "sdk_package": f"com.example.sdk?api_key={secret2}",
            "cve": "CVE-2026-0001",
            "source": "sca",
        })
        self.assertEqual(sca_f1.entity.id, "lib-token=[REDACTED]")
        self.assertEqual(sca_f1.finding_id, sca_f2.finding_id)
        self.assertEqual(
            sca_f1.finding_id,
            SC.make_finding_id(sca_f1.canonical_rule_id, sca_f1.entity.id, sca_f1.evidence.sha256),
        )
        self.assertNotIn(secret1, json.dumps(sca_f1.to_dict()))

        # 2. Dynamic cls/method and persisted SCA pipeline preserve redacted finding_id stability.
        dyn_f1 = SC.from_dynamic({
            "rule_id": "DYN-NET-CLEARTEXT",
            "title": "Cleartext HTTP request",
            "severity": "high",
            "masvs": "MASVS-NETWORK-1",
            "confidence": "confirmed",
            "evidence": "cleartext call",
            "location": "runtime",
            "cls": f"com.example.Client?token={secret1}",
            "method": f"call?password={secret1}",
            "source": "dynamic",
        })
        dyn_f2 = SC.from_dynamic({
            "rule_id": "DYN-NET-CLEARTEXT",
            "title": "Cleartext HTTP request",
            "severity": "high",
            "masvs": "MASVS-NETWORK-1",
            "confidence": "confirmed",
            "evidence": "cleartext call",
            "location": "runtime",
            "cls": f"com.example.Client?token={secret2}",
            "method": f"call?password={secret2}",
            "source": "dynamic",
        })
        self.assertEqual(dyn_f1.finding_id, dyn_f2.finding_id)
        self.assertEqual(
            dyn_f1.finding_id,
            SC.make_finding_id(dyn_f1.canonical_rule_id, dyn_f1.entity.id, dyn_f1.evidence.sha256),
        )

        # 3. Persisted sca.json finding_id matches recomputation on stored JSON across secret rotation.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk = root / "sca_rot.apk"
            apk.write_bytes(b"PK\x03\x04dummy")
            env_clean = {
                k: v for k, v in os.environ.items()
                if k not in ("SECAUDIT_WORK_DIR", "SECAUDIT_REPORTS_DIR")
            }
            stored_ids = []
            with mock.patch.dict(os.environ, env_clean, clear=True):
                for idx, sec in enumerate((secret1, secret2)):
                    work = root / f"work_{idx}"
                    cfg = C.Config({"paths": {"work": str(work), "reports": str(root / f"rep_{idx}")}})
                    dep_name = f"lib-token={sec}.jar"
                    raw_finding = {
                        "rule_id": "SCA-CVE",
                        "title": "Vulnerable dependency",
                        "severity": "high",
                        "masvs": "MASVS-CODE-3",
                        "confidence": "confirmed",
                        "evidence": f"CVE-2026-0001 in {dep_name}",
                        "location": dep_name,
                        "dependency": dep_name,
                        "cve": "CVE-2026-0001",
                        "source": "sca",
                    }
                    with mock.patch.object(SCA, "_run_dc", return_value=Path(td) / "dc.json"), \
                         mock.patch.object(SCA, "_extract_jars", return_value=[]), \
                         mock.patch.object(SCA, "_parse", return_value=[raw_finding]), \
                         mock.patch.object(SCA, "_db_usable", return_value=(True, "ok")), \
                         mock.patch.object(SCA, "collect_dependencies", return_value=[{"fileName": dep_name}]):
                        SCA.run([apk], cfg=cfg)
                    doc = json.loads((work / C.slugify(apk.stem) / "sca.json").read_text(encoding="utf-8"))
                    stored = doc["findings"][0]
                    recomputed = SC.make_finding_id(
                        stored["canonical_rule_id"],
                        stored["entity"]["id"],
                        stored["evidence_sha256"],
                    )
                    self.assertEqual(stored["finding_id"], recomputed)
                    self.assertNotIn(sec, json.dumps(doc))
                    stored_ids.append(stored["finding_id"])
            self.assertEqual(stored_ids[0], stored_ids[1])


if __name__ == "__main__":
    import unittest
    unittest.main()
