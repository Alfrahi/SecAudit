"""Property/fuzz tests for redaction across all secret shapes and output paths."""
import copy
import json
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
from lib import report as R
from lib import mobsf as M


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
        ]
        for sample in inputs:
            t0 = time.monotonic()
            _ = C.redact(sample)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 5.0, f"redaction took {elapsed:.2f}s for {len(sample)}-char input")


if __name__ == "__main__":
    import unittest
    unittest.main()
