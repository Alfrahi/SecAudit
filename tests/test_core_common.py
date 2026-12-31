"""Core library units: the common facade (config container, redaction, isolated child env, run/shell guards, slugify, mirror lists), consistent logging, and the work-directory resolvers."""

import copy
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path, PureWindowsPath
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)
import audit as A  # noqa: E402
from lib import common as C
from lib.common import exec as E  # noqa: E402
from lib import report as R
from lib import report_view as RV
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

    def test_redact_masks_paired_cloud_secret_access_keys(self):
        """A cloud secret access key is a bare 40-character base64 body with
        no structural prefix, so it is masked only in credential context: the
        paired access-key id within a bounded window.  The id keeps its
        prefix mask; the body - which has no prefix to preserve - is fully
        masked, and the text between the pair survives."""
        body = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        key_id = "AKIAIOSFODNN7EXAMPLE"
        # id first, value after: the value is replaced, the separator survives
        self.assertEqual(
            C.redact(f"credentials {key_id} / {body}"),
            "credentials AKIA[REDACTED] / [REDACTED]",
        )
        # the classic signed-request header form (colon separator)
        self.assertEqual(
            C.redact(f"Authorization: AWS {key_id}:{body}"),
            "Authorization: AWS AKIA[REDACTED]:[REDACTED]",
        )
        # value first, id after
        out = C.redact(f"{body} (access key {key_id})")
        self.assertEqual(out, "[REDACTED] (access key AKIA[REDACTED])")
        # unlabeled JSON fields: neither field name is a sensitive key name,
        # so only the paired-id context catches the body
        out = C.redact(f'{{"key_id": "{key_id}", "key": "{body}"}}')
        self.assertEqual(out, '{"key_id": "AKIA[REDACTED]", "key": "[REDACTED]"}')
        # the window may span lines within the same text
        out = C.redact(f"aws_access_key_id = {key_id}\n# unlabeled:\n{body}")
        self.assertIn("AKIA[REDACTED]", out)
        self.assertNotIn(body, out)
        # two pairs, and a body on each side of one id
        for sample in (f"{key_id} {body} {key_id} {body}",
                       f"{body} {key_id} {body}"):
            out = C.redact(sample)
            self.assertNotIn(body, out, sample)
            self.assertNotIn(key_id, out, sample)
            self.assertEqual(out.count("[REDACTED]"), sample.count(key_id) + sample.count(body), sample)
        # a 64-char hex signature next to the id is not a 40-char body and
        # survives (its run never terminates inside the hex blob)
        signed = (f"Credential={key_id}/20130728/us-east-1/s3/aws4_request, "
                  "Signature=5d672d79c15b1234abcd0000ffff4eaef06b8ca7c6a4d2e39f7b8c1d2e3f4a5b")
        out = C.redact(signed)
        self.assertIn("AKIA[REDACTED]", out)
        self.assertIn("5d672d79c15b1234abcd0000ffff4eaef06b8ca7c6a4d2e39f7b8c1d2e3f4a5b", out)
        # provider-token/JWT shapes inside a pairing window are masked whole
        # by their own patterns first: the pair patterns must not pre-empt
        # them and leave a partially masked token behind
        jwt = ("eyJhbGciOiJIUzI1NiJ9." + "YmJi" * 10 +
               ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
        self.assertEqual(
            C.redact(f"{key_id} {jwt}"),
            "AKIA[REDACTED] [REDACTED_JWT]",
        )
        # an assignment to a sensitive key name masks the body through the
        # key-name patterns, with or without an id anywhere near
        for sample in (f"aws_secret_access_key = {body}",
                       f"AWS_SECRET_ACCESS_KEY={body}",
                       f'{{"secret_access_key": "{body}"}}'):
            out = C.redact(sample)
            self.assertIn("[REDACTED]", out, sample)
            self.assertNotIn(body, out, sample)

    def test_redact_leaves_unpaired_40_char_bodies_alone(self):
        """Without credential context a 40-character base64 body stays put:
        digests, signatures and build artefacts must not be masked."""
        body = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        key_id = "AKIAIOSFODNN7EXAMPLE"
        for sample in (
            body,
            "F5w3xO8pQ1rT4vY7bZ2cE6dH9gK3jL5mN1qS4uWx",
            "aB3dEf7hIj9kL1mNn3Op5qRs7tUv9wXyZ01aB3dE",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
            "AAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
        ):
            self.assertEqual(C.redact(sample), sample, sample)
        # the pairing window is bounded: a body just past it keeps its value
        # (only the id itself is masked)
        beyond = f"{key_id} {'x' * 119} {body}"
        out = C.redact(beyond)
        self.assertIn(body, out)
        self.assertIn("AKIA[REDACTED]", out)
        # ... while the last inside-the-window gap is still masked
        inside = f"{key_id} {'x' * 118} {body}"
        self.assertNotIn(body, C.redact(inside))
        # a body embedded in a longer base64 blob never matches (its run does
        # not terminate), even with an id in the window
        blob = f"{key_id} {body}AAAAAAAAAAAA"
        self.assertIn(body, C.redact(blob))
        # a 40-char hex digest stays readable even next to an id: a body
        # drawn entirely from the hex alphabet is a digest, not a credential
        digest = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"
        out = C.redact(f"git commit {digest} deployed with credentials {key_id}")
        self.assertIn(digest, out)
        self.assertIn("AKIA[REDACTED]", out)
        # an id with no 40-char body in reach is masked by the id pattern alone
        self.assertEqual(C.redact(key_id), "AKIA[REDACTED]")

    def test_redact_is_idempotent(self):
        """Applying the shared redaction to already-redacted text is a no-op.

        Captured subprocess output is masked once at the wrapper boundary and
        may be masked again by a consumer-side call; the two passes must
        never compound (no ``[REDACTED][REDACTED]`` or mangled structure).
        """
        samples = [
            'password = "SuperSecretPassword123!"',
            '{"api_key": "abcdef1234567890abcdef"}',
            "{'password': 'hunter2hunter2'}",
            'config: {"access_token": "eyJhbGciOiJIUzI1NiJ9.abc.def"}',
            '{"client_secret": "abcdef1234567890"}',
            '  refresh_token: "abcdef1234567890abcdef"',
            'MOBSF_API_KEY=my_super_secret_mobsf_key',
            'ZAP_API_KEY = "zap-secret-token"',
            'NVD_API_KEY: \'nvd-token-123\'',
            'db_password = "it\'s-secret"',
            'secret_key = "abc\\"def123"',
            '{"db_password": "secret_db_pass"}',
            "password = 'abc\\'def-pass'",
            r'password = C:\secrets\path123',
            'token=abc,def123',
            'api_key: abc;def123',
            "https://user:secretpw@example.com/path",
            "https://host.example/path?api_key=abcdef1234567890&x=1",
            "bearer AbCdEfGh123456+/=",
            "basic dXNlcjpwYXNzMTIzNDU2Nzg=",
            "sk_live_abcd1234efgh5678ijkl",
            "pk_live_abcd1234efgh5678ijkl",
            "AKIA" + "B" * 16,
            "credentials AKIAIOSFODNN7EXAMPLE / "
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY (access key "
            "AKIAIOSFODNN7EXAMPLE)",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "AIza" + "D" * 30,
            "ghp_" + "A" * 36,
            "github_pat_" + "B" * 22,
            "xoxb-" + "c" * 18,
            ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0."
             "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
            "https://hooks.slack.com/services/T00000000/B00000000/"
            "XXXXXXXXXXXXXXXXXXXXXXXX",
            "--nvdApiKey super-secret-nvd-key-value",
            "--api-key=another-secret-value-123",
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAxyz1234567890\n"
            "-----END RSA PRIVATE KEY-----",
            'SecretKeySpec("supersecretkeyvalue", "AES")',
            'editor.putString("password", "secret value here")',
            'ClipData.newPlainText("label", "secret value here")',
            '<string name="api_key">abcdef1234567890</string>',
            # Already-masked forms pass through unchanged.
            "[REDACTED]",
            "token=[REDACTED]",
            'password = "[REDACTED]"',
            # Benign text is untouched.
            "no secrets here at all",
        ]
        for sample in samples:
            once = C.redact(sample)
            self.assertEqual(C.redact(once), once,
                             f"double redaction changed the text: {sample!r}")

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

    def test_isolated_marker_path_is_used_verbatim(self):
        """The SECAUDIT_PLUGIN_ISOLATED marker path replaces the environment
        wholesale: every variable the caller put in the dict reaches the
        child, and nothing from the host environment is re-merged over it."""
        probe = (
            "import json, os;"
            "print(json.dumps({k: os.environ.get(k) for k in ("
            "'SECAUDIT_PLUGIN_ISOLATED', 'ISOLATED_EXTRA', 'MOBSF_API_KEY')}))"
        )
        env = {"SECAUDIT_PLUGIN_ISOLATED": "1", "ISOLATED_EXTRA": "keep-me"}
        with mock.patch.dict(os.environ, {"MOBSF_API_KEY": "synthetic-host-key"}):
            out = C.run([sys.executable, "-c", probe], env=env)
            seen = json.loads(out.stdout)
        self.assertEqual(seen.get("ISOLATED_EXTRA"), "keep-me")
        self.assertIsNone(seen.get("MOBSF_API_KEY"))

    def test_default_merge_strips_credential_shaped_names(self):
        """The backward-compatible overlay merge inherits the host environment,
        so credential-shaped names are stripped from both the inherited
        environment and the overlay itself — ordinary names pass through, and
        a dropped *overlay* key is announced (names only, never values)."""
        probe = (
            "import json, os;"
            "print(json.dumps({k: os.environ.get(k) for k in ("
            "'MOBSF_API_KEY', 'ZAP_API_KEY', 'NVD_API_KEY',"
            "'SECAUDIT_TOOLCHAIN_TOKEN', 'GH_TOKEN', 'GITHUB_TOKEN',"
            "'GOOGLE_APPLICATION_CREDENTIALS', 'AWS_SECRET_ACCESS_KEY',"
            "'AZURE_CLIENT_SECRET', 'DEPLOY_PASSWORD', 'MYAPP_APIKEY',"
            "'DOCKER_PASS', 'REGISTRY_SECRETS',"
            "'HOST_MARKER', 'JAVA_HOME')}))"
        )
        ambient = {
            "MOBSF_API_KEY": "synthetic-mobsf-key",
            "ZAP_API_KEY": "synthetic-zap-key",
            "NVD_API_KEY": "synthetic-nvd-key",
            "SECAUDIT_TOOLCHAIN_TOKEN": "synthetic-toolchain-token",
            "GH_TOKEN": "synthetic-gh-token",
            "GITHUB_TOKEN": "synthetic-github-token",
            "GOOGLE_APPLICATION_CREDENTIALS": "/synthetic/credentials.json",
            "AWS_SECRET_ACCESS_KEY": "synthetic-aws-secret",
            "AZURE_CLIENT_SECRET": "synthetic-azure-secret",
            "DEPLOY_PASSWORD": "synthetic-deploy-password",
            "MYAPP_APIKEY": "synthetic-app-apikey",
            "HOST_MARKER": "1",
        }
        overlay_dropped: list[str] = []
        with mock.patch.dict(os.environ, ambient), \
             mock.patch.object(C, "warn",
                               side_effect=lambda m: overlay_dropped.append(m)
                               if "overlay" in m else None):
            out = C.run([sys.executable, "-c", probe],
                        env={"JAVA_HOME": "/tmp/java",
                             "DOCKER_PASS": "synthetic-registry-pass"})
            seen = json.loads(out.stdout)
        for stripped in ("MOBSF_API_KEY", "ZAP_API_KEY", "NVD_API_KEY",
                         "SECAUDIT_TOOLCHAIN_TOKEN", "GH_TOKEN", "GITHUB_TOKEN",
                         "GOOGLE_APPLICATION_CREDENTIALS", "AWS_SECRET_ACCESS_KEY",
                         "AZURE_CLIENT_SECRET", "DEPLOY_PASSWORD", "MYAPP_APIKEY",
                         "DOCKER_PASS", "REGISTRY_SECRETS"):
            self.assertIsNone(seen.get(stripped), stripped)
        self.assertEqual(seen.get("HOST_MARKER"), "1")
        self.assertEqual(seen.get("JAVA_HOME"), "/tmp/java")
        # the overlay drop is loud (names only) so a deliberate hand-off can
        # never quietly become a keyless run
        self.assertEqual(len(overlay_dropped), 1, overlay_dropped)
        self.assertIn("DOCKER_PASS", overlay_dropped[0])
        self.assertNotIn("synthetic", overlay_dropped[0])

    def test_credential_env_key_predicate(self):
        """The denylist matches the credential-shaped suffixes (singular and
        plural), the explicit CI/cloud names and the AZURE_ prefix family —
        and nothing else that toolchains legitimately need."""
        from lib.common.exec import is_credential_env_key
        for name in ("MOBSF_API_KEY", "ZAP_API_KEY", "NVD_API_KEY",
                     "SECAUDIT_TOOLCHAIN_TOKEN", "GH_TOKEN", "GITHUB_TOKEN",
                     "GITLAB_TOKEN", "GITEA_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS",
                     "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
                     "AWS_SESSION_TOKEN", "AZURE_CLIENT_SECRET",
                     "AZURE_TENANT_ID", "myapp_PASSWORD", "MYAPP_TOKEN",
                     "X_API_KEY", "MYAPP_SECRET", "SVC_PASSWD",
                     "SERVICE_APIKEY", "DOCKER_PASS", "PGPASS",
                     "REGISTRY_PASS", "MYAPP_SECRETS", "DEPLOY_PASSWORDS",
                     "SERVICE_KEYS", "DATABASE_URL", "REDIS_URL",
                     "AWS_SECRET_KEY_PROD", "MY_API_KEY_V2",
                     "OPENAI_KEY_BACKUP", "DB_CONN_STR",
                     "MY_DATABASE_URL_PROD", "PRIVATE_KEY_PEM",
                     "MY_APP_TOKEN_V2"):
            self.assertTrue(is_credential_env_key(name), name)
        for name in ("PATH", "HOME", "LANG", "TMPDIR", "JAVA_HOME",
                     "ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_SERIAL",
                     "DISPLAY", "DOCKER_HOST", "DOCKER_CONFIG",
                     "DOCKER_TLS_VERIFY", "SECAUDIT_LOG_TS",
                     "SECAUDIT_FRIDA_SHA256", "TERM", "XDG_RUNTIME_DIR",
                     "LC_ALL", "PYTHONPATH", "TEMP", "TMP",
                     "PYTHONNOUSERSITE", "SECAUDIT_PLUGIN_ISOLATED"):
            self.assertFalse(is_credential_env_key(name), name)

    def test_child_env_and_prepare_env_strip_credentials_when_isolated_and_inherited(self):
        """Credential-shaped names are stripped by ``child_env`` on the
        inherit path and by ``_prepare_env`` on the isolated path alike;
        benign inherited variables and the isolation marker survive."""
        from lib.common.exec import _prepare_env

        credential_names = ("MOBSF_API_KEY", "DATABASE_URL",
                            "AWS_SECRET_KEY_PROD", "MY_API_KEY_V2",
                            "OPENAI_KEY_BACKUP")
        ambient = {name: "synthetic-value" for name in credential_names}
        ambient.update({"HOST_ONLY": "1", "JAVA_HOME": "/tmp/java",
                        "PATH": "/usr/bin:/bin"})
        with mock.patch.dict(os.environ, ambient):
            inherited = C.child_env({"plugins": {"inherit_env": True}})
            for name in credential_names:
                self.assertNotIn(name, inherited)
            self.assertEqual(inherited.get("HOST_ONLY"), "1")
            self.assertEqual(inherited.get("JAVA_HOME"), "/tmp/java")
            self.assertEqual(inherited.get("SECAUDIT_PLUGIN_ISOLATED"), "1")

            isolated = C.child_env({"plugins": {"inherit_env": False}})
            for name in credential_names:
                self.assertNotIn(name, isolated)
            self.assertNotIn("HOST_ONLY", isolated)
            self.assertEqual(isolated.get("SECAUDIT_PLUGIN_ISOLATED"), "1")

            isolated_env = {"SECAUDIT_PLUGIN_ISOLATED": "1", "KEEP_ME": "1"}
            isolated_env.update(
                {name: "synthetic-value" for name in credential_names}
            )
            with mock.patch.object(C, "warn") as mwarn:
                prepared = _prepare_env(isolated_env)
            for name in credential_names:
                self.assertNotIn(name, prepared)
            self.assertEqual(prepared.get("KEEP_ME"), "1")
            self.assertEqual(prepared.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
            # The isolated environment is complete: host variables are not
            # merged back in, they are only absent.
            self.assertNotIn("HOST_ONLY", prepared)
            mwarn.assert_called_once()
            warning = mwarn.call_args.args[0]
            self.assertIn("DATABASE_URL", warning)
            self.assertNotIn("synthetic-value", warning)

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

    def test_stdout_file_streams_binary_bytes_and_reaps_on_timeout(self):
        raw = b"\x89PNG\r\n\x1a\n\x00\xff\xfe"
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "out.bin"
            with open(out_path, "wb") as fh:
                p = C.run(
                    [sys.executable, "-c", f"import sys; sys.stdout.buffer.write({raw!r})"],
                    stdout_file=fh,
                    capture=False,
                    timeout=10,
                )
            self.assertEqual(p.returncode, 0)
            self.assertEqual(p.stdout, "")
            self.assertEqual(out_path.read_bytes(), raw)

            with open(out_path, "wb") as fh:
                p_to = C.run(
                    [sys.executable, "-c", "import time; time.sleep(5)"],
                    stdout_file=fh,
                    capture=False,
                    timeout=0.3,
                )
            self.assertEqual(p_to.returncode, 124)

    def test_spawn_detached_enforces_argv_session_and_credential_stripping(self):
        with self.assertRaises(TypeError):
            C.spawn_detached("echo nope")
        with self.assertRaises(TypeError):
            C.spawn_detached(b"echo nope")

        captured: dict = {}

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return mock.MagicMock()

        warned: list[str] = []
        with mock.patch.dict(os.environ, {"MOBSF_API_KEY": "host-secret", "KEEP_VAR": "ok"}, clear=False), \
             mock.patch("subprocess.Popen", side_effect=fake_popen), \
             mock.patch.object(C, "warn", side_effect=warned.append):
            C.spawn_detached(["/bin/true", "--flag"], env={"AWS_SECRET_ACCESS_KEY": "overlay-secret", "EXTRA": "1"})

        self.assertEqual(captured["cmd"], ["/bin/true", "--flag"])
        kw = captured["kwargs"]
        self.assertFalse(kw["shell"])
        self.assertTrue(kw["start_new_session"])
        self.assertIs(kw["stdin"], subprocess.DEVNULL)
        self.assertIs(kw["stdout"], subprocess.DEVNULL)
        self.assertIs(kw["stderr"], subprocess.DEVNULL)
        self.assertNotIn("MOBSF_API_KEY", kw["env"])
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", kw["env"])
        self.assertEqual(kw["env"].get("KEEP_VAR"), "ok")
        self.assertEqual(kw["env"].get("EXTRA"), "1")
        self.assertTrue(any("AWS_SECRET_ACCESS_KEY" in w and "overlay-secret" not in w for w in warned), warned)

        # inherit_env=False keeps only the supplied env minus credential keys.
        captured.clear()
        warned.clear()
        with mock.patch.dict(os.environ, {"HOST_ONLY": "present", "GH_TOKEN": "tok"}, clear=False), \
             mock.patch("subprocess.Popen", side_effect=fake_popen), \
             mock.patch.object(C, "warn", side_effect=warned.append):
            C.spawn_detached(["/bin/true"], env={"ALLOWED": "yes", "GH_TOKEN": "tok"}, inherit_env=False)
        self.assertEqual(captured["kwargs"]["env"], {"ALLOWED": "yes"})
        self.assertTrue(any("GH_TOKEN" in w and "tok" not in w for w in warned), warned)

    def test_spawn_detached_starts_real_child_in_new_session(self):
        if os.name != "posix":
            self.skipTest("POSIX session check")
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "sid.txt"
            code = (
                "import json, os, pathlib; "
                f"pathlib.Path({str(out_path)!r}).write_text(json.dumps({{"
                "'pid': os.getpid(), 'sid': os.getsid(0), 'has_key': 'MOBSF_API_KEY' in os.environ}))"
            )
            with mock.patch.dict(os.environ, {"MOBSF_API_KEY": "must-be-stripped"}, clear=False):
                proc = C.spawn_detached([sys.executable, "-c", code])
                proc.wait(timeout=10)
            info = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(info["pid"], info["sid"])
        self.assertNotEqual(info["sid"], os.getsid(0))
        self.assertFalse(info["has_key"])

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


class TestRunBounded(unittest.TestCase):
    """run_bounded(): bounded one-shot execution for plugin/AI/analyzer children."""

    def test_string_command_is_refused(self):
        with self.assertRaises(TypeError):
            C.run_bounded("echo hello")

    def test_run_captures_streams_and_exit_status(self):
        res = C.run_bounded([sys.executable, "-c",
                             "import sys; sys.stdout.write('out'); sys.stderr.write('err'); "
                             "raise SystemExit(3)"])
        self.assertIsInstance(res, C.BoundedResult)
        self.assertEqual(res.returncode, 3)
        self.assertEqual(res.stdout, "out")
        self.assertEqual(res.stderr, "err")
        self.assertFalse(res.timed_out)
        self.assertFalse(res.stdout_truncated)
        self.assertFalse(res.stderr_truncated)
        self.assertGreaterEqual(res.duration_sec, 0.0)

    def test_stdin_payload_is_delivered_and_pipe_closed(self):
        reader = "import sys; sys.stdout.write('got:' + sys.stdin.read())"
        res = C.run_bounded([sys.executable, "-c", reader], input="payload-bytes")
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, "got:payload-bytes")

        # bytes payloads work too
        res_b = C.run_bounded([sys.executable, "-c", reader], input=b"raw-bytes")
        self.assertEqual(res_b.stdout, "got:raw-bytes")

    def test_child_that_never_reads_stdin_cannot_deadlock(self):
        # The payload is written from a worker thread, so a child that exits
        # without consuming stdin returns promptly instead of blocking forever.
        res = C.run_bounded([sys.executable, "-c", "import sys; sys.stdout.write('bye')"],
                            input="x" * (512 * 1024), timeout=30)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, "bye")

    def test_streams_are_bounded_with_truncation_flags(self):
        big = 16 * 1024 * 1024
        res = C.run_bounded(
            [sys.executable, "-c",
             "import sys; sys.stdout.buffer.write(b'x' * %d); "
             "sys.stderr.buffer.write(b'e' * %d)" % (big, big)],
            max_output_bytes=1024 * 1024,
        )
        self.assertEqual(res.returncode, 0)
        self.assertTrue(res.stdout_truncated)
        self.assertTrue(res.stderr_truncated)
        # Retained text is the cap plus the truncation note, never the full stream.
        self.assertLess(len(res.stdout), 1024 * 1024 + 200)
        self.assertLess(len(res.stderr), 1024 * 1024 + 200)
        self.assertIn("output truncated", res.stdout)
        self.assertIn("output truncated", res.stderr)

        # Independent stderr cap, raw unannotated truncation, and abort-on-overflow + on_kill.
        killed_count = 0

        def _on_kill() -> None:
            nonlocal killed_count
            killed_count += 1

        res_raw = C.run_bounded(
            [sys.executable, "-c",
             "import sys; sys.stderr.buffer.write(b'E' * 4096); sys.stderr.flush(); "
             "sys.stdout.buffer.write(b'A' * 65536)"],
            max_output_bytes=128,
            max_stderr_bytes=64,
            abort_on_stdout_overflow=True,
            annotate_truncation=False,
            on_kill=_on_kill,
        )
        self.assertTrue(res_raw.stdout_truncated)
        self.assertEqual(len(res_raw.stdout), 128)
        self.assertNotIn("output truncated", res_raw.stdout)
        self.assertNotIn("output truncated", res_raw.stderr)
        self.assertLessEqual(len(res_raw.stderr), 64)
        self.assertEqual(killed_count, 1)

    def test_timeout_kills_the_whole_process_group(self):
        # The child writes its own pid (it is its own session leader, so its
        # pid is the process-group id) plus a grandchild pid, then blocks.
        # After the deadline both the leader and the grandchild must be gone.
        with tempfile.TemporaryDirectory() as td:
            pid_file = Path(td) / "leader.pid"
            child_pid_file = Path(td) / "grandchild.pid"
            prog = (
                "import os, subprocess, sys, time\n"
                "gc = subprocess.Popen(['sleep', '30'])\n"
                f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
                f"open({str(child_pid_file)!r}, 'w').write(str(gc.pid))\n"
                "time.sleep(30)\n"
            )
            res = C.run_bounded([sys.executable, "-c", prog], timeout=1)
            self.assertTrue(res.timed_out)
            leader_pid = int(pid_file.read_text())
            grand_pid = int(child_pid_file.read_text())

            def _gone(pid: int) -> bool:
                for _ in range(100):
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        return True
                    except PermissionError:
                        return False
                    time.sleep(0.02)
                return False

            self.assertTrue(_gone(grand_pid),
                            "grandchild spawned by the child must die with the group")
            if os.name == "posix":
                with self.assertRaises((ProcessLookupError, PermissionError)):
                    # The whole group (the child is its own session leader) is
                    # reaped, not just the direct child.
                    os.killpg(leader_pid, 0)

    def test_isolated_child_env_used_verbatim_and_overlay_credentials_stripped(self):
        probe = ("import os, json, sys\n"
                 "sys.stdout.write(json.dumps({"
                 "'marker': os.environ.get('SECAUDIT_PLUGIN_ISOLATED'), "
                 "'leak': os.environ.get('SECAUDIT_TEST_FAKE_API_KEY'), "
                 "'path': bool(os.environ.get('PATH'))}))\n")
        isolated = C.child_env()
        isolated["PATH"] = os.environ.get("PATH", "/usr/bin:/bin")
        res = C.run_bounded([sys.executable, "-c", probe], env=isolated)
        doc = json.loads(res.stdout)
        self.assertEqual(doc["marker"], "1")
        self.assertIsNone(doc["leak"])
        self.assertTrue(doc["path"])

        # A non-isolated overlay is merged over the (credential-stripped)
        # process environment: the tool variable survives, the secret does not.
        res2 = C.run_bounded([sys.executable, "-c", probe],
                             env={"SECAUDIT_TEST_FAKE_API_KEY": "supersecret",
                                  "PATH": os.environ.get("PATH", "")})
        doc2 = json.loads(res2.stdout)
        self.assertIsNone(doc2["marker"])  # not an isolated child
        self.assertIsNone(doc2["leak"])
        self.assertTrue(doc2["path"])

    def test_expired_deadline_still_runs_the_ordinary_timeout_path(self):
        res = C.run_bounded([sys.executable, "-c", "import time; time.sleep(30)"],
                            deadline=time.monotonic() - 10)
        self.assertTrue(res.timed_out)

    def test_missing_binary_raises_oserror(self):
        with self.assertRaises(FileNotFoundError):
            C.run_bounded(["/nonexistent/secaudit-bounded-tool"], timeout=10)


class TestRunOutputRedaction(unittest.TestCase):
    """Captured output is masked once at the wrapper boundary by default.

    A tool that echoes a credential-shaped string must not leak it through
    ``CompletedProcess``, ``BoundedResult``, the ``check=True`` timeout
    exception, or any message built from the capture.  Callers that parse
    the capture as structured data opt out per call site
    (``redact_output=False``) and get the bytes exactly as the tool wrote
    them; masking is idempotent, so consumer-side masking still composes.
    """

    STDOUT_LINE = "uploading with api_key=supersecretvalue123"
    STDERR_LINE = "auth failed: password=hunter2hunter2secret"
    SECRETS = ("supersecretvalue123", "hunter2hunter2secret")

    def _echo_child(self) -> list[str]:
        script = (
            "import sys;"
            f"sys.stdout.write({self.STDOUT_LINE!r} + '\\n');"
            f"sys.stderr.write({self.STDERR_LINE!r} + '\\n')"
        )
        return [sys.executable, "-c", script]

    def _hanging_child(self) -> list[str]:
        script = (
            "import sys, time;"
            f"sys.stdout.write({self.STDOUT_LINE!r} + '\\n');"
            f"sys.stderr.write({self.STDERR_LINE!r} + '\\n');"
            "sys.stdout.flush(); sys.stderr.flush();"
            "time.sleep(30)"
        )
        return [sys.executable, "-c", script]

    def test_run_redacts_captured_output_by_default(self):
        p = C.run(self._echo_child())
        self.assertEqual(p.returncode, 0)
        for secret in self.SECRETS:
            self.assertNotIn(secret, p.stdout)
            self.assertNotIn(secret, p.stderr)
        self.assertIn("[REDACTED]", p.stdout)
        self.assertIn("[REDACTED]", p.stderr)

    def test_run_opt_out_returns_byte_exact_output(self):
        p = C.run(self._echo_child(), redact_output=False)
        self.assertIn(self.STDOUT_LINE, p.stdout)
        self.assertIn(self.STDERR_LINE, p.stderr)

    def test_run_timeout_redacts_captured_output_by_default(self):
        p = C.run(self._hanging_child(), timeout=0.3, check=False)
        self.assertEqual(p.returncode, 124)
        for secret in self.SECRETS:
            self.assertNotIn(secret, p.stdout)
            self.assertNotIn(secret, p.stderr)
        self.assertIn("timeout after 0.3s", p.stderr)

        # An explicit opt-out keeps the raw diagnostic tail.
        p_raw = C.run(self._hanging_child(), timeout=0.3, check=False,
                      redact_output=False)
        self.assertIn(self.STDOUT_LINE, p_raw.stdout)
        self.assertIn(self.STDERR_LINE, p_raw.stderr)

    def test_run_check_true_timeout_raise_carries_masked_output(self):
        with self.assertRaises(subprocess.TimeoutExpired) as ctx:
            C.run(self._hanging_child(), timeout=0.3, check=True)
        for secret in self.SECRETS:
            self.assertNotIn(secret, ctx.exception.output or "")
            self.assertNotIn(secret, ctx.exception.stderr or "")

        # The opt-out applies to the raised exception too.
        with self.assertRaises(subprocess.TimeoutExpired) as ctx_raw:
            C.run(self._hanging_child(), timeout=0.3, check=True,
                  redact_output=False)
        self.assertIn(self.STDOUT_LINE, ctx_raw.exception.output or "")
        self.assertIn(self.STDERR_LINE, ctx_raw.exception.stderr or "")

    def test_run_bounded_redacts_captured_output_by_default(self):
        res = C.run_bounded(self._echo_child())
        self.assertEqual(res.returncode, 0)
        for secret in self.SECRETS:
            self.assertNotIn(secret, res.stdout)
            self.assertNotIn(secret, res.stderr)
        self.assertIn("[REDACTED]", res.stdout)
        self.assertIn("[REDACTED]", res.stderr)

    def test_run_bounded_opt_out_returns_byte_exact_output(self):
        res = C.run_bounded(self._echo_child(), redact_output=False)
        self.assertIn(self.STDOUT_LINE, res.stdout)
        self.assertIn(self.STDERR_LINE, res.stderr)

    def test_bounded_and_local_masking_compose_without_double_masking(self):
        # The boundary masks by default and a consumer that masks again must
        # not compound the mask (idempotent redaction at the seam).
        res = C.run_bounded(self._echo_child())
        self.assertEqual(C.redact(res.stdout), res.stdout)
        self.assertEqual(C.redact(res.stderr), res.stderr)


class TestWindowsJobObjectKillTree(unittest.TestCase):
    """The Windows Job Object reap, driven through mocked Win32 calls.

    On a POSIX host nothing in production touches the ``_win_*`` helpers
    (every call site is guarded by ``os.name == "nt"``), so these tests call
    them directly with a mocked ``kernel32`` — proving the assign / terminate
    / close lifecycle, the handle-closing on every failure path, and the
    degradation to a direct-child kill when no job is available — without
    requiring Windows.
    """

    def _k32(self, **overrides) -> mock.MagicMock:
        k32 = mock.MagicMock(name="kernel32")
        k32.CreateJobObjectW.return_value = 4242
        k32.SetInformationJobObject.return_value = 1
        k32.AssignProcessToJobObject.return_value = 1
        k32.TerminateJobObject.return_value = 1
        k32.CloseHandle.return_value = 1
        for name, value in overrides.items():
            getattr(k32, name).return_value = value
        return k32

    @staticmethod
    def _proc():
        proc = mock.MagicMock()
        proc._handle = 9999
        return proc

    def test_assign_sets_kill_on_job_close_and_assigns_the_child(self):
        import ctypes

        k32 = self._k32()
        job = E._win_assign_job(self._proc(), kernel32=k32)
        self.assertEqual(job, 4242)
        k32.CreateJobObjectW.assert_called_once_with(None, None)
        call = k32.SetInformationJobObject.call_args
        self.assertEqual(call.args[0], 4242)
        self.assertEqual(call.args[1], E._JOB_OBJECT_BASIC_LIMIT_INFORMATION)
        info = call.args[2]._obj
        self.assertEqual(info.LimitFlags, E._JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
        self.assertEqual(call.args[3], ctypes.sizeof(info))
        k32.AssignProcessToJobObject.assert_called_once_with(4242, 9999)
        # Success leaves the handle open: the caller closes it in its finally.
        k32.CloseHandle.assert_not_called()

    def test_assign_refusals_close_the_handle_and_return_none(self):
        # Every refusal after the job was created must close the handle
        # before giving up (no leak), and return None so the caller degrades
        # to killing the direct child only.
        for name, value in (
            ("SetInformationJobObject", 0), ("AssignProcessToJobObject", 0),
        ):
            with self.subTest(refusal=name):
                k32 = self._k32(**{name: value})
                self.assertIsNone(E._win_assign_job(self._proc(), kernel32=k32))
                k32.CloseHandle.assert_called_once_with(4242)

        # A child without a usable process handle cannot be assigned either
        # (a bare object has no ``_handle`` for getattr to find).
        k32 = self._k32()
        self.assertIsNone(E._win_assign_job(object(), kernel32=k32))
        k32.CloseHandle.assert_called_once_with(4242)

        # Nothing was created on these, so there is no handle to close.
        for create in (0, E._WIN_INVALID_HANDLE):
            with self.subTest(create_return=create):
                k32 = self._k32(CreateJobObjectW=create)
                self.assertIsNone(E._win_assign_job(self._proc(), kernel32=k32))
                k32.CloseHandle.assert_not_called()

    def test_assign_ctypes_failure_is_contained_without_leaking(self):
        k32 = self._k32()
        k32.AssignProcessToJobObject.side_effect = OSError("denied by host policy")
        self.assertIsNone(E._win_assign_job(self._proc(), kernel32=k32))
        k32.CloseHandle.assert_called_once_with(4242)

        # A raise out of the creation call itself (mocked seam) is contained
        # too: None comes back and there is no handle to close.
        k32 = self._k32()
        k32.CreateJobObjectW.side_effect = RuntimeError("no kernel32")
        self.assertIsNone(E._win_assign_job(self._proc(), kernel32=k32))
        k32.CloseHandle.assert_not_called()

    def test_terminate_kills_the_job_and_warns_on_failure(self):
        k32 = self._k32()
        E._win_terminate_job(4242, kernel32=k32)
        k32.TerminateJobObject.assert_called_once_with(4242, 1)

        k32 = self._k32(TerminateJobObject=0)
        with mock.patch("lib.common.warn") as mwarn:
            E._win_terminate_job(4242, kernel32=k32)
        mwarn.assert_called_once()

        # An unexpected ctypes error is warned about, never raised.
        k32 = self._k32()
        k32.TerminateJobObject.side_effect = TypeError("bad argtypes")
        with mock.patch("lib.common.warn") as mwarn:
            E._win_terminate_job(4242, kernel32=k32)
        mwarn.assert_called_once()

    def test_close_handle_is_best_effort_and_never_raises(self):
        k32 = self._k32()
        E._win_close_job(4242, kernel32=k32)
        k32.CloseHandle.assert_called_once_with(4242)

        k32 = self._k32()
        k32.CloseHandle.side_effect = OSError("already closed")
        E._win_close_job(4242, kernel32=k32)  # must not raise

    def test_kill_tree_posix_dispatch_is_unchanged(self):
        proc = mock.MagicMock()
        with mock.patch("os.name", "posix"), \
             mock.patch("os.getpgid", return_value=777) as mgetpgid, \
             mock.patch("os.killpg") as mkillpg:
            E._kill_tree(proc)
        mgetpgid.assert_called_once_with(proc.pid)
        mkillpg.assert_called_once_with(777, signal.SIGKILL)
        proc.kill.assert_not_called()

        # A vanished group still degrades to the direct-child kill.
        proc = mock.MagicMock()
        with mock.patch("os.name", "posix"), \
             mock.patch("os.getpgid", return_value=777), \
             mock.patch("os.killpg", side_effect=ProcessLookupError):
            E._kill_tree(proc)
        proc.kill.assert_called_once()

    def test_kill_tree_windows_uses_the_assigned_job(self):
        proc = mock.MagicMock()
        with mock.patch("os.name", "nt"), \
             mock.patch("lib.common.exec._win_terminate_job") as mterm:
            E._kill_tree(proc, 4242)
        mterm.assert_called_once_with(4242)
        proc.kill.assert_not_called()

    def test_kill_tree_windows_without_a_job_degrades_to_direct_kill(self):
        proc = mock.MagicMock()
        with mock.patch("os.name", "nt"), mock.patch("lib.common.warn") as mwarn:
            E._kill_tree(proc)
        proc.kill.assert_called_once()
        (msg,) = mwarn.call_args.args
        self.assertIn("Job Object", msg)

    def test_run_assigns_the_job_at_spawn_and_closes_it_in_finally(self):
        # Simulated Windows happy path: the job is assigned to the spawned
        # child right after Popen and closed exactly once in the finally,
        # even though the child exited normally and was never terminated.
        holder: list = []
        with mock.patch("os.name", "nt"), \
             mock.patch("lib.common.exec._win_assign_job",
                        side_effect=lambda p: (holder.append(p), 4242)[1]) as massign, \
             mock.patch("lib.common.exec._win_terminate_job") as mterm, \
             mock.patch("lib.common.exec._win_close_job") as mclose:
            res = C.run([sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(massign.call_count, 1)
        self.assertEqual(holder[0].pid, massign.call_args.args[0].pid)
        mterm.assert_not_called()
        mclose.assert_called_once_with(4242)

    def test_run_timeout_terminates_the_whole_job(self):
        # TerminateJobObject (mocked) really ends the child: the side effect
        # kills the recorded process, mirroring what the kernel does.
        holder: list = []
        with mock.patch("os.name", "nt"), \
             mock.patch("lib.common.exec._win_assign_job",
                        side_effect=lambda p: (holder.append(p), 4242)[1]), \
             mock.patch("lib.common.exec._win_terminate_job",
                        side_effect=lambda _job: holder[0].kill()) as mterm, \
             mock.patch("lib.common.exec._win_close_job") as mclose:
            res = C.run([sys.executable, "-c", "import time; time.sleep(30)"],
                        timeout=1)
        self.assertEqual(res.returncode, 124)
        mterm.assert_called_once_with(4242)
        mclose.assert_called_once_with(4242)
        self.assertIsNotNone(holder[0].poll())

    def test_run_bounded_timeout_terminates_the_whole_job(self):
        holder: list = []
        with mock.patch("os.name", "nt"), \
             mock.patch("lib.common.exec._win_assign_job",
                        side_effect=lambda p: (holder.append(p), 4242)[1]), \
             mock.patch("lib.common.exec._win_terminate_job",
                        side_effect=lambda _job: holder[0].kill()) as mterm, \
             mock.patch("lib.common.exec._win_close_job") as mclose:
            res = C.run_bounded(
                [sys.executable, "-c",
                 "import sys, time; sys.stdout.write('x'); sys.stdout.flush(); "
                 "time.sleep(30)"],
                timeout=1)
        self.assertTrue(res.timed_out)
        mterm.assert_called_once_with(4242)
        mclose.assert_called_once_with(4242)
        self.assertIsNotNone(holder[0].poll())

    def test_run_bounded_overflow_reaps_through_the_job(self):
        holder: list = []
        with mock.patch("os.name", "nt"), \
             mock.patch("lib.common.exec._win_assign_job",
                        side_effect=lambda p: (holder.append(p), 4242)[1]), \
             mock.patch("lib.common.exec._win_terminate_job",
                        side_effect=lambda _job: holder[0].kill()) as mterm, \
             mock.patch("lib.common.exec._win_close_job") as mclose:
            res = C.run_bounded(
                [sys.executable, "-c",
                 "import sys, time; sys.stdout.buffer.write(b'x' * 4096); "
                 "sys.stdout.flush(); time.sleep(30)"],
                max_output_bytes=128, abort_on_stdout_overflow=True, timeout=30)
        self.assertTrue(res.stdout_truncated)
        mterm.assert_called_once_with(4242)
        mclose.assert_called_once_with(4242)
        self.assertIsNotNone(holder[0].poll())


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

    def test_invalid_plugin_network_isolation_warns(self):
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(
                {"plugins": {"network_isolation": "whenever"}})
            self.assertTrue(
                any("invalid plugins.network_isolation" in w for w in warnings))
            mock_warn.assert_called()
        # both supported values are silent, in either spelling; an unset key
        # stays silent too
        for value in ("auto", "off", "Auto", "OFF"):
            self.assertEqual(
                C.validate_config({"plugins": {"network_isolation": value}}),
                [], value)
        self.assertEqual(C.validate_config({"plugins": {}}), [])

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

    def test_invalid_mobsf_api_url_warns_and_loopback_spellings_stay_silent(self):
        # The MobSF REST API key rides every call to mobsf.api_url and the
        # toolkit has no TLS channel for MobSF, so a non-loopback endpoint
        # must draw a config warning instead of passing silently.
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config({"mobsf": {"api_url": "http://192.168.1.50:8000"}})
            self.assertTrue(any("invalid mobsf.api_url" in w and "loopback-only" in w for w in warnings))
            mock_warn.assert_called()
        with mock.patch.object(C, "warn"):
            # a remote https endpoint leaves loopback too, so it warns as well
            self.assertTrue(
                any("invalid mobsf.api_url" in w
                    for w in C.validate_config({"mobsf": {"api_url": "https://mobsf.internal.example:8443"}})))
            # URLs without an absolute http(s) shape cannot be checked for
            # loopback and must warn rather than slip through
            for bad in ("", "not-a-url", "127.0.0.1:8000", "http://", "http://[::1"):
                self.assertTrue(
                    any("invalid mobsf.api_url" in w
                        for w in C.validate_config({"mobsf": {"api_url": bad}})),
                    bad,
                )
        # every loopback spelling stays silent, including bracketed IPv6 and
        # an https scheme on loopback
        for lb in ("http://127.0.0.1:8000", "http://localhost:8000",
                   "http://[::1]:8000", "https://127.0.0.1:8000", "HTTP://LOCALHOST:8000"):
            self.assertEqual(C.validate_config({"mobsf": {"api_url": lb}}), [], lb)
        # a non-string api_url is covered by the generic type check
        self.assertTrue(
            any("'mobsf.api_url' expected str" in w
                for w in C.validate_config({"mobsf": {"api_url": 8000}})))
        # an absent key (hand-built config) stays silent
        self.assertEqual(C.validate_config({"mobsf": {}}), [])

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

    def test_check_dir_ownership_warns_on_unexpected_stat_error(self):
        if not hasattr(os, "getuid") or os.getuid() == 0:
            self.skipTest("requires non-root POSIX UID")
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "work"
            target.mkdir()
            warnings: list[str] = []
            with mock.patch("pathlib.Path.stat", side_effect=PermissionError("denied")), \
                 mock.patch.object(C, "warn", side_effect=warnings.append):
                C._check_dir_ownership(target)
            self.assertTrue(
                any("could not verify ownership" in w and "PermissionError" in w for w in warnings),
                warnings,
            )

            warnings.clear()
            with mock.patch("pathlib.Path.stat", side_effect=FileNotFoundError("vanished")), \
                 mock.patch.object(C, "warn", side_effect=warnings.append):
                C._check_dir_ownership(target)
            self.assertEqual(warnings, [])

    def test_fallback_dir_warns_when_seeding_fails(self):
        with tempfile.TemporaryDirectory() as td:
            unwritable = Path(td) / "unwritable_work"
            unwritable.mkdir()
            (unwritable / "marker.txt").write_text("hello", encoding="utf-8")
            os.environ["SECAUDIT_WORK_DIR"] = str(unwritable)
            warnings: list[str] = []
            with mock.patch.object(C, "_is_writable", return_value=False), \
                 mock.patch("shutil.copy2", side_effect=OSError("copy failed")), \
                 mock.patch.object(C, "warn", side_effect=warnings.append):
                fb = C.work_dir()
            self.assertTrue(fb.exists())
            self.assertEqual(fb.stat().st_mode & 0o777, 0o700)
            self.assertTrue(
                any("could not seed fallback work directory" in w and "OSError" in w for w in warnings),
                warnings,
            )


class TestTempDirConfiguration(unittest.TestCase):
    """``configure_tmp_dir``: hardened creation, refusal, and override envs."""

    def setUp(self):
        self._old_env = {k: os.environ.get(k) for k in ("TMPDIR", "TEMP", "TMP")}
        self._old_tempdir = tempfile.tempdir
        for k in ("TMPDIR", "TEMP", "TMP"):
            os.environ.pop(k, None)

    def tearDown(self):
        for k, v in self._old_env.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)
        tempfile.tempdir = self._old_tempdir

    def test_fresh_tmp_dir_is_created_0700_regardless_of_umask(self):
        """A new ``<repo>/.tmp`` must never leak default-umask permission bits."""
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / ".tmp"
            old_umask = os.umask(0o000)
            try:
                created = C.configure_tmp_dir(base=target)
            finally:
                os.umask(old_umask)
            self.assertEqual(created, target)
            self.assertEqual(target.stat().st_mode & 0o777, 0o700)
            self.assertEqual(os.environ["TMPDIR"], str(target))
            self.assertEqual(os.environ["TEMP"], str(target))
            self.assertEqual(os.environ["TMP"], str(target))
            self.assertEqual(tempfile.tempdir, str(target))

    def test_unsecurable_new_tmp_dir_is_refused(self):
        """A directory whose 0700 hardening fails is never adopted as TMPDIR."""
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / ".tmp"
            captured_warnings = []
            with mock.patch("os.chmod", side_effect=PermissionError(13, "denied")), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                self.assertIsNone(C.configure_tmp_dir(base=target))
            self.assertTrue(target.is_dir())
            self.assertNotIn("TMPDIR", os.environ)
            self.assertIs(tempfile.tempdir, self._old_tempdir)
            self.assertTrue(any("cannot be secured" in w and str(target) in w for w in captured_warnings))

    def test_windows_temp_override_is_honored(self):
        """On Windows the documented override envs are TEMP/TMP, not TMPDIR."""
        with tempfile.TemporaryDirectory() as td:
            win_temp = Path(td) / "win-temp"
            win_temp.mkdir()
            os.environ["TEMP"] = str(win_temp)
            os.environ["TMP"] = str(win_temp)
            with mock.patch("os.name", "nt"):
                # Under a patched os.name, Path() itself constructs the other
                # flavour — compare the location through that flavour.
                self.assertEqual(
                    PureWindowsPath(str(C.configure_tmp_dir())), PureWindowsPath(win_temp)
                )
            self.assertNotIn("TMPDIR", os.environ)
            self.assertIs(tempfile.tempdir, self._old_tempdir)

    def test_posix_ignores_temp_and_targets_repo_tmp(self):
        """On POSIX only TMPDIR is an override; TEMP alone never wins."""
        with tempfile.TemporaryDirectory() as td:
            sandbox = Path(td) / ".tmp"
            os.environ["TEMP"] = str(Path(td) / "elsewhere")
            with mock.patch("lib.common.paths.tmp_dir", return_value=sandbox):
                self.assertEqual(C.configure_tmp_dir(), sandbox)
            self.assertEqual(sandbox.stat().st_mode & 0o777, 0o700)
            self.assertEqual(os.environ["TMPDIR"], str(sandbox))

    def test_existing_permissive_tmp_dir_is_tightened(self):
        """A pre-existing user-owned permissive ``.tmp`` is hardened, not adopted."""
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / ".tmp"
            target.mkdir(mode=0o777)
            os.chmod(target, 0o777)
            created = C.configure_tmp_dir(base=target)
            self.assertEqual(created, target)
            self.assertEqual(target.stat().st_mode & 0o777, 0o700)
            self.assertEqual(os.environ["TMPDIR"], str(target))

    def test_existing_foreign_owned_dir_is_declined(self):
        """A directory owned by another UID is never adopted, even when permissive."""
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / ".tmp"
            target.mkdir(mode=0o777)
            os.chmod(target, 0o777)
            captured_warnings = []
            foreign_uid = (os.getuid() if hasattr(os, "getuid") else 1000) + 4242
            with mock.patch("os.getuid", return_value=foreign_uid), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                self.assertIsNone(C.configure_tmp_dir(base=target))
            # Root must not adopt a foreign-owned 0700 .tmp either (mock fstat so it holds when run as real UID 0).
            os.chmod(target, 0o700)
            real_fstat = os.fstat
            real_stat = target.stat()

            class _FakeStat:
                st_mode = real_stat.st_mode
                st_uid = 1234

            with mock.patch("os.getuid", return_value=0), \
                 mock.patch("os.fstat", side_effect=lambda fd: _FakeStat() if fd >= 0 else real_fstat(fd)), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                self.assertIsNone(C.configure_tmp_dir(base=target))
            os.chmod(target, 0o777)
            self.assertEqual(target.stat().st_mode & 0o777, 0o777)
            self.assertNotIn("TMPDIR", os.environ)
            self.assertTrue(any("owned by UID" in w and str(target) in w for w in captured_warnings))

    def test_existing_non_directory_tmp_is_declined(self):
        """A stale ``.tmp`` file is refused with an observable reason."""
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / ".tmp"
            target.write_text("stale", encoding="utf-8")
            captured_warnings = []
            with mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                self.assertIsNone(C.configure_tmp_dir(base=target))
            self.assertNotIn("TMPDIR", os.environ)
            self.assertIs(tempfile.tempdir, self._old_tempdir)
            self.assertTrue(any("not a directory" in w and str(target) in w for w in captured_warnings))

    def test_existing_symlinked_tmp_is_declined(self):
        """A symlinked ``.tmp`` is refused before any stat or creation happens."""
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside"
            outside.mkdir()
            target = Path(td) / ".tmp"
            target.symlink_to(outside)
            captured_warnings = []
            with mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                self.assertIsNone(C.configure_tmp_dir(base=target))
            self.assertNotIn("TMPDIR", os.environ)
            self.assertTrue(any("symlink" in w and str(target) in w for w in captured_warnings))

            # Double-slash POSIX //tmp is treated as system /tmp; TOCTOU race before os.mkdir refuses symlink.
            from lib.common import paths as paths_mod
            self.assertTrue(paths_mod._is_system_tmp("//tmp"))
            self.assertTrue(paths_mod._is_system_tmp("//tmp/"))
            race_root = Path(td) / "race"
            race_root.mkdir()
            victim = race_root / "victim"
            victim.mkdir(mode=0o755)
            os.chmod(victim, 0o755)
            race_target = race_root / ".tmp"
            real_mkdir = os.mkdir

            def plant_symlink(path, mode=0o777, *args, **kwargs):
                if Path(path) == race_target:
                    race_target.symlink_to(victim)
                    raise FileExistsError(17, "exists")
                return real_mkdir(path, mode, *args, **kwargs)

            with mock.patch("os.mkdir", side_effect=plant_symlink), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                self.assertIsNone(C.configure_tmp_dir(base=race_target))
            self.assertEqual(victim.stat().st_mode & 0o777, 0o755)

            # Standalone scripts/_project_tmp.py matches Windows TEMP/TMP and TOCTOU refusal.
            scripts_dir = str(ROOT / "scripts")
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            import _project_tmp as PT

            win_temp = Path(td) / "win-pt"
            win_temp.mkdir()
            with mock.patch.dict(os.environ, {"TEMP": str(win_temp), "TMP": str(win_temp)}, clear=False), \
                 mock.patch("os.name", "nt"):
                os.environ.pop("TMPDIR", None)
                self.assertEqual(PureWindowsPath(str(PT.configure_project_tmp(root=race_root))), PureWindowsPath(win_temp))
            pt_race_root = Path(td) / "pt-race"
            pt_race_root.mkdir()
            pt_victim = pt_race_root / "victim"
            pt_victim.mkdir(mode=0o755)
            os.chmod(pt_victim, 0o755)
            pt_target = pt_race_root / ".tmp"

            def plant_pt_symlink(path, mode=0o777, *args, **kwargs):
                if Path(path) == pt_target:
                    pt_target.symlink_to(pt_victim)
                    raise FileExistsError(17, "exists")
                return real_mkdir(path, mode, *args, **kwargs)

            with mock.patch("os.mkdir", side_effect=plant_pt_symlink), \
                 mock.patch("sys.stderr", io.StringIO()):
                self.assertIsNone(PT.configure_project_tmp(root=pt_race_root))
            self.assertEqual(pt_victim.stat().st_mode & 0o777, 0o755)

    def test_existing_usable_tmpdir_env_is_honored_verbatim(self):
        """An explicit writable TMPDIR is used as-is: no creation, no env rewrite."""
        with tempfile.TemporaryDirectory() as td:
            os.environ["TMPDIR"] = td
            created = C.configure_tmp_dir()
            self.assertEqual(created, Path(td))
            self.assertFalse((Path(td) / ".tmp").exists())
            self.assertIs(tempfile.tempdir, self._old_tempdir)

    def test_unusable_tmpdir_env_falls_back_to_project_tmp(self):
        """A non-directory TMPDIR is declined and the hardened project dir wins."""
        with tempfile.TemporaryDirectory() as td:
            bogus = Path(td) / "bogus"
            bogus.write_text("not a dir", encoding="utf-8")
            sandbox = Path(td) / "project-tmp"
            os.environ["TMPDIR"] = str(bogus)
            captured_warnings = []
            with mock.patch("lib.common.paths.tmp_dir", return_value=sandbox), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                created = C.configure_tmp_dir()
            self.assertEqual(created, sandbox)
            self.assertEqual(os.environ["TMPDIR"], str(sandbox))
            self.assertTrue(any(str(bogus) in w and "TMPDIR" in w for w in captured_warnings))

    def test_decline_warning_is_logged_once_per_candidate_and_reason(self):
        """Repeated refusals of the same candidate do not repeat the warning."""
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / ".tmp"
            target.write_text("stale", encoding="utf-8")
            captured_warnings = []
            with mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                self.assertIsNone(C.configure_tmp_dir(base=target))
                self.assertIsNone(C.configure_tmp_dir(base=target))
                self.assertIsNone(C.configure_tmp_dir(base=target))
            self.assertEqual(len([w for w in captured_warnings if str(target) in w]), 1)

    def test_mkdtemp_in_degrades_when_parent_refuses(self):
        """A temp parent that vanishes between validation and mkdtemp degrades."""
        from lib.common import paths as paths_mod

        with tempfile.TemporaryDirectory() as td:
            captured_warnings = []
            real_mkdtemp = tempfile.mkdtemp

            def flaky_mkdtemp(*args, **kwargs):
                if kwargs.get("dir") == td:
                    raise FileNotFoundError(2, "vanished")
                return real_mkdtemp(*args, **kwargs)

            with mock.patch("tempfile.mkdtemp", side_effect=flaky_mkdtemp), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                tempfile.tempdir = td
                d = paths_mod._mkdtemp_in(td, "secaudit-degrade-")
                self.assertNotEqual(tempfile.tempdir, td)
            try:
                self.assertTrue(d.is_dir())
                self.assertFalse(str(d).startswith(str(td)))
            finally:
                shutil.rmtree(d, ignore_errors=True)
            self.assertTrue(any("mkdtemp mid-run" in w for w in captured_warnings))

            # Calling pytest_sessionstart twice must not overwrite the original saved TMPDIR/tempdir.
            import tests.conftest as cf
            saved_flag, saved_env, saved_td = cf._tmp_env_saved, dict(cf._saved_tmp_env), cf._saved_tempfile_tempdir
            cf._tmp_env_saved = False
            try:
                os.environ["TMPDIR"] = td
                tempfile.tempdir = td
                with mock.patch.object(C, "configure_tmp_dir"):
                    cf.pytest_sessionstart(None)
                    os.environ["TMPDIR"] = str(Path(td) / "inner")
                    tempfile.tempdir = str(Path(td) / "inner")
                    cf.pytest_sessionstart(None)
                cf.pytest_sessionfinish(None, 0)
                self.assertEqual(os.environ.get("TMPDIR"), td)
                self.assertEqual(tempfile.tempdir, td)
            finally:
                cf._tmp_env_saved = saved_flag
                cf._saved_tmp_env.clear()
                cf._saved_tmp_env.update(saved_env)
                cf._saved_tempfile_tempdir = saved_td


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

        # load_findings is the public compat wrapper; the artefact-reading
        # implementation it (and the diagnostics variant) share must reference
        # every stage artefact the coverage table counts.
        source = inspect.getsource(R.load_findings_with_diagnostics)
        for stage, rel_path in COV.STAGE_ARTEFACTS.items():
            if stage == "inventory":
                continue
            fname = Path(rel_path).name
            self.assertIn(fname, source, f"{fname} should be referenced in load_findings_with_diagnostics")

        # render_app builds its population through the shared view model; the
        # artefact reads (inventory.json included) live there now.
        self.assertIn("build_view_model", inspect.getsource(R.render_app))
        self.assertIn("inventory.json", inspect.getsource(RV.build_view_model))

    def test_clean_preserves_all_report_artefacts(self):
        from lib import clean as CL
        from lib import coverage as COV

        preserved = set(COV.STAGE_ARTEFACTS.values()) | {
            "apk.path", "findings.all.json", "artefact_health.json",
        }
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
            "zap": {"mode": "protect", "port": 9999, "host": "127.0.0.2", "api_key_env": "CUSTOM_ZAP_KEY_ENV"},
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
        self.assertEqual(Z._url("/version", cfg=custom_cfg), "http://127.0.0.2:9999/JSON/version")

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

    def test_json_log_format_emits_valid_jsonl_and_sanitizes_controls(self):
        out = io.StringIO()
        err = io.StringIO()
        prev_fmt = C.set_log_format("json")
        prev_verb = C.set_verbosity(C.LOG_VERBOSE)
        try:
            with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
                 mock.patch("sys.stdout", out), \
                 mock.patch("sys.stderr", err):
                C.debug("dbg detail", module="cli")
                C.info("note", module="static")
                C.log("starting")
                C.ok("done")
                C.warn("line1\n[ok] forged\r\x1b[31mred", module="sta\x1b[31mtic\r\n")
                C.err("boom\x00here", module="mobsf")
        finally:
            C.set_log_format(prev_fmt)
            C.set_verbosity(prev_verb)

        out_lines = out.getvalue().splitlines()
        err_lines = err.getvalue().splitlines()
        self.assertEqual(len(out_lines), 5, out_lines)
        self.assertEqual(len(err_lines), 1, err_lines)
        self.assertNotIn("\x1b", out.getvalue())
        self.assertNotIn("\x00", err.getvalue())

        records = [json.loads(line) for line in out_lines]
        self.assertEqual(
            [r["level"] for r in records],
            ["debug", "info", "log", "ok", "warn"],
        )
        for rec in records:
            self.assertEqual(set(rec.keys()), {"ts", "level", "module", "msg"})
            self.assertRegex(rec["ts"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(records[0]["module"], "cli")
        self.assertEqual(records[4]["module"], "static")
        self.assertIn("\\n[ok] forged\\r", records[4]["msg"])
        self.assertIn("\\x1b[31mred", records[4]["msg"])

        err_rec = json.loads(err_lines[0])
        self.assertEqual(err_rec["level"], "error")
        self.assertEqual(err_rec["module"], "mobsf")
        self.assertEqual(err_rec["msg"], "boom\\x00here")

    def test_log_format_env_var_and_override_precedence(self):
        prev_fmt = C.set_log_format(None)
        try:
            with mock.patch.dict(os.environ, {"SECAUDIT_LOG_FORMAT": "json"}):
                self.assertEqual(C.get_log_format(), "json")
                out = io.StringIO()
                with mock.patch("sys.stdout", out):
                    C.info("via env")
                self.assertEqual(json.loads(out.getvalue())["msg"], "via env")

                C.set_log_format("text")
                self.assertEqual(C.get_log_format(), "text")
                out_text = io.StringIO()
                with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
                     mock.patch("sys.stdout", out_text):
                    C.info("via override")
                self.assertEqual(out_text.getvalue().strip(), "[i] via override")

            with self.assertRaises(ValueError):
                C.set_log_format("xml")
        finally:
            C.set_log_format(prev_fmt)

    def test_verbosity_quiet_and_verbose_filtering(self):
        prev_fmt = C.set_log_format("text")
        prev_verb = C.get_verbosity()
        try:
            for level, expected_out, expected_err in (
                (C.LOG_NORMAL, ["[i] i", "[+] l", "[ok] o", "[!] w"], ["[x] e"]),
                (C.LOG_QUIET, ["[!] w"], ["[x] e"]),
                (C.LOG_VERBOSE, ["[d] d", "[i] i", "[+] l", "[ok] o", "[!] w"], ["[x] e"]),
            ):
                with self.subTest(level=level):
                    C.set_verbosity(level)
                    out = io.StringIO()
                    err = io.StringIO()
                    with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
                         mock.patch("sys.stdout", out), \
                         mock.patch("sys.stderr", err):
                        C.debug("d")
                        C.info("i")
                        C.log("l")
                        C.ok("o")
                        C.warn("w")
                        C.err("e")
                    self.assertEqual(out.getvalue().splitlines(), expected_out)
                    self.assertEqual(err.getvalue().splitlines(), expected_err)
        finally:
            C.set_log_format(prev_fmt)
            C.set_verbosity(prev_verb)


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


class TestBootEmulatorFlags(unittest.TestCase):
    """Pin the emulator boot argv and boot-failure cleanup (device.boot_emulator).

    The headless SIGSEGV fix (2026-12-16) makes ``-gpu host`` load-bearing:
    headless boots with ``-gpu guest`` crash this QEMU build.  The defaults
    always survive (custom ``opts`` overlay per flag, never replace the set),
    the headless guarantee is enforced on the merged argv regardless of its
    shape, a renderer failure surfaces the emulator's exit code instead of
    burning the boot timeout, and a hung boot is group-killed while a
    registered-but-slow one is left running.
    """

    def _boot(self, headless=False, opts=None, poll_returns=None,
              adb_out="1\n", boot_lists=True, timeout=None, devices_out="",
              work_dir=None, avd="Root", raw_probe_raises=False):
        """Run boot_emulator under full mocks; return (cmd, proc, serial,
        warnings, killed).  ``adb_out`` is what getprop reports (``"1"`` =
        boot completed); ``devices_out`` is the raw ``adb devices`` payload
        the cleanup check sees (an ``offline`` emulator still counts as
        registered); ``boot_lists=False`` keeps ``list_devices()`` empty so
        the emulator never registers through the device-state path;
        ``work_dir`` overrides the fake work dir (e.g. to test the
        DEVNULL degradation)."""
        from lib import device as D

        captured: dict = {}
        warnings: list[str] = []
        killed: list = []
        tmp = tempfile.mkdtemp() if work_dir is None else work_dir
        self.last_tmp = str(tmp)
        if work_dir is None:
            self.addCleanup(shutil.rmtree, tmp, True)

        class FakeProc:
            def __init__(self):
                # An exited Popen reports its returncode; a live one None.
                # A real pid lets the pgid capture succeed under the mocks.
                self.pid = os.getpid()
                self.returncode = poll_returns
                self._poll = (lambda: poll_returns) if poll_returns is not None \
                    else (lambda: None)

            def poll(self):
                return self._poll()

            def wait(self, timeout=None):
                return 0

            def kill(self):
                pass

        proc_holder: list = []

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = list(cmd)
            captured["kwargs"] = dict(kwargs)
            self.last_popen_kwargs = captured["kwargs"]
            sink = kwargs.get("stdout")
            if hasattr(sink, "write"):
                sink.write(b"emulator boot output\n")
            proc = FakeProc()
            proc_holder.append(proc)
            return proc

        calls = {"n": 0}

        def fake_list():
            calls["n"] += 1
            if calls["n"] == 1 or not boot_lists:
                return []
            return [{"serial": "emulator-5554"}]

        def fake_adb(*a, **kw):
            if a and a[0] == "devices":
                if raw_probe_raises:
                    raise C.StageUnavailable("adb devices failed: boom")
                return _completed(devices_out)
            return _completed(adb_out)

        with mock.patch.object(D, "_emulator_bin", return_value="/fake/emulator"), \
             mock.patch.object(D, "list_devices", side_effect=fake_list), \
             mock.patch.object(D, "adb", side_effect=fake_adb), \
             mock.patch.object(D.subprocess, "Popen", side_effect=fake_popen), \
             mock.patch.object(D.time, "sleep"), \
             mock.patch.object(D, "_kill_pgid", side_effect=lambda pg, p=None: killed.append(pg)), \
             mock.patch.object(D.C, "work_dir", return_value=Path(tmp)), \
             mock.patch.object(C, "warn", side_effect=lambda msg="": warnings.append(msg)):
            serial = D.boot_emulator(avd, headless=headless, opts=opts,
                                     timeout=timeout if timeout is not None else
                                     (6 if poll_returns is not None else 300))
        return captured.get("cmd"), (proc_holder[0] if proc_holder else None), \
            serial, warnings, killed

    def test_windowed_boot_uses_guest_without_no_window(self):
        cmd, _, _, _, _ = self._boot()
        self.assertIn("-gpu", cmd)
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "guest")
        self.assertNotIn("-no-window", cmd)

    def test_headless_boot_uses_host_and_no_window(self):
        cmd, _, _, _, _ = self._boot(headless=True)
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "host")
        self.assertIn("-no-window", cmd)

    def test_opts_overlay_the_defaults_without_dropping_them(self):
        """Custom opts overlay the matching default's value — the rest of the
        default set (-no-snapshot-save, -no-audio) survives, the overridden
        -memory is replaced rather than duplicated, and a windowed call keeps
        the caller's renderer choice untouched."""
        cmd, _, _, _, _ = self._boot(opts=["-memory", "2048"])
        self.assertIn("-no-snapshot-save", cmd)
        self.assertIn("-no-audio", cmd)
        self.assertEqual(cmd.count("-memory"), 1)
        self.assertEqual(cmd[cmd.index("-memory") + 1], "2048")
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "guest")

    def test_headless_opts_merge_keeps_custom_flags_and_forces_host(self):
        """The headless guarantee is enforced on the merged argv: custom flags
        survive, the crashing guest renderer is forced to host, and
        -no-window is appended."""
        cmd, _, _, _, _ = self._boot(headless=True, opts=["-memory", "2048", "-gpu", "guest"])
        self.assertIn("-no-snapshot-save", cmd)
        self.assertIn("-no-audio", cmd)
        self.assertEqual(cmd.count("-memory"), 1)
        self.assertEqual(cmd[cmd.index("-memory") + 1], "2048")
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "host")
        self.assertIn("-no-window", cmd)
        self.assertNotIn("guest", cmd)

    def test_headless_normalizes_duplicate_and_equals_gpu_forms(self):
        """Every -gpu occurrence is normalized — a duplicate pair later in
        the list and the -gpu=value spelling cannot smuggle guest back in."""
        cmd, _, _, _, _ = self._boot(
            headless=True, opts=["-gpu", "host", "-gpu", "guest"])
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "host")
        self.assertNotIn("guest", cmd)
        cmd, _, _, _, _ = self._boot(headless=True, opts=["-gpu=guest"])
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "host")
        self.assertNotIn("guest", cmd)

    def test_headless_rescues_a_valueless_trailing_gpu(self):
        """A bare trailing -gpu carries no value; the base pair already
        supplies one, so the bare token is dropped and the single remaining
        -gpu is the forced host renderer (no guest, no invalid argv)."""
        cmd, _, _, _, _ = self._boot(headless=True, opts=["-gpu"])
        self.assertEqual(cmd.count("-gpu"), 1)
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "host")
        self.assertNotIn("guest", cmd)

    def test_headless_explicit_software_renderer_is_honored(self):
        """A caller choosing a headless-safe software renderer keeps it —
        only the crashing guest mode is overridden."""
        cmd, _, _, _, _ = self._boot(headless=True, opts=["-gpu", "swiftshader"])
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "swiftshader")

    def test_emulator_exit_during_boot_reports_rc_without_burning_timeout(self):
        """A renderer failure exits the emulator process within a second;
        the loop must detect the death immediately (not poll adb for the
        rest of the boot window) and the cleanup must surface the exit code."""
        import time as time_mod
        adb_calls = {"n": 0}
        real_completed = _completed

        def counting_adb(*a, **kw):
            adb_calls["n"] += 1
            return real_completed("0\n")

        started = time_mod.monotonic()
        # A counting adb and a LONG timeout: the in-loop death check must
        # break out long before the window expires.
        from lib import device as D
        warnings: list[str] = []
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)

        class FakeProc:
            pid = os.getpid()
            returncode = 1

            def poll(self):
                return 1

            def wait(self, timeout=None):
                return 0

            def kill(self):
                pass

        with mock.patch.object(D, "_emulator_bin", return_value="/fake/emulator"), \
             mock.patch.object(D, "list_devices", return_value=[]), \
             mock.patch.object(D, "adb", side_effect=counting_adb), \
             mock.patch.object(D.subprocess, "Popen",
                               side_effect=lambda c, **kw: FakeProc()), \
             mock.patch.object(D.time, "sleep"), \
             mock.patch.object(D, "_kill_pgid", side_effect=lambda pg, p=None: None), \
             mock.patch.object(D.C, "work_dir", return_value=Path(tmp)), \
             mock.patch.object(C, "warn", side_effect=lambda msg="": warnings.append(msg)):
            serial = D.boot_emulator("Root", timeout=60)
        elapsed = time_mod.monotonic() - started
        self.assertIsNone(serial)
        self.assertLess(elapsed, 10, f"boot loop burned {elapsed:.1f}s on a dead emulator")
        self.assertLessEqual(adb_calls["n"], 5, "adb polled after the emulator died")
        self.assertTrue(any("rc=139" in w or "rc=1" in w for w in warnings), warnings)
        self.assertTrue(any("emulator exited during boot" in w for w in warnings), warnings)

    def test_hung_boot_that_never_registers_is_group_killed(self):
        """An emulator adb never sees (hung boot) is group-killed — no
        orphans holding a serial/port on a shared host — and boot_emulator
        returns None (nothing recoverable to wait on)."""
        cmd, proc, serial, warnings, killed = self._boot(
            adb_out="", timeout=0.05, boot_lists=False)
        self.assertIsNone(serial)
        self.assertEqual(len(killed), 1)
        self.assertTrue(any("never registered with adb; killed" in w for w in warnings),
                        warnings)

    def test_registered_slow_boot_is_left_running_and_surfaced(self):
        """A registered emulator that outlived the boot window is a slow cold
        boot — recoverable, so it must NOT be killed, and its serial is
        returned so the caller can wait on that exact emulator."""
        cmd, proc, serial, warnings, killed = self._boot(adb_out="0\n", timeout=0.05)
        self.assertEqual(serial, "emulator-5554")
        self.assertEqual(len(killed), 0)
        self.assertTrue(any("left running" in w for w in warnings), warnings)

    def test_transient_probe_failure_fails_open(self):
        """A transient adb failure during the cleanup probe must not decide
        a live process's fate: the emulator is left running, not killed."""
        cmd, proc, serial, warnings, killed = self._boot(
            adb_out="0\n", timeout=0.05, boot_lists=False, raw_probe_raises=True)
        self.assertEqual(serial, "emulator-5554")
        self.assertEqual(len(killed), 0)
        self.assertTrue(any("cleanup probe failed" in w for w in warnings), warnings)

    def test_boot_log_is_written_and_referenced(self):
        """The emulator's output is captured under work/ and the failure
        warning names the file — a regression back to DEVNULL fails this."""
        cmd, proc, serial, warnings, _ = self._boot(
            adb_out="", timeout=0.05, boot_lists=False)
        logs = list(Path(self.last_tmp).glob("emulator-boot-Root-*.log"))
        self.assertEqual(len(logs), 1, warnings)
        self.assertGreater(logs[0].stat().st_size, 0)
        self.assertTrue(any(str(logs[0]) in w for w in warnings), warnings)

    def test_offline_emulator_counts_as_registered(self):
        """adb reports a booting emulator as ``offline`` before ``device`` —
        an offline serial in the raw device list means a slow boot is left
        running (and its serial surfaced), not killed as 'never
        registered'."""
        cmd, proc, serial, warnings, killed = self._boot(
            adb_out="", timeout=0.05, boot_lists=False,
            devices_out="List of devices attached\nemulator-5554\toffline\n")
        self.assertEqual(serial, "emulator-5554")
        self.assertEqual(len(killed), 0)
        self.assertTrue(any("left running" in w for w in warnings), warnings)

    def test_effectively_headless_via_opts_forces_host(self):
        """opts=["-no-window"] with headless=False is a headless boot in
        disguise — the renderer guarantee must apply to it too."""
        cmd, _, _, _, _ = self._boot(opts=["-no-window"])
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "host")
        self.assertIn("-no-window", cmd)

    def test_windowed_bare_value_flag_is_dropped(self):
        """A bare -gpu carries no value and the base pair already supplies
        one: it is dropped (both modes) instead of shipped as invalid argv."""
        cmd, _, _, _, _ = self._boot(opts=["-gpu"])
        self.assertEqual(cmd.count("-gpu"), 1)
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "guest")

    def test_boot_log_survives_unwritable_work_dir(self):
        """An unwritable work dir degrades to DEVNULL — the boot proceeds
        (no crash from the log setup) and the warning names no log file."""
        blocker = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, blocker, True)
        fence = Path(blocker) / "fence"
        fence.write_text("not a directory")
        cmd, proc, serial, warnings, _ = self._boot(
            adb_out="1\n", work_dir=fence / "work")
        self.assertEqual(serial, "emulator-5554")
        self.assertTrue(all("see " not in w for w in warnings), warnings)

    def test_dead_after_registration_still_warns(self):
        """The emulator dying inside the final poll window (after the loop's
        last check) must still surface the exit code — the old code lost
        this failure silently."""
        cmd, proc, serial, warnings, _ = self._boot(
            adb_out="0\n", poll_returns=1, timeout=0.05)
        self.assertIsNone(serial)
        self.assertTrue(any("exited during boot (rc=1)" in w for w in warnings), warnings)

    def test_signal_death_is_reported_as_posix_rc(self):
        """POSIX signal deaths report negative returncode; the warning shows
        the conventional 128+n form so the documented rc=139 is greppable."""
        cmd, proc, serial, warnings, _ = self._boot(
            adb_out="0\n", poll_returns=-11, timeout=0.05)
        self.assertTrue(any("rc=139" in w for w in warnings), warnings)

    def test_select_device_recovers_a_slow_booting_emulator(self):
        """boot_emulator surfaces the serial of a left-running slow boot;
        select_device waits on that exact emulator for a bounded grace
        instead of failing immediately."""
        from lib import device as D
        with mock.patch.object(D, "list_devices", return_value=[]), \
             mock.patch.object(D, "emulator_avds", return_value=["Root"]), \
             mock.patch.object(D, "boot_emulator",
                               side_effect=lambda avd, **kw: "emulator-5554"), \
             mock.patch.object(D, "_wait_boot_completed", return_value=True), \
             mock.patch.object(D.C, "warn") as warn:
            serial = D.select_device(cfg={"device": {}})
        self.assertEqual(serial, "emulator-5554")
        self.assertFalse(any("boot failed" in str(c) for c in warn.call_args_list))

    def test_select_device_gives_up_after_the_recovery_grace(self):
        """A left-running emulator that is still not booted after the bounded
        recovery grace is reported and left running — never killed."""
        from lib import device as D
        with mock.patch.object(D, "list_devices", return_value=[]), \
             mock.patch.object(D, "emulator_avds", return_value=["Root"]), \
             mock.patch.object(D, "boot_emulator",
                               side_effect=lambda avd, **kw: "emulator-5554"), \
             mock.patch.object(D, "_wait_boot_completed", return_value=False), \
             mock.patch.object(D, "_kill_pgid",
                               side_effect=lambda pg, p=None: (_ for _ in ()).throw(
                                   AssertionError("recovery must not kill"))), \
             mock.patch.object(D.C, "warn") as warn:
            serial = D.select_device(cfg={"device": {}})
        self.assertIsNone(serial)
        self.assertTrue(any("still booting after the recovery window" in str(c)
                            for c in warn.call_args_list), warn.call_args_list)
        self.assertFalse(any("boot failed" in str(c) for c in warn.call_args_list))

    def test_select_device_threads_boot_config(self):
        """device.emulator_headless/emulator_gpu/boot_timeout_sec reach
        boot_emulator (previously an inert key and an unreachable knob)."""
        from lib import device as D
        cfg = {"device": {"boot_timeout_sec": 42, "emulator_headless": True,
                          "emulator_gpu": "swiftshader"}}
        with mock.patch.object(D, "list_devices", return_value=[]), \
             mock.patch.object(D, "emulator_avds", return_value=["Root"]), \
             mock.patch.object(D, "boot_emulator",
                               side_effect=lambda avd, **kw: "emulator-5554") as be, \
             mock.patch.object(D, "_wait_boot_completed", return_value=True), \
             mock.patch.object(D.C, "CONFIG", cfg):
            serial = D.select_device(cfg=cfg)
        self.assertEqual(serial, "emulator-5554")
        be.assert_called_once_with("Root", timeout=42, headless=True,
                                   opts=["-gpu", "swiftshader"])

    def test_select_device_tolerates_mistyped_device_values(self):
        """Config validation is warn-only: a mistyped emulator_gpu/emulator_headless
        must degrade (warn + defaults) instead of crashing device selection —
        and a quoted "false" must not silently enable headless."""
        from lib import device as D
        cfg = {"device": {"emulator_gpu": 8080, "emulator_headless": "false"}}
        with mock.patch.object(D, "list_devices", return_value=[]), \
             mock.patch.object(D, "emulator_avds", return_value=["Root"]), \
             mock.patch.object(D, "boot_emulator",
                               side_effect=lambda avd, **kw: "emulator-5554") as be, \
             mock.patch.object(D, "_wait_boot_completed", return_value=True), \
             mock.patch.object(D.C, "warn") as warn:
            serial = D.select_device(cfg=cfg)
        self.assertEqual(serial, "emulator-5554")
        be.assert_called_once_with("Root", timeout=300, headless=False, opts=None)
        self.assertTrue(any("invalid device.emulator_gpu" in str(c)
                            for c in warn.call_args_list), warn.call_args_list)

    def test_select_device_coerces_and_clamps_the_boot_timeout(self):
        """boot_timeout_sec was warn-only validated: a string must coerce, a
        non-numeric value must fall back to 300, and absurd values clamp to
        a sane 30..900 range instead of reaching time arithmetic raw."""
        from lib import device as D
        for raw, expect in (("600", 600), ("garbage", 300), (None, 300), (99999, 900)):
            with mock.patch.object(D, "list_devices", return_value=[]), \
                 mock.patch.object(D, "emulator_avds", return_value=["Root"]), \
                 mock.patch.object(D, "boot_emulator",
                                   side_effect=lambda avd, **kw: "emulator-5554") as be, \
                 mock.patch.object(D, "_wait_boot_completed", return_value=True):
                D.select_device(cfg={"device": {"boot_timeout_sec": raw}})
            self.assertEqual(be.call_args.kwargs["timeout"], expect, raw)

    def test_qemu_passthrough_is_never_rewritten(self):
        """Everything after -qemu is QEMU's own argv: the renderer guarantee
        applies to the toolkit's flags, never inside the passthrough tail."""
        cmd, _, _, _, _ = self._boot(headless=True, opts=["-qemu", "-gpu", "guest"])
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "host")
        tail = cmd[cmd.index("-qemu"):]
        self.assertEqual(tail, ["-qemu", "-gpu", "guest"])

    def test_repeated_booleans_are_never_duplicated(self):
        """A caller re-supplying a boolean (even one not in the defaults,
        like -no-window) must not ship duplicate switches."""
        cmd, _, _, _, _ = self._boot(opts=["-no-window", "-no-window"])
        self.assertEqual(cmd.count("-no-window"), 1)
        self.assertEqual(cmd[cmd.index("-gpu") + 1], "host")
        cmd, _, _, _, _ = self._boot(opts=["-no-audio", "-no-audio"])
        self.assertEqual(cmd.count("-no-audio"), 1)

    def test_log_names_are_unique_across_boots(self):
        """A same-process re-boot must not truncate the previous boot's log
        (its emulator may still be running): per-boot names differ."""
        _, _, _, w1, _ = self._boot(adb_out="", timeout=0.05, boot_lists=False)
        _, _, _, w2, _ = self._boot(adb_out="", timeout=0.05, boot_lists=False)
        p1 = next(w.split("see ", 1)[1] for w in w1 if "see " in w)
        p2 = next(w.split("see ", 1)[1] for w in w2 if "see " in w)
        self.assertNotEqual(p1, p2)

    def test_boot_log_stays_inside_the_work_dir_for_a_hostile_avd(self):
        """An AVD name with path separators must not escape the work dir in
        the boot-log filename."""
        cmd, proc, serial, warnings, _ = self._boot(
            adb_out="", timeout=0.05, boot_lists=False, avd="../../evil")
        logs = list(Path(self.last_tmp).glob("emulator-boot-*.log"))
        self.assertEqual(len(logs), 1, warnings)
        self.assertEqual(logs[0].resolve().parent, Path(self.last_tmp).resolve())
        self.assertNotIn("/", logs[0].name)
        self.assertTrue(any(str(logs[0]) in w for w in warnings), warnings)

    def test_headless_env_is_allowlisted_and_windowed_env_denylisted(self):
        """The emulator's output is persisted: a headless boot runs from a
        tight allowlist that still carries the display session (`-gpu host`
        renders through the host GL stack — verified it fails without
        DISPLAY); neither path ever carries the service credentials."""
        env_overlay = {"MOBSF_API_KEY": "secret", "AWS_SECRET_ACCESS_KEY": "aws-secret",
                       "GH_TOKEN": "gh-secret", "DISPLAY": ":99", "HOME": "/home/x",
                       "ANDROID_HOME": "/tmp/fake-sdk"}
        with mock.patch.dict(os.environ, env_overlay):
            _, _, _, _, _ = self._boot(headless=True, adb_out="1\n", boot_lists=False)
            headless_env = self.last_popen_kwargs["env"]
            _, _, _, _, _ = self._boot(adb_out="1\n", boot_lists=False)
            windowed_env = self.last_popen_kwargs["env"]
        for key in ("MOBSF_API_KEY", "AWS_SECRET_ACCESS_KEY", "GH_TOKEN"):
            self.assertNotIn(key, headless_env)
            self.assertNotIn(key, windowed_env)
        self.assertEqual(headless_env.get("DISPLAY"), ":99")
        self.assertIn("PATH", headless_env)
        self.assertEqual(headless_env.get("ANDROID_HOME"), "/tmp/fake-sdk")
        self.assertEqual(windowed_env.get("DISPLAY"), ":99")
        self.assertEqual(windowed_env.get("HOME"), "/home/x")


def _completed(stdout: str):
    import subprocess
    r = subprocess.CompletedProcess([], 0)
    r.stdout = stdout
    return r


class TestAnalyzerContainerProvenance(unittest.TestCase):
    """The analyzer sidecar's digest pin and recorded identity.

    The sidecar is built locally, so the pin is the image ID
    (``docker image inspect --format {{.Id}}``), not a registry RepoDigest.
    The resolution helpers enforce it in one place: a malformed pin refuses
    the container route loudly (a typo must never degrade into a floating
    image), a pin that does not match the installed image refuses the route,
    and an unpinned sidecar warns once per process while it is actually
    used.  Every container-route consumer resolves through the same call, so
    the recorded provenance ({analyzer_container, analyzer_container_id})
    always describes the image that really executed.
    """

    IMAGE = "secaudit-analyzers:latest"
    ID = "sha256:" + "ab" * 32

    def setUp(self):
        from lib.common import tools as TOOLS
        TOOLS._FLOATING_IMAGE_WARNED.clear()
        TOOLS._DIGEST_PROBLEM_WARNED.clear()

    def _docker(self, image_id: str = ""):
        """Patch docker discovery + inspect for an offline test."""
        return (
            mock.patch.object(C, "which", side_effect=lambda n: "/usr/bin/docker" if n == "docker" else None),
            mock.patch.object(
                C, "run_bounded",
                return_value=C.BoundedResult(0, (image_id + "\n") if image_id else "", "", False, 0.01),
            ),
        )

    def test_digest_normalization_accepts_bare_hex_and_canonical_form(self):
        pin = "a" * 64
        self.assertEqual(C.analyzer_container_digest({"plugins": {"container_image_digest": pin}}),
                         f"sha256:{pin}")
        self.assertEqual(
            C.analyzer_container_digest({"plugins": {"container_image_digest": f"sha256:{pin}"}}),
            f"sha256:{pin}")
        self.assertEqual(C.analyzer_container_digest({"plugins": {"container_image_digest": ""}}), "")
        self.assertEqual(C.analyzer_container_digest({}), "")
        # Wrong algorithm, wrong length and uppercase are unusable (empty),
        # never silently built into a broken reference.
        self.assertEqual(C.analyzer_container_digest({"plugins": {"container_image_digest": "md5:" + "a" * 32}}), "")
        self.assertEqual(C.analyzer_container_digest({"plugins": {"container_image_digest": "sha256:xyz"}}), "")
        self.assertEqual(C.analyzer_container_digest({"plugins": {"container_image_digest": "A" * 64}}), "")

    def test_digest_problem_names_malformed_pins_but_not_unset(self):
        self.assertEqual(C.analyzer_container_digest_problem({}), "")
        self.assertEqual(
            C.analyzer_container_digest_problem({"plugins": {"container_image_digest": "sha256:" + "a" * 64}}), "")
        problem = C.analyzer_container_digest_problem({"plugins": {"container_image_digest": "md5:abc"}})
        self.assertIn("unsupported algorithm", problem)
        problem = C.analyzer_container_digest_problem({"plugins": {"container_image_digest": "nothex"}})
        self.assertIn("expected sha256", problem)

    def test_identity_and_availability_agree_on_a_pinned_matching_image(self):
        w, r = self._docker(self.ID)
        cfg = {"plugins": {"container_image": self.IMAGE,
                           "container_image_digest": self.ID}}
        with w, r:
            self.assertEqual(C.has_analyzer_container(cfg), self.IMAGE)
            identity = C.analyzer_container_identity(cfg)
        self.assertEqual(identity, {"analyzer_container": self.IMAGE,
                                    "analyzer_container_id": self.ID})

    def test_mismatched_pin_refuses_the_route_and_warns(self):
        w, r = self._docker("sha256:" + "cd" * 32)
        cfg = {"plugins": {"container_image": self.IMAGE,
                           "container_image_digest": self.ID}}
        with mock.patch.object(C, "warn") as warn, w, r:
            self.assertIsNone(C.has_analyzer_container(cfg))
            self.assertIsNone(C.analyzer_container_identity(cfg))
        self.assertTrue(warn.called)
        self.assertIn("does not match", warn.call_args[0][0])

    def test_malformed_pin_refuses_the_route_and_never_floats(self):
        w, r = self._docker(self.ID)
        cfg = {"plugins": {"container_image": self.IMAGE,
                           "container_image_digest": "md5:abc"}}
        with mock.patch.object(C, "warn") as warn, w, r as inspect_run:
            self.assertIsNone(C.has_analyzer_container(cfg))
        self.assertTrue(warn.called)
        self.assertIn("unusable", warn.call_args[0][0])
        # The refusal must not be a silent fallback into the floating image:
        # the inspect call is never reached with a malformed pin.
        self.assertFalse(inspect_run.called)

    def test_floating_sidecar_warns_once_per_process_while_used(self):
        w, r = self._docker(self.ID)
        cfg = {"plugins": {"container_image": self.IMAGE}}
        with mock.patch.object(C, "warn") as warn, w, r:
            self.assertEqual(C.has_analyzer_container(cfg), self.IMAGE)
            self.assertEqual(C.has_analyzer_container(cfg), self.IMAGE)
        self.assertEqual(warn.call_count, 1)
        self.assertIn("not digest-pinned", warn.call_args[0][0])

    def test_pinned_sidecar_does_not_emit_the_floating_warning(self):
        w, r = self._docker(self.ID)
        cfg = {"plugins": {"container_image": self.IMAGE,
                           "container_image_digest": self.ID}}
        with mock.patch.object(C, "warn") as warn, w, r:
            self.assertEqual(C.has_analyzer_container(cfg), self.IMAGE)
        warn.assert_not_called()

    def test_absent_image_stays_unavailable_and_quiet_for_the_default(self):
        w, r = self._docker("")
        with mock.patch.object(C, "warn") as warn, w, r:
            self.assertIsNone(C.has_analyzer_container({"plugins": {}}))
        warn.assert_not_called()

    def test_identity_is_none_when_the_route_is_unused(self):
        # No docker at all, no custom image: provenance stays None instead
        # of inventing an identity.
        with mock.patch.object(C, "which", return_value=None):
            self.assertIsNone(C.analyzer_container_identity({"plugins": {}}))
            self.assertIsNone(C.analyzer_container_identity(
                {"plugins": {"container_image": ""}}))

    def test_malformed_plugins_section_fails_closed_without_crashing(self):
        # validate_config only warns about a wrong-typed section, so the
        # digest helpers must guard by shape themselves: a garbage plugins
        # value reads as "no pin configured", never as a resolver crash.
        for bad in ("garbage", 7, True, ["a"], {"plugins": None}):
            cfg = bad if isinstance(bad, dict) else {"plugins": bad}
            self.assertEqual(C.analyzer_container_digest(cfg), "")
            self.assertEqual(C.analyzer_container_digest_problem(cfg), "")
            self.assertEqual(C.analyzer_container_image(cfg), C.DEFAULT_ANALYZER_CONTAINER_IMAGE)
            with mock.patch.object(C, "which", return_value=None):
                self.assertIsNone(C.has_analyzer_container(cfg))
                self.assertIsNone(C.analyzer_container_identity(cfg))

    def test_provenance_tool_versions_shape(self):
        rec = C.provenance_tool_versions(
            (("engine", "1.2.3"), ("empty", ""), ("flag", True), (None, "x")),
            container={"analyzer_container": self.IMAGE, "analyzer_container_id": self.ID},
        )
        self.assertEqual(
            rec,
            {"analyzer_container": self.IMAGE, "analyzer_container_id": self.ID,
             "engine": "1.2.3"},
        )
        # Sorted keys keep the record byte-stable across runs.
        self.assertEqual(list(rec), sorted(rec))
        self.assertEqual(C.provenance_tool_versions(None), {})
        self.assertEqual(C.provenance_tool_versions((("e", ""),)), {})

    def test_common_run_closes_child_stdout_and_stderr_pipes(self):
        res = C.run([sys.executable, "-c", "import sys; print('ok'); sys.stderr.write('err\\n')"])
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "ok")
        self.assertEqual(res.stderr.strip(), "err")

        real_popen = C.subprocess.Popen
        seen_procs: list = []

        def spy_popen(*args, **kwargs):
            p = real_popen(*args, **kwargs)
            seen_procs.append(p)
            return p

        with mock.patch.object(C.subprocess, "Popen", side_effect=spy_popen):
            C.run([sys.executable, "-c", "print('pipe-check')"])
        self.assertEqual(len(seen_procs), 1)
        self.assertTrue(seen_procs[0].stdout.closed)
        self.assertTrue(seen_procs[0].stderr.closed)


class TestConfigBool(unittest.TestCase):
    MALFORMED_BOOLS = ("false", "0", "no", 1, [])

    def test_config_bool_strict_behavior(self):
        with mock.patch.object(C, "warn") as mwarn:
            self.assertFalse(C.config_bool({}, "plugins.inherit_env", False))
            self.assertTrue(C.config_bool({}, "report.correlation", True))
            self.assertFalse(C.config_bool({"plugins": {"inherit_env": None}}, "plugins.inherit_env", False))
            self.assertTrue(C.config_bool({"plugins": {"inherit_env": True}}, "plugins.inherit_env", False))
            self.assertFalse(C.config_bool({"plugins": {"inherit_env": False}}, "plugins.inherit_env", True))
            self.assertTrue(C.config_bool({"plugins.inherit_env": True}, "plugins.inherit_env", False))
            self.assertFalse(C.config_bool({"plugins": "not-a-dict"}, "plugins.inherit_env", False))
        mwarn.assert_not_called()

        for bad in self.MALFORMED_BOOLS + ("true", "secret-token-value"):
            with self.subTest(bad=bad):
                with mock.patch.object(C, "warn") as mwarn:
                    self.assertFalse(C.config_bool({"plugins": {"inherit_env": bad}}, "plugins.inherit_env", False))
                mwarn.assert_called_once()
                msg = mwarn.call_args.args[0]
                self.assertIn("plugins.inherit_env", msg)
                self.assertIn(type(bad).__name__, msg)
                if isinstance(bad, str) and bad not in ("false", "0", "no", "true"):
                    self.assertNotIn(bad, msg)

        for bad in self.MALFORMED_BOOLS:
            with self.subTest(default_true_bad=bad):
                with mock.patch.object(C, "warn") as mwarn:
                    self.assertTrue(C.config_bool({"report": {"correlation": bad}}, "report.correlation", True))
                mwarn.assert_called_once()

    def test_child_env_fails_closed_on_malformed_inherit_env(self):
        for bad in self.MALFORMED_BOOLS:
            with self.subTest(bad=bad):
                with mock.patch.dict(os.environ, {"MOBSF_API_KEY": "secret", "HOST_ONLY": "1"}), \
                     mock.patch.object(C, "warn") as mwarn:
                    env = C.child_env({"plugins": {"inherit_env": bad}})
                self.assertEqual(env.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
                self.assertNotIn("MOBSF_API_KEY", env)
                self.assertNotIn("HOST_ONLY", env)
                mwarn.assert_called_once()

        with mock.patch.dict(os.environ, {"HOST_ONLY": "1"}):
            env = C.child_env({"plugins": {"inherit_env": True}})
        self.assertEqual(env.get("HOST_ONLY"), "1")

    def test_osv_and_mobsf_fail_closed_on_malformed_enabled(self):
        from lib import mobsf as M
        from lib import osv as OSV
        from lib import pipeline as PL

        for bad in self.MALFORMED_BOOLS:
            with self.subTest(bad=bad):
                with mock.patch.object(C, "warn") as mwarn, \
                     mock.patch.object(OSV, "_fetch_osv") as mfetch:
                    res = OSV.query_batch(
                        [{"name": "pkg", "version": "1.0.0", "ecosystem": "Maven"}],
                        cfg={"enabled": bad},
                    )
                self.assertEqual(res, [])
                mfetch.assert_not_called()
                mwarn.assert_called_once()

                with mock.patch.object(C, "warn") as mwarn, \
                     mock.patch.object(M, "_api_status") as mstatus:
                    rc = M.run([], cfg={"mobsf": {"enabled": bad}})
                    reach = M.check_reachability(cfg={"mobsf": {"enabled": bad}})
                    disabled = PL._mobsf_disabled(C.Config({"mobsf": {"enabled": bad}}))
                self.assertEqual(rc, 0)
                self.assertFalse(reach["enabled"])
                self.assertTrue(disabled)
                mstatus.assert_not_called()
                self.assertEqual(mwarn.call_count, 3)

        # Full-config wrappers and non-dict intermediate sections must not crash
        # and must preserve the dotted key name in warnings.
        for bad_cfg in (
            {"sca": "not-a-dict"},
            {"sca": {"osv": "not-a-dict"}},
            {"mobsf": "not-a-dict"},
        ):
            with self.subTest(bad_cfg=bad_cfg):
                if "sca" in bad_cfg:
                    with mock.patch.object(OSV, "_fetch_osv") as mfetch:
                        self.assertEqual(
                            OSV.query_batch(
                                [{"name": "pkg", "version": "1.0.0", "ecosystem": "Maven"}],
                                cfg=bad_cfg,
                            ),
                            [],
                        )
                    mfetch.assert_not_called()
                else:
                    self.assertFalse(M.check_reachability(cfg=bad_cfg)["enabled"])
        # Flat-dotted and mixed nested+flat sca.osv.* overrides must preserve
        # offline_db_path instead of falling through to outbound HTTPS.
        dep = [{"name": "pkg", "version": "1.0.0", "ecosystem": "Maven"}]
        for offline_cfg in (
            {"sca.osv.enabled": True, "sca.osv.offline_db_path": "/nonexistent/osv"},
            {"sca.osv.offline_db_path": "/nonexistent/osv"},
            {"sca": {"osv": {"enabled": True}}, "sca.osv.offline_db_path": "/nonexistent/osv"},
            {
                "sca": {"osv": {"enabled": False}},
                "sca.osv.enabled": True,
                "sca.osv.offline_db_path": "/nonexistent/osv",
            },
        ):
            with self.subTest(offline_cfg=offline_cfg):
                with mock.patch.object(OSV, "query_offline_db", return_value=[]) as moff, \
                     mock.patch.object(OSV, "_fetch_osv") as mfetch:
                    self.assertEqual(OSV.query_batch(dep, cfg=offline_cfg), [])
                moff.assert_called_once()
                mfetch.assert_not_called()
        # resolve_osv_cfg precedence: non-None flat overrides win, while flat
        # None leaves a nested offline_db_path intact (fail-safe).
        resolved_flat, _, _ = OSV.resolve_osv_cfg({
            "sca": {"osv": {"offline_db_path": "/nested/osv", "url": "https://mirror.example/osv"}},
            "sca.osv.offline_db_path": "/flat/osv",
            "sca.osv.url": None,
        })
        self.assertEqual(resolved_flat["offline_db_path"], "/flat/osv")
        self.assertEqual(resolved_flat["url"], "https://mirror.example/osv")
        for full_bad in (
            {"sca": {"osv": {"enabled": "false"}}},
            {"sca.osv.enabled": "bad"},
        ):
            with self.subTest(full_bad=full_bad):
                with mock.patch.object(C, "warn") as mwarn, \
                     mock.patch.object(OSV, "_fetch_osv") as mfetch:
                    self.assertEqual(
                        OSV.query_batch(
                            [{"name": "pkg", "version": "1.0.0", "ecosystem": "Maven"}],
                            cfg=full_bad,
                        ),
                        [],
                    )
                mfetch.assert_not_called()
                mwarn.assert_called_once()
                self.assertIn("sca.osv.enabled", mwarn.call_args.args[0])

    def test_ios_optional_tools_and_sdk_scan_fail_closed(self):
        from lib import semgrep_plugin as SGP
        from lib import static_scan_code as SSC
        from lib import static_scan_smali as SSS
        from lib.ios import analyse as IA
        from lib.ios import ipa as IPA
        from lib.ios import macho as MACHO

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dummy_ipa = root / "app.ipa"
            dummy_ipa.write_bytes(b"")
            dummy_wd = root / "wd"
            dummy_wd.mkdir()
            parsed = {
                "info_plist": {},
                "app_prefix": "Payload/App.app/",
                "provision_entitlements": {},
                "macho_bytes": b"",
                "macho_rel": "Payload/App.app/App",
                "macho_skip_reason": "empty",
                "framework": {"opaque": False},
                "subbundles_coverage": {},
                "app_extensions": [],
                "frameworks": [],
                "privacy_manifests": [],
                "has_main_privacy_manifest": True,
                "capacitor_plugins": [],
                "bundle_assets": {},
            }
            for bad in self.MALFORMED_BOOLS:
                with self.subTest(ios_bad=bad):
                    with mock.patch.object(IA, "inventory_ipa", return_value=(dummy_wd, {"package": "com.example.ios"})), \
                         mock.patch.object(IPA, "inspect_ipa", return_value=parsed), \
                         mock.patch.object(MACHO, "run_ipsw_info") as mipsw, \
                         mock.patch.object(C, "warn") as mwarn:
                        out = IA.analyse_ipa(dummy_ipa, cfg={"ios": {"enable_optional_tools": bad}})
                    mipsw.assert_not_called()
                    self.assertNotIn("optional_tools", out)
                    mwarn.assert_called_once()

            smali = root / "com" / "sdk" / "Lib.smali"
            smali.parent.mkdir(parents=True)
            smali.write_text(
                ".class public Lcom/sdk/Lib;\n"
                '.method public f()V\n'
                '    const-string v0, "DES"\n'
                '    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;\n'
                '    return-void\n'
                '.end method\n',
                encoding="utf-8",
            )
            java = root / "com" / "sdk" / "Lib.java"
            java.write_text(
                'class Lib { void f() { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }\n',
                encoding="utf-8",
            )
            # Positive control: genuine True scans the matching SDK snippets.
            with mock.patch.object(SSS.RC, "classify_path", return_value=("sdk", "com.sdk")):
                self.assertTrue(
                    SSS.scan_smali(root, cfg={"scan": {"include_sdk_scan": True}}, files=[smali])
                )
            with mock.patch.object(SSC.RC, "classify_path", return_value=("sdk", "com.sdk")):
                self.assertTrue(SSC.scan_code(root, cfg={"scan": {"include_sdk_scan": True}}))
            for bad in self.MALFORMED_BOOLS:
                with self.subTest(sdk_bad=bad):
                    with mock.patch.object(C, "warn") as mwarn, \
                         mock.patch.object(SSS.RC, "classify_path", return_value=("sdk", "com.sdk")):
                        self.assertEqual(
                            SSS.scan_smali(root, cfg={"scan": {"include_sdk_scan": bad}}, files=[smali]),
                            [],
                        )
                    mwarn.assert_called_once()

                    with mock.patch.object(C, "warn") as mwarn, \
                         mock.patch.object(SSC.RC, "classify_path", return_value=("sdk", "com.sdk")):
                        self.assertEqual(
                            SSC.scan_code(root, cfg={"scan": {"include_sdk_scan": bad}}),
                            [],
                        )
                    mwarn.assert_called_once()

                    with mock.patch.object(C, "warn") as mwarn, \
                         mock.patch.object(SGP.RC, "classify_path", return_value=("sdk", "com.sdk")):
                        findings, meta = SGP.parse_semgrep_output(
                            {"results": [{"check_id": "test.rule", "path": "com/sdk/Lib.java", "start": {"line": 1}}]},
                            cfg={"scan": {"include_sdk_scan": bad}},
                        )
                    self.assertEqual(findings, [])
                    self.assertEqual(meta["skipped_thirdparty"], 1)
                    mwarn.assert_called_once()

    def test_report_toggles_and_plugin_env_helpers_fail_closed(self):
        from lib import androguard_plugin as AGP
        from lib import correlate as CORR
        from lib import mitmproxy_plugin as MP
        from lib import objection_plugin as OP
        from lib import r2frida_plugin as R2P
        from lib import report_arbitrate as RA
        from lib import report_baseline as RB
        from lib import rizin_plugin as RZP
        from lib import syft_plugin as SYP

        for bad in self.MALFORMED_BOOLS + ("disabled",):
            with self.subTest(bad=bad):
                with mock.patch.dict(
                    os.environ,
                    {
                        "MOBSF_API_KEY": "secret",
                        "HOST_ONLY": "1",
                        "HTTP_PROXY": "http://127.0.0.1:9999",
                        "HTTPS_PROXY": "http://127.0.0.1:9999",
                        "ALL_PROXY": "socks5://127.0.0.1:9999",
                    },
                ), mock.patch.object(C, "warn") as mwarn:
                    op_env = OP._subprocess_env({"plugins": {"inherit_env": bad, "allow_network": bad}})
                    mp_env = MP._subprocess_env({"plugins": {"inherit_env": bad}})
                    ag_env = AGP._subprocess_env({"plugins": {"inherit_env": bad}})
                    rz_env = RZP._subprocess_env({"plugins": {"inherit_env": bad}})
                    r2_env = R2P._subprocess_env({"plugins": {"inherit_env": bad}})
                    sy_env = SYP._subprocess_env({"plugins": {"inherit_env": bad}})
                for env in (op_env, mp_env, ag_env, rz_env, r2_env, sy_env):
                    self.assertEqual(env.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
                    self.assertNotIn("HOST_ONLY", env)
                    self.assertNotIn("MOBSF_API_KEY", env)
                for pk in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
                    self.assertNotIn(pk, op_env)
                self.assertEqual(mwarn.call_count, 7)

                corr_pair = [
                    {
                        "rule_id": "R1",
                        "title": "Finding",
                        "severity": "medium",
                        "confidence": "likely",
                        "location": "com/example/A.java:10",
                        "source": "static",
                    },
                    {
                        "rule_id": "R1",
                        "title": "Finding",
                        "severity": "medium",
                        "confidence": "likely",
                        "location": "com/example/A.java:10",
                        "source": "mobsf",
                    },
                ]
                with mock.patch.object(C, "warn") as mwarn:
                    merged = CORR.correlate_findings(
                        corr_pair,
                        cfg={"report": {"correlation": bad}},
                        log_summary=False,
                    )
                self.assertEqual(len(merged), 1)
                mwarn.assert_called_once()

                with mock.patch.object(C, "warn") as mwarn:
                    RA.apply_arbitration([], [], cfg={"report": {"correlation": bad}})
                mwarn.assert_called_once()

                with mock.patch.object(RB, "load_baseline", return_value=[{"rule_id": "R1"}]), \
                     mock.patch.object(C, "warn") as mwarn:
                    RB.apply_baseline([], cfg={"report": {"baseline_v2": bad}})
                warn_msgs = [c.args[0] for c in mwarn.call_args_list]
                self.assertTrue(any("report.baseline_v2" in m for m in warn_msgs), warn_msgs)
                self.assertTrue(any("legacy_scope=true" in m for m in warn_msgs), warn_msgs)

        # Non-dict report section must not crash apply_arbitration, and flat dotted
        # report.correlation=False must suppress conflict annotations consistently.
        self.assertEqual(RA.apply_arbitration([], [], cfg={"report": "not-a-dict"}), [])
        obs = [
            {"rule_id": "R1", "observation": "corroborated", "source": "frida"},
            {"rule_id": "R1", "observation": "refuted", "source": "frida"},
        ]
        f_on = [{"rule_id": "R1", "confidence": "likely"}]
        f_off = [{"rule_id": "R1", "confidence": "likely"}]
        RA.apply_arbitration(f_on, obs, cfg={"report": {"correlation": []}})
        RA.apply_arbitration(f_off, obs, cfg={"report.correlation": False})
        self.assertTrue((f_on[0].get("correlation") or {}).get("needs_review"))
        self.assertFalse((f_off[0].get("correlation") or {}).get("needs_review"))

        # report.dynamic_arbitration preserves default-on on malformed values
        # and honors flat dotted False.
        single_obs = [{"rule_id": "R1", "observation": "corroborated", "source": "frida"}]
        da_malformed = [{"rule_id": "R1", "confidence": "likely"}]
        da_off = [{"rule_id": "R1", "confidence": "likely"}]
        with mock.patch.object(C, "warn") as mwarn:
            RA.apply_arbitration(da_malformed, single_obs, cfg={"report": {"dynamic_arbitration": []}})
        mwarn.assert_called_once()
        self.assertIn("report.dynamic_arbitration", mwarn.call_args.args[0])
        self.assertTrue(da_malformed[0].get("arbitration"))
        RA.apply_arbitration(da_off, single_obs, cfg={"report.dynamic_arbitration": False})
        self.assertFalse(da_off[0].get("arbitration"))

        # Plugin _subprocess_env helpers stay isolated when cfg is None even if
        # global C.CONFIG sets plugins.inherit_env=True.
        with mock.patch.dict(C.CONFIG, {"plugins": {"inherit_env": True}}, clear=True), \
             mock.patch.dict(os.environ, {"HOST_ONLY": "1", "MOBSF_API_KEY": "secret"}):
            for mod in (AGP, RZP, R2P, SYP):
                env = mod._subprocess_env(None)
                self.assertEqual(env.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
                self.assertNotIn("HOST_ONLY", env)
                self.assertNotIn("MOBSF_API_KEY", env)

    def test_open_nofollow_regular_and_fallback_symlink_safety(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside.txt"
            outside.write_text("original", encoding="utf-8")
            link = root / "link.txt"
            link.symlink_to(outside)
            with self.assertRaises(OSError):
                C.open_nofollow_regular(link, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            self.assertEqual(outside.read_text(encoding="utf-8"), "original")

            if hasattr(os, "mkfifo"):
                fifo = root / "fifo"
                os.mkfifo(fifo)
                with self.assertRaises(OSError):
                    C.open_nofollow_regular(fifo, os.O_RDONLY | os.O_NONBLOCK)
                # O_WRONLY without O_NONBLOCK must fail fast (ENXIO/EINVAL) instead of blocking.
                with self.assertRaises(OSError):
                    C.open_nofollow_regular(fifo, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)

            # _check_dir_ownership must also reject a user-owned symlink targeting a foreign-owned dir.
            if hasattr(os, "getuid") and os.getuid() != 0:
                real_dir = root / "real_dir"
                real_dir.mkdir()
                dir_link = root / "dir_link"
                dir_link.symlink_to(real_dir)
                orig_stat = Path.stat

                def _fake_stat(self_p, *args, **kwargs):
                    res = orig_stat(self_p, *args, **kwargs)
                    if self_p == dir_link and kwargs.get("follow_symlinks", True):
                        return os.stat_result((
                            res.st_mode, res.st_ino, res.st_dev, res.st_nlink,
                            res.st_uid + 1, res.st_gid, res.st_size,
                            res.st_atime, res.st_mtime, res.st_ctime,
                        ))
                    return res

                with mock.patch.object(Path, "stat", _fake_stat), \
                     mock.patch.object(C, "die", side_effect=SystemExit(1)) as mdie:
                    with self.assertRaises(SystemExit):
                        C._check_dir_ownership(dir_link)
                mdie.assert_called_once()
                self.assertIn("symlink pointing to foreign-owned directory", mdie.call_args.args[0])

            reg = root / "secret.txt"
            fd = C.open_nofollow_regular(reg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600, verify_owner=True)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("ok")
            self.assertEqual(reg.stat().st_mode & 0o777, 0o600)

            # Foreign owner check rejects without truncating when O_TRUNC is passed.
            if hasattr(os, "getuid"):
                with mock.patch.object(os, "getuid", return_value=reg.stat().st_uid + 1):
                    with self.assertRaises(PermissionError):
                        C.open_nofollow_regular(
                            reg,
                            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                            0o600,
                            verify_owner=True,
                        )
                self.assertEqual(reg.read_text(encoding="utf-8"), "ok")

            # _resolve_fallback_dir skips symlinked top-level entries and keeps nested symlinks un-dereferenced.
            orig_dir = root / "orig"
            orig_dir.mkdir()
            (orig_dir / "file.txt").write_text("data", encoding="utf-8")
            (orig_dir / "top_link").symlink_to(outside)
            sub = orig_dir / "sub"
            sub.mkdir()
            (sub / "nested_link").symlink_to(outside)
            tmp_parent = root / "tmp_parent"
            tmp_parent.mkdir(mode=0o700)
            with mock.patch.dict(C._FALLBACK_DIRS, {}, clear=True), \
                 mock.patch.object(C, "configure_tmp_dir", return_value=tmp_parent):
                fb = C._resolve_fallback_dir("test_fb", orig_dir)
                try:
                    self.assertTrue((fb / "file.txt").is_file())
                    self.assertFalse((fb / "top_link").exists())
                    self.assertFalse((fb / "top_link").is_symlink())
                    self.assertTrue((fb / "sub" / "nested_link").is_symlink())
                finally:
                    import shutil
                    shutil.rmtree(fb, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
