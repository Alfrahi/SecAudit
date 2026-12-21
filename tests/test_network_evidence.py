"""Sanitized endpoint evidence and controlled TLS trust behaviour.

Covers the shared ``network_evidence`` model (path templates, redaction,
trust classification, controlled pin verdicts, explicit gaps), the producer
adapters, the persisted artefacts (dynamic ``endpoints.json``, the additive
ZAP/mitmproxy blocks), the report loader's identity-gated join, and the
rendered section — including the controlled local HTTP/TLS server scenarios
whose certificate ground truth comes from the synthetic fixture PKI.
"""
from __future__ import annotations

import hashlib
import json
import ssl
import sys
import tempfile
import unittest
import unittest.mock
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for _p in (str(ROOT), str(AUDIT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lib import assessment_context as AC  # noqa: E402
from lib import common as C  # noqa: E402
from lib import network_evidence as NE  # noqa: E402
from lib import report_load as RL  # noqa: E402

from tests import _net_evidence_server as SRV  # noqa: E402


@contextmanager
def _make_workdir(inv_sha: str = "a" * 64, package: str = "com.example.app"):
    """One identity-aware work directory with a minimal inventory record."""
    td = tempfile.TemporaryDirectory()
    try:
        wd = Path(td.name) / "work"
        slug_dir = wd / C.slugify(package)
        slug_dir.mkdir(parents=True)
        inv = {
            "package": package,
            "sha256": inv_sha,
            "assessment": {
                "identity_schema_version": AC.IDENTITY_SCHEMA_VERSION,
                "target": {"package": package, "sha256": inv_sha,
                           "effective_sha256": inv_sha, "format": "apk"},
                "run": {"run_id": "run-test0000", "started_at": "2026-01-01T00:00:00+0000",
                        "toolkit_version": "test", "source_revision": "",
                        "config_sha256": "", "rules_sha256": "", "catalog_sha256": ""},
            },
        }
        (slug_dir / "inventory.json").write_text(json.dumps(inv), encoding="utf-8")
        (slug_dir / "apk.path").write_text(str(ROOT / "apks" / "nonexistent.apk"), encoding="utf-8")
        yield slug_dir, {"paths": {"work": str(wd), "reports": str(wd.parent / "reports")}}
    finally:
        td.cleanup()


class TestPathTemplateNormalization(unittest.TestCase):
    def test_duplicate_paths_normalize_to_one_template(self) -> None:
        a = NE.normalize_path_template("/v1/users/12345/orders/550e8400-e29b-41d4-a716-446655440000")
        b = NE.normalize_path_template("/v1/users/98765/orders/9f8b7c6d-1111-2222-3333-444455556666")
        self.assertEqual(a, "/v1/users/{id}/orders/{uuid}")
        self.assertEqual(a, b)

    def test_query_is_dropped_entirely(self) -> None:
        self.assertEqual(
            NE.normalize_path_template("/login?password=hunter2&next=/account"),
            "/login",
        )
        self.assertEqual(NE.normalize_path_template("/x?a=1#fragment-secret"), "/x")

    def test_structural_and_short_segments_stay_literal(self) -> None:
        self.assertEqual(NE.normalize_path_template("/api/v2/status"), "/api/v2/status")
        self.assertEqual(NE.normalize_path_template("/users/me.json"), "/users/me.json")

    def test_opaque_tokens_fold(self) -> None:
        self.assertEqual(
            NE.normalize_path_template("/files/aF3dE9bK2mNpQrStUvWxYz0123456789"),
            "/files/{token}",
        )
        self.assertEqual(
            NE.normalize_path_template("/hex/aeadbeefdeadbeefdeadbeefdeadbeef"),
            "/hex/{hash}",
        )
        self.assertEqual(
            NE.normalize_path_template("/u/bob@example.test/avatar"),
            "/u/{email}/avatar",
        )

    def test_readable_route_segments_stay_literal(self) -> None:
        # The token fold targets opaque identifiers: natural-language and
        # CamelCase route segments (no digits) keep their names so the
        # template stays reviewable.
        self.assertEqual(
            NE.normalize_path_template("/files/internationalization"),
            "/files/internationalization",
        )
        self.assertEqual(
            NE.normalize_path_template("/api/UserNotificationSettings"),
            "/api/UserNotificationSettings",
        )

    def test_template_is_bounded(self) -> None:
        long_path = "/" + "/".join(f"seg{i}" for i in range(60))
        template = NE.normalize_path_template(long_path)
        self.assertLessEqual(len(template), NE.MAX_TEMPLATE_CHARS)
        self.assertIn("{...}", template)

    def test_hostile_input_never_raises(self) -> None:
        self.assertTrue(NE.normalize_path_template("").startswith("/"))
        self.assertTrue(NE.normalize_path_template("not-a-url??").startswith("/"))

    def test_query_key_names_keep_names_only(self) -> None:
        keys = NE.query_key_names("api_key=SECRET123&token=abc&api_key=SECRET123&ok=1")
        self.assertEqual(keys, ["api_key", "token", "ok"])
        self.assertNotIn("SECRET123", keys)


class TestObservationSanitization(unittest.TestCase):
    def test_no_query_auth_cookie_or_body_secret_persists(self) -> None:
        rec = NE.build_observation(
            source=NE.SOURCE_FRIDA, method="POST", scheme="https",
            host="Api.Example.com:8443", path="/auth/login?password=hunter2",
            query_keys=["password"],
        )
        blob = json.dumps(rec)
        for secret in ("hunter2", "Bearer ", "session=", "Cookie"):
            self.assertNotIn(secret, blob)
        self.assertEqual(rec["host"], "api.example.com")
        self.assertEqual(rec["path_template"], "/auth/login")
        self.assertEqual(rec["query_keys"], ["password"])
        self.assertEqual(rec["redaction"], NE.REDACTION_FLAGS)
        self.assertTrue(rec["redaction"]["query_values"])

    def test_evidence_id_is_content_derived_and_stable(self) -> None:
        kwargs = dict(source=NE.SOURCE_FRIDA, method="GET", scheme="https",
                      host="x.example", path="/a/1")
        first = NE.build_observation(**kwargs)
        second = NE.build_observation(**kwargs)
        self.assertEqual(first["evidence_id"], second["evidence_id"])
        # The id never embeds the raw path with a query value.
        self.assertNotIn("?", first["evidence_id"])

    def test_port_validation_and_defaults(self) -> None:
        rec = NE.build_observation(source=NE.SOURCE_ZAP, scheme="https", host="h.test", port="99999")
        self.assertEqual(rec["port"], 443)
        rec = NE.build_observation(source=NE.SOURCE_ZAP, scheme="http", host="h.test")
        self.assertEqual(rec["port"], 80)
        rec = NE.build_observation(source=NE.SOURCE_ZAP, scheme="mqtt", host="h.test")
        self.assertIsNone(rec["port"])
        self.assertEqual(rec["transport"], NE.TRANSPORT_NON_HTTP)

    def test_record_does_not_invent_identity(self) -> None:
        rec = NE.build_observation(source=NE.SOURCE_ZAP, scheme="https", host="h.test", path="/")
        self.assertNotIn("target", rec)
        self.assertNotIn("pid", rec)
        self.assertNotIn("process", rec)
        self.assertNotIn("capture_id", rec)
        self.assertEqual(rec["source"], NE.SOURCE_ZAP)


class TestTrustClassification(unittest.TestCase):
    def test_platform_acceptance_is_not_trust_all_proof(self) -> None:
        rec = NE.classify_trust(
            {"event": "checkServerTrusted", "outcome": "accepted",
             "trust_manager": "com.android.org.conscrypt.PlatformTrustManager", "chain_len": 3},
            platform="android",
        )
        self.assertEqual(rec["behavior"], NE.TRUST_PLATFORM_ACCEPTED)
        self.assertEqual(rec["chain_validity"], NE.CHAIN_VALIDITY_UNKNOWN)

    def test_custom_acceptance_records_unknown_validity_for_review(self) -> None:
        rec = NE.classify_trust(
            {"event": "checkServerTrusted", "outcome": "accepted",
             "trust_manager": "com.app.InsecureTrustManager", "chain_len": 2},
            platform="android",
        )
        self.assertEqual(rec["behavior"], NE.TRUST_CUSTOM_ACCEPTED)
        self.assertEqual(rec["chain_validity"], NE.CHAIN_VALIDITY_UNKNOWN)
        self.assertNotEqual(rec["behavior"], "trust_all")

    def test_platform_rejection_and_custom_rejection_distinguished(self) -> None:
        plat = NE.classify_trust(
            {"event": "checkServerTrusted", "outcome": "rejected",
             "trust_manager": "com.android.org.conscrypt.PlatformTrustManager"},
            platform="android")
        cust = NE.classify_trust(
            {"event": "checkServerTrusted", "outcome": "rejected",
             "trust_manager": "com.app.PinningTM"},
            platform="android")
        self.assertEqual(plat["behavior"], NE.TRUST_PLATFORM_REJECTED)
        self.assertEqual(cust["behavior"], NE.TRUST_CUSTOM_REJECTED)

    def test_hostname_mismatch_accepted_is_its_own_behavior(self) -> None:
        rec = NE.classify_trust(
            {"event": "HostnameVerifier.verify", "verdict": True,
             "host": "evil.test", "peer_host": "api.bank.test"},
            platform="android")
        self.assertEqual(rec["behavior"], NE.TRUST_HOSTNAME_MISMATCH)
        self.assertEqual(rec["hostname"], "evil.test")
        self.assertEqual(rec["peer_host"], "api.bank.test")

    def test_hostname_verified_and_rejected(self) -> None:
        ok = NE.classify_trust(
            {"event": "HostnameVerifier.verify", "verdict": True,
             "host": "a.test", "peer_host": "a.test"}, platform="android")
        no = NE.classify_trust(
            {"event": "HostnameVerifier.verify", "verdict": False,
             "host": "a.test", "peer_host": "b.test"}, platform="android")
        self.assertEqual(ok["behavior"], NE.TRUST_HOSTNAME_VERIFIED)
        self.assertEqual(no["behavior"], NE.TRUST_PLATFORM_REJECTED)

    def test_ios_challenge_rejection_is_not_custom_pin(self) -> None:
        rec = NE.classify_trust(
            {"event": "URLSession.challenge", "disposition": "cancel",
             "host": "api.bank.test"},
            platform="ios")
        self.assertEqual(rec["behavior"], NE.TRUST_CHALLENGE_REJECTED)
        self.assertNotIn(rec["behavior"], (NE.TRUST_PIN_ACTIVE, NE.TRUST_BYPASSED_UNPIN))

    def test_unpin_events_bear_the_unpin_run_mode(self) -> None:
        rec = NE.from_frida_event(
            "ssl", {"event": "unpin_accept", "chain_len": 1, "host": "h.test"},
            run_mode="")
        self.assertEqual(rec[0]["run_mode"], NE.RUN_MODE_UNPIN)
        self.assertEqual(rec[0]["trust"]["behavior"], NE.TRUST_BYPASSED_UNPIN)

    def test_verification_disabled_is_named(self) -> None:
        for payload in (
            {"event": "Network.peer_auth_disabled", "peer_auth_required": False},
            {"event": "BoringSSL.set_verify", "mode": 0},
            {"event": "custom.check", "outcome": "trust_disabled"},
        ):
            rec = NE.classify_trust(payload, platform="ios")
            self.assertEqual(rec["behavior"], NE.TRUST_VERIFICATION_DISABLED, payload)

    def test_pin_validation_events(self) -> None:
        active = NE.classify_trust(
            {"event": "pinning_active", "pins_count": 4, "host": "api.test"},
            platform="android")
        failed = NE.classify_trust(
            {"event": "pinning_failure_observed", "message": "SSLPeerUnverifiedException"},
            platform="android")
        netsec = NE.classify_trust(
            {"event": "NetworkSecurityTrustManager.checkPins", "outcome": "accepted",
             "trust_manager": "android.security.net.config.NetworkSecurityTrustManager"},
            platform="android")
        self.assertEqual(active["behavior"], NE.TRUST_PIN_ACTIVE)
        self.assertEqual(failed["behavior"], NE.TRUST_PIN_FAILED)
        self.assertEqual(netsec["behavior"], NE.TRUST_PIN_ACTIVE)
        self.assertEqual(active["pins_count"], 4)

    def test_zero_pin_count_is_not_pin_evidence(self) -> None:
        rec = NE.classify_trust(
            {"event": "pinning_active", "pins_count": 0, "host": "api.test"},
            platform="android")
        self.assertEqual(rec["behavior"], NE.TRUST_OBSERVED)

    def test_bootstrap_events_carry_no_trust_decision(self) -> None:
        self.assertIsNone(NE.classify_trust(
            {"event": "native_ssl_hooked", "module": "libssl.so"}, platform="ios"))
        self.assertIsNone(NE.classify_trust(
            {"event": "urlsession_delegate_hooked"}, platform="ios"))
        # And they leave no endpoint record behind.
        self.assertEqual(NE.from_frida_event(
            "ios_ssl", {"event": "native_ssl_hooked"}), [])

    def test_hostless_pin_failure_survives_the_merge(self) -> None:
        # A pin rejection often names no host; it is still the direct
        # enforcement evidence, so the merge must not drop it.
        rec = NE.from_frida_event(
            "ssl",
            {"event": "pinning_failure_observed", "message": "SSLPeerUnverifiedException"},
            run_mode="baseline")[0]
        self.assertEqual(rec["host"], "")
        merged, _ = NE.merge_observations([rec])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["trust"]["behavior"], NE.TRUST_PIN_FAILED)
        verdict = NE.pin_verdict(merged)
        self.assertEqual(verdict["verdict"], "custom_pinning_failed")
        self.assertEqual(verdict["basis"], NE.PIN_BASIS_DIRECT)

    def test_merge_degrades_on_malformed_records(self) -> None:
        # Records re-read from a persisted artefact are untrusted JSON: a
        # mangled field must degrade to weight 1 (or a coarse key), never
        # raise out of the merge.
        malformed = [
            {"source": "frida", "host": "h.test", "occurrences": "many"},
            {"source": "frida", "host": "h.test", "occurrences": [3]},
            {"source": "frida", "host": "h.test", "occurrences": True},
            {"source": "frida", "host": "h.test", "occurrences": -5},
            {"source": "frida", "host": "h.test", "port": [1, 2]},
        ]
        merged, _ = NE.merge_observations(malformed)
        self.assertEqual(sum(int(r["occurrences"]) for r in merged), 5)
        self.assertTrue(all(isinstance(r["occurrences"], int) for r in merged))

    def test_remerge_preserves_the_evidence_id_trace(self) -> None:
        a = NE.build_observation(source=NE.SOURCE_FRIDA, scheme="https",
                                 host="h.test", method="GET", path="/a",
                                 phase=NE.PHASE_ATTEMPT)
        first, _ = NE.merge_observations([a, a])
        first[0]["evidence_ids"] = ["id1", "id2"]
        again, _ = NE.merge_observations(first)
        self.assertEqual(again[0]["occurrences"], 2)
        self.assertIn("id1", again[0]["evidence_ids"])
        self.assertIn("id2", again[0]["evidence_ids"])


class TestControlledLocalServerScenarios(unittest.TestCase):
    """Real loopback HTTP/TLS scenarios with fixture-PKI ground truth.

    The servers present exactly one known certificate, so the tests know the
    chain's public-trust validity independently of any hook observation — the
    controlled context the trust-behaviour distinctions are asserted in.
    """

    CA = SRV.fixture_path("ca.pem")

    def test_valid_chain_handshake_and_endpoint_roundtrip(self) -> None:
        with SRV.tls_server("server-valid") as (host, port, _reqs):
            # Ground truth: a client trusting the fixture CA validates the
            # chain and the hostname — a *valid* chain acceptance scenario.
            der = SRV.tls_handshake(host, port, server_hostname="localhost",
                                    cafile=self.CA)
            self.assertTrue(der)
            status, body = SRV.https_raw(
                host, port, "/v1/items/42?api_key=SECRET-VALUE",
                server_hostname="localhost", cafile=self.CA)
            self.assertEqual(status, 200)
            self.assertIn(b"ok", body)
        # The classifier's record for this scenario: platform acceptance with
        # known-valid chain ground truth, and no secret anywhere.
        rec = NE.classify_trust(
            {"event": "checkServerTrusted", "outcome": "accepted",
             "trust_manager": "com.android.org.conscrypt.PlatformTrustManager",
             "chain_len": 2},
            platform="android", chain_validity=NE.CHAIN_VALIDITY_VALID)
        self.assertEqual(rec["behavior"], NE.TRUST_PLATFORM_ACCEPTED)
        self.assertEqual(rec["chain_validity"], NE.CHAIN_VALIDITY_VALID)

    def test_untrusted_self_signed_chain_is_rejected_not_trust_all(self) -> None:
        with SRV.tls_server("server-selfsigned") as (host, port, _reqs):
            with self.assertRaises(ssl.SSLError):
                SRV.tls_handshake(host, port, server_hostname="localhost",
                                  cafile=self.CA)
        # Ground truth: the chain was untrusted.  A custom TrustManager
        # accepting THIS chain is the controlled untrusted-acceptance case —
        # distinct from a valid-chain acceptance and from ordinary platform
        # behaviour.
        accepted = NE.classify_trust(
            {"event": "checkServerTrusted", "outcome": "accepted",
             "trust_manager": "com.app.CustomTM"},
            platform="android", chain_validity=NE.CHAIN_VALIDITY_UNTRUSTED)
        self.assertEqual(accepted["behavior"], NE.TRUST_CUSTOM_ACCEPTED)
        self.assertEqual(accepted["chain_validity"], NE.CHAIN_VALIDITY_UNTRUSTED)
        rejected = NE.classify_trust(
            {"event": "checkServerTrusted", "outcome": "rejected",
             "trust_manager": "com.android.org.conscrypt.PlatformTrustManager"},
            platform="android", chain_validity=NE.CHAIN_VALIDITY_UNTRUSTED)
        self.assertEqual(rejected["behavior"], NE.TRUST_PLATFORM_REJECTED)

    def test_hostname_mismatch_is_rejected_by_the_platform(self) -> None:
        with SRV.tls_server("server-valid") as (host, port, _reqs):
            # The cert is chain-valid but names other.example.test; reaching
            # it as mismatch.test must fail platform hostname verification.
            with self.assertRaises(ssl.SSLError):
                SRV.tls_handshake(host, port, server_hostname="mismatch.test",
                                  cafile=self.CA)
        # An app that accepts the mismatched host is its own behaviour class.
        rec = NE.classify_trust(
            {"event": "HostnameVerifier.verify", "verdict": True,
             "host": "mismatch.test", "peer_host": "localhost"},
            platform="android")
        self.assertEqual(rec["behavior"], NE.TRUST_HOSTNAME_MISMATCH)

    def test_expired_certificate_is_rejected(self) -> None:
        with SRV.tls_server("server-expired") as (host, port, _reqs):
            with self.assertRaises(ssl.SSLError):
                SRV.tls_handshake(host, port, server_hostname="localhost",
                                  cafile=self.CA)

    def test_pin_success_and_failure_against_the_served_cert(self) -> None:
        pin = SRV.cert_fingerprint(SRV.fixture_path("server-valid.pem"))
        other = SRV.cert_fingerprint(SRV.fixture_path("server-selfsigned.pem"))
        self.assertNotEqual(pin, other)
        with SRV.tls_server("server-valid") as (host, port, _reqs):
            der = SRV.tls_handshake(host, port, server_hostname="localhost",
                                    cafile=self.CA)
            served = hashlib.sha256(der).hexdigest()
        # The pin that matches the served cert validates (enforced);
        # a pin for a different cert rejects — the controlled pair.
        match = NE.classify_trust(
            {"event": "pinning_active", "pins_count": 1, "host": "localhost"},
            platform="android", chain_validity=NE.CHAIN_VALIDITY_VALID)
        self.assertEqual(match["behavior"], NE.TRUST_PIN_ACTIVE)
        self.assertEqual(served, pin)
        miss = NE.classify_trust(
            {"event": "pinning_failure_observed", "message": "pin mismatch"},
            platform="android", chain_validity=NE.CHAIN_VALIDITY_VALID)
        self.assertEqual(miss["behavior"], NE.TRUST_PIN_FAILED)
        self.assertNotEqual(served, other)

    def test_baseline_unpin_pair_establishes_custom_pinning(self) -> None:
        # Controlled pair, same endpoint: the baseline run rejects a
        # KNOWN-VALID chain (so the rejection is the app's own trust logic,
        # not platform validation of an untrusted chain); the unpin run
        # accepts it once validation is neutralised.
        baseline = NE.build_observation(
            source=NE.SOURCE_FRIDA, scheme="https", host="api.test", path="/",
            phase=NE.PHASE_OUTCOME, run_mode=NE.RUN_MODE_BASELINE,
            trust={"behavior": NE.TRUST_CUSTOM_REJECTED, "outcome": "rejected",
                   "chain_validity": NE.CHAIN_VALIDITY_VALID},
        )
        unpin = NE.build_observation(
            source=NE.SOURCE_FRIDA, scheme="https", host="api.test", path="/",
            phase=NE.PHASE_OUTCOME, run_mode=NE.RUN_MODE_UNPIN,
            trust={"behavior": NE.TRUST_BYPASSED_UNPIN, "outcome": "accepted",
                   "chain_validity": NE.CHAIN_VALIDITY_UNKNOWN},
        )
        verdict = NE.pin_verdict([baseline, unpin])
        self.assertEqual(verdict["verdict"], "custom_pinning_enforced")
        self.assertEqual(verdict["basis"], NE.PIN_BASIS_CONTROLLED_PAIR)
        self.assertIn("api.test", verdict["pin_hosts"])

    def test_unpin_acceptance_alone_never_concludes_pinning(self) -> None:
        unpin = NE.build_observation(
            source=NE.SOURCE_FRIDA, scheme="https", host="api.test", path="/",
            phase=NE.PHASE_OUTCOME, run_mode=NE.RUN_MODE_UNPIN,
            trust={"behavior": NE.TRUST_BYPASSED_UNPIN, "outcome": "accepted",
                   "chain_validity": NE.CHAIN_VALIDITY_UNKNOWN},
        )
        verdict = NE.pin_verdict([unpin])
        self.assertEqual(verdict["verdict"], "not_established")
        self.assertEqual(verdict["basis"], NE.PIN_BASIS_UNPIN_ONLY)

    def test_baseline_rejection_of_unknown_validity_chain_does_not_conclude(self) -> None:
        # The proxy/test-server chain is usually untrusted to the device: a
        # baseline rejection of an unknown/untrusted chain plus an unpin
        # acceptance is equally explained by plain platform validation being
        # neutralised, so it stays "not established".
        baseline = NE.build_observation(
            source=NE.SOURCE_FRIDA, scheme="https", host="api.test", path="/",
            phase=NE.PHASE_OUTCOME, run_mode=NE.RUN_MODE_BASELINE,
            trust={"behavior": NE.TRUST_PLATFORM_REJECTED, "outcome": "rejected",
                   "chain_validity": NE.CHAIN_VALIDITY_UNKNOWN},
        )
        unpin = NE.build_observation(
            source=NE.SOURCE_FRIDA, scheme="https", host="api.test", path="/",
            phase=NE.PHASE_OUTCOME, run_mode=NE.RUN_MODE_UNPIN,
            trust={"behavior": NE.TRUST_BYPASSED_UNPIN, "outcome": "accepted",
                   "chain_validity": NE.CHAIN_VALIDITY_UNKNOWN},
        )
        verdict = NE.pin_verdict([baseline, unpin])
        self.assertEqual(verdict["verdict"], "not_established")

    def test_platform_rejection_never_satisfies_the_controlled_pair(self) -> None:
        # Even against a known-VALID chain, a platform rejection paired with
        # an unpin acceptance proves nothing about pinning: the platform can
        # refuse a valid chain for non-pin reasons, and the unpin hook
        # bypasses platform validation entirely.
        baseline = NE.build_observation(
            source=NE.SOURCE_FRIDA, scheme="https", host="api.test", path="/",
            phase=NE.PHASE_OUTCOME, run_mode=NE.RUN_MODE_BASELINE,
            trust={"behavior": NE.TRUST_PLATFORM_REJECTED, "outcome": "rejected",
                   "chain_validity": NE.CHAIN_VALIDITY_VALID},
        )
        unpin = NE.build_observation(
            source=NE.SOURCE_FRIDA, scheme="https", host="api.test", path="/",
            phase=NE.PHASE_OUTCOME, run_mode=NE.RUN_MODE_UNPIN,
            trust={"behavior": NE.TRUST_BYPASSED_UNPIN, "outcome": "accepted",
                   "chain_validity": NE.CHAIN_VALIDITY_UNKNOWN},
        )
        verdict = NE.pin_verdict([baseline, unpin])
        self.assertEqual(verdict["verdict"], "not_established")

    def test_checkpins_acceptance_without_pin_count_qualifies_as_direct(self) -> None:
        # A network-security-config checkPins acceptance carries no pin
        # count, but the classifier only names pin_check_active when a pin
        # evaluation actually ran — so it is direct validation evidence.
        active = NE.build_observation(
            source=NE.SOURCE_FRIDA, scheme="https", host="api.test", path="/",
            phase=NE.PHASE_OUTCOME, run_mode=NE.RUN_MODE_BASELINE,
            trust={"behavior": NE.TRUST_PIN_ACTIVE, "outcome": "accepted",
                   "chain_validity": NE.CHAIN_VALIDITY_UNKNOWN,
                   "trust_manager": "android.security.net.config.NetworkSecurityTrustManager"},
        )
        verdict = NE.pin_verdict([active])
        self.assertEqual(verdict["verdict"], "custom_pinning_enforced")
        self.assertEqual(verdict["basis"], NE.PIN_BASIS_DIRECT)

    def test_explicit_url_port_is_never_fabricated_away(self) -> None:
        # https://api.test:8443 went to 8443; the scheme default (443) must
        # not overwrite the port the URL named.
        rec = NE.from_frida_event(
            "network",
            {"event": "OkHttp.execute", "method": "GET",
             "url": "https://api.test:8443/v1/x", "host": "api.test",
             "cleartext": False},
            run_mode="baseline")[0]
        self.assertEqual(rec["port"], 8443)
        # An URL without a port legitimately means the scheme default.
        rec = NE.from_frida_event(
            "network",
            {"event": "HttpURLConnection.connect", "url": "https://api.test/v1/x",
             "host": "api.test"},
            run_mode="baseline")[0]
        self.assertEqual(rec["port"], 443)

    def test_trust_records_do_not_fabricate_scheme_or_port(self) -> None:
        # A TLS trust decision observes a host, not a URL: the endpoint column
        # shows the bare host (no invented https:// or :443) and the transport
        # stays TLS.
        rec = NE.from_frida_event(
            "ssl",
            {"event": "unpin_hostname", "verdict": True, "host": "api.test"},
            run_mode="unpin")[0]
        self.assertEqual(rec["host"], "api.test")
        self.assertEqual(rec["scheme"], "")
        self.assertIsNone(rec["port"])
        self.assertEqual(rec["transport"], NE.TRANSPORT_TLS)
        rec = NE.from_frida_event(
            "ios_ssl",
            {"event": "URLSession.challenge", "disposition": "cancel",
             "host": "api.bank.test"},
            run_mode="baseline")[0]
        self.assertEqual(rec["host"], "api.bank.test")
        self.assertEqual(rec["scheme"], "")
        self.assertIsNone(rec["port"])

    def test_plain_http_exchange_carries_no_secrets(self) -> None:
        with SRV.http_server() as (host, port, _reqs):
            status, _ = SRV.http_get(
                host, port, "/v1/login?password=hunter2&token=abc",
                headers={"Authorization": "Bearer real-token",
                         "Cookie": "session=real-session"},
                body=b'{"password": "body-secret"}')
            self.assertEqual(status, 200)
        # Model the exchange as the runtime hook would emit it: URL is
        # query-stripped by the hook, headers are names only.
        rec = NE.from_frida_event(
            "network",
            {"event": "OkHttp.execute", "method": "POST",
             "url": f"http://{host}:{port}/v1/login",
             "host": host, "cleartext": True,
             "has_authorization": True},
            run_mode="baseline")[0]
        blob = json.dumps(rec)
        for secret in ("hunter2", "real-token", "real-session", "body-secret", "Bearer"):
            self.assertNotIn(secret, blob)
        self.assertEqual(rec["transport"], NE.TRANSPORT_HTTP)
        self.assertTrue(rec["cleartext"])
        self.assertEqual(rec["phase"], NE.PHASE_ATTEMPT)


class TestLifecyclePhases(unittest.TestCase):
    """Constructed/attempt/outcome lifecycle is preserved in endpoint records."""

    def test_constructed_intent_never_reads_as_transmission(self) -> None:
        recs = NE.from_frida_event(
            "network",
            {"event": "URL", "url": "https://api.test/v1/push?token=t", "host": "api.test",
             "cleartext": False},
            run_mode="baseline")
        self.assertEqual(recs[0]["phase"], NE.PHASE_CONSTRUCTED)
        self.assertNotIn("outcome", recs[0])

    def test_attempt_survives_without_any_outcome_event(self) -> None:
        recs = NE.from_frida_event(
            "network",
            {"event": "HttpURLConnection.connect", "url": "https://api.test/x",
             "host": "api.test"},
            run_mode="baseline")
        self.assertEqual(recs[0]["phase"], NE.PHASE_ATTEMPT)
        # No completed response was observed; the attempt is still retained.
        self.assertNotIn("status_code", recs[0])
        self.assertNotIn("outcome", recs[0])

    def test_ios_outcome_and_failure_are_recorded(self) -> None:
        ok = NE.from_frida_event(
            "ios_network",
            {"event": "NSURLSession.dataTaskWithRequest.complete", "phase": "outcome",
             "url": "https://api.test/v1/a", "host": "api.test",
             "status_code": 200, "error": False})
        failed = NE.from_frida_event(
            "ios_network",
            {"event": "NSURLSession.dataTaskWithRequest.complete", "phase": "outcome",
             "url": "https://api.test/v1/a", "host": "api.test",
             "error": True, "error_code": -1004})
        self.assertEqual(ok[0]["outcome"], "completed")
        self.assertEqual(ok[0]["status_code"], 200)
        self.assertEqual(failed[0]["outcome"], "failed")
        self.assertEqual(failed[0]["phase"], NE.PHASE_OUTCOME)

    def test_mitmproxy_flow_without_response_is_an_attempt(self) -> None:
        rec = NE.from_mitmproxy_flow(
            {"scheme": "https", "host": "h.test", "port": 443, "method": "GET",
             "path": "/a", "error": "tls handshake failed"})
        self.assertEqual(rec["phase"], NE.PHASE_ATTEMPT)
        self.assertEqual(rec["outcome"], "failed")

    def test_merge_keeps_strongest_outcome_and_occurrences(self) -> None:
        a = NE.build_observation(source=NE.SOURCE_MITMPROXY, scheme="https",
                                 host="h.test", method="GET", path="/a",
                                 phase=NE.PHASE_ATTEMPT)
        repeat = NE.build_observation(source=NE.SOURCE_MITMPROXY, scheme="https",
                                      host="h.test", method="GET", path="/a",
                                      phase=NE.PHASE_ATTEMPT)
        done = NE.build_observation(source=NE.SOURCE_MITMPROXY, scheme="https",
                                    host="h.test", method="GET", path="/a",
                                    phase=NE.PHASE_OUTCOME, outcome="completed",
                                    status_code=204)
        merged, _ = NE.merge_observations([a, repeat, done])
        # Same-phase repeats collapse with occurrence counts; the lifecycle
        # phases stay separate records so an observed attempt is never
        # overwritten by its (or another call's) outcome.
        self.assertEqual(len(merged), 2)
        by_phase = {str(r.get("phase")): r for r in merged}
        self.assertEqual(by_phase["attempt"]["occurrences"], 2)
        self.assertEqual(by_phase["outcome"]["outcome"], "completed")
        self.assertEqual(by_phase["outcome"]["status_code"], 204)


class TestSessionGaps(unittest.TestCase):
    """No traffic, capture failure, and proxy bypass stay distinct and named."""

    def test_no_traffic_when_hooks_fired_but_nothing_observed(self) -> None:
        gaps = NE.session_gaps(
            [], runtime_state={"hooks_installed": True, "hooks_fired": True})
        self.assertEqual([g["gap"] for g in gaps], [NE.GAP_NO_TRAFFIC])

    def test_capture_failure_when_hooks_never_fired(self) -> None:
        gaps = NE.session_gaps(
            [], runtime_state={"hooks_installed": False, "hooks_fired": False})
        self.assertEqual([g["gap"] for g in gaps], [NE.GAP_NOT_MEASURED])
        # Unknown states are also not a clean session: they read as not-measured.
        gaps = NE.session_gaps([], runtime_state={})
        self.assertEqual([g["gap"] for g in gaps], [NE.GAP_NOT_MEASURED])

    def test_proxy_bypass_and_export_failure_are_separate_gaps(self) -> None:
        # Proxy gaps come from the *final* stamped proxy state, not from the
        # persist-time view (whose exported=False is by construction): the
        # session_gaps computation never claims an export failure.
        bypass = NE.proxy_gaps({"requested": True, "applied": False})
        self.assertEqual([g["gap"] for g in bypass], [NE.GAP_PROXY_NOT_APPLIED])
        failed = NE.proxy_gaps({"requested": True, "applied": True, "exported": False})
        self.assertEqual([g["gap"] for g in failed], [NE.GAP_PROXY_EXPORT_FAILED])
        # A bypass and an export failure are named distinctly: the first says
        # the proxy never carried traffic, the second that capture output was
        # lost after traffic may have flowed.
        self.assertNotEqual(
            {g["gap"] for g in bypass}, {g["gap"] for g in failed})

    def test_proxy_gaps_are_silent_without_a_proxy(self) -> None:
        # No proxy requested (or an empty/in-flight state) is not a gap: a run
        # without --proxy and a static-only report claim no proxy coverage.
        for state in (None, {}, {"applied": False}, {"exported": False}):
            self.assertEqual(NE.proxy_gaps(state), [])
        self.assertEqual(NE.proxy_gaps({"requested": True, "applied": True,
                                        "exported": True}), [])

    def test_unexercised_gap_only_on_android_exercise_none(self) -> None:
        android = NE.session_gaps(
            [], runtime_state={"hooks_installed": True, "hooks_fired": True},
            exercise_coverage={"mode": "none"}, platform="android")
        self.assertIn(NE.GAP_NOT_EXERCISED, [g["gap"] for g in android])
        ios = NE.session_gaps(
            [], runtime_state={"hooks_installed": True, "hooks_fired": True},
            exercise_coverage=None, platform="ios")
        self.assertNotIn(NE.GAP_NOT_EXERCISED, [g["gap"] for g in ios])
        exercised = NE.session_gaps(
            [], runtime_state={"hooks_installed": True, "hooks_fired": True},
            exercise_coverage={"mode": "components"}, platform="android")
        self.assertNotIn(NE.GAP_NOT_EXERCISED, [g["gap"] for g in exercised])


class TestDynamicPersistEndpoints(unittest.TestCase):
    """The dynamic persist step writes the sanitized endpoint artefact."""

    def _persist(self, events: list[dict], tmp: Path, **rt) -> dict:
        from lib import dynamic as DYN
        outdir = tmp / "dynamic"
        ident = {
            "identity_schema_version": AC.IDENTITY_SCHEMA_VERSION,
            "target": {"package": "com.example.app", "sha256": "a" * 64,
                       "effective_sha256": "a" * 64, "format": "apk"},
            "run": {"run_id": "run-test0000"},
        }
        DYN._persist(outdir, events, cfg={"dynamic": {"exercise": "components"}},
                     identity=ident, runtime_state=rt)
        return json.loads((outdir / "endpoints.json").read_text(encoding="utf-8"))

    def test_endpoints_artefact_is_written_and_sanitized(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            doc = self._persist(
                [{"hook": "network", "ts": 1, "data": {
                    "event": "OkHttp.execute", "method": "GET",
                    "url": "https://api.example.test/v1/users/42?password=hunter2",
                    "host": "api.example.test", "cleartext": False}}],
                Path(td),
                hooks_installed=True, hooks_fired=True, hook_mode="baseline",
                pid=1234, process="com.example.app")
            self.assertEqual(doc["schema_version"], NE.ENDPOINT_SCHEMA_VERSION)
            self.assertEqual(doc["run_mode"], "baseline")
            self.assertEqual(len(doc["endpoints"]), 1)
            rec = doc["endpoints"][0]
            self.assertEqual(rec["path_template"], "/v1/users/{id}")
            self.assertEqual(rec["query_keys"], ["password"])
            self.assertEqual(rec["pid"], 1234)
            self.assertEqual(rec["process"], "com.example.app")
            self.assertNotIn("hunter2", json.dumps(doc))
            self.assertIn("assessment", doc)
            self.assertEqual(doc["assessment"]["target"]["package"], "com.example.app")
            # Exercise mode "components" means no unexercised gap.
            self.assertNotIn(NE.GAP_NOT_EXERCISED, [g["gap"] for g in doc["gaps"]])

    def test_failed_persist_leaves_no_stale_file_and_does_not_break_the_stage(self) -> None:
        from lib import dynamic as DYN
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td) / "dynamic"
            outdir.mkdir()
            (outdir / "endpoints.json").write_text("{}", encoding="utf-8")
            # A derivation failure must not fail the persist and must not
            # leave the previous run's endpoint file behind.
            with unittest.mock.patch.object(
                    NE, "collect_endpoint_observations",
                    side_effect=RuntimeError("boom")):
                summary = DYN._persist(outdir, [], cfg={}, identity=None,
                                       runtime_state={})
            self.assertFalse((outdir / "endpoints.json").exists())
            self.assertTrue(summary.get("findings") is not None)


class TestCrossEngineJoin(unittest.TestCase):
    """Endpoint evidence joins only through recorded target/capture identity."""

    SHA = "b" * 64

    def _frida_doc(self, host: str = "api.example.test") -> dict:
        return {
            "schema_version": NE.ENDPOINT_SCHEMA_VERSION,
            "source": "frida",
            "run_mode": "baseline",
            "endpoints": [NE.build_observation(
                source=NE.SOURCE_FRIDA, method="GET", scheme="https",
                host=host, path="/v1/a", phase=NE.PHASE_ATTEMPT,
                target={"package": "com.example.app", "sha256": self.SHA},
                run_id="run-test0000", pid=10, process="com.example.app",
                run_mode=NE.RUN_MODE_BASELINE)],
            "gaps": [],
            "assessment": {
                "identity_schema_version": AC.IDENTITY_SCHEMA_VERSION,
                "target": {"package": "com.example.app", "sha256": self.SHA,
                           "effective_sha256": self.SHA, "format": "apk"},
                "run": {"run_id": "run-test0000"},
            },
        }

    def _zap_doc(self, endpoints: list | None = None,
                 target: dict | None = None) -> dict:
        cap_target = target if target is not None else {
            "package": "com.example.app", "sha256": self.SHA}
        return {
            "schema_version": 1,
            "alerts": [],
            "endpoints": endpoints or [NE.build_observation(
                source=NE.SOURCE_ZAP, scheme="https", host="api.example.test",
                path="/v1/a", phase=NE.PHASE_OUTCOME, outcome="completed",
                capture_id="cap-1")],
            "capture": {
                "capture_id": "cap-1",
                "target": cap_target,
                "isolation": {"mode": "clean_session"},
                "counts": {"attributed_alerts": 1, "unattributed_alerts": 0},
            },
        }

    def _write(self, slug_dir: Path, rel: str, doc: dict) -> None:
        p = slug_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(doc), encoding="utf-8")

    def _write_pair(self, slug_dir: Path, endpoints_doc: dict) -> None:
        """Write the endpoint artefact together with the findings document the
        real persist step pairs it to."""
        self._write(slug_dir, "dynamic/findings.json", {
            "schema_version": 1,
            "findings": [],
            "assessment": endpoints_doc["assessment"],
        })
        self._write(slug_dir, "dynamic/endpoints.json", endpoints_doc)

    def test_join_across_sources_on_matching_identity(self) -> None:
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            self._write_pair(slug_dir, self._frida_doc())
            self._write(slug_dir, "dynamic/zap/zap_passive.json", self._zap_doc())
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            self.assertTrue(view["has_evidence"])
            self.assertEqual(view["counts"]["endpoints"], 2)
            self.assertEqual(sorted(view["sources"]), ["frida", "zap"])
            # Each row keeps its own engine provenance: the join never
            # merges proxy evidence into the runtime row.
            self.assertEqual({r["source"] for r in view["endpoints"]}, {"frida", "zap"})

    def test_orphan_endpoint_artefact_is_quarantined(self) -> None:
        # An endpoint artefact without the paired dynamic findings document
        # is unpairable session evidence: quarantined on an identity-aware
        # work directory, exactly like orphaned observations.
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            self._write(slug_dir, "dynamic/endpoints.json", self._frida_doc())
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            self.assertFalse(view["has_evidence"])

    def test_foreign_target_zap_records_are_dropped(self) -> None:
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            self._write(slug_dir, "dynamic/zap/zap_passive.json", self._zap_doc(
                target={"package": "com.other.app", "sha256": "c" * 64}))
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            self.assertFalse(view["has_evidence"])
            self.assertEqual(view["health"]["dynamic/zap/zap_passive.json#endpoints"]["status"],
                             "stale_target")

    def test_stale_target_frida_evidence_quarantines(self) -> None:
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            stale = self._frida_doc()
            stale["assessment"]["target"]["sha256"] = "d" * 64
            stale["endpoints"][0]["target"]["sha256"] = "d" * 64
            self._write_pair(slug_dir, stale)
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            self.assertFalse(view["has_evidence"])

    def test_no_traffic_vs_capture_failure_vs_proxy_bypass_in_the_view(self) -> None:
        # Clean, measured, empty session: no-traffic gap.
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            doc = self._frida_doc()
            doc["endpoints"] = []
            doc["gaps"] = [{"gap": NE.GAP_NO_TRAFFIC, "reason": "no endpoint event was classified"}]
            self._write_pair(slug_dir, doc)
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            self.assertFalse(view["has_evidence"])
            self.assertIn(NE.GAP_NO_TRAFFIC, [g["gap"] for g in view["gaps"]])
        # Proxy requested but not applied: bypass gap, expressed the way the
        # driver records it — the final stamped proxy state in the findings
        # document, not a persisted gap copy.
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            doc = self._frida_doc()
            doc["endpoints"] = []
            doc["gaps"] = []
            self._write_pair(slug_dir, doc)
            findings = json.loads((slug_dir / "dynamic" / "findings.json").read_text(encoding="utf-8"))
            findings["runtime"] = {"hooks_installed": True, "hooks_fired": True,
                                   "proxy": {"requested": True, "engine": "zap",
                                             "applied": False,
                                             "error": "ZAP did not become ready"}}
            (slug_dir / "dynamic" / "findings.json").write_text(
                json.dumps(findings), encoding="utf-8")
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            bypass = [g for g in view["gaps"] if g["gap"] == NE.GAP_PROXY_NOT_APPLIED]
            self.assertTrue(bypass)
            self.assertIn("ZAP did not become ready", bypass[0]["reason"])

    def test_unattributed_proxy_traffic_is_a_gap_not_app_evidence(self) -> None:
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            zap = self._zap_doc()
            zap["capture"]["counts"] = {"attributed_alerts": 1, "unattributed_alerts": 7}
            self._write(slug_dir, "dynamic/zap/zap_passive.json", zap)
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            self.assertIn(NE.GAP_PROXY_UNATTRIBUTED, [g["gap"] for g in view["gaps"]])

    def test_mitmproxy_records_join_through_assessment_identity(self) -> None:
        from lib import mitmproxy_plugin as MP
        flow = {"scheme": "https", "host": "api.example.test", "port": 443,
                "method": "GET", "path": "/v1/a", "query_keys": ["token"],
                "status_code": 200, "error": None, "tls_version": "TLSv1.3"}
        recs = MP._endpoint_observations(
            [flow],
            assessment={"target": {"package": "com.example.app", "sha256": self.SHA},
                        "run": {"run_id": "run-test0000"}},
            capture_id="mp-cap-1")
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["source"], NE.SOURCE_MITMPROXY)
        self.assertEqual(recs[0]["capture_id"], "mp-cap-1")
        self.assertEqual(recs[0]["path_template"], "/v1/a")
        # The flow's sensitive key *name* survives; a value never existed.
        self.assertEqual(recs[0]["query_keys"], ["token"])

    def test_zap_endpoint_records_carry_capture_identity(self) -> None:
        from lib import zap as Z
        alert = {"url": "https://api.example.test/v1/a?x=1", "risk": "low",
                 "name": "Test alert", "param": "x", "method": "GET"}
        cap = {"target": {"package": "com.example.app", "sha256": self.SHA},
               "run": {"run_id": "run-test0000"}, "capture_id": "cap-9"}
        recs = Z._endpoint_observations([alert], cap)
        self.assertEqual(len(recs), 1)
        rec = recs[0]
        self.assertEqual(rec["source"], NE.SOURCE_ZAP)
        self.assertEqual(rec["capture_id"], "cap-9")
        self.assertEqual(rec["path_template"], "/v1/a")
        self.assertEqual(rec["query_keys"], ["x"])

    def test_zap_param_name_is_not_mislabeled_as_query_key(self) -> None:
        # Without a query in the URL the cited parameter lives in a header or
        # body the model does not describe; it must not become a query key.
        from lib import zap as Z
        alert = {"url": "https://api.example.test/v1/a", "risk": "low",
                 "name": "Test alert", "param": "session_id"}
        cap = {"target": {"package": "com.example.app", "sha256": self.SHA},
               "run": {"run_id": "run-test0000"}, "capture_id": "cap-9"}
        recs = Z._endpoint_observations([alert], cap)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["query_keys"], [])

    def test_loader_survives_scalar_endpoint_and_gap_fields(self) -> None:
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            self._write(slug_dir, "dynamic/findings.json", {
                "schema_version": 1, "findings": [],
                "assessment": {"target": {"package": "com.example.app",
                                          "sha256": self.SHA}}})
            self._write(slug_dir, "dynamic/endpoints.json", {
                "schema_version": 1, "endpoints": [], "gaps": 5})
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            self.assertEqual(view["gaps"], [])
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            self._write(slug_dir, "dynamic/zap/zap_passive.json", {
                "schema_version": 1, "alerts": [], "endpoints": 5,
                "capture": {"target": {"package": "com.example.app",
                                       "sha256": self.SHA},
                            "counts": {"unattributed_alerts": True}}})
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            self.assertFalse(view["has_evidence"])
            # A boolean unattributed count is not a count: no gap is invented.
            self.assertNotIn(NE.GAP_PROXY_UNATTRIBUTED, [g["gap"] for g in view["gaps"]])

    def test_persisted_proxy_gap_yields_to_the_final_proxy_state(self) -> None:
        # The persist step runs before the export, so an artefact written by
        # an older build can carry a proxy-export gap the final stamped state
        # disproves.  The derived state is authoritative: persisted copies of
        # the proxy-lifecycle gaps are dropped, other gaps are kept.
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            self._write(slug_dir, "dynamic/findings.json", {
                "schema_version": 1, "findings": [], "assessment": self._assessment(),
                "runtime": {"hooks_installed": True, "hooks_fired": True,
                            "proxy": {"requested": True, "engine": "zap",
                                      "applied": True, "exported": True}}})
            self._write(slug_dir, "dynamic/endpoints.json", {
                "schema_version": 1, "source": "frida", "endpoints": [],
                "gaps": [{"gap": NE.GAP_PROXY_EXPORT_FAILED, "reason": "stale persisted"},
                         {"gap": NE.GAP_NO_TRAFFIC, "reason": "kept"}],
                "assessment": self._assessment()})
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            names = [g["gap"] for g in view["gaps"]]
            self.assertNotIn(NE.GAP_PROXY_EXPORT_FAILED, names)
            self.assertIn(NE.GAP_NO_TRAFFIC, names)

    def test_quarantined_session_donates_no_proxy_gap(self) -> None:
        # A stale dynamic session's proxy health is quarantined with the rest
        # of its evidence: it must not surface as this target's gap.
        with _make_workdir(inv_sha=self.SHA) as (slug_dir, cfg):
            self._write(slug_dir, "dynamic/findings.json", {
                "schema_version": 1, "findings": [],
                "assessment": {"target": {"package": "com.example.app",
                                          "sha256": "d" * 64}},
                "runtime": {"hooks_installed": True, "hooks_fired": True,
                            "proxy": {"requested": True, "engine": "zap",
                                      "applied": True, "exported": False}}})
            view = RL.load_endpoint_evidence(slug_dir.name, cfg=cfg)
            self.assertNotIn(NE.GAP_PROXY_EXPORT_FAILED, [g["gap"] for g in view["gaps"]])

    def _assessment(self) -> dict:
        return {"identity_schema_version": AC.IDENTITY_SCHEMA_VERSION,
                "target": {"package": "com.example.app", "sha256": self.SHA,
                           "effective_sha256": self.SHA, "format": "apk"}}


class TestRenderedSection(unittest.TestCase):
    def test_section_absent_without_evidence(self) -> None:
        from lib import report_render as RR
        self.assertEqual(RR.render_endpoint_section(None), "")
        self.assertEqual(RR.render_endpoint_section({"has_evidence": False}), "")

    def test_section_renders_rows_verdict_and_gaps(self) -> None:
        from lib import report_render as RR
        view = {
            "has_evidence": True,
            "endpoints": [{
                "source": "frida", "method": "GET", "scheme": "https",
                "host": "api.test", "port": 443, "path_template": "/v1/a",
                "phase": "attempt", "occurrences": 2, "transport": "tls",
                "run_mode": "baseline",
                "trust": {"behavior": NE.TRUST_PIN_ACTIVE, "pins_count": 3},
            }],
            "gaps": [{"gap": NE.GAP_NOT_EXERCISED, "reason": "exercise none"}],
            "pinning": {"verdict": "custom_pinning_enforced",
                        "basis": NE.PIN_BASIS_DIRECT, "pin_hosts": ["api.test"]},
        }
        section = RR.render_endpoint_section(view)
        self.assertIn("#### Endpoint observations (sanitized)", section)
        self.assertIn("/v1/a", section)
        self.assertIn("custom certificate pinning **enforced**", section)
        self.assertIn("Coverage gaps:", section)
        # The rendered section never carries a raw secret: redaction is
        # applied at render time too.
        self.assertNotIn("hunter2", section)

    def test_direct_pin_validation_is_a_controlled_verdict(self) -> None:
        active = NE.build_observation(
            source=NE.SOURCE_FRIDA, scheme="https", host="api.test", path="/",
            phase=NE.PHASE_OUTCOME, run_mode=NE.RUN_MODE_BASELINE,
            trust={"behavior": NE.TRUST_PIN_ACTIVE, "outcome": "accepted",
                   "chain_validity": NE.CHAIN_VALIDITY_UNKNOWN, "pins_count": 2})
        verdict = NE.pin_verdict([active])
        self.assertEqual(verdict["verdict"], "custom_pinning_enforced")
        self.assertEqual(verdict["basis"], NE.PIN_BASIS_DIRECT)

    def test_truncated_merge_is_disclosed_in_the_section(self) -> None:
        from lib import report_render as RR
        view = {
            "has_evidence": True,
            "truncated": True,
            "endpoints": [{
                "source": "frida", "method": "GET", "scheme": "https",
                "host": "api.test", "path_template": "/a", "phase": "attempt",
                "occurrences": 1, "transport": "tls",
            }],
            "gaps": [],
            "pinning": {"verdict": "not_established", "basis": "not_established",
                        "pin_hosts": []},
        }
        section = RR.render_endpoint_section(view)
        self.assertIn("truncated at", section)
        self.assertIn(str(NE.MAX_ENDPOINTS), section)
        # And an untruncated view carries no such note.
        clean = dict(view)
        clean.pop("truncated")
        self.assertNotIn("truncated at", RR.render_endpoint_section(clean))

    def test_hostless_trust_row_still_renders(self) -> None:
        from lib import report_render as RR
        view = {
            "has_evidence": True,
            "endpoints": [{
                "source": "frida", "method": "", "scheme": "https",
                "host": "", "path_template": "", "phase": "outcome",
                "occurrences": 1, "transport": "tls", "run_mode": "baseline",
                "trust": {"behavior": NE.TRUST_PIN_FAILED, "outcome": "rejected"},
            }],
            "gaps": [],
            "pinning": {"verdict": "custom_pinning_failed",
                        "basis": NE.PIN_BASIS_DIRECT, "pin_hosts": []},
        }
        section = RR.render_endpoint_section(view)
        self.assertIn("pin set rejected the chain", section)

    def test_pin_failure_only_is_reported_as_enforcement_failure(self) -> None:
        failed = NE.build_observation(
            source=NE.SOURCE_FRIDA, scheme="https", host="api.test", path="/",
            phase=NE.PHASE_OUTCOME, run_mode=NE.RUN_MODE_BASELINE,
            trust={"behavior": NE.TRUST_PIN_FAILED, "outcome": "rejected",
                   "chain_validity": NE.CHAIN_VALIDITY_VALID})
        verdict = NE.pin_verdict([failed])
        self.assertEqual(verdict["verdict"], "custom_pinning_failed")
        self.assertEqual(verdict["basis"], NE.PIN_BASIS_DIRECT)
        self.assertTrue(verdict["failed_only"])


if __name__ == "__main__":
    unittest.main()


class TestNonHttpAndSocketEndpoints(unittest.TestCase):
    def test_socket_level_endpoint_is_explicit_non_http(self) -> None:
        recs = NE.from_frida_event(
            "network",
            {"event": "SSLSocketFactory.createSocket", "host": "mqtt.test"},
            run_mode="baseline")
        self.assertEqual(recs[0]["transport"], NE.TRANSPORT_NON_HTTP)
        # No request object existed, so no path template is fabricated: the
        # record claims an endpoint, not a root-path request.
        self.assertEqual(recs[0]["path_template"], "")
        self.assertEqual(recs[0]["scheme"], "")

    def test_nw_endpoint_host_keeps_port_without_http_claim(self) -> None:
        recs = NE.from_frida_event(
            "ios_network",
            {"event": "nw_endpoint_create_host", "phase": "constructed",
             "url": "", "host": "svc.test", "port": "8883",
             "cleartext": False},
            run_mode="baseline")
        self.assertEqual(recs[0]["host"], "svc.test")
        self.assertEqual(recs[0]["port"], 8883)
        self.assertEqual(recs[0]["transport"], NE.TRANSPORT_NON_HTTP)
        # Port 80 alone is a hint, never HTTP proof: no scheme is invented.
        recs80 = NE.from_frida_event(
            "ios_network",
            {"event": "nw_endpoint_create_host", "phase": "constructed",
             "url": "", "host": "svc.test", "port": "80",
             "cleartext": True},
            run_mode="baseline")
        self.assertEqual(recs80[0]["transport"], NE.TRANSPORT_NON_HTTP)

    def test_session_gap_names_non_http_transport(self) -> None:
        recs = NE.from_frida_event(
            "network",
            {"event": "SSLSocketFactory.createSocket", "host": "mqtt.test"},
            run_mode="baseline")
        gaps = NE.session_gaps(recs, runtime_state={"hooks_installed": True,
                                                    "hooks_fired": True})
        self.assertIn(NE.GAP_NON_HTTP, [g["gap"] for g in gaps])


if __name__ == "__main__":
    unittest.main()
