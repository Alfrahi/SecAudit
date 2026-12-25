"""Functional offline tests for the pinned-toolchain fetch script.

``tools/`` is materialised by ``scripts/fetch_tools.py`` from the release
archive pinned in ``audit/toolchain.json``.  The text-level policy pins live
in ``TestToolchainFetch`` (tests/test_lint_config.py); this file exercises
the script itself, entirely offline: the archive under test is built in a
temp directory, the manifest under test points at it, downloads are faked
or served by a loopback TLS stub (``TestStubServerDownload`` exercises the
real transport — read timeout, size cap, partial-file cleanup, the digest
gate — against 127.0.0.1 only), and every verdict the script can reach is
asserted — a genuine archive installs, an archive that differs from the pin
is refused with the digest mismatch, a non-HTTPS source is refused, a mirror
must be listed in the manifest to be usable, a verified secondary copy
restores the same tree the primary would, and the archive member safety
checks (traversal, links, members outside ``tools/``) stay fail-closed.
"""
from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock
from urllib.error import URLError

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts import fetch_tools as FT  # noqa: E402


def _build_archive(dest: Path, *, payload: bytes = b"#!/bin/sh\necho apktool\n") -> str:
    """A minimal, valid tools/-rooted toolchain archive; returns its sha256."""
    with tarfile.open(dest, "w:gz") as tf:
        data = payload
        info = tarfile.TarInfo("tools/apktool/apktool.jar")
        info.size = len(data)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(data))
    return hashlib.sha256(dest.read_bytes()).hexdigest()


def _write_manifest(path: Path, sha256: str, *, url: str = "https://example.invalid/tc.tar.gz",
                    mirrors: list[dict] | None = None) -> dict:
    manifest = {
        "version": "2099.01.01",
        "url": url,
        "sha256": sha256,
        "mirrors": mirrors if mirrors is not None else [],
    }
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


class FetchToolsBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.manifest_path = self.root / "toolchain.json"
        self.dest = self.root / "install-root"

    def run_main(self, argv: list[str], *, fake_download: bytes | None = None):
        """Run FT.main, optionally faking network downloads with ``fake_download``."""
        args = ["--manifest", str(self.manifest_path), "--dest", str(self.dest), *argv]
        buf = io.StringIO()
        if fake_download is None:
            with redirect_stdout(buf):
                code = FT.main(args)
        else:
            def fake_urlopen(req, *a, **kw):
                raise AssertionError(f"download attempted without a fake: {req}")

            with redirect_stdout(buf), \
                    mock.patch.object(FT, "urlopen", side_effect=fake_urlopen), \
                    mock.patch.object(FT, "_download", side_effect=lambda url, dest, **_: (
                        dest.write_bytes(fake_download) or print(f"downloading {url} (faked)"))):
                code = FT.main(args)
        return code, buf.getvalue()


class TestInstallPaths(FetchToolsBase):
    def test_primary_download_installs_when_digest_matches(self):
        archive = self.root / "real.tar.gz"
        digest = _build_archive(archive)
        _write_manifest(self.manifest_path, digest)
        code, out = self.run_main([], fake_download=archive.read_bytes())
        self.assertEqual(code, 0, out)
        self.assertIn("sha256 verified", out)
        self.assertTrue((self.dest / "tools" / "apktool" / "apktool.jar").is_file())

    def test_secondary_local_copy_restores_the_same_tree(self):
        # A verified off-host copy (--archive) installs the identical tree:
        # the digest pin, not the source, decides what may install.
        archive = self.root / "secondary-copy.tar.gz"
        digest = _build_archive(archive)
        _write_manifest(self.manifest_path, digest)
        code, out = self.run_main(["--archive", str(archive)])
        self.assertEqual(code, 0, out)
        self.assertIn("verifying local archive", out)
        installed = (self.dest / "tools" / "apktool" / "apktool.jar").read_bytes()
        self.assertEqual(installed, b"#!/bin/sh\necho apktool\n")

    def test_manifest_mirror_download_is_digest_verified(self):
        archive = self.root / "real.tar.gz"
        digest = _build_archive(archive)
        _write_manifest(self.manifest_path, digest, mirrors=[
            {"label": "org-mirror", "url": "https://mirror.example.invalid/tc.tar.gz"},
        ])
        code, out = self.run_main(["--mirror", "org-mirror"],
                                  fake_download=archive.read_bytes())
        self.assertEqual(code, 0, out)
        self.assertTrue((self.dest / "tools" / "apktool" / "apktool.jar").is_file())

    def test_adhoc_url_download_is_digest_verified(self):
        archive = self.root / "real.tar.gz"
        digest = _build_archive(archive)
        _write_manifest(self.manifest_path, digest)
        code, out = self.run_main(
            ["--url", "https://internal.invalid/copies/tc.tar.gz"],
            fake_download=archive.read_bytes())
        self.assertEqual(code, 0, out)
        self.assertTrue((self.dest / "tools" / "apktool" / "apktool.jar").is_file())

    def test_download_temp_file_is_created_inside_the_install_root(self):
        # The transfer writes into the filesystem it will finally occupy, so
        # a misbehaving source cannot exhaust a different one.
        archive = self.root / "real.tar.gz"
        digest = _build_archive(archive)
        _write_manifest(self.manifest_path, digest)
        captured: dict = {}

        def fake_download(url, dest, **_):
            captured["dest"] = dest
            dest.write_bytes(archive.read_bytes())

        args = ["--manifest", str(self.manifest_path), "--dest", str(self.dest)]
        with redirect_stdout(io.StringIO()), \
                mock.patch.object(FT, "_download", side_effect=fake_download):
            code = FT.main(args)
        self.assertEqual(code, 0)
        self.assertEqual(captured["dest"].parent.resolve(), self.dest.resolve())
        self.assertTrue(captured["dest"].name.startswith("secaudit-toolchain-"))
        self.assertTrue(captured["dest"].name.endswith(".tar.gz"))


class TestFetchRefusals(FetchToolsBase):
    def setUp(self):
        super().setUp()
        self.archive = self.root / "real.tar.gz"
        self.digest = _build_archive(self.archive)

    def test_digest_mismatch_refuses_install(self):
        _write_manifest(self.manifest_path, "f" * 64)
        with self.assertRaises(SystemExit) as ctx:
            self.run_main([], fake_download=self.archive.read_bytes())
        self.assertIn("digest mismatch", str(ctx.exception))
        self.assertFalse((self.dest / "tools").exists())

    def test_mismatched_secondary_copy_is_refused(self):
        # A secondary copy whose bytes differ from the pin installs nothing:
        # mirrors restore, they never redefine the toolchain.
        _write_manifest(self.manifest_path, self.digest)
        other = self.root / "tampered.tar.gz"
        _build_archive(other, payload=b"#!/bin/sh\necho substituted\n")
        self.assertNotEqual(hashlib.sha256(other.read_bytes()).hexdigest(), self.digest)
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--archive", str(other)])
        self.assertIn("digest mismatch", str(ctx.exception))
        self.assertFalse((self.dest / "tools").exists())

    def test_non_https_sources_are_refused(self):
        _write_manifest(self.manifest_path, self.digest)
        for argv in (["--url", "http://insecure.invalid/tc.tar.gz"],):
            with self.assertRaises(SystemExit) as ctx:
                self.run_main(argv)
            self.assertIn("non-HTTPS", str(ctx.exception))

    def test_non_https_refusal_leaves_no_download_temp_file(self):
        # A manifest (or --url) whose primary source is not HTTPS is refused
        # before the transfer's own guarded region; the temp file created
        # for the download must not survive that refusal.
        _write_manifest(self.manifest_path, self.digest,
                        url="http://insecure.invalid/tc.tar.gz")
        with self.assertRaises(SystemExit) as ctx:
            self.run_main([])
        self.assertIn("non-HTTPS", str(ctx.exception))
        self.assertFalse((self.dest / "tools").exists())
        self.assertEqual(list(self.dest.glob("secaudit-toolchain-*")), [])

    def test_manifest_mirrors_must_be_https_and_labelled(self):
        for mirrors in (
            [{"label": "", "url": "https://ok.example/t.tar.gz"}],
            [{"label": "x", "url": "http://insecure.example/t.tar.gz"}],
            [{"label": "dup", "url": "https://a.example/t.tar.gz"},
             {"label": "dup", "url": "https://b.example/t.tar.gz"}],
            ["not-an-object"],
        ):
            _write_manifest(self.manifest_path, self.digest, mirrors=mirrors)
            with self.assertRaises(SystemExit) as ctx:
                FT._load_manifest(self.manifest_path)
            self.assertIn("error:", str(ctx.exception))

    def test_unknown_mirror_label_fails_closed(self):
        _write_manifest(self.manifest_path, self.digest, mirrors=[
            {"label": "known", "url": "https://mirror.example/t.tar.gz"},
        ])
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--mirror", "unknown"])
        self.assertIn("no toolchain mirror labelled", str(ctx.exception))
        self.assertIn("known", str(ctx.exception))

    def test_mirror_with_no_mirrors_listed_fails_closed(self):
        _write_manifest(self.manifest_path, self.digest)
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--mirror", "any"])
        self.assertIn("(none listed)", str(ctx.exception))

    def test_source_flags_are_mutually_exclusive(self):
        _write_manifest(self.manifest_path, self.digest)
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--archive", str(self.archive), "--mirror", "x"])
        self.assertIn("mutually exclusive", str(ctx.exception))

    def test_faked_download_that_substitutes_content_never_installs(self):
        # The download channel itself returning different bytes is the
        # threat the digest exists for: a fake 'mirror' serving a different
        # archive is refused, exactly like a tampered local copy.
        _write_manifest(self.manifest_path, self.digest)
        other = self.root / "other.tar.gz"
        _build_archive(other, payload=b"different bytes")
        with self.assertRaises(SystemExit) as ctx:
            self.run_main([], fake_download=other.read_bytes())
        self.assertIn("digest mismatch", str(ctx.exception))

    def _evil_archive(self, name: str, builder) -> Path:
        # The member checks run after the digest check by design, so each of
        # these tests pins its own archive's digest: the manifest vouches for
        # the bytes, the member checks judge the content.
        evil = self.root / name
        with tarfile.open(evil, "w:gz") as tf:
            builder(tf)
        _write_manifest(self.manifest_path, hashlib.sha256(evil.read_bytes()).hexdigest())
        return evil

    def test_unsafe_archive_members_are_refused(self):
        import io as _io

        def build(tf):
            info = tarfile.TarInfo("../escape.sh")
            info.size = 3
            tf.addfile(info, _io.BytesIO(b"hi\n"))
        evil = self._evil_archive("evil.tar.gz", build)
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--archive", str(evil)])
        self.assertIn("unsafe archive member", str(ctx.exception))
        self.assertFalse((self.dest / "tools").exists())

    def test_member_outside_tools_is_refused(self):
        import io as _io

        def build(tf):
            info = tarfile.TarInfo("not-tools/bin/sh")
            info.size = 3
            tf.addfile(info, _io.BytesIO(b"hi\n"))
        evil = self._evil_archive("outside.tar.gz", build)
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--archive", str(evil)])
        self.assertIn("outside tools/", str(ctx.exception))

    def test_symlink_member_is_refused(self):
        def build(tf):
            info = tarfile.TarInfo("tools/apktool/apktool.jar")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tf.addfile(info)
        evil = self._evil_archive("link.tar.gz", build)
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--archive", str(evil)])
        self.assertIn("link archive member", str(ctx.exception))

    def test_missing_local_archive_is_refused(self):
        _write_manifest(self.manifest_path, self.digest)
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--archive", str(self.root / "nope.tar.gz")])
        self.assertIn("archive not found", str(ctx.exception))


class TestUrlUserinfoRedaction(unittest.TestCase):
    """Console lines never echo credentials embedded in a --url authority."""

    def test_userinfo_is_masked_in_output_but_the_request_keeps_the_url(self):
        self.assertEqual(
            FT._redact_url_userinfo("https://user:secret@mirror.example/t.tar.gz"),
            "https://[REDACTED]@mirror.example/t.tar.gz")
        self.assertEqual(
            FT._redact_url_userinfo("https://user@mirror.example/t.tar.gz"),
            "https://[REDACTED]@mirror.example/t.tar.gz")
        # IPv6 authorities and ports survive verbatim.
        self.assertEqual(
            FT._redact_url_userinfo("https://user:secret@[2001:db8::1]:8443/t.tar.gz"),
            "https://[REDACTED]@[2001:db8::1]:8443/t.tar.gz")

    def test_ordinary_urls_pass_through_untouched(self):
        for url in (
            "https://mirror.example/t.tar.gz",
            "https://mirror.example:8443/t.tar.gz?q=1#frag",
            "https://github.com/Alfrahi/SecAudit/releases/download/v2026.12.0/a.tar.gz",
        ):
            self.assertEqual(FT._redact_url_userinfo(url), url)

    def test_the_non_https_refusal_does_not_echo_userinfo(self):
        with self.assertRaises(SystemExit) as ctx:
            FT._download("http://user:secret@insecure.invalid/t.tar.gz", Path("/tmp/x"))
        self.assertNotIn("secret", str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))


class TestManifestDigestShape(FetchToolsBase):
    def test_malformed_digest_in_manifest_fails_closed(self):
        for bad, needle in (("XYZ", "hex digest"), ("a" * 63, "hex digest"),
                            ("", "missing a non-empty")):
            self.manifest_path.write_text(json.dumps({
                "version": "2099.01.01",
                "url": "https://example.invalid/t.tar.gz",
                "sha256": bad,
            }), encoding="utf-8")
            with self.assertRaises(SystemExit) as ctx:
                self.run_main([])
            self.assertIn(needle, str(ctx.exception))

    def test_manifest_missing_key_fails_closed(self):
        self.manifest_path.write_text(json.dumps({"version": "v", "url": "https://x/"}),
                                      encoding="utf-8")
        with self.assertRaises(SystemExit) as ctx:
            self.run_main([])
        self.assertIn("missing a non-empty", str(ctx.exception))


class TestCommittedManifestMirrors(unittest.TestCase):
    """The shipped manifest's mirrors list (empty today) stays well-formed."""

    def test_committed_manifest_is_shape_valid_and_mirrors_are_https(self):
        manifest = FT._load_manifest(ROOT / "audit" / "toolchain.json")
        for entry in manifest.get("mirrors", []):
            self.assertTrue(entry["url"].startswith("https://"), entry)
            self.assertTrue(entry["label"], entry)

    def test_committed_manifest_pins_the_primary_archive(self):
        manifest = json.loads((ROOT / "audit" / "toolchain.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["url"].startswith("https://"))
        self.assertRegex(manifest["sha256"], r"^[0-9a-f]{64}$")


def _make_self_signed_cert(directory: Path) -> tuple[Path, Path]:
    """A throwaway self-signed certificate trusting only this loopback stub."""
    cert = directory / "stub-cert.pem"
    key = directory / "stub-key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec",
         "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", str(key), "-out", str(cert),
         "-subj", "/CN=127.0.0.1", "-days", "2",
         "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
        check=True, capture_output=True, timeout=60)
    return cert, key


class _StubHandler(http.server.BaseHTTPRequestHandler):
    """Serves one scripted scenario over TLS; aborting mid-body is expected."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        scenario = self.server.scenario
        try:
            if scenario["status"] != 200:
                self.send_error(scenario["status"])
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(scenario["content_length"]))
            self.end_headers()
            self.wfile.write(scenario["chunk"])
            self.wfile.flush()
            if "stall_seconds" in scenario:
                # Hold the body still well past the client's read timeout.
                deadline = time.monotonic() + scenario["stall_seconds"]
                while time.monotonic() < deadline and not self.server.stop.is_set():
                    time.sleep(0.05)
            for _ in range(scenario.get("extra_chunks", 0)):
                if self.server.stop.is_set():
                    return
                self.wfile.write(scenario["chunk"])
                self.wfile.flush()
                time.sleep(0.02)
        except OSError:
            pass  # the client aborted mid-transfer; that is the point


class _StubHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True


class TestStubServerDownload(FetchToolsBase):
    """The real bounded transport against a loopback TLS stub (127.0.0.1 only).

    The stub is served with a throwaway self-signed certificate trusted via
    SSL_CERT_FILE, so the script's genuine HTTPS path (including its
    certificate verification posture) runs unchanged against the stub.
    Requires openssl on PATH; on hosts without it these five tests skip at
    runtime (the documented suite counts describe the canonical environment,
    which has openssl).
    """

    @classmethod
    def setUpClass(cls):
        if shutil.which("openssl") is None:
            raise unittest.SkipTest("openssl is required for the loopback TLS stub")
        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.cert, cls.key = _make_self_signed_cert(Path(cls._tmp.name))
        # An empty value disables proxy handling; the trust store points at
        # the stub certificate only, and both are restored after the class.
        cls._env = mock.patch.dict(os.environ, {
            "SSL_CERT_FILE": str(cls.cert),
            "http_proxy": "", "HTTP_PROXY": "",
            "https_proxy": "", "HTTPS_PROXY": "",
        })
        cls._env.start()
        cls.addClassCleanup(cls._env.stop)

    def setUp(self):
        super().setUp()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)
        self.server = _StubHTTPServer(("127.0.0.1", 0), _StubHandler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.server.stop = threading.Event()
        self.base_url = f"https://127.0.0.1:{self.server.server_address[1]}/toolchain.tar.gz"
        threading.Thread(target=self.server.serve_forever,
                         kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.server.stop.set()
        self.server.shutdown()
        self.server.server_close()

    def _serve(self, **scenario):
        self.server.scenario = scenario

    def _assert_no_temp_files(self):
        self.assertEqual(list(self.dest.glob("secaudit-toolchain-*")), [])

    def test_normal_download_completes_and_cleans_up(self):
        archive = self.root / "real.tar.gz"
        _write_manifest(self.manifest_path, _build_archive(archive))
        self._serve(status=200, content_length=archive.stat().st_size,
                    chunk=archive.read_bytes())
        code, out = self.run_main(["--url", self.base_url])
        self.assertEqual(code, 0, out)
        self.assertIn("sha256 verified", out)
        self.assertTrue((self.dest / "tools" / "apktool" / "apktool.jar").is_file())
        self.assertEqual(sorted(p.name for p in self.dest.iterdir()), ["tools"])

    def test_wrong_bytes_still_rejected_by_the_digest_gate(self):
        archive = self.root / "real.tar.gz"
        other = self.root / "tampered.tar.gz"
        _build_archive(archive)
        _build_archive(other, payload=b"#!/bin/sh\necho substituted\n")
        _write_manifest(self.manifest_path,
                        hashlib.sha256(archive.read_bytes()).hexdigest())
        self._serve(status=200, content_length=other.stat().st_size,
                    chunk=other.read_bytes())
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--url", self.base_url])
        self.assertIn("digest mismatch", str(ctx.exception))
        self.assertFalse((self.dest / "tools").exists())
        self._assert_no_temp_files()

    def test_stalled_server_aborts_within_the_read_timeout(self):
        _write_manifest(self.manifest_path, "f" * 64)
        self._serve(status=200, content_length=1000, chunk=b"x", stall_seconds=5.0)
        started = time.monotonic()
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--url", self.base_url, "--timeout", "0.5"])
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 4.0, f"the stalled transfer hung for {elapsed:.2f}s")
        message = str(ctx.exception)
        self.assertIn("timed out", message)
        self.assertIn("0.5s", message)
        self.assertIn("127.0.0.1", message)
        self._assert_no_temp_files()

    def test_oversize_stream_aborts_naming_the_cap_and_host(self):
        _write_manifest(self.manifest_path, "f" * 64)
        chunk = b"\xff" * (1 << 20)
        self._serve(status=200, content_length=5 * len(chunk), chunk=chunk,
                    extra_chunks=4)
        started = time.monotonic()
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--url", self.base_url, "--max-download-bytes",
                           str(1 << 20)])
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 4.0)
        message = str(ctx.exception)
        self.assertIn("size cap", message)
        self.assertIn("1.0 MiB", message)  # the configured cap
        self.assertIn("2.0 MiB", message)  # received - the abort stopped early
        self.assertIn("127.0.0.1", message)
        self._assert_no_temp_files()

    def test_http_error_is_reported_as_its_own_class(self):
        _write_manifest(self.manifest_path, "f" * 64)
        self._serve(status=404)
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["--url", self.base_url])
        message = str(ctx.exception)
        self.assertIn("HTTP 404", message)
        self.assertIn("127.0.0.1", message)
        self.assertNotIn("timed out", message)
        self.assertNotIn("size cap", message)
        self._assert_no_temp_files()


class TestDownloadTransportBounds(FetchToolsBase):
    """The timeout pass-through, the cap check, and error-class wording."""

    def test_urlopen_receives_the_timeout_and_the_cap_stops_the_stream(self):
        recorded: dict = {}
        payload = b"z" * (2 << 20)

        def fake_urlopen(req, timeout=None):
            recorded["timeout"] = timeout
            return io.BytesIO(payload)  # BytesIO already closes on with-exit

        dest = self.root / "partial.tar.gz"
        with mock.patch.object(FT, "urlopen", side_effect=fake_urlopen):
            with self.assertRaises(SystemExit) as ctx:
                FT._download("https://mirror.example/t.tar.gz", dest,
                             timeout=7.5, max_bytes=1 << 20)
        self.assertEqual(recorded["timeout"], 7.5)
        message = str(ctx.exception)
        self.assertIn("size cap", message)
        self.assertIn("1.0 MiB", message)
        self.assertFalse(dest.exists())

    def _exit_message(self, urlopen_exc, *, timeout=3.25, url="https://mirror.example:8443/t.tar.gz"):
        def fake_urlopen(req, timeout=None):
            raise urlopen_exc

        with mock.patch.object(FT, "urlopen", side_effect=fake_urlopen):
            with self.assertRaises(SystemExit) as ctx:
                FT._download(url, self.root / "partial.tar.gz", timeout=timeout,
                             max_bytes=1 << 20)
        return str(ctx.exception)

    def test_read_timeout_is_distinguished_from_other_failures(self):
        message = self._exit_message(TimeoutError("timed out"))
        self.assertIn("timed out", message)
        self.assertIn("3.25s", message)
        self.assertIn("mirror.example:8443", message)

    def test_connect_timeout_wrapped_in_urlerror_reads_as_a_timeout(self):
        message = self._exit_message(URLError(TimeoutError()))
        self.assertIn("timed out", message)
        self.assertIn("3.25s", message)

    def test_plain_urlerror_is_not_reported_as_a_timeout(self):
        message = self._exit_message(URLError("name or service not known"))
        self.assertIn("name or service not known", message)
        self.assertNotIn("timed out", message)

    def test_truncated_http_response_is_reported_as_a_download_failure(self):
        from http.client import IncompleteRead

        message = self._exit_message(IncompleteRead(partial=b"abc", expected=10))
        self.assertIn("failed", message)
        self.assertIn("mirror.example:8443", message)
        self.assertNotIn("timed out", message)
        self.assertNotIn("size cap", message)

    def test_local_write_failure_is_reported_as_its_own_class(self):
        # ENOSPC while writing the local temp file is a local failure: the
        # message names the destination path, not the mirror.
        class _BrokenSink:
            def write(self, data):
                raise OSError(28, "No space left on device")

            def close(self):
                pass

        def fake_urlopen(req, timeout=None):
            return io.BytesIO(b"x" * 4096)

        dest = self.root / "sink.tar.gz"
        with mock.patch.object(FT, "urlopen", side_effect=fake_urlopen), \
                mock.patch.object(FT.Path, "open", return_value=_BrokenSink()):
            with self.assertRaises(SystemExit) as ctx:
                FT._download("https://mirror.example/t.tar.gz", dest,
                             timeout=5, max_bytes=1 << 20)
        message = str(ctx.exception)
        self.assertIn("writing the download", message)
        self.assertIn(str(dest), message)
        self.assertIn("No space left", message)
        self.assertNotIn("timed out", message)
        self.assertFalse(dest.exists())

    def test_sink_open_failure_is_reported_as_a_local_write_failure(self):
        def fake_urlopen(req, timeout=None):
            return io.BytesIO(b"x")

        dest = self.root / "unwritable.tar.gz"
        with mock.patch.object(FT, "urlopen", side_effect=fake_urlopen), \
                mock.patch.object(FT.Path, "open",
                                  side_effect=OSError(13, "Permission denied")):
            with self.assertRaises(SystemExit) as ctx:
                FT._download("https://mirror.example/t.tar.gz", dest,
                             timeout=5, max_bytes=1 << 20)
        message = str(ctx.exception)
        self.assertIn("writing the download", message)
        self.assertIn(str(dest), message)
        self.assertIn("Permission denied", message)
        self.assertFalse(dest.exists())

    def test_close_time_flush_failure_is_reported_as_a_local_write_failure(self):
        # A final buffered flush failing at close() is the common ENOSPC
        # shape for a large transfer: it must name the destination, not the
        # mirror.
        class _FlushFailsSink:
            def write(self, data):
                pass

            def close(self):
                raise OSError(28, "No space left on device")

        def fake_urlopen(req, timeout=None):
            return io.BytesIO(b"x" * 4096)

        dest = self.root / "sink.tar.gz"
        with mock.patch.object(FT, "urlopen", side_effect=fake_urlopen), \
                mock.patch.object(FT.Path, "open", return_value=_FlushFailsSink()):
            with self.assertRaises(SystemExit) as ctx:
                FT._download("https://mirror.example/t.tar.gz", dest,
                             timeout=5, max_bytes=1 << 20)
        message = str(ctx.exception)
        self.assertIn("writing the download", message)
        self.assertIn(str(dest), message)
        self.assertIn("No space left", message)
        self.assertFalse(dest.exists())

    def test_oversize_abort_is_preserved_when_the_sink_close_also_fails(self):
        # A close failure during an in-flight abort must never replace the
        # original error class.
        class _CloseFailsSink:
            def write(self, data):
                pass

            def close(self):
                raise OSError(9, "Bad file descriptor")

        def fake_urlopen(req, timeout=None):
            return io.BytesIO(b"z" * (2 << 20))

        dest = self.root / "sink.tar.gz"
        err = io.StringIO()
        with mock.patch.object(FT, "urlopen", side_effect=fake_urlopen), \
                mock.patch.object(FT.Path, "open", return_value=_CloseFailsSink()), \
                redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                FT._download("https://mirror.example/t.tar.gz", dest,
                             timeout=5, max_bytes=1 << 20)
        message = str(ctx.exception)
        self.assertIn("size cap", message)
        self.assertNotIn("writing the download", message)
        self.assertFalse(dest.exists())
        # The close failure is demoted to a warning so it cannot mask the
        # in-flight abort, and the warning is observable.
        self.assertIn("could not flush the partial download", err.getvalue())

    def test_server_controlled_status_line_text_is_sanitized(self):
        from http.client import BadStatusLine

        hostile = "\x1b[31m" + "A" * 500
        message = self._exit_message(BadStatusLine(hostile))
        self.assertIn("failed", message)
        self.assertNotIn("\x1b", message)
        self.assertLessEqual(len(message), 400)

    def test_other_oserror_is_reported_as_a_plain_failure(self):
        message = self._exit_message(ConnectionResetError(104, "connection reset"))
        self.assertIn("connection reset", message)
        self.assertNotIn("timed out", message)

    def test_oserror_text_is_sanitized_like_the_other_transport_classes(self):
        message = self._exit_message(OSError(2, "lookup failed", "peer\x1b[31m"))
        self.assertIn("lookup failed", message)
        self.assertNotIn("\x1b", message)

    def test_non_oserror_close_failure_also_preserves_the_in_flight_abort(self):
        # The demotion comment promises preservation for any close failure,
        # not only OSError ones.
        class _ValueErrorCloseSink:
            def write(self, data):
                pass

            def close(self):
                raise RuntimeError("sink implementation bug")

        def fake_urlopen(req, timeout=None):
            return io.BytesIO(b"z" * (2 << 20))

        dest = self.root / "sink.tar.gz"
        err = io.StringIO()
        with mock.patch.object(FT, "urlopen", side_effect=fake_urlopen), \
                mock.patch.object(FT.Path, "open", return_value=_ValueErrorCloseSink()), \
                redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                FT._download("https://mirror.example/t.tar.gz", dest,
                             timeout=5, max_bytes=1 << 20)
        self.assertIn("size cap", str(ctx.exception))
        self.assertIn("could not flush the partial download", err.getvalue())
        self.assertFalse(dest.exists())


class TestTransportFlags(FetchToolsBase):
    """The new flags validate their values and document themselves."""

    def setUp(self):
        super().setUp()
        # These tests exercise flag validation only: any value that ever
        # slips past it must fail loudly here instead of opening a socket.
        guard = mock.patch.object(
            FT, "_download",
            side_effect=AssertionError("download attempted during flag validation"))
        guard.start()
        self.addCleanup(guard.stop)

    def test_non_positive_timeout_is_refused(self):
        _write_manifest(self.manifest_path, "f" * 64)
        # Non-finite and unrepresentable floats pass a plain `> 0` check but
        # crash the socket layer, so they are refused by the same validation.
        for value in ("0", "-3", "0.0", "nan", "inf", "1e308", "86401"):
            with self.assertRaises(SystemExit) as ctx:
                self.run_main(["--timeout", value])
            self.assertIn("positive number of seconds", str(ctx.exception))

    def test_non_positive_size_cap_is_refused(self):
        _write_manifest(self.manifest_path, "f" * 64)
        for value in ("0", "-1"):
            with self.assertRaises(SystemExit) as ctx:
                self.run_main(["--max-download-bytes", value])
            self.assertIn("positive number of bytes", str(ctx.exception))

    def test_help_documents_the_transport_bounds_and_the_default_cap(self):
        buf = io.StringIO()
        with self.assertRaises(SystemExit) as ctx, redirect_stdout(buf):
            FT.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        text = buf.getvalue()
        self.assertIn("--timeout", text)
        self.assertIn("per-socket-operation", text)
        self.assertIn("--max-download-bytes", text)
        # Single tokens only: argparse may wrap the help line between words.
        self.assertIn(str(FT.DEFAULT_MAX_DOWNLOAD_BYTES), text)


if __name__ == "__main__":
    unittest.main()
