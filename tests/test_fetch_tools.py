"""Functional offline tests for the pinned-toolchain fetch script.

``tools/`` is materialised by ``scripts/fetch_tools.py`` from the release
archive pinned in ``audit/toolchain.json``.  The text-level policy pins live
in ``TestToolchainFetch`` (tests/test_lint_config.py); this file exercises
the script itself, entirely offline: the archive under test is built in a
temp directory, the manifest under test points at it, downloads are faked,
and every verdict the script can reach is asserted — a genuine archive
installs, an archive that differs from the pin is refused with the digest
mismatch, a non-HTTPS source is refused, a mirror must be listed in the
manifest to be usable, a verified secondary copy restores the same tree the
primary would, and the archive member safety checks (traversal, links,
members outside ``tools/``) stay fail-closed.
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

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
                    mock.patch.object(FT, "_download", side_effect=lambda url, dest: (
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


if __name__ == "__main__":
    unittest.main()
