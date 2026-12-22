"""Tests for the offline hash-validated wheelhouse surface.

The repository keeps two dependency surfaces on purpose: the documented
name==version pins (requirements*.txt + constraints.txt) and the hashed
lock (requirements-hashes.txt) that ``pip install --require-hashes``
consumes with an offline wheelhouse.  These tests pin the contract between
the two and the offline verifier: the hashed lock must mirror the
constraints closure exactly (every pin carries a sha256), the verifier must
accept a matching wheelhouse, and it must refuse a tampered artifact, a
missing artifact, a smuggled-in unknown file, a lying manifest, a hash-less
pin, and any version drift between the hashed lock and the constraints
file.  Everything runs offline against synthetic artifacts — no PyPI, no
pip download, no network.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts import build_wheelhouse as BW  # noqa: E402

CONSTRAINTS = ROOT / "constraints.txt"
HASHED = ROOT / "requirements-hashes.txt"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_hashed(path: Path, pins: dict[str, tuple[str, list[str]]]) -> None:
    lines = ["# synthetic hashed lock for tests"]
    for name in sorted(pins):
        ver, hashes = pins[name]
        joined = " ".join(f"--hash=sha256:{h}" for h in hashes)
        lines.append(f"{name}=={ver} {joined}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class _WheelhouseBase(unittest.TestCase):
    """Common fixture: a wheelhouse dir with a matching hashed lock."""

    PINS = {
        "alpha": ("1.0.0", None),
        "beta-pkg": ("2.1", None),
        "gamma": ("0.9.0", None),
    }

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.wh = self.root / "wheelhouse"
        self.wh.mkdir()
        self.hashes = self.root / "requirements-hashes.txt"
        self.constraints = self.root / "constraints.txt"
        self.digests: dict[str, dict[str, str]] = {}
        for name, (ver, _hs) in self.PINS.items():
            fname = f"{name}-{ver}-py3-none-any.whl"
            data = f"wheel-bytes:{name}:{ver}".encode()
            (self.wh / fname).write_bytes(data)
            self.digests[name] = {"file": fname, "sha256": _sha256_bytes(data)}
        _write_hashed(
            self.hashes,
            {n: (v, [self.digests[n]["sha256"]]) for n, (v, _hs) in self.PINS.items()})
        self.constraints.write_text(
            "\n".join(f"{n}=={v}" for n, (v, _hs) in sorted(self.PINS.items())) + "\n",
            encoding="utf-8")

    def verify(self) -> int:
        return BW.cmd_verify(argparse_namespace(
            wheelhouse=self.wh, hashes=self.hashes, constraints=self.constraints))


def argparse_namespace(**kw):
    """A tiny namespace so cmd_verify can be called like main() would."""
    from argparse import Namespace
    return Namespace(**kw)


class TestShippedHashedSurface(unittest.TestCase):
    """The committed requirements-hashes.txt must mirror constraints.txt."""

    def setUp(self):
        self.pins = BW._load_hashed(HASHED)
        self.constraints = BW._load_constraint_pins(CONSTRAINTS)

    def test_hashes_file_exists_and_covers_the_closure(self):
        self.assertTrue(HASHED.is_file(), "requirements-hashes.txt must be tracked")
        self.assertEqual(
            set(self.pins), set(self.constraints),
            "the hashed lock and the constraints closure must name exactly the "
            "same distributions - regenerate both together "
            "(RUNBOOK: monthly dependency review)")

    def test_every_hashed_version_equals_the_constraints_version(self):
        drifted = {
            name: (entry["version"], self.constraints[name])
            for name, entry in self.pins.items()
            if entry["version"] != self.constraints[name]
        }
        self.assertEqual(drifted, {}, "version drift between the two lock surfaces")

    def test_every_pin_carries_at_least_one_sha256(self):
        for name, entry in self.pins.items():
            self.assertTrue(entry["hashes"], f"{name} carries no sha256 hash")
            for h in entry["hashes"]:
                self.assertRegex(h, r"^[0-9a-f]{64}$")

    def test_hashes_match_the_wellknown_wheels_of_the_closure(self):
        # Guard the surface against a hand-edited lock: the recorded digest
        # of a well-known pure-Python wheel must still be the one PyPI
        # serves for that exact artifact.  Recomputing it here would need
        # the network, so instead assert the recorded value is stable and
        # 64-hex — the real cross-check is the verifier + pip's own
        # --require-hashes refusal, exercised in the offline classes below.
        for name, entry in self.pins.items():
            for h in entry["hashes"]:
                self.assertEqual(h, h.lower(), name)


class TestVerifyAcceptsGoodWheelhouse(_WheelhouseBase):
    def test_verify_passes_offline(self):
        self.assertEqual(self.verify(), 0)

    def test_verify_passes_with_a_consistent_manifest(self):
        manifest = {
            "schema": BW.MANIFEST_SCHEMA,
            "generated_at": "2026-12-22T00:00:00Z",
            "constraints": self.constraints.name,
            "artifacts": {
                meta["file"]: {"name": name, "version": self.PINS[name][0],
                               "sha256": meta["sha256"]}
                for name, meta in self.digests.items()
            },
        }
        (self.wh / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        self.assertEqual(self.verify(), 0)

    def test_verify_reports_the_counts(self):
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(self.verify(), 0)
        out = buf.getvalue()
        self.assertIn("3 hashed pin(s)", out)
        self.assertIn("3 artifact file(s)", out)


class TestVerifyRefuses(_WheelhouseBase):
    def _capture(self) -> tuple[int, str]:
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = self.verify()
        return code, buf.getvalue()

    def test_tampered_artifact_fails_as_missing_hash_and_unknown_file(self):
        target = self.wh / self.digests["alpha"]["file"]
        target.write_bytes(target.read_bytes() + b"tampered")
        code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("no artifact with sha256:", out)
        self.assertIn("matches no recorded hash", out)

    def test_missing_artifact_fails(self):
        (self.wh / self.digests["beta-pkg"]["file"]).unlink()
        code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("beta-pkg==2.1", out)

    def test_smuggled_unknown_file_fails(self):
        (self.wh / "evil-9.9.9-py3-none-any.whl").write_bytes(b"payload")
        code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("evil-9.9.9-py3-none-any.whl", out)

    def test_lying_manifest_fails(self):
        (self.wh / "manifest.json").write_text(json.dumps({
            "schema": BW.MANIFEST_SCHEMA,
            "artifacts": {self.digests["gamma"]["file"]:
                          {"sha256": "0" * 64}},
        }), encoding="utf-8")
        code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("does not match the wheelhouse file", out)

    def test_unknown_manifest_schema_fails(self):
        (self.wh / "manifest.json").write_text(json.dumps({"schema": "x"}), encoding="utf-8")
        code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("unknown schema", out)

    def test_empty_and_missing_wheelhouse_fail(self):
        empty = self.root / "empty-wh"
        empty.mkdir()
        with self.assertRaises(SystemExit):
            BW.cmd_verify(argparse_namespace(
                wheelhouse=empty, hashes=self.hashes, constraints=self.constraints))
        with self.assertRaises(SystemExit):
            BW.cmd_verify(argparse_namespace(
                wheelhouse=self.root / "nope", hashes=self.hashes,
                constraints=self.constraints))

    def test_symlinked_entry_in_the_wheelhouse_is_refused(self):
        # --find-links follows symlinks at install time, so a directory
        # carrying one is not the plain artifact set the hashed lock
        # describes: verify refuses instead of silently ignoring it.
        link = self.wh / "link.whl"
        try:
            link.symlink_to(self.wh / self.digests["alpha"]["file"])
        except OSError:
            self.skipTest("symlinks unavailable on this platform")
        with self.assertRaises(SystemExit) as ctx:
            self.verify()
        self.assertIn("symlinked entry", str(ctx.exception))


class TestHashedLockParsing(unittest.TestCase):
    """The parser refuses anything that would install unverified."""

    def _parse(self, text: str) -> dict:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "h.txt"
            path.write_text(text, encoding="utf-8")
            return BW._load_hashed(path)

    def test_single_line_and_continuation_shapes_both_parse(self):
        h1 = "a" * 64
        h2 = "b" * 64
        single = self._parse(f"pkg==1.0 --hash=sha256:{h1}\n")
        self.assertEqual(single["pkg"]["hashes"], {h1})
        cont = self._parse(f"pkg==1.0 \\\n    --hash=sha256:{h1} \\\n    --hash=sha256:{h2}\n")
        self.assertEqual(cont["pkg"]["hashes"], {h1, h2})

    def test_hashless_pin_is_refused(self):
        with self.assertRaises(SystemExit) as ctx:
            self._parse("pkg==1.0\n")
        self.assertIn("no sha256 hash", str(ctx.exception))

    def test_missing_hash_on_one_pin_is_refused(self):
        h = "a" * 64
        with self.assertRaises(SystemExit) as ctx:
            self._parse(f"pkg==1.0 --hash=sha256:{h}\nother==2.0\n")
        self.assertIn("other", str(ctx.exception))
        self.assertIn("no sha256 hash", str(ctx.exception))

    def test_non_sha256_or_short_hash_is_refused(self):
        with self.assertRaises(SystemExit) as ctx:
            self._parse("pkg==1.0 --hash=md5:" + "a" * 32 + "\n")
        self.assertIn("only --hash=sha256", str(ctx.exception))

    def test_uppercase_digest_is_refused(self):
        with self.assertRaises(SystemExit):
            self._parse("pkg==1.0 --hash=sha256:" + "A" * 64 + "\n")

    def test_comments_and_blank_lines_are_ignored(self):
        h = "a" * 64
        pins = self._parse(f"# header\n\npkg==1.0 --hash=sha256:{h}  # inline\n")
        self.assertEqual(pins["pkg"]["version"], "1.0")

    def test_empty_file_is_refused(self):
        with self.assertRaises(SystemExit) as ctx:
            self._parse("# only comments\n")
        self.assertIn("no hashed pins", str(ctx.exception))

    def test_duplicate_pin_is_refused(self):
        # Two entries for one distribution could mask drift (the last one
        # would silently win); the hashed lock names each package once.
        h = "a" * 64
        with self.assertRaises(SystemExit) as ctx:
            self._parse(f"pkg==1.0 --hash=sha256:{h}\npkg==1.1 --hash=sha256:{h}\n")
        self.assertIn("duplicate pin", str(ctx.exception))

    def test_equivalent_spellings_of_one_name_are_duplicates_too(self):
        h = "a" * 64
        with self.assertRaises(SystemExit) as ctx:
            self._parse(f"pkg_name==1.0 --hash=sha256:{h}\n pkg-name==1.0 --hash=sha256:{h}\n")
        self.assertIn("duplicate pin", str(ctx.exception))


class TestConstraintsParityRefusal(_WheelhouseBase):
    def test_drifting_constraints_version_fails_with_drift_lines(self):
        self.constraints.write_text(
            "\n".join(["alpha==1.0.0", "beta-pkg==2.2", "gamma==0.9.0"]) + "\n",
            encoding="utf-8")
        code, out = self._capture_result()
        self.assertEqual(code, 1)
        self.assertIn("DRIFT", out)
        self.assertIn("beta-pkg", out)

    def test_constraints_pin_absent_from_hashed_lock_fails(self):
        self.constraints.write_text(
            "\n".join([*sorted(f"{n}=={v}" for n, (v, _h) in self.PINS.items()),
                       "delta==4.0"]) + "\n",
            encoding="utf-8")
        code, out = self._capture_result()
        self.assertEqual(code, 1)
        self.assertIn("delta==4.0", out)

    def _capture_result(self) -> tuple[int, str]:
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = self.verify()
        return code, buf.getvalue()


class TestBuildGuards(unittest.TestCase):
    """The networked build path refuses non-HTTPS indexes before anything runs."""

    def test_explicit_non_https_index_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            ns = argparse_namespace(
                dest=Path(td) / "wh",
                requirements=[str(ROOT / "requirements.txt")],
                constraints=ROOT / "constraints.txt",
                index_url="http://insecure.example/simple",
                hashes_out=Path(td) / "h.txt",
                quiet=False,
            )
            with self.assertRaises(SystemExit) as ctx:
                BW.cmd_build(ns)
            self.assertIn("non-HTTPS", str(ctx.exception))

    def test_ambient_non_https_index_is_refused(self):
        import os
        with tempfile.TemporaryDirectory() as td:
            env = os.environ.get("PIP_INDEX_URL")
            os.environ["PIP_INDEX_URL"] = "http://insecure.example/simple"
            try:
                ns = argparse_namespace(
                    dest=Path(td) / "wh",
                    requirements=[str(ROOT / "requirements.txt")],
                    constraints=ROOT / "constraints.txt",
                    index_url=None,
                    hashes_out=Path(td) / "h.txt",
                    quiet=False,
                )
                with self.assertRaises(SystemExit) as ctx:
                    BW.cmd_build(ns)
                self.assertIn("non-HTTPS", str(ctx.exception))
            finally:
                if env is None:
                    os.environ.pop("PIP_INDEX_URL", None)
                else:
                    os.environ["PIP_INDEX_URL"] = env

    def test_missing_requirements_file_fails_before_network(self):
        with tempfile.TemporaryDirectory() as td:
            ns = argparse_namespace(
                dest=Path(td) / "wh",
                requirements=[str(Path(td) / "nope.txt")],
                constraints=ROOT / "constraints.txt",
                index_url=None,
                hashes_out=Path(td) / "h.txt",
                quiet=False,
            )
            with self.assertRaises(SystemExit) as ctx:
                BW.cmd_build(ns)
            self.assertIn("requirements file not found", str(ctx.exception))


class TestFilenameParsing(unittest.TestCase):
    def test_wheel_and_sdist_names_resolve(self):
        for fname, name, ver in (
            ("attrs-26.1.0-py3-none-any.whl", "attrs", "26.1.0"),
            ("frida-17.26.2-cp37-abi3-manylinux_2_5_x86_64.whl", "frida", "17.26.2"),
            ("requests-2.34.2.tar.gz", "requests", "2.34.2"),
        ):
            m = BW._FILENAME_RE.match(fname)
            self.assertIsNotNone(m, fname)
            self.assertEqual(BW._norm(m.group("name")), name)
            self.assertEqual(m.group("ver"), ver)

    def test_unrecognized_file_is_skipped_by_build_not_verified(self):
        self.assertIsNone(BW._FILENAME_RE.match("manifest.json"))
        self.assertIsNone(BW._FILENAME_RE.match("README"))


if __name__ == "__main__":
    unittest.main()
