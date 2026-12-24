"""Evidence and finding identity: cross-engine arbitration, evidence sampling, the configurable evidence-location cap, and finding identity stability."""

import copy
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
from lib import common as C
from lib import dynamic as D
from lib import report as R
from lib import mobsf as M
from lib import static as S


class TestFindingIdentityStability(unittest.TestCase):
    """Finding identity must depend only on APK content, not on the work path.

    ``evidence_sha256`` feeds ``finding_id``, so any finding that embeds the
    absolute work-directory path in its evidence or location would change
    identity every time the pipeline runs from another directory.  That would
    silently invalidate accepted-risk suppressions keyed on a finding id and
    make every run-to-run diff report the finding as both new and fixed.
    """

    def _analyse(self, work_root: Path, apk: Path) -> dict[str, tuple[str, str]]:
        old_work = os.environ.get("SECAUDIT_WORK_DIR")
        old_rep = os.environ.get("SECAUDIT_REPORTS_DIR")
        reports = work_root / "reports"
        work_root.mkdir(parents=True, exist_ok=True)
        reports.mkdir(parents=True, exist_ok=True)
        try:
            os.environ["SECAUDIT_WORK_DIR"] = str(work_root)
            os.environ["SECAUDIT_REPORTS_DIR"] = str(reports)
            cfg = C.load_config()
            cfg["paths"] = {"apks": "apks", "work": str(work_root), "reports": str(reports)}
            res = S.analyse_apk(apk, cfg=cfg)
        finally:
            for key, old in (("SECAUDIT_WORK_DIR", old_work), ("SECAUDIT_REPORTS_DIR", old_rep)):
                if old is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = old
        return {
            str(f.get("rule_id")): (str(f.get("finding_id")), str(f.get("evidence_sha256")))
            for f in res.get("findings", [])
        }

    def test_netsec_finding_ids_are_identical_across_work_directories(self):
        fixture = ROOT / "apks" / "sec-fixture-vuln.apk"
        if not fixture.is_file():
            self.skipTest("fixture APK not available")
        with tempfile.TemporaryDirectory() as td_one, tempfile.TemporaryDirectory() as td_two:
            first = self._analyse(Path(td_one) / "work", fixture)
            second = self._analyse(Path(td_two) / "work", fixture)
        self.assertEqual(set(first), set(second))
        self.assertIn("MANIFEST-NETSEC-CFG", first)
        for rule_id, identity in first.items():
            self.assertEqual(identity, second[rule_id], f"{rule_id} identity moved with the work directory")

    def test_relocate_work_paths_strips_only_absolute_work_prefixes(self):
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            findings = [
                {"rule_id": "R1", "location": f"{base}/apktool/res/xml/cfg.xml",
                 "evidence": f"issue ({base}/apktool/res/xml/cfg.xml)",
                 "locations": [{"file": f"{base}/apktool/res/xml/cfg.xml", "line": 3}]},
                {"rule_id": "R2", "location": "com/example/A.java:12",
                 "evidence": "relative already", "locations": [{"file": "com/example/A.java"}]},
            ]
            out = relocate_work_paths(findings, base)
        self.assertEqual(out[0]["location"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out[0]["evidence"], "issue (apktool/res/xml/cfg.xml)")
        self.assertEqual(out[0]["locations"][0]["file"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out[1]["location"], "com/example/A.java:12")
        self.assertEqual(out[1]["evidence"], "relative already")
        self.assertEqual(out[1]["locations"][0]["file"], "com/example/A.java")

    def test_relocate_work_paths_never_matches_a_sibling_name_prefix(self):
        """A sibling whose name merely starts with the work-dir name is untouched.

        The work directory is named after the package, so a neighbouring app
        directory (``com.example.app.bak``) or any file whose name starts with
        the same characters (``com.example.app-notes.txt``) contains the prefix
        as a bare substring.  Stripping it would corrupt the path and change the
        evidence hash, which is the instability this helper exists to remove.
        """
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            siblings = [
                f"{base}.bak/res/xml/cfg.xml",
                f"{base}-notes.txt",
                f"{base}.factory/apktool/AndroidManifest.xml",
            ]
            findings = [
                {"rule_id": "R", "location": s, "evidence": f"ev ({s})",
                 "snippet": f"path={s}", "locations": [{"file": s}]}
                for s in siblings
            ]
            out = relocate_work_paths(findings, base)
        for original, finding in zip(siblings, out, strict=True):
            self.assertEqual(finding["location"], original, original)
            self.assertEqual(finding["evidence"], f"ev ({original})", original)
            self.assertEqual(finding["snippet"], f"path={original}", original)
            self.assertEqual(finding["locations"][0]["file"], original, original)

    def test_relocate_work_paths_handles_a_relative_work_directory(self):
        """A relative work dir leaves decoded paths relative to the CWD.

        With ``--work-dir relwork`` the findings carry ``relwork/<slug>/...``
        while the resolved prefix is absolute, so matching only the absolute
        spelling would silently skip the rewrite and leave the identity
        dependent on the current working directory.
        """
        from lib.static_common import relocate_work_paths

        base = Path("relwork/com.example.app")
        findings = [
            {"rule_id": "R", "location": "relwork/com.example.app/apktool/res/xml/cfg.xml",
             "evidence": "ev (relwork/com.example.app/apktool/res/xml/cfg.xml)",
             "snippet": "p=relwork/com.example.app/x",
             "locations": [{"file": "relwork/com.example.app/apktool/res/xml/cfg.xml"}]},
        ]
        out = relocate_work_paths(findings, base)
        self.assertEqual(out[0]["location"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out[0]["evidence"], "ev (apktool/res/xml/cfg.xml)")
        self.assertEqual(out[0]["snippet"], "p=x")
        self.assertEqual(out[0]["locations"][0]["file"], "apktool/res/xml/cfg.xml")

    def test_relocate_work_paths_relocates_snippet_and_leaves_other_keys(self):
        """Snippet, location, evidence and per-location file are all relocated."""
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            finding = {
                "rule_id": "R",
                "location": f"{base}/apktool/res/xml/cfg.xml",
                "evidence": f"ev ({base}/apktool/res/xml/cfg.xml)",
                "snippet": f"<pin-set>{base}/apktool/res/xml/cfg.xml</pin-set>",
                "locations": [{"file": f"{base}/apktool/res/xml/cfg.xml"}],
                "rule_id_untouched": f"{base}/other",
            }
            out = relocate_work_paths([finding], base)[0]
        self.assertEqual(out["location"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out["evidence"], "ev (apktool/res/xml/cfg.xml)")
        self.assertEqual(out["snippet"], "<pin-set>apktool/res/xml/cfg.xml</pin-set>")
        self.assertEqual(out["locations"][0]["file"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out["rule_id_untouched"], f"{base}/other")

    def test_relocate_work_paths_is_a_noop_without_a_base(self):
        """A degenerate base must not rewrite anything, not even identity-wise.

        ``Path("")`` folds to ``Path(".")`` and stays truthy, so an explicit
        empty base would otherwise compile the current working directory into a
        pattern and strip it out of real findings.  The helper returns the very
        list it was given, so a caller that passes a degenerate base is not even
        handed a copy.
        """
        from lib.static_common import relocate_work_paths

        findings = [{"rule_id": "R", "location": "a/b.xml", "evidence": "e",
                     "snippet": "s", "locations": [{"file": "a/b.xml", "snippet": "t"}]}]
        snapshot = copy.deepcopy(findings)
        empty: list = []
        for base in (None, Path(""), Path(".")):
            out = relocate_work_paths(findings, base)
            self.assertIs(out, findings)
            self.assertEqual(out, snapshot, f"base={base!r} mutated the findings")
        self.assertIs(relocate_work_paths(empty, Path("/tmp/x")), empty)

    def test_relocate_work_paths_does_not_strip_a_prefix_from_mid_string(self):
        """A work-dir name that only appears *inside* a longer path is left alone.

        ``location`` and per-location ``file`` are anchored to the start of the
        string because they *are* the path.  Evidence and snippet embed paths in
        prose, so they are matched anywhere - but only where the path actually
        begins, not after a separator that makes the match part of a longer path
        (``foo/<base>/bar.xml``).  Stripping that would rewrite an unrelated
        sibling path into something that was never there, which corrupts the
        evidence an analyst reads and moves the evidence hash for a reason that
        has nothing to do with the work directory.
        """
        from lib.static_common import relocate_work_paths

        base = Path("com.example.app")
        unrelated = "foo/com.example.app/bar.xml"
        located = relocate_work_paths(
            [{"rule_id": "R", "location": unrelated, "evidence": f"see ({unrelated})",
              "snippet": f"p={unrelated}", "locations": [{"file": unrelated}]}], base)[0]
        self.assertEqual(located["location"], unrelated)
        self.assertEqual(located["evidence"], f"see ({unrelated})")
        self.assertEqual(located["snippet"], f"p={unrelated}")
        self.assertEqual(located["locations"][0]["file"], unrelated)

        # The same string, but the reference really is the work dir: prose that
        # surrounds the path is kept and only the work-dir prefix goes.
        prose = f"issue ({unrelated}) under {base}/apktool/res/x.xml"
        ev = relocate_work_paths([{"rule_id": "R", "evidence": prose}], base)[0]["evidence"]
        self.assertEqual(ev, f"issue ({unrelated}) under apktool/res/x.xml")

        # An absolute base: the shorter spelling simply is not present, so
        # neither the location nor the evidence mentions it.
        abs_base = Path("/home/user/work/com.example.app")
        untouched = relocate_work_paths(
            [{"rule_id": "R", "location": unrelated, "evidence": prose}], abs_base)
        self.assertEqual(untouched[0]["location"], unrelated)
        self.assertEqual(untouched[0]["evidence"], prose)

        # With the absolute spelling, the location anchors and relocates.
        own = f"{abs_base}/apktool/res/xml/cfg.xml"
        relocated = relocate_work_paths([{"rule_id": "R", "location": own}], abs_base)
        self.assertEqual(relocated[0]["location"], "apktool/res/xml/cfg.xml")

    def test_relocate_work_paths_matches_prose_delimiters_not_just_separators(self):
        """A work-dir reference ends at any non-path character, not only at '/'.

        Evidence reads ``base-config cleartextTrafficPermitted=true (<path>)``,
        so the reference is followed by a closing parenthesis, a semicolon, a
        colon, a comma, a quote or the end of the string.  Requiring a trailing
        separator left every one of those un-relocated, which is exactly the
        instability the helper exists to remove.
        """
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            rel = f"{base}/apktool/res/xml/cfg.xml"
            cases = {
                f"see ({rel})": "see (apktool/res/xml/cfg.xml)",
                f"see {rel}; next": "see apktool/res/xml/cfg.xml; next",
                f"file={rel}: line 4": "file=apktool/res/xml/cfg.xml: line 4",
                f"a {rel}, b": "a apktool/res/xml/cfg.xml, b",
                f'"{rel}"': '"apktool/res/xml/cfg.xml"',
                f"in {rel} end": "in apktool/res/xml/cfg.xml end",
                f"tree={rel}": "tree=apktool/res/xml/cfg.xml",
                f"bare {base}": "bare ",
            }
            for text, want in cases.items():
                got = relocate_work_paths([{"evidence": text, "snippet": text}], base)[0]
                self.assertEqual(got["evidence"], want, text)
                self.assertEqual(got["snippet"], want, text)

    def test_relocate_work_paths_ignores_a_prefix_nested_in_a_longer_path(self):
        """Neither separator spelling may turn a nested path into a match.

        ``outer/<base>/x.xml`` contains the work dir as a bare substring, and
        both the POSIX and the backslash spelling of it do.  Without the leading
        delimiter guard the rewrite stripped it out of an unrelated path and the
        evidence then described a file that does not exist.
        """
        from lib.static_common import relocate_work_paths

        base = Path("work/com.example.app")
        nested = [
            "outer/work/com.example.app/other/file.xml",
            "outer\\work\\com.example.app\\other\\file.xml",
        ]
        for text in nested:
            out = relocate_work_paths(
                [{"rule_id": "R", "location": text, "evidence": f"ev ({text})",
                  "snippet": f"p={text}"}], base)[0]
            self.assertEqual(out["location"], text, text)
            self.assertEqual(out["evidence"], f"ev ({text})", text)
            self.assertEqual(out["snippet"], f"p={text}", text)

        # ... while the same spelling used as a real reference is relocated.
        self.assertEqual(
            relocate_work_paths([{"location": "work/com.example.app/other/file.xml"}], base)[0]["location"],
            "other/file.xml")

    def test_relocate_work_paths_normalises_both_separator_spellings(self):
        """One pattern must relocate either spelling of the same path.

        A POSIX ``base`` relocates a path a Windows-built tool reported with
        backslashes (and the reverse); matching only the literal spelling
        compiled into the prefix silently skipped the rewrite whenever the two
        disagreed, leaving the identity dependent on which tool wrote the line.
        """
        from lib.static_common import relocate_work_paths

        win_base = Path("C:\\work\\com.example.app")
        win_target = "C:\\work\\com.example.app\\apktool\\res\\x.xml"
        out = relocate_work_paths(
            [{"rule_id": "R", "location": win_target, "evidence": f"ev ({win_target})"}], win_base)[0]
        self.assertEqual(out["location"], "apktool\\res\\x.xml")
        self.assertEqual(out["evidence"], "ev (apktool\\res\\x.xml)")

        # The same work dir spelled with forward slashes is relocated too.
        mixed = "C:/work/com.example.app/apktool/res/x.xml"
        self.assertEqual(
            relocate_work_paths([{"location": mixed}], win_base)[0]["location"],
            "apktool/res/x.xml")

        # ... and a POSIX base relocates a backslash-spelled path.
        back = "work\\com.example.app\\apktool\\res\\x.xml"
        self.assertEqual(
            relocate_work_paths([{"location": back}], Path("work/com.example.app"))[0]["location"],
            "apktool\\res\\x.xml")

    def test_relocate_work_paths_does_not_mutate_its_input(self):
        """The rewrite is pure: a shared findings list must not change underneath a caller.

        The static stage hands over a freshly built list, but the report loader
        now runs the same helper over findings read back from JSON that other
        callers also hold, so in-place mutation there would be a silent
        side-effect.  Nested ``locations`` entries are copied too.
        """
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            inner = {"file": f"{base}/apktool/A.xml", "snippet": f"from {base}/apktool/A.xml"}
            findings = [{"rule_id": "R", "location": f"{base}/apktool/A.xml",
                         "evidence": f"e ({base}/apktool/A.xml)", "locations": [inner]}]
            snapshot = copy.deepcopy(findings)
            out = relocate_work_paths(findings, base)
            self.assertIsNot(out, findings)
            self.assertEqual(findings, snapshot, "input findings were mutated")
            self.assertIsNot(out[0]["locations"][0], inner)
            self.assertEqual(out[0]["locations"][0]["file"], "apktool/A.xml")

    def test_relocate_work_paths_leaves_a_root_level_work_dir_alone(self):
        """A base of ``/`` must never become a strip-anything substitution."""

        from lib.static_common import relocate_work_paths

        out = relocate_work_paths(
            [{"rule_id": "R", "location": "/etc/ssl/x.xml", "evidence": "see /etc/ssl/x.xml"}],
            Path("/"))
        self.assertEqual(out[0]["location"], "/etc/ssl/x.xml")
        self.assertEqual(out[0]["evidence"], "see /etc/ssl/x.xml")

    def test_relocate_work_paths_relocates_a_unc_work_directory(self):
        """A UNC base starts with *two* separators and must keep both.

        Dropping them left a pattern that demanded a single leading separator,
        so a network work dir never matched and its findings kept an absolute
        ``\\\\host\\share\\...`` path in the evidence hash.
        """

        from lib.static_common import relocate_work_paths

        base = Path("\\\\host\\share\\work\\com.example.app")
        target = "\\\\host\\share\\work\\com.example.app\\apktool\\res\\x.xml"
        out = relocate_work_paths(
            [{"rule_id": "R", "location": target, "evidence": f"ev ({target})"}], base)[0]
        self.assertEqual(out["location"], "apktool\\res\\x.xml")
        self.assertEqual(out["evidence"], "ev (apktool\\res\\x.xml)")

    def test_relocate_work_paths_accepts_a_base_written_with_parent_refs(self):
        """A normpath'd tool path must match a base written containing ``..``.

        ``str(Path("work/../work/<pkg>"))`` keeps the ``..``, so a tool that
        hands back ``work/<pkg>/...`` found no match and the identity stayed
        dependent on how the base happened to be spelled.
        """

        from lib.static_common import relocate_work_paths

        base = Path("work/../work/com.example.app")
        for text in (
            "work/../work/com.example.app/apktool/res/xml/cfg.xml",
            "work/com.example.app/apktool/res/xml/cfg.xml",
        ):
            out = relocate_work_paths([{"rule_id": "R", "location": text}], base)[0]
            self.assertEqual(out["location"], "apktool/res/xml/cfg.xml", text)

    def test_relocate_work_paths_relocates_a_path_with_punctuation_in_the_base(self):
        """A work dir may contain spaces, ``&`` and parentheses.

        Those characters are only *delimiters* when they sit at the edge of the
        reference; inside the prefix they are part of it, so they must not stop
        the rewrite.
        """

        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory(prefix="Work & Audit (CI) ") as td:
            base = Path(td) / "work" / "com.example.app"
            target = f"{base}/apktool/res/xml/cfg.xml"
            out = relocate_work_paths(
                [{"rule_id": "R", "location": target, "evidence": f"see ({target})"}], base)[0]
        self.assertEqual(out["location"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out["evidence"], "see (apktool/res/xml/cfg.xml)")

    def test_relocate_work_paths_relocates_entity_id(self):
        """``schema._adapt_common`` *preserves* an incoming entity, not re-derives it.

        A canonical artefact (static.json, a plugin's findings.*.json) that
        carries an ``entity.id`` built from an absolute work path would otherwise
        keep that path in the report, in ``runtime_join_key.entity_id`` and in
        cross-engine correlation, even after its location was rewritten.
        """

        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            finding = {
                "rule_id": "R",
                "location": f"{base}/apktool/A.xml",
                "entity": {"type": "file", "id": f"{base}/apktool/A.xml", "package": ""},
            }
            out = relocate_work_paths([finding], base)[0]
        self.assertEqual(out["entity"]["id"], "apktool/A.xml")
        self.assertEqual(out["entity"]["type"], "file")
        # The caller's entity dict is a copy, not a rewrite in place.
        self.assertEqual(finding["entity"]["id"], f"{base}/apktool/A.xml")

    def test_compile_prefix_patterns_are_cached(self):
        """The loader compiles the same prefix for every engine artefact."""

        from lib import static_common as SCM

        first = SCM._compile_prefix("work/com.example.app", anchored=True)
        second = SCM._compile_prefix("work/com.example.app", anchored=True)
        self.assertIs(first, second)
        self.assertIsNot(first, SCM._compile_prefix("work/com.example.app", anchored=False))
        # A cache hit must not hand back a pattern for a different prefix.
        self.assertIsNot(first, SCM._compile_prefix("work/com.example.app.bak", anchored=True))

    def test_relocate_work_paths_relocates_through_a_symlinked_work_dir(self):
        """``resolve()`` returns the *physical* path; a tool reports the logical one.

        ``base.resolve()`` cannot match output written through a symlinked
        spelling, so the absolute-but-unresolved form is tried as well.
        """
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory(prefix="secaudit-sym-") as td:
            root = Path(td)
            real = root / "real"
            (real / "work" / "com.example.app" / "apktool").mkdir(parents=True)
            logical = root / "logical"
            logical.mkdir(parents=True)
            try:
                os.symlink(real / "work", logical / "work")
            except OSError:  # pragma: no cover - platform without symlinks
                self.skipTest("symlinks unavailable")
            old_cwd = Path.cwd()
            os.chdir(logical)
            try:
                base = Path("work/com.example.app")
                self.assertNotEqual(str(base.resolve()), os.path.abspath(str(base)))
                for text in (f"{os.path.abspath(str(base))}/apktool/x.xml",
                             "work/com.example.app/apktool/x.xml"):
                    out = relocate_work_paths([{"location": text}], base)[0]
                    self.assertEqual(out["location"], "apktool/x.xml", text)
            finally:
                os.chdir(old_cwd)

    def test_relocate_work_paths_recomputes_a_pre_stored_finding_id(self):
        """An engine that pre-stored its id must not keep a path-dependent one.

        sca/mobsf (and every plugin artefact) pass through
        ``schema.adapt_findings`` before they are written, so their findings
        already carry a ``finding_id``/``evidence_sha256``/``runtime_join_key``
        hashed over the *unrelocated* absolute work path.  The loader rewrites the
        strings, so reusing that id would leave identity - and the correlation join
        key - dependent on the work directory, which is the whole thing this
        helper exists to prevent.
        """
        from lib import schema as SC
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            raw = {
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES with ECB",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": f"ECB mode used in {base}/apktool/smali/A.smali",
                "location": f"{base}/apktool/smali/A.smali",
                "source": "mobsf",
            }
            stored = SC.adapt_findings([dict(raw)], engine="mobsf")[0]
            self.assertTrue(stored["finding_id"], "fixture should pre-store an id")

            out = relocate_work_paths([stored], base)[0]
        # The identity is dropped so the adapter re-derives it from the rewritten
        # text, which is exactly what a fresh run from another directory gives.
        self.assertNotIn("finding_id", out)
        self.assertNotIn("evidence_sha256", out)
        self.assertNotIn("runtime_join_key", out)
        expected = SC.from_mobsf({
            **raw,
            "evidence": "ECB mode used in apktool/smali/A.smali",
            "location": "apktool/smali/A.smali",
        }).finding_id
        self.assertEqual(
            SC.adapt_finding(out, engine="mobsf").finding_id,
            expected,
            "pre-stored id survived relocation",
        )
        # ... and an already-relocated finding keeps the id it was written with.
        again = relocate_work_paths([out], base)[0]
        self.assertEqual(again, out)

    def test_relocate_work_paths_ignores_a_prose_word_before_a_nested_path(self):
        """A location is anchored, so a sibling named after the work dir is safe.

        Evidence matching is deliberately *not* anchored - real evidence reads
        ``(<work path>)`` - so a token that merely ends with the work-dir name and
        is preceded by whitespace is also rewritten.  That is the price of
        relocating prose at all, and it cannot misfire on a ``location`` (the
        field identity is built from), which must start with the path.
        """
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            sibling = f"{base}.bak/apktool/res/xml/cfg.xml"
            out = relocate_work_paths(
                [{"rule_id": "R", "location": sibling, "evidence": f"ev ({sibling})"}], base)[0]
            self.assertEqual(out["location"], sibling)
            self.assertEqual(out["evidence"], f"ev ({sibling})")

    def test_relocate_work_paths_relocates_nested_location_snippets(self):
        """Each location carries its own snippet alongside the file path."""
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            finding = {"rule_id": "R", "locations": [
                {"file": f"{base}/apktool/A.java", "snippet": f"from {base}/apktool/A.java"},
                {"file": "com/example/B.java", "snippet": "already relative"},
            ]}
            out = relocate_work_paths([finding], base)[0]
        self.assertEqual(out["locations"][0]["file"], "apktool/A.java")
        self.assertEqual(out["locations"][0]["snippet"], "from apktool/A.java")
        self.assertEqual(out["locations"][1]["file"], "com/example/B.java")
        self.assertEqual(out["locations"][1]["snippet"], "already relative")

    def test_relocate_work_paths_accepts_either_path_separator(self):
        """The boundary accepts both separator spellings, not just POSIX '/'.

        A path written with backslashes has to relocate as well as a POSIX one,
        otherwise identity would depend on which platform produced the artefact.
        """
        from lib.static_common import relocate_work_paths

        base = Path("C:\\work\\com.example.app")
        target = "C:\\work\\com.example.app\\apktool\\res\\x.xml"
        out = relocate_work_paths(
            [{"rule_id": "R", "location": target, "evidence": f"ev ({target})"}], base)
        self.assertEqual(out[0]["location"], "apktool\\res\\x.xml")
        self.assertEqual(out[0]["evidence"], "ev (apktool\\res\\x.xml)")

    def test_finding_ids_stable_for_a_relative_work_directory(self):
        """End-to-end: a relative --work-dir must not move finding identity."""
        fixture = ROOT / "apks" / "sec-fixture-vuln.apk"
        if not fixture.is_file():
            self.skipTest("fixture APK not available")
        old_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "apks").mkdir()
            shutil.copy(fixture, root / "apks" / fixture.name)
            old_work = os.environ.get("SECAUDIT_WORK_DIR")
            old_rep = os.environ.get("SECAUDIT_REPORTS_DIR")
            try:
                os.chdir(root)
                os.environ["SECAUDIT_WORK_DIR"] = "relwork"
                os.environ["SECAUDIT_REPORTS_DIR"] = "relreports"
                cfg = C.load_config()
                cfg["paths"] = {"apks": "apks", "work": "relwork", "reports": "relreports"}
                res = S.analyse_apk(Path("apks") / fixture.name, cfg=cfg)
            finally:
                os.chdir(old_cwd)
                for key, old in (("SECAUDIT_WORK_DIR", old_work), ("SECAUDIT_REPORTS_DIR", old_rep)):
                    if old is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = old
        ids = {f["rule_id"]: f.get("finding_id") for f in res.get("findings", [])}
        self.assertIn("MANIFEST-NETSEC-CFG", ids)
        # Same identity as the absolute-work-directory run.  The temp dir is a
        # context manager so a failed comparison cannot leak a decoded tree.
        with tempfile.TemporaryDirectory(prefix="secaudit-abs-wd-") as abs_td:
            abs_ids = {
                rule: fid
                for rule, (fid, _sha) in self._analyse(Path(abs_td) / "work", fixture).items()
            }
        self.assertEqual(ids, abs_ids)

    def test_load_findings_relocates_every_engine_not_just_static(self):
        """A MobSF/SCA-style finding must not keep an absolute work path either.

        Only the static stage relocated when it wrote its artifact, so a plugin
        or SCA finding whose ``location``/``evidence`` embed the work directory
        kept an absolute path, changed ``finding_id`` whenever the pipeline moved,
        and still broke baseline suppressions and run-to-run diffs.
        """
        fixture = ROOT / "apks" / "sec-fixture-vuln.apk"
        if not fixture.is_file():
            self.skipTest("fixture APK not available")
        with tempfile.TemporaryDirectory(prefix="secaudit-cross-engine-") as td:
            work = Path(td) / "work"
            slug = "com.secaudit.fixture"
            app_dir = work / slug
            app_dir.mkdir(parents=True)
            (app_dir / "inventory.json").write_text(
                json.dumps({"package": slug, "sha256": "0" * 64}), encoding="utf-8")
            # A non-static engine that reports an absolute work-dir path, exactly
            # like dependency-check's filePath or a plugin artifact path.  The
            # entity is included because schema._adapt_common preserves it rather
            # than re-deriving it from the location.
            (app_dir / "mobsf.json").write_text(json.dumps({"findings": [
                {
                    "rule_id": "MOBSF-android_aes_ecb",
                    "title": "AES with ECB",
                    "severity": "high",
                    "masvs": "MASVS-CRYPTO-1",
                    "confidence": "likely",
                    "evidence": f"ECB mode used in {app_dir}/apktool/smali/A.smali",
                    "location": f"{app_dir}/apktool/smali/A.smali",
                    "entity": {"type": "file", "id": f"{app_dir}/apktool/smali/A.smali",
                               "package": ""},
                    "source": "mobsf",
                },
            ]}), encoding="utf-8")

            old_work = os.environ.get("SECAUDIT_WORK_DIR")
            try:
                os.environ["SECAUDIT_WORK_DIR"] = str(work)
                loaded = R.load_findings(slug)
            finally:
                if old_work is None:
                    os.environ.pop("SECAUDIT_WORK_DIR", None)
                else:
                    os.environ["SECAUDIT_WORK_DIR"] = old_work

        from lib import schema as SC

        f = [x for x in loaded if x.get("canonical_rule_id") == "CRYPTO-ECB"][0]
        self.assertNotIn(str(work), json.dumps(f))
        self.assertEqual(f["location"], "apktool/smali/A.smali")
        self.assertEqual(f["evidence"], "ECB mode used in apktool/smali/A.smali")
        self.assertEqual(f["entity"]["id"], "apktool/smali/A.smali")
        self.assertEqual(f["runtime_join_key"]["entity_id"], "apktool/smali/A.smali")
        # Identity is derived from the rewritten text, so it is byte-for-byte the
        # id a run from any other work directory produces.  Left un-relocated the
        # same evidence hashes to a different id, which is the instability the
        # loader-level pass removes.
        self.assertEqual(
            f["finding_id"],
            SC.from_static({
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES with ECB",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "ECB mode used in apktool/smali/A.smali",
                "location": "apktool/smali/A.smali",
            }).finding_id,
            "mobsf finding identity still depends on the work directory")

    def test_load_findings_leaves_an_absolute_path_outside_the_work_dir_alone(self):
        """Relocation must not rewrite paths that merely share a work-dir name."""

        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory(prefix="secaudit-outside-") as td:
            base = Path(td) / "work" / "com.example.app"
            sibling = f"{base}.bak/apktool/res/xml/cfg.xml"
            out = relocate_work_paths(
                [{"rule_id": "R", "location": sibling, "evidence": f"ev ({sibling})"}], base)[0]
        self.assertEqual(out["location"], sibling)
        self.assertEqual(out["evidence"], f"ev ({sibling})")


class TestEvidenceArbitration(unittest.TestCase):
    """Dynamic evidence arbitration verification.

    Three-state evidence arbitration model:
    - corroborated: dynamic observation observed the defect directly
    - refuted_by_observation: dynamic observation observed the defensive control
    - unverified: no dynamic observation recorded for the canonical rule
    """

    def setUp(self):
        self.old_config = json.loads(json.dumps(C.CONFIG))
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_corroborated_elevates_confidence_and_preserves_score_role(self):
        # The observation carries the finding's entity anchors: attributed
        # runtime evidence is what arbitrates a finding (an entityless
        # observation would only flag it for review).
        findings = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "title": "WebView proceeds through TLS errors",
                "severity": "critical",
                "confidence": "likely",
                "source": "static",
                "location": "com/example/App.java:42",
                "cls": "com.example.App",
                "method": "onReceivedSslError",
            }
        ]
        observations = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "SslErrorHandler.proceed() invoked",
                "first_seen": 1000,
                "count": 2,
                "cls": "com.example.App",
                "smali_class": "Lcom/example/App;",
                "method": "onReceivedSslError",
            }
        ]
        res = R.apply_arbitration(findings, observations)
        self.assertEqual(len(res), 1)
        f = res[0]
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["confidence"], "confirmed")
        self.assertIn("arbitration", f)
        self.assertEqual(f["arbitration"]["state"], "corroborated")
        self.assertEqual(f["arbitration"]["count"], 2)
        self.assertEqual(f["arbitration"]["match_tier"], "exact_method")

        score, rating = R._score(res)
        self.assertLessEqual(score, 54)
        self.assertEqual(rating, "poor")

    def test_refuted_downgrades_one_severity_band(self):
        bands = [
            ("critical", "high"),
            ("high", "medium"),
            ("medium", "low"),
            ("low", "info"),
            ("info", "info"),
        ]
        for initial_sev, expected_sev in bands:
            findings = [
                {
                    "rule_id": f"TEST-RULE-{initial_sev.upper()}",
                    "title": f"Test finding {initial_sev}",
                    "severity": initial_sev,
                    "confidence": "likely",
                    "source": "static",
                    "location": "Test.java:10",
                    "cls": "com.example.Storage",
                    "method": "write",
                }
            ]
            observations = [
                {
                    "rule_id": f"TEST-RULE-{initial_sev.upper()}",
                    "observation": "refuted_by_observation",
                    "evidence": "defensive control observed",
                    "first_seen": 1000,
                    "count": 1,
                    "cls": "com.example.Storage",
                    "smali_class": "Lcom/example/Storage;",
                    "method": "write",
                }
            ]
            res = R.apply_arbitration(findings, observations)
            self.assertEqual(
                res[0]["severity"],
                expected_sev,
                f"expected {initial_sev} to downgrade to {expected_sev}",
            )
            self.assertEqual(res[0]["arbitration"]["state"], "refuted_by_observation")
            self.assertEqual(res[0]["arbitration"]["original_severity"], initial_sev)
            self.assertEqual(res[0]["arbitration"]["downgraded_severity"], expected_sev)

    def test_refuted_finding_improves_risk_score(self):
        finding_baseline = [
            {
                "rule_id": "STORE-EXTERNAL",
                "title": "Data written to external storage",
                "severity": "high",
                "confidence": "likely",
                "source": "static",
                "location": "Storage.java:20",
                "cls": "com.example.Storage",
                "method": "write",
            }
        ]
        score_before, _ = R._score(finding_baseline)

        observations = [
            {
                "rule_id": "STORE-EXTERNAL",
                "observation": "refuted_by_observation",
                "evidence": "app-private internal storage path observed",
                "first_seen": 1000,
                "count": 3,
                "cls": "com.example.Storage",
                "smali_class": "Lcom/example/Storage;",
                "method": "write",
            }
        ]
        findings_arbitrated = R.apply_arbitration(finding_baseline, observations)
        score_after, _ = R._score(findings_arbitrated)
        self.assertGreater(score_after, score_before)

    def test_refuted_appears_in_arbitration_section(self):
        refuted_finding = {
            "rule_id": "CRYPTO-NOIV",
            "title": "Symmetric cipher used without an IV",
            "severity": "info",
            "confidence": "potential",
            "source": "static",
            "location": "CipherHelper.java:42",
            "snippet": 'Cipher.getInstance("AES/CBC/PKCS5Padding");',
            "arbitration": {
                "state": "refuted_by_observation",
                "original_severity": "low",
                "downgraded_severity": "info",
                "evidence": "Cipher.init+params with IvParameterSpec(16)",
                "count": 3,
            },
        }
        rendered = R._arbitration_section([refuted_finding])
        self.assertIn("## Evidence arbitration", rendered)
        self.assertIn("One execution path cannot clear another path", rendered)
        self.assertIn("Symmetric cipher used without an IV", rendered)
        self.assertIn("CRYPTO-NOIV", rendered)
        self.assertIn("downgraded low → info", rendered)
        self.assertIn("CipherHelper.java:42", rendered)
        self.assertIn("Cipher.init+params with IvParameterSpec(16) observed 3×", rendered)

    def test_refuted_finding_excluded_from_potential_leads(self):
        refuted_lead = {
            "rule_id": "CRYPTO-NOIV",
            "title": "Symmetric cipher used without an IV",
            "severity": "info",
            "confidence": "potential",
            "source": "static",
            "arbitration": {
                "state": "refuted_by_observation",
                "original_severity": "info",
                "downgraded_severity": "info",
                "evidence": "Cipher.init+params with IvParameterSpec(16)",
                "count": 1,
            },
        }
        self.assertFalse(R._is_lead(refuted_lead))

    def test_unverified_finding_untouched(self):
        finding = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext HTTP endpoint in code",
            "severity": "high",
            "confidence": "likely",
            "source": "static",
            "location": "Network.java:15",
        }
        observations = [
            {
                "rule_id": "OTHER-RULE",
                "observation": "corroborated",
                "evidence": "unrelated",
                "first_seen": 1000,
                "count": 1,
            }
        ]
        res = R.apply_arbitration([finding], observations)
        self.assertEqual(res[0]["severity"], "high")
        self.assertEqual(res[0]["confidence"], "likely")
        self.assertNotIn("arbitration", res[0])

    def test_arbitration_disabled_by_config(self):
        C.CONFIG["report"]["dynamic_arbitration"] = False
        finding = {
            "rule_id": "STORE-EXTERNAL",
            "title": "Data written to external storage",
            "severity": "high",
            "confidence": "likely",
            "source": "static",
        }
        observations = [
            {
                "rule_id": "STORE-EXTERNAL",
                "observation": "refuted_by_observation",
                "evidence": "internal storage used",
                "first_seen": 1000,
                "count": 1,
            }
        ]
        res = R.apply_arbitration([finding], observations)
        self.assertEqual(res[0]["severity"], "high")
        self.assertNotIn("arbitration", res[0])
        section = R._arbitration_section([])
        self.assertEqual(section, "")

    def test_no_secret_bytes_in_observations_json_leak_test(self):
        events = [
            {
                "hook": "crypto",
                "ts": 1700000000,
                "data": {
                    "event": "Cipher.init+params",
                    "param_class": "javax.crypto.spec.IvParameterSpec",
                    "iv_len": 16,
                    "iv_all_zero": False,
                    "raw_secret_key_bytes": "super_secret_master_key_value_12345678",
                },
            },
            {
                "hook": "network",
                "ts": 1700000001,
                "data": {
                    "cleartext": True,
                    "url": "http://api.internal.com/v1/auth?token=ghp_secret_token_1234567890abcdef",
                    "host": "api.internal.com",
                    "host_class": "standard",
                },
            },
        ]
        obs = D.collect_observations(events)
        serialized = json.dumps(obs)
        self.assertNotIn("super_secret_master_key_value", serialized)
        self.assertNotIn("ghp_secret_token_1234567890abcdef", serialized)
        self.assertIn("Cipher.init+params with IvParameterSpec(16)", serialized)
        self.assertIn("Cleartext HTTP request to api.internal.com", serialized)

    def test_collect_observations_crypto_iv_and_ssl_proceed(self):
        events = [
            {
                "hook": "crypto",
                "ts": 100,
                "data": {
                    "event": "Cipher.init+params",
                    "param_class": "javax.crypto.spec.IvParameterSpec",
                    "iv_len": 16,
                    "iv_all_zero": False,
                },
            },
            {
                "hook": "crypto",
                "ts": 110,
                "data": {
                    "event": "Cipher.init+params",
                    "param_class": "javax.crypto.spec.IvParameterSpec",
                    "iv_len": 16,
                    "iv_all_zero": False,
                },
            },
            {
                "hook": "ssl",
                "ts": 120,
                "data": {
                    "event": "SslErrorHandler.proceed",
                    "action": "proceed",
                },
            },
            {
                "hook": "ssl",
                "ts": 130,
                "data": {
                    "event": "SslErrorHandler.cancel",
                    "action": "cancel",
                },
            },
        ]
        obs = D.collect_observations(events)
        by_key = {(o["rule_id"], o["observation"]): o for o in obs}

        self.assertIn(("CRYPTO-NOIV", "refuted_by_observation"), by_key)
        self.assertEqual(by_key[("CRYPTO-NOIV", "refuted_by_observation")]["count"], 2)

        self.assertIn(("WEB-SSL-ERROR", "corroborated"), by_key)
        self.assertEqual(by_key[("WEB-SSL-ERROR", "corroborated")]["count"], 1)

        self.assertIn(("WEB-SSL-ERROR", "refuted_by_observation"), by_key)
        self.assertEqual(by_key[("WEB-SSL-ERROR", "refuted_by_observation")]["count"], 1)

    def test_corroborated_precedence_over_refuted(self):
        findings = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "title": "WebView proceeds through TLS errors",
                "severity": "critical",
                "confidence": "likely",
                "source": "static",
            }
        ]
        observations = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "refuted_by_observation",
                "evidence": "SslErrorHandler.cancel() invoked on SSL error",
                "count": 1,
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "SslErrorHandler.proceed() invoked",
                "count": 1,
            },
        ]
        res = R.apply_arbitration(findings, observations)
        self.assertEqual(res[0]["severity"], "critical")
        # Dual corroborated + refuted observations preserve original confidence and flag review.
        self.assertEqual(res[0]["confidence"], "likely")
        self.assertTrue(res[0].get("needs_review"))
        self.assertEqual(res[0]["correlation"]["state"], "conflicting")
        self.assertEqual(res[0]["arbitration"]["state"], "corroborated")

    def test_acceptance_fixture_rules_arbitration(self):
        # Both observations carry the findings' entity anchors: attributed
        # runtime evidence arbitrates; an entityless observation would only
        # flag the findings for review.
        findings = [
            {
                "rule_id": "CRYPTO-NOIV",
                "title": "Symmetric cipher used without an IV",
                "severity": "info",
                "confidence": "potential",
                "source": "static",
                "location": "com/secaudit/fixture/VulnApp.java:42",
                "cls": "com.secaudit.fixture.VulnApp",
                "method": "initCipher",
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "title": "WebView proceeds through TLS errors",
                "severity": "critical",
                "confidence": "likely",
                "source": "static",
                "location": "com/secaudit/fixture/VulnApp.java:99",
                "cls": "com.secaudit.fixture.VulnApp",
                "method": "onReceivedSslError",
            },
        ]
        observations = [
            {
                "rule_id": "CRYPTO-NOIV",
                "observation": "refuted_by_observation",
                "evidence": "Cipher.init+params with IvParameterSpec(16)",
                "first_seen": 1000,
                "count": 1,
                "cls": "com.secaudit.fixture.VulnApp",
                "smali_class": "Lcom/secaudit/fixture/VulnApp;",
                "method": "initCipher",
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "SslErrorHandler.proceed() invoked",
                "first_seen": 1001,
                "count": 1,
                "cls": "com.secaudit.fixture.VulnApp",
                "smali_class": "Lcom/secaudit/fixture/VulnApp;",
                "method": "onReceivedSslError",
            },
        ]
        arbitrated = R.apply_arbitration(findings, observations)
        by_id = {f["rule_id"]: f for f in arbitrated}

        self.assertEqual(by_id["CRYPTO-NOIV"]["arbitration"]["state"], "refuted_by_observation")
        self.assertEqual(by_id["CRYPTO-NOIV"]["arbitration"]["evidence"], "Cipher.init+params with IvParameterSpec(16)")

        self.assertEqual(by_id["WEB-SSL-ERROR"]["arbitration"]["state"], "corroborated")
        self.assertEqual(by_id["WEB-SSL-ERROR"]["confidence"], "confirmed")

    def test_apply_arbitration_is_idempotent(self):
        findings = [
            {
                "rule_id": "STORE-EXTERNAL",
                "title": "Data written to external storage",
                "severity": "high",
                "confidence": "likely",
                "source": "static",
            }
        ]
        observations = [
            {
                "rule_id": "STORE-EXTERNAL",
                "observation": "refuted_by_observation",
                "evidence": "internal app storage",
                "first_seen": 1000,
                "count": 1,
            }
        ]
        first_pass = R.apply_arbitration(findings, observations)
        self.assertEqual(first_pass[0]["severity"], "medium")
        second_pass = R.apply_arbitration(first_pass, observations)
        self.assertEqual(second_pass[0]["severity"], "medium")

    def test_load_findings_merges_observations_from_disk(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            old_work = C.CONFIG["paths"]["work"]
            C.CONFIG["paths"]["work"] = str(tmp_path)
            try:
                pkg_dir = tmp_path / "com.example.testapp"
                pkg_dir.mkdir(parents=True)
                (pkg_dir / "static.json").write_text(json.dumps({
                    "findings": [
                        {
                            "rule_id": "CRYPTO-NOIV",
                            "title": "Symmetric cipher used without an IV",
                            "severity": "info",
                            "confidence": "potential",
                            "source": "static",
                        }
                    ]
                }))
                dyn_dir = pkg_dir / "dynamic"
                dyn_dir.mkdir(parents=True)
                (dyn_dir / "observations.json").write_text(json.dumps([
                    {
                        "rule_id": "CRYPTO-NOIV",
                        "observation": "refuted_by_observation",
                        "evidence": "Cipher.init+params with IvParameterSpec(16)",
                        "first_seen": 1000,
                        "count": 1,
                    }
                ]))
                loaded = R.load_findings("com.example.testapp")
                self.assertEqual(len(loaded), 1)
                self.assertIn("arbitration", loaded[0])
                self.assertEqual(loaded[0]["arbitration"]["state"], "refuted_by_observation")
            finally:
                C.CONFIG["paths"]["work"] = old_work

    def test_collect_observations_network_and_webview_branches(self):
        events = [
            {
                "hook": "network",
                "ts": 100,
                "data": {
                    "cleartext": True,
                    "host": "untrusted.example.com",
                    "host_class": "standard",
                },
            },
            {
                "hook": "network",
                "ts": 101,
                "data": {
                    "cleartext": True,
                    "host": "localhost",
                    "host_class": "allowlisted",
                },
            },
            {
                "hook": "webview",
                "ts": 102,
                "data": {
                    "event": "WebView.loadUrl",
                    "cleartext": True,
                    "host": "webview-untrusted.example.com",
                    "host_class": "standard",
                },
            },
            {
                "hook": "webview",
                "ts": 103,
                "data": {
                    "event": "WebView.loadUrl",
                    "cleartext": True,
                    "host": "schemas.android.com",
                    "host_class": "allowlisted",
                },
            },
        ]
        obs = D.collect_observations(events)
        ev_list = [o["evidence"] for o in obs if o["rule_id"] == "NET-CLEARTEXT"]
        self.assertEqual(len(ev_list), 2)
        self.assertTrue(any("untrusted.example.com" in e for e in ev_list))
        self.assertTrue(any("webview-untrusted.example.com" in e for e in ev_list))
        self.assertFalse(any("localhost" in e for e in ev_list))
        self.assertFalse(any("schemas.android.com" in e for e in ev_list))

    def test_collect_observations_trust_and_hostname_branches(self):
        events = [
            {
                "hook": "ssl",
                "ts": 200,
                "data": {
                    "event": "checkServerTrusted",
                    "outcome": "accepted",
                    "trust_manager": "com.custom.InsecureTrustManager",
                },
            },
            {
                "hook": "ssl",
                "ts": 201,
                "data": {
                    "event": "checkServerTrusted",
                    "outcome": "rejected",
                    "trust_manager": "com.custom.StrictTrustManager",
                    "verified": False,
                },
            },
            {
                "hook": "ssl",
                "ts": 202,
                "data": {
                    "event": "HostnameVerifier.verify",
                    "verdict": True,
                    "host": "mismatch.com",
                    "peer_host": "expected.com",
                },
            },
        ]
        obs = D.collect_observations(events)
        by_obs = {(o["rule_id"], o["observation"]): o for o in obs}
        self.assertIn(("NET-TRUST-ALL", "corroborated"), by_obs)
        self.assertIn(("NET-TRUST-ALL", "refuted_by_observation"), by_obs)

    def test_crypto_legacy_non_security_context_preserves_info_severity(self):
        finding = {
            "rule_id": "CRYPTO-LEGACY",
            "title": "Legacy/deprecated cipher or hash",
            "severity": "info",
            "confidence": "likely",
            "source": "static",
        }
        observations = [
            {
                "rule_id": "CRYPTO-LEGACY",
                "observation": "corroborated",
                "evidence": 'MessageDigest.getInstance("MD5")',
                "first_seen": 1000,
                "count": 5,
            }
        ]
        res = R.apply_arbitration([finding], observations)
        self.assertEqual(res[0]["severity"], "info")
        self.assertEqual(res[0]["confidence"], "likely")
        self.assertIn("arbitration", res[0])

    def test_refuted_finding_excluded_from_primary_body_and_annex(self):
        findings = [
            {
                "rule_id": "CRYPTO-NOIV",
                "title": "Symmetric cipher used without an IV",
                "severity": "info",
                "confidence": "potential",
                "source": "static",
                "origin": "app",
                "location": "Test.java:10",
                "arbitration": {
                    "state": "refuted_by_observation",
                    "original_severity": "info",
                    "downgraded_severity": "info",
                    "evidence": "Cipher.init+params with IvParameterSpec(16)",
                    "count": 1,
                },
            },
            {
                "rule_id": "NET-CLEARTEXT",
                "title": "Cleartext HTTP endpoint in code",
                "severity": "high",
                "confidence": "likely",
                "source": "static",
                "origin": "app",
                "location": "Test.java:20",
            },
        ]
        app_findings = [f for f in findings if f.get("origin") != "sdk"]
        primary, potential_leads, refuted = R.partition_app_findings(app_findings)

        self.assertEqual(len(primary), 1)
        self.assertEqual(primary[0]["rule_id"], "NET-CLEARTEXT")
        self.assertEqual(len(potential_leads), 0)
        self.assertEqual(len(refuted), 1)
        self.assertEqual(refuted[0]["rule_id"], "CRYPTO-NOIV")

    def test_collect_observations_ssl_cancel_not_double_counted(self):
        events = [
            {
                "hook": "ssl",
                "ts": 100,
                "data": {
                    "event": "SslErrorHandler.cancel",
                    "action": "cancel",
                },
            },
            {
                "hook": "ssl",
                "ts": 101,
                "data": {
                    "event": "WebViewClient.onReceivedSslError",
                    "action": "cancel",
                },
            },
        ]
        obs = D.collect_observations(events)
        cancel_obs = [o for o in obs if o["rule_id"] == "WEB-SSL-ERROR" and o["observation"] == "refuted_by_observation"]
        self.assertEqual(len(cancel_obs), 1)
        self.assertEqual(cancel_obs[0]["count"], 1)

    def test_engagement_summary_and_report_exclude_refuted_consistently(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            old_work = C.CONFIG.get("paths", {}).get("work")
            old_reports = C.CONFIG.get("paths", {}).get("reports")
            C.CONFIG.setdefault("paths", {})["work"] = str(td_path)
            C.CONFIG.setdefault("paths", {})["reports"] = str(td_path / "reports")
            try:
                slug = "com.example.testapp"
                app_dir = td_path / slug
                app_dir.mkdir(parents=True)
                (app_dir / "inventory.json").write_text(json.dumps({"package": "com.example.testapp"}))
                (app_dir / "static.json").write_text(json.dumps({
                    "findings": [
                        {
                            "rule_id": "CRYPTO-NOIV",
                            "title": "Symmetric cipher used without an IV",
                            "severity": "info",
                            "confidence": "potential",
                            "source": "static",
                            "location": "Test.java:10",
                            "cls": "com.example.Test",
                            "method": "initCipher",
                            "origin": "app",
                        },
                        {
                            "rule_id": "NET-CLEARTEXT",
                            "title": "Cleartext HTTP endpoint in code",
                            "severity": "high",
                            "confidence": "likely",
                            "source": "static",
                            "location": "Test.java:20",
                            "origin": "app",
                        },
                    ]
                }))
                dyn_dir = app_dir / "dynamic"
                dyn_dir.mkdir(parents=True)
                (dyn_dir / "observations.json").write_text(json.dumps({
                    "observations": [
                        {
                            "rule_id": "CRYPTO-NOIV",
                            "observation": "refuted_by_observation",
                            "evidence": "Cipher.init+params with IvParameterSpec(16)",
                            "first_seen": 100,
                            "count": 1,
                            "cls": "com.example.Test",
                            "smali_class": "Lcom/example/Test;",
                            "method": "initCipher",
                        }
                    ]
                }))
                dummy_apk = td_path / "testapp.apk"
                dummy_apk.write_text("fake")
                (app_dir / "apk.path").write_text(str(dummy_apk))

                findings = R.load_findings(slug)
                active = R._active(findings)
                app_fs = [f for f in active if f.get("origin") != "sdk"]
                primary, leads, refuted = R.partition_app_findings(app_fs)
                self.assertEqual(len(primary), 1)
                self.assertEqual(len(refuted), 1)

                rep_path = R.render_app(dummy_apk).path
                content = rep_path.read_text(encoding="utf-8")
                self.assertIn("## Evidence arbitration", content)
                self.assertIn("Symmetric cipher used without an IV", content)
                findings_sec = content[content.find("## 4. Findings"):content.find("## Evidence arbitration")]
                self.assertNotIn("Symmetric cipher used without an IV", findings_sec)
                self.assertIn("Cleartext HTTP endpoint in code", findings_sec)

                ret = R.run([dummy_apk])
                self.assertEqual(ret, 0)
                summary_file = td_path / "reports" / "SUMMARY.md"
                self.assertTrue(summary_file.is_file())
                summary_text = summary_file.read_text(encoding="utf-8")
                self.assertIn("1 (+1 arbitrated)", summary_text)
            finally:
                if old_work:
                    C.CONFIG["paths"]["work"] = old_work
                if old_reports:
                    C.CONFIG["paths"]["reports"] = old_reports

    def test_dedupe_aliases_folds_dyn_web_ssl_into_web_ssl_error(self):
        findings = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "title": "WebView proceeds through TLS errors",
                "severity": "critical",
                "confidence": "likely",
                "source": "static",
                "location": "WebView.java:42",
            },
            {
                "rule_id": "DYN-WEB-SSL",
                "title": "WebView proceeds through SSL error",
                "severity": "critical",
                "confidence": "confirmed",
                "source": "dynamic",
                "location": "runtime",
            },
        ]
        merged = R._merge_duplicates(findings)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["rule_id"], "WEB-SSL-ERROR")
        self.assertEqual(R._sources(merged[0]), {"static", "dynamic"})

    def test_entity_scoped_evidence_reaches_entityless_finding_only_when_unique(self):
        # An entity-scoped observation can only be attributed to a finding
        # without entity context when the finding is the rule's sole site:
        # the attribution is unique, so the evidence arbitrates it (recorded
        # as its own match tier).
        finding = {
            "rule_id": "STORE-EXTERNAL",
            "title": "Data written to external storage",
            "severity": "high",
            "confidence": "likely",
            "source": "static",
            "location": "runtime",
        }
        res = R.apply_arbitration([finding], [{
            "rule_id": "STORE-EXTERNAL",
            "observation": "refuted_by_observation",
            "evidence": "app-private internal storage path observed",
            "count": 2,
            "cls": "com.example.Storage",
            "method": "write",
        }])
        self.assertEqual(res[0]["severity"], "medium")
        self.assertEqual(res[0]["arbitration"]["state"], "refuted_by_observation")
        self.assertEqual(res[0]["arbitration"]["match_tier"], "unique_candidate")
        self.assertIn("uniqueness", res[0]["arbitration"]["match_reason"])

    def test_entity_scoped_evidence_flags_ambiguous_entityless_findings(self):
        # With two entityless findings of the rule the entity-scoped
        # observation could belong to either: it must not clear both, and
        # the ambiguity must stay visible for review.
        a = {
            "rule_id": "STORE-EXTERNAL",
            "title": "Data written to external storage",
            "severity": "high",
            "confidence": "likely",
            "source": "static",
            "location": "runtime",
        }
        b = dict(a)
        R.apply_arbitration([a, b], [{
            "rule_id": "STORE-EXTERNAL",
            "observation": "refuted_by_observation",
            "evidence": "app-private internal storage path observed",
            "count": 2,
            "cls": "com.example.Storage",
            "method": "write",
        }])
        for f in (a, b):
            self.assertEqual(f["severity"], "high")
            self.assertNotIn("arbitration", f)
            self.assertTrue(f.get("needs_review"))
            self.assertIn("cannot clear or confirm this finding", f["correlation"]["reason"])
            self.assertIn("(2 findings of this rule exist", f["correlation"]["reason"])

    def test_entityless_findings_keep_rule_wide_arbitration(self):
        # Neither side carries entity context: there is no site identity to
        # disagree with, so the rule-wide arbitration stays — recorded as its
        # own match tier.
        a = {
            "rule_id": "STORE-EXTERNAL",
            "title": "Data written to external storage",
            "severity": "high",
            "confidence": "likely",
            "source": "static",
            "location": "runtime",
        }
        b = dict(a)
        R.apply_arbitration([a, b], [{
            "rule_id": "STORE-EXTERNAL",
            "observation": "refuted_by_observation",
            "evidence": "app-private internal storage path observed",
            "count": 1,
        }])
        for f in (a, b):
            self.assertEqual(f["severity"], "medium")
            self.assertEqual(f["arbitration"]["state"], "refuted_by_observation")
            self.assertEqual(f["arbitration"]["match_tier"], "rule_wide")
            self.assertFalse(f.get("needs_review"))

    def test_conflicting_evidence_on_different_entities_does_not_cross_clear(self):
        # Corroborating evidence on one entity and refuting evidence on
        # another must not merge into either entity's clearance or conflict:
        # each finding is arbitrated only by its own attributed evidence.
        vuln = {
            "rule_id": "WEB-SSL-ERROR",
            "title": "WebView proceeds through TLS errors",
            "severity": "critical",
            "confidence": "likely",
            "source": "static",
            "location": "sources/com/example/Vuln.java:10",
            "cls": "com.example.Vuln",
            "method": "onReceivedSslError",
        }
        safe = dict(vuln)
        safe.update({
            "location": "sources/com/example/Safe.java:10",
            "cls": "com.example.Safe",
        })
        R.apply_arbitration([vuln, safe], [
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "SslErrorHandler.proceed() invoked",
                "count": 1,
                "cls": "com.example.Vuln",
                "method": "onReceivedSslError",
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "refuted_by_observation",
                "evidence": "SslErrorHandler.cancel() invoked",
                "count": 1,
                "cls": "com.example.Safe",
                "method": "onReceivedSslError",
            },
        ])
        self.assertEqual(vuln["confidence"], "confirmed")
        self.assertEqual(vuln["arbitration"]["state"], "corroborated")
        self.assertFalse(vuln.get("needs_review"))
        self.assertNotIn("correlation", vuln)
        self.assertEqual(safe["severity"], "high")
        self.assertEqual(safe["arbitration"]["state"], "refuted_by_observation")
        self.assertFalse(safe.get("needs_review"))
        self.assertNotIn("correlation", safe)

    def test_conflict_rollup_is_entity_scoped_in_correlation(self):
        # The cross-finding conflict roll-up must not smear one entity's
        # contradictory paths onto another entity's finding of the same
        # rule: only the class that produced both states is flagged.
        from lib import correlate as CORR
        from lib import schema as SC

        def finding(cls: str) -> dict:
            return SC.from_static({
                "rule_id": "NET-TRUST-ALL",
                "title": f"Trust manager in {cls}",
                "severity": "high",
                "confidence": "likely",
                "evidence": "empty trust manager",
                "location": f"sources/com/example/{cls}.java:10",
                "locations": [{
                    "file": f"sources/com/example/{cls}.java",
                    "cls": cls,
                    "method": "checkServerTrusted",
                }],
            }).to_v1()

        vuln = finding("VulnTrust")
        safe = finding("SafeTrust")
        out = CORR.correlate_findings(
            [vuln, safe],
            observations=[
                {"rule_id": "NET-TRUST-ALL", "observation": "corroborated",
                 "evidence": "custom trust manager accepted cert",
                 "cls": "com.example.VulnTrust", "method": "checkServerTrusted"},
                {"rule_id": "NET-TRUST-ALL", "observation": "refuted_by_observation",
                 "evidence": "custom trust manager rejected cert",
                 "cls": "com.example.SafeTrust", "method": "checkServerTrusted"},
            ],
            log_summary=False,
        )
        for f in out:
            corr = f.get("correlation") or {}
            self.assertNotEqual(corr.get("state"), "conflicting", f.get("location"))
            self.assertFalse(f.get("needs_review"))

        # Within one class both states do conflict: that class's findings
        # are flagged for review.
        mixed = finding("MixedTrust")
        out_mixed = CORR.correlate_findings(
            [mixed],
            observations=[
                {"rule_id": "NET-TRUST-ALL", "observation": "corroborated",
                 "evidence": "accepted", "cls": "com.example.MixedTrust",
                 "method": "checkServerTrusted"},
                {"rule_id": "NET-TRUST-ALL", "observation": "refuted_by_observation",
                 "evidence": "rejected", "cls": "com.example.MixedTrust",
                 "method": "checkServerTrusted"},
            ],
            log_summary=False,
        )
        self.assertTrue(out_mixed[0].get("needs_review"))
        self.assertEqual((out_mixed[0].get("correlation") or {}).get("state"), "conflicting")

    def test_unattributed_match_leaves_finding_scored_and_gated(self):
        # A refutation attempt without a defensible call-site match must not
        # move the finding out of the scored/gated population: it stays a
        # primary defect (and would still trip --fail-on), because only a
        # defensible match may exclude a finding from score and gates.
        finding = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext HTTP endpoint in code",
            "severity": "high",
            "confidence": "likely",
            "source": "static",
            "origin": "app",
            "location": "N.java:10",
            "cls": "com.example.Net",
            "method": "fetch",
        }
        score_before, _ = R._score([finding])
        R.apply_arbitration([finding], [{
            "rule_id": "NET-CLEARTEXT",
            "observation": "refuted_by_observation",
            "evidence": "https endpoint observed on another method",
            "count": 3,
            "cls": "com.example.Net",
            "smali_class": "Lcom/example/Net;",
            "method": "otherMethod",
        }])
        score_after, _ = R._score([finding])
        self.assertEqual(score_after, score_before)
        primary, leads, refuted = R.partition_app_findings([finding])
        self.assertEqual(len(primary), 1)
        self.assertEqual(len(refuted), 0)
        self.assertEqual(R._arbitration_section(refuted), "")

    def test_arbitration_match_tier_and_reason_are_reported(self):
        # A reviewer can audit why an observation was allowed to arbitrate:
        # the match tier and reason ride on the finding metadata and render
        # into the report section.
        finding = {
            "rule_id": "WEB-SSL-ERROR",
            "title": "WebView proceeds through TLS errors",
            "severity": "critical",
            "confidence": "likely",
            "source": "static",
            "location": "sources/com/example/A.java:10",
            "cls": "com.example.A",
            "method": "onReceivedSslError",
            "snippet": "handler.proceed()",
        }
        R.apply_arbitration([finding], [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "refuted_by_observation",
            "evidence": "SslErrorHandler.cancel() invoked on SSL error",
            "count": 2,
            "cls": "com.example.A",
            "smali_class": "Lcom/example/A;",
            "method": "cancel",
        }])
        arb = finding["arbitration"]
        self.assertEqual(arb["state"], "refuted_by_observation")
        self.assertEqual(arb["match_tier"], "semantic_callsite")
        self.assertIn("onReceivedSslError", arb["match_reason"])
        self.assertIn("cancel", arb["match_reason"])
        section = R._arbitration_section([finding])
        self.assertIn("call-site match: semantic_callsite", section)

        # The canonical round-trip keeps the metadata and validates against
        # the finding schema, so JSON consumers see the same audit record.
        from lib import schema as SC

        doc = SC.from_static(finding).to_v2()
        self.assertEqual(doc["verification"]["arbitration"]["match_tier"], "semantic_callsite")
        self.assertEqual(SC.validate_finding(doc), [])


class TestEvidenceSampling(unittest.TestCase):
    def setUp(self):
        C.load_config()
        self._orig_config = copy.deepcopy(C.CONFIG)

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)

    def test_scan_code_sampling_default_cap(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            lines = ["public class TestLog { public void logAll() {"]
            for i in range(20):
                lines.append(f'    Log.d("TAG", "secret token value {i}");')
            lines.append("}}")
            (src / "TestLog.java").write_text("\n".join(lines), encoding="utf-8")

            findings = S.scan_code(src, app_package="com.example")
            matched = [f for f in findings if f.rule_id == "LOG-SENSITIVE"]
            self.assertEqual(len(matched), 1)
            f = matched[0]
            self.assertEqual(f.extra["occurrences"], 20)
            self.assertEqual(len(f.extra["locations"]), 15)
            self.assertTrue(f.extra["locations_truncated"])
            self.assertTrue(f.as_dict()["locations_truncated"])

    def test_scan_code_sampling_configured_cap(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            lines = ["public class TestLog { public void logAll() {"]
            for i in range(20):
                lines.append(f'    Log.d("TAG", "secret token value {i}");')
            lines.append("}}")
            (src / "TestLog.java").write_text("\n".join(lines), encoding="utf-8")

            C.CONFIG.setdefault("report", {})["evidence_locations"] = 5
            findings = S.scan_code(src, app_package="com.example")
            matched = [f for f in findings if f.rule_id == "LOG-SENSITIVE"]
            self.assertEqual(len(matched), 1)
            f = matched[0]
            self.assertEqual(len(f.extra["locations"]), 5)
            self.assertTrue(f.extra["locations_truncated"])
            self.assertTrue(f.as_dict()["locations_truncated"])

    def test_scan_code_sampling_below_cap(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            lines = [
                'public class TestLog { public void logFew() {',
                '    Log.d("TAG", "secret token 1");',
                '    Log.d("TAG", "secret token 2");',
                '    Log.d("TAG", "secret token 3");',
                '}}',
            ]
            (src / "TestLog.java").write_text("\n".join(lines), encoding="utf-8")

            C.CONFIG.setdefault("report", {})["evidence_locations"] = 15
            findings = S.scan_code(src, app_package="com.example")
            matched = [f for f in findings if f.rule_id == "LOG-SENSITIVE"]
            self.assertEqual(len(matched), 1)
            f = matched[0]
            self.assertEqual(f.extra["occurrences"], 3)
            self.assertEqual(len(f.extra["locations"]), 3)
            self.assertFalse(f.extra["locations_truncated"])
            self.assertFalse(f.as_dict().get("locations_truncated", False))

    def test_scan_smali_sampling_cap(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "smali"
            root.mkdir()
            lines = [".class public Lcom/example/TestSmali;", ".super Ljava/lang/Object;"]
            for i in range(20):
                lines.append(f'    const-string v0, "http://api{i}.example.org/v1"')
            (root / "Test.smali").write_text("\n".join(lines), encoding="utf-8")

            findings = S.scan_smali(root, app_package="com.example")
            matched = [f for f in findings if f.rule_id == "NET-CLEARTEXT"]
            self.assertEqual(len(matched), 1)
            f = matched[0]
            self.assertEqual(f.extra["occurrences"], 20)
            self.assertEqual(len(f.extra["locations"]), 15)
            self.assertTrue(f.extra["locations_truncated"])
            self.assertTrue(f.as_dict()["locations_truncated"])

    def test_scan_native_sampling_cap(self):
        with tempfile.TemporaryDirectory() as td:
            lib_dir = Path(td) / "lib" / "arm64-v8a"
            lib_dir.mkdir(parents=True)
            so_bytes = bytearray(b"\x7fELF")
            for i in range(20):
                so_bytes.extend(f"http://native{i}.example.org/test\x00".encode("ascii"))
            (lib_dir / "libtest.so").write_bytes(bytes(so_bytes))

            findings = S.scan_native(lib_dir)
            matched = [f for f in findings if f.rule_id == "NATIVE-CLEARTEXT"]
            self.assertEqual(len(matched), 1)
            f = matched[0]
            self.assertEqual(f.extra["occurrences"], 20)
            self.assertEqual(len(f.extra["locations"]), 15)
            self.assertTrue(f.extra["locations_truncated"])
            self.assertTrue(f.as_dict()["locations_truncated"])

    def test_merge_duplicates_evidence_re_capping(self):
        dst = {
            "rule_id": "DUMMY-RULE-1",
            "title": "Test Finding",
            "severity": "medium",
            "confidence": "likely",
            "locations": [{"file": f"File{i}.java", "line": i} for i in range(10)],
            "locations_truncated": False,
        }
        src = {
            "rule_id": "DUMMY-RULE-1",
            "title": "Test Finding",
            "severity": "medium",
            "confidence": "likely",
            "locations": [{"file": f"Other{i}.java", "line": i} for i in range(10)],
            "locations_truncated": False,
        }
        R._merge_into(dst, src)
        self.assertEqual(len(dst["locations"]), 15)
        self.assertTrue(dst["locations_truncated"])
        self.assertTrue(dst.get("extra", {}).get("locations_truncated"))

    def test_mobsf_note_survives_merge_into_static(self):
        dst = {
            "rule_id": "MOBSF-custom_check",
            "title": "Custom Check",
            "severity": "medium",
            "confidence": "likely",
            "source": "static",
            "note": "existing static note",
        }
        src = {
            "rule_id": "MOBSF-custom_check",
            "title": "Custom Check",
            "severity": "medium",
            "confidence": "likely",
            "source": "mobsf",
            "note": "unrecognised MobSF severity 'extreme_hazard' mapped to medium",
        }
        R._merge_into(dst, src)
        self.assertIn("existing static note", dst["note"])
        self.assertIn("unrecognised MobSF severity 'extreme_hazard' mapped to medium", dst["note"])


class TestConfigurableEvidenceLocationCap(unittest.TestCase):
    """report.evidence_locations cap applies uniformly across scanners and report renderers."""

    def test_shared_helper_validates_and_defaults(self):
        self.assertEqual(C.evidence_locations_cap({}), 15)
        self.assertEqual(C.evidence_locations_cap({"report": {"evidence_locations": 25}}), 25)
        for invalid in (True, False, 0, -4, "abc"):
            self.assertEqual(C.evidence_locations_cap({"report": {"evidence_locations": invalid}}), 15)
        self.assertIs(S._evidence_locations_cap, C.evidence_locations_cap)
        self.assertIs(M._evidence_locations_cap, C.evidence_locations_cap)
        self.assertIs(R._evidence_locations_cap, C.evidence_locations_cap)

    def test_block_respects_configured_cap_above_and_below_legacy_eight(self):
        finding = {
            "rule_id": "LOG-SENSITIVE",
            "title": "Sensitive logging",
            "severity": "medium",
            "masvs": "MASVS-STORAGE-2",
            "confidence": "confirmed",
            "location": "File0.java:1",
            "evidence": "12 hits",
            "locations": [{"file": f"File{i}.java", "line": i + 1} for i in range(12)],
            "files": [f"Raw{i}.java" for i in range(12)],
        }
        high_cap_block = R._block(finding, 1, cfg={"report": {"evidence_locations": 12}})
        self.assertIn("`File11.java:12`", high_cap_block)
        self.assertIn("`Raw11.java`", high_cap_block)
        self.assertNotIn("_(truncated; cap", high_cap_block)

        low_cap_block = R._block(finding, 1, cfg={"report": {"evidence_locations": 3}})
        self.assertIn("`File2.java:3`", low_cap_block)
        self.assertNotIn("`File3.java:4`", low_cap_block)
        self.assertNotIn("`Raw3.java`", low_cap_block)
        self.assertIn("**Files:** `Raw0.java`, `Raw1.java`, `Raw2.java` _(truncated; cap 3)_", low_cap_block)
        self.assertIn("**More:** `File0.java:1`, `File1.java:2`, `File2.java:3` _(truncated; cap 3)_", low_cap_block)

    def test_scan_code_to_render_app_honors_configured_cap(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            src.mkdir()
            lines = ["public class LogMany { public void f() {"]
            for i in range(10):
                lines.append(f'    Log.d("TAG", "secret token value {i}");')
            lines.append("}}")
            (src / "LogMany.java").write_text("\n".join(lines), encoding="utf-8")

            work = root / "work"
            reports = root / "reports"
            app_dir = work / "com.example.cap"
            app_dir.mkdir(parents=True)
            reports.mkdir()
            apk = root / "cap.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.cap", "sha256": "abc"})

            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}, "report": {"evidence_locations": 4}})
            scanned = S.scan_code(src, app_package="com.example.cap", cfg=cfg)
            # Verify unflattened extra.locations renders cleanly in _block too.
            matched_obj = next(f for f in scanned if f.rule_id == "LOG-SENSITIVE")
            unflattened_block = R._block(matched_obj.as_dict(), 1, cfg=cfg)
            self.assertIn("_(truncated; cap 4)_", unflattened_block)

            flat = []
            for f in scanned:
                d = f.as_dict()
                d.update(d.pop("extra", {}) or {})
                flat.append(d)
            C.write_json(app_dir / "static.json", {"package": "com.example.cap", "findings": flat})

            with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                res_md = R.render_app(apk, cfg=cfg, fmt="markdown", include_potential=True)
                md_text = res_md.path.read_text(encoding="utf-8")
                res_json = R.render_app(apk, cfg=cfg, fmt="json", include_potential=True)
                json_doc = json.loads(res_json.path.read_text(encoding="utf-8"))

            self.assertEqual(len(json_doc["findings"][0]["locations"]), 4)
            self.assertTrue(json_doc["findings"][0]["locations_truncated"])
            self.assertEqual(json_doc["findings"][0]["occurrences"], 10)
            self.assertIn("_(truncated; cap 4)_", md_text)

    def test_render_dispatch_passes_cfg_to_markdown_and_html(self):
        finding = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext",
            "severity": "medium",
            "confidence": "likely",
            "location": "A0.java:1",
            "evidence": "10 hits",
            "locations": [{"file": f"A{i}.java", "line": i + 1} for i in range(10)],
        }
        cfg = {"report": {"evidence_locations": 10}}
        md = R.render([finding], fmt="markdown", cfg=cfg)
        html_out = R.render([finding], fmt="html", cfg=cfg)
        self.assertIn("A9.java:10", md)
        self.assertIn("A9.java:10", html_out)

    def test_correlate_folds_duplicate_zap_url_alerts_and_sums_occurrences(self):
        from lib import correlate as CORR
        from lib import schema as SC

        alerts = [
            SC.from_zap({
                "alert": "CSP: Notices",
                "risk": "Low",
                "url": "http://www.google.com/gen_204",
                "evidence": f"script-src 'nonce-abc{i}'",
            }).to_v1()
            for i in range(4)
        ]
        merged = CORR.correlate_findings(alerts, log_summary=False)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["occurrences"], 4)

    def test_identity_normalization_and_compare_reports_identity_churn(self):
        from lib import report as R
        from lib import schema as SC

        s1 = SC.make_evidence_sha256("ECB cipher  usage\r\n", 'Cipher.getInstance("AES/ECB")\t')
        s2 = SC.make_evidence_sha256("ECB cipher usage\n", 'Cipher.getInstance("AES/ECB")')
        self.assertEqual(s1, s2)

        prev = {
            "package": "com.example.churn",
            "metadata": {"score": 80},
            "findings": [
                {
                    "finding_id": "aaaa1111aaaa1111",
                    "rule_id": "NET-CLEARTEXT",
                    "canonical_rule_id": "NET-CLEARTEXT",
                    "entity": {"type": "class", "id": "com.example.NetClient"},
                    "severity": "high",
                    "confidence": "likely",
                    "location": "NetClient.java:10",
                }
            ],
        }
        cur = {
            "package": "com.example.churn",
            "metadata": {"score": 80},
            "findings": [
                {
                    "finding_id": "bbbb2222bbbb2222",
                    "rule_id": "NET-CLEARTEXT",
                    "canonical_rule_id": "NET-CLEARTEXT",
                    "entity": {"type": "class", "id": "com.example.NetClient"},
                    "severity": "high",
                    "confidence": "likely",
                    "location": "NetClient.java:24",
                }
            ],
        }
        diff = R.compare_reports(cur, prev)
        self.assertEqual(len(diff["identity_churn"]), 1)
        self.assertEqual(diff["identity_churn"][0]["rule_id"], "NET-CLEARTEXT")
        self.assertEqual(diff["identity_churn"][0]["previous_finding_id"], "aaaa1111aaaa1111")
        self.assertEqual(diff["identity_churn"][0]["current_finding_id"], "bbbb2222bbbb2222")
        self.assertIn("Identity churn detected (1):", R.format_compare_text(diff))

    def test_compare_reports_does_not_pair_unknown_entity_ids_as_identity_churn(self):
        prev = {
            "package": "com.example.unk",
            "findings": [{
                "finding_id": "1111aaaa1111aaaa",
                "rule_id": "NET-CLEARTEXT",
                "entity": {"type": "unknown", "id": "unknown"},
                "location": "unknown",
            }],
        }
        cur = {
            "package": "com.example.unk",
            "findings": [{
                "finding_id": "2222bbbb2222bbbb",
                "rule_id": "NET-CLEARTEXT",
                "entity": {"type": "unknown", "id": "unknown"},
                "location": "unknown",
            }],
        }
        diff = R.compare_reports(cur, prev)
        self.assertEqual(diff["identity_churn"], [])
        self.assertEqual(diff["summary"]["new"], 1)
        self.assertEqual(diff["summary"]["fixed"], 1)


class TestEngineAdapterReportAccuracy(unittest.TestCase):
    """Engine adapters must not invent severity, verdicts, or score/gate mass.

    Covers the ZAP risk-label mapping (F1), the MASVS bucketing of proxy
    alerts (F6), MobSF "good"/"secure" rows (F2), the canonical v1 retention
    of every MASVS control (F7), and the redaction boundary the score is
    computed behind (F5).
    """

    def test_zap_informational_risk_is_informational_not_low(self):
        """ZAP's API emits MSG_RISK[getRisk()] = Informational/Low/Medium/High.

        An informational proxy alert is a coverage statement: it must not be
        rendered as a low-severity defect (a §2 fail row, a §1 Low count) and
        must not be able to trip ``--fail-on low``.
        """
        from lib import schema as SC

        expected = {
            "Informational": "info",
            "Low": "low",
            "Medium": "medium",
            "High": "high",
            # Numeric risk spellings (RISK_INFO..RISK_HIGH) survive some shapes.
            "0": "info", "1": "low", "2": "medium", "3": "high",
        }
        for risk, sev in expected.items():
            f = SC.from_zap({"alert": "Test Alert", "risk": risk,
                             "url": "https://a.test/x", "evidence": "ev"})
            self.assertEqual(f.severity, sev, f"risk {risk!r}")
            self.assertIn(f.confidence, ("likely", "potential"))

    def test_zap_unknown_risk_is_not_silently_demoted_to_low(self):
        from lib import schema as SC

        f = SC.from_zap({"alert": "Test Alert", "risk": "extreme_hazard",
                         "url": "https://a.test/x", "evidence": "ev"})
        self.assertEqual(f.severity, "medium")
        self.assertIn("extreme_hazard", str(f.to_v1().get("note") or ""))

    def test_zap_informational_alerts_do_not_move_score_or_gate(self):
        """20 informational alerts used to max out the low-severity cap (90)."""
        from lib import schema as SC

        alerts = [
            SC.from_zap({"alert": "CSP: Notices", "risk": "Informational",
                         "url": "https://a.test/gen_204", "evidence": "e"}).to_v1()
            for _ in range(20)
        ]
        score, rating = R._score(alerts)
        self.assertEqual(score, 100)
        self.assertEqual(rating, "no material findings")
        worst = R._worst_severity(alerts)
        self.assertEqual(worst, "info")
        self.assertLess(C.SEV_ORDER.get(worst, 0), C.SEV_ORDER.get("low", 0))

    def test_zap_informational_alert_renders_as_an_informational_row(self):
        """The MASVS row verdict must be ``info`` (not ``fail``) for info alerts."""
        from lib import schema as SC

        alert = SC.from_zap({"alert": "CSP: Notices", "risk": "Informational",
                             "url": "https://a.test/gen_204", "evidence": "e"}).to_v1()
        table = R._masvs_table([alert])
        self.assertIn("| info |", table)
        self.assertNotIn("| fail |", table)

    def test_zap_alerts_are_not_all_filed_under_masvs_network_1(self):
        """Every proxy alert used to be filed under MASVS-NETWORK-1 regardless
        of its type, distorting §2 and §1.2 for CSP/Cookie/XSS/alerts alike."""
        from lib import schema as SC

        by_name = {
            "CSP: Notices": "MASVS-PLATFORM-2",
            "X-Frame-Options Header Not Set": "MASVS-PLATFORM-3",
            "Cookie Without Secure Flag": "MASVS-AUTH-1",
            "Session ID in URL Rewrite": "MASVS-AUTH-1",
            "XSS (Passive)": "MASVS-CODE-4",
            "Timestamp Disclosure - Unix": "MASVS-RESILIENCE-1",
            "Heartbleed OpenSSL Detection": "MASVS-NETWORK-1",
        }
        for name, control in by_name.items():
            f = SC.from_zap({"alert": name, "risk": "Informational",
                             "url": "https://a.test/x", "evidence": "e"})
            self.assertEqual(f.to_v1()["masvs"], control, name)

    def test_zap_mapping_places_httponly_cookies_outside_the_transport_bucket(self):
        """The bare 'http' transport keyword must not swallow 'httponly'."""
        from lib import schema as SC

        self.assertEqual(
            SC.zap_masvs_for_alert("Cookie (HTTP) Without HttpOnly Flag"),
            "MASVS-AUTH-1",
        )

    def test_mobsf_good_and_secure_rows_are_positive_controls(self):
        """MobSF's 'done right' rows were info-severity defects: they counted
        in §1/§2 and never reached §3 positive controls."""
        rep = {"code_analysis": {"findings": {
            "android_secure_random": {"metadata": {
                "severity": "good", "description": "Secure random in use"},
                "files": {"A.java": "11"}},
            "apksigner_modern_signature": {"metadata": {
                "severity": "secure", "description": "Signed with v2"},
                "files": {}},
            "android_aes_ecb": {"metadata": {
                "severity": "high", "description": "ECB"}, "files": {"B.java": "20"}},
        }}}
        fs = M._normalise(rep)
        by_id = {f["rule_id"]: f for f in fs}
        good = by_id["MOBSF-android_secure_random"]
        good["masvs"] = "MASVS-CRYPTO-2"
        secure = by_id["MOBSF-apksigner_modern_signature"]
        secure["masvs"] = "MASVS-RESILIENCE-1"
        defect = by_id["MOBSF-android_aes_ecb"]
        defect["masvs"] = "MASVS-CRYPTO-1"
        self.assertTrue(good.get("positive"))
        self.assertTrue(secure.get("positive"))
        self.assertFalse(defect.get("positive"))
        # The canonical adapters keep the flag through validation.
        from lib import schema as SC

        adapted = SC.adapt_finding(good, engine="mobsf").to_v1()
        self.assertTrue(adapted.get("positive"))
        # And it renders as a strength, not a defect, in §2.
        table = R._masvs_table([adapted, SC.adapt_finding(defect, engine="mobsf").to_v1()])
        crypto2_row = next(ln for ln in table.splitlines() if ln.startswith("| MASVS-CRYPTO-2"))
        self.assertIn("| MASVS-CRYPTO-2 | 0 |", crypto2_row)
        self.assertIn("| positive |", crypto2_row)
        # The defect keeps its own row and is still the failing one.
        crypto1_row = next(ln for ln in table.splitlines() if ln.startswith("| MASVS-CRYPTO-1"))
        self.assertIn("| MASVS-CRYPTO-1 | 1 |", crypto1_row)
        self.assertIn("| fail |", crypto1_row)

    def test_mobsf_ios_macho_and_ats_good_severity_are_positive(self):
        rep = {
            "app_type": "ipa",
            "macho_analysis": {
                "pie": {"severity": "secure", "description": "PIE enabled"},
            },
            "ats_analysis": [{"severity": "good", "issue": "ATS Is Configured",
                              "description": "App Transport Security configured"}],
        }
        fs = M._normalise(rep)
        self.assertTrue(fs)
        for f in fs:
            self.assertTrue(f.get("positive"), f["rule_id"])

    def test_v1_dict_keeps_every_masvs_control_for_coverage_bucketing(self):
        """to_v1 flattened taxonomy.masvs[0], so multi-control rules counted
        under one §2 row and under-counted the others."""
        from lib import schema as SC

        f = SC.adapt_finding({
            "rule_id": "TEST-MULTI",
            "title": "Multi control rule",
            "severity": "high",
            "confidence": "likely",
            "location": "A.java:1",
            "taxonomy": {"masvs": ["MASVS-CRYPTO-1", "MASVS-STORAGE-2"]},
        }).to_v1()
        self.assertEqual(f["masvs"], "MASVS-CRYPTO-1")  # primary preserved
        self.assertEqual(f["masvs_controls"], ["MASVS-CRYPTO-1", "MASVS-STORAGE-2"])
        table = R._masvs_table([f])
        self.assertIn("| MASVS-CRYPTO-1 | 1 |", table)
        self.assertIn("| MASVS-STORAGE-2 | 1 |", table)
        # A single-control finding gains no extra key (backwards compatible).
        single = SC.adapt_finding({"rule_id": "CRYPTO-ECB", "title": "ECB",
                                   "severity": "high", "confidence": "likely",
                                   "location": "A.java:1"}).to_v1()
        self.assertNotIn("masvs_controls", single)

    def test_arbitration_downgraded_finding_does_not_move_score_or_gate(self):
        """The refuted finding stays in the arbitration section and the SUMMARY's
        'arbitrated' bucket, but scoring/gating it disagreed with the §1/SUMMARY
        severity counts ('Critical 0 / High 0' next to a score that counted it)."""
        findings = [
            {"rule_id": "NET-CLEARTEXT", "title": "Cleartext HTTP endpoint in code",
             "severity": "high", "confidence": "likely", "source": "static",
             "origin": "app", "location": "N.java:10", "cls": "com.example.Net",
             "method": "fetch"},
        ]
        before = R._score(findings)[0]
        arbitrated = R.apply_arbitration(
            [dict(findings[0])],
            [{"rule_id": "NET-CLEARTEXT", "observation": "refuted_by_observation",
              "evidence": "https endpoint observed", "count": 3,
              "cls": "com.example.Net", "smali_class": "Lcom/example/Net;",
              "method": "fetch"}],
        )
        self.assertEqual(arbitrated[0]["severity"], "medium")
        self.assertEqual(arbitrated[0]["arbitration"]["state"], "refuted_by_observation")
        after = R._score(arbitrated)[0]
        self.assertGreater(after, before)
        self.assertEqual(after, 100)
        # It is still reported: the partition keeps it, the section names it.
        primary, leads, refuted = R.partition_app_findings(arbitrated)
        self.assertEqual(len(refuted), 1)
        self.assertEqual(len(primary), 0)
        section = R._arbitration_section(refuted)
        self.assertIn("downgraded high → medium", section)

    def test_score_dedupe_runs_on_unredacted_evidence(self):
        """Two findings that differ only in the redacted substrings (?token=A
        vs ?token=B, two different API keys) collapsed at score time but stayed
        distinct at load time, so §1 counts exceeded the counts the score used.

        Redaction is applied exactly once per finding, by the canonical adapter
        at load time (that is what ``finding_id`` hashes, and what makes the id
        content-derived); the report stage must not add a second redaction pass
        of its own before scoring.  Both halves are pinned here: the loader's
        single redaction, and the invariant that the §1 severity count equals
        the count the score itself reports."""
        from lib.report_render import redact_finding
        from lib import schema as SC

        def finding(ev: str) -> dict:
            return {"rule_id": "SECRET-ASSIGN", "title": "Hardcoded key",
                    "severity": "high", "confidence": "likely",
                    "source": "static", "location": "A.java:1", "evidence": ev}

        a = finding("token=AIzaAAAA0000111122223333")
        b = finding("token=AIzaBBBB9999888877776666")
        # Redaction maps both to the same placeholder, so scoring a list that
        # was redacted a second time folds them into one.
        self.assertEqual(redact_finding(a)["evidence"], redact_finding(b)["evidence"])
        self.assertEqual(R.explain_score([a, b])["severities"]["high"]["count"], 2)
        self.assertEqual(
            R.explain_score([redact_finding(a), redact_finding(b)])["severities"]["high"]["count"], 1
        )
        # The canonical adapter is the one place evidence is redacted, and its
        # output is what finding_id hashes: a second pass must be idempotent
        # rather than collapsing distinct values further.
        loaded_a = SC.adapt_finding(a, engine="static").to_v1()
        self.assertEqual(loaded_a["evidence"], "token=[REDACTED]")
        self.assertEqual(
            redact_finding(loaded_a)["evidence"], loaded_a["evidence"]
        )

        # End-to-end: the rendered §1 count must equal the count the score
        # reports, never exceed it.  Findings sharing a redaction shape already
        # merge in the loader, so both halves stay consistent at 1.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_work = work / "com.example.redact"
            app_work.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_work / "apk.path").write_text(str(apk))
            C.write_json(app_work / "inventory.json", {"package": "com.example.redact", "sha256": "abc"})
            C.write_json(app_work / "static.json", {"package": "com.example.redact", "findings": [a, b]})
            old_work = C.CONFIG.get("paths", {}).get("work")
            old_reports = C.CONFIG.get("paths", {}).get("reports")
            C.CONFIG.setdefault("paths", {})["work"] = str(work)
            C.CONFIG.setdefault("paths", {})["reports"] = str(reports)
            try:
                res = R.render_app(apk)
            finally:
                if old_work:
                    C.CONFIG["paths"]["work"] = old_work
                if old_reports:
                    C.CONFIG["paths"]["reports"] = old_reports
            md = res.path.read_text(encoding="utf-8")
            sev_count = int(
                re.search(r"\| High \| (\d+) \|", md[md.find("## 1. Summary"):md.find("### 1.1")]).group(1)
            )
            # The score's own breakdown for the same app must report the same
            # count: the report never scores a *different* list than §1 shows.
            score_count = R.explain_score(res.findings)["severities"]["high"]["count"]
            self.assertEqual(sev_count, score_count)


class TestArbitrationReportAccuracy(unittest.TestCase):
    """Arbitration must be visible in the report without moving score or gate.

    The summary aggregate row and the §"Evidence arbitration" section already
    carried the downgraded count; what did not agree was the score, the
    ``--fail-on`` gate and the report's own severity counts.
    """

    def test_fail_on_gate_ignores_arbitration_downgraded_findings(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            old_work = C.CONFIG.get("paths", {}).get("work")
            old_reports = C.CONFIG.get("paths", {}).get("reports")
            C.CONFIG.setdefault("paths", {})["work"] = str(td_path)
            C.CONFIG.setdefault("paths", {})["reports"] = str(td_path / "reports")
            try:
                slug = "com.example.testapp"
                app_dir = td_path / slug
                app_dir.mkdir(parents=True)
                (app_dir / "inventory.json").write_text(json.dumps({"package": slug}))
                (app_dir / "static.json").write_text(json.dumps({
                    "findings": [{
                        "rule_id": "NET-CLEARTEXT",
                        "title": "Cleartext HTTP endpoint in code",
                        "severity": "high",
                        "confidence": "likely",
                        "source": "static",
                        "location": "Test.java:20",
                        "cls": "com.example.Test",
                        "method": "fetch",
                        "origin": "app",
                    }]
                }))
                dyn_dir = app_dir / "dynamic"
                dyn_dir.mkdir(parents=True)
                (dyn_dir / "observations.json").write_text(json.dumps({
                    "observations": [{
                        "rule_id": "NET-CLEARTEXT",
                        "observation": "refuted_by_observation",
                        "evidence": "https endpoint observed",
                        "first_seen": 100,
                        "count": 1,
                        "cls": "com.example.Test",
                        "smali_class": "Lcom/example/Test;",
                        "method": "fetch",
                    }]
                }))
                dummy_apk = td_path / "testapp.apk"
                dummy_apk.write_text("fake")
                (app_dir / "apk.path").write_text(str(dummy_apk))

                # load_findings already applies the runtime observation, so the only high
                # finding arrives downgraded to medium.
                findings = R.load_findings(slug)
                self.assertEqual(
                    [f["severity"] for f in findings if f["rule_id"] == "NET-CLEARTEXT"],
                    ["medium"],
                )
                self.assertEqual(
                    [f["severity"] for f in findings
                     if (f.get("arbitration") or {}).get("original_severity") == "high"],
                    ["medium"],
                )

                # The gate must not fail on an arbitration-downgraded finding:
                # the only high finding has been downgraded to medium.
                ret = R.run([dummy_apk], fail_on="high")
                self.assertEqual(ret, 0)

                # The report still says so: aggregate row + arbitration section.
                report_md = (td_path / "reports" / f"{slug}-report.md").read_text(encoding="utf-8")
                self.assertIn("## Evidence arbitration", report_md)
                self.assertIn("| Evidence arbitration (downgraded) | 1 |", report_md)
                summary = (td_path / "reports" / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("0 (+1 arbitrated)", summary)
            finally:
                if old_work:
                    C.CONFIG["paths"]["work"] = old_work
                if old_reports:
                    C.CONFIG["paths"]["reports"] = old_reports

    def test_score_and_summary_counts_agree_for_downgraded_findings(self):
        findings = [{
            "rule_id": "NET-CLEARTEXT", "title": "Cleartext HTTP endpoint",
            "severity": "high", "confidence": "likely", "source": "static",
            "origin": "app", "location": "N.java:10", "cls": "com.example.Net",
            "method": "fetch",
        }]
        downgraded = R.apply_arbitration(findings, [{
            "rule_id": "NET-CLEARTEXT", "observation": "refuted_by_observation",
            "evidence": "https", "count": 1,
            "cls": "com.example.Net", "smali_class": "Lcom/example/Net;",
            "method": "fetch",
        }])
        primary, leads, refuted = R.partition_app_findings(downgraded)
        # Everything the report's §1 counts and the SUMMARY row show must be
        # what the score was computed from - all three agree it is zero.
        self.assertEqual(R._score(downgraded)[0], 100)
        self.assertEqual(len(primary) + len(refuted) + len(leads), 1)


if __name__ == "__main__":
    unittest.main()
