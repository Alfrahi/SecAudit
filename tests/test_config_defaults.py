"""Tests for the config-defaults drift gate (F5).

`load_config()` merges ``audit/config.json`` over the in-code defaults, so the
two sources are duplicated by design and can drift silently. These tests pin
the gate itself: the committed pair is clean, every drift class is caught, and
the recorded divergences really are divergent (a table that cannot rot).
"""
from __future__ import annotations

import copy
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lib import common as C  # noqa: E402
from lib.common.config import default_config  # noqa: E402
from scripts import check_config_defaults as CCD  # noqa: E402

CONFIG_PATH = ROOT / "audit" / "config.json"


class TestConfigDefaultsDrift(unittest.TestCase):
    def setUp(self):
        self.old_cfg = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.committed = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        self.defaults = default_config()

    def tearDown(self):
        C.CONFIG = C.Config(self.old_cfg)
        self.td.cleanup()

    def _write(self, data: dict) -> Path:
        path = self.root / "config.json"
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    def _issues(self, cfg: dict | None = None, defaults: dict | None = None) -> list[str]:
        issues, _compared = CCD.check_pair(
            self.committed if cfg is None else cfg,
            self.defaults if defaults is None else defaults,
        )
        return issues

    # -- the committed pair -------------------------------------------------

    def test_committed_config_matches_the_in_code_defaults(self):
        issues, compared = CCD.check_pair(self.committed, self.defaults)
        self.assertEqual(issues, [])
        # Every documented default key is actually compared, so the check is
        # not vacuously passing over an empty pair.
        self.assertGreater(compared, 150)

    def test_script_entry_point_passes_on_the_repository(self):
        with mock_stdout() as out:
            rc = CCD.main(["--config", str(CONFIG_PATH)])
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("matches the in-code defaults", out.getvalue())

    def test_script_reports_a_missing_config_file_as_unusable_input(self):
        rc = CCD.main(["--config", str(self.root / "no-such-config.json")])
        self.assertEqual(rc, 2)

    # -- drift classes ------------------------------------------------------

    def test_drift_in_either_direction_and_of_every_kind_is_reported(self):
        # Each case mutates a full copy of both sources, so exactly one drift
        # class is injected, and the *class* is asserted - not just that some
        # issue fired.
        def file_only_key(c, d):
            d["mobsf"].pop("container")

        def default_only_key(c, d):
            c["report"].pop("stale_after_days")

        def value_drift(c, d):
            c["zap"]["port"] = 9090

        def default_value_drift(c, d):
            d["zap"]["mode"] = "protect"

        def type_drift(c, d):
            c["zap"]["mode"] = 3

        def default_type_drift(c, d):
            # int/float are one JSON type, so the drift has to cross types.
            d["cache"]["max_entries"] = "20"

        def undeclared_key(c, d):
            # In both sources with matching values, so only the schema check
            # can catch it - a key the runtime validator would only warn about.
            c["zap"]["undeclared"] = d["zap"]["undeclared"] = 1

        for name, mutate, expected in (
            ("file_only_key", file_only_key,
             "'mobsf.container' is set in audit/config.json but has no in-code default"),
            ("default_only_key", default_only_key,
             "'report.stale_after_days' has an in-code default but is absent from"),
            ("value_drift", value_drift, "'zap.port' value drift"),
            ("default_value_drift", default_value_drift, "'zap.mode' value drift"),
            ("type_drift", type_drift, "'zap.mode' type drift"),
            ("default_type_drift", default_type_drift, "'cache.max_entries' type drift"),
            ("undeclared_key", undeclared_key,
             "'zap.undeclared' in audit/config.json is not declared by"),
        ):
            with self.subTest(case=name):
                cfg = copy.deepcopy(self.committed)
                defaults = copy.deepcopy(self.defaults)
                mutate(cfg, defaults)
                issues = self._issues(cfg, defaults)
                self.assertEqual(len(issues), 1, f"{name}: {issues}")
                self.assertTrue(issues[0].startswith(expected), f"{name}: {issues[0]}")

    def test_every_reported_issue_names_the_offending_key(self):
        drift = copy.deepcopy(self.committed)
        drift["sbom"]["dex_max_entries"] = 7
        issues = self._issues(drift)
        self.assertEqual(len(issues), 1)
        self.assertIn("sbom.dex_max_entries", issues[0])

    def test_a_default_missing_from_the_file_is_reported(self):
        # The F5 hazard, precisely: a key the file sets that the defaults do
        # not have means deleting the file changes behaviour silently. Each
        # leaf of the missing sub-tree is reported on its own.
        drift_defaults = copy.deepcopy(self.defaults)
        del drift_defaults["scan"]["crossplatform"]
        reported = sorted(
            i.split("'")[1] for i in self._issues(None, drift_defaults)
        )
        self.assertEqual(
            reported,
            ["scan.crossplatform.chunk_bytes", "scan.crossplatform.dotnet_semantic",
             "scan.crossplatform.max_file_bytes", "scan.crossplatform.max_total_bytes"],
        )

    def test_informational_keys_need_no_default(self):
        # _secrets is documentation, not a setting: it must not be required in
        # the defaults, and removing it must not be reported as drift either.
        self.assertEqual([i for i in self._issues() if "_secrets" in i], [])
        without = copy.deepcopy(self.committed)
        del without["_secrets"]
        self.assertEqual([i for i in self._issues(without) if "_secrets" in i], [])

    def test_an_empty_section_is_not_reported_as_undocumented_or_undeclared(self):
        # `"scan": {}` means "no opinion" - _deep_merge treats it exactly like
        # omitting the section - so the gate must not claim the section has no
        # default, nor that it is an undeclared key. Its own keys still count as
        # undocumented in the file, which is the accurate statement.
        emptied = copy.deepcopy(self.committed)
        emptied["scan"] = {}
        emptied["tools"] = {}
        issues = self._issues(emptied)

        self.assertEqual([i for i in issues if i.startswith("'scan' ")], [])
        self.assertEqual([i for i in issues if i.startswith("'tools' ")], [])
        self.assertEqual([i for i in issues if "is not declared by" in i], [])
        self.assertTrue(
            any(i.startswith("'scan.crossplatform.chunk_bytes' has an in-code "
                             "default but is absent from audit/config.json")
                for i in issues),
            issues,
        )

    def test_an_empty_section_in_the_defaults_is_still_real_drift(self):
        # The "no opinion" allowance must not swallow genuine one-sided drift:
        # an empty defaults section under a populated file section is exactly
        # the pre-F5 `tools: {}` shape, where losing the file loses the keys.
        hollow = copy.deepcopy(self.defaults)
        hollow["tools"] = {}
        reported = sorted(
            i.split("'")[1] for i in self._issues(None, hollow)
            if i.startswith("'tools.")
        )
        self.assertEqual(len(reported), 9, reported)
        self.assertIn("tools.apktool", reported)

    # -- the exemption table cannot rot -------------------------------------

    def test_every_documented_divergence_really_differs(self):
        for path, reason in CCD.INTENTIONAL_DIVERGENCES.items():
            with self.subTest(key=".".join(path)):
                node_cfg, node_def = self.committed, self.defaults
                for part in path[:-1]:
                    node_cfg, node_def = node_cfg[part], node_def[part]
                key = path[-1]
                self.assertIn(key, node_cfg)
                self.assertIn(key, node_def)
                self.assertNotEqual(node_cfg[key], node_def[key], "divergence is stale")
                self.assertTrue(reason.strip(), "exemption carries no reason")

    def test_removing_a_divergence_is_reported_as_a_stale_exemption(self):
        # "Fixing" a divergence without updating the table must fail the gate:
        # the record of *why* the two sources differ is the thing under test.
        aligned = copy.deepcopy(self.committed)
        aligned["mobsf"]["enabled"] = self.defaults["mobsf"]["enabled"]
        issues = [i for i in self._issues(aligned) if "mobsf.enabled" in i]
        self.assertEqual(len(issues), 1)
        self.assertIn("no longer differs", issues[0])

    def test_undocumented_divergence_is_reported(self):
        quiet = dict(CCD.INTENTIONAL_DIVERGENCES)
        quiet.pop(("mobsf", "enabled"))
        issues, _compared = CCD.check_pair(
            self.committed, self.defaults, divergences=quiet
        )
        self.assertEqual(
            [i for i in issues if "mobsf.enabled" in i],
            ["'mobsf.enabled' value drift: audit/config.json has True, "
             "the in-code default has False"],
        )

    def test_exemption_without_a_reason_is_reported(self):
        silent = dict(CCD.INTENTIONAL_DIVERGENCES)
        silent[("mobsf", "enabled")] = "  "
        issues, _compared = CCD.check_pair(
            self.committed, self.defaults, divergences=silent
        )
        self.assertEqual(
            [i for i in issues if "mobsf.enabled" in i],
            ["'mobsf.enabled' divergence exemption carries no reason"],
        )

    def test_exemption_for_a_key_that_exists_nowhere_is_reported(self):
        ghost = dict(CCD.INTENTIONAL_DIVERGENCES)
        ghost[("tools", "nonexistent")] = "leftover"
        issues, _compared = CCD.check_pair(
            self.committed, self.defaults, divergences=ghost
        )
        self.assertTrue(
            any("tools.nonexistent" in i for i in issues), issues
        )

    # -- the defaults themselves -------------------------------------------

    def test_default_config_is_fresh_on_every_call(self):
        # The literal is rebuilt per call, so a mutating caller (or a future
        # module-level freeze) can never leak state into the next load.
        first = default_config()
        first["zap"]["port"] = 1
        first["scan"]["skip_thirdparty_paths"].append("leaked/")
        second = default_config()
        self.assertEqual(second["zap"]["port"], 8090)
        self.assertEqual(second["scan"]["skip_thirdparty_paths"], [])

    def test_shipped_mobsf_image_digest_is_a_usable_pin(self):
        # The engine must not float on a moving tag: both config surfaces
        # carry a well-formed sha256 digest ("" or a typo would run the
        # floating tag instead), and the drift gate above keeps the two
        # values identical.
        digest = self.committed["mobsf"]["image_digest"]
        self.assertRegex(digest, re.compile(r"^sha256:[0-9a-f]{64}$"))
        self.assertEqual(self.defaults["mobsf"]["image_digest"], digest)

    def test_report_identity_defaults_are_neutral_and_mirrored(self):
        # Client-safe identity: the shipped file names no engagement, so a
        # fresh adoption renders no engagement header line, and the branding
        # block starts fully unset on both surfaces.  `project.name` agreeing
        # here is also what makes its former divergence exemption removable —
        # re-adding that exemption would fail the drift gate as stale.
        for section, keys in (
            ("project", ("name", "engagement", "authorization_ref")),
            ("report.branding", ("organization_name", "footer_text", "logo_path")),
        ):
            node_cfg, node_def = self.committed, self.defaults
            for part in section.split("."):
                node_cfg, node_def = node_cfg[part], node_def[part]
            for key in keys:
                self.assertIn(key, node_cfg, f"{section}.{key}")
                self.assertIn(key, node_def, f"{section}.{key}")
                self.assertEqual(node_cfg[key], "", f"{section}.{key} ships non-empty")
                self.assertEqual(node_def[key], node_cfg[key], f"{section}.{key}")
        self.assertNotIn(("project", "name"), CCD.INTENTIONAL_DIVERGENCES)

    def test_branding_block_is_declared_and_type_checked_as_a_subtree(self):
        # The runtime validator is two-level, so the branding subtree is
        # declared opaque (like scan.secrets): the block itself is
        # type-checked, its inner keys are read defensively by the renderers,
        # and the drift gate keeps the leaf values mirrored.
        from lib.common.config import KNOWN_CONFIG_SCHEMA, validate_config

        self.assertEqual(KNOWN_CONFIG_SCHEMA["report"]["branding"], (dict,))
        self.assertEqual(validate_config({"report": {"branding": {}}}), [])
        warnings = validate_config({"report": {"branding": "oops"}})
        self.assertEqual(len(warnings), 1)
        self.assertIn("'report.branding' expected dict", warnings[0])

    def test_loading_a_missing_file_keeps_every_file_key(self):
        # The F5 hazard from the other side: with no config file, no key the
        # shipped file sets may silently disappear.
        with tempfile.TemporaryDirectory() as td:
            loaded = C.load_config(Path(td) / "no-such-config.json")
        for section, keys in (("mobsf", ("container", "api_url", "mount_data_dir")),
                              ("zap", ("host", "api_key_env")),
                              ("scan", ("crossplatform",))):
            for key in keys:
                self.assertIn(key, loaded[section], f"{section}.{key}")
        self.assertEqual(loaded["zap"]["host"], "127.0.0.1")
        self.assertEqual(loaded["mobsf"]["container"], "mobsf-audit")
        self.assertEqual(loaded["scan"]["crossplatform"]["chunk_bytes"], 1048576)
        self.assertIn("apktool", loaded["tools"])

    def test_loading_the_committed_file_reproduces_it_exactly(self):
        # Defaults are a subset of the file, so the merge must be a no-op: the
        # file alone determines the effective configuration.
        loaded = C.load_config(CONFIG_PATH)
        flat_file, flat_loaded = CCD._flatten(self.committed), CCD._flatten(loaded)
        for path, value in flat_file.items():
            self.assertEqual(flat_loaded.get(path), value, ".".join(path))


class mock_stdout:
    """Capture stdout for a call, exposing it both as a context and directly."""

    def __init__(self):
        import contextlib
        import io

        self._buf = io.StringIO()
        self._ctx = contextlib.redirect_stdout(self._buf)

    def __enter__(self):
        self._ctx.__enter__()
        return self

    def __exit__(self, *exc):
        return self._ctx.__exit__(*exc)

    def getvalue(self) -> str:
        return self._buf.getvalue()


if __name__ == "__main__":
    unittest.main()
