"""Direct tests for the per-plugin command allowlists (audit/lib/plugin_allowlists.py).

The module is pure data shared by two consumers: ``common.validate_config()``
(config warnings for ``analyzers.objection.commands``) and the Objection
plugin adapter (command normalization, argv construction and subprocess
gating).  These tests pin the allowlist contents themselves and drive both
consumer paths from the allowlist data, so a future allowlist change cannot
pass the suite while misbehaving.  No real ``objection`` binary is invoked:
every live execution runs through the fake-subprocess fixtures the Objection
plugin tests established.
"""

from __future__ import annotations

import ast
import copy
import io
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

from lib import common as C  # noqa: E402
from lib import device as D  # noqa: E402
from lib import objection_plugin as OBJ  # noqa: E402
from lib import plugin_allowlists as PA  # noqa: E402


def _make_apk(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
    return path


class TestPluginAllowlists(unittest.TestCase):
    """The allowlist data contract and both consumer paths that enforce it."""

    def setUp(self):
        self._old_cfg = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir()
        self.reports.mkdir()
        self.apk = _make_apk(self.root / "app.apk")

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._old_cfg)
        self.td.cleanup()

    def _cfg(self, extra: dict | None = None) -> dict:
        base = {
            "paths": {"work": str(self.work), "reports": str(self.reports)},
            "plugins": {"allow_network": False, "inherit_env": False},
            "analyzers": {
                "objection": {
                    "enabled": True,
                    "binary": "objection",
                    "mode": "attach",
                    "commands": list(PA.OBJECTION_ALLOWED_COMMANDS),
                    "command_timeout_sec": 10,
                    "timeout_sec": 60,
                },
            },
            "budgets": {"objection": 60},
        }
        if extra:
            base = C._deep_merge(base, extra)
        return base

    # --- the data itself -------------------------------------------------

    def test_objection_allowlist_pins_exact_read_only_commands(self):
        # The six commands are the documented read-only inspection surface;
        # any addition or removal here is a deliberate, reviewed act.
        self.assertEqual(
            PA.OBJECTION_ALLOWED_COMMANDS,
            (
                "env",
                "android keystore list",
                "android hooking list activities",
                "android hooking list services",
                "android hooking list receivers",
                "memory list modules",
            ),
        )
        self.assertEqual(
            PA.OBJECTION_ALLOWED_COMMAND_SET,
            frozenset(PA.OBJECTION_ALLOWED_COMMANDS),
        )

    def test_allowlist_is_canonical_duplicate_free_and_immutable(self):
        cmds = PA.OBJECTION_ALLOWED_COMMANDS
        # No duplicates: the tuple and its set must agree in length.
        self.assertEqual(len(cmds), len(set(cmds)))
        # Stored in canonical normalized form, so the config validator's
        # " ".join(strip().lower().split()) matching and the plugin's
        # normalize_command() membership test agree on every entry.
        for cmd in cmds:
            self.assertEqual(cmd, " ".join(cmd.strip().lower().split()))
            self.assertNotRegex(cmd, r"[;&|`$><\\]")
        # Pure data, immutable: a stray in-process assignment cannot widen it.
        self.assertIsInstance(cmds, tuple)
        self.assertIsInstance(PA.OBJECTION_ALLOWED_COMMAND_SET, frozenset)

    def test_module_exposes_only_documented_data_surface(self):
        # Import-level smoke: the module defines exactly the two allowlist
        # names, no functions or classes, and its only import is
        # ``__future__`` (kept import-light so config validation never pulls
        # in plugin adapters eagerly).
        source = (AUDIT_DIR / "lib" / "plugin_allowlists.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        module_names: set[str] = set()

        def track(name: str) -> None:
            # Private/dunder names (e.g. a conventional ``__all__``) are not
            # part of the public surface; anything public must appear in the
            # runtime module namespace exactly as collected here.
            if not name.startswith("_"):
                module_names.add(name)

        for node in tree.body:
            if isinstance(node, ast.Import):
                self.fail("plugin_allowlists must import nothing beyond __future__")
            elif isinstance(node, ast.ImportFrom):
                if node.module != "__future__":
                    self.fail("plugin_allowlists must import nothing beyond __future__")
                for alias in node.names:
                    track(alias.asname or alias.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    self.assertIsInstance(target, ast.Name)
                    track(target.id)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                track(node.target.id)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.fail("plugin_allowlists is pure data: no callables at module level")
        self.assertEqual(
            {name for name in dir(PA) if not name.startswith("_")},
            module_names,
        )

    # --- consumer 1: config validation (common.validate_config) ----------

    def test_config_validator_accepts_every_allowlisted_command(self):
        # Each allowlisted command is accepted verbatim, and in any casing /
        # whitespace spelling, because both sides normalize before comparing.
        for cmd in PA.OBJECTION_ALLOWED_COMMANDS:
            self.assertEqual(
                C.validate_config({"analyzers": {"objection": {"commands": [cmd]}}}),
                [],
                cmd,
            )
            squeezed = " ".join(f"  {cmd.upper()}  ".split())
            self.assertEqual(
                C.validate_config({"analyzers": {"objection": {"commands": [squeezed]}}}),
                [],
                squeezed,
            )
        # The full allowlist in one config validates cleanly, duplicates included.
        self.assertEqual(
            C.validate_config({
                "analyzers": {
                    "objection": {
                        "commands": list(PA.OBJECTION_ALLOWED_COMMANDS)
                        + [PA.OBJECTION_ALLOWED_COMMANDS[0]],
                    }
                }
            }),
            [],
        )

    def test_config_validator_rejects_commands_outside_allowlist(self):
        for bad in (
            "android sslpinning disable",
            "android shell_exec id",
            "memory write 0x1000 00",
            "file download /data/data/x /tmp/y",
            "env; id",
            "env\nid",
            "ENV extra",
            "hooking list activities",
        ):
            warns = C.validate_config({"analyzers": {"objection": {"commands": [bad]}}})
            self.assertTrue(
                any("objection.commands" in w for w in warns),
                f"expected a warning for {bad!r}",
            )
        # Non-string entries and non-list shapes are rejected too.
        warns = C.validate_config({"analyzers": {"objection": {"commands": [7]}}})
        self.assertTrue(any("objection.commands" in w for w in warns))
        warns = C.validate_config({"analyzers": {"objection": {"commands": "env"}}})
        self.assertTrue(any("objection.commands" in w for w in warns))

    # --- consumer 2: the objection plugin adapter ------------------------

    def test_objection_adapter_defaults_track_the_allowlist(self):
        # The adapter's defaults are derived from the shared module, not
        # re-declared: defaults, argv map and the configured-command path all
        # cover exactly the allowlist, and nothing beyond it.
        self.assertEqual(OBJ.DEFAULT_COMMANDS, list(PA.OBJECTION_ALLOWED_COMMANDS))
        self.assertEqual(OBJ.ALLOWED_COMMANDS, PA.OBJECTION_ALLOWED_COMMANDS)
        self.assertEqual(OBJ.ALLOWED_COMMAND_SET, PA.OBJECTION_ALLOWED_COMMAND_SET)
        self.assertEqual(set(OBJ._COMMAND_ARGV), PA.OBJECTION_ALLOWED_COMMAND_SET)
        for cmd, argv in OBJ._COMMAND_ARGV.items():
            self.assertEqual(argv, tuple(cmd.split()))
        # With no commands configured, the full allowlist is the default.
        self.assertEqual(OBJ.configured_commands({}), list(PA.OBJECTION_ALLOWED_COMMANDS))

    def test_objection_adapter_accepts_each_allowlisted_command(self):
        for cmd in PA.OBJECTION_ALLOWED_COMMANDS:
            self.assertEqual(OBJ.normalize_command(cmd), cmd)
            # Case and whitespace are normalized to the canonical form.
            self.assertEqual(OBJ.normalize_command(f"  {cmd.upper()}  "), cmd)
            self.assertEqual(
                OBJ.configured_commands(
                    {"analyzers": {"objection": {"commands": [cmd]}}}
                ),
                [cmd],
            )

    def test_objection_adapter_rejects_commands_outside_allowlist(self):
        for bad in (
            "android sslpinning disable",
            "android root disable",
            "android shell_exec id",
            "file download /data/data/x /tmp/y",
            "memory write 0x1000 00",
            "patchapk -s app.apk",
            "env; id",
            "env\nid",
            "ENV extra",
            "hooking list activities",
            7,
        ):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx:
                OBJ.normalize_command(bad)
            self.assertEqual(ctx.exception.outcome, "error")
        with self.assertRaises(OBJ.ObjectionStageError) as ctx_list:
            OBJ.configured_commands({"analyzers": {"objection": {"commands": "env"}}})
        self.assertEqual(ctx_list.exception.outcome, "error")

    def test_live_batch_executes_only_allowlisted_commands(self):
        # The live path gates on the shared allowlist: drive every allowlisted
        # command through a mocked objection subprocess and assert the
        # executed commands are exactly the allowlist (no real binary runs).
        pkg = "com.example.allowlist"
        wd = self.work / pkg
        wd.mkdir(parents=True, exist_ok=True)
        C.write_json(wd / "inventory.json", {"package": pkg})

        seen_subcommands: list[str] = []

        def fake_popen(cmd, **kwargs):
            subcmd = " ".join(cmd[cmd.index("run") + 1:])
            seen_subcommands.append(subcmd)
            outputs = {
                "env": "Documents Path     /data/user/0/com.example.allowlist/files\n",
                "android keystore list": "Alias  Key  Certificate\nAppKey  True  False\n",
                "android hooking list activities": "- com.example.allowlist.MainActivity\n",
                "android hooking list services": "Loaded 1 services\n- com.example.allowlist.SyncService\n",
                "android hooking list receivers": "Loaded 0 receivers\n",
                "memory list modules": (
                    "Name         Base        Size              Path\n"
                    "-----------  ----------  ----------------  -----------------------------\n"
                    "libc.so      0x73000000  4096 (4.0 KiB)    /apex/com.android.runtime/lib64/bionic/libc.so\n"
                ),
            }
            proc = mock.MagicMock()
            proc.stdout = io.BytesIO(outputs.get(subcmd, "").encode("utf-8"))
            proc.stderr = io.BytesIO(b"")
            proc.wait.return_value = 0
            # A real Popen exposes its exit status once wait() returns; the
            # wrapper reads it from the attribute, so the fake must too.
            proc.returncode = 0
            return proc

        with mock.patch.object(OBJ, "objection_bin", return_value="/usr/bin/objection"), \
                mock.patch.object(OBJ, "_probe_cli_capabilities", return_value=("1.12.5", "-n", True, True)), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "emulator-5554"}]), \
                mock.patch.object(D, "is_emulator", return_value=True), \
                mock.patch.object(OBJ, "_prepare_live_target", return_value={"installed_here": False, "launched_here": False}), \
                mock.patch("subprocess.Popen", side_effect=fake_popen):
            res = OBJ.scan_apk(self.apk, wd, cfg=self._cfg())

        self.assertFalse(res["offline"])
        self.assertEqual(
            set(seen_subcommands),
            PA.OBJECTION_ALLOWED_COMMAND_SET,
            "the live batch must execute exactly the allowlisted commands",
        )
        self.assertEqual(set(res["commands_run"]), PA.OBJECTION_ALLOWED_COMMAND_SET)


if __name__ == "__main__":
    unittest.main()
