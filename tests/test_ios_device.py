"""Live iOS-device smoke test (opt-in) for the dynamic stage.

The iOS dynamic driver is otherwise exercised only through mocks, so this
module runs the real ``run_ios_dynamic`` against hardware the operator
provides: a Frida-Gadget-instrumented ``.ipa`` installed and launched on a
connected device (the driver's spawn -> attach fallback then attaches to the
running ``Gadget`` process).  It is skipped unless both opt-in variables are
set:

    SECAUDIT_IOS_DEVICE=1 SECAUDIT_IOS_IPA=/path/to/gadget.ipa \
        .venv/bin/python -m pytest -q tests/test_ios_device.py

The run is bounded to 10 s and asserts the stage contract end to end:
``dynamic/findings.json`` written and complete, the batch orchestrator's
``run_manifest.json`` entry for the dynamic stage recorded ``ok``, the
instrumentation-state record showing a real attach and a loaded agent (never
an artefact-only pass), and the raw event collection kept inside the
configured ``dynamic.max_events`` cap.
"""
from __future__ import annotations

import os
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lib import common as C  # noqa: E402
from lib import pipeline as PL  # noqa: E402
from lib.dynamic import common as DYN_COMMON  # noqa: E402
from lib.ios import run_ios_dynamic  # noqa: E402

DURATION_SECONDS = 10


@unittest.skipUnless(
    os.environ.get("SECAUDIT_IOS_DEVICE") == "1" and os.environ.get("SECAUDIT_IOS_IPA"),
    "iOS device smoke requires SECAUDIT_IOS_DEVICE=1 and SECAUDIT_IOS_IPA=<gadget .ipa path>",
)
class TestIosDeviceSmoke(unittest.TestCase):
    """Bounded live run of the iOS dynamic stage through the batch orchestrator.

    Only ever pointed at an app the operator is authorized to test; the
    pipeline itself must never see a client bundle through this test.
    """

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()
        self.ipa = Path(os.environ["SECAUDIT_IOS_IPA"])
        self.assertTrue(self.ipa.is_file(), f"missing .ipa: {self.ipa}")
        # Same contract the CLI enforces: only .ipa targets route through the
        # iOS dynamic stage; anything else fails here with a clear reason
        # instead of as a confusing spawn/attach error on the device.
        self.assertEqual(self.ipa.suffix.lower(), ".ipa",
                         f"SECAUDIT_IOS_IPA must point at a .ipa: {self.ipa}")

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_run_ios_dynamic_on_device(self):
        cfg = C.CONFIG
        spec = PL.stage_spec("dynamic")
        started = time.monotonic()
        entry = PL.batch_entry(spec, target=self.ipa, cfg=cfg,
                               artefact="dynamic/findings.json", started=started)
        self.assertIsNotNone(entry)
        # Same invocation shape the CLI's dynamic stage uses for .ipa targets:
        # the driver under the uniform batch contract, so run_manifest.json
        # records the stage exactly as a real run would.
        rc, _strict = PL.run_batch_stage(
            spec,
            cfg=cfg,
            strict=False,
            targets=[entry],
            run=lambda paths, _included: run_ios_dynamic(
                paths, duration=DURATION_SECONDS, cfg=cfg),
            rule=PL.DYNAMIC_RULE,
            started=started,
        )
        self.assertEqual(rc, 0, "iOS dynamic run failed; see the driver log above")

        wd = entry.workdir
        manifest = C.read_json(wd / "run_manifest.json") or {}
        stages = manifest.get("stages") if isinstance(manifest.get("stages"), dict) else {}
        dyn = stages.get("dynamic") or {}
        self.assertEqual(
            dyn.get("status"), "ok",
            f"dynamic stage not recorded ok: {dyn.get('status')!r} "
            f"({dyn.get('reason')!r})")

        findings_doc = C.read_json(wd / "dynamic" / "findings.json")
        self.assertIsInstance(
            findings_doc, dict, "dynamic/findings.json missing or not a JSON object")
        self.assertFalse(findings_doc.get("partial"),
                         "dynamic results were only partially persisted")
        self.assertIsInstance(findings_doc.get("findings"), list)
        # iOS persistence deliberately omits the Android-only coverage dicts:
        # an empty dict would read as "measured, nothing found" where the iOS
        # driver means "not measured".
        self.assertNotIn("process_coverage", findings_doc)
        self.assertNotIn("exercise_coverage", findings_doc)

        # Behavioral oracle, not an artefact-only pass: the session must have
        # attached and the agent must actually have executed on the device
        # (the bootstrap heartbeat proves the injected script ran).
        runtime = findings_doc.get("runtime") or {}
        self.assertIs(runtime.get("attached"), True, "session did not attach")
        self.assertIs(runtime.get("agent_loaded"), True, "agent did not load")

        events = C.read_json(wd / "dynamic" / "events.json")
        total_cap, _per_hook = DYN_COMMON.event_caps(cfg)
        self.assertIsInstance(events, list, "dynamic/events.json missing or not a list")
        self.assertLessEqual(
            len(events), total_cap,
            f"event collection exceeded dynamic.max_events ({total_cap})")
        self.assertTrue(events, "no hook events captured: the agent never executed")


if __name__ == "__main__":
    unittest.main()
