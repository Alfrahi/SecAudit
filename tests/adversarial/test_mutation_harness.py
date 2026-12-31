"""Always-on PR gate for the parser mutation campaign.

Covers, at a scale that adds seconds (not minutes) to the suite:

- mutation-generator determinism for a fixed seed and coverage of every
  operator family;
- every registered parser target run through a deterministic subset of
  mutations with all invariants enforced (exception contract, wall-clock
  budget, path escape, secret canaries, bounded output, honesty checks);
- the harness mechanics themselves (detectors fire on synthetic targets that
  violate each invariant; temp cleanup);
- the subprocess worker (resource limits, one mutation end to end);
- the campaign runner's plan determinism and honest summary;
- the fixed parser-failure contract that the first campaign run recorded
  (bounded zip readers translate archive-internal failures to ValueError).
"""
from __future__ import annotations

import json
import random
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUDIT_DIR = ROOT / "audit"
for _p in (str(ROOT), str(AUDIT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lib import common as C  # noqa: E402
from lib.ios import ipa as IPA  # noqa: E402

from tests.adversarial import campaign as CAMP  # noqa: E402
from tests.adversarial import harness as H  # noqa: E402
from tests.adversarial import mutations as MUT  # noqa: E402
from tests.adversarial import seeds  # noqa: E402
from tests.adversarial import worker as WORKER  # noqa: E402
from tests.adversarial import targets as TF  # noqa: E402
from tests.adversarial.targets import FAST_BUDGET_SEC, TARGETS, select_targets  # noqa: E402

# Deterministic per-target mutation indices for the PR gate: small, fixed, and
# stable across runs so a regression is always the same reproducible input.
FAST_INDICES = (0, 1, 2, 3, 4, 5)
FAST_SEED = "secaudit-pr-gate"


class TestMutationGenerator(unittest.TestCase):
    """Determinism and operator coverage of the mutation generator."""

    def test_same_seed_reproduces_identical_bytes(self):
        target = select_targets(names=["ipa.inspect_ipa"])[0]
        for index in FAST_INDICES:
            seed_id = f"{target.name}#{index}"
            first, _ = H.mutated_input(target, seed_id, FAST_SEED)
            second, _ = H.mutated_input(target, seed_id, FAST_SEED)
            self.assertEqual(first, second, f"non-deterministic input for {seed_id}")
            self.assertIsInstance(first, bytes)

    def test_different_seed_indices_differ(self):
        target = select_targets(names=["macho.parse_macho"])[0]
        outputs = {H.mutated_input(target, f"{target.name}#{i}", FAST_SEED)[0]
                   for i in range(24)}
        # A healthy operator mix cannot collapse 24 seeds onto one input.
        self.assertGreater(len(outputs), 12, "mutation generator produced too little variety")

    def test_every_op_is_reachable_and_deterministic(self):
        base = b"PK\x03\x04" + b"A" * 60 + b"PK\x01\x02" + b"B" * 40
        for index in range(400):
            seed_int = H.seed_int(f"op-coverage#{index}", FAST_SEED)
            out1 = MUT.mutated_bytes(base, random.Random(seed_int), zip_kind=True)
            out2 = MUT.mutated_bytes(base, random.Random(seed_int), zip_kind=True)
            self.assertEqual(out1, out2, f"op application not deterministic at index {index}")
        # Every registered operator applies cleanly when named directly.
        for name in MUT.ALL_OPS:
            rng = random.Random(H.seed_int(f"op-{name}", FAST_SEED))
            applied = MUT.mutate_bytes_input(base, rng, zip_kind=True, op_name=name)
            self.assertIsInstance(applied, bytes)

    def test_mutations_stay_bounded_in_size(self):
        for target in TARGETS:
            base = target.build_seed()
            for index in range(0, 60, 7):
                data, _ = H.mutated_input(target, f"{target.name}#{index}", FAST_SEED)
                self.assertLessEqual(
                    len(data), len(base) + 4096,
                    f"{target.name}#{index} mutation ballooned the input",
                )

    def test_json_doc_mutator_changes_type_and_stays_jsonable(self):
        doc = seeds.seed_osv_response_doc()
        for index in range(20):
            rng = random.Random(index)
            mutated = MUT.mutate_json_doc(doc, rng)
            json.dumps(mutated)  # must stay serialisable
            self.assertIsNot(mutated, doc, "mutator returned the original object")

    def test_zip_seed_sanity(self):
        """Zip-shaped seeds must be real archives so zip ops hit real headers."""
        for builder in (seeds.seed_apk_bytes, seeds.seed_aab_bytes, seeds.seed_ipa_bytes,
                        seeds.seed_dex_apk_bytes, seeds.seed_osv_db_zip_bytes):
            self.assertTrue(MUT.valid_zip(builder()), builder.__name__)

    def test_dotnet_il_seed_is_signal_bearing(self):
        # The dotnet_il seed promises mutations reach IL-body decoding and the
        # signal paths; that only holds while its MethodDef RVAs, row counts,
        # and delegate references are internally consistent.  Assert the
        # unparsed seed actually decodes and carries both signal kinds.
        from lib import xplat_dotnet_il as XDI

        result = XDI.extract_dotnet_semantics(seeds.seed_dotnet_il_bytes())
        self.assertEqual(result.state, "ok", result.reason)
        self.assertEqual(len(result.methods_recovered), 3)
        self.assertTrue(all(m.decoded for m in result.methods_recovered))
        self.assertEqual(
            sorted(s["kind"] for s in result.signals),
            ["cleartext_network_call", "tls_validation_bypass"],
        )

    def test_zip_ops_survive_truncated_headers(self):
        """Every zip op applies without raising even when a header signature
        sits at (or past) the buffer end - a truncated archive must never
        crash the mutator itself."""
        base = seeds.seed_ipa_bytes()
        # A CDH signature with nothing behind it, and an LFH cut mid-header.
        for hostile in (
            base + b"PK\x01\x02",
            base + b"PK\x01\x02\x14\x00",
            base[: base.find(b"PK\x01\x02") + 10],
            base[: base.find(b"PK\x03\x04") + 8],
            b"PK\x01\x02",
            b"PK\x03\x04",
        ):
            for name in MUT.ZIP_OPS:
                rng = random.Random(H.seed_int(f"trunc-{name}", FAST_SEED))
                applied = MUT.mutate_bytes_input(hostile, rng, zip_kind=True, op_name=name)
                self.assertIsInstance(applied, bytes, f"{name} crashed on {hostile[-12:]!r}")


class TestEveryParserFamilyConforms(unittest.TestCase):
    """Each registered target survives its deterministic mutation subset."""

    def test_all_targets_registered(self):
        names = [t.name for t in TARGETS]
        self.assertEqual(len(names), len(set(names)), "duplicate target registration")
        # The surfaces named in the campaign scope are all present.
        required_families = {"apk", "aab", "ipa", "axml", "dex", "elf",
                             "macho", "lz4", "xplat", "plugin", "json", "osv"}
        registered = set(TF.families())
        self.assertTrue(required_families.issubset(registered),
                        f"missing families: {required_families - registered}")

    def test_fast_subset_conforms_per_target(self):
        for target in TARGETS:
            for index in FAST_INDICES:
                with self.subTest(target=target.name, index=index):
                    outcome = H.run_in_process(
                        target,
                        seed_id=f"{target.name}#{index}",
                        campaign_seed=FAST_SEED,
                        index=index,
                        budget_sec=FAST_BUDGET_SEC,
                    )
                    self.assertTrue(
                        outcome.conforms,
                        f"{target.name}#{index}: {outcome.kind}: {outcome.detail}",
                    )


class _FakeTarget:
    """Minimal target-like object for harness-mechanics tests."""

    def __init__(self, *, invoke, allowed=(), check=None, canary_result=True,
                 bytes_result_cap=None, name="fake.target", family="fake",
                 input_name="input.bin", zip_kind=False):
        self.invoke = invoke
        self.allowed = allowed
        self.check = check
        self.canary_result = canary_result
        self.bytes_result_cap = bytes_result_cap
        self.name = name
        self.family = family
        self.input_name = input_name
        self.zip_kind = zip_kind
        self.json_doc = False

    def build_seed(self):
        # The KV canary rides along with no recognising context, mirroring a
        # mutation that destroyed the sink call around it.
        return f"plain text with {seeds.CANARY_KV} and no sink call".encode("utf-8")


def _run_fake(fake, tmp_root, index=0):
    return H.run_in_process(
        fake, seed_id=f"{fake.name}#{index}", campaign_seed="mechanics",
        index=index, budget_sec=5.0, watch_root=tmp_root,
    )


class TestHarnessMechanics(unittest.TestCase):
    """Each invariant detector fires on a synthetic violating target."""

    def test_exception_contract_detector(self):
        def boom(run):
            raise RuntimeError("archive-internal failure escaped")

        fake = _FakeTarget(invoke=boom)
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "exception_contract")
        self.assertIn("RuntimeError", outcome.detail)

    def test_allowed_exception_is_handled(self):
        def refuse(run):
            raise ValueError("bounded reader refusal")

        fake = _FakeTarget(invoke=refuse, allowed=(ValueError,))
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "handled")
        self.assertEqual(outcome.exception_type, "ValueError")

    def test_timeout_detector(self):
        def slow(run):
            time.sleep(0.6)

        fake = _FakeTarget(invoke=slow)
        with tempfile.TemporaryDirectory() as td:
            outcome = H.run_in_process(
                fake, seed_id="fake.target#0", campaign_seed="mechanics",
                index=0, budget_sec=0.1, watch_root=Path(td),
            )
        self.assertEqual(outcome.kind, "timeout")

    def test_path_escape_detector(self):
        def escape(run):
            # Write outside the sandbox but inside the watched campaign root.
            sibling = run.sandbox.parent / "escaped.txt"
            sibling.write_text("out of bounds")

        fake = _FakeTarget(invoke=escape)
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "path_escape")
        self.assertIn("escaped.txt", outcome.detail)

    def test_canary_modification_detector(self):
        def chew(run):
            canary = run.sandbox.parent / "canary.txt"
            canary.write_bytes(b"tampered")

        fake = _FakeTarget(invoke=chew)
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "canary.txt").write_bytes(b"pristine")
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "path_escape")

    def test_symlink_detector(self):
        def link_out(run):
            # Point the symlink outside the sandbox without writing anything
            # into the watched root, so only the symlink detector can fire.
            (run.sandbox / "link.bin").symlink_to("/dev/null")

        fake = _FakeTarget(invoke=link_out)
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "symlink_created")

    def test_secret_leak_detector_on_finding_shaped_result(self):
        def leaky(run):
            return {"findings": [{"evidence": f"token={seeds.CANARY_STRIPE}"}]}

        fake = _FakeTarget(invoke=leaky)
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "secret_leak")

    def test_destroyed_context_is_not_a_leak(self):
        """A canary whose recognising context the mutation destroyed may pass
        through raw - the redaction contract does not mask arbitrary strings."""
        def pass_through(run):
            # Echo the mutated input itself: whatever value survived the
            # mutation is emitted without any masking context around it.
            return {"evidence": run.data.decode("utf-8", errors="replace")}

        fake = _FakeTarget(invoke=pass_through)
        # Index 2 keeps the canary bytes intact while leaving no sink context
        # around them - the exact destroyed-context shape.
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td), index=2)
        self.assertEqual(outcome.kind, "ok")

    def test_unmasked_canary_beside_masked_context_is_a_leak(self):
        """The same value masked in one output occurrence but raw in another
        (the sink anchor around the raw one is intact) is a pipeline leak."""
        def leaky(run):
            return {
                "masked": f'cfg = {{ "client_secret": "{seeds.CANARY_KV}" }}',
                "raw": f'ed.putString("api_key", "{seeds.CANARY_KV}")',
            }

        fake = _FakeTarget(invoke=leaky)
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "secret_leak")

    def test_context_free_token_leak_fires_even_without_context(self):
        """Format-token canaries are masked anywhere; raw output is a leak."""
        def leaky(run):
            return {"evidence": seeds.CANARY_AWS}

        fake = _FakeTarget(invoke=leaky)
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "secret_leak")

    def test_log_capture_detects_leaks(self):
        def warn_leak(run):
            C.warn(f"scanning {seeds.CANARY_STRIPE}")

        fake = _FakeTarget(invoke=warn_leak)
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "secret_leak")

    def test_output_cap_detector(self):
        def big(run):
            return b"A" * 1000

        fake = _FakeTarget(invoke=big, bytes_result_cap=100)
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "output_cap")

    def test_honesty_check_detector(self):
        def lying_check(run, result):
            return "coverage claims complete despite malformed records"

        fake = _FakeTarget(invoke=lambda run: {"ok": True}, check=lying_check)
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        self.assertEqual(outcome.kind, "honesty_check")

    def test_sandbox_is_cleaned_after_run(self):
        fake = _FakeTarget(invoke=lambda run: None)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outcome = _run_fake(fake, root, index=3)
            self.assertTrue(outcome.conforms)
            self.assertFalse((root / "run-3").exists(), "sandbox survived the run")

    def test_harness_defect_is_never_read_as_conformance(self):
        def broken_check(run, result):
            raise KeyError("check itself exploded")

        fake = _FakeTarget(invoke=lambda run: {"ok": True}, check=broken_check)
        with tempfile.TemporaryDirectory() as td:
            outcome = _run_fake(fake, Path(td))
        # A defect inside the check path must surface as a harness error,
        # never as a conforming ok.
        self.assertEqual(outcome.kind, "harness_error")


class TestWorkerIsolation(unittest.TestCase):
    """The subprocess worker applies resource limits and reports one outcome."""

    def test_worker_end_to_end(self):
        payload = WORKER.run({
            "target": "native.parse_elf_bytes",
            "seed_id": "native.parse_elf_bytes#0",
            "campaign_seed": "worker-test",
            "index": 0,
            "budget_sec": 5.0,
        })
        self.assertEqual(payload["target"], "native.parse_elf_bytes")
        self.assertIn(payload["kind"], ("ok", "handled"))

    def test_worker_cli_runs_one_mutation_under_rlimits(self):
        # The limits must be installed in the worker child only — never in
        # the calling test process (an address-space cap here would starve
        # the rest of the suite).
        spec = json.dumps({
            "target": "crossplatform.lz4_decompress_block",
            "seed_id": "crossplatform.lz4_decompress_block#1",
            "campaign_seed": "worker-test",
            "index": 1,
            "budget_sec": 5.0,
        })
        proc = subprocess.run(
            [sys.executable, "-m", "tests.adversarial.worker",
             "--spec", spec, "--rlimit-as", str(1024 * 1024 * 1024)],
            capture_output=True, text=True, check=False,
            cwd=str(ROOT), timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertIn(payload["kind"], ("ok", "handled"))

    def test_worker_cli_rejects_bad_spec(self):
        proc = subprocess.run(
            [sys.executable, "-m", "tests.adversarial.worker", "--spec", "not-json"],
            capture_output=True, text=True, check=False,
            cwd=str(ROOT), timeout=60,
        )
        self.assertEqual(proc.returncode, 2)


class TestCampaignRunner(unittest.TestCase):
    """Plan determinism and the honest summary shape."""

    def test_seed_ids_are_stable(self):
        target = TARGETS[0]
        first = CAMP.seed_ids(target, 5)
        second = CAMP.seed_ids(target, 5)
        self.assertEqual(first, second)

    def test_small_in_process_plan_all_conforms(self):
        targets = select_targets(families=["elf", "macho", "lz4"])
        result = CAMP.run_plan(
            targets, per_target=4, campaign_seed="runner-test", isolate="none",
        )
        report = result.to_dict()
        self.assertEqual(report["total_mutations"], 4 * len(targets))
        self.assertEqual(report["violations"], 0)
        self.assertEqual(report["targets_run"], [t.name for t in targets])
        self.assertIn("family_wall_clock_sec", report)
        self.assertGreater(report["wall_clock_sec"], 0.0)

    def test_plan_is_deterministic_across_runs(self):
        targets = select_targets(families=["elf"])
        r1 = CAMP.run_plan(targets, per_target=3, campaign_seed="det", isolate="none")
        r2 = CAMP.run_plan(targets, per_target=3, campaign_seed="det", isolate="none")

        def strip(result):
            return [
                {k: v for k, v in o.items() if k != "duration_sec"}
                for o in result.outcomes
            ]

        self.assertEqual(strip(r1), strip(r2))

    def test_select_targets_validates_filters(self):
        with self.assertRaises(ValueError):
            select_targets(families=["nonexistent-family"])
        with self.assertRaises(ValueError):
            select_targets(names=["no.such.target"])
        self.assertEqual(len(select_targets(families=["ipa"])), 1)
        self.assertEqual(len(select_targets(names=["ipa.inspect_ipa"])), 1)

    def test_violations_are_honest_in_summary(self):
        """A synthetic failing target shows up as a violation, not a clean run."""
        targets = select_targets(families=["elf"])
        # ZeroDivisionError from a parser body is an exception-contract
        # violation: the parser must degrade, not raise arbitrary types.
        fake = _FakeTarget(invoke=lambda run: 1 / 0, name="fake.zero", family="fake")
        result = CAMP.run_plan(
            [targets[0], fake], per_target=2, campaign_seed="violation-test",
            isolate="none",
        )
        report = result.to_dict()
        self.assertEqual(report["violations"], 2)
        kinds = {o["kind"] for o in report["outcome_details"]}
        self.assertEqual(kinds, {"exception_contract"})


class TestRecordedParserContract(unittest.TestCase):
    """The failure contract the first campaign run recorded for zip readers.

    A structurally valid archive can carry an unreadable member (unsupported
    compression, encrypted/patched flag bits, lying sizes).  The bounded
    readers translate every member-level failure to their documented
    ValueError; only a file that is not an archive at all surfaces as
    zipfile.BadZipFile.
    """

    @staticmethod
    def _zip_with(*, method: int | None = None, flag: int | None = None,
                  comp_size: int | None = None, name_len: int | None = None,
                  base: bytes | None = None, all_entries: bool = False) -> bytes:
        import io
        import struct

        if base is None:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("Payload/App.app/Info.plist", b"payload-bytes")
            base = buf.getvalue()
        raw = bytearray(base)
        cdhs = [i for i in range(len(raw) - 4) if raw[i:i + 4] == b"PK\x01\x02"] \
            if all_entries else [raw.find(b"PK\x01\x02")]
        for cdh in cdhs:
            if method is not None:
                struct.pack_into("<H", raw, cdh + 10, method)
            if flag is not None:
                struct.pack_into("<H", raw, cdh + 8, flag)
            if comp_size is not None:
                struct.pack_into("<I", raw, cdh + 20, comp_size)
            if name_len is not None:
                struct.pack_into("<H", raw, cdh + 28, name_len)
        return bytes(raw)

    def test_ipa_member_unsupported_method_raises_valueerror(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.ipa"
            p.write_bytes(self._zip_with(
                method=1, base=seeds.seed_ipa_bytes(), all_entries=True))
            with self.assertRaises(ValueError):
                IPA.inspect_ipa(p)

    def test_ipa_member_encrypted_flag_raises_valueerror(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.ipa"
            p.write_bytes(self._zip_with(
                flag=0x0001, base=seeds.seed_ipa_bytes(), all_entries=True))
            with self.assertRaises(ValueError):
                IPA.inspect_ipa(p)

    def test_ipa_member_lying_size_raises_valueerror(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.ipa"
            p.write_bytes(self._zip_with(
                comp_size=4, base=seeds.seed_ipa_bytes(), all_entries=True))
            with self.assertRaises(ValueError):
                IPA.inspect_ipa(p)

    def test_ipa_container_unsupported_version_raises_valueerror(self):
        import struct

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.ipa"
            raw = bytearray(self._zip_with())
            cdh = raw.find(b"PK\x01\x02")
            struct.pack_into("<H", raw, cdh + 6, 255)  # version needed 25.5
            p.write_bytes(bytes(raw))
            with self.assertRaises(ValueError):
                IPA.inspect_ipa(p)

    def test_ipa_corrupt_info_plist_raises_valueerror(self):
        """A structurally valid archive carrying an unparseable manifest is
        malformed input (ValueError), not a plist-decoder traceback."""
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("Payload/App.app/Info.plist", b"\xd0\xcf truncated binary plist")
            zf.writestr("Payload/App.app/App", seeds._minimal_macho64())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.ipa"
            p.write_bytes(buf.getvalue())
            with self.assertRaises(ValueError) as ctx:
                IPA.inspect_ipa(p)
            self.assertIn("not a readable property list", str(ctx.exception))

    def test_ipa_cyclic_info_plist_raises_valueerror(self):
        """A self-referential binary plist manifest is malformed input.

        The object table holds one array that references itself, so the
        decoded graph is cyclic; inspection must refuse it with the
        documented ValueError instead of expanding it downstream.
        """
        import io
        import zipfile

        cyclic = bytes.fromhex(
            "62706c6973743030"  # bplist00
            "a100"              # object 0: array referencing object 0
            "08"                # offset table: object 0 at byte 8
            "000000000000"      # trailer: unused
            "01"                # trailer: offset-int size
            "01"                # trailer: object-ref size
            "0000000000000001"  # trailer: object count
            "0000000000000000"  # trailer: top object
            "000000000000000a"  # trailer: offset-table start
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("Payload/App.app/Info.plist", cyclic)
            zf.writestr("Payload/App.app/App", seeds._minimal_macho64())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.ipa"
            p.write_bytes(buf.getvalue())
            with self.assertRaises(ValueError) as ctx:
                IPA.inspect_ipa(p)
            self.assertIn("not a readable property list", str(ctx.exception))

    def test_ipa_non_dict_info_plist_raises_valueerror(self):
        """A plist whose root is an array (valid plist, wrong shape) is
        rejected with the inspection failure contract, not a KeyError."""
        import io
        import plistlib
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("Payload/App.app/Info.plist", plistlib.dumps(["not", "a", "dict"]))
            zf.writestr("Payload/App.app/App", seeds._minimal_macho64())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.ipa"
            p.write_bytes(buf.getvalue())
            with self.assertRaises(ValueError) as ctx:
                IPA.inspect_ipa(p)
            self.assertIn("root must be a dictionary", str(ctx.exception))

    def test_aab_container_unsupported_version_raises_valueerror(self):
        import struct

        from lib import aab as AAB

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.aab"
            raw = bytearray(seeds.seed_aab_bytes())
            cdh = raw.find(b"PK\x01\x02")
            struct.pack_into("<H", raw, cdh + 6, 255)  # version needed 25.5
            p.write_bytes(bytes(raw))
            with self.assertRaises(ValueError):
                AAB.extract_aab(p, Path(td) / "out", cfg={})

    def test_ipa_not_an_archive_still_raises_badzipfile(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.ipa"
            p.write_bytes(b"definitely not a zip")
            with self.assertRaises(IPA.zipfile.BadZipFile):
                IPA.inspect_ipa(p)

    def test_ipa_is_ipa_detection_survives_hostile_archives(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.ipa"
            p.write_bytes(self._zip_with(
                method=1, base=seeds.seed_ipa_bytes(), all_entries=True))
            self.assertTrue(IPA.is_ipa(p))  # suffix match, never a traceback
            p.write_bytes(b"garbage")
            self.assertTrue(IPA.is_ipa(p))
            # A non-.ipa path that does not exist is not an IPA.
            self.assertFalse(IPA.is_ipa(Path(td) / "absent.txt"))

    def test_aab_member_failures_raise_valueerror(self):
        from lib import aab as AAB

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.aab"
            p.write_bytes(self._zip_with(
                method=1, base=seeds.seed_aab_bytes(), all_entries=True))
            with self.assertRaises(ValueError):
                AAB.extract_aab(p, Path(td) / "out", cfg={})

    def test_fingerprint_dex_degrades_to_truncated_coverage(self):
        from lib import sbom as SB

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.apk"
            p.write_bytes(self._zip_with(
                flag=0x0001, base=seeds.seed_dex_apk_bytes()))
            deps, coverage = SB.fingerprint_dex(p, cfg={})
            self.assertEqual(deps, [])
            self.assertTrue(coverage["truncated"])
            self.assertTrue(str(coverage["reason"]))

    def test_fingerprint_dex_container_version_degrades(self):
        import struct

        from lib import sbom as SB

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.apk"
            raw = bytearray(self._zip_with())
            cdh = raw.find(b"PK\x01\x02")
            struct.pack_into("<H", raw, cdh + 6, 255)
            p.write_bytes(bytes(raw))
            deps, coverage = SB.fingerprint_dex(p, cfg={})
            self.assertEqual(deps, [])
            self.assertTrue(coverage["truncated"])

    def test_fingerprint_ipa_degrades_to_truncated_coverage(self):
        import io
        import plistlib

        from lib import sbom as SB

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("Payload/App.app/Info.plist", plistlib.dumps(
                {"CFBundleExecutable": "App", "CFBundleIdentifier": "com.t.a"},
                fmt=plistlib.FMT_BINARY))
            zf.writestr("Payload/App.app/Frameworks/Fw.framework/Info.plist", plistlib.dumps(
                {"CFBundleIdentifier": "com.t.fw"}, fmt=plistlib.FMT_BINARY))
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.ipa"
            p.write_bytes(self._zip_with(method=1, base=buf.getvalue(), all_entries=True))
            deps, coverage = SB.fingerprint_ipa(p, cfg={})
            self.assertTrue(coverage["truncated"])
            self.assertTrue(str(coverage["reason"]))

    def test_osv_db_unreadable_zip_records_invalid_health(self):
        from lib import osv as OSV

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "db.zip"
            p.write_bytes(self._zip_with(
                method=1, base=seeds.seed_osv_db_zip_bytes(), all_entries=True))
            stats: dict = {}
            findings = OSV.query_offline_db([seeds.seed_dependency()], p, stats=stats)
            self.assertEqual(findings, [])
            self.assertEqual(stats["db_health"]["status"], "invalid")

    def test_osv_parse_results_survives_type_confusion(self):
        from lib import osv as OSV

        hostile = [
            {"results": 3.5},
            {"results": [{"vulns": 17}]},
            {"results": [{"vulns": [{"id": "X", "aliases": 5, "references": 9,
                                     "severity": "high", "database_specific": {"severity": 3}}]}]},
            {"results": {"not": "a list"}},
            {"results": [None, 7, "str", {"vulns": [None, 3, {"id": ""}]}]},
        ]
        for doc in hostile:
            findings = OSV.parse_osv_results(doc, [seeds.seed_dependency()])
            self.assertIsInstance(findings, list)
            for finding in findings:
                self.assertIn(finding["severity"],
                              ("critical", "high", "medium", "low"))

    def test_redaction_survives_corrupted_sink_calls(self):
        """The corrupted sink shape the mutation campaign produced is masked."""
        corrupted = f'ed.putString("api_key"api_key", "{seeds.CANARY_KV}")'
        out = C.redact(corrupted)
        self.assertNotIn(seeds.CANARY_KV, out)
        self.assertIn("[REDACTED]", out)
        # Well-formed non-secret writes stay untouched (no over-masking).
        benign = 'ed.putString("display_name", "not a secret")'
        self.assertEqual(C.redact(benign), benign)


if __name__ == "__main__":
    unittest.main()
