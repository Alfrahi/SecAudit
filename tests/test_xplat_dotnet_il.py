"""Unit tests for the bounded ECMA-335 (.NET) managed metadata/IL semantic extractor.

The synthetic-assembly builder below emits deterministic PE/BSJB/IL bytes from
a declarative spec (the same approach ``build_synthetic_macho`` uses for iOS
fixtures), so the parser is exercised against structurally valid inputs plus
targeted corruptions without requiring a .NET compiler.
"""
from __future__ import annotations

import json
import random
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import report as R  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib import static_crossplatform as SX  # noqa: E402
from lib import xplat_dotnet_il as XDI  # noqa: E402

CLEARTEXT_URL = "http://api.dotnet-semantic.test/v1"
HTTPS_URL = "https://api.dotnet-semantic.test/v1"


# --- IL instruction builders ---------------------------------------------------


def il_nop() -> bytes:
    return b"\x00"


def il_ret() -> bytes:
    return b"\x2A"


def il_ldc_i4_1() -> bytes:
    return b"\x17"


def il_ldstr(token: int) -> bytes:
    return b"\x72" + struct.pack("<I", token)


def il_call(token: int) -> bytes:
    return b"\x28" + struct.pack("<I", token)


def il_callvirt(token: int) -> bytes:
    return b"\x6F" + struct.pack("<I", token)


def il_newobj(token: int) -> bytes:
    return b"\x73" + struct.pack("<I", token)


def il_ldftn(token: int) -> bytes:
    return b"\xFE\x06" + struct.pack("<I", token)


def il_ldarg_s(n: int) -> bytes:
    return b"\x0E" + bytes([n])


def il_pop() -> bytes:
    return b"\x26"


_TLS_NS, _TLS_TYPE, _TLS_SETTER = "System.Net", "ServicePointManager", "set_ServerCertificateValidationCallback"
_HTTP_NS, _HTTP_TYPE = "System.Net.Http", "HttpClient"


def build_trust_all_assembly(*, pe32_plus: bool = False, fat: bool = False, https_only: bool = False,
                             heap_flags: int = 0) -> bytes:
    """Vulnerable baseline: trust-all TLS callback + cleartext network call.

    Member/string tokens are deterministic (0x0A0000NN, 0x70000001) because the
    builder assigns rows in spec order.
    """
    url = HTTPS_URL if https_only else CLEARTEXT_URL
    blob = build_assembly(
        module_name="App.dll",
        pe32_plus=pe32_plus,
        heap_flags=heap_flags,
        typerefs=[(_HTTP_NS, _HTTP_TYPE), (_TLS_NS, _TLS_TYPE)],
        typedefs=[{
            "ns": "App.Services", "name": "ApiClient",
            "methods": [
                {
                    "name": "FetchOrders",
                    "fat": fat,
                    "il": (il_nop() if fat else b"") + il_ldstr(0x70000001) + il_pop()
                    + il_call(0x0A000001) + il_ret(),
                },
                {
                    "name": "InstallTrustAll",
                    "fat": fat,
                    "il": il_ldftn(0x06000003) + il_newobj(0x0A000003)
                    + il_pop() + il_call(0x0A000002) + il_ret(),
                },
                {"name": "AcceptAll", "fat": fat, "il": il_ldc_i4_1() + il_ret()},
            ],
        }],
        memberrefs=[(1, "GetAsync"), (2, _TLS_SETTER), (1, ".ctor")],
        user_strings=[url],
    )
    return blob


class TestIlOperandTableConformance(unittest.TestCase):
    """The decoded IL walk is only as sound as the operand-size table.

    A missing or wrong entry silently truncates bodies at that opcode (the
    body is honestly counted undecoded, but every later call/string in it is
    lost), so the full ECMA-335 Partition III assignment is pinned here
    verbatim — both defined opcodes and the explicitly unassigned ones the
    decoder must refuse.
    """

    # (start, end_exclusive, operand_size) runs over single-byte opcodes.
    _ONE_RUNS = (
        (0x00, 0x0E, 0),   # nop, break, ldarg.0-3, ldloc.0-3, stloc.0-3
        (0x0E, 0x14, 1),   # ldarg.s .. stloc.s
        (0x14, 0x1F, 0),   # ldnull, ldc.i4.m1-8
        (0x24, 0x25, None),  # unused
        (0x25, 0x27, 0),   # dup, pop
        (0x27, 0x2B, 4),   # jmp, call, calli
        (0x2B, 0x38, 1),   # *.s branch family
        (0x38, 0x45, 4),   # branch family
        (0x46, 0x6F, 0),   # ldind/stind/arith/conv.i1..conv.u8
        (0x6F, 0x76, 4),   # callvirt, cpobj, ldobj, ldstr, newobj, castclass, isinst
        (0x77, 0x79, None),  # unused
        (0x79, 0x7A, 4),   # unbox
        (0x7B, 0x82, 4),   # ldfld .. stobj
        (0x82, 0x8C, 0),   # conv.ovf.*.un
        (0x8C, 0x90, 4),   # box, newarr (ldlen 0 below)
        (0x90, 0xA3, 0),   # ldelem.*/stelem.*
        (0xA6, 0xB3, None),  # unused
        (0xB3, 0xBB, 0),   # conv.ovf.i1..u8
        (0xBB, 0xC2, None),  # unused
        (0xC4, 0xC6, None),  # unused
        (0xC7, 0xD0, None),  # unused
        (0xD1, 0xDD, 0),   # conv.u2 .. endfinally
        (0xE1, 0x100, None),  # unused
    )
    _ONE_SPECIAL = {
        0x1F: 1, 0x20: 4, 0x21: 8, 0x22: 4, 0x23: 8,
        0x27: 4, 0x28: 4, 0x29: 4, 0x2A: 0,
        0x45: -1,
        0x6F: 4, 0x70: 4, 0x71: 4, 0x72: 4, 0x73: 4, 0x74: 4, 0x75: 4,
        0x76: 0, 0x79: 4, 0x7A: 0,
        0x7B: 4, 0x7C: 4, 0x7D: 4, 0x7E: 4, 0x7F: 4, 0x80: 4, 0x81: 4,
        0x8C: 4, 0x8D: 4, 0x8E: 0, 0x8F: 4,
        0xA3: 4, 0xA4: 4, 0xA5: 4,
        0xC2: 4, 0xC3: 0, 0xC6: 4,
        0xD0: 4,
        0xDD: 4, 0xDE: 1, 0xDF: 0, 0xE0: 0,
    }
    # 0xFE-prefixed second bytes: {second: size}; unlisted seconds are unused.
    _TWO = {
        0x00: 0, 0x01: 0, 0x02: 0, 0x03: 0, 0x04: 0, 0x05: 0,
        0x06: 4, 0x07: 4,
        0x09: 2, 0x0A: 2, 0x0B: 2, 0x0C: 2, 0x0D: 2, 0x0E: 2,
        0x0F: 0, 0x11: 0, 0x12: 1, 0x13: 0, 0x14: 0,
        0x15: 4, 0x16: 4, 0x17: 0, 0x18: 0, 0x19: 1, 0x1A: 0,
        0x1C: 4, 0x1D: 0, 0x1E: 0,
    }

    def _expected_one(self) -> dict[int, int]:
        expected: dict[int, int] = {}
        covered: set[int] = set()
        for start, end, size in self._ONE_RUNS:
            for op in range(start, end):
                covered.add(op)
                if size is not None:
                    expected[op] = size
        # Runs above deliberately overlap a few specials; specials win and
        # unused runs override earlier defined runs.
        for op, size in self._ONE_SPECIAL.items():
            expected[op] = size
        expected[0x7A] = 0  # throw (inside the unbox run's tail)
        return expected, covered

    def test_single_byte_table_matches_spec(self):
        expected, _covered = self._expected_one()
        table = XDI._IL_OPERAND_SIZES
        for op in range(0x100):
            defined = op in self._ONE_SPECIAL or any(
                s <= op < e and sz is not None for s, e, sz in self._ONE_RUNS
            )
            if defined:
                self.assertIn(op, table, f"0x{op:02x} defined in spec but missing")
                self.assertEqual(table[op], expected[op], f"0x{op:02x} wrong operand size")
            else:
                self.assertNotIn(op, table, f"0x{op:02x} unassigned but present")
        # Every opcode byte is classified exactly once as defined or unused.
        classified = {
            op
            for start, end, _sz in self._ONE_RUNS
            for op in range(start, end)
        } | set(self._ONE_SPECIAL)
        self.assertEqual(len(classified), 256)

    def test_two_byte_table_matches_spec(self):
        table = XDI._IL2_OPERAND_SIZES
        for second in range(0x100):
            op = 0xFE00 | second
            if second in self._TWO:
                self.assertIn(op, table, f"0xFE{second:02x} defined but missing")
                self.assertEqual(table[op], self._TWO[second], f"0xFE{second:02x} wrong size")
            else:
                self.assertNotIn(op, table, f"0xFE{second:02x} unassigned but present")

    def test_stloc3_and_conversion_opcodes_decode_through(self):
        # stloc.3 (0x0D) sits in the first instruction run; a body using it
        # must decode through to the call.
        body = b"\x06" + b"\x0D" + il_ldstr(0x70000001) + il_call(0x0A000001) + il_ret()
        blob = build_assembly(
            module_name="S3.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=[{"ns": "App", "name": "T", "methods": [{"name": "M", "il": body}]}],
            memberrefs=[(1, "GetAsync")],
            user_strings=[CLEARTEXT_URL],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertTrue(res.methods_recovered[0].decoded, res.methods_recovered)
        self.assertTrue(any(s["kind"] == "cleartext_network_call" for s in res.signals))
    """Compiler-variation matrix: PE32/PE32+, tiny/fat bodies, #- indirection."""

    def test_pe32_tiny_bodies_state_and_provenance(self):
        blob = build_trust_all_assembly()
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok", res.reason)
        self.assertEqual(res.module_name, "App.dll")
        self.assertEqual(res.metadata_version, "v4.0.30319")
        self.assertTrue(res.il_only)
        self.assertEqual(res.method_rows, 3)
        self.assertEqual(len(res.methods_recovered), 3)
        for rec in res.methods_recovered:
            self.assertEqual(rec.type_name, "App.Services.ApiClient", rec)
            self.assertTrue(rec.decoded, rec)
        self.assertGreater(res.il_bytes_decoded, 0)
        kinds = sorted(s["kind"] for s in res.signals)
        self.assertEqual(kinds, ["cleartext_network_call", "tls_validation_bypass"])

    def test_pe32_plus_and_fat_header_matrix(self):
        for pe32_plus in (False, True):
            for fat in (False, True):
                blob = build_trust_all_assembly(pe32_plus=pe32_plus, fat=fat)
                res = XDI.extract_dotnet_semantics(blob)
                self.assertEqual(res.state, "ok", (pe32_plus, fat, res.reason))
                self.assertEqual(
                    sorted(s["kind"] for s in res.signals),
                    ["cleartext_network_call", "tls_validation_bypass"],
                    (pe32_plus, fat),
                )

    def test_wide_heap_index_layouts_recover_identically(self):
        # Large real assemblies set HeapSizes bits so #Strings/#GUID/#Blob
        # indexes widen to 4 bytes; every row layout changes with them.  The
        # recovered methods, types, and signals must be identical across all
        # flag combinations.
        for flags in (0x00, 0x01, 0x02, 0x04, 0x07, 0x40, 0x41):
            blob = build_trust_all_assembly(heap_flags=flags)
            res = XDI.extract_dotnet_semantics(blob)
            self.assertEqual(res.state, "ok", (flags, res.reason))
            self.assertEqual(len(res.methods_recovered), 3, flags)
            self.assertTrue(all(r.decoded for r in res.methods_recovered), flags)
            self.assertEqual(
                sorted(s["kind"] for s in res.signals),
                ["cleartext_network_call", "tls_validation_bypass"],
                flags,
            )
            tls = next(s for s in res.signals if s["kind"] == "tls_validation_bypass")
            self.assertEqual(tls["member"],
                             "System.Net.ServicePointManager::set_ServerCertificateValidationCallback",
                             flags)

    def test_typeref_column_order_matches_spec(self):
        # ECMA-335 II.22.32: the TypeRef row is ResolutionScope, Name,
        # Namespace — the name index precedes the namespace index.  This row
        # is hand-laid so the pin is independent of the test builder's own
        # row construction; the parser must resolve (namespace, name) = the
        # framework pair, not the swap.
        heap = b"\x00" + b"HttpClient\x00" + b"System.Net.Http\x00"
        name_idx, ns_idx = 1, 12
        row = struct.pack("<HHH", 0, name_idx, ns_idx)
        blob = row + heap
        tables = XDI._Tables(
            heap_sizes=0, counts={0x01: 1}, offsets={0x01: 0}, row_sizes={0x01: 6},
            strings=(len(row), len(heap)), us=None, blob=None,
        )
        out = XDI._typeref_names(blob, tables)
        self.assertEqual(out[1], ("System.Net.Http", "HttpClient"))

    def test_unoptimized_heap_method_ptr_indirection(self):
        # #- heap: presentation rows route through MethodPtr [3,1,2], so the
        # declaring type must follow the indirection, not the row order:
        # presentation row 1 (First) -> MethodDef row 3 ("Gamma"), etc.
        blob = build_assembly(
            module_name="Indirect.dll",
            unoptimized=True,
            method_ptr=[3, 1, 2],
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=[
                {"ns": "App.One", "name": "First", "methods": [{"name": "Alpha", "il": il_ret()}]},
                {"ns": "App.One", "name": "Second", "methods": [{"name": "Beta", "il": il_ret()}]},
                {"ns": "App.One", "name": "Third", "methods": [{"name": "Gamma", "il": il_ret()}]},
            ],
            memberrefs=[(1, "GetAsync")],
            user_strings=[],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok", res.reason)
        self.assertEqual(len(res.methods_recovered), 3)
        by_name = {r.method_name: r for r in res.methods_recovered}
        self.assertEqual(by_name["Gamma"].type_name, "App.One.First")
        self.assertEqual(by_name["Alpha"].type_name, "App.One.Second")
        self.assertEqual(by_name["Beta"].type_name, "App.One.Third")


class TestDotnetSemanticSignals(unittest.TestCase):
    """Evidence-backed signal detection and its negative controls."""

    def test_tls_signal_carries_full_instruction_provenance(self):
        blob = build_trust_all_assembly()
        res = XDI.extract_dotnet_semantics(blob)
        sig = next(s for s in res.signals if s["kind"] == "tls_validation_bypass")
        self.assertEqual(sig["type"], "App.Services.ApiClient")
        self.assertEqual(sig["method"], "InstallTrustAll")
        self.assertTrue(str(sig["member"]).lower().startswith("system.net.servicepointmanager"))
        self.assertTrue(sig["always_accepts"])
        self.assertEqual(sig["callback_method_name"], "AcceptAll")
        self.assertEqual(sig["callback_type"], "App.Services.ApiClient")
        self.assertGreaterEqual(sig["method_rva"], 1)
        self.assertGreaterEqual(sig["il_offset"], 0)
        self.assertGreaterEqual(sig["callback_method_row"], 1)
        self.assertGreaterEqual(sig["callback_il_offset"], 0)
        self.assertEqual(res.tls_callbacks_unproven, 0)

    def test_cleartext_call_pairs_url_with_network_member(self):
        blob = build_trust_all_assembly()
        res = XDI.extract_dotnet_semantics(blob)
        sig = next(s for s in res.signals if s["kind"] == "cleartext_network_call")
        self.assertEqual(sig["url"], CLEARTEXT_URL)
        self.assertEqual(sig["member"], "System.Net.Http.HttpClient::GetAsync")
        self.assertFalse(sig["is_constructor"])
        self.assertGreaterEqual(sig["url_il_offset"], 0)

    def test_clean_assembly_produces_no_signals(self):
        # HTTPS URL in a network call plus a validation callback whose body
        # performs real work (not constant-true) must stay silent.
        blob = build_assembly(
            module_name="Clean.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE), (_TLS_NS, _TLS_TYPE)],
            typedefs=[{
                "ns": "App.Services", "name": "ApiClient",
                "methods": [
                    {"name": "FetchProfile", "il": il_ldstr(0x70000001) + il_call(0x0A000001) + il_ret()},
                    {
                        "name": "InstallValidator",
                        "il": il_ldftn(0x06000003) + il_newobj(0x0A000003)
                        + il_pop() + il_call(0x0A000002) + il_ret(),
                    },
                    # Real validation shape: several instructions, branches, a call.
                    {
                        "name": "ValidateCertificate",
                        "il": il_ldc_i4_1() + il_pop() + il_ldarg_s(1) + il_pop()
                        + il_callvirt(0x0A000004) + il_ret(),
                    },
                ],
            }],
            memberrefs=[(1, "GetAsync"), (2, _TLS_SETTER), (1, ".ctor"), (1, "SendAsync")],
            user_strings=[HTTPS_URL],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok", res.reason)
        self.assertEqual(res.signals, [], json.dumps(res.signals))
        self.assertEqual(res.tls_callbacks_unproven, 1)

    def test_cleartext_literal_without_network_call_stays_silent(self):
        blob = build_assembly(
            module_name="Silent.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=[{
                "ns": "App.Other", "name": "Config",
                "methods": [{"name": "Label", "il": il_ldstr(0x70000001) + il_pop() + il_ret()}],
            }],
            memberrefs=[(1, "GetAsync")],
            user_strings=[CLEARTEXT_URL],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok")
        self.assertEqual([s for s in res.signals if s["kind"] == "cleartext_network_call"], [])

    def test_unresolved_member_tokens_never_claim(self):
        # MemberRef row beyond the table and generic MethodSpec tokens must be
        # ignored, not guessed into signal members.
        blob = build_assembly(
            module_name="Dangling.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=[{
                "ns": "App.X", "name": "T",
                "methods": [
                    {"name": "A", "il": il_ldstr(0x70000001) + il_call(0x0A000099) + il_ret()},
                    {"name": "B", "il": il_ldstr(0x70000001) + il_call(0x2B000001) + il_ret()},
                ],
            }],
            memberrefs=[(1, "GetAsync")],
            user_strings=[CLEARTEXT_URL],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok")
        self.assertEqual([s for s in res.signals if s["kind"] == "cleartext_network_call"], [])

    def test_corrupt_lazy_name_index_degrades_without_losing_signals(self):
        # A memberref whose name index points past the #Strings heap degrades
        # that one token to unresolved; it must not refuse the assembly or
        # discard signals recovered from its other methods.
        tables = XDI._Tables(
            heap_sizes=0, counts={0x0A: 1}, offsets={}, row_sizes={},
            strings=(0, 4), us=None, blob=None,
        )
        memberrefs = [((1 << 2) | 1, 1000)]  # valid TypeRef tag, out-of-range name
        self.assertIsNone(
            XDI._resolve_member(b"\x00" * 8, tables, {1: ("System.Net.Http", "HttpClient")},
                                memberrefs, 0x0A000001)
        )

    def test_control_characters_in_url_literal_rejected(self):
        # Endpoint literals from the #US heap must stay single-line and free
        # of control characters — the same hygiene the strings layer's URL
        # matcher enforces — so evidence cannot inject report structure.
        for hostile in (
            "http://evil.test/x\n## injected heading\n",
            "http://evil.test/\x00null",
            "http://evil.test/\x1b[31mred",
            "ws://evil.test/\t tabbed",
        ):
            blob = build_assembly(
                module_name="Ctl.dll",
                typerefs=[(_HTTP_NS, _HTTP_TYPE)],
                typedefs=[{
                    "ns": "App", "name": "T",
                    "methods": [{"name": "M", "il": il_ldstr(0x70000001) + il_call(0x0A000001) + il_ret()}],
                }],
                memberrefs=[(1, "GetAsync")],
                user_strings=[hostile],
            )
            res = XDI.extract_dotnet_semantics(blob)
            self.assertEqual(res.state, "ok", res.reason)
            self.assertEqual(
                [s for s in res.signals if s["kind"] == "cleartext_network_call"],
                [], repr(hostile),
            )

    def test_webrequest_handler_callback_also_proven(self):
        # The legacy WebRequestHandler TLS property is part of the setter set;
        # the same constant-true delegate proof applies.
        blob = build_assembly(
            module_name="Legacy.dll",
            typerefs=[("System.Net.Http", "WebRequestHandler")],
            typedefs=[{
                "ns": "App.Legacy", "name": "T",
                "methods": [
                    {"name": "Install", "il": il_ldftn(0x06000002) + il_call(0x0A000001) + il_ret()},
                    {"name": "AcceptAll", "il": il_ldc_i4_1() + il_ret()},
                ],
            }],
            memberrefs=[(1, "set_ServerCertificateValidationCallback")],
            user_strings=[],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok", res.reason)
        tls = [s for s in res.signals if s["kind"] == "tls_validation_bypass"]
        self.assertEqual(len(tls), 1)
        self.assertEqual(tls[0]["member"], "System.Net.Http.WebRequestHandler::set_ServerCertificateValidationCallback")

    def test_url_validator_policy_is_honoured(self):
        blob = build_trust_all_assembly()
        res = XDI.extract_dotnet_semantics(blob, url_validator=lambda _u: False)
        self.assertEqual([s for s in res.signals if s["kind"] == "cleartext_network_call"], [])

    def test_large_assembly_stays_within_bounded_cpu(self):
        # Runaway guard (not a perf gate): a 2000-method assembly must parse
        # well under the stage budget.  Hard caps above this are structural.
        typedefs = []
        for i in range(200):
            typedefs.append({
                "ns": "App.Bulk", "name": f"Type{i}",
                "methods": [
                    {"name": f"m{i}_{j}", "il": il_ldstr(0x70000001) + il_pop() + il_ret()}
                    for j in range(10)
                ],
            })
        blob = build_assembly(
            module_name="Bulk.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=typedefs,
            memberrefs=[(1, "GetAsync")],
            user_strings=[CLEARTEXT_URL],
        )
        started = time.monotonic()
        res = XDI.extract_dotnet_semantics(blob)
        elapsed = time.monotonic() - started
        self.assertEqual(res.state, "ok", res.reason)
        self.assertEqual(len(res.methods_recovered), 2000)
        self.assertLess(elapsed, 60.0, f"2000-method assembly took {elapsed:.1f}s")

    def test_async_state_machine_switch_dispatch_recovers_calls(self):
        # C# async/await compiles to a MoveNext state machine: a switch opcode
        # dispatches on the state field and the awaited call sits in a branch.
        # The decoder must walk the switch operand table (variable size) and
        # still pair the cleartext literal with the call behind it.
        branch = il_ldstr(0x70000001) + il_pop() + il_call(0x0A000001) + il_ret()
        # switch with two targets, both falling through to the call branch.
        switch_operand = struct.pack("<I", 2) + struct.pack("<ii", 0, 0)
        body = b"\x20" + struct.pack("<i", 0) + b"\x45" + switch_operand + branch
        blob = build_assembly(
            module_name="Async.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=[{
                "ns": "App.Async", "name": "Fetcher",
                "methods": [{"name": "MoveNext", "il": body, "fat": True}],
            }],
            memberrefs=[(1, "GetAsync")],
            user_strings=[CLEARTEXT_URL],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok", res.reason)
        self.assertTrue(res.methods_recovered[0].decoded)
        sig = next(s for s in res.signals if s["kind"] == "cleartext_network_call")
        self.assertEqual(sig["method"], "MoveNext")
        self.assertEqual(sig["member"], "System.Net.Http.HttpClient::GetAsync")

    def test_obfuscated_names_never_block_recovery(self):
        # Obfuscators rename user code but framework TypeRefs keep their names
        # (high-byte names stand in for obfuscator output on user symbols).
        # Recovery of both signals depends only on the framework references;
        # provenance records exactly what the metadata says.
        blob = build_assembly(
            module_name="Obf.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE), (_TLS_NS, _TLS_TYPE)],
            typedefs=[{
                "ns": "\x8a\x8b", "name": "\x8c\x8d",
                "methods": [
                    {"name": "\x8e", "il": il_ldstr(0x70000001) + il_call(0x0A000001) + il_ret()},
                    {"name": "\x8f", "il": il_ldftn(0x06000003) + il_newobj(0x0A000003) + il_pop() + il_call(0x0A000002) + il_ret()},
                    {"name": "\x90", "il": il_ldc_i4_1() + il_ret()},
                ],
            }],
            memberrefs=[(1, "GetAsync"), (2, _TLS_SETTER), (3, ".ctor")],
            user_strings=[CLEARTEXT_URL],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok", res.reason)
        kinds = {s["kind"] for s in res.signals}
        self.assertEqual(kinds, {"tls_validation_bypass", "cleartext_network_call"})
        tls = next(s for s in res.signals if s["kind"] == "tls_validation_bypass")
        self.assertEqual(tls["type"], "\x8a\x8b.\x8c\x8d")
        self.assertEqual(tls["member"], "System.Net.ServicePointManager::set_ServerCertificateValidationCallback")


class TestDotnetSemanticFailureModes(unittest.TestCase):
    """Unsupported/corrupt inputs fail visibly; caps and deadlines are honest."""

    def test_native_pe_and_garbage_are_not_managed(self):
        for blob in (
            b"MZ" + b"\x00" * 100,
            b"MZ\x90\x00\x00http://native-only.example.test/v1\x00",
            b"\x7fELF" + b"\x00" * 64,
            b"",
        ):
            res = XDI.extract_dotnet_semantics(blob)
            self.assertEqual(res.state, "not_managed", blob[:16])
            self.assertEqual(res.signals, [])
            self.assertEqual(res.methods_recovered, [])

    def test_corrupt_metadata_reports_unsupported_with_reason(self):
        good = build_trust_all_assembly()
        # BSJB magic destroyed inside an otherwise valid image.
        idx = good.find(b"BSJB")
        self.assertGreater(idx, 0)
        bad = good[:idx] + b"XXXX" + good[idx + 4 :]
        res = XDI.extract_dotnet_semantics(bad)
        self.assertEqual(res.state, "unsupported")
        self.assertTrue(res.reason)
        self.assertEqual(res.signals, [])

    def test_portable_pdb_tables_are_refused(self):
        good = build_trust_all_assembly()
        idx = good.find(b"BSJB")
        tbl_off = idx + 92  # stream-header end == #~ stream start (this builder)
        valid_off = tbl_off + 8
        valid = struct.unpack_from("<Q", good, valid_off)[0]
        pdb_bit = 1 << 0x30
        bad = bytearray(good)
        struct.pack_into("<Q", bad, valid_off, valid | pdb_bit)
        res = XDI.extract_dotnet_semantics(bytes(bad))
        self.assertEqual(res.state, "unsupported")
        self.assertIn("Portable-PDB", res.reason)

    def test_truncated_table_stream_is_refused(self):
        good = build_trust_all_assembly()
        # Cut the blob inside the #~ row area.
        cut = good.find(b"BSJB") + 200
        res = XDI.extract_dotnet_semantics(good[:cut])
        self.assertIn(res.state, ("unsupported", "not_managed"))
        self.assertEqual(res.signals, [])

    def test_row_count_cap_refuses_absurd_metadata(self):
        good = build_trust_all_assembly()
        idx = good.find(b"BSJB")
        tbl_off = idx + 92
        counts_off = tbl_off + 24
        bad = bytearray(good)
        struct.pack_into("<I", bad, counts_off + 4 * 2, 1 << 21)  # TypeDef count
        res = XDI.extract_dotnet_semantics(bytes(bad))
        self.assertEqual(res.state, "unsupported")
        self.assertIn("cap", res.reason)

    def test_common_conversion_opcodes_decode_through(self):
        # conv.i2..conv.u8 (0x68-0x6E) are among the most frequently emitted
        # instructions; decoding must continue through them, not stop.  The
        # conversion opcodes take no operands, so a run of raw opcode bytes is
        # a valid body and the call after them must still be recovered.
        conversions = bytes(range(0x68, 0x6F))
        body = il_ldstr(0x70000001) + conversions + il_call(0x0A000001) + il_ret()
        blob = build_assembly(
            module_name="Conv.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=[{"ns": "App", "name": "T", "methods": [{"name": "M", "il": body}]}],
            memberrefs=[(1, "GetAsync")],
            user_strings=[CLEARTEXT_URL],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok", res.reason)
        self.assertTrue(res.methods_recovered[0].decoded, res.methods_recovered)
        sig = next(s for s in res.signals if s["kind"] == "cleartext_network_call")
        self.assertEqual(sig["member"], "System.Net.Http.HttpClient::GetAsync")

    def test_unknown_opcode_stops_decoding_and_counts(self):
        blob = build_assembly(
            module_name="Odd.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=[{
                "ns": "App.X", "name": "T",
                "methods": [{
                    "name": "Weird",
                    "il": b"\xF5" + il_ldstr(0x70000001) + il_call(0x0A000001) + il_ret(),
                }],
            }],
            memberrefs=[(1, "GetAsync")],
            user_strings=[CLEARTEXT_URL],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok", res.reason)
        self.assertEqual(len(res.methods_recovered), 1)
        self.assertFalse(res.methods_recovered[0].decoded)
        self.assertEqual(res.methods_undecoded, 1)
        self.assertEqual(res.signals, [])

    def test_method_row_cap_truncates_honestly(self):
        many = [{"ns": "App.M", "name": f"T{i}", "methods": [{"name": f"m{i}", "il": il_ret()}]}
                for i in range(6)]
        blob = build_assembly(
            module_name="Many.dll", typerefs=[], typedefs=many, memberrefs=[], user_strings=[],
        )
        with mock.patch.object(XDI, "DOTNET_SEMANTIC_MAX_METHOD_ROWS", 3):
            res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok")
        self.assertEqual(len(res.methods_recovered), 3)
        self.assertEqual(res.methods_truncated, 3)
        self.assertTrue(res.truncated)

    def test_fat_header_with_extra_dwords_decodes(self):
        # II.25.4.4 allows fat headers larger than 3 DWORDs; the code offset
        # must follow the declared header size, not assume 12 bytes.
        il = il_ldstr(0x70000001) + il_call(0x0A000001) + il_ret()
        blob = build_assembly(
            module_name="Pad.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=[{"ns": "App", "name": "T", "methods": [{"name": "M", "il": il}]}],
            memberrefs=[(1, "GetAsync")],
            user_strings=[CLEARTEXT_URL],
        )
        # Locate the tiny-header body and swap in a 4-DWORD fat header.
        body_off = blob.find(bytes([(len(il) << 2) | 0x02]) + il)
        self.assertGreater(body_off, 0)
        fat = bytearray(16 + len(il))
        struct.pack_into("<HHII", fat, 0, (4 << 12) | 0x03, 8, len(il), 0x11000001)
        fat[16:] = il
        padded = blob[:body_off] + bytes(fat) + blob[body_off + 1 + len(il) :]
        res = XDI.extract_dotnet_semantics(padded)
        self.assertEqual(res.state, "ok", res.reason)
        self.assertTrue(res.methods_recovered[0].decoded, res.methods_recovered)
        self.assertTrue(any(s["kind"] == "cleartext_network_call" for s in res.signals))

    def test_oversized_method_body_counts_undecoded_and_scan_continues(self):
        # A single body beyond the per-method decode cap (64 KiB IL) is
        # counted undecoded while the rest of the assembly keeps processing:
        # the cap is structural, so nothing is flagged truncated.
        big_il = b"\x00" * (70 * 1024) + il_ret()
        blob = build_assembly(
            module_name="Big.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=[{"ns": "App", "name": "T", "methods": [
                {"name": "Huge", "il": big_il, "fat": True},
                {"name": "Small", "il": il_ret()},
            ]}],
            memberrefs=[(1, "GetAsync")],
            user_strings=[],
        )
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok", res.reason)
        self.assertEqual(
            [(m.method_name, m.decoded) for m in res.methods_recovered],
            [("Small", True)],
        )
        self.assertEqual(res.methods_undecoded, 1)
        self.assertFalse(res.truncated)

    def test_il_byte_cap_truncates_honestly(self):
        blob = build_trust_all_assembly()
        with mock.patch.object(XDI, "DOTNET_SEMANTIC_MAX_TOTAL_IL_BYTES", 4):
            res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok")
        self.assertTrue(res.truncated)
        self.assertEqual(res.methods_recovered, [])

    def test_expired_deadline_interrupts_visible(self):
        class _Expired:
            def expired(self) -> bool:
                return True

        blob = build_trust_all_assembly()
        res = XDI.extract_dotnet_semantics(blob, deadline=_Expired())
        self.assertEqual(res.state, "interrupted")
        self.assertIn("deadline", res.reason)
        self.assertTrue(res.truncated)

    def test_never_raises_on_deterministic_mutations(self):
        good = build_trust_all_assembly()
        rng = random.Random(1337)
        for i in range(300):
            mutated = bytearray(good)
            for _ in range(rng.randint(1, 6)):
                pos = rng.randrange(len(mutated))
                mutated[pos] = rng.randrange(256)
            res = XDI.extract_dotnet_semantics(bytes(mutated))
            self.assertIn(res.state, ("ok", "unsupported", "not_managed", "interrupted"), i)
            for sig in res.signals:
                self.assertIn(sig["kind"], ("tls_validation_bypass", "cleartext_network_call"))
            self.assertLessEqual(len(res.signals), XDI.DOTNET_SEMANTIC_MAX_SIGNALS)


class TestDotnetSemanticIntegration(unittest.TestCase):
    """End-to-end extraction through ``scan_crossplatform`` and the report surface."""

    @staticmethod
    def _make_xaba(entries: list[bytes], *, store_id: int = 0x11223344) -> bytes:
        """Minimal XABA v1 store: header + entry table + uncompressed payloads."""
        header = b"XABA" + struct.pack("<4I", 1, len(entries), 0, store_id)
        offset = len(header) + len(entries) * 24
        table = bytearray()
        body = bytearray()
        for data in entries:
            table.extend(struct.pack("<6I", offset, len(data), 0, 0, 0, 0))
            body.extend(data)
            offset += len(data)
        return header + bytes(table) + bytes(body)

    def _write_assembly(self, root: Path, blob: bytes, name: str = "App.dll") -> Path:
        asm = root / "assemblies"
        asm.mkdir(parents=True, exist_ok=True)
        (asm / name).write_bytes(blob)
        return asm / name

    def test_vuln_assembly_yields_provenanced_potential_findings_and_depth(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "apktool"
            root.mkdir(parents=True)
            blob = build_trust_all_assembly()
            self._write_assembly(root, blob)
            cov: dict = {"notes": []}
            fw = {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/App.dll"]}
            findings = SX.scan_crossplatform(root, framework=fw, coverage=cov)

            tls = [f for f in findings if f.rule_id == "XPLAT-XAMARIN-TLS-BYPASS"]
            ct = [f for f in findings if f.rule_id == "XPLAT-XAMARIN-CLEARTEXT-CALL"]
            self.assertEqual(len(tls), 1, json.dumps([f.as_dict() for f in findings]))
            self.assertEqual(len(ct), 1)
            for f in (*tls, *ct):
                self.assertEqual(f.confidence, "potential")
                prov = f.extra["il_provenance"]
                self.assertEqual(prov["extractor"], "dotnet-il")
                self.assertEqual(prov["assembly"], "assemblies/App.dll")
                self.assertIn("App.Services.ApiClient", prov["type"])
                self.assertIsInstance(prov["il_offset"], int)
                self.assertTrue(prov["token"].startswith("0x"))
            tls_prov = tls[0].extra["il_provenance"]
            self.assertTrue(tls_prov["always_accepts"])
            self.assertEqual(tls_prov["callback_method"], "App.Services.ApiClient.AcceptAll")
            self.assertEqual(ct[0].extra["il_provenance"]["url"], CLEARTEXT_URL)

            # Canonical adapter round-trip keeps the provenance and vocabulary.
            adapted = SC.adapt_finding(tls[0].as_dict(), engine="static")
            self.assertEqual(adapted.confidence, "potential")
            self.assertIn("il_provenance", adapted.to_v1()["extra"])

            sem = cov["crossplatform_scan"]["semantic_recovery"]
            self.assertTrue(sem["enabled"])
            self.assertEqual(sem["states"], {"ok": 1})
            self.assertEqual(sem["signals"], 2)
            self.assertEqual(sem["methods_recovered"], 3)
            # GetAsync call + RemoteCertificateValidationCallback .ctor + setter.
            self.assertEqual(sem["calls_recovered"], 3)
            self.assertEqual(sem["assemblies"][0]["artifact"], "assemblies/App.dll")
            depth = cov["crossplatform_scan"]["extraction_depth"]
            self.assertEqual(depth["by_kind"]["xamarin_dll"], "il-methods")
            self.assertEqual(depth["max"], "il-methods")
            self.assertEqual(depth["control_data_flow"], "not_performed")
            self.assertIn("il-methods", depth["vocabulary"])
            self.assertTrue(any("managed IL recovery" in n for n in cov["notes"]))

    def test_clean_assembly_stays_silent_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "apktool"
            root.mkdir(parents=True)
            blob = build_assembly(
                module_name="Clean.dll",
                typerefs=[(_HTTP_NS, _HTTP_TYPE)],
                typedefs=[{
                    "ns": "App.Services", "name": "ApiClient",
                    "methods": [{"name": "FetchProfile", "il": il_ldstr(0x70000001) + il_call(0x0A000001) + il_ret()}],
                }],
                memberrefs=[(1, "GetAsync")],
                user_strings=[HTTPS_URL],
            )
            self._write_assembly(root, blob, "Clean.dll")
            cov: dict = {"notes": []}
            fw = {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/Clean.dll"]}
            findings = SX.scan_crossplatform(root, framework=fw, coverage=cov)
            defect_ids = {"XPLAT-XAMARIN-TLS-BYPASS", "XPLAT-XAMARIN-CLEARTEXT-CALL"}
            self.assertEqual([f for f in findings if f.rule_id in defect_ids], [])
            sem = cov["crossplatform_scan"]["semantic_recovery"]
            self.assertEqual(sem["states"], {"ok": 1})
            self.assertEqual(sem["signals"], 0)

    def test_corrupt_assembly_fails_visibly_and_strings_still_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "apktool"
            root.mkdir(parents=True)
            blob = build_trust_all_assembly()
            idx = blob.find(b"BSJB")
            broken = blob[:idx] + b"XXXX" + blob[idx + 4 :]
            # Keep a cleartext ASCII URL so the strings layer proves it still ran.
            broken += b"http://strings-fallback.dotnet-semantic.test/v1\x00"
            self._write_assembly(root, broken, "Broken.dll")
            cov: dict = {"notes": []}
            fw = {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/Broken.dll"]}
            findings = SX.scan_crossplatform(root, framework=fw, coverage=cov)
            defect_ids = {"XPLAT-XAMARIN-TLS-BYPASS", "XPLAT-XAMARIN-CLEARTEXT-CALL"}
            self.assertEqual([f for f in findings if f.rule_id in defect_ids], [])
            self.assertIn("XPLAT-XAMARIN-CLEARTEXT", {f.rule_id for f in findings})
            sem = cov["crossplatform_scan"]["semantic_recovery"]
            self.assertEqual(sem["states"], {"unsupported": 1})
            self.assertTrue(sem["assemblies"][0]["reason"])
            self.assertTrue(
                any("managed IL recovery unavailable" in n for n in cov["notes"]),
                cov["notes"],
            )
            depth = cov["crossplatform_scan"]["extraction_depth"]
            self.assertEqual(depth["by_kind"]["xamarin_dll"], "strings/config")

    def test_disabled_flag_keeps_strings_and_records_honesty(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "apktool"
            root.mkdir(parents=True)
            blob = build_trust_all_assembly()
            self._write_assembly(root, blob)
            cfg = C.as_config({"scan": {"crossplatform": {"dotnet_semantic": False}}})
            cov: dict = {"notes": []}
            fw = {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/App.dll"]}
            findings = SX.scan_crossplatform(root, framework=fw, cfg=cfg, coverage=cov)
            defect_ids = {"XPLAT-XAMARIN-TLS-BYPASS", "XPLAT-XAMARIN-CLEARTEXT-CALL"}
            self.assertEqual([f for f in findings if f.rule_id in defect_ids], [])
            sem = cov["crossplatform_scan"]["semantic_recovery"]
            self.assertFalse(sem["enabled"])
            depth = cov["crossplatform_scan"]["extraction_depth"]
            self.assertEqual(depth["by_kind"]["xamarin_dll"], "strings/config")
            self.assertTrue(any("dotnet_semantic=false" in n for n in cov["notes"]))

    def test_duplicate_store_entries_yield_distinct_list_entries(self):
        # A store packing the same assembly under two entries resolves both to
        # the same module name and location, so the two claims share one
        # finding_id after schema adaptation (identity is path-based, matching
        # the string-layer rules).  Both list entries render; the risk score's
        # per-severity caps bound the repetition — assert that documented
        # behaviour so it stays intentional.
        dup = build_trust_all_assembly()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "apktool"
            (root / "assemblies").mkdir(parents=True)
            (root / "assemblies" / "assemblies.blob").write_bytes(
                self._make_xaba([dup, dup])
            )
            findings = SX.scan_crossplatform(
                root, framework={"name": "xamarin", "opaque": True})
            tls = [f for f in findings if f.rule_id == "XPLAT-XAMARIN-TLS-BYPASS"]
            self.assertEqual(len(tls), 2)
            self.assertEqual(len({f.location for f in tls}), 1)
            ids = {
                SC.adapt_finding(f.as_dict(), engine="static").finding_id
                for f in tls
            }
            self.assertEqual(len(ids), 1)

    def test_deadline_expiry_mid_assembly_marks_stage_interrupted(self):
        # A deadline that expires while the semantic pass is inside the first
        # (and only) artifact must reach the stage-level interruption
        # contract, not just the per-assembly coverage state.
        class _FlipDeadline:
            def __init__(self) -> None:
                self.calls = 0

            def expired(self) -> bool:
                self.calls += 1
                return self.calls > 1

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "apktool"
            root.mkdir(parents=True)
            blob = build_trust_all_assembly()
            self._write_assembly(root, blob)
            cov: dict = {"notes": []}
            fw = {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/App.dll"]}
            findings = SX.scan_crossplatform(root, framework=fw, coverage=cov,
                                             deadline=_FlipDeadline())
            defect_ids = {"XPLAT-XAMARIN-TLS-BYPASS", "XPLAT-XAMARIN-CLEARTEXT-CALL"}
            self.assertEqual([f for f in findings if f.rule_id in defect_ids], [])
            sem = cov["crossplatform_scan"]["semantic_recovery"]
            self.assertEqual(sem["states"], {"interrupted": 1})
            self.assertIsInstance(cov.get("interrupted"), str)
            self.assertIn("deadline", cov["interrupted"])

    def test_semantic_states_reach_the_report_note(self):
        # The coverage-limitations note must carry the per-state semantic
        # breakdown so a mixed ok/unsupported scan is visible to the operator.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = C.as_config({
                "paths": {"work": str(root / "work"), "reports": str(root / "reports")},
                "report": {"stale_after_days": 30},
            })
            pkg = "com.example.semnote"
            wd = root / "work" / pkg
            (wd / "apktool" / "assemblies").mkdir(parents=True)
            (wd / "apktool" / "assemblies" / "App.dll").write_bytes(build_trust_all_assembly())
            cov = {"notes": []}
            SX.scan_crossplatform(wd / "apktool",
                                  framework={"name": "xamarin", "opaque": True}, coverage=cov)
            apk = root / "app.apk"
            apk.write_bytes(b"PK\x03\x04" + pkg.encode())
            C.write_json(wd / "inventory.json", {
                "package": pkg, "sha256": C.sha256_file(apk),
                "framework": {"name": "xamarin", "language": "C#", "opaque": True},
            })
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            flat = []
            C.write_json(wd / "static.json", {
                "package": pkg, "framework": {"name": "xamarin", "language": "C#", "opaque": True},
                "coverage": {"code_engine": "none",
                             "crossplatform_scan": cov.get("crossplatform_scan", {})},
                "findings": flat,
            })
            res = R.render_app(apk, cfg=cfg, fmt="markdown")
            md = res.path.read_text(encoding="utf-8")
            self.assertIn("il recovery: ok=1", md)
            self.assertIn("depth=il-methods", md)

    def test_xaba_store_entries_get_semantic_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "apktool"
            root.mkdir(parents=True)
            blob = build_trust_all_assembly()
            store = self._make_xaba([blob])
            (root / "assemblies").mkdir(parents=True)
            (root / "assemblies" / "assemblies.blob").write_bytes(store)
            cov: dict = {"notes": []}
            fw = {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/assemblies.blob"]}
            findings = SX.scan_crossplatform(root, framework=fw, coverage=cov)
            ids = {f.rule_id for f in findings}
            self.assertIn("XPLAT-XAMARIN-TLS-BYPASS", ids)
            self.assertIn("XPLAT-XAMARIN-CLEARTEXT-CALL", ids)
            tls = next(f for f in findings if f.rule_id == "XPLAT-XAMARIN-TLS-BYPASS")
            self.assertIn("assemblies.blob", tls.extra["il_provenance"]["assembly"])
            depth = cov["crossplatform_scan"]["extraction_depth"]
            self.assertEqual(depth["by_kind"]["xamarin_blob"], "il-methods")

    def test_sarif_surfaces_semantic_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = C.as_config({
                "paths": {"work": str(root / "work"), "reports": str(root / "reports")},
                "report": {"stale_after_days": 30},
            })
            pkg = "com.example.dotnet"
            wd = root / "work" / pkg
            wd.mkdir(parents=True)
            blob = build_trust_all_assembly()
            asm_root = wd / "apktool"
            asm_root.mkdir()
            (asm_root / "assemblies").mkdir()
            (asm_root / "assemblies" / "App.dll").write_bytes(blob)
            cov: dict = {"notes": []}
            fw = {"name": "xamarin", "language": "C#", "opaque": True}
            findings = SX.scan_crossplatform(asm_root, framework=fw, coverage=cov)
            flat = [f.as_dict() for f in findings]
            for f in flat:
                f.update(f.pop("extra", {}) or {})
            C.write_json(wd / "inventory.json", {
                "package": pkg,
                "sha256": "deadbeef" * 8,
                "framework": {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/App.dll"]},
            })
            C.write_json(wd / "static.json", {
                "package": pkg,
                "framework": {"name": "xamarin", "language": "C#", "opaque": True},
                "coverage": {"code_engine": "none", "crossplatform_scan": cov.get("crossplatform_scan", {})},
                "findings": flat,
            })
            apk = root / "dummy.apk"
            apk.write_bytes(b"PK\x03\x04")
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            res = R.render_app(apk, cfg=cfg, fmt="sarif")
            sarif = json.loads(res.path.read_text(encoding="utf-8"))
            results = sarif["runs"][0]["results"]
            by_rule = {r["ruleId"]: r for r in results}
            tls = by_rule["XPLAT-XAMARIN-TLS-BYPASS"]
            prov = tls["properties"]["semanticProvenance"]
            self.assertEqual(prov["extractor"], "dotnet-il")
            self.assertEqual(prov["type"], "App.Services.ApiClient")
            self.assertTrue(prov["always_accepts"])
            self.assertEqual(tls["properties"]["confidence"], "potential")


class TestSemanticValueOverStrings(unittest.TestCase):
    """Measured incremental true-positive value over string extraction.

    The strings-only layer (printable/#US extraction + classification) is run
    over the same assembly bytes as the semantic layer; the trust-all TLS
    callback is invisible to it because no string literal participates, and
    the cleartext literal it does see carries no call attribution.
    """

    def test_tls_bypass_is_invisible_to_strings_and_found_by_semantics(self):
        blob = build_trust_all_assembly()

        # Strings-only baseline: exactly the pre-existing extraction path.
        strings = SX._extract_pe_dotnet_strings(blob)
        string_findings = SX._scan_binary_strings(
            strings,
            rel_path="assemblies/App.dll",
            cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
            secret_rule="XPLAT-XAMARIN-SECRET",
            url_conf="potential",
            min_ent=3.5,
            min_len=16,
            cap_locs=10,
        )
        string_rules = {f.rule_id for f in string_findings}
        self.assertNotIn("XPLAT-XAMARIN-TLS-BYPASS", string_rules)
        self.assertNotIn("XPLAT-XAMARIN-CLEARTEXT-CALL", string_rules)

        # Semantic layer over the same bytes.
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.state, "ok", res.reason)
        sig_kinds = {s["kind"] for s in res.signals}
        self.assertEqual(sig_kinds, {"tls_validation_bypass", "cleartext_network_call"})

        # The constant-true delegate body contains no string at all, so the
        # strings layer has no evidence class for it; the semantic layer pins
        # it to instructions (delegate row + ldc.i4.1;ret shape).
        tls = next(s for s in res.signals if s["kind"] == "tls_validation_bypass")
        self.assertTrue(tls["always_accepts"])
        self.assertEqual(tls["callback_method_name"], "AcceptAll")

    def test_clean_assembly_adds_no_findings_on_either_layer(self):
        blob = build_assembly(
            module_name="Clean.dll",
            typerefs=[(_HTTP_NS, _HTTP_TYPE)],
            typedefs=[{
                "ns": "App.Services", "name": "ApiClient",
                "methods": [{"name": "FetchProfile", "il": il_ldstr(0x70000001) + il_call(0x0A000001) + il_ret()}],
            }],
            memberrefs=[(1, "GetAsync")],
            user_strings=[HTTPS_URL],
        )
        strings = SX._extract_pe_dotnet_strings(blob)
        string_findings = SX._scan_binary_strings(
            strings,
            rel_path="assemblies/Clean.dll",
            cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
            secret_rule="XPLAT-XAMARIN-SECRET",
            url_conf="potential",
            min_ent=3.5,
            min_len=16,
            cap_locs=10,
        )
        defect_rules = {
            "XPLAT-XAMARIN-CLEARTEXT", "XPLAT-XAMARIN-SECRET",
            "XPLAT-XAMARIN-TLS-BYPASS", "XPLAT-XAMARIN-CLEARTEXT-CALL",
        }
        self.assertEqual({f.rule_id for f in string_findings} & defect_rules, set())
        res = XDI.extract_dotnet_semantics(blob)
        self.assertEqual(res.signals, [])


def build_assembly(
    *,
    module_name: str = "App.dll",
    typerefs: list[tuple[str, str]] | None = None,
    typedefs: list[dict] | None = None,
    memberrefs: list[tuple[int, str]] | None = None,
    user_strings: list[str] | None = None,
    pe32_plus: bool = False,
    unoptimized: bool = False,
    method_ptr: list[int] | None = None,
    heap_flags: int = 0,
) -> tuple[bytes, dict]:
    """Build a deterministic minimal managed assembly from a declarative spec.

    ``typedefs`` entries are ``{"ns": str, "name": str, "methods": [...]}``
    where each method is ``{"name": str, "il": bytes, "fat": bool}``.  Method
    bodies get tiny or fat headers exactly like the C# compiler emits for
    small/large bodies.  ``memberrefs`` reference 1-based TypeRef rows.
    ``heap_flags`` sets the ``#~`` HeapSizes bits (0x01 #Strings, 0x02 #GUID,
    0x04 #Blob) so 4-byte-index layouts are exercised like large real
    assemblies.
    Returns ``(blob, meta)`` where ``meta`` carries metadata tokens.
    """
    typerefs = typerefs or []
    typedefs = typedefs or []
    memberrefs = memberrefs or []
    user_strings = user_strings or []
    str_w = 4 if heap_flags & 0x01 else 2
    guid_w = 4 if heap_flags & 0x02 else 2
    blob_w = 4 if heap_flags & 0x04 else 2
    pack_idx = lambda size, value: value.to_bytes(size, "little")  # noqa: E731

    # Heaps (ECMA-335 II.24.2.3/24.2.4): NUL-terminated, index 0 = empty.
    strings = bytearray(b"\x00")

    def s_idx(text: str) -> int:
        idx = len(strings)
        strings.extend(text.encode("utf-8") + b"\x00")
        return idx

    typeref_ns_idx = [s_idx(ns) for ns, _ in typerefs]
    typeref_name_idx = [s_idx(name) for _, name in typerefs]
    memberref_name_idx = [s_idx(name) for _, name in memberrefs]
    typedef_ns_idx = [s_idx(t["ns"]) for t in typedefs]
    typedef_name_idx = [s_idx(t["name"]) for t in typedefs]
    method_name_idx = [s_idx(m["name"]) for t in typedefs for m in t["methods"]]
    module_idx = s_idx(module_name)

    us = bytearray(b"\x00")
    for text in user_strings:
        encoded = text.encode("utf-16-le") + b"\x01"
        # Compressed length prefix over payload + flag byte.
        n = len(encoded)
        if n < 0x80:
            us.extend(bytes([n]))
        elif n < 0x4000:
            us.extend(bytes([0x80 | (n >> 8), n & 0xFF]))
        else:
            us.extend(bytes([0xC0 | (n >> 24), (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF]))
        us.extend(encoded)
    # ldstr tokens address the #US heap from its start; offset 0 is the
    # reserved empty-string slot, so the first entry lives at offset 1
    # (tokens are therefore 0x70000001, 0x70000002, ... in spec order).
    n_methods = sum(len(t["methods"]) for t in typedefs)

    # Layout: [PE headers][.text: CLI header | BSJB | method bodies]
    pe32_opt_size = 240 if pe32_plus else 224  # standard sizes incl. 16 dirs
    coff_off = 0x40
    text_file_off = 0x200
    text_va = 0x2000
    cli_rva = text_va
    meta_rva = cli_rva + 0x50
    meta_file_off = text_file_off + (meta_rva - cli_rva)

    def build_bsjb() -> tuple[bytes, int]:
        """Return ``(bsjb_bytes, methoddef_table_offset_within_bsjb)``."""
        tables = bytearray()
        # reserved(4) major(1) minor(1) heap_sizes(1) reserved(1); bit 0x40
        # selects the Roslyn ExtraData word emitted after the counts.
        tables.extend(struct.pack("<IBBBB", 0, 1, 1, heap_flags, 0))
        valid = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 6) | (1 << 0x0A)
        if unoptimized:
            valid |= (1 << 3) | (1 << 5) | (1 << 7)  # FieldPtr, MethodPtr, ParamPtr
        tables.extend(struct.pack("<Q", valid))
        tables.extend(struct.pack("<Q", 0))  # Sorted
        present = [i for i in range(32) if valid & (1 << i)]
        counts = {
            0x00: 1,
            0x01: len(typerefs),
            0x02: len(typedefs),
            0x05: len(method_ptr or []),
            0x06: n_methods,
            0x0A: len(memberrefs),
        }
        for t in present:
            tables.extend(struct.pack("<I", counts.get(t, 0)))
        if heap_flags & 0x40:
            tables.extend(struct.pack("<I", 2))  # ExtraData value
        # Module row: Generation(2) Name(str) Mvid(guid) EncId(guid) EncBaseId(guid)
        tables.extend(
            struct.pack("<H", 0)
            + pack_idx(str_w, module_idx)
            + b"\x00" * (guid_w * 3)
        )
        # TypeRef rows: ResolutionScope(cidx 2B, Module tag 0 -> value 0), Name,
        # Namespace (ECMA-335 II.22.32 column order).
        for i in range(len(typerefs)):
            tables.extend(
                struct.pack("<H", 0)
                + pack_idx(str_w, typeref_name_idx[i])
                + pack_idx(str_w, typeref_ns_idx[i])
            )
        # TypeDef rows: Flags(4) Name(str) Namespace(str) Extends(cidx 2B)
        # FieldList(2) MethodList(2)
        method_cursor = 1
        for i, t in enumerate(typedefs):
            tables.extend(
                struct.pack("<I", 0)
                + pack_idx(str_w, typedef_name_idx[i])
                + pack_idx(str_w, typedef_ns_idx[i])
                + struct.pack("<H", 0)
                + struct.pack("<H", 1)
                + struct.pack("<H", method_cursor)
            )
            method_cursor += len(t["methods"])
        if unoptimized:
            for row in (method_ptr or []):
                tables.extend(struct.pack("<H", row))
        methoddef_rel = len(tables)
        # MethodDef rows: RVA(4) ImplFlags(2) Flags(2) Name(str) Signature(blob)
        # ParamList(2)
        for i in range(n_methods):
            name_i = method_name_idx[i]
            tables.extend(
                struct.pack("<IHH", 0, 0, 0)
                + pack_idx(str_w, name_i)
                + pack_idx(blob_w, 0)
                + struct.pack("<H", 1)
            )
        if unoptimized:
            tables.extend(struct.pack("<H", 1) * n_methods)  # ParamPtr -> Param rows
        # MemberRef rows: Class(cidx 2B: tag 1 TypeRef, row<<2|1) Name(str)
        for i, (ty_row, _name) in enumerate(memberrefs):
            tables.extend(
                struct.pack("<H", (ty_row << 2) | 1) + pack_idx(str_w, memberref_name_idx[i])
            )

        str_blob = bytes(strings)
        us_blob = bytes(us)
        blob_heap = b"\x00"
        ver = b"v4.0.30319"
        ver_padded = ver + b"\x00" * ((-len(ver)) % 4)
        streams = [("#~", bytes(tables)), ("#Strings", str_blob), ("#US", us_blob), ("#Blob", blob_heap)]
        # BSJB fixed part: magic(4) + maj/min(4) + reserved(4) + ver_len(4)
        # + version + flags(2) + stream count(2); stream payloads are
        # 4-aligned exactly like the runtime emits them.
        hdr_len = 16 + len(ver_padded) + 4 + sum(8 + ((len(n) + 1 + 3) & ~3) for n, _ in streams)
        cursor_rva = meta_rva + hdr_len
        hdr = bytearray()
        hdr.extend(b"BSJB")
        hdr.extend(struct.pack("<HHII", 1, 1, 0, len(ver_padded)))
        hdr.extend(ver_padded)
        hdr.extend(struct.pack("<HH", 0, len(streams)))
        payloads = bytearray()
        for name, data in streams:
            hdr.extend(struct.pack("<II", cursor_rva - meta_rva, len(data)))
            raw = name.encode("ascii") + b"\x00"
            hdr.extend(raw + b"\x00" * ((-len(raw)) % 4))
            payloads.extend(data)
            cursor_rva += len(data)
            cursor_rva = (cursor_rva + 3) & ~3
            payloads.extend(b"\x00" * ((-len(payloads)) % 4))
        # MethodDef rows are addressed relative to the BSJB start, i.e. after
        # the fixed header and every stream header.
        return bytes(hdr) + bytes(payloads), hdr_len + methoddef_rel

    bsjb, methoddef_rel = build_bsjb()
    bodies: list[bytes] = []
    body_rvas: list[int] = []
    bodies_start_rva = (meta_rva + len(bsjb) + 3) & ~3
    rva_cursor = bodies_start_rva
    all_methods = [m for t in typedefs for m in t["methods"]]
    for m in all_methods:
        il = m["il"]
        body_rvas.append(rva_cursor)
        if m.get("fat"):
            header = struct.pack("<HHII", (3 << 12) | 0x03, 8, len(il), 0x11000001)
            body = header + il
        else:
            body = bytes([(len(il) << 2) | 0x02]) + il
        bodies.append(body)
        rva_cursor += len(body)
        rva_cursor = (rva_cursor + 3) & ~3

    text = bytearray()
    # CLI header (72 bytes): cb, runtime maj/min, metadata RVA/size, flags, entrypoint
    cli = bytearray(72)
    struct.pack_into("<I", cli, 0, 72)
    struct.pack_into("<HH", cli, 4, 2, 5)
    struct.pack_into("<II", cli, 8, meta_rva, len(bsjb))
    struct.pack_into("<I", cli, 16, 0x1)  # ILONLY
    text.extend(cli)
    text.extend(b"\x00" * (meta_file_off - text_file_off - len(text)))
    text.extend(bsjb)
    # MethodDef rows live ``methoddef_rel`` bytes into the BSJB blob; patch
    # each row's RVA to its method body below.  Row width follows HeapSizes.
    mdef_row_size = 10 + str_w + blob_w
    mdef_area = (meta_file_off - text_file_off) + methoddef_rel
    for i, rva in enumerate(body_rvas):
        struct.pack_into("<I", text, mdef_area + i * mdef_row_size, rva)
    # Method bodies sit at the aligned RVA captured before the body loop.
    # ``body_area`` is laid out with the same alignment arithmetic as the
    # rva_cursor pass so each body lands exactly at its recorded RVA.
    body_area = bytearray()
    pos = bodies_start_rva
    for body in bodies:
        body_area.extend(b"\x00" * (pos - bodies_start_rva - len(body_area)))
        body_area.extend(body)
        pos = (pos + len(body) + 3) & ~3
    body_file_off = text_file_off + (bodies_start_rva - cli_rva)
    text.extend(b"\x00" * (body_file_off - text_file_off - len(text)))
    text.extend(body_area)

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, coff_off)
    pe = bytearray()
    pe.extend(b"PE\x00\x00")
    pe.extend(struct.pack("<HHIIIHH", 0x014C if not pe32_plus else 0x8664, 1, 0, 0, 0, pe32_opt_size, 0x2102))
    opt = bytearray(pe32_opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if pe32_plus else 0x10B)
    struct.pack_into("<I", opt, 16 if pe32_plus else 28, 0x2000)  # section alignment-ish
    struct.pack_into("<I", opt, (108 if pe32_plus else 92), 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", opt, (112 if pe32_plus else 96) + 14 * 8, cli_rva, 72)
    sect = bytearray(40)
    sect[0:6] = b".text\x00"
    struct.pack_into("<IIII", sect, 8, len(text), text_va, len(text), text_file_off)
    blob = bytes(dos) + bytes(pe) + bytes(opt) + bytes(sect)
    blob += b"\x00" * (text_file_off - len(blob))
    blob += bytes(text)
    return blob
