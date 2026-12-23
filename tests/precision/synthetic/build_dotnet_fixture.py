#!/usr/bin/env python3
"""Regenerate the synthetic .NET assemblies in the xplat precision corpus.

Writes the committed ``UserApp.dll`` fixtures for the
``com.secaudit.synthetic.xplat.{vuln,clean}`` precision cases.  The bytes are
fully deterministic (no timestamps, no randomness), built by the declarative
assembly builder in ``tests/test_xplat_dotnet_il.py`` from the ECMA-335
layouts the semantic extractor parses, so the corpus stays reproducible
offline without a .NET compiler.

Usage: ./.venv/bin/python tests/precision/synthetic/build_dotnet_fixture.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "audit"))

from tests.test_xplat_dotnet_il import (  # noqa: E402
    build_assembly,
    il_call,
    il_callvirt,
    il_ldc_i4_1,
    il_ldarg_s,
    il_ldftn,
    il_ldstr,
    il_newobj,
    il_pop,
    il_ret,
)

VULN_CASE = ROOT / "tests" / "precision" / "synthetic" / "cases" / "com.secaudit.synthetic.xplat.vuln"
CLEAN_CASE = ROOT / "tests" / "precision" / "synthetic" / "cases" / "com.secaudit.synthetic.xplat.clean"

VULN_URL = "http://sync.xamarin-insecure.test/v2"
VULN_SECRET_KV = "xamarinSecretKey=Sup3rS3cretSynthXamarinKey99"
CLEAN_URL = "https://api.clean-xamarin.test/v1"


def build_vuln_user_assembly() -> bytes:
    """Vulnerable MAUI assembly: cleartext transfer, trust-all TLS, secret literal.

    Preserves the string-level behaviours the corpus already labels
    (cleartext endpoint + credential-shaped literal in the #US heap) and adds
    the instruction-level behaviours the semantic extractor recovers
    (trust-all certificate-validation callback; cleartext literal paired with
    a network-send call in one method body).
    """
    blob = build_assembly(
        module_name="UserApp.dll",
        typerefs=[
            ("System.Net.Http", "HttpClient"),
            ("System.Net", "ServicePointManager"),
            ("System.Net.Security", "RemoteCertificateValidationCallback"),
        ],
        typedefs=[{
            "ns": "Xamarin.Sync", "name": "UserApiClient",
            "methods": [
                {
                    "name": "SyncOrders",
                    "il": il_ldstr(0x70000001) + il_pop() + il_call(0x0A000001) + il_ret(),
                },
                {
                    "name": "InstallTrustAll",
                    "il": il_ldftn(0x06000003) + il_newobj(0x0A000003)
                    + il_pop() + il_call(0x0A000002) + il_ret(),
                },
                {"name": "AcceptAll", "il": il_ldc_i4_1() + il_ret()},
                {
                    "name": "BuildLabel",
                    "il": il_ldstr(0x70000002) + il_pop() + il_ret(),
                },
            ],
        }],
        memberrefs=[(1, "GetAsync"), (2, "set_ServerCertificateValidationCallback"), (3, ".ctor")],
        user_strings=[VULN_URL, VULN_SECRET_KV],
    )
    return blob


def build_clean_user_assembly() -> bytes:
    """Hardened MAUI assembly: TLS-only endpoints and a real validation body."""
    blob = build_assembly(
        module_name="UserApp.dll",
        typerefs=[
            ("System.Net.Http", "HttpClient"),
            ("System.Net", "ServicePointManager"),
            ("System.Net.Security", "RemoteCertificateValidationCallback"),
        ],
        typedefs=[{
            "ns": "Xamarin.Sync", "name": "UserApiClient",
            "methods": [
                {
                    "name": "FetchProfile",
                    "il": il_ldstr(0x70000001) + il_pop() + il_call(0x0A000001) + il_ret(),
                },
                {
                    "name": "InstallValidator",
                    "il": il_ldftn(0x06000003) + il_newobj(0x0A000003)
                    + il_pop() + il_call(0x0A000002) + il_ret(),
                },
                {
                    "name": "ValidateCertificate",
                    "il": il_ldarg_s(1) + il_pop() + il_callvirt(0x0A000004) + il_ret(),
                },
            ],
        }],
        memberrefs=[(1, "GetAsync"), (2, "set_ServerCertificateValidationCallback"), (3, ".ctor"), (1, "SendAsync")],
        user_strings=[CLEAN_URL],
    )
    return blob


def main() -> int:
    targets = [
        (VULN_CASE / "apktool" / "assets" / "assemblies" / "UserApp.dll", build_vuln_user_assembly()),
        (CLEAN_CASE / "apktool" / "assets" / "assemblies" / "UserApp.dll", build_clean_user_assembly()),
    ]
    for path, blob in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
        print(f"wrote {path} ({len(blob)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
