"""SBOM export: CycloneDX 1.5 (primary) and SPDX 2.3 serialisers.

The SCA stage already maintains an unconditional ``dependencies`` inventory
(bundled jar/aar/so artifacts with Maven coordinates and SHA-1 where
discoverable).  This module turns that inventory - plus DEX library
fingerprinting for applications whose dependencies ship as bytecode rather
than as archives - into standard-format software bills of materials:

* CycloneDX 1.5 JSON is the **primary** serialisation (broadest tool support).
* SPDX 2.3 JSON is emitted alongside it.  The major-version decision
  (2.3 vs 3.0) is recorded here: 2.3 is the mature, widely consumed tag
  whose JSON schema is stable, while 3.0's JSON profile is still young; the
  2.3 shape is also the one the vendored schema validates.

Every document is validated against the official schema vendored under
``audit/schemas/`` before anything is written, and every string that reaches
a document (dependency metadata and the app name/version) passes through
``common.redact()``/``redact_data`` *before* the document is built, so the
validated document is exactly the one written.  An invalid document
is never persisted: the caller gets an exception and records an honest
stage failure instead of emitting a malformed artefact.

By default documents carry a fresh RFC-4122 serial/namespace and the current
UTC time.  ``sbom.deterministic`` opts into reproducible output instead: the
CycloneDX serial and the SPDX namespace become content-derived (UUID v5 over
the redacted inputs) and the timestamps come from the pinned
``SOURCE_DATE_EPOCH`` / ``sbom.source_date_epoch`` value, so two runs over the
same inputs produce byte-identical documents.  Schema validation is unchanged
in that mode, and a deterministic run without a pinned epoch says so (its
identifiers are still content-derived, its timestamps are not).

DEX fingerprinting is string-signature based: a small table of well-known
library path markers is matched inside ``classes*.dex`` entries.  Names are
trustworthy (a marker is a package path unique to a library); versions are
only reported when a version-bearing string was actually observed, so the
SBOM never invents a version for a DEX-only component.

iOS ``.ipa`` inventories come from bundled ``Frameworks/*.framework/Info.plist``
plists, ``Podfile.lock``/``Manifest.lock`` pods and ``Package.resolved`` SwiftPM
pins.  A SwiftPM pin resolved to a bare commit keeps the full revision in its
own ``revision`` field and stays versionless - a commit hash is never
shortened into a semantic version.  CocoaPods subspec dependencies are kept
as ``depends_on`` edges between resolved pods (rendered into the documents'
dependency-graph sections), and a pod that appears only in nested form is
still inventoried.  Manifest files that cannot be parsed are reported
through the scan's coverage instead of collapsing into an empty,
complete-looking inventory.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import struct
import time
import urllib.parse
import uuid
import zipfile
import zlib
from pathlib import Path
from typing import Any

try:
    import jsonschema
except ImportError as _js_exc:
    # Same contract as schema.py: only an ImportError naming jsonschema
    # itself means "not installed" - a present but broken jsonschema (a
    # failing transitive, for example) re-raises with its real traceback
    # instead of being misread here as absent.  _validator_for below turns
    # the tolerated absence into a named ImportError at the point of use.
    if getattr(_js_exc, "name", None) != "jsonschema":
        raise
    jsonschema = None

from . import common as C
from . import osv as OSV
from .plist_safe import safe_plist_loads

# Format decisions recorded at implementation time (see module docstring).
CDX_SPEC_VERSION = "1.5"
CDX_SCHEMA = Path(__file__).resolve().parent.parent / "schemas" / "cyclonedx-1.5.schema.json"
SPDX_VERSION = "SPDX-2.3"
SPDX_SCHEMA = Path(__file__).resolve().parent.parent / "schemas" / "spdx-2.3.schema.json"

CDX_FILENAME = "sbom.cdx.json"
SPDX_FILENAME = "sbom.spdx.json"

# Bounded reads: DEX fingerprinting never trusts archive metadata for sizes.
MAX_DEX_ENTRY_BYTES = 64 * 1024 * 1024
MAX_DEX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_DEX_ENTRIES = 40

# Library markers recognized inside DEX string tables.  ``name`` is what the
# SBOM reports; ``group``/``artifact`` are Maven coordinates when the marker
# unambiguously identifies one upstream project (used to build a purl).
# ``version_re`` is a bytes regex applied to the same DEX payload; a version
# is only recorded when this matches, so an unmatched library keeps an empty
# version rather than a guessed one.
DEX_SIGNATURES: tuple[dict[str, Any], ...] = (
    # Serialization & core Android/Kotlin runtimes
    {"marker": b"Lcom/google/gson/", "name": "gson",
     "group": "com.google.code.gson", "artifact": "gson"},
    {"marker": b"Lcom/squareup/moshi/", "name": "moshi",
     "group": "com.squareup.moshi", "artifact": "moshi"},
    {"marker": b"Lcom/fasterxml/jackson/core/", "name": "jackson-core",
     "group": "com.fasterxml.jackson.core", "artifact": "jackson-core",
     "version_re": rb"jackson-core[/ ](\d+\.\d+\.\d+(?:[-.][0-9A-Za-z]{1,12})?)"},
    {"marker": b"Lcom/fasterxml/jackson/databind/", "name": "jackson-databind",
     "group": "com.fasterxml.jackson.core", "artifact": "jackson-databind",
     "version_re": rb"jackson-databind[/ ](\d+\.\d+\.\d+(?:[-.][0-9A-Za-z]{1,12})?)"},
    {"marker": b"Lkotlin/jvm/internal/", "name": "kotlin-stdlib",
     "group": "org.jetbrains.kotlin", "artifact": "kotlin-stdlib",
     "version_re": rb"kotlin[/ ](\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]{1,16})?)"},
    {"marker": b"Lkotlinx/coroutines/", "name": "kotlinx-coroutines-core",
     "group": "org.jetbrains.kotlinx", "artifact": "kotlinx-coroutines-core",
     "version_re": rb"kotlinx-coroutines-core[/ ](\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]{1,16})?)"},
    {"marker": b"Lkotlinx/serialization/", "name": "kotlinx-serialization-core",
     "group": "org.jetbrains.kotlinx", "artifact": "kotlinx-serialization-core"},
    # Networking & RPC
    {"marker": b"Lokhttp3/", "name": "okhttp3",
     "group": "com.squareup.okhttp3", "artifact": "okhttp3",
     # Two- or three-component versions with an optional pre-release suffix
     # (4.12, 4.12.0, 5.0.0-RC1); only an observed string is ever reported.
     "version_re": rb"okhttp/(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)"},
    {"marker": b"Lcom/squareup/okhttp/", "name": "okhttp (v2)",
     "group": "com.squareup.okhttp", "artifact": "okhttp"},
    {"marker": b"Lokio/", "name": "okio",
     "group": "com.squareup.okio", "artifact": "okio"},
    {"marker": b"Lretrofit2/", "name": "retrofit2",
     "group": "com.squareup.retrofit2", "artifact": "retrofit",
     "version_re": rb"retrofit[/ ](\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]{1,24})?)"},
    {"marker": b"Lio/ktor/client/", "name": "ktor-client-core",
     "group": "io.ktor", "artifact": "ktor-client-core",
     "version_re": rb"ktor-client/(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]{1,16})?)"},
    {"marker": b"Lio/grpc/", "name": "grpc-core",
     "group": "io.grpc", "artifact": "grpc-core",
     "version_re": rb"grpc-java-(?:okhttp|netty|core)/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]{1,16})?)"},
    # AndroidX / Jetpack & Material
    {"marker": b"Landroidx/core/app/", "name": "androidx-core",
     "group": "androidx.core", "artifact": "core"},
    {"marker": b"Landroidx/appcompat/app/", "name": "androidx-appcompat",
     "group": "androidx.appcompat", "artifact": "appcompat"},
    {"marker": b"Landroidx/fragment/app/", "name": "androidx-fragment",
     "group": "androidx.fragment", "artifact": "fragment"},
    {"marker": b"Landroidx/lifecycle/", "name": "androidx-lifecycle-runtime",
     "group": "androidx.lifecycle", "artifact": "lifecycle-runtime"},
    {"marker": b"Landroidx/room/", "name": "androidx-room-runtime",
     "group": "androidx.room", "artifact": "room-runtime"},
    {"marker": b"Landroidx/work/", "name": "androidx-work-runtime",
     "group": "androidx.work", "artifact": "work-runtime"},
    {"marker": b"Landroidx/navigation/", "name": "androidx-navigation-runtime",
     "group": "androidx.navigation", "artifact": "navigation-runtime"},
    {"marker": b"Landroidx/security/crypto/", "name": "androidx-security-crypto",
     "group": "androidx.security", "artifact": "security-crypto"},
    {"marker": b"Landroidx/biometric/", "name": "androidx-biometric",
     "group": "androidx.biometric", "artifact": "biometric"},
    {"marker": b"Landroidx/webkit/", "name": "androidx-webkit",
     "group": "androidx.webkit", "artifact": "webkit"},
    {"marker": b"Landroidx/compose/ui/", "name": "androidx-compose-ui",
     "group": "androidx.compose.ui", "artifact": "ui"},
    {"marker": b"Lcom/google/android/material/", "name": "material",
     "group": "com.google.android.material", "artifact": "material"},
    # Images, UI, DI & Async
    {"marker": b"Lcom/squareup/picasso/", "name": "picasso",
     "group": "com.squareup.picasso", "artifact": "picasso"},
    {"marker": b"Lcom/bumptech/glide/", "name": "glide",
     "group": "com.github.bumptech.glide", "artifact": "glide",
     "version_re": rb"glide[/ ](\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]{1,16})?)"},
    {"marker": b"Lcoil/", "name": "coil",
     "group": "io.coil-kt", "artifact": "coil"},
    {"marker": b"Lcoil3/", "name": "coil3",
     "group": "io.coil-kt.coil3", "artifact": "coil"},
    {"marker": b"Lcom/airbnb/lottie/", "name": "lottie",
     "group": "com.airbnb.android", "artifact": "lottie"},
    {"marker": b"Ldagger/internal/", "name": "dagger",
     "group": "com.google.dagger", "artifact": "dagger"},
    {"marker": b"Ldagger/hilt/android/", "name": "hilt-android",
     "group": "com.google.dagger", "artifact": "hilt-android"},
    {"marker": b"Lio/reactivex/rxjava3/", "name": "rxjava3",
     "group": "io.reactivex.rxjava3", "artifact": "rxjava"},
    {"marker": b"Lio/reactivex/internal/", "name": "rxjava2",
     "group": "io.reactivex.rxjava2", "artifact": "rxjava"},
    {"marker": b"Lorg/greenrobot/eventbus/", "name": "eventbus",
     "group": "org.greenrobot", "artifact": "eventbus"},
    # Google Play / Firebase / Cryptography / Storage / Telemetry
    {"marker": b"Lcom/google/firebase/", "name": "firebase-common",
     "group": "com.google.firebase", "artifact": "firebase-common",
     "version_re": rb"fire-(?:android|core|auth|messaging)/(\d+\.\d+\.\d+)"},
    {"marker": b"Lcom/google/android/gms/", "name": "play-services-base",
     "group": "com.google.android.gms", "artifact": "play-services-base"},
    {"marker": b"Lorg/bouncycastle/", "name": "bcprov-jdk15on",
     "group": "org.bouncycastle", "artifact": "bcprov-jdk15on",
     "version_re": rb"BouncyCastle Security Provider v(\d+\.\d+(?:\.\d+)?)"},
    {"marker": b"Lorg/conscrypt/", "name": "conscrypt-android",
     "group": "org.conscrypt", "artifact": "conscrypt-android",
     "version_re": rb"Conscrypt[/ ](\d+\.\d+\.\d+)"},
    {"marker": b"Lnet/sqlcipher/", "name": "android-database-sqlcipher",
     "group": "net.zetetic", "artifact": "android-database-sqlcipher",
     "version_re": rb"sqlcipher[/ ](\d+\.\d+\.\d+)"},
    {"marker": b"Lcom/google/crypto/tink/", "name": "tink-android",
     "group": "com.google.crypto.tink", "artifact": "tink-android"},
    {"marker": b"Lio/realm/", "name": "realm-android",
     "group": "io.realm", "artifact": "realm-android"},
    {"marker": b"Lio/sentry/", "name": "sentry-android",
     "group": "io.sentry", "artifact": "sentry-android",
     "version_re": rb"sentry\.java(?:\.android)?/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]{1,16})?)"},
    {"marker": b"Lcom/google/common/collect/", "name": "guava",
     "group": "com.google.guava", "artifact": "guava"},
    {"marker": b"Lorg/apache/commons/io/", "name": "commons-io",
     "group": "commons-io", "artifact": "commons-io"},
    # Cross-platform runtimes
    {"marker": b"Lio/flutter/", "name": "flutter",
     "group": "dev.flutter", "artifact": "flutter"},
    {"marker": b"Lcom/facebook/react/", "name": "react-native",
     "group": "com.facebook.react", "artifact": "react-native"},
)

# Package-prefix -> canonical Maven coordinate mapping shared by DEX BuildConfig
# and decompiled BuildConfig.java/Version.java extractors (longest prefix first).
_PACKAGE_MAVEN_PREFIXES: tuple[tuple[str, str, str], ...] = tuple(
    sorted(
        {
            (
                str(sig["marker"].decode("ascii")).lstrip("L").rstrip("/").replace("/", "."),
                str(sig["group"]),
                str(sig["artifact"]),
            )
            for sig in DEX_SIGNATURES
            if sig.get("group") and sig.get("artifact")
        },
        key=lambda row: -len(row[0]),
    )
) + (
    ("com.google.gson.internal", "com.google.code.gson", "gson"),
    ("okhttp3.internal", "com.squareup.okhttp3", "okhttp"),
)

_BUILDCONFIG_VER_VALUES_IGNORE = frozenset({
    "unspecified", "null", "none", "unknown", "n/a", "na", "debug", "release", "true", "false",
})
_BUILDCONFIG_JAVA_STR_RE = re.compile(
    r'\b(?:public|private|protected|static|final|\s)+String\s+([A-Z0-9_]{2,40})\s*=\s*"([^"\r\n]{1,128})"'
)
_BUILDCONFIG_KT_STR_RE = re.compile(
    r'\b(?:const\s+)?val\s+([A-Z0-9_]{2,40})\s*(?::\s*String)?\s*=\s*"([^"\r\n]{1,128})"'
)
_JAVA_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;?", re.MULTILINE)


class SbomValidationError(ValueError):
    """Raised when a built SBOM document fails schema validation."""


def _sbom_cfg(cfg: C.Config | dict | None) -> dict:
    sbom_cfg = (C.as_config(cfg).get("sbom") or {})
    return sbom_cfg if isinstance(sbom_cfg, dict) else {}


def _cfg_flag(cfg: C.Config | dict | None, key: str, default: bool) -> bool:
    val = _sbom_cfg(cfg).get(key, default)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def _dex_bounds(
    cfg: C.Config | dict | None,
    max_entry_bytes: int | None,
    max_total_bytes: int | None,
    max_entries: int | None,
) -> tuple[int, int, int]:
    """Resolve DEX scan bounds: explicit argument, else config, else default.

    ``sbom.dex_max_entry_bytes``, ``sbom.dex_max_total_bytes`` and
    ``sbom.dex_max_entries`` tune the caps for callers that do not pass them
    explicitly; a malformed value falls back to the module default.
    """
    sbom_cfg = _sbom_cfg(cfg)

    def _num(key: str, arg: int | None, default: int, ceiling: int = 1 << 40) -> int:
        if arg is not None and not isinstance(arg, bool):
            return max(1, min(ceiling, arg))
        raw = sbom_cfg.get(key)
        if raw is None or isinstance(raw, bool):
            return default
        try:
            parsed = int(raw)
        except (TypeError, ValueError):
            return default
        return max(1, min(ceiling, parsed))

    return (
        _num("dex_max_entry_bytes", max_entry_bytes, MAX_DEX_ENTRY_BYTES),
        _num("dex_max_total_bytes", max_total_bytes, MAX_DEX_TOTAL_BYTES),
        _num("dex_max_entries", max_entries, MAX_DEX_ENTRIES),
    )


def _utc_now() -> str:
    """RFC 3339 UTC timestamp (``Z`` suffix) for SBOM consumers."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# RFC 4122 namespace for deterministic CycloneDX serials (uuid5).  A fixed,
# self-declared namespace keeps the serial content-derived: two builds of the
# same inputs produce the same serial, two different inputs never collide by
# construction of the v5 digest.
_DETERMINISTIC_SERIAL_NAMESPACE = uuid.UUID("6f5c3d0a-2f4e-5e61-9a7b-3c8d1e0f4a52")


def _sbom_reproducibility(cfg: C.Config | dict | None) -> tuple[bool, float | None]:
    """Deterministic-mode flag and pinned epoch for one export.

    ``(False, None)`` is the default timestamped behaviour.  With
    ``sbom.deterministic`` the epoch resolves from SOURCE_DATE_EPOCH or
    ``sbom.source_date_epoch``; ``None`` means "no pin" — identifiers stay
    content-derived, but timestamps keep the current time (documented as not
    byte-reproducible without a pinned epoch).
    """
    c = C.as_config(cfg)
    if not _cfg_flag(c, "deterministic", False):
        return False, None
    return True, C.source_date_epoch(c, section="sbom")


def _deterministic_serial(doc_fingerprint: str) -> str:
    """Content-derived RFC-4122 UUID (v5) rendered as a CycloneDX URN serial."""
    return "urn:uuid:" + str(uuid.uuid5(_DETERMINISTIC_SERIAL_NAMESPACE, doc_fingerprint))


def _fingerprint_payload(dependencies: list[dict], name: str, version: str, apk_sha256: str) -> str:
    """Stable text over the inputs a document is built from."""
    payload = {
        "name": name,
        "version": version,
        "apk_sha256": apk_sha256,
        "dependencies": dependencies,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _match_library_package(pkg: str) -> tuple[str, str] | None:
    """Resolve a dotted Java/Kotlin package path to Maven ``(group, artifact)`` when known."""
    norm = (pkg or "").strip().strip(".")
    if not norm:
        return None
    for prefix, grp, art in _PACKAGE_MAVEN_PREFIXES:
        if norm == prefix or norm.startswith(prefix + "."):
            return grp, art
    return None


def _valid_version_token(val: str) -> str:
    """Validate an extracted version literal; return empty string if noisy/invalid."""
    text = (val or "").strip()
    if not text or text.lower() in _BUILDCONFIG_VER_VALUES_IGNORE:
        return ""
    if not re.fullmatch(r"\d+(?:\.\d+)+(?:[-+.][0-9A-Za-z._-]+)?", text):
        return ""
    if len(text) > 64:
        return ""
    return text


def _read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    """Decode unsigned LEB128 starting at ``offset``; return ``(value, next_offset)``."""
    result = 0
    shift = 0
    pos = offset
    limit = min(len(data), offset + 5)
    while pos < limit:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("invalid uleb128")


def _dex_string_at(
    data: bytes,
    string_ids_off: int,
    string_ids_size: int,
    idx: int,
    endian: str,
) -> str:
    """Decode one DEX MUTF-8 string at ``string_ids[idx]`` safely."""
    if idx < 0 or idx >= string_ids_size:
        return ""
    id_pos = string_ids_off + idx * 4
    if id_pos < 0 or id_pos + 4 > len(data):
        return ""
    (str_off,) = struct.unpack_from(f"{endian}I", data, id_pos)
    if str_off <= 0 or str_off >= len(data):
        return ""
    try:
        _utf16_len, pos = _read_uleb128(data, str_off)
    except ValueError:
        return ""
    end = data.find(b"\x00", pos, min(len(data), pos + 4096))
    if end < 0:
        return ""
    return data[pos:end].decode("utf-8", errors="replace")


def _skip_dex_encoded_value(data: bytes, pos: int, depth: int = 0) -> tuple[tuple[int, int] | None, int]:
    """Parse one DEX ``encoded_value``; return ``((vtype, raw_int_val) or None, next_pos)``."""
    if depth > 8 or pos >= len(data):
        raise ValueError("invalid encoded_value")
    header = data[pos]
    pos += 1
    vtype = header & 0x1F
    varg = (header >> 5) & 0x07

    if vtype in (0x1E, 0x1F):  # VALUE_NULL, VALUE_BOOLEAN
        return None, pos
    if vtype == 0x1C:  # VALUE_ARRAY
        cnt, pos = _read_uleb128(data, pos)
        if cnt > 4096:
            raise ValueError("oversized array")
        for _ in range(cnt):
            _, pos = _skip_dex_encoded_value(data, pos, depth + 1)
        return None, pos
    if vtype == 0x1D:  # VALUE_ANNOTATION
        _type_idx, pos = _read_uleb128(data, pos)
        cnt, pos = _read_uleb128(data, pos)
        if cnt > 4096:
            raise ValueError("oversized annotation")
        for _ in range(cnt):
            _name_idx, pos = _read_uleb128(data, pos)
            _, pos = _skip_dex_encoded_value(data, pos, depth + 1)
        return None, pos

    nbytes = (varg + 1) if vtype != 0x00 else 1
    if pos + nbytes > len(data):
        raise ValueError("truncated encoded_value")
    if vtype == 0x17:  # VALUE_STRING (unsigned LE integer of 1..4 bytes)
        val = int.from_bytes(data[pos:pos + nbytes], "little", signed=False)
        return (vtype, val), pos + nbytes
    return None, pos + nbytes


def extract_dex_buildconfigs(data: bytes, *, app_package: str = "") -> list[dict]:
    """Extract library ``BuildConfig`` / ``*Version`` static string constants from a DEX image."""
    if len(data) < 112 or data[:4] != b"dex\n" or data[7:8] != b"\x00":
        return []
    endian_tag = struct.unpack_from("<I", data, 40)[0]
    if endian_tag == 0x12345678:
        endian = "<"
    elif endian_tag == 0x78563412:
        endian = ">"
    else:
        return []

    string_ids_size, string_ids_off = struct.unpack_from(f"{endian}2I", data, 56)
    type_ids_size, type_ids_off = struct.unpack_from(f"{endian}2I", data, 64)
    field_ids_size, field_ids_off = struct.unpack_from(f"{endian}2I", data, 80)
    class_defs_size, class_defs_off = struct.unpack_from(f"{endian}2I", data, 96)

    if (
        string_ids_off + string_ids_size * 4 > len(data)
        or type_ids_off + type_ids_size * 4 > len(data)
        or field_ids_off + field_ids_size * 8 > len(data)
        or class_defs_off + class_defs_size * 32 > len(data)
    ):
        return []

    app_norm = (app_package or "").strip()
    out: list[dict] = []
    max_classes = min(class_defs_size, 250_000)

    for i in range(max_classes):
        off = class_defs_off + i * 32
        class_idx, _acc, _sup, _ifaces, _src, _ann, class_data_off, static_values_off = struct.unpack_from(
            f"{endian}8I", data, off
        )
        if class_data_off == 0 or static_values_off == 0:
            continue
        if class_data_off >= len(data) or static_values_off >= len(data):
            continue
        if class_idx >= type_ids_size:
            continue
        (desc_str_idx,) = struct.unpack_from(f"{endian}I", data, type_ids_off + class_idx * 4)
        desc = _dex_string_at(data, string_ids_off, string_ids_size, desc_str_idx, endian)
        if not (desc.startswith("L") and desc.endswith(";")):
            continue
        cls_name = desc[1:-1]
        short_cls = cls_name.rsplit("/", 1)[-1]
        if not (
            short_cls == "BuildConfig"
            or short_cls.endswith("BuildConfig")
            or short_cls in ("Version", "SdkVersion", "LibraryVersion", "PackageVersion")
        ):
            continue

        pkg_dot = cls_name.rsplit("/", 1)[0].replace("/", ".") if "/" in cls_name else ""
        try:
            pos = class_data_off
            static_cnt, pos = _read_uleb128(data, pos)
            _inst_cnt, pos = _read_uleb128(data, pos)
            _dir_cnt, pos = _read_uleb128(data, pos)
            _virt_cnt, pos = _read_uleb128(data, pos)
            if static_cnt <= 0 or static_cnt > 128:
                continue
            field_indices: list[int] = []
            cur_fidx = 0
            for _ in range(static_cnt):
                diff, pos = _read_uleb128(data, pos)
                _facc, pos = _read_uleb128(data, pos)
                cur_fidx += diff
                field_indices.append(cur_fidx)

            spos = static_values_off
            arr_cnt, spos = _read_uleb128(data, spos)
            constants: dict[str, str] = {}
            for k in range(min(arr_cnt, len(field_indices))):
                parsed_val, spos = _skip_dex_encoded_value(data, spos)
                if parsed_val is None or parsed_val[0] != 0x17:
                    continue
                fidx = field_indices[k]
                if fidx < 0 or fidx >= field_ids_size:
                    continue
                fname_idx = struct.unpack_from(f"{endian}I", data, field_ids_off + fidx * 8 + 4)[0]
                fname = _dex_string_at(data, string_ids_off, string_ids_size, fname_idx, endian)
                fval = _dex_string_at(data, string_ids_off, string_ids_size, parsed_val[1], endian)
                if fname and fval:
                    constants[fname] = fval
        except (ValueError, struct.error):
            continue

        dep = _dependency_from_buildconfig_map(
            constants,
            pkg_dot=pkg_dot,
            app_package=app_norm,
            source="dex-buildconfig",
            file_name=f"{cls_name.replace('/', '.')}.dex",
        )
        if dep is not None:
            out.append(dep)

    return out


def _dependency_from_buildconfig_map(
    constants: dict[str, str],
    *,
    pkg_dot: str,
    app_package: str,
    source: str,
    file_name: str,
) -> dict | None:
    """Convert extracted ``BuildConfig``/``Version`` string constants into a dependency dict."""
    app_id = str(constants.get("APPLICATION_ID") or "").strip()
    lib_pkg = str(constants.get("LIBRARY_PACKAGE_NAME") or constants.get("PACKAGE_NAME") or "").strip()
    candidate_pkg = lib_pkg or pkg_dot
    known_coords = _match_library_package(candidate_pkg)

    # Exclude the audited app's own BuildConfig unless it is unmistakably an external SDK.
    if app_package and (candidate_pkg == app_package or app_id == app_package):
        return None
    if app_id and not lib_pkg and known_coords is None:
        return None

    ver = ""
    for key in ("VERSION_NAME", "LIBRARY_VERSION", "SDK_VERSION", "VERSION", "BUILD_VERSION"):
        raw = str(constants.get(key) or "").strip()
        if raw:
            ver = _valid_version_token(raw)
            if ver:
                break
    if not ver:
        # Also handle USER_AGENT strings like "okhttp/4.12.0".
        ua = str(constants.get("USER_AGENT") or "").strip()
        m_ua = re.search(r"/(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)", ua)
        if m_ua:
            ver = _valid_version_token(m_ua.group(1))
    if not ver:
        return None

    if known_coords is not None:
        group, artifact = known_coords
    elif lib_pkg and "." in lib_pkg:
        group = lib_pkg
        artifact = lib_pkg.rsplit(".", 1)[-1]
    else:
        return None

    return {
        "fileName": file_name,
        "group": group,
        "artifact": artifact,
        "version": ver,
        "sha1": "",
        "identifiers": [f"pkg:maven/{group}/{artifact}@{ver}"],
        "source": source,
    }


def extract_source_versions(
    sources_dir: Path,
    *,
    app_package: str = "",
    max_files: int = 200,
    max_file_bytes: int = 65536,
) -> list[dict]:
    """Extract library ``BuildConfig.VERSION_NAME`` / version constants from decompiled sources."""
    root = Path(sources_dir)
    if not root.is_dir():
        return []

    deps: list[dict] = []
    scanned = 0
    for cur_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(cur_root) / d).is_symlink())
        for fname in sorted(files):
            if scanned >= max_files:
                break
            low = fname.lower()
            if not low.endswith((".java", ".kt")):
                continue
            if "buildconfig" not in low and "version" not in low:
                continue
            fpath = Path(cur_root) / fname
            if fpath.is_symlink():
                continue
            scanned += 1
            try:
                with fpath.open("rb") as fp:
                    raw = fp.read(max_file_bytes)
            except OSError:
                continue
            text = raw.decode("utf-8", errors="replace")
            m_pkg = _JAVA_PACKAGE_RE.search(text)
            pkg_dot = m_pkg.group(1).strip() if m_pkg else ""
            constants: dict[str, str] = {}
            for pat in (_BUILDCONFIG_JAVA_STR_RE, _BUILDCONFIG_KT_STR_RE):
                for m in pat.finditer(text):
                    constants[m.group(1)] = m.group(2)
            if not constants:
                continue
            try:
                rel = fpath.relative_to(root).as_posix()
            except ValueError:
                rel = fname
            dep = _dependency_from_buildconfig_map(
                constants,
                pkg_dot=pkg_dot,
                app_package=app_package,
                source="source-buildconfig",
                file_name=rel,
            )
            if dep is not None:
                deps.append(dep)
        if scanned >= max_files:
            break
    return dedupe_dependencies(deps)


def fingerprint_dex(
    apk: Path,
    *,
    cfg: C.Config | dict | None = None,
    max_entry_bytes: int | None = None,
    max_total_bytes: int | None = None,
    max_entries: int | None = None,
    app_package: str = "",
) -> tuple[list[dict], dict]:
    """Identify libraries inside an APK's DEX files by string signature and ``BuildConfig`` constants.

    Returns ``(dependencies, coverage)``.  Each dependency carries the same
    shape the SCA stage produces (fileName/group/artifact/version/sha1/
    identifiers) plus ``source="dex-fingerprint"`` (or ``"dex-buildconfig"``
    for static bytecode constants) so consumers can tell apart archive-derived
    inventory from bytecode evidence.  SHA-1 is empty: a DEX marker identifies
    a library inside a merged bytecode blob, not a standalone file.  ``coverage``
    records how much was scanned and whether any cap truncated the scan, so an
    incomplete fingerprint is never presented as a complete one.

    Memory safety: the APK's zip metadata is untrusted, so the caps are
    enforced on the bytes actually decompressed (each entry is read with a
    hard byte ceiling, never by trusting the declared ``file_size``), and an
    entry that fails to decompress (unsupported compression, encryption,
    corrupt deflate stream) is skipped with a truthful ``coverage`` reason
    instead of aborting the scan.  Scan bounds resolve in order: explicit
    keyword argument, else ``sbom.dex_max_*`` config, else module default.
    """
    max_entry_bytes, max_total_bytes, max_entries = _dex_bounds(
        cfg, max_entry_bytes, max_total_bytes, max_entries,
    )
    deps: list[dict] = []
    coverage = {"entries_scanned": 0, "bytes_scanned": 0, "truncated": False,
                "reason": ""}
    issues: list[str] = []
    try:
        with zipfile.ZipFile(apk) as z:
            dex_names = sorted(n for n in z.namelist() if n.endswith(".dex"))
            total = 0
            for name in dex_names:
                if coverage["entries_scanned"] >= max_entries:
                    coverage["truncated"] = True
                    issues.append(f"stopped after {max_entries} dex entries")
                    break
                # Read at most one byte past the entry cap: a decompression
                # bomb cannot allocate more than the ceiling before it is
                # detected, and an entry that fails to open or decompress
                # (unsupported compression, encryption, corrupt stream) is
                # skipped rather than aborting the scan.
                try:
                    with z.open(name) as fh:
                        data = fh.read(max_entry_bytes + 1)
                except Exception as exc:
                    coverage["truncated"] = True
                    issues.append(C.redact(
                        f"skipped {name}: unreadable dex entry ({type(exc).__name__})"
                    ))
                    continue
                if len(data) > max_entry_bytes:
                    coverage["truncated"] = True
                    issues.append(C.redact(
                        f"skipped {name}: decompresses past {max_entry_bytes} byte entry cap"
                    ))
                    continue
                if total + len(data) > max_total_bytes:
                    coverage["truncated"] = True
                    issues.append(
                        f"stopped after {total} bytes: {max_total_bytes} byte total cap"
                    )
                    break
                total += len(data)
                coverage["entries_scanned"] += 1
                coverage["bytes_scanned"] = total
                for sig in DEX_SIGNATURES:
                    if sig["marker"] not in data:
                        continue
                    version = ""
                    version_re = sig.get("version_re")
                    if version_re:
                        m = re.search(version_re, data)
                        if m:
                            version = m.group(1).decode("ascii", errors="replace")
                    deps.append(_marker_dependency(sig, version))
                if data[:4] == b"dex\n":
                    deps.extend(extract_dex_buildconfigs(data, app_package=app_package))
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error, EOFError, OSError) as exc:
        coverage["truncated"] = True
        coverage["reason"] = C.redact(f"cannot read DEX entries: {exc}")
        return [], coverage

    if coverage["truncated"]:
        coverage["reason"] = "; ".join(issues)
    else:
        coverage["reason"] = (f"completed: {coverage['entries_scanned']} dex file(s), "
                              f"{coverage['bytes_scanned']} bytes")
    deps = dedupe_dependencies(deps)
    return deps, coverage


def _marker_dependency(sig: dict[str, Any], version: str) -> dict:
    group = str(sig.get("group") or "")
    artifact = str(sig.get("artifact") or sig["name"])
    file_name = f"{C.slugify(artifact)}-{version}.dex" if version else f"{C.slugify(artifact)}.dex"
    identifiers: list[str] = []
    if group and artifact:
        identifiers.append(
            f"pkg:maven/{group}/{artifact}@{version}" if version
            else f"pkg:maven/{group}/{artifact}"
        )
    return {
        "fileName": file_name,
        "group": group,
        "artifact": artifact,
        "version": version,
        "sha1": "",
        "identifiers": identifiers,
        "source": "dex-fingerprint",
    }


def _extract_maven_from_identifiers(dep: dict) -> tuple[str, str] | None:
    """Return ``(group, artifact)`` from a ``pkg:maven/`` identifier when explicit fields are absent."""
    for raw in dep.get("identifiers") or []:
        text = str(raw or "").strip()
        if not text.startswith("pkg:maven/"):
            continue
        base = text[len("pkg:maven/"):].split("?", 1)[0].split("#", 1)[0]
        base = base.rsplit("@", 1)[0] if "@" in base else base
        if "/" in base:
            g, a = base.split("/", 1)
            g = urllib.parse.unquote(g).strip()
            a = urllib.parse.unquote(a).strip()
            if g and a:
                return g, a
    return None


def _base_purl_from_identifiers(dep: dict) -> str:
    """Return lowercase canonical base purl (without @version, ?qualifiers, #subpath), or ''."""
    for raw in dep.get("identifiers") or []:
        text = str(raw or "").strip()
        if not text.startswith("pkg:"):
            continue
        base = text.split("?", 1)[0].split("#", 1)[0]
        if "@" in base[4:]:
            base = base.rsplit("@", 1)[0]
        if base:
            return base.lower()
    return ""


def _dependency_key(dep: dict) -> tuple[str, str]:
    group = str(dep.get("group") or "").strip()
    artifact = str(dep.get("artifact") or "").strip()
    file_name = str(dep.get("fileName") or "").strip()
    source = str(dep.get("source") or "").strip()
    if not (group and artifact):
        extracted = _extract_maven_from_identifiers(dep)
        if extracted is not None:
            group, artifact = extracted
    if group and artifact:
        # Version is deliberately excluded from the key: a versioned archive
        # entry and a versionless DEX marker for the same coordinates are the
        # same library and must merge (dedupe_dependencies decides when two
        # *known* versions are genuinely different components).
        canon = OSV.MAVEN_COORDINATE_ALIASES.get((group, artifact), (group, artifact))
        return ("maven", f"{canon[0]}:{canon[1]}")
    if source in ("ios-framework", "cocoapods", "swift-package-manager") and artifact:
        return ("ios", artifact.lower())
    base_purl = _base_purl_from_identifiers(dep)
    if base_purl:
        return ("purl", base_purl)
    if file_name:
        return ("file", file_name)
    return ("name", artifact or file_name or "unknown")


def _source_priority(dep: dict) -> int:
    """Lower integer means higher provenance authority for component metadata."""
    src = str(dep.get("source") or "").strip().lower()
    if src in ("", "pom.properties", "apk-maven-pom", "meta-inf-version"):
        return 0
    if src in ("syft", "osv-scanner", "native-binary", "cocoapods", "swift-package-manager"):
        return 1
    if src in ("source-buildconfig", "dex-buildconfig", "ios-framework"):
        return 2
    if src == "dex-fingerprint":
        return 3
    return 1


def _merge_dependency(kept: dict, dep: dict) -> None:
    """Merge ``dep`` into ``kept`` without discarding known coordinates or hashes."""
    kept_version = str(kept.get("version") or "").strip()
    incoming_version = str(dep.get("version") or "").strip()
    if not kept_version and incoming_version:
        kept["version"] = incoming_version
        kept_version = incoming_version

    if not str(kept.get("sha1") or "").strip() and str(dep.get("sha1") or "").strip():
        kept["sha1"] = dep["sha1"]

    # Full SwiftPM revisions and CocoaPods dependency edges survive merges:
    # a pin merged with its bundled framework must not lose either.
    if not str(kept.get("revision") or "").strip() and str(dep.get("revision") or "").strip():
        kept["revision"] = str(dep["revision"]).strip()
    kept_edges = kept.get("depends_on") if isinstance(kept.get("depends_on"), list) else []
    merged_edges = [str(e).strip() for e in kept_edges if str(e).strip()]
    incoming_edges = dep.get("depends_on") if isinstance(dep.get("depends_on"), list) else []
    for edge in incoming_edges:
        text = str(edge).strip()
        if text and text not in merged_edges:
            merged_edges.append(text)
    if merged_edges:
        kept["depends_on"] = merged_edges

    kept_prio = _source_priority(kept)
    inc_prio = _source_priority(dep)
    kept_source = str(kept.get("source") or "").strip()
    incoming_source = str(dep.get("source") or "").strip()

    if inc_prio < kept_prio:
        if dep.get("fileName"):
            kept["fileName"] = dep["fileName"]
        if incoming_source:
            kept["source"] = incoming_source
        elif str(dep.get("sha1") or "").strip() and kept_source == "dex-fingerprint":
            kept.pop("source", None)
    elif kept_source == "dex-fingerprint" and incoming_source != "dex-fingerprint":
        if dep.get("fileName"):
            kept["fileName"] = dep["fileName"]
        if incoming_source:
            kept["source"] = incoming_source
        elif str(dep.get("sha1") or "").strip():
            kept.pop("source", None)
    elif kept_source == "ios-framework" and incoming_source in ("cocoapods", "swift-package-manager"):
        kept["source"] = incoming_source

    kg = str(kept.get("group") or "").strip()
    ka = str(kept.get("artifact") or "").strip()
    dg = str(dep.get("group") or "").strip()
    da = str(dep.get("artifact") or "").strip()
    if not kg and dg:
        kept["group"] = dg
        kg = dg
    if not ka and da:
        kept["artifact"] = da
        ka = da

    # Promote aliased coordinates (e.g. DEX okhttp3) to canonical Maven (okhttp)
    # whenever at least one merged entry carries the authoritative canonical name.
    promoted_from: tuple[str, str] | None = None
    if kg and ka and dg and da:
        ck = OSV.MAVEN_COORDINATE_ALIASES.get((kg, ka), (kg, ka))
        cd = OSV.MAVEN_COORDINATE_ALIASES.get((dg, da), (dg, da))
        if ck == cd and ((kg, ka) == ck or (dg, da) == ck) and (kg, ka) != (dg, da):
            promoted_from = (kg, ka) if (dg, da) == ck else (dg, da)
            kept["group"], kept["artifact"] = ck
            kg, ka = ck

    merged_ids: list[str] = []
    for src_ids in (kept.get("identifiers") or [], dep.get("identifiers") or []):
        if not isinstance(src_ids, list):
            continue
        for ident in src_ids:
            text = str(ident).strip()
            if not text:
                continue
            if promoted_from is not None:
                alias_prefix = f"pkg:maven/{promoted_from[0]}/{promoted_from[1]}"
                if text == alias_prefix or text.startswith(alias_prefix + "@"):
                    continue
            if text not in merged_ids:
                merged_ids.append(text)
    group = kg
    artifact = ka
    if group and artifact and kept_version:
        bare_purl = f"pkg:maven/{group}/{artifact}"
        versioned_purl = f"{bare_purl}@{kept_version}"
        if versioned_purl not in merged_ids:
            merged_ids.append(versioned_purl)
        merged_ids = [i for i in merged_ids if i != bare_purl]
    elif not group and merged_ids:
        if artifact and kept_version:
            generic_bare = f"pkg:generic/{artifact}"
            generic_ver = f"{generic_bare}@{kept_version}"
            if generic_bare in merged_ids and generic_ver in merged_ids:
                merged_ids = [i for i in merged_ids if i != generic_bare]
        # Prefer authoritative package-manager PURLs (cocoapods/swift) over generic bundle IDs.
        def _purl_priority(p: str) -> int:
            if p.startswith(("pkg:cocoapods/", "pkg:swift/", "pkg:maven/", "pkg:npm/", "pkg:pypi/")):
                return 0
            if p.startswith("pkg:generic/"):
                return 2
            return 1
        merged_ids.sort(key=_purl_priority)
    if merged_ids:
        kept["identifiers"] = merged_ids


def dedupe_dependencies(dependencies: list[dict]) -> list[dict]:
    """Collapse duplicate inventory entries into one component per library.

    A DEX marker and an extracted jar can both describe the same library, so
    duplicates merge: an unknown version is filled in from whichever source
    knows it.  Two entries that both carry a *concrete* version stay separate
    when those versions differ, because an APK can genuinely bundle two
    versions of one library and an SBOM must not hide either one.
    """
    out: list[dict] = []
    by_key: dict[tuple[str, str], list[int]] = {}
    for dep in dependencies:
        if not isinstance(dep, dict):
            continue
        key = _dependency_key(dep)
        incoming_version = str(dep.get("version") or "").strip()
        merged = False
        for pos in by_key.get(key, []):
            kept = out[pos]
            kept_version = str(kept.get("version") or "").strip()
            if kept_version and incoming_version and kept_version != incoming_version:
                continue  # genuinely different versions: separate components
            _merge_dependency(kept, dep)
            merged = True
            break
        if not merged:
            by_key.setdefault(key, []).append(len(out))
            out.append(copy.deepcopy(dep))
    return out


_CVE_CONF_RANK = {"confirmed": 3, "likely": 2, "potential": 1}


def _advisory_keys(f: dict) -> list[str]:
    """Return normalized uppercase advisory identifiers for deduplication."""
    keys: list[str] = []
    for field in ("cve", "advisory_id", "osv_id"):
        val = str(f.get(field) or "").strip().upper()
        if val and val not in keys:
            keys.append(val)
    for alias in (f.get("aliases") or []):
        if isinstance(alias, str):
            val = alias.strip().upper()
            if val and val not in keys:
                keys.append(val)
    return keys


def _norm_dep_name(f: dict) -> str:
    dep = str(f.get("dependency") or "").strip()
    if not dep:
        return ""
    if "/" in dep or "\\" in dep:
        return Path(dep.replace("\\", "/")).name.lower()
    return dep.lower()


def _stem_without_version(stem: str) -> str:
    """Drop a trailing ``-<version>`` qualifier from an artifact stem, linearly.

    Mirrors the anchored ``(.+?)-(\\d+\\.\\d+[0-9A-Za-z._-]*)$`` split: the
    earliest hyphen whose tail is digits, a dot, digits, then only version
    characters wins.  A single pass records the last character that can never
    appear in a version tail and the last non-ASCII digit (which may only sit
    inside the version's digit runs), so each candidate hyphen is checked
    against those bounds instead of rescanning the tail.
    """
    end = len(stem) - 1 if stem.endswith("\n") else len(stem)
    if end <= 0 or stem.find("\n", 0, end) != -1:
        return stem
    last_hard = -1
    last_soft = -1
    for idx in range(end):
        ch = stem[idx]
        o = ord(ch)
        if o < 128:
            if 48 <= o <= 57 or 65 <= o <= 90 or 97 <= o <= 122 or ch in "-._":
                continue
            last_hard = idx
        elif ch.isdecimal():
            last_soft = idx
        else:
            last_hard = idx
    pos = stem.find("-", max(1, last_hard), end)
    while pos != -1:
        v = pos + 1
        if v < end and stem[v].isdecimal():
            d = v
            while d < end and stem[d].isdecimal():
                d += 1
            if d < end and stem[d] == ".":
                e = d + 1
                if e < end and stem[e].isdecimal():
                    while e < end and stem[e].isdecimal():
                        e += 1
                    if e > last_soft:
                        return stem[:pos]
        pos = stem.find("-", pos + 1, end)
    return stem


def cve_component_tokens(f: dict) -> tuple[str | None, str]:
    """Return ``(canonical_coord, bare_artifact)`` for cross-engine CVE deduplication."""
    dep = str(f.get("dependency") or "").strip()
    ver = str(f.get("version") or "").strip()
    group = str(f.get("group") or "").strip()
    artifact = str(f.get("artifact") or "").strip()
    if group and artifact:
        canon = OSV.MAVEN_COORDINATE_ALIASES.get((group, artifact), (group, artifact))
        return f"{canon[0]}:{canon[1]}".lower(), canon[1].lower()

    meta_coords = OSV.parse_meta_inf_version_name(dep)
    if meta_coords is not None:
        canon = OSV.MAVEN_COORDINATE_ALIASES.get(meta_coords, meta_coords)
        return f"{canon[0]}:{canon[1]}".lower(), canon[1].lower()

    if dep.startswith("pkg:maven/"):
        body = dep[len("pkg:maven/"):].split("?", 1)[0].split("#", 1)[0]
        body = body.rsplit("@", 1)[0] if "@" in body else body
        if "/" in body:
            g, a = body.split("/", 1)
            canon = OSV.MAVEN_COORDINATE_ALIASES.get((g, a), (g, a))
            return f"{canon[0]}:{canon[1]}".lower(), canon[1].lower()

    base = _norm_dep_name(f)
    if ":" in base:
        g, a = base.split(":", 1)
        canon = OSV.MAVEN_COORDINATE_ALIASES.get((g, a), (g, a))
        return f"{canon[0]}:{canon[1]}".lower(), canon[1].lower()

    stem = base
    for ext in (".jar", ".aar", ".dex", ".so"):
        if stem.endswith(ext):
            stem = stem[:-len(ext)]
            break
    if ver and stem.endswith("-" + ver.lower()):
        stem = stem[:-(len(ver) + 1)]
    else:
        stem = _stem_without_version(stem)
    if stem == "okhttp3":
        stem = "okhttp"
    return None, stem or base


def _finding_sources(f: dict) -> list[str]:
    out: list[str] = []
    raw_sources = f.get("sources")
    if isinstance(raw_sources, (list, tuple, set)):
        for s in raw_sources:
            text = str(s or "").strip()
            if text and text not in out:
                out.append(text)
    raw_src = str(f.get("source") or "").strip()
    if raw_src:
        for part in raw_src.split("+"):
            part = part.strip()
            if part and part not in out:
                out.append(part)
    return out


def _merge_reachability_fields(kept: dict, dup: dict) -> None:
    """Carry reachability annotations across a duplicate advisory merge.

    Two engines reporting the same advisory normally compute the same
    verdict for the same component; a disagreement means the two reports
    resolved to different component identities, and no claim survives that
    ambiguity (unknown dominates).  A missing verdict is filled in from the
    duplicate, and the bounded evidence lists are unioned either way.
    """
    kept_reach = str(kept.get("reachability") or "").strip()
    dup_reach = str(dup.get("reachability") or "").strip()
    if kept_reach and dup_reach and kept_reach != dup_reach:
        kept.pop("reachability", None)
        kept.pop("reachability_evidence", None)
        note = str(kept.get("reachability_annotation") or "").strip()
        conflict = (
            "duplicate advisory reports disagree on reachability "
            f"({kept_reach} vs {dup_reach}); verdict withdrawn"
        )
        kept["reachability_annotation"] = f"{note}; {conflict}" if note else f"({conflict})"
    elif not kept_reach and dup_reach:
        kept["reachability"] = dup_reach

    if not str(kept.get("reachability_annotation") or "").strip() and dup.get("reachability_annotation"):
        kept["reachability_annotation"] = dup["reachability_annotation"]

    kept_ev = kept.get("reachability_evidence")
    dup_ev = dup.get("reachability_evidence")
    if isinstance(dup_ev, list) and dup_ev:
        merged_ev = [e for e in (kept_ev if isinstance(kept_ev, list) else []) if isinstance(e, dict)]
        for item in dup_ev:
            if isinstance(item, dict) and item not in merged_ev and len(merged_ev) < 6:
                merged_ev.append(item)
        if merged_ev:
            kept["reachability_evidence"] = merged_ev


def _merge_cve_finding(kept: dict, dup: dict) -> None:
    """Merge a duplicate advisory report into the kept finding, worst-case wins.

    Severity, confidence and CVSS keep the strongest observation, and
    identifiers (aliases, CWEs, references) and engine provenance are unioned,
    so merging can never silently lower severity or lose source attribution.
    """
    kept_sev = str(kept.get("severity") or "").lower()
    dup_sev = str(dup.get("severity") or "").lower()
    if C.SEV_ORDER.get(dup_sev, 0) > C.SEV_ORDER.get(kept_sev, 0):
        kept["severity"] = dup_sev
    if not str(kept.get("version") or "").strip() and str(dup.get("version") or "").strip():
        kept["version"] = dup["version"]
    try:
        if float(dup.get("cvss") or 0) > float(kept.get("cvss") or 0):
            kept["cvss"] = dup["cvss"]
    except (TypeError, ValueError):
        pass
    kept_conf = str(kept.get("confidence") or "").lower()
    dup_conf = str(dup.get("confidence") or "").lower()
    if _CVE_CONF_RANK.get(dup_conf, 0) > _CVE_CONF_RANK.get(kept_conf, 0):
        kept["confidence"] = dup["confidence"]
    if not str(kept.get("evidence") or "").strip() and str(dup.get("evidence") or "").strip():
        kept["evidence"] = dup["evidence"]
    if not str(kept.get("osv_id") or "").strip() and str(dup.get("osv_id") or "").strip():
        kept["osv_id"] = dup["osv_id"]
    kept_cve = str(kept.get("cve") or "").strip()
    dup_cve = str(dup.get("cve") or "").strip()
    if dup_cve.upper().startswith("CVE-") and not kept_cve.upper().startswith("CVE-"):
        kept["cve"] = dup_cve

    kept_rule = str(kept.get("rule_id") or "").strip()
    dup_rule = str(dup.get("rule_id") or "").strip()
    also = [str(a).strip() for a in (kept.get("also_reported_as") or []) if str(a).strip()]
    if dup_rule == "SCA-CVE" and kept_rule and kept_rule != "SCA-CVE":
        if kept_rule not in also:
            also.append(kept_rule)
        kept["rule_id"] = "SCA-CVE"
    elif dup_rule and kept_rule and dup_rule != kept_rule and dup_rule not in also:
        also.append(dup_rule)
    for a in (dup.get("also_reported_as") or []):
        text = str(a).strip()
        if text and text != kept.get("rule_id") and text not in also:
            also.append(text)
    if also:
        kept["also_reported_as"] = sorted(set(also))

    merged_sources = sorted(set(_finding_sources(kept)) | set(_finding_sources(dup)))
    if merged_sources:
        kept["source"] = "+".join(merged_sources)
        if len(merged_sources) > 1 or isinstance(kept.get("sources"), list) or isinstance(dup.get("sources"), list):
            kept["sources"] = merged_sources

    _merge_reachability_fields(kept, dup)

    for field in ("aliases", "cwes", "references"):
        dup_vals = dup.get(field)
        if not isinstance(dup_vals, list):
            continue
        kept_vals = kept.get(field)
        if not isinstance(kept_vals, list):
            kept_vals = []
            kept[field] = kept_vals
        for v in dup_vals:
            if v not in kept_vals:
                kept_vals.append(v)


def dedupe_cves(findings: list[dict]) -> list[dict]:
    """Collapse duplicate known-vulnerability findings, merging worst case.

    Two engines can report the same advisory for the same component (for
    example dependency-check, built-in OSV / offline DB, and ``osv_scanner``).
    Matching checks all advisory ids (``cve``, ``advisory_id``, ``osv_id``,
    ``aliases``) paired with normalized dependency tokens (canonical Maven
    coordinate when available, plus stripped artifact stem across archive names,
    ``META-INF/*.version`` markers, and ``group:artifact`` strings). Findings
    carrying distinct known Maven coordinates never falsely collide on artifact
    name alone. Findings without an advisory id are never deduped this way.
    Order is preserved, so the result is deterministic.
    """
    out: list[dict] = []
    by_coord: dict[tuple[str, str], list[int]] = {}
    by_bare: dict[tuple[str, str], list[int]] = {}

    def _index_finding(idx: int, item: dict, coord: str | None, bare: str) -> None:
        for adv in _advisory_keys(item):
            if coord:
                bkt = by_coord.setdefault((adv, coord), [])
                if idx not in bkt:
                    bkt.append(idx)
            if bare:
                bkt2 = by_bare.setdefault((adv, bare), [])
                if idx not in bkt2:
                    bkt2.append(idx)

    def _compatible_component(kept: dict, coord: str | None, bare: str) -> bool:
        k_coord, k_bare = cve_component_tokens(kept)
        if coord and k_coord:
            return coord == k_coord
        if bare and k_bare:
            return bare == k_bare
        return False

    for f in findings:
        if not isinstance(f, dict):
            continue
        adv_keys = _advisory_keys(f)
        if not adv_keys:
            out.append(copy.deepcopy(f))
            continue
        coord, bare = cve_component_tokens(f)
        version = str(f.get("version") or "").strip()

        seen_cands: list[int] = []
        for adv in adv_keys:
            for idx in (by_coord.get((adv, coord), []) if coord else []):
                if idx not in seen_cands:
                    seen_cands.append(idx)
            for idx in (by_bare.get((adv, bare), []) if bare else []):
                if idx not in seen_cands:
                    seen_cands.append(idx)

        compat_cands = [i for i in seen_cands if _compatible_component(out[i], coord, bare)]
        pos = None
        if version:
            for idx in compat_cands:
                if str(out[idx].get("version") or "").strip() == version:
                    pos = idx
                    break
            if pos is None:
                # A versioned report merges into a versionless report of the
                # same component (which then inherits the version), but never
                # into a report of a *different* known version.
                for idx in compat_cands:
                    if not str(out[idx].get("version") or "").strip():
                        pos = idx
                        break
        else:
            # An unknown-version report matches any versionless report, and
            # merges into a versioned one only when exactly one version has
            # been reported: with several versions in play the advisory cannot
            # be attributed to any of them, so it stays separate.
            versioned = [
                i for i in compat_cands
                if str(out[i].get("version") or "").strip()
            ]
            if len(versioned) == 1:
                pos = versioned[0]
            elif not versioned and compat_cands:
                pos = compat_cands[0]

        if pos is not None:
            _merge_cve_finding(out[pos], f)
            n_coord, n_bare = cve_component_tokens(out[pos])
            _index_finding(pos, out[pos], n_coord, n_bare)
            continue
        out.append(copy.deepcopy(f))
        _index_finding(len(out) - 1, out[-1], coord, bare)
    return out


def _encode_purl_part(value: str) -> str:
    return urllib.parse.quote(value, safe=".-_~")


def _purl_for(dep: dict) -> str:
    """Return a whitespace-free package-url for one inventory entry, or '' when impossible."""
    group = str(dep.get("group") or "").strip()
    artifact = str(dep.get("artifact") or "").strip()
    version = str(dep.get("version") or "").strip()
    if group and artifact:
        base = f"pkg:maven/{_encode_purl_part(group)}/{_encode_purl_part(artifact)}"
        if version:
            return f"{base}@{_encode_purl_part(version)}"
    for ident in dep.get("identifiers") or []:
        text = re.sub(r"\s+", "%20", str(ident).strip())
        if text.startswith("pkg:"):
            return text
    if group and artifact:
        return f"pkg:maven/{_encode_purl_part(group)}/{_encode_purl_part(artifact)}"
    if artifact and version:
        return f"pkg:generic/{_encode_purl_part(artifact)}@{_encode_purl_part(version)}"
    file_name = str(dep.get("fileName") or "").strip()
    if file_name:
        return f"pkg:generic/{_encode_purl_part(C.slugify(file_name))}"
    return ""


def _bom_ref_for(dep: dict, purl: str) -> str:
    group = str(dep.get("group") or "").strip()
    artifact = str(dep.get("artifact") or "").strip()
    version = str(dep.get("version") or "").strip()
    if group and artifact:
        ref = f"pkg:maven/{group}/{artifact}" + (f"@{version}" if version else "")
    elif purl:
        ref = purl
    else:
        ref = f"secaudit:dep:{C.slugify(str(dep.get('fileName') or artifact or 'unknown'))}"
    return ref


def _sha1_hash_content(dep: dict) -> dict | None:
    sha1 = str(dep.get("sha1") or "").strip().lower()
    if sha1 and re.fullmatch(r"[0-9a-f]{40}", sha1):
        return {"alg": "SHA-1", "content": sha1}
    return None


def _cdx_component(dep: dict) -> dict:
    """Build one CycloneDX component from an inventory entry."""
    group = str(dep.get("group") or "").strip()
    artifact = str(dep.get("artifact") or "").strip()
    version = str(dep.get("version") or "").strip()
    file_name = str(dep.get("fileName") or "").strip()
    name = artifact or file_name or "unknown"
    purl = _purl_for(dep)
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": _bom_ref_for(dep, purl),
        "name": name,
    }
    if group:
        component["group"] = group
    if version:
        component["version"] = version
    if purl:
        component["purl"] = purl
    hashes = _sha1_hash_content(dep)
    if hashes:
        component["hashes"] = [hashes]
    source = str(dep.get("source") or "").strip()
    properties: list[dict[str, str]] = []
    if source:
        properties.append({"name": "secaudit:origin", "value": source})
    if file_name and file_name != name:
        # Provenance: which extracted archive (or dex blob) proved the component.
        properties.append({"name": "secaudit:fileName", "value": file_name})
    revision = str(dep.get("revision") or "").strip()
    if revision:
        # A SwiftPM commit pin: kept out of `version`/`purl` (a commit is not
        # a semantic version) but preserved verbatim for reproducibility.
        properties.append({"name": "secaudit:revision", "value": revision})
    if properties:
        component["properties"] = properties
    return component


def build_cyclonedx(
    dependencies: list[dict],
    *,
    name: str = "",
    version: str = "",
    apk_sha256: str = "",
    timestamp: str | None = None,
    serial_number: str | None = None,
) -> dict:
    """Serialize the dependency inventory as a CycloneDX 1.5 document.

    The audited application itself is the BOM's ``metadata.component`` with
    its APK SHA-256; every inventory entry becomes a library component.
    ``serial_number`` may be supplied for reproducibility in tests; production
    callers get a fresh RFC-4122 UUID per generation.
    """
    dep_component_pairs = [(d, _cdx_component(d)) for d in dependencies if isinstance(d, dict)]
    components = [component for _dep, component in dep_component_pairs]

    # bom-ref values must be unique within a BOM; disambiguate deterministically.
    seen_refs: dict[str, int] = {}
    for component in components:
        ref = component["bom-ref"]
        if ref in seen_refs:
            seen_refs[ref] += 1
            component["bom-ref"] = f"{ref}#{seen_refs[ref]}"
        else:
            seen_refs[ref] = 1

    app_component: dict[str, Any] = {
        "type": "application",
        "bom-ref": "secaudit:application",
        "name": name or "unknown",
    }
    if version:
        app_component["version"] = version
    if apk_sha256 and re.fullmatch(r"[0-9a-f]{64}", apk_sha256.lower()):
        app_component["hashes"] = [{"alg": "SHA-256", "content": apk_sha256.lower()}]

    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": CDX_SPEC_VERSION,
        "serialNumber": serial_number or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            # RFC 3339 UTC: SBOM consumers validate `metadata.timestamp`
            # against the CycloneDX date-time format.
            "timestamp": timestamp or _utc_now(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "SecAudit",
                        "version": C.package_version(),
                    }
                ]
            },
            "component": app_component,
        },
    }
    if components:
        doc["components"] = components

    # Dependency-graph edges (CocoaPods subspec dependencies) ride the
    # standard `dependencies` section, resolved against the final
    # (disambiguated) bom-refs.  Only edges that resolve to a component in
    # this BOM are emitted: the section never invents a reference, and
    # components without edges are simply not listed.
    ref_by_artifact: dict[str, str] = {}
    for dep, component in dep_component_pairs:
        artifact = str(dep.get("artifact") or "").strip().lower()
        if artifact and artifact not in ref_by_artifact:
            ref_by_artifact[artifact] = component["bom-ref"]
    graph: list[dict[str, Any]] = []
    for dep, component in dep_component_pairs:
        edges = dep.get("depends_on") if isinstance(dep.get("depends_on"), list) else []
        resolved: list[str] = []
        for edge in edges:
            target = ref_by_artifact.get(str(edge).strip().lower())
            if target and target != component["bom-ref"] and target not in resolved:
                resolved.append(target)
        if resolved:
            graph.append({"ref": component["bom-ref"], "dependsOn": resolved})
    if graph:
        doc["dependencies"] = graph
    return doc


def _spdx_ref_id(index: int, dep: dict) -> str:
    """Deterministic, schema-valid SPDXRef id (letters, digits, dot, dash)."""
    base = dep.get("artifact") or dep.get("fileName") or "package"
    slug = re.sub(r"[^A-Za-z0-9.-]+", "-", str(base)).strip("-") or "package"
    return f"SPDXRef-Package-{index}-{slug[:48]}"


def build_spdx(
    dependencies: list[dict],
    *,
    name: str = "",
    version: str = "",
    apk_sha256: str = "",
    created: str | None = None,
    document_namespace: str | None = None,
) -> dict:
    """Serialize the dependency inventory as an SPDX 2.3 JSON document.

    SPDX requires every package to carry a download location and license
    fields; unknown values are expressed with the specification's
    ``NOASSERTION`` convention rather than invented.  ``document_namespace``
    may be supplied for reproducibility in tests.
    """
    created_at = created or _utc_now()
    # SPDX requires the namespace to uniquely identify the document.  With an
    # APK hash the identity is content-based; without one (an APK whose
    # inventory was never built) a timestamp + random suffix keeps two
    # same-named apps from colliding.
    if apk_sha256:
        identity = apk_sha256[:16]
    else:
        identity = (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
                    + "-" + uuid.uuid4().hex[:12])
    namespace = document_namespace or (
        f"https://secaudit.local/sbom/{C.slugify(name or 'unknown')}/{identity}"
    )
    tool_creator = f"Tool: SecAudit-{C.package_version()}"

    root_ref = "SPDXRef-ROOT-PACKAGE"
    packages = [{
        "SPDXID": root_ref,
        "name": name or "unknown",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        **({"versionInfo": version} if version else {}),
    }]

    relationships: list[dict[str, str]] = [{
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relatedSpdxElement": root_ref,
        "relationshipType": "DESCRIBES",
    }]

    component_index = 0
    spdx_ref_by_artifact: dict[str, str] = {}
    depends_on_by_ref: dict[str, list[str]] = {}
    for dep in dependencies:
        if not isinstance(dep, dict):
            continue
        component_index += 1
        ref = _spdx_ref_id(component_index, dep)
        dep_version = str(dep.get("version") or "").strip()
        package: dict[str, Any] = {
            "SPDXID": ref,
            "name": str(dep.get("artifact") or dep.get("fileName") or "unknown"),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            **({"versionInfo": dep_version} if dep_version else {}),
        }
        group = str(dep.get("group") or "").strip()
        if group:
            package["supplier"] = f"Organization: {group}"
        purl = _purl_for(dep)
        if purl:
            package["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }]
        sha1 = str(dep.get("sha1") or "").strip().lower()
        if sha1 and re.fullmatch(r"[0-9a-f]{40}", sha1):
            package["checksums"] = [{"algorithm": "SHA1", "checksumValue": sha1}]
        revision = str(dep.get("revision") or "").strip()
        if revision:
            # A SwiftPM commit pin: kept out of `versionInfo` (a commit is
            # not a semantic version) but preserved verbatim.
            package["comment"] = f"SecAudit revision pin: {revision}"
        source = str(dep.get("source") or "").strip()
        if source:
            package["sourceInfo"] = f"SecAudit inventory origin: {source}"
        packages.append(package)
        relationships.append({
            "spdxElementId": root_ref,
            "relatedSpdxElement": ref,
            "relationshipType": "CONTAINS",
        })
        artifact = str(dep.get("artifact") or "").strip().lower()
        if artifact and artifact not in spdx_ref_by_artifact:
            spdx_ref_by_artifact[artifact] = ref
        edges = dep.get("depends_on") if isinstance(dep.get("depends_on"), list) else []
        if edges:
            depends_on_by_ref[ref] = [str(e).strip() for e in edges if str(e).strip()]

    # Dependency-graph edges (CocoaPods subspec dependencies) as DEPENDS_ON
    # relationships, resolved against the SPDX ids generated above.  Only
    # edges that resolve to a package in this document are emitted; edges
    # that differ only in case resolve to one package, so the resolved
    # targets are deduplicated per source element.
    for ref, edges in depends_on_by_ref.items():
        resolved_targets: list[str] = []
        for edge in edges:
            target = spdx_ref_by_artifact.get(edge.lower())
            if not target or target == ref or target in resolved_targets:
                continue
            resolved_targets.append(target)
        for target in resolved_targets:
            relationships.append({
                "spdxElementId": ref,
                "relatedSpdxElement": target,
                "relationshipType": "DEPENDS_ON",
            })

    return {
        "spdxVersion": SPDX_VERSION,
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name or "unknown",
        "documentNamespace": namespace,
        "creationInfo": {
            "created": created_at,
            "creators": [tool_creator],
        },
        "packages": packages,
        "relationships": relationships,
    }


_VALIDATOR_CACHE: dict[str, Any] = {}


def _validator_for(schema_path: Path):
    """Compile (and cache) a jsonschema validator for a vendored schema file.

    Format checking is enabled: the SBOM schemas constrain timestamps and
    other typed fields with ``format``, and a document that violates them
    would be rejected by strict downstream consumers even though plain
    validation passes.
    """
    key = str(schema_path)
    validator = _VALIDATOR_CACHE.get(key)
    if validator is None:
        if jsonschema is None:
            # Same contract as schema._validator: unreachable while the
            # module-level import made the dependency mandatory; now it fails
            # here, naming the missing dependency, instead of at import time.
            raise ImportError(
                "jsonschema is required to validate SBOM documents - install"
                " the pinned requirements (requirements.txt)")
        schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
        validator_cls = jsonschema.validators.validator_for(schema)
        validator_cls.check_schema(schema)
        validator = validator_cls(schema, format_checker=jsonschema.FormatChecker())
        _VALIDATOR_CACHE[key] = validator
    return validator


def validate_cyclonedx(doc: Any) -> list[str]:
    """Validate a CycloneDX document against the vendored 1.5 schema."""
    errors = sorted(_validator_for(CDX_SCHEMA).iter_errors(doc),
                    key=lambda e: list(e.path))
    return [f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}"
            for e in errors]


def validate_spdx(doc: Any) -> list[str]:
    """Validate an SPDX document against the vendored 2.3 schema."""
    errors = sorted(_validator_for(SPDX_SCHEMA).iter_errors(doc),
                    key=lambda e: list(e.path))
    return [f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}"
            for e in errors]


def _app_metadata(base: Path, apk: Path | None = None, *, cfg: C.Config | dict | None = None) -> dict:
    """Application name/version/SHA-256 from the inventory, with sane fallbacks.

    The SHA-256 is resolved the same way the SCA stage resolves it: the
    inventory hash when present, otherwise ``aab_sha256`` for extracted AAB
    targets, otherwise a direct hash of the APK bytes.  Deriving it identically
    in both stages is what makes an SCA inventory usable when the inventory
    stage was skipped.
    """
    inv = C.read_json(base / "inventory.json") or {}
    if not isinstance(inv, dict):
        inv = {}
    badging = inv.get("badging") if isinstance(inv.get("badging"), dict) else {}
    lines = badging.get("lines") if isinstance(badging.get("lines"), dict) else {}
    firsts = badging.get("firsts") if isinstance(badging.get("firsts"), dict) else {}
    pkg_line = (lines.get("package") or [""])[0]
    m = re.search(r"versionName='([^']+)'", pkg_line)
    version = m.group(1) if m else ""
    if not version:
        # aapt keeps versionName on the package line; the badging "firsts"
        # map is the structured fallback when the line shape differs.
        version = str(firsts.get("versionName") or "")
    if not version:
        # iOS inventory stores CFBundleShortVersionString / CFBundleVersion here.
        version = str(inv.get("version_name") or inv.get("version") or "")
    sha256 = str(inv.get("sha256") or "")
    if not sha256 and apk is not None:
        from . import aab as AAB
        aab_meta = AAB.resolve_aab_meta(apk, cfg=cfg)
        if not aab_meta and AAB.is_aab(apk):
            doc = C.read_json(base / "aab_extract" / "aab_meta.json")
            if isinstance(doc, dict):
                aab_meta = doc
        if aab_meta and aab_meta.get("aab_sha256"):
            sha256 = str(aab_meta["aab_sha256"])
        elif aab_meta and aab_meta.get("source_aab"):
            src_aab = Path(str(aab_meta["source_aab"]))
            if src_aab.is_file():
                try:
                    sha256 = C.sha256_file(src_aab)
                except OSError:
                    sha256 = ""
    if not sha256 and apk is not None:
        try:
            sha256 = C.sha256_file(apk)
        except OSError:
            sha256 = ""
    return {
        "name": str(inv.get("package") or base.name or "unknown"),
        "version": version,
        "sha256": sha256,
    }


def _no_fingerprint_coverage(reason: str, *, truncated: bool = False) -> dict[str, Any]:
    """Coverage record for a scan that did not run (same shape as a real one).

    ``truncated`` marks a scan that was attempted but did not complete (as
    opposed to one deliberately skipped or disabled), so the stage surfaces a
    warning for incomplete inventory.
    """
    return {"performed": False, "entries_scanned": 0, "bytes_scanned": 0,
            "truncated": truncated, "reason": reason}


_IOS_FW_PLIST_RE = re.compile(
    # Any bundled framework Info.plist: the immediate app `Frameworks/`
    # directory plus nested surfaces (extension/Watch app bundles and
    # frameworks embedded inside other frameworks).
    r"^Payload/.+/Frameworks/([^/]+\.framework)/Info\.plist$"
)
# Top-level Podfile.lock entries resolve one pod each; the name group stops
# at the first `/` so a pod declared through a subspec path
# (`- Firebase/CoreOnly (10.18.0)`) is inventoried as its root pod - the same
# identity nested dependency lines and CocoaPods advisories use.
_POD_ENTRY_RE = re.compile(
    r"""^\s{1,4}-\s+["']?([^"'\s(:/]+)(?:/[^\s:(]+)*["']?\s*\(([^()\s=<>~!]+)\)["']?:?\s*$"""
)
# Nested Podfile.lock lines carry subspec paths and version constraints
# (`- Alamofire/Core (= 5.9.1)`, `- FirebaseAnalytics (~> 10.18.0)`,
# `- "GoogleUtilities/NSData+zlib (= 7.11)"`), optionally trailing `:` when
# the subspec declares children of its own.  The root-name group stops at
# the first `/` so the subspec path never leaks into the component name.
_POD_NESTED_RE = re.compile(
    r"""^\s+-\s+["']?([^"'\s(:/]+)(?:/[^\s:(]+)*["']?\s*"""
    r"""(?:\(\s*([=<>~!]*)\s*([^()\s]*)\s*\))?["']?\s*:?\s*$"""
)


def _swift_purl(identity: str, location: str, version: str) -> str:
    slug = C.slugify(identity or "swift-package")
    ns_parts: list[str] = []
    pkg_name = slug
    if location:
        parsed = urllib.parse.urlsplit(location)
        host = (parsed.hostname or "").strip().lower()
        path_parts = [p for p in parsed.path.split("/") if p]
        if path_parts and path_parts[-1].endswith(".git"):
            path_parts[-1] = path_parts[-1][:-4]
        if host and len(path_parts) >= 2:
            ns_parts = [host, *path_parts[:-1]]
            pkg_name = path_parts[-1]
        elif path_parts:
            pkg_name = path_parts[-1]
    enc_name = _encode_purl_part(pkg_name)
    if ns_parts:
        enc_ns = "/".join(_encode_purl_part(p) for p in ns_parts)
        base = f"pkg:swift/{enc_ns}/{enc_name}"
    else:
        base = f"pkg:swift/{enc_name}"
    return f"{base}@{_encode_purl_part(version)}" if version else base


def _parse_podfile_lock(blob: bytes, rel_path: str) -> tuple[list[dict], list[str]]:
    """Parse a ``Podfile.lock``/``Manifest.lock`` ``PODS:`` section.

    Top-level entries are the resolved components.  Nested lines are
    subspec/dependency constraints: a nested name resolving to the same root
    pod is internal to that component (no edge, no extra component), while a
    nested name under a *different* root records a ``depends_on`` edge from
    the parent component to that root.  A root pod that appears only in
    nested form is still part of the resolved dependency tree, so it is
    inventoried too - with a version only when the nested constraint pins an
    exact one (``= 1.2.3``); a range such as ``~> 1.2`` is not a version and
    is never recorded as one.

    Returns ``(components, issues)``.  ``issues`` names parse problems (no
    ``PODS:`` section, unrecognized entry lines) so the caller can qualify
    the inventory instead of presenting a partial parse as complete.
    """
    text = blob.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        # A UTF-8 BOM (editor artefact) must not hide the PODS: header.
        text = text[1:]
    issues: list[str] = []
    top_entries: list[tuple[str, str]] = []
    # (parent pod name ("" when none seen yet), root pod name, operator, value)
    nested: list[tuple[str, str, str, str]] = []
    in_pods = False
    pods_seen = False
    unparsed = 0
    current_parent: str | None = None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not raw_line.startswith(" ") and stripped.endswith(":"):
            in_pods = stripped == "PODS:"
            if in_pods:
                pods_seen = True
            current_parent = None
            continue
        if not in_pods or not stripped:
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent <= 2:
            m = _POD_ENTRY_RE.match(raw_line)
            if not m or not m.group(1).strip():
                unparsed += 1
                continue
            pod_name = m.group(1).strip()
            version = m.group(2).strip()
            top_entries.append((pod_name, version))
            current_parent = pod_name
        else:
            m = _POD_NESTED_RE.match(raw_line)
            if not m or not m.group(1).strip():
                unparsed += 1
                continue
            nested.append((
                current_parent or "",
                m.group(1).strip(),
                (m.group(2) or "").strip(),
                (m.group(3) or "").strip(),
            ))
    if not pods_seen:
        issues.append("no PODS section found")
    if unparsed:
        issues.append(f"{unparsed} unrecognized entry line(s) in PODS section")

    declared_ci = {name.lower() for name, _ in top_entries}
    edges: dict[str, list[str]] = {}
    nested_only: dict[str, str] = {}
    nested_order: list[str] = []
    for parent, root, op, val in nested:
        if parent and root.lower() == parent.lower():
            # A subspec of the parent pod itself: one component, not an edge.
            continue
        if parent:
            bucket = edges.setdefault(parent, [])
            if root not in bucket:
                bucket.append(root)
        if root.lower() in declared_ci:
            continue
        exact = val if op in ("", "=") else ""
        if root not in nested_only:
            nested_only[root] = exact
            nested_order.append(root)
        elif exact and not nested_only[root]:
            nested_only[root] = exact

    deps: list[dict] = []
    seen_pods: set[tuple[str, str]] = set()
    for pod_name, version in top_entries:
        key = (pod_name, version)
        if key in seen_pods:
            continue
        seen_pods.add(key)
        deps.append(_pod_dep(pod_name, version, rel_path, edges.get(pod_name) or []))
    for root in nested_order:
        deps.append(_pod_dep(root, nested_only[root], rel_path, []))
    return deps, issues


def _pod_dep(pod_name: str, version: str, rel_path: str, depends_on: list[str]) -> dict:
    """Build one CocoaPods inventory entry (shared by top-level and nested-only pods)."""
    purl = (
        f"pkg:cocoapods/{_encode_purl_part(pod_name)}@{_encode_purl_part(version)}"
        if version
        else f"pkg:cocoapods/{_encode_purl_part(pod_name)}"
    )
    dep: dict = {
        "fileName": rel_path,
        "group": "",
        "artifact": pod_name,
        "version": version,
        "sha1": "",
        "identifiers": [purl],
        "source": "cocoapods",
    }
    if depends_on:
        dep["depends_on"] = list(depends_on)
    return dep


def _parse_package_resolved(blob: bytes, rel_path: str) -> tuple[list[dict], list[str]]:
    """Parse a ``Package.resolved`` SwiftPM pin list.

    A pin carries either a released version or a bare revision (commit) when
    the package was pinned to a branch or commit.  The full revision is kept
    in its own ``revision`` field and the component stays versionless - a
    commit hash is not a semantic version and is never truncated into one
    for vulnerability matching.  Malformed input (invalid JSON, wrong shape,
    missing ``pins``) is reported through the returned issues list instead
    of collapsing into an empty, complete-looking inventory.
    """
    issues: list[str] = []
    try:
        doc = json.loads(blob.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
        # RecursionError: the bundle-derived document nests deeper than the
        # decoder tolerates.  One pathological manifest must never abort the
        # whole fingerprint scan, only mark itself unparseable.
        return [], ["invalid JSON"]
    if not isinstance(doc, dict):
        return [], ["not a JSON object"]
    raw_pins = doc.get("pins")
    if not isinstance(raw_pins, list) and isinstance(doc.get("object"), dict):
        raw_pins = doc["object"].get("pins")
    if not isinstance(raw_pins, list):
        return [], ["no pins array"]
    deps: list[dict] = []
    skipped = 0
    for pin in raw_pins:
        if not isinstance(pin, dict):
            skipped += 1
            continue
        state = pin.get("state") if isinstance(pin.get("state"), dict) else {}
        identity = str(pin.get("identity") or pin.get("package") or "").strip()
        location = str(pin.get("location") or pin.get("repositoryURL") or "").strip()
        version = str(state.get("version") or "").strip()
        revision = str(state.get("revision") or "").strip()
        if not identity and location:
            identity = Path(location.rstrip("/")).stem
        if not identity:
            skipped += 1
            continue
        purl = _swift_purl(identity, location, version)
        dep: dict = {
            "fileName": rel_path,
            "group": "",
            "artifact": identity,
            "version": version,
            "sha1": "",
            "identifiers": [purl],
            "source": "swift-package-manager",
        }
        if revision:
            dep["revision"] = revision
        deps.append(dep)
    if skipped:
        issues.append(f"{skipped} pin(s) skipped (missing identity or wrong shape)")
    return deps, issues


def _read_zip_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int) -> bytes:
    if info.file_size > cap:
        raise ValueError(f"ZIP entry {info.filename!r} exceeds cap ({info.file_size} > {cap})")
    try:
        with zf.open(info, "r") as fh:
            data = fh.read(cap + 1)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error, EOFError, OSError) as exc:
        # A structurally valid archive can still carry an unreadable member
        # (unsupported compression, patched/encrypted flag bits, corrupt
        # deflate stream, lying CRC/sizes).  The bounded reader's documented
        # failure type is ValueError, so every member-level read failure is
        # normalised to one instead of leaking the archive-internal exception.
        raise ValueError(f"ZIP entry {info.filename!r} is not readable: {exc}") from exc
    if len(data) > cap:
        raise ValueError(f"ZIP entry {info.filename!r} expanded past {cap} bytes")
    return data


def fingerprint_ipa(
    ipa_path: Path,
    cfg: C.Config | dict | None = None,
    *,
    max_entries: int | None = None,
    max_entry_bytes: int | None = None,
    max_total_bytes: int | None = None,
) -> tuple[list[dict], dict[str, Any]]:
    """Inspect bundled iOS frameworks and CocoaPods/SPM manifests inside an ``.ipa``.

    Extracts ``Frameworks/*.framework/Info.plist`` components - the app's own
    directory plus nested surfaces (extension/Watch bundles, frameworks embedded
    in frameworks - with framework binary SHA-1 when within cap) and
    ``Podfile.lock`` / ``Manifest.lock`` / ``Package.resolved`` entries under
    strict zip-bomb bounds.  A manifest that cannot be parsed is counted in
    ``manifests_invalid`` and marks the coverage truncated instead of reading
    as a complete scan.
    """
    import hashlib
    from pathlib import PurePosixPath

    c = C.as_config(cfg) if cfg is not None else C.load_config()
    eff_entry_bytes, eff_total_bytes, eff_entries = _dex_bounds(
        c, max_entry_bytes, max_total_bytes, max_entries
    )

    coverage: dict[str, Any] = {
        "performed": True,
        "entries_scanned": 0,
        "bytes_scanned": 0,
        "truncated": False,
        "reason": "",
        "manifests_invalid": 0,
    }
    deps: list[dict] = []
    issues: list[str] = []

    try:
        with zipfile.ZipFile(ipa_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > 50_000:
                coverage["truncated"] = True
                coverage["reason"] = f"IPA entry count {len(infos)} exceeds 50000 cap"
                return [], coverage
            by_name: dict[str, zipfile.ZipInfo] = {}
            app_prefix = ""
            for zi in infos:
                norm = zi.filename.replace("\\", "/").lstrip("/")
                if ".." in PurePosixPath(norm).parts:
                    continue
                by_name[norm] = zi
            plist_cands = sorted(
                n for n in by_name
                if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2
            )
            if plist_cands:
                app_prefix = plist_cands[0][: -len("Info.plist")]

            fw_plists = sorted(
                (n, by_name[n]) for n in by_name
                if _IOS_FW_PLIST_RE.match(n) and not by_name[n].is_dir()
            )
            podfiles = sorted(
                (n, by_name[n]) for n in by_name
                if (not app_prefix or n.startswith(app_prefix))
                and Path(n).name in ("Podfile.lock", "Manifest.lock")
                and not by_name[n].is_dir()
            )
            spm_files = sorted(
                (n, by_name[n]) for n in by_name
                if (not app_prefix or n.startswith(app_prefix))
                and Path(n).name == "Package.resolved"
                and not by_name[n].is_dir()
            )

            total_bytes = 0
            scanned = 0
            for norm, info in podfiles + spm_files + fw_plists:
                if scanned >= eff_entries:
                    coverage["truncated"] = True
                    issues.append(f"stopped after {eff_entries} entries")
                    break
                if total_bytes >= eff_total_bytes:
                    coverage["truncated"] = True
                    issues.append(f"stopped after {eff_total_bytes} bytes cap")
                    break
                cap = min(eff_entry_bytes, 2 * 1024 * 1024, max(0, eff_total_bytes - total_bytes))
                if cap <= 0:
                    coverage["truncated"] = True
                    issues.append(f"stopped after {eff_total_bytes} bytes cap")
                    break
                try:
                    blob = _read_zip_bounded(zf, info, cap)
                except ValueError as exc:
                    coverage["truncated"] = True
                    issues.append(C.redact(str(exc)))
                    continue
                total_bytes += len(blob)
                scanned += 1
                coverage["entries_scanned"] = scanned
                coverage["bytes_scanned"] = total_bytes

                rel = norm[len(app_prefix):] if app_prefix and norm.startswith(app_prefix) else norm
                fname = Path(norm).name
                if fname in ("Podfile.lock", "Manifest.lock"):
                    parsed, parse_issues = _parse_podfile_lock(blob, rel)
                    deps.extend(parsed)
                    if parse_issues:
                        # The inventory derived from this manifest is
                        # incomplete: qualify the coverage instead of
                        # presenting the scan as complete.
                        coverage["manifests_invalid"] += 1
                        coverage["truncated"] = True
                    for issue in parse_issues:
                        issues.append(f"{fname}: {issue}")
                    continue
                if fname == "Package.resolved":
                    parsed, parse_issues = _parse_package_resolved(blob, rel)
                    deps.extend(parsed)
                    if parse_issues:
                        coverage["manifests_invalid"] += 1
                        coverage["truncated"] = True
                    for issue in parse_issues:
                        issues.append(f"{fname}: {issue}")
                    continue

                m_fw = _IOS_FW_PLIST_RE.match(norm)
                if not m_fw:
                    continue
                try:
                    plist = safe_plist_loads(blob)
                except Exception:
                    continue
                if not isinstance(plist, dict):
                    continue
                fw_dir = m_fw.group(1)
                fw_stem = fw_dir[: -len(".framework")]
                bundle_id = str(plist.get("CFBundleIdentifier") or "").strip()
                artifact = str(plist.get("CFBundleName") or plist.get("CFBundleExecutable") or fw_stem).strip()
                version = str(
                    plist.get("CFBundleShortVersionString") or plist.get("CFBundleVersion") or ""
                ).strip()
                exe_name = str(plist.get("CFBundleExecutable") or fw_stem).strip()
                sha1 = ""
                if exe_name and "/" not in exe_name and "\\" not in exe_name and ".." not in PurePosixPath(exe_name).parts:
                    bin_name = f"{norm[:-len('Info.plist')]}{exe_name}"
                    bin_zi = by_name.get(bin_name)
                    if bin_zi is not None and not bin_zi.is_dir():
                        rem = min(eff_entry_bytes, max(0, eff_total_bytes - total_bytes))
                        if rem > 0 and bin_zi.file_size <= rem:
                            try:
                                bin_blob = _read_zip_bounded(zf, bin_zi, rem)
                                sha1 = hashlib.sha1(bin_blob, usedforsecurity=False).hexdigest()
                                total_bytes += len(bin_blob)
                                coverage["bytes_scanned"] = total_bytes
                            except ValueError:
                                pass
                if bundle_id.startswith("org.cocoapods."):
                    base_purl = f"pkg:cocoapods/{_encode_purl_part(fw_stem)}"
                else:
                    base_purl = f"pkg:generic/{_encode_purl_part(bundle_id or fw_stem)}"
                purl = f"{base_purl}@{_encode_purl_part(version)}" if version else base_purl
                deps.append({
                    "fileName": rel,
                    "group": "",
                    "artifact": artifact,
                    "version": version,
                    "sha1": sha1,
                    "identifiers": [purl],
                    "source": "ios-framework",
                })
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error, EOFError, OSError) as exc:
        coverage["truncated"] = True
        coverage["reason"] = C.redact(f"cannot read IPA entries: {exc}")
        return [], coverage

    if coverage["truncated"]:
        coverage["reason"] = "; ".join(issues) if issues else "iOS metadata scan did not complete"
    else:
        coverage["reason"] = (
            f"completed: {coverage['entries_scanned']} iOS metadata file(s), "
            f"{coverage['bytes_scanned']} bytes"
        )
    deps = dedupe_dependencies(deps)
    return deps, coverage


def components_from_cyclonedx(cdx_doc: dict) -> list[dict]:
    """Convert CycloneDX ``components`` back into SecAudit's canonical dependency dicts."""
    if not isinstance(cdx_doc, dict):
        return []
    out: list[dict] = []
    for comp in cdx_doc.get("components") or []:
        if not isinstance(comp, dict):
            continue
        group = str(comp.get("group") or "").strip() or None
        artifact = str(comp.get("name") or "").strip() or None
        version = str(comp.get("version") or "").strip() or None
        purl = str(comp.get("purl") or "").strip()
        if not group and purl.startswith("pkg:maven/"):
            body = purl[len("pkg:maven/"):].split("?", 1)[0].split("#", 1)[0]
            body = body.rsplit("@", 1)[0] if "@" in body else body
            if "/" in body:
                mg, ma = body.split("/", 1)
                group = urllib.parse.unquote(mg).strip() or group
                artifact = urllib.parse.unquote(ma).strip() or artifact

        sha1 = ""
        for h in comp.get("hashes") or []:
            if isinstance(h, dict) and str(h.get("alg") or "").upper() == "SHA-1":
                sha1 = str(h.get("content") or "").strip().lower()
                break

        props = {
            str(p.get("name") or ""): str(p.get("value") or "")
            for p in (comp.get("properties") or [])
            if isinstance(p, dict)
        }
        file_name = props.get("secaudit:fileName") or artifact or ""
        source = props.get("secaudit:origin") or "syft"
        identifiers = [purl] if purl else []
        out.append({
            "fileName": file_name,
            "group": group,
            "artifact": artifact,
            "version": version,
            "sha1": sha1,
            "identifiers": identifiers,
            "source": source,
        })
    return out


def _load_syft_components(base: Path, *, apk_sha256: str) -> list[dict]:
    """Load fresh ``sbom.syft.cdx.json`` components when tied to ``apk_sha256``."""
    syft_path = base / "sbom.syft.cdx.json"
    if not syft_path.is_file():
        return []
    doc = C.read_json(syft_path)
    if not isinstance(doc, dict):
        return []
    app_comp = (doc.get("metadata") or {}).get("component") or {}
    rec_sha = ""
    for h in app_comp.get("hashes") or []:
        if isinstance(h, dict) and str(h.get("alg") or "").upper() == "SHA-256":
            rec_sha = str(h.get("content") or "").strip().lower()
            break
    if apk_sha256 and (not rec_sha or rec_sha != apk_sha256.lower()):
        return []
    return components_from_cyclonedx(doc)


def export_sbom(apk: Path, cfg: C.Config | dict | None = None,
                workdir: Path | str | None = None) -> dict:
    """Build, validate, and write this app's SBOM documents.

    Dependencies come from the SCA stage's inventory (``sca.json``) plus DEX
    fingerprinting (Android) or bundled framework/CocoaPods/SPM inspection
    (iOS ``.ipa``).  An SCA inventory is only
    used when it was produced for *this* APK: the stage records the APK
    SHA-256 it scanned, and a stale or foreign inventory would otherwise
    attribute another build's dependencies to this app.

    Every document is built from redacted inputs, validated against the
    official vendored schema, and only then written; a validation failure
    raises ``SbomValidationError`` so the caller records an honest stage
    failure instead of persisting a malformed artefact.
    """
    c = C.as_config(cfg)
    if not _cfg_flag(c, "enabled", True):
        raise C.StageUnavailable("SBOM export disabled by config")
    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise FileNotFoundError(f"target APK not found: {apk}")
    write_spdx = _cfg_flag(c, "spdx", True)
    base = Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)
    meta = _app_metadata(base, apk=apk_path, cfg=c)
    inv_doc = C.read_json(base / "inventory.json") or {}
    is_ios = apk_path.suffix.lower() == ".ipa" or (
        isinstance(inv_doc, dict) and str(inv_doc.get("platform") or "").lower() == "ios"
    )

    dependencies: list[dict] = []
    sca_ran = False
    sca_fp_cov: dict | None = None
    sca = C.read_json(base / "sca.json")
    if isinstance(sca, dict):
        deps = sca.get("dependencies")
        if isinstance(deps, list):
            recorded_sha = str(sca.get("apk_sha256") or "").strip().lower()
            app_sha = str(meta.get("sha256") or "").strip().lower()
            if recorded_sha and app_sha and recorded_sha == app_sha:
                dependencies = [d for d in deps if isinstance(d, dict)]
                sca_ran = True
                raw_cov = sca.get("dex_fingerprint_coverage")
                if isinstance(raw_cov, dict):
                    sca_fp_cov = raw_cov
            elif deps:
                C.warn(
                    f"sbom: sca.json inventory is not tied to this APK "
                    f"(recorded sha256 {recorded_sha or 'missing'}, app {app_sha or 'missing'}); "
                    f"excluding {len(deps)} inventoried entr(y/ies) from the SCA stage"
                )

    fingerprinting_coverage: dict[str, Any] = _no_fingerprint_coverage(
        "disabled by config")
    if is_ios:
        if _cfg_flag(c, "include_dex_fingerprints", True):
            try:
                fingerprints, fingerprinting_coverage = fingerprint_ipa(apk_path, cfg=c)
                fingerprinting_coverage["performed"] = True
                dependencies = dedupe_dependencies(dependencies + fingerprints)
            except Exception as exc:
                fingerprinting_coverage = _no_fingerprint_coverage(
                    C.redact(f"iOS framework fingerprinting failed: {type(exc).__name__}"),
                    truncated=True,
                )
    elif _cfg_flag(c, "include_dex_fingerprints", True):
        if sca_ran and any(
                str(d.get("source") or "") == "dex-fingerprint"
                for d in dependencies):
            # The SCA stage already fingerprinted this APK's DEX files and
            # its inventory carried the results: re-decompressing every
            # classes*.dex entry here would only duplicate that work, while
            # preserving any truncation flag recorded by SCA.
            if sca_fp_cov and sca_fp_cov.get("truncated"):
                reason = C.redact(str(sca_fp_cov.get("reason") or "SCA DEX scan truncated"))
                fingerprinting_coverage = _no_fingerprint_coverage(
                    f"reused incomplete dex fingerprints from SCA ({reason})",
                    truncated=True,
                )
            else:
                fingerprinting_coverage = _no_fingerprint_coverage(
                    "reused dex fingerprints from the SCA stage inventory")
        else:
            try:
                fingerprints, fingerprinting_coverage = fingerprint_dex(
                    apk_path, cfg=c, app_package=str(meta.get("name") or ""),
                )
                fingerprinting_coverage["performed"] = True
                dependencies = dedupe_dependencies(dependencies + fingerprints)
            except Exception as exc:  # defensive: never abort SBOM for fingerprinting
                fingerprinting_coverage = _no_fingerprint_coverage(
                    C.redact(f"fingerprinting failed: {type(exc).__name__}"),
                    truncated=True,
                )

    if not is_ios:
        extra_deps = OSV.extract_apk_identities(apk_path)
        jadx_sources = base / "jadx" / "sources"
        if jadx_sources.is_dir():
            extra_deps.extend(
                extract_source_versions(
                    jadx_sources, app_package=str(meta.get("name") or ""),
                )
            )
        extra_deps.extend(_load_syft_components(base, apk_sha256=str(meta.get("sha256") or "")))
        if extra_deps:
            dependencies = dedupe_dependencies(dependencies + extra_deps)
    else:
        syft_deps = _load_syft_components(base, apk_sha256=str(meta.get("sha256") or ""))
        if syft_deps:
            dependencies = dedupe_dependencies(dependencies + syft_deps)

    # Redact before building: every string that reaches either document
    # (dependency metadata and the app name/version) passes the redaction
    # boundary first, so bom-ref values derive from redacted inputs and the
    # validated document is byte-for-byte the document that is written.
    dependencies = C.redact_data(dependencies)
    app_name = C.redact(str(meta["name"]))
    app_version = C.redact(str(meta["version"]))
    # Optional reproducibility mode: content-derived document identifiers and
    # a pinned timestamp instead of fresh UUIDs and the wall clock.  Schema
    # validation runs on the deterministic documents exactly as on the
    # timestamped ones, and the default behaviour is untouched.
    deterministic, epoch = _sbom_reproducibility(c)
    pinned_ts = None
    serial = None
    spdx_namespace = None
    if deterministic:
        fingerprint = _fingerprint_payload(dependencies, app_name, app_version, meta["sha256"])
        serial = _deterministic_serial(fingerprint)
        # With an APK hash the default SPDX namespace is already content-based;
        # without one the timestamped default collides two same-named builds,
        # so the deterministic mode derives the identity from the same content
        # fingerprint instead of a random suffix.
        spdx_namespace = (
            f"https://secaudit.local/sbom/{C.slugify(app_name or 'unknown')}/"
            f"fp-{hashlib.sha256(fingerprint.encode('utf-8')).hexdigest()[:32]}"
        )
        if epoch is not None:
            pinned_ts = C.fixed_utc_now(epoch)
        else:
            pinned_ts = _utc_now()
            C.warn(
                "sbom: deterministic mode has no SOURCE_DATE_EPOCH / "
                "sbom.source_date_epoch pin; identifiers are content-derived "
                "but timestamps follow the clock, so documents are not "
                "byte-reproducible"
            )
    cdx_doc = build_cyclonedx(
        dependencies, name=app_name, version=app_version,
        apk_sha256=meta["sha256"],
        timestamp=pinned_ts,
        serial_number=serial,
    )
    spdx_doc = build_spdx(
        dependencies, name=app_name, version=app_version,
        apk_sha256=meta["sha256"],
        created=pinned_ts,
        document_namespace=spdx_namespace,
    ) if write_spdx else None

    for label, doc, validator in (("CycloneDX", cdx_doc, validate_cyclonedx),
                                  ("SPDX", spdx_doc, validate_spdx)):
        if doc is None:
            continue
        errors = validator(doc)
        if errors:
            raise SbomValidationError(
                f"{label} SBOM failed schema validation: "
                + "; ".join(errors[:5])
                + (f" (+{len(errors) - 5} more)" if len(errors) > 5 else "")
            )

    out = {
        "components": len(dependencies),
        "cdx": str(base / CDX_FILENAME),
        "spdx": str(base / SPDX_FILENAME) if write_spdx else "",
        "sca_ran": sca_ran,
        "apk_sha256": meta["sha256"],
        "fingerprinting": fingerprinting_coverage,
    }

    C.write_json(base / CDX_FILENAME, cdx_doc)
    if spdx_doc is not None:
        C.write_json(base / SPDX_FILENAME, spdx_doc)
    else:
        (base / SPDX_FILENAME).unlink(missing_ok=True)
    return out

