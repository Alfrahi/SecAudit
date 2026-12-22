"""Data-only offline Exodus Privacy tracker signature analyzer plugin.

Identifies bundled third-party tracker, advertising, analytics, attribution,
and crash-telemetry SDKs in Android APKs using curated signature reference data
(:file:`audit/plugins/exodus/trackers.json` or a local offline JSON database),
without importing, bundling, or executing any AGPL-3.0 Exodus application code.

Primary inspection reads compiled DEX ``class_defs`` directly inside the APK
archive with pure-Python bounded ZIP/header decoding (no jadx/apktool dependency).
When decoded ``workdir`` artefacts are present, manifest components and fallback
decompiled/smali source paths are also inspected within configured safety bounds.
"""

from __future__ import annotations

import json
import os
import re
import stat
import struct
import time
import xml.parsers.expat as expat
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import common as C
from . import schema as SC

PLUGIN_NAME = "exodus"
ARTEFACT_NAME = "findings.exodus.json"
CONFIG_KEY = "analyzers.exodus.enabled"
RULE_ID = "EXODUS-TRACKER"
TRUNCATED_RULE_ID = "EXODUS-FINDINGS-TRUNCATED"

DEFAULT_TRACKERS_REL = Path("audit") / "plugins" / "exodus" / "trackers.json"
DEFAULT_MAX_DB_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_DEX_ENTRY_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_DEX_TOTAL_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_DEX_ENTRIES = 40
DEFAULT_MAX_CLASSES_PER_DEX = 250_000
DEFAULT_MAX_SOURCE_FILES = 50_000
DEFAULT_MAX_RES_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 500
DEFAULT_TIMEOUT_SEC = 120
SAMPLE_CLASS_CAP = 15
_DEADLINE_CHECK_STRIDE = 512

PLUGIN_LICENSE_NOTE = (
    "Data-only curated tracker reference catalogue (no AGPL-3.0 Exodus application "
    "code imported, bundled, or executed)."
)

_ANDROID_NS = "http://schemas.android.com/apk/res/android"
_ANDROID_NS_NAME = f"{_ANDROID_NS}|name"
_DEX_MEMBER_RE = re.compile(r"^classes(?:\d*)?\.dex$")
_DEX_MAGIC_RE = re.compile(rb"^dex\n\d{3}\x00$")
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_URL_HOST_BYTES_RE = re.compile(
    rb"https?://([A-Za-z0-9](?:[A-Za-z0-9.-]{1,251}[A-Za-z0-9])?)(?::\d{1,5})?(?=[/?#\"'\s\x00-\x1f<>]|$)"
)
_URL_HOST_STR_RE = re.compile(
    r"https?://([A-Za-z0-9](?:[A-Za-z0-9.-]{1,251}[A-Za-z0-9])?)(?::\d{1,5})?(?=[/?#\"'\s<>]|$)"
)
_BACKREF_RE = re.compile(r"\\[1-9]")
_REGEX_META_CHARS = frozenset("[]()*+?{}^$\\|")
_PURE_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.$]*$")

_OVERBROAD_ROOTS = frozenset({
    "com.android",
    "com.google",
    "com.facebook",
    "com.unity3d",
    "com.squareup",
    "org.apache",
    "io.reactivex",
    "java.lang",
    "java.util",
    "javax.crypto",
    "android.app",
    "android.content",
    "androidx.core",
})

_PLATFORM_PATH_PREFIXES = (
    "android/",
    "androidx/",
    "java/",
    "javax/",
    "kotlin/",
    "kotlinx/",
)

_BENIGN_NETWORK_HOSTS = frozenset({
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "example.com",
    "example.org",
    "example.net",
    "schemas.android.com",
    "www.w3.org",
    "ns.adobe.com",
})

_COMPONENT_TAGS = (
    "application",
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
)


class ExodusStageError(C.StageUnavailable):
    """Structured Exodus stage failure mapped cleanly to the plugin contract."""

    def __init__(self, message: str, *, outcome: str = "error") -> None:
        super().__init__(message)
        self.outcome = outcome


@dataclass(frozen=True)
class TrackerEntry:
    """Normalized third-party tracker definition loaded from reference JSON."""

    tracker_id: str
    slug: str
    name: str
    categories: tuple[str, ...]
    code_prefixes: tuple[str, ...]
    code_regexes: tuple[re.Pattern[str], ...]
    network_regexes: tuple[re.Pattern[str], ...]
    website: str


@dataclass
class CompiledTrackersDb:
    """Indexed tracker matchers for fast O(1) prefix bucket lookup."""

    entries: dict[str, TrackerEntry]
    prefix_buckets: dict[str, list[tuple[str, str]]]
    regex_rules: list[tuple[str, re.Pattern[str]]]
    network_rules: list[tuple[str, re.Pattern[str]]]
    catalogue_version: str
    skipped_patterns: int
    # Identity of the exact database file these matchers were compiled from:
    # the bare file name plus its SHA-256 and byte size, so an artefact can
    # prove which signature set produced its matches.
    db_name: str = ""
    db_sha256: str = ""
    db_bytes: int = 0


def _section(cfg: C.Config | dict[str, Any] | None = None) -> dict[str, Any]:
    raw = C.as_config(cfg).get(f"analyzers.{PLUGIN_NAME}", {})
    return raw if isinstance(raw, dict) else {}


def _as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"1", "true", "yes", "on"}:
            return True
        if text in {"0", "false", "no", "off", ""}:
            return False
        # Mirror lib.plugins.runner.is_enabled(): unrecognized strings are falsy.
        return default
    return bool(value)


def _positive_int(value: Any, default: int) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)) and int(value) > 0:
        return int(value)
    if isinstance(value, str) and value.strip().isdigit() and int(value.strip()) > 0:
        return int(value.strip())
    return default


def is_enabled(cfg: C.Config | dict[str, Any] | None = None) -> bool:
    """Return True only when ``analyzers.exodus.enabled`` is explicitly truthy."""
    return _as_bool(_section(cfg).get("enabled"), default=False)


def timeout_sec(cfg: C.Config | dict[str, Any] | None = None) -> int:
    """Resolve Exodus stage timeout from analyzer config or stage budgets."""
    c = C.as_config(cfg)
    sec = _section(c)
    if sec.get("timeout_sec") is not None:
        return _positive_int(sec.get("timeout_sec"), DEFAULT_TIMEOUT_SEC)
    budget = c.get(f"budgets.{PLUGIN_NAME}")
    if budget is not None:
        return _positive_int(budget, DEFAULT_TIMEOUT_SEC)
    return DEFAULT_TIMEOUT_SEC


def max_db_bytes(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_db_bytes"), DEFAULT_MAX_DB_BYTES)


def max_findings(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_findings"), DEFAULT_MAX_FINDINGS)


def max_dex_entry_bytes(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_dex_entry_bytes"), DEFAULT_MAX_DEX_ENTRY_BYTES)


def max_dex_total_bytes(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_dex_total_bytes"), DEFAULT_MAX_DEX_TOTAL_BYTES)


def max_dex_entries(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_dex_entries"), DEFAULT_MAX_DEX_ENTRIES)


def max_source_files(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_source_files"), DEFAULT_MAX_SOURCE_FILES)


def match_network_signatures(cfg: C.Config | dict[str, Any] | None = None) -> bool:
    return _as_bool(_section(cfg).get("match_network_signatures"), default=False)


def scan_workdir_sources_mode(cfg: C.Config | dict[str, Any] | None = None) -> str:
    raw = str(_section(cfg).get("scan_workdir_sources") or "auto").strip().lower()
    if raw in {"auto", "always", "never"}:
        return raw
    return "auto"


def _default_trackers_path(_repo_root: Path | None = None) -> Path:
    root = Path(_repo_root).resolve() if _repo_root is not None else C.ROOT.resolve()
    return (root / DEFAULT_TRACKERS_REL).resolve()


def resolve_trackers_file(
    cfg: C.Config | dict[str, Any] | None = None,
    *,
    _repo_root: Path | None = None,
) -> Path:
    """Resolve and validate the offline tracker signatures JSON file."""
    repo_root = Path(_repo_root).resolve() if _repo_root is not None else C.ROOT.resolve()
    raw = str(_section(cfg).get("trackers_file") or "").strip()
    if not raw:
        cand = _default_trackers_path(_repo_root=_repo_root)
        if not cand.exists():
            raise ExodusStageError(
                f"bundled tracker catalogue not found: {cand}",
                outcome="unavailable",
            )
        if not cand.is_file():
            raise ExodusStageError(
                f"bundled tracker catalogue is not a file: {cand}",
                outcome="error",
            )
        return cand

    if "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise ExodusStageError(
            f"invalid analyzers.exodus.trackers_file value: {raw!r}",
            outcome="error",
        )
    if _URL_SCHEME_RE.match(raw) and not (len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha()):
        raise ExodusStageError(
            f"remote URLs are disallowed for offline analyzers.exodus.trackers_file: {raw}",
            outcome="error",
        )

    cand = Path(raw)
    if not cand.is_absolute():
        resolved = (repo_root / cand).resolve()
        if resolved != repo_root and repo_root not in resolved.parents:
            raise ExodusStageError(
                f"relative trackers_file path escapes repository root: {raw}",
                outcome="error",
            )
    else:
        resolved = cand.resolve()

    if resolved.suffix.lower() != ".json":
        raise ExodusStageError(
            f"trackers_file must have a .json extension: {raw}",
            outcome="error",
        )
    if resolved.exists() and not resolved.is_file():
        raise ExodusStageError(
            f"trackers_file must be a file, not a directory: {raw}",
            outcome="error",
        )
    if not resolved.exists():
        raise ExodusStageError(
            f"trackers_file not found: {raw}",
            outcome="unavailable",
        )
    return resolved


def _split_top_level_pipes(sig: str) -> list[str]:
    """Split signature expression on unescaped top-level ``|`` alternatives."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    escaped = False
    for ch in sig:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "|" and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _classify_code_token(token: str) -> tuple[str, str | None]:
    """Classify a ``code_signature`` alternative as ``prefix``, ``regex``, or ``reject``."""
    s = token.strip()
    if not s:
        return "reject", None
    s_norm = s[1:] if s.startswith("^") else s
    if s_norm.endswith(".*"):
        s_norm = s_norm[:-2]
    # Unescape escaped dots/slashes commonly used in Exodus signatures (com\.foo\.bar).
    s_unesc = s_norm.replace("\\.", ".").replace("\\/", "/").replace("\\$", "$")
    if any(ch in _REGEX_META_CHARS - {"$", "."} for ch in s_unesc) or "\\" in s_unesc or s_unesc.endswith("$"):
        return "regex", s
    if "/" in s_unesc:
        s_unesc = s_unesc.rstrip(";")
        if s_unesc.startswith("L") and len(s_unesc) > 2:
            s_unesc = s_unesc[1:]
        s_unesc = s_unesc.replace("/", ".")
    s_unesc = s_unesc.strip(".")
    if "." not in s_unesc or len(s_unesc) < 4:
        return "reject", None
    if not _PURE_PREFIX_RE.fullmatch(s_unesc):
        return "reject", None
    if s_unesc.lower() in _OVERBROAD_ROOTS:
        return "reject", None
    return "prefix", s_unesc


def _is_safe_regex_structure(pat: str) -> bool:
    """Reject ReDoS-prone regex structures (nested/alternation/adjacent quantifiers)."""
    if not pat or len(pat) > 200 or _BACKREF_RE.search(pat):
        return False
    group_stack: list[dict[str, bool]] = []
    in_charclass = False
    charclass_start = False
    escaped = False
    total_quantifiers = 0
    unbounded_wildcards = 0
    backtrack_chain = 0
    atoms_since_quant = 0
    i = 0
    n = len(pat)

    while i < n:
        ch = pat[i]
        if escaped:
            if not in_charclass:
                if ch in ".\\/-:":
                    backtrack_chain = 0
                atoms_since_quant += 1
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if in_charclass:
            if ch == "]" and not charclass_start:
                in_charclass = False
                atoms_since_quant += 1
            charclass_start = False
            i += 1
            continue
        if ch == "[":
            in_charclass = True
            charclass_start = True
            i += 1
            continue
        if ch == "(":
            if i + 1 < n and pat[i + 1] == "?":
                if i + 2 < n and pat[i + 2] in "=!<(":
                    return False
                if i + 3 < n and pat[i + 2:i + 4] in ("<=", "<!"):
                    return False
            group_stack.append({"has_quant": False, "has_alt": False})
            i += 1
            continue
        if ch == ")":
            if not group_stack:
                return False
            grp = group_stack.pop()
            nxt = pat[i + 1] if i + 1 < n else ""
            if nxt in ("*", "+", "{"):
                if grp["has_quant"] or grp["has_alt"]:
                    return False
            elif nxt == "?":
                if grp["has_quant"]:
                    return False
            if group_stack:
                if grp["has_quant"]:
                    group_stack[-1]["has_quant"] = True
                if grp["has_alt"]:
                    group_stack[-1]["has_alt"] = True
            atoms_since_quant += 1
            i += 1
            continue
        if ch == "|":
            if group_stack:
                group_stack[-1]["has_alt"] = True
            backtrack_chain = 0
            atoms_since_quant = 0
            i += 1
            continue
        if ch in ("*", "+", "{"):
            if i > 0 and pat[i - 1] == "." and ch in ("*", "+"):
                unbounded_wildcards += 1
                if unbounded_wildcards > 1:
                    return False
            total_quantifiers += 1
            if total_quantifiers > 5:
                return False
            if atoms_since_quant <= 1:
                backtrack_chain += 1
                if backtrack_chain >= 3:
                    return False
            else:
                backtrack_chain = 1
            atoms_since_quant = 0
            if group_stack:
                group_stack[-1]["has_quant"] = True
            if ch == "{":
                close_brace = pat.find("}", i + 1)
                if close_brace == -1:
                    return False
                i = close_brace + 1
                continue
            i += 1
            continue
        if ch == "?":
            prev = pat[i - 1] if i > 0 else ""
            if prev == "(":
                i += 1
                continue
            if prev not in ("*", "+", "?", "}"):
                if atoms_since_quant <= 1:
                    backtrack_chain += 1
                    if backtrack_chain >= 3:
                        return False
                else:
                    backtrack_chain = 1
                atoms_since_quant = 0
            if group_stack:
                group_stack[-1]["has_quant"] = True
            i += 1
            continue
        if ch in ".-/:":
            backtrack_chain = 0
        atoms_since_quant += 1
        i += 1

    return not in_charclass and not group_stack


def _compile_safe_regex(token: str) -> re.Pattern[str] | None:
    """Compile a bounded regex pattern, rejecting ReDoS-prone or empty-matching patterns."""
    pat = token.strip()
    if not _is_safe_regex_structure(pat):
        return None
    try:
        compiled = re.compile(pat)
    except re.error:
        return None
    if compiled.search("") is not None:
        return None
    return compiled


def _first_two_segments(pkg: str) -> str:
    parts = pkg.split(".", 2)
    if len(parts) >= 2:
        return f"{parts[0]}.{parts[1]}"
    return pkg


def _extract_raw_tracker_items(doc: Any) -> tuple[list[tuple[str, dict[str, Any]]], str]:
    """Normalize dict/list Exodus JSON layouts into ``[(id_hint, entry_dict)]``."""
    ver = ""
    if isinstance(doc, dict):
        ver = str(doc.get("version") or doc.get("creation_date") or "").strip()[:40]
        inner = doc.get("trackers")
        if inner is None:
            # Allow a direct dict keyed by tracker IDs if all values are tracker dicts
            if doc and all(isinstance(v, dict) and ("code_signature" in v or "name" in v) for v in doc.values()):
                inner = doc
            else:
                raise ExodusStageError(
                    "invalid trackers JSON: missing 'trackers' container",
                    outcome="error",
                )
        if isinstance(inner, dict):
            return [(str(k), v) for k, v in inner.items() if isinstance(v, dict)], ver
        if isinstance(inner, list):
            return [("", v) for v in inner if isinstance(v, dict)], ver
        raise ExodusStageError(
            "invalid trackers JSON: 'trackers' must be an object or array",
            outcome="error",
        )
    if isinstance(doc, list):
        return [("", v) for v in doc if isinstance(v, dict)], ""
    raise ExodusStageError(
        "invalid trackers JSON: root must be a JSON object or array",
        outcome="error",
    )


def load_trackers_db(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_DB_BYTES,
) -> CompiledTrackersDb:
    """Load and compile an offline Exodus-compatible tracker signatures JSON database."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ExodusStageError(f"cannot stat trackers DB {path.name}: {exc}", outcome="unavailable") from exc

    if size <= 0:
        raise ExodusStageError(f"trackers DB {path.name} is empty", outcome="error")
    if size > max_bytes:
        raise ExodusStageError(
            f"trackers DB {path.name} exceeds max_db_bytes ({size} > {max_bytes})",
            outcome="error",
        )

    try:
        raw_text = path.read_text(encoding="utf-8")
        doc = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExodusStageError(
            f"invalid JSON in trackers DB {path.name}: {exc}",
            outcome="error",
        ) from exc

    # Identity of the exact file this run matched against: a small JSON
    # catalogue is hashed whole, before any pattern is compiled, so the
    # artefact can name the signature set even when a custom trackers_file
    # is in play.
    try:
        db_sha256 = C.sha256_file(path)
    except OSError:
        db_sha256 = ""

    raw_items, ver = _extract_raw_tracker_items(doc)
    entries: dict[str, TrackerEntry] = {}
    prefix_buckets: dict[str, list[tuple[str, str]]] = {}
    regex_rules: list[tuple[str, re.Pattern[str]]] = []
    network_rules: list[tuple[str, re.Pattern[str]]] = []
    skipped_patterns = 0

    for id_hint, item in raw_items:
        name = C.redact(str(item.get("name") or id_hint or "").strip())[:120]
        if not name:
            continue
        raw_tid = str(item.get("id") if item.get("id") not in (None, "") else (id_hint or name))
        tid = raw_tid.strip() or C.slugify(name)
        slug = C.slugify(f"{name}-{tid}" if tid.isdigit() else name)
        if not slug:
            slug = C.slugify(tid) or "tracker"
        # Ensure distinct tracker IDs remain uniquely keyed
        if tid in entries:
            continue

        raw_cats = item.get("categories")
        if isinstance(raw_cats, list):
            cats = tuple(str(c).strip() for c in raw_cats if str(c).strip())
        elif isinstance(raw_cats, str) and raw_cats.strip():
            cats = (raw_cats.strip(),)
        else:
            cats = ()

        code_sig = str(item.get("code_signature") or "").strip()
        net_sig = str(item.get("network_signature") or "").strip()
        website = C.redact(str(item.get("website") or "").strip())[:200]

        prefixes: list[str] = []
        c_regexes: list[re.Pattern[str]] = []
        n_regexes: list[re.Pattern[str]] = []

        for tok in _split_top_level_pipes(code_sig):
            kind, val = _classify_code_token(tok)
            if kind == "prefix" and val is not None:
                if val not in prefixes:
                    prefixes.append(val)
                continue
            if kind == "regex" and val is not None:
                pat = _compile_safe_regex(val)
                if pat is not None:
                    c_regexes.append(pat)
                    continue
            skipped_patterns += 1

        for tok in _split_top_level_pipes(net_sig):
            pat = _compile_safe_regex(tok)
            if pat is not None:
                n_regexes.append(pat)
            else:
                skipped_patterns += 1

        if not prefixes and not c_regexes and not n_regexes:
            continue

        entry = TrackerEntry(
            tracker_id=tid,
            slug=slug,
            name=name,
            categories=cats or ("Tracker",),
            code_prefixes=tuple(prefixes),
            code_regexes=tuple(c_regexes),
            network_regexes=tuple(n_regexes),
            website=website,
        )
        entries[tid] = entry
        for pref in entry.code_prefixes:
            bucket = _first_two_segments(pref)
            prefix_buckets.setdefault(bucket, []).append((tid, pref))
        for pat in entry.code_regexes:
            regex_rules.append((tid, pat))
        for pat in entry.network_regexes:
            network_rules.append((tid, pat))

    if not entries and skipped_patterns:
        C.warn(
            f"exodus: all {skipped_patterns} tracker pattern(s) in {path.name} were rejected; "
            "no trackers will be detected"
        )

    return CompiledTrackersDb(
        entries=entries,
        prefix_buckets=prefix_buckets,
        regex_rules=regex_rules,
        network_rules=network_rules,
        catalogue_version=ver,
        skipped_patterns=skipped_patterns,
        db_name=path.name,
        db_sha256=db_sha256,
        db_bytes=size,
    )


def _decode_uleb128(data: bytes, pos: int) -> tuple[int, int] | None:
    """Decode bounded DEX ULEB128 (max 5 bytes) returning ``(value, next_pos)`` or None."""
    result = 0
    shift = 0
    end = len(data)
    for step in range(5):
        if pos >= end:
            return None
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
        if step == 4:
            return None
    return None


def _descriptor_to_dotted(desc: str) -> str | None:
    """Convert ``Lcom/example/Foo;`` JVM/DEX class descriptor to ``com.example.Foo``."""
    if len(desc) < 4 or not (desc.startswith("L") and desc.endswith(";")):
        return None
    inner = desc[1:-1]
    if "/" not in inner:
        return None
    return inner.replace("/", ".")


def parse_dex_classes(
    data: bytes,
    *,
    max_classes: int = DEFAULT_MAX_CLASSES_PER_DEX,
) -> tuple[list[str], str | None]:
    """Parse defined class names from raw DEX bytes using ``class_defs`` headers only."""
    n = len(data)
    if n < 112:
        return [], "DEX header smaller than 112 bytes"
    if not _DEX_MAGIC_RE.match(data[:8]):
        return [], "invalid DEX magic header"

    string_ids_size, string_ids_off = struct.unpack_from("<II", data, 56)
    type_ids_size, type_ids_off = struct.unpack_from("<II", data, 64)
    class_defs_size, class_defs_off = struct.unpack_from("<II", data, 96)

    if class_defs_size == 0:
        return [], None
    if string_ids_size == 0 or type_ids_size == 0:
        return [], "DEX class_defs present with empty string_ids or type_ids"

    if string_ids_off < 112 or string_ids_off + string_ids_size * 4 > n:
        return [], "DEX string_ids table out of bounds"
    if type_ids_off < 112 or type_ids_off + type_ids_size * 4 > n:
        return [], "DEX type_ids table out of bounds"
    if class_defs_off < 112 or class_defs_off + class_defs_size * 32 > n:
        return [], "DEX class_defs table out of bounds"

    limit = min(class_defs_size, max_classes)
    seen: dict[str, None] = {}
    corrupt_refs = 0

    for idx in range(limit):
        class_idx = struct.unpack_from("<I", data, class_defs_off + idx * 32)[0]
        if class_idx >= type_ids_size:
            corrupt_refs += 1
            continue
        desc_idx = struct.unpack_from("<I", data, type_ids_off + class_idx * 4)[0]
        if desc_idx >= string_ids_size:
            corrupt_refs += 1
            continue
        str_off = struct.unpack_from("<I", data, string_ids_off + desc_idx * 4)[0]
        if str_off < 112 or str_off >= n:
            corrupt_refs += 1
            continue
        decoded_len = _decode_uleb128(data, str_off)
        if decoded_len is None:
            corrupt_refs += 1
            continue
        _, str_start = decoded_len
        max_end = min(n, str_start + 4096)
        nul = data.find(b"\x00", str_start, max_end)
        if nul < 0:
            nul = max_end
        raw_desc = data[str_start:nul].decode("utf-8", errors="replace")
        dotted = _descriptor_to_dotted(raw_desc)
        if dotted:
            seen.setdefault(dotted, None)

    err = None
    if class_defs_size > limit:
        err = f"class_defs truncated at {limit} of {class_defs_size}"
    elif corrupt_refs:
        err = f"skipped {corrupt_refs} out-of-bounds class descriptor references"
    return list(seen.keys()), err


def _extract_urls_from_bytes(data: bytes) -> list[str]:
    """Extract bounded unique URL hostnames from raw DEX byte strings."""
    hosts: dict[str, None] = {}
    for m in _URL_HOST_BYTES_RE.finditer(data):
        host = m.group(1).decode("ascii", errors="ignore").lower().strip(".")
        if "." in host and host not in _BENIGN_NETWORK_HOSTS:
            hosts.setdefault(host, None)
            if len(hosts) >= 2000:
                break
    return list(hosts.keys())


def _is_safe_dex_member(info: zipfile.ZipInfo) -> str | None:
    """Validate archive member is a non-symlink top-level ``classes*.dex`` entry."""
    if info.is_dir():
        return None
    if stat.S_ISLNK(info.external_attr >> 16):
        return None
    raw = (info.filename or "").replace("\\", "/").strip("/")
    if not raw or ".." in raw.split("/") or raw.startswith("/"):
        return None
    if not _DEX_MEMBER_RE.fullmatch(raw):
        return None
    return raw


def _extract_apk_surfaces(
    apk_path: Path,
    *,
    entry_cap: int,
    total_cap: int,
    dex_cap: int,
    extract_urls: bool,
    deadline: float,
) -> tuple[dict[str, list[str]], dict[str, list[str]], dict[str, Any]]:
    """Safely inspect bounded ``classes*.dex`` members in one APK ZIP handle."""
    classes_by_member: dict[str, list[str]] = {}
    urls_by_member: dict[str, list[str]] = {}
    dex_errors: list[str] = []
    duplicate_members = 0
    dex_entries_scanned = 0
    bytes_scanned = 0
    truncated = False

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            seen_members: set[str] = set()
            candidates: list[tuple[zipfile.ZipInfo, str]] = []
            for info in zf.infolist():
                member = _is_safe_dex_member(info)
                if member is None:
                    continue
                if member in seen_members:
                    duplicate_members += 1
                    continue
                seen_members.add(member)
                candidates.append((info, member))

            candidates.sort(key=lambda t: (0 if t[1] == "classes.dex" else 1, len(t[1]), t[1]))

            for info, member in candidates:
                if time.monotonic() > deadline:
                    raise ExodusStageError(
                        f"exodus timed out inspecting {member}",
                        outcome="timeout",
                    )
                if dex_entries_scanned >= dex_cap:
                    truncated = True
                    dex_errors.append(f"stopped after {dex_cap} dex entries")
                    break
                try:
                    with zf.open(info, "r") as fh:
                        raw_bytes = fh.read(entry_cap + 1)
                except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                    truncated = True
                    dex_errors.append(f"{member}: unreadable dex entry ({type(exc).__name__})")
                    continue
                if len(raw_bytes) > entry_cap:
                    truncated = True
                    dex_errors.append(f"{member}: exceeds max_dex_entry_bytes ({entry_cap})")
                    continue
                if bytes_scanned + len(raw_bytes) > total_cap:
                    truncated = True
                    dex_errors.append(f"{member}: stopped at max_dex_total_bytes ({total_cap})")
                    break

                bytes_scanned += len(raw_bytes)
                dex_entries_scanned += 1
                cls_list, parse_err = parse_dex_classes(raw_bytes)
                if parse_err:
                    dex_errors.append(f"{member}: {parse_err}")
                classes_by_member[member] = cls_list
                if extract_urls:
                    urls = _extract_urls_from_bytes(raw_bytes)
                    if urls:
                        urls_by_member[member] = urls
    except (OSError, zipfile.BadZipFile) as exc:
        raise ExodusStageError(
            f"failed to read APK archive ({apk_path.name}): {exc}",
            outcome="error",
        ) from exc

    stats = {
        "dex_entries_discovered": len(candidates),
        "dex_entries_scanned": dex_entries_scanned,
        "dex_bytes_scanned": bytes_scanned,
        "dex_classes_extracted": sum(len(v) for v in classes_by_member.values()),
        "duplicate_zip_members": duplicate_members,
        "dex_truncated": truncated,
        "dex_errors": dex_errors[:20],
    }
    return classes_by_member, urls_by_member, stats


def _check_deadline(deadline: float | None, context: str) -> None:
    """Raise timeout error when stage deadline is exceeded."""
    if deadline is not None and time.monotonic() > deadline:
        raise ExodusStageError(f"exodus timed out {context}", outcome="timeout")


def _safe_read_bytes_nofollow(path: Path, root_resolved: Path, max_bytes: int) -> tuple[bytes | None, str | None]:
    """Atomically read regular file bytes inside ``root_resolved`` without following symlinks."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, f"cannot open {path.name}: {exc}"
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                return None, f"{path.name} is not a regular file"
            if st.st_size > max_bytes:
                return None, f"{path.name} exceeds size cap"
            data = fh.read(max_bytes + 1)
            if len(data) > max_bytes:
                return None, f"{path.name} exceeds size cap"
    except OSError as exc:
        return None, f"cannot read {path.name}: {exc}"
    try:
        real_p = path.resolve()
        if real_p != root_resolved and root_resolved not in real_p.parents:
            return None, f"{path.name} escapes workdir"
    except OSError as exc:
        return None, f"cannot resolve {path.name}: {exc}"
    return data, None


def _read_manifest_components(workdir: Path) -> tuple[list[tuple[str, str]], list[str]]:
    """Extract declared component/application class names via expat with DTD/entity blocking."""
    manifest = workdir / "apktool" / "AndroidManifest.xml"
    if not manifest.exists():
        return [], []
    wd_res = workdir.resolve()
    raw_bytes, read_err = _safe_read_bytes_nofollow(manifest, wd_res, DEFAULT_MAX_MANIFEST_BYTES)
    if raw_bytes is None:
        return [], [f"skipped AndroidManifest.xml: {read_err}"]

    pkg = ""
    raw_names: list[str] = []

    def _reject_dtd(*_args: Any) -> None:
        raise ValueError("DTD and entity declarations are disallowed in AndroidManifest.xml")

    def _on_start(name: str, attrs: dict[str, str]) -> None:
        nonlocal pkg
        tag = name.rsplit("|", 1)[-1]
        if tag == "manifest" and not pkg:
            pkg = str(attrs.get("package") or "").strip()
        if tag in _COMPONENT_TAGS:
            cname = str(attrs.get(_ANDROID_NS_NAME) or attrs.get("android:name") or attrs.get("name") or "").strip()
            if cname:
                raw_names.append(cname)

    parser = expat.ParserCreate(namespace_separator="|")
    parser.StartDoctypeDeclHandler = _reject_dtd
    parser.EntityDeclHandler = _reject_dtd
    parser.UnparsedEntityDeclHandler = _reject_dtd
    parser.ExternalEntityRefHandler = lambda *_a: 0
    parser.SkippedEntityHandler = _reject_dtd
    parser.StartElementHandler = _on_start
    try:
        parser.Parse(raw_bytes, True)
    except (ValueError, expat.ExpatError) as exc:
        return [], [f"skipped AndroidManifest.xml: {exc}"]

    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name in raw_names:
        resolved = name
        if resolved.startswith(".") and pkg:
            resolved = f"{pkg}{resolved}"
        elif "." not in resolved and pkg:
            resolved = f"{pkg}.{resolved}"
        if "." in resolved and resolved not in seen:
            seen.add(resolved)
            out.append((resolved, "apktool/AndroidManifest.xml"))
    return out, []


def _rel_path_to_dotted(rel_path: str, *, is_smali: bool) -> str | None:
    norm = rel_path.replace("\\", "/").lstrip("/")
    for pref in _PLATFORM_PATH_PREFIXES:
        if norm.startswith(pref):
            return None
    if is_smali:
        if not norm.endswith(".smali"):
            return None
        stem = norm[:-6]
    else:
        if norm.endswith(".java"):
            stem = norm[:-5]
        elif norm.endswith(".kt"):
            stem = norm[:-3]
        else:
            return None
    if "/" not in stem:
        return None
    return stem.replace("/", ".")


def _collect_workdir_surfaces(
    workdir: Path,
    *,
    mode: str,
    dex_classes_count: int,
    max_files: int,
    extract_urls: bool,
    deadline: float,
) -> tuple[list[tuple[str, str]], list[tuple[str, str]], dict[str, Any]]:
    """Collect component/source class names (and optional URLs) from decoded ``workdir``."""
    manifest_cls, manifest_errs = _read_manifest_components(workdir)
    source_cls: list[tuple[str, str]] = []
    res_urls: list[tuple[str, str]] = []
    scanned_files = 0
    truncated = False

    should_walk_sources = (
        mode == "always"
        or (mode == "auto" and dex_classes_count == 0)
    )
    wd_res = workdir.resolve()

    if should_walk_sources and workdir.is_dir():
        roots: list[tuple[Path, str, bool]] = []
        jadx_src = workdir / "jadx" / "sources"
        if jadx_src.is_dir() and not jadx_src.is_symlink():
            roots.append((jadx_src, "jadx/sources", False))
        apkt = workdir / "apktool"
        if apkt.is_dir() and not apkt.is_symlink():
            for child in sorted(apkt.iterdir()):
                if (child.name == "smali" or child.name.startswith("smali_classes")) and child.is_dir() and not child.is_symlink():
                    roots.append((child, f"apktool/{child.name}", True))

        for tree_root, label_prefix, is_smali in roots:
            if scanned_files >= max_files:
                truncated = True
                break
            for dirpath, dirnames, filenames in os.walk(tree_root, followlinks=False):
                if time.monotonic() > deadline:
                    raise ExodusStageError(
                        "exodus timed out scanning decoded workdir sources",
                        outcome="timeout",
                    )
                dp = Path(dirpath)
                # Prune symlinked or platform subtrees immediately for speed & containment.
                rel_dir = os.path.relpath(dirpath, tree_root).replace("\\", "/")
                if rel_dir != ".":
                    rel_dir_slash = rel_dir.strip("/") + "/"
                    if any(rel_dir_slash.startswith(p) for p in _PLATFORM_PATH_PREFIXES):
                        dirnames[:] = []
                        continue
                dirnames[:] = sorted(
                    d for d in dirnames
                    if not (dp / d).is_symlink()
                )
                for fname in sorted(filenames):
                    fp = dp / fname
                    if fp.is_symlink():
                        continue
                    try:
                        if wd_res not in fp.resolve().parents:
                            continue
                    except OSError:
                        continue
                    # Note: walk reads filenames only (never file contents), with followlinks=False.
                    scanned_files += 1
                    if scanned_files > max_files:
                        truncated = True
                        break
                    rel_f = os.path.relpath(fp, tree_root).replace("\\", "/")
                    dotted = _rel_path_to_dotted(rel_f, is_smali=is_smali)
                    if dotted:
                        source_cls.append((dotted, f"{label_prefix}/{rel_f}"))
                if truncated:
                    break

    if extract_urls:
        res_dir = workdir / "apktool" / "res"
        res_files = 0
        res_bytes = 0
        if res_dir.is_dir() and not res_dir.is_symlink():
            for dirpath, dirnames, filenames in os.walk(res_dir, followlinks=False):
                _check_deadline(deadline, "scanning decoded resource XML files")
                if res_files >= max_files or res_bytes >= DEFAULT_MAX_RES_BYTES:
                    truncated = True
                    break
                dp = Path(dirpath)
                dirnames[:] = sorted(d for d in dirnames if not (dp / d).is_symlink())
                for fname in sorted(filenames):
                    if not fname.endswith(".xml"):
                        continue
                    _check_deadline(deadline, "scanning decoded resource XML files")
                    if res_files >= max_files or res_bytes >= DEFAULT_MAX_RES_BYTES:
                        truncated = True
                        break
                    fp = dp / fname
                    raw_xml, xml_err = _safe_read_bytes_nofollow(fp, wd_res, DEFAULT_MAX_MANIFEST_BYTES)
                    if raw_xml is None:
                        continue
                    res_files += 1
                    res_bytes += len(raw_xml)
                    if res_bytes > DEFAULT_MAX_RES_BYTES:
                        truncated = True
                        break
                    txt = raw_xml.decode("utf-8", errors="replace")
                    rel_xml = os.path.relpath(fp, workdir).replace("\\", "/")
                    for m in _URL_HOST_STR_RE.finditer(txt):
                        host = m.group(1).lower().strip(".")
                        if "." in host and host not in _BENIGN_NETWORK_HOSTS:
                            res_urls.append((host, rel_xml))

    stats = {
        "workdir_manifest_components": len(manifest_cls),
        "workdir_source_classes": len(source_cls),
        "workdir_files_walked": scanned_files,
        "workdir_truncated": truncated,
        "workdir_errors": manifest_errs[:10],
    }
    return manifest_cls, source_cls, {**stats, "_res_urls": res_urls}


def _match_class_against_db(cls_name: str, db: CompiledTrackersDb) -> list[tuple[str, str]]:
    """Return ``[(tracker_id, matched_signature)]`` matches for a single dotted class name."""
    matches: list[tuple[str, str]] = []
    seen_tids: set[str] = set()
    bucket_key = _first_two_segments(cls_name)
    for tid, pref in db.prefix_buckets.get(bucket_key, ()):
        if tid in seen_tids:
            continue
        if cls_name == pref or cls_name.startswith(pref + ".") or cls_name.startswith(pref + "$"):
            seen_tids.add(tid)
            matches.append((tid, pref))
    if db.regex_rules:
        bounded = cls_name[:300]
        for tid, pat in db.regex_rules:
            if tid in seen_tids:
                continue
            if pat.search(bounded):
                seen_tids.add(tid)
                matches.append((tid, pat.pattern))
    return matches


def _network_pattern_matches_host(pat: re.Pattern[str], host: str) -> bool:
    """Match a network domain pattern strictly at DNS label and suffix boundaries."""
    bounded_host = host[:253]
    is_prefix_rule = pat.pattern.endswith(("\\.", "."))
    n = len(bounded_host)
    for m in pat.finditer(bounded_host):
        start, end = m.span()
        if start > 0 and bounded_host[start - 1] != ".":
            continue
        if is_prefix_rule:
            return True
        if end == n:
            return True
    return False


def match_trackers(
    db: CompiledTrackersDb,
    *,
    apk_name: str,
    dex_classes_by_member: dict[str, list[str]],
    manifest_classes: list[tuple[str, str]] | None = None,
    source_classes: list[tuple[str, str]] | None = None,
    url_hosts: list[tuple[str, str]] | None = None,
    limit: int = DEFAULT_MAX_FINDINGS,
    deadline: float | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Aggregate matched tracker SDKs into canonical-ready finding dicts."""
    grouped: dict[str, dict[str, Any]] = {}
    checked = 0

    def _step_deadline(context: str) -> None:
        nonlocal checked
        checked += 1
        if deadline is not None and (checked % _DEADLINE_CHECK_STRIDE == 0):
            _check_deadline(deadline, context)

    def _record_hit(
        tid: str,
        *,
        surface: str,
        location: str,
        symbol: str,
        signature: str,
    ) -> None:
        entry = db.entries[tid]
        rec = grouped.setdefault(
            tid,
            {
                "entry": entry,
                "occurrences": 0,
                "surfaces": set(),
                "files": [],
                "signatures": [],
                "locations": [],
                "seen_keys": set(),
            },
        )
        dedupe_k = (surface, location, symbol)
        if dedupe_k in rec["seen_keys"]:
            return
        rec["seen_keys"].add(dedupe_k)
        rec["occurrences"] += 1
        rec["surfaces"].add(surface)
        if location not in rec["files"] and len(rec["files"]) < SAMPLE_CLASS_CAP:
            rec["files"].append(location)
        if signature not in rec["signatures"] and len(rec["signatures"]) < 8:
            rec["signatures"].append(signature)
        if len(rec["locations"]) < SAMPLE_CLASS_CAP:
            rec["locations"].append({"file": location, "cls": symbol, "snippet": symbol})

    for member, classes in dex_classes_by_member.items():
        _check_deadline(deadline, f"matching DEX classes in {member}")
        for cls_name in classes:
            _step_deadline(f"matching DEX classes in {member}")
            for tid, sig in _match_class_against_db(cls_name, db):
                _record_hit(tid, surface="dex", location=member, symbol=cls_name, signature=sig)

    for cls_name, loc in manifest_classes or ():
        _step_deadline("matching manifest components")
        for tid, sig in _match_class_against_db(cls_name, db):
            _record_hit(tid, surface="manifest", location=loc, symbol=cls_name, signature=sig)

    for cls_name, loc in source_classes or ():
        _step_deadline("matching decoded workdir classes")
        for tid, sig in _match_class_against_db(cls_name, db):
            _record_hit(tid, surface="source", location=loc, symbol=cls_name, signature=sig)

    if url_hosts and db.network_rules:
        for host, loc in url_hosts:
            _step_deadline("matching network hostnames")
            bounded_host = host[:253]
            for tid, pat in db.network_rules:
                if _network_pattern_matches_host(pat, bounded_host):
                    _record_hit(
                        tid,
                        surface="network",
                        location=loc,
                        symbol=bounded_host,
                        signature=pat.pattern,
                    )

    raw_findings: list[dict[str, Any]] = []
    matched_summary: list[dict[str, Any]] = []

    sorted_records = sorted(
        grouped.values(),
        key=lambda r: (-int(r["occurrences"]), r["entry"].name.lower(), r["entry"].tracker_id),
    )

    for rec in sorted_records:
        entry: TrackerEntry = rec["entry"]
        surfaces = sorted(rec["surfaces"])
        has_code_or_manifest = any(s in {"dex", "manifest", "source"} for s in surfaces)
        confidence = "confirmed" if has_code_or_manifest else "likely"
        cats_label = ", ".join(entry.categories)
        files = list(rec["files"])
        primary_loc = files[0] if files else apk_name
        sample_cls = str(rec["locations"][0]["cls"]) if rec["locations"] else ""
        occ = int(rec["occurrences"])
        sigs_str = ", ".join(rec["signatures"][:3])

        surface_desc = "+".join(surfaces)
        evidence = (
            f"Exodus reference signature matched tracker '{entry.name}' [{cats_label}] "
            f"via {surface_desc} ({occ} match(es); sample: {sample_cls})"
        )
        matched_summary.append({
            "id": entry.tracker_id,
            "name": entry.name,
            "categories": list(entry.categories),
            "surfaces": surfaces,
            "occurrences": occ,
            "confidence": confidence,
            "website": entry.website,
        })
        raw_findings.append({
            "rule_id": RULE_ID,
            "title": f"Third-party tracker SDK detected: {entry.name}",
            "severity": "info",
            "confidence": confidence,
            "masvs": "MASVS-PRIVACY-2",
            "cwe": "CWE-359",
            "location": primary_loc,
            "locations": rec["locations"],
            "entity": {"type": "library", "id": f"exodus:{entry.slug}"},
            "evidence": C.redact(evidence),
            "snippet": C.redact(f"{entry.name} [{cats_label}] sig={sigs_str} sample={sample_cls}"),
            "occurrences": occ,
            "origin": "app",
            "impact": (
                f"Embedded third-party SDK ({entry.name}; {cats_label}) may collect device "
                "identifiers, behavioral telemetry, or advertising data requiring user consent "
                "and privacy-label disclosure."
            ),
            "remediation": (
                "Verify that this tracker SDK matches store Data Safety and privacy-policy "
                "disclosures, gate SDK initialization on explicit user consent, and remove "
                "unused telemetry libraries."
            ),
            "verify": (
                "Inspect SDK initialization call sites and capture startup traffic dynamically "
                "to confirm no telemetry fires before consent."
            ),
            "extra": {
                "tracker_id": entry.tracker_id,
                "tracker_name": entry.name,
                "categories": list(entry.categories),
                "surfaces": surfaces,
                "website": entry.website,
                "signatures": list(rec["signatures"]),
            },
        })

    total_before_cap = len(raw_findings)
    if limit <= 0:
        if raw_findings:
            C.warn(f"exodus: findings suppressed by max_findings={limit} ({total_before_cap} detected)")
        return [], {
            "matched_trackers": [],
            "truncated": bool(raw_findings),
            "total_matched_trackers": total_before_cap,
        }

    truncated = total_before_cap > limit
    if truncated:
        keep = max(0, limit - 1)
        raw_findings = raw_findings[:keep]
        C.warn(f"exodus: findings truncated from {total_before_cap} to {limit}")
        raw_findings.append({
            "rule_id": TRUNCATED_RULE_ID,
            "title": f"Exodus tracker findings truncated at {limit} of {total_before_cap} items",
            "severity": "info",
            "confidence": "confirmed",
            "masvs": "MASVS-PRIVACY-2",
            "cwe": "CWE-1059",
            "location": apk_name,
            "locations": [{"file": apk_name, "snippet": f"{limit}/{total_before_cap} retained"}],
            "entity": {"type": "file", "id": f"truncated:{apk_name}"},
            "evidence": f"Tracker findings capped at {limit} ({total_before_cap} trackers detected).",
            "snippet": f"truncated {total_before_cap - keep} lower-frequency tracker findings",
            "origin": "app",
            "source": PLUGIN_NAME,
            "remediation": "Increase analyzers.exodus.max_findings if full tracker enumeration is needed.",
            "verify": "Re-run with a higher max_findings threshold.",
        })

    return raw_findings, {
        "matched_trackers": matched_summary,
        "truncated": truncated,
        "total_matched_trackers": total_before_cap,
    }


def scan_apk(
    apk: str | Path,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
    workdir: str | Path | None = None,
    _repo_root: Path | None = None,
    _timeout_cap: int | None = None,
) -> dict[str, Any]:
    """Match offline Exodus tracker signatures against an APK and persist ``findings.exodus.json``."""
    c = C.as_config(cfg) if cfg is not None else C.load_config()
    if not is_enabled(c):
        raise ExodusStageError(
            "disabled by config (analyzers.exodus.enabled=false)",
            outcome="unavailable",
        )

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise ExodusStageError(
            f"APK file not found: {apk_path.name}",
            outcome="unavailable",
        )

    total_budget = float(timeout_sec(c))
    if _timeout_cap is not None and _timeout_cap > 0:
        total_budget = min(total_budget, float(_timeout_cap))
    deadline = time.monotonic() + total_budget

    base = Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)
    try:
        (base / ARTEFACT_NAME).unlink(missing_ok=True)
    except OSError as exc:
        raise ExodusStageError(
            f"cannot clear stale {ARTEFACT_NAME}: {exc}",
            outcome="error",
        ) from exc

    db_path = resolve_trackers_file(c, _repo_root=_repo_root)
    db = load_trackers_db(db_path, max_bytes=max_db_bytes(c))

    extract_urls = match_network_signatures(c)

    dex_classes_by_member, urls_by_member, dex_stats = _extract_apk_surfaces(
        apk_path,
        entry_cap=max_dex_entry_bytes(c),
        total_cap=max_dex_total_bytes(c),
        dex_cap=max_dex_entries(c),
        extract_urls=extract_urls,
        deadline=deadline,
    )

    manifest_cls, source_cls, wd_info = _collect_workdir_surfaces(
        base,
        mode=scan_workdir_sources_mode(c),
        dex_classes_count=dex_stats["dex_classes_extracted"],
        max_files=max_source_files(c),
        extract_urls=extract_urls,
        deadline=deadline,
    )
    res_urls = wd_info.pop("_res_urls", [])

    if time.monotonic() > deadline:
        raise ExodusStageError(
            f"exodus timed out matching trackers against {apk_path.name}",
            outcome="timeout",
        )

    combined_urls: list[tuple[str, str]] = []
    if extract_urls:
        for member, hosts in urls_by_member.items():
            for host in hosts:
                combined_urls.append((host, member))
        combined_urls.extend(res_urls)

    raw_findings, match_meta = match_trackers(
        db,
        apk_name=apk_path.name,
        dex_classes_by_member=dex_classes_by_member,
        manifest_classes=manifest_cls,
        source_classes=source_cls,
        url_hosts=combined_urls,
        limit=max_findings(c),
        deadline=deadline,
    )

    try:
        inv = C.read_json(base / "inventory.json") or {}
    except OSError:
        inv = {}
    apk_sha = str(inv.get("sha256") or "") if isinstance(inv, dict) else ""

    redacted = C.redact_data(raw_findings)
    findings = SC.adapt_findings(
        redacted,
        engine=PLUGIN_NAME,
        artefact=ARTEFACT_NAME,
        tool_version=db.catalogue_version,
        apk_sha256=apk_sha,
    )

    counts: dict[str, int] = {}
    for item in findings:
        sev = str(item.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    meta = {
        **dex_stats,
        **wd_info,
        "trackers_loaded": len(db.entries),
        "skipped_signature_patterns": db.skipped_patterns,
        "match_network_signatures": extract_urls,
        "scan_workdir_sources": scan_workdir_sources_mode(c),
        "matched_trackers": match_meta["matched_trackers"],
        "truncated": match_meta["truncated"],
    }

    doc = {
        "schema_version": SC.SCHEMA_VERSION,
        "engine": PLUGIN_NAME,
        "apk": apk_path.name,
        "offline": True,
        "license_note": PLUGIN_LICENSE_NOTE,
        "trackers_catalogue_version": db.catalogue_version,
        # Identity of the exact signature database the matches came from
        # (bare file name, whole-file SHA-256, byte size).
        "trackers_db": {
            "file": db.db_name,
            "sha256": db.db_sha256,
            "bytes": db.db_bytes,
            "entries": len(db.entries),
        },
        # Engine provenance in the shape the plugin host forwards into the
        # run manifest (shallow str->str; empty values are omitted).
        "tool_versions": C.provenance_tool_versions(
            (("exodus_trackers", db.catalogue_version),),
        ),
        "trackers_loaded": len(db.entries),
        "matched_trackers": match_meta["total_matched_trackers"],
        "metadata": meta,
        "counts": counts,
        "findings": findings,
        "generated_at": C.now_iso(),
    }
    redacted_doc = C.redact_data(doc)
    C.write_json(base / ARTEFACT_NAME, redacted_doc)
    return redacted_doc
