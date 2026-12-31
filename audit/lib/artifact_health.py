"""Stage-artefact health: strict readers and a status contract for result JSON.

The report loader and the coverage tables consume stage result JSON written by
earlier runs.  A file that is missing is a coverage fact; a file that exists
but is truncated, corrupted, not valid JSON, the wrong shape, a symlink pointing
out of the work directory, or beyond sane size/item limits is *unusable
evidence*: consuming it through the permissive ``read_json`` fallback would
silently read as a zero-finding clean result.  This module gives those readers
one strict entry point that distinguishes::

    ok | valid_empty | partial | rejected | invalid | missing | unreadable
    | stale_target

- ``ok``            artefact parsed, top-level shape verified, items present
- ``valid_empty``   artefact parsed, top-level shape verified, item list empty
- ``partial``       (loader-recorded) some items failed canonical validation;
                    accepted/rejected counts name the split
- ``rejected``      (loader-recorded) every item failed canonical validation
- ``invalid``       parse/shape/limit failure - the artefact is not usable
- ``missing``       no file at the expected path
- ``unreadable``    exists but cannot be read (IO error, not a regular file)
- ``stale_target``  (loader-recorded) evidence captured for a different target;
                    deliberately dropped, not a corruption

``common.read_json()`` stays the permissive helper for optional metadata
(config, status markers, enrichment JSON); this module is only for the stage
artefacts whose missing-vs-unusable distinction the report must not blur.
Every error reason is redacted and length-capped so tool text and secret-shaped
values can never flood a report through a failure message.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import common as C

STATUS_OK = "ok"
STATUS_VALID_EMPTY = "valid_empty"
STATUS_PARTIAL = "partial"
STATUS_REJECTED = "rejected"
STATUS_INVALID = "invalid"
STATUS_MISSING = "missing"
STATUS_STALE_TARGET = "stale_target"
STATUS_UNREADABLE = "unreadable"

FILE_HEALTH_STATUSES = frozenset({
    STATUS_OK,
    STATUS_VALID_EMPTY,
    STATUS_PARTIAL,
    STATUS_REJECTED,
    STATUS_INVALID,
    STATUS_MISSING,
    STATUS_STALE_TARGET,
    STATUS_UNREADABLE,
})

# Statuses meaning the file exists but its contents cannot be trusted.
UNUSABLE_STATUSES = frozenset({STATUS_INVALID, STATUS_UNREADABLE})

# Statuses that fail report/coverage integrity when recorded for a core
# evidence artefact: unusable files, and files whose every finding was
# rejected (which would otherwise read as a clean zero-finding engine).
INTEGRITY_FAILURE_STATUSES = frozenset({STATUS_INVALID, STATUS_UNREADABLE, STATUS_REJECTED})

# Statuses a loader may record on top of a healthy file-level read.
LOADER_ITEM_STATUSES = frozenset({STATUS_PARTIAL, STATUS_REJECTED, STATUS_STALE_TARGET})

# Sane limits, deliberately generous: real static.json documents for large
# apps stay orders of magnitude below these, so only pathological or
# corrupted inputs (a truncated file that happens to parse, decompression-bomb
# style item floods) hit them.  Not configurable: the contract is fail-closed,
# and a caller able to raise the cap is able to pass the parsed data itself.
DEFAULT_MAX_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_ITEMS = 200_000

# Error reasons are redacted and capped before they reach any report, log or
# persisted artefact.
REASON_MAX_CHARS = 240

HEALTH_SCHEMA_VERSION = "1.0"

# The core per-app stage artefacts and the list key each one counts its
# findings from (None = metadata document with no findings list).  Optional
# plugin artefacts (``findings.<name>.json``) are discovered per work dir.
CORE_ARTEFACTS: tuple[tuple[str, str | None], ...] = (
    ("inventory.json", None),
    ("static.json", "findings"),
    ("sca.json", "findings"),
    ("mobsf.json", "findings"),
    ("dynamic/findings.json", "findings"),
    ("dynamic/zap/zap_passive.json", "alerts"),
)

# Artefacts whose loss is a report-integrity failure (findings evidence) as
# opposed to metadata the report degrades without (inventory.json).
CORE_EVIDENCE_ARTEFACTS = frozenset(rel for rel, key in CORE_ARTEFACTS if key is not None)


def cap_reason(text: Any, limit: int = REASON_MAX_CHARS) -> str:
    """Return a redacted, single-line, length-capped error reason."""
    cleaned = C.redact(str(text or "")).replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > limit:
        cleaned = cleaned[: max(0, limit - 3)].rstrip() + "..."
    return cleaned


# Additive plugin-artefact convention: an analyzer may self-declare how
# complete the engine run behind its artefact was via a ``scan_health``
# object.  ``partial`` means the engine reported the scan itself was
# incomplete (parse/engine errors, targets it skipped without analyzing);
# the plugin host and the coverage readers turn that into the existing
# partial marker/coverage semantics so an incomplete scan can never read
# as a clean zero-finding result.  Artefacts without the block (older or
# simpler analyzers) carry no signal either way and keep their previous
# behavior.
SCAN_HEALTH_KEY = "scan_health"
SCAN_HEALTH_PARTIAL = "partial"


def scan_health_reason(data: Any) -> str:
    """Self-declared incomplete-scan reason from an artefact document, or "".

    Reads the artefact's ``scan_health`` block and returns its capped,
    redacted reason only when the block declares the ``partial`` status;
    any other shape (missing block, other status, non-object) is no signal.
    The block is plugin-authored, so the reason is treated as untrusted
    text and sanitized like every other error reason.
    """
    if not isinstance(data, dict):
        return ""
    block = data.get(SCAN_HEALTH_KEY)
    if not isinstance(block, dict):
        return ""
    status = str(block.get("status") or "").strip().lower()
    if status != SCAN_HEALTH_PARTIAL:
        return ""
    return cap_reason(block.get("reason") or "engine reported an incomplete scan")


def _missing(rel: str | Path) -> dict[str, Any]:
    return {
        "artefact": str(rel),
        "status": STATUS_MISSING,
        "reason": "",
        "declared": None,
        "bytes": None,
        "accepted": None,
        "rejected": None,
    }


def _count_or_zero(val: Any) -> int:
    """Coerce a JSON count to a non-negative int; anything else is 0.

    Health records and the persisted snapshot are consumed defensively: a
    tampered or hand-edited document must never crash a reader with a
    ``ValueError`` from a non-numeric count.
    """
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return 0
    return val


def read_artefact(
    base: Path | str,
    rel: str | Path,
    *,
    list_key: str | None = "findings",
    allow_root_list: bool = False,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_items: int = DEFAULT_MAX_ITEMS,
) -> tuple[dict[str, Any], Any]:
    """Strictly read one stage artefact under ``base``; returns ``(health, data)``.

    ``health`` is a JSON-ready status record; ``data`` is the parsed document
    only when the status is ``ok``/``valid_empty`` (None otherwise), so the
    caller never re-reads a file the strict reader already validated.

    Refuses symlinked paths (the artefact itself or any intermediate directory
    under ``base``) without following them, rejects relative paths that climb
    out of ``base`` (``..`` components or absolute paths) before any stat, rejects
    files beyond ``max_bytes`` and finding lists beyond ``max_items`` before
    parsing, parses JSON explicitly, and requires a JSON object with a
    list-valued ``list_key`` when one is given (or a JSON list root when
    ``allow_root_list`` is set).
    """
    rel_path = Path(rel)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        health = _missing(rel_path)
        health["status"] = STATUS_INVALID
        health["reason"] = cap_reason(
            f"artefact path escapes the work directory: {rel_path}"
        )
        return health, None
    path = Path(base) / rel_path
    # Walk the components under base without following: a symlinked artefact
    # or directory must be refused before any read can escape the work dir.
    cur = Path(base)
    for part in rel_path.parts:
        cur = cur / part
        try:
            if cur.is_symlink():
                health = _missing(rel_path)
                health["status"] = STATUS_INVALID
                health["reason"] = cap_reason(f"symlinked artefact refused: {rel_path}")
                return health, None
        except OSError:
            health = _missing(rel_path)
            health["status"] = STATUS_UNREADABLE
            health["reason"] = cap_reason(f"cannot inspect {rel_path}: permission error")
            return health, None
    try:
        if not path.exists():
            return _missing(rel_path), None
    except OSError as exc:
        health = _missing(rel_path)
        health["status"] = STATUS_UNREADABLE
        health["reason"] = cap_reason(f"cannot stat {rel_path}: {exc}")
        return health, None
    try:
        if not path.is_file():
            health = _missing(rel_path)
            health["status"] = STATUS_UNREADABLE
            health["reason"] = cap_reason(f"{rel_path} is not a regular file")
            return health, None
        size = path.stat().st_size
    except OSError as exc:
        health = _missing(rel_path)
        health["status"] = STATUS_UNREADABLE
        health["reason"] = cap_reason(f"cannot stat {rel_path}: {exc}")
        return health, None

    def _fail(status: str, reason: Any) -> tuple[dict[str, Any], None]:
        health = _missing(rel_path)
        health["status"] = status
        health["reason"] = cap_reason(reason)
        health["bytes"] = size
        return health, None

    if size > max_bytes:
        return _fail(
            STATUS_INVALID,
            f"{rel_path} exceeds the {max_bytes}-byte artefact limit ({size} bytes)",
        )
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return _fail(STATUS_UNREADABLE, f"cannot read {rel_path}: {exc}")
    # The file could have been rewritten between stat and read; judge the
    # bytes actually parsed, and record their size.
    size = len(raw)
    if size > max_bytes:
        return _fail(
            STATUS_INVALID,
            f"{rel_path} exceeds the {max_bytes}-byte artefact limit ({size} bytes)",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return _fail(STATUS_INVALID, f"{rel_path} is not valid UTF-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return _fail(STATUS_INVALID, f"invalid JSON in {rel_path}: {exc}")
    except RecursionError:
        return _fail(STATUS_INVALID, f"invalid JSON in {rel_path}: nesting too deep")
    except ValueError:
        return _fail(STATUS_INVALID, f"invalid JSON in {rel_path}")
    declared: int | None = None
    if allow_root_list and isinstance(data, list):
        if len(data) > max_items:
            return _fail(
                STATUS_INVALID,
                f"{rel_path} exceeds the {max_items}-item limit",
            )
        declared = len(data)
    elif not isinstance(data, dict):
        msg = (
            f"{rel_path} root is neither a JSON list nor a JSON object"
            if allow_root_list
            else f"{rel_path} root is not a JSON object"
        )
        return _fail(STATUS_INVALID, msg)
    elif list_key is not None:
        items = data.get(list_key)
        if not isinstance(items, list):
            return _fail(
                STATUS_INVALID, f"{rel_path} '{list_key}' is missing or not a list"
            )
        if len(items) > max_items:
            return _fail(
                STATUS_INVALID,
                f"{rel_path} '{list_key}' exceeds the {max_items}-item limit",
            )
        declared = len(items)
    health = _missing(rel_path)
    interrupted_val = data.get("interrupted") if isinstance(data, dict) else None
    is_interrupted = bool(
        (isinstance(interrupted_val, str) and interrupted_val.strip())
        or interrupted_val is True
    )
    if is_interrupted:
        detail = str(data.get("reason") or "").strip() if isinstance(data, dict) else ""
        int_label = interrupted_val.strip() if isinstance(interrupted_val, str) else "stage interrupted"
        health["status"] = STATUS_PARTIAL
        health["reason"] = cap_reason(
            f"{int_label}: {detail}" if detail and detail not in int_label else int_label
        )
    else:
        health["status"] = STATUS_VALID_EMPTY if declared == 0 else STATUS_OK
    health["declared"] = declared
    health["bytes"] = size
    return health, data


def integrity_failures(artefacts: dict[str, Any]) -> list[str]:
    """Core evidence artefacts whose health fails report/coverage integrity."""
    out: list[str] = []
    for rel, health in artefacts.items():
        if not isinstance(health, dict):
            continue
        if health.get("core") and health.get("status") in INTEGRITY_FAILURE_STATUSES:
            reason = health.get("reason") or health.get("status") or "unusable"
            out.append(f"{rel}: {health.get('status')} ({cap_reason(reason)})")
    return out


def health_document(artefacts: dict[str, Any], *, package: str = "") -> dict[str, Any]:
    """Aggregate per-artefact health records into the persisted document."""
    failures = integrity_failures(artefacts)
    doc: dict[str, Any] = {
        "schema_version": HEALTH_SCHEMA_VERSION,
        "artefacts": artefacts,
        "integrity_ok": not failures,
        "integrity_failures": failures,
        "totals": {
            "accepted": sum(
                _count_or_zero(h.get("accepted"))
                for h in artefacts.values()
                if isinstance(h, dict)
            ),
            "rejected": sum(
                _count_or_zero(h.get("rejected"))
                for h in artefacts.values()
                if isinstance(h, dict)
            ),
        },
    }
    if package:
        doc["package"] = package
    return doc


def persist_health_document(base: Path | str, doc: dict[str, Any]) -> None:
    """Best-effort persistence of a health document next to the stage results.

    Report drivers call this after loading so the coverage tables and gate can
    overlay the loader's item-level verdicts later.  A persist failure is
    warned, never raised: the in-process document the driver already holds is
    the authoritative integrity signal, and a read-only or full work directory
    must not turn a load into a crash.
    """
    base_path = Path(base)
    if not isinstance(doc, dict) or not doc.get("artefacts") or not base_path.is_dir():
        return
    try:
        C.write_json(base_path / "artefact_health.json", C.redact_data(doc))
    except OSError as exc:
        C.warn(f"could not persist artefact health: {cap_reason(exc)}")


def collect_artefact_health(base: Path | str) -> dict[str, Any]:
    """Read every core and optional plugin artefact under ``base`` strictly.

    Returns the aggregate health document (file-level statuses plus the
    integrity verdict).  Missing artefacts are recorded as ``missing``, which
    is a coverage fact, never an integrity failure.
    """
    base_path = Path(base)
    artefacts: dict[str, Any] = {}
    for rel, list_key in CORE_ARTEFACTS:
        health, _data = read_artefact(base_path, rel, list_key=list_key)
        health["core"] = rel in CORE_EVIDENCE_ARTEFACTS
        artefacts[rel] = health
    if base_path.is_dir():
        for p in sorted(base_path.glob("findings.*.json")):
            if p.name == "findings.all.json":
                continue
            health, _data = read_artefact(base_path, p.name, list_key="findings")
            health["core"] = True
            artefacts[p.name] = health
    return health_document(artefacts)


def overlay_loader_health(doc: dict[str, Any], base: Path | str) -> dict[str, Any]:
    """Merge loader-recorded item-level statuses into a fresh file-level doc.

    The report loader records accepted/rejected item counts and the
    ``partial``/``rejected``/``stale_target`` outcomes that only a full
    validation pass can know.  The overlay applies a recorded item-level status
    onto a record that still reads healthy at file level, merges the numeric
    accepted/rejected/dropped counts whenever they are well-formed, and only
    when the artefact has not been rewritten after the health snapshot was
    taken.  Every merged value is type-guarded: a tampered or hand-edited
    snapshot is sanitized (non-conforming fields dropped), never trusted and
    never allowed to crash a reader.
    """
    base_path = Path(base)
    health_path = base_path / "artefact_health.json"
    # The persisted snapshot is consumed through the strict artefact reader,
    # never the permissive one: a symlinked, oversized, or wrong-shaped
    # snapshot must earn no overlay credit (and an unbounded read of it
    # would let a planted file exhaust memory before any check ran).
    snap_health, prev = read_artefact(base_path, "artefact_health.json", list_key=None)
    if snap_health["status"] in (STATUS_MISSING, STATUS_INVALID, STATUS_UNREADABLE):
        return doc
    try:
        health_mtime = health_path.stat().st_mtime
    except OSError:
        return doc
    prev_arts = prev.get("artefacts") if isinstance(prev, dict) else None
    if not isinstance(prev_arts, dict):
        return doc
    cur_arts = doc.get("artefacts")
    if not isinstance(cur_arts, dict):
        return doc
    for rel, rec in prev_arts.items():
        if not isinstance(rec, dict):
            continue
        cur = cur_arts.get(rel)
        if not isinstance(cur, dict):
            continue
        if cur.get("status") not in (STATUS_OK, STATUS_VALID_EMPTY):
            continue
        # The snapshot's artefact names are untrusted text: a name that
        # climbs out of the work dir (or an absolute path) must never be
        # statted as if it were one of this run's artefacts.
        rel_path = Path(str(rel))
        if rel_path.is_absolute() or ".." in rel_path.parts:
            continue
        try:
            if (base_path / rel_path).is_symlink():
                continue
            if (base_path / rel_path).stat().st_mtime > health_mtime:
                continue
        except OSError:
            continue
        merged = dict(cur)
        rec_status = rec.get("status")
        if rec_status in LOADER_ITEM_STATUSES:
            merged["status"] = rec_status
            reason = rec.get("reason")
            if isinstance(reason, str) and reason:
                merged["reason"] = cap_reason(reason)
        for key in ("accepted", "rejected", "dropped"):
            val = rec.get(key)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                merged[key] = val
        cur_arts[rel] = merged
    failures = integrity_failures(cur_arts)
    doc["integrity_failures"] = failures
    doc["integrity_ok"] = not failures
    totals = doc.get("totals")
    if isinstance(totals, dict):
        totals["accepted"] = sum(
            _count_or_zero(h.get("accepted")) for h in cur_arts.values() if isinstance(h, dict)
        )
        totals["rejected"] = sum(
            _count_or_zero(h.get("rejected")) for h in cur_arts.values() if isinstance(h, dict)
        )
    return doc


def load_health_document(base: Path | str) -> dict[str, Any]:
    """Fresh strict read of all artefacts under ``base``, with loader overlay."""
    return overlay_loader_health(collect_artefact_health(base), base)


def record_items(
    health: dict[str, Any],
    accepted: int,
    rejected: int,
    *,
    item_label: str = "finding(s)",
    detail: str = "",
) -> None:
    """Record accepted/rejected item counts onto a health record in place.

    A fully-rejected artefact becomes ``rejected`` (an integrity failure);
    a partly-rejected one becomes ``partial`` with the split in its reason,
    so neither outcome can silently read as a clean zero-finding engine.
    ``detail`` is a redacted, capped suffix naming the first validation error.
    """
    health["accepted"] = accepted
    health["rejected"] = rejected
    declared = health.get("declared")
    total = accepted + rejected
    suffix = f": {cap_reason(detail)}" if detail else ""
    if rejected and not accepted and (declared is None or declared > 0):
        health["status"] = STATUS_REJECTED
        health["reason"] = cap_reason(
            f"all {rejected} {item_label} failed validation" + suffix
        )
    elif rejected:
        health["status"] = STATUS_PARTIAL
        health["reason"] = cap_reason(
            f"{rejected} of {total} {item_label} failed validation; "
            f"{accepted} accepted" + suffix
        )
