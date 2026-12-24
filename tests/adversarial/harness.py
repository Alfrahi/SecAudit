"""One-mutation execution with invariant enforcement.

``run_in_process`` executes a single mutated input against a parser target
inside a fresh sandbox directory and classifies the outcome against the
invariants every parser surface must hold:

- **exception contract** - the parser either succeeds, or raises one of the
  target's documented failure types; anything else is an unhandled traceback
  leaking archive-internal errors to callers;
- **wall-clock budget** - a tiny mutated input must never make a bounded
  parser run for longer than the budget (decompression-bomb / pathological
  loop detector; the subprocess campaign worker additionally hard-kills);
- **path escape** - the parser must not create, modify, or unlink anything
  outside its sandbox (canary files plus a before/after tree diff), and must
  never create symlinks;
- **secret leak** - raw secret-shaped canary values must never appear in
  parser output or captured log lines inside text the redaction layer's own
  patterns would mask (a canary in text the masking contract does not
  recognise - a destroyed sink shape or a bare random literal - is outside
  the contract);
- **bounded output** - decompressed/parsed output respects the target's cap;
- **no silent clean result** - the target's honesty check (health verdicts,
  coverage records, vocabulary enforcement) must stay self-consistent;
- **temp cleanup** - the sandbox is removed again afterwards.

The functions here are deterministic: for a given ``(target, seed_id,
campaign_seed)`` the mutated input and the outcome classification are always
the same, which is what makes committed crash seeds meaningful regression
tests.
"""
from __future__ import annotations

import io
import json
import random
import shutil
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from . import seeds
from .mutations import mutate_bytes_input, mutate_json_doc
from .targets import FAST_BUDGET_SEC, Run, Target

# Outcomes that mean an invariant held.
CONFORMING_KINDS = frozenset({"ok", "handled"})


@dataclass
class Outcome:
    """Classified result of one mutation run."""

    target: str
    family: str
    seed_id: str
    index: int
    kind: str
    detail: str
    duration_sec: float
    exception_type: str = ""

    @property
    def conforms(self) -> bool:
        return self.kind in CONFORMING_KINDS

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "family": self.family,
            "seed_id": self.seed_id,
            "index": self.index,
            "kind": self.kind,
            "detail": self.detail[:400],
            "duration_sec": round(self.duration_sec, 4),
            "exception_type": self.exception_type,
        }


@dataclass
class _FsSnapshot:
    files: set[str] = field(default_factory=set)
    canaries: dict[str, bytes] = field(default_factory=dict)


def _snapshot(root: Path) -> _FsSnapshot:
    snap = _FsSnapshot()
    for path in root.rglob("*"):
        try:
            snap.files.add(str(path.relative_to(root)))
        except ValueError:  # pragma: no cover - rglob stays inside root
            continue
    canary = root / "canary.txt"
    if canary.is_file():
        snap.canaries[str(canary)] = canary.read_bytes()
    return snap


def _fs_changes(root: Path, before: _FsSnapshot, sandbox_prefix: str) -> list[str]:
    """Human-readable list of filesystem changes the run must not have made.

    Anything the parser created, deleted, or modified outside the sandbox
    (relative prefix *sandbox_prefix* under *root*) is out of bounds.
    """
    problems: list[str] = []
    after = _snapshot(root)
    for rel in sorted(after.files - before.files):
        if not rel.startswith(sandbox_prefix):
            problems.append(f"created outside sandbox: {rel}")
    for rel, blob in before.canaries.items():
        current = root / rel
        try:
            if not current.is_file() or current.read_bytes() != blob:
                problems.append(f"modified or removed canary file: {rel}")
        except OSError as exc:
            problems.append(f"cannot re-read canary file {rel}: {exc}")
    for rel in sorted(before.files - after.files):
        problems.append(f"deleted by parser: {rel}")
    return problems


@contextmanager
def _captured_stdout() -> Iterator[io.StringIO]:
    """Capture stdout (the structured log helpers write there) briefly."""
    buf = io.StringIO()
    old = sys.stdout
    try:
        sys.stdout = buf
        yield buf
    finally:
        sys.stdout = old


def _assert_no_symlinks(root: Path) -> str:
    for path in root.rglob("*"):
        if path.is_symlink():
            try:
                target = path.resolve()
            except OSError:
                target = None
            return f"symlink created by parser: {path} -> {target}"
    return ""


def seed_int(seed_id: str, campaign_seed: str) -> int:
    """Deterministic 64-bit integer seed from the two seed strings."""
    import hashlib

    digest = hashlib.sha256(f"{campaign_seed}|{seed_id}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def doc_for(target: Target, data: bytes) -> Any:
    """Parse the JSON document for a ``json_doc`` target from raw bytes.

    The harness's seeded path builds the structurally mutated document
    itself; direct-bytes execution (minimisation, committed-seed replay)
    reconstructs it from the bytes instead.  Unparseable bytes yield None,
    which the JSON targets treat as "the JSON layer refused the input".
    """
    if not target.json_doc:
        return None
    try:
        return json.loads(data)
    except Exception:
        return None


def mutated_input(
    target: Target,
    seed_id: str,
    campaign_seed: str,
    *,
    op_name: str | None = None,
) -> tuple[bytes, Any]:
    """Rebuild the mutated input for ``(target, seed_id, campaign_seed)``.

    Returns ``(mutated_bytes, mutated_doc_or_None)``.  Purely functional: the
    same triple always yields the same bytes, which is what makes a campaign
    violation reproducible from its recorded seed id alone.
    """
    base = target.build_seed()
    rng = random.Random(seed_int(seed_id, campaign_seed))
    data = mutate_bytes_input(base, rng, zip_kind=target.zip_kind, op_name=op_name)
    doc: Any = None
    if target.json_doc:
        try:
            doc = json.loads(data)
        except Exception:
            doc = json.loads(base)  # the unmutated seed parses by construction
        doc = mutate_json_doc(doc, rng)
    return data, doc


def execute_bytes(
    target: Target,
    input_path: Path,
    *,
    data: bytes,
    budget_sec: float = FAST_BUDGET_SEC,
    doc: Any = None,
    index: int = 0,
    seed_id: str = "direct",
    sandbox_rel: str = "run",
) -> Outcome:
    """Execute explicit *data* bytes through *target* and classify invariants.

    The sandbox is the input file's parent directory; its parent is watched
    for out-of-sandbox writes under the relative *sandbox_rel* prefix.  Used
    by the runner, minimisation and committed-seed replay.
    """
    started = time.monotonic()

    def _outcome(kind: str, detail: str, *, exception_type: str = "") -> Outcome:
        return Outcome(
            target=target.name,
            family=target.family,
            seed_id=seed_id,
            index=index,
            kind=kind,
            detail=detail,
            duration_sec=time.monotonic() - started,
            exception_type=exception_type,
        )

    root = input_path.parent.parent
    sandbox = input_path.parent
    before = _snapshot(root)
    try:
        run = Run(sandbox=sandbox, input_path=input_path, data=data, doc=doc)
        result: Any = None
        exc: BaseException | None = None
        with _captured_stdout() as captured:
            try:
                result = target.invoke(run)
            except (KeyboardInterrupt, SystemExit):
                # Never swallow the operator's interrupt as a parser outcome.
                raise
            except BaseException as e:  # classified below; never re-raised
                exc = e
        duration = time.monotonic() - started

        if duration > budget_sec:
            return _outcome(
                "timeout",
                f"parser ran {duration:.2f}s for a {len(data)}-byte input "
                f"(budget {budget_sec:.1f}s)",
            )
        escape = _fs_changes(root, before, f"{sandbox_rel.strip('/')}/")
        if escape:
            return _outcome("path_escape", "; ".join(escape[:5]))
        link = _assert_no_symlinks(sandbox)
        if link:
            return _outcome("symlink_created", link)
        if exc is not None:
            if isinstance(exc, target.allowed):
                return _outcome(
                    "handled",
                    f"{type(exc).__name__}: {exc}"[:400],
                    exception_type=type(exc).__name__,
                )
            return _outcome(
                "exception_contract",
                f"unexpected {type(exc).__name__}: {exc}"[:400],
                exception_type=type(exc).__name__,
            )
        leak = _canary_leak(result, captured.getvalue(), check_result=target.canary_result)
        if leak:
            return _outcome("secret_leak", leak)
        if target.bytes_result_cap is not None and isinstance(result, (bytes, bytearray)):
            if len(result) > target.bytes_result_cap:
                return _outcome(
                    "output_cap",
                    f"output {len(result)} bytes exceeds cap {target.bytes_result_cap}",
                )
        if target.check is not None:
            verdict = target.check(run, result)
            if verdict:
                return _outcome("honesty_check", verdict)
        return _outcome("ok", "")
    except Exception as exc:  # harness defects must never read as conformance
        return _outcome("harness_error", f"{type(exc).__name__}: {exc}"[:400])


def run_in_process(
    target: Target,
    *,
    seed_id: str,
    campaign_seed: str,
    index: int = 0,
    budget_sec: float = FAST_BUDGET_SEC,
    watch_root: Path | None = None,
    op_name: str | None = None,
) -> Outcome:
    """Run one mutation through *target* and classify every invariant.

    When *watch_root* is given it must already exist; the sandbox is created
    inside it (``run-<n>``) and removed again before returning.  When omitted
    a fresh system temp directory is used and removed.
    """
    data, doc = mutated_input(target, seed_id, campaign_seed, op_name=op_name)

    tmp_ctx = (
        tempfile.TemporaryDirectory(prefix="secaudit-mutation-")
        if watch_root is None
        else None
    )
    try:
        if watch_root is not None:
            watch_root.mkdir(parents=True, exist_ok=True)
            sandbox = watch_root / f"run-{index}"
            if sandbox.exists():
                shutil.rmtree(sandbox)
            sandbox.mkdir()
            root = watch_root
        else:
            assert tmp_ctx is not None
            root = Path(tmp_ctx.name)
            sandbox = root / "run"
            sandbox.mkdir()
        input_path = sandbox / target.input_name
        input_path.write_bytes(data)
        outcome = execute_bytes(
            target,
            input_path,
            data=data,
            doc=doc,
            index=index,
            seed_id=seed_id,
            budget_sec=budget_sec,
            sandbox_rel=f"run-{index}" if watch_root is not None else "run",
        )
        return outcome
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
        elif watch_root is not None:
            shutil.rmtree(watch_root / f"run-{index}", ignore_errors=True)


def _canary_leak(
    result: Any,
    captured_log: str,
    *,
    check_result: bool = True,
) -> str:
    """Return a violation message when a raw canary value surfaced anywhere.

    The captured log is always checked.  The parsed result is checked only
    when the target's return value is finding-shaped output; raw-bytes and
    raw-structure surfaces (decompressed payloads, bundle byte maps, unread
    artefact documents) legitimately carry seed content through to their
    in-process caller, which is the redaction layer's input, not an output.

    A raw canary counts as a leak only where the redaction layer's own
    patterns would mask the surrounding output text: the pipeline then failed
    to apply its documented masking where it applies.  A canary inside output
    text ``common.redact`` would not mask (a mutation destroyed the sink-call
    shape, or the value stands alone as a bare random literal) is outside the
    masking contract - covering it would require over-masking arbitrary
    benign literals.
    """
    from lib import common as C

    pieces: list[str] = [captured_log]
    if check_result:
        pieces.extend(_string_leaves(result))
    # Each piece is one output field (a report string or a log line) and is
    # checked on its own: joining them could fabricate multi-line contexts
    # no real output field ever carries.
    for piece in pieces:
        if not piece:
            continue
        for canary in seeds.SECRET_CANARIES:
            if canary and canary in piece and _context_would_mask(canary, piece, C.redact):
                return f"raw synthetic secret {canary[:10]}... surfaced unmasked in output"
    return ""


def _string_leaves(node: Any, *, depth: int = 0) -> list[str]:
    """Collect the string leaves of a result object, one per line.

    String values are checked verbatim (real quotes intact) so the redaction
    patterns see the same text a report field would carry; ``json.dumps``
    would escape the quotes and blind the sink patterns.
    """
    out: list[str] = []
    if depth > 12:
        return out
    if isinstance(node, str):
        out.append(node[:4000])
    elif isinstance(node, dict):
        for value in node.values():
            out.extend(_string_leaves(value, depth=depth + 1))
    elif isinstance(node, (list, tuple, set, frozenset)):
        for item in node:
            out.extend(_string_leaves(item, depth=depth + 1))
    elif isinstance(node, (bytes, bytearray)):
        out.append(bytes(node).decode("utf-8", errors="replace")[:4000])
    return out


def _context_would_mask(canary: str, output: str, redact) -> bool:
    """True when some occurrence of *canary* in the *output* would be masked.

    Checked occurrence by occurrence, in the text around each occurrence,
    with all *sibling* occurrences blanked to same-length filler first so
    another occurrence being masked can never be misread as this one being
    masked.  The uniform rule keeps the invariant stable: wherever the
    redaction layer's own patterns apply to the output text, the pipeline
    must have applied them - and text they do not apply to (a destroyed sink
    shape, a token whose word boundary a mutation glued away, a bare random
    literal) is outside the masking contract.
    """
    filler = "x" * len(canary)
    start = 0
    while True:
        idx = output.find(canary, start)
        if idx < 0:
            return False
        line_start = output.rfind("\n", 0, idx) + 1
        line_end = output.find("\n", idx)
        if line_end < 0:
            line_end = len(output)
        window_starts = (line_start, max(0, idx - 160))
        window_ends = (line_end, min(len(output), idx + len(canary) + 160))
        for w_start, w_end in zip(window_starts, window_ends, strict=True):
            window = output[w_start:w_end]
            if not window:
                continue
            our = idx - w_start
            candidate = (
                window[:our].replace(canary, filler)
                + canary
                + window[our + len(canary):].replace(canary, filler)
            )
            if canary not in redact(candidate):
                return True
        start = idx + 1
    return False


def expectation_for(outcome: Outcome) -> str:
    """Stable expectation tag recorded in crash-seed documents."""
    if outcome.conforms:
        if outcome.kind == "handled":
            return f"handled:{outcome.exception_type}"
        return "ok"
    return f"violation:{outcome.kind}"
