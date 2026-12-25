"""Stage-result contract: budgets, status markers, and run manifests."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from .cache import _locked_op, _MANIFEST_LOCK
from .config import Config


class StageUnavailable(RuntimeError):
    """Raised when a pipeline stage cannot run due to missing prerequisites."""
    pass


class StageTimeout(RuntimeError):
    """Raised when a stage's per-target runtime budget expired mid-work.

    Distinct from :class:`StageUnavailable` (the stage never ran) and from an
    ordinary error (the stage ran and failed for an unrelated reason): the
    deadline did the interrupting, so the orchestrator records a ``timeout``
    status instead of ``error`` and the module's partial artefact — persisted
    before raising — stays attributed to an explicitly incomplete scan rather
    than reading as a completed one.  Mirrors :class:`StageFailure` for batch
    stages: ``failures`` maps each interrupted target (keyed by the path the
    module was handed) to its reason; an empty mapping is the anonymous shape,
    and the orchestrator then vouches for no target.
    """

    def __init__(
        self,
        message: str,
        *,
        failures: dict[str, str] | None = None,
        errors: dict[str, str] | None = None,
        rc: int = 124,
    ) -> None:
        super().__init__(message)
        self.failures: dict[str, str] = dict(failures or {})
        self.errors: dict[str, str] = dict(errors or {})
        self.rc = int(rc)


@dataclass(frozen=True)
class StageDeadline:
    """One per-target absolute deadline derived from ``budgets.<stage>``.

    ``at`` is an absolute ``time.monotonic()`` stamp handed to every child the
    stage launches (``exec.run(deadline=...)`` caps each wait to the remaining
    time) and checked between the units of long scan loops, so a stage can
    neither overrun its budget however many tools it spawns nor start new work
    after the budget is spent.  ``budget`` is the configured seconds the
    deadline was derived from; batch stages re-stamp one deadline per target
    from it (each target owns the full configured budget) instead of sharing
    the first target's stamp across the batch.  ``at is None`` means no
    deadline applies (no positive budget configured).
    """

    budget: float | None = None
    at: float | None = None

    @classmethod
    def at_now(cls, budget: float | None) -> "StageDeadline":
        """Stamp a deadline ``budget`` seconds from now (None budget -> None at)."""
        from . import stage as _stage

        parsed = _stage._parse_positive_budget(budget)
        if parsed is None:
            return cls(budget=None, at=None)
        return cls(budget=parsed, at=time.monotonic() + parsed)

    def remaining(self) -> float | None:
        """Seconds left before the deadline, or ``None`` when unbounded."""
        if self.at is None:
            return None
        return self.at - time.monotonic()

    def expired(self) -> bool:
        """True when a deadline exists and has passed."""
        rem = self.remaining()
        return rem is not None and rem <= 0.0

    def check(self, what: str) -> None:
        """Raise :class:`StageTimeout` when the deadline has already passed."""
        if self.expired():
            raise StageTimeout(f"stage deadline exceeded while {what}")

    def per_target(self) -> "StageDeadline":
        """A fresh deadline for one target of a batch run.

        Batch stages loop over targets inside one ``run()`` call, and each
        target owns the full configured budget (the per-target manifest entry
        records ``budget_sec`` as the whole stage budget) — so the module
        re-stamps the deadline from the configured budget at the top of every
        target iteration instead of letting the first target spend the
        batch's stamp.
        """
        return StageDeadline.at_now(self.budget)


class StageFailure(RuntimeError):
    """Raised when a stage ran to completion but failed for at least one target.

    The distinction from an ordinary exception is that the failure is
    *declared*: the module knows which targets it could not scan and says so,
    instead of leaving the orchestrator to guess from artefact state.
    ``failures`` maps each failed target (keyed by the path the module was
    handed, or by the target it corresponds to) to the reason;
    ``rc`` carries the exit code the stage would have returned, so wrapping a
    stage in it does not change the code its callers observe.  The batch
    orchestrator matches each failure key against a scanned entry's effective
    path, its original target path, and its work directory: a key that
    matches none of them is a driver bug (warned about) and vouches for
    nothing.  Raising with an empty ``failures`` mapping is the anonymous
    shape: nothing is named, so the orchestrator treats the run as vouching
    for no target and records every included target as failed.
    """

    def __init__(
        self,
        message: str,
        *,
        failures: dict[str, str] | None = None,
        rc: int = 1,
    ) -> None:
        super().__init__(message)
        self.failures: dict[str, str] = dict(failures or {})
        self.rc = int(rc)


def plugin_exit_code(exc: StageUnavailable) -> int:
    """Map a plugin ``StageUnavailable`` exception to a runner exit code.

    Plugins raising structured ``*StageError`` exceptions attach an ``outcome``
    attribute (``'unavailable'`` / ``'not_run'`` -> ``0``, ``'timeout'`` -> ``124``,
    ``'error'`` -> ``1``); generic ``StageUnavailable`` without ``outcome`` falls
    back conservatively to ``124`` on timeouts, ``0`` on missing-tool messages,
    and ``1`` otherwise.
    """
    outcome = str(getattr(exc, "outcome", "") or "").strip().lower()
    if outcome == "timeout":
        return 124
    if outcome in ("unavailable", "not_run"):
        return 0
    if outcome == "error":
        return 1
    msg = str(exc).lower()
    if "timed out" in msg:
        return 124
    if "not found" in msg and any(k in msg for k in ("path", "binary", "executable", "cli")):
        return 0
    return 1


DEFAULT_STAGE_BUDGETS: dict[str, float] = {
    "inventory": 120.0,
    "static": 1800.0,
    "apkid": 60.0,
    "semgrep": 180.0,
    "androguard": 180.0,
    "rizin": 180.0,
    "exodus": 120.0,
    "syft": 180.0,
    "r2frida": 180.0,
    "mitmproxy": 180.0,
    "objection": 180.0,
    "flowdroid": 300.0,
    "capa": 600.0,
    "ghidra": 600.0,
    "sca": 3600.0,
    "sbom": 300.0,
    "mobsf": 900.0,
    "dynamic": 600.0,
    "report": 300.0,
}


def _parse_positive_budget(val: object) -> float | None:
    if val is None or isinstance(val, bool) or not isinstance(val, (int, float, str)):
        return None
    try:
        parsed = float(val)
        if parsed > 0 and parsed == parsed and parsed < float("inf"):
            return parsed
    except (TypeError, ValueError):
        pass
    return None


def stage_budget(
    stage: str,
    *,
    cfg: Config | dict | None = None,
    default: float | None = None,
) -> float | None:
    """Return configured runtime budget (in seconds) for a pipeline stage."""
    from .. import common as C
    c = C.as_config(cfg)
    budgets = c.get("budgets")
    b_val = _parse_positive_budget(budgets.get(stage) if isinstance(budgets, dict) else None)
    if stage == "apkid":
        apkid_cfg = (c.get("analyzers") or {}).get("apkid")
        t_val = _parse_positive_budget(
            apkid_cfg.get("timeout_sec") if isinstance(apkid_cfg, dict) else None
        )
        default_apkid = DEFAULT_STAGE_BUDGETS["apkid"]
        if b_val is not None and t_val is not None:
            if abs(b_val - default_apkid) > 1e-9:
                return b_val
            if abs(t_val - default_apkid) > 1e-9:
                return t_val
            return b_val
        if b_val is not None:
            return b_val
        if t_val is not None:
            return t_val
    elif b_val is not None:
        return b_val
    if stage in DEFAULT_STAGE_BUDGETS:
        return DEFAULT_STAGE_BUDGETS[stage]
    return float(default) if default is not None and default > 0 else None


def hash_stage_artefacts(
    workdir: Path | str,
    artefacts: list[str] | None = None,
) -> dict[str, str]:
    """Compute SHA-256 hex digests for existing file artefacts under ``workdir``."""
    from .. import common as C
    wd = Path(workdir)
    hashes: dict[str, str] = {}
    for rel in artefacts or ():
        if not rel:
            continue
        p = wd / rel
        if p.is_file():
            try:
                hashes[rel] = C.sha256_file(p)
            except OSError:
                continue
    return hashes


@dataclass
class StageResult:
    status: str = "ok"
    reason: str | None = None
    artefacts: list[str] = field(default_factory=list)
    duration_sec: float | None = None
    budget_sec: float | None = None
    budget_exceeded: bool | None = None
    cache: dict | None = None
    tool_versions: dict[str, str] | None = None
    artefact_hashes: dict[str, str] | None = None
    recorded_at: str | None = None
    # Plugin-stage only: whether a denied-network child ran inside a fresh
    # network namespace ("netns") or with no namespace ("convention-only").
    # Absent for every other stage and for launches that never happened.
    network_isolation: str | None = None
    # Plugin-stage only: the top-level keys of the config document the child
    # was handed via SECAUDIT_PLUGIN_CONFIG (the standard launch context plus
    # the sections its manifest declared).  Recorded on successful runs only;
    # absent for every other stage and for launches that never happened.
    config_keys_forwarded: list[str] | None = None
    # Dynamic-stage only: provenance (name, confined path, SHA-256, size) of
    # the operator-supplied custom hook scripts loaded into the session.  The
    # scripts are read and hashed by the driver before assembly, so these
    # records describe the bytes actually delivered to the device.  Absent for
    # every other stage and for runs that requested no custom hook.
    custom_hooks: list[dict] | None = None

    def to_dict(self) -> dict:
        from .. import common as C
        out: dict = {
            "status": self.status,
            "reason": self.reason,
            "artefacts": list(self.artefacts),
        }
        if self.duration_sec is not None:
            out["duration_sec"] = round(float(self.duration_sec), 6)
        if self.budget_sec is not None:
            out["budget_sec"] = float(self.budget_sec)
        if self.budget_exceeded is not None:
            out["budget_exceeded"] = bool(self.budget_exceeded)
        if self.recorded_at is not None:
            out["recorded_at"] = self.recorded_at
        if self.cache is not None:
            out["cache"] = C.redact_data(self.cache)
        if self.tool_versions is not None:
            out["tool_versions"] = dict(self.tool_versions)
        if self.artefact_hashes is not None:
            out["artefact_hashes"] = dict(self.artefact_hashes)
        if self.network_isolation is not None:
            out["network_isolation"] = str(self.network_isolation)
        if self.config_keys_forwarded is not None:
            out["config_keys_forwarded"] = list(self.config_keys_forwarded)
        if self.custom_hooks is not None:
            out["custom_hooks"] = [dict(h) for h in self.custom_hooks]
        return out


def _sync_consolidated_manifest(
    wd: Path,
    *,
    cfg: Config | dict | None = None,
) -> Path:
    """Persist ``workdir/run_manifest.json`` summarizing stage statuses and budgets."""
    from .. import common as C
    stages = C.load_run_manifest(wd, fallback_to_summary=False)
    budgets_out: dict[str, float] = {}
    c = C.as_config(cfg)
    for st_name in DEFAULT_STAGE_BUDGETS:
        b = C.stage_budget(st_name, cfg=c)
        if b is not None:
            budgets_out[st_name] = b
    total_dur = 0.0
    has_dur = False
    for st_data in stages.values():
        if isinstance(st_data, dict) and isinstance(st_data.get("duration_sec"), (int, float)):
            total_dur += float(st_data["duration_sec"])
            has_dur = True
    doc: dict = {
        "schema_version": "1.0",
        "package_slug": wd.name,
        "budgets": budgets_out,
        "stages": stages,
        "updated_at": C.now_iso(),
    }
    if has_dur:
        doc["total_duration_sec"] = round(total_dur, 6)
    assessment = _manifest_assessment(wd, cfg=c)
    if assessment is not None:
        doc["assessment"] = assessment
    provenance = _manifest_provenance(c)
    if provenance is not None:
        doc["provenance"] = provenance
    return C._atomic_write_json(wd / "run_manifest.json", C.redact_data(doc))


def _manifest_provenance(cfg: Config | dict | None) -> dict | None:
    """Producer/config provenance for the consolidated manifest.

    Best-effort and side-effect free: a toolkit copy without a resolvable run
    context (or an unavailable identity module) records no block instead of
    failing stage recording.  The snapshot inside is already sanitized by its
    builder (no secrets, no ``paths`` section, absolute host paths replaced);
    the ``redact_data`` pass on write is the safety net.
    """
    from .. import common as C

    try:
        from .. import assessment_context as AC

        return AC.provenance_block(cfg)
    except Exception as exc:  # pragma: no cover - provenance must not fail stages
        C.warn(f"could not record toolkit provenance: {C.redact(str(exc))[:120]}")
        return None


def _manifest_assessment(wd: Path, *, cfg: Config | dict | None) -> dict | None:
    """Target and run identity provenance for the consolidated manifest.

    Best-effort and side-effect free: a work directory without a resolvable
    target identity (no inventory yet) records the run context only, and an
    unavailable identity module can never break stage recording.
    """
    from .. import common as C

    try:
        from .. import assessment_context as AC

        target = AC.current_target(wd, cfg=cfg)
        return {
            "identity_schema_version": AC.IDENTITY_SCHEMA_VERSION,
            "target": target.to_dict(),
            "run": AC.current_run(cfg).to_dict(),
        }
    except Exception as exc:  # pragma: no cover - provenance must not fail stages
        C.warn(f"could not record run identity: {C.redact(str(exc))[:120]}")
        return None


def record_stage_status(
    workdir: Path | str,
    stage: str,
    status: str,
    reason: str | None = None,
    artefacts: list[str] | None = None,
    *,
    duration_sec: float | None = None,
    budget_sec: float | None = None,
    budget_exceeded: bool | None = None,
    cache: dict | None = None,
    tool_versions: dict[str, str] | None = None,
    artefact_hashes: dict[str, str] | None = None,
    network_isolation: str | None = None,
    config_keys_forwarded: list[str] | None = None,
    custom_hooks: list[dict] | None = None,
    cfg: Config | dict | None = None,
) -> Path:
    """Write a per-stage status marker and update the consolidated run manifest."""
    from .. import common as C
    wd = Path(workdir)
    wd.mkdir(parents=True, exist_ok=True)
    marker = wd / f"{stage}.status.json"
    eff_budget = budget_sec if budget_sec is not None else C.stage_budget(stage, cfg=cfg)
    eff_exceeded = budget_exceeded
    if eff_exceeded is None and duration_sec is not None and eff_budget is not None:
        eff_exceeded = duration_sec > eff_budget
    eff_hashes = artefact_hashes
    if eff_hashes is None and artefacts:
        eff_hashes = C.hash_stage_artefacts(wd, artefacts)
    result = StageResult(
        status=status,
        reason=reason,
        artefacts=artefacts or [],
        duration_sec=duration_sec,
        budget_sec=eff_budget,
        budget_exceeded=eff_exceeded,
        cache=cache,
        tool_versions=tool_versions,
        artefact_hashes=eff_hashes,
        network_isolation=network_isolation,
        config_keys_forwarded=config_keys_forwarded,
        custom_hooks=custom_hooks,
        recorded_at=C.now_iso(),
    )
    with _locked_op(wd / ".manifest.lock", _MANIFEST_LOCK):
        C._atomic_write_json(marker, result.to_dict())
        C._sync_consolidated_manifest(wd, cfg=cfg)
    return marker


def clear_stage_status(workdir: Path | str, stage: str) -> None:
    """Remove a per-stage status marker if present."""
    from .. import common as C
    wd = Path(workdir)
    marker = wd / f"{stage}.status.json"
    with _locked_op(wd / ".manifest.lock" if wd.is_dir() else None, _MANIFEST_LOCK):
        marker.unlink(missing_ok=True)
        manifest_path = wd / "run_manifest.json"
        if manifest_path.is_file():
            C._sync_consolidated_manifest(wd)


def load_run_manifest(
    workdir: Path | str,
    *,
    fallback_to_summary: bool = True,
) -> dict[str, dict]:
    """Read all ``*.status.json`` stage markers from ``workdir``."""
    from .. import common as C
    wd = Path(workdir)
    manifest: dict[str, dict] = {}
    if not wd.is_dir():
        return manifest
    for marker in sorted(wd.glob("*.status.json")):
        stage = marker.name[:-len(".status.json")]
        data = C.read_json(marker)
        if isinstance(data, dict):
            manifest[stage] = data
    if not manifest and fallback_to_summary:
        summary = C.read_json(wd / "run_manifest.json")
        if isinstance(summary, dict) and isinstance(summary.get("stages"), dict):
            for stage, data in summary["stages"].items():
                if isinstance(data, dict):
                    manifest[str(stage)] = data
    return manifest


def load_consolidated_run_manifest(
    workdir: Path | str,
    *,
    cfg: Config | dict | None = None,
) -> dict:
    """Load ``workdir/run_manifest.json``, synthesizing it from stage markers if absent."""
    from .. import common as C
    wd = Path(workdir)
    summary = C.read_json(wd / "run_manifest.json")
    if isinstance(summary, dict) and isinstance(summary.get("stages"), dict):
        return summary
    stages = C.load_run_manifest(wd)
    c = C.as_config(cfg)
    budgets_out = {
        s: b for s in DEFAULT_STAGE_BUDGETS
        if (b := C.stage_budget(s, cfg=c)) is not None
    }
    return {
        "schema_version": "1.0",
        "package_slug": wd.name,
        "budgets": budgets_out,
        "stages": stages,
        "updated_at": C.now_iso(),
    }
