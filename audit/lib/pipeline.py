"""Uniform stage contract and the declarative pipeline registry.

Before F4 the orchestration was hand-wired twice. Core stages lived in
``audit.py`` as ten bespoke ``_run_*_stage`` wrappers, each with its own
try/except shape and its own ``--strict`` semantics (some returning
``(rc, err_rc)`` tuples, some bare error codes, ``mobsf``/``sca`` deciding
that a scan had failed by diffing artefact timestamps before and after the
run), while optional analyzers went through the declarative plugin manifests.
``apkid`` straddled both worlds.

This module is the single contract both sides share:

* :class:`StageSpec` / :data:`CORE_STAGES` describe *which* stages exist, what
  platforms they serve, whether they scan one target or a batch, whether they
  need the shared service lock or a device, and in what order ``all`` runs
  them - data, not an ``if name == ...`` chain.
* :func:`run_stage` is the one place a stage outcome becomes a
  ``run_manifest.json`` entry plus the ``--strict`` exit code:
  ``StageUnavailable`` -> ``not_run``, any other failure -> ``error``,
  otherwise the stage records its own ``ok``.
* :func:`run_plugin_stage` is the same contract for a stage whose runner
  reports a status *value* instead of raising (the subprocess plugin host's
  ``ok|ran_no_findings|not_run|unavailable|error|timeout|denied_network``
  vocabulary), so a plugin and a core stage cannot drift apart.
* :func:`run_batch_stage` covers the stages that scan several targets in one
  call (``sca``, ``mobsf``, ``dynamic``): it records per target, and a failed
  run is taken from an explicit :class:`~lib.common.StageFailure` when the
  module raises one, falling back to the artefact cross-check otherwise.  A
  stage-level non-zero rc that names *no* target marks every scanned target
  failed: a driver that cannot say which target it lost vouches for none.

``audit.py`` keeps argparse and the lazy imports that let ``preflight`` work
with a broken module tree; it owns only the per-stage keyword plumbing, so a
new stage is a :class:`StageSpec` plus a thin wrapper, not another copy of the
error contract.
"""
from __future__ import annotations

import inspect
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import common as C

ANDROID = "android"
IOS = "ios"
BOTH_PLATFORMS = frozenset({ANDROID, IOS})

# (mtime_ns, inode, size, sha256) of a stage artefact, or None when absent.
ArtefactSnapshot = tuple[int, int, int, str]

# Stage kinds: a hard-wired pipeline stage versus an optional analyzer.
CORE = "core"
PLUGIN = "plugin"

# The service-owning stage: one MobSF container serves one scan at a time, and
# the optional analyzers are inserted immediately before it.
MOBSF_STAGE = "mobsf"


class BatchTarget:
    """One target of a batch stage: where its manifest entry is recorded.

    ``target`` is the original ``--apk`` target (``None`` for a ``--pkg``
    only run), ``effective`` is what the module actually scans (an ``.aab``
    resolves to its extracted APK), and ``artefact`` is the work-dir relative
    path whose freshness is the stage's cross-check signal.  ``prescan`` is
    False for a target whose "before" snapshot must not be taken at all (the
    ``--pkg`` only run has no artefact to compare against).
    """

    __slots__ = ("target", "workdir", "effective", "artefact", "prescan", "pre_snapshot")

    def __init__(
        self,
        *,
        target: Path | None,
        workdir: Path,
        effective: Path | None,
        artefact: str,
        prescan: bool = True,
        pre_snapshot: ArtefactSnapshot | None = None,
    ) -> None:
        self.target = target
        self.workdir = workdir
        self.effective = effective
        self.artefact = artefact
        self.prescan = prescan
        self.pre_snapshot = pre_snapshot

    @property
    def artefact_path(self) -> Path:
        return self.workdir / self.artefact

    def stale(self, post_snapshot: ArtefactSnapshot | None) -> bool:
        """True when the artefact existed before the run and is unchanged."""
        return self.pre_snapshot is not None and post_snapshot == self.pre_snapshot


@dataclass(frozen=True)
class StageSpec:
    """Declarative description of one pipeline stage.

    ``platforms`` is the set of target platforms the stage serves, ``skip_key``
    the ``--skip`` value that disables it inside ``all``, ``batch`` marks the
    stages that scan several targets in one call, ``service_lock`` the stages
    serialised behind one shared lock, and ``wrapper`` the ``audit.py`` runner
    function that executes it (resolved lazily so tests can patch
    ``audit._run_<name>_stage``).
    """

    name: str
    stage: str | None = None
    platforms: frozenset[str] | set[str] = BOTH_PLATFORMS
    kind: str = CORE
    skip_key: str | None = None
    batch: bool = False
    service_lock: bool = False
    device: bool = False
    with_dynamic: bool = False
    # audit.py runner function; defaults to ``_run_<name>_stage``. Kept as data
    # so `mock.patch("audit._run_<name>_stage")` stays the patch point even
    # when a stage runs through a differently named wrapper.
    wrapper: str = ""
    plugin: bool = False

    def __post_init__(self) -> None:
        if self.stage is None:
            object.__setattr__(self, "stage", self.name)
        if self.skip_key is None:
            object.__setattr__(self, "skip_key", self.name)

    def manifest_stage(self) -> str:
        return str(self.stage or self.name)

    def wrapper_name(self) -> str:
        return self.wrapper or f"_run_{self.name}_stage"

    def supports(self, platform: str | None) -> bool:
        """True when this stage serves ``platform`` (``None`` means "both")."""
        plat = str(platform or "").strip().lower()
        if plat not in (ANDROID, IOS):
            return True
        return plat in set(self.platforms)


def _both(name: str, **kw: Any) -> StageSpec:
    return StageSpec(name=name, **kw)


def _android(name: str, **kw: Any) -> StageSpec:
    return StageSpec(name=name, platforms=frozenset({ANDROID}), **kw)


# Ordered exactly as `all` runs them, with the optional analyzers spliced in
# just before MOBSF_STAGE (see :func:`build_pipeline`).
CORE_STAGES: tuple[StageSpec, ...] = (
    _both("inventory"),
    _both("static"),
    _android("apkid"),
    _android("sca", batch=True),
    _both("sbom"),
    # osv_scanner runs before the other optional analyzers, through its own
    # wrapper (it is the analyzer `all` always considers, never discovered).
    _both("osv_scanner", kind=PLUGIN, plugin=True, wrapper="_run_osv_scanner_stage"),
    _both(MOBSF_STAGE, batch=True, service_lock=True),
    _both("dynamic", batch=True, service_lock=True, device=True, with_dynamic=True),
    _both("report"),
)

# Optional analyzers (everything except apkid, which owns a core slot) are
# discovered from the plugin manifests and inserted before this stage.
PLUGIN_ANCHOR = MOBSF_STAGE

STAGE_BY_NAME: dict[str, StageSpec] = {spec.name: spec for spec in CORE_STAGES}


def build_pipeline(
    plugin_names: Sequence[str] = (),
    manifests: Mapping[str, dict] | None = None,
) -> list[StageSpec]:
    """Return the ordered stage specs of a full run.

    Optional analyzers are spliced in before :data:`PLUGIN_ANCHOR` in manifest
    order (``all`` sorts manifests by name), so the declarative plugin registry
    and the core pipeline share one ordering instead of two hand-wired lists.
    A plugin that already owns a core slot is not listed twice.  When the
    manifests are supplied, each spec comes from :func:`plugin_spec` so the
    manifest's own ``platforms`` declaration decides which targets it serves;
    a bare name is an Android-only analyzer, the safe default.
    """
    plugins = sorted(str(n) for n in plugin_names if str(n) not in STAGE_BY_NAME)
    out: list[StageSpec] = []
    for spec in CORE_STAGES:
        if spec.name == PLUGIN_ANCHOR:
            for pname in plugins:
                mf = (manifests or {}).get(pname)
                out.append(plugin_spec(mf) if isinstance(mf, dict) else
                           _android(pname, kind=PLUGIN, plugin=True))
        out.append(spec)
    return out


def stage_spec(name: str) -> StageSpec:
    """Look up a core stage spec, raising loudly on an unknown name.

    Only used by ``audit.py`` wrappers that are called directly (and by tests
    patching them), which is why a typo must not silently disable a stage.
    """
    try:
        return STAGE_BY_NAME[name]
    except KeyError as exc:  # pragma: no cover - defensive
        raise KeyError(f"unknown pipeline stage {name!r}") from exc


def plugin_spec(manifest: dict) -> StageSpec:
    """Build a spec for an optional analyzer from its declarative manifest.

    Platform support comes from the manifest when the plugin declares a
    ``platforms`` list; ``android`` remains the default. Everything else a
    stage needs (name, manifest key) is already manifest data, so a plugin
    needs no second registration in the orchestrator.
    """
    name = str(manifest.get("name") or manifest.get("stage") or "plugin")
    stage = str(manifest.get("stage") or name)
    declared = manifest.get("platforms")
    platforms = frozenset(str(p).strip().lower() for p in declared) if isinstance(declared, list) else frozenset({ANDROID})
    return StageSpec(name=name, stage=stage, platforms=platforms, kind=PLUGIN, plugin=True)


def is_skipped(spec: StageSpec, skip: Sequence[str]) -> bool:
    """True when ``--skip`` disables this stage (``plugins`` disables every analyzer)."""
    keys = {str(s) for s in (skip or [])}
    if "plugins" in keys and spec.plugin:
        return True
    return str(spec.skip_key) in keys


def resolve_is_ios(target: Path | None, platform: str = "auto") -> bool:
    """Return True when ``target`` should route through the opt-in iOS pipeline."""
    plat = str(platform or "auto").lower().strip()
    if plat == IOS:
        return True
    if plat == ANDROID:
        return False
    return str(target or "").lower().endswith(".ipa")


def serves_target(spec: StageSpec, target: Path | None, platform: str = "auto") -> bool:
    """True when this stage serves ``target`` under ``--platform`` routing."""
    return spec.supports(IOS if resolve_is_ios(target, platform) else ANDROID)


def plugins_support(platform: str | None, stages: Sequence[StageSpec] | None = None) -> bool:
    return all(spec.supports(platform) for spec in (stages or ()))


def record_stage_run(
    wd: Path,
    stage: str,
    *,
    status: str,
    started: float,
    cfg: C.Config,
    reason: str | None = None,
    artefacts: list[str] | None = None,
    cache: dict | None = None,
    tool_versions: dict[str, str] | None = None,
    apk_sha256: str | None = None,
    network_isolation: str | None = None,
    config_keys_forwarded: list[str] | None = None,
    budget_exceeded: bool | None = None,
    custom_hooks: list[dict] | None = None,
) -> Path:
    """Record duration, runtime budget, and artefact hashes for one stage run.

    ``budget_exceeded`` overrides the wall-clock comparison when the outcome
    itself settles the question: a ``timeout`` status means the deadline did
    the interrupting, so the overrun is recorded even when the reaped work
    finished being counted in slightly less wall time than the budget.
    """
    duration = round(max(0.0, time.monotonic() - started), 6)
    budget = C.stage_budget(stage, cfg=cfg)
    exceeded = bool(budget is not None and duration > budget)
    if budget_exceeded is not None:
        exceeded = bool(budget_exceeded)
    if exceeded:
        C.warn(f"{stage} exceeded runtime budget ({duration:.2f}s > {budget:.1f}s)")
    art_hashes = C.hash_stage_artefacts(wd, artefacts) if artefacts else None
    if apk_sha256:
        art_hashes = dict(art_hashes or {})
        art_hashes["apk"] = apk_sha256
    return C.record_stage_status(
        wd,
        stage,
        status,
        reason=reason,
        artefacts=artefacts,
        duration_sec=duration,
        budget_sec=budget,
        budget_exceeded=exceeded,
        cache=cache,
        tool_versions=tool_versions,
        artefact_hashes=art_hashes,
        network_isolation=network_isolation,
        config_keys_forwarded=config_keys_forwarded,
        custom_hooks=custom_hooks,
        cfg=cfg,
    )


def _stage_deadline(stage: str, *, cfg: C.Config) -> C.StageDeadline:
    """Derive the per-target absolute deadline from ``budgets.<stage>``."""
    return C.StageDeadline.at_now(C.stage_budget(stage, cfg=cfg))


def _accepts_deadline(fn: Callable) -> bool:
    """True when ``fn`` can receive the stage deadline as a ``deadline=`` kwarg.

    The pass-through is deliberately opt-in per callable: stages whose modules
    do not yet consume a deadline (and every pre-existing zero-arg closure or
    test double) keep their exact signature and behavior, while the deadline
    flows into the stages that declare the parameter.
    """
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):  # pragma: no cover - exotic built-ins
        return False
    for p in params.values():
        if p.name == "deadline" and p.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
        if p.kind is inspect.Parameter.VAR_KEYWORD:
            return True
    return False


def _record_stage_timeout(
    wd: Path,
    stage: str,
    *,
    started: float,
    cfg: C.Config,
    reason: str,
) -> None:
    """Record the explicit ``timeout`` outcome of a deadline-interrupted run."""
    record_stage_run(wd, stage, status="timeout",
                     started=started, cfg=cfg, reason=C.redact(reason),
                     budget_exceeded=True)
    C.warn(f"{stage}: {C.redact(reason)}")


def run_stage(
    spec: StageSpec,
    *,
    workdir: Path | Callable[[], Path],
    cfg: C.Config,
    strict: bool,
    run: Callable[[], Any],
    on_ok: Callable[[Any, float], None] | None = None,
    on_not_run: Callable[[str, float], None] | None = None,
) -> int | None:
    """Execute one single-target stage under the uniform error contract.

    ``run()`` raises :class:`~lib.common.StageUnavailable` when the stage
    cannot run (missing tool, disabled service) - that becomes a ``not_run``
    manifest entry - or anything else when it ran and failed, which becomes
    ``error`` with a redacted reason. ``on_ok`` lets the stage record its own
    artefacts. The return value is the ``--strict`` error code (``2``) or
    ``None`` when the stage did not fail *and* the run is not strict.

    The per-target deadline is derived from ``budgets.<stage>`` here and handed
    to ``run()`` as ``deadline=`` when the callable accepts it, so the stage's
    children and scan loops share one absolute stamp; a stage that raises
    :class:`~lib.common.StageTimeout` (its deadline expired mid-work) is
    recorded ``timeout`` - distinct from ``not_run`` and ``error`` - and is a
    ``--strict`` failure like every other non-success outcome.

    ``workdir`` may be a callable, resolved *after* ``run()``: stages that
    discover the target's package while running (inventory, static) must
    record into the directory the package resolved to, not into the pre-run
    fallback named after the APK file.
    """
    started = time.monotonic()

    def _wd() -> Path:
        return workdir() if callable(workdir) else Path(workdir)

    stage = spec.manifest_stage()
    deadline = _stage_deadline(stage, cfg=cfg)
    # The runtime signature check gates the keyword; the widened view of the
    # callable only documents that deadline-accepting runners take one more
    # optional argument than the declared minimum shape.
    wide_run: Callable[..., Any] = run
    try:
        result = wide_run(deadline=deadline) if _accepts_deadline(run) else run()
    except C.StageUnavailable as exc:
        record_stage_run(_wd(), stage, status="not_run",
                         started=started, cfg=cfg, reason=str(exc))
        C.err(f"{stage}: {exc}")
        if on_not_run is not None:
            on_not_run(str(exc), started)
        return 2 if strict else None
    except C.StageTimeout as exc:
        _record_stage_timeout(_wd(), stage, started=started, cfg=cfg, reason=str(exc))
        return 2 if strict else None
    except Exception as exc:
        reason = C.redact(str(exc))
        record_stage_run(_wd(), stage, status="error",
                         started=started, cfg=cfg, reason=reason)
        C.warn(f"{stage}: {reason}")
        return 2 if strict else None
    if on_ok is not None:
        on_ok(result, started)
    return None


def run_plugin_stage(
    spec: StageSpec,
    *,
    workdir: Path | Callable[[], Path],
    cfg: C.Config,
    strict: bool,
    run: Callable[[], Any],
    on_ok: Callable[[dict, float], None] | None = None,
    on_not_run: Callable[[dict, float], None] | None = None,
) -> int | None:
    """Same contract for a runner that reports a status *value*.

    ``run()`` returns the plugin host's result dict
    (``{"status": ..., "reason": ..., "findings": ...}``) instead of raising:
    ``ok``/``ran_no_findings`` succeed, ``not_run`` is recorded as skipped, and
    every other status (``unavailable``, ``error``, ``timeout``,
    ``denied_network``) is recorded verbatim and is a ``--strict`` failure.

    ``workdir`` may be a callable for the same reason as in :func:`run_stage`:
    the plugin stages resolve the target (and with it the package) before the
    artifact lands, so the manifest entry belongs to the resolved directory.
    """
    started = time.monotonic()

    def _wd() -> Path:
        return workdir() if callable(workdir) else Path(workdir)

    try:
        res = run()
    except C.StageUnavailable as exc:
        record_stage_run(_wd(), spec.manifest_stage(), status="not_run",
                         started=started, cfg=cfg, reason=str(exc))
        C.err(f"{spec.manifest_stage()}: {exc}")
        return 2 if strict else None
    except C.StageTimeout as exc:
        _record_stage_timeout(_wd(), spec.manifest_stage(),
                              started=started, cfg=cfg, reason=str(exc))
        return 2 if strict else None
    except Exception as exc:
        reason = C.redact(str(exc))
        record_stage_run(_wd(), spec.manifest_stage(), status="error",
                         started=started, cfg=cfg, reason=reason)
        C.warn(f"{spec.manifest_stage()}: {reason}")
        return 2 if strict else None
    status = str((res or {}).get("status") or "unavailable")
    if status in ("ok", "ran_no_findings"):
        if on_ok is not None:
            on_ok(res, started)
        return None
    reason = str((res or {}).get("reason") or f"{spec.name} {status}")
    # The posture a denied-network child ran with (or None when the child never
    # launched) belongs in the persisted record, not only on the console.
    net_isolation = (res or {}).get("network_isolation")
    if status == "not_run":
        # A stage that is disabled by config is not a failure, strict or not;
        # the stage owns the manifest entry so it can log in its own idiom.
        if on_not_run is not None:
            on_not_run(res, started)
        else:
            record_stage_run(_wd(), spec.manifest_stage(), status="not_run",
                             started=started, cfg=cfg, reason=reason)
        return None
    record_stage_run(_wd(), spec.manifest_stage(), status=status,
                     started=started, cfg=cfg, reason=reason,
                     network_isolation=net_isolation)
    C.warn(f"{spec.name}: {reason}")
    return 2 if strict else None


@dataclass(frozen=True)
class BatchStatusRule:
    """How a batch stage turns artefact state into a per-target status.

    ``report_missing`` inspects the artefact the module wrote for a
    self-declared failure state (``sca.json``'s ``db_state`` prefix).
    ``partial_reason`` inspects a fresh artefact for a self-declared
    *partial-coverage* state (the scan ran but part of it had no work to do)
    and returns the reason to record, or ``None`` for a full run.
    ``disabled`` receives the effective config and marks a config-gated stage
    (``mobsf``) whose module therefore wrote nothing.  The remaining fields are
    the reasons recorded on the ``error`` path, kept verbatim because they
    reach the analyst through the run manifest.
    """

    missing_reason: str
    failure_reason: str
    disabled: Callable[[C.Config], bool] | None = None
    report_missing: Callable[[Path], bool] | None = None
    partial_reason: Callable[[Path], str | None] | None = None
    # Only record when the target's work directory exists (dynamic keeps the
    # pkg-only pseudo-target from writing manifest entries for nothing).
    require_existing_workdir: bool = False
    artefact: str = "mobsf.json"


def effective_target(apk: Path, *, cfg: C.Config) -> Path:
    """Resolve an ``.aab`` target to its extracted APK (others unchanged)."""
    from . import aab as AAB

    if not AAB.is_aab(apk):
        return apk
    eff_apk, _meta = AAB.resolve_aab_if_needed(apk, cfg=cfg)
    return eff_apk


def artefact_snapshot(path: Path) -> ArtefactSnapshot | None:
    """Capture mtime, inode, size, and SHA-256 of an existing artefact."""
    try:
        st = Path(path).stat()
        return (int(st.st_mtime_ns), int(st.st_ino), int(st.st_size), C.sha256_file(path))
    except OSError:
        return None


def report_records_no_scan(path: Path) -> bool:
    """True when a stage artefact says the scan produced no usable report.

    Covers both self-declared failure shapes: no report at all
    (``no report …``) and a report that exists but could not be parsed
    (``unreadable report: …`` — a truncated/half-written file from a killed
    dependency-check).  Both are scan failures, not partial coverage, so
    they take the ``error`` path ahead of the ``partial`` marker.
    """
    doc = C.read_json(path)
    if not isinstance(doc, dict):
        return True
    db_state = str(doc.get("db_state") or "").strip().lower()
    return db_state.startswith(("no report", "unreadable report"))


def sca_partial_reason(path: Path) -> str | None:
    """Every partial state a fresh sca.json self-declares, or ``None``.

    Composes the self-declared partial shapes the SCA driver can write into
    ``db_state``: the dependency-check no-work state and an OSV offline
    database that was read only in part or is unreadable — a capped or
    corrupt vulnerability database must never let the target read as a
    clean ``ok``.  Both matchers live next to the db_state's producer
    (``lib.sca``); the returned reasons name their producers explicitly.
    """
    doc = C.read_json(path)
    if not isinstance(doc, dict):
        return None
    from .sca import no_dependency_state, osv_db_partial_state  # lazy: keep stage modules out of the import graph

    db_state = str(doc.get("db_state") or "")
    state = no_dependency_state(db_state) or osv_db_partial_state(db_state)
    return state or None


def _mobsf_disabled(cfg: C.Config) -> bool:
    return not bool((C.as_config(cfg).get("mobsf") or {}).get("enabled", False))


# Per-stage rules: the reason strings and the artefact a success writes are the
# only places the old hand-wired mobsf/sca/dynamic behaviour still lives.
SCA_RULE = BatchStatusRule(
    missing_reason="SCA produced no report",
    failure_reason="SCA failed or produced no fresh report",
    report_missing=report_records_no_scan,
    partial_reason=sca_partial_reason,
    artefact="sca.json",
)
MOBSF_RULE = BatchStatusRule(
    missing_reason="MobSF scan failed or unreachable",
    failure_reason="MobSF scan failed or unreachable",
    disabled=_mobsf_disabled,
    artefact="mobsf.json",
)
DYNAMIC_RULE = BatchStatusRule(
    missing_reason="dynamic stage failed",
    failure_reason="dynamic stage failed",
    require_existing_workdir=True,
    artefact="dynamic/findings.json",
)


def batch_entry(
    spec: StageSpec,
    *,
    target: Path | None,
    cfg: C.Config,
    artefact: str | None = None,
    effective: Path | None = None,
    resolve: bool = False,
    prescan: bool = True,
    started: float | None = None,
) -> BatchTarget | None:
    """Resolve one target of a batch stage into a :class:`BatchTarget`.

    Returns ``None`` (after recording an ``error`` manifest entry) when the
    target itself cannot be resolved - a corrupt ``.aab`` no longer aborts the
    whole stage with a traceback, it fails that one target the same way an
    unrunnable analyzer does.
    """
    stage = spec.manifest_stage()
    if target is None:
        # --pkg only run: the caller supplies the work directory directly.
        workdir = effective if isinstance(effective, Path) else C.work_dir(cfg=cfg)
        return BatchTarget(target=None, workdir=workdir, effective=None,
                           artefact=artefact or "", prescan=False)
    workdir = C.workdir_for(target, cfg=cfg)
    eff = target if effective is not None else target
    if effective is None and resolve:
        try:
            eff = effective_target(target, cfg=cfg)
        except Exception as exc:
            reason = C.redact(str(exc))
            record_stage_run(workdir, stage, status="error",
                             started=started if started is not None else time.monotonic(),
                             cfg=cfg, reason=reason)
            C.warn(f"{stage}: {reason}")
            return None
    entry = BatchTarget(target=target, workdir=workdir, effective=eff,
                        artefact=artefact or "", prescan=prescan)
    if prescan:
        entry.pre_snapshot = artefact_snapshot(entry.artefact_path)
    return entry


def run_batch_stage(
    spec: StageSpec,
    *,
    cfg: C.Config,
    strict: bool,
    targets: Sequence[BatchTarget | Path],
    run: Callable[[list[Path], list[BatchTarget]], Any],
    rule: BatchStatusRule,
    select: Callable[[BatchTarget], tuple[bool, str | None]] | None = None,
    artefact: str | None = None,
    resolve: bool = False,
    started: float | None = None,
    tool_versions: dict[str, str] | None = None,
    custom_hooks: Callable[[BatchTarget], list[dict] | None] | None = None,
) -> tuple[int, int | None]:
    """Run one stage over several targets and record per-target status.

    The order of business is: resolve each target's workdir and artefact
    snapshot, drop the targets a ``select`` filter refuses, call ``run`` once,
    then decide the per-target status. A failed run is taken from an explicit
    :class:`~lib.common.StageFailure` when the module raises one - targets it
    names are recorded as ``error``, targets it does not name may still read
    ``ok`` on a fresh artefact.  An anonymous non-zero rc names nothing, so
    every included target is recorded ``error`` regardless of artefact state.
    The same partition applies to :class:`~lib.common.StageTimeout` with the
    ``timeout`` status: a batch module that hit its deadline names the targets
    it interrupted (each of which owns the full ``budgets.<stage>`` budget,
    re-stamped by the module per target), and an anonymous deadline expiry
    vouches for no target.  The deadline computed here is handed to ``run``
    as ``deadline=`` when the callable accepts it.  A target whose resolution
    failed is already recorded and excluded, and counts as a ``--strict``
    failure.  ``tool_versions`` (engine provenance, e.g. the MobSF image
    reference and version) is recorded on the ``ok`` markers only: a target
    that was not scanned claims no engine.  ``custom_hooks`` is a per-target
    reader for the stage's own provenance records (the dynamic drivers stamp
    the confined, hashed custom-hook records into their findings document);
    whatever it returns is carried onto that target's manifest entry on every
    outcome, so the provenance survives a failure exactly like the artefact
    does.
    """
    if started is None:
        started = time.monotonic()
    stage = spec.manifest_stage()
    artefact_rel = artefact if artefact is not None else rule.artefact
    entries: list[BatchTarget] = []
    included: list[BatchTarget] = []
    strict_skip = False
    for raw in targets:
        if isinstance(raw, BatchTarget):
            entry = raw
        else:
            resolved = batch_entry(spec, target=raw, cfg=cfg, artefact=artefact_rel,
                                   resolve=resolve, started=started)
            if resolved is None:
                strict_skip = True
                continue
            entry = resolved
        entries.append(entry)
        if entry.prescan and entry.pre_snapshot is None:
            entry.pre_snapshot = artefact_snapshot(entry.artefact_path)
        ok, reason = select(entry) if select is not None else (True, None)
        if not ok:
            record_stage_run(entry.workdir, stage, status="not_run",
                             started=started, cfg=cfg, reason=reason)
            if reason:
                C.warn(str(reason))
            strict_skip = True
        else:
            included.append(entry)

    explicit_failures: dict[str, str] = {}
    explicit_timeouts: dict[str, str] = {}
    timeout_message = ""
    raised_timeout = False
    deadline = _stage_deadline(stage, cfg=cfg)
    run_args = [e.effective for e in included if e.effective is not None]
    # As in run_stage: the signature check gates the keyword, the widened view
    # only accommodates the optional deadline argument.
    wide_run: Callable[..., Any] = run
    try:
        if _accepts_deadline(run):
            rc = wide_run(run_args, included, deadline=deadline)
        else:
            rc = wide_run(run_args, included)
    except C.StageFailure as exc:
        # Preferred signal: the stage named the targets it could not scan.
        explicit_failures = dict(getattr(exc, "failures", {}) or {})
        rc = getattr(exc, "rc", 1)
    except C.StageTimeout as exc:
        # The deadline interrupted the run: named targets are recorded
        # ``timeout`` below (and any ordinary per-target errors that happened
        # alongside them in the same batch remain ``error``); an anonymous
        # expiry vouches for no target.
        explicit_timeouts = dict(getattr(exc, "failures", {}) or {})
        explicit_failures = dict(getattr(exc, "errors", {}) or {})
        timeout_message = str(exc)
        rc = int(getattr(exc, "rc", 124) or 0) or 124
        raised_timeout = True
    except C.StageUnavailable as exc:
        C.err(f"{stage}: {exc}")
        for entry in entries:
            record_stage_run(entry.workdir, stage, status="not_run",
                             started=started, cfg=cfg, reason=str(exc))
        return (2 if strict else 0), (2 if strict else None)

    if isinstance(rc, bool) or not isinstance(rc, int):
        C.warn(
            f"{stage}: unexpected non-integer return value ({type(rc).__name__}); "
            "treating as failure"
        )
        failed = True
        rc = 1
    else:
        failed = rc != 0
    single = len(included) == 1
    disabled = bool(rule.disabled(cfg)) if rule.disabled is not None else False
    # Match the declared failures (and timeouts) to the entries once, before
    # any status is recorded: a key that matches no included target is a
    # driver bug (a path-form mismatch) that must not masquerade as a
    # partitioned failure.  A driver that named at least one scanned target
    # implicitly vouches for the rest; a driver whose declarations matched
    # nothing - or named nothing at all - vouches for nothing.
    declared = dict(explicit_failures)
    timed_out = dict(explicit_timeouts)
    named_reasons: list[str | None] = []
    timeout_reasons: list[str | None] = []
    vouched = False
    timeout_vouched = False
    for entry in included:
        found: str | None = None
        timed: str | None = None
        # A ``--pkg``-only entry carries neither a target nor an effective
        # path, so its work directory (the package slug the manifest entry
        # lives in) is the third candidate: a driver that keys such a run by
        # the package it audited still lands on the right entry.
        for key in (str(entry.effective) if entry.effective is not None else "",
                    str(entry.target) if entry.target is not None else "",
                    str(entry.workdir)):
            if key and key in declared:
                found = declared.pop(key)
                break
            if key and key in timed_out:
                timed = timed_out.pop(key)
                break
        named_reasons.append(found)
        timeout_reasons.append(timed)
        vouched = vouched or found is not None or timed is not None
        timeout_vouched = timeout_vouched or timed is not None
    for key, reason in declared.items():
        C.warn(f"{stage}: declared a failure for {key} ({reason}), which is not a "
               "scanned target; the driver's failure keys must match the paths "
               "it was handed")
    for key, reason in timed_out.items():
        C.warn(f"{stage}: declared a timeout for {key} ({reason}), which is not a "
               "scanned target; the driver's failure keys must match the paths "
               "it was handed")
    if failed and not vouched and included:
        C.warn(f"{stage}: run reported failure without naming a scanned target; "
               "recording every scanned target as failed")
    anonymous_timeout = raised_timeout and not timeout_vouched
    if anonymous_timeout:
        C.warn(f"{stage}: {C.redact(timeout_message)}; recording every scanned "
               "target as timed out")
    for idx, entry in enumerate(included):
        if rule.require_existing_workdir and not entry.workdir.is_dir() and not failed:
            continue
        post = artefact_snapshot(entry.artefact_path)
        stale = entry.stale(post)
        # Per-target provenance records (custom-hook hashes for the dynamic
        # stage): read once per entry and carried onto every outcome so a
        # failed run's manifest entry still names the scripts it loaded.
        # Read only from a *fresh* artefact: a stale one was written by an
        # earlier run, and its records must not be attributed to this one.
        hooks_rec = (
            custom_hooks(entry)
            if custom_hooks is not None and post is not None and not stale
            else None
        )
        # An explicit failure names the target it could not scan by the path it
        # was handed (``effective``) or by the original target; the match was
        # resolved once above, so one failure never marks two entries.
        named = named_reasons[idx] or ""
        timed = timeout_reasons[idx] or ""
        if named:
            # Explicit signal wins; the artefact state is still compared below
            # so a silent disagreement is surfaced rather than hidden.  The
            # reason is redacted here as a safety net: well-behaved drivers
            # redact their own dynamic-content reasons, but the manifest must
            # not depend on every future driver remembering to.
            _cross_check(stage, entry, post, stale, failed, single, rule)
            record_stage_run(entry.workdir, stage, status="error",
                             started=started, cfg=cfg, reason=C.redact(named),
                             custom_hooks=hooks_rec)
            continue
        if timed:
            # A deadline-interrupted target records ``timeout``, never a
            # clean ``ok``; the partial artefact it managed to write (named
            # here only when it exists) stays attributed to an explicitly
            # incomplete scan.
            record_stage_run(entry.workdir, stage, status="timeout",
                             started=started, cfg=cfg, reason=C.redact(timed),
                             artefacts=([entry.artefact or rule.artefact]
                                        if post is not None else None),
                             budget_exceeded=True,
                             custom_hooks=hooks_rec)
            continue
        if anonymous_timeout:
            # An anonymous deadline expiry vouches for no target: none may
            # read as a completed scan behind it.
            record_stage_run(entry.workdir, stage, status="timeout",
                             started=started, cfg=cfg,
                             reason=C.redact(timeout_message),
                             budget_exceeded=True,
                             custom_hooks=hooks_rec)
            continue
        if disabled and (post is None or stale):
            record_stage_run(entry.workdir, stage, status="not_run",
                             started=started, cfg=cfg, reason="disabled by config")
            continue
        if post is None:
            record_stage_run(entry.workdir, stage, status="error",
                             started=started, cfg=cfg, reason=rule.missing_reason,
                             custom_hooks=hooks_rec)
            continue
        # A fresh artefact alone never proves success on a failed run: the
        # dynamic driver persists findings.json even when instrumentation
        # crashed, so a stage-level rc with no target named means "at least
        # one target failed and none was named" - the driver cannot vouch
        # for any target, and none may read as a completed scan.  (With one
        # target there is no other artefact to blame either way.)
        if stale or (rule.report_missing is not None and rule.report_missing(entry.artefact_path)) \
                or (single and failed) or (failed and not vouched):
            record_stage_run(entry.workdir, stage, status="error",
                             started=started, cfg=cfg, reason=rule.failure_reason,
                             custom_hooks=hooks_rec)
            continue
        # A fresh artefact from a run whose scan could do no work (SCA over
        # dependencies with no package identifiers) reads "partial (reason)",
        # not a clean "ok" — the stage covers its surface only in part.
        partial_why = rule.partial_reason(entry.artefact_path) if rule.partial_reason else None
        if partial_why:
            record_stage_run(entry.workdir, stage, status="partial",
                             started=started, cfg=cfg, reason=C.redact(partial_why),
                             artefacts=[entry.artefact or rule.artefact],
                             custom_hooks=hooks_rec)
            continue
        record_stage_run(entry.workdir, stage, status="ok",
                         started=started, cfg=cfg,
                         artefacts=[entry.artefact or rule.artefact],
                         tool_versions=tool_versions,
                         custom_hooks=hooks_rec)
    return (1 if (isinstance(rc, bool) or not isinstance(rc, int)) else rc), (
        2 if (strict and strict_skip) else None
    )


def _cross_check(
    stage: str,
    entry: BatchTarget,
    post: ArtefactSnapshot | None,
    stale: bool,
    failed: bool,
    single: bool,
    rule: BatchStatusRule,
) -> None:
    """Warn when the artefact cross-check disagrees with an explicit failure.

    A module that both declares a failure and leaves a fresh artefact (or
    declares success while writing nothing) is telling two different stories;
    the explicit signal decides the manifest entry, and the disagreement is
    logged so it can be fixed in the module rather than inferred away.
    """
    if post is None:
        return
    if stale:
        C.warn(f"{stage}: {entry.target} declared a failure but its artefact is unchanged")
        return
    declared_missing = rule.report_missing is not None and rule.report_missing(entry.artefact_path)
    # The disagreement is announced whenever the artefact itself does not
    # corroborate the declaration, regardless of the run's exit code: a named
    # failure of a failed run that still wrote a fresh artefact is exactly the
    # "two different stories" case this check exists for (e.g. a driver that
    # persists partial results before declaring its target unscannable).
    if not declared_missing:
        C.warn(f"{stage}: {entry.target} declared a failure but wrote a fresh artefact")
