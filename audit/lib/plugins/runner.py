"""Subprocess plugin host: discovery, manifest validation, isolation, timeouts,
and an honest failure contract for external analyzers.

External analyzers (APKiD today; optional plugins such as Semgrep, Androguard,
rizin, or OSV-Scanner later) are treated as untrusted, out-of-process plugins.
The host never imports a plugin's Python modules into this process: each
plugin's ``entry`` script is launched as a separate interpreter
(``<venv-python> entry --apk <apk> --workdir <dir>``) in its own process group
with a minimal environment (no host credentials), and the host interprets the
child's outcome plus the canonical artefact it writes into exactly one status
from a fixed, honest vocabulary::

    ok | ran_no_findings | not_run | unavailable | error | timeout | denied_network

GPL/LGPL tools remain subprocess-only.  A plugin runner may import SecAudit's
own permissively-licensed modules (for example ``lib.apkid``, which shells out
to the external ``apkid`` binary), but no GPL/LGPL code is ever imported into
the host process, and each plugin runs as a fully separate OS process.

A plugin manifest (``plugin.json``) declares the metadata the host relies on::

    {
      "name": "apkid",
      "entry": "audit/plugins/apkid/runner.py",
      "artefact": "findings.apkid.json",
      "stage": "apkid",
      "config_key": "analyzers.apkid.enabled",
      "config_keys": ["analyzers", "budgets"],  // top-level sections the child may read
      "network": "denied",        // denied | optional | required
      "timeout_sec": 60           // optional; falls back to the stage budget
    }

``config_key`` (singular) is the dotted config path of the plugin's *enable*
flag; ``config_keys`` (plural) is the allowlist of top-level config sections
the host copies into the child's ``SECAUDIT_PLUGIN_CONFIG`` document.  The
handoff is deny by default: a child receives a minimal standard context (its
own name, the target slug and package when known, the work directory it was
launched with) plus exactly the declared sections that exist in the effective
config — nothing else, and no operator value rides along undeclared.  A
custom operator key (a credential-shaped token under a made-up section, for
instance) reaches a child only when a manifest explicitly declares its
section by name, and every top-level key of the handed document is recorded
on the run result, so nothing crosses silently.  This governs the host
handoff only: a child run with ``SECAUDIT_PLUGIN_CONFIG`` unset falls back to
the repository's own ``load_config()`` and is outside this boundary.

A ``network: "denied"`` declaration is enforced at the kernel boundary where
the host allows it, not only by convention.  Under
``plugins.network_isolation: "auto"`` (the default) a denied-network child is
launched inside a fresh network namespace: the launcher probes, once per
process, whether ``unshare --net`` (privileged sessions) or the rootless
container pattern ``unshare --user --map-root-user --net`` (unprivileged
analyst users, where the child holds capabilities only inside its own new
user namespace) is permitted, and wraps the argv with the first form that
works.  Inside the namespace the child sees itself as uid 0 mapped back to
the invoking user, and it cannot re-enter the host network namespace.  Where
no form is permitted the child launches exactly as before and a loud
once-per-run warning states the host reason and the first affected plugin —
the denial degrades to convention-only, never silently.  ``optional``
children are never wrapped (a
fresh netns has ``lo`` down and would break a loopback listener) and
``"off"`` restores convention-only behaviour outright; containerised
analyzers get the stronger ``--network=none`` guarantee.  A manifest may
declare ``"network_isolation": false`` to opt out of the namespace wrap while
keeping its ``denied`` declaration — for analyzers that legitimately reach
local services over host loopback (the adb server on 127.0.0.1:5037, Frida
and radare2 endpoints) which a fresh netns cannot reach.  Every denied child
that reaches the launch step records ``network_isolation:
"netns" | "convention-only"`` on its run result, and the plugin stage
persists that value in its ``<stage>.status.json`` marker (surfaced in
``run_manifest.json``), so a consumer can tell a hardened launch from a
degraded one; a child that never launched (``not_run``, refused, or
unavailable before launch) records no posture.

Contract derivation from a run:
- disabled by ``config_key``                       -> ``not_run``
- ``network: required`` under local-only posture   -> ``denied_network``
- entry missing / cannot launch / no artefact      -> ``unavailable``
- child timed out                                  -> ``timeout``
- child exited non-zero                            -> ``error``
- exit 0, valid artefact, >=1 finding              -> ``ok``
- exit 0, valid artefact, empty findings           -> ``ran_no_findings``

Any pre-existing artefact is removed before the child is launched, so an
artefact found after a clean exit was written by *this* run (never a stale
result from an earlier one).
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import sys
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from .. import assessment_context as AC
from .. import artifact_health as AH
from .. import common as C
from .. import schema as SC

# Fixed, honest status vocabulary for a plugin run.
STATUS_OK = "ok"
STATUS_RAN_NO_FINDINGS = "ran_no_findings"
STATUS_NOT_RUN = "not_run"
STATUS_UNAVAILABLE = "unavailable"
STATUS_ERROR = "error"
STATUS_TIMEOUT = "timeout"
STATUS_DENIED_NETWORK = "denied_network"
CONTRACT_STATUSES = frozenset({
    STATUS_OK, STATUS_RAN_NO_FINDINGS, STATUS_NOT_RUN, STATUS_UNAVAILABLE,
    STATUS_ERROR, STATUS_TIMEOUT, STATUS_DENIED_NETWORK,
})

_PLUGIN_ROOT = C.AUDIT / "plugins"
_DEFAULT_TIMEOUT = 300.0
_ALLOWED_NETWORK = frozenset({"denied", "optional", "required"})
_REQUIRED_KEYS = ("name", "entry", "artefact")

# Per-stream retention cap for plugin children.  The host renders only a
# ~200-character diagnostic tail from these streams, so a legitimate analyzer
# needs a few kilobytes at most; the cap — orders of magnitude above any real
# diagnostic and well below the shared 8 MiB tool-capture default — bounds
# what a runaway or hostile child can make the host retain.
_CHILD_STREAM_BYTES = 1 * 1024 * 1024

# Plugin-artefact limits, derived from the direct launchers' own output caps
# (16-32 MiB per analyzer tool) rather than arbitrary values: a persisted
# findings document summarises the tool output it was parsed from, so twice
# the largest per-tool cap sits orders of magnitude above every legitimate
# artefact while still refusing oversized or hostile writes.  The item cap
# sits far above the largest legitimate analyzers (the bundled adapters cap
# at a few hundred findings) so only pathological floods hit it.  JSON
# nesting depth is bounded by the strict reader's RecursionError guard.
_MAX_ARTEFACT_BYTES = 64 * 1024 * 1024
_MAX_ARTEFACT_ITEMS = 20_000


class PluginManifestError(ValueError):
    """A plugin.json is malformed or fails an isolation safety check."""


def _resolve_entry(entry: str, plugins_root: Path | None = None) -> Path:
    """Resolve a manifest ``entry`` and require it to stay under the boundary.

    The boundary is ``plugins_root`` (default ``audit/plugins``).  Relative
    entries resolve against ``plugins_root`` when one is supplied (tests, custom
    roots) and against the repo root otherwise (production manifests such as
    ``audit/plugins/apkid/runner.py``); discovery and execution use the same
    base so the validated path is the path that runs.
    """
    boundary = (Path(plugins_root) if plugins_root is not None else _PLUGIN_ROOT).resolve()
    base = boundary if plugins_root is not None else C.ROOT.resolve()
    raw = Path(str(entry))
    resolved = (raw if raw.is_absolute() else (base / raw)).resolve()
    try:
        resolved.relative_to(boundary)
    except ValueError as exc:
        raise PluginManifestError(f"plugin entry escapes {boundary}: {entry}") from exc
    return resolved


def validate_manifest(data: Any, *, source: str = "plugin",
                      plugins_root: Path | None = None) -> None:
    """Validate a plugin manifest, enforcing the isolation safety checks."""
    if not isinstance(data, dict):
        raise PluginManifestError(f"{source}: manifest must be a JSON object")
    for key in _REQUIRED_KEYS:
        if not str(data.get(key) or "").strip():
            raise PluginManifestError(f"{source}: manifest missing required key '{key}'")
    _resolve_entry(str(data["entry"]), plugins_root)
    artefact = str(data["artefact"]).strip()
    art_path = Path(artefact)
    if art_path.is_absolute() or ".." in art_path.parts or len(art_path.parts) != 1:
        raise PluginManifestError(
            f"{source}: artefact must be a bare work-dir filename, got {artefact!r}"
        )
    network = str(data.get("network", "denied"))
    if network not in _ALLOWED_NETWORK:
        raise PluginManifestError(
            f"{source}: network must be one of {sorted(_ALLOWED_NETWORK)}, got {network!r}"
        )
    # Per-plugin opt-out of the kernel network-namespace wrap (kept convention-
    # only while still declaring network: denied) — loopback-attached analyzers.
    iso = data.get("network_isolation")
    if iso is not None and not isinstance(iso, bool):
        raise PluginManifestError(
            f"{source}: network_isolation must be a bool when present, got {iso!r}"
        )
    # The forwarded-section allowlist (plural) and the enable-flag path
    # (singular) are distinct fields; using one where the other belongs must
    # fail loudly with both names in the message so a plugin author cannot
    # mistake a silent no-op for a declaration.
    keys = data.get("config_keys")
    if keys is not None:
        if not isinstance(keys, list):
            raise PluginManifestError(
                f"{source}: config_keys must be a list of top-level config section "
                f"names (config_key is the singular enable-flag path); got {keys!r}"
            )
        for idx, entry in enumerate(keys):
            if not isinstance(entry, str) or not entry.strip() or "." in entry:
                raise PluginManifestError(
                    f"{source}: config_keys[{idx}] must be a non-empty top-level config "
                    f"section name without dots (e.g. 'analyzers'; the singular "
                    f"config_key takes the dotted enable-flag path); got {entry!r}"
                )
            if entry.strip().startswith("_"):
                raise PluginManifestError(
                    f"{source}: config_keys[{idx}] must not name a private runtime key "
                    f"(underscore-prefixed keys are never forwarded); got {entry!r}"
                )
    enable_key = data.get("config_key")
    if enable_key is not None and not isinstance(enable_key, str):
        raise PluginManifestError(
            f"{source}: config_key must be the dotted enable-flag path string "
            f"(config_keys is the plural forwarded-section allowlist); got {enable_key!r}"
        )


def load_manifest(path: Path, *, plugins_root: Path | None = None) -> dict:
    """Load and validate a single ``plugin.json`` from disk."""
    data = C.read_json(Path(path))
    validate_manifest(data, source=str(path), plugins_root=plugins_root)
    return data


def discover(plugins_root: Path | None = None) -> dict[str, dict]:
    """Discover valid plugin manifests under ``<plugins_root>/*/plugin.json``.

    Malformed manifests are skipped with a warning so one bad plugin cannot
    disable discovery of the rest; duplicate plugin names are also warned about
    (the lexicographically-first manifest wins).  The manifest is validated with
    the same base ``run_plugin`` will use, so the checked path is the real one.
    """
    root = Path(plugins_root) if plugins_root is not None else _PLUGIN_ROOT
    out: dict[str, dict] = {}
    seen_artefacts: dict[str, str] = {}
    if not root.is_dir():
        return out
    for mpath in sorted(root.glob("*/plugin.json")):
        try:
            # Pass the *original* plugins_root so the default root validates
            # repo-relative entries against the repo root (matching execution).
            manifest = load_manifest(mpath, plugins_root=plugins_root)
        except (PluginManifestError, ValueError, OSError) as exc:
            C.warn(f"skipping malformed plugin manifest {mpath.parent.name}: {exc}")
            continue
        mname = str(manifest["name"])
        if mname in out:
            C.warn(f"duplicate plugin name '{mname}' in {mpath.parent.name}; keeping the first")
            continue
        art = str(manifest["artefact"]).strip()
        if art in seen_artefacts:
            C.warn(
                f"duplicate plugin artefact '{art}' in {mpath.parent.name} "
                f"(already claimed by '{seen_artefacts[art]}'); skipping"
            )
            continue
        seen_artefacts[art] = mname
        out[mname] = manifest
    return out


def _cfg_get(cfg: C.Config | dict | None, dotted: str, default: Any = None) -> Any:
    cur: Any = C.as_config(cfg)
    for part in str(dotted).split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


# Experimental (P3-style) plugins are double-gated: the manifest's config_key
# must be truthy AND this environment switch must be set.  Nothing experimental
# is ever default-on.
EXPERIMENTAL_ENV = "SECAUDIT_EXPERIMENTAL"


def is_experimental(manifest: dict) -> bool:
    """True when the manifest declares ``experimental: true``."""
    return bool(manifest.get("experimental"))


def analyst_mode_enabled(manifest: dict, cfg: C.Config | dict | None = None) -> bool:
    """True when ``analyzers.<name>.analyst_mode`` is explicitly set (opt-in).

    Callers only consult this for manifests declaring ``analyst_mode``; a
    manifest without the flag does not gate on it at all.
    """
    name = str(manifest.get("name") or "")
    val = _cfg_get(cfg, f"analyzers.{name}.analyst_mode", False)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def is_enabled(manifest: dict, cfg: C.Config | dict | None = None) -> bool:
    """True when the manifest's ``config_key`` is set truthy (opt-in, never default-on).

    Experimental manifests additionally require ``SECAUDIT_EXPERIMENTAL=1`` in
    the environment, so a config flag alone can never turn them on; analyst-mode
    manifests additionally require ``analyzers.<name>.analyst_mode: true`` so
    only an explicit analyst decision triggers a potentially heavy deep dive.
    """
    key = str(manifest.get("config_key") or "")
    if not key:
        return False
    val = _cfg_get(cfg, key, False)
    if isinstance(val, str):
        enabled = val.strip().lower() in ("1", "true", "yes", "on")
    else:
        enabled = bool(val)
    if not enabled:
        return False
    if manifest.get("analyst_mode") and not analyst_mode_enabled(manifest, cfg):
        return False
    if is_experimental(manifest):
        return os.environ.get(EXPERIMENTAL_ENV, "").strip() == "1"
    return True


def network_required(manifest: dict) -> bool:
    return str(manifest.get("network", "denied")) == "required"


def network_allowed(manifest: dict, cfg: C.Config | dict | None = None) -> bool:
    """True unless the plugin *requires* network and the local-only posture denies it."""
    if not network_required(manifest):
        return True
    return bool(_cfg_get(cfg, "plugins.allow_network", False))


# Kernel-level network isolation for denied-network plugin children.  A
# manifest's ``network: "denied"`` is a policy statement the host enforces by
# convention (nothing network-capable is configured for the child); where the
# host allows it, "auto" additionally launches the child inside a fresh
# network namespace so a misbehaving analyzer cannot reach the network at all.
NETWORK_ISOLATION_AUTO = "auto"
NETWORK_ISOLATION_OFF = "off"
_NETWORK_ISOLATION_MODES = (NETWORK_ISOLATION_AUTO, NETWORK_ISOLATION_OFF)

# Outcome of the isolation decision, recorded on the run result for every
# denied-network child: "netns" when the kernel boundary was applied,
# "convention-only" when the child ran with no namespace (degraded, opted out
# by manifest, or disabled by config).
ISOLATION_NETNS = "netns"
ISOLATION_CONVENTION_ONLY = "convention-only"

# unshare forms probed in order.  Plain ``--net`` needs CAP_SYS_ADMIN in the
# initial user namespace, which only privileged sessions have; the rootless
# container pattern (``--user --map-root-user``) first creates a user
# namespace that grants capabilities inside itself, then the network
# namespace — the form an unprivileged analyst user can actually use.
_UNSHARE_FORMS: tuple[tuple[str, ...], ...] = (
    ("--net",),
    ("--user", "--map-root-user", "--net"),
)

# Fixed locations tried before PATH, so the enforcement binary does not
# depend on an attacker-influencable lookup order when a standard install
# exists (matching the pinned-toolchain posture for security-relevant tools).
_UNSHARE_PATHS = ("/usr/bin/unshare", "/bin/unshare")


def _find_unshare() -> str | None:
    """Resolve the unshare binary: standard absolute paths first, then PATH."""
    for cand in _UNSHARE_PATHS:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("unshare")


def _unshare_form_works(unshare_bin: str, form: tuple[str, ...]) -> bool:
    """True when ``unshare <form> true`` runs successfully (a probe child)."""
    try:
        res = C.run_bounded(
            [unshare_bin, *form, "true"],
            timeout=5,
            env=C.child_env(),
            max_output_bytes=1024,
        )
    except OSError:
        return False
    return (not res.timed_out) and res.returncode == 0


@lru_cache(maxsize=1)
def _unshare_launch_prefix(unshare_bin: str) -> tuple[str, ...] | None:
    """One-shot per-process probe: which unshare form can this user use?

    Availability must be measured, not assumed: ``--net`` alone is EPERM for
    an unprivileged user even where unprivileged user namespaces are enabled.
    The verdict is cached for the binary path so a run with several denied
    plugins probes once.  Returns the winning argv fragment, or None when
    neither form is permitted — the caller then launches unwrapped and says
    so loudly.
    """
    for form in _UNSHARE_FORMS:
        if _unshare_form_works(unshare_bin, form):
            return form
    return None


# Degradation reasons already warned about in this process; the probe verdict
# is cached, so the accompanying warning is deduplicated the same way instead
# of repeating once per denied-plugin launch.
_DEGRADED_WARNED: set[str] = set()


def _warn_degraded_once(key: str, message: str) -> None:
    """Emit ``message`` through the facade once per process per ``key``."""
    if key in _DEGRADED_WARNED:
        return
    _DEGRADED_WARNED.add(key)
    C.warn(f"{message} (shown once per run)")


def _network_isolation_mode(cfg: C.Config | dict | None) -> str:
    """Resolve ``plugins.network_isolation``; an unknown value fails closed to auto."""
    raw = _cfg_get(cfg, "plugins.network_isolation", NETWORK_ISOLATION_AUTO)
    if isinstance(raw, str) and raw.strip().lower() in _NETWORK_ISOLATION_MODES:
        return raw.strip().lower()
    _warn_degraded_once(
        "invalid-mode",
        f"invalid plugins.network_isolation={raw!r}; expected "
        f"auto|off — proceeding with {NETWORK_ISOLATION_AUTO}",
    )
    return NETWORK_ISOLATION_AUTO


def _apply_network_isolation(
    cmd: list[str], manifest: dict, cfg: C.Config | dict | None
) -> tuple[list[str], str | None]:
    """Decide and apply kernel-boundary network isolation for a plugin child.

    Returns ``(argv, isolation_state)``.  The state is None for children the
    policy does not speak about (``optional``/``required`` network class);
    ``netns`` when the child is launched inside a fresh network namespace;
    ``convention-only`` when a denied-network child runs with no namespace —
    because the config disabled the wrap, the manifest opted out, or the host
    permits neither unshare form (announced with a once-per-run warning that
    states the host reason and the first affected plugin).

    Only denied-network manifests are wrapped: an ``optional``-network child
    (mitmproxy live capture) binds a loopback listener a fresh netns would
    break, and a ``required`` one is refused upstream.  A manifest may declare
    ``"network_isolation": false`` to keep its ``denied`` declaration
    convention-only — for analyzers that must reach host-loopback services
    (the adb server, Frida, radare2 endpoints) the namespace cannot provide.
    """
    if str(manifest.get("network", "denied")) != "denied":
        return cmd, None
    if manifest.get("network_isolation") is False:
        return cmd, ISOLATION_CONVENTION_ONLY
    if _network_isolation_mode(cfg) == NETWORK_ISOLATION_OFF:
        return cmd, ISOLATION_CONVENTION_ONLY
    name = str(manifest.get("name") or "plugin")
    unshare_bin = _find_unshare()
    if not unshare_bin:
        _warn_degraded_once(
            "unshare-missing",
            "network namespace isolation is unavailable on this host ('unshare' "
            "not found in the standard paths or PATH): denied-network plugin "
            f"children run without it, first affected: {name} (set "
            "plugins.network_isolation=off to silence)",
        )
        return cmd, ISOLATION_CONVENTION_ONLY
    form = _unshare_launch_prefix(unshare_bin)
    if form is None:
        _warn_degraded_once(
            "unshare-probe",
            "network namespace isolation is unavailable on this host: unshare "
            "cannot create a network namespace for this user (neither the plain "
            "--net form nor the rootless --user --map-root-user --net form is "
            "permitted); denied-network plugin children run without it, first "
            f"affected: {name} (set plugins.network_isolation=off to silence)",
        )
        return cmd, ISOLATION_CONVENTION_ONLY
    return [unshare_bin, *form, *cmd], ISOLATION_NETNS


def plugin_timeout(manifest: dict, cfg: C.Config | dict | None = None) -> float:
    """Resolve a plugin's subprocess timeout (manifest > analyzers.<name> > stage budget)."""
    name = str(manifest.get("name") or "")
    mt = manifest.get("timeout_sec")
    if isinstance(mt, (int, float)) and not isinstance(mt, bool) and mt > 0:
        return float(mt)
    ana = _cfg_get(cfg, f"analyzers.{name}.timeout_sec", None)
    if isinstance(ana, (int, float)) and not isinstance(ana, bool) and ana > 0:
        return float(ana)
    budget = C.stage_budget(str(manifest.get("stage") or name), cfg=cfg)
    if budget:
        return float(budget)
    # No budget for a custom stage: fall back, but say so (a plugin that runs
    # long should declare an explicit timeout_sec).
    C.warn(f"plugin {name}: no stage budget for '{manifest.get('stage')}'; "
           f"using default {_DEFAULT_TIMEOUT}s timeout")
    return _DEFAULT_TIMEOUT


def _child_env(cfg: C.Config | dict | None) -> dict:
    """Minimal environment for plugin children; opt back in to full env via config.

    Thin alias over the shared ``common.child_env`` so analyzer lib modules can
    reuse the identical posture without a private cross-module import.
    """
    return C.child_env(cfg)


def _config_key_enabled(manifest: dict, cfg: C.Config | dict | None) -> bool:
    """True when only the manifest's config key is truthy (env gate not considered)."""
    key = str(manifest.get("config_key") or "")
    if not key:
        return False
    val = _cfg_get(cfg, key, False)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def _launch(cmd: list[str], timeout: float, env: dict,
            cwd: Path | None = None) -> tuple[int, str, str, bool, float]:
    """Run ``cmd`` in its own process group under a timeout with bounded capture.

    Returns ``(returncode, stdout, stderr, timed_out, duration)``.  Captured
    output is bounded per stream (``_CHILD_STREAM_BYTES``), so a child that
    floods stdout or stderr cannot exhaust host memory the way an unbounded
    ``communicate()`` would; the truncation detail is irrelevant here because
    the host renders only a short diagnostic tail.  On timeout the whole
    process group is killed so a plugin cannot orphan its own children (for
    example the external ``apkid`` binary).  ``Popen`` may raise ``OSError``
    (ENOENT/EMFILE/...); callers map that to ``unavailable``.
    """
    res = C.run_bounded(cmd, timeout=timeout, env=env, cwd=cwd,
                        max_output_bytes=_CHILD_STREAM_BYTES)
    return (res.returncode, res.stdout, res.stderr, res.timed_out, res.duration_sec)


def _first_canonical_error(items: list, engine: str, artefact: str) -> str:
    """Return "" when every finding adapts through the canonical schema.

    Each item is run through the same ``schema.from_plugin`` adapter the
    report loader uses, so a finding the host accepts can never be rejected
    later by the report.  Validation covers the full canonical shape —
    severity/confidence vocabularies, title, taxonomy, entity and evidence —
    not merely the presence of ``rule_id``.  The first failure is returned
    redacted and length-capped; any unexpected adaptation error counts as a
    failure (fail closed).
    """
    for idx, item in enumerate(items):
        try:
            SC.from_plugin(item, engine=engine, artefact=artefact)
        except Exception as exc:  # noqa: BLE001 - any adaptation failure is non-canonical
            return AH.cap_reason(f"item {idx}: {type(exc).__name__}: {exc}")
    return ""


def _discard_artefact(path: Path) -> None:
    """Best-effort removal so a failed/partial run leaves nothing reportable."""
    try:
        path.unlink()
    except OSError:
        pass


def _child_standard_context(name: str, wd: Path) -> dict[str, Any]:
    """The minimal context every plugin child receives regardless of allowlist.

    The child learns its own identity (``plugin.name``), the target it is
    scanning (``target.slug``, plus ``target.package`` when the work
    directory's inventory recorded one), and the work directory it was
    launched with (``paths.work`` — the value child-side ``C.work_dir()``
    resolution and workdir escape checks evaluate against).  These keys are
    launch context, not operator configuration: no config value reaches the
    child through them undeclared.  A manifest may still declare one of these
    names in ``config_keys``; the declared section then replaces the
    same-named context key wholesale (:func:`build_child_config` precedence).
    """
    target: dict[str, Any] = {"slug": wd.name}
    inv = C.read_json(wd / "inventory.json")
    pkg = inv.get("package") if isinstance(inv, dict) else None
    if isinstance(pkg, str) and pkg.strip():
        target["package"] = pkg.strip()
    return {
        "plugin": {"name": name},
        "target": target,
        "paths": {"work": str(wd)},
    }


def build_child_config(manifest: dict, cfg: C.Config | dict | None = None, *,
                       workdir: Path | str) -> tuple[dict[str, Any], list[str]]:
    """Build the config document handed to a plugin child, deny by default.

    Starts from :func:`_child_standard_context` and copies each top-level
    section the manifest's ``config_keys`` allowlist requests, only when the
    effective config actually carries it.  Undeclared sections — including
    any custom operator key — never reach the child; a requested key the
    config does not carry is omitted silently (the manifest itself was
    validated up front).  A declared section replaces the same-named standard
    context key, so an explicit ``paths`` declaration forwards the operator's
    effective section.  Returns ``(document, forwarded_keys)`` where the
    second item is the sorted list of top-level keys actually copied from the
    config.
    """
    c = C.as_config(cfg)
    name = str(manifest.get("name") or "plugin")
    doc = _child_standard_context(name, Path(workdir))
    raw = manifest.get("config_keys")
    forwarded: set[str] = set()
    for entry in raw if isinstance(raw, list) else ():
        key = str(entry).strip()
        if key in c:
            doc[key] = c[key]
            forwarded.add(key)
    return doc, sorted(forwarded)


def run_plugin(manifest: dict, *, apk: Path, cfg: C.Config | dict | None = None,
               workdir: Path | str | None = None,
               plugins_root: Path | None = None) -> dict:
    """Run one plugin as an isolated subprocess and classify the outcome.

    Returns a result dict with ``status`` (one of ``CONTRACT_STATUSES``),
    ``reason``, ``findings`` count, ``returncode`` and ``duration_sec`` without
    ever importing the plugin's code into this process.  A denied-network child
    that reaches the launch step additionally carries ``network_isolation`` —
    ``netns`` when the launch was wrapped in a fresh network namespace,
    ``convention-only`` otherwise (wrap disabled by config, manifest opt-out,
    or host refusal); earlier outcomes carry no posture.  A child that reaches
    the launch step also carries ``config_keys_forwarded`` — the sorted
    top-level keys of the config document it was handed — so the run manifest
    can show exactly what crossed the boundary.
    """
    c = C.as_config(cfg)
    name = str(manifest.get("name") or "plugin")
    stage = str(manifest.get("stage") or name)
    result: dict[str, Any] = {
        "plugin": name,
        "stage": stage,
        "status": None,
        "reason": "",
        "artefact": str(manifest.get("artefact") or ""),
        "findings": 0,
        "returncode": None,
        "duration_sec": None,
    }

    # Validate up front so a hand-built/future manifest cannot trigger a
    # KeyError or an out-of-workdir artefact read; a bad manifest is reported
    # as unavailable rather than crashing the host.
    try:
        validate_manifest(manifest, source=name, plugins_root=plugins_root)
    except PluginManifestError as exc:
        result["status"] = STATUS_UNAVAILABLE
        result["reason"] = str(exc)
        return result

    if not is_enabled(manifest, c):
        result["status"] = STATUS_NOT_RUN
        if manifest.get("analyst_mode") and _config_key_enabled(manifest, c) \
                and not analyst_mode_enabled(manifest, c):
            name = str(manifest.get("name") or "")
            result["reason"] = (
                f"enabled by config but analyst mode off (set analyzers.{name}.analyst_mode=true)"
            )
        elif is_experimental(manifest) and _config_key_enabled(manifest, c):
            result["reason"] = (
                f"enabled by config but experimental env gate {EXPERIMENTAL_ENV} not set"
            )
        else:
            result["reason"] = "disabled by config"
        return result

    if not network_allowed(manifest, c):
        result["status"] = STATUS_DENIED_NETWORK
        result["reason"] = "plugin requires network; denied under local-only posture"
        return result

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        result["status"] = STATUS_UNAVAILABLE
        result["reason"] = f"target APK not found: {apk}"
        return result

    try:
        entry = _resolve_entry(str(manifest["entry"]), plugins_root)
    except PluginManifestError as exc:
        result["status"] = STATUS_UNAVAILABLE
        result["reason"] = str(exc)
        return result
    if not entry.is_file():
        result["status"] = STATUS_UNAVAILABLE
        result["reason"] = f"entry script not found: {entry}"
        return result

    wd = (Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)).resolve()
    try:
        wd.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        result["status"] = STATUS_UNAVAILABLE
        result["reason"] = f"work dir not usable: {C.redact(str(exc))}"
        return result
    artefact_path = wd / str(manifest["artefact"])
    # Remove any artefact left by a previous run so a stale result can never be
    # misreported as a fresh ok.
    try:
        artefact_path.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        result["status"] = STATUS_UNAVAILABLE
        result["reason"] = f"cannot clear stale artefact: {C.redact(str(exc))}"
        return result

    timeout = plugin_timeout(manifest, c)
    # Process isolation: launch the entry as a separate interpreter, never import it.
    # Resolve both --apk and --workdir so cwd=wd never breaks relative paths.
    cmd = [sys.executable, str(entry), "--apk", str(apk_path), "--workdir", str(wd)]
    # Kernel-boundary network isolation for denied-network manifests: applies
    # to the launch argv only, never to the child environment below.  The
    # outcome is recorded on the result so a consumer can tell a hardened
    # launch from a convention-only one.
    cmd, net_isolation = _apply_network_isolation(cmd, manifest, c)
    if net_isolation is not None:
        result["network_isolation"] = net_isolation
    env = _child_env(c)
    # The experimental opt-in is not a credential, but it is forwarded only to
    # the specific experimental plugin that needs it - never to every child.
    if is_experimental(manifest) and os.environ.get(EXPERIMENTAL_ENV, "").strip() == "1":
        env[EXPERIMENTAL_ENV] = "1"
    cfg_tmp: Path | None = None
    try:
        child_cfg, _declared = build_child_config(manifest, c, workdir=wd)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".secaudit-plugin-cfg-{secrets.token_hex(4)}-",
            suffix=".json",
        )
        cfg_tmp = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(child_cfg, fh)
        env["SECAUDIT_PLUGIN_CONFIG"] = str(cfg_tmp)
        # Record what the handoff carried: the top-level keys of the child's
        # config document — the standard context plus exactly the declared
        # sections that existed in the effective config.  The fact rides the
        # run result from launch onward; the stage recorder persists it into
        # the run manifest on successful runs only, like the engine
        # provenance.
        result["config_keys_forwarded"] = sorted(child_cfg)
        rc, out, err, timed_out, duration = _launch(cmd, timeout, env, cwd=wd)
    except OSError as exc:
        # Launch failure (missing interpreter, fd exhaustion): not a plugin error.
        result["status"] = STATUS_UNAVAILABLE
        result["reason"] = f"could not launch entry: {C.redact(str(exc))}"
        return result
    finally:
        if cfg_tmp is not None:
            cfg_tmp.unlink(missing_ok=True)
    result["duration_sec"] = duration
    result["returncode"] = rc

    if timed_out or rc == 124:
        _discard_artefact(artefact_path)
        result["status"] = STATUS_TIMEOUT
        detail = C.redact(str((err or out or "").strip()[-200:]))
        result["reason"] = detail if (rc == 124 and not timed_out and detail) else f"timed out after {int(timeout)}s"
        return result
    if rc != 0:
        _discard_artefact(artefact_path)
        detail = C.redact(str((err or out or "")[-200:] or f"exit status {rc}"))
        result["status"] = STATUS_ERROR
        result["reason"] = f"plugin exited {rc}: {detail}"
        return result

    if not artefact_path.is_file():
        # Exit 0 but no artefact: the external tool was unavailable.
        detail = C.redact(str((err or out or "").strip()[-200:]))
        result["status"] = STATUS_UNAVAILABLE
        result["reason"] = (
            f"no artefact produced ({detail})"
            if detail
            else "no artefact produced (external tool likely unavailable)"
        )
        return result
    # Strict read of the child's fresh output: refuses a symlinked artefact
    # (or symlinked intermediate directory) without following it, requires a
    # regular file inside the work directory, and enforces byte, item and
    # depth limits before anything is parsed — the same health contract the
    # report loader applies to a pre-existing artefact, so malformed,
    # oversized or escaping output can never be classified as ok.
    health, doc = AH.read_artefact(
        wd, str(manifest["artefact"]), list_key="findings",
        max_bytes=_MAX_ARTEFACT_BYTES, max_items=_MAX_ARTEFACT_ITEMS,
    )
    h_status = str(health.get("status") or "")
    if h_status == AH.STATUS_MISSING:
        # Raced away between the existence check and the read.
        result["status"] = STATUS_UNAVAILABLE
        result["reason"] = "no artefact produced (external tool likely unavailable)"
        return result
    if h_status in (AH.STATUS_INVALID, AH.STATUS_UNREADABLE):
        # The tool ran and produced output the host cannot accept (not JSON,
        # wrong shape, oversized, or symlinked): an honest error, never an ok.
        _discard_artefact(artefact_path)
        result["status"] = STATUS_ERROR
        result["reason"] = AH.cap_reason(
            "artefact present but not a canonical findings document "
            f"({health.get('reason')})"
        )
        return result
    findings = doc.get("findings") if isinstance(doc, dict) else None
    engine = str(doc.get("engine") or name) if isinstance(doc, dict) else name
    canon_error = _first_canonical_error(
        findings if isinstance(findings, list) else [], engine, str(manifest["artefact"]),
    )
    if canon_error:
        _discard_artefact(artefact_path)
        result["status"] = STATUS_ERROR
        result["reason"] = AH.cap_reason(
            f"artefact findings are not canonical ({canon_error})"
        )
        return result
    result["findings"] = len(findings or [])
    # A validated artefact may self-declare that the engine run behind it was
    # incomplete (e.g. Semgrep engine errors or targets it skipped without
    # analyzing).  The fixed status vocabulary above does not change; the
    # incomplete-scan fact is surfaced as an additive field the stage
    # recorder turns into the existing "partial" marker status, so an
    # incomplete scan can never read as a clean zero-finding result.
    partial_reason = AH.scan_health_reason(doc)
    if partial_reason:
        result["partial_reason"] = partial_reason
    # Engine/tool provenance: a plugin artefact may name the engine (and
    # database) versions it was produced with.  The host never trusts
    # arbitrary artefact fields, so only a shallow {str: str} mapping of
    # non-empty scalar values (bools excluded — they are flags, not versions)
    # is forwarded — as an additive record on the result the stage recorder
    # persists into the run manifest (same shape the core stages record).
    tool_versions = doc.get("tool_versions") if isinstance(doc, dict) else None
    if isinstance(tool_versions, dict):
        cleaned = {
            str(k): str(v).strip()
            for k, v in tool_versions.items()
            if isinstance(k, str) and k.strip()
            and isinstance(v, (str, int, float)) and not isinstance(v, bool)
            and str(v).strip()
        }
        if cleaned:
            result["tool_versions"] = dict(sorted(cleaned.items()))
    # Stamp the host's own view of the target and run onto the validated
    # artefact: the child is untrusted, the host just verified the document,
    # and this record is what the report loader compares against before the
    # plugin's findings may count for this target.
    try:
        doc["assessment"] = AC.assessment_block(wd, apk=apk_path, cfg=c)
        C.write_json(artefact_path, doc)
    except Exception as exc:  # noqa: BLE001 - identity stamp boundary must not fail a validated plugin run
        C.warn(f"could not record artefact identity: {type(exc).__name__}: {C.redact(str(exc))[:120]}")
    result["status"] = STATUS_OK if doc["findings"] else STATUS_RAN_NO_FINDINGS
    return result


def run_plugins(apks: list[Path], cfg: C.Config | dict | None = None,
                names: list[str] | None = None,
                plugins_root: Path | None = None,
                work_root: Path | str | None = None) -> dict[str, dict[str, Any]]:
    """Run enabled plugins against each APK; returns ``{resolved_apk: {plugin: result}}``.

    The caller decides persistence; this only executes the plugins and reports
    the honest per-plugin contract status.  ``work_root`` scopes the work tree
    (defaults to the configured work dir), keeping results out of a shared repo
    ``work/`` when callers run ad-hoc APKs.
    """
    c = C.as_config(cfg)
    if work_root is not None:
        c = C.Config({**c, "paths": {**c.get("paths", {}), "work": str(work_root)}})
    manifests = discover(plugins_root)
    if names is not None:
        wanted = set(names)
        manifests = {k: v for k, v in manifests.items() if k in wanted}
    out: dict[str, dict[str, Any]] = {}
    for apk in apks:
        wd = C.workdir_for(apk, cfg=c)
        slug_results: dict[str, Any] = {}
        for pname in sorted(manifests):
            slug_results[pname] = run_plugin(
                manifests[pname], apk=apk, cfg=c, workdir=wd, plugins_root=plugins_root,
            )
        out[str(Path(apk).resolve())] = slug_results
    return out
