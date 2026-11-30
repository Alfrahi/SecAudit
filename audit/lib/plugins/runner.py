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
      "network": "denied",        // denied | optional | required
      "timeout_sec": 60           // optional; falls back to the stage budget
    }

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
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .. import common as C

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
    except ValueError:
        raise PluginManifestError(f"plugin entry escapes {boundary}: {entry}")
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


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill the child and any process group it started (best-effort)."""
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:  # pragma: no cover - non-POSIX
            proc.kill()
    except (ProcessLookupError, OSError):
        try:
            proc.kill()
        except Exception:
            pass


def _launch(cmd: list[str], timeout: float, env: dict,
            cwd: Path | None = None) -> tuple[int, str, str, bool, float]:
    """Run ``cmd`` in its own process group under a timeout.

    Returns ``(returncode, stdout, stderr, timed_out, duration)``.  On timeout
    the whole process group is killed so a plugin cannot orphan its own
    children (for example the external ``apkid`` binary).  ``Popen`` may raise
    ``OSError`` (ENOENT/EMFILE/...); callers map that to ``unavailable``.
    """
    started = time.monotonic()
    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "text": True, "errors": "replace", "env": env,
    }
    if cwd is not None:
        popen_kwargs["cwd"] = str(cwd)
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **popen_kwargs)
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(proc)
        try:
            out, err = proc.communicate(timeout=5)
        except Exception:
            out, err = "", ""
    rc = proc.returncode if proc.returncode is not None else -1
    return rc, out or "", err or "", timed_out, round(time.monotonic() - started, 6)


def _findings_are_canonical(items: list) -> bool:
    return all(
        isinstance(i, dict) and str(i.get("rule_id") or "").strip() for i in items
    )


def _discard_artefact(path: Path) -> None:
    """Best-effort removal so a failed/partial run leaves nothing reportable."""
    try:
        path.unlink()
    except OSError:
        pass


def run_plugin(manifest: dict, *, apk: Path, cfg: C.Config | dict | None = None,
               workdir: Path | str | None = None,
               plugins_root: Path | None = None) -> dict:
    """Run one plugin as an isolated subprocess and classify the outcome.

    Returns a result dict with ``status`` (one of ``CONTRACT_STATUSES``),
    ``reason``, ``findings`` count, ``returncode`` and ``duration_sec`` without
    ever importing the plugin's code into this process.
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
    env = _child_env(c)
    # The experimental opt-in is not a credential, but it is forwarded only to
    # the specific experimental plugin that needs it - never to every child.
    if is_experimental(manifest) and os.environ.get(EXPERIMENTAL_ENV, "").strip() == "1":
        env[EXPERIMENTAL_ENV] = "1"
    cfg_tmp: Path | None = None
    try:
        safe_cfg = {k: v for k, v in dict(c).items() if k != "_secrets"}
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".secaudit-plugin-cfg-{secrets.token_hex(4)}-",
            suffix=".json",
        )
        cfg_tmp = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(safe_cfg, fh)
        env["SECAUDIT_PLUGIN_CONFIG"] = str(cfg_tmp)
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
    doc = C.read_json(artefact_path)
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        # The tool ran and produced output, but it is not a canonical artefact.
        _discard_artefact(artefact_path)
        result["status"] = STATUS_ERROR
        result["reason"] = "artefact present but not a canonical findings document"
        return result
    if not _findings_are_canonical(doc["findings"]):
        _discard_artefact(artefact_path)
        result["status"] = STATUS_ERROR
        result["reason"] = "artefact findings are not canonical (each item needs a rule_id)"
        return result
    result["findings"] = len(doc["findings"])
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
