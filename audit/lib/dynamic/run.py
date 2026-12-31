"""Android dynamic-analysis stage driver."""
from __future__ import annotations

import shlex
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .. import common as C
from .. import device as D
from .. import dynamic as DYN

# Frida's Python binding serialises every request on one device dispatcher, so
# a call that frida-server never answers wedges *every* later call - including
# the detach that must run before results are persisted.  On Android 15 a
# child-added callback that attaches to a Zygote-forked sandboxed process can
# hang exactly like that.  Every host-driven frida call therefore runs under a
# watchdog: a wedged target costs one child (or one detach) its coverage, never
# the whole run's evidence.
_CHILD_ATTACH_TIMEOUT_SEC = 20.0
_DETACH_TIMEOUT_SEC = 15.0
_SPAWN_TIMEOUT_SEC = 30.0


def _bounded(fn, timeout: float, what: str) -> tuple[bool, Any]:
    """Run ``fn`` in a daemon thread; return ``(finished, value)``.

    ``fn`` runs to completion in the normal case and its return value is
    handed back.  When it does not return within ``timeout`` seconds the
    thread is abandoned as a daemon - it can never keep the stage alive - and
    ``finished`` is False so the caller degrades instead of hanging.  An
    exception raised by ``fn`` is returned as the value with
    ``finished=True``, leaving the decision to the caller.
    """
    box: dict[str, Any] = {}

    def _worker() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - handed back, never raised here
            box["exc"] = exc

    t = threading.Thread(target=_worker, name=f"secaudit-{what}", daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        C.warn(f"frida call '{what}' did not return within {timeout:g}s; abandoning it")
        return False, box.get("value")
    if "exc" in box:
        return True, box["exc"]
    return True, box.get("value")


def _stamp_runtime_proxy(outdir: Path, proxy_view: dict[str, Any]) -> None:
    """Write the final proxy lifecycle into an already-persisted findings.json.

    The proxy export runs after the event persist (the ZAP host-join reads
    the freshly written ``dynamic/events.json``), so the export outcome can
    only be stamped back afterwards.  Best-effort: a missing or unreadable
    findings.json (persistence failed earlier and is already recorded) is
    left alone rather than fabricated.
    """
    doc = C.read_json(outdir / "findings.json")
    if not isinstance(doc, dict):
        return
    runtime = doc.get("runtime") if isinstance(doc.get("runtime"), dict) else {}
    runtime["proxy"] = C.redact_data(proxy_view)
    doc["runtime"] = runtime
    try:
        C.write_json(outdir / "findings.json", doc)
    except Exception as exc:
        C.warn(f"could not record proxy state in findings.json: {C.redact(str(exc))[:120]}")


def run(apks: list[Path], pkg: str | None = None, duration: int | None = None,
        opts: dict | None = None, via_proxy: bool = False,
        cfg: C.Config | dict | None = None,
        no_clear: bool = False,
        exercise: str | None = None,
        proxy_engine: str = "zap",
        attach: bool = False,
        custom_hooks: list[str] | None = None) -> int:
    import frida  # type: ignore
    from .. import aab as AAB
    from .. import assessment_context as AC
    from .. import frida_setup as FS
    from .. import zap as Z

    c = C.as_config(cfg)
    # Custom hooks are validated before any device work: an unsafe or unusable
    # script must fail the stage fast (StageUnavailable -> not_run) instead of
    # starting a session the operator believes carries their instrumentation.
    custom_records = DYN.resolve_custom_hooks(custom_hooks, cfg=c)
    if custom_records:
        C.log("custom hooks: " + ", ".join(str(r.get("name") or "") for r in custom_records))
    effective_exercise = DYN._resolve_exercise_mode(exercise if exercise is not None else c.get("dynamic.exercise", "none"))
    clear_data = (not no_clear) and (not attach) and bool(c.get("dynamic.clear_data", True))
    if attach and not no_clear and bool(c.get("dynamic.clear_data", True)):
        C.log("Android --attach: preserving existing app data and avoiding pm clear / uninstall")
    dev_cfg = c.get("device", {})
    serial = D.select_device(
        prefer_emulator=dev_cfg.get("preference", "emulator") == "emulator",
        avd=dev_cfg.get("emulator_default", "Root"),
        cfg=c,
    )
    if not serial:
        raise C.StageUnavailable("no device available")
    if not attach and not FS.ensure_running(serial, cfg=c):
        raise C.StageUnavailable("frida-server unavailable")

    if not apks:
        C.warn(f"no APKs found in {C.apks_dir(cfg=c)}")
        return 1

    resolved_targets: list[tuple[Path, Path]] = []
    for raw_target in apks:
        raw_p = Path(raw_target)
        if AAB.is_aab(raw_p):
            eff_apk, aab_meta = AAB.resolve_aab_if_needed(raw_p, cfg=c)
            if aab_meta and aab_meta.get("split_dynamic_limited"):
                raise C.StageUnavailable(
                    f"{raw_p.name}: bundletool is required to build an installable universal APK "
                    "from .aab for dynamic analysis"
                )
            resolved_targets.append((raw_p, eff_apk))
        else:
            resolved_targets.append((raw_p, raw_p))

    effective_proxy_engine = str(proxy_engine or "zap").strip().lower()
    if effective_proxy_engine not in ("zap", "mitmproxy"):
        effective_proxy_engine = "zap"
    use_mitmproxy = bool(via_proxy and effective_proxy_engine == "mitmproxy")
    # Snapshot before the setup block downgrades ``via_proxy``: a proxy the
    # operator asked for but that could not be applied must stay visible in
    # the persisted runtime state, not vanish into a silent "no proxy".
    proxy_requested = bool(via_proxy)
    proxy_error: str | None = None
    failed = False
    # Per-target failures, keyed by the target path the stage was handed: the
    # explicit StageFailure signal the batch orchestrator prefers over guessing
    # from artefact state (findings.json is persisted even for a crashed run,
    # so a fresh artefact cannot vouch for the target that produced it).
    target_failures: dict[str, str] = {}
    proxy_applied = False
    prev_proxy = ""
    # One capture batch per stage invocation: every target's proxy capture
    # window carries it as the parent identity, while each window also gets
    # its own capture id so sequential targets cannot inherit each other's
    # evidence.
    zap_batch_id = ""
    try:
        if via_proxy and not use_mitmproxy:
            # Only ever passive: configure the proxy, verify its listener port
            # is actually reachable, then mirror what the app sends.
            try:
                rc = Z.start(cfg=c)
            except C.StageUnavailable as exc:
                C.warn(f"ZAP unavailable ({exc}); continuing without the proxy")
                proxy_error = f"ZAP unavailable: {C.redact(str(exc))[:120]}"
                via_proxy = False
                rc = 1
            if rc != 0:
                if via_proxy:
                    C.warn("ZAP unavailable; continuing without the proxy")
                    proxy_error = proxy_error or "ZAP did not become ready"
                    via_proxy = False
            else:
                Z.config_passive(cfg=c)
                p_host = Z.zap_host(cfg=c)
                p_port = Z.proxy_port(cfg=c)
                if not Z.is_proxy_reachable(p_host, p_port, cfg=c):
                    C.warn(
                        f"ZAP proxy port {p_host}:{p_port} is not reachable; "
                        "continuing without the proxy"
                    )
                    proxy_error = f"ZAP proxy port {p_host}:{p_port} not reachable"
                    via_proxy = False
                else:
                    zap_batch_id = Z.new_capture_id()
                    prev_proxy = Z.get_proxy_on_device(serial)
                    if prev_proxy is None:
                        C.warn(
                            f"could not read existing device http_proxy on {serial}; "
                            "continuing without modifying device proxy"
                        )
                        proxy_error = "existing device http_proxy unreadable"
                        via_proxy = False
                    else:
                        proxy_applied = True
                        if not Z.set_proxy_on_device(serial, port=p_port):
                            if prev_proxy:
                                Z.restore_proxy_on_device(serial, prev_proxy)
                            proxy_applied = False
                            C.warn(
                                f"failed to set device proxy to 10.0.2.2:{p_port}; "
                                "continuing without the proxy"
                            )
                            proxy_error = "setting the device http_proxy failed"
                            via_proxy = False

        dev = None
        try:
            dev = frida.get_device(serial, timeout=10)
        except Exception:
            if not attach:
                raise
        for orig_apk, apk in resolved_targets:
            base = C.workdir_for(orig_apk, cfg=c)
            _raw_inv = C.read_json(base / "inventory.json")
            inv = _raw_inv if isinstance(_raw_inv, dict) else {}
            package = pkg or inv.get("package")
            if not package:
                # No inventory yet: read the package straight from the APK instead
                # of spawning "unknown.<stem>", which frida cannot resolve.
                from .. import inventory as INV

                package = INV.package_of(apk, cfg=c) or f"unknown.{orig_apk.stem}"
            outdir = base / "dynamic"
            outdir.mkdir(parents=True, exist_ok=True)

            # Minimal target identity carried by the ZAP capture artefact and
            # verified by the report loader: the installed package plus the
            # canonical input digest the work directory records.
            target_identity: dict | None = None
            target_ident = AC.target_for(base, apk=orig_apk, cfg=c)
            if package:
                target_identity = {"package": package}
                if target_ident.known:
                    target_identity["sha256"] = target_ident.sha256
            # Per-target capture window on the shared ZAP daemon.  Never lets
            # a begin failure take the instrumentation down: an unopened
            # window degrades to an unattributed export instead.
            zap_capture: dict | None = None
            zap_window_opened = False
            zap_window_error: str | None = None
            if via_proxy and not use_mitmproxy:
                try:
                    zap_capture = Z.begin_capture(
                        cfg=c,
                        target=target_identity,
                        batch_id=zap_batch_id,
                        proxy_requested=True,
                        proxy_applied=proxy_applied,
                        listener_verified=True,
                    )
                    zap_window_opened = True
                except Exception as exc:
                    zap_window_error = f"capture window could not be opened: {C.redact(str(exc))[:120]}"
                    C.warn(f"ZAP capture could not start ({C.redact(str(exc))[:120]}); "
                           "proxy evidence for this target will not be attributed")
                    zap_capture = Z.manual_capture(target=target_identity)
                    zap_capture["isolation"]["mode"] = "unisolated"
                    zap_capture["isolation"]["reason"] = zap_window_error

            run_opts = DYN._hook_opts(opts)
            manifest_comps = DYN._extract_manifest_components(base, package=package)
            if manifest_comps and "manifestComponents" not in run_opts:
                run_opts["manifestComponents"] = manifest_comps
            js, hooks = DYN.load_scripts(
                c.get("frida.hooks", DYN.DEFAULT_HOOKS),
                opts=run_opts,
                custom=custom_records,
            )
            C.log(f"loaded hooks: {', '.join(hooks)}")

            was_installed = D.pkg_installed(serial, package)
            installed_here = False
            install_apk = apk
            if attach and not was_installed:
                gadget_meta = C.read_json(base / "gadget" / "gadget.json") or {}
                patched_raw = (
                    str(gadget_meta.get("patched_apk") or "").strip()
                    if isinstance(gadget_meta, dict)
                    else ""
                )
                if patched_raw:
                    patched_cand = Path(patched_raw)
                    if patched_cand.is_file():
                        install_apk = patched_cand
                    else:
                        C.warn(
                            f"gadget.json patched_apk not found ({patched_cand}); "
                            f"installing {apk.name}"
                        )
            if not was_installed:
                C.log(f"installing {install_apk.name} on {serial}")
                if not D.install(serial, install_apk, cfg=c):
                    C.warn("install failed, skipping")
                    target_failures[str(orig_apk)] = f"{package}: install failed"
                    failed = True
                    continue
                installed_here = True
            if clear_data:
                D.clear_data(serial, package)
            else:
                C.log(f"preserving existing app data for {package} (skipping pm clear)")

            # The identity block stamped onto the persisted runtime evidence:
            # the canonical target, plus the Gadget-repackaged derivative when
            # one was actually installed, so runtime observations can never be
            # represented as the original signed build.
            persist_identity = AC.assessment_block(
                base,
                apk=orig_apk,
                installed_apk=(install_apk if install_apk != apk else None),
                cfg=c,
            )

            events: list[dict] = []
            events_lock = threading.Lock()
            # Truncation bookkeeping for the bounded collection: every append
            # (Frida callbacks and the driver's own synthetic events alike)
            # goes through ``DYN.append_event``, so a capped session is recorded, not silently emptied.
            event_counters: dict[str, Any] = {}
            event_caps = DYN.event_caps(c)
            child_lock = threading.Lock()
            saved = False
            detaching = False
            # Default OFF (mirrors default_config()): on Android 15 the
            # child-added attach wedges frida-server's dispatcher for both
            # isolated renderers and app-uid forks, freezing the target for
            # the rest of the window; the in-code fallback must agree with
            # the shipped default, not silently re-enable it for partial
            # config dicts.
            child_gating_requested = bool(c.get("dynamic.enable_child_gating", False))
            child_gating_active = False
            child_gating_fallback_reason: str | None = None
            instrumented_pids: set[int] = set()
            observed_processes: dict[int, dict[str, Any]] = {}
            child_sessions: list[tuple[Any, Any]] = []
            spawned_pid: int | None = None
            child_added_cb = None
            max_comps = DYN._positive_bound(
                c.get("dynamic.exercise_max_components"),
                DYN.DEFAULT_EXERCISE_MAX_COMPONENTS,
                minimum=1,
                maximum=DYN.MAX_EXERCISE_COMPONENTS,
                label="dynamic.exercise_max_components",
            )
            exercise_cov: dict[str, Any] | None = DYN._empty_exercise_coverage(
                base, inv, package, mode=effective_exercise, clear_data=clear_data, max_components=max_comps,
            )

            def _record_pidof_tokens(stdout: str) -> list[int]:
                pids: list[int] = []
                for tok in (stdout or "").strip().split():
                    if tok.isdigit():
                        pid_val = int(tok)
                        pids.append(pid_val)
                        with child_lock:
                            observed_processes.setdefault(
                                pid_val,
                                {"pid": pid_val, "ppid": None, "uid": "", "name": package},
                            )
                return pids

            def _finalize_process_coverage() -> dict[str, Any]:
                try:
                    discovered = DYN._discover_target_processes(serial, package)
                    with child_lock:
                        DYN._merge_discovered_processes(observed_processes, discovered)
                except Exception:
                    pass
                with child_lock:
                    inst_snapshot = sorted(instrumented_pids)
                    obs_list = sorted(observed_processes.values(), key=lambda r: int(r["pid"]))
                uninst = [
                    row for row in obs_list
                    if int(row["pid"]) not in inst_snapshot
                ]
                with events_lock:
                    seen_gap = {
                        (e.get("data") or {}).get("pid")
                        for e in events
                        if e.get("hook") == "_util"
                        and (e.get("data") or {}).get("event") == "uninstrumented_child_process"
                    }
                    for row in uninst:
                        if row["pid"] not in seen_gap:
                            DYN.append_event(
                                events,
                                {"hook": "_util", "ts": 0, "data": {
                                    "event": "uninstrumented_child_process",
                                    "pid": row["pid"],
                                    "process": row.get("name") or package,
                                    "child_gating_enabled": child_gating_active,
                                }},
                                # already holding events_lock: a second acquire would self-deadlock
                                lock=None, counters=event_counters, caps=event_caps,
                            )
                            # Accounted for whether it landed or was cap-dropped:
                            # a dropped event is never going to land, and
                            # re-attempting it at every later checkpoint would
                            # count drop *attempts* rather than dropped events.
                            # The same pids survive in process_coverage.
                            seen_gap.add(row["pid"])
                cov_out: dict[str, Any] = {
                    "spawned_pid": spawned_pid,
                    "child_gating_enabled": child_gating_active,
                    "child_gating_requested": child_gating_requested,
                    "instrumented_pids": inst_snapshot,
                    "observed_processes": obs_list,
                    "uninstrumented_processes": uninst,
                }
                if child_gating_fallback_reason:
                    cov_out["child_gating_fallback_reason"] = child_gating_fallback_reason
                return cov_out

            def _save_events() -> dict | None:
                """Persist the collected events exactly once.

                report reads findings.json/observations.json, and a missing file
                makes the whole dynamic stage look not-run, so an interrupt during
                the save retries once instead of discarding the run.  The retry
                never re-enters this helper, and the interrupt itself is always
                re-raised so the operator's stop is not swallowed.
                """
                nonlocal saved
                if saved:
                    return None
                proc_cov = _finalize_process_coverage() if (spawned_pid is not None or attach) else None
                merged_runtime = dict(runtime_state)
                merged_runtime.update(DYN.hook_runtime_states(events))
                merged_runtime["resumed"] = None if attach else spawn_resumed
                merged_runtime["detached"] = None if main_session is None else main_detached
                proxy_view = _proxy_runtime_view()
                if proxy_view is not None:
                    merged_runtime["proxy"] = proxy_view
                try:
                    summary = DYN._persist(
                        outdir, events, cfg=c,
                        process_coverage=proc_cov,
                        exercise_coverage=exercise_cov,
                        event_counters=event_counters,
                        identity=persist_identity,
                        runtime_state=merged_runtime,
                    )
                    saved = True
                    return summary
                except KeyboardInterrupt:
                    C.warn("interrupted while saving; retrying once")
                    summary = DYN._persist(
                        outdir, events, cfg=c,
                        process_coverage=proc_cov,
                        exercise_coverage=exercise_cov,
                        event_counters=event_counters,
                        identity=persist_identity,
                        runtime_state=merged_runtime,
                    )
                    saved = True
                    raise
                except Exception as exc:
                    C.warn(f"could not persist dynamic events: {exc}")
                    return None

            def _proxy_runtime_view() -> dict[str, Any] | None:
                """The proxy lifecycle as this target experienced it.

                ``None`` when no proxy was requested. ``exported`` is filled in
                by the export path (or False when the proxy never came up far
                enough to attempt one); ``error`` names the first thing that
                went wrong, so a requested-but-unapplied or failed-export
                proxy can never read back as "no traffic observed".
                """
                if not proxy_requested:
                    return None
                view: dict[str, Any] = {
                    "requested": True,
                    "engine": "mitmproxy" if use_mitmproxy else "zap",
                    "exported": False,
                }
                if use_mitmproxy:
                    view["applied"] = bool(mitm_handle)
                    if mitm_handle is None and mitm_error:
                        view["error"] = mitm_error
                else:
                    view["applied"] = proxy_applied
                    view["captured"] = zap_window_opened
                    if not proxy_applied and proxy_error:
                        view["error"] = proxy_error
                    elif not zap_window_opened and zap_window_error:
                        view["error"] = zap_window_error
                return view

            def _guarantee_cleanup() -> None:
                """Detach every session and resume a suspended spawn (idempotent).

                Runs on the failure paths (before the events are persisted, so
                the runtime record reflects the final device state) and again
                from the finally as the last-resort guarantee for paths that
                never reached an except handler.
                """
                nonlocal cleanup_done, main_detached, spawn_resumed, detaching
                if cleanup_done:
                    return
                if child_added_cb is not None and callable(getattr(dev, "off", None)):
                    _bounded(lambda: dev.off("child-added", child_added_cb),
                             _DETACH_TIMEOUT_SEC, "child-added-off")
                with child_lock:
                    detaching = True
                    child_snap = list(child_sessions)
                for csess, _cscript in child_snap:
                    finished, value = _bounded(
                        lambda s=csess: s.detach(), _DETACH_TIMEOUT_SEC, "child-detach"
                    )
                    if isinstance(value, BaseException):
                        C.warn(f"child session detach failed: {value}")
                    elif not finished:
                        C.warn("child session detach timed out; saving results anyway")
                if main_session is not None:
                    fin, val = _bounded(main_session.detach, _DETACH_TIMEOUT_SEC, "detach")
                    main_detached = bool(fin) and not isinstance(val, BaseException)
                if (not attach) and spawned_pid is not None and not spawn_resumed:
                    fin, val = _bounded(
                        lambda p=spawned_pid: dev.resume(p),
                        _SPAWN_TIMEOUT_SEC, f"failure-resume-{spawned_pid}",
                    )
                    spawn_resumed = bool(fin) and not isinstance(val, BaseException)
                cleanup_done = True

            mitm_handle = None
            mitm_mod = None
            mitm_error: str | None = None
            dyn_completed = False
            attach_dev = dev
            gadget_forward_port: int | None = None
            remote_cleanup: tuple[Any, str] | None = None
            raw_attach_pid: int | None = None
            main_session: Any = None
            main_detached = False
            cleanup_done = False
            spawn_resumed = False
            # Instrumentation-state record stamped onto findings.json under
            # ``runtime``: an attached session whose agent never loaded (or
            # whose hooks never installed) must not read as a measured run.
            runtime_state: dict[str, Any] = {
                "attach_requested": True,
                "attached": False,
                "agent_loaded": False,
                # Which TLS hook mode this session ran under: endpoint and
                # trust evidence keys its controlled-pairing verdicts on
                # this (an unpin acceptance never reads as a baseline one).
                "hook_mode": "unpin" if (opts or {}).get("unpin") else "baseline",
            }
            # Provenance of any operator-supplied hook loaded into this
            # session: name, confined path, SHA-256, and size, persisted under
            # findings.json's ``runtime`` block so the consolidated run
            # manifest can carry the same records.
            custom_prov = DYN.custom_hook_provenance(custom_records)
            if custom_prov is not None:
                runtime_state["custom_hooks"] = custom_prov
            try:
                if use_mitmproxy:
                    from .. import mitmproxy_plugin as MP
                    mitm_mod = MP
                    try:
                        mitm_handle = MP.start_live_proxy(
                            base,
                            serial=serial,
                            package=package,
                            cfg=c,
                            max_timeout=(float(duration) + 30.0) if duration else None,
                        )
                    except Exception as exc:
                        mitm_error = f"mitmproxy unavailable: {C.redact(str(exc))[:120]}"
                        C.warn(f"mitmproxy unavailable ({exc}); continuing without the proxy")
                        mitm_handle = None

                activity = DYN._launchable_activity(inv)
                if attach:
                    C.log(f"attaching to {package} / Frida-Gadget on {serial}")
                    attach_dev, session, attached_pid, raw_attach_pid, gadget_forward_port, remote_cleanup = DYN._attach_android_target(
                        frida, dev, serial, package, activity, base,
                    )
                    pid = attached_pid
                    spawned_pid = attached_pid if attached_pid > 0 else None
                    runtime_state["mode"] = "attach"
                    runtime_state["attached"] = True
                else:
                    # Spawn suspended, attach, install hooks, then resume.  Because the Java
                    # bridge is embedded in the script, the installers run as soon as ART is
                    # initialised - i.e. before Activity.onCreate, giving full coverage.
                    C.log(f"spawning {package} (suspended)")
                    D.adb("-s", serial, "shell", "am", "force-stop",
                          shlex.quote(package), timeout=60)
                    # spawn/attach are frida RPCs like any other: bounded so a
                    # wedged target fails the target instead of the run.
                    spawn_ok, spawn_val = _bounded(
                        lambda: dev.spawn([package]), _SPAWN_TIMEOUT_SEC, f"spawn-{package}"
                    )
                    if not spawn_ok or isinstance(spawn_val, BaseException):
                        if isinstance(spawn_val, BaseException):
                            raise spawn_val
                        raise RuntimeError(
                            f"spawn did not return within {_SPAWN_TIMEOUT_SEC:g}s"
                        )
                    pid = spawn_val
                    spawned_pid = int(pid)
                    attach_ok, attach_val = _bounded(
                        lambda: dev.attach(pid), _SPAWN_TIMEOUT_SEC, f"attach-{pid}"
                    )
                    if not attach_ok or isinstance(attach_val, BaseException):
                        if isinstance(attach_val, BaseException):
                            raise attach_val
                        raise RuntimeError(
                            f"attach did not return within {_SPAWN_TIMEOUT_SEC:g}s"
                        )
                    session = attach_val
                    runtime_state["mode"] = "spawn"
                    runtime_state["attached"] = True
                # The session exists but the agent is not loaded yet: the pid
                # is *observed*, not instrumented.  Keeping it out of
                # instrumented_pids here means a failed agent load below still
                # surfaces as an uninstrumented-process coverage gap instead
                # of a pid that was never measured reading as covered.
                if spawned_pid is not None:
                    with child_lock:
                        observed_processes.setdefault(
                            spawned_pid,
                            {"pid": spawned_pid, "ppid": None, "uid": "", "name": package},
                        )
                # Observed process identity for endpoint evidence: which PID
                # and process the session actually attached to (stamped only
                # once a session exists, never from a failed attach).
                runtime_state["pid"] = int(pid) if pid else None
                runtime_state["process"] = package
                main_session = session

                if child_gating_requested and attach_dev is not None and not attach:
                    def _on_child_added(child) -> None:
                        cpid = int(getattr(child, "pid", 0) or 0)
                        c_ident = str(getattr(child, "identifier", "") or "")
                        c_origin = str(getattr(child, "origin", "") or "")
                        c_ppid = int(getattr(child, "parent_pid", 0) or 0)
                        if cpid <= 0:
                            return
                        # A WebView/Chromium sandboxed renderer forks with
                        # identifier=None and parent_pid set to the
                        # INSTRUMENTED app (frida's fork probe), so the ppid
                        # heuristic below can never exclude it - and attaching
                        # to the isolated process wedges frida-server's
                        # dispatcher (the app then freezes at WebView creation
                        # for the rest of the window).  Resolve the child's
                        # identity first, OUTSIDE child_lock: the probe is a
                        # bounded adb call, and holding the lock across it
                        # would stall the pidof poll and the finalize path for
                        # up to 5s.  Renderers are resumed uninstrumented and
                        # recorded as a coverage gap instead of attached.
                        c_row = DYN._resolve_process_identity(serial, cpid)
                        should_resume_only = False
                        with child_lock:
                            if detaching:
                                should_resume_only = True
                            elif cpid in instrumented_pids:
                                return
                            elif DYN._is_sandboxed_renderer(c_row, c_ident):
                                should_resume_only = True
                                observed_processes.setdefault(
                                    cpid,
                                    {
                                        "pid": cpid,
                                        "ppid": c_ppid or spawned_pid,
                                        "uid": c_row[0] if c_row else "",
                                        "name": (c_row[1] if c_row else "") or c_ident or package,
                                    },
                                )
                            elif c_ppid and c_ppid not in instrumented_pids and package not in c_ident:
                                should_resume_only = True
                            else:
                                observed_processes.setdefault(
                                    cpid,
                                    {"pid": cpid, "ppid": c_ppid or spawned_pid, "uid": "", "name": c_ident or package},
                                )
                        if should_resume_only:
                            _bounded(lambda: dev.resume(cpid), _DETACH_TIMEOUT_SEC, f"child-resume-only-{cpid}")
                            return
                        child_box: dict[str, Any] = {}

                        def _instrument_child() -> None:
                            """Attach + hook one child process.

                            Runs inside the watchdog because an attach that
                            frida-server never answers would otherwise wedge the
                            device dispatcher for every later call, including the
                            main thread's detach.
                            """
                            csess_l = dev.attach(cpid)
                            if callable(getattr(csess_l, "enable_child_gating", None)):
                                try:
                                    csess_l.enable_child_gating()
                                except Exception as cg_exc:
                                    C.warn(f"grandchild gating unavailable on pid {cpid}: {cg_exc}")
                            cscript_l = csess_l.create_script(js)
                            cscript_l.on("message", DYN._events_to(events, lock=events_lock,
                                                    counters=event_counters,
                                                    caps=event_caps))
                            cscript_l.load()
                            dev.resume(cpid)
                            child_box["csess"] = csess_l
                            child_box["cscript"] = cscript_l

                        try:
                            finished, value = _bounded(
                                _instrument_child, _CHILD_ATTACH_TIMEOUT_SEC, f"child-attach-{cpid}"
                            )
                            if not finished:
                                raise RuntimeError(
                                    f"child attach/hook did not complete within "
                                    f"{_CHILD_ATTACH_TIMEOUT_SEC:g}s"
                                )
                            if isinstance(value, BaseException):
                                raise value
                            csess = child_box["csess"]
                            cscript = child_box["cscript"]
                            late_detach = False
                            with child_lock:
                                if detaching:
                                    late_detach = True
                                else:
                                    instrumented_pids.add(cpid)
                                    child_sessions.append((csess, cscript))
                            if late_detach:
                                _bounded(lambda s=csess: s.detach(), _DETACH_TIMEOUT_SEC, f"child-late-detach-{cpid}")
                                return
                            with events_lock:
                                DYN.append_event(
                                    events,
                                    {"hook": "_util", "ts": 0, "data": {
                                        "event": "child_attached",
                                        "pid": cpid,
                                        "identifier": c_ident,
                                        "origin": c_origin,
                                    }},
                                    # already holding events_lock: a second acquire would self-deadlock
                                lock=None, counters=event_counters, caps=event_caps,
                                )
                        except Exception as exc:
                            # Always resume a suspended child on attach/load failure so the
                            # app cannot deadlock; absence from instrumented_pids preserves
                            # DYN-COVERAGE-GAP reporting.  The resume itself is bounded: a
                            # wedged device queue already failed once, and a second
                            # unbounded call would hang this callback thread too.
                            _bounded(lambda: dev.resume(cpid), _DETACH_TIMEOUT_SEC, f"child-resume-{cpid}")
                            with events_lock:
                                DYN.append_event(
                                    events,
                                    {"hook": "_util", "ts": 0, "data": {
                                        "event": "installer_error",
                                        "cls": f"child_pid_{cpid}",
                                        "msg": C.redact(str(exc)[:160]),
                                    }},
                                    # already holding events_lock: a second acquire would self-deadlock
                                lock=None, counters=event_counters, caps=event_caps,
                                )

                    can_listen = callable(getattr(dev, "on", None))
                    can_gate = callable(getattr(session, "enable_child_gating", None))
                    if not can_listen or not can_gate:
                        missing = []
                        if not can_listen:
                            missing.append("device.on('child-added')")
                        if not can_gate:
                            missing.append("session.enable_child_gating()")
                        child_gating_fallback_reason = f"unsupported by Frida target ({', '.join(missing)})"
                        C.warn(f"child gating unavailable for {package} ({child_gating_fallback_reason}); falling back to process discovery")
                    else:
                        try:
                            dev.on("child-added", _on_child_added)
                            child_added_cb = _on_child_added
                        except Exception as exc:
                            child_gating_fallback_reason = f"child-added listener failed: {C.redact(str(exc)[:120])}"
                            C.warn(f"could not attach child-added handler for {package}: {exc}; falling back to process discovery")
                            child_added_cb = None
                        if child_added_cb is not None:
                            try:
                                session.enable_child_gating()
                                child_gating_active = True
                                C.log(f"enabled Frida child gating for {package}")
                            except Exception as exc:
                                child_gating_fallback_reason = f"enable_child_gating failed: {C.redact(str(exc)[:120])}"
                                C.warn(f"enable_child_gating failed for {package}: {exc}; falling back to process discovery")
                                if callable(getattr(dev, "off", None)):
                                    try:
                                        dev.off("child-added", child_added_cb)
                                    except Exception:
                                        pass
                                child_added_cb = None

                def _load_agent():
                    script_l = session.create_script(js)
                    script_l.on("message", DYN._events_to(events, lock=events_lock,
                                                          counters=event_counters,
                                                          caps=event_caps))
                    script_l.load()
                    return script_l

                load_ok, load_val = _bounded(_load_agent, _SPAWN_TIMEOUT_SEC, f"agent-load-{package}")
                if not load_ok or isinstance(load_val, BaseException):
                    if isinstance(load_val, BaseException):
                        raise load_val
                    raise RuntimeError(f"agent load did not return within {_SPAWN_TIMEOUT_SEC:g}s")
                # Keep a strong reference to the loaded Script for the entire
                # observation window so Python's cyclic GC cannot collect it.
                script = load_val  # noqa: F841
                # The agent loaded: only now does the main pid count as
                # instrumented.  Accounting before this point would record a
                # failed agent as measured coverage.
                if spawned_pid is not None:
                    with child_lock:
                        instrumented_pids.add(spawned_pid)
                runtime_state["agent_loaded"] = True
                if not attach:
                    res_ok, res_val = _bounded(
                        lambda: dev.resume(pid), _SPAWN_TIMEOUT_SEC, f"resume-{pid}"
                    )
                    if not res_ok or isinstance(res_val, BaseException):
                        if isinstance(res_val, BaseException):
                            raise res_val
                        raise RuntimeError(
                            f"resume did not return within {_SPAWN_TIMEOUT_SEC:g}s"
                        )
                    spawn_resumed = True
                    # Deliver the launch intent if the activity was not started during spawn
                    DYN._launch_app(serial, package, activity)
                else:
                    resume_pid = raw_attach_pid if raw_attach_pid is not None else pid
                    if resume_pid is not None and callable(getattr(attach_dev, "resume", None)):
                        _bounded(
                            lambda: attach_dev.resume(resume_pid),
                            _DETACH_TIMEOUT_SEC,
                            f"attach-resume-{resume_pid}",
                        )

                for _ in range(90):
                    time.sleep(1)
                    probe = D.adb("-s", serial, "shell", "pidof",
                                  shlex.quote(package), timeout=30)
                    if probe.stdout.strip():
                        pids = _record_pidof_tokens(probe.stdout)
                        if pids:
                            pid = pids[0]
                            if attach and pid > 0:
                                with child_lock:
                                    instrumented_pids.add(pid)
                        break
                else:
                    C.warn(f"{package} never appeared; hooks may not have fired")

                discovered_after_launch = DYN._discover_target_processes(serial, package)
                with child_lock:
                    DYN._merge_discovered_processes(observed_processes, discovered_after_launch)
                C.log(f"instrumented pid {pid} - exercising {package}")
                # Per-target wait: an interrupt on one target must not zero the
                # requested duration for the remaining targets.
                wait = duration
                interactive_prompt = False
                if wait is None:
                    stdin = sys.__stdin__
                    try:
                        if not (stdin and stdin.isatty()):
                            wait = 60
                        else:
                            interactive_prompt = True
                    except Exception:
                        wait = 60
                try:
                    window_start = time.monotonic()
                    if effective_exercise != "none":
                        # Allow 07_ipc's deferred (2.5s) component enumeration to
                        # install activity/receiver hooks before driving secondary targets.
                        if wait is None or wait > 0:
                            settle = 2.6 if wait is None else min(2.6, float(wait))
                            if settle > 0:
                                time.sleep(settle)
                        if wait is not None and wait > 0:
                            ex_deadline = window_start + float(wait)
                        elif wait is None:
                            # Interactive TTY session: cap automated pre-prompt exercising
                            # so the analyst prompt is never delayed indefinitely.
                            ex_deadline = window_start + DYN.INTERACTIVE_EXERCISE_TIMEOUT_SEC
                        else:
                            ex_deadline = None
                        ex_delay = 0.0 if wait == 0 else 0.35
                        C.log(f"running automated exerciser ({effective_exercise}) for {package}")
                        exercise_cov = DYN._exercise_target(
                            serial,
                            base,
                            inv,
                            package,
                            activity,
                            mode=effective_exercise,
                            clear_data=clear_data,
                            cfg=c,
                            deadline=ex_deadline,
                            step_delay=ex_delay,
                        )
                        discovered_after_ex = DYN._discover_target_processes(serial, package)
                        with child_lock:
                            DYN._merge_discovered_processes(observed_processes, discovered_after_ex)
                        if interactive_prompt:
                            input("press Enter when finished with the app (or Ctrl-C to abort): ")
                        elif wait:
                            if wait > 1800:
                                C.warn(f"observation window is {wait}s; observing for the full requested duration")
                            remaining = float(wait) - (time.monotonic() - window_start)
                            if remaining > 0:
                                time.sleep(remaining)
                    else:
                        if interactive_prompt:
                            input("press Enter when finished with the app (or Ctrl-C to abort): ")
                        elif wait:
                            if wait > 1800:
                                C.warn(f"observation window is {wait}s; observing for the full requested duration")
                            time.sleep(wait)
                except (EOFError, KeyboardInterrupt):
                    # Ctrl-C during the observation window must still detach and write
                    # the collected events/findings, not discard them.
                    C.warn("interrupted, detaching")
                discovered_pre_detach = DYN._discover_target_processes(serial, package)
                with child_lock:
                    DYN._merge_discovered_processes(observed_processes, discovered_pre_detach)
                if child_added_cb is not None and callable(getattr(dev, "off", None)):
                    # Bounded like every other frida call: detaching must never
                    # cost the run its evidence, even on a wedged device.
                    _bounded(lambda: dev.off("child-added", child_added_cb), _DETACH_TIMEOUT_SEC, "child-added-off")
                with child_lock:
                    detaching = True
                    child_snap = list(child_sessions)
                for csess, _cscript in child_snap:
                    finished, value = _bounded(
                        lambda s=csess: s.detach(), _DETACH_TIMEOUT_SEC, "child-detach"
                    )
                    if isinstance(value, BaseException):
                        C.warn(f"child session detach failed: {value}")
                    elif not finished:
                        C.warn("child session detach timed out; saving results anyway")
                try:
                    finished, value = _bounded(session.detach, _DETACH_TIMEOUT_SEC, "detach")
                    if not finished:
                        # A detached-but-unanswered session still has its events
                        # collected in memory, so the run keeps its evidence.
                        C.warn(f"{package}: session detach timed out; saving results anyway")
                    elif isinstance(value, KeyboardInterrupt):
                        C.warn("interrupted during detach; saving results")
                    elif isinstance(value, BaseException):
                        pass
                    else:
                        main_detached = True
                except KeyboardInterrupt:
                    C.warn("interrupted during detach; saving results")
                except Exception:
                    pass
                cleanup_done = True

                summary = _save_events()
                if summary:
                    if summary.get("partial"):
                        # persistence was degraded: findings.json or
                        # observations.json could not be written cleanly, so the
                        # stage must be recorded as an error in the manifest.
                        C.err(f"{package}: dynamic results were only partially persisted")
                        target_failures[str(orig_apk)] = (
                            f"{package}: dynamic results were only partially persisted"
                        )
                        failed = True
                    total_ev = sum(summary["counts"].values())
                    C.ok(f"{package}: {len(summary['findings'])} dynamic finding(s), {total_ev} hook events")
                else:
                    C.err(f"{package}: no events could be persisted")
                    target_failures[str(orig_apk)] = f"{package}: no dynamic events could be persisted"
                    failed = True
                if via_proxy and not use_mitmproxy:
                    # The Boolean result is load-bearing: an aborted export
                    # must be recorded as a proxy/export error, never read
                    # back as "no traffic found" evidence for this target.
                    zap_export_ok = False
                    try:
                        zap_export_ok = Z.export_capture(
                            zap_capture, outdir / "zap", cfg=c,
                            base=base,
                            listener_verified=True,
                            proxy_applied=proxy_applied,
                        )
                    except Exception as exc:
                        C.err(f"{package}: ZAP passive export failed: {C.redact(str(exc))[:160]}")
                    if zap_export_ok:
                        # A successful export can still cover its alert
                        # surface only in part (truncated pagination or an
                        # aborted fetch): the persisted artefact self-declares
                        # that, and the marker must agree with it — "ok" would
                        # read as complete proxy evidence.
                        incompleteness = Z.capture_export_incomplete_reason(
                            outdir / "zap" / "zap_passive.json")
                        if incompleteness:
                            C.record_stage_status(
                                base, "zap", "partial",
                                reason=incompleteness,
                                artefacts=["dynamic/zap/zap_passive.json"],
                                cfg=c,
                            )
                        else:
                            C.record_stage_status(
                                base, "zap", "ok",
                                artefacts=["dynamic/zap/zap_passive.json"],
                                cfg=c,
                            )
                    else:
                        C.err(f"{package}: ZAP passive export failed; no proxy "
                              "evidence was persisted for this target")
                        C.record_stage_status(
                            base, "zap", "error",
                            reason="passive proxy export failed; no ZAP artefact was written",
                            cfg=c,
                        )
                    # Persist the export outcome into this target's runtime
                    # state: a requested proxy whose export failed is a proxy
                    # error, never "no traffic" coverage.
                    proxy_view = _proxy_runtime_view()
                    if proxy_view is not None:
                        proxy_view["exported"] = bool(zap_export_ok)
                        if not zap_export_ok:
                            proxy_view.setdefault(
                                "error", "passive proxy export failed; no ZAP artefact was written")
                        _stamp_runtime_proxy(outdir, proxy_view)
                dyn_completed = True
            except KeyboardInterrupt:
                # A Ctrl-C outside the guarded sections stops the whole stage, but
                # never without the evidence and the cleanup below.
                C.warn(f"interrupted during {package}; saving results")
                _guarantee_cleanup()
                _save_events()
                raise
            except Exception as exc:
                # A per-target instrumentation failure (frida refused the attach,
                # an agent crash, a broken hook script) keeps its evidence, its
                # cleanup and its log line, and the remaining targets still run:
                # one uncooperative APK must not discard the whole batch.
                C.err(f"{package}: instrumentation failed: {C.redact(str(exc))}")
                _guarantee_cleanup()
                _save_events()
                target_failures[str(orig_apk)] = (
                    f"{package}: instrumentation failed: {C.redact(str(exc))}"
                )
                failed = True
            finally:
                if mitm_handle is not None and mitm_mod is not None:
                    mitm_exported = False
                    mitm_failure = ""
                    if dyn_completed:
                        try:
                            mitm_doc = mitm_mod.finish_live_proxy(
                                mitm_handle,
                                apk_path=orig_apk,
                                workdir=base,
                                package=package,
                                cfg=c,
                                persist=True,
                            )
                            mitm_exported = mitm_doc is not None
                            if mitm_doc is not None:
                                C.record_stage_status(
                                    base,
                                    "mitmproxy",
                                    "ok",
                                    artefacts=[mitm_mod.ARTEFACT_NAME],
                                    cfg=c,
                                )
                            else:
                                mitm_failure = "mitmproxy finish produced no artefact"
                        except Exception as mexc:
                            mitm_failure = C.redact(str(mexc)) or "mitmproxy finish failed"
                            C.warn(f"mitmproxy finish failed: {mexc}")
                            mitm_mod.abort_live_proxy(mitm_handle)
                            C.record_stage_status(
                                base,
                                "mitmproxy",
                                "error",
                                reason=mitm_failure,
                                cfg=c,
                            )
                    else:
                        mitm_failure = "aborted due to dynamic instrumentation failure or interrupt"
                        mitm_mod.abort_live_proxy(mitm_handle)
                        C.record_stage_status(
                            base,
                            "mitmproxy",
                            "error",
                            reason=mitm_failure,
                            cfg=c,
                        )
                    proxy_view = _proxy_runtime_view()
                    if proxy_view is not None:
                        proxy_view["exported"] = mitm_exported
                        if not mitm_exported:
                            proxy_view.setdefault("error", mitm_failure)
                        _stamp_runtime_proxy(outdir, proxy_view)
                    mitm_handle = None
                if not cleanup_done:
                    # Last-resort guarantee for paths that reached neither the
                    # success teardown nor an except handler (e.g. a failure
                    # between them): the idempotent cleanup detaches every
                    # session and resumes a suspended spawn, so no path can
                    # leave the app frozen under a live session.
                    _guarantee_cleanup()
                if remote_cleanup is not None:
                    r_mgr, r_addr = remote_cleanup
                    try:
                        if callable(getattr(r_mgr, "remove_remote_device", None)):
                            r_mgr.remove_remote_device(r_addr)
                    except Exception:
                        pass
                if gadget_forward_port is not None:
                    try:
                        D.adb("-s", serial, "forward", "--remove", f"tcp:{gadget_forward_port}", timeout=15)
                    except Exception:
                        pass
                # Whatever ended this target - success, interrupt or crash - the
                # audited app must not stay installed if it was present on device,
                # unless --no-clear / clear_data=False requested preserving state.
                if (was_installed or installed_here) and bool(c.get("dynamic.uninstall_after", True)):
                    if not clear_data:
                        C.log(f"keeping {package} installed to preserve app data (--no-clear)")
                    elif not D.uninstall(serial, package):
                        C.warn(f"{package} could not be removed from the device")
    # Single proxy cleanup for every exit path (success, interrupt, crash,
    # frida.get_device failure, or a target skipped before instrumentation):
    # restore any prior http_proxy or clear it if none existed.
    finally:
        if proxy_applied:
            Z.restore_proxy_on_device(serial, prev_proxy)
    if failed:
        # Declared failure: name every target the stage could not complete so
        # the batch orchestrator can attribute the failure exactly instead of
        # trusting the fresh findings.json a crashed run also persists.
        raise C.StageFailure(
            f"dynamic analysis failed for {len(target_failures)} target(s)",
            failures=target_failures,
            rc=1,
        )
    return 0
