"""iOS Frida runtime hook loader and session runner.

Event translation (payload -> finding / arbitration observation) lives in the
leaf module ``lib.ios.events``, which registers itself with
``lib.dynamic.common`` as the platform provider; that is what keeps the iOS
driver out of the Android dynamic package's import graph.
"""
from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .. import common as C
from ..dynamic import common as DYN_COMMON
from . import ipa as IPA

IOS_HOOK_DIR = Path(__file__).resolve().parents[2] / "frida" / "ios"

IOS_DEFAULT_HOOKS: list[str] = [
    "01_keychain",
    "02_network_ios",
    "03_ssl_ios",
    "04_auth_ios",
    "05_webview_ios",
    "06_privacy_ios",
]

_SPAWN_TIMEOUT_SEC = 30.0
_ATTACH_TIMEOUT_SEC = 30.0
_LOAD_TIMEOUT_SEC = 30.0
_RESUME_TIMEOUT_SEC = 30.0
_DETACH_TIMEOUT_SEC = 15.0


def _bounded(label: str, fn, timeout: float) -> Any:
    """Run a blocking Frida call in a daemon thread with a bounded timeout.

    Frida's Python binding serialises calls on one device dispatcher, so a
    wedged call hangs every subsequent operation including detach/persist.
    When ``fn`` does not return within ``timeout`` seconds the daemon thread
    is abandoned and ``TimeoutError`` is raised so the caller can degrade,
    run bounded teardown, and persist collected evidence.
    """
    box: dict[str, Any] = {}

    def _worker() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - handed back, never raised here
            box["exc"] = exc

    safe_label = C.redact(label)
    t = threading.Thread(target=_worker, name=f"secaudit-ios-{safe_label}", daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        msg = f"frida call '{safe_label}' did not return within {timeout:g}s"
        C.warn(f"{msg}; abandoning it")
        raise TimeoutError(msg)
    if "exc" in box:
        raise box["exc"]
    return box.get("value")


def _find_objc_bridge() -> Path | None:
    try:
        import frida_tools  # type: ignore
        p = Path(frida_tools.__file__).resolve().parent / "bridges" / "objc.js"
        if p.is_file():
            return p
    except Exception:
        pass
    return None


def load_ios_scripts(
    hooks: list[str] | None = None,
    opts: dict[str, Any] | None = None,
    *,
    include_objc_bridge: bool = True,
    custom: list[dict[str, Any]] | None = None,
) -> tuple[str, list[str]]:
    """Assemble the iOS Frida JS payload in bootstrap order.

    ``custom`` carries records from ``DYN_COMMON.resolve_custom_hooks``
    (validated, already-read operator scripts); they are appended after every
    built-in hook and always before the ``__boot()`` bootstrap, so a custom
    script sees the same ``_util_ios``/``__SEC``/ObjC-bridge environment the
    built-ins do and can never reorder the bootstrap.
    """
    hooks = IOS_DEFAULT_HOOKS if hooks is None else hooks
    parts: list[str] = []
    loaded: list[str] = []

    util = IOS_HOOK_DIR / "_util_ios.js"
    if util.exists():
        parts.append(util.read_text(encoding="utf-8"))

    parts.append(
        "globalThis.__SEC = "
        + json.dumps(opts or {})
        + ";\nfunction __opts() { return (typeof globalThis.__SEC === 'object' && globalThis.__SEC) || {}; }"
    )

    if include_objc_bridge:
        objc_bridge = _find_objc_bridge()
        if objc_bridge is not None:
            try:
                parts.append(
                    "// --- frida-objc-bridge ---\n"
                    + objc_bridge.read_text(encoding="utf-8")
                )
                loaded.append("objc-bridge")
            except OSError as exc:
                C.warn(f"could not read ObjC bridge ({objc_bridge}): {exc}")

    builtin_paths: set[str] = set()
    # The bootstrap utility is part of the built-in payload even though it is
    # not a hook *name*: re-evaluating it as a "custom" hook would reset its
    # top-level state mid-bundle.
    util_p = IOS_HOOK_DIR / "_util_ios.js"
    if util_p.exists():
        try:
            builtin_paths.add(str(util_p.resolve()))
        except OSError:
            pass
    for h in hooks:
        hp = IOS_HOOK_DIR / f"{h}.js"
        if hp.exists():
            parts.append(f"// --- {h} ---\n" + hp.read_text(encoding="utf-8"))
            loaded.append(h)
            try:
                builtin_paths.add(str(hp.resolve()))
            except OSError:
                pass

    for rec in custom or []:
        if not isinstance(rec, dict) or not str(rec.get("content") or ""):
            continue
        if str(rec.get("path") or "") in builtin_paths:
            C.info(f"custom iOS hook {rec.get('name')} is already a built-in hook; skipped")
            continue
        parts.append(f"// --- custom: {rec.get('name')} ---\n" + str(rec["content"]))
        loaded.append(f"custom:{rec.get('name')}")

    parts.append(
        "// --- bootstrap (must run last) ---\n"
        "try { __boot(); } catch (e) { send({hook:'_util', data:{event:'boot_error', msg:String(e)}}); }"
    )
    return "\n\n".join(parts), loaded


def _acquire_ios_device(frida_mod, *, attach: bool = False):
    """Acquire a USB iOS device, or fall back to an enumerated local/remote Frida target."""
    try:
        return frida_mod.get_usb_device(timeout=10)
    except Exception as usb_exc:
        try:
            mgr = frida_mod.get_device_manager()
            devs = mgr.enumerate_devices() if mgr is not None else None
        except Exception:
            devs = None
        if isinstance(devs, (list, tuple)):
            for want_type in (("usb", "remote", "local") if attach else ("usb", "remote")):
                for d in devs:
                    if str(getattr(d, "type", "")).lower() == want_type:
                        return d
            if not attach:
                for d in devs:
                    if str(getattr(d, "type", "")).lower() == "local":
                        try:
                            procs = d.enumerate_processes()
                            if isinstance(procs, (list, tuple)) and any(
                                str(getattr(p, "name", "") or "").lower() == "gadget"
                                for p in procs
                            ):
                                return d
                        except Exception:
                            pass
        raise C.StageUnavailable(f"no USB iOS device / Frida Gadget available: {usb_exc}") from usb_exc


def _resolve_attach_pid(
    dev,
    *,
    bundle_id: str,
    app_name: str = "",
    executable: str = "",
) -> int | None:
    """Resolve an already-running process PID by bundle ID, app/binary name, or Frida ``Gadget``."""
    try:
        procs = _bounded("enumerate-processes", dev.enumerate_processes, _ATTACH_TIMEOUT_SEC)
    except TimeoutError:
        raise
    except Exception:
        return None
    if not isinstance(procs, (list, tuple)):
        return None

    # 1. Exact bundle identifier match via process parameters when Frida exposes it
    for proc in procs:
        params = getattr(proc, "parameters", None)
        ident = (
            params.get("identifier")
            if isinstance(params, dict)
            else getattr(proc, "identifier", None)
        )
        if ident and str(ident).strip() == bundle_id:
            return int(proc.pid)

    candidates = [
        c.strip()
        for c in (
            executable,
            app_name,
            bundle_id,
            bundle_id.rsplit(".", 1)[-1] if "." in bundle_id else "",
        )
        if c and c.strip()
    ]
    # 2. Exact process name match
    for cand in candidates:
        for proc in procs:
            if str(getattr(proc, "name", "") or "").strip() == cand:
                return int(proc.pid)
    # 3. Case-insensitive process name match
    lower_cands = [c.lower() for c in candidates]
    for cand_l in lower_cands:
        for proc in procs:
            if str(getattr(proc, "name", "") or "").strip().lower() == cand_l:
                return int(proc.pid)
    # 4. Non-jailbroken Frida-Gadget embedded builds expose process name "Gadget"
    for proc in procs:
        if str(getattr(proc, "name", "") or "").strip().lower() == "gadget":
            return int(proc.pid)
    return None


def run_ios_dynamic(
    ipas: list[Path],
    pkg: str | None = None,
    duration: int | None = None,
    opts: dict[str, Any] | None = None,
    cfg: C.Config | dict | None = None,
    *,
    attach: bool = False,
    via_proxy: bool = False,
    proxy_engine: str = "zap",
    custom_hooks: list[str] | None = None,
) -> int:
    """Attach Frida iOS hooks to USB/Simulator iOS device or Frida-Gadget and persist findings.

    ``via_proxy``/``proxy_engine`` are accepted for CLI symmetry with the
    Android driver but there is no iOS passive-proxy implementation yet: the
    request is warned about and recorded as requested-but-not-applied in the
    persisted runtime state, never silently discarded.
    """
    import frida  # type: ignore

    c = C.as_config(cfg)
    if not ipas and not pkg:
        C.warn("no IPAs or --pkg provided for iOS dynamic run")
        return 1

    # Custom hooks are validated before any device work: an unsafe or unusable
    # script must fail the stage fast (StageUnavailable -> not_run) instead of
    # starting a session the operator believes carries their instrumentation.
    custom_records = DYN_COMMON.resolve_custom_hooks(custom_hooks, cfg=c)
    if custom_records:
        C.log("custom iOS hooks: " + ", ".join(str(r.get("name") or "") for r in custom_records))
    use_attach = bool(attach or (opts or {}).get("attach"))
    if via_proxy:
        C.warn(
            "the iOS dynamic stage has no passive proxy implementation yet; "
            f"--proxy (engine {str(proxy_engine or 'zap')!r}) is recorded as "
            "requested but not applied for this run"
        )
    dev = _acquire_ios_device(frida, attach=use_attach)

    targets_list: list[tuple[Path | None, str, str, str]] = []
    if ipas:
        for ipa_p in ipas:
            wd = C.workdir_for(ipa_p, cfg=c)
            _raw_inv = C.read_json(wd / "inventory.json")
            inv = _raw_inv if isinstance(_raw_inv, dict) else {}
            bid = pkg or inv.get("bundle_id") or inv.get("package")
            app_name = str(inv.get("app_name") or "")
            executable = str(inv.get("executable") or "")
            if (not bid or not executable) and ipa_p.exists():
                try:
                    plist = IPA.inspect_ipa(ipa_p)["info_plist"]
                    bid = bid or str(plist.get("CFBundleIdentifier") or "")
                    app_name = app_name or str(plist.get("CFBundleDisplayName") or plist.get("CFBundleName") or "")
                    executable = executable or str(plist.get("CFBundleExecutable") or "")
                except Exception:
                    bid = bid or ""
            bid = bid or C.slugify(ipa_p.stem)
            targets_list.append((ipa_p, bid, app_name, executable))
    else:
        if not pkg:
            C.warn("no IPAs or --pkg provided for iOS dynamic run")
            return 1
        targets_list.append((None, pkg, "", ""))

    script_opts = {k: v for k, v in (opts or {}).items() if k != "attach"} or None
    js, hooks = load_ios_scripts(opts=script_opts, custom=custom_records)
    C.log(f"loaded iOS hooks: {', '.join(hooks)}")

    failed = False
    # Per-target failures, keyed by the target path the stage was handed (the
    # bundle id for a --pkg-only run): the explicit StageFailure signal the
    # batch orchestrator prefers over guessing from artefact state
    # (findings.json is persisted even for a crashed run).
    target_failures: dict[str, str] = {}
    for ipa_p, bundle_id, app_name, executable in targets_list:
        slug = C.slugify(bundle_id)
        base = C.workdir_for(ipa_p, cfg=c) if ipa_p is not None else (C.work_dir(cfg=c) / slug)
        outdir = base / "dynamic"
        outdir.mkdir(parents=True, exist_ok=True)
        # The identity block stamped onto the persisted runtime evidence so the
        # report loader can verify these observations belong to this target.
        from .. import assessment_context as AC

        persist_identity = AC.assessment_block(base, apk=ipa_p, cfg=c)
        events: list[dict[str, Any]] = []
        # Same bounded-collection contract as the Android driver: the Frida
        # callback runs on Frida's own thread here too, and a chatty iOS app
        # would otherwise grow this list (and events.json) without limit.
        event_counters: dict[str, Any] = {}
        event_caps = DYN_COMMON.event_caps(c)
        events_lock = threading.Lock()
        # Instrumentation-state record stamped onto findings.json under
        # ``runtime``: an attached session whose agent never loaded (or whose
        # hooks never installed) must not read as a measured run.  The
        # Android-only process/exercise coverage dicts stay absent.
        runtime_state: dict[str, Any] = {
            "attach_requested": True,
            "mode": "attach" if use_attach else "spawn",
            "attached": False,
            "agent_loaded": False,
            # Which TLS hook mode this session ran under (the iOS SSL hooks
            # honour the same unpin opt-in as Android); endpoint and trust
            # evidence keys its controlled-pairing verdicts on this.
            "hook_mode": "unpin" if (opts or {}).get("unpin") else "baseline",
            "process": bundle_id,
        }
        # Provenance of any operator-supplied hook loaded into this session:
        # name, confined path, SHA-256, and size, persisted under findings.json's
        # ``runtime`` block so the consolidated run manifest can carry the same
        # records.
        custom_prov = DYN_COMMON.custom_hook_provenance(custom_records)
        if custom_prov is not None:
            runtime_state["custom_hooks"] = custom_prov
        if via_proxy:
            runtime_state["proxy"] = {
                "requested": True,
                "engine": str(proxy_engine or "zap"),
                "applied": False,
                "exported": False,
                "error": "no passive proxy implementation for iOS; the request was not applied",
            }
        spawned_pid: int | None = None
        resumed = False
        resume_attempted = False
        session: Any = None
        detached = False
        detach_attempted = False

        def _teardown() -> None:
            """Detach the session and resume a suspended spawn (idempotent).

            Runs on the failure paths (before the events are persisted, so the
            runtime record reflects the final device state) and again from the
            finally as the last-resort guarantee.  Once a detach or resume call
            has succeeded, timed out, or been interrupted, it is not retried in
            ``finally`` so a wedged dispatcher cannot stall teardown twice.
            """
            nonlocal detached, detach_attempted, resumed, resume_attempted
            if session is not None and not detached and not detach_attempted:
                try:
                    _bounded(f"detach-{bundle_id}", session.detach, _DETACH_TIMEOUT_SEC)
                    detached = True
                    detach_attempted = True
                except BaseException as td_exc:
                    if isinstance(td_exc, (TimeoutError, KeyboardInterrupt)):
                        detach_attempted = True
                    if isinstance(td_exc, TimeoutError):
                        runtime_state["timed_out"] = True
                        runtime_state.setdefault("error", C.redact(str(td_exc)))
                    if isinstance(td_exc, KeyboardInterrupt):
                        raise
            if spawned_pid is not None and not resumed and not resume_attempted:
                try:
                    _bounded(
                        f"resume-{spawned_pid}",
                        lambda p=spawned_pid: dev.resume(p),
                        _RESUME_TIMEOUT_SEC,
                    )
                    resumed = True
                    resume_attempted = True
                except BaseException as td_exc:
                    if isinstance(td_exc, (TimeoutError, KeyboardInterrupt)):
                        resume_attempted = True
                    if isinstance(td_exc, TimeoutError):
                        runtime_state["timed_out"] = True
                        runtime_state.setdefault("error", C.redact(str(td_exc)))
                    if isinstance(td_exc, KeyboardInterrupt):
                        raise

        def _persist_events() -> dict:
            merged = dict(runtime_state)
            merged.update(DYN_COMMON.hook_runtime_states(events))
            merged["resumed"] = None if spawned_pid is None else resumed
            merged["detached"] = detached
            return DYN_COMMON._persist(
                outdir, events, cfg=c,
                event_counters=event_counters,
                identity=persist_identity,
                runtime_state=merged,
            )

        try:
            if use_attach:
                pid = _resolve_attach_pid(
                    dev, bundle_id=bundle_id, app_name=app_name, executable=executable,
                )
                if pid is None:
                    raise RuntimeError(
                        f"attach failed: no running process matching {bundle_id!r} or 'Gadget'"
                    )
                C.log(f"{bundle_id} (iOS): attaching to running PID {pid}")
                session = _bounded(
                    f"attach-{pid}",
                    lambda p=pid: dev.attach(p),
                    _ATTACH_TIMEOUT_SEC,
                )
            else:
                try:
                    pid = _bounded(
                        f"spawn-{bundle_id}",
                        lambda b=bundle_id: dev.spawn([b]),
                        _SPAWN_TIMEOUT_SEC,
                    )
                    spawned_pid = pid
                except TimeoutError:
                    raise
                except Exception as spawn_exc:
                    pid = _resolve_attach_pid(
                        dev, bundle_id=bundle_id, app_name=app_name, executable=executable,
                    )
                    if pid is None:
                        raise
                    C.info(
                        f"{bundle_id} (iOS): spawn failed ({C.redact(str(spawn_exc))}); "
                        f"attached to running PID {pid}"
                    )
                    session = _bounded(
                        f"attach-{pid}",
                        lambda p=pid: dev.attach(p),
                        _ATTACH_TIMEOUT_SEC,
                    )
                else:
                    try:
                        session = _bounded(
                            f"attach-{pid}",
                            lambda p=pid: dev.attach(p),
                            _ATTACH_TIMEOUT_SEC,
                        )
                    except TimeoutError:
                        raise
                    except Exception as attach_exc:
                        # Resume freshly spawned suspended PID before attempting attach fallback.
                        try:
                            _bounded(
                                f"resume-{spawned_pid}",
                                lambda p=spawned_pid: dev.resume(p),
                                _RESUME_TIMEOUT_SEC,
                            )
                            resumed = True
                            resume_attempted = True
                        except KeyboardInterrupt:
                            resume_attempted = True
                            raise
                        except TimeoutError as r_exc:
                            resume_attempted = True
                            runtime_state["timed_out"] = True
                            runtime_state.setdefault("error", C.redact(str(r_exc)))
                            raise
                        except Exception:
                            pass
                        pid = _resolve_attach_pid(
                            dev, bundle_id=bundle_id, app_name=app_name, executable=executable,
                        )
                        if pid is None:
                            raise
                        C.info(
                            f"{bundle_id} (iOS): attach after spawn failed ({C.redact(str(attach_exc))}); "
                            f"attached to running PID {pid}"
                        )
                        session = _bounded(
                            f"attach-{pid}",
                            lambda p=pid: dev.attach(p),
                            _ATTACH_TIMEOUT_SEC,
                        )
            runtime_state["attached"] = session is not None
            # Observed process identity for endpoint evidence (stamped only
            # once a session exists, never from a failed attach/spawn).
            runtime_state["pid"] = int(pid) if pid else None

            script = _bounded(
                f"create-script-{bundle_id}",
                lambda s=session, code=js: s.create_script(code),
                _LOAD_TIMEOUT_SEC,
            )
            script.on("message", DYN_COMMON._events_to(
                events, lock=events_lock, counters=event_counters, caps=event_caps,
            ))
            _bounded(f"load-{bundle_id}", script.load, _LOAD_TIMEOUT_SEC)
            runtime_state["agent_loaded"] = True
            if spawned_pid is not None and not resumed:
                try:
                    _bounded(
                        f"resume-{spawned_pid}",
                        lambda p=spawned_pid: dev.resume(p),
                        _RESUME_TIMEOUT_SEC,
                    )
                    resumed = True
                    resume_attempted = True
                except KeyboardInterrupt:
                    resume_attempted = True
                    raise
                except TimeoutError:
                    resume_attempted = True
                    raise

            wait = duration
            if wait is None:
                stdin = sys.__stdin__
                try:
                    if not (stdin and stdin.isatty()):
                        wait = 60
                    else:
                        input("press Enter when finished with the app (or Ctrl-C to abort): ")
                except (EOFError, KeyboardInterrupt):
                    C.warn("interrupted, detaching")
                    wait = 0
            try:
                if wait:
                    if wait > 1800:
                        C.warn(f"observation window is {wait}s; observing for the full requested duration")
                    time.sleep(wait)
            except KeyboardInterrupt:
                C.warn("interrupted, detaching")
            detach_error: str | None = None
            try:
                _bounded(f"detach-{bundle_id}", session.detach, _DETACH_TIMEOUT_SEC)
                detached = True
                detach_attempted = True
            except KeyboardInterrupt:
                detach_attempted = True
                raise
            except TimeoutError as d_exc:
                detach_attempted = True
                detach_error = C.redact(str(d_exc))
                runtime_state["timed_out"] = True
                runtime_state["error"] = detach_error
                C.err(f"{bundle_id} (iOS): {detach_error}")
            except Exception:
                pass
            summary = _persist_events()
            tkey = str(ipa_p) if ipa_p is not None else bundle_id
            fail_parts: list[str] = []
            if detach_error:
                fail_parts.append(detach_error)
            if summary.get("partial"):
                C.err(f"{bundle_id} (iOS): dynamic results were only partially persisted")
                fail_parts.append("dynamic results were only partially persisted")
            if fail_parts:
                target_failures[tkey] = f"{bundle_id} (iOS): {'; '.join(fail_parts)}"
                failed = True
            else:
                C.ok(f"{bundle_id} (iOS): {len(summary['findings'])} dynamic finding(s)")
        except KeyboardInterrupt:
            # A Ctrl-C outside the guarded sections stops the run, but never
            # without the collected evidence and the teardown below.
            C.warn(f"{bundle_id} (iOS): interrupted; saving results")
            _teardown()
            try:
                _persist_events()
            except Exception:
                pass
            raise
        except Exception as exc:
            # A per-target instrumentation failure keeps its evidence, its
            # cleanup and its log line, and the remaining targets still run.
            redacted_exc = C.redact(str(exc))
            if isinstance(exc, TimeoutError):
                runtime_state["timed_out"] = True
            runtime_state["error"] = redacted_exc
            C.err(f"{bundle_id} (iOS): instrumentation failed: {redacted_exc}")
            _teardown()
            _persist_events()
            target_failures[str(ipa_p) if ipa_p is not None else bundle_id] = (
                f"{bundle_id} (iOS): instrumentation failed: {redacted_exc}"
            )
            failed = True
        finally:
            # Guaranteed teardown whether the run succeeded, was interrupted,
            # or failed after a successful script load: the session is always
            # detached and a still-suspended spawn is always resumed, so no
            # failure path can leave the app frozen under a live session.
            _teardown()
    if failed:
        # Declared failure: name every target the stage could not complete so
        # the batch orchestrator can attribute the failure exactly instead of
        # trusting the fresh findings.json a crashed run also persists.
        raise C.StageFailure(
            f"iOS dynamic analysis failed for {len(target_failures)} target(s)",
            failures=target_failures,
            rc=1,
        )
    return 0
