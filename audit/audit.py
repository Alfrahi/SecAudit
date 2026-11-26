#!/usr/bin/env python3
"""SecAudit - Android app security audit toolkit (defensive, client-side).

Usage:
  audit preflight                     # verify tools, device, MobSF, ZAP
  audit inventory [--apk X]           # APK metadata + signer info
  audit static    [--apk X] [--no-decompile]  # apktool + jadx + rule scan
  audit sca       [--apk X]           # dependency-check (CVE)
  audit mobsf     start|stop|status   # manage the local MobSF container
  audit mobsf     [--apk X]           # MobSF static analysis via API
  audit start     {mobsf,zap}         # alias for `<service> start`
  audit dynamic   [--apk X] [--pkg P] [--duration N]
              [--spoof] [--hide-root] [--unpin] [--proxy]
  audit zap start                     # start passive ZAP daemon
  audit zap export [--out DIR] [--apk X]   # export passive alerts
  audit report    [--apk X] [--fail-on SEV]   # render reports
  audit clean     [--apk X] [--yes]   # drop intermediate work/ artefacts
  audit all       [--apk X] [--skip X ...] [--no-decompile]
              [--with-dynamic] [--duration N] [--proxy]
              [--spoof] [--hide-root] [--unpin]

Every command accepts --config / --work-dir / --reports-dir; without --apk it
targets every apks/*.apk (sorted).  Full reference: audit/README.md.

Scope guard: no module in this toolkit sends active traffic to any
third-party service.  ZAP runs passive-only, and dynamic testing targets
apps installed on local devices with accounts owned by the operator.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lib import common as C  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    common_p = argparse.ArgumentParser(add_help=False)
    common_p.add_argument("--config", help="path to config.json", default=None)
    common_p.add_argument("--work-dir", help="override work directory path", default=None)
    common_p.add_argument("--reports-dir", help="override reports directory path", default=None)
    common_p.add_argument("--strict", action="store_true", help="exit with status 2 if any stage cannot run")

    p = argparse.ArgumentParser(
        prog="audit",
        description="Android app security audit toolkit",
        parents=[common_p],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples (run via ./sec-audit <command>):\n"
            "  ./sec-audit preflight                             # verify tools, device, MobSF, ZAP\n"
            "  ./sec-audit static --apk apks/app.apk             # run static analysis on one APK\n"
            "  ./sec-audit dynamic --apk apks/app.apk --duration 60 --unpin\n"
            "                                                    # 60s Frida session with TLS unpinning\n"
            "  ./sec-audit all --skip mobsf --skip sca           # pipeline skipping MobSF and SCA\n"
            "  ./sec-audit report --format sarif --fail-on high  # SARIF report, gate on high+\n"
            "  ./sec-audit all -j 4                              # audit up to 4 APKs in parallel\n"
            "  ./sec-audit clean --yes                           # reclaim work/ intermediates\n"
        ),
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, help_text, apk=False, pkg=False):
        s = sub.add_parser(name, help=help_text, parents=[common_p])
        if apk:
            s.add_argument("--apk", help="APK path (default: every APK in apks/)")
        if pkg:
            # Only dynamic consumes the package override; other apk stages
            # resolve the package from the APK itself.
            s.add_argument("--pkg", help="package name override (dynamic only)")
        return s

    add("preflight", "verify environment (tools, device, MobSF, ZAP)")
    add("inventory", "APK metadata + signer certificate", apk=True)
    stat = add("static", "apktool decode + jadx decompile + rule scan", apk=True)
    stat.add_argument("--no-decompile", action="store_true", help="reuse existing jadx output")
    stat.add_argument("--include-sdk-sources", action="store_true", default=None,
                      help="scan third-party SDK sources (tagged origin: sdk)")
    add("sca", "dependency-check known vulnerabilities", apk=True)
    add("apkid", "APKiD packer, obfuscator, and SDK triage (optional subprocess plugin)", apk=True)
    mob = add("mobsf", "MobSF static analysis via REST API", apk=True)
    mob_sub = mob.add_subparsers(dest="mobsf_action", metavar="{start,stop,status}")
    mob_sub.add_parser("start", help="create/start the local MobSF container")
    mob_sub.add_parser("stop", help="stop the MobSF container (keeps it for reuse)")
    mob_sub.add_parser("status", help="show MobSF container and API state")
    dyn = add("dynamic", "Frida runtime instrumentation on device", apk=True, pkg=True)
    dyn.add_argument("--duration", type=int, default=None,
                     help="seconds to observe before detaching (default: prompt)")
    dyn.add_argument("--spoof", action="store_true", help="report physical-device build props")
    dyn.add_argument("--hide-root", action="store_true", help="make root checks report not-rooted")
    dyn.add_argument("--unpin", action="store_true", help="permit TLS trust failures (observe traffic)")
    dyn.add_argument("--proxy", action="store_true",
                     help="mirror emulator traffic through passive ZAP")
    zap = add("zap", "passive web proxy controller")
    zap_sub = zap.add_subparsers(dest="zap_action", metavar="{start,export}")
    zap_sub.add_parser("start", help="start the local ZAP daemon in safe/passive mode")
    zap_export = zap_sub.add_parser("export", help="export passive alerts to JSON")
    zap_export.add_argument("--out", help="output directory (default: auto-attributed <workdir>/dynamic/zap)")
    zap_export.add_argument("--apk",
                            help="attribute alerts to this APK's work directory")
    st = add("start", "start a local service (same as '<service> start')")
    st.add_argument("service", choices=["mobsf", "zap"],
                    help="service to start: mobsf or zap")
    rep = add("report", "render findings reports", apk=True)
    rep.add_argument("--format", choices=["markdown", "json", "sarif", "html"],
                     default="markdown",
                     help="report format: markdown, json, sarif, html (default: markdown)")
    rep.add_argument("--fail-on-coverage", action="store_true",
                     help="exit with status 4 if coverage gate fails")
    rep.add_argument("--coverage-gate", choices=["stage", "control", "test"],
                     default="stage",
                     help="granularity for --fail-on-coverage: stage (default), control, or test")
    rep.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                     default=None,
                     help="exit with status 3 if any finding is at or above this severity")
    rep.add_argument("--fail-on-confidence", choices=["confirmed", "likely", "potential"],
                     default=None,
                     help="minimum confidence required for --fail-on to trigger (default: likely, or potential with --include-potential)")
    rep.add_argument("--include-potential", action="store_true",
                     help="weight potential findings as 1.0 and include them in primary findings")
    allp = add("all", "full pipeline", apk=True, pkg=True)
    allp.add_argument("--format", choices=["markdown", "json", "sarif", "html"],
                      default="markdown",
                      help="report format: markdown, json, sarif, html (default: markdown)")
    allp.add_argument("--fail-on-coverage", action="store_true",
                      help="exit with status 4 if coverage gate fails")
    allp.add_argument("--coverage-gate", choices=["stage", "control", "test"],
                      default="stage",
                      help="granularity for --fail-on-coverage: stage (default), control, or test")
    allp.add_argument("--jobs", "-j", type=int, default=1,
                      help="maximum parallel APK jobs for independent stages (default: 1)")
    allp.add_argument("--skip", action="append", default=[],
                      choices=["inventory", "static", "apkid", "sca", "mobsf", "dynamic", "report"],
                      help="stage to skip (repeatable)")
    allp.add_argument("--no-decompile", action="store_true", help="reuse existing jadx output")
    allp.add_argument("--include-sdk-sources", action="store_true", default=None,
                      help="scan third-party SDK sources in static stage")
    allp.add_argument("--with-dynamic", action="store_true",
                      help="also run the Frida dynamic stage (needs a device)")
    allp.add_argument("--duration", type=int, default=None,
                      help="seconds to observe before detaching with --with-dynamic (default: prompt)")
    allp.add_argument("--proxy", action="store_true",
                      help="with --with-dynamic: mirror emulator traffic through passive ZAP")
    allp.add_argument("--spoof", action="store_true", help="with --with-dynamic: report physical-device build props")
    allp.add_argument("--hide-root", action="store_true", help="with --with-dynamic: make root checks report not-rooted")
    allp.add_argument("--unpin", action="store_true", help="with --with-dynamic: permit TLS trust failures (observe traffic)")
    allp.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                      default=None,
                      help="exit with status 3 if any finding is at or above this severity")
    allp.add_argument("--fail-on-confidence", choices=["confirmed", "likely", "potential"],
                      default=None,
                      help="minimum confidence required for --fail-on to trigger (default: likely, or potential with --include-potential)")
    allp.add_argument("--include-potential", action="store_true",
                      help="weight potential findings as 1.0 and include them in primary findings")
    cl = add("clean", "reclaim disk from intermediate work/ artefacts (keeps JSON)", apk=True)
    cl.add_argument("--yes", "-y", action="store_true",
                    help="skip the confirmation prompt")
    return p


def _validate_cli_args(args) -> None:
    """Validate CLI arguments that argparse cannot check on its own.

    Exits early on invalid paths, unreadable/malformed config files, or
    out-of-range numeric flags, and emits an advisory warning when an
    existing ``--apk`` file does not carry a ``.apk`` suffix.
    """
    apk_arg = getattr(args, "apk", None)
    if apk_arg is not None:
        if not str(apk_arg).strip():
            C.die("--apk requires a non-empty path")
        apk = Path(apk_arg)
        if not apk.exists():
            C.die(f"APK not found: {apk}")
        if apk.is_dir():
            C.die(f"--apk must be a file, not a directory: {apk}")
        if not str(apk).lower().endswith(".apk"):
            C.warn(f"--apk path does not end with .apk: {apk}")
    pkg_arg = getattr(args, "pkg", None)
    if pkg_arg is not None and not str(pkg_arg).strip():
        C.die("--pkg requires a non-empty package name")
    duration = getattr(args, "duration", None)
    if duration is not None and duration < 1:
        C.die("--duration must be at least 1 second")
    jobs = getattr(args, "jobs", None)
    if jobs is not None and jobs < 1:
        C.die("--jobs must be at least 1")
    config_path = getattr(args, "config", None)
    if config_path is not None:
        if not str(config_path).strip():
            C.die("--config requires a non-empty path")
        cfg_file = Path(config_path)
        if not cfg_file.exists():
            C.die(f"configuration file not found: {config_path}")
        if cfg_file.is_dir():
            C.die(f"configuration path must be a file, not a directory: {config_path}")
        try:
            custom_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            C.die(f"cannot read configuration file {config_path}: {exc}")
        if not isinstance(custom_cfg, dict):
            C.die(f"configuration file {config_path} must contain a JSON object, got {type(custom_cfg).__name__}")
    for flag, attr in (("--work-dir", "work_dir"), ("--reports-dir", "reports_dir")):
        dir_val = getattr(args, attr, None)
        if dir_val is not None:
            if not str(dir_val).strip():
                C.die(f"{flag} requires a non-empty path")
            dir_path = Path(dir_val)
            if dir_path.exists() and not dir_path.is_dir():
                C.die(f"{flag} must be a directory, not a file: {dir_val}")


def targets(args) -> list[Path]:
    apk_arg = getattr(args, "apk", None)
    if apk_arg is not None:
        if not str(apk_arg).strip():
            C.die("--apk requires a non-empty path")
        apk = Path(apk_arg)
        if not apk.exists():
            C.die(f"APK not found: {apk}")
        return [apk]
    apks_dir = C.apks_dir()
    if not apks_dir.exists():
        return []
    return sorted(p for p in apks_dir.glob("*.apk") if p.is_file())


def zap_export_target(args, cfg: C.Config | dict | None = None) -> Path:
    """Determine destination directory for ZAP export.

    An explicit --out overrides all other options. If --apk is given,
    alerts are attributed to that application's work directory.
    Otherwise, auto-attributes if exactly one application work directory
    contains a dynamic/ subdirectory. If ambiguous or none exist, exits
    with an error listing candidates.
    """
    if getattr(args, "out", None):
        return Path(args.out)
    apk = getattr(args, "apk", None)
    if apk:
        return C.workdir_for(Path(apk), cfg=cfg) / "dynamic" / "zap"

    work_dir = C.work_dir(cfg=cfg)
    candidates = []
    if work_dir.is_dir():
        for p in sorted(work_dir.iterdir()):
            if p.is_dir() and (p / "dynamic").is_dir():
                candidates.append(p)

    if len(candidates) == 1:
        C.info(f"auto-attributing ZAP alerts to {candidates[0].name}")
        return candidates[0] / "dynamic" / "zap"
    elif len(candidates) > 1:
        names = ", ".join(c.name for c in candidates)
        C.die(f"cannot auto-attribute ZAP export: multiple targets with dynamic runs found ({names}); specify --apk <path> or --out <dir>")
    else:
        C.die("cannot auto-attribute ZAP export: no target with a dynamic run found; specify --apk <path> or --out <dir>")


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    _validate_cli_args(args)
    prior_config = dict(C.CONFIG)
    cfg = C.load_config()
    for k, v in prior_config.items():
        if k not in cfg:
            cfg[k] = v
    if args.config:
        custom_cfg = C.read_json(Path(args.config), {})
        if not isinstance(custom_cfg, dict):
            C.die(f"configuration file {args.config} must contain a JSON object, got {type(custom_cfg).__name__}")
        C._deep_merge(cfg, custom_cfg)
        C.validate_config(cfg)
    if getattr(args, "work_dir", None):
        cfg.setdefault("paths", {})["work"] = args.work_dir
        import os
        os.environ["SECAUDIT_WORK_DIR"] = args.work_dir
    if getattr(args, "reports_dir", None):
        cfg.setdefault("paths", {})["reports"] = args.reports_dir
        import os
        os.environ["SECAUDIT_REPORTS_DIR"] = args.reports_dir
    C.CONFIG = cfg
    C.log(f"SecAudit | command: {args.cmd}")

    apks = list(targets(args))
    # `start <service>`, `mobsf {start,stop,status}` and `zap ...` run without APKs
    service = None
    service_action = "start"
    if args.cmd == "start":
        apks = []
        service = args.service
    elif args.cmd == "zap":
        apks = []
    elif args.cmd == "mobsf" and getattr(args, "mobsf_action", None):
        apks = []
        service = "mobsf"
        service_action = args.mobsf_action
    elif args.cmd == "preflight":
        apks = []

    if args.cmd not in ("preflight", "zap", "clean", "start") and not apks and not service:
        C.warn(f"no APKs found in {C.apks_dir()} - drop .apk files there (or pass --apk)")
        return 1

    # One package override cannot be applied to several targets: each APK has
    # its own package and its own work directory, so --pkg needs a single APK.
    if args.cmd in ("dynamic", "all") and len(apks) > 1 and getattr(args, "pkg", None):
        C.err("--pkg requires a single target: re-run with --apk (or drop --pkg)")
        return 2

    # ---- imports deferred so `preflight` works even with broken modules
    if args.cmd == "preflight":
        from lib import preflight

        return preflight.run(cfg=cfg)

    if service:
        if service == "zap":
            from lib import zap as Z

            try:
                return Z.start()
            except C.StageUnavailable as exc:
                C.err(f"zap: {exc}")
                if getattr(args, "strict", False):
                    return 2
                return 0
        from lib import mobsf as M

        try:
            if service_action == "stop":
                return M.stop()
            if service_action == "status":
                return M.status()
            return M.start()
        except C.StageUnavailable as exc:
            C.err(f"mobsf: {exc}")
            if getattr(args, "strict", False):
                return 2
            return 0

    if args.cmd == "inventory":
        from lib import inventory

        out = []
        for apk in apks:
            try:
                data = inventory.inventory(apk, cfg=cfg)
                out.append(data)
                C.clear_stage_status(C.workdir_for(apk, cfg=cfg), "inventory")
                C.ok(f"{apk.name}: package={data.get('package')} sha256={data.get('sha256', '')[:16]}...")
            except C.StageUnavailable as exc:
                C.err(f"inventory: {exc}")
                C.record_stage_status(C.workdir_for(apk, cfg=cfg), "inventory", "not_run", str(exc))
                if getattr(args, "strict", False):
                    return 2
        return 0

    if args.cmd == "static":
        from lib import static as S

        for apk in apks:
            try:
                res = S.analyse_apk(
                    apk,
                    skip_decompile=getattr(args, "no_decompile", False),
                    include_sdk_sources=getattr(args, "include_sdk_sources", None),
                    cfg=cfg,
                )
                C.clear_stage_status(C.workdir_for(apk), "static")
                C.ok(f"{res['package']}: {res['counts']}")
            except C.StageUnavailable as exc:
                C.err(f"static: {exc}")
                C.record_stage_status(C.workdir_for(apk), "static", "not_run", str(exc))
                if getattr(args, "strict", False):
                    return 2
        return 0

    if args.cmd == "sca":
        from lib import sca

        try:
            rc = sca.run(apks, cfg=cfg)
            for apk in apks:
                C.clear_stage_status(C.workdir_for(apk), "sca")
            return rc
        except C.StageUnavailable as exc:
            C.err(f"sca: {exc}")
            for apk in apks:
                C.record_stage_status(C.workdir_for(apk), "sca", "not_run", str(exc))
            if getattr(args, "strict", False):
                return 2
            return 0

    if args.cmd == "apkid":
        from lib import apkid

        rc = 0
        for apk in apks:
            try:
                res = apkid.scan_apk(apk, cfg=cfg)
                if res.get("status") != "not_run":
                    C.ok(f"{apk.name}: apkid {res.get('counts', {})}")
                else:
                    C.info(f"{apk.name}: apkid disabled by config")
            except C.StageUnavailable as exc:
                C.warn(f"apkid: {exc}")
                if getattr(args, "strict", False):
                    rc = 2
        return rc

    if args.cmd == "mobsf":
        from lib import mobsf as M

        try:
            rc = M.run(apks, cfg=cfg)
            for apk in apks:
                C.clear_stage_status(C.workdir_for(apk), "mobsf")
            return rc
        except C.StageUnavailable as exc:
            C.err(f"mobsf: {exc}")
            for apk in apks:
                C.record_stage_status(C.workdir_for(apk), "mobsf", "not_run", str(exc))
            if getattr(args, "strict", False):
                return 2
            return 0

    if args.cmd == "dynamic":
        from lib import dynamic as D

        opts = {}
        if getattr(args, "spoof", False):
            opts["spoof"] = True
        if getattr(args, "hide_root", False):
            opts["hideRoot"] = True
        if getattr(args, "unpin", False):
            opts["unpin"] = True
        try:
            rc = D.run(apks, pkg=getattr(args, "pkg", None),
                       duration=getattr(args, "duration", None), opts=opts or None,
                       via_proxy=getattr(args, "proxy", False), cfg=cfg)
            for apk in apks:
                C.clear_stage_status(C.workdir_for(apk), "dynamic")
            return rc
        except C.StageUnavailable as exc:
            C.err(f"dynamic: {exc}")
            for apk in apks:
                C.record_stage_status(C.workdir_for(apk), "dynamic", "not_run", str(exc))
            if getattr(args, "strict", False):
                return 2
            return 0

    if args.cmd == "zap":
        from lib import zap as Z

        action = getattr(args, "zap_action", None)
        if action == "start":
            try:
                return Z.start(cfg=cfg)
            except C.StageUnavailable as exc:
                C.err(f"zap: {exc}")
                if getattr(args, "strict", False):
                    return 2
                return 0
        if action == "export":
            out = zap_export_target(args, cfg=cfg)
            if getattr(args, "apk", None):
                C.info(f"attributing passive alerts to {C.workdir_for(Path(args.apk), cfg=cfg)}")
            try:
                return 0 if Z.export(out, cfg=cfg) else 1
            except C.StageUnavailable as exc:
                C.err(f"zap: {exc}")
                if getattr(args, "strict", False):
                    return 2
                return 0
        C.info("usage: audit zap {start|export} [--out DIR] [--apk APK]")
        return 1

    if args.cmd == "clean":
        from lib import clean as CL

        return CL.run(apks, yes=getattr(args, "yes", False), cfg=cfg)

    if args.cmd == "report":
        from lib import report as R

        try:
            return R.run(
                apks,
                fail_on=getattr(args, "fail_on", None),
                fail_on_confidence=getattr(args, "fail_on_confidence", None),
                include_potential=getattr(args, "include_potential", False),
                fail_on_coverage=getattr(args, "fail_on_coverage", False),
                coverage_gate=getattr(args, "coverage_gate", "stage"),
                fmt=getattr(args, "format", "markdown"),
                cfg=cfg,
            )
        except C.StageUnavailable as exc:
            C.err(f"report: {exc}")
            if getattr(args, "strict", False):
                return 2
            return 0

    if args.cmd == "all":
        from lib import apkid, dynamic as D, inventory, mobsf as M, report as R, sca, static as S

        if not getattr(args, "with_dynamic", False):
            C.info("dynamic analysis is not run by `all` "
                   "(needs a device; use `all --with-dynamic` or `dynamic --apk X`)")

        jobs = max(1, getattr(args, "jobs", 1))
        service_lock = threading.Lock()

        def _run_single_apk(apk: Path) -> int | None:
            if "inventory" not in args.skip:
                try:
                    inventory.inventory(apk, cfg=cfg)
                    C.clear_stage_status(C.workdir_for(apk, cfg=cfg), "inventory")
                except C.StageUnavailable as exc:
                    C.err(f"inventory: {exc}")
                    C.record_stage_status(C.workdir_for(apk, cfg=cfg), "inventory", "not_run", str(exc))
                    if getattr(args, "strict", False):
                        return 2
            if "static" not in args.skip:
                try:
                    res = S.analyse_apk(
                        apk,
                        skip_decompile=args.no_decompile,
                        include_sdk_sources=getattr(args, "include_sdk_sources", None),
                        cfg=cfg,
                    )
                    C.clear_stage_status(C.workdir_for(apk, cfg=cfg), "static")
                    C.ok(f"{res['package']}: {res['counts']}")
                except C.StageUnavailable as exc:
                    C.err(f"static: {exc}")
                    C.record_stage_status(C.workdir_for(apk, cfg=cfg), "static", "not_run", str(exc))
                    if getattr(args, "strict", False):
                        return 2
            if "apkid" not in args.skip:
                try:
                    ares = apkid.scan_apk(apk, cfg=cfg)
                    if ares.get("status") != "not_run":
                        C.ok(f"{apk.name}: apkid {ares.get('counts', {})}")
                except C.StageUnavailable as exc:
                    C.warn(f"apkid: {exc}")
                    if getattr(args, "strict", False):
                        return 2
            if "sca" not in args.skip:
                try:
                    sca.run([apk], cfg=cfg)
                    C.clear_stage_status(C.workdir_for(apk, cfg=cfg), "sca")
                except C.StageUnavailable as exc:
                    C.err(f"sca: {exc}")
                    C.record_stage_status(C.workdir_for(apk, cfg=cfg), "sca", "not_run", str(exc))
                    if getattr(args, "strict", False):
                        return 2
            if "mobsf" not in args.skip:
                with service_lock:
                    try:
                        M.run([apk], cfg=cfg)
                        C.clear_stage_status(C.workdir_for(apk, cfg=cfg), "mobsf")
                    except C.StageUnavailable as exc:
                        C.err(f"mobsf: {exc}")
                        C.record_stage_status(C.workdir_for(apk, cfg=cfg), "mobsf", "not_run", str(exc))
                        if getattr(args, "strict", False):
                            return 2
            if getattr(args, "with_dynamic", False) and "dynamic" not in args.skip:
                opts = {}
                if getattr(args, "spoof", False):
                    opts["spoof"] = True
                if getattr(args, "hide_root", False):
                    opts["hideRoot"] = True
                if getattr(args, "unpin", False):
                    opts["unpin"] = True
                with service_lock:
                    try:
                        D.run([apk], pkg=getattr(args, "pkg", None),
                              duration=getattr(args, "duration", None),
                              opts=opts or None,
                              via_proxy=getattr(args, "proxy", False),
                              cfg=cfg)
                        C.clear_stage_status(C.workdir_for(apk, cfg=cfg), "dynamic")
                    except C.StageUnavailable as exc:
                        C.err(f"dynamic: {exc}")
                        C.record_stage_status(C.workdir_for(apk, cfg=cfg), "dynamic", "not_run", str(exc))
                        if getattr(args, "strict", False):
                            return 2
            return None

        if jobs > 1 and len(apks) > 1:
            from concurrent.futures import ThreadPoolExecutor, as_completed
            with ThreadPoolExecutor(max_workers=jobs) as pool:
                futures = {pool.submit(_run_single_apk, apk): apk for apk in apks}
                for fut in as_completed(futures):
                    res = fut.result()
                    if res is not None and res != 0 and getattr(args, "strict", False):
                        return res
        else:
            for apk in apks:
                res = _run_single_apk(apk)
                if res is not None and res != 0 and getattr(args, "strict", False):
                    return res

        if "report" in args.skip:
            return 0
        try:
            return R.run(
                apks,
                fail_on=getattr(args, "fail_on", None),
                fail_on_confidence=getattr(args, "fail_on_confidence", None),
                include_potential=getattr(args, "include_potential", False),
                fail_on_coverage=getattr(args, "fail_on_coverage", False),
                coverage_gate=getattr(args, "coverage_gate", "stage"),
                fmt=getattr(args, "format", "markdown"),
                cfg=cfg,
            )
        except C.StageUnavailable as exc:
            C.err(f"report: {exc}")
            if getattr(args, "strict", False):
                return 2
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
