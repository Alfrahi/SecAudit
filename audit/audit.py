#!/usr/bin/env python3
"""SecAudit - Android and iOS app security audit toolkit (defensive, client-side).

Usage:
  ./sec-audit preflight                     # verify tools, device, MobSF, ZAP
  ./sec-audit setup     {doctor,env,services}  # inspect dynamic-analysis prerequisites
  ./sec-audit inventory [--apk X]           # APK/IPA metadata + signer info
  ./sec-audit static    [--apk X] [--no-decompile]  # apktool + jadx + rules (or iOS IPA)
  ./sec-audit sca       [--apk X]           # dependency-check (CVE)
  ./sec-audit sbom      [--apk X]           # export CycloneDX/SPDX SBOM
  ./sec-audit apkid     [--apk X]           # APKiD triage (optional subprocess plugin)
  ./sec-audit plugins   [--list] [--name N] # optional subprocess analyzer plugins
  ./sec-audit mobsf     start|stop|status   # manage the local MobSF container
  ./sec-audit mobsf     [--apk X]           # MobSF static analysis via API
  ./sec-audit start     {mobsf,zap}         # alias for `<service> start`
  ./sec-audit dynamic   [--apk X] [--pkg P] [--duration N]
              [--spoof] [--hide-root] [--unpin] [--proxy]
              [--no-clear] [--exercise [MODE]]
  ./sec-audit zap start                     # start passive ZAP daemon
  ./sec-audit zap export [--out DIR] [--apk X]   # export passive alerts
  ./sec-audit patch-gadget --apk X --gadget-so SO   # re-sign an APK with Frida-Gadget
  ./sec-audit verify    --apk X --finding-id ID --state S  # record manual verification
  ./sec-audit suppress  {add,remove,list,validate}  # manage baseline.json suppressions
  ./sec-audit report    [--apk X] [--fail-on SEV]   # render reports
  ./sec-audit clean     [--apk X] [--yes]   # drop intermediate work/ artefacts
  ./sec-audit completion {bash,zsh,fish}    # emit a static shell completion script
  ./sec-audit all       [--apk X] [--skip X ...] [--no-decompile]
              [--with-dynamic] [--duration N] [--proxy]
              [--spoof] [--hide-root] [--unpin]
              [--no-clear] [--exercise [MODE]]

Every command accepts --config / --work-dir / --reports-dir and --strict;
stage commands take --platform {auto,android,ios} and without --apk target
every apks/*.apk, apks/*.aab and apks/*.ipa (sorted).  Full reference:
audit/README.md.

Scope guard: no module in this toolkit sends active traffic to any
third-party service.  ZAP runs passive-only, and dynamic testing targets
apps installed on local devices with accounts owned by the operator.
"""
from __future__ import annotations

import argparse
import copy
from contextlib import nullcontext
import json
import os
import sys
import threading
import time
from pathlib import Path

_AUDIT_DIR = str(Path(__file__).resolve().parent)
if _AUDIT_DIR not in sys.path:
    sys.path.insert(0, _AUDIT_DIR)

from lib import common as C  # noqa: E402
# The uniform stage contract and pipeline registry. Imported at module level
# like ``common`` because it is the orchestrator contract, not a stage: every
# stage module itself is still imported lazily inside ``main()`` so `preflight`
# keeps working with a broken module tree.
from lib import pipeline as PL  # noqa: E402

# Tracker payload targets for the report stage's opt-in ``--export-tracker``
# (offline payload generation only; see lib/exporters).  Declared here so
# build_parser needs no import of the exporters package; tests pin this tuple
# to lib.exporters.TRACKERS so the two cannot drift.
_EXPORT_TRACKERS = ("defectdojo", "jira", "github")

# Shells accepted by the ``completion`` command; declared before build_parser
# so the sub-parser's positional choices reference it at parse time.
_COMPLETION_SHELLS = ("bash", "zsh", "fish")


def build_parser() -> argparse.ArgumentParser:
    # Global options are declared in two places on purpose.  The root parser
    # owns the real defaults; every sub-parser - including the nested service
    # sub-parsers (`mobsf start|stop|status`, `zap start|export`) - re-declares
    # the same options with suppressed defaults.  argparse copies a
    # sub-parser's parse results over the parent namespace, so a sub-parser
    # default (None/False) would otherwise overwrite a global that was given
    # *before* the command; SUPPRESS leaves the attribute unset unless the
    # option actually followed the command, which makes the globals
    # position-independent at every command depth.
    ver_str = f"secaudit {C.package_version()}"
    common_p = argparse.ArgumentParser(add_help=False)
    common_p.add_argument("--version", action="version", version=ver_str)
    common_p.add_argument("--config", help="path to config.json", default=None)
    common_p.add_argument("--work-dir", help="override work directory path", default=None)
    common_p.add_argument("--reports-dir", help="override reports directory path", default=None)
    common_p.add_argument("--strict", action="store_true", help="exit with status 2 if any stage cannot run")
    common_p.add_argument("--quiet", "-q", action="store_true",
                          help="suppress info, log, and ok messages; keep warnings and errors")
    common_p.add_argument("--verbose", "-v", action="store_true",
                          help="enable debug log output")
    common_p.add_argument("--log-format", choices=["text", "json"], default=None,
                          help="log output format: text (default) or json (JSON lines; env: SECAUDIT_LOG_FORMAT)")

    common_p_sub = argparse.ArgumentParser(add_help=False)
    common_p_sub.add_argument("--version", action="version", version=ver_str)
    common_p_sub.add_argument("--config", help="path to config.json", default=argparse.SUPPRESS)
    common_p_sub.add_argument("--work-dir", help="override work directory path", default=argparse.SUPPRESS)
    common_p_sub.add_argument("--reports-dir", help="override reports directory path", default=argparse.SUPPRESS)
    common_p_sub.add_argument("--strict", action="store_true",
                              help="exit with status 2 if any stage cannot run",
                              default=argparse.SUPPRESS)
    common_p_sub.add_argument("--quiet", "-q", action="store_true",
                              help="suppress info, log, and ok messages; keep warnings and errors",
                              default=argparse.SUPPRESS)
    common_p_sub.add_argument("--verbose", "-v", action="store_true",
                              help="enable debug log output",
                              default=argparse.SUPPRESS)
    common_p_sub.add_argument("--log-format", choices=["text", "json"],
                              help="log output format: text (default) or json (JSON lines; env: SECAUDIT_LOG_FORMAT)",
                              default=argparse.SUPPRESS)

    p = argparse.ArgumentParser(
        prog="sec-audit",
        description="Android and iOS app security audit toolkit",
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

    def add(name, help_text, apk=False, pkg=False, platform=False):
        s = sub.add_parser(name, help=help_text, parents=[common_p_sub])
        if apk:
            s.add_argument("--apk", help="APK/IPA path (default: every APK in apks/)")
        if pkg:
            # Only dynamic and all consume the package override; the other apk
            # stages resolve the package from the APK itself.
            s.add_argument("--pkg", help="package/bundle identifier override (dynamic, or all with a single target)")
        if platform:
            s.add_argument("--platform", choices=["auto", "android", "ios"], default="auto",
                           help="target platform routing: auto (.ipa->iOS, .apk->Android), android, or ios")
        return s

    add("preflight", "verify environment (tools, device, MobSF, ZAP)")
    stp = add("setup", "check dynamic-analysis prerequisites (non-destructive)")
    stp_sub = stp.add_subparsers(dest="setup_action", required=True, metavar="{doctor,env,services}")
    stp_sub.add_parser("doctor", help="check JDK 21, Android SDK, emulator, Docker, Frida, MobSF, and ZAP",
                       parents=[common_p_sub])
    stp_sub.add_parser("env", help="check .env file, API key env vars, and key config entries",
                       parents=[common_p_sub])
    stp_sub.add_parser("services", help="check MobSF container and ZAP daemon reachability",
                       parents=[common_p_sub])
    add("inventory", "APK/IPA metadata + signing info", apk=True, platform=True)
    stat = add("static", "apktool decode + jadx decompile + rule scan (or iOS IPA analysis)", apk=True, platform=True)
    stat.add_argument("--no-decompile", action="store_true", help="reuse existing jadx output")
    stat.add_argument("--no-cache", action="store_true", help="bypass static artefact cache")
    stat.add_argument("--include-sdk-sources", action="store_true", default=None,
                      help="scan third-party SDK sources (tagged origin: sdk)")
    stat.add_argument("--ios-optional-tools", action="store_true", default=None,
                      help="run optional iOS rizin/ipsw helpers if installed (overrides config ios.enable_optional_tools)")
    add("sca", "dependency-check known vulnerabilities", apk=True, platform=True)
    add("sbom", "export CycloneDX/SPDX software bill of materials", apk=True, platform=True)
    add("apkid", "APKiD packer, obfuscator, and SDK triage (optional subprocess plugin)", apk=True, platform=True)
    plug = add("plugins", "list or run optional subprocess analyzer plugins", apk=True, platform=True)
    plug.add_argument("--list", action="store_true",
                      help="list discovered plugins with license and enablement status")
    plug.add_argument("--name", action="append", default=None,
                      help="plugin name to run (repeatable; default: all enabled optional plugins)")
    plug.add_argument("--skip", action="append", default=[],
                      help="plugin name to skip when running optional plugins (repeatable)")
    mob = add("mobsf", "MobSF static analysis via REST API", apk=True, platform=True)
    mob_sub = mob.add_subparsers(dest="mobsf_action", metavar="{start,stop,status}")
    mob_sub.add_parser("start", help="create/start the local MobSF container",
                       parents=[common_p_sub])
    mob_sub.add_parser("stop", help="stop the MobSF container (keeps it for reuse)",
                       parents=[common_p_sub])
    mob_sub.add_parser("status", help="show MobSF container and API state",
                       parents=[common_p_sub])
    dyn = add("dynamic", "Frida runtime instrumentation on device", apk=True, pkg=True, platform=True)
    dyn.add_argument("--duration", type=int, default=None,
                     help="seconds to observe before detaching (default: prompt)")
    dyn.add_argument("--spoof", action="store_true", help="report physical-device build props")
    dyn.add_argument("--hide-root", action="store_true", help="make root checks report not-rooted")
    dyn.add_argument("--unpin", action="store_true", help="permit TLS trust failures (observe traffic)")
    dyn.add_argument("--proxy", action="store_true",
                     help="mirror emulator traffic through passive proxy (ZAP or mitmproxy)")
    dyn.add_argument("--proxy-engine", choices=["zap", "mitmproxy"], default="zap",
                     help="passive proxy engine when --proxy is set (default: zap)")
    dyn.add_argument("--attach", action="store_true",
                     help="attach to a running process or Frida-Gadget instead of spawning")
    dyn.add_argument("--no-clear", action="store_true",
                     help="preserve existing app data on device (skips pm clear and post-run uninstall)")
    dyn.add_argument("--exercise", nargs="?", const="full", default=None,
                     choices=["none", "components", "ui", "full"],
                     help="automated component/UI exerciser mode (default: config dynamic.exercise or none; bare flag sets full)")
    dyn.add_argument("--hook", action="append", default=None, metavar="PATH",
                     help="custom Frida hook script (.js) to load after the built-in hooks "
                          "(repeatable); the path must resolve inside a configured "
                          "frida.custom_hook_dirs root and is hashed into the run manifest")
    zap = add("zap", "passive web proxy controller")
    zap_sub = zap.add_subparsers(dest="zap_action", metavar="{start,export}")
    zap_sub.add_parser("start", help="start the local ZAP daemon in safe/passive mode",
                       parents=[common_p_sub])
    zap_export = zap_sub.add_parser("export", help="export passive alerts to JSON",
                                    parents=[common_p_sub])
    zap_export.add_argument("--out", help="output directory (default: auto-attributed <workdir>/dynamic/zap)")
    zap_export.add_argument("--apk",
                            help="attribute alerts to this APK's work directory")
    st = add("start", "start a local service (same as '<service> start')")
    st.add_argument("service", choices=["mobsf", "zap"],
                    help="service to start: mobsf or zap")
    rep = add("report", "render findings reports", apk=True, platform=True)
    rep.add_argument("--format", choices=["markdown", "json", "sarif", "html", "pdf"],
                     default="markdown",
                     help="report format: markdown, json, sarif, html (default: markdown); "
                          "pdf is opt-in and needs an installed backend (weasyprint or "
                          "Chromium/Chrome) — without one the report is refused with "
                          "installation guidance")
    rep.add_argument("--compact-json", action="store_true",
                     help="with --format json: omit pre-rendered markdown strings from metadata and expose structured sections")
    rep.add_argument("--fail-on-coverage", action="store_true",
                     help="exit with status 4 if coverage gate fails")
    rep.add_argument("--coverage-gate", choices=["stage", "control", "test"],
                     default="stage",
                     help="granularity for --fail-on-coverage: stage (default), control, or test")
    rep.add_argument("--coverage-profile", default=None,
                     help="assessment profile for --fail-on-coverage: gate only the profile's "
                          "required stages (built-ins or config.json: coverage_profiles)")
    rep.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                     default=None,
                     help="exit with status 3 if any finding is at or above this severity")
    rep.add_argument("--fail-on-confidence", choices=["confirmed", "likely", "potential"],
                     default=None,
                     help="minimum confidence required for --fail-on to trigger (default: likely, or potential with --include-potential)")
    rep.add_argument("--include-potential", action="store_true",
                     help="weight potential findings as 1.0 and include them in primary findings")
    rep.add_argument("--compare", default=None, metavar="PREV_JSON",
                     help="compare findings against a previous JSON report by finding_id")
    rep.add_argument("--fail-on-regression", action="store_true",
                     help="with --compare: exit with status 3 if any finding is new or worsened")
    rep.add_argument("--explain-score", action="store_true",
                     help="print exact arithmetic breakdown of the risk score")
    rep.add_argument("--bundle", default=None, metavar="OUT_ZIP",
                     help="export JSON artefacts and SHA-256 manifest into a zip evidence bundle")
    rep.add_argument("--export-tracker", action="append", dest="export_trackers",
                     choices=_EXPORT_TRACKERS, default=None,
                     metavar="{defectdojo,jira,github}",
                     help="write an offline issue-tracker import payload to reports/<slug>-<tracker>.json "
                          "(repeatable; payload generation only — no network calls are made)")
    allp = add("all", "full pipeline", apk=True, pkg=True, platform=True)
    allp.add_argument("--format", choices=["markdown", "json", "sarif", "html", "pdf"],
                      default="markdown",
                      help="report format: markdown, json, sarif, html (default: markdown); "
                           "pdf is opt-in and needs an installed backend (weasyprint or "
                           "Chromium/Chrome) — without one the report is refused with "
                           "installation guidance")
    allp.add_argument("--compact-json", action="store_true",
                      help="with --format json: omit pre-rendered markdown strings from metadata and expose structured sections")
    allp.add_argument("--fail-on-coverage", action="store_true",
                      help="exit with status 4 if coverage gate fails")
    allp.add_argument("--coverage-gate", choices=["stage", "control", "test"],
                      default="stage",
                      help="granularity for --fail-on-coverage: stage (default), control, or test")
    allp.add_argument("--coverage-profile", default=None,
                      help="assessment profile for --fail-on-coverage: gate only the profile's "
                           "required stages (built-ins or config.json: coverage_profiles)")
    allp.add_argument("--jobs", "-j", type=int, default=1,
                      help="maximum parallel APK jobs for independent stages (default: 1)")
    allp.add_argument("--skip", action="append", default=[],
                      choices=["inventory", "static", "apkid", "sca", "sbom", "mobsf", "dynamic", "osv_scanner", "semgrep", "androguard", "rizin", "exodus", "syft", "r2frida", "mitmproxy", "objection", "flowdroid", "capa", "ghidra", "plugins", "report"],
                      help="stage or optional plugin to skip (repeatable)")
    allp.add_argument("--no-decompile", action="store_true", help="reuse existing jadx output")
    allp.add_argument("--no-cache", action="store_true", help="bypass static artefact cache")
    allp.add_argument("--include-sdk-sources", action="store_true", default=None,
                      help="scan third-party SDK sources in static stage")
    allp.add_argument("--ios-optional-tools", action="store_true", default=None,
                      help="run optional iOS rizin/ipsw helpers if installed (overrides config ios.enable_optional_tools)")
    allp.add_argument("--with-dynamic", action="store_true",
                      help="also run the Frida dynamic stage (needs a device)")
    allp.add_argument("--duration", type=int, default=None,
                      help="seconds to observe before detaching with --with-dynamic (default: prompt)")
    allp.add_argument("--proxy", action="store_true",
                      help="with --with-dynamic: mirror emulator traffic through passive proxy (ZAP or mitmproxy)")
    allp.add_argument("--proxy-engine", choices=["zap", "mitmproxy"], default="zap",
                      help="with --with-dynamic: passive proxy engine when --proxy is set (default: zap)")
    allp.add_argument("--spoof", action="store_true", help="with --with-dynamic: report physical-device build props")
    allp.add_argument("--hide-root", action="store_true", help="with --with-dynamic: make root checks report not-rooted")
    allp.add_argument("--unpin", action="store_true", help="with --with-dynamic: permit TLS trust failures (observe traffic)")
    allp.add_argument("--attach", action="store_true",
                      help="with --with-dynamic: attach to a running process or Frida-Gadget instead of spawning")
    allp.add_argument("--no-clear", action="store_true",
                      help="with --with-dynamic: preserve existing app data on device (skips pm clear and post-run uninstall)")
    allp.add_argument("--exercise", nargs="?", const="full", default=None,
                      choices=["none", "components", "ui", "full"],
                      help="with --with-dynamic: automated component/UI exerciser mode (default: config or none; bare flag sets full)")
    allp.add_argument("--hook", action="append", default=None, metavar="PATH",
                      help="with --with-dynamic: custom Frida hook script (.js) to load after the "
                           "built-in hooks (repeatable); the path must resolve inside a configured "
                           "frida.custom_hook_dirs root and is hashed into the run manifest")
    allp.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                      default=None,
                      help="exit with status 3 if any finding is at or above this severity")
    allp.add_argument("--fail-on-confidence", choices=["confirmed", "likely", "potential"],
                      default=None,
                      help="minimum confidence required for --fail-on to trigger (default: likely, or potential with --include-potential)")
    allp.add_argument("--include-potential", action="store_true",
                      help="weight potential findings as 1.0 and include them in primary findings")
    allp.add_argument("--compare", default=None, metavar="PREV_JSON",
                      help="compare findings against a previous JSON report by finding_id (single APK)")
    allp.add_argument("--fail-on-regression", action="store_true",
                      help="with --compare: exit with status 3 if any finding is new or worsened")
    allp.add_argument("--explain-score", action="store_true",
                      help="print exact arithmetic breakdown of the risk score")
    allp.add_argument("--bundle", default=None, metavar="OUT_ZIP",
                      help="export JSON artefacts and SHA-256 manifest into a zip evidence bundle (single APK)")
    allp.add_argument("--export-tracker", action="append", dest="export_trackers",
                      choices=_EXPORT_TRACKERS, default=None,
                      metavar="{defectdojo,jira,github}",
                      help="with the report stage: write an offline issue-tracker import payload to "
                           "reports/<slug>-<tracker>.json (repeatable; payload generation only — "
                           "no network calls are made)")
    pg = add("patch-gadget", "repackage and re-sign an APK with Frida-Gadget for non-rooted devices")
    pg.add_argument("--apk", required=True, help="path to input APK")
    pg.add_argument("--gadget-so", required=True, help="path to frida-gadget .so library")
    pg.add_argument("--arch", choices=["arm64-v8a", "armeabi-v7a", "x86_64", "x86"],
                    default="arm64-v8a", help="target ABI directory under lib/ (default: arm64-v8a)")
    pg.add_argument("--host", default="127.0.0.1",
                    help="Frida-Gadget loopback listen host (default: 127.0.0.1)")
    pg.add_argument("--port", type=int, default=27042,
                    help="Frida-Gadget loopback listen port (default: 27042)")
    pg.add_argument("--on-load", choices=["wait", "resume"], default="wait",
                    help="Frida-Gadget on_load interaction mode (default: wait)")
    pg.add_argument("--no-inject-smali", action="store_true",
                    help="skip injecting System.loadLibrary(\"frida-gadget\") into launcher smali")
    ver = add("verify", "record a manual verification decision in work/<slug>/verification.json")
    ver.add_argument("--apk", required=True, help="path to target APK/AAB/IPA")
    ver.add_argument("--finding-id", required=True, help="canonical finding_id to verify")
    ver.add_argument("--state", required=True,
                     choices=["verified", "refuted", "needs-review"],
                     help="manual verification state: verified, refuted, or needs-review")
    ver.add_argument("--exploitability", default=None,
                     choices=["proven", "likely", "unknown", "not-applicable"],
                     help="optional producer-supplied exploitability assessment")
    ver.add_argument("--reason", default="", help="short justification for the decision")
    ver.add_argument("--by", dest="verified_by", default="", help="reviewer identifier")
    ver.add_argument("--entity", default="", help="optional entity fallback key for relocated findings")
    ver.add_argument("--rule-id", default="", help="optional rule_id fallback key for relocated findings")
    sup = add("suppress", "manage accepted-risk suppressions in baseline.json")
    sup_sub = sup.add_subparsers(dest="suppress_action", required=True, metavar="{add,remove,list,validate}")
    sup_add = sup_sub.add_parser("add", help="add a validated suppression entry", parents=[common_p_sub])
    sup_add.add_argument("--file", default=None, help="baseline JSON path (default: audit/baseline.json)")
    sup_add.add_argument("--rule-id", default="", help="canonical rule ID")
    sup_add.add_argument("--finding-id", default="", help="instance finding_id (recommended)")
    sup_add.add_argument("--entity", default="", help="optional entity identifier")
    sup_add.add_argument("--package", default="", help="optional package scope")
    sup_add.add_argument("--reason", required=True, help="justification for accepting the risk")
    sup_add.add_argument("--by", dest="suppressed_by", default="", help="approver identifier")
    sup_add.add_argument("--expires", default="", help="optional review expiry date (YYYY-MM-DD)")
    sup_add.add_argument("--date", default="", help="entry date (YYYY-MM-DD; default: today)")
    sup_rm = sup_sub.add_parser("remove", help="remove matching suppression entries", parents=[common_p_sub])
    sup_rm.add_argument("--file", default=None, help="baseline JSON path (default: audit/baseline.json)")
    sup_rm.add_argument("--rule-id", default="", help="canonical rule ID to remove")
    sup_rm.add_argument("--finding-id", default="", help="instance finding_id to remove")
    sup_rm.add_argument("--package", default=None, help="optional package scope filter")
    sup_ls = sup_sub.add_parser("list", help="list all suppression entries", parents=[common_p_sub])
    sup_ls.add_argument("--file", default=None, help="baseline JSON path (default: audit/baseline.json)")
    sup_val = sup_sub.add_parser("validate", help="validate baseline.json entries", parents=[common_p_sub])
    sup_val.add_argument("--file", default=None, help="baseline JSON path (default: audit/baseline.json)")
    cl = add("clean", "reclaim disk from intermediate work/ artefacts (keeps JSON)", apk=True)
    cl.add_argument("--yes", "-y", action="store_true",
                    help="skip the confirmation prompt")
    comp = add("completion", "emit a static shell completion script (bash, zsh, or fish)")
    comp.add_argument("shell", choices=list(_COMPLETION_SHELLS),
                      help="shell to generate completions for")
    return p


def _completion_model(parser: argparse.ArgumentParser) -> dict:
    """Walk an argparse parser tree into a shell-agnostic completion model.

    Every subcommand, option flag, positional, and choice is derived from the
    live parser, so the generated completion scripts can never drift from the
    real CLI surface.  Value-taking options are detected from ``nargs``
    (flag-style actions all use ``nargs=0``); their ``choices`` become the
    candidate words completed for the option's argument.
    """
    flags: list[dict] = []
    positionals: list[dict] = []
    subcommands: dict[str, dict] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            # _choices_actions pairs each sub-parser with its declared help
            # text; a defensive getattr keeps older/newer argparse builds from
            # breaking script generation.
            help_map = {
                str(ca.dest): str(getattr(ca, "help", "") or "")
                for ca in getattr(action, "_choices_actions", [])
            }
            for name, child in sorted(action.choices.items()):
                node = _completion_model(child)
                node["help"] = " ".join(help_map.get(str(name), "").split())
                subcommands[str(name)] = node
            continue
        choices = [str(c) for c in (action.choices or [])]
        help_text = " ".join(str(getattr(action, "help", "") or "").split())
        if action.option_strings:
            flags.append({
                "names": [str(o) for o in action.option_strings],
                "takes_value": bool(action.nargs != 0),
                "choices": choices,
                "help": help_text,
            })
        else:
            positionals.append({
                "name": str(action.dest),
                "choices": choices,
                "help": help_text,
            })
    return {"flags": flags, "positionals": positionals, "subcommands": subcommands}


def _sq(text: str) -> str:
    """Single-quote ``text`` for POSIX shells (bash/zsh)."""
    return "'" + text.replace("'", "'\\''") + "'"


def _fish_sq(text: str) -> str:
    """Single-quote ``text`` for fish (backslash is special inside its quotes)."""
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _fish_words(words: list[str]) -> str:
    """Render separate fish arguments (one quoted token per word)."""
    return " ".join(_fish_sq(w) for w in words)


def _fish_candidates(words: list[str]) -> str:
    """Render one fish ``-a`` argument: a single quoted, space-separated list."""
    return _fish_sq(" ".join(w for w in words if w))


def _fish_cond(path: list[str], *exclude: str) -> str:
    """Build a fish -n condition scoping a rule to one command path."""
    parts = [f"__fish_seen_subcommand_from {_fish_words(path)}"]
    if exclude:
        parts.append(f"not __fish_seen_subcommand_from {_fish_words(list(exclude))}")
    return "; and ".join(parts)


def _bash_words(words: list[str]) -> str:
    """Render a compgen candidate list (space separated, quote-free)."""
    return " ".join(w for w in words if w)


def _bash_case(path: list[str], node: dict, out: list[str], *, indent: int) -> None:
    """Emit a bash ``case`` dispatching the next command word for one node.

    ``path`` is the command words leading to ``node`` (empty for the root);
    the dispatched word sits at index ``len(path) + 1``.  Children with their
    own subcommands recurse into a nested case; leaf children inline their
    completion body.  The ``*`` arm carries the node's own body so a partially
    typed subcommand still completes against the node's vocabulary.
    """
    pad = " " * indent
    word_idx = len(path) + 1
    subcmds = sorted(node["subcommands"])
    if not subcmds:
        _bash_node_body(path, node, out, indent=indent)
        return
    out.append(f"{pad}case \"${{COMP_WORDS[{word_idx}]}}\" in")
    for name in subcmds:
        child = node["subcommands"][name]
        out.append(f"{pad}  {name})")
        if child["subcommands"]:
            _bash_case(path + [name], child, out, indent=indent + 4)
        else:
            _bash_node_body(path + [name], child, out, indent=indent + 4)
        out.append(f"{pad}    ;;")
    out.append(f"{pad}  *)")
    _bash_node_body(path, node, out, indent=indent + 4)
    out.append(f"{pad}    ;;")
    out.append(f"{pad}esac")


def _bash_node_body(path: list[str], node: dict, out: list[str], *, indent: int) -> None:
    """Emit the completion body for one parser node at the given indentation.

    Order matters: the node's own subcommand/positional word first, then the
    choices of the option named by the previous word, then the option flags.
    An empty COMPREPLY degrades to filename completion through
    ``complete -o default`` for path-valued options.
    """
    depth = len(path)
    pad = " " * indent
    word_idx = depth + 1
    subcmds = sorted(node["subcommands"])
    pos = node["positionals"]
    if subcmds:
        out.append(f'{pad}if [[ "$COMP_CWORD" -eq {word_idx} && "$cur" != -* ]]; then')
        out.append(f'{pad}  COMPREPLY=( $(compgen -W "{_bash_words(subcmds)}" -- "$cur") )')
        out.append(f"{pad}  return 0")
        out.append(f"{pad}fi")
    elif pos and pos[0]["choices"]:
        out.append(f'{pad}if [[ "$COMP_CWORD" -eq {word_idx} && "$cur" != -* ]]; then')
        out.append(
            f'{pad}  COMPREPLY=( $(compgen -W "{_bash_words(pos[0]["choices"])}" -- "$cur") )'
        )
        out.append(f"{pad}  return 0")
        out.append(f"{pad}fi")
    flag_names: list[str] = []
    choice_arms: list[tuple[list[str], list[str]]] = []
    for flag in node["flags"]:
        flag_names.extend(flag["names"])
        if flag["takes_value"] and flag["choices"]:
            choice_arms.append((flag["names"], flag["choices"]))
    if choice_arms:
        out.append(f'{pad}case "$prev" in')
        for names, choices in choice_arms:
            out.append(f'{pad}  {"|".join(names)})')
            out.append(
                f'{pad}    COMPREPLY=( $(compgen -W "{_bash_words(choices)}" -- "$cur") )'
            )
            out.append(f"{pad}    return 0")
            out.append(f"{pad}    ;;")
        out.append(f"{pad}esac")
    if flag_names:
        out.append(f'{pad}if [[ "$cur" == -* ]]; then')
        out.append(f'{pad}  COMPREPLY=( $(compgen -W "{_bash_words(flag_names)}" -- "$cur") )')
        out.append(f"{pad}fi")
    out.append(f"{pad}return 0")


def _render_bash_completion(prog: str, model: dict) -> str:
    """Render a static bash completion script for the parsed CLI tree."""
    fn = "_" + "".join(ch if ch.isalnum() else "_" for ch in prog)
    out: list[str] = [
        f"# {prog} bash completion — generated by `{prog} completion bash`; do not edit.",
        "# Source this file, or install it into bash_completion.d.",
        f"{fn}() {{",
        "    local cur prev",
        '    cur="${COMP_WORDS[COMP_CWORD]}"',
        '    prev="${COMP_WORDS[COMP_CWORD-1]}"',
    ]
    _bash_case([], model, out, indent=4)
    out.extend([
        "}",
        f"complete -F {fn} -o default {prog}",
        "",
    ])
    return "\n".join(out)


def _zsh_flags_fn(cmd: str) -> str:
    """Function name for one command's zsh flag-completion helper."""
    suffix = "_" + "".join(ch if ch.isalnum() else "_" for ch in cmd) if cmd else ""
    return f"_sec_audit_flags{suffix}"


def _zsh_describe_items(words: list[str], helps: dict[str, str] | None = None) -> str:
    """Render a zsh _describe array with optional 'name:description' entries."""
    items = []
    for w in words:
        desc = (helps or {}).get(w, "")
        items.append(_sq(f"{w}:{desc}" if desc else w))
    return " ".join(items)


def _render_zsh_completion(prog: str, model: dict) -> str:
    """Render a static zsh completion script for the parsed CLI tree.

    Uses ``#compdef`` plus a source-safe ``compdef`` fallback so the script
    works both from ``fpath`` autoloading and from an explicit ``source``.
    """
    fn = "_" + "".join(ch if ch.isalnum() else "_" for ch in prog)
    subcmds = sorted(model["subcommands"])
    helps = {name: str(model["subcommands"][name].get("help") or "") for name in subcmds}
    root_fn = _zsh_flags_fn("")
    out: list[str] = [
        f"#compdef {prog}",
        f"# {prog} zsh completion — generated by `{prog} completion zsh`; do not edit.",
        "",
        f"{root_fn}() {{",
        "  local -a opts",
    ]
    root_flags = [n for f in model["flags"] for n in f["names"]]
    out.append("  opts=(" + " ".join(_sq(w) for w in root_flags) + ")")
    out.append("  _describe -t global-options 'option' opts")
    out.append("}")
    for name in subcmds:
        child = model["subcommands"][name]
        out.extend(_render_zsh_flags_fn(name, child))
        for child_name in sorted(child["subcommands"]):
            out.extend(_render_zsh_flags_fn(f"{name}_{child_name}", child["subcommands"][child_name]))
    out.extend([
        "",
        f"{fn}() {{",
        "  local -a cmds",
        "  cmds=(" + _zsh_describe_items(subcmds, helps) + ")",
        "  if (( CURRENT == 2 )); then",
        "    _describe -t commands 'command' cmds",
        f"    {root_fn}",
        "    return",
        "  fi",
        '  local cmd="${words[2]}"',
        "  case \"$cmd\" in",
    ])
    for name in subcmds:
        out.extend(_render_zsh_dispatch_arm(name, model["subcommands"][name]))
    out.extend([
        "    *)",
        f"      {root_fn}",
        "      ;;",
        "  esac",
        "}",
        f'if [ "$funcstack[1]" = "{fn}" ]; then',
        f"  {fn} \"$@\"",
        "else",
        f"  compdef {fn} {prog}",
        "fi",
        "",
    ])
    return "\n".join(out)


def _render_zsh_flags_fn(name: str, node: dict) -> list[str]:
    """Emit one command's zsh flag-completion helper (flags + argument choices)."""
    fn = _zsh_flags_fn(name)
    tag = name.replace("_", "-")
    flag_names = [n for f in node["flags"] for n in f["names"]]
    choice_arms = [
        (list(f["names"]), f["choices"])
        for f in node["flags"]
        if f["takes_value"] and f["choices"]
    ]
    out = [f"{fn}() {{"]
    if choice_arms:
        out.append('  case "${words[CURRENT-1]}" in')
        for names, choices in choice_arms:
            out.append(f"    {'|'.join(_sq(n) for n in names)})")
            out.append(
                "      _values " + _sq(f"{tag} value") + " " + " ".join(_sq(c) for c in choices)
            )
            out.append("      return")
            out.append("      ;;")
        out.append("  esac")
    out.append("  local -a opts")
    out.append("  opts=(" + " ".join(_sq(w) for w in flag_names) + ")")
    out.append(f"  _describe -t {tag}-options 'option' opts")
    out.append("}")
    return out


def _render_zsh_dispatch_arm(name: str, node: dict) -> list[str]:
    """Emit the dispatcher case arm for one top-level command."""
    fn = _zsh_flags_fn(name)
    tag = name.replace("_", "-")
    subcmds = sorted(node["subcommands"])
    out = [f"    {name})"]
    if subcmds:
        out.append("      if (( CURRENT == 3 )); then")
        out.append("        local -a acts")
        out.append("        acts=(" + _zsh_describe_items(subcmds) + ")")
        out.append(f"        _describe -t {tag}-actions 'action' acts")
        out.append("      fi")
        for child_name in subcmds:
            child_fn = _zsh_flags_fn(f"{name}_{child_name}")
            out.append(
                f'      if (( CURRENT >= 4 )) && [[ "${{words[3]}}" == {child_name} ]]; then'
            )
            out.append(f"        {child_fn}")
            out.append("        return")
            out.append("      fi")
    pos = node["positionals"]
    if not subcmds and pos and pos[0]["choices"]:
        out.append("      if (( CURRENT == 3 )); then")
        out.append("        local -a vals")
        out.append("        vals=(" + _zsh_describe_items(pos[0]["choices"]) + ")")
        out.append(f"        _describe -t {tag}-values 'value' vals")
        out.append("      fi")
    out.append(f"      {fn}")
    out.append("      ;;")
    return out


def _render_fish_completion(prog: str, model: dict) -> str:
    """Render a static fish completion script for the parsed CLI tree."""
    out: list[str] = [
        f"# {prog} fish completion — generated by `{prog} completion fish`; do not edit.",
        "# Install into ~/.config/fish/completions/<prog>.fish.",
        f"complete -c {prog} -f",
    ]

    def _emit_flags(node: dict, cond: str) -> None:
        for flag in node["flags"]:
            takes = flag["takes_value"]
            for opt in flag["names"]:
                if opt.startswith("--"):
                    line = f"complete -c {prog} -l {opt[2:]}"
                elif opt.startswith("-") and len(opt) == 2:
                    line = f"complete -c {prog} -s {opt[1:]}"
                else:
                    continue
                if cond:
                    line += f" -n {cond}"
                if takes:
                    line += " -r"
                if takes and flag["choices"]:
                    line += f" -a {_fish_candidates(flag['choices'])}"
                if flag["help"]:
                    line += f" -d {_fish_sq(flag['help'])}"
                out.append(line)

    def _emit_subcmds(node: dict, path: list[str]) -> None:
        subcmds = sorted(node["subcommands"])
        if not subcmds:
            pos = node["positionals"]
            if pos and pos[0]["choices"] and len(path) >= 1:
                cond = _fish_cond(path, *pos[0]["choices"])
                out.append(
                    f"complete -c {prog} -n {_fish_sq(cond)} -a {_fish_candidates(pos[0]['choices'])}"
                )
            return
        parent_cond = _fish_cond(path, *subcmds) if path else "__fish_use_subcommand"
        for name in subcmds:
            child = node["subcommands"][name]
            help_text = str(child.get("help") or "")
            line = f"complete -c {prog} -n {_fish_sq(parent_cond)} -a {name}"
            if help_text:
                line += f" -d {_fish_sq(help_text)}"
            out.append(line)
        for name in subcmds:
            child = node["subcommands"][name]
            child_path = path + [name]
            sub_names = sorted(child["subcommands"])
            child_cond = _fish_cond(child_path, *sub_names) if sub_names else _fish_cond(child_path)
            _emit_flags(child, _fish_sq(child_cond))
            _emit_subcmds(child, child_path)

    _emit_flags(model, "")
    _emit_subcmds(model, [])
    out.append("")
    return "\n".join(out)


def _completion_script(shell: str, prog: str = "sec-audit") -> str:
    """Generate the static completion script for ``shell`` from the live parser."""
    model = _completion_model(build_parser())
    if shell == "bash":
        return _render_bash_completion(prog, model)
    if shell == "zsh":
        return _render_zsh_completion(prog, model)
    if shell == "fish":
        return _render_fish_completion(prog, model)
    raise ValueError(f"unsupported completion shell: {shell}")


def _emit_completion_script(shell: str) -> int:
    """Print a completion script to stdout; never touches config or stages."""
    try:
        script = _completion_script(shell)
    except ValueError as exc:
        C.die(str(exc))
        return 2  # pragma: no cover - C.die raises
    sys.stdout.write(script)
    return 0


def _validate_cli_args(args) -> None:
    """Validate CLI arguments that argparse cannot check on its own.

    Exits early on invalid paths, unreadable/malformed config files, or
    out-of-range numeric flags, and emits an advisory warning when an
    existing ``--apk`` file does not carry a ``.apk`` suffix.
    """
    # The MobSF lifecycle sub-commands manage/inspect the container and never
    # scan an APK, so an --apk there is dead weight; reject it (with its path
    # requirements) before the generic --apk checks ask for a real file.
    if (getattr(args, "cmd", None) == "mobsf"
            and getattr(args, "mobsf_action", None)
            and getattr(args, "apk", None)):
        C.die("--apk cannot be combined with 'mobsf start|stop|status' "
              "(those manage the container; the scan form takes --apk)")
    apk_arg = getattr(args, "apk", None)
    if apk_arg is not None:
        if not str(apk_arg).strip():
            C.die("--apk requires a non-empty path")
        apk = Path(apk_arg)
        if not apk.exists():
            C.die(f"APK not found: {apk}")
        if apk.is_dir():
            C.die(f"--apk must be a file, not a directory: {apk}")
        if not str(apk).lower().endswith((".apk", ".aab", ".ipa")):
            C.warn(f"--apk path does not end with .apk/.aab/.ipa: {apk}")
    pkg_arg = getattr(args, "pkg", None)
    if pkg_arg is not None and not str(pkg_arg).strip():
        C.die("--pkg requires a non-empty package name")
    for hook_path in getattr(args, "hook", None) or []:
        if not isinstance(hook_path, str) or not hook_path.strip():
            C.die("--hook requires a non-empty script path")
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
    if getattr(args, "cmd", None) == "patch-gadget":
        gso_raw = getattr(args, "gadget_so", None)
        if not gso_raw or not str(gso_raw).strip():
            C.die("--gadget-so requires a non-empty path")
        gso_p = Path(gso_raw)
        if not gso_p.is_file():
            C.die(f"frida-gadget .so not found: {gso_p}")
        try:
            with open(gso_p, "rb") as _gso_fh:
                _gso_magic = _gso_fh.read(4)
        except OSError as exc:
            C.die(f"cannot read frida-gadget .so {gso_p}: {exc}")
        if _gso_magic != b"\x7fELF":
            C.die(f"frida-gadget .so is not an ELF shared object: {gso_p}")
        ghost = str(getattr(args, "host", "127.0.0.1") or "").strip()
        if not ghost:
            C.die("--host requires a non-empty listen address")
        gport = getattr(args, "port", 27042)
        if not (1 <= int(gport) <= 65535):
            C.die(f"--port out of range 1..65535: {gport}")
    if getattr(args, "cmd", None) == "plugins" and getattr(args, "list", False) and (
        getattr(args, "name", None) or getattr(args, "skip", None)
    ):
        C.die("--list cannot be combined with --name or --skip")

    if getattr(args, "cmd", None) == "zap" and getattr(args, "zap_action", None) == "export":
        out_val = getattr(args, "out", None)
        if out_val is not None:
            if not str(out_val).strip():
                C.die("--out requires a non-empty path")
            out_path = Path(out_val)
            # zap.export() does mkdir(parents=True, exist_ok=True); if any
            # existing component on the path is a *file*, that raises an
            # unhandled FileExistsError/NotADirectoryError with a raw traceback.
            # Validate the same way every other path flag does before dispatch:
            # walk up to the nearest existing ancestor and require a directory.
            # A dangling symlink does not exist() but still blocks mkdir, so it
            # is treated as an existing non-directory too; a symlink that does
            # resolve to a directory stays a legitimate output target.
            probe = out_path
            while not probe.exists() and not probe.is_symlink():
                parent = probe.parent
                if parent == probe:
                    break
                probe = parent
            if (probe.exists() or probe.is_symlink()) and not probe.is_dir():
                C.die(f"--out path is blocked by an existing non-directory: {probe}")

    skip_report = (
        getattr(args, "cmd", None) == "all"
        and "report" in (getattr(args, "skip", None) or [])
    )
    compare_path = getattr(args, "compare", None)
    bundle_path = getattr(args, "bundle", None)
    if skip_report:
        if (compare_path or getattr(args, "explain_score", False) or bundle_path
                or getattr(args, "export_trackers", None)):
            C.warn("--compare/--explain-score/--bundle/--export-tracker have no effect "
                   "when 'report' is in --skip")
        if getattr(args, "fail_on_regression", False):
            C.warn("--fail-on-regression has no effect when 'report' is in --skip")
        return

    if compare_path is not None:
        if not str(compare_path).strip():
            C.die("--compare requires a non-empty path")
        args._compare_doc = _load_compare_snapshot(compare_path)

    if bundle_path is not None:
        if not str(bundle_path).strip():
            C.die("--bundle requires a non-empty path")
        bp = Path(bundle_path)
        if bp.exists() and bp.is_dir():
            C.die(f"--bundle path must be a file, not a directory: {bp}")
        if bp.suffix.lower() == ".json":
            C.die(f"--bundle output must be a zip archive path, not .json: {bp}")


def _resolve_is_ios(target: Path, platform: str = "auto") -> bool:
    """Return True when ``target`` should route through the opt-in iOS pipeline."""
    return PL.resolve_is_ios(target, platform)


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
    plat = str(getattr(args, "platform", "auto") or "auto").lower().strip()
    if plat == "ios":
        return sorted(p for p in apks_dir.glob("*.ipa") if p.is_file())
    if plat == "android":
        return sorted(
            (p for p in apks_dir.iterdir() if p.is_file() and p.suffix.lower() in (".apk", ".aab")),
            key=lambda p: p.name,
        )
    return sorted(
        (p for p in apks_dir.iterdir() if p.is_file() and p.suffix.lower() in (".apk", ".aab", ".ipa")),
        key=lambda p: p.name,
    )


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
            if p.is_dir() and not p.name.startswith(".") and (p / "dynamic").is_dir():
                candidates.append(p)

    if len(candidates) == 1:
        C.info(f"auto-attributing ZAP alerts to {candidates[0].name}")
        return candidates[0] / "dynamic" / "zap"
    elif len(candidates) > 1:
        names = ", ".join(c.name for c in candidates)
        C.die(f"cannot auto-attribute ZAP export: multiple targets with dynamic runs found ({names}); specify --apk <path> or --out <dir>")
    else:
        C.die("cannot auto-attribute ZAP export: no target with a dynamic run found; specify --apk <path> or --out <dir>")


# The uniform stage contract (StageSpec registry, the single not_run/error/
# strict mapping, and the batch status rules) lives in lib/pipeline.py; these
# wrappers only plumb per-stage keyword arguments into it and keep their names
# so `mock.patch("audit._run_<name>_stage")` keeps working.
_record_stage_run = PL.record_stage_run
_effective_apk_target = PL.effective_target
_artefact_snapshot = PL.artefact_snapshot
_sca_report_missing = PL.report_records_no_scan


def _dynamic_opts(args) -> dict | None:
    opts = {}
    if getattr(args, "spoof", False):
        opts["spoof"] = True
    if getattr(args, "hide_root", False):
        opts["hideRoot"] = True
    if getattr(args, "unpin", False):
        opts["unpin"] = True
    return opts or None


def _dynamic_custom_hook_provenance(entry: "PL.BatchTarget") -> list[dict] | None:
    """The custom-hook provenance one target's run recorded, for its manifest entry.

    The dynamic drivers stamp the confined, hashed custom-hook records into
    findings.json's ``runtime`` block when they persist; this reads them back
    so ``run_batch_stage`` can carry the same records onto the run manifest's
    dynamic entry.  ``None`` when the run requested no custom hook (manifests
    for those runs stay byte-identical) or the artefact records none.
    """
    doc = C.read_json(Path(entry.workdir) / "dynamic" / "findings.json")
    runtime = doc.get("runtime") if isinstance(doc, dict) else None
    hooks = runtime.get("custom_hooks") if isinstance(runtime, dict) else None
    if not isinstance(hooks, list):
        return None
    out: list[dict] = []
    for rec in hooks:
        if not isinstance(rec, dict):
            continue
        sha = str(rec.get("sha256") or "")
        if not sha:
            continue
        row: dict = {
            "name": str(rec.get("name") or ""),
            "path": str(rec.get("path") or ""),
            "sha256": sha,
        }
        size = rec.get("bytes")
        if isinstance(size, int) and not isinstance(size, bool):
            row["bytes"] = size
        out.append(row)
    return out or None


def _run_inventory_stage(inventory_mod, apk: Path, *, cfg: C.Config, strict: bool, log_ok: bool = True, platform: str = "auto") -> int | None:
    """Run `inventory` for one target and record an honest status either way."""
    def wd() -> Path:
        # Every stage resolves its work directory *after* it ran: the run is
        # what discovers the target's package (an .aab resolves while it is
        # extracted), and the pre-run fallback named after the APK file is the
        # wrong place to record a status.
        return C.workdir_for(apk, cfg=cfg)

    def _run():
        if _resolve_is_ios(apk, platform):
            from lib.ios import inventory_ipa
            _inv_wd, data = inventory_ipa(apk, cfg=cfg)
        else:
            data = inventory_mod.inventory(apk, cfg=cfg)
        return data

    def _on_ok(data, started):
        sha = data.get("sha256") if isinstance(data, dict) else None
        PL.record_stage_run(
            wd(),
            "inventory",
            status="ok",
            started=started,
            cfg=cfg,
            artefacts=["inventory.json"],
            apk_sha256=sha,
        )
        if log_ok:
            pkg_val = data.get("package") if isinstance(data, dict) else None
            sha_val = str(sha or "")[:16]
            C.ok(f"{apk.name}: package={pkg_val} sha256={sha_val}...")

    return PL.run_stage(PL.stage_spec("inventory"), workdir=wd, cfg=cfg,
                        strict=strict, run=_run, on_ok=_on_ok)


def _run_static_stage(
    static_mod,
    apk: Path,
    *,
    skip_decompile: bool,
    include_sdk_sources: bool | None,
    cfg: C.Config,
    strict: bool,
    platform: str = "auto",
    ios_optional_tools: bool | None = None,
) -> int | None:
    """Run `static` for one target (Android decode/decompile/scan or iOS IPA)."""
    def wd() -> Path:
        # Every stage resolves its work directory *after* it ran: the run is
        # what discovers the target's package (an .aab resolves while it is
        # extracted), and the pre-run fallback named after the APK file is the
        # wrong place to record a status.
        return C.workdir_for(apk, cfg=cfg)

    def _run(deadline: C.StageDeadline | None = None):
        # The recorder is toggled only around the analyse call so a nested
        # stage-run re-entry is never mistaken for this one.
        ext_var = getattr(static_mod, "_EXTERNAL_STAGE_RECORDER", None)
        token = ext_var.set(True) if ext_var is not None else None
        try:
            if _resolve_is_ios(apk, platform):
                # The iOS inspection is bounded by construction (its extractor
                # caps bundle/Mach-O reads up front), so it takes no deadline
                # parameter; an over-budget iOS run still reports
                # budget_exceeded on its marker.
                from lib.ios import analyse_ipa
                return analyse_ipa(apk, cfg=cfg, run_optional_tools=ios_optional_tools)
            return static_mod.analyse_apk(
                apk,
                skip_decompile=skip_decompile,
                include_sdk_sources=include_sdk_sources,
                cfg=cfg,
                deadline=deadline,
            )
        finally:
            if ext_var is not None and token is not None:
                ext_var.reset(token)

    def _on_ok(res, started):
        cache_info = res.get("cache") if isinstance(res, dict) else None
        tool_vers = (cache_info or {}).get("tool_versions") if isinstance(cache_info, dict) else None
        apk_sha = res.get("hash") if isinstance(res, dict) else None
        PL.record_stage_run(
            wd(),
            "static",
            status="ok",
            started=started,
            cfg=cfg,
            artefacts=["static.json", "inventory.json"],
            cache=cache_info,
            tool_versions=tool_vers,
            apk_sha256=apk_sha,
        )
        if isinstance(res, dict):
            if "counts" in res:
                C.ok(f"{res['package']}: {res['counts']}")
            else:
                C.ok(f"{res.get('package', apk.stem)}: {len(res.get('findings') or [])} finding(s) [iOS]")

    return PL.run_stage(PL.stage_spec("static"), workdir=wd, cfg=cfg,
                        strict=strict, run=_run, on_ok=_on_ok)


def _run_sbom_stage(sbom_mod, apk: Path, *, cfg: C.Config, strict: bool) -> int | None:
    """Export this app's SBOM; record an honest status either way."""
    def wd() -> Path:
        # Every stage resolves its work directory *after* it ran: the run is
        # what discovers the target's package (an .aab resolves while it is
        # extracted), and the pre-run fallback named after the APK file is the
        # wrong place to record a status.
        return C.workdir_for(apk, cfg=cfg)

    def _run():
        eff_apk = PL.effective_target(apk, cfg=cfg)
        return sbom_mod.export_sbom(eff_apk, cfg=cfg), wd()

    def _on_ok(result, started):
        info, info_wd = result
        # Record exactly what this run wrote: SPDX output is config-gated.
        artefacts = [Path(info["cdx"]).name]
        if info.get("spdx"):
            artefacts.append(Path(info["spdx"]).name)
        _raw_inv = C.read_json(info_wd / "inventory.json")
        inv = _raw_inv if isinstance(_raw_inv, dict) else {}
        apk_sha = inv.get("sha256") or info.get("apk_sha256") or None
        PL.record_stage_run(
            info_wd,
            "sbom",
            status="ok",
            started=started,
            cfg=cfg,
            artefacts=artefacts,
            apk_sha256=apk_sha,
        )
        C.ok(f"{apk.name}: sbom -> {info['components']} component(s) "
             f"({' + '.join(artefacts)})")
        fp = info.get("fingerprinting") or {}
        if fp.get("truncated"):
            # A capped scan means the inventory may be incomplete: say so
            # instead of presenting a truncated fingerprint as a complete one.
            kind = "iOS" if _resolve_is_ios(apk, "auto") else "DEX"
            C.warn(f"sbom: {kind} fingerprinting incomplete ({C.redact(str(fp.get('reason') or ''))})")

    def _on_not_run(reason, _started):
        C.info(f"{apk.name}: sbom not run ({reason})")

    return PL.run_stage(PL.stage_spec("sbom"), workdir=wd, cfg=cfg,
                        strict=strict, run=_run, on_ok=_on_ok, on_not_run=_on_not_run)


def _run_optional_plugin_stage(
    plugin_runner,
    apk: Path,
    *,
    cfg: C.Config,
    strict: bool,
    manifest: dict,
) -> int | None:
    """Run an optional subprocess analyzer plugin and record its stage outcome."""
    spec = PL.plugin_spec(manifest)
    pname = spec.name
    stage = spec.manifest_stage()
    artefact = str(manifest.get("artefact") or f"findings.{pname}.json")

    def wd() -> Path:
        # Every stage resolves its work directory *after* it ran: the run is
        # what discovers the target's package (an .aab resolves while it is
        # extracted), and the pre-run fallback named after the APK file is the
        # wrong place to record a status.
        return C.workdir_for(apk, cfg=cfg)

    def _run():
        eff_apk = PL.effective_target(apk, cfg=cfg)
        return plugin_runner.run_plugin(manifest, apk=eff_apk, cfg=cfg, workdir=wd())

    def _on_ok(res, started):
        # A plugin whose artefact self-declares an incomplete engine scan
        # (e.g. Semgrep engine errors or skipped targets) records the existing
        # "partial" stage status - the same mechanism a batch stage uses -
        # instead of a clean "ok".  The plugin-host status vocabulary is
        # unchanged; the incomplete scan just cannot read as a clean pass.
        # The reason is redacted here as a safety net, like every batch-stage
        # reason: the manifest must not depend on the producer remembering to.
        partial_reason = C.redact(str(res.get("partial_reason") or "").strip())
        # Engine/tool provenance the artefact self-declares (e.g. the analyzer
        # or database version it ran against) rides the manifest entry the same
        # way the core stages' tool_versions do: additive, ok-markers only.
        tool_vers = res.get("tool_versions") or None
        if partial_reason:
            PL.record_stage_run(wd(), stage, status="partial", started=started,
                                cfg=cfg, artefacts=[artefact],
                                reason=partial_reason,
                                tool_versions=tool_vers,
                                network_isolation=res.get("network_isolation"),
                                config_keys_forwarded=res.get("config_keys_forwarded"))
            C.warn(f"{apk.name}: {pname} partial "
                   f"({res.get('findings', 0)} finding(s); {partial_reason})")
            return
        PL.record_stage_run(wd(), stage, status="ok", started=started, cfg=cfg,
                            artefacts=[artefact],
                            tool_versions=tool_vers,
                            network_isolation=res.get("network_isolation"),
                            config_keys_forwarded=res.get("config_keys_forwarded"))
        C.ok(f"{apk.name}: {pname} -> {res.get('findings', 0)} finding(s)")

    def _on_not_run(res, started):
        reason = str(res.get("reason") or "disabled by config")
        PL.record_stage_run(wd(), stage, status="not_run", started=started, cfg=cfg,
                            reason=reason)
        # Announcing "running via explicit --name override" and then saying
        # nothing leaves the impression the analyzer ran; surface the real
        # outcome on the console the way the apkid stage already does.
        C.info(f"{apk.name}: {pname} not run ({C.redact(reason)})")

    return PL.run_plugin_stage(spec, workdir=wd, cfg=cfg, strict=strict,
                               run=_run, on_ok=_on_ok, on_not_run=_on_not_run)


def _run_osv_scanner_stage(
    plugin_runner,
    apk: Path,
    *,
    cfg: C.Config,
    strict: bool,
    manifest: dict,
) -> int | None:
    """Run the optional offline OSV-Scanner plugin when explicitly enabled."""
    return _run_optional_plugin_stage(
        plugin_runner,
        apk,
        cfg=cfg,
        strict=strict,
        manifest=manifest,
    )


def _run_apkid_stage(
    plugin_runner,
    apk: Path,
    *,
    cfg: C.Config,
    strict: bool,
    manifest: dict | None = None,
) -> int | None:
    spec = PL.stage_spec("apkid")

    def wd() -> Path:
        # Every stage resolves its work directory *after* it ran: the run is
        # what discovers the target's package (an .aab resolves while it is
        # extracted), and the pre-run fallback named after the APK file is the
        # wrong place to record a status.
        return C.workdir_for(apk, cfg=cfg)

    if manifest is None:
        manifest = plugin_runner.discover().get("apkid")
    if manifest is None:
        # No manifest means there is nothing to run and nothing to time: the
        # uniform contract below owns the clock for every real run.
        reason = "apkid plugin manifest missing or invalid"
        PL.record_stage_run(wd(), "apkid", status="unavailable",
                            started=time.monotonic(), cfg=cfg, reason=reason)
        C.warn(f"apkid: {reason}")
        return 2 if strict else None
    artefact = str(manifest.get("artefact") or "findings.apkid.json")

    def _run():
        eff_apk = PL.effective_target(apk, cfg=cfg)
        res = plugin_runner.run_plugin(manifest, apk=eff_apk, cfg=cfg, workdir=wd())
        if isinstance(res, dict) and str(res.get("status") or "") == "ok":
            if not (wd() / artefact).is_file():
                return {
                    **res,
                    "status": "error",
                    "reason": f"apkid artefact missing: {artefact}",
                }
        return res

    def _on_ok(res, started):
        art_path = wd() / artefact
        art_exists = art_path.is_file()
        if not art_exists and str(res.get("status") or "") == "ok":
            reason = f"apkid artefact missing: {artefact}"
            PL.record_stage_run(wd(), "apkid", status="error", started=started, cfg=cfg,
                                reason=reason,
                                network_isolation=res.get("network_isolation"),
                                config_keys_forwarded=res.get("config_keys_forwarded"))
            C.warn(f"{apk.name}: {reason}")
            return
        doc = C.read_json(art_path) if art_exists else None
        counts = doc.get("counts", {}) if isinstance(doc, dict) else {}
        ver = str(doc.get("apkid_version") or "").strip() if isinstance(doc, dict) else ""
        tool_vers = {"apkid": ver} if ver else None
        PL.record_stage_run(wd(), "apkid", status="ok", started=started, cfg=cfg,
                            artefacts=([artefact] if art_exists else None),
                            tool_versions=tool_vers,
                            network_isolation=res.get("network_isolation"),
                            config_keys_forwarded=res.get("config_keys_forwarded"))
        C.ok(f"{apk.name}: apkid {counts}")

    def _on_not_run(res, started):
        PL.record_stage_run(wd(), "apkid", status="not_run", started=started, cfg=cfg,
                            reason=str(res.get("reason") or "disabled by config"))
        C.info(f"{apk.name}: apkid disabled by config")

    return PL.run_plugin_stage(spec, workdir=wd, cfg=cfg, strict=strict,
                               run=_run, on_ok=_on_ok, on_not_run=_on_not_run)


def _run_sca_stage(sca_mod, apks: list[Path], *, cfg: C.Config, strict: bool) -> tuple[int, int | None]:
    return PL.run_batch_stage(
        PL.stage_spec("sca"),
        cfg=cfg,
        strict=strict,
        targets=list(apks),
        run=lambda paths, _included, deadline=None: sca_mod.run(paths, cfg=cfg, deadline=deadline),
        rule=PL.SCA_RULE,
        resolve=True,
    )


def _run_mobsf_stage(
    mobsf_mod,
    apks: list[Path],
    *,
    cfg: C.Config,
    strict: bool,
    lock: threading.Lock | None = None,
) -> tuple[int, int | None]:
    enabled = C.config_bool(cfg, "mobsf.enabled", False)
    # Engine provenance for the run manifest (resolved image reference,
    # container image ID, MobSF version): collected once for the batch,
    # recorded on ok markers only, and never allowed to fail the scan.
    facts: dict[str, str] | None = None
    if enabled:
        try:
            facts = mobsf_mod.engine_facts(cfg) or None
        except Exception as exc:
            C.warn(f"mobsf: engine facts unavailable: {C.redact(str(exc))}")
            facts = None
    guard = lock if lock is not None else nullcontext()
    with guard:
        started = time.monotonic()

        def _select(entry: PL.BatchTarget) -> tuple[bool, str | None]:
            """Refuse the AAB targets whose protobuf manifest MobSF cannot read."""
            from lib import aab as AAB

            if entry.target is None:
                return True, None
            aab_meta = AAB.resolve_aab_meta(entry.effective, cfg=cfg) if AAB.is_aab(entry.target) else None
            if enabled and isinstance(aab_meta, dict) and aab_meta.get("split_dynamic_limited"):
                return False, (
                    f"{entry.target.name}: MobSF scan requires bundletool (pure-Python AAB base "
                    "has protobuf AndroidManifest.xml)"
                )
            return True, None

        return PL.run_batch_stage(
            PL.stage_spec("mobsf"),
            cfg=cfg,
            strict=strict,
            targets=list(apks),
            run=lambda paths, _included, deadline=None: (
                mobsf_mod.run(paths, cfg=cfg, deadline=deadline) if paths else 0
            ),
            rule=PL.MOBSF_RULE,
            select=_select,
            resolve=True,
            started=started,
            tool_versions=facts,
        )


def _pkg_workdir_is_ios(pkg: str | None, cfg: C.Config) -> bool:
    """Return True if an existing workdir for ``pkg`` belongs to an iOS target."""
    if not pkg:
        return False
    wd = C.work_dir(cfg=cfg) / C.slugify(pkg)
    for fname in ("inventory.json", "static.json"):
        doc = C.read_json(wd / fname)
        if isinstance(doc, dict) and str(doc.get("platform") or "").strip().lower() == "ios":
            return True
    return False


def _run_dynamic_stage(
    dyn_mod,
    apks: list[Path],
    *,
    pkg: str | None,
    duration: int | None,
    opts: dict | None,
    via_proxy: bool,
    cfg: C.Config,
    strict: bool,
    lock: threading.Lock | None = None,
    platform: str = "auto",
    no_clear: bool = False,
    exercise: str | None = None,
    attach: bool = False,
    proxy_engine: str = "zap",
    custom_hooks: list[str] | None = None,
) -> tuple[int, int | None]:
    guard = lock if lock is not None else nullcontext()
    with guard:
        started = time.monotonic()
        entries = [
            PL.batch_entry(PL.stage_spec("dynamic"), target=apk, cfg=cfg,
                           artefact="dynamic/findings.json", started=started)
            for apk in apks
        ]
        if not apks and pkg:
            # --pkg only run: the work directory itself is the target, so there
            # is no artefact to snapshot before the run.
            entries.append(PL.batch_entry(
                PL.stage_spec("dynamic"),
                target=None,
                cfg=cfg,
                artefact="dynamic/findings.json",
                effective=C.work_dir(cfg=cfg) / C.slugify(pkg),
                prescan=False,
            ))
        dyn_extra: dict[str, object] = {}
        if no_clear:
            dyn_extra["no_clear"] = True
        if exercise is not None:
            dyn_extra["exercise"] = exercise
        if attach:
            dyn_extra["attach"] = True
        if proxy_engine and proxy_engine != "zap":
            dyn_extra["proxy_engine"] = proxy_engine

        def _run(paths, _included):
            ios_apks = [a for a in apks if _resolve_is_ios(a, platform)]
            android_apks = [a for a in apks if not _resolve_is_ios(a, platform)]
            # A non-.ipa target routed through the iOS dynamic stage would write
            # iOS-shaped (finding-free) results over the Android work directory
            # and read as a successful dynamic run. Refuse the misroute instead
            # of silently destroying the Android results.
            for _ios_a in ios_apks:
                if not str(_ios_a).lower().endswith(".ipa"):
                    C.die(f"--platform ios cannot route {_ios_a.name} through the iOS "
                          "dynamic stage (it is not an .ipa); re-run without --platform ios "
                          "to audit this Android target")
            if not apks:
                plat_norm = str(platform or "auto").lower().strip()
                if plat_norm == "ios" or (plat_norm == "auto" and _pkg_workdir_is_ios(pkg, cfg)):
                    from lib.ios import run_ios_dynamic
                    if no_clear or (exercise and exercise != "none"):
                        C.info("iOS dynamic stage ignores Android --no-clear/--exercise flags")
                    ios_kwargs = {"attach": True} if attach else {}
                    try:
                        return run_ios_dynamic([], pkg=pkg, duration=duration, opts=opts,
                                               cfg=cfg, via_proxy=via_proxy,
                                               proxy_engine=proxy_engine,
                                               custom_hooks=custom_hooks, **ios_kwargs)
                    except C.StageFailure as exc:
                        # A --pkg-only run has no target path, so the driver
                        # keys its declared failures by bundle id while the
                        # batch orchestrator matches by the entry's workdir
                        # path.  Translate by matching the bundle id against
                        # each entry's workdir slug - never a cross product of
                        # entries x reasons, which would attach the wrong
                        # reason to an entry if the shapes ever changed.
                        translated: dict[str, str] = {}
                        for e in _included:
                            dest = str(e.effective) if e.effective is not None else str(e.workdir)
                            for key, reason in exc.failures.items():
                                if C.slugify(key) == e.workdir.name:
                                    translated[dest] = reason
                        if translated:
                            raise C.StageFailure(str(exc), failures=translated,
                                                 rc=exc.rc) from exc
                        raise
                return dyn_mod.run([], pkg=pkg, duration=duration, opts=opts, via_proxy=via_proxy,
                                   cfg=cfg, custom_hooks=custom_hooks, **dyn_extra)
            failures: dict[str, str] = {}
            failure_rc = 0
            # Per-platform anonymous declarations: a driver that raised
            # StageFailure without naming a target (or, for iOS, reported
            # failure through a bare exit code) still declares a failure, and
            # its targets must not read ok behind the other platform's named
            # failures.
            android_anon = ""
            ios_anon = ""
            rc = 0
            if android_apks:
                try:
                    rc = dyn_mod.run(
                        android_apks,
                        pkg=pkg,
                        duration=duration,
                        opts=opts,
                        via_proxy=via_proxy,
                        cfg=cfg,
                        custom_hooks=custom_hooks,
                        **dyn_extra,
                    )
                except C.StageFailure as exc:
                    # The Android driver declares its per-target failures; keep
                    # them and still give the iOS targets their run - one
                    # uncooperative platform must not discard the other's batch.
                    failures.update(exc.failures)
                    failure_rc = failure_rc or exc.rc
                    rc = exc.rc if rc == 0 else rc
                    if not exc.failures:
                        android_anon = C.redact(str(exc))
            if ios_apks:
                from lib.ios import run_ios_dynamic
                if no_clear or (exercise and exercise != "none"):
                    C.info("iOS dynamic stage ignores Android --no-clear/--exercise flags")
                ios_kwargs = {"attach": True} if attach else {}
                try:
                    ios_rc = run_ios_dynamic(
                        ios_apks,
                        pkg=pkg,
                        duration=duration,
                        opts=opts,
                        cfg=cfg,
                        via_proxy=via_proxy,
                        proxy_engine=proxy_engine,
                        custom_hooks=custom_hooks,
                        **ios_kwargs,
                    )
                except C.StageFailure as exc:
                    failures.update(exc.failures)
                    failure_rc = failure_rc or exc.rc
                    rc = exc.rc if rc == 0 else rc
                    if not exc.failures:
                        ios_anon = C.redact(str(exc))
                except C.StageUnavailable as exc:
                    # No iOS device/Gadget.  A pure-iOS batch could not run at
                    # all, so the documented StageUnavailable -> not_run
                    # (strict 2) contract applies unchanged.  In a mixed batch
                    # the Android half ran (or declared failures) and its
                    # results must stand, so the iOS targets are named failed
                    # with the unavailability reason instead of letting a
                    # stage-wide "cannot run" recording erase them.
                    if not android_apks:
                        raise
                    reason = f"iOS dynamic unavailable: {C.redact(str(exc))}"
                    for _ios_a in ios_apks:
                        failures.setdefault(str(_ios_a), reason)
                    failure_rc = failure_rc or 1
                    rc = rc if rc != 0 else 1
                else:
                    rc = ios_rc if rc == 0 else rc
                    if ios_rc:
                        # A bare exit code declares the failure but carries no
                        # reason and cannot be partitioned, so its targets are
                        # recorded unnamed rather than believed.
                        failure_rc = failure_rc or ios_rc
                        ios_anon = ios_anon or "iOS dynamic run failed (no target named)"
                if android_anon:
                    for _an_a in android_apks:
                        failures.setdefault(str(_an_a),
                                            f"dynamic analysis failed: {android_anon}")
                if ios_anon:
                    for _ios_a in ios_apks:
                        failures.setdefault(str(_ios_a),
                                            f"iOS dynamic analysis failed: {ios_anon}")
            if failures:
                raise C.StageFailure(
                    f"dynamic analysis failed for {len(failures)} target(s)",
                    failures=failures,
                    rc=failure_rc or 1,
                )
            return rc

        return PL.run_batch_stage(PL.stage_spec("dynamic"), cfg=cfg, strict=strict,
                                  targets=entries, run=_run, rule=PL.DYNAMIC_RULE,
                                  started=started,
                                  custom_hooks=_dynamic_custom_hook_provenance)


def _load_compare_snapshot(compare_path: str) -> dict:
    cp = Path(compare_path)
    if not cp.is_file():
        C.die(f"--compare report not found or not a file: {cp}")
    try:
        doc = json.loads(cp.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        C.die(f"cannot read --compare report {cp}: {exc}")
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        C.die(f"--compare report {cp} must be a SecAudit JSON object containing a 'findings' list")
    return doc


_REPORT_STAGE_ARTEFACTS = ("findings.all.json", "coverage.json")


def _existing_report_artefacts(wd: Path) -> list[str]:
    """The report stage artefacts that actually exist in ``wd``.

    A stage marker may only name artefacts the run produced: a render that
    was refused mid-way (or whose outputs were reclaimed) must not have its
    marker vouch for files that are not there.
    """
    return [name for name in _REPORT_STAGE_ARTEFACTS if (wd / name).is_file()]


def _record_report_outcomes(
    rc: int,
    apks: list[Path],
    *,
    started: float,
    cfg: C.Config,
) -> set[str]:
    """Record the report stage marker per target from ``run()``'s outcomes.

    ``run()`` returns the exit code as an ``int`` subclass carrying one
    outcome per target (``ok`` with the rendered path, or ``error`` with a
    capped, redacted reason), so a refused render is recorded ``error``
    instead of silently counting as a successful stage run.  A bare-integer
    rc — code that replaced ``run()`` and returns a plain exit code — carries
    no per-target detail: ``ok`` is then recorded for existing work
    directories only when the rc itself declares success, and a failing rc
    vouches for no target.

    Returns the set of targets (by ``str`` path) whose report could not be
    rendered, for the downstream workflows to skip.
    """
    raw_outcomes = getattr(rc, "outcomes", None)
    outcomes = list(raw_outcomes) if isinstance(raw_outcomes, (list, tuple)) else None
    if outcomes is None:
        if rc == 0:
            for apk in apks:
                wd = C.workdir_for(apk, cfg=cfg)
                if wd.is_dir():
                    _record_stage_run(
                        wd,
                        "report",
                        status="ok",
                        started=started,
                        cfg=cfg,
                        artefacts=_existing_report_artefacts(wd),
                    )
        return set()
    failed: set[str] = set()
    for oc in outcomes:
        wd = C.workdir_for(oc.target, cfg=cfg)
        if oc.status != "ok":
            failed.add(str(oc.target))
            _record_stage_run(
                wd,
                "report",
                status="error",
                reason=oc.reason,
                started=started,
                cfg=cfg,
            )
        elif wd.is_dir():
            _record_stage_run(
                wd,
                "report",
                status="ok",
                started=started,
                cfg=cfg,
                artefacts=_existing_report_artefacts(wd),
            )
    return failed


def _run_report_stage(report_mod, apks: list[Path], args, *, cfg: C.Config, strict: bool) -> int:
    from lib import continuous
    from lib import coverage as COV

    started = time.monotonic()
    compare_arg = getattr(args, "compare", None)
    bundle_arg = getattr(args, "bundle", None)
    explain_arg = getattr(args, "explain_score", False)
    fail_on_regression = getattr(args, "fail_on_regression", False)
    include_potential = getattr(args, "include_potential", False)
    export_trackers = getattr(args, "export_trackers", None)

    # Fail fast on argument shapes that only make sense for one target, before
# any report work runs.
    if (compare_arg or bundle_arg) and not apks:
        C.die("--compare/--bundle require a target APK/IPA; pass --apk <path>")
    if (compare_arg or bundle_arg) and len(apks) > 1:
        C.die("--compare and --bundle target a single APK/IPA; pass --apk <path>")

    prev_doc: dict | None = getattr(args, "_compare_doc", None)
    if prev_doc is None and compare_arg:
        prev_doc = _load_compare_snapshot(compare_arg)
    fmt = getattr(args, "format", "markdown")
    compact_json = bool(getattr(args, "compact_json", False))

    try:
        rc = report_mod.run(
            apks,
            fail_on=getattr(args, "fail_on", None),
            fail_on_confidence=getattr(args, "fail_on_confidence", None),
            include_potential=include_potential,
            fail_on_coverage=getattr(args, "fail_on_coverage", False),
            coverage_gate=getattr(args, "coverage_gate", "stage"),
            coverage_profile=getattr(args, "coverage_profile", None),
            fmt=fmt,
            cfg=cfg,
            compact_json=compact_json,
            export_trackers=export_trackers,
        )
        failed_targets = _record_report_outcomes(rc, apks, started=started, cfg=cfg)
        # Opt-in continuous assessment: durable finding_id -> run history.
        if continuous.is_history_enabled(cfg):
            for apk in apks:
                if str(apk) in failed_targets:
                    C.warn(f"continuous: no history recorded for {apk.name}: "
                           f"the report could not be rendered")
                    continue
                wd = C.workdir_for(apk, cfg=cfg)
                if not wd.is_dir():
                    continue
                try:
                    # Same split the rendered JSON report uses, from the same
                    # shared per-app view model, so history tracks every bucket
                    # the regression gate sees and can never drift from the
                    # report's §1 populations: third-party findings are
                    # recorded as sdk (not first-party primary), refuted
                    # findings are tracked instead of dropped, and positive
                    # controls are recorded in their own bucket — primary is
                    # defects-only, matching the report's population.
                    doc = report_mod.build_history_doc(
                        apk, include_potential=include_potential, cfg=cfg)
                    delta = continuous.trend_summary(wd, doc, cfg=cfg)
                    continuous.record_history(wd, doc, cfg=cfg)
                    post = continuous.trend_summary(wd, cfg=cfg)
                    if "delta" in delta:
                        post["delta"] = delta["delta"]
                    trend_lines = [
                        line.strip()
                        for line in continuous.format_trend_text(post).splitlines()[:2]
                        if line.strip()
                    ]
                    if trend_lines:
                        C.ok(C.redact(f"{wd.name}: {' | '.join(trend_lines)}"))
                except (OSError, ValueError, TypeError) as exc:
                    # Programming bugs (KeyError et al.) propagate: history
                    # recording only absorbs the environmental failures.
                    C.warn(f"continuous: history recording failed for {wd.name}: {exc}")
        if explain_arg:
            for apk in apks:
                if str(apk) in failed_targets:
                    C.warn(f"skipping --explain-score for {apk.name}: "
                           f"the report could not be rendered")
                    continue
                slug = C.workdir_for(apk, cfg=cfg).name
                findings = report_mod.load_findings(slug, cfg=cfg)
                exp = report_mod.explain_score(
                    findings,
                    include_potential=include_potential,
                    cfg=cfg,
                )
                print(f"=== {slug} ===")
                print(report_mod.format_explain_score_text(exp))
        # --compare and --bundle consume one target's rendered report; a
        # target whose report could not be rendered has nothing for them to
        # read, so they are skipped instead of dressing up a stale or partial
        # artefact as this run's result.
        primary_failed = bool(apks) and str(apks[0]) in failed_targets
        if primary_failed and (prev_doc is not None or bundle_arg):
            C.warn(f"skipping --compare/--bundle for {apks[0].name}: "
                   f"the report could not be rendered")
        if prev_doc is not None and apks and not primary_failed:
            wd = C.workdir_for(apks[0], cfg=cfg)
            slug = wd.name
            json_report_path = C.reports_dir(cfg=cfg) / f"{slug}-report.json"
            if fmt.lower() == "json" and json_report_path.is_file():
                cur_doc = json.loads(json_report_path.read_text(encoding="utf-8"))
            else:
                # The compare snapshot must carry the same profile metadata the
                # rendered report does; main() already validated the name.
                from lib import coverage as _cov

                cov_profile_arg = getattr(args, "coverage_profile", None)
                cur_doc = report_mod.build_json_report_doc(
                    apks[0],
                    include_potential=include_potential,
                    cfg=cfg,
                    compact_json=compact_json,
                    coverage_profile=(
                        _cov.resolve_profile(cov_profile_arg, cfg=cfg)
                        if cov_profile_arg else None
                    ),
                )
            # Source-aware diff: absence is only remediation when the stage
            # that produces the finding actually measured the surface this
            # run.  A missing/error/stale/unverified source classifies the
            # absence as unmeasured instead of fixed.
            cur_status = COV.stage_status(
                wd,
                stale_after_days=int(cfg.get("report.stale_after_days", 30) or 30),
                cfg=cfg,
            )
            diff = report_mod.compare_reports(cur_doc, prev_doc, current_status=cur_status)
            cur_pkg = str(diff.get("current_package") or "").strip()
            prev_pkg = str(diff.get("previous_package") or "").strip()
            if cur_pkg and prev_pkg and cur_pkg != prev_pkg:
                C.die(f"--compare package mismatch: current={cur_pkg!r}, previous={prev_pkg!r}")
            # Machine-readable diff artefact for CI trend storage (deterministic).
            # Written through the shared atomic writer so a crash mid-write can
            # never leave a truncated diff for scripts/compare_runs.py to trip
            # on; sort_keys keeps it byte-stable across differently-ordered
            # previous reports.
            diff_path = C.reports_dir(cfg=cfg) / f"{slug}-compare.json"
            try:
                C.write_json(diff_path, diff, sort_keys=True)
                C.ok(f"compare diff written: {diff_path}")
            except OSError as exc:
                C.warn(f"could not write compare diff {diff_path}: {C.redact(str(exc))}")
            print(f"=== {slug} ===")
            print(report_mod.format_compare_text(diff))
            if fail_on_regression and continuous.regression_findings(diff):
                C.err("differential regression: new or worsened findings vs the previous report")
                return 3
        if bundle_arg and apks and not primary_failed:
            wd = C.workdir_for(apks[0], cfg=cfg)
            slug = wd.name
            ext = {"markdown": "md", "md": "md", "json": "json", "sarif": "sarif",
                   "html": "html", "pdf": "pdf"}.get(fmt.lower(), "md")
            rep_file = C.reports_dir(cfg=cfg) / f"{slug}-report.{ext}"
            if not rep_file.is_file():
                C.die(f"bundle: rendered report not found: {rep_file}")
            try:
                out_zip = report_mod.export_evidence_bundle(
                    wd, Path(bundle_arg), extra_files=[rep_file], cfg=cfg)
            except (FileNotFoundError, ValueError, OSError) as exc:
                C.die(f"bundle: {exc}")
            C.ok(f"evidence bundle written: {out_zip}")
        return rc
    except C.StageUnavailable as exc:
        C.err(f"report: {exc}")
        return 2 if strict else 0


def _print_setup_rows(title: str, rows: list[tuple[str, str, str]]) -> int:
    """Print PASS/WARN/FAIL setup rows and return 1 if any row is FAIL."""
    print(f"=== SecAudit setup {title} ({C.now_iso()}) ===\n")
    for name, status, detail in rows:
        print(f"  [{status}] {name:<24} {detail}")
    fails = sum(1 for _, status, _ in rows if status == "FAIL")
    warns = sum(1 for _, status, _ in rows if status == "WARN")
    passes = len(rows) - fails - warns
    print(f"\n{passes} pass, {warns} warn, {fails} fail")
    return 1 if fails else 0


def _setup_doctor(cfg: C.Config | dict) -> list[tuple[str, str, str]]:
    """Collect prerequisite checks for dynamic analysis."""
    from lib import device as D
    from lib import frida_setup as FS
    from lib import mobsf as M
    from lib import preflight as PF
    from lib import zap as Z

    rows: list[tuple[str, str, str]] = []
    # JDK 21
    jdk = C.java_bin(cfg=cfg)
    if Path(jdk).is_file():
        rows.append(("jdk", "PASS", jdk))
    else:
        rows.append(("jdk", "FAIL", "not found (install JDK 21 and set JAVA_HOME or tools.java_jdk21)"))
    # Android SDK + adb
    sdk = C.get_android_sdk(cfg=cfg)
    if sdk is not None and sdk.exists():
        rows.append(("android_sdk", "PASS", str(sdk)))
    else:
        rows.append(("android_sdk", "WARN", "not detected (set ANDROID_HOME or tools.android_sdk)"))
    adb_bin = C.which("adb")
    rows.append(("adb", "PASS", adb_bin) if adb_bin else ("adb", "FAIL", "not found on PATH (install Android platform-tools)"))
    # Emulator & AVDs
    target_avd = str((cfg.get("device") or {}).get("emulator_default") or "")
    emu = D.emulator_status(avd=target_avd or None)
    if emu["emulator_bin"]:
        rows.append(("emulator_bin", "PASS", str(emu["emulator_bin"])))
    else:
        rows.append(("emulator_bin", "WARN", "emulator binary not found (install Android emulator or connect a device)"))
    if emu["avds"]:
        if target_avd and not emu["target_avd_found"]:
            rows.append(("emulator_avd", "WARN", f"default AVD '{target_avd}' not in {', '.join(emu['avds'])}"))
        else:
            rows.append(("emulator_avd", "PASS", ", ".join(emu["avds"])))
    else:
        rows.append(("emulator_avd", "WARN", "no AVDs found (create one in Android Studio or avdmanager)"))
    if emu["devices"]:
        rows.append(("adb_devices", "PASS", ", ".join(emu["devices"])))
    else:
        rows.append(("adb_devices", "WARN", "no connected device/emulator (start an AVD or attach USB device)"))
    # Docker
    docker_bin = C.which("docker")
    rows.append(("docker", "PASS", docker_bin) if docker_bin else ("docker", "WARN", "not found on PATH (required for local MobSF container)"))
    # Frida
    frida_info = FS.check_availability()
    if frida_info["frida_bin_exists"] and frida_info["module_importable"]:
        ver = f"v{frida_info['version']}" if frida_info["version"] else "installed"
        rows.append(("frida", "PASS", f"{ver} ({frida_info['frida_bin']})"))
    else:
        detail = frida_info["error"] or f"missing {frida_info['frida_bin']} (install frida-tools in .venv)"
        rows.append(("frida", "FAIL", detail))
    if frida_info["cached_servers"]:
        rows.append(("frida_server_cache", "PASS", ", ".join(frida_info["cached_servers"])))
    else:
        rows.append(("frida_server_cache", "WARN", "no cached frida-server in .frida (auto-fetched on first dynamic run)"))
    # ZAP binary (optional passive proxy)
    zap_path = C.tool("zap_sh", cfg=cfg)
    if zap_path and Path(zap_path).exists():
        zap_ver = PF.detect_tool_version("zap", zap_path, cfg=cfg)
        rows.append(("zap_tool", "PASS", f"{zap_path} (v{zap_ver})" if zap_ver else str(zap_path)))
    else:
        rows.append(("zap_tool", "WARN", "not found (run scripts/fetch_tools.py for passive proxy capture)"))
    # Service reachability summary
    mob = M.check_reachability(cfg=cfg)
    if not mob["enabled"]:
        rows.append(("mobsf_api", "WARN", "disabled in config (mobsf.enabled=false)"))
    elif mob["reachable"]:
        rows.append(("mobsf_api", "PASS", f"{mob['api_url']} (HTTP 200)"))
    else:
        rows.append(("mobsf_api", "WARN", f"{mob['api_url']} unreachable (run: ./sec-audit mobsf start)"))
    zap_info = Z.check_reachability(cfg=cfg)
    if zap_info["api_reachable"]:
        ver = f" (v{zap_info['api_version']})" if zap_info["api_version"] else ""
        rows.append(("zap_api", "PASS", f"{zap_info['host']}:{zap_info['api_port']}{ver}"))
    else:
        rows.append(("zap_api", "WARN", f"{zap_info['host']}:{zap_info['api_port']} unreachable (run: ./sec-audit zap start)"))
    return rows


def _setup_env(cfg: C.Config | dict) -> list[tuple[str, str, str]]:
    """Collect .env, API key environment variable, and key configuration checks."""
    from lib import mobsf as M
    from lib import zap as Z

    rows: list[tuple[str, str, str]] = []
    env_file = C.ROOT / ".env"
    if env_file.is_file():
        rows.append((".env", "PASS", str(env_file)))
    else:
        rows.append((".env", "WARN", f"not found at {env_file} (copy .env.example to .env if using API keys)"))
    mob = M.check_reachability(cfg=cfg)
    if mob["env_key_set"]:
        rows.append((mob["api_key_env"], "PASS", "set in environment"))
    elif mob["key_file_exists"]:
        rows.append((mob["api_key_env"], "PASS", f"using key file ({mob['key_file']})"))
    else:
        rows.append((mob["api_key_env"], "WARN", f"not set in env or {mob['key_file']} (set before running mobsf)"))
    zap_info = Z.check_reachability(cfg=cfg)
    if zap_info["env_key_set"]:
        rows.append((zap_info["api_key_env"], "PASS", "set in environment"))
    elif zap_info["key_file_exists"]:
        rows.append((zap_info["api_key_env"], "PASS", f"using key file ({zap_info['key_file']})"))
    else:
        rows.append((zap_info["api_key_env"], "WARN", f"not set in env or {zap_info['key_file']} (auto-generated on zap start)"))
    # Key config checks
    apks_dir = C.apks_dir(cfg=cfg)
    rows.append(("paths.apks", "PASS", str(apks_dir)) if apks_dir.exists() else ("paths.apks", "WARN", f"missing directory {apks_dir}"))
    if mob["enabled"]:
        if mob["digest_problem"]:
            rows.append(("mobsf.image_digest", "FAIL", f"malformed digest: {mob['digest_problem']}"))
        elif mob["pinned"]:
            rows.append(("mobsf.image_digest", "PASS", "pinned SHA-256 digest"))
        else:
            rows.append(("mobsf.image_digest", "WARN", "unpinned floating image (set mobsf.image_digest)"))
    dev_cfg = cfg.get("device") if isinstance(cfg, dict) else {}
    pref = str((dev_cfg or {}).get("preference") or "emulator")
    rows.append(("device.preference", "PASS", pref))
    return rows


def _setup_services(cfg: C.Config | dict) -> list[tuple[str, str, str]]:
    """Collect MobSF container and ZAP daemon reachability checks."""
    from lib import mobsf as M
    from lib import zap as Z

    rows: list[tuple[str, str, str]] = []
    mob = M.check_reachability(cfg=cfg)
    if not mob["enabled"]:
        rows.append(("mobsf_container", "WARN", "disabled in config (mobsf.enabled=false)"))
        rows.append(("mobsf_api", "WARN", "disabled in config (mobsf.enabled=false)"))
    else:
        cstate = mob["container_state"]
        if cstate == "running":
            rows.append(("mobsf_container", "PASS", f"{mob['container']} (running)"))
        elif cstate == "docker-missing":
            rows.append(("mobsf_container", "FAIL", "docker not found on PATH"))
        else:
            rows.append(("mobsf_container", "WARN", f"{mob['container']} ({cstate or 'missing'}; run: ./sec-audit mobsf start)"))
        if mob["reachable"]:
            rows.append(("mobsf_api", "PASS", f"{mob['api_url']} (HTTP 200)"))
        else:
            status = f"HTTP {mob['api_status']}" if mob["api_status"] else "unreachable"
            rows.append(("mobsf_api", "FAIL", f"{mob['api_url']} ({status}; run: ./sec-audit mobsf start)"))
    zap_info = Z.check_reachability(cfg=cfg)
    if zap_info["api_reachable"]:
        ver = f" (v{zap_info['api_version']})" if zap_info["api_version"] else ""
        rows.append(("zap_api", "PASS", f"{zap_info['host']}:{zap_info['api_port']}{ver}"))
    else:
        detail = zap_info["api_error"] or "unreachable"
        rows.append(("zap_api", "FAIL", f"{zap_info['host']}:{zap_info['api_port']} ({detail}; run: ./sec-audit zap start)"))
    if zap_info["proxy_reachable"]:
        rows.append(("zap_proxy", "PASS", f"{zap_info['host']}:{zap_info['proxy_port']} (TCP open)"))
    else:
        rows.append(("zap_proxy", "FAIL", f"{zap_info['host']}:{zap_info['proxy_port']} (not reachable; run: ./sec-audit zap start)"))
    return rows


def _run_setup(action: str, cfg: C.Config | dict) -> int:
    """Dispatch ``sec-audit setup {doctor,env,services}`` non-destructively."""
    if action == "doctor":
        return _print_setup_rows("doctor", _setup_doctor(cfg))
    if action == "env":
        return _print_setup_rows("env", _setup_env(cfg))
    if action == "services":
        return _print_setup_rows("services", _setup_services(cfg))
    C.err(f"unknown setup action: {action}")
    return 2


def _run_verify(args: argparse.Namespace, cfg: C.Config | dict) -> int:
    """Persist one manual verification decision to ``work/<slug>/verification.json``."""
    from lib import finding_semantics as FS
    from lib import report_common as RC

    fid = str(getattr(args, "finding_id", "") or "").strip()
    if not fid:
        C.err("verify: --finding-id must be non-empty")
        return 2
    try:
        canonical_state = FS.resolve_cli_verification_state(getattr(args, "state", ""))
        expl_raw = getattr(args, "exploitability", None)
        canonical_expl = (
            FS.resolve_cli_exploitability(expl_raw)
            if expl_raw is not None and str(expl_raw).strip() != ""
            else ""
        )
    except ValueError as exc:
        C.err(f"verify: {exc}")
        return 2
    apk = Path(args.apk)
    workdir = C.workdir_for(apk, cfg=cfg, update_index=False)
    workdir.mkdir(parents=True, exist_ok=True)
    path = workdir / RC.VERIFICATION_SIDECAR_NAME
    if path.is_symlink():
        C.err(f"verify: refusing to write through symlink: {path}")
        return 2
    entries: dict[str, dict] = {}
    if path.exists():
        if not path.is_file():
            C.err(f"verify: existing sidecar is not a regular file: {path}")
            return 2
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            C.err(f"verify: refusing to overwrite corrupt verification sidecar {path}: {type(exc).__name__}")
            return 2
        if not isinstance(existing, dict) or not isinstance(existing.get("entries"), dict):
            C.err(f"verify: refusing to overwrite invalid verification sidecar {path}: expected object with entries dict")
            return 2
        entries = dict(existing["entries"])
    entry: dict[str, str] = {
        "state": canonical_state,
        "date": C.now_iso(),
    }
    if canonical_expl:
        entry["exploitability"] = canonical_expl
    reason = str(getattr(args, "reason", "") or "").strip()
    if reason:
        entry["reason"] = reason
    by = str(getattr(args, "verified_by", "") or "").strip()
    if by:
        entry["by"] = by
    entity = str(getattr(args, "entity", "") or "").strip()
    if entity:
        entry["entity"] = entity
    rule_id = str(getattr(args, "rule_id", "") or "").strip()
    if rule_id:
        entry["rule_id"] = rule_id
    entries[fid] = entry
    payload = {
        "schema_version": RC.VERIFICATION_SCHEMA_VERSION,
        "entries": entries,
    }
    C.write_json(path, payload)
    C.ok(f"recorded verification {fid} -> {canonical_state} in {path}")
    return 0


def _run_suppress(args: argparse.Namespace) -> int:
    """Dispatch ``sec-audit suppress {add,remove,list,validate}``."""
    from lib import report_baseline as RB

    action = getattr(args, "suppress_action", "")
    file_arg = getattr(args, "file", None)
    target = Path(file_arg) if file_arg else C.baseline_path()
    try:
        if action == "add":
            entry = RB.add_suppression(
                target,
                rule_id=str(getattr(args, "rule_id", "") or ""),
                reason=str(getattr(args, "reason", "") or ""),
                package=str(getattr(args, "package", "") or ""),
                finding_id=str(getattr(args, "finding_id", "") or ""),
                entity=str(getattr(args, "entity", "") or ""),
                by=str(getattr(args, "suppressed_by", "") or ""),
                expires=str(getattr(args, "expires", "") or ""),
                date=str(getattr(args, "date", "") or ""),
            )
            label = entry.get("finding_id") or entry.get("rule_id")
            C.ok(f"added suppression '{label}' to {target}")
            return 0
        if action == "remove":
            removed = RB.remove_suppression(
                target,
                rule_id=str(getattr(args, "rule_id", "") or ""),
                package=getattr(args, "package", None),
                finding_id=str(getattr(args, "finding_id", "") or ""),
            )
            if removed == 0:
                C.warn(f"no matching suppression entries removed from {target}")
                return 1
            C.ok(f"removed {removed} suppression entry(ies) from {target}")
            return 0
        if action == "list":
            entries = RB.list_suppressions(target)
            if not entries:
                print(f"No suppression entries in {target}")
                return 0
            for idx, e in enumerate(entries, 1):
                scope = e.get("finding_id") or e.get("rule_id") or "?"
                pkg = f" [{e['package']}]" if e.get("package") else ""
                exp = f" (expires {e['expires']})" if e.get("expires") else ""
                reason = e.get("reason") or ""
                print(f"{idx}. {scope}{pkg}{exp}: {reason}")
            return 0
        if action == "validate":
            issues = RB.validate_baseline_file(target, must_exist=bool(file_arg))
            if issues:
                for msg in issues:
                    print(f"[WARN] {msg}")
                return 1
            C.ok(f"baseline OK: {target}")
            return 0
        C.err(f"unknown suppress action: {action}")
        return 2
    except ValueError as exc:
        C.err(f"suppress: {exc}")
        return 2


def main(argv=None) -> int:
    C.configure_tmp_dir()
    args = build_parser().parse_args(argv)
    if getattr(args, "cmd", None) == "completion":
        # Pure parser-tree introspection: no configuration load, no stage
        # import, and no apks/ discovery, so a completion script can be
        # generated in any shell-init context regardless of machine state.
        return _emit_completion_script(args.shell)
    log_fmt_arg = getattr(args, "log_format", None)
    prev_log_fmt = C.set_log_format(log_fmt_arg) if log_fmt_arg is not None else None
    prev_verbosity = C.get_verbosity()
    try:
        return _main_impl(args)
    finally:
        if log_fmt_arg is not None:
            C.set_log_format(prev_log_fmt)
        C.set_verbosity(prev_verbosity)


def _main_impl(args) -> int:
    if getattr(args, "quiet", False) and getattr(args, "verbose", False):
        C.die("--quiet and --verbose cannot be used together")
    if getattr(args, "quiet", False):
        C.set_verbosity(C.LOG_QUIET)
    elif getattr(args, "verbose", False):
        C.set_verbosity(C.LOG_VERBOSE)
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
        os.environ["SECAUDIT_WORK_DIR"] = args.work_dir
    if getattr(args, "reports_dir", None):
        cfg.setdefault("paths", {})["reports"] = args.reports_dir
        os.environ["SECAUDIT_REPORTS_DIR"] = args.reports_dir
    if getattr(args, "no_cache", False):
        cache_sec = cfg.setdefault("cache", {})
        cache_sec["enabled"] = False
        cache_sec["incremental_enabled"] = False
    # A coverage profile is resolved against the effective config before any
    # stage work: a typo must fail the CLI (exit 2) instead of silently
    # downgrading the coverage gate to the fixed behaviour.
    profile_arg = getattr(args, "coverage_profile", None)
    if profile_arg:
        from lib import coverage as _COV

        try:
            _COV.resolve_profile(profile_arg, cfg=cfg)
        except ValueError as exc:
            C.die(str(exc))
    C.CONFIG = cfg
    C.log(f"SecAudit | command: {args.cmd}")
    C.debug(f"log_format={C.get_log_format()} verbosity={C.get_verbosity()}", module="cli")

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
    elif args.cmd == "setup":
        apks = []
    elif args.cmd == "suppress":
        apks = []
    elif args.cmd == "plugins" and getattr(args, "list", False):
        apks = []

    if (
        args.cmd not in ("preflight", "setup", "verify", "suppress", "zap", "clean", "start", "patch-gadget")
        and not (args.cmd == "plugins" and getattr(args, "list", False))
        and not (args.cmd == "dynamic" and getattr(args, "pkg", None))
        and not apks
        and not service
    ):
        C.warn(f"no APKs/AABs/IPAs found in {C.apks_dir()} - drop .apk/.aab/.ipa files there (or pass --apk)")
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

    if args.cmd == "setup":
        return _run_setup(args.setup_action, cfg=cfg)

    if args.cmd == "verify":
        return _run_verify(args, cfg=cfg)

    if args.cmd == "suppress":
        return _run_suppress(args)

    if service:
        if service == "zap":
            from lib import zap as Z

            try:
                return Z.start(cfg=cfg)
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

    if args.cmd == "patch-gadget":
        from lib import gadget as G

        try:
            G.patch_apk_with_gadget_info(
                Path(args.apk),
                Path(args.gadget_so),
                arch=getattr(args, "arch", "arm64-v8a"),
                listen_host=getattr(args, "host", "127.0.0.1"),
                port=getattr(args, "port", 27042),
                on_load=getattr(args, "on_load", "wait"),
                inject_smali=not getattr(args, "no_inject_smali", False),
                cfg=cfg,
            )
            return 0
        except C.StageUnavailable as exc:
            C.err(f"patch-gadget: {C.redact(str(exc))}")
            return 2 if getattr(args, "strict", False) else 1
        except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
            # apktool/apksigner stderr embeds APK-derived strings, so the
            # message passes the redaction sink like every other report text.
            C.err(f"patch-gadget: {C.redact(str(exc))}")
            return 1

    if args.cmd == "inventory":
        from lib import inventory

        plat = getattr(args, "platform", "auto")
        for apk in apks:
            err_rc = _run_inventory_stage(inventory, apk, cfg=cfg, strict=getattr(args, "strict", False), platform=plat)
            if err_rc is not None:
                return err_rc
        return 0

    if args.cmd == "static":
        from lib import static as S

        plat = getattr(args, "platform", "auto")
        for apk in apks:
            err_rc = _run_static_stage(
                S,
                apk,
                skip_decompile=getattr(args, "no_decompile", False),
                include_sdk_sources=getattr(args, "include_sdk_sources", None),
                cfg=cfg,
                strict=getattr(args, "strict", False),
                platform=plat,
                ios_optional_tools=getattr(args, "ios_optional_tools", None),
            )
            if err_rc is not None:
                return err_rc
        return 0

    if args.cmd == "sca":
        from lib import sca

        plat = getattr(args, "platform", "auto")
        sca_spec = PL.stage_spec("sca")
        android_apks = [a for a in apks if PL.serves_target(sca_spec, a, plat)]
        for a in apks:
            if not PL.serves_target(sca_spec, a, plat):
                C.info(f"{a.name}: skipping Android-only sca stage for iOS target")
        if not android_apks:
            return 0
        rc, err_rc = _run_sca_stage(sca, android_apks, cfg=cfg, strict=getattr(args, "strict", False))
        return err_rc if err_rc is not None else rc

    if args.cmd == "sbom":
        from lib import sbom as SBM

        for apk in apks:
            err_rc = _run_sbom_stage(
                SBM, apk, cfg=cfg, strict=getattr(args, "strict", False),
            )
            if err_rc is not None:
                return err_rc
        return 0

    if args.cmd == "apkid":
        from lib.plugins import runner as plugin_runner

        plat = getattr(args, "platform", "auto")
        apkid_spec = PL.stage_spec("apkid")
        apkid_manifest = plugin_runner.discover().get("apkid")
        rc = 0
        for apk in apks:
            if not PL.serves_target(apkid_spec, apk, plat):
                C.info(f"{apk.name}: skipping Android-only apkid stage for iOS target")
                continue
            err_rc = _run_apkid_stage(
                plugin_runner,
                apk,
                cfg=cfg,
                strict=getattr(args, "strict", False),
                manifest=apkid_manifest,
            )
            if err_rc is not None:
                rc = err_rc
        return rc

    if args.cmd == "plugins":
        from lib.plugins import runner as plugin_runner

        manifests = plugin_runner.discover()
        wanted = getattr(args, "name", None)
        if getattr(args, "list", False):
            for pname, mf in sorted(manifests.items()):
                enabled = plugin_runner.is_enabled(mf, cfg)
                offline = "offline" if mf.get("offline", True) else f"network:{mf.get('network', 'denied')}"
                lic = str(mf.get("license") or "unspecified")
                print(f"{pname}: enabled={enabled} ({offline}) license={lic}")
            return 0
        skip_set = set(getattr(args, "skip", []) or [])
        if wanted:
            missing = [n for n in wanted if n not in manifests]
            if missing:
                C.err(f"unknown plugin(s): {', '.join(missing)}")
                return 2
            selected = [manifests[n] for n in wanted if n not in skip_set]
        else:
            selected = [
                mf for pname, mf in sorted(manifests.items())
                if pname != "apkid" and pname not in skip_set and plugin_runner.is_enabled(mf, cfg)
            ]
        if not selected:
            C.info("no optional plugins enabled (pass --name <plugin> or enable under analyzers.* in config.json)")
            return 0
        plat = getattr(args, "platform", "auto")
        rc = 0
        for apk in apks:
            is_ios = PL.resolve_is_ios(apk, plat)
            for mf in selected:
                pname = str(mf.get("name") or "")
                if is_ios and not PL.serves_target(PL.plugin_spec(mf), apk, plat):
                    C.info(f"{apk.name}: skipping Android-only plugin {pname} for iOS target")
                    continue
                eff_cfg = cfg
                if wanted and not plugin_runner.is_enabled(mf, cfg):
                    # Deep-copy nested dicts so temporary --name overrides do not mutate caller cfg.
                    eff_cfg = C.Config(copy.deepcopy(dict(cfg)))
                    ckey = str(mf.get("config_key") or "").strip()
                    if ckey:
                        cur: dict = eff_cfg
                        parts = ckey.split(".")
                        for part in parts[:-1]:
                            nxt = cur.get(part)
                            if not isinstance(nxt, dict):
                                nxt = {}
                                cur[part] = nxt
                            cur = nxt
                        cur[parts[-1]] = True
                        C.info(f"{mf['name']}: running via explicit --name override")
                err_rc = _run_optional_plugin_stage(
                    plugin_runner,
                    apk,
                    cfg=eff_cfg,
                    strict=getattr(args, "strict", False),
                    manifest=mf,
                )
                if err_rc is not None:
                    rc = err_rc
        return rc

    if args.cmd == "mobsf":
        from lib import mobsf as M

        rc, err_rc = _run_mobsf_stage(M, apks, cfg=cfg, strict=getattr(args, "strict", False))
        return err_rc if err_rc is not None else rc

    if args.cmd == "dynamic":
        from lib import dynamic as D

        rc, err_rc = _run_dynamic_stage(
            D,
            apks,
            pkg=getattr(args, "pkg", None),
            duration=getattr(args, "duration", None),
            opts=_dynamic_opts(args),
            via_proxy=getattr(args, "proxy", False),
            cfg=cfg,
            strict=getattr(args, "strict", False),
            platform=getattr(args, "platform", "auto"),
            no_clear=getattr(args, "no_clear", False),
            exercise=getattr(args, "exercise", None),
            attach=getattr(args, "attach", False),
            proxy_engine=getattr(args, "proxy_engine", "zap"),
            custom_hooks=getattr(args, "hook", None),
        )
        return err_rc if err_rc is not None else rc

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
            # When the export lands in a target's work directory, the target's
            # own identity and artefacts are the attribution boundary: the
            # artefact records them, and alerts whose host the target's own
            # evidence never showed are kept out of the findings as
            # unattributed device/background traffic.  An explicit --out is a
            # raw whole-session dump with no target to attribute to.
            base = None
            if not getattr(args, "out", None):
                if getattr(args, "apk", None):
                    base = C.workdir_for(Path(args.apk), cfg=cfg)
                elif out.parent.name == "dynamic":
                    base = out.parent.parent
            target = None
            if base is not None:
                _raw_inv = C.read_json(base / "inventory.json")
                inv = _raw_inv if isinstance(_raw_inv, dict) else {}
                pkg = str(inv.get("package") or "").strip()
                if pkg:
                    target = {"package": pkg}
                    sha = str(inv.get("sha256") or "").strip()
                    if sha:
                        target["sha256"] = sha
            if base is not None:
                C.info(f"attributing passive alerts to {base}")
                C.warn("the passive proxy observes device-wide traffic; alerts on hosts "
                       "outside this target's own evidence are recorded as unattributed "
                       "background noise, not app-specific coverage")
            try:
                capture = Z.manual_capture(target=target)
                return 0 if Z.export_capture(capture, out, cfg=cfg, base=base) else 1
            except C.StageUnavailable as exc:
                C.err(f"zap: {exc}")
                if getattr(args, "strict", False):
                    return 2
                return 0
        C.info("usage: sec-audit zap {start|export} [--out DIR] [--apk APK]")
        return 1

    if args.cmd == "clean":
        from lib import clean as CL

        return CL.run(apks, yes=getattr(args, "yes", False), cfg=cfg)

    if args.cmd == "report":
        from lib import report as R

        return _run_report_stage(R, apks, args, cfg=cfg, strict=getattr(args, "strict", False))

    if args.cmd == "all":
        # Stage modules are imported here, not at module level, so a broken
        # stage cannot stop `preflight` from working.
        from lib import dynamic as D, inventory, mobsf as M, report as R, sbom as SBM, sca, static as S
        from lib.plugins import runner as plugin_runner

        if not getattr(args, "with_dynamic", False):
            C.info("dynamic analysis is not run by `all` "
                   "(needs a device; use `all --with-dynamic` or `dynamic --apk X`)")

        jobs = max(1, getattr(args, "jobs", 1))
        strict = getattr(args, "strict", False)
        service_lock = threading.Lock()
        dyn_opts = _dynamic_opts(args)
        manifests = plugin_runner.discover()
        # One ordered registry decides what runs, in what order, on which
        # platform and behind which lock; only the per-stage keyword plumbing
        # below is hand-written.
        pipeline = PL.build_pipeline(manifests.keys(), manifests)
        apkid_manifest = manifests.get("apkid")

        def _run_stage(spec: PL.StageSpec, apk: Path, plat: str, is_ios_target: bool) -> int | None:
            """Run one registered stage for one target under its own contract.

            ``--skip`` and platform support are registry data (``StageSpec``),
            so adding a stage is a spec plus a keyword-plumbing branch here,
            not another copy of the try/except and the skip bookkeeping.
            """
            name = spec.name
            if PL.is_skipped(spec, args.skip):
                return None
            # An analyzer that is off by config is not `all`'s business: it is
            # neither run nor announced, before any platform routing message.
            manifest = None
            if spec.plugin:
                manifest = manifests.get(name)
                if manifest is None or not plugin_runner.is_enabled(manifest, cfg):
                    return None
            if not spec.supports(PL.IOS if is_ios_target else PL.ANDROID):
                kind = "plugin" if spec.plugin else "stage"
                C.info(f"{apk.name}: skipping Android-only {kind} {name} for iOS target")
                return None
            if spec.with_dynamic and not getattr(args, "with_dynamic", False):
                return None
            if name == "inventory":
                return _run_inventory_stage(inventory, apk, cfg=cfg, strict=strict, log_ok=False, platform=plat)
            if name == "static":
                return _run_static_stage(
                    S,
                    apk,
                    skip_decompile=args.no_decompile,
                    include_sdk_sources=getattr(args, "include_sdk_sources", None),
                    cfg=cfg,
                    strict=strict,
                    platform=plat,
                    ios_optional_tools=getattr(args, "ios_optional_tools", None),
                )
            if name == "apkid":
                return _run_apkid_stage(plugin_runner, apk, cfg=cfg, strict=strict, manifest=apkid_manifest)
            if name == "sca":
                _rc, err_rc = _run_sca_stage(sca, [apk], cfg=cfg, strict=strict)
                return err_rc
            if name == "sbom":
                return _run_sbom_stage(SBM, apk, cfg=cfg, strict=strict)
            if name == "mobsf":
                _rc, err_rc = _run_mobsf_stage(M, [apk], cfg=cfg, strict=strict, lock=service_lock)
                return err_rc
            if name == "dynamic":
                _rc, err_rc = _run_dynamic_stage(
                    D,
                    [apk],
                    pkg=getattr(args, "pkg", None),
                    duration=getattr(args, "duration", None),
                    opts=dyn_opts,
                    via_proxy=getattr(args, "proxy", False),
                    cfg=cfg,
                    strict=strict,
                    lock=service_lock,
                    platform=plat,
                    no_clear=getattr(args, "no_clear", False),
                    exercise=getattr(args, "exercise", None),
                    attach=getattr(args, "attach", False),
                    proxy_engine=getattr(args, "proxy_engine", "zap"),
                    custom_hooks=getattr(args, "hook", None),
                )
                return err_rc
            if spec.plugin:
                # Resolved through the module so patching the wrapper name
                # (audit._run_<name>_stage) still intercepts the stage. A spec
                # that *names* a wrapper must resolve to a real function: no
                # silent fallback, or renaming one would quietly reroute a
                # stage through a different contract.
                if spec.wrapper:
                    wrapper = globals()[spec.wrapper]
                else:
                    wrapper = globals().get(spec.wrapper_name(), _run_optional_plugin_stage)
                return wrapper(
                    plugin_runner, apk, cfg=cfg, strict=strict, manifest=manifest
                )
            return None

        def _run_single_apk(apk: Path) -> int | None:
            plat = getattr(args, "platform", "auto")
            is_ios_target = _resolve_is_ios(apk, plat)
            for spec in pipeline:
                err_rc = _run_stage(spec, apk, plat, is_ios_target)
                if err_rc is not None:
                    return err_rc
            return None

        if jobs > 1 and len(apks) > 1:
            from concurrent.futures import ThreadPoolExecutor, as_completed
            with ThreadPoolExecutor(max_workers=jobs) as pool:
                futures = {pool.submit(_run_single_apk, apk): apk for apk in apks}
                for fut in as_completed(futures):
                    res = fut.result()
                    if res is not None and res != 0 and strict:
                        return res
        else:
            for apk in apks:
                res = _run_single_apk(apk)
                if res is not None and res != 0 and strict:
                    return res

        if "report" in args.skip:
            return 0
        return _run_report_stage(R, apks, args, cfg=cfg, strict=strict)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
