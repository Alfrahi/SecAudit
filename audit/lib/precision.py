"""Precision measurement and findings distribution analysis across target applications.

Provides summary metrics and volume breakdowns across application corpora to help
analysts identify high-volume alert patterns, average density of findings per
application, and frequency across rule sets.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from . import common as C


def summarise_findings(findings_by_app: dict[str, list[dict]]) -> dict[str, Any]:
    """Aggregate findings statistics across multiple applications.

    Args:
        findings_by_app: Mapping from application identifier to its findings list.

    Returns:
        Structured dictionary containing overview counts, findings per app,
        severity distributions, and top rules by occurrence volume.
    """
    total_apps = len(findings_by_app)
    counts_by_app = {app: len(findings) for app, findings in findings_by_app.items()}
    total_findings = sum(counts_by_app.values())
    mean_findings = (total_findings / total_apps) if total_apps > 0 else 0.0

    severity_counts: dict[str, int] = defaultdict(int)
    rule_counts: Counter[str] = Counter()
    apps_per_rule: dict[str, set[str]] = defaultdict(set)
    rule_severity: dict[str, str] = {}

    for app, findings in findings_by_app.items():
        for f in findings:
            rule_id = str(f.get("rule_id") or "UNKNOWN")
            sev = str(f.get("severity") or "info").lower()
            severity_counts[sev] += 1
            rule_counts[rule_id] += 1
            apps_per_rule[rule_id].add(app)
            if rule_id not in rule_severity:
                rule_severity[rule_id] = sev

    ordered_severities = ["critical", "high", "medium", "low", "info"]
    by_severity = {sev: severity_counts.get(sev, 0) for sev in ordered_severities}

    sorted_rules = sorted(
        rule_counts.items(),
        key=lambda item: (-item[1], item[0]),
    )

    top_rules = [
        {
            "rule_id": rule_id,
            "count": count,
            "apps": len(apps_per_rule.get(rule_id, set())),
            "severity": rule_severity.get(rule_id, "info"),
        }
        for rule_id, count in sorted_rules[:20]
    ]

    return {
        "total_apps": total_apps,
        "total_findings": total_findings,
        "findings_per_app": {
            "mean": round(mean_findings, 2),
            "by_app": counts_by_app,
        },
        "by_severity": by_severity,
        "by_rule": dict(rule_counts),
        "apps_per_rule": {r: len(apps) for r, apps in apps_per_rule.items()},
        "top_rules": top_rules,
    }


def format_precision_table(summary: dict[str, Any]) -> str:
    """Format precision statistics as readable text tables.

    Args:
        summary: Structured metrics returned by summarise_findings.

    Returns:
        Formatted markdown table string suitable for console or report output.
    """
    lines: list[str] = []
    lines.append("## Static Analysis Precision & Distribution Summary")
    lines.append("")
    lines.append(f"- **Applications Evaluated:** {summary.get('total_apps', 0)}")
    lines.append(f"- **Total Findings:** {summary.get('total_findings', 0)}")
    mean_val = summary.get("findings_per_app", {}).get("mean", 0.0)
    lines.append(f"- **Mean Findings / Application:** {mean_val:.2f}")
    lines.append("")

    lines.append("### Findings by Severity")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev, count in summary.get("by_severity", {}).items():
        lines.append(f"| {sev.capitalize()} | {count} |")
    lines.append("")

    lines.append("### Findings per Application")
    lines.append("| Application | Findings |")
    lines.append("|---|---|")
    by_app = summary.get("findings_per_app", {}).get("by_app", {})
    if by_app:
        for app in sorted(by_app.keys()):
            lines.append(f"| {app} | {by_app[app]} |")
    else:
        lines.append("| none | 0 |")
    lines.append("")

    lines.append("### Findings by Rule")
    lines.append("| Rule ID | Count | Applications |")
    lines.append("|---|---|---|")
    by_rule = summary.get("by_rule", {})
    apps_per_rule = summary.get("apps_per_rule", {})
    if by_rule:
        for rule_id in sorted(by_rule.keys()):
            lines.append(f"| {rule_id} | {by_rule[rule_id]} | {apps_per_rule.get(rule_id, 0)} |")
    else:
        lines.append("| none | 0 | 0 |")
    lines.append("")

    lines.append("### Top Rules by Volume")
    lines.append("| Rank | Rule ID | Severity | Volume | Applications |")
    lines.append("|---|---|---|---|---|")
    top_rules = summary.get("top_rules", [])
    if top_rules:
        for idx, entry in enumerate(top_rules, 1):
            lines.append(
                f"| {idx} | {entry['rule_id']} | {entry['severity']} "
                f"| {entry['count']} | {entry['apps']} |"
            )
    else:
        lines.append("| - | none | - | 0 | 0 |")

    return "\n".join(lines)


def collect_app_findings(
    paths: list[Path],
    skip_decompile: bool = True,
) -> dict[str, list[dict]]:
    """Collect findings from target APKs or existing work directories.

    Args:
        paths: List of APK file paths or work directories.
        skip_decompile: When True, reuse existing decompiled outputs and cached
            static analysis results when available.

    Returns:
        Dictionary mapping application label/package to its findings.
    """
    from . import static as S

    findings_by_app: dict[str, list[dict]] = {}

    for p in paths:
        path_obj = Path(p)
        if not path_obj.exists():
            C.warn(f"Target path does not exist: {path_obj}")
            continue

        if path_obj.is_file() and path_obj.suffix.lower() == ".apk":
            wd = C.workdir_for(path_obj)
            cached_static = wd / "static.json"
            if skip_decompile and cached_static.exists():
                data = C.read_json(cached_static) or {}
                app_key = data.get("package") or path_obj.stem
                app_findings = data.get("findings", [])
            else:
                try:
                    res = S.analyse_apk(path_obj, skip_decompile=skip_decompile)
                    app_key = res.get("package") or path_obj.stem
                    app_findings = res.get("findings", [])
                except Exception as exc:
                    C.warn(f"Failed to analyse {path_obj.name}: {exc}")
                    continue

            key = app_key
            if key in findings_by_app and findings_by_app[key] != app_findings:
                key = f"{app_key}:{path_obj.stem}"
            findings_by_app[key] = app_findings

        elif path_obj.is_dir():
            cached_static = path_obj / "static.json"
            cached_all = path_obj / "findings.all.json"
            data = None
            if cached_static.exists():
                data = C.read_json(cached_static)
            elif cached_all.exists():
                all_data = C.read_json(cached_all)
                if isinstance(all_data, list):
                    data = {"package": path_obj.name, "findings": all_data}
                elif isinstance(all_data, dict):
                    data = all_data

            if data and isinstance(data, dict):
                app_key = data.get("package") or path_obj.name
                app_findings = data.get("findings", [])
                key = app_key
                if key in findings_by_app and findings_by_app[key] != app_findings:
                    key = f"{app_key}:{path_obj.name}"
                findings_by_app[key] = app_findings

    return findings_by_app


def run_precision_analysis(
    paths: list[Path],
    skip_decompile: bool = True,
) -> dict[str, Any]:
    """Execute findings collection and compute precision metrics across paths.

    Args:
        paths: Target APKs or work directories to analyze.
        skip_decompile: Whether to prefer cached static outputs.

    Returns:
        Structured precision summary metrics.
    """
    findings_by_app = collect_app_findings(paths, skip_decompile=skip_decompile)
    return summarise_findings(findings_by_app)


def evaluate_labelled_fixtures(
    *,
    labels_dir: Path | None = None,
    inputs_dir: Path | None = None,
    apks: list[Path] | None = None,
    skip_decompile: bool = True,
    thresholds: dict[str, float | int] | None = None,
    known_rules: set[str] | None = None,
) -> tuple[dict[str, Any], tuple[bool, list[str]]]:
    """Run labelled fixture precision/recall evaluation via ``precision_harness``."""
    from . import precision_harness as PH

    return PH.run_harness(
        labels_dir=labels_dir,
        inputs_dir=inputs_dir,
        apks=apks,
        skip_decompile=skip_decompile,
        thresholds=thresholds,
        known_rules=known_rules,
    )


def format_combined_report(
    volume_summary: dict[str, Any],
    harness_report: dict[str, Any],
    threshold_result: tuple[bool, list[str]] | None = None,
) -> str:
    """Combine volume analytics and labelled fixture FP/FN tables into markdown."""
    from . import precision_harness as PH

    return (
        format_precision_table(volume_summary)
        + "\n\n"
        + PH.format_markdown_report(harness_report, threshold_result)
    )


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description="Analyze finding volumes and rule distributions across targets."
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Target APK files or work directories (defaults to apks/*.apk)",
    )
    parser.add_argument(
        "--full-decompile",
        action="store_true",
        default=False,
        help="Force re-decompilation of targets instead of using cached static analysis results",
    )
    parser.add_argument(
        "--harness",
        action="store_true",
        default=False,
        help="Also evaluate labelled fixture FP/FN precision/recall metrics",
    )
    parser.add_argument(
        "--labels-dir",
        help="Optional directory of expectation JSON files when --harness is set",
    )
    parser.add_argument(
        "--inputs-dir",
        help="Optional directory of golden fixture static.json inputs when --harness is set",
    )
    args = parser.parse_args(argv)

    C.load_config()

    if args.targets:
        paths = [Path(t) for t in args.targets]
    else:
        apks_dir = C.apks_dir()
        paths = sorted(apks_dir.glob("*.apk")) if apks_dir.exists() else []

    if not paths and not args.harness:
        C.err("no target APKs or work directories found", module="precision")
        return 1

    summary = run_precision_analysis(paths, skip_decompile=not args.full_decompile) if paths else summarise_findings({})
    if summary.get("total_apps", 0) == 0 and args.targets:
        C.err("none of the specified target paths could be analyzed", module="precision")
        return 1

    if args.harness:
        try:
            h_report, h_thresh = evaluate_labelled_fixtures(
                labels_dir=Path(args.labels_dir) if args.labels_dir else None,
                inputs_dir=Path(args.inputs_dir) if args.inputs_dir else None,
            )
        except ValueError as exc:
            C.err(str(exc), module="precision")
            return 1
        print(format_combined_report(summary, h_report, h_thresh))
        return 0

    table = format_precision_table(summary)
    print(table)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
