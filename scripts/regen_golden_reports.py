#!/usr/bin/env python3
"""Regenerate or verify golden report outputs for the four fixture APKs."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import difflib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
venv_py = ROOT / ".venv" / "bin" / "python"
if __name__ == "__main__" and venv_py.exists() and Path(sys.executable).resolve() != venv_py.resolve():
    os.execv(str(venv_py), [str(venv_py)] + sys.argv)

if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C
from lib import coverage as COV
from lib import inventory as I
from lib import report as R
from lib import static as S

GOLDEN_DIR = ROOT / "tests" / "golden"
INPUTS_DIR = GOLDEN_DIR / "inputs"
FIXED_TS = "2026-01-01T00:00:00+0000"
FIXED_EPOCH = 1767225600.0

FIXTURES: tuple[tuple[str, str], ...] = (
    ("sec-fixture-vuln.apk", "com.secaudit.fixture"),
    ("sec-fixture-clean.apk", "com.secaudit.fixture.clean"),
    ("sec-fixture-v1only.apk", "com.secaudit.fixture.v1only"),
    ("sec-fixture-obfuscated.apk", "com.secaudit.fixture.obfuscated"),
)

FORMATS: tuple[tuple[str, str], ...] = (
    ("markdown", "md"),
    ("json", "json"),
    ("sarif", "sarif"),
    ("html", "html"),
)


@contextmanager
def _scoped_chdir(target: Path):
    """Temporarily change working directory and always restore the caller's CWD."""
    prev = Path.cwd()
    os.chdir(target)
    try:
        yield
    finally:
        os.chdir(prev)


def _normalize_value(val, replacements: list[tuple[str, str]]):
    if isinstance(val, str):
        out = val
        for old, new in replacements:
            if not old:
                raise ValueError("Empty string replacement is not allowed")
            out = out.replace(old, new)
        return out
    if isinstance(val, list):
        return [_normalize_value(item, replacements) for item in val]
    if isinstance(val, dict):
        return {k: _normalize_value(v, replacements) for k, v in val.items()}
    return val


def _normalize_stage_data(
    data: dict,
    *,
    apk_rel: str,
    slug: str,
    work_root: Path,
    apk_abs: Path,
) -> dict:
    replacements: list[tuple[str, str]] = [
        (str(work_root.resolve() / slug), f"work/{slug}"),
        (str(work_root / slug), f"work/{slug}"),
        (str(ROOT.resolve() / "work" / slug), f"work/{slug}"),
        (str(apk_abs.resolve()), apk_rel),
        (str(ROOT.resolve()), "."),
    ]
    home_str = str(Path.home().resolve())
    if home_str and home_str != "/":
        replacements.append((home_str, "~"))

    norm = _normalize_value(data, replacements)
    if "generated_at" in norm:
        norm["generated_at"] = FIXED_TS
    if "file" in norm:
        norm["file"] = apk_rel
    if "apk" in norm:
        norm["apk"] = apk_rel
    if isinstance(norm.get("cert"), dict) and "raw_tail" in norm["cert"]:
        # Diagnostic apksigner/keytool tail embeds local SDK jar paths and JDK warnings.
        norm["cert"]["raw_tail"] = ""
    return norm


def refresh_fixture_inputs() -> None:
    """Run inventory and static analysis on all 4 fixture APKs and save normalized JSON inputs."""
    old_cfg = C.CONFIG
    old_env = {
        k: os.environ.get(k)
        for k in ("SECAUDIT_WORK_DIR", "SECAUDIT_REPORTS_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")
    }
    try:
        with _scoped_chdir(ROOT):
            for apk_name, slug in FIXTURES:
                apk_rel = f"apks/{apk_name}"
                apk_abs = (ROOT / apk_rel).resolve()
                if not apk_abs.is_file():
                    raise FileNotFoundError(f"Missing fixture APK: {apk_abs}")

                with tempfile.TemporaryDirectory() as td:
                    td_path = Path(td)
                    work_root = td_path / "work"
                    reports_root = td_path / "reports"
                    xdg_cfg = td_path / "xdg_config"
                    xdg_cache = td_path / "xdg_cache"
                    for d in (work_root, reports_root, xdg_cfg, xdg_cache):
                        d.mkdir(parents=True, exist_ok=True)

                    os.environ["SECAUDIT_WORK_DIR"] = str(work_root)
                    os.environ["SECAUDIT_REPORTS_DIR"] = str(reports_root)
                    os.environ["XDG_CONFIG_HOME"] = str(xdg_cfg)
                    os.environ["XDG_CACHE_HOME"] = str(xdg_cache)

                    cfg = C.load_config()
                    cfg["paths"] = {"apks": "apks", "work": str(work_root), "reports": str(reports_root)}
                    C.CONFIG = cfg

                    # Run static before inventory so apktool's decoded AndroidManifest.xml
                    # is present even when host aapt/aapt2 is not on PATH.
                    S.analyse_apk(apk_abs, cfg=cfg)
                    I.inventory(apk_abs, cfg=cfg)

                    wd = C.workdir_for(apk_abs, cfg=cfg)
                    out_dir = INPUTS_DIR / slug
                    out_dir.mkdir(parents=True, exist_ok=True)
                    for fname in ("inventory.json", "static.json"):
                        src_json = wd / fname
                        data = json.loads(src_json.read_text(encoding="utf-8"))
                        norm = _normalize_stage_data(
                            data,
                            apk_rel=apk_rel,
                            slug=slug,
                            work_root=work_root,
                            apk_abs=apk_abs,
                        )
                        (out_dir / fname).write_text(
                            json.dumps(norm, indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8",
                        )
    finally:
        C.CONFIG = old_cfg
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def render_fixture_report(apk_name: str, slug: str, fmt: str) -> str:
    """Render one golden report from normalized stage inputs in an isolated temp dir."""
    input_dir = INPUTS_DIR / slug
    if not (input_dir / "inventory.json").is_file() or not (input_dir / "static.json").is_file():
        raise FileNotFoundError(f"Missing normalized inputs under {input_dir}")

    old_cfg = C.CONFIG
    old_work = os.environ.get("SECAUDIT_WORK_DIR")
    old_rep = os.environ.get("SECAUDIT_REPORTS_DIR")
    try:
        with _scoped_chdir(ROOT), tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            work_root = td_path / "work"
            reports_root = td_path / "reports"
            slug_dir = work_root / slug
            slug_dir.mkdir(parents=True, exist_ok=True)
            reports_root.mkdir(parents=True, exist_ok=True)

            for fname in ("inventory.json", "static.json"):
                dst = slug_dir / fname
                shutil.copyfile(input_dir / fname, dst)
                os.utime(dst, (FIXED_EPOCH, FIXED_EPOCH))
            apk_rel = Path("apks") / apk_name
            (slug_dir / "apk.path").write_text(str((ROOT / apk_rel).resolve()), encoding="utf-8")

            os.environ["SECAUDIT_WORK_DIR"] = str(work_root)
            os.environ["SECAUDIT_REPORTS_DIR"] = str(reports_root)
            cfg = C.load_config()
            cfg["paths"] = {"apks": "apks", "work": str(work_root), "reports": str(reports_root)}
            C.CONFIG = cfg

            with mock.patch.object(C, "now_iso", return_value=FIXED_TS), \
                 mock.patch.object(COV.time, "time", return_value=FIXED_EPOCH):
                res = R.render_app(apk_rel, cfg=cfg, fmt=fmt)
            return res.path.read_text(encoding="utf-8")
    finally:
        C.CONFIG = old_cfg
        if old_work is None:
            os.environ.pop("SECAUDIT_WORK_DIR", None)
        else:
            os.environ["SECAUDIT_WORK_DIR"] = old_work
        if old_rep is None:
            os.environ.pop("SECAUDIT_REPORTS_DIR", None)
        else:
            os.environ["SECAUDIT_REPORTS_DIR"] = old_rep


def sync_golden_reports(*, write: bool = False) -> list[str]:
    """Render all 16 golden reports and either write them or return mismatch descriptions."""
    GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
    mismatches: list[str] = []
    for apk_name, slug in FIXTURES:
        for fmt, ext in FORMATS:
            rendered = render_fixture_report(apk_name, slug, fmt)
            target = GOLDEN_DIR / f"{slug}-report.{ext}"
            if write:
                target.write_text(rendered, encoding="utf-8")
            else:
                if not target.is_file():
                    mismatches.append(f"Missing golden file: {target.relative_to(ROOT)}")
                else:
                    expected = target.read_text(encoding="utf-8")
                    if rendered != expected:
                        diff_lines = list(
                            difflib.unified_diff(
                                expected.splitlines(keepends=True),
                                rendered.splitlines(keepends=True),
                                fromfile=str(target.relative_to(ROOT)),
                                tofile="rendered",
                                n=2,
                            )
                        )
                        diff = "".join(diff_lines)
                        preview = diff[:4000]
                        if len(diff) > 4000:
                            preview += f"\n... ({len(diff) - 4000} more chars truncated across {len(diff_lines)} diff lines)"
                        mismatches.append(f"Mismatch in {target.relative_to(ROOT)}:\n{preview}")
    return mismatches


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate or check golden report files for the four fixture APKs."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--regen-golden",
        action="store_true",
        help="Regenerate golden report files under tests/golden/ and verify they match.",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verify committed golden reports match freshly rendered outputs without writing.",
    )
    parser.add_argument(
        "--render-only",
        action="store_true",
        help="Re-render golden reports from existing tests/golden/inputs/ without re-running apktool/jadx (requires --regen-golden).",
    )
    args = parser.parse_args(argv)

    if args.render_only and not args.regen_golden:
        parser.error("--render-only requires --regen-golden")

    with _scoped_chdir(ROOT):
        if args.regen_golden:
            if not args.render_only:
                refresh_fixture_inputs()
            sync_golden_reports(write=True)
            mismatches = sync_golden_reports(write=False)
            if mismatches:
                for msg in mismatches:
                    print(msg, file=sys.stderr)
                return 1
            print(f"OK: Regenerated and verified {len(FIXTURES) * len(FORMATS)} golden reports in {GOLDEN_DIR.relative_to(ROOT)}/")
            return 0

        mismatches = sync_golden_reports(write=False)
        if mismatches:
            for msg in mismatches:
                print(msg, file=sys.stderr)
            return 1
        print(f"OK: All {len(FIXTURES) * len(FORMATS)} golden reports match.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
