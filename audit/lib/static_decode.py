"""apktool decode and jadx decompilation of an APK.

Success is judged by the artefacts produced (decoded resources, Java sources),
not tool exit codes: jadx exits non-zero even on success, so coverage is
recorded from what landed on disk."""
from __future__ import annotations

from pathlib import Path

from . import common as C

from .static_common import _cov_sink, _effective_cfg, _java_env



def decode(apk: Path, outdir: Path, *, coverage: dict | None = None,
           cfg: C.Config | dict | None = None,
           deadline: C.StageDeadline | None = None) -> Path | None:
    active_cfg = _effective_cfg(cfg)
    jar = C.tool("apktool", cfg=active_cfg)
    if not Path(jar).exists():
        raise C.StageUnavailable(f"apktool not found at {jar}")
    java = C.java_bin(cfg=active_cfg)
    cmd = [java, "-jar", str(jar), "d", "-f", "-o", str(outdir), str(apk)]
    C.log(f"apktool decode -> {outdir}")
    static_budget = C.stage_budget("static", cfg=active_cfg, default=1800.0) or 1800.0
    # The per-tool partition stays as the secondary guard; the stage deadline
    # (an absolute stamp shared with jadx and every scan loop) is the binding
    # limit - exec.run() waits at most min(timeout, deadline - now).
    decode_timeout = (
        600
        if abs(static_budget - 1800.0) < 1e-6
        else max(1, int(round(static_budget / 3.0)))
    )
    p = C.run(cmd, timeout=decode_timeout, env=_java_env(active_cfg),
              progress_label="apktool decode",
              deadline=deadline.at if deadline is not None else None)
    cov = _cov_sink(coverage)
    if p.returncode != 0:
        C.warn(f"apktool failed: {C.redact((p.stderr or p.stdout or '')[-400:])}")
        if cov is not None:
            cov["decode"] = "failed"
            cov.setdefault("notes", []).append("apktool decode failed; manifest/resource coverage may be incomplete")
        return None
    if cov is not None:
        cov["decode"] = "ok"
    return outdir


def _has_jadx_errors(sources: list[Path], output_text: str) -> int:
    """Count source files carrying JADX decompilation error markers."""
    err_files = 0
    for src_file in sources:
        try:
            if "JADX ERROR:" in src_file.read_text(encoding="utf-8", errors="replace"):
                err_files += 1
        except OSError:
            continue
    if err_files == 0 and ("finished with errors" in output_text or "ERROR -" in output_text):
        return 1
    return err_files


def decompile(apk: Path, outdir: Path, *, coverage: dict | None = None,
              cfg: C.Config | dict | None = None,
              deadline: C.StageDeadline | None = None) -> Path | None:
    active_cfg = _effective_cfg(cfg)
    jadx = C.tool("jadx", cfg=active_cfg)
    if not Path(jadx).exists():
        raise C.StageUnavailable(f"jadx not found at {jadx}")
    cmd = [str(Path(jadx).resolve()), "--no-debug-info", "--deobf", "-q",
           "-d", str(outdir), str(apk)]
    C.log(f"jadx decompile -> {outdir}")
    static_budget = C.stage_budget("static", cfg=active_cfg, default=1800.0) or 1800.0
    # Secondary per-tool guard; the shared stage deadline binds first.
    decompile_timeout = (
        1200
        if abs(static_budget - 1800.0) < 1e-6
        else max(1, int(round(static_budget * 2.0 / 3.0)))
    )
    p = C.run(cmd, timeout=decompile_timeout, env=_java_env(active_cfg),
              progress_label="jadx decompile",
              deadline=deadline.at if deadline is not None else None)
    # jadx returns a non-zero status even on success (warnings, dex quirks),
    # so judge by the artefact, not the exit code.
    sources = [p for p in outdir.rglob("*.java") if not (p.name == "R.java" or p.name.startswith("R$") or p.name == "BuildConfig.java")]
    cov = _cov_sink(coverage)
    if not outdir.exists() or not sources:
        C.warn(f"jadx produced no sources (exit {p.returncode}): "
               f"{C.redact((p.stderr or p.stdout or '')[-300:])}")
        if cov is not None:
            cov["decompile"] = "failed"
        return None
    if cov is not None:
        combined_out = f"{p.stdout or ''}\n{p.stderr or ''}"
        err_files = _has_jadx_errors(sources, combined_out)
        if err_files > 0:
            cov["decompile"] = "partial"
            cov["decompile_error_files"] = err_files
            cov.setdefault("notes", []).append(
                f"jadx partial decompilation: {err_files} source file(s) had decompilation errors"
            )
        else:
            cov["decompile"] = "ok"
    return outdir
