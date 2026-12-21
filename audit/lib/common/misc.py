"""Miscellaneous small helpers with no stage/subprocess dependencies."""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import re
import tempfile
import time
import tomllib
from functools import lru_cache
from pathlib import Path

from .config import Config


SEV_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
CONF_ORDER = {"confirmed": 3, "likely": 2, "potential": 1, "info": 0}
SEV_LABEL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
}


def read_json(path: Path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return default


def write_json(path: Path, data, *, sort_keys: bool = False) -> Path:
    """Write JSON atomically: serialize to a sibling temp file, then replace.

    A direct ``write_text`` leaves a truncated/invalid file if the process dies
    mid-write; readers (``read_json``) then see corruption.  The temp file lives
    in the destination directory so ``os.replace`` is an atomic same-filesystem
    rename, and every caller - durable histories included - gets the guarantee.
    ``sort_keys`` restores the byte-deterministic form for trend artefacts that
    embed dict order from an earlier read (CI comparison inputs).
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2, sort_keys=sort_keys, default=str))
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def slugify(value: str) -> str:
    parts = []
    for raw in value.replace("\\", "/").split("/"):
        p = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._")
        if p and p not in (".", ".."):
            parts.append(p)
    s = "_".join(parts)
    if not s or s in (".", ".."):
        return "_"
    return s


def max_sev(findings: list[str]) -> str:
    best = "info"
    for f in findings:
        s = str(f).lower()
        if SEV_ORDER.get(s, 0) > SEV_ORDER.get(best, 0):
            best = s
    return best


def finding_sort_key(finding: dict) -> tuple[int, int, str, str]:
    """Return a deterministic sort key ordering by severity, confidence, then rule_id."""
    sev = str(finding.get("severity") or "info").lower()
    conf = str(finding.get("confidence") or "potential").lower()
    rid = str(finding.get("rule_id") or "")
    loc = str(finding.get("location") or "")
    return (-SEV_ORDER.get(sev, 0), -CONF_ORDER.get(conf, 1), rid, loc)


def evidence_locations_cap(cfg: Config | dict | None = None) -> int:
    """Return configured positive cap on sampled evidence locations per finding."""
    from .. import common as C
    raw = C.as_config(cfg).get("report.evidence_locations", 15)
    if isinstance(raw, bool):
        return 15
    try:
        val = int(raw)
        return val if val > 0 else 15
    except (ValueError, TypeError):
        return 15


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def source_date_epoch(
    cfg: Config | dict | None = None,
    *,
    section: str,
) -> float | None:
    """The reproducibility timestamp for a config section, or None for the live clock.

    Resolution order: the standard ``SOURCE_DATE_EPOCH`` environment variable
    (a POSIX build-reproducibility convention) wins, then the section's
    ``<section>.source_date_epoch`` configuration value; ``0`` (or a
    malformed value) in either place means "not pinned".  A pinned value is a
    UTC POSIX timestamp: every artefact a deterministic mode stamps with it
    becomes byte-reproducible for identical inputs.
    """
    from .. import common as _C

    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if not raw:
        section_cfg = _C.as_config(cfg).get(section)
        if isinstance(section_cfg, dict):
            raw = str(section_cfg.get("source_date_epoch") or "").strip()
    if not raw:
        return None
    try:
        val = float(raw)
    except ValueError:
        return None
    # 0 (and every spelling of it) means "not pinned"; a negative or
    # non-finite value is malformed, not a pin.
    if val <= 0 or val != val or val == float("inf"):
        return None
    return val


def fixed_utc_now(epoch: float) -> str:
    """UTC RFC 3339 timestamp (``Z`` suffix) derived from a pinned epoch."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def fixed_now_iso(epoch: float) -> str:
    """The :func:`now_iso` shape, derived from a pinned UTC epoch (+0000)."""
    return time.strftime("%Y-%m-%dT%H:%M:%S+0000", time.gmtime(epoch))


@lru_cache(maxsize=1)
def package_version() -> str:
    """Return the SecAudit package version from distribution metadata or pyproject.toml."""
    from .. import common as C
    try:
        ver = importlib.metadata.version("secaudit")
        if ver:
            return str(ver)
    except importlib.metadata.PackageNotFoundError:
        pass
    except Exception:
        pass
    pyproject = C.ROOT / "pyproject.toml"
    try:
        if pyproject.is_file():
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            ver = str((data.get("project") or {}).get("version") or "").strip()
            if ver:
                return ver
    except Exception:
        pass
    return "0.0.0"


@lru_cache(maxsize=1)
def package_url() -> str:
    """Return a repository/homepage URL from pyproject.toml ``[project.urls]``, or '' if unset."""
    from .. import common as C
    pyproject = C.ROOT / "pyproject.toml"
    try:
        if pyproject.is_file():
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            urls = (data.get("project") or {}).get("urls") or {}
            if isinstance(urls, dict):
                lower_map = {str(k).strip().lower(): str(v).strip() for k, v in urls.items() if isinstance(v, str)}
                for key in ("repository", "homepage", "source", "url", "documentation"):
                    val = lower_map.get(key, "")
                    if val.startswith(("http://", "https://")):
                        return val
                for val in lower_map.values():
                    if val.startswith(("http://", "https://")):
                        return val
    except Exception:
        pass
    return ""
