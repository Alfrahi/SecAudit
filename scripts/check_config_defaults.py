#!/usr/bin/env python3
"""Check that audit/config.json and the in-code config defaults have not drifted apart.

`load_config()` merges ``audit/config.json`` over the in-code defaults, so the
two are duplicated by design: the file is the documented surface, the defaults
are what a missing or unreadable file falls back to. Silent drift between them
means an operator who deletes, renames or truncates the file gets different
behaviour than the checked-in configuration, with nothing to warn them.

The gate asserted here (and in CI) is:

* every key in ``audit/config.json`` exists in the defaults, with the same JSON
  type - a file-only key is drift because losing the file loses the key;
* every key in the defaults exists in ``audit/config.json`` - the shipped file
  is the documented surface, so an undocumented default is drift too;
* values are identical, except where ``INTENTIONAL_DIVERGENCES`` records a
  deliberate difference (an entry that no longer differs is itself reported,
  so the table cannot rot);
* every key in the file is declared by ``KNOWN_CONFIG_SCHEMA``, which the
  runtime validator only *warns* about.

An explicitly empty section (``"scan": {}``) states "no opinion" - ``_deep_merge``
treats it exactly like omitting the section - so it is not reported as an
undocumented section or an undeclared key; the keys it declines to set are still
compared, and an empty section on the *defaults* side remains real drift.

Exit status: 0 clean, 1 drift found, 2 unusable input.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
venv_py = ROOT / ".venv" / "bin" / "python"
if (
    __name__ == "__main__"
    and venv_py.exists()
    and os.environ.get("SECAUDIT_VENV_REEXEC") != "1"
    and Path(sys.executable).resolve() != venv_py.resolve()
):
    os.environ["SECAUDIT_VENV_REEXEC"] = "1"
    os.execv(str(venv_py), [str(venv_py)] + sys.argv)

if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.common.config import KNOWN_CONFIG_SCHEMA, default_config  # noqa: E402

DEFAULT_CONFIG_PATH = ROOT / "audit" / "config.json"

# Keys allowed to differ between the two sources, each with the reason it is
# allowed to. Anything absent from this table must match exactly, so adding a
# divergence is always a conscious, reviewed act.
INTENTIONAL_DIVERGENCES: dict[tuple[str, ...], str] = {
    ("project", "name"): (
        "engagement metadata: config.json names the assessed app, the code "
        "default leaves the report header line empty"
    ),
    ("mobsf", "enabled"): (
        "the shipped file turns the local container on for the out-of-the-box "
        "flow; the code default keeps the offline-first posture when no config "
        "file exists"
    ),
    ("scan", "skip_thirdparty_paths"): (
        "the shipped file carries the curated suppression list; the code "
        "default suppresses nothing, which is the honest default"
    ),
}

# Keys the defaults are not required to mirror: documentation for a human
# reader, never read by code and never a setting.
INFORMATIONAL_KEYS: frozenset[tuple[str, ...]] = frozenset({("_secrets",)})


def _json_type(value: object) -> str:
    """A comparable JSON type name (``bool`` stays distinct from ``int``)."""
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _flatten(node: object, path: tuple[str, ...] = ()) -> dict[tuple[str, ...], object]:
    """Map every leaf (and every empty container) to its dotted key path."""
    out: dict[tuple[str, ...], object] = {}
    if isinstance(node, dict):
        for key, value in node.items():
            child = path + (str(key),)
            if isinstance(value, dict) and value:
                out.update(_flatten(value, child))
            else:
                out[child] = value
    else:
        out[path] = node
    return out


def _declared_paths(schema: dict) -> tuple[set[tuple[str, ...]], set[tuple[str, ...]]]:
    """The key paths the runtime validator declares, and the opaque ones.

    Mirrors ``validate_config``: a section whose schema entry is a tuple is
    either a leaf (``_secrets`` is ``(str,)``) or opaque - ``analyzers``,
    ``scan.secrets``, ``sca.osv`` are ``(dict,)``, so their inner keys are
    accepted without being named. A section whose schema entry is a dict
    enumerates the keys it accepts, and a key outside that list is unknown.

    Returns ``(named, opaque)``: ``named`` holds explicitly declared paths,
    ``opaque`` holds the paths whose whole subtree is accepted.
    """
    named: set[tuple[str, ...]] = set()
    opaque: set[tuple[str, ...]] = set()
    for section, spec in schema.items():
        if isinstance(spec, dict):
            for key, sub in spec.items():
                path = (section, key)
                if isinstance(sub, tuple):
                    opaque.add(path)
                else:
                    named.add(path)
        else:
            opaque.add((section,))
    return named, opaque


def _is_empty_section(value: object) -> bool:
    """An explicitly empty section (``"scan": {}``): "no opinion", not a value.

    ``_deep_merge`` treats it exactly like omitting the section, so it must not
    be reported as a section that has no default, nor as an undeclared key.
    """
    return isinstance(value, dict) and not value


def _has_descendants(path: tuple[str, ...], flat: dict[tuple[str, ...], object]) -> bool:
    """Whether some leaf of ``flat`` sits under ``path``."""
    depth = len(path)
    return any(key[:depth] == path for key in flat)


def _is_declared(
    path: tuple[str, ...],
    named: set[tuple[str, ...]],
    opaque: set[tuple[str, ...]],
) -> bool:
    if path in named:
        return True
    return any(path[: depth] in opaque for depth in range(1, len(path) + 1))


def check_pair(
    config_data: dict,
    defaults: dict,
    *,
    divergences: dict[tuple[str, ...], str] | None = None,
    informational: frozenset[tuple[str, ...]] = INFORMATIONAL_KEYS,
) -> tuple[list[str], int]:
    """Return ``(issues, keys_compared)`` for one config/defaults pair."""
    divergences = INTENTIONAL_DIVERGENCES if divergences is None else divergences
    issues: list[str] = []
    flat_cfg = _flatten(config_data)
    flat_def = _flatten(defaults)
    compared = 0

    for path in sorted(set(flat_cfg) | set(flat_def)):
        dotted = ".".join(path)
        in_cfg, in_def = path in flat_cfg, path in flat_def
        if in_cfg and not in_def:
            if path in informational:
                continue
            if _is_empty_section(flat_cfg[path]) and _has_descendants(path, flat_def):
                # The section exists on both sides; this copy just states "no
                # opinion". Its own keys are compared as descendants below, and
                # claiming it has no default would be false.
                continue
            issues.append(
                f"'{dotted}' is set in audit/config.json but has no in-code "
                "default: losing the file would silently drop the key"
            )
            continue
        if in_def and not in_cfg:
            issues.append(
                f"'{dotted}' has an in-code default but is absent from "
                "audit/config.json: the shipped file must document every default"
            )
            continue

        compared += 1
        val_cfg, val_def = flat_cfg[path], flat_def[path]
        type_cfg, type_def = _json_type(val_cfg), _json_type(val_def)
        if type_cfg != type_def:
            issues.append(
                f"'{dotted}' type drift: audit/config.json has {type_cfg}, "
                f"the in-code default has {type_def}"
            )
            continue
        if val_cfg == val_def:
            # A recorded divergence that no longer differs is stale bookkeeping.
            if path in divergences:
                issues.append(
                    f"'{dotted}' no longer differs but is still exempted in "
                    "INTENTIONAL_DIVERGENCES; drop the entry"
                )
            continue
        if path not in divergences:
            issues.append(
                f"'{dotted}' value drift: audit/config.json has {val_cfg!r}, "
                f"the in-code default has {val_def!r}"
            )
        elif not str(divergences[path]).strip():
            issues.append(f"'{dotted}' divergence exemption carries no reason")

    # A recorded divergence must still exist on both sides, otherwise the
    # exemption is stale bookkeeping. Informational keys are exempt from that
    # rule: documentation may come and go without either source drifting.
    for path in sorted(divergences):
        if path not in flat_cfg and path not in flat_def:
            issues.append(
                f"'{'.'.join(path)}' is exempted but exists in neither source"
            )

    schema_issues = [
        f"'{'.'.join(path)}' in audit/config.json is not declared by "
        "KNOWN_CONFIG_SCHEMA (validate_config only warns about it)"
        for path in sorted(flat_cfg)
        if not _is_empty_section(flat_cfg[path])
        and not _is_declared(path, *_declared_paths(KNOWN_CONFIG_SCHEMA))
    ]
    return issues + schema_issues, compared


def _load_json(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object at the top level")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check audit/config.json against the in-code config defaults."
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="path to the config file to check (default: audit/config.json)",
    )
    args = parser.parse_args(argv)

    cfg_path = Path(args.config)
    try:
        config_data = _load_json(cfg_path)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot read {cfg_path}: {exc}", file=sys.stderr)
        return 2

    issues, compared = check_pair(config_data, default_config())
    if issues:
        for issue in issues:
            print(f"ERROR: {issue}", file=sys.stderr)
        print(
            f"\n{len(issues)} config-defaults drift issue(s) between "
            f"{cfg_path} and lib/common/config.py:default_config().",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: {cfg_path.name} matches the in-code defaults "
        f"({compared} keys compared; "
        f"{len(INTENTIONAL_DIVERGENCES)} documented divergence(s) exempt)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
