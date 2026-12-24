"""Dependency version ordering and CVSS severity helpers.

Pure, dependency-free functions shared by the OSV client and the optional
OSV-Scanner adapter:

* :func:`compare_versions` orders Maven-style, OpenSSL-style, and SemVer
  version strings for advisory range evaluation;
* :func:`parse_cvss_vector` computes CVSS 3.0/3.1 base scores;
* :func:`parse_cvss4_vector` computes CVSS 4.0 base scores over the official
  FIRST macrovector table.

Only standard-library modules (:mod:`re`, :mod:`math`, :mod:`decimal`,
:mod:`itertools`) are used, so every consumer can import this module offline.
"""
from __future__ import annotations

import math
import re
from decimal import ROUND_HALF_UP, Decimal
from itertools import product

# Qualifier ranks for the hybrid comparator below: a dash-separated suffix
# that maps to a rank sorts *before* a plain release (``(1, 0, 0, "")``),
# lower rank = lower version.  The order follows Maven's qualifier precedence
# (alpha < beta < milestone < rc < snapshot < release < sp) with ``dev`` kept
# below everything as a development marker; ``final``/``ga``/``release``
# normalise to a plain release.
_PRERELEASE_RANKS: dict[str, int] = {
    "dev": 0,
    "pre": 2,
    "preview": 2,
    "a": 3,
    "alpha": 3,
    "b": 4,
    "beta": 4,
    "m": 5,
    "milestone": 5,
    "cr": 6,
    "rc": 6,
    "snapshot": 7,
}

_ZERO_TOKEN = (1, 0)


def parse_version_key(ver: str) -> tuple:
    """Convert a Maven/SemVer/OpenSSL version string into a sortable tuple key.

    Distinguishes dash-separated pre-release qualifiers (``1.0.0-alpha01 < 1.0.0``)
    from OpenSSL-style patch letters attached to digits (``1.1.1 < 1.1.1a < 1.1.1w``).
    Trailing zero components are insignificant (``1.0 == 1.0.0``) but real
    components are not (``1.0 < 1.0.0.1``).
    """
    cleaned = (ver or "").strip().split("+", 1)[0]
    if not cleaned:
        return ((), (0, 0, 0, ""))
    # Split off first hyphen suffix only when followed by non-digit (qualifier) vs build digits
    main_part = cleaned
    suffix_part = ""
    if "-" in cleaned:
        idx = cleaned.find("-")
        main_part = cleaned[:idx]
        suffix_part = cleaned[idx + 1:].strip()

    tokens: list[tuple[int, object]] = []
    for part in main_part.split("."):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"^(\d+)([a-zA-Z][A-Za-z0-9]*)?$", part)
        if m:
            tokens.append((1, int(m.group(1))))
            if m.group(2):
                tokens.append((2, m.group(2).lower()))
        else:
            tokens.append((2, part.lower()))

    # Trailing zero components carry no ordering weight, so strip them from
    # both sides inside compare_versions instead of padding the shorter key:
    # padding would erase a real final component (1.0 vs 1.0.0.1).
    while len(tokens) > 1 and tokens[-1] == _ZERO_TOKEN:
        tokens.pop()

    if suffix_part:
        lower_suf = suffix_part.lower()
        m_pre = re.match(r"^([a-z]+)[._-]?(\d+)?(.*)$", lower_suf)
        if m_pre and m_pre.group(1) in _PRERELEASE_RANKS:
            rank = _PRERELEASE_RANKS[m_pre.group(1)]
            num = int(m_pre.group(2)) if m_pre.group(2) else 0
            tail = m_pre.group(3) or ""
            suf_key = (0, rank, num, tail)
        elif lower_suf in ("final", "ga", "release"):
            suf_key = (1, 0, 0, "")
        else:
            suf_key = (2, 0, 0, lower_suf)
    else:
        suf_key = (1, 0, 0, "")

    return (tuple(tokens), suf_key)


# SemVer 2.0.0: major.minor.patch with an optional dash-separated
# pre-release (dot-separated identifiers) and build metadata after "+".
_SEMVER_RE = re.compile(
    r"^(\d+)\.(\d+)\.(\d+)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


def semver_key(ver: str) -> tuple | None:
    """Strict SemVer 2.0.0 sort key, or ``None`` when *ver* is not valid SemVer.

    Pre-release identifiers compare per the specification: numeric identifiers
    are numeric and always lower than alphanumeric ones, alphanumeric
    identifiers compare in ASCII order, and a larger identifier set outranks
    its own prefix (``1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-beta < 1.0.0``).
    Build metadata is ignored.
    """
    m = _SEMVER_RE.match(str(ver or "").strip())
    if not m:
        return None
    pre = m.group(4) or ""
    pre_key: tuple[tuple[int, int, str] | tuple[int], ...]
    if pre:
        pre_key = tuple(
            (1, int(part), "") if part.isdigit() else (2, 0, part)
            for part in pre.split(".")
        )
    else:
        # A version without a pre-release outranks every pre-release, so its
        # empty identifier set is keyed with a sentinel above any identifier.
        pre_key = ((3,),)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre_key)


def compare_versions(a: str, b: str, scheme: str = "maven") -> int:
    """Compare two version strings: return -1 if a < b, 0 if equal, 1 if a > b.

    ``scheme="semver"`` orders with strict SemVer 2.0.0 semantics whenever both
    strings parse as SemVer, falling back to the hybrid comparator otherwise
    (advisory data occasionally mixes non-SemVer spellings into SEMVER ranges).
    ``scheme="maven"`` uses the hybrid Maven/OpenSSL ordering.
    """
    if a == b:
        return 0
    if scheme == "semver":
        ka = semver_key(a)
        kb = semver_key(b)
        if ka is not None and kb is not None:
            if ka < kb:
                return -1
            if ka > kb:
                return 1
            return 0
    ka, s_a = parse_version_key(a)
    kb, s_b = parse_version_key(b)
    if ka < kb:
        return -1
    if ka > kb:
        return 1
    if s_a < s_b:
        return -1
    if s_a > s_b:
        return 1
    return 0


_CVSS3_PREFIXES = ("CVSS:3.0/", "CVSS:3.1/")
_CVSS3_BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_CVSS3_VALUE_NAMES: dict[str, frozenset[str]] = {
    "AV": frozenset({"N", "A", "L", "P"}),
    "AC": frozenset({"L", "H"}),
    "PR": frozenset({"N", "L", "H"}),
    "UI": frozenset({"N", "R"}),
    "S": frozenset({"U", "C"}),
    "C": frozenset({"N", "L", "H"}),
    "I": frozenset({"N", "L", "H"}),
    "A": frozenset({"N", "L", "H"}),
    # Optional temporal/environmental metrics are accepted when strictly valid
    # (they do not alter the base score computed below).
    "E": frozenset({"X", "U", "P", "F", "H"}),
    "RL": frozenset({"X", "O", "T", "W", "U"}),
    "RC": frozenset({"X", "U", "R", "C"}),
    "CR": frozenset({"X", "L", "M", "H"}),
    "IR": frozenset({"X", "L", "M", "H"}),
    "AR": frozenset({"X", "L", "M", "H"}),
    "MAV": frozenset({"X", "N", "A", "L", "P"}),
    "MAC": frozenset({"X", "L", "H"}),
    "MPR": frozenset({"X", "N", "L", "H"}),
    "MUI": frozenset({"X", "N", "R"}),
    "MS": frozenset({"X", "U", "C"}),
    "MC": frozenset({"X", "N", "L", "H"}),
    "MI": frozenset({"X", "N", "L", "H"}),
    "MA": frozenset({"X", "N", "L", "H"}),
}


def parse_cvss_vector(vector: str) -> float | None:
    """Calculate CVSS 3.0/3.1 Base Score from a strictly validated vector string."""
    if not isinstance(vector, str):
        return None
    text = vector.strip()
    if text != vector or text.endswith("/"):
        return None
    prefix = next((p for p in _CVSS3_PREFIXES if text.startswith(p)), None)
    if prefix is None:
        return None

    parts: dict[str, str] = {}
    for item in text[len(prefix):].split("/"):
        if not item or ":" not in item:
            return None
        k, _, v = item.partition(":")
        if k in parts:
            return None
        allowed = _CVSS3_VALUE_NAMES.get(k)
        if allowed is None or v not in allowed:
            return None
        parts[k] = v

    if any(m not in parts for m in _CVSS3_BASE_METRICS):
        return None

    scope = parts["S"]
    av = parts["AV"]
    ac = parts["AC"]
    pr = parts["PR"]
    ui = parts["UI"]
    c = parts["C"]
    i = parts["I"]
    a = parts["A"]

    av_weights = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_weights = {"L": 0.77, "H": 0.44}
    pr_weights_u = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_weights_c = {"N": 0.85, "L": 0.68, "H": 0.50}
    ui_weights = {"N": 0.85, "R": 0.62}
    cia_weights = {"N": 0.0, "L": 0.22, "H": 0.56}

    pr_val = pr_weights_c[pr] if scope == "C" else pr_weights_u[pr]

    exploitability = 8.22 * av_weights[av] * ac_weights[ac] * pr_val * ui_weights[ui]
    iss = 1.0 - ((1.0 - cia_weights[c]) * (1.0 - cia_weights[i]) * (1.0 - cia_weights[a]))

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0:
        return 0.0

    if scope == "U":
        score = min(impact + exploitability, 10.0)
    else:
        score = min(1.08 * (impact + exploitability), 10.0)

    return round(math.ceil(round(score, 5) * 10.0) / 10.0, 1)


# ---------------------------------------------------------------------------
# CVSS 4.0
#
# The metric vocabulary, macrovector lookup table, and scoring algorithm below
# are ported from the FIRST reference implementation
# (https://github.com/RedHatProductSecurity/cvss, cvss/constants4.py +
# cvss/cvss4.py, BSD-3-Clause):
#   Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
# The base score depends on that lookup table (there is no closed-form
# formula), so it is reproduced here rather than approximated.
# ---------------------------------------------------------------------------

_CVSS4_PREFIX = "CVSS:4.0/"
_CVSS4_EPSILON = 10**-6

# The eleven mandatory base metrics; every other metric is optional and only
# refines the base score when present.
_CVSS4_BASE_METRICS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")

_CVSS4_VALUE_NAMES: dict[str, frozenset] = {
    "AV": frozenset({"N", "A", "L", "P"}),
    "AC": frozenset({"L", "H"}),
    "AT": frozenset({"N", "P"}),
    "PR": frozenset({"N", "L", "H"}),
    "UI": frozenset({"N", "P", "A"}),
    "VC": frozenset({"H", "L", "N"}),
    "VI": frozenset({"H", "L", "N"}),
    "VA": frozenset({"H", "L", "N"}),
    "SC": frozenset({"H", "L", "N"}),
    "SI": frozenset({"H", "L", "N"}),
    "SA": frozenset({"H", "L", "N"}),
    "E": frozenset({"X", "A", "P", "U"}),
    "CR": frozenset({"X", "H", "M", "L"}),
    "IR": frozenset({"X", "H", "M", "L"}),
    "AR": frozenset({"X", "H", "M", "L"}),
    "MAV": frozenset({"X", "N", "A", "L", "P"}),
    "MAC": frozenset({"X", "L", "H"}),
    "MAT": frozenset({"X", "N", "P"}),
    "MPR": frozenset({"X", "N", "L", "H"}),
    "MUI": frozenset({"X", "N", "P", "A"}),
    "MVC": frozenset({"X", "H", "L", "N"}),
    "MVI": frozenset({"X", "H", "L", "N"}),
    "MVA": frozenset({"X", "H", "L", "N"}),
    "MSC": frozenset({"X", "H", "L", "N"}),
    "MSI": frozenset({"X", "S", "H", "L", "N"}),
    "MSA": frozenset({"X", "S", "H", "L", "N"}),
    # Supplementary metrics never change the base score but must still parse.
    "S": frozenset({"X", "N", "P"}),
    "AU": frozenset({"X", "N", "Y"}),
    "R": frozenset({"X", "A", "U", "I"}),
    "V": frozenset({"X", "D", "C"}),
    "RE": frozenset({"X", "L", "M", "H"}),
    "U": frozenset({"X", "Clear", "Green", "Amber", "Red"}),
}

# Macrovector (eq1..eq6) -> base score, the official CVSS 4.0 scoring table.
_CVSS4_LOOKUP: dict[str, float] = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5,
    "000020": 9.5, "000021": 9.2, "000100": 10, "000101": 9.6,
    "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8,
    "000220": 8.1, "000221": 6.8, "001000": 9.8, "001001": 9.5,
    "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4,
    "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1,
    "001120": 8.1, "001121": 6.5, "001200": 8.8, "001201": 8,
    "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9,
    "002111": 6.9, "002121": 5, "002201": 6.9, "002211": 5.5,
    "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5,
    "010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5,
    "010101": 9.1, "010110": 9, "010111": 8.3, "010120": 8.4,
    "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5,
    "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5,
    "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8,
    "011111": 7.2, "011120": 7, "011121": 5.9, "011200": 8.4,
    "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5,
    "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2,
    "012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3,
    "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7,
    "100020": 9.1, "100021": 8.1, "100100": 9.4, "100101": 8.9,
    "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3,
    "100220": 6.3, "100221": 4.9, "101000": 9.4, "101001": 8.9,
    "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8,
    "101120": 5.9, "101121": 5, "101200": 7.2, "101201": 5.7,
    "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5,
    "102111": 5.8, "102121": 2.6, "102201": 5.3, "102211": 2.1,
    "102221": 1.3, "110000": 9.5, "110001": 9, "110010": 8.8,
    "110011": 7.6, "110020": 7.6, "110021": 7, "110100": 9,
    "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1,
    "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
    "110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9,
    "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2,
    "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
    "111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1,
    "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4,
    "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3,
    "112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3,
    "112211": 1.3, "112221": 0.6, "200000": 9.3, "200001": 8.7,
    "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1,
    "200120": 5.6, "200121": 3.4, "200200": 7, "200201": 5.4,
    "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5,
    "201020": 6.2, "201021": 5.1, "201100": 7.2, "201101": 5.7,
    "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9,
    "201220": 1.9, "201221": 0.8, "202001": 6.4, "202011": 5.1,
    "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8,
    "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6,
    "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9,
    "210111": 4, "210120": 4.1, "210121": 2, "210200": 5.4,
    "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2,
    "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8,
    "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1,
    "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2,
    "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
    "211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3,
    "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2,
    "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
}

# Per-EQ worst-case metric compositions used to measure how far the scored
# vector sits below its macrovector's maximum.
_CVSS4_MAX_COMPOSED: dict[str, dict] = {
    "eq1": {
        "0": ["AV:N/PR:N/UI:N/"],
        "1": ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        "2": ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    },
    "eq2": {
        "0": ["AC:L/AT:N/"],
        "1": ["AC:H/AT:N/", "AC:L/AT:P/"],
    },
    "eq3": {
        "0": {
            "0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
            "1": [
                "VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/",
                "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/",
            ],
        },
        "1": {
            "0": [
                "VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/",
                "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/",
            ],
            "1": [
                "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
                "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
                "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
            ],
        },
        "2": {
            "1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"],
        },
    },
    "eq4": {
        "0": ["SC:H/SI:S/SA:S/"],
        "1": ["SC:H/SI:H/SA:H/"],
        "2": ["SC:L/SI:L/SA:L/"],
    },
    "eq5": {
        "0": ["E:A/"],
        "1": ["E:P/"],
        "2": ["E:U/"],
    },
}

_CVSS4_MAX_SEVERITY: dict[str, dict] = {
    "eq1": {0: 1, 1: 4, 2: 5},
    "eq2": {0: 1, 1: 2},
    "eq3eq6": {
        0: {0: 7, 1: 6},
        1: {0: 8, 1: 8},
        2: {1: 10},
    },
    "eq4": {0: 6, 1: 5, 2: 4},
    "eq5": {0: 1, 1: 1, 2: 1},
}

# Severity-level distances per metric value (the gap to the group's maximum).
_CVSS4_AV_LEVELS = {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}
_CVSS4_PR_LEVELS = {"N": 0.0, "L": 0.1, "H": 0.2}
_CVSS4_UI_LEVELS = {"N": 0.0, "P": 0.1, "A": 0.2}
_CVSS4_AC_LEVELS = {"L": 0.0, "H": 0.1}
_CVSS4_AT_LEVELS = {"N": 0.0, "P": 0.1}
_CVSS4_V_LEVELS = {"H": 0.0, "L": 0.1, "N": 0.2}
_CVSS4_S_LEVELS = {"H": 0.1, "L": 0.2, "N": 0.3}
_CVSS4_SI_LEVELS = {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3}
_CVSS4_R_LEVELS = {"H": 0.0, "M": 0.1, "L": 0.2}


def _cvss4_parse_metrics(vector: str) -> dict[str, str] | None:
    """Validate a CVSS 4.0 vector string and return its metric mapping.

    Returns ``None`` for any malformed shape: wrong prefix, trailing slash,
    empty or malformed fields, duplicate metrics, unknown metric keys or
    values, or a missing mandatory base metric.
    """
    text = str(vector or "").strip()
    if not text.startswith(_CVSS4_PREFIX) or text.endswith("/"):
        return None
    metrics: dict[str, str] = {}
    for field in text[len(_CVSS4_PREFIX):].split("/"):
        if not field or ":" not in field:
            return None
        metric, _, value = field.partition(":")
        if metric in metrics:
            return None
        allowed = _CVSS4_VALUE_NAMES.get(metric)
        if allowed is None or value not in allowed:
            return None
        metrics[metric] = value
    if any(m not in metrics for m in _CVSS4_BASE_METRICS):
        return None
    return metrics


def _cvss4_effective(metrics: dict[str, str], metric: str) -> str:
    """The metric value that drives scoring, applying the specification defaults.

    An absent/``X`` exploit-maturity defaults to Attacked, absent/``X``
    environmental requirements default to High, and a non-``X`` modified
    metric replaces its base metric.
    """
    selected = metrics.get(metric)
    if metric == "E" and (selected is None or selected == "X"):
        return "A"
    if metric in ("CR", "IR", "AR") and (selected is None or selected == "X"):
        return "H"
    modified = metrics.get("M" + metric)
    if modified is not None and modified != "X":
        return modified
    return str(selected or "")


def _cvss4_macrovector(metrics: dict[str, str]) -> str:
    """Collapse an effective metric mapping into the six-digit macrovector key."""
    av, pr, ui = (_cvss4_effective(metrics, m) for m in ("AV", "PR", "UI"))
    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and not av == "P":
        eq1 = "1"
    else:
        eq1 = "2"

    ac, at = (_cvss4_effective(metrics, m) for m in ("AC", "AT"))
    eq2 = "0" if (ac == "L" and at == "N") else "1"

    vc, vi, va = (_cvss4_effective(metrics, m) for m in ("VC", "VI", "VA"))
    if vc == "H" and vi == "H":
        eq3 = "0"
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = "1"
    else:
        eq3 = "2"

    msi = _cvss4_effective(metrics, "MSI")
    msa = _cvss4_effective(metrics, "MSA")
    sc, si, sa = (_cvss4_effective(metrics, m) for m in ("SC", "SI", "SA"))
    if msi == "S" or msa == "S":
        eq4 = "0"
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = "1"
    else:
        eq4 = "2"

    eq5 = {"A": "0", "P": "1", "U": "2"}.get(_cvss4_effective(metrics, "E"), "0")

    cr, ir, ar = (_cvss4_effective(metrics, m) for m in ("CR", "IR", "AR"))
    eq6 = "0" if (
        (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H")
    ) else "1"

    return eq1 + eq2 + eq3 + eq4 + eq5 + eq6


def _cvss4_final_rounding(value: float) -> float:
    """Round to one decimal place, half away from zero.

    Decimal keeps values like 9.15 (arrived at through floating-point
    subtraction) from rounding half-to-even in the wrong direction.
    """
    return float(Decimal(value + _CVSS4_EPSILON).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def parse_cvss4_vector(vector: str) -> float | None:
    """Calculate the CVSS 4.0 Base Score from a vector string.

    Returns ``None`` for a malformed vector (wrong prefix, duplicate or
    unknown metric, invalid value, or a missing mandatory base metric).  The
    score is computed from the base metrics plus the threat/environmental
    refinements the specification folds into the macrovector; supplementary
    metrics are accepted but never change the score.
    """
    metrics = _cvss4_parse_metrics(vector)
    if metrics is None:
        return None

    if all(_cvss4_effective(metrics, m) == "N"
           for m in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0

    macro = _cvss4_macrovector(metrics)
    value = _CVSS4_LOOKUP.get(macro)
    if value is None:
        # An unknown macrovector cannot be scored; refusing beats inventing one.
        return None

    eq1_val, eq2_val, eq3_val = int(macro[0]), int(macro[1]), int(macro[2])
    eq4_val, eq5_val, eq6_val = int(macro[3]), int(macro[4]), int(macro[5])

    def _macro_with(eq1: int, eq2: int, eq3: int, eq4: int, eq5: int, eq6: int) -> str:
        return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"

    score_eq1_next = _CVSS4_LOOKUP.get(_macro_with(eq1_val + 1, eq2_val, eq3_val, eq4_val, eq5_val, eq6_val), math.nan)
    score_eq2_next = _CVSS4_LOOKUP.get(_macro_with(eq1_val, eq2_val + 1, eq3_val, eq4_val, eq5_val, eq6_val), math.nan)
    if eq3_val == 1 and eq6_val == 1:
        score_eq3eq6_next = _CVSS4_LOOKUP.get(_macro_with(eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val), math.nan)
    elif eq3_val == 0 and eq6_val == 1:
        score_eq3eq6_next = _CVSS4_LOOKUP.get(_macro_with(eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val), math.nan)
    elif eq3_val == 1 and eq6_val == 0:
        score_eq3eq6_next = _CVSS4_LOOKUP.get(_macro_with(eq1_val, eq2_val, eq3_val, eq4_val, eq5_val, eq6_val + 1), math.nan)
    elif eq3_val == 0 and eq6_val == 0:
        score_eq3eq6_next = max(
            _CVSS4_LOOKUP.get(_macro_with(eq1_val, eq2_val, eq3_val, eq4_val, eq5_val, eq6_val + 1), math.nan),
            _CVSS4_LOOKUP.get(_macro_with(eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val), math.nan),
        )
    else:
        score_eq3eq6_next = _CVSS4_LOOKUP.get(_macro_with(eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val + 1), math.nan)
    score_eq4_next = _CVSS4_LOOKUP.get(_macro_with(eq1_val, eq2_val, eq3_val, eq4_val + 1, eq5_val, eq6_val), math.nan)
    score_eq5_next = _CVSS4_LOOKUP.get(_macro_with(eq1_val, eq2_val, eq3_val, eq4_val, eq5_val + 1, eq6_val), math.nan)

    def _maxes(eq: int) -> list[str]:
        return _CVSS4_MAX_COMPOSED[f"eq{eq}"][str(macro[eq - 1])]

    eq3_eq6_maxes = _CVSS4_MAX_COMPOSED["eq3"][str(eq3_val)][str(eq6_val)]

    level_of = {
        "AV": _CVSS4_AV_LEVELS, "PR": _CVSS4_PR_LEVELS, "UI": _CVSS4_UI_LEVELS,
        "AC": _CVSS4_AC_LEVELS, "AT": _CVSS4_AT_LEVELS,
        "VC": _CVSS4_V_LEVELS, "VI": _CVSS4_V_LEVELS, "VA": _CVSS4_V_LEVELS,
        "SC": _CVSS4_S_LEVELS, "SI": _CVSS4_SI_LEVELS, "SA": _CVSS4_SI_LEVELS,
        "CR": _CVSS4_R_LEVELS, "IR": _CVSS4_R_LEVELS, "AR": _CVSS4_R_LEVELS,
    }

    # Find the worst-case composition the scored vector can actually reach:
    # the first max vector whose every metric is at or above the vector's own
    # severity defines the distances that shape the refinement below.
    chosen: dict[str, str] | None = None
    for eq1_max, eq2_max, eq3eq6_max, eq4_max, eq5_max in product(
            _maxes(1), _maxes(2), eq3_eq6_maxes, _maxes(4), _maxes(5)):
        max_vector = eq1_max + eq2_max + eq3eq6_max + eq4_max + eq5_max
        max_metrics = dict(
            (part.split(":", 1)[0], part.split(":", 1)[1])
            for part in max_vector.split("/") if ":" in part
        )
        if all(
            level_of[metric][_cvss4_effective(metrics, metric)]
            - level_of[metric][max_metrics[metric]] >= 0
            for metric in level_of
        ):
            chosen = max_metrics
            break
    if chosen is None:
        # The maximum composition always dominates a valid vector; keep the
        # raw macrovector score as a bounded fallback rather than failing.
        return _cvss4_final_rounding(value)

    distance = {
        metric: level_of[metric][_cvss4_effective(metrics, metric)]
        - level_of[metric][chosen[metric]]
        for metric in level_of
    }

    current_eq1 = distance["AV"] + distance["PR"] + distance["UI"]
    current_eq2 = distance["AC"] + distance["AT"]
    current_eq3eq6 = distance["VC"] + distance["VI"] + distance["VA"] + distance["CR"] + distance["IR"] + distance["AR"]
    current_eq4 = distance["SC"] + distance["SI"] + distance["SA"]

    n_existing_lower = 0
    normalized_eq1 = normalized_eq2 = normalized_eq3eq6 = normalized_eq4 = normalized_eq5 = 0.0

    def _refine(available: float, current: float, max_severity: float) -> tuple[int, float]:
        if isinstance(available, (int, float)) and not math.isnan(available) and available >= 0:
            percent = current / max_severity if max_severity else 0.0
            return 1, available * percent
        return 0, 0.0

    got, normalized_eq1 = _refine(
        value - score_eq1_next, current_eq1, _CVSS4_MAX_SEVERITY["eq1"][eq1_val] * 0.1)
    n_existing_lower += got
    got, normalized_eq2 = _refine(
        value - score_eq2_next, current_eq2, _CVSS4_MAX_SEVERITY["eq2"][eq2_val] * 0.1)
    n_existing_lower += got
    got, normalized_eq3eq6 = _refine(
        value - score_eq3eq6_next, current_eq3eq6,
        _CVSS4_MAX_SEVERITY["eq3eq6"][eq3_val][eq6_val] * 0.1)
    n_existing_lower += got
    got, normalized_eq4 = _refine(
        value - score_eq4_next, current_eq4, _CVSS4_MAX_SEVERITY["eq4"][eq4_val] * 0.1)
    n_existing_lower += got
    # eq5 contributes its full available distance (its percent term is 0).
    if (not math.isnan(score_eq5_next)) and value - score_eq5_next >= 0:
        n_existing_lower += 1
        normalized_eq5 = 0.0

    mean_distance = (
        0.0 if n_existing_lower == 0 else
        (normalized_eq1 + normalized_eq2 + normalized_eq3eq6 + normalized_eq4 + normalized_eq5)
        / n_existing_lower
    )

    value -= mean_distance
    value = max(0.0, min(10.0, value))
    return _cvss4_final_rounding(value)
