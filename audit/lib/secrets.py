"""Secret classification and entropy analysis engine.

Evaluates candidate secret tokens, API keys, and credentials using Shannon entropy,
structural format validation, and public key allowlists to separate high-risk
credentials from benign configuration and public identifiers.
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter


def entropy(s: str) -> float:
    """Calculate Shannon entropy of a string in bits per character."""
    if not s:
        return 0.0
    length = len(s)
    counts = Counter(s)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


# Structural formats validated before entropy calculation
_RE_STRIPE_SECRET = re.compile(r'\bsk_live_[0-9a-zA-Z]{16,}\b')
_RE_STRIPE_PUBLIC = re.compile(r'\bpk_live_[0-9a-zA-Z]{16,}\b')
_RE_AWS_KEY = re.compile(r'\bAKIA[0-9A-Z]{16}\b')
_RE_GITHUB_TOKEN = re.compile(r'\b(?:gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,})\b')
_RE_SLACK_WEBHOOK = re.compile(r'https://hooks\.slack\.com/services/T[0-9A-Z_]+/B[0-9A-Z_]+/[0-9A-Za-z]+')
_RE_SLACK_TOKEN = re.compile(r'\bxox[baprs]-[0-9A-Za-z\-]{10,}\b')
_RE_PEM_KEY = re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|BEGIN [A-Z0-9 ]*PRIVATE KEY')

# Public client identifiers and allowlist patterns sourced from rule metadata
try:
    from . import rules_code as RC
    _PATTERNS = getattr(RC, "SECRET_PUBLIC_PATTERNS", {})
except (ImportError, AttributeError):
    _PATTERNS = {}

_RE_GOOGLE_API_KEY = re.compile(_PATTERNS.get("google_api_key") or r'\bAIza[0-9A-Za-z\-_]{35}\b')
_RE_FIREBASE_APP_ID = re.compile(_PATTERNS.get("firebase_app_id") or r'\b1:[0-9]+:android:[0-9a-f]+\b')
_RE_SENTRY_DSN = re.compile(
    _PATTERNS.get("sentry_dsn") or
    r'\bhttps://[a-f0-9]+@(?:o[0-9]+\.)?ingest\.sentry\.io/[0-9]+\b|\bhttps://[a-f0-9]{20,32}@(?:[^/]+\.)?sentry\.io/[0-9]+\b'
)
_RE_DEBUG_KEYSTORE = re.compile(_PATTERNS.get("debug_keystore") or r'\b([0-9A-Fa-f]{2}:){19,31}[0-9A-Fa-f]{2}\b')

# Keyword pattern for sensitive keys in key-value pairs.  Bare and plural
# ``token``/``credential`` forms and bounded ``auth`` compounds sit alongside
# the qualified variants so a value assigned to ``db_token``/``credentials``
# reaches the same classification path as ``access_token``/``client_secret``
# (mirroring the sensitive-key suffixes the cross-platform extractors
# already use).  The bare ``auth`` alternative is end-anchored so words like
# ``author`` or ``authorization_header`` never match.
KEYWORD_PATTERN = re.compile(
    r'(?i)(?:api[_-]?key|apikey|secret|secret[_-]?key|client[_-]?secret|'
    r'access[_-]?token|auth[_-]?token|refresh[_-]?token|tokens?|password|passwd|pwd|'
    r'credentials?|bearer|private[_-]?key|encryption[_-]?key'
    r'|auth[_-]?(?:token|key|creds?|code|header|credential|secret|data)'
    r'|auth(?![A-Za-z0-9_]))(?![A-Za-z])'
)

# Key names that denote the credential itself.  A match relaxes the effective
# length/entropy floors below: real passwords and database credentials are
# frequently 8-15 characters with moderate entropy, so the generic baseline
# floors dismiss them even though the sensitive key name is itself strong
# context.  Key names that pass KEYWORD_PATTERN only through the generic
# credential-adjacent nouns (``bearer``, ``encryption_key``) and keys without
# any sensitive keyword keep the configured floors: bearer values are
# dominated by structurally validated tokens, and key material literals are
# covered by the dedicated crypto code rules.
STRONG_KEYWORD_PATTERN = re.compile(
    r'(?i)(?:password|passwd|pwd|secret|secret[_-]?key|client[_-]?secret|'
    r'access[_-]?token|auth[_-]?token|refresh[_-]?token|tokens?|'
    r'credentials?|api[_-]?key|apikey|private[_-]?key'
    r'|auth[_-]?(?:token|key|creds?|code|header|credential|secret|data)'
    r'|auth(?![A-Za-z0-9_]))'
)

# Toolkit default floors for the unclassified fall-through path; also the
# ``classify`` signature defaults.  The strong-keyword relaxation substitutes
# these defaults with the relaxed pair below and is applied per floor only
# while that floor still sits at its default, so an operator who raises or
# lowers ``scan.secrets.min_length``/``min_entropy`` explicitly always governs
# the verdict (the context factor never overrides an explicit configuration).
DEFAULT_MIN_ENTROPY = 3.5
DEFAULT_MIN_LENGTH = 16

# Floors applied to values assigned to strongly sensitive key names while the
# corresponding configured floor still sits at its toolkit default.
_STRONG_MIN_LENGTH = 8
_STRONG_MIN_ENTROPY = 3.0

# Absolute minimum credential length in the unclassified fall-through path.
# Values shorter than this are dismissed regardless of how sensitive the key
# name is, so the strong-keyword relaxation can never surface filler strings.
_ABSOLUTE_MIN_LENGTH = 6

# Placeholder credential values: documentation/example fillers that must never
# become findings even when assigned to a strongly sensitive key name.  Only
# exact filler literals and simple runs of one filler character match — a
# live credential never consists of these tokens alone, while suffixed
# variants (``test1234``, ``change_me``) stay covered.
_PLACEHOLDER_VALUE_RE = re.compile(
    r'(?i)^(?:'
    r'change[_-]?me(?:[0-9]{1,4})?'
    r'|changeit'
    r'|dummy(?:[0-9]{1,4})?'
    r'|sample(?:[0-9]{1,4})?'
    r'|test(?:[0-9]{1,4})?'
    r'|x{3,32}'
    r'|\*{3,32}'
    r'|\.{3,32}'
    r'|\-{3,32}'
    r'|_{3,32}'
    r'|#{3,32}'
    r')$'
)


def is_jwt(s: str) -> bool:
    """Validate structure of a triple-segment JSON Web Token (JWT)."""
    parts = s.split(".")
    if len(parts) != 3:
        return False
    header_b64, payload_b64, signature_b64 = parts
    if not (re.match(r'^[A-Za-z0-9_-]{10,}$', header_b64) and
            re.match(r'^[A-Za-z0-9_-]{4,}$', payload_b64) and
            re.match(r'^[A-Za-z0-9_-]+$', signature_b64)):
        return False
    try:
        pad = '=' * (-len(header_b64) % 4)
        decoded = base64.urlsafe_b64decode(header_b64 + pad).decode("utf-8", errors="ignore")
        if "alg" in decoded or "typ" in decoded:
            return True
    except (binascii.Error, ValueError):
        return False
    return False


_is_jwt = is_jwt


def classify(candidate: str,
             key_hint: str = "",
             min_entropy: float = DEFAULT_MIN_ENTROPY,
             min_length: int = DEFAULT_MIN_LENGTH) -> tuple[str, str, str, str]:
    """Classify a candidate string literal into credential, public_client_key, or non_secret.

    Returns a 4-tuple: (kind, severity, confidence, reason).
    Kind is one of 'credential', 'public_client_key', 'non_secret'.
    """
    clean_val = candidate.strip().strip("'\"")
    clean_key = key_hint.strip().strip("'\"")

    if not clean_val:
        return "non_secret", "info", "potential", "Empty candidate value"

    val_lower = clean_val.lower()

    # 1. Allowlist checks
    if "example.com" in val_lower or "example.org" in val_lower:
        return "non_secret", "info", "confirmed", "Documentation or placeholder domain reference"

    if _PLACEHOLDER_VALUE_RE.match(clean_val):
        return ("non_secret", "info", "confirmed",
                "Placeholder credential value (documentation filler literal)")

    if _RE_GOOGLE_API_KEY.search(clean_val):
        return ("public_client_key", "info", "likely",
                "Google API key; public client key, verify restrictions in Google Cloud Console")

    if _RE_FIREBASE_APP_ID.search(clean_val):
        return ("public_client_key", "info", "likely",
                "Firebase mobile application identifier; public client configuration")

    if _RE_SENTRY_DSN.search(clean_val) or re.search(r'(?i)sentry[_-]?dsn', clean_key):
        return ("public_client_key", "info", "likely",
                "Sentry DSN; client-side crash reporting key")

    if re.search(r'(?i)bugsnag|mixpanel', clean_key):
        return ("public_client_key", "info", "likely",
                "Public client SDK token (Bugsnag/Mixpanel)")

    if _RE_DEBUG_KEYSTORE.search(clean_val) or re.search(r'(?i)debug[-_]?keystore|androiddebugkey', clean_key):
        return ("public_client_key", "info", "likely",
                "Debug keystore certificate fingerprint")

    # 2. Structural formats validated before entropy
    if _RE_STRIPE_SECRET.search(clean_val):
        return "credential", "critical", "confirmed", "Hardcoded Stripe live secret key"

    if _RE_STRIPE_PUBLIC.search(clean_val):
        return ("public_client_key", "info", "confirmed",
                "Stripe live publishable client key")

    if _RE_AWS_KEY.search(clean_val):
        return "credential", "critical", "confirmed", "Hardcoded AWS Access Key ID"

    if _RE_GITHUB_TOKEN.search(clean_val):
        return "credential", "critical", "confirmed", "Hardcoded GitHub personal access token"

    if _RE_SLACK_WEBHOOK.search(clean_val):
        return "credential", "high", "confirmed", "Hardcoded Slack incoming webhook URL"

    if _RE_SLACK_TOKEN.search(clean_val):
        return "credential", "high", "confirmed", "Hardcoded Slack API token"

    if _is_jwt(clean_val):
        return "credential", "high", "likely", "Hardcoded JSON Web Token (JWT)"

    if _RE_PEM_KEY.search(clean_val):
        return "credential", "critical", "confirmed", "Hardcoded PEM private key literal"

    # 3. Unclassified candidates
    has_keyword = bool(KEYWORD_PATTERN.search(clean_key))
    if not has_keyword:
        return "non_secret", "info", "potential", "No keyword-bearing key and no validated secret format"

    # Must not contain whitespace
    if re.search(r'\s', clean_val):
        return "non_secret", "info", "potential", "Candidate value contains whitespace"

    # Values shorter than the absolute minimum are never credentials,
    # regardless of how sensitive the key name is.
    if len(clean_val) < _ABSOLUTE_MIN_LENGTH:
        return ("non_secret", "info", "potential",
                f"Length {len(clean_val)} below absolute minimum {_ABSOLUTE_MIN_LENGTH}")

    # A strongly sensitive key name relaxes the toolkit default floors:
    # credential literals on such keys are frequently 8-15 characters with
    # moderate entropy.  Generic key names keep the configured floors
    # unchanged, and an explicitly configured floor (raised or lowered away
    # from its default) is honored verbatim on every key name.
    strong_key = bool(STRONG_KEYWORD_PATTERN.search(clean_key))
    eff_length = _STRONG_MIN_LENGTH if (strong_key and min_length == DEFAULT_MIN_LENGTH) else min_length
    eff_entropy = _STRONG_MIN_ENTROPY if (strong_key and min_entropy == DEFAULT_MIN_ENTROPY) else min_entropy

    if len(clean_val) < eff_length:
        return "non_secret", "info", "potential", f"Length {len(clean_val)} below threshold {eff_length}"

    ent = entropy(clean_val)
    if ent < eff_entropy:
        return "non_secret", "info", "potential", f"Entropy {ent:.2f} below threshold {eff_entropy:.2f}"

    return ("credential", "high", "potential",
            f"High-entropy ({ent:.2f} bits/char) credential literal assigned to sensitive key '{clean_key}'")
