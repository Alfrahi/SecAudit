"""Optional AI triage assistance for analyst leads (experimental, opt-in).

The module generates *hypotheses* about potential findings so an analyst can
prioritise manual review.  It never changes what a finding is: AI output is
rendered only in Appendix B of the report, every hypothesis is labelled
``[AI HYPOTHESIS]``, and nothing here can touch the score, the baseline,
coverage, or build gates.

Security posture:
- **Local-first.** The local provider (Ollama / llama.cpp) runs as an external
  subprocess with the shared minimal environment (``common.child_env``); the
  prompt is built *after* ``common.redact()`` so no secret value is ever sent
  to any model - local or remote.
- **Double-gated.** Opting in requires ``ai.enabled: true`` in config *and*
  ``SECAUDIT_EXPERIMENTAL=1`` in the environment, like the other experimental
  capabilities.  A remote provider additionally requires
  ``plugins.ai.allow_remote: true`` *and* ``SECAUDIT_AI_REMOTE=1``.  The remote
  endpoint must be Ollama-compatible and HTTPS (loopback HTTP excepted for an
  operator's own local server).  With the remote gate on, a failing remote
  provider falls back to a configured local one - deterministically.
- Boolean config values accept ``true``/``false`` or the strings
  ``1/0/yes/no/on/off``; integer options floor at 1 (never silently disable
  the feature).
- **Deterministic fallback.** When the gates are off or no local model answers,
  report output is byte-identical to a run with AI disabled; a provider
  failure renders one deterministic "unavailable" note, never a guess.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import common as C

EXPERIMENTAL_ENV = "SECAUDIT_EXPERIMENTAL"
REMOTE_ENV = "SECAUDIT_AI_REMOTE"
AI_LABEL = "[AI HYPOTHESIS]"
DEFAULT_TIMEOUT_SEC = 120
DEFAULT_MAX_PROMPT_CHARS = 4000
DEFAULT_MAX_LEADS = 10
# Retention cap for the local provider's captured stdout/stderr.  A usable
# hypothesis is a few sentences (the record is further capped at 1200 chars),
# so the cap sits orders of magnitude above legitimate output while bounding
# what a runaway model binary can make the host retain; exceeding it is an
# honest unavailability, never a truncated guess.
_MAX_LOCAL_OUTPUT_BYTES = 1 * 1024 * 1024
# A remote response larger than this is refused before parsing: the answer is
# bounded prose, so anything bigger is a hostile or misbehaving endpoint.
_REMOTE_MAX_RESPONSE_BYTES = 1 * 1024 * 1024

_PROMPT_INSTRUCTIONS = (
    "You are a security triage assistant. Given one unverified heuristic "
    "finding, answer in at most three sentences: (1) what the defect most "
    "likely is, (2) the first concrete thing an analyst should check, "
    "(3) the most likely false-positive explanation. Do not speculate about "
    "data you cannot see and do not ask for more input."
)


def _section(cfg: C.Config | dict | None = None) -> dict[str, Any]:
    c = C.as_config(cfg)
    sec = c.get("ai") if isinstance(c.get("ai"), dict) else None
    return sec if isinstance(sec, dict) else {}


def is_enabled(cfg: C.Config | dict | None = None) -> bool:
    """Config gate plus the experimental env switch (never default-on)."""
    val = _section(cfg).get("enabled", False)
    if isinstance(val, str):
        enabled = val.strip().lower() in ("1", "true", "yes", "on")
    else:
        enabled = bool(val)
    if not enabled:
        return False
    return os.environ.get(EXPERIMENTAL_ENV, "").strip() == "1"


def allow_remote(cfg: C.Config | dict | None = None) -> bool:
    """Remote providers need the config flag *and* the env switch (double gate)."""
    val = C.as_config(cfg).get("plugins.ai.allow_remote", False)
    if isinstance(val, str):
        cfg_ok = val.strip().lower() in ("1", "true", "yes", "on")
    else:
        cfg_ok = bool(val)
    if not cfg_ok:
        return False
    return os.environ.get(REMOTE_ENV, "").strip() == "1"


def _int_opt(cfg: C.Config | dict | None, key: str, default: int) -> int:
    """Read a positive integer option, flooring it at 1.

    An absent/unset key falls back to ``default``; a non-positive or invalid
    value is floored (never crashes a report).  The floor is deliberate: a
    zero cap would silently disable the feature.
    """
    try:
        return max(1, int(_section(cfg).get(key) or default))
    except (TypeError, ValueError):
        return default


def _clean(val: Any, limit: int) -> str:
    """Redact then normalise: the prompt boundary must never carry a secret value."""
    text = C.redact(str(val or ""))
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    return text.strip()[:limit]


def build_prompt(lead: dict[str, Any], *, cfg: C.Config | dict | None = None,
                 max_chars: int | None = None) -> str:
    """Build the triage prompt for one lead with redaction applied first.

    The unit-test contract: a synthetic multi-word secret embedded anywhere in
    the lead's fields is masked in the returned prompt string.
    """
    # An explicit caller-supplied cap is honoured as given (0 => empty prompt,
    # a deliberate suppression); the config value is floored at 1 so a bad
    # config can never silently disable triage.
    cap = (
        _int_opt(cfg, "max_prompt_chars", DEFAULT_MAX_PROMPT_CHARS)
        if max_chars is None else max(0, int(max_chars))
    )
    parts = [
        _PROMPT_INSTRUCTIONS,
        "",
        "Rule: " + _clean(lead.get("rule_id"), 80),
        "Title: " + _clean(lead.get("title"), 240),
        "Severity: " + _clean(lead.get("severity"), 24),
        "Confidence: " + _clean(lead.get("confidence"), 24),
        "Evidence: " + _clean(lead.get("evidence"), 600),
    ]
    prompt = "\n".join(parts)
    # Belt and braces: redact the assembled prompt again so a secret shaped
    # across field boundaries can never reach a model, then enforce the cap.
    prompt = C.redact(prompt)
    if len(prompt) > cap:
        prompt = prompt[:cap]
    return prompt


def _local_provider_command(cfg: C.Config | dict | None) -> list[str] | None:
    """Resolve the local provider launcher (Ollama/llama.cpp binary).

    An explicitly configured ``binary`` must resolve (PATH or repo-relative);
    it never silently falls back to another interpreter.  With no binary
    configured, the provider's default command name is looked up on PATH.
    """
    sec = _section(cfg)
    provider = str(sec.get("provider") or "ollama").strip().lower()
    model = str(sec.get("model") or "").strip()
    if not model:
        return None
    binary = str(sec.get("binary") or "").strip()
    found: str | None = None
    if binary:
        found = shutil.which(binary)
        if not found:
            cand = Path(binary) if Path(binary).is_absolute() else (C.ROOT / binary)
            if cand.is_file() and os.access(cand, os.X_OK):
                found = str(cand)
    else:
        default_bin = "ollama" if provider == "ollama" else provider
        found = shutil.which(default_bin)
    if not found or not os.access(found, os.X_OK):
        return None
    if provider == "ollama":
        return [found, "run", model]
    # llama.cpp / generic local CLI: model on the command line, prompt on stdin.
    return [found, "-m", model, "--prompt", "-"]


def _child_env(cfg: C.Config | dict | None) -> dict[str, str]:
    """Same minimal environment posture as every other external tool child."""
    return C.child_env(cfg)


def _ask_local(prompt: str, cfg: C.Config | dict | None) -> tuple[str, str]:
    """Query the local provider subprocess; return (answer, error_reason).

    The child runs through the shared bounded executor: the prompt travels on
    stdin (written from a worker thread so an unread pipe cannot deadlock),
    captured output is capped per stream, the process group is killed on
    timeout, and the environment is the shared minimal child posture.
    """
    cmd = _local_provider_command(cfg)
    if cmd is None:
        return "", "local AI provider binary or model not configured/available"
    timeout = _int_opt(cfg, "timeout_sec", DEFAULT_TIMEOUT_SEC)
    try:
        res = C.run_bounded(
            cmd,
            input=prompt,
            timeout=timeout,
            env=_child_env(cfg),
            max_output_bytes=_MAX_LOCAL_OUTPUT_BYTES,
        )
    except OSError as exc:
        return "", f"local AI provider failed to start: {C.redact(str(exc))}"
    if res.timed_out:
        return "", f"local AI provider timed out after {timeout}s"
    if res.returncode != 0:
        # CLI tools put the actionable reason at the start of stderr; keep the
        # head plus a short tail so a wrapped multi-line message still shows.
        err = (res.stderr or res.stdout or "").strip()
        detail = err[:240] + (" … " + err[-120:] if len(err) > 360 else "")
        return "", f"local AI provider exited {res.returncode}: {C.redact(detail)}"
    if res.stdout_truncated:
        return "", "local AI provider output exceeded the capture limit"
    answer = (res.stdout or "").strip()
    if not answer:
        return "", "local AI provider produced no output"
    return answer, ""


def _remote_endpoint_allowed(endpoint: str) -> bool:
    """HTTPS is required for remote endpoints; plain HTTP only for loopback.

    Prompts carry code context, so a non-loopback plaintext hop would expose
    them in transit; an operator-specified loopback endpoint (their own
    Ollama server, typically ``http://127.0.0.1:11434``) stays usable.
    """
    try:
        parsed = urllib.parse.urlsplit(endpoint)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme == "https":
        return True
    return parsed.scheme == "http" and loopback


def _remote_answer_text(doc: dict[str, Any]) -> str:
    """Extract the answer text from an Ollama/OpenAI-shaped response, type-guarded.

    Every access is validated before use: a hostile or misbehaving endpoint
    that answers with a list, a string, a numeric field, or a malformed
    ``choices`` entry yields "" (an honest unavailability) instead of an
    ``AttributeError`` reaching the report.
    """
    for key in ("response", "text"):
        val = doc.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    choices = doc.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            text = first.get("text")
            if isinstance(text, str) and text.strip():
                return text.strip()
    return ""


def _ask_remote(prompt: str, cfg: C.Config | dict | None) -> tuple[str, str]:
    """Query a remote Ollama-compatible generate endpoint (double-gated).

    Only reachable behind ``plugins.ai.allow_remote`` + ``SECAUDIT_AI_REMOTE=1``;
    the request body follows the Ollama ``/api/generate`` schema, so the remote
    endpoint must be Ollama-compatible (a local Ollama server reachable over the
    network is the supported case).  HTTPS is required except on loopback.
    The response is read with a hard byte cap (a larger body is refused before
    parsing, not silently truncated), and its shape is validated before any
    field access so a malformed response degrades to the deterministic
    fallback.
    """
    sec = _section(cfg)
    endpoint = str(sec.get("endpoint") or "").strip()
    if not _remote_endpoint_allowed(endpoint):
        return "", ("remote AI endpoint refused: https required for non-loopback hosts "
                    "(got an http or malformed URL)")
    model = str(sec.get("model") or "").strip()
    if not model:
        return "", "remote AI model not configured"
    timeout = _int_opt(cfg, "timeout_sec", DEFAULT_TIMEOUT_SEC)
    body = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0},
    }).encode("utf-8")
    request = urllib.request.Request(
        endpoint, data=body, headers={"Content-Type": "application/json"}, method="POST",
    )
    # Explicit verifying TLS context: never an unverified/disabled one.
    context = ssl.create_default_context() if endpoint.lower().startswith("https") else None
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as resp:
            # One byte past the cap: a full-cap read is legitimate, a larger
            # body means the endpoint ignored the bounded-answer contract.
            raw = resp.read(_REMOTE_MAX_RESPONSE_BYTES + 1)
    except urllib.error.URLError as exc:
        return "", f"remote AI provider unreachable: {C.redact(str(exc))}"
    except OSError as exc:
        return "", f"remote AI provider error: {C.redact(str(exc))}"
    if len(raw) > _REMOTE_MAX_RESPONSE_BYTES:
        return "", (f"remote AI provider response exceeded "
                    f"{_REMOTE_MAX_RESPONSE_BYTES} bytes")
    try:
        doc = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return "", "remote AI provider returned invalid JSON"
    except RecursionError:
        # Deeply-nested hostile JSON is not a ValueError; it must still
        # degrade to the deterministic fallback rather than reach the report.
        return "", "remote AI provider returned invalid JSON (nesting too deep)"
    if not isinstance(doc, dict):
        return "", "remote AI provider returned an unexpected response shape"
    answer = _remote_answer_text(doc)
    if not answer:
        return "", "remote AI provider returned no text"
    return answer, ""


def triage_lead(lead: dict[str, Any], *, cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """Return one hypothesis record for a lead (or a deterministic unavailability).

    With the remote gate enabled the remote provider is tried first; if it is
    configured but fails (unreachable, timeout, bad response) and a local
    provider is configured, the local provider is tried as a deterministic
    second hop.  Without the remote gate only the local provider is used.
    """
    record: dict[str, Any] = {
        "finding_id": "",
        "rule_id": "",
        "label": AI_LABEL,
        "hypothesis": "",
        "unavailable_reason": "",
    }
    if not isinstance(lead, dict):
        record["unavailable_reason"] = "invalid lead: not an object"
        return record
    prompt = build_prompt(lead, cfg=cfg)
    answer, reason = "", ""
    if allow_remote(cfg):
        answer, reason = _ask_remote(prompt, cfg)
        if not answer and _local_provider_command(cfg) is not None:
            local_answer, local_reason = _ask_local(prompt, cfg)
            if local_answer:
                answer, reason = local_answer, ""
            elif local_reason:
                # Both hops failed: keep both reasons for the analyst.
                reason = f"remote: {reason}; local: {local_reason}"
    if not answer and not reason:
        answer, reason = _ask_local(prompt, cfg)
    record["finding_id"] = str(lead.get("finding_id") or "")
    record["rule_id"] = str(lead.get("rule_id") or "")
    if answer:
        record["hypothesis"] = _clean(answer, 1200)
        return record
    record["unavailable_reason"] = reason
    return record


def triage_leads(leads: list[dict[str, Any]], *, cfg: C.Config | dict | None = None) -> list[dict[str, Any]]:
    """Triage the analyst leads up to ``ai.max_leads``, never mutating the inputs."""
    if not is_enabled(cfg):
        return []
    cap = _int_opt(cfg, "max_leads", DEFAULT_MAX_LEADS)
    out: list[dict[str, Any]] = []
    for lead in leads[:cap]:
        if not isinstance(lead, dict):
            continue
        out.append(triage_lead(lead, cfg=cfg))
    return out


def render_appendix(leads: list[dict[str, Any]], *, cfg: C.Config | dict | None = None) -> str:
    """Render the AI triage subsection for Appendix B; empty when disabled.

    Output is confined to this subsection, every hypothesis is labelled
    ``[AI HYPOTHESIS]``, and no finding, score, baseline or gate can read or be
    affected by this text.  When the gates are off the function returns "" so a
    default report is byte-identical to a run without AI.
    """
    if not is_enabled(cfg):
        return ""
    records = triage_leads(leads, cfg=cfg)
    if not records:
        return ""
    lines = [
        "\n### AI triage hypotheses (experimental, non-authoritative)\n",
        f"_{AI_LABEL} outputs are unverified model guesses generated for "
        "triage prioritisation only. They are not evidence, are not counted in "
        "the score, and cannot suppress or promote a finding._\n",
    ]
    for rec in records:
        rule = C.redact(str(rec.get("rule_id") or ""))
        # Every reported string passes through the redaction sink, including
        # the finding id.  A finding_id is a 16-hex content hash (verified: no
        # redaction pattern matches one), so redact() is a no-op here and the
        # analyst keeps a cross-referenceable id - but the boundary is applied
        # uniformly rather than by assumption.
        fid = C.redact(str(rec.get("finding_id") or ""))[:16]
        hypothesis = C.redact(str(rec.get("hypothesis") or ""))
        reason = C.redact(str(rec.get("unavailable_reason") or ""))
        header = f"- **{rec['label']} {rule}**"
        if fid:
            header += f" (`{fid}`)"
        if hypothesis:
            lines.append(f"{header}: {hypothesis}")
        else:
            lines.append(f"{header}: triage unavailable ({reason or 'no provider response'})")
    return "\n".join(lines) + "\n"
