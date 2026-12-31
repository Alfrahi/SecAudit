"""Optional AI triage assistance for analyst leads (opt-in, non-authoritative).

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
- **Evidence-cited only.** The prompt names the lead's finding identifier and
  an evidence reference (a content hash of the redacted evidence the model was
  shown) and instructs the model to end its answer with a ``Citation:`` line
  repeating exactly those two identifiers.  An answer whose citation is
  missing, malformed, or points at any other identifier is an unsupported
  claim: it is discarded into the deterministic "unavailable" fallback, never
  rendered.  Both providers go through the same validation.
- Boolean config values accept ``true``/``false`` or the strings
  ``1/0/yes/no/on/off``; integer options floor at 1 (never silently disable
  the feature).
- **Deterministic fallback.** When the gates are off or no local model answers,
  report output is byte-identical to a run with AI disabled; a provider
  failure renders one deterministic "unavailable" note, never a guess.
"""
from __future__ import annotations

import hashlib
import http.client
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
# Version stamp for the prompt shape (instructions + field lines + citation
# contract).  Recorded verbatim in each hypothesis record's provenance so an
# analyst can tell which prompt a stored hypothesis answered; bump when the
# prompt contract changes.
PROMPT_TEMPLATE_VERSION = "sec-triage-cited-v1"
# Length of the evidence reference the model is asked to echo back: 16 hex
# chars (64 bits) keep the echo short enough for small local models while
# remaining collision-impractical for citation purposes.
_EVIDENCE_REF_LEN = 16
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
    "data you cannot see and do not ask for more input. End your reply with "
    "exactly one line of the form 'Citation: finding=<Finding ID> "
    "evidence=<Evidence ref>' using the two identifiers given below - never "
    "any other identifier, and never an invented one."
)

# The citation contract: the model must repeat the lead's own identifiers
# with no extra tokens or invented references on the citation line.
_CITATION_LINE_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])citation\s*:\s*([^\n]+)")
_CITATED_FINDING_RE = re.compile(r"(?i)\bfinding\s*[=:]\s*([0-9a-fA-F]{8,64})(?![0-9A-Za-z_-])")
_CITATED_EVIDENCE_RE = re.compile(r"(?i)\bevidence\s*[=:]\s*([0-9a-fA-F]{8,64})(?![0-9A-Za-z_-])")
_CITATION_STRICT_LINE_RE = re.compile(
    r"(?i)^[ \t]*(?:"
    r"finding[ \t]*[=:][ \t]*[0-9a-fA-F]{8,64}(?:[ \t]*[,;][ \t]*|[ \t]+)evidence[ \t]*[=:][ \t]*[0-9a-fA-F]{8,64}"
    r"|evidence[ \t]*[=:][ \t]*[0-9a-fA-F]{8,64}(?:[ \t]*[,;][ \t]*|[ \t]+)finding[ \t]*[=:][ \t]*[0-9a-fA-F]{8,64}"
    r")[ \t]*[.;]?[ \t]*\Z"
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
        enabled = val is True
    if not enabled:
        return False
    return os.environ.get(EXPERIMENTAL_ENV, "").strip() == "1"


def allow_remote(cfg: C.Config | dict | None = None) -> bool:
    """Remote providers need the config flag *and* the env switch (double gate)."""
    val = C.as_config(cfg).get("plugins.ai.allow_remote", False)
    if isinstance(val, str):
        cfg_ok = val.strip().lower() in ("1", "true", "yes", "on")
    else:
        cfg_ok = val is True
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


def _lead_evidence_text(lead: dict[str, Any]) -> str:
    """Return the lead's evidence as plain text for the prompt and hashing.

    Canonical finding dicts carry ``evidence`` as an object (``text`` /
    ``sha256`` / ``snippet`` / ...); legacy and test fixtures carry a plain
    string.  Both shapes resolve to the redacted evidence text the model is
    actually shown, so the evidence reference below always anchors to the
    exact bytes the model saw.
    """
    ev = lead.get("evidence") if isinstance(lead, dict) else None
    if isinstance(ev, dict):
        text = str(ev.get("text") or "")
        if not text.strip():
            text = str(ev.get("snippet") or "")
        return text
    return str(ev or "")


def evidence_ref(lead: dict[str, Any]) -> str:
    """Return the evidence reference the model is asked to cite back.

    A canonical finding's ``evidence.sha256`` (a content hash of the redacted
    evidence) is used as-is, truncated to the reference length; a plain-string
    evidence value hashes the redacted text itself.  Either way the reference
    is a digest over already-redacted content - never a secret value - and the
    same function builds the prompt line and validates the citation, so the
    two can never drift apart.
    """
    ev = lead.get("evidence") if isinstance(lead, dict) else None
    sha = ""
    if isinstance(ev, dict):
        sha = str(ev.get("sha256") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{16,64}", sha):
            sha = ""
    text = _lead_evidence_text(lead)
    if not sha:
        redacted = re.sub(r"[\x00-\x1f\x7f]+", " ", C.redact(text)).strip()
        if not redacted:
            return ""
        sha = hashlib.sha256(redacted.encode("utf-8")).hexdigest()
    return sha[:_EVIDENCE_REF_LEN]


def _lead_anchors(lead: dict[str, Any]) -> tuple[str, str]:
    """Return the (finding_id, evidence_ref) citation anchors for a lead.

    Both must exist for a citable hypothesis: without a finding identifier or
    without an evidence reference there is nothing real to cite, so the caller
    discards the lead deterministically instead of accepting an uncitable
    answer.
    """
    if not isinstance(lead, dict):
        return "", ""
    fid = str(lead.get("finding_id") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{8,64}", fid):
        fid = ""
    return fid, evidence_ref(lead)


def build_prompt(lead: dict[str, Any], *, cfg: C.Config | dict | None = None,
                 max_chars: int | None = None) -> str:
    """Build the triage prompt for one lead with redaction applied first.

    The unit-test contract: a synthetic multi-word secret embedded anywhere in
    the lead's fields is masked in the returned prompt string.  The prompt
    also names the lead's citation anchors (finding id and evidence reference)
    so the model can end with the required ``Citation:`` line.
    """
    # An explicit caller-supplied cap is honoured as given (0 => empty prompt,
    # a deliberate suppression); the config value is floored at 1 so a bad
    # config can never silently disable triage.
    cap = (
        _int_opt(cfg, "max_prompt_chars", DEFAULT_MAX_PROMPT_CHARS)
        if max_chars is None else max(0, int(max_chars))
    )
    if not isinstance(lead, dict):
        lead = {}
    fid, evref = _lead_anchors(lead)
    rule_line = "Rule: " + _clean(lead.get("rule_id"), 80)
    title_text = _clean(lead.get("title"), 240)
    sev_line = "Severity: " + _clean(lead.get("severity"), 24)
    conf_line = "Confidence: " + _clean(lead.get("confidence"), 24)
    ev_text = _clean(_lead_evidence_text(lead), 600)
    footer_lines = [
        "Finding ID: " + fid,
        "Evidence ref: " + evref,
    ]

    def _assemble(t_text: str, e_text: str) -> str:
        return "\n".join([
            _PROMPT_INSTRUCTIONS,
            "",
            rule_line,
            "Title: " + t_text,
            sev_line,
            conf_line,
            "Evidence: " + e_text,
            *footer_lines,
        ])

    prompt = _assemble(title_text, ev_text)
    if len(prompt) > cap:
        # Shrink variable-length fields first so the citation anchor footer
        # survives tighter caps instead of being sliced off at the end.
        overflow = len(prompt) - cap
        trim_ev = min(len(ev_text), overflow)
        ev_text = ev_text[:len(ev_text) - trim_ev]
        overflow -= trim_ev
        if overflow > 0:
            trim_title = min(len(title_text), overflow)
            title_text = title_text[:len(title_text) - trim_title]
        prompt = _assemble(title_text, ev_text)
    # Belt and braces: redact the assembled prompt again so a secret shaped
    # across field boundaries can never reach a model, then enforce the cap.
    prompt = C.redact(prompt)
    if len(prompt) > cap:
        prompt = prompt[:cap]
    return prompt


def _has_control_chars(value: str) -> bool:
    """True when *value* carries a C0 control character or DEL."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _resolve_provider_binary(raw: str) -> str | None:
    """Resolve a configured provider binary to an executable path, or None.

    The same posture as the analyzer binary resolvers: a value that looks
    like a flag (leading ``-``) or carries control characters is refused
    outright; a path containing a separator must be absolute or stay under
    the repository root (relative traversal outside it is refused); a bare
    command name is looked up only on absolute PATH entries, so a relative
    or empty PATH entry (the current directory) can never supply it.
    """
    if not raw or raw.startswith("-") or _has_control_chars(raw):
        return None
    if "/" in raw or os.sep in raw:
        cand = Path(raw)
        if not cand.is_absolute():
            cand = (C.ROOT / raw).resolve()
            if cand != C.ROOT and C.ROOT not in cand.parents:
                return None
        else:
            cand = cand.resolve()
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
        return None
    clean_path = os.pathsep.join(
        p for p in (os.environ.get("PATH") or "").split(os.pathsep)
        if p and os.path.isabs(p))
    found = shutil.which(raw, path=clean_path) if clean_path else None
    if not found or not os.path.isabs(found) or not os.access(found, os.X_OK):
        return None
    return found


def _local_provider_command(cfg: C.Config | dict | None) -> list[str] | None:
    """Resolve the local provider launcher (Ollama/llama.cpp binary).

    An explicitly configured ``binary`` must resolve through
    :func:`_resolve_provider_binary` (absolute path, repo-contained relative
    path, or bare name on absolute PATH entries); it never silently falls
    back to another interpreter.  With no binary configured, the provider's
    default command name goes through the same resolution.  A model name
    that looks like a flag (leading ``-``) or carries control characters is
    refused: the model is placed on the provider's command line, so a
    flag-shaped value must never reach argv parsing.
    """
    sec = _section(cfg)
    provider = str(sec.get("provider") or "ollama").strip().lower()
    model = str(sec.get("model") or "").strip()
    if not model or model.startswith("-") or _has_control_chars(model):
        return None
    binary = str(sec.get("binary") or "").strip()
    if binary:
        found = _resolve_provider_binary(binary)
    else:
        default_bin = "ollama" if provider == "ollama" else provider
        found = _resolve_provider_binary(default_bin)
    if not found:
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
        return "", f"local AI provider exited {res.returncode}: {_clean(detail, 400)}"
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
    if not host:
        return False
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme == "https":
        return True
    return parsed.scheme == "http" and loopback


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so endpoint scheme/host checks cannot be bypassed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"redirect refused ({code})", headers, fp,
        )


def _open_remote(request: urllib.request.Request, *, timeout: int,
                 context: ssl.SSLContext | None):
    """Open a remote request with TLS verification and redirects disabled."""
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    return opener.open(request, timeout=timeout)


def _remote_answer_text(doc: dict[str, Any]) -> str:
    """Extract the answer text from an Ollama/OpenAI-shaped response, type-guarded.

    Every access is validated before use: a hostile or misbehaving endpoint
    that answers with a list, a string, a numeric field, or a malformed
    ``choices`` entry yields "" (an honest unavailability) instead of an
    ``AttributeError`` reaching the report.  Both completion shapes
    (``choices[0].text``) and chat shapes (``choices[0].message.content``)
    are accepted; anything else is not text.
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
            message = first.get("message")
            if isinstance(message, dict):
                content = message.get("content")
                if isinstance(content, str) and content.strip():
                    return content.strip()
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
        with _open_remote(request, timeout=timeout, context=context) as resp:
            # One byte past the cap: a full-cap read is legitimate, a larger
            # body means the endpoint ignored the bounded-answer contract.
            raw = resp.read(_REMOTE_MAX_RESPONSE_BYTES + 1)
    except urllib.error.URLError as exc:
        return "", f"remote AI provider unreachable: {C.redact(str(exc))}"
    except (http.client.HTTPException, OSError, ValueError) as exc:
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


def _cited_answer(answer: str, fid: str, evref: str) -> tuple[str | None, str]:
    """Enforce the citation contract on a provider answer.

    The answer is already redacted when it reaches here.  It must carry a
    ``Citation:`` line (the last one wins) whose finding identifier equals the
    lead's own ``finding_id`` and whose evidence reference equals the lead's
    evidence reference - the only two identifiers the model was shown.  On
    success the citation line is removed and the remaining prose is returned;
    on any mismatch (missing line, unknown finding id, non-matching evidence
    reference, prose empty) the answer is rejected with a deterministic
    reason, so an unsupported claim can never reach the report.
    """
    matches = list(_CITATION_LINE_RE.finditer(answer))
    if not matches:
        return None, "model answer carried no citation line; unsupported claims are discarded"
    cited_line = matches[-1].group(1)
    finding_matches = _CITATED_FINDING_RE.findall(cited_line)
    if len(finding_matches) != 1 or finding_matches[0].lower() != fid:
        return None, ("model answer cited an unknown finding identifier; "
                      "unsupported claims are discarded")
    evidence_matches = _CITATED_EVIDENCE_RE.findall(cited_line)
    if len(evidence_matches) != 1 or evidence_matches[0].lower() != evref:
        return None, ("model answer did not cite the lead's evidence reference; "
                      "unsupported claims are discarded")
    if not _CITATION_STRICT_LINE_RE.match(cited_line):
        return None, ("model answer carried unexpected content on its citation line; "
                      "unsupported claims are discarded")
    # Every citation line is contract scaffolding, not prose: strip them all
    # so a restated or superseded citation can never reach the report text.
    prose = answer
    for m in reversed(matches):
        prose = prose[:m.start()] + prose[m.end():]
    prose = prose.strip()
    if not prose:
        return None, "model answer contained only a citation line"
    return prose, ""


def triage_lead(lead: dict[str, Any], *, cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """Return one hypothesis record for a lead (or a deterministic unavailability).

    With the remote gate enabled the remote provider is tried first; if it is
    configured but fails (unreachable, timeout, bad response) and a local
    provider is configured, the local provider is tried as a deterministic
    second hop.  Without the remote gate only the local provider is used.

    A provider answer is accepted only when it cites the lead's own finding
    identifier and evidence reference (see :func:`_cited_answer`); anything
    else degrades to the deterministic unavailability record.  Accepted
    hypotheses additionally carry the validated ``citations`` anchors and an
    additive ``provenance`` block (provider, model name, prompt-template
    version, SHA-256 of the fully redacted prompt); provenance never holds a
    secret value.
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
    record["finding_id"] = str(lead.get("finding_id") or "")
    record["rule_id"] = str(lead.get("rule_id") or "")
    fid, evref = _lead_anchors(lead)
    if not fid or not evref:
        record["unavailable_reason"] = ("lead lacks a finding identifier or an evidence "
                                        "reference; a hypothesis cannot cite real evidence")
        return record
    prompt = build_prompt(lead, cfg=cfg)
    answer, reason, provider = "", "", ""
    if allow_remote(cfg):
        answer, reason = _ask_remote(prompt, cfg)
        if answer:
            provider = "remote"
        elif _local_provider_command(cfg) is not None:
            local_answer, local_reason = _ask_local(prompt, cfg)
            if local_answer:
                answer, provider = local_answer, "local"
            elif local_reason:
                # Both hops failed: keep both reasons for the analyst.
                reason = f"remote: {reason}; local: {local_reason}"
    if not answer and not reason:
        answer, reason = _ask_local(prompt, cfg)
        if answer:
            provider = "local"
    if answer:
        # Post-response redaction first, then the citation contract on the
        # redacted text: a secret can never leak through either path, and the
        # identifiers survive redaction (they are 16-hex content hashes, a
        # shape no redaction pattern matches).
        prose, cite_reason = _cited_answer(C.redact(answer), fid, evref)
        if prose is None:
            record["unavailable_reason"] = cite_reason
            return record
        hypothesis = _clean(prose, 1200)
        if not hypothesis:
            record["unavailable_reason"] = "model answer contained no prose beyond the citation"
            return record
        record["hypothesis"] = hypothesis
        record["citations"] = {"finding_id": fid, "evidence": evref}
        record["provenance"] = {
            "provider": provider,
            "model": C.redact(str(_section(cfg).get("model") or "")),
            "prompt_template": PROMPT_TEMPLATE_VERSION,
            # The prompt is redacted twice inside build_prompt, so this digest
            # is a hash over sanitized content only.
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        }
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
        "\n### AI triage hypotheses (opt-in, non-authoritative)\n",
        f"_{AI_LABEL} outputs are unverified model guesses generated for "
        "triage prioritisation only. They are not evidence, are not counted in "
        "the score, and cannot suppress or promote a finding. Each hypothesis "
        "names the finding id and evidence hash it was generated from; an "
        "answer that fails to cite both is discarded and shown as 'triage "
        "unavailable'._\n",
    ]
    for rec in records:
        rule = _clean(rec.get("rule_id"), 120)
        # Every reported string passes through the redaction sink, including
        # the finding id.  A finding_id is a 16-hex content hash (verified: no
        # redaction pattern matches one), so redact() is a no-op here and the
        # analyst keeps a cross-referenceable id - but the boundary is applied
        # uniformly rather than by assumption.
        fid = _clean(rec.get("finding_id"), 16)
        hypothesis = _clean(rec.get("hypothesis"), 1200)
        reason = _clean(rec.get("unavailable_reason"), 600)
        header = f"- **{rec['label']} {rule}**"
        if fid:
            header += f" (`{fid}`)"
        # The validated evidence reference from the hypothesis's own citation
        # (same digest family as the finding id - redaction is a no-op), so
        # the analyst can see the hypothesis is anchored to real evidence.
        citations = rec.get("citations")
        if hypothesis and isinstance(citations, dict):
            evref = _clean(citations.get("evidence"), 16)
            if evref:
                header += f" (evidence `{evref}`)"
        if hypothesis:
            lines.append(f"{header}: {hypothesis}")
        else:
            lines.append(f"{header}: triage unavailable ({reason or 'no provider response'})")
    return "\n".join(lines) + "\n"
