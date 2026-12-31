# ADR-0003 — Public repository, Apache-2.0, tokenless toolchain asset

- **Status:** Accepted
- **Date:** 2026-12-18 (recorded; the repository has been public since 2026-12-17, the first release `v2026.12.0` was cut 2026-12-15)
- **Deciders:** maintainer

## Context

The toolkit was built for client work and then prepared for publication.
Publishing touches three things at once: who can review the tool itself, what
the analyzer toolchain costs to obtain, and how the project's legal exposure
is managed.

## Decision drivers

- The toolkit is defensive and its methods encode published standards (OWASP
  MASVS/MASTG); openness invites review and reuse.
- Fresh checkouts must bootstrap without credentials — a private release asset
  would put a token requirement on every machine (and inside CI).
- Apps under audit belong to clients; disclosure rules must say so explicitly.
- License obligations of bundled and vendored material must stay visible.

## Decision

- The repository is **public** on GitHub.
- SecAudit's own code is licensed **Apache-2.0** (`LICENSE`; `license =
  "Apache-2.0"` in `pyproject.toml`); third-party components are itemised in
  `NOTICE` with their licenses.
- The toolchain release asset is downloadable **tokenless** from the public
  release; the digest pin in `audit/toolchain.json` (ADR-0001) is what makes a
  tokenless asset safe to trust.
- `.github/SECURITY.md` scopes disclosure to the toolkit itself — apps under
  audit are out of scope — and routes reports to GitHub private vulnerability
  reporting.

Detailed legal-exposure analysis is deliberately not reproduced here: the
bundled add-on and catalogue-extract inventories are itemised in `NOTICE` and
README §Licensing, and a dedicated counsel review of those inventories remains
open follow-up (the open questions are recorded in
[docs/legal/zap-addons-inventory.md](../legal/zap-addons-inventory.md),
"Questions for counsel").

## Consequences

**Good**

- Anyone can clone, fetch, and run — the recorded fresh-clone drill exercised
  exactly this path end to end (RUNBOOK).
- Secret scanning and push protection are enabled in repository settings
  (RUNBOOK records the enablement date and the controls the plan does not
  offer), and the weekly advisory scans and gitleaks jobs cover dependencies
  and commit history.
- Apache-2.0 keeps integration friction low while retaining license and
  attribution notices.

**Bad / accepted**

- A public repository exposes the detection catalogue to app developers;
  accepted — the catalogue encodes public standards, and its detections are
  pattern and behaviour heuristics, not exploits.
- The counsel review of the third-party inventories stays open until
  recorded; `NOTICE`/`LICENSE` wording beyond factual corrections waits for it.
