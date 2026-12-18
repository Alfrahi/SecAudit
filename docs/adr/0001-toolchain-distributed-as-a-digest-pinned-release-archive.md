# ADR-0001 — Toolchain distributed as a digest-pinned release archive

- **Status:** Accepted
- **Date:** 2026-12-18 (recorded; in effect since the first release, `v2026.12.0`, 2026-12-15)
- **Deciders:** maintainer

## Context

The analyzer toolchain — apktool, jadx, OWASP dependency-check and OWASP ZAP —
is large (hundreds of MB), version-sensitive (a silent tool upgrade changes
every decompilation and decoded manifest downstream), and carries license
attribution duties (NOTICE). Committing the binaries would bloat the repository
and invite drift between what an analyst runs and what the pipeline was
validated against; resolving the tools from package managers at use time would
make installs unreproducible across hosts and network-dependent.

## Decision drivers

- Reproducible installs: two checkouts must get the same tools.
- Small repository: binaries do not belong in git history.
- Drift detection: a tool change must be reviewable, never silent.
- License hygiene: distributed license texts stay attached to the tools.
- Fail-closed supply chain: an unverified archive must never be extracted.

## Considered options

1. **Commit the toolchain binaries to git.** Rejected: repository size, history
   bloat, and no verification boundary beyond git's own object integrity.
2. **Resolve tools from OS/package managers at run time.** Rejected:
   unreproducible across hosts, requires network per machine, versions drift
   silently.
3. **Release archive pinned by digest, fetched by a fail-closed installer.**
   Chosen.
4. **Materialise tools only inside CI.** Rejected: local users need the same
   reproducibility CI gets, and the offline path (`--archive`) must exist for
   air-gapped hosts.

## Decision

`tools/` is untracked. `scripts/fetch_tools.py` materialises it from a single
release archive whose URL and SHA-256 digest are pinned in
`audit/toolchain.json`; the digest is verified before anything is extracted and
only HTTPS URLs are accepted, so a mismatched or non-HTTPS archive is refused,
never installed (a token is supported only for private-release deployments —
the public release needs none). Expected versions live in
`audit/tool_versions.json`, and `preflight` compares them against what is
installed. CI fetches the same archive automatically, in exactly the jobs that
need it.

Tool upgrades never hand-patch `tools/`: rebuild the archive from a cleanly
fetched tree (never the live `tools/`, which accumulates runtime state),
attach it to a release, and bump the pin in the same change. Four gates catch
tool-induced drift: the golden-report verification (`--check`: the committed
reports re-render byte-identically), the live static-to-golden canary
(`--canary`: a fresh apktool + jadx pass derives exactly the golden rule ids,
severities, confidences and evidence), the all-fixture canary (`--canary-all`:
also covering the obfuscated fixture's smali fallback and the v1-only
fixture's native `.so` surfaces), and the labelled precision harness.

## Consequences

**Good**

- Fresh checkouts bootstrap reproducibly and tokenlessly; the repository stays
  small.
- A tool change without a digest bump cannot happen, and a digest bump without
  the matching archive fails the fetch.
- License texts travel inside the archive and are itemised in NOTICE.

**Bad / accepted**

- The release asset is a single trust anchor: losing the release (or the
  repository) breaks fresh bootstrap. The recorded fresh-clone drill proves
  the restore path; a verified second copy outside the repository and an
  automated remote-digest monitor are tracked as open items in
  [docs/SECURITY-POSTURE.md](../SECURITY-POSTURE.md).
- The digest pin is trusted on first use from the in-repo manifest; the pin's
  provenance is a maintainer-verified fact (see the posture register).

**Neutral**

- `tools/` is disposable: deleting it and re-running the fetcher is always
  safe, and hand-edits inside it are never acceptable.
