# Maintainers

Who maintains SecAudit, what each role may do, and how continuity works.
`.github/CODEOWNERS` is the operative ownership file; this one explains it.

## Current maintainer

- **@Alfrahi** — sole maintainer and repository owner. `.github/CODEOWNERS`
  routes review of every path in the repository to this account; that file
  gates pull-request reviews, not direct pushes.

No contact details are published beyond the handle CODEOWNERS already
exposes; security contact runs through the private disclosure channel in
[.github/SECURITY.md](.github/SECURITY.md).

## Roles

- **Maintainer** — reviews and merges pull requests, cuts releases (the
  procedure in `audit/README.md` §Releases), triages security reports per
  [.github/SECURITY.md](.github/SECURITY.md), and owns the host-dependent
  environment recorded in `RUNBOOK.md`.
- **Contributor** — opens issues and pull requests. No merge rights: every
  change lands through a maintainer review.

## Review requirements

Every pull request is reviewed by the repository owner (`.github/CODEOWNERS`
routes all paths to `@Alfrahi`). CI is blocking — `ruff check .`, `mypy`,
the full suite, the coverage job (enforcing the `fail_under` ratchet in
`pyproject.toml`), and the pinned-surface gates run on every push and pull
request with no `continue-on-error` step — and a red gate is fixed in code,
never silenced. Contribution workflow details (gates, commit convention,
suite-count discipline) are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Continuity

The project is built so operating knowledge outlives any individual:

- **What a new maintainer needs.** [docs/ONBOARDING.md](docs/ONBOARDING.md)
  is the distilled second-maintainer guide: environment bring-up, the
  invariants the tree enforces, the verification battery, the release
  procedure, and the doc map. `RUNBOOK.md` records the host-dependent
  environment, drills, and monthly rhythms.
- **Where decisions live.** Architecture decisions are recorded as ADRs in
  [docs/adr/](docs/adr/) — the toolchain trust anchor, the local-only
  posture, the public distribution, and the honesty architecture. The
  toolkit's own risk register is
  [docs/SECURITY-POSTURE.md](docs/SECURITY-POSTURE.md). Key knowledge
  belongs in those documents, not in individuals.
- **How ownership transfers.** A transfer is a deliberate, visible edit of
  the handle in `.github/CODEOWNERS` together with this file's maintainer
  section; the CODEOWNERS pin in `tests/test_lint_config.py` is updated in
  the same change, per the workflow-hygiene convention in
  [docs/ONBOARDING.md](docs/ONBOARDING.md). A transfer is never silent.

What users can ask, and when, is documented in [SUPPORT.md](SUPPORT.md).
