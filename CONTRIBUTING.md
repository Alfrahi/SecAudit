# Contributing

SecAudit is a local-only Android/iOS security analysis toolkit. This file
covers environment bring-up, the gates every change must pass, and how
changes land. For the product reference see `audit/README.md`; for
rule authoring see `docs/RULE-AUTHORING.md`; for the maintainer reading
order see `docs/ONBOARDING.md`.

## Environment bring-up

Host prerequisites (JDK 21 via `JAVA_HOME`, the Android SDK, Docker) are
tabulated in `RUNBOOK.md`. The bring-up itself:

```bash
python3 -m venv .venv                                  # Python >= 3.11
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt
python3 scripts/fetch_tools.py                         # install tools/ (pinned, digest-verified)
cp .env.example .env                                   # $EDITOR .env — service keys, NVD key
./sec-audit preflight                                  # verify the environment
./sec-audit start mobsf                                # create/start the MobSF container
./sec-audit start zap                                  # start the passive ZAP daemon (loopback)
```

Rules of the road:

- Drive the pipeline through the `./sec-audit` wrapper (it execs
  `.venv/bin/python audit/audit.py`). Never run pipeline commands with bare
  `python3` — `frida`, `frida_tools`, and `requests` exist only in the venv.
  The one documented exception is `python3 scripts/fetch_tools.py`, which
  runs before the venv-based pipeline exists.
- `tools/` is untracked and fetched, never hand-edited or re-vendored.
  Install or refresh it only with `python3 scripts/fetch_tools.py`
  (SHA-256-pinned in `audit/toolchain.json`, fail-closed).
- Credentials come only from `.env` (git-ignored; template
  `.env.example`) or the environment, where existing env vars win.
  `audit/config.json` carries no keys and no machine-specific paths.
- Generated paths (`work/`, `reports/`, `.frida/`, `.mobsf/`) and real
  target APKs never enter git. Fixtures and tests use synthetic
  credentials only.

## Running the gates

After any change under `audit/`, run the universal gate set plus whichever
pinned-surface checks your change touches:

```bash
.venv/bin/python -m pytest -q        # full fast suite (no device, no network)
.venv/bin/python -m coverage run -m pytest -q && .venv/bin/python -m coverage report
                                       # suite coverage; CI enforces the fail_under ratchet in pyproject.toml
.venv/bin/python -m ruff check .     # lint (blocking in CI)
.venv/bin/python -m mypy             # type check over the correctness core
```

| Change touches | Also run |
|---|---|
| Detection rules | `.venv/bin/python scripts/check_rule_corpus.py --strict` and `.venv/bin/python scripts/check_rule_regex.py` |
| Config keys | `.venv/bin/python scripts/check_config_defaults.py` (config keys exist on both surfaces: `audit/config.json` and `default_config()` in `audit/lib/common/config.py`) |
| Rendered output, rule results, identity fields | `.venv/bin/python scripts/regen_golden_reports.py --check`, then regenerate and review the diff line by line (`tests/golden/` is never hand-edited) |
| Finding behaviour on fixtures | `.venv/bin/python scripts/precision_harness.py --strict --min-rule-coverage 1.0 --check-baseline` and `SECAUDIT_SMOKE=1 .venv/bin/python -m pytest -q -k Smoke` |
| Dependency pins | `.venv/bin/python scripts/check_dep_pins.py` (the pin files and `pyproject.toml` must agree) |

Suite-count discipline: adding or removing tests means updating the
"passed / skipped" counts in `audit/README.md` and `AGENTS.md` in the same
change — a test measures the real suite and compares.

CI runs these gates on every push and pull request with no
`continue-on-error` step; a red gate is fixed in code, never silenced.

## Security boundaries

- Treat all APK-derived data as untrusted (manifest, DEX, smali, decompiled
  source, XML resources, `.so` files, tool output). Never execute an APK or
  an extracted executable on the host; dynamic analysis runs only on the
  configured emulator or an explicitly authorized test device.
- Never send APKs, extracted source, credentials, or scan artefacts to
  external services unless explicitly configured and authorized. MobSF and
  ZAP stay loopback-only.
- Never disable TLS verification, expose API keys in command-line output,
  logs, or reports, or weaken authentication, redaction, or network
  isolation to make tests pass. Every text reaching a report passes through
  redaction; new secret shapes go in `audit/lib/common/redact.py`, never in
  report templates.
- The confidence vocabulary is fixed (`confirmed | likely | potential`);
  heuristic matches are never promoted to `confirmed`.
- To report a vulnerability in SecAudit itself, follow
  `.github/SECURITY.md`.

## Commits and pull requests

- Conventional commits, present tense: `feat(scope): …`, `fix(scope): …`,
  `test(scope): …`, `docs(scope): …`, `refactor(scope): …`, `ci(scope): …`.
  One commit per coherent change; mention any deliberate test-pin or
  policy change in the commit body.
- Every pull request is reviewed by the repository owner
  (`.github/CODEOWNERS` routes all paths to `@Alfrahi`); that file gates
  pull-request reviews, not direct pushes. Changing the handle is a
  deliberate, visible edit.
- Keep changes minimal and focused: match the surrounding module
  structure, naming, and style (facades, relative imports,
  `from __future__ import annotations`, 4-space indent, docstrings).
- Add or update tests for changed behaviour, and state in the PR what you
  actually ran (commands and counts) plus anything skipped or not runnable.
  Never claim a test passed that was not executed.

## Where decisions are recorded

- Architecture decisions: `docs/adr/` (numbered ADRs).
- Product and tooling behaviour: `audit/README.md` (the authoritative
  reference). Agent-facing gotchas: `AGENTS.md`.
- The toolkit's own risk register: `docs/SECURITY-POSTURE.md` — update the
  affected row in the same change when a fix lands.
- Host-dependent environment facts and drills: `RUNBOOK.md`.
- Rule authoring: `docs/RULE-AUTHORING.md`.
