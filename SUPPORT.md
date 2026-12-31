# Support

How to get help with SecAudit, what to expect, and where each kind of
question belongs. This file states the operational facts as they are; it
promises no response times and no service levels.

## What this project is

SecAudit is a defensive, local-only security analysis toolkit for Android
(`.apk`/`.aab`) and iOS (`.ipa`) apps, built on OWASP MASVS v2 / MASTG: it
analyses the app bundles the operator supplies and renders the results as
reports. Everything runs on the operator's own machine — by default no app
data, extracted source, or scan artefact is ever sent to a third party (the
only exceptions are explicit opt-ins: the remote AI triage endpoint behind
`plugins.ai.allow_remote` + `SECAUDIT_AI_REMOTE=1`, and online OSV queries
behind `sca.osv.enabled`, both off by default).

What it is not:

- not a hosted service — there is no instance to subscribe to, and no
  channel that runs scans on your behalf;
- not a penetration-testing service — its findings are a machine-generated
  first pass, not a substitute for a human review;
- not a support channel for the apps under audit — a defect the toolkit
  reports about an analysed application is that application's issue; file
  it with the app's vendor.

## Where to ask

GitHub issues on this repository are the support channel. Use them for:

- questions about how a stage, a report field, or a configuration key
  behaves;
- bug reports against the toolkit itself — include the command you ran, the
  fixture or input shape involved, and the observed vs. expected behaviour;
- feature requests, with the use case stated.

Before filing, check `audit/README.md` (the product reference — its
Troubleshooting section maps symptoms to fixes) and `RUNBOOK.md` for
host-environment questions. The synthetic fixtures under `apks/` reproduce
most detection questions without a real target.

Issues are public: never post customer APKs, credentials, or scan artefacts
there. Describe the input shape instead — the bundled fixtures show the
expected level of detail.

## Security issues

**Do not open a public issue for a security vulnerability in SecAudit
itself.** Report privately through GitHub private vulnerability reporting
on this repository, per [.github/SECURITY.md](.github/SECURITY.md) — scope,
what to include, and how reports are handled are all stated there.

## What to expect

SecAudit is a single-maintainer project maintained on a best-effort basis:
there is no support contract, no SLA, and no promised response window.
Issues are triaged as time allows. How the project is owned, and how a
second maintainer would come aboard, is documented in
[MAINTAINERS.md](MAINTAINERS.md).

## Support unit

Releases are CalVer-style tags named `vYYYY.M.P` cut from `main`; a tagged
version is the support unit, and fixes land on `main` and ship with the
next tag. The release procedure is documented in `audit/README.md`
(§Releases).
