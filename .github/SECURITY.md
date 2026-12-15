# Security Policy

## Scope

SecAudit is a **defensive** app-security audit toolkit: it analyses app
bundles the operator supplies and never attacks the systems those apps talk
to. This policy covers vulnerabilities **in SecAudit itself** — the code
under `audit/` and `scripts/`, the CI workflows under `.github/`, and the
wiring of the vendored toolchain under `tools/` (apktool, jadx, OWASP
dependency-check, OWASP ZAP) — for example:

* any path by which scan artefacts, APK-derived data, or host credentials
  leave the machine (unexpected network egress, a redaction bypass, a secret
  reaching a report, log line, or work-directory artefact);
* unsafe handling of untrusted APK-derived input (manifest, DEX, smali,
  decompiled source, XML resources, `.so` files, tool output) up to and
  including code execution on the analyst's host;
* a weakening of the documented posture: TLS verification, loopback-only
  service publication, plugin subprocess isolation, redaction-before-output,
  or the offline-first defaults.

**Out of scope: vulnerabilities in the apps under audit.** A defect this
toolkit reports about an analysed application is the toolkit's *output*, not
a vulnerability in SecAudit — file it with the app's vendor. Vulnerabilities
in the upstream analyzer tools themselves also belong with their upstream
projects; SecAudit tracks them through its toolchain update process
(`audit/tool_versions.json`, `./sec-audit preflight`).

## Reporting a vulnerability

**Please do not open a public GitHub issue for a security report.**

Report privately through **GitHub private vulnerability reporting** on this
repository — the **"Report a vulnerability"** button under *Security* (the
owner enables it under *Settings → Code security → Private vulnerability
reporting*). Reports filed there stay private, notify the maintainer
directly, and — if you choose — open a private advisory for coordinated
credit when the fix ships.

<!-- OWNER: enable Settings → Code security → Private vulnerability
     reporting so the channel above is live before external reports arrive. -->

Please include: the affected commit or tag, a minimal reproduction (a
synthetic fixture or a described input shape — **never** a real customer APK
or any credential), the observed vs. expected behaviour, and your assessment
of impact. If the report involves secret values, redact them the way the
toolkit would (`common.redact()` shapes) before sending.

## Handling

SecAudit is a single-maintainer project: reports are triaged by the owner on
a best-effort basis against the scope above, with no promised response
window. Triaged reports are fixed on `main` with the fix called out in
`CHANGELOG.md`; credit is given in the changelog unless you ask to remain
anonymous. Reports about app-under-audit findings, the upstream tools, or
the vendored OWASP catalogue data are answered with a pointer to the right
upstream channel and closed as out of scope.
