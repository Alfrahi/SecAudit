# ADR-0002 — Local-only posture and the subprocess plugin boundary

- **Status:** Accepted
- **Date:** 2026-12-18 (recorded; the posture is in place from the project's start, with the kernel-boundary network isolation and the credential-stripped child environment landed 2026-12)
- **Deciders:** maintainer

## Context

SecAudit analyses untrusted applications on the analyst's own host. Its
optional analyzers include copyleft-licensed tools (GPL/AGPL/LGPL); some
analyzers expect network access that the local-only posture forbids; and the
pipeline handles service API keys (MobSF, ZAP, NVD) that must never leak into
child processes, logs, or reports. The toolkit's value depends on clients
trusting that their apps and data stay on the analyst's machine.

## Decision drivers

- Nothing APK-derived is ever executed on the host; dynamic analysis runs only
  on the configured emulator or an explicitly authorized device.
- By default no app data, extracted source, or scan artefact is ever sent
  to a third party, and every service the toolkit spawns binds loopback
  only (later explicit opt-ins — the remote AI triage endpoint and online
  OSV queries — are double-gated / default-off exceptions to the first
  clause, tracked in `docs/SECURITY-POSTURE.md`).
- Copyleft analyzers stay external: never imported, never vendored.
- Network and environment restrictions are enforced at the strongest boundary
  the host allows — and reported honestly where it does not.
- Credentials travel by the safest available channel, never argv.

## Considered options

1. **Import analyzer libraries into the SecAudit process.** Rejected: license
   obligations, plus crash/isolation coupling between foreign code and the
   host pipeline.
2. **Convention-only restriction** (documentation says "no network", nothing
   enforces). Rejected: silently unenforced restrictions are worse than none.
3. **Subprocess-only analyzers, layered isolation, loopback-only services.**
   Chosen.
4. **Run everything in containers by default.** Rejected as the default:
   Docker is not always present, and the host-side subprocess path still needs
   its own boundary. Containers remain the strong fallback route.

## Decision

- **Subprocess boundary.** External analyzers run strictly as child processes
  through the plugin host (`audit/lib/plugins/runner.py`): manifest discovery,
  per-plugin timeouts, a fixed status vocabulary, and process isolation.
  GPL/AGPL/LGPL code is never imported into or bundled with SecAudit; the
  AGPL MobSF image is pulled by the toolkit, never redistributed.
- **Environment.** Children get a minimal allowlisted environment; the default
  merge path strips credential-shaped variables from both sides, so no child —
  plugin or JVM tool — inherits host or `.env` credentials. Secrets a tool
  genuinely needs travel through argv-free 0600 file channels (the
  dependency-check `--propertyfile`, the docker `--env-file`).
- **Network.** A plugin manifest declaring `network: denied` is enforced at
  the kernel boundary where the host allows it: the child launches inside a
  fresh network namespace (plain `unshare --net`, or the rootless
  `unshare --user --map-root-user --net` form), probed once per process. Where
  no namespace form is permitted the child launches convention-only with a
  loud warning, and the run result records which posture applied. Loopback-
  attached analyzers can opt out per manifest. The stronger guarantee remains
  the container route: the analyzer container runs with `--network=none` and
  `--cap-drop=ALL`.
- **Services.** MobSF and ZAP bind loopback only; config validation warns when
  any service endpoint is pointed off loopback — the API keys ride plaintext
  HTTP and no TLS option exists today, so a non-loopback endpoint must be loud,
  never silent.

## Consequences

**Good**

- The license boundary is structural (subprocess), not policy — and it is
  test-pinned.
- Isolation degrades loudly, never silently: warnings name the plugin and the
  host reason, and run results record the applied posture.
- Client trust is defensible: local-only is enforced, documented, and
  auditable from `run_manifest.json`.

**Bad / accepted**

- Hosts without namespace support get convention-only enforcement for
  non-container analyzers (visible per plugin in the run results, not hidden).
- Two loopback-attached plugins (objection, r2frida) keep convention-only
  network enforcement by manifest opt-out — a fresh network namespace cannot
  provide their host loopback services.
