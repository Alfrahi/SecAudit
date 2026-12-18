# ADR-0004 — The honesty architecture

- **Status:** Accepted
- **Date:** 2026-12-18 (recorded; the principles are in place since the first release)
- **Deciders:** maintainer

## Context

Every number this toolkit produces feeds a human decision or a CI gate:
severity tables drive remediation, `--fail-on` fails builds, coverage gates
refuse incomplete runs. A scanner that overstates certainty — or hides what it
could not do — is worse than no scanner: it launders guesswork into sign-off.
The design therefore treats "unknown" as a first-class state that must be
rendered, never silently resolved.

## Decision drivers

- Heuristic detections must be distinguishable from proven ones.
- Absent evidence must never read as evidence of absence.
- Repetition and cross-engine duplication must not inflate risk.
- Gates must fail when work did not happen, not merely when defects were found.

## Considered options

1. **Single confidence label plus free-text caveats.** Rejected: prose caveats
   do not gate, and readers skip them.
2. **Binary "pass/fail" reporting.** Rejected: a run that could not reach a
   surface is not the same as a clean surface, and a refuted lead is
   information, not noise.
3. **Graded confidence, three-state arbitration, pessimistic coverage, capped
   scoring, bounded event surfaces.** Chosen.

## Decision

Four mechanisms carry the principle:

1. **Three-state confidence.** Every detection carries `confirmed | likely |
   potential`, weighted 1.0 / 0.75 / 0.35. Heuristic matches are never
   promoted to `confirmed` by merging alone; heuristic `potential` leads are
   segregated into a dedicated analyst-triage report section and cannot trip
   severity clamps on their own.
2. **Three-state arbitration.** Dynamic observations corroborate (promote to
   `confirmed`), conflict (flag `needs_review`, never promote), or refute
   (downgrade one severity, keep the detection reported — never deleted, never
   scored, never gate-eligible). One execution path cannot clear another.
3. **Pessimistic coverage roll-up.** Control and test coverage statuses roll
   up over an ordered vocabulary in which run deficiencies outrank catalogue
   gaps: `not_automated` marks a permanent catalogue gap that is disclosed per
   control but never fails the gate, while a stage that did not run does fail
   it. Stage coverage is derived from the result artefacts themselves, so
   reclaiming intermediates cannot make coverage lie, and a fresh artefact
   alone never vouches for a stage the run manifest declares failed.
4. **Per-severity score caps and bounded surfaces.** The risk score applies
   diminishing per-severity caps, so repeated detections cannot saturate it;
   cross-engine duplicates are canonicalised and attributed before scoring
   instead of double-counted; and every dynamic event surface is bounded
   (collection caps with dropped counts persisted, per-rule occurrence
   collapse), so one chatty hook cannot flood a report or the score.

## Consequences

**Good**

- Reports are defensible in front of a client: every defect count answers "how
  many first-party defects of this severity are there?" from one population.
- `--fail-on-coverage` can fail a run in which nothing was detected but work
  did not happen — the gate reads honesty, not just severity.
- Downgraded detections stay visible with their runtime evidence, so a refuted
  lead is information rather than deletion.

**Bad / accepted**

- Coverage reads worse than optimism would render it; that is the point.
- The honesty machinery (arbitration, roll-up, caps, bounds) is more code to
  keep correct — all of it test-pinned.
