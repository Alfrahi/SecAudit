# Crash seeds

Minimised parser inputs that once violated a campaign invariant, kept as
permanent regression tests.  `test_crash_seeds.py` replays every file in this
directory through its recorded parser target and fails unless the input is
handled within the target's documented contract today.

## Layout

Each seed is a JSON document:

| key | meaning |
| --- | --- |
| `schema_version` | seed document schema version (required by the replay test) |
| `id` | stable slug, must equal the filename stem |
| `family` / `target` | the parser surface (registry name) the input attacks |
| `invariant` | which invariant was violated when first observed |
| `detail` | the observed violation, verbatim from the campaign outcome |
| `expectation` | the replay contract: `ok`, `handled:<Exception>`, or `violation:<kind>` |
| `input` | the minimised input bytes, base64, plus the sandbox filename |
| `minimized` / `minimization` | whether/how span removal shrank the input |
| `history` | observed/resolved dates with the behaviour at each point |
| `environment` | Python version and platform at recording time |

## How a seed is added

1. Run a campaign: `.venv/bin/python scripts/mutate_artifacts.py --mutations N --minimize-violations`.
2. Fix the underlying parser gap so the input conforms again.
3. Commit the seed file the run wrote into this directory together with the
   fix.  The replay test then guards the fix permanently.

Five seeds are currently committed (`aab-member-unreadable`,
`dex-fingerprint-unreadable-entry`, `ipa-member-unreadable`,
`osv-db-unreadable-archive`, `osv-results-type-confusion`); the harness
mechanics themselves are exercised in `test_mutation_harness.py` regardless.

All seed content is synthetic data built by `tests/adversarial/seeds.py`;
never commit material derived from a real application.
