# CLI style guide

- English, concise output; actionable errors go to stderr and successful results to stdout.
- Passphrases are never command-line flags. Interactive terminals use hidden input; redirected stdin supports scripted entry without putting secrets in arguments.
- `--json` emits JSON for list/info; never include passphrases or keys.
- Respect `NO_COLOR` and `--no-color` (no colors are currently emitted).
- Exit status 0 means success; errors return nonzero. Destructive removal requires explicit confirmation; no physical-erasure claims.
- Keep output ASCII-compatible and animation-free. Prefer clear text over decorative UI.