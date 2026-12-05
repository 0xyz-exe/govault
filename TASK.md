# GoVault completion tracker

**Current status: INCOMPLETE; do not publish a stable release or claim production readiness.** Current `main` includes PR #1 merged as `39417e0197f209392114172a5c8364b645e2b0a7`; post-merge CI `47363997612` passed. README screenshot is on `main`. Local crash-recovery candidate is on `feat/crash-consistency`, uncommitted and unpublished.

## Repository / published state
- [x] Public repository `https://github.com/0xyz-exe/govault`; default branch `main`; visibility public; MIT license.
- [x] Repository description and supported topics verified through `gh repo view`.
- [x] PR #1 merged; remote main merge commit `39417e0197f209392114172a5c8364b645e2b0a7`.
- [x] Post-merge CI run `47363997612` succeeded on main: https://github.com/0xyz-exe/govault/actions/runs/47363997612
- [x] Remote main protection requires CI checks and blocks force-push and deletion.
- [x] Checkpoint `740127b6c5c90a566fcbfc5d7b504fea4b509901` on `feat/vault-lifecycle-hardening`, pushed to origin; contains authenticated `remove --dry-run` and regression tests. Main unchanged.
- [x] OS-backed cross-process locking merged in PR #1; post-merge CI passed.
- [ ] No release tag or GitHub release; stable release remains deferred.

## Checkpoint tests on Windows/amd64, Go 1.27.4
- [x] Checkpoint test, vet, coverage, fuzz, module verification, build, vulnerability scan observed before locking changes. No CI covered checkpoint until candidate workflow is checked.

## Checkpoint evidence (Windows/amd64, Go 1.27.4, commit 740127b6c5c90a566fcbfc5d7b504fea4b509901)
- [x] Formatting, `go test -count=1 ./...`, `go vet ./...`, `go build -buildvcs=false`, `go mod verify`, coverage and `FuzzValidID` (30s) passed.
- [x] Coverage: 62.5% total; vault 72.0%; CLI 39.2%; wrapper 0%.
- [x] Fuzz: 814,653 executions; 7 new interesting inputs (10 total).
- [x] `govulncheck`: `No vulnerabilities found.` Race blocked by local `CGO_ENABLED=0`.

## Merged locking candidate (PR #1)
- [x] Added `internal/vault/lock_unix.go` (`flock`) and `lock_windows.go` (`LockFileEx`): persistent `.lock` file, fail-fast shared/exclusive OS locks, no stale-PID heuristic or lock-file unlink.
- [x] Shared locks: `List`, `Extract`, `Verify`, `Info`, `PlanRemove`; exclusive locks: `Add`, `Remove`. Manifest reads under existing lock use `readManifestUnlocked`.
- [x] Separate-process tests verify exclusive conflict, shared-read compatibility, orderly release, abnormal child exit recovery. Focused process-lock tests passed Windows/amd64.
- [x] Latest full `go test -count=1 ./...`, `go vet ./...`, `go mod verify`, Windows build, all six Linux/Windows/macOS amd64/arm64 cross-builds and govulncheck passed; no vulnerabilities found.
- [x] Merged-branch coverage baseline: 63.4% total, vault 72.7%, CLI 39.4%, command wrapper 0%. Recovery candidate now measures 65.3% overall, vault 74.8%, CLI 39.4%, wrapper 0%; below targets.
- [x] `FuzzValidID`, latest candidate, 30s: PASS, 44,306 executions; 0 newly interesting (10 corpus inputs).
- [x] Exact PR head CI and post-merge CI passed, including Unix/macOS and Linux race jobs; local Windows race remains blocked (`CGO_ENABLED=0`).

## New local crash-recovery candidate (`feat/crash-consistency`)
- [x] Authenticated-manifest reconciliation fails closed on every unreferenced object and preserves it; Add/Remove invoke recovery under exclusive lock. Filename shape alone is not treated as ownership provenance.
- [x] Regression tests verify committed object retention, unproven orphan preservation, fail-closed Add/Remove, operator-reviewed cleanup, and unknown-file preservation.
- [x] Windows/amd64 Go 1.27.4: `go test ./internal/vault`, `go test ./...`, `go vet ./...`, `go build -buildvcs=false ./...`, formatting and `git diff --check` passed. Earlier package coverage of 74.2% predates final fail-closed behavior and must be recomputed.
- [ ] Candidate remains local/uncommitted/unpublished; local race blocked by CGO disabled.

## Remaining mandatory engineering gates
- [ ] Add separate-process mutator concurrency/lost-update tests; `Init` remains outside the lock lifecycle.
- [ ] Process-kill/fault-injection at filesystem write/sync/rename/delete boundaries; current tests model selected interrupted states, not injected crashes.
- [ ] Parent-directory synchronization, durable ordering, interrupted Init recovery, and explicit power-loss guarantees.
- [ ] Filesystem hardening against symlink/junction/path substitution and TOCTOU; document local-actor and filesystem limitations.
- [ ] Broader parser/path/metadata/CLI fuzz targets and meaningful failure-path tests.
- [ ] Native executable E2E on hosted Linux, Windows and macOS; package tests and cross-builds are not process E2E.
- [ ] Exact recovery-candidate CI across OSes and runtime tests for Unix locking.
- [x] CLI preview integrated in README on main; README now describes recovery limits on the local candidate.
- [ ] Independent security audit: **EXTERNAL VERIFICATION REQUIRED**. No stable release or production-grade security claim.

## Evidence
- Current remote main merge commit: `39417e0197f209392114172a5c8364b645e2b0a7`; post-merge CI run `47363997612` passed.
- Current worktree branch `feat/crash-consistency`; local recovery source changes are uncommitted and unpublished.
- Repository: public, MIT, default branch `main`; no release/tag found at inspection.
- Environment: Windows/amd64, Go 1.27.4, `CGO_ENABLED=0`; no physical-device verification.
- Scope: explicitly selected files; preserve originals; no passphrase in argv/logs; offline use; not independently audited.

## Evidence references
- Starting / latest published SHA: `1ea9e0fed29250fdf7037e66040463c0b9c4a771`.
- Run `47324086118` passed for that SHA only. It does not cover uncommitted code.
- Local commands observed after initial edits: `go test -count=1 ./...` passed; Go `go1.27.4 windows/amd64`, `CGO_ENABLED=0`. Local race test blocked by CGO requirement.
- Fresh pre-edit coverage: overall 53.5%; `internal/vault` 61.2%; `internal/cli` 34.1%; wrapper 0%. After lifecycle regression tests: overall 61.2%, vault 71.8%, CLI 34.1%. Recompute before final report.
- No `AGENTS.md` found; no release/tag found at latest inspection. Local race blocked by `CGO_ENABLED=0`.
- Operational boundary: user-selected files only; never delete original source files; keep passphrases out of argv/logs; no network calls during vault usage. Not production-ready or independently audited.