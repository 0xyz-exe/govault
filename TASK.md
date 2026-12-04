# GoVault completion tracker

**Current status: INCOMPLETE; do not publish a stable release or claim production readiness.**

## Repository / published state
- [x] Public repository `https://github.com/0xyz-exe/govault`; default branch `main`; visibility public; MIT license.
- [x] Repository description and supported topics verified through `gh repo view`.
- [x] Local branch `main` and `origin/main` match: `1ea9e0fed29250fdf7037e66040463c0b9c4a771`; working tree was clean at inspection start.
- [x] Latest CI run `47324086118` succeeded on exact SHA `1ea9e0fed29250fdf7037e66040463c0b9c4a771`: https://github.com/0xyz-exe/govault/actions/runs/47324086118
- [x] CI hosted jobs: Linux/macOS/Windows tests; Linux/macOS race; six cross-builds; govulncheck. Windows race is skipped by workflow.
- [x] Checkpoint `740127b6c5c90a566fcbfc5d7b504fea4b509901` on `feat/vault-lifecycle-hardening`, pushed to origin; contains authenticated `remove --dry-run` and regression tests. Main unchanged.
- [ ] Locking candidate changes after checkpoint remain uncommitted; awaiting exact-candidate CI.
- [ ] No release tag or GitHub release found at inspection. Stable release remains deferred.

## Checkpoint tests on Windows/amd64, Go 1.27.4
- [x] Checkpoint test, vet, coverage, fuzz, module verification, build, vulnerability scan observed before locking changes. No CI covered checkpoint until candidate workflow is checked.

## Checkpoint evidence (Windows/amd64, Go 1.27.4, commit 740127b6c5c90a566fcbfc5d7b504fea4b509901)
- [x] Formatting, `go test -count=1 ./...`, `go vet ./...`, `go build -buildvcs=false`, `go mod verify`, coverage and `FuzzValidID` (30s) passed.
- [x] Coverage: 62.5% total; vault 72.0%; CLI 39.2%; wrapper 0%.
- [x] Fuzz: 814,653 executions; 7 new interesting inputs (10 total).
- [x] `govulncheck`: `No vulnerabilities found.` Race blocked by local `CGO_ENABLED=0`.

## Current branch candidate
- [x] Added `internal/vault/lock_unix.go` (`flock`) and `lock_windows.go` (`LockFileEx`): persistent `.lock` file, fail-fast shared/exclusive OS locks, no stale-PID heuristic or lock-file unlink.
- [x] Shared locks: `List`, `Extract`, `Verify`, `Info`, `PlanRemove`; exclusive locks: `Add`, `Remove`. Manifest reads under existing lock use `readManifestUnlocked`.
- [x] Separate-process tests verify exclusive conflict, shared-read compatibility, orderly release, abnormal child exit recovery. Focused process-lock tests passed Windows/amd64.
- [x] Latest full `go test -count=1 ./...`, `go vet ./...`, `go mod verify`, Windows build, all six Linux/Windows/macOS amd64/arm64 cross-builds and govulncheck passed; no vulnerabilities found.
- [x] Latest coverage: 63.4% total, vault 72.7%, CLI 39.4%, command wrapper 0%. Below targets.
- [x] `FuzzValidID`, latest candidate, 30s: PASS, 44,306 executions; 0 newly interesting (10 corpus inputs).
- [ ] Race test blocked locally (`CGO_ENABLED=0`); Unix lock code cross-built but not runtime tested. Exact candidate CI not yet run.
- [ ] Checkpoint `740127b6c5c90a566fcbfc5d7b504fea4b509901` pushed; subsequent lock changes remain uncommitted.

## Remaining mandatory engineering gates
- [ ] Add separate-process mutator concurrency/lost-update tests; verify all public APIs, especially `Init`, lock their complete critical sections.
- [ ] Crash recovery/fault injection for Add/Remove; orphan policy; parent-directory synchronization and documented durability guarantees.
- [ ] Filesystem hardening against symlink/junction/path substitution and TOCTOU; document local-actor and filesystem limitations.
- [ ] Broader parser/path/metadata/CLI fuzz targets and meaningful failure-path tests.
- [ ] Native executable E2E on hosted Linux, Windows and macOS; package tests and cross-builds are not process E2E.
- [ ] Exact candidate remote CI and race jobs; review each runner result.
- [ ] Genuine CLI screenshots; README integration; changelog/docs synchronization.
- [ ] Independent security audit: **EXTERNAL VERIFICATION REQUIRED**. No stable release or production-grade security claim.

## Evidence
- Starting main SHA: `1ea9e0fed29250fdf7037e66040463c0b9c4a771`; CI run `47324086118` passed that SHA only: https://github.com/0xyz-exe/govault/actions/runs/47324086118
- Branch `feat/vault-lifecycle-hardening`; pushed checkpoint `740127b6c5c90a566fcbfc5d7b504fea4b509901`; current source changes after checkpoint are uncommitted.
- Repository: public, MIT, default branch `main`; no release/tag found at inspection.
- Environment: Windows/amd64, Go 1.27.4, `CGO_ENABLED=0`; no physical-device verification.
- Scope: explicitly selected files; preserve originals; no passphrase in argv/logs; offline use; not independently audited.

## Evidence references
- Starting / latest published SHA: `1ea9e0fed29250fdf7037e66040463c0b9c4a771`.
- Run `47324086118` passed for that SHA only. It does not cover uncommitted code.
- Local commands observed after initial edits: `go test -count=1 ./...` passed; Go `go1.27.4 windows/amd64`, `CGO_ENABLED=0`. Local race test blocked by CGO requirement.
- Fresh pre-edit coverage: overall 53.5%; `internal/vault` 61.2%; `internal/cli` 34.1%; wrapper 0%. After lifecycle regression tests: overall 61.2%, vault 71.8%, CLI 34.1%. Recompute before final report.
- Repository inspection found no `AGENTS.md`, no tags/releases, and latest remote head matches published SHA.
- Operational boundary: user-selected files only; never delete original source files; keep passphrases out of argv/logs; no network calls during vault usage. Not production-ready or independently audited.