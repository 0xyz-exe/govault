# TECHSTACK

- Go: 1.27.4 verified from the official `golang:1.27.4` image; `go.mod` minimum: 1.27.0.
- Encryption: `filippo.io/age` v1.2.1, scrypt passphrase recipients/identities and age authenticated streaming format. Its transitive graph has upstream advisories not reachable through GoVault's imported symbols; check `govulncheck` output before release.
- Hidden terminal input: `golang.org/x/term` v0.48.0.
- Transitive crypto/system support: `golang.org/x/crypto` v0.59.0, `golang.org/x/sys` v0.50.0; upgraded after govulncheck found vulnerable older pinned versions.
- Runtime: Go standard library plus the two listed modules.
- Verification host: Windows 11 x86_64 via Docker Linux/amd64; target-native Windows execution not yet verified.
- Offline use: no network requests by the application; dependency retrieval is build-time only.

Current dependency versions are pinned in `go.mod`/`go.sum`; verify upstream release support before changing them.