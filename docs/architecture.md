# Architecture

`cmd/govault` delegates command parsing and terminal prompts to `internal/cli`. `internal/vault` owns the local storage format and age encryption. `vault.json` contains only format/backend identifiers; `manifest.age` encrypts filenames, IDs, sizes, and timestamps; `objects/<random-id>.age` stores encrypted file streams.

```mermaid
flowchart LR
  U[User] --> C[CLI]
  C --> V[Vault service]
  V --> E[age scrypt + authenticated stream]
  V --> M[Encrypted manifest]
  V --> O[Opaque encrypted objects]
  M --> D[(Local vault directory)]
  O --> D
```

Object and manifest publication uses temporary files and rename. Extraction decrypts to a same-directory temporary file, consumes the full authenticated stream, checks manifest size, then publishes without replacing an existing path. Platform-specific atomicity and hostile concurrent filesystem races are not fully guaranteed.