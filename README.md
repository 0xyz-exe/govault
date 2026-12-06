# GoVault

**Your files. Your keys. Your vault.**

GoVault is a local-first Go CLI prototype for protecting explicitly selected files with age passphrase encryption. It makes no network requests during use. This project is under active development, has not been independently audited, and is not ready for production-critical data.

## Project Preview

![GoVault CLI workflow](docs/screenshots/govault-overview.png)

*Rendered transcript from a real Windows/amd64 GoVault binary using a synthetic file. Initialization, encryption, listing, verification, extraction, and matching SHA-256 digests were exercised; passphrase and local paths are omitted.*

## Status

GoVault supports `init`, `add`, `list`, `extract`, `verify`, `info`, `remove`, and authenticated `remove --dry-run`. OS-backed cross-process locks are implemented on Unix and Windows. Mutating operations authenticate the manifest and fail closed if unreferenced object files exist; they preserve those files for explicit review because filename patterns do not prove ownership. This avoids unsafe orphan deletion but means interrupted operations may require operator cleanup. This is not a power-loss durability guarantee: directory-entry synchronization and interrupted initialization recovery are not implemented. The crash-consistency candidate is on `feat/crash-consistency`; candidate CI passed on `142087abca09b36d15d4f1883b6cb0f821348f7c` across Ubuntu, Windows, and macOS, plus six cross-builds and vulnerability scanning ([run #47579781680](https://github.com/0xyz-exe/govault/actions/runs/47579781680)). Latest Windows local validation also passed full tests, vet, build, module verification and diff checks; fresh measured coverage is 39.4% CLI, 77.9% vault, 68.3% overall. `FuzzValidID` passed a 10-second run with 738,906 executions. Windows subprocess process-kill tests cover five selected interruption points; process termination does not establish power-loss durability. Filesystem race hardening, broader fuzz/failure testing, and independent external security review remain incomplete. GoVault remains under active development, has not been independently audited, and is not ready for production-critical data. PR #2 remains a draft; no stable release is claimed.

## Build

Requires Go 1.27 or newer.

```sh
go test ./...
go build -o govault ./cmd/govault
```

## Quick start

```sh
govault init --vault ./my-vault
govault add ./notes.txt --vault ./my-vault
govault list --vault ./my-vault
govault verify --vault ./my-vault
govault extract ENTRY_ID --output ./restored.txt --vault ./my-vault
```

Passphrases are requested interactively. Never put a passphrase in command arguments. To automate in a trusted test, pipe it through stdin, not shell history.

## Format and cryptography

Uses `filippo.io/age` v1.2.1 password-based scrypt recipient/identity and age authenticated streaming encryption. The manifest and each file use separate encrypted age streams. `vault.json` contains only format/backend identifiers. Filenames and entry metadata stay in `manifest.age`; `objects/` uses random opaque IDs. This is not AES-GCM or Argon2id.

## Limitations

Passphrase loss is permanent. Offline guessing remains possible. Counts, ciphertext sizes, and filesystem timestamps are observable. No rollback detection, guaranteed physical erasure, independent audit, complete filesystem race protection, or native cross-platform validation yet. See [threat model](docs/threat-model.md) and [security policy](SECURITY.md).

## Documentation

- [Architecture](docs/architecture.md)
- [Cryptography](docs/cryptography.md)
- [Threat model](docs/threat-model.md)
- [PRD](PRD.md)
- [Tech stack](TECHSTACK.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT. See [LICENSE](LICENSE).
