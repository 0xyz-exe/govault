# GoVault

**Your files. Your keys. Your vault.**

GoVault is a local-first Go CLI prototype for protecting explicitly selected files with age passphrase encryption. It makes no network requests during use. This project is under active development, has not been independently audited, and is not ready for production-critical data.

## Status

Implemented: initial `init`, `add`, `list`, `extract`, `verify`, `info`, `remove`, and `version` code paths. Not yet verified on native Windows/macOS; concurrency locking, transaction recovery, removal dry-run, and release screenshots remain incomplete.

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