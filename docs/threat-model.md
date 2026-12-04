# Threat model

## Assets and boundaries

Assets: plaintext files, passphrase, encrypted manifest and objects. Trust boundary: the selected local vault directory and the GoVault process; the application makes no network requests. Users select individual input paths and one vault path.

## Mitigations implemented

- age scrypt password recipients and authenticated streams protect contents and sensitive manifest fields.
- Opaque random object IDs hide original filenames from object paths.
- `Lstat` rejects symlink/special input files; extraction refuses existing destinations and validates IDs.
- Temporary output remains unpublished until authenticated stream consumption succeeds.
- Manifest/object size consistency, orphan checks and ciphertext tamper failures are verified.

## Residual risks / out of scope

Offline passphrase guessing remains possible; use a strong unique passphrase. Ciphertext sizes, object counts and timestamps are observable. Compromised OS, administrator malware, keyloggers, live memory inspection, swap/crash dumps, physical remnants, rollback to an older valid snapshot, and all filesystem TOCTOU races are out of scope. Windows reparse-point and cross-platform atomicity behavior require native validation. No independent security audit has been performed. Do not treat this software as audited or unbreakable.