# Reusable GoVault engineering notes

- Prefer the maintained age library's scrypt recipient/identity and authenticated streaming APIs; do not create a custom format or claim unrelated algorithms.
- Consume decrypted streams to EOF before publishing plaintext; surface both stream-copy and encryption-writer Close errors.
- Keep names and metadata inside the encrypted manifest; keep filesystem object names opaque.
- For Go cross-platform validation, separate cross-compilation from target-native execution. Record OS/architecture for each test result.
- Run package tests, vet, race detector, vulnerability scan and actual process-level CLI scenarios before release; no result is implied by this checklist.
- Render terminal screenshots only from real built-binary output and synthetic files; validate image files and README links.