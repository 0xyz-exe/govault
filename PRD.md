# GoVault product requirements

## Problem and users

Individuals and developers need an offline, understandable way to protect selected local files with a passphrase, without cloud accounts or an external service.

## Objectives / boundaries

Provide an offline Go CLI to initialize a vault, encrypt selected files, list, extract, verify and remove entries. Preserve source files. No recursive discovery, cloud sync, telemetry, password recovery, secure physical erasure, or rollback defense.

## Requirements and stories

- Initialize a new vault and confirm a passphrase; refuse an existing target.
- Add regular user-selected files; protect contents and metadata; reject symlinks and duplicate names.
- List/info only after manifest authentication; support JSON output.
- Extract only after complete authenticated decryption; reject traversal/overwrite.
- Verify manifest, every referenced encrypted object and orphan absence; fail nonzero on corruption.
- Remove only after valid authentication and confirmation; authenticated `--dry-run` resolves the requested entry and reports its name, ID and size without modifying manifest or object data.
- Provide help/version; hidden interactive passphrase input; no network runtime dependency.

## Non-functional / security requirements

Use established age scrypt and authenticated streaming formats, cryptographic randomness, bounded KDF parameters, atomic temporary-file publication, small Go packages, no plaintext password persistence. Document OS/filesystem limitations and independent audit status.

## Acceptance and milestones

1. Core encrypted vault lifecycle and negative-path tests.
2. Cross-platform CLI and file-operation hardening.
3. CI, documentation, independent review, and verified screenshots.

Release requires complete commands, platform validation, regression suite, security review, CI and actual screenshot evidence. Current implementation is a development increment, not release-complete.

## Risks / mitigations

Weak passphrases: warn and require strong user-chosen values; KDF resource abuse: cap accepted factor; interrupted writes: temporary files and recovery checks; local attacker/races: document platform-specific limits; dependency risk: pin versions and scan before release.