# Changelog

## Unreleased

- Portable JSON archives support selective omission of credential secrets
  and optional passphrase encryption with age.
- Native account messages cover registration, sign-in, password changes,
  and hosted Personal setup. Team binding includes a confirmation receipt.
- Shared vault messages bind recipients to their memberships and reviewed
  account keys.
- The browser package exposes password derivation and previews for CSV and
  OpenSSH inventory imports.
- SSH connections support jump hosts, interactive authentication, and SFTP.

The public interfaces are pre-stable. Use the same source revision for the
Rust libraries, generated TypeScript declarations, and browser package.
