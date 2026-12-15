# Security policy

Report vulnerabilities privately to [scoplen-security@plystra.com](mailto:scoplen-security@plystra.com).
Include the affected crate and version, the potential impact, and a minimal
reproduction when safe to share. Use synthetic credentials and data.

Please keep vulnerability reports out of public issues. Scoplen follows a
90-day coordinated disclosure window.

## P-521 signing keys

Use `p521` 0.14.1 or later with `ecdsa` 0.17.1 or later. Check each application's
resolved dependencies, including any other signer that has used the same key.
Scoplen's software SSH signer uses ordinary P-521/SHA-512 signing. Keys used
only for that operation, verification or ECDH do not need rotation for
[RUSTSEC-2026-0662](https://rustsec.org/advisories/RUSTSEC-2026-0662.html).

If any signer using `ecdsa` 0.17.0-rc.23 or 0.17.0 may have signed a
precomputed digest of 66 bytes or longer deterministically, stop all signers
sharing the key before signing again. This includes SHA-512 digests padded to
66 bytes. Upgrade every signer, generate a new key and revoke or replace the
old key wherever it is trusted. Follow the same steps if you cannot rule out
that use. See the [ECDSA advisory](https://rustsec.org/advisories/RUSTSEC-2026-0675.html).
