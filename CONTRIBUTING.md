# Contributing to Scoplen Protocol

Use the [pinned Rust toolchain](rust-toolchain.toml). For changes to a public
contract, describe the expected behavior and compatibility impact. Include a
[shared fixture](vectors/README.md) and a failure case for malformed input.

## Checks

Run these commands from the repository root.

```sh
cargo fmt --all -- --check
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo deny --locked --all-features check
cargo audit
cargo audit --file fuzz/Cargo.lock
```

The daily and per-change dependency checks cover both lockfiles. Review the
raw audit output for the outstanding RSA advisory in [deny.toml](deny.toml).

For HTTP and gRPC changes, edit the [OpenAPI document](crates/scoplen-api/openapi/v1.yaml)
or [protobuf sources](crates/scoplen-api/proto/README.md). Regenerate the
bindings from those sources and verify them with Node.js 24.

```sh
node crates/scoplen-api/openapi/generate.mjs --check
node crates/scoplen-api/openapi/check-proto.mjs
```

To exercise SSH authentication, certificates, forwarding and SFTP, run the
following in PowerShell 7 with Docker running Linux containers. Each run
builds the specified portable release from a checksum-verified OpenBSD source
archive, checks the daemon version and SSH banner, and removes the temporary
container, image tag and credentials. The listener binds only to loopback.

```powershell
./scripts/openssh-interop.ps1 -ServerVersion 9.9p2
./scripts/openssh-interop.ps1 -ServerVersion 10.6p2
```

Include an SPDX license header in source files. Sign off each commit under the
[Developer Certificate of Origin](https://developercertificate.org/) with
`git commit -s`. Report vulnerabilities [privately](SECURITY.md).
