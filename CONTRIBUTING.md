# Contributing to Scoplen Protocol

Use the [pinned Rust toolchain](rust-toolchain.toml). For changes to a public
contract, describe the expected behavior and compatibility impact. Include a
[shared fixture](vectors/README.md) and a failure case for malformed input.

## Checks

Run these commands from the repository root.

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

For HTTP and gRPC changes, edit the [OpenAPI document](crates/scoplen-api/openapi/v1.yaml)
or [protobuf sources](crates/scoplen-api/proto/README.md). Regenerate the
bindings from those sources and verify them with Node.js 24.

```sh
node crates/scoplen-api/openapi/generate.mjs --check
node crates/scoplen-api/openapi/check-proto.mjs
```

Include an SPDX license header in source files. Sign off each commit under the
[Developer Certificate of Origin](https://developercertificate.org/) with
`git commit -s`. Report vulnerabilities [privately](SECURITY.md).
