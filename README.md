# Scoplen Protocol

**The shared Rust libraries and wire formats behind Scoplen.**

[Scoplen](https://scoplen.com/) · [HTTP API](crates/scoplen-api/openapi/v1.yaml) · [gRPC services](crates/scoplen-api/proto/README.md) · [Test vectors](vectors/README.md)

Scoplen uses these libraries to connect to SSH hosts, protect credentials, and
sync encrypted vaults across devices. The desktop client, server, and browser
console share the same definitions for the data they exchange.

## Find your starting point

| If you need to… | Start with |
| --- | --- |
| Read a host record, merge edits, or import a portable archive | [`scoplen-model`](crates/scoplen-model) |
| Derive keys, open encrypted objects, or verify signatures | [`scoplen-crypto`](crates/scoplen-crypto) |
| Open an SSH channel, route a connection, or transfer files over SFTP | [`scoplen-ssh`](crates/scoplen-ssh) |
| Integrate account, sync, or gateway messages | [`scoplen-api`](crates/scoplen-api) |
| Use the shared parsers and password derivation in a web worker | [`scoplen-browser`](crates/scoplen-browser) |
| Compare an implementation against known inputs and outputs | [`scoplen-test-vectors`](crates/scoplen-test-vectors) |

## Try a contract

From the repository root, run the object model tests with the
[pinned Rust toolchain](rust-toolchain.toml) or check the OpenSSH import
fixtures with Node.js 24. Both work without a running Scoplen instance.

```sh
cargo test --locked -p scoplen-model
node scripts/generate-openssh-import-vectors.mjs --check
```

For a byte-level example, see the [canonical CBOR fixture](vectors/README.md).
The [architecture guide](docs/architecture.md) explains which checks each
library performs and where applications take over.

## Using the libraries

These interfaces are pre-stable. Pin the source revision across consumers and
apply the [workspace patches](Cargo.toml) for [Pageant](vendor/pageant) and
[`ssh-key`](vendor/ssh-key/PATCHES.md) in your root manifest. Cargo does not
inherit patches from dependencies.

Scoplen is a Plystra project maintained by Plystra LLC.

[Apache 2.0](LICENSE) · [Principles](PROJECT_PRINCIPLES.md) · [Contributing](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md)
