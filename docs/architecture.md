# Scoplen protocol architecture

Scoplen shares its formats and validation rules across native and browser
applications. Each application owns its network configuration, secret storage,
authorization decisions, and durable state.

## Objects and encrypted vaults

1. [`scoplen-model`](../crates/scoplen-model) validates typed fields and encodes
   objects as deterministic CBOR. Field clocks preserve clears across merges.
   Tombstones hide deleted objects until a newer write supersedes them.
2. [`scoplen-crypto`](../crates/scoplen-crypto) seals and opens encrypted object
   envelopes. Callers supply the vault, epoch, and trusted author context.
3. [`scoplen-api`](../crates/scoplen-api) encodes sync sessions, changes, and key
   updates. Applications verify current membership and freshness before
   publishing changes to local storage.

[Portable JSON](../crates/scoplen-model/README.md) omits the merge history.
When importing an encrypted archive, stage tentative entries until the entire
age payload and JSON document have been authenticated and validated.

## Passwords and accounts

Password derivation uses Unicode NFC normalization and Argon2id. The native
bootstrap code separates the authentication secret from the key used to open
the encrypted account root. A successful open proves neither freshness nor
permission to enroll a new device.

The [browser package](../crates/scoplen-browser/README.md) exposes the
authentication secret to a dedicated worker. The key encryption key stays
inside Rust. Treat the authentication secret as a password equivalent and
send it only to the intended login endpoint over HTTPS.

## HTTP and gRPC

The [OpenAPI document](../crates/scoplen-api/openapi/v1.yaml) defines the HTTP
interface, including account, device, and vault operations. The
[protobuf definitions](../crates/scoplen-api/proto/README.md) describe the
internal gateway and agent channels. The API crate enables `internal-grpc` by
default. Browser builds disable it.

## SSH connections

[`scoplen-ssh`](../crates/scoplen-ssh) provides transport, authentication,
channels, and SFTP. Host-specific policies can promote a preferred default
algorithm or explicitly append legacy choices. Validate the host key on each
hop before using credentials. The caller owns prompt handling, cancellation,
and user input deadlines. Keyboard-interactive credentials store no answers.

The SSH examples measure [channel backpressure](ssh-channel-backpressure.md),
[keystroke latency](ssh-keystroke-latency.md), and
[single-channel throughput](ssh-throughput.md).

## Compatibility

The [shared vectors](../vectors/README.md) provide concrete inputs and
expected bytes or rejection cases. They allow a consumer to check the wire
format independently of a running service.
