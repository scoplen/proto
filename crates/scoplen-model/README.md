# scoplen-model

This crate defines the Scoplen object model, deterministic CBOR encoding,
field clocks, and merge rules. [Shared fixtures](../../vectors/baseline.json)
show the expected encodings and merge results.

## Portable JSON

`portable::JSON_SCHEMA` describes all eleven object types. The codec also
validates byte limits, NFC text, canonical UUID and base64url forms,
conditional field rules, and represented CBOR map keys.

Use `portable::Entry::from_object` to project a live object without clocks,
tombstones, or clear markers. Deleted objects return `None`. Unknown fields
produce an error. `SecretMode::Omitted` removes credential secrets and secret
snippet defaults and records exact omission pointers. An `Entry` retains
numeric model paths, redacts `Debug`, and wipes owned values on drop.
Its `to_object` method takes an explicit destination ID, clock, and writer.
It preserves credential bindings and rejects redacted credentials.

## Streaming and limits

`portable::write_archive` writes an iterator of entries into any
`std::io::Write`. `portable::read_archive` reads from any `std::io::Read`
through an entry callback. It retains one bounded encoded entry and the
archive's distinct identifiers.

| Limit | Maximum |
| --- | --- |
| Entries | 100,000 |
| Encoded entry | 8 MiB |
| Header and final framing | 64 KiB each |

Text, map, layout, and decoded object limits still apply. The tagged profile
preserves unsigned 64-bit integers, negative values through -2^64, and
compound map keys. Floats, duplicate names, unknown members, and trailing
content fail with content-free errors. A nested null remains a value.
Export omits a cleared top-level Preference value. Import rejects an explicit
`fields.value: null`.

## Import safely

Treat callback results as **tentative**. The reader may emit entries before
it can validate the complete header. Stage changes until the reader returns a
`Summary` after reaching JSON EOF. Roll back on any failure.

The caller owns identity remapping, missing references, trust decisions, and
vault permissions. For secret-bearing transfers, use the age adapter in
[`scoplen-crypto`](../scoplen-crypto). Authenticate the entire payload and
recheck both source and destination before publishing changes atomically.
Finalize the enclosing age writer before publishing an export.

[Portable examples](../../vectors/model-portable.json) are also available
through `scoplen_test_vectors::MODEL_PORTABLE`.
