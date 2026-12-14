# Scoplen protocol principles

Scoplen is a Plystra project maintained by Plystra LLC.

- **One shared representation.** Define each wire format once. Keep Rust,
  TypeScript, and WebAssembly consumers aligned with the same source contract.
- **Predictable resource use.** Bound input size, nesting, and collection
  lengths before allocating memory or performing expensive work.
- **Explicit trust.** Treat decoded identifiers and claims as untrusted until
  the application verifies identity, scope, and freshness.
- **Private by default.** Keep credentials and plaintext out of diagnostics
  and use synthetic data in examples and fixtures.
- **Reproducible behavior.** Check canonical bytes, invalid encodings, and
  boundary cases against [independent examples](vectors/README.md).

See the [architecture guide](docs/architecture.md) for the responsibilities of
each library and its callers.
