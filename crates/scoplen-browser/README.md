# scoplen-browser

WebAssembly bindings for Scoplen's password derivation, invitations, simple
rules, and inventory import previews. The package reuses the native Rust
implementations, including the strict Cedar schema and reference checks.
Personal vault keys, device enrollment, and SSH stay in native applications.

## Preview an inventory

Both preview functions take a `Uint8Array` and return JSON text. They perform
no I/O and allocate no object identities.

- **`parseInventoryCsv`** returns `{rows:[...]}` with flat fields and no IDs.
  An absent `login_name` is omitted. The parser throws a JSON string with
  a fixed `kind` and an optional one-based data `record` or known `field`.
- **`parseInventoryOpenSsh`** returns `{candidates:[...]}`, retaining each
  distinct literal alias in source order. A file error throws `{kind,line?}`
  and yields no selectable rows.

An OpenSSH candidate is either
`{status:"ready",candidate:1,fields:{name,address,port,username}}` or
`{status:"blocked",diagnostic:{kind,line?,candidate,field?}}`. Candidate
numbers start at one. Show every outcome and retain the source order of
reviewed, ready rows when submitting a single atomic import.

Ready rows contain the source fields. Diagnostics omit source values, paths,
and filenames. Parsing never reads identities or environment variables,
executes commands, resolves DNS, or opens a network connection.

## Build

Use Rust 1.99.0 with the `wasm32-unknown-unknown` target, wasm-bindgen CLI
0.2.129, and Node.js 24. Place Clang and `llvm-ar` on `PATH` so `psm` can
archive its WebAssembly stack-support object. On Debian or Ubuntu, install
`clang` and `llvm` alongside the native Rust toolchain.

From the repository root, install the matching tools and build the package.

```sh
rustup target add --toolchain 1.99.0 wasm32-unknown-unknown
cargo +1.99.0 install wasm-bindgen-cli --version 0.2.129 --locked
node scripts/build-browser.mjs
node scripts/check-browser.mjs
```

Set `WASM_BINDGEN` to use a matching CLI outside `PATH`. The build checks
the tool versions and runs `cargo build --locked --release`. Its generated
`pkg/` directory contains a local `@scoplen/browser` package, JavaScript,
TypeScript declarations, the WebAssembly module, and `build.json`. Keep
generated binaries and packages out of source control.

## Package the module

Build the browser package and API declarations from the same pinned source.
A Git checkout records its HEAD and rejects a conflicting revision. For a
source archive, verify its origin and revision independently, then pass the
full lowercase commit ID to both commands.

```sh
node scripts/build-browser.mjs --source-revision <full-proto-revision>
node scripts/check-browser-openssh.mjs --source-revision <full-proto-revision> --require-archive
```

Check tool versions, revision, source kind, asset sizes, and hashes against
`build.json`. Reject dirty Git sources. Archive builds report `sourceDirty`
as `null` because Git state is unavailable.

For Vite, install dependencies first, then point the package and its
WebAssembly subpath at the generated assets before running the bundler.

```ts
import init from '@scoplen/browser';
import wasmUrl from '@scoplen/browser/scoplen_browser_bg.wasm?url';

await init({ module_or_path: wasmUrl });
```

Serve the module as `application/wasm`. Allow same-origin scripts, workers,
and fetches, and include `'wasm-unsafe-eval'` in `script-src`.

## Handle secrets

`derivePasswordAuth` takes password UTF-8 bytes and writes a 32-byte
authentication secret into a caller-owned `Uint8Array`. Rust validates
UTF-8, NFC, password bounds, and the fixed Argon2id profile. The key
encryption key stays inside Rust.

1. Use a dedicated one-use worker. Reject malformed JavaScript strings with
   `isWellFormed()` before calling `TextEncoder` to avoid silent replacement
   of lone surrogates.
2. Send the authentication secret only in the same-origin HTTPS login
   request. Return only the bounded login result to the UI.
3. Clear password and secret buffers in `finally`. Clear the input field
   and terminate the worker on success, failure, or timeout. JavaScript
   strings, DOM storage, and platform copies cannot be reliably erased.

Keep invitation passwords and verifiers in the transient invitation
operation. Clear them on completion or discard. After a reload, review or
revoke pending invitations before recreating them. Treat input, worker,
randomness, and memory failures as terminal. Never fall back to weaker
password derivation or retry a password automatically.

## Verification

After building the package, run the checks from the repository root.

```sh
cargo test --locked -p scoplen-browser --test public_contract
cargo test --locked -p scoplen-browser --test openssh_contract
cargo test --locked -p scoplen-api --no-default-features --lib
node scripts/check-browser.mjs
node scripts/check-browser-csv.mjs
node scripts/check-browser-openssh.mjs
node --test scripts/openssh-import-interop.test.mjs
```

The browser check launches Chrome or Edge with a fresh profile and tests
the production module in a one-use worker. Set `CHROME_BIN` for a custom
browser location. Use `node scripts/check-browser.mjs --serve` to open the
same fixture manually. The OpenSSH comparison uses `ssh -G -F` on synthetic
inputs without connecting to a host.
