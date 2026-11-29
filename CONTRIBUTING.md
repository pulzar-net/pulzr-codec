# Contributing

Thank you for helping. Bug reports, codecs that behave differently here than
elsewhere, documentation and host calls are all welcome.

## Before you start

- **A bug:** open an issue with the smallest codec and input that show it, and
  what you expected. `pulzr-codec run customer decodeUplink codec.js input.json`
  prints exactly what the runtime answers.
- **A change of behavior or a new feature:** open an issue first, so the
  design can be agreed before you write it.
- **A security problem:** never in an issue. See [SECURITY.md](SECURITY.md).

## Building and testing

```sh
rustup target add wasm32-wasip1 wasm32-unknown-unknown
cd engine && cargo build --release && cd ..
cargo build --release
./target/release/pulzr-codec wizer engine/target/wasm32-wasip1/release/pulzr_js_engine.wasm engine.wasm
cargo test --release
PULZR_ENGINE=engine.wasm ./target/release/pulzr-codec test examples/http-plug
cargo fmt --check
```

CI runs the same. A pull request needs CI green and one review.

## Proposing a host call

The host API (`pulzr:codec/v1`, the `pulzr` global) is small on purpose. A
call belongs in it when it is:

1. **Pure:** deterministic, no I/O, clock, storage or network. Anything that
   touches the world is a request the caller makes.
2. **A named standard:** an algorithm or format with a specification, such as
   X25519 (RFC 7748), ChaCha20-Poly1305 (RFC 8439), DEFLATE (RFC 1951).
3. **Expensive in the sandbox:** too slow or too large to carry in every codec
   as JavaScript. Conveniences (a byte reader, a JSON helper) belong in a
   library instead.
4. **Testable:** the standard's own test vectors exist.

Open a **Host call proposal** issue with the call as a codec would use it, the
standard, the device and use case that need it, and the vectors. Then either
write it yourself or say you would like the maintainers to.

A pull request that adds a call:

- adds the import to `src/host.rs` under a **new** algorithm or call number;
  numbers are never reused and a call never changes in place;
- adds the JavaScript binding to `engine/js/prelude.js`, and the Rust one to
  [pulzr-codec-sdk](https://github.com/pulzar-net/pulzr-package-sdk) when native
  codecs need it;
- adds the standard's vectors to `tests/vectors.rs`, cited by section;
- documents it in the README's host API table and in `docs/`.

A host that lacks a call answers -1 for it, and a native module importing a
call the host lacks is refused at load, so codecs can tell what they run on.

## Style

- Rust: `cargo fmt`, and comments that say why rather than what.
- Docs: plain, specific sentences; tables for anything with more than two
  facts per item.
- Commits: one change each, described by what it does.

By contributing you agree that your contribution is licensed under the
Apache License 2.0, as the project is.
