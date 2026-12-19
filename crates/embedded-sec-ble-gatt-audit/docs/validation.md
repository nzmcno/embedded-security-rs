# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_metadata
```

## Hardware validation plan

None required for correctness (pure policy logic). Measure
`size_of::<Finding>()` and stack use of `audit` on `xtensa-esp32s3-none-elf`.
Cross-check results against metadata of an own test peripheral whose GATT
server definition (and therefore its permissions) is known.

## Authored tests

- `src/model.rs`: Base UUID matching and Display, property bits, requirement builders.
- `src/audit.rs`: compliant sensitive, unencrypted High, unauthenticated Medium, WWR/signed/broadcast, key size below policy / invalid 6 and 17 / non-sensitive Low, key size unspecified, authentication without encryption, review service + unencrypted write option, authorization policy, capacity (N=1, N=0) and summary, empty inputs, Display.
- `tests/public_api.rs`: 16-bit policy vs 128-bit metadata, full scenario, defaults without lists, buffer reuse.
- `tests/proptest_never_panics.rs`: arbitrary metadata and policy; summary consistency.

No fuzz target: the crate parses no bytes.
