# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --features pseudonymize
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --features pseudonymize --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --features pseudonymize --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inventory_export
cargo +1.81 check --features pseudonymize   # confirms the pinned hmac/sha2/zeroize resolve under MSRV
cargo tree --features pseudonymize          # confirm resolved versions match THIRD_PARTY_NOTICES.md
```

Note: the dev-dependency `proptest 1.12` declares rust-version 1.88, so tests
need a newer host toolchain than the library MSRV.

## Hardware validation plan

- Feed ESP32-S3 scan results (authorized environment, synthetic or own APs)
  into `Inventory<32>` in firmware; measure `size_of::<Inventory<32>>()`, stack
  use of `observe` and of `Pseudonymizer::bssid_token`, and time per token.
- Verify that no full BSSID/SSID appears in any `defmt`/log output produced via
  `Debug` of inventory types.

## Authored tests

- Unit tests: `bssid.rs` (slice length, U/L and I/G bits, u64 round trip,
  redacting `Debug`, ordering), `ssid.rs` (0/1/31/32/33/255 lengths, hidden
  detection, UTF-8, length-sensitive equality, redacting `Debug`),
  `inventory.rs` (insert/update, out-of-order update, sorted iteration,
  reject-when-full, eviction with tie-break, stale observation cannot evict,
  N = 0, expire boundaries and consistency, remove/clear, LA count,
  saturating count), `export.rs` (all masks incl. 0/8/12/48/200 bits, policy
  validation, display), `pseudonym.rs` (determinism, key/input separation,
  BSSID/SSID domain separation, length prefix, redacted key `Debug`, token hex).
- `tests/api.rs`: survey lifecycle with eviction and expiry; default/explicit
  exports; `Debug` redaction of the whole inventory; error traits.
- `tests/pseudonymize.rs` (feature-gated): token linkage, key rotation, hidden
  SSID encodings, key redaction.
- `tests/properties.rs` (proptest): random observe/expire/remove sequences for
  N = 0/1/4 under both policies keep sorted order, `len <= N`, lookup
  consistency; masks and SSID construction never panic.
- No known-answer HMAC vectors: values could not be computed in this phase
  without executing code; the underlying HMAC-SHA256 is covered by RustCrypto's
  own RFC 4231 tests. Add a KAT once a validation run can produce one.
- No fuzz target: inputs are fixed-size values and bounded slices, covered by
  the property tests.
