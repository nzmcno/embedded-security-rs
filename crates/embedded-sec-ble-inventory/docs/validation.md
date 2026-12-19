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
cargo run --example observe
```

## Hardware validation plan

- Feed advertising reports from an ESP32-S3 receive-only scan of own test
  devices; confirm dedup and sub-type classification against a host tool.
- Measure `size_of::<Option<Entry>>()` and `size_of::<Inventory<64>>()` on
  `xtensa-esp32s3-none-elf`; measure `observe` worst-case time at N = 64/256.

## Authored tests

- `src/address.rs`: byte order, Display/Debug, sub-types for all top-bit values, random-part rule (static, RPA, NRPA, reserved, public), HCI mapping, private kinds.
- `src/inventory.rs`: insert/dedup, type-distinct keys, RSSI 127 ignored, name truncation/precedence, truncated UTF-8 prefix, reject when full, LRU eviction, private-first eviction and fallback, expiry boundary, N = 0, clock regression, remove/clear/kind counts, Debug redaction.
- `tests/public_api.rs`: HCI order round trip, capacity boundaries, RPA churn, saturation at extreme values, empty/shortened/complete names.
- `tests/proptest_never_panics.rs`: random sequences across all policies keep invariants.
