# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example esp_idf_sdkconfig_audit
cd fuzz && cargo +nightly fuzz run sdkconfig_evaluate
```

## Hardware validation plan

Embed a real project's `sdkconfig` (non-secret) as a byte array in a test firmware,
parse and evaluate on ESP32-S3, record stack high-water mark and binary size impact of
`subtle` + engine. Cross-check the illustrative rule names against the exact IDF version
in use.

## Authored tests

- Unit tests: key validation boundaries, redacting Debug, table capacity/last-wins,
  every `Check` variant (pass/violation/type mismatch/missing), int range extremes,
  secret empty/default/short/exact-min, buffer overflow counting, rule validation,
  sdkconfig line forms, integer/hex overflow boundaries, quoted escapes, scratch/table/
  line-count limits, JSON export escaping and redaction.
- `tests/integration.rs`: synthetic ESP-IDF sdkconfig end-to-end audit with expected
  findings; programmatic config; no secret in any export or Debug output.
- `tests/proptest_never_panics.rs`: never-panic over arbitrary text, int/hex round
  trips, IntRange vs reference predicate, constant-time default detection vs reference.
- `fuzz/fuzz_targets/sdkconfig_evaluate.rs`.
