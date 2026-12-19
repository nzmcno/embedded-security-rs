# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo test --no-default-features
cargo test --features hash-chain
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example audit_trail --features hash-chain
cargo build --no-default-features --features hash-chain --target thumbv7em-none-eabihf
cargo build --no-default-features --features hash-chain --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --features hash-chain --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run decode -- -max_total_time=300
```

## Hardware validation plan

Measure `size_of::<Record>()`, `RecordLog<32>` static footprint and SHA-256 append latency on
ESP32-S3 (software SHA from `sha2`; the ESP32-S3 SHA accelerator is not used by this crate).
Verify that `sha2` 0.10.x builds for `xtensa-esp32s3-none-elf` with default features off.

## Authored tests

- `src/record.rs`: key charset/length boundaries (0, 1, 16, 17), ident/text boundaries (0, 32, 33),
  field capacity, duplicate keys, redacting `Debug`, code round trips.
- `src/binary.rs`: hand-derived 24-byte minimal frame, maximum frame (332 bytes) for a record at every
  limit, round trip of every value tag (u64::MAX, i64::MIN, bool, empty text), buffer too small at every
  length, truncation at every offset, version/reserved flags/outcome/field count/body too long/trailing
  bytes, invalid bool/tag/sensitivity/key, duplicate keys, invalid UTF-8, frame iteration stop-on-error.
- `src/log.rs`: overwrite order, reject policy, N = 0 and N = 1, sequence exhaustion, caller seq
  overwritten, clear keeps sequence/anchor, 1000-step wraparound.
- `src/json.rs`: escaping vectors, exact expected line, policies, unknown kind, chain hex, JSON Lines.
- `src/chain.rs` (feature): SHA-256("abc") FIPS vector, verify after append and after eviction (anchor),
  bit-flip tamper, reorder, gap, missing hash, binary round trip, resume.
- `tests/formats.rs`: public-API end to end; proptest decode never panics, decoded frames re-encode
  identically, arbitrary records round-trip and produce valid JSON.
- `fuzz/fuzz_targets/decode.rs`: no panic + canonical re-encoding.
