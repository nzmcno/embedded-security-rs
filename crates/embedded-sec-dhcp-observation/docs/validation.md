# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example watch_segment
cd fuzz && cargo +nightly fuzz run analyze_message -- -max_total_time=600
```

## Hardware validation plan

Pure protocol code. On an ESP32-S3 board, measure stack use of
`analyze_segment::<16, 8>` with 255 options and full overload,
`size_of::<Report<16>>()` and `size_of::<ServerTable<8>>()`, and time per
576-octet message. Feeding real segment traffic requires an authorized
receive path (e.g. the device's own UDP socket on port 68) and is out of
scope for this package.

## Authored tests

- `src/*` unit tests: checked reads; fixed header parsing, length
  boundaries (239/240, max length), bad cookie, hlen clamping, redacting
  `Debug`; option iteration (Pad/End, missing End, data after End,
  truncated option, overload order options→file→sname, overload 1/2/invalid
  values, overload inside `file` ignored, option limit); typed view length
  validation for every analyzed code; address lists; client-id redaction;
  message type round trip; lease-timer rules and policy boundaries;
  mask contiguity; server table (counts, conflicts within/outside window,
  full table, zero capacity, expiry compaction).
- `tests/messages.rs`: end-to-end analysis of synthetic messages for every
  specification acceptance case.
- `tests/no_panic.rs`: proptest "never panics" with and without a valid
  cookie; option data stays within the message.
- `fuzz/fuzz_targets/analyze_message.rs`: libFuzzer harness.
