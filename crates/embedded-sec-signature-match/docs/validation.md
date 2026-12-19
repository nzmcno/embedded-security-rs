# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example scan_markers
cd fuzz && cargo +nightly fuzz run hex_pattern -- -max_total_time=300
cd fuzz && cargo +nightly fuzz run chunked_scan -- -max_total_time=300
```

## Hardware validation plan

Pure logic. On an ESP32-S3: scan a synthetic partition via 4 KiB flash reads
with `Scanner<16, 31>`, compare results with a host one-shot scan of the same
bytes, and measure throughput and stack use for 1/8/16 patterns.

## Authored tests

- Unit: `pattern.rs` (nibble/full wildcards, strict syntax rejections with
  indices, capacity boundaries, const parse, `end_bounds` at u64 edges),
  `rule.rs` (conditions), `scanner.rs` (match across every split point and
  1-byte chunks, wildcard tails, `at`/`within` boundaries, `at` near
  `u64::MAX`, results/verdicts lifecycle, budget exhaustion mid-chunk /
  exact / zero, all validation errors, overlapping occurrences, redacting
  Debug), `error.rs` (Display).
- Integration (`tests/matching.rs`): static rules over every chunk size,
  budget → Inconclusive, runtime-parsed patterns; proptest: chunked ==
  one-shot == naive reference with random wildcards and constraints, budget ==
  truncated input, parser never panics and accepted text has shape `3n-1`,
  Display/parse round trip.
- Fuzz: `hex_pattern` (const and runtime parsers agree), `chunked_scan`
  (chunked == one-shot).
