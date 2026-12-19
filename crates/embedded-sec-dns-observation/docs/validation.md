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
cargo run --example inspect_response
cd fuzz && cargo +nightly fuzz run analyze_message -- -max_total_time=600
```

## Hardware validation plan

Pure protocol code: no peripherals. On an ESP32-S3 board, measure stack use of
`analyze::<16>` on worst-case inputs (255-octet names, 16-jump chains, 256
records per section), `size_of::<Report<16>>()`, and time per 512-octet
message. Record board model, flash/PSRAM size and toolchain version.

## Authored tests

- `src/*` unit tests: header bit layout and truncation; name decoding,
  compression (self, forward, into-own-run, two-pointer cycle, jump limit),
  label 63/64 and name 255/256 boundaries, escaping, buffer exhaustion,
  case-insensitive equality; typed rdata lengths (A/AAAA/CNAME/MX/SRV/SOA/TXT/OPT),
  redacting `Debug`; section iterator (count mismatch, truncation, record
  limit, length limit); entropy known answers (hand-derived); report capacity;
  RCODE statistics.
- `tests/messages.rs`: end-to-end analysis of hand-assembled messages for
  every finding kind listed in the specification acceptance cases.
- `tests/no_panic.rs`: proptest "never panics" and name invariants.
- `fuzz/fuzz_targets/analyze_message.rs`: libFuzzer harness.
