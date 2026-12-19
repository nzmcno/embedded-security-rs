# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --no-default-features
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example session_audit
cd fuzz && cargo +nightly fuzz run parse_packet -- -max_total_time=600
```

## Hardware validation plan

Pure data crate: no peripherals. On an ESP32-S3 board, measure code size and stack
use of `SessionMonitor::observe` with `Findings<16>`, feed recorded synthetic
packets from flash, and confirm no panics with `panic-halt`/`esp-backtrace`.

## Authored tests

- Unit tests: `wire` (VBI spec table boundaries, malformed/truncated, string
  rules, reader), `header`, `types`, `topic` (spec wildcard examples, shapes),
  `packet` (CONNECT/CONNACK, credential redaction, username truncation, every
  truncation length), `finding` (capacity, dropped, severities), `validate`,
  `policy`, `monitor` (QoS 2 window, time going backwards, malformed counting).
- Integration: `tests/packets.rs` (hand-encoded CONNECT 3.1.1/5.0, CONNACK,
  PUBLISH, SUBSCRIBE with byte comments, all violation classes, stream walking),
  `tests/policy.rs` (every policy finding and its negative case, monitor, buffer
  overflow), `tests/robustness.rs` (proptest never-panic, VBI round trip, every
  prefix of a full CONNECT).
- Fuzz: `fuzz/fuzz_targets/parse_packet.rs`.
