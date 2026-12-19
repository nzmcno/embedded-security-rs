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
cargo run --example datagram_audit
cd fuzz && cargo +nightly fuzz run parse_message -- -max_total_time=600
```

## Hardware validation plan

Pure data crate. On an ESP32-S3 board, measure code size and stack use of
`CoapMonitor::inspect` with `Findings<16>` on synthetic datagrams stored in flash
and confirm no panics.

## Authored tests

- Unit: `header` (code class/detail, display, kinds), `option` (C/U/N derivation
  for all 20 registered options against the RFC tables, distinct indices, uint and
  block decoding, extended delta/length 13/14, reserved nibbles, overflow,
  truncation, redacted Debug), `message` (hand-encoded GET and piggybacked
  response, header errors, marker rule, 8-byte token), `finding`, `validate`
  (ping, Empty/RST/ACK/NON semantics, reserved class), `policy`, `monitor`
  (Observe limit once and re-armed, saturation, malformed).
- Integration: `tests/messages.rs` (hand-encoded datagrams with byte comments,
  builder round trip, every format error, every violation class, Debug
  redaction), `tests/policy.rs` (every policy finding with negative cases, monitor
  counters, findings overflow), `tests/robustness.rs` (proptest never-panic,
  option encoding round trip, every prefix of a full message).
- Fuzz: `fuzz/fuzz_targets/parse_message.rs`.
