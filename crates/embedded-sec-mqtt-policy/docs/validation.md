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

## Static review (independent)

Reviewer: reviewer-14. Date: 2026-12-19. Reading only; nothing was compiled or
run. Validation remains **NOT_RUN**.

Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`,
`README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.

- Compile-level: imports, MSRV 1.81 APIs (`split_at_checked` 1.80,
  `split_first_chunk`/`first_chunk` 1.77, let-else 1.65, `core::error::Error`
  1.81), borrows in `SessionMonitor::observe` (disjoint `counters`/`ctx` fields)
  and the `report` closures, derives over `[Option<Finding>; N]` and
  `[u8; 64]`, `[None; N]` in a `const fn`, non_exhaustive types used legally
  from integration tests, proptest `std` feature enables `regex-syntax` (string
  strategy in `robustness.rs`).
- Variable Byte Integer: at most 4 bytes, continuation in the 4th byte is
  `MalformedVariableByteInteger`, maximum 268,435,455; spec-table boundaries
  re-derived.
- Remaining Length of every hand-encoded packet recomputed byte by byte
  (unit tests `CONNECT_ANON` 14, `CONNECT_CREDS` 28, `PUB_QOS2` 5;
  `tests/packets.rs` CONNECT 3.1.1 14, CONNECT 5.0 19, PUBLISH 9, SUBSCRIBE 6;
  example CONNECT 20, SUBSCRIBE 6, PUBLISH 8): all correct.
- CONNECT reserved flag bit 0 reported as `ConnectReservedFlagSet`.
- Password: skipped with `skip_binary`, never stored, borrowed or printed;
  `CapturedUsername` `Debug` redacted; tests assert absence in `Debug`.
- MQTT 5.0 CONNACK reason-code set re-checked against §3.2.2.2.

Fixes made: none (no definite errors found).

Open issues: none blocking. Compile confidence (estimate, not a result): high.
