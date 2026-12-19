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
cargo run --example classify
cd fuzz && cargo +nightly fuzz run identify -- -max_total_time=300
```

## Hardware validation plan

- Build for `xtensa-esp32s3-none-elf`; record code size and the stack
  high-water mark of `identify` with a 1500-byte payload.
- Replay the synthetic vectors from `tests/identify.rs` over UART/USB-serial
  and compare with host results.
- Optional later: measure false-positive rates on a licensed or synthetic
  corpus to calibrate confidences (no real captures in this repository).

## Authored tests

- `src/matchers.rs`: table order, bounded helpers, every matcher rejects empty
  and 1-byte input, TLS CCS/alert/length boundaries (18432 ok, 18433 rejected),
  HTTP status edge cases, MQTT remaining-length limits, QUIC CID limits.
- `src/identify.rs`: matcher-set operations, table coverage, unknown result.
- `src/types.rs`: bit/table order, confidence order, redacted `Input` Debug,
  distinct names.
- `tests/identify.rs`: one hand-built vector per protocol (with comments on
  why other matchers reject it), variants and negative mutations per protocol,
  wrong transport, ranking with a Low coincidence, port-only → Unknown, all
  zeros / all 0xFF (lengths 0..=300) / ASCII prose → Unknown, disabled
  matchers, port-hint consistency.
- `tests/properties.rs` (proptest): no panic, ranking order, evidence bounds,
  enabled-set respected, `identify`/`check` agreement, port hint does not
  change the candidate set.
- `fuzz/fuzz_targets/identify.rs`: no panic, ranking and evidence invariants.
