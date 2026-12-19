# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --features embedded-can
cargo test --doc
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features embedded-can --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example bus_stats
```

Also check: `cargo +1.81 check --all-features` (MSRV) and `size_of::<CanObserver<'static, 64>>()`
against the README estimate.

## Hardware validation plan

EXTERNAL_HARDWARE: an ESP32-S3 board, a 3.3 V CAN transceiver (wiring, termination and bus
ground verified per board) and a bench bus with a synthetic traffic generator owned by the
tester. Configure TWAI in listen-only mode (adapter package, not this crate). Compare
`bus_load_permille` with a reference analyser at 125/250/500 kbit/s. Measure per-frame time of
`observe_frame` for N = 64 at full classic CAN frame rate (about 8 000 frames/s at 1 Mbit/s,
estimate). CAN FD paths need a controller other than TWAI.

## Authored tests

- Unit: ID bounds and display, DLC table (all 16 codes, classic and FD), FNV-1a published
  vector, frame constructors, hand-derived bit lengths (47/55, 111/135, 131/160, FD 30+549,
  163+549, 62) and durations (270 000 ns, 334 500 ns), interval/period/DLC/payload statistics,
  strict tolerance boundary, non-monotonic handling, error thresholds (127/128, 255/256),
  observer table exhaustion with N = 0, bus-load preconditions, state transitions, adapter
  conversions with a mock `embedded_can::Frame`.
- Integration: `tests/observer.rs` end-to-end scenarios, `tests/proptest_no_panic.rs`.
