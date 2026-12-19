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
cargo run --example analyze_capture
cd fuzz && cargo +nightly fuzz run analyze_train -- -max_total_time=300
```

## Hardware validation plan

1. ESP32-S3 + demodulating receiver (e.g. a 38 kHz TSOP-style module) on a GPIO routed to the
   RMT RX channel; adapter (outside this crate) converts RMT items to `(level, µs)` and inverts
   the active-low output.
2. Capture remotes the operator owns for NEC, RC-5 and SIRC; compare `identify` results with
   the remote's documentation. Do not commit captures; record only summary numbers.
3. Measure stack use of `analyze::<8>` and `identify` (expected < 1 KiB, unmeasured).
4. Characterise receiver mark stretching; tune `Tolerance` and the glitch threshold.

## Authored tests

- Unit tests in every module (`src/**`): views, deglitch, tolerance boundaries, statistics,
  clustering capacity and unit fit, frame segmentation, each decoder, identification caps.
- `tests/protocols.rs`: SB-Projects example values for NEC (0x59/0x16), RC-5 (5/0x35) and
  SIRC (1/19) as literal hand-derived layouts; jitter, broken pulse index, failed NEC
  command check, extended NEC, glitch merge, cross-rejection, whole-capture segmentation.
- `tests/analysis.rs`: capture summary, unit estimate, glitch exclusion, capacity, extremes.
- `tests/properties.rs` (proptest): never panics on arbitrary trains/configs; NEC/RC-5/SIRC
  round trips of test layouts under ±15 % jitter.
- `fuzz/fuzz_targets/analyze_train.rs`.
