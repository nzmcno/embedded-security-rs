# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example rssi_summary
```

## Hardware validation plan

1. Build for `xtensa-esp32s3-none-elf`; record code size of `RunningStats`
   (software `i128`/`u128` multiply/divide routines are expected to be linked).
2. Measure push and query cycle counts for `RunningStats`,
   `MovingAverage<64>` and `WindowPercentile<64>` on ESP32-S3.
3. Feed recorded-on-device synthetic ADC ramps and compare with a host
   reference implementation in `f64`.

## Authored tests

- `src/math.rs`: isqrt small values, squares and neighbours, `u128::MAX`.
- `src/sample.rs`: exact conversions at type extremes.
- `src/ring.rs`: eviction order, clear, zero capacity.
- `src/running.rs`: empty errors, textbook data set (mean 5, var 4, sd 2,
  sample var 32/7, RMS sqrt 29), single sample, negative rounding, full-scale
  `u32`/`i32`, reset, constant signal.
- `src/crossings.rs`: zero crossings with on-level samples, touching level,
  offset level, invalid thresholds, hysteresis sequence, chatter suppression,
  start in high state.
- `src/moving.rs`: SMA window of four, negative partial window, zero
  capacity; EMA invalid alpha, alpha 0.5, alpha 1.0 tracking extremes,
  constant input.
- `src/histogram.rs`: half-open bins incl. under/overflow, no edges,
  validation errors.
- `src/percentile.rs`: nearest-rank values over 1..=10, sliding eviction,
  duplicates, empty and zero capacity, reset.
- `src/error.rs`: Display for every variant.
- `tests/public_api.rs`: RSSI session (stats, SMA, median, hysteresis), jitter
  from caller timestamps, ADC histogram and crossings, typed errors, event
  contents; proptests: stats never panic and mean within [min, max], SMA and
  percentile within the window range, EMA within the input range, hysteresis
  events alternate.
