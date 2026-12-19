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

## Static review (independent)

Reviewer: reviewer-10, 2026-12-19. Read-only review: nothing was compiled or run.

Checked: every file in `src/`, `tests/` and `examples/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md`. Covered compile issues: const fn bodies, derives on `[i64; N]` with const generic `N`, disjoint field borrows in `Ring::push` and `remove_sorted`, slice/array comparisons in tests, `usize::div_ceil` (1.73) and `u64::abs_diff` (1.60) against MSRV 1.81. Also checked the sealed `Sample` trait (pub trait in a private module, the standard pattern; `i64::from` exists for all six types), overflow paths, panics on input, and the hand-derived test values.

Hand-verified: classic data set (S1 = 24, S2 = 104, variance 4, sd 2, sample variance floor(32/7·65536) = 299593, RMS floor(sqrt(29)·65536) = 352922). Negative means -1/-0.5 and -2. Single sample -7, full-scale i32 mean -1, constant -60. SMA 4.5 and -3.5. Nearest-rank 1..10 (p90 = 9, p91 = 10). Ring and percentile eviction sequences. Crossing and hysteresis event sequences. Edge-histogram bins. Integration RSSI sum -678, SMA -72, median -69, 2 events. Jitter variance floor(8.8·65536) = 576716. ADC bins [1,2,3,2] with 1 crossing.

Overflow paths: `d² < 2^66`, so sums are checked and overflow latches. `div_floor_q16` avoids the `·2^16` product. RMS uses checked arithmetic. The EMA temporary is below 2^65 and its output stays between the old state and the input, so `unwrap_or(0)` is unreachable. The SMA `i128` sum is bounded by `N·2^32`. `Ring` index arithmetic stays below `N`. `copy_within` ranges are guarded by `len < N`.

Fixes made (documentation only; these were definite errors in rounding claims):
- `src/moving.rs` (`Ema` docs), README and `docs/design.md` said the EMA settles "up to 1 Q16 unit below a constant negative-going input". In fact the floor shift converges exactly from above. From below it can stall up to `ceil(65536/alpha_q16) - 1` Q16 units under the input: 65 units for alpha 1000, almost one whole sample unit for alpha 1. The claim is corrected.
- README, `docs/design.md` and the `std_dev_q16` rustdoc said std dev is within 1 Q16 unit of the true value. Std dev is `isqrt(floor(var_q16)·2^16)`, so the variance floor can push it below the exact floor by up to < 2^-8. RMS is an exact floor. The claim is corrected.

Open issues:
- To make std dev an exact floor, compute `isqrt(floor(c·2^32/n²))` directly instead of going through the floored Q16 variance. This changes behaviour, so it was left to the author.
- RAM estimates are low: `RunningStats` is about 80 bytes with 16-byte-aligned `i128` on 64-bit hosts, not ~64. `MovingAverage` overhead is given as "~32 B" in lib.rs and "~40 bytes" in the README. These are estimates only.
