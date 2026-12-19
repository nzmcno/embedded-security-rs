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
cargo run --example region_triage
```

## Hardware validation plan

1. Build for `xtensa-esp32s3-none-elf`; record `.text` size and the stack
   high-water mark of `entropy_profile` with a 1 KiB window.
2. Measure cycles for `shannon_entropy` over 4 KiB on ESP32-S3 (no FPU use
   expected; verify no soft-float symbols are linked).
3. Cross-check results against a host float implementation on synthetic and
   random inputs; confirm the documented error bound (< 2^-12 bits).

## Authored tests

- `src/fixed.rs`: log2 of zero/powers of two/doubling/known values/monotonic,
  isqrt small values, perfect squares and neighbours, `u128::MAX`.
- `src/bits.rs`: constants, milli-bit conversions, saturation, Display.
- `src/histogram.rs`: empty, streaming equals one-shot, ties, remove
  saturation, reset, all values.
- `src/estimators.rs`: empty errors; exact Shannon known answers (0, 8, 1, 2);
  tolerance cases (0.8113, 1.8464); chi-square exact cases; MCV exact and
  tolerance cases including the bound saturating at 1.
- `src/profile.rs`: invalid config, window counts, short/empty input, empty
  output, incremental equals from-scratch, truncation, thresholds, region merge
  and truncation.
- `src/error.rs`: Display for every variant.
- `tests/public_api.rs`: known answers, errors, streaming, synthetic image
  profile/regions, proptests (never panics, bounds, MCV ≤ Shannon, profile
  output bounds).
