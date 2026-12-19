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

## Static review (independent)

Reviewer: reviewer-10, 2026-12-19. Read-only review: nothing was compiled or run.

Checked: every file in `src/`, `tests/` and `examples/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md`. Covered compile issues (imports, integer widths, const fn bodies, derives that tests need, `#[non_exhaustive]` structs used from `tests/`, `&[]` coercions, let-else and `array::from_fn` against MSRV 1.81), panics on input, the API standard and whether the tests' expected values hold.

Hand-verified:
- `log2_q16`: the mantissa stays in `[2^31, 2^32)`, so `m * m < 2^64` and nothing overflows. Powers of two are exact. `log2(2x) - log2(x)` is exactly `1 << 16`, because the right shift makes `(2x) >> (k+1) == x >> k`. The function is monotone. `u64::MAX` gives `63 << 16 | 0xFFFF`.
- `isqrt_u128` is the standard base-4 digit-by-digit method and cannot overflow.
- Shannon: 256 symbols once each → exactly 8.0. Each symbol 3 times → exactly 8.0. Two equiprobable symbols (k = 3) → exactly 1.0. `[1,2,3,4] x2` → exactly 2.0. `(1/4, 3/4)`: computed 131072 - floor(3·L3/4) = 53168 (true 53167.9). Counts 1..4: computed 217705 - 96697 = 121008 (true 121008.4).
- Chi-square: uniform → 0; `[0; 1000]` → 255000; `[42]` → 255; `[1,2,1,2]` → 508. All exact.
- MCV against SP 800-90B §6.3.1 (`p̂ = max/L`, `p_u = min(1, p̂ + 2.576·sqrt(p̂(1−p̂)/(L−1)))`, `H = −log2 p_u`). The formula matches. Each value once: var_q64 = 2^48, sd = 2^24, delta = 43218108, p_u = 59995324. `−log2(3.576/256)` = 6.16165 → 403810 Q16, which matches the test. `[0,1]` saturates p_u at 1 → 0 bits. Constant input → 0 bits.
- Profile window counts (9/4/4 → 3, 8/4/2 → 3, 20/4/10 → 3, 300/64/16 → 16 with tail at 236). The synthetic image gives exact 0 / 4 / 8 bit windows and 3 regions.

Fixes made: none needed. No definite errors found.

Open issues (minor, not errors):
- Every rounding step in the MCV bound (floor of `p̂`, floor of `isqrt`, floor of `·2576/1000`, truncated `log2`) lowers `p_u`. That makes `bits_per_byte` up to a few Q16 units higher than the exact value, i.e. very slightly less conservative than the real-number formula. Consider rounding `p_u` up if strict conservativeness matters.
- The log2 error bound (< 2^-14) is an estimate, not a proof. The tests' 66-unit (0.001 bit) and 8-unit tolerances are generous compared with the expected ≤ 3-unit error.

## Follow-up (coordinator)

- MCV `p_u` now rounds up at every fixed-point step (reviewer-10 open item);
  `mcv_each_value_once` expectation updated to 59995325 with the derivation
  inline; tests `mcv_bound_rounds_up` and `isqrt_ceil_values` added. Hand
  values were cross-checked with integer arithmetic only. Not compiled, not
  run. Validation: NOT_RUN.
