# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed. "Validation" here means testing this
source code. It has nothing to do with the NIST entropy source validation program.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo run --example gate_samples
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
```

The library is written for Rust 1.81, but proptest 1.12.0 declares `rust-version = "1.88"`. Run the tests with a newer
toolchain, or select an older proptest 1.x, and check the MSRV with `cargo +1.81 build` only.

## Independent check of the cutoffs

Compare `Config::proportion_cutoff` with the published formula in a statistics package, for example in R:

```r
1 + qbinom(2^-20, 512, 2^-8, lower.tail = FALSE)   # expected 13
# with_strict_proportion_cutoff
2 + qbinom(2^-20, 511, 2^-8, lower.tail = FALSE)   # expected 14
```

Do this for many values of `H` and `alpha`, using arbitrary precision where the tool's own rounding matters.

## Hardware validation plan

1. ESP32-S3: time and stack use of `Config::new` at run time; time per `observe`.
2. A source with real raw samples and an entropy assessment: the false alarm rate over at least 2^30 samples.
3. Fault injection on that source: disconnected input, fixed level, periodic signal. Record which faults are found.
4. `RNG_DATA_REG` with and without an active entropy source. Both are expected to pass, which shows the limit
   described in the README.

## Authored tests

- `src/upward.rs`: normalisation, rounding direction, sums with distant exponents, comparisons, square roots.
- `src/cutoff.rs`: worked examples of SP 800-90B section 4.4.1; all of Table 2; hand-derived cutoffs for `H = 8` and
  `H = 16` at three values of alpha; the minimum of 2; the lowest usable entropy; use in a constant.
  Strict cutoffs by hand for `H = 1`, 8, 16 and 32, and their entropy limit.
- `src/config.rs`: parameter ranges, window selection, start-up length, sample limits.
- `src/monitor.rs`: the two tests alone with small cutoffs and windows.
- `src/error.rs`: messages.
- `tests/monitor.rs`: `C - 1` passes and `C` fails; first and last window position; start-up at samples 1023, 1024 and
  1025; failure on the last start-up sample; latching, restart, failure counter; stuck, biased and alternating
  sources, including alternating bits, which pass; samples that do not fit; `Debug`; configuration in a constant;
  one more occurrence with the strict cutoff.
- `tests/properties.rs`: monitor against a reference on the recorded sequence; batches against single samples; restart
  against a new monitor; stuck sources fail within a window; cutoffs, default
  and strict, against an `f64` calculation; monotonic cutoffs.

There is no fuzz target: the input is a stream of integers without structure, which the property tests cover.

## Static review (independent)

- Reviewer: reviewer-40. Date: 2026-12-23. Reading only; nothing was compiled or executed. Validation remains
  **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`, README, `docs/`, THIRD_PARTY_NOTICES, CHANGELOG
  and the specification; SP 800-90B sections 4.2 to 4.5 and its errata list; UL comment 10; ESP32-S3 TRM v1.8
  chapter 25; ESP-IDF v6.1.1 page on random numbers; proptest 1.12.0 source for the macros and strategies used.
- Definite compile errors found: none. No overflow or panic path found for any accepted configuration.
- Code behaviour: no error found. Both tests, the window sizes and the start-up length match the publication. No getter
  reports a failed or unfinished source as operational.
- By hand: all expected values in `src/upward.rs`, the values for `H = 8`, 16 and 32 and the low entropy limit in
  `src/cutoff.rs`, the sequences in `tests/`, and the error bound of 2^-37. The values of Table 2 were compared with
  the publication, not recomputed.
- Fixed (documentation): the false alarm rate of the proportion test was described as slightly above `alpha`, with
  "choose a larger exponent" as the remedy. For `H = 16` it is 32 times `alpha`, for `H = 32` and `alpha = 2^-40`
  131000 times, and from about `H = 28.5` a larger exponent changes nothing.
- Added: two assertions in `cutoff_is_never_below_two`; the read rate limits of the ESP32-S3 register; the behaviour
  of `observe_all` with iterators that panic or never end; the reason for the tolerance in `tests/properties.rs`.
- Open:
  - Decide whether to use the corrected cutoff formula. The text of section 4.4.2 supports it; footnote 10 and Table 2
    do not. (Now available as an option, see below.)
  - `LICENSE-APACHE` is not the official text of the Apache License 2.0. The same file is in every package. (Replaced
    everywhere by the official text on 2026-12-23.)

## Change after the review (coordinator, 2026-12-23)

`Config::with_strict_proportion_cutoff` was added, with two unit tests, one behaviour test and one property test. The
loop of `cutoff::proportion` moved to `smallest_count`, which takes the number of trials and the lowest result; the power
`p^trials` is now computed for any number of trials instead of powers of two. Not compiled and
not run. Reviewed by reviewer-46, see below.

## Review of later changes (independent)

- Reviewer: reviewer-46. Date: 2026-12-23. Commit: b8b23e19. Reading and calculation by hand only; nothing was compiled
  or run. Validation remains **NOT_RUN**.
- Checked: `smallest_count` returns the smallest `k` with `P(X >= k) <= alpha`; the monitor fails at `count >= C` with the
  first sample counted, so the strict cutoff `k + 1` over `W - 1` trials is right, without an off-by-one error. `W * H = a`
  and `(W - 1) * H = a` cannot occur for accepted inputs, so rounding refuses no usable configuration. The power by
  squaring stays within the error bound in `docs/design.md`. No panic path found.
- Confirmed by hand (Stirling's formula and term ratios):

  | `W` | `H` | `alpha` | Default | Strict |
  |---|---|---|---|---|
  | 1024 | 1 | 2^-20 | 589 | 590 |
  | 512 | 1 | 2^-20 | 311 | 311 |
  | 512 | 2 | 2^-20 | 177 | 178 |
  | 512 | 4 | 2^-20 | 62 | 63 |
  | 512 | 8 | 2^-20, 2^-30, 2^-40 | 13, 16, 19 | 14, 17, 20 |
  | 512 | 16 | 2^-20, 2^-30, 2^-40 | 3, 4, 5 | 4, 5, 6 |
  | 512 | 32 | 2^-20, 2^-40 | 2, 2 | 2, 3 |

  The closest one is 590: `P(1 + Bin(1023) >= 589) = 9.644e-7`, 1.1 % above `alpha`.
- Not confirmed: the Table 2 values for `H` = 0.2, 0.4, 0.6 and 0.8 (binary) and 0.5 (non-binary).
- Added: test `strict_cutoffs_for_one_bit_by_hand`, the first exact strict value for the binary window and for a case
  where both cutoffs are equal above 2.
- Fixed (documentation): `docs/design.md` and the specification gave `C / (W p)` as the factor by which the rate exceeds
  `alpha`. It is the factor over the tail of the published formula, which can lie far below `alpha`: for `H = 16` it is
  384, while the rate is 32 times `alpha`. README, specification and the list of tests now mention the strict cutoff.
- Open: whether the strict cutoff should be the default (`docs/design.md`).
- Compile confidence (estimate, not a compilation result): high.

## Cutoffs recalculated (coordinator, 2026-12-23)

The binomial tails were calculated with 60-digit decimals in a separate Python script that shares no code with this
crate. No crate code was run. The results equal all ten values of SP 800-90B Table 2 and every proportion cutoff that the
unit tests in `src/cutoff.rs` expect, default and strict, including both ends of the usable range. For `H = 32` and
`alpha = 2^-20` the formula alone gives 1; the crate uses at least 2, as documented. The false alarm rates 1.22e-6 and
3.0e-5 in `docs/design.md` were confirmed too. This checks the expected values, not that the code produces them.
