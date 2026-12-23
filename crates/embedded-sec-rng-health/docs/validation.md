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
- `src/config.rs`: parameter ranges, window selection, start-up length, sample limits.
- `src/monitor.rs`: the two tests alone with small cutoffs and windows.
- `src/error.rs`: messages.
- `tests/monitor.rs`: `C - 1` passes and `C` fails; first and last window position; start-up at samples 1023, 1024 and
  1025; failure on the last start-up sample; latching, restart, failure counter; stuck, biased and alternating
  sources, including alternating bits, which pass; samples that do not fit; `Debug`; configuration in a constant.
- `tests/properties.rs`: monitor against a reference on the recorded sequence; batches against single samples; restart
  against a new monitor; stuck sources fail within a window; cutoffs against an `f64` calculation; monotonic cutoffs.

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
`p^trials` is now computed for any number of trials instead of powers of two. Not independently reviewed, not compiled
and not run.
