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
