# embedded-sec-rng-health

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Streaming health tests for the raw samples of a physical noise source, after NIST SP 800-90B (January 2018),
sections 4.3 and 4.4. Firmware uses them to notice that a source is stuck or badly degraded before keys are
made from it.

**This is not a validated or compliant implementation.** It implements published tests, and nobody has run it.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Runtime dependencies | none |
| MSRV | 1.81 |

- Repetition count test and adaptive proportion test on every sample, 1 to 32 bits wide.
- Cutoffs computed with integers from the assessed min-entropy and a false alarm rate of 2^-20 to 2^-40.
- Start-up phase of at least 1024 consecutive samples before the source counts as operational.
- The first failure is latched until an explicit `restart()`; a failure counter survives the restart.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API change today |
| `std` | no | implies `alloc`; reserved; no API change today |

## Example

```rust,ignore
use embedded_sec_rng_health::{Config, FalseAlarmRate, HealthMonitor, MinEntropy, Readiness};

let config = Config::new(
    8,                                    // sample width in bits; 1 means binary
    MinEntropy::from_millibits(4500)?,    // from an assessment of the raw source
    FalseAlarmRate::from_exponent(30)?,   // alpha = 2^-30
)?;
let mut monitor = HealthMonitor::new(config);

match monitor.observe(raw_sample) {
    Ok(Readiness::Operational) => { /* the sample may go to the conditioner */ }
    Ok(Readiness::StartingUp { .. }) => { /* withhold or discard it */ }
    Err(failure) => { /* discard it, stop producing output, report the failure */ }
}
```

See `examples/gate_samples.rs`. All of `Config` is `const fn`, so the cutoffs can be computed at compile time.

## How to use it correctly

- **Raw samples only.** Test before any conditioning. Conditioned or DRBG output looks random even if the source
  is dead.
- **Every sample, in order.** After lost samples call `restart()`.
- **Bring your own entropy assessment.** `MinEntropy` is an input that this crate cannot check. Round it down.
- **A source with two distinct outputs is binary.** Map them to 0 and 1 and use a width of 1. Packed bits then fail
  as `SampleOutOfRange` at the first value above 1. With a larger width they are accepted, and nothing warns you.
- **Limit restarts** with `failure_count()`. SP 800-90B section 4.3 requires that a source with a persistent
  failure produces no output. The counter covers the lifetime of the monitor, so false alarms add up in it too.

## ESP32 RNG register

On the ESP32-S3, ADC and clock noise is fed into a random number generator, and `RNG_DATA_REG` returns the output
of that generator ([TRM v1.8](https://www.espressif.com/sites/default/files/documentation/esp32-s3_technical_reference_manual_en.pdf),
section 25.3). These are not raw noise samples.

- The tests **can** notice a stuck register, a driver that returns constants, or heavy repetition.
- They **cannot** tell whether a noise source is enabled. Without one the output is
  [pseudo-random only](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/random.html),
  and pseudo-random output is expected to pass.

Make sure separately that Wi-Fi or Bluetooth is active (not in a sleep mode) or that the SAR ADC entropy source is
enabled. Reading too fast lowers the entropy: the TRM advises at most 500 kHz with the SAR ADC and 5 MHz with the
high-speed ADC. The tests do not check either condition. The cited documents give no min-entropy per word, so any
`MinEntropy` for this register is an assumption. Newer chips may have health tests in hardware (esp-hal 1.3.0
configures some on the ESP32-S31); prefer those where they exist.

## Cutoffs and rounding

- Repetition: `1 + ceil(a / H)` for `alpha = 2^-a`, exact.
- Proportion: the smallest `C >= 2` with `P(X >= C) <= alpha`, `X ~ Binomial(W, 2^-H)`, with `W = 1024` for binary
  and 512 for other sources. This is the spreadsheet formula in NIST's footnote 10. The authored tests expect all ten
  values of its Table 2.
- The probability is rounded up at every step. If that ever changes a cutoff, it raises it, which favours a missed
  failure over a false alarm. The estimated relative error is below 2^-37.
- **`alpha` is not a strict bound for the proportion test.** The formula ignores that the first sample of a window
  always matches itself. This favours detection but causes more false alarms, many more for large `H`: 1.2e-6 per
  window instead of 9.5e-7 for `H = 8`, `alpha = 2^-20`; 3.0e-5 for `H = 16`, `alpha = 2^-20`; 1.2e-7 instead of
  9.1e-13 for `H = 32`, `alpha = 2^-40`. From about `H = 28.5` a larger exponent does not help, because the cutoff is
  2 for all of them. Details in `docs/design.md`.
- **`with_strict_proportion_cutoff()` keeps the rate at or below `alpha`.** It counts the first sample and gives the
  same cutoff or one more. Use it for samples with about 12 bits of entropy or more. It no longer matches Table 2.

## Resource use (estimates, not measurements)

- `HealthMonitor`: 60 bytes. No heap, no buffers.
- `observe`: a few comparisons and additions, independent of the window length.
- `Config::new`: about 3000 wide multiplications and up to 1024 steps with 128-bit divisions. Compute it at compile
  time if start-up time matters.
- `Config::with_strict_proportion_cutoff`: computes the proportion cutoff a second time, at about the same cost.

## Limitations and unsupported cases

- The tests detect gross failures only. A counter, alternating bits (at one bit of entropy per sample) or the output
  of a deterministic generator can pass.
- Near the lowest accepted entropy the cutoffs approach the window length, and only a nearly stuck source fails.
- The cutoffs assume independent samples, like the publication.
- No entropy estimation, developer-defined tests, separate intermittent and persistent cutoffs, or the optional
  second check for binary sources (section 4.4.2).
- Two samples are kept in memory. They are overwritten on failure and restart, but not wiped on drop.
- `observe` is not constant time: it branches on whether samples are equal.

## Reused crates vs. new code

All code is new. `littlecore-rng`, `oxicrypt-entropy`, `caprand`, `scytale`, `jitterentropy-rs`, `rand_jitter`,
`smallrand`, `camera-entropy` and `esp-hal` were compared; see `docs/design.md`. For offline entropy estimates see
`embedded-sec-entropy-estimate`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
