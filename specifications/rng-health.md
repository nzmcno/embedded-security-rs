# Specification: embedded-sec-rng-health

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-39 |

> This is an implementation of published tests that nobody has run. It is not validated against, certified
> for or compliant with NIST SP 800-90B, and using it does not make an entropy source compliant.

## Problem

Firmware that reads a physical noise source should notice when the source gets stuck or loses most of its
entropy, before keys are made from it. NIST SP 800-90B (January 2018) defines two small streaming tests for
this (section 4.4) and rules for start-up and failure handling (section 4.3). `embedded-sec-entropy-estimate`
gives offline estimates only and runs no health tests.

## Non-goals

- No entropy estimation or assessment. The min-entropy `H` is an input.
- No conditioner, DRBG, seed handling or other cryptographic primitive.
- No access to hardware; the caller reads the samples.
- No developer-defined tests (section 4.5), no separate cutoffs for intermittent and persistent failures, and
  not the optional `W - B >= C` check for binary sources (section 4.4.2).
- No reduction of large alphabets (section 6.4).

## Evidence of gap

Checked 2026-12-23. crates.io API queries: `health test`, `sp800-90b`, `sp 800-90b`, `repetition count test`,
`adaptive proportion`, `entropy source`, `jitter entropy`, `trng`, `noise source`, `rng health`,
`health tests entropy`. GitHub repository search: `800-90B`, `"adaptive proportion"` (language Rust). A negative
search is not proof of absence. The published source of each listed version was read, except where noted.
MSRV and licence come from `Cargo.toml` or the crates.io API.

| Crate | Version | Health tests | Why it does not fit | License |
|---|---|---|---|---|
| [littlecore-rng](https://crates.io/crates/littlecore-rng) | 0.1.0 | Public RCT and APT, `no_std` | Closest match. Alpha fixed at 2^-20, APT cutoff left to the caller, `u8` samples, no latch in the public tests, start-up and latch only inside its DRBG type; derived `Debug` prints samples; needs `hmac`, `sha2`, `zeroize`; MSRV 1.99 | MIT OR Apache-2.0 |
| [oxicrypt-entropy](https://crates.io/crates/oxicrypt-entropy) | 0.28.0 | Public latching monitor, `no_std` | APT cutoffs for alpha 2^-20 and 2^-30 only, on five entropy steps per alphabet; `u8` samples; start-up only inside its conditioning pipeline; derived `Debug` prints samples; part of a crypto module; MSRV 1.95 | Apache-2.0 OR MIT |
| [caprand](https://crates.io/crates/caprand) | 0.3.1 | Public RCT and APT, `no_std` | Counts from 0 instead of 1 in the APT, no latch, no start-up, logs the failing sample | 0BSD |
| [scytale](https://crates.io/crates/scytale) | 0.11.1 | RCT and APT with latch | `pub(crate)`, fixed at 16-bit samples, 8 bits of entropy, alpha 2^-40; MSRV 1.88 | BSD-2-Clause |
| [jitterentropy-rs](https://crates.io/crates/jitterentropy-rs) | 0.1.1 | Tests on timer deltas | Own window logic with fixed cutoffs for its jitter source; MSRV 1.82 | BSD-3-Clause OR GPL-2.0-or-later |
| [jitterentropy-sys](https://crates.io/crates/jitterentropy-sys), [rand_jitterentropy](https://crates.io/crates/rand_jitterentropy) | 0.1.0, 0.3.1 | Inside the bundled C library | C bindings; tests are not separately usable | BSD-3-Clause, MIT |
| [rand_jitter](https://crates.io/crates/rand_jitter) | 0.6.1 | Stuck test for its own timer | No RCT or APT | MIT OR Apache-2.0 |
| [smallrand](https://crates.io/crates/smallrand) | 1.1.0 | Private RCT and APT | `std` only, 8 bits per byte assumed | MIT-0 |
| [camera-entropy](https://crates.io/crates/camera-entropy) | 0.1.0 | Cutoffs and tests for a camera | `std` and `f64` | Apache-2.0 |
| [saorsa-pqc](https://crates.io/crates/saorsa-pqc) | 0.5.3 | Checks inside its RNG | Not usable separately | MIT OR Apache-2.0 |
| [esp-hal](https://crates.io/crates/esp-hal) | 1.3.0 | None in software. On the ESP32-S31 it configures hardware health tests (`src/soc/esp32s31/trng.rs`) | `Trng` tracks whether an entropy source is enabled; it does not test samples. No such setup for the ESP32-S3 | MIT OR Apache-2.0 |

`jitterentropy` is not a crate name on crates.io. `lib-unknown-seed`, `lib-unknown-rand`, `lib-q-random`,
`openentropy-core`, `quantaegis-core`, `oxicrypto-rand` and `qcicada` were searched for the test names; none
offers a separate implementation.

Decision **CREATE**. The gap: a dependency-free monitor for MSRV 1.81 that takes samples of 1 to 32 bits,
computes both cutoffs for any entropy and any alpha from 2^-20 to 2^-40 without floating point, and enforces
start-up and latching itself. The sources above were read for comparison only; no code was taken.

### Primary sources

- NIST SP 800-90B, January 2018, sections 4.2 to 4.5, <https://doi.org/10.6028/NIST.SP.800-90B>.
- NIST, SP 800-90B errata (potential updates), 2025-05-29: two entries, sections 5.2.4 and 6.3.1, none for section 4,
  <https://csrc.nist.gov/files/pubs/sp/800/90/b/final/docs/sp800-90b_errata_potential_updates.pdf>.
- J. E. Hill (UL), "NIST Special Publication 800-90B Comments", revision 1.9, December 2019, comments 9 and 10,
  <http://www.untruth.org/~josh/sp80090b/UL%20SP800-90B-final%20comments%20v1.9%2020191212.pdf>. Third-party
  comments, not a NIST document.
- Espressif, ESP-IDF Programming Guide v6.1.1 for ESP32-S3, "Random Number Generation",
  <https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/random.html>.
- Espressif, ESP32-S3 Technical Reference Manual v1.8, chapter 25,
  <https://www.espressif.com/sites/default/files/documentation/esp32-s3_technical_reference_manual_en.pdf>.

## Public API (sketch)

```rust,ignore
pub struct MinEntropy;      // from_millibits(1..=32000) -> Result; per sample
pub struct FalseAlarmRate;  // from_exponent(20..=40) -> Result; alpha = 2^-exponent

pub struct Config;          // new(sample_bits 1..=32, MinEntropy, FalseAlarmRate) -> Result, const fn
                            // with_startup_samples(n >= 1024) -> Result
                            // with_strict_proportion_cutoff() -> Result
                            // window, repetition_cutoff, proportion_cutoff, startup_samples, ...

pub struct HealthMonitor;   // new(Config)
                            // observe(u32), observe_all(iter), readiness() -> Result<Readiness, Failure>
                            // is_operational(), restart(), failure_count(), config()
pub enum Readiness { StartingUp { remaining: u32 }, Operational }
pub enum Failure { RepetitionCount, AdaptiveProportion, SampleOutOfRange }
pub enum Error { … }        // configuration errors
```

## Input/output formats

A sample is one digitised output of the noise source in the low `sample_bits` bits of a `u32`. Samples are fed
one by one, in order, without gaps. `sample_bits == 1` means binary (window 1024); anything else is non-binary
(window 512). A source with only two distinct outputs is binary however it encodes them, so the caller maps
them to 0 and 1.

## Cutoffs

`H = h / 1000` bits, `alpha = 2^-a`, all inputs integers.

**Repetition count** (section 4.4.1): `C = 1 + ceil(a / H) = 1 + ceil(1000 a / h)`, exact.

**Adaptive proportion** (section 4.4.2, footnote 10): the smallest `C` with `P(X >= C) <= alpha` for
`X ~ Binomial(W, 2^-H)`, but at least 2. It is computed, not tabulated:

1. `p = 2^-H`. The integer part of `H` is an exponent. The fractional part is expanded into 48 binary digits,
   truncated, and `p` is the product of the factors `2^-(2^-i)` for its set digits. Each factor is the square
   root of the previous one, starting from `2^-1`, so no table is needed.
2. `P(X = W) = p^W` by repeated squaring, then downwards
   `P(X = k-1) = P(X = k) * k / (W - k + 1) * (1 - p) / p`, summed until the sum exceeds `alpha`.
3. Numbers have a 64-bit mantissa and a binary exponent. **Every step rounds up.**

Because the tail grows with `p`, the computed tail is never below the exact one. The computed `C` is therefore
never below the exact one: a rounding error could only avoid false alarms and delay detection by one count.
The relative error of the tail is below 2^-37 (derivation in `docs/design.md`), so `C` differs from the exact
value only if the exact tail lies within that distance of `alpha`.

`C >= 2` is needed because the counter starts at 1: for large `H` the formula gives 1, which every window
would fail.

If even `P(X = W)` exceeds `alpha` (`W * H < a`), no usable cutoff exists and the configuration is refused.

**Known problem of the published formula.** The first sample of a window always matches itself, so the counter
is `1 + Binomial(W - 1, p)`. UL comment 10b points this out and gives `C = 2 + CRITBINOM(W - 1, 2^-H, 1 - alpha)`,
which is equal or one higher. This crate uses the formula of NIST's footnote 10, which reproduces Table 2. The text
of section 4.4.2 asks for `Pr(B >= C) <= alpha` for the actual counter `B`, which the footnote does not ensure. NIST's
errata list (2025-05-29) does not mention this. The error is on the side of detection, but the false alarm rate per
window can exceed `alpha`, in the worst case by a factor of roughly `C / (W * 2^-H)`:

- `H = 8`, `alpha = 2^-20`: 1.22e-6 instead of 9.54e-7.
- `H = 16`, `alpha = 2^-20`: 3.0e-5, 32 times `alpha`.
- `H = 32`, `alpha = 2^-40`: 1.2e-7, 131000 times `alpha`.

A larger exponent helps only while it raises `C`. From about `H = 28.5`, `C = 2` for every accepted exponent.

`Config::with_strict_proportion_cutoff` replaces the cutoff by the smallest `C >= 2` with
`P(1 + Binomial(W - 1, 2^-H) >= C) <= alpha`. It is equal or one higher, keeps `alpha` as a bound and does not
reproduce Table 2. If `(W - 1) * H < a`, it is refused as `EntropyTooLow`.

## Invariants

- **Nothing looks healthy too early.** `Operational` and `is_operational() == true` occur only after at least
  1024 consecutive samples passed since construction or restart, and while no failure is latched.
- **Failure is latched.** The first failure is kept and returned by every call until `restart`. `restart`
  always returns to start-up. `failure_count` survives it, so endless restarting is visible.
- **Every sample is tested**, during start-up and after it; windows and runs continue across that boundary.
- **A stuck source fails within the first window**, because `C <= W <= 1024` for the adaptive proportion test.
- A sample outside the configured width is a latched failure. It means packed bits, a wrong width or a broken
  driver.
- `HealthMonitor` is neither `Clone` nor `Copy`; a copy would miss later failures.

## Resource limits

Estimates, not measurements. `HealthMonitor` 60 bytes. `observe` is O(1) without multiplication or
division. `Config::new` does about 3000 64x64-bit multiplications and up to 1024 steps with 128-bit divisions;
it is a `const fn`, so a firmware can evaluate it at compile time.

## Error model

`Error` (configuration): `InvalidSampleWidth`, `InvalidMinEntropy`, `InvalidFalseAlarmRate`, `EntropyTooLow`,
`StartupTooShort`. `Failure` (run time) as above. Both are `Copy`, `#[non_exhaustive]` and implement
`core::error::Error`. Neither contains a sample.

## Dependencies / features

No runtime dependencies. `alloc` and `std` are reserved. Dev: `proptest = "1"`.

## Licensing rationale

Independently authored from the NIST publication (US government work), `MIT OR Apache-2.0`. The cutoff table of
NIST is used as test expectation.

## Threat model

- Hostile or broken sources: any `u32` sequence is handled without panics, in constant memory.
- An attacker who controls the source can pass both tests with predictable data, such as a counter. The tests
  detect gross failures only.
- Samples may become key material. Two samples are kept (the last one and the window reference) because the
  tests need them. They are overwritten with ordinary writes on failure and on restart. They are **not** wiped
  on drop, and an ordinary write is not a guaranteed wipe. `Debug` prints neither samples nor how often they
  occurred.
- `observe` is not constant time: it branches on whether samples are equal.

## ESP32 family

The tests are meant for raw noise samples (section 4.3, requirement 6), not for conditioned or DRBG output.
On the ESP32-S3 the ADC and clock noise is fed through XOR gates into a random number generator, and
`RNG_DATA_REG` is the output of that generator (TRM v1.8, section 25.3, figure 25.3-1). It is the only register
listed in the chapter (section 25.5), so the chapter offers no raw noise samples.

- **Can show:** a register that is stuck, a driver that returns constants, or heavy repetition.
- **Cannot show:** whether a noise source is active. Without one, Espressif calls the output pseudo-random only,
  and pseudo-random output is expected to pass both tests. Espressif reports that output with only the secondary
  entropy source passed the Dieharder suite.

Whether an entropy source is enabled has to be ensured separately (Wi-Fi or Bluetooth active and not in a sleep mode,
or the SAR ADC source, `TrngSource` in esp-hal). So has the read rate: TRM section 25.3 advises at most 500 kHz with
the SAR ADC and 5 MHz with the high-speed ADC. Espressif's cited documents give no SP 800-90B min-entropy for the
register.

Other chips differ. On the ESP32-S31, esp-hal 1.3.0 sets registers for repetition and adaptive cutoffs and a start-up
test of 1024 samples, so that chip appears to test its noise in hardware. Its reference manual was not read. Hardware
tests close to the noise source are preferable to testing the output register in software.

## Synthetic examples

`H = 8`, `alpha = 2^-20`, 8-bit samples: `C = 4` for repetition, `C = 13` for proportion.
`7 7 7 9` passes, `7 7 7 7` fails at the fourth sample.

## Acceptance cases

- Repetition cutoffs from the formula and the worked examples of section 4.4.1 (11 and 6).
- Proportion cutoffs: all ten values of SP 800-90B Table 2, hand-derived values for `H = 8` and `H = 16`, both
  ends of the usable range, agreement with an independent `f64` calculation.
- Strict proportion cutoffs: hand-derived values for `H = 1`, 8, 16 and 32, equal to the default or one higher, refusal
  just below the usable range, agreement with the `f64` calculation.
- `C - 1` passes and `C` fails, for both tests; window wrap; count at the last window position.
- Start-up: sample 1023, 1024 and 1025; failure at sample 1024; longer start-up; restart in the middle.
- Latching, restart, failure counter, out-of-range samples, `Debug` redaction.
- Stuck-at, bias, alternating patterns, including one the tests cannot detect.
- Property tests against a reference that works on the whole recorded sequence.

## Validation status

NOT_RUN. Nothing has been compiled or executed.
