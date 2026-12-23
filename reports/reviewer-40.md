# reviewer-40 — independent static review of rng-health

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts were run; no
state-changing git commands. Every compile statement is an **estimate**.

Scope: `crates/embedded-sec-rng-health`, `specifications/rng-health.md`, `tasks/rng-health.md`, `reports/agent-39.md`.

## Result

| | Count |
|---|---|
| Definite compile errors | 0 |
| Definite code behaviour errors | 0 |
| Definite documentation errors fixed | 1 important, 4 small |
| Assertions added | 2 (in an existing test) |

Compile confidence (estimate): high.

## Fixed

1. **Understated false alarm rate** (`src/config.rs`, README, `docs/design.md`, specification). The proportion cutoff
   follows NIST's footnote 10, which ignores that the first sample of a window matches itself. The author described the
   effect as 1.22e-6 instead of 9.54e-7 and advised a larger exponent. That is right for `H = 8` only:

   | `H` | `alpha` | `C` | Rate per window | Rate / `alpha` |
   |---|---|---|---|---|
   | 8 | 2^-20 | 13 | 1.2e-6 | 1.3 |
   | 16 | 2^-20 | 3 | 3.0e-5 | 32 |
   | 32 | 2^-40 | 2 | 1.2e-7 | 131000 |

   From about `H = 28.5` the cutoff is 2 for every accepted exponent, so the advice does nothing. At 500 000 samples per
   second, `H = 32` gives a false alarm about every 2.4 hours, whatever the exponent. Now stated in all four places.
   `cutoff_is_never_below_two` pins the limit (28 500 gives 2, 28 498 gives 3, both for `alpha = 2^-40`).
2. "The formula NIST published" now says footnote 10: the text of section 4.4.2 asks for `Pr(B >= C) <= alpha` with `B`
   starting at 1, which the footnote does not ensure.
3. README: packed bits are rejected only at the first value above 1, and only with width 1.
4. README, specification: TRM section 25.3 advises reading `RNG_DATA_REG` at no more than 500 kHz (SAR ADC) or 5 MHz
   (high-speed ADC), and the radio must not be in a sleep mode. Both were missing.
5. Specification: UL's table is not used as a test expectation, although the text said so.

Also added: documentation of `observe_all` for iterators that panic, drop samples or never end; that `failure_count`
also collects false alarms; the reason for the 1e-8 tolerance in `tests/properties.rs`.

## Checked and found correct

- **Publication.** Both procedures, windows 1024 and 512, 1024 start-up samples, on-demand test by restart, recommended
  range 2^-20 to 2^-40, repetition formula, all ten Table 2 values as quoted. NIST's errata list (2025-05-29) has two
  entries, sections 5.2.4 and 6.3.1; none concerns health tests. The author did not mention the list; now cited.
- **`src/upward.rs`.** Every operation is an upper bound. Shifts stay within 0..=64, sums below 2^127 + 2^64, exponents
  far inside `i32`. `one_minus` is called only with 2^-32 <= p < 1.
- **`src/cutoff.rs`.** The square root chain stays below 2^64. The loop ends at 2 or at the smallest `C` whose computed
  tail is at most `alpha`. `W * H = a` cannot occur, so rounding cannot refuse a usable configuration. I derived the
  error bound again: about 2^-38, so 2^-37 holds.
- **Const evaluation.** All functions used are const in Rust 1.81 (`div_ceil` since 1.73). The number of steps is far
  below the limit of the lint for long const evaluation, by estimate.
- **`src/monitor.rs`.** Run, window and start-up boundaries are right. A failure is stored before it is returned. No
  getter, `observe_all` or `Debug` shows a failed or unfinished source as operational. Counters saturate safely.
- **Tests.** Sequences traced; values for `H = 8`, 16, 32 and the low entropy limit recomputed. Table 2 was compared
  with the publication, not recomputed. The monitor reference works on the recorded sequence and shares only the
  cutoffs with the library; those have a separate `f64` reference.
- **ESP32-S3.** The statements agree with TRM v1.8 chapter 25 and the ESP-IDF v6.1.1 page. The ESP32-S31 statement
  agrees with esp-hal 1.3.0 (`soc/esp32s31/trng.rs`).

## Licence of the dev dependency

proptest 1.12.0: `Cargo.toml` says `MIT OR Apache-2.0`. `LICENSE-MIT` is an MIT text (2016 FullContact, Inc);
`LICENSE-APACHE` equals the official text. The registry entry can be closed for proptest itself. Its own dependencies
were not inspected.

## Open

1. **Decision needed: use the corrected cutoff `2 + CRITBINOM(W - 1, 2^-H, 1 - alpha)`?** It keeps `alpha` as a bound,
   matches the text of section 4.4.2 and is what jitterentropy uses. It costs at most one count of sensitivity but no
   longer reproduces Table 2. I recommend it, at least as an option. Not changed, because the specification chose the
   other form on purpose.
2. **`LICENSE-APACHE` is not the Apache License 2.0.** Several clauses are reworded or shortened (definitions of Work and
   Contribution, sections 3, 4, 8 and 9) and the appendix is missing. The same file (SHA-1 `3875a83c...`) is in the
   repository root and in all 74 packages that had a licence file when I looked. Replace it everywhere with
   https://www.apache.org/licenses/LICENSE-2.0.txt before any release. Not changed, because it concerns all packages.
3. The comparison table of other crates in the specification was not checked, except the esp-hal row.
4. Entropy set too high or too low, and wide samples made of packed bits, cannot be detected; documented.
