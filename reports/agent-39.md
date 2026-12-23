# Report agent-39 — rng-health

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratch directory.

## Decision

| Capability | Decision | Output |
|---|---|---|
| rng-health (P2) | CREATE `embedded-sec-rng-health` | crate, `specifications/rng-health.md`, `tasks/rng-health.md` |

## Sources read

- NIST SP 800-90B, January 2018, printed pages 20 to 30 only. Test procedures, cutoff formulas and Table 2 were taken
  from there.
- UL comments on SP 800-90B, revision 1.9, pages 1 to 10.
- ESP32-S3 TRM v1.8, pages 920 and 921 (chapter 25); ESP-IDF v6.1.1 page on random number generation.
- Published source of the crates in the specification's table, for the parts that concern health tests. For
  `lib-unknown-*`, `lib-q-random`, `openentropy-core`, `quantaegis-core`, `oxicrypto-rand` and `qcicada` only a text
  search was done.
- Rust 1.81.0 documentation of `u128` (`div_ceil` is const since 1.73; `isqrt` is unstable, so not used).

## Main choices

1. **Cutoffs are computed, not tabulated.** A 64-bit mantissa with a binary exponent, every step rounded up. This covers
   every entropy value in thousandths of a bit and every alpha from 2^-20 to 2^-40. Rounding can only raise a cutoff.
2. **The published APT formula is used although it is slightly wrong.** It ignores that the first sample of a window
   matches itself, so the false alarm rate can exceed alpha (1.22e-6 instead of 9.54e-7 for H = 8, alpha = 2^-20). The
   corrected cutoff is equal or one higher. The deviation is documented in the API, README and design.
3. **Minimum cutoff 2.** For large H the formula gives 1, which every window would fail.
4. **Unusable configurations are refused.** If a window of identical samples is more likely than alpha, the test could
   never fail.
5. **Samples that do not fit are a latched failure**, which catches packed bits passed as single bits.
6. **The monitor cannot be cloned**, and a failure counter survives `restart`.

## Static self-review

Every file was re-read for types, borrows, const-fn restrictions, exhaustive matches, inference and MSRV 1.81. Test
expectations were derived by hand and traced through the code. Changed on the way:

- `tests/properties.rs`: the reference computed factorials again for every term (quadratic); now a table. Literal types
  were made explicit.
- `tests/monitor.rs`: a shift of two untyped literals was replaced.
- `src/cutoff.rs`: a comment overstated how fast the binomial terms shrink.
- `docs/design.md`: the bound on `1 - p` was rounded in the wrong direction.
- `specifications/rng-health.md`: the row for esp-hal said "None". A search of the source showed that it configures
  hardware health tests on the ESP32-S31. Row, ESP32 section and README corrected.
- `README.md`, `src/lib.rs`: "any deterministic generator passes" was too strong; now "can pass".
- `docs/validation.md`: proptest 1.12.0 declares Rust 1.88, above the MSRV of the library; noted with a way around it.

## Unresolved issues and assumptions

- Nothing compiled. Most likely trouble spots: `prop_oneof!` over tuple strategies and the inferred type of an empty array
  passed to `observe_all`.
- The error bound 2^-37 is a hand estimate. The authored tests compare cutoffs with Table 2, with hand-derived values and
  with an `f64` calculation; none has run.
- The minimum entropy of the ESP32-S3 RNG register is unknown, and the cited chapter documents no raw noise output. On
  that chip the crate can only notice a dead register or a broken driver.
- The ESP32-S31 appears to have hardware health tests (seen in esp-hal 1.3.0 source, reference manual not read). An
  adapter reading their result would be a separate capability.
- The two retained samples are not wiped on drop.
- The tests cannot be built on Rust 1.81 with proptest 1.12.0.
- Sizes and operation counts are estimates.
- Licences come from `Cargo.toml` files and crates.io metadata; licence files were not opened.
