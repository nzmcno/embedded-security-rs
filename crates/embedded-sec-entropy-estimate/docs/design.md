# Design

Authoritative specification: `../../../specifications/entropy-estimate.md`.

## Problem

Bounded, deterministic entropy statistics over supplied bytes for defensive
triage (padding vs code vs compressed/encrypted-looking regions) on targets
without an FPU or `libm`. **Statistical estimates, not cryptographic
guarantees.**

## Non-goals

Entropy-source certification (SP 800-90B full assessment, AIS 31), randomness
test batteries, p-values, encryption detection, format identification.

## Evidence of gap (links, date checked 2026-12-19)

- `entropy` 0.4.3 (MIT) — https://crates.io/crates/entropy — `f32`, no `no_std` attribute.
- `approx_shannon_entropy` 0.1.1 (Apache-2.0 OR MIT) — https://crates.io/crates/approx_shannon_entropy — `no_std`, `f32` via `micromath`, Shannon only.
- `rune-entropy` 0.4.1 (MIT) — https://crates.io/crates/rune-entropy — needs `alloc` and `std` or `libm`, MSRV 1.88, returns `Vec<f64>`.
- `cleansh-entropy` 0.1.4 (MIT OR Apache-2.0) — https://crates.io/crates/cleansh-entropy — unconditional `extern crate std`, secret-scanner scoring.
- `oxicrypt-entropy` 0.27.0 (Apache-2.0 OR MIT) — https://crates.io/crates/oxicrypt-entropy — an SP 800-90B noise-source pipeline, MSRV 1.95; not a byte-analysis library.

Negative search results are not proof of absence. Decision: CREATE.

## Public API

- `EntropyBits` — Q16.16 newtype; `from_q16`, `from_milli_bits`, `to_q16`,
  `whole_bits`, `to_milli_bits`, `to_f32`, `Display` (4 decimals).
- `ByteHistogram` — `new`, `from_bytes`, `update`, `add`, `reset`, `count`,
  `counts`, `total`, `is_empty`, `distinct`, `most_common`,
  `shannon_entropy`, `chi_square`, `min_entropy_mcv`.
- Free functions `shannon_entropy`, `chi_square`, `min_entropy_mcv` on `&[u8]`.
- `ChiSquare` (`statistic_q16`, `statistic`, `samples`, `DEGREES_OF_FREEDOM`).
- `MinEntropyEstimate` (`most_common`, `max_count`, `samples`, `p_hat_q32`,
  `p_upper_q32`, `point`, `bits_per_byte`).
- `WindowConfig`, `total_windows`, `entropy_profile`, `WindowEntropy`,
  `ProfileSummary`.
- `ClassThresholds`, `EntropyClass`, `classify_regions`, `Region`,
  `RegionSummary`.
- `fixed::{log2_q16, isqrt_u128, FRAC_BITS, ONE_Q16}`.

## Algorithms and precision

See the specification. Summary:

| Quantity | Method | Exactness |
|---|---|---|
| log2 | MSB index + 16 squaring steps on a Q1.31 mantissa | powers of two exact; doubling exact; error estimate < 2^-14 |
| Shannon | `log2 N - Σ c log2 c / N`, `u128` accumulation, clamp 0..=8 | exact for uniform-over-2^k supports; else est. < 2^-12 |
| Chi-square | `256 Σc² / N - N` | exact, floor to Q16.16 |
| MCV | Q32 `p̂`, `isqrt` of Q64 variance, `2576/1000`, `-log2` | floor at each step |

Bias note: plug-in Shannon entropy of `n` samples from a uniform 256-symbol
source is approximately `8 - 255 / (2 n ln 2)` bits (Miller–Madow
correction term), i.e. ≈ 7.28 for n = 256, ≈ 7.82 for n = 1024. Not
corrected; documented so callers choose thresholds accordingly.

## Invariants

No panics; every loop bounded by input or output length; `H ∈ [0, 8]`;
profiles never write past `out.len()` and only compute written windows.

## Resource limits (estimates)

Histogram 2 056 bytes; no heap; no recursion. log2 = 16 iterations of a
64-bit multiply; Shannon = ≤ 256 log2 calls + 256 `u128` multiply-adds.

## Error model

`Error::{EmptyInput, InvalidWindow, InvalidThresholds, Overflow}`;
`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`.

## Dependencies and features

None at runtime. `alloc`/`std` features reserved. A `libm`/`f32` path was
considered and rejected (YAGNI, extra dependency); callers can use
`EntropyBits::to_f32` for display.

## Threat model

Inputs are adversarial byte streams. Arithmetic is checked or saturating;
`u128` bounds products. An adversary can shape the statistics at will
(e.g. make encrypted data look structured by interleaving padding), so results
are hints for a human analyst, never a security decision.

## Open questions

- Re-verify the SP 800-90B §6.3.1 formula text against the publication.
- Whether a Miller–Madow corrected Shannon variant would help triage users.
- Measured stack/cycle cost on ESP32-S3 (Xtensa has a 32×32 multiplier; the
  64-bit squaring loop is emulated with several multiplies).
