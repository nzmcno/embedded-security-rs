# Specification: embedded-sec-entropy-estimate

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (code authored afterwards, see `tasks/entropy-estimate.md`) |
| Validation | NOT_RUN |
| Owner | agent-14 |

> **Statistical estimates, not cryptographic guarantees.** Every number this
> package produces describes the *supplied sample* of bytes. A high value does
> not prove data is encrypted, random or secure, and a low value does not prove
> it is plaintext. Nothing here qualifies an entropy source for use in a
> cryptographic RNG; that needs a full NIST SP 800-90B (or AIS 31) assessment
> of the *noise source*, not of output bytes.

## Problem

Defensive firmware and artifact triage on small devices wants quick, bounded
answers to "does this region look like padding, code/text, or compressed /
encrypted data?" and "how skewed is this byte distribution?". Existing Rust
crates compute Shannon entropy with `f32`/`f64` and usually `std` or `alloc`.
On Xtensa/RISC-V/Cortex-M targets without an FPU (or where `libm` is
undesirable) a deterministic integer implementation with documented error is
preferable.

## Non-goals

- Certifying entropy sources (SP 800-90B full test suite, restart tests,
  non-IID estimators, health tests).
- Randomness test batteries (Dieharder, TestU01, NIST SP 800-22).
- p-values for the chi-square statistic (needs the incomplete gamma function).
- Compression-based estimators, Markov estimators, bit-level estimators.
- Detecting encryption or classifying file formats (see `embedded-sec-file-signatures`).

## Evidence of gap

Checked 2026-12-19 via the crates.io API (`/api/v1/crates?q=...`) and docs.rs
source views. Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std | What it does | Missing |
|---|---|---|---|---|---|---|
| `entropy` | 0.4.3 | https://crates.io/crates/entropy | MIT | no (no `no_std` attribute in `src/lib.rs`) | Shannon/metric entropy, `f32` | integer path, min-entropy, chi-square, windows |
| `approx_shannon_entropy` | 0.1.1 | https://crates.io/crates/approx_shannon_entropy | Apache-2.0 OR MIT | yes (`cfg_attr(not(test), no_std)`) | approximate Shannon via `micromath` `f32` ln | min-entropy, chi-square, windows, documented integer error |
| `rune-entropy` | 0.4.1 | https://crates.io/crates/rune-entropy | MIT | `no_std` + **`alloc` required**, needs `std` or `libm`; MSRV 1.88 | Shannon, ent-style statistics, block entropy into `Vec<f64>` | heap-free API, MSRV 1.81, integer arithmetic |
| `cleansh-entropy` | 0.1.4 | https://crates.io/crates/cleansh-entropy | MIT OR Apache-2.0 | declares `no_std` but `extern crate std` unconditionally | secret-scanning entropy scoring (`f64`) | general byte statistics, bounded windows |
| `oxicrypt-entropy` | 0.27.0 | https://crates.io/crates/oxicrypt-entropy | Apache-2.0 OR MIT | `no_std` | SP 800-90B *entropy source* (jitter noise source, health tests) inside a crypto module; MSRV 1.95 | not an analysis library for arbitrary supplied bytes; MSRV |
| `infomeasure` | 0.7.0 | https://crates.io/crates/infomeasure | (not inspected) | not verified | general information measures (float) | embedded focus |

Queries run: `entropy estimate`, `shannon entropy`, `entropy no_std`, `min-entropy`.

Decision: **CREATE** a small, dependency-free, integer-only implementation.
An optional `libm`/`f32` path was considered and rejected (YAGNI, adds a
dependency; the fixed-point path is sufficient and deterministic).

## Public API (sketch)

```rust,ignore
pub struct EntropyBits;               // Q16.16 bits (per byte), newtype over u32
pub struct ByteHistogram;             // [u64; 256] + total, saturating
impl ByteHistogram {
    pub const fn new() -> Self;
    pub fn from_bytes(data: &[u8]) -> Self;
    pub fn update(&mut self, data: &[u8]);
    pub fn add(&mut self, byte: u8);
    pub fn count(&self, byte: u8) -> u64; pub fn total(&self) -> u64;
    pub fn distinct(&self) -> usize; pub fn most_common(&self) -> Option<(u8, u64)>;
    pub fn shannon_entropy(&self) -> Result<EntropyBits, Error>;
    pub fn chi_square(&self) -> Result<ChiSquare, Error>;
    pub fn min_entropy_mcv(&self) -> Result<MinEntropyEstimate, Error>;
}
pub fn shannon_entropy(data: &[u8]) -> Result<EntropyBits, Error>;
pub fn chi_square(data: &[u8]) -> Result<ChiSquare, Error>;
pub fn min_entropy_mcv(data: &[u8]) -> Result<MinEntropyEstimate, Error>;
pub struct WindowConfig;  // window, step (both > 0)
pub fn entropy_profile(data: &[u8], cfg: WindowConfig, out: &mut [WindowEntropy]) -> ProfileSummary;
pub struct ClassThresholds; pub enum EntropyClass { Low, Medium, High }
pub fn classify_regions(windows: &[WindowEntropy], t: ClassThresholds, out: &mut [Region]) -> RegionSummary;
pub mod fixed { pub fn log2_q16(x: u64) -> Option<u32>; pub fn isqrt_u128(n: u128) -> u128; }
```

## Input/output formats

- Input: borrowed `&[u8]`; histograms can be updated incrementally (streaming).
- Entropy values: unsigned Q16.16 bits per byte (`EntropyBits`), range 0..=8.0.
  `Display` prints four decimals computed with integers.
- Chi-square: Q16.16 in `u64`, 255 degrees of freedom.
- Min-entropy: Q16.16 bits per byte plus the Q32 probabilities used.
- Profile: caller slice of `WindowEntropy { offset, len, entropy }`.

## Algorithms

- **log2 (fixed point):** integer part = index of the most significant bit.
  The value is normalised to a 32-bit mantissa `m` in `[2^31, 2^32)` (Q1.31).
  Each of 16 fractional bits is produced by squaring `m` (`(m*m) >> 31`); if
  the square is `>= 2.0`, the bit is 1 and `m` is halved. This is the classical
  "binary logarithm by repeated squaring" method. Powers of two are exact; the
  mantissa depends only on the bits below the leading one, so
  `log2(2x) - log2(x) == 1.0` exactly. Error estimate (not proven): below
  `2^-14` bits per evaluation, from truncation in the squarings.
- **Shannon:** `H = log2(N) - (1/N) * sum(c_i * log2(c_i))`, accumulated in
  `u128`, clamped to `[0, 8]`. Estimated absolute error below `2^-12`
  bits/byte; tests use a tolerance of 0.001 bits (66 Q16 units).
- **Chi-square vs uniform:** `X^2 = 256 * sum(c_i^2) / N - N` (algebraically
  equal to `sum((c_i - E)^2 / E)` with `E = N/256`), integer, checked.
- **Min-entropy (most common value):** paraphrasing NIST SP 800-90B (January
  2018) §6.3.1: with `L` samples and `p̂` the relative frequency of the most
  common value, the upper bound is
  `p_u = min(1, p̂ + 2.576 * sqrt(p̂ (1 - p̂) / (L - 1)))` and the estimate is
  `-log2(p_u)` (2.576 is the z-value of a 99 % one-sided bound). We compute it
  with Q32 probabilities, an integer square root and the fixed-point log2. The
  "point" value `-log2(p̂)` is also returned. This is only the simple MCV
  estimator used in the IID track; it is *not* a 90B assessment.
  (Formula to be re-checked against https://doi.org/10.6028/NIST.SP.800-90B.)
- **Sliding windows:** windows start at `0, step, 2*step, ...` while fully
  inside the data; if the last full window ends before the data end, one extra
  window aligned to the end (`len - window`) is added; input shorter than the
  window yields one window covering everything. Histograms are updated
  incrementally when `step < window`.
- **Regions:** consecutive windows with the same class merge into a run.

## Invariants

- No panics for any input; all loops bounded by input length or output slice.
- `0 <= H <= 8.0`; all-equal input gives exactly 0; each byte value exactly
  once gives exactly 8.0; two equally frequent symbols give exactly 1.0.
- `entropy_profile` writes at most `out.len()` entries and computes entropy only
  for written windows; `total_windows` is reported so truncation is visible.

## Resource limits (estimates, not measurements)

- `ByteHistogram`: 256 * 8 + 8 = 2 056 bytes. `entropy_profile` keeps one
  histogram on the stack (~2.1 KiB plus a few words).
- Work: Shannon = 256 log2 evaluations (16 iterations each); profile = O(len)
  histogram updates + 256 log2 per window written.

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`):
`EmptyInput`, `InvalidWindow`, `InvalidThresholds`, `Overflow`.

## Dependencies / features

No runtime dependencies. Features: `alloc`, `std` (reserved, no API change).
Dev: `proptest = "1"`.

## Licensing rationale

Independent implementation from textbook definitions and a paraphrase of a
US-government publication (SP 800-90B). No code copied. MIT OR Apache-2.0.

## Threat model

Adversarial inputs can only influence counts; arithmetic is checked or
saturating, `u128` accumulators bound products (`c * log2(c) < 2^86`). An
attacker can make data *look* random (e.g., encrypted noise) or structured;
results must never be used as a security decision on their own.

## Synthetic examples

- `[0u8; 4096]` → H = 0, chi-square = 255 * 4096, min-entropy = 0.
- `0..=255` once each → H = 8.0 exactly, chi-square = 0, MCV point = 8.0,
  MCV bound ≈ 8 - log2(3.576) ≈ 6.1617.
- `[0x00, 0xFF] * k` → H = 1.0 exactly.

## Acceptance cases

The known answers above; empty input errors; window/step zero rejected;
truncated output reported; incremental vs from-scratch window entropy agree;
property tests: never panics, `H <= 8`, profile written ≤ `out.len()`.

## Validation status

NOT_RUN.
