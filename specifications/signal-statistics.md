# Specification: embedded-sec-signal-statistics

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (code authored afterwards, see `tasks/signal-statistics.md`) |
| Validation | NOT_RUN |
| Owner | agent-14 |

## Problem

Receive-only diagnostics (Wi-Fi/BLE RSSI, ADC readings, timing jitter between
caller-timestamped events) need bounded, allocation-free streaming statistics
on integer samples, with exact or documented precision and no floating point
requirement. Existing crates each cover one piece, usually in `f32`.

## Non-goals

- Signal processing (FFT, filters beyond SMA/EMA), spectral analysis.
- Floating-point API, `libm`.
- Streaming quantile sketches (P², t-digest). P² was considered; a correct,
  tested implementation is more code than this phase justifies. Instead an
  **exact** percentile over a bounded const-generic window is provided.
- Reading clocks or hardware; the caller supplies samples and timestamps.

## Evidence of gap

Checked 2026-12-19 via the crates.io API and docs.rs source views. Negative
search results are not proof of absence.

| Crate | Version | URL | License | no_std | What it does | Missing |
|---|---|---|---|---|---|---|
| `embedded-stats-f32` | 0.4.0 | https://crates.io/crates/embedded-stats-f32 | MIT OR Apache-2.0 | yes (`#![no_std]`) | f32 mean/variance/std dev, streaming mean | integer samples, min/max/RMS, crossings, hysteresis, windows, percentiles |
| `no-std-moving-average` | 0.3.0 | https://crates.io/crates/no-std-moving-average | MIT OR Apache-2.0 | yes (`cfg_attr(not(test), no_std)`) | moving average | everything else |
| `mov_ave` | 0.1.1 | https://crates.io/crates/mov_ave | Apache-2.0 | stated no_std (description; not verified) | fixed-window moving average | everything else |
| `welford` | 0.1.0 | https://crates.io/crates/welford | MIT | not verified; depends on `num-traits` | generic Welford mean/variance | integer exactness, overflow reporting |
| `ema` | 0.1.1 | https://crates.io/crates/ema | not inspected | not verified | float EMA | fixed point |
| `p-square` | 0.1.1 | https://crates.io/crates/p-square | MIT | not verified | P² quantile | integer windowed exact percentile |
| `hysteresis` | 0.5.0 | https://crates.io/crates/hysteresis | not inspected | not verified | direction from a hysteresis loop | crossing events with caller timestamps |
| `integer-sqrt` | 0.1.5 | https://crates.io/crates/integer-sqrt | Apache-2.0/MIT | yes (`#![no_std]`) | integer square root trait | — (could be reused; we keep zero dependencies, see below) |
| `measurement-stats` | 0.1.0 | https://crates.io/crates/measurement-stats | Apache-2.0 | not verified; MSRV 1.88 | timing statistics | MSRV |

Queries run: `streaming statistics no_std`, `moving average no_std`, `welford`,
`running statistics`, `fixed point statistics`, `P2 quantile`, `hysteresis`,
`integer sqrt`.

Decision: **CREATE** one cohesive, dependency-free package. `u128::isqrt` is
stable only since Rust 1.84 (MSRV here is 1.81), and a 15-line digit-by-digit
integer square root is simpler to audit than an extra dependency, so
`integer-sqrt` is not used.

## Public API (sketch)

```rust,ignore
pub trait Sample: sealed::Sealed + Copy { fn to_i64(self) -> i64; } // i8,i16,i32,u8,u16,u32
pub struct RunningStats;     // count, min, max, peak_to_peak, sum, mean(_q16), variance(_q16), std_dev_q16, rms_q16
pub struct LevelCrossings;   // zero / level crossings, on-level samples ignored
pub struct HysteresisDetector; pub enum Edge { Rising, Falling } pub struct CrossingEvent;
pub struct MovingAverage<const N: usize>;  // exact sum, ring buffer
pub struct Ema;              // alpha in Q16 (1..=65536)
pub struct EdgeHistogram<'a>; // caller edges + caller counts (edges.len() + 1 bins)
pub struct WindowPercentile<const N: usize>; // exact nearest-rank percentile over last N samples
pub fn isqrt_u128(n: u128) -> u128;
```

## Numeric precision

- Samples are at most 32-bit, converted to `i64` exactly.
- `RunningStats` accumulates **exact** integer sums of deviations from the
  first sample (`d = x - x0`): `S1 = Σd` (`i128`), `S2 = Σd²` (`u128`), with
  checked additions; an overflow latches `is_overflowed()` and statistics that
  depend on the sums return `Error::Overflow` (count/min/max stay valid).
- Population variance = `(n·S2 - S1²) / n²` computed exactly in integers and
  floor-rounded to Q16.16 via quotient/remainder (no `·2^16` product). Sample
  variance uses `n(n-1)`.
- Mean Q16 = `x0·2^16 + floor(S1·2^16 / n)` (rounded toward negative infinity).
- Std dev / RMS = floor integer square roots of Q32 values → Q16.16.
- Overflow of the variance numerator `n·S2` is possible only for very long
  runs with large deviations: roughly beyond 2^48 samples of full-scale `i16`
  deviations, or 2^32 samples of full-scale `i32`/`u32` deviations (estimates
  from the bit widths; checked, never silent).
- EMA: `s += alpha·(x - s)` in Q16 with `i128` intermediates; the arithmetic
  right shift rounds toward negative infinity (bias of at most 1 Q16 unit per step).
- Moving average: exact `i128` sum; average floor-rounded to Q16.

## Invariants

- No panics on any input; all loops bounded by `N`, the input slice or edges.
- Ring buffers never exceed `N`; `N == 0` is accepted and makes the window
  components permanently empty.
- Hysteresis: at most one event per sample; rising/falling alternate.

## Resource limits (estimates)

- `RunningStats`: ~64 bytes. `MovingAverage<N>`: `8N + ~40` bytes.
  `WindowPercentile<N>`: `16N + ~40` bytes. `EdgeHistogram`: two borrowed
  slices + 8 bytes. Push cost O(1), except `WindowPercentile` O(N) (shift).

## Error model

`Error`: `Empty`, `NotEnoughSamples`, `Overflow`, `InvalidParameter`,
`InvalidThresholds`, `InvalidEdges`, `LengthMismatch`.

## Dependencies / features

None at runtime. Features `alloc`, `std` reserved. Dev: `proptest = "1"`.

## Licensing rationale

Independent implementation of textbook formulas. MIT OR Apache-2.0.

## Threat model

Inputs are untrusted sample streams. Arithmetic is checked/saturating, counters
saturate, overflow is reported. Statistics describe data; they are not
anomaly verdicts.

## Synthetic examples / acceptance cases

- `[2,4,4,4,5,5,7,9]`: mean 5, population variance 4, std dev 2, sample
  variance 32/7, RMS sqrt(29) (Σx² = 232).
- Zero crossings of `[1,-1,0,-2,3,0,0,4,-5]` = 3.
- Hysteresis low 10 / high 20 over `[5,15,21,15,11,9,19,25]` → rising@2,
  falling@5, rising@7.
- SMA window 4 over 1..=6 → average of 3..=6 = 4.5.
- EMA alpha 0.5 over 0,100,100 → 0, 50, 75.
- Edges `[0,10,20]`: -5→0, 0→1, 9→1, 10→2, 20→3.
- Percentile over 1..=10: p0=1, p50=5, p90=9, p100=10 (nearest rank).
- Property tests: never panic; min ≤ mean ≤ max; SMA within min..max of window.

## Validation status

NOT_RUN.
