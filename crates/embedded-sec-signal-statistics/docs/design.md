# Design

Authoritative specification: `../../../specifications/signal-statistics.md`.

## Problem

Receive-only diagnostics need bounded streaming statistics over integer
samples (RSSI, ADC, timing deltas) without heap or floating point, with exact
or documented precision and explicit overflow behaviour.

## Non-goals

DSP (FFT, IIR/FIR design), float API, streaming quantile sketches, anomaly
verdicts, reading clocks or peripherals.

## Evidence of gap (links, date checked 2026-12-19)

- `embedded-stats-f32` 0.4.0 — https://crates.io/crates/embedded-stats-f32 — `no_std`, f32 mean/variance only.
- `no-std-moving-average` 0.3.0 — https://crates.io/crates/no-std-moving-average — SMA only.
- `mov_ave` 0.1.1 — https://crates.io/crates/mov_ave — SMA only.
- `welford` 0.1.0 — https://crates.io/crates/welford — generic Welford via `num-traits`, no overflow reporting.
- `p-square` 0.1.1 — https://crates.io/crates/p-square — P² quantile (float).
- `hysteresis` 0.5.0 — https://crates.io/crates/hysteresis — direction state only.
- `integer-sqrt` 0.1.5 — https://crates.io/crates/integer-sqrt — `no_std` integer sqrt (not used; see below).
- `measurement-stats` 0.1.0 — https://crates.io/crates/measurement-stats — MSRV 1.88.

Negative search results are not proof of absence. Decision: CREATE.

## Public API

`Sample` (sealed), `RunningStats`, `LevelCrossings`, `HysteresisDetector`,
`HysteresisState`, `Edge`, `CrossingEvent`, `MovingAverage<N>`, `Ema`,
`EdgeHistogram<'a>`, `WindowPercentile<N>`, `isqrt_u128`, `FRAC_BITS`,
`ONE_Q16`, `Error`.

Structs are non-generic over the sample type; `push` is generic
(`push<S: Sample>`), which avoids carrying a type parameter through every
consumer. A private `Ring<N>` is shared by the two windowed types.

## Precision and overflow (estimates)

| Value | Representation | Rounding | Overflow |
|---|---|---|---|
| sums `S1 = Σ(x - x0)`, `S2 = Σ(x - x0)²` | `i128`, `u128` | exact | checked; latches `is_overflowed` |
| mean | `i64` / Q16 `i64` | toward −∞ | `Overflow` only if latched |
| variance | Q16 `u128` | floor (computed as quotient and remainder, no `·2^16` product) | `n·S2` must fit `u128` |
| std dev | Q16 `u64` | floor sqrt of the floor-rounded Q16 variance (below the exact floor by < 2^-8) | checked |
| RMS | Q16 `u64` | exact floor (sqrt of exact floor of mean square in Q32) | checked |
| SMA sum | `i128` | exact | impossible for realistic `N` (`N·2^32`) |
| EMA | Q16 `i64`, `i128` temp | floor shift; exact convergence from above, may settle up to `ceil(65536 / alpha) - 1` units below from below | impossible (`2^65` temp) |

Variance overflow estimate: with deviations bounded by `D`,
`n·S2 ≤ n²·D² < 2^128` requires `n < 2^(64 - log2 D)`: about `2^48` samples
for full-scale `i16` deviations (`D = 2^16`), about `2^32` samples for
full-scale `i32`/`u32` deviations (`D = 2^32`). Deviations are measured from
the first sample, so slowly varying signals stay far from these limits.
Overflow is always reported, never silent.

`u128::isqrt` is stable only from Rust 1.84 (MSRV is 1.81), hence the local
digit-by-digit `isqrt_u128` (15 lines) instead of a dependency.

## Invariants

No panics on any input; every loop bounded by `N`, the input slice or edges;
ring buffers never exceed `N`; hysteresis events alternate.

## Resource limits (estimates)

See README. `WindowPercentile` push is O(N) moves; keep `N` small (≤ 256) on
MCUs.

## Error model

`Error::{Empty, NotEnoughSamples, Overflow, InvalidParameter,
InvalidThresholds, InvalidEdges, LengthMismatch}`.

## Dependencies and features

None at runtime; `alloc`/`std` reserved; dev `proptest`.

## Threat model

Untrusted sample streams: arithmetic checked or saturating, counters
saturate, overflow reported, no unbounded work. Statistics are descriptive;
an attacker controlling the signal controls the statistics.

## Open questions

- Whether a P² sketch is worth adding later (needs careful verification).
- Measured cost of `i128` arithmetic on Xtensa LX7.
- Whether `i64` samples are needed (would require wider accumulators).
