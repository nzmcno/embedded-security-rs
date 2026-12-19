# embedded-sec-signal-statistics

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free streaming statistics over caller-supplied integer
samples for receive-only diagnostics: Wi-Fi/BLE RSSI, ADC readings, timing
jitter between caller-timestamped events. Exact integer accumulators with
overflow reporting, Q16.16 fixed-point results, no floating point and no
clock access (time is always supplied by the caller).

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Runtime dependencies | none |
| MSRV | 1.81 |

## Components

| Type | What | Cost per push |
|---|---|---|
| `RunningStats` | count, min, max, peak-to-peak, sum, mean, population/sample variance, std dev, RMS | O(1) |
| `LevelCrossings` | zero or level crossings (on-level samples ignored) | O(1) |
| `HysteresisDetector` | `Rising`/`Falling` events with low/high thresholds and caller timestamps | O(1) |
| `MovingAverage<N>` | simple moving average, exact `i128` window sum | O(1) |
| `Ema` | exponential moving average, alpha in Q16 (`1..=65536`) | O(1) |
| `EdgeHistogram<'a>` | caller edges + caller `u32` counts, under/overflow bins | O(log edges) |
| `WindowPercentile<N>` | exact nearest-rank percentiles / median over the last `N` samples | O(N) |

Sample types: `i8`, `i16`, `i32`, `u8`, `u16`, `u32` (sealed `Sample` trait).

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API change today |
| `std` | no | implies `alloc`; reserved; no API change today |

## Example

```rust,ignore
use embedded_sec_signal_statistics::{HysteresisDetector, MovingAverage, RunningStats};

let mut stats = RunningStats::new();
let mut sma: MovingAverage<16> = MovingAverage::new();
let mut presence = HysteresisDetector::new(-75, -65)?;
for (t_ms, rssi) in readings {          // caller-supplied (u64, i8)
    stats.push(rssi);
    sma.push(rssi);
    if let Some(ev) = presence.push(rssi, t_ms) { /* ev.edge, ev.at */ }
}
let mean_q16 = stats.mean_q16()?;       // dBm * 65536
let sd_q16 = stats.std_dev_q16()?;
```

See `examples/rssi_summary.rs`.

## Numeric precision

- Samples convert to `i64` exactly. `RunningStats` keeps exact sums of
  deviations from the first sample (`i128` / `u128`), so mean and variance are
  exact rationals floor-rounded to Q16.16. RMS is the exact floor of the true
  value in Q16.16. Std dev is the floor square root of the already
  floor-rounded Q16.16 variance, so it can sit below the exact floor: by less
  than 2^-8 in the worst case (variance below about 2^-16), and by much less
  as the variance grows.
- Rounding is toward negative infinity throughout (e.g. mean of `-1, 0` is
  `-1` as an integer and `-0.5` in Q16).
- Overflow is checked and reported as `Error::Overflow` (latched for sums);
  limits are estimated in `docs/design.md`.
- EMA: Q16 state, `i128` intermediates, floor shift. It converges exactly
  from above. From below it can settle up to `ceil(65536 / alpha_q16) - 1`
  Q16 units under a constant input (see `Ema` docs).

## Resource use (estimates, not measurements)

- `RunningStats`: ~64 bytes. `LevelCrossings`: ~24 bytes. `HysteresisDetector`: ~40 bytes. `Ema`: ~24 bytes.
- `MovingAverage<N>`: `8N` + ~40 bytes. `WindowPercentile<N>`: `16N` + ~40 bytes.
- `EdgeHistogram`: two borrowed slices + 8 bytes; caller owns `4 * (edges + 1)` bytes of counts.
- No heap, no recursion; `u128`/`i128` arithmetic is software-emulated on
  32-bit MCUs (cost not measured).

## Limitations and unsupported cases

- No streaming quantile sketch (P²); percentiles are exact over a bounded window only.
- Integer samples up to 32 bits only (no `i64`/`u64`/float samples).
- No spectral analysis, filtering beyond SMA/EMA, or outlier verdicts.
- `N == 0` windows are accepted and always empty.

## Reused crates vs. new code

All code is new (CREATE). Considered: `embedded-stats-f32`,
`no-std-moving-average`, `mov_ave`, `welford`, `ema`, `p-square`,
`hysteresis`, `integer-sqrt`, `measurement-stats` (see `docs/design.md`).

## License

Licensed under either of MIT or Apache-2.0 at your option.
