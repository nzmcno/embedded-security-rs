# embedded-sec-wifi-channel-metrics

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free Wi-Fi channel and RSSI summaries computed from
observations the caller supplies (channel, RSSI, optional noise floor,
timestamp). Intended for authorized site surveys and defensive diagnostics on
microcontrollers such as the ESP32-S3 (2.4 GHz only) and for offline analysis
on hosts. The crate does no radio control, reads no clock and never allocates.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (declared, not verified) |

## What it provides

- `Channel` / `Band`: validated 20 MHz channel numbers for 2.4, 5 and 6 GHz
  (IEEE 802.11 channel plans, paraphrased in `src/channel.rs`) with centre
  frequencies; invalid numbers are typed errors.
- `Observation`: validated RSSI / noise floor (`-127..=0` dBm), SNR.
- `LevelStats`: exact integer streaming count, min, max, mean, population
  variance and standard deviation in hundredths (no floats, no `libm`).
- `HistogramEdges<B>` / `Histogram<B>`: RSSI histogram with caller-defined
  lower bounds plus a "below range" counter.
- Sliding-window observation counts (8 buckets) driven by a caller `now_ms`.
- `overlap`: documented 2.4 GHz overlap heuristic (±4 channels overlap,
  weights 1000/800/600/400/200 ‰); 5/6 GHz co-channel only.
- `ChannelMetrics<N, B>`: fixed-capacity table sorted by channel, with
  `busiest` / `quietest` ranking by an explicit `RankKey` and deterministic
  tie-breaking (smaller channel wins).

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | skeleton feature; no API depends on it |
| `std` | no | implies `alloc`; no API depends on it |

## Example

```rust,ignore
use embedded_sec_wifi_channel_metrics::{
    Band, Channel, ChannelMetrics, HistogramEdges, Observation, RankKey,
};

let edges = HistogramEdges::new([-90, -80, -70, -60])?;
let mut metrics: ChannelMetrics<14, 4> = ChannelMetrics::new(edges, 8_000)?;
let ch6 = Channel::new(Band::Ghz2_4, 6)?;
metrics.record(&Observation::new(ch6, -48, 1_000)?.with_noise_floor(-95)?)?;

let entry = metrics.get(ch6).unwrap();
let mean = entry.rssi().mean_centi();       // Some(-4800) = -48.00 dBm
let quiet = metrics.quietest(Band::Ghz2_4.channels(), RankKey::Congestion, 2_000);
```

See `examples/channel_survey.rs` (host-only, uses `println!`).

## Resource use (estimates, not measurements)

- `ChannelEntry<B>` ≈ 214 + 4·B bytes (3 × `LevelStats` ≈ 96 B, window
  counter 96 B, histogram 4·B + 4 B, timestamps 16 B) plus `Option` padding.
- `ChannelMetrics<14, 8>` ≈ 3.6 KiB; `ChannelMetrics<4, 4>` ≈ 1 KiB.
- `record`: O(log N) search + O(N) shift on first sight of a channel.
  `score` with congestion keys: O(N). `busiest`/`quietest`: O(N × candidates),
  candidates capped at 256.
- No heap, no recursion. `i128`/`u128` arithmetic is used in variance
  evaluation (software-emulated on 32-bit targets; cost not measured).

## Limitations and unsupported cases

- The overlap/congestion score is a heuristic, not a spectral model; it ignores
  spectral masks, 40 MHz operation, transmit power, airtime and non-Wi-Fi
  interference.
- No channel bonding (40/80/160/320 MHz) model; 5/6 GHz channels are treated
  as independent 20 MHz channels. Bonded centre numbers (e.g. 38, 42) are
  rejected.
- No regulatory-domain filtering; 2.4 GHz channel 14 and all listed 5/6 GHz
  channels are accepted regardless of country.
- The RSSI range `-127..=0` dBm is a crate design choice.
- Sliding window granularity is `ceil(window_ms / 8)`; out-of-order
  observations older than the retained buckets are excluded from windowed
  counts (they still count in totals and statistics).
- Statistics freeze after `u32::MAX` samples per channel (`is_saturated`).
- There is no per-channel removal; use `clear()` between survey rounds.

## Reused crates vs. new code

No runtime dependencies. Candidate crates (`radiochron`, `embedded-stats-f32`,
`welford`, host scanners) were reviewed on 2026-12-19 and found to require
`alloc`/`std`, use floats, or lack channel semantics; see
`../../specifications/wifi-channel-metrics.md`. All code here is new.

## License

Licensed under either of MIT or Apache-2.0 at your option.
