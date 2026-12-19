# Design

## Problem

Summarise a stream of receive-only Wi-Fi observations (channel, RSSI, optional
noise floor, caller timestamp) into bounded per-channel statistics and a
deterministic channel recommendation, without heap, floats or clocks, so the
same code runs in ESP32-S3 firmware and in host-side offline analysis.

## Non-goals

Radio control, scanning, frame parsing, spectral modelling, channel bonding,
regulatory filtering, floating-point output.

## Evidence of gap (links, date checked)

See `../../specifications/wifi-channel-metrics.md` (checked 2026-12-19):
`radiochron` 0.6.0 needs `alloc` + `serde_json` and `std` for analysis;
statistics crates are float-based and generic; host scanners are `std`-only.

## Public API

- `Band`, `Channel` (validated), `BandChannels` iterator.
- `Observation` (validated RSSI/noise floor; `snr_db`).
- `LevelStats` (count/min/max/sum/mean_centi/variance_centi/std_dev_centi).
- `HistogramEdges<B>`, `Histogram<B>`.
- `overlap::overlap_weight_permille`, `OVERLAP_SPAN_MHZ`, `FULL_OVERLAP_PERMILLE`.
- `ChannelMetrics<N, B>`: `new`, `record`, `get`, `iter`, `len`, `is_empty`,
  `capacity`, `window_ms`, `bucket_ms`, `edges`, `clear`,
  `observations_in_window`, `score`, `busiest`, `quietest`.
- `ChannelEntry<B>` accessors, `RankKey`, `ChannelScore`.
- Constants `RSSI_MIN_DBM`, `RSSI_MAX_DBM`, `WINDOW_BUCKETS`, `MAX_CANDIDATES`.

## Input/output formats

All documented in the specification: channel plan table, RSSI range, fixed-point
units (hundredths), histogram bucket semantics, window semantics, overlap
weights, ranking units.

## Invariants

1. `entries[..len]` are `Some` and strictly ascending by `Channel`;
   `entries[len..]` are `None`. Maintained by `insert_at` (rotate within
   `index..=len`) and `clear`.
2. Every `Observation` in the table was validated at construction.
3. `LevelStats` moments are exact while `count < u32::MAX`; afterwards frozen.
4. `WindowCounter` slot `i` only ever holds absolute bucket indices `≡ i (mod 8)`.

## Resource limits (estimates)

See README. No recursion; all loops bounded by `N`, `B`, 8 window buckets,
32 bisection steps, 255 channel numbers or 256 candidates.

## Error model

Single `#[non_exhaustive]` `Error` enum (Copy, Eq, Hash, Display,
`core::error::Error`). Construction-time validation (`Channel::new`,
`Observation::new`, `with_noise_floor`, `HistogramEdges::new`,
`ChannelMetrics::new`) and one runtime failure (`CapacityExhausted`).

## Design decisions

- **Exact integer moments instead of Welford.** Welford's recurrence guards
  against floating-point cancellation; with bounded integer samples, exact sums
  evaluated in 128-bit arithmetic give exact variance with no drift, which is
  simpler to reason about without a compiler.
- **Sorted contiguous storage.** Gives deterministic iteration and O(log N)
  lookup without hashing; insertion shifts at most `N` entries.
- **Candidates as `IntoIterator<Item = Channel>`.** Lets callers pass arrays or
  `Band::channels()` without allocation; truncated at 256 to bound work.
- **Separate SNR statistics.** Mean SNR is not `mean(rssi) − mean(noise)` when
  only some observations carry a noise floor, so SNR is accumulated per
  observation.
- **Ties go to the smaller channel.** Simple, documented, deterministic.

## Dependencies and features

None at runtime. `alloc`/`std` are skeleton features with no effect.
Dev-dependency `proptest`.

## Threat model

Untrusted driver values: invalid channels/RSSI rejected, saturating counters,
out-of-order or extreme timestamps handled, candidate iterator bounded. No
identifiers are processed, so no redaction is needed.

## Open questions

- Should 5 GHz channels 32 and 68–96 (allocated in some regions/operating
  classes) be accepted behind an option?
- Would a 40 MHz-aware overlap mode be useful for 2.4 GHz HT40 networks?
- Is `-127..=0` dBm the right acceptance range for all target drivers?
