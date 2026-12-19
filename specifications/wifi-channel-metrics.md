# Specification: embedded-sec-wifi-channel-metrics

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-02 |

## Problem

A receive-only Wi-Fi survey on a microcontroller (first target ESP32-S3, which
only has a 2.4 GHz radio) produces a stream of per-observation metadata: the
channel a beacon or probe response was heard on, its RSSI, optionally the noise
floor, and a timestamp. An operator doing an authorized site survey or a
defensive diagnostic wants bounded, allocation-free summaries of that stream:

- per-channel streaming statistics (count, min, max, mean, variance, standard
  deviation) of RSSI, noise floor and SNR, computed without floats;
- an RSSI histogram with caller-configured bucket edges;
- observation counts inside a sliding time window, where "now" is supplied by
  the caller;
- a documented, heuristic overlap/congestion score for 2.4 GHz channels;
- a deterministic "busiest / quietest channel" answer with explicit criteria.

Channel numbers must be validated per band with typed errors so that a bad
driver value cannot silently create bogus statistics.

## Non-goals

- No radio control, scanning, channel hopping or frame transmission.
- No frame parsing (the caller extracts channel/RSSI from its driver or from a
  frame parser such as `ieee80211`).
- No spectral model: the overlap score is a documented heuristic, not a
  transmit-spectrum-mask computation.
- No 40/80/160/320 MHz channel bonding model. 5 GHz and 6 GHz channels are
  treated as non-overlapping 20 MHz channels (co-channel only).
- No regulatory-domain filtering (which channels are legal where).
- No floating point output; no `libm`.

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence.

crates.io API queries: "wifi channel", "rssi", "wifi scan", "wifi analyzer",
"wifi channel overlap", "channel congestion", "welford", "ieee80211".

| Crate | Version | URL | License | no_std | Relevant content | Missing |
|---|---|---|---|---|---|---|
| `radiochron` | 0.6.0 | https://github.com/sergii-ziborov/radiochron (Cargo.toml and `src/embedded.rs` read at `main`) | MIT OR Apache-2.0 | `no_std` only with `alloc`; unconditional `serde` + `serde_json` (alloc) dependencies; `analyze`/`scan` features require `std` | Wi-Fi diagnostics, scan analysis and findings on hosts; firmware `Collector` trait taking `Vec<BssEntry>` | Heap-based (`Vec`), no const-generic bounded per-channel table, no integer statistics, histogram or caller-clock sliding window identified |
| `ieee80211` | 0.5.9 | https://crates.io/crates/ieee80211 | MIT OR Apache-2.0 | not verified for this purpose | 802.11 frame parser | Parsing only; no per-channel statistics |
| `embedded-stats-f32` | 0.4.0 | https://crates.io/crates/embedded-stats-f32 | not checked | described as no_std | f32 mean/variance | Float-only generic statistics; no channel model, histogram, window or ranking |
| `welford` | 0.1.0 | https://crates.io/crates/welford | not checked | not verified | Online mean/variance | Float-based generic statistic, no channel semantics |
| `wifi_scan`, `nearby`, `netscanner` | various | https://crates.io/crates/wifi_scan | various | no (host OS APIs) | Host scanners | Host-only, unbounded |

Decision: **CREATE**. Composing a float statistics crate with a hand-written
channel table would still leave the channel model, overlap heuristic, window,
histogram and ranking to be written; the integer statistics are small enough
that a dependency is not justified.

## Public API (sketch)

```rust,ignore
pub enum Band { Ghz2_4, Ghz5, Ghz6 }                 // #[non_exhaustive]
pub struct Channel { .. }                           // validated (band, number)
impl Channel { fn new(Band, u8) -> Result<Channel, Error>; fn band(); fn number(); fn center_freq_mhz() -> u16 }
impl Band { fn channels(self) -> BandChannels }     // iterator of valid 20 MHz channels, ascending
pub fn overlap_weight_permille(a: Channel, b: Channel) -> u16;

pub struct Observation { .. }                       // validated RSSI / noise floor
impl Observation { fn new(Channel, rssi_dbm: i8, timestamp_ms: u64) -> Result<Self, Error>;
                   fn with_noise_floor(self, i8) -> Result<Self, Error> }

pub struct LevelStats { .. }                        // count/min/max/mean/var/std-dev, integer
pub struct HistogramEdges<const B: usize> { .. }    // strictly increasing lower bounds
pub struct Histogram<const B: usize> { .. }

pub struct ChannelMetrics<const N: usize, const B: usize> { .. }
impl<const N: usize, const B: usize> ChannelMetrics<N, B> {
    fn new(edges: HistogramEdges<B>, window_ms: u32) -> Result<Self, Error>;
    fn record(&mut self, &Observation) -> Result<(), Error>;
    fn get(&self, Channel) -> Option<&ChannelEntry<B>>;
    fn iter(&self) -> impl Iterator<Item = &ChannelEntry<B>>;   // ascending (band, number)
    fn observations_in_window(&self, Channel, now_ms: u64) -> u32;
    fn score(&self, Channel, RankKey, now_ms: u64) -> u64;
    fn busiest(&self, candidates: impl IntoIterator<Item = Channel>, RankKey, now_ms) -> Option<ChannelScore>;
    fn quietest(&self, candidates: impl IntoIterator<Item = Channel>, RankKey, now_ms) -> Option<ChannelScore>;
    fn clear(&mut self); fn len(); fn is_empty(); fn capacity();
}
pub enum RankKey { Observations, WindowedObservations, Congestion, WindowedCongestion, MaxRssi }
```

## Input/output formats

### Channel numbering (IEEE Std 802.11, paraphrased)

Sources: IEEE Std 802.11-2020, DSSS PHY channel plan (clause 15) for 2.4 GHz
and Annex E "Country elements and operating classes" (global operating class
table) for 5 GHz and 6 GHz. Clause/table numbers differ between revisions of
the standard; the arithmetic below is what this crate implements.

| Band | Accepted 20 MHz channel numbers | Centre frequency |
|---|---|---|
| 2.4 GHz | 1–14 | 2407 + 5·n MHz for 1–13; channel 14 = 2484 MHz |
| 5 GHz | 36–64 step 4, 100–144 step 4, 149–177 step 4 (28 channels) | 5000 + 5·n MHz |
| 6 GHz | 1–233 with n ≡ 1 (mod 4) (59 channels), plus channel 2 | 5950 + 5·n MHz; channel 2 = 5935 MHz |

Anything else (0, 15+, 5 GHz 32/68–96/bonded centre numbers such as 38/42,
6 GHz non-primary numbers) is rejected with `Error::InvalidChannel`.
Regulatory availability is not checked.

### RSSI and noise floor

Accepted range `-127..=0` dBm for both (constants `RSSI_MIN_DBM`,
`RSSI_MAX_DBM`). -128 and positive values are rejected
(`Error::RssiOutOfRange`, `Error::NoiseFloorOutOfRange`). This is a crate
design choice to reject obviously invalid driver values, not a standard limit.
SNR is `rssi - noise_floor` in dB (range -127..=127).

### Fixed-point outputs (`LevelStats`)

- `mean_centi()`: mean × 100, rounded half away from zero (e.g. -5050 = -50.50 dBm).
- `variance_centi()`: population variance × 100 in unit², rounded half up.
- `std_dev_centi()`: ⌊√(population variance × 10000)⌋ (computed from the exact
  integer moments, with the scaled variance rounded half up before the
  integer square root).

Hand derivation for samples {-50, -51}: n = 2, Σx = -101, Σx² = 5101,
n·Σx² − (Σx)² = 10202 − 10201 = 1 → variance = 1/4 = 0.25 dB² (25 centi),
std-dev = 0.5 dB (50 centi), mean = -50.5 dBm (-5050 centi).

### Variance algorithm (deviation from "Welford")

Welford's algorithm exists to avoid catastrophic cancellation in floating
point. Samples here are bounded integers (|x| ≤ 32768 for the i16 domain), so
the crate keeps exact integer moments (`count: u32`, `Σx: i64`, `Σx²: u64`) and
evaluates `n·Σx² − (Σx)²` in `u128`/`i128`. This is exact (no drift, no
rounding until the final fixed-point division), needs no floats and is
overflow-free by construction: with n ≤ 2³²−1, |Σx| < 2⁴⁷ and Σx² < 2⁶², all
intermediate products are < 2⁹⁵. When `count` reaches `u32::MAX` the
accumulator stops updating and sets `is_saturated()`; results stay
consistent with the first `u32::MAX` samples.

### Histogram

`HistogramEdges<B>` holds `B ≥ 1` strictly increasing lower bounds (dBm).
Bucket `i` covers `[lower[i], lower[i+1])`; the last bucket covers
`[lower[B-1], 0]`; samples below `lower[0]` are counted in `below_range()`.

### Sliding window

The window is divided into `WINDOW_BUCKETS = 8` time buckets of
`bucket_ms = ceil(window_ms / 8)`. A query at `now_ms` sums the bucket
containing `now_ms` and the 7 preceding buckets, i.e. it covers between
`7·bucket_ms` and `8·bucket_ms` milliseconds of history (exactly `window_ms`
when `window_ms` is a multiple of 8 and `now_ms` is at a bucket end).
Observations whose bucket has already been overwritten (more than 8 buckets
older than the newest observation on that channel) are not counted in the
window (they still count in the totals and statistics). Observations with a
timestamp after `now_ms` are excluded from that query.

### Overlap / congestion heuristic

2.4 GHz: two channels with centre-frequency distance Δf MHz get an overlap
weight of `max(0, 25 − Δf) × 40` per mille, i.e. 1000 (co-channel), 800 (±1),
600 (±2), 400 (±3), 200 (±4), 0 (±5 or more). This models nominally
20–22 MHz wide transmissions on a 5 MHz grid so that channels within ±4
overlap, as is commonly described for 2.4 GHz planning. Channel 14 is handled
by frequency (Δf to channel 13 is 12 MHz → 520‰). It is a heuristic: it
ignores spectral masks, OFDM vs DSSS shape, 40 MHz operation, transmit power,
duty cycle and non-Wi-Fi interferers.

5 GHz / 6 GHz: 1000‰ for the same channel, 0 otherwise. Different bands: 0.

Congestion of channel `c` = Σ over tracked channels `t` of
`weight(c, t) × count(t)` in milli-observations (u64, saturating), where
`count` is either the total or the windowed count.

### Ranking

`RankKey` units: `Observations` and `WindowedObservations` → count;
`Congestion` and `WindowedCongestion` → milli-observations; `MaxRssi` →
`max_rssi + 128` (0 when the channel has no observation). `busiest` picks the
highest score, `quietest` the lowest; ties go to the smaller channel
(`Channel` orders by band, then number). Untracked candidate channels score 0
(only the congestion keys may be non-zero through neighbours). At most
`MAX_CANDIDATES = 256` candidates are examined.

## Invariants

- Only validated `Channel` and `Observation` values enter the tracker.
- Tracked entries are stored contiguously, sorted by `Channel`; iteration order
  is therefore independent of insertion order.
- At most `N` channels are tracked; a new channel beyond that yields
  `Error::CapacityExhausted` and leaves the table unchanged.
- All counters saturate; no arithmetic can overflow or panic.
- No library code reads a clock.

## Resource limits

Estimate (not measured), 32-bit target: one `ChannelEntry<B>` ≈ 2 (channel)
+ 3 × 32 (`LevelStats`) + 4·B + 4 (histogram) + 96 (window: 8 × u32 + 8 × u64)
+ 16 (first/last seen) ≈ 214 + 4·B bytes, plus `Option` tag/padding.
`ChannelMetrics<14, 8>` ≈ 14 × ~256 ≈ 3.6 KiB. Every operation is O(N) or
O(N × candidates) with N ≤ capacity and candidates ≤ 256. No recursion, no heap.

## Error model

`#[non_exhaustive] enum Error`: `InvalidChannel { band, number }`,
`RssiOutOfRange(i8)`, `NoiseFloorOutOfRange(i8)`, `InvalidHistogramEdges`,
`InvalidWindow`, `CapacityExhausted`. `Debug + Clone + Copy + PartialEq + Eq +
Hash`, `Display` (lowercase), `core::error::Error`.

## Dependencies / features

No runtime dependencies. Features `alloc`, `std` follow the repository
skeleton; no API currently depends on them. Dev-dependency `proptest = "1"`.

## Licensing rationale

Independently authored, `MIT OR Apache-2.0`. Channel arithmetic implemented
from the public channel plan (paraphrased, no standard text copied). No code
from GPL Wi-Fi tools (Kismet, Wireshark, wavemon) was consulted.

## Threat model

Inputs are untrusted driver values: invalid channel numbers and impossible
RSSI values are rejected; counters saturate; timestamps may be out of order or
far in the future without causing panics or unbounded work. A caller-supplied
candidate iterator may be infinite; it is truncated at 256 items. The crate
handles no identifiers (no BSSID/SSID), so no redaction is needed.

## Synthetic examples

```rust,ignore
let edges = HistogramEdges::new([-90, -80, -70, -60])?;
let mut m: ChannelMetrics<14, 4> = ChannelMetrics::new(edges, 8_000)?;
let ch6 = Channel::new(Band::Ghz2_4, 6)?;
m.record(&Observation::new(ch6, -48, 1_000)?.with_noise_floor(-95)?)?;
let quiet = m.quietest([1u8, 6, 11].iter().filter_map(|&n| Channel::new(Band::Ghz2_4, n).ok()),
                       RankKey::Congestion, 2_000);
```

## Acceptance cases

- Channel validation: 2.4 GHz 0/15 rejected, 1/13/14 accepted; 5 GHz 36/165/177
  accepted, 34/38/181 rejected; 6 GHz 1/2/5/233 accepted, 3/237 rejected.
- Centre frequencies: 2.4/1 = 2412, 2.4/13 = 2472, 2.4/14 = 2484,
  5/36 = 5180, 6/1 = 5955, 6/2 = 5935.
- Overlap: 1↔1 = 1000, 1↔5 = 200, 1↔6 = 0, 13↔14 = 520; 5 GHz 36↔40 = 0.
- Statistics: hand-derived {-50, -51} example; single sample has variance 0;
  empty stats return `None`.
- Histogram: edges not strictly increasing / empty rejected; boundary values
  land in the bucket whose lower bound equals them.
- Window: counts expire after 8 buckets; future observations excluded.
- Capacity: N = 0 and N exhausted → `CapacityExhausted`.
- Ranking ties broken by smaller channel; untracked candidate is quietest.
- Property tests: arbitrary sequences never panic; stats min ≤ mean ≤ max.

## Validation status

NOT_RUN.
