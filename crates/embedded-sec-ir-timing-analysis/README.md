# embedded-sec-ir-timing-analysis

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Receive-only diagnostics for **demodulated** infrared remote-control pulse trains, for
integrators and assessors analysing signals from equipment they are authorized to examine.
Given mark/space durations in microseconds (e.g. converted from ESP32-S3 RMT receive items,
a timer input capture or a logic-analyser export) it reports pulse statistics, distinct timing
classes, an estimated base unit, glitches and frame boundaries, and — only for protocols with
publicly documented timing (NEC, Philips RC-5, Sony SIRC) — the decoded address/command with
integrity checks, a timing fit and a heuristic confidence. Anything else is reported as
`Unknown`, with the reason each decoder rejected it. There is no transmit, encode or replay
functionality.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no effect yet |
| `std` | no | implies `alloc` |

## Example

```rust,ignore
use embedded_sec_ir_timing_analysis::{
    analyze, frames, identify, AnalysisConfig, Identification, Level, PulseTrain, TrainAnalysis,
};

let durations: &[u32] = &[9000, 2250, 560, 40_000]; // NEC repeat code + gap
let train = PulseTrain::alternating(durations, Level::Mark);
let config = AnalysisConfig::default(); // ±25 % / 60 µs, glitch < 100 µs, frame gap 10 ms

let summary: TrainAnalysis<8> = analyze(train, &config);
println!("{} pulses, {} frames, unit {:?}", summary.stats.pulses, summary.frames,
         summary.unit.map(|u| u.unit_us));

for frame in frames(train, config.frame_gap_us) {
    if let Some(sub) = train.frame(&frame) {
        if let Identification::Known(m) = identify(sub, &config) {
            println!("{:?} (confidence {})", m.decoded, m.confidence.value());
        }
    }
}
```

See `examples/analyze_capture.rs`.

## Input contract

- Durations in µs, already demodulated: `Level::Mark` = carrier burst present. Active-low
  receiver outputs must be inverted by the adapter. Carrier frequency is not observable and
  never inferred.
- Two layouts: `PulseTrain::Pulses(&[Pulse])` or `PulseTrain::Alternating { durations, first }`.

## Resource use (estimates, not measurements)

- `Pulse` 8 bytes; `Clusters<N>` ≈ 24·N + 32 bytes; `TrainAnalysis<C>` ≈ `Clusters<C>` + ~96 bytes.
- Decoders: < 128 bytes of stack each (RC-5 keeps a 28-entry half-bit array).
- Work: `analyze` O(pulses × C); `identify` three linear passes; no allocation anywhere.

## Limitations and unsupported cases

- Only NEC, RC-5 and SIRC; RC-6, Denon, Samsung, Sharp, JVC, Panasonic/Kaseikyo etc. are
  reported as `Unknown`. NEC vendor variants that violate the command inverse are reported as
  `CommandCheckFailed`, not as a named vendor protocol.
- Confidence is a ranking heuristic (see `Confidence`), not a probability.
- Clustering is greedy and order dependent; the unit estimate is a diagnostic.
- Frame segmentation uses one fixed gap threshold; protocols with long intra-frame spaces
  need a larger `frame_gap_us`.
- `Deglitch` absorbs glitches into the preceding pulse; leading glitches are dropped.
- RC-5 toggle semantics across repeated frames are not tracked (single-frame analysis).
- RC-5 accepts a final space only as an inter-frame gap of at least
  `rc5::MIN_TRAILING_GAP_US` (4 half bits = 3556 µs, a conservative crate choice; SB-Projects
  gives ~89 ms idle between 114 ms repeats). A shorter non-zero final space is reported as
  `DecodeError::Truncated`; a zero-length final space is ignored. The threshold is fixed, not
  configurable. Frames from `frames()` end on a mark and are unaffected.

## Reused crates vs. new code

All code is new. [`infrared`](https://crates.io/crates/infrared) (0.14.2, MIT OR Apache-2.0)
remains the recommended runtime decoder for its protocols; this crate adds what it does not
expose (statistics, clustering, unit estimate, glitch/frame reports, timing fit, confidence,
rejection reasons, SIRC). See `docs/design.md` and `../../specifications/ir-timing-analysis.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
