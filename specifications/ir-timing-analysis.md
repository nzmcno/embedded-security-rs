# Specification: embedded-sec-ir-timing-analysis

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE (diagnostics layer; protocol decoders written independently from public timing descriptions) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-17 |

## Problem

Assessors and integrators who capture infrared remote-control signals (for example with the
ESP32-S3 RMT peripheral in receive mode, a logic analyser, or a TSOP-style demodulating
receiver) end up with a list of mark/space durations. Before any protocol question can be
answered they need *diagnostics*: how many pulses, what distinct timing classes exist, is there
a common base unit, are there glitches, where do frames start and end, and — only when the
timing matches a publicly documented protocol — what address/command was sent and how
confident the match is. Existing Rust crates decode a fixed set of protocols but do not expose
those diagnostics, tolerances or confidence, and treat non-matching input as "nothing".

## Non-goals

- No IR transmission, replay, encoding or pulse-train generation (receive-only analysis).
- No hardware adapter (RMT/GPIO capture, carrier demodulation). The input is already
  demodulated; converting RMT items or timer captures to durations is an adapter concern.
- No protocol whose timing is not publicly documented; no vendor code databases.
- No learning/"universal remote" features.

## Evidence of gap

Checked 2026-12-19 (crates.io API, GitHub raw sources). Negative search results are not proof
of absence. Queries: `infrared`, `ir remote`, `ir decode`, `nec rc5`, `irp`.

| Crate | Version | URL | License | no_std | What it does | Missing for this capability |
|---|---|---|---|---|---|---|
| infrared | 0.14.2 (2023-01-22) | https://crates.io/crates/infrared, https://github.com/jkristell/infrared/blob/v0.14.2/src/lib.rs | MIT OR Apache-2.0 | yes (`#![no_std]` in src/lib.rs at v0.14.2) | Receivers/decoders for NEC (+16-bit, Samsung, Apple), RC-5, RC-6, Samsung BluRay, Denon; per-protocol `PulseSpans` with fixed tolerances | No Sony SIRC; no pulse statistics, clustering, base-unit estimate, glitch report, frame segmentation report, confidence score or rejection reasons; its `Capture` decoder's `spans()` is `todo!()` (https://github.com/jkristell/infrared/blob/v0.14.2/src/protocol/capture.rs) so the raw-capture path can panic; default features pull `embedded-hal 0.2`; `master` (0.15.0, unreleased) moved to edition 2024 (MSRV > 1.81) |
| irp | 0.3.4 (2025-03-20) | https://crates.io/crates/irp, https://gitlab.freedesktop.org/linux-media/tools/cir | MIT | no (`src/lib.rs` has no `#![no_std]`; depends on `peg`, `xml-rs`, `itertools`, `num`) | IRP notation encoder/decoder, BPF/DFA generation (host tooling) | Host-only, allocation-heavy; not usable on an MCU |
| ir-remote | 0.2.0 (2024-07-26) | https://crates.io/crates/ir-remote | "non-standard" license field | no (depends on `anyhow`) | Programmatic IR *transmit* remote | Transmit-oriented (out of scope), license unclear |
| infrared-rs | 0.3.1 | https://github.com/smarthome-go/infrared-rs | GPL-2.0-only | no | Raspberry Pi receiver | Copyleft (BLOCKED_LICENSE for reuse), host-only |
| oxstack-ir | 0.2.1 | https://crates.io/crates/oxstack-ir | not checked | not checked | NEC *encoder* | Transmit-oriented (out of scope) |

Decision: **CREATE** a diagnostics/analysis crate. `infrared` stays the recommended crate for
*runtime* decoding of the protocols it supports; this crate does not depend on it because (a) the
needed outputs (deviation, confidence, rejection reasons) are not exposed by its API, (b) SIRC is
missing, (c) depending on it would pull its generic `InfraMonotonic` machinery and default
`embedded-hal 0.2` features for three small state machines. The three decoders here are written
independently from the public descriptions below; no code was copied from `infrared`.

### Public protocol sources (cited, paraphrased)

- NEC: SB-Projects, "NEC Protocol", https://www.sbprojects.net/knowledge/ir/nec.php
  (checked 2026-12-19): 9 ms AGC burst + 4.5 ms space; pulse-distance bits, 562.5 µs burst
  (SB-Projects rounds to 560 µs), logical 0 = 1.125 ms total, logical 1 = 2.25 ms total;
  LSB first; address, inverted address, command, inverted command; final 562.5 µs burst;
  repeat code = 9 ms burst + 2.25 ms space + 562.5 µs burst; extended NEC sends a 16-bit
  address instead of address + inverse (an address whose high byte is the inverse of the low
  byte is a normal NEC address).
- RC-5: SB-Projects, "Philips RC-5 Protocol", https://www.sbprojects.net/knowledge/ir/rc5.php:
  bi-phase (Manchester) coding, bit time 1.778 ms (half bit ≈ 889 µs); logical 0 = burst in
  the first half, logical 1 = burst in the second half; 14 bits: S1, S2, toggle, 5 address bits
  (MSB first), 6 command bits (MSB first); extended RC-5 reuses S2 as the inverted 7th command bit.
- Sony SIRC: SB-Projects, "Sony SIRC Protocol", https://www.sbprojects.net/knowledge/ir/sirc.php:
  2.4 ms start burst + 0.6 ms space; pulse-width bits (1.2 ms burst = 1, 0.6 ms = 0), each
  separated by 0.6 ms spaces; LSB first; 7 command bits then 5 (12-bit), 8 (15-bit) or 5 address
  + 8 extended bits (20-bit).

## Public API (sketch)

```rust,ignore
pub enum Level { Mark, Space }
pub struct Pulse { pub level: Level, pub duration_us: u32 }
pub enum PulseTrain<'a> { Pulses(&'a [Pulse]), Alternating { durations: &'a [u32], first: Level } }
pub struct Deglitch<I>;                       // iterator adapter: drops/merges glitches, merges same-level pulses
pub struct Tolerance;                         // percent (0..=50) + absolute floor in µs
pub fn statistics(pulses, glitch_threshold_us) -> TrainStats;
pub struct Clusters<const N: usize>;          // bounded timing classes per level
pub fn cluster<const N: usize>(pulses, Tolerance) -> Clusters<N>;
impl Clusters<N> { pub fn estimate_unit(&self, Tolerance) -> Option<UnitEstimate> }
pub struct Frames<'a>;                        // iterator of Frame { start, end, gap_after_us }
pub fn frames(train, gap_us) -> Frames<'_>;
pub mod nec  { pub fn decode(pulses, Tolerance) -> Result<Fitted<NecMessage>, DecodeError> }
pub mod rc5  { pub fn decode(pulses, Tolerance) -> Result<Fitted<Rc5Frame>, DecodeError> }
pub mod sirc { pub fn decode(pulses, Tolerance) -> Result<Fitted<SircFrame>, DecodeError> }
pub fn identify(frame: PulseTrain, &AnalysisConfig) -> Identification;   // Known(Match) | Unknown(Rejections)
pub fn analyze<const C: usize>(train: PulseTrain, &AnalysisConfig) -> TrainAnalysis<C>;
```

## Input/output formats

- Durations are microseconds (`u32`). `Mark` = carrier present after demodulation (logical
  "burst"). Many TSOP receivers output active-low; the adapter must invert so that a burst is a
  `Mark`. ESP32 RMT items (15-bit duration + level per half) are converted by the adapter.
- Carrier frequency (36/38/40 kHz) is not observable in demodulated input and is never inferred.
- Outputs are fixed-size `Copy` values; no allocation.

## Invariants

- No panics for any input (including `u32::MAX` durations, zero durations, empty trains).
- Every loop is bounded by the input length; decoders stop after the maximum bit count of the
  protocol (NEC 32, RC-5 28 half bits, SIRC 20 bits) and report `TooLong`/`TrailingPulses`.
- Clustering never stores more than `N` classes; extra durations are counted as `unclustered`.
- Arithmetic is saturating or performed in `u64` where products could overflow `u32`.
- `identify` returns `Unknown` with per-protocol rejection reasons when no decoder matches; it
  never guesses a protocol outside NEC/RC-5/SIRC.

## Resource limits (estimates, not measurements)

- `Pulse`: 8 bytes. `Cluster`: ~24 bytes; `Clusters<N>` ≈ 24·N + 32 bytes.
- `TrainAnalysis<C>` ≈ `Clusters<C>` + ~96 bytes. Decoders use < 128 bytes of stack
  (RC-5 keeps a 28-entry half-bit array).
- Work: `analyze` is O(P·C) for P pulses and C classes; `identify` is O(P) (three linear passes).

## Error model

- `Error` (configuration): `InvalidTolerance`, `InvalidGap`.
- `DecodeError` (per decoder): `Empty`, `LeaderMismatch`, `UnexpectedLevel{index}`,
  `TimingMismatch{index}`, `Truncated`, `TooLong`, `TrailingPulses{index}`,
  `UnsupportedBitCount{bits}`, `ManchesterViolation{half_bit}`. All `#[non_exhaustive]`, `Copy`,
  `Display`, `core::error::Error`.

## Confidence model (documented heuristic)

`confidence = 100 − min(100, 2 × mean relative deviation in percent)`; capped at 40 when an
integrity check fails (NEC command not inverse) and at 60 for the three-pulse NEC repeat code.
It ranks candidate matches; it is not a probability.

## Dependencies / features

No dependencies. Features: `alloc` (reserved, no effect), `std` (implies `alloc`). Dev:
`proptest = "1"`.

## Licensing rationale

Independently authored, MIT OR Apache-2.0. Timing facts are paraphrased from public web
descriptions; no code copied from `infrared` (MIT/Apache, compatible anyway) or GPL projects.

## Threat model

Input may be adversarial (noise, injected pulses, hostile capture files). Risks: panics,
unbounded loops, integer overflow, misidentification presented as fact. Mitigations: bounded
iteration, checked arithmetic, explicit confidence + rejection reasons, "unknown" by default.
Decoded addresses/commands are not secrets but `Debug` output is plain values only.

## Synthetic examples

- NEC address 0x59 / command 0x16 (the SB-Projects example values), 67 pulses.
- NEC repeat: `Mark 9000, Space 2250, Mark 562`.
- RC-5 address 5 / command 0x35, toggle 0 (SB-Projects example values), 19 pulses.
- SIRC-12 address 1 / command 19 (SB-Projects example values), 25 pulses.

## Acceptance cases

- The synthetic examples decode to the stated values with confidence ≥ 90 at ±0 jitter.
- ±20 % jitter within the default 25 % tolerance still decodes; a pulse 2× off is rejected with
  `TimingMismatch` at the correct index.
- NEC with a broken command inverse decodes with `NecKind::CommandCheckFailed` and confidence ≤ 40.
- Empty / single-pulse / all-space / `u32::MAX` trains never panic; `identify` → `Unknown`.
- Frame segmentation splits on spaces ≥ gap and ignores leading spaces.
- Clustering with N smaller than the distinct classes reports `unclustered > 0`.

## Validation status

NOT_RUN.
