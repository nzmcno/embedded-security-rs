# Design

## Problem

Turn demodulated IR mark/space durations into diagnostics (statistics, timing classes, base
unit, glitches, frames) and, for publicly documented protocols only, a decoded message with a
timing fit and heuristic confidence. See `../../specifications/ir-timing-analysis.md`.

## Non-goals

Transmit/encode/replay, hardware capture, carrier demodulation, undocumented protocols,
vendor code databases.

## Evidence of gap (links, date checked)

2026-12-19: `infrared` 0.14.2 (no SIRC, no diagnostics, `Capture::spans()` is `todo!()`),
`irp` 0.3.4 (host-only), `ir-remote` 0.2.0 (transmit, unclear license), `infrared-rs` (GPL).
Details and URLs in the specification.

## Public API

- `pulse`: `Level`, `Pulse`, `PulseTrain` (zero-copy view over two layouts), `PulseIter`,
  `Deglitch` (iterator adapter).
- `tolerance`: `Tolerance` (percent ≤ 50 + absolute floor).
- `stats`: `statistics`, `TrainStats`, `LevelStats`.
- `cluster`: `cluster`, `Clusters<N>`, `Cluster`, `UnitEstimate`, `MAX_UNIT_MULTIPLE`.
- `frames`: `frames`, `Frames`, `Frame`.
- `fit` (internal `Reader`): `TimingFit`, `Confidence`, `Fitted<T>`.
- `protocol`: `nec`, `rc5`, `sirc` decoders, `identify`, `Decoded`, `Protocol`, `Match`,
  `Rejections`, `Identification`.
- `analysis`: `analyze`, `AnalysisConfig`, `TrainAnalysis<C>`.

Decoders accept any `IntoIterator<Item = Pulse>` so callers can chain `Deglitch` or their own
adapters; `identify`/`analyze` take a `PulseTrain` because they need several passes.

## Input/output formats

µs durations; `Mark` = carrier present. Outputs are `Copy` values.

## Invariants

- No panics, no `unsafe`, no allocation; all indexing via `get`/`get_mut`.
- Loops bounded by input length; decoders additionally by protocol maxima.
- Decoders skip leading spaces and accept exactly one trailing space after a complete frame.
  RC-5 additionally requires that final space to be an inter-frame gap: at least
  `rc5::MIN_TRAILING_GAP_US` = 4 half bits = 3556 µs, otherwise `DecodeError::Truncated`
  (a zero-length final space is ignored, like a frame ending on a mark). Derivation: the
  longest in-frame RC-5 space is 2 half bits (1778 µs), at most 2667 µs under the maximum
  ±50 % tolerance; SB-Projects (rc5.php, checked 2026-12-19) gives a ~25 ms message repeated
  every 114 ms, i.e. ~89 ms idle between repeats. The threshold is a conservative crate
  choice, not a protocol constant, and is not configurable (the decoder signature takes only a
  `Tolerance`). Frames produced by `frames()` exclude the gap, so they end on a mark and are
  unaffected. NEC and SIRC still accept any final space (their last pulse is a mark).
- Ambiguous durations resolve to the nearest nominal value (ties: first candidate).

## Resource limits (estimates)

See README. `Clusters<N>` is the only const-generic capacity.

## Error model

`Error` for configuration (`InvalidTolerance`, `InvalidGap`); `DecodeError` per decoder with
pulse indices. `identify` never fails: it returns `Unknown(Rejections)`.

## Dependencies and features

None at runtime. `alloc`/`std` reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys`.

## Threat model

Adversarial captures (noise, crafted durations) can at worst produce `Unknown` or a
low-confidence match; arithmetic is saturating/u64; work is linear. A confident decode is not
proof of the transmitter's identity — IR frames carry no authentication.

## Open questions

- Should a `rmt` adapter feature convert ESP32 RMT items (15-bit duration + level halves)?
  Deferred: belongs in an `ESP32_ADAPTER` package.
- Add RC-6 / Sharp / JVC once public timing references are reviewed.
- Multi-frame context (NEC repeat after frame, RC-5 toggle tracking).
