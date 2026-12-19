# Changelog

## Unreleased

- RC-5: a final space is accepted as the trailing gap only if it lasts at least the new
  `rc5::MIN_TRAILING_GAP_US` (4 half bits = 3556 µs); a shorter non-zero final space now
  yields `DecodeError::Truncated` instead of being ignored. A zero-length final space is
  ignored. Behaviour change for direct `rc5::decode` callers that pass captures ending in a
  short space; frames from `frames()` are unaffected (followup-03, reviewer-16 open item).
- Tests for the threshold boundary, short final spaces, last-bit-0 frames and a proptest round
  trip with a trailing gap. Not executed.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Pulse-train views (`PulseTrain`), glitch filter (`Deglitch`), statistics, bounded timing
  clustering with base-unit estimate, frame segmentation.
- Receive-only NEC (incl. extended address, repeat code), RC-5 (incl. extended) and Sony SIRC
  (12/15/20-bit) decoders with timing fit; `identify` with heuristic confidence and
  per-protocol rejection reasons.
