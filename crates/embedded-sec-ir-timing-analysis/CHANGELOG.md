# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Pulse-train views (`PulseTrain`), glitch filter (`Deglitch`), statistics, bounded timing
  clustering with base-unit estimate, frame segmentation.
- Receive-only NEC (incl. extended address, repeat code), RC-5 (incl. extended) and Sony SIRC
  (12/15/20-bit) decoders with timing fit; `identify` with heuristic confidence and
  per-protocol rejection reasons.
