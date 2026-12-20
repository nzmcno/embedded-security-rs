# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- NVS page/entry/item decoding, ROM-semantics CRC-32, `assess` findings and encryption
  posture, `summarize`, `assess_key_partition`, key redaction, fuzz target.
- Static review (reviewer-27, 2026-12-19): added hand-derived single-byte CRC tests;
  cross-check cost documented more precisely. No API change.
