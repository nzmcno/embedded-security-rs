# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `classify` / `classify_with`: data-driven recognition of DULT (0xFCB2), Apple Find My (0x004C/0x12), Samsung SmartTag (0xFD5A), Tile (0xFEED) and Google FMDN (0xFEAA 0x40/0x41) advertisements, with separated / near-owner state and confidence; unknown-registered fallback.
- `CorrelationKey`: rotation-aware, per-session salted FNV-1a-32 fingerprints.
- `FollowDetector<N>`: K distinct buckets over T seconds follow rule, info findings, hold-off, deterministic expiry and eviction.
- Static review (reviewer-26, 2026-12-19): crate-root rustdoc links to `classify()` / `classify_with()` disambiguated from the private `classify` module; FNV-1a collision note in `src/fingerprint.rs` corrected (merged entries share one hold-off). No code change.
