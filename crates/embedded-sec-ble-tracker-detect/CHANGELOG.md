# Changelog

## Unreleased

- **Behaviour change:** a DULT proprietary payload is a correlation fragment only from 6 octets (draft-ietf-dult-accessory-protocol-01 §3.8); shorter payloads correlate by address. New `FragmentRule::RestAtLeast { offset, min_len }`.
- **Behaviour change:** Google FMDN frames without UTP (0x40) report `NotIndicated` with `Low` confidence instead of `NearOwner` / `Medium`, so the default follow policy counts them.
- **Behaviour change:** the Apple Find My short form matches only the 4-octet body `12 02 xx xx`; every other undocumented type-0x12 body is `UnknownRegistered` (`NotIndicated`), including a truncated full frame.
- Tile's second SIG member UUID 0xFEEC is recognised (`NotIndicated`, `Low`). `BUILTIN_RULES` now has 10 entries; the FMDN rules moved from indices 5–8 to 6–9.
- Documented that the follow span covers uncounted (near-owner) periods; no behaviour change.
- `examples/follow.rs` now shows a separated DULT accessory, a near-owner DULT accessory and a Tile.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `classify` / `classify_with`: data-driven recognition of DULT (0xFCB2), Apple Find My (0x004C/0x12), Samsung SmartTag (0xFD5A), Tile (0xFEED) and Google FMDN (0xFEAA 0x40/0x41) advertisements, with separated / near-owner state and confidence; unknown-registered fallback.
- `CorrelationKey`: rotation-aware, per-session salted FNV-1a-32 fingerprints.
- `FollowDetector<N>`: K distinct buckets over T seconds follow rule, info findings, hold-off, deterministic expiry and eviction.
- Static review (reviewer-26, 2026-12-19): crate-root rustdoc links to `classify()` / `classify_with()` disambiguated from the private `classify` module; FNV-1a collision note in `src/fingerprint.rs` corrected (merged entries share one hold-off). No code change.
