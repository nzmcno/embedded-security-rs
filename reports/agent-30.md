# Report agent-30 — ble-tracker-detect

Date: 2026-12-19/20. Phase: authoring only. Nothing was compiled, run or tested. No git operations. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| ble-tracker-detect (P2) | CREATE `embedded-sec-ble-tracker-detect` | crate + `specifications/ble-tracker-detect.md` + `tasks/ble-tracker-detect.md` |

## Research evidence (2026-12-19)

Open documents read (sources S1–S10 in the specification):

- draft-ietf-dult-accessory-protocol-01 (2026-10-27): Service Data 0xFCB2, Network ID, near-owner bit (LSB; 1 near-owner, 0 separated), proprietary payload "SHALL rotate at the same time and interval as the MAC address" (§3.8), rotation 15 min near-owner / 24 h separated / on every transition (§3.5.1), 30-min separation threshold (§3.4.4). Platform alert criteria: §6 is TODO.
- draft-detecting-unwanted-location-trackers-01 (expired): same layout; temporary Network ID table 0x01 Apple, 0x02 Google (§10.1.1).
- Google FHN/FMDN spec: 0xFEAA, frame 0x40 / 0x41 (UTP), EID 20/32 octets, optional XOR-masked hashed flags, ~1024 s rotation; UTP maps to DULT separated; in UTP the EID keeps rotating while the address is fixed (or 24 h — the page is internally inconsistent).
- AirGuard (arXiv:2202.11813): Find My layout (0x004C, 0x12, 0x19), nearby state omits the second key part, detection thresholds 30 min / 3 detections / 400 m, 7 h re-alert limit; iOS thresholds reverse-engineered.
- Please Unstalk Me (PoPETs 2024): AirGuard levels 2/30, 3/60 (default), 5/120; 150 m location clusters; Tile static address and 15-min payload changes; SmartTag modes and rotation; Find My 15 min / 24 h address rotation.
- Who Can Find My Devices? (PoPETs 2021): Find My Table 2 layout, 15-min key windows.
- Yu et al. (USENIX Sec 2024): SmartTag 0xFD5A 20-octet body, privacy ID at 4..12, tag state values 1..6; privacy ID 15 min / 24 h in overmature offline. Bit order of byte 0 inferred from the Fig. 6 example (0x15 = version 1, state 5) and corroborated by AirGuard's source comment and scan filter (0x10 / 0xF8).
- Bluetooth SIG member UUIDs: 0xFCB2 Apple, 0xFD5A Samsung, 0xFEAA Google, 0xFEED/0xFEEC/0xFD84 Tile.
- crates.io: `radiochron` 0.6.0 (generic co-travel, alloc, no tracker formats; verified by source search), `bugsweep` (GitHub-only desktop app, MSRV 1.89), `fnv` 1.0.7 (not needed). GitHub Rust search found no defensive no_std tracker detector.

## Design summary

Data-driven `TrackerRule` table (selector, masked prefix, marker length, body-length range, state rule, stable-fragment rule, confidence); 9 built-in rules each with sources and confidence; `UnknownRegistered` fallback that never assigns a state. Rotation-aware salted FNV-1a-32 `CorrelationKey` (fragment basis only where a source documents stability within a rotation period). `FollowDetector<N>` with K buckets / T seconds / counted states / hold-off / idle expiry; deterministic expiry and eviction (fewest buckets, then least recently seen, then slot). Defaults cited; own choices marked (idle expiry 2 h, 8 buckets, counting NotIndicated, buckets replacing distance).

## Static self-review (as reviewer and compiler)

Checked every file in `src/`, `tests/`, `examples/`, `fuzz/`, docs and the specification: imports and re-exports (module `classify` vs function `classify` live in different namespaces), lifetimes (`Selector::body` elided; `TrackerRule::fragment_of` keeps an explicit lifetime because `&self` is also an input), const-fn bodies (only stable const operations: `while` loops, guarded indexing, `to_le_bytes`, builder methods taking `mut self`), `const BUILTIN_RULES: &[TrackerRule] = &[...]` (const-initializer lifetime extension, no Drop/interior mutability), `[None; N]` (`Entry: Copy`), derives required by tests (`PartialEq`/`Debug` on `Outcome`, `TrackerCandidate`, errors), `#[non_exhaustive]` use from integration tests (field reads and variant construction only), MSRV 1.81 APIs (`split_first_chunk` 1.77, `split_at_checked` 1.80, `is_some_and` 1.70, `core::error::Error` 1.81, let-else; no `is_none_or`), no `unwrap`/`expect`/unchecked indexing in library paths, saturating time and counter arithmetic, bounded loops, every fixture length octet re-derived by hand.

Fixes made during review:

1. `Selector::body` had a needless explicit lifetime (clippy `needless_lifetimes`) — elided.
2. `Entry::check_following` used a bare `self.first_counted_s?;` statement — rewritten as an explicit condition.
3. `tests/classify_formats.rs`: a fixture described as "overrunning structure followed by Tile" actually framed the Tile octets inside a name structure; renamed/re-commented and added a separate "tracker before a malformed tail" test.

## Unresolved issues / assumptions

- Nothing compiled or executed; highest-risk constructs: const builder chain in `BUILTIN_RULES`, array-literal coercions in test `concat(&[&FLAGS, &vec])`, `impl Iterator + '_` over a private `Entry`.
- FNV-1a "foobar" vector (0xBF9CF968) quoted from the reference suite, "a" hand-derived; key inequality assertions assume no 32-bit collision for fixed inputs.
- FMDN 0x40 → NearOwner and SmartTag bit order are inferences (Medium). Apple short-form layout undocumented (Low); a truncated full Find My frame with body 2..=26 is classified as short form.
- Tile identification rests on the SIG UUID assignment plus AirGuard's implementation; Tile has no state, so it counts only via `NotIndicated` (default on; off with `StateFilter::SEPARATED_ONLY`).
- DULT Network ID mapping (0x01/0x02) comes from the expired draft; only the raw octet is exposed.
- License checks for `libfuzzer-sys` remain UNVERIFIED at an exact version.
