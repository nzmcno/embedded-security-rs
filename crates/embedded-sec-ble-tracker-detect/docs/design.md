# Design

## Problem

Give a person carrying a small receive-only device (ESP32-S3 class) a
reliable, privacy-preserving answer to "is an unknown location tracker that
is separated from its owner travelling with me?", using the advertisement
semantics published by the IETF DULT working group, the Apple/Google joint
draft, Google's FMDN specification and peer-reviewed anti-stalking research.

## Non-goals

- Locating, following or identifying any person or tracker owner; long-term
  or cross-session identifiers; coordinates.
- Constructing, emitting, emulating, cloning or spoofing advertisements.
- GATT interaction (play sound, identifier retrieval) — separate,
  owner-protected DULT procedures.
- Owner-accessory suppression (caller filters its own accessories first).
- RSSI ranging, radio control, clocks, persistence.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (crates.io API queries and GitHub repository search; full
table in `../../specifications/ble-tracker-detect.md`). Negative search
results are not proof of absence.

- `radiochron` 0.6.0 (MIT OR Apache-2.0,
  https://github.com/sergii-ziborov/radiochron): generic BLE co-travel and
  persistence rules, `no_std + alloc`, iBeacon/Eddystone identities; no
  tracker-format recognition or separated-state logic (code search for
  FCB2 / FD5A / "Find My" found nothing).
- `bugsweep` 0.3.0 (MIT, https://github.com/danjdewhurst/bugsweep): desktop
  application (btleplug, rusqlite, eframe; edition 2024, MSRV 1.89); not on
  crates.io; not a library.
- AirGuard (Apache-2.0, Kotlin): reference Android/iOS app; not Rust.

Decision: CREATE.

## Public API

- Rules (`rules.rs`): `TrackerFormat`, `SeparationState`, `Confidence`,
  `Selector`, `Prefix`, `ValueSet`, `StateRule`, `FragmentRule`,
  `TrackerRule` (const builder), `BUILTIN_RULES`.
- Classification (`classify.rs`): `classify(adv)`, `classify_with(adv,
  tables)`, `TrackerCandidate` (format, state, confidence, raw DULT network
  id, `has_stable_fragment`).
- Keys (`fingerprint.rs`): `SessionSalt`, `CorrelationKey::derive`,
  `KeyBasis`.
- Follow rule (`follow.rs`): `LocationBucket`, `StateFilter`,
  `FollowPolicy` (presets `balanced`/`conservative`/`sensitive`),
  `Sighting`, `FollowDetector<N>` (`observe`, `expire`, `get`, `tracked`,
  `clear`), `Outcome`, `Finding`, `FindingKind`, `Severity`, `Tracked`.
- Errors (`error.rs`): `PolicyError`, `ObserveError`.

## Input/output formats

Input is concatenated AD structures (Core Vol 3 Part C §11). Only AD types
0xFF (company id, LE) and 0x16 (16-bit UUID, LE) are inspected. "Body" is the
data after the 2-octet identifier. A rule fully matches when the selector,
the masked prefix (≤ 4 octets) and the inclusive body-length range all match;
it marker-matches when the selector and its first `marker_len` prefix octets
match. First full match in AD order (rules in table order) wins; otherwise
the first marker match yields `UnknownRegistered(selector)`, `NotIndicated`,
`Low`.

Rotation-aware correlation: if the matched rule documents a fragment that is
stable for a whole rotation period, the key is
`FNV-1a(salt ‖ 0x01 ‖ format tag ‖ fragment)`; else
`FNV-1a(salt ‖ 0x02 ‖ format tag ‖ address)`. Choices per format:

| Format | Basis | Why |
|---|---|---|
| DULT | payload (if non-empty) | §3.8: payload rotates with the address |
| Find My full | key bytes | address derived from the same rotating key |
| Find My short | address | layout undocumented |
| SmartTag | privacy ID | constant 15 min / 24 h; aging counter & signature change every 15 min |
| Tile | address | payload changes every 15 min; address static |
| FMDN 0x41 (UTP) | address | EID keeps rotating, address fixed / 24 h |
| FMDN 0x40 | EID | EID and address rotate together |

Output: typed findings without addresses, payloads, fragments or bucket ids.

## Invariants

- No panics, no allocation, no recursion; `classify` work ≤
  `adv.len()/2 × Σ rules`.
- `UnknownRegistered` is always `NotIndicated` + `Low` + no fragment.
- `FollowDetector`: `len() ≤ N`; distinct buckets per identity ≤ 8;
  sightings older than the newest accepted are rejected (no state change);
  expiry when `now − last_seen > idle_expiry_s`; eviction victim = min
  (distinct buckets, last_seen, slot index).
- `CandidateFollowing` only on a counted sighting, when distinct counted
  buckets ≥ K and counted span ≥ T, at most once per hold-off period.
- Info findings at most once per entry (`SeparatedTrackerNearby` when the
  state is separated; `UnknownRegisteredTracker` for unknown layouts).

## Resource limits (estimates)

- `Entry`: key 4 + format ~6 + state 1 + 4×u64 times 32 + 2×`Option<u64>`
  32 + buckets 32 + counters ~6 → ≈ 112–128 octets for `Option<Entry>`.
  `FollowDetector<N>` ≈ `N × 120 + 64` octets. Not measured.
- `classify` uses a handful of slices and one `Option<TrackerCandidate>`
  (< 128 octets of stack, estimate).

## Error model

`PolicyError::{MinBucketsOutOfRange, ZeroIdleExpiry, NoCountedStates}`,
`ObserveError::{NoCapacity, TimeRegression}`; `#[non_exhaustive]`, `Copy`,
`Display`, `core::error::Error`. Absence of a tracker is `None`, not an
error.

## Dependencies and features

None at runtime. `alloc`/`std` features reserved. Dev: `proptest`. Fuzz:
`libfuzzer-sys`. No dependency on other packages in this repository
(`embedded-sec-ble-ad-analysis` offers a fuller AD parser; a 40-line private
walker keeps this package splittable).

## Threat model

- **Abuse for tracking people.** The only output is "an unknown tracker
  appears to travel with this scanner". Keys are salted per session, 32-bit,
  in RAM; no address/payload/fragment export; no coordinates; no emission
  API. FNV-1a is non-cryptographic: acceptable because keys never leave RAM
  and the salt is never exported (see `src/fingerprint.rs`).
- **Adversarial or flooding advertisements.** Bounded parsing; eviction keeps
  multi-bucket identities. Floods can produce extra Info findings.
- **Evasion.** Fast-rotating, undocumented or never-separated trackers are
  missed; Apple status 0x00 lost-device behaviour and modified firmware
  (AirGuard 2022 §3.5, §5.3) are not specially handled.
- **False positives.** Companions' trackers in separated state, public
  transport; mitigated by K/T thresholds and the hold-off, not eliminated.

## Open questions

- DULT Network ID registry (IANA) values once assigned.
- Whether FMDN 0x40 should be `NotIndicated` rather than `NearOwner`.
- Apple short-form (nearby) layout documentation; Find My device-type bits
  (AirGuard 2022 Table 3 reports bits 2–3, numbering ambiguous) are not used.
- SmartTag overmature transition: 24 h (Yu et al.) vs. 8 h (PoPETs 2024);
  irrelevant to classification, relevant to expected detection latency.
- Hardware validation of scan duty cycle vs. 15-minute rotations.
