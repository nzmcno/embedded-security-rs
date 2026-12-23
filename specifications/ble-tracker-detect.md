# Specification: embedded-sec-ble-tracker-detect

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-30 |

## Problem

People who fear that an unknown Bluetooth location tracker (AirTag-class tag)
has been hidden in their belongings need an *anti-stalking* detector that runs
on a small receive-only device (ESP32-S3 badge, keyring, bike computer) and
answers one question: "is an unknown tracker that is separated from its owner
travelling with me?" The IETF DULT working group and the Apple/Google joint
draft define how compliant accessories advertise that state; academic work
(AirGuard, Heinrich et al.) documents the formats of pre-DULT trackers and a
practical "seen in K distinct places over T minutes" rule.

This package provides:

1. `classify(adv)`: data-driven recognition of documented tracker
   advertisement formats in caller-supplied AD structures, returning format,
   separated/near-owner state (only when the format documents it) and
   confidence. Unknown layouts are never guessed: a registered tracker marker
   with an undocumented layout is reported as `UnknownRegistered` with state
   `NotIndicated`.
2. A per-session, salted, non-reversible 32-bit FNV-1a correlation key that is
   rotation-aware: it uses a documented stable payload fragment where a source
   documents one within a rotation period, otherwise the address.
3. `FollowDetector<N>`: fixed-capacity, deterministic follow rule over
   (time, coarse caller-supplied location bucket id, key, format, state).

## Non-goals

- No locating, tracking or identifying of any specific person or tracker
  owner; no long-term identification (keys are per-session, in RAM only).
- No impersonation, cloning, spoofing or emulation of any tracker; no
  advertisement *construction* API; no GATT interaction (play-sound, identifier
  retrieval) — those are separate, owner-protected DULT procedures.
- No coordinates: location is a caller-assigned coarse bucket id (`u32`).
- No RSSI distance estimation, no radio control, no clock access.
- No decryption of FMDN hashed flags or Apple status semantics beyond what the
  cited sources document.
- No owner-accessory suppression (DULT §6.1 is a platform/owner function; the
  caller filters its own accessories before feeding the detector).

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence.

| Candidate | Version | URL | License | no_std | What it does | Missing |
|---|---|---|---|---|---|---|
| `radiochron` | 0.6.0 | https://crates.io/crates/radiochron, https://github.com/sergii-ziborov/radiochron | MIT OR Apache-2.0 | `no_std + alloc` (`ble` feature, per README) | Generic BLE history/risk: persistent unknowns, co-travel across movement sessions; iBeacon/Eddystone identities; FNV-1a-64 identity hashing (`src/ble/fingerprint.rs` uses `alloc::{String, Vec}`) | Requires `alloc`; no recognition of DULT (0xFCB2), Find My (0x004C/0x12), SmartTag (0xFD5A), Tile (0xFEED) or FMDN (0xFEAA 0x40/0x41) layouts; no separated-state logic (GitHub code search for FCB2/FD5A/"Find My" returned nothing) |
| `bugsweep` | 0.3.0 (GitHub only; crates.io API: "does not exist") | https://github.com/danjdewhurst/bugsweep | MIT | no (edition 2024, rust-version 1.89, btleplug, rusqlite, eframe) | Laptop CLI/GUI radio check for trackers | Desktop application, not an embeddable no_std library |
| `fnv` | 1.0.7 | https://crates.io/crates/fnv | MIT OR Apache-2.0 | yes (std feature optional) | FNV hasher | Only the hash; an 8-line inline FNV-1a-32 avoids a dependency (non-cryptographic, see below) |
| AirGuard (Android, Kotlin) | main | https://github.com/seemoo-lab/AirGuard | Apache-2.0 | n/a | Reference anti-stalking app | Not Rust. Used only as corroborating evidence for documented identifiers; no code copied or translated |

crates.io queries (API, 2026-12-19): "airtag", "tracker detection",
"unwanted tracker", "find my", "dult", "airguard", "bluetooth tracker",
"smarttag", "stalker", "fast pair", "tracker ble". GitHub repository search
(Rust): "tracker detection airtag", "unwanted tracker", "DULT", "airtag",
"findmy" — results were firmware dumping, key export, sound triggering or
self-hosted Find My servers; none is a defensive no_std detector.

Decision: **CREATE**.

## Sources (open documents)

| Id | Source | URL |
|---|---|---|
| S1 | IETF DULT WG, *Detecting Unwanted Location Trackers Accessory Protocol*, draft-ietf-dult-accessory-protocol-01 (27 Oct 2026), Ledvina, Lazarov, Detwiler, Polatkan | https://datatracker.ietf.org/doc/draft-ietf-dult-accessory-protocol/ , https://www.ietf.org/archive/id/draft-ietf-dult-accessory-protocol-01.txt |
| S2 | Apple/Google joint individual draft, *Detecting Unwanted Location Trackers*, draft-detecting-unwanted-location-trackers-01 (20 Dec 2023, expired) | https://datatracker.ietf.org/doc/draft-detecting-unwanted-location-trackers/ , https://www.ietf.org/archive/id/draft-detecting-unwanted-location-trackers-01.txt |
| S3 | Google Fast Pair *Find Hub Network (FHN, formerly FMDN)* extension specification | https://developers.google.com/nearby/fast-pair/specifications/extensions/fmdn |
| S4 | Heinrich, Bittner, Hollick, *AirGuard – Protecting Android Users From Stalking Attacks By Apple Find My Devices*, arXiv:2202.11813 (2022) | https://arxiv.org/abs/2202.11813 |
| S5 | Heinrich, Würsching, Hollick, *Please Unstalk Me: Understanding Stalking with Bluetooth Trackers and Democratizing Anti-Stalking Protection*, PoPETs 2024(3) 353–371, DOI 10.56553/popets-2024-0082 | https://petsymposium.org/popets/2024/popets-2024-0082.php |
| S6 | Heinrich, Stute, Kornhuber, Hollick, *Who Can Find My Devices?*, PoPETs 2021(3) 227–245, DOI 10.2478/popets-2021-0045 | https://arxiv.org/abs/2103.02282 |
| S7 | Yu, Henderson, Tiu, Haines, *Security and Privacy Analysis of Samsung's Crowd-Sourced Bluetooth Location Tracking System*, USENIX Security 2024; arXiv:2210.14702 | https://arxiv.org/abs/2210.14702 |
| S8 | Bluetooth SIG Assigned Numbers, member 16-bit UUIDs (`member_uuids.yaml`) | https://bitbucket.org/bluetooth-SIG/public/raw/main/assigned_numbers/uuids/member_uuids.yaml |
| S9 | AirGuard source (Apache-2.0), device type definitions (corroboration only) | https://github.com/seemoo-lab/AirGuard/tree/main/app/src/main/java/de/seemoo/at_tracking_detection/database/models/device/types |
| S10 | Bluetooth Core Spec Vol 3 Part C §11 (AD structure); Supplement to the Core Specification Part A §1.4 (Manufacturer Specific Data), §1.11 (Service Data); multi-octet fields little-endian | https://www.bluetooth.com/specifications/specs/ |

## Identification table (built-in rules; order = precedence)

"Body" = AD data after the 2-octet company identifier (AD type 0xFF) or after
the 2-octet 16-bit service UUID (AD type 0x16). Identifiers are little-endian
on the wire (S10). Offsets are body offsets.

| # | Format | Selector | Prefix (mask) / marker | Body length | State | Stable fragment (within rotation) | Confidence | Sources |
|---|---|---|---|---|---|---|---|---|
| 0 | DULT accessory | Service Data 0xFCB2 | none / marker = selector | 2..=24 | body[1] bit 0: 1 = near-owner, 0 = separated | body[2..] proprietary payload, only if ≥ 6 octets ("SHALL rotate at the same time and interval as the MAC address"; owner-recognisable value "6 bytes minimum", S1 §3.8); otherwise none (address) | High | S1 §3.4.2 Table 1, §3.5.1, §3.6–3.9; S2 §3.4.2, §3.8 |
| 1 | Apple Find My (offline-finding, full key) | Mfr 0x004C | 0x12 0x19 / marker 0x12 | 27 | Separated (full key only advertised after separation, S4 §2.2.2) | body[3..26] public-key bytes + key bits (address and key rotate together, S6 §6.2, §8.2) | High | S6 Table 2; S4 Table 1, §2.2.1–2.2.2; S5 §2.1.2 |
| 2 | Apple Find My (nearby, short) | Mfr 0x004C | 0x12 0x02 / marker 0x12 | 4 | Near-owner ("does not advertise the second part", S4 §2.2.2) | none (address) | Low (the length value 0x02 is not printed in S4/S6; other lengths ⇒ unknown-registered) | S4 §2.2.2, Table 1 (octet after 0x12 = data length); S9 `AppleFindMy.getConnectionState` (length ≠ 0x19 ⇒ connected) |
| 3 | Samsung SmartTag | Service Data 0xFD5A | body[0] & 0xF8 = 0x10 (version 1, adv type 0) / marker = selector | 20 | body[0] & 0x07: 1 premature offline, 2 offline, 3 overmature offline ⇒ separated; 4 paired, 5/6 connected ⇒ near-owner; 0, 7 ⇒ not indicated | body[4..12] privacy ID (stable 15 min; 24 h in overmature offline; aging counter and signature change every 15 min, S7 §4.5.1) | Medium (bit order inferred from S7 Fig. 6 example 0x15 and S9) | S7 §4.5.1 Fig. 6, Table 12; S5 §2.1.4; S9 `SamsungTracker` |
| 4 | Tile | Service Data 0xFEED | none | 0..=252 | Not indicated (Tile does not differentiate owner proximity, S5 §2.1.3) | none — payload changes every 15 min, address static (S5 §2.1.3) | Medium (layout undocumented; UUID registered to Tile, Inc.) | S8; S5 §2.1.3; S9 `Tile` |
| 5 | Tile (second UUID) | Service Data 0xFEEC | none | 0..=252 | Not indicated | none (address), as row 4 | Low (registration only; use and layout undocumented) | S8 (0xFEEC and 0xFEED both "Tile, Inc.", checked 2026-12-23) |
| 6 | Google FMDN, UTP (160-bit EID) | Service Data 0xFEAA | 0x41 / marker 0x41 | 21..=22 | Separated ("UTP mode … maps to the separated state", S3) | none — in UTP the EID keeps rotating while the address is fixed / 24 h (S3) | High | S3 "Advertised frames", "Unwanted tracking protection mode", "ID rotation" |
| 7 | Google FMDN, UTP (256-bit EID) | Service Data 0xFEAA | 0x41 / marker 0x41 | 33..=34 | Separated | none | High | S3 |
| 8 | Google FMDN, normal (160-bit EID) | Service Data 0xFEAA | 0x40 / marker 0x40 | 21..=22 | Not indicated (S3 maps only UTP to a DULT state; UTP starts on a relayed request, not on separation, so 0x40 does not imply near-owner) | body[1..21] EID (EID and address rotate together, ~1024 s, S3) | Low | S3 "Unwanted tracking protection mode", "ID rotation", DULT guidelines |
| 9 | Google FMDN, normal (256-bit EID) | Service Data 0xFEAA | 0x40 / marker 0x40 | 33..=34 | Not indicated | body[1..33] EID | Low | S3 |

DULT Network ID values (S2 §10.1.1 Table 22, temporary): 0x01 Apple Inc.,
0x02 Google LLC; 0x00 and 0xFF reserved. The WG draft (S1 §3.7) removed the
table pending an IANA registry, so the crate exposes the raw octet only
(confidence Medium for the mapping, documented, not decoded).

Rotation periods recorded: DULT near-owner 15 min, separated 24 h, rotate on
every state transition (S1 §3.5.1); Find My 15 min near owner / 24 h separated
(S5 §2.1.2; S6 §6.2); SmartTag privacy ID 15 min, 24 h in overmature offline
(S7); FMDN ~1024 s + random 1–204 s, address fixed or 24 h in UTP (S3); Tile
address static (S5 §2.1.3).

Unknown-registered: when a rule's selector and its first `marker_len` prefix
octets match but the rest of the documented layout (remaining prefix, body
length) does not, and no other rule matches fully, `classify` returns format
`UnknownRegistered(selector)`, state `NotIndicated`, confidence `Low`, no
fragment. This includes every type-0x12 Apple body other than rows 1 and 2,
e.g. a truncated full frame. Apple 0x004C messages without the 0x12 type (iBeacon, Continuity)
and Eddystone 0xFEAA frames other than 0x40/0x41 are *not* markers and yield
`None`.

## Follow rule defaults

| Parameter | Default | Source / rationale |
|---|---|---|
| Distinct location buckets K | 3 | S5 §2.4.1 (AirGuard "medium": "seen at three distinct locations") |
| Minimum span T | 60 min | S5 §2.4.1 (medium: ≥ 60 min); S4 §4.1.2 used 30 min |
| Presets | conservative 5 / 120 min; sensitive 2 / 30 min | S5 §2.4.1 (low / high security levels) |
| Bucket size guidance | caller clusters of ~150 m radius | S5 §2.4.1 (clustered locations, 150 m radius); bucket ids replace S4's 400 m distance check — **our choice** |
| Counted states | Separated + NotIndicated | S1/S2 (separated state is the detection target); S5 Table 1 (Tile a potential threat at all times) — **our choice** to include NotIndicated |
| Re-alert hold-off | 7 h | S4 §4.1.2 check (4) |
| Idle expiry | 2 h | **our choice** (must exceed scan gaps; S4 §4.1.1 Android scans at most every 15 min) |
| Max distinct buckets stored | 8 | **our choice** (bounds RAM; K ≤ 8) |

Rule: an entry raises `CandidateFollowing` when, counting only sightings
whose state is in `counted_states`, it has been seen in ≥ K distinct buckets
and `last_counted − first_counted ≥ T`, and no `CandidateFollowing` was raised
for it in the last hold-off period. Uncounted sightings (near-owner by
default) add no bucket and do not move the span endpoints, but they keep the
entry from idle expiry, so the span can cover an uncounted period; S5 §2.4.1
states no continuity requirement. Not-indicated trackers (Tile, FMDN 0x40,
unknown-registered) can raise `CandidateFollowing` by default and cannot under
`StateFilter::SEPARATED_ONLY`. FMDN 0x40 identities last about 1024 s (S3),
below T in every preset, so a spec-following tag alerts only once in UTP.

## Public API (sketch)

```rust,ignore
pub enum TrackerFormat { DultAccessory, AppleFindMy, SamsungSmartTag, Tile, GoogleFmdn, UnknownRegistered(Selector), Custom(u16) }
pub enum SeparationState { Separated, NearOwner, NotIndicated }
pub enum Confidence { Low, Medium, High }
pub enum Selector { ManufacturerData { company_id: u16 }, ServiceData16 { uuid: u16 } }
pub struct Prefix; pub struct ValueSet; pub enum StateRule; pub enum FragmentRule;
pub struct TrackerRule;               // const builder: new(format, selector, confidence).with_*()
pub const BUILTIN_RULES: &[TrackerRule];
pub fn classify(adv: &[u8]) -> Option<TrackerCandidate<'_>>;
pub fn classify_with<'a>(adv: &'a [u8], tables: &[&[TrackerRule]]) -> Option<TrackerCandidate<'a>>;
pub struct SessionSalt([u8; 16]);     // Debug redacted
pub struct CorrelationKey(u32);       // derive(&salt, &candidate, &address)
pub enum KeyBasis { StableFragment, Address }
pub struct LocationBucket(pub u32);
pub struct Sighting { time_s, bucket, key, format, state }
pub struct FollowPolicy { min_buckets, min_span_s, counted_states, idle_expiry_s, realert_holdoff_s }
pub struct FollowDetector<const N: usize>;
impl<const N: usize> FollowDetector<N> {
    pub fn new(policy) -> Result<Self, PolicyError>;
    pub fn observe(&mut self, &Sighting) -> Result<Outcome, ObserveError>;
    pub fn expire(&mut self, now_s) -> usize;
    pub fn tracked(&self) -> impl Iterator<Item = Tracked> + '_;
}
pub struct Finding { kind, severity, key, format, state, distinct_buckets, span_s, sightings, time_s }
pub enum FindingKind { CandidateFollowing, SeparatedTrackerNearby, UnknownRegisteredTracker }
```

## Input/output formats

- Input: concatenated AD structures (Core Vol 3 Part C §11), legacy or
  extended; structure walking stops at the first zero Length octet or the
  first structurally invalid structure (structures before it are used).
- Output: typed values only. No raw payload, no address, no fragment bytes are
  exported; `Debug` prints lengths, formats, states and the salted fingerprint.

## Invariants

- `classify` never panics, allocates or recurses; work ≤ (structures × rules),
  structures ≤ `adv.len() / 2`.
- A candidate's state comes from the rule's documented field, never inferred
  from undocumented bytes; `UnknownRegistered` is always `NotIndicated`/`Low`.
- `CorrelationKey` depends on (salt, basis domain, format tag, fragment or
  address); different salts give independent keys (up to 2⁻³² collisions).
- Detector: `len() ≤ N`; per-entry distinct buckets ≤ 8; times are monotonic
  (older sightings rejected with `TimeRegression`); expiry at
  `now − last_seen > idle_expiry_s`; eviction victim = fewest distinct buckets,
  then least recently seen, then lowest slot index (deterministic).

## Resource limits

`Option<Entry>` ≈ 112–128 octets (estimate, not measured) → `FollowDetector<32>`
≈ 4 KiB, `<64>` ≈ 8 KiB. Each `observe` is O(N). `classify` is stack-only
(< 128 octets of locals, estimate).

## Error model

`PolicyError` (`MinBucketsOutOfRange`, `ZeroIdleExpiry`, `NoCountedStates`),
`ObserveError` (`NoCapacity`, `TimeRegression { last_s, got_s }`); both
`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`. `classify`
returns `Option` (absence is not an error).

## Dependencies / features

No runtime dependencies. Features `alloc`, `std` reserved (no API change).
Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Independently written from the cited open documents; identifier values are
facts (assigned numbers / documented field positions). No code copied or
translated from AirGuard (Apache-2.0) or any other implementation. MIT OR
Apache-2.0.

## Threat model

- **Misuse as a tracking tool.** Mitigated by design: per-session salt, 32-bit
  fingerprints in RAM, no export of addresses/payloads/fragments, no
  coordinates, keys cannot be linked across sessions or rotations, and no
  advertisement construction (no spoofing/cloning). The only output is "an
  unknown tracker appears to travel with *this* device".
- **Adversarial advertisements.** Bounded parsing; a flood of fake tracker
  advertisements can fill the table — eviction preferentially drops entries
  with the fewest distinct buckets, so a genuinely following entry (many
  buckets) survives. Flooding can still create false `Info` findings.
- **Evasion.** Trackers that rotate faster than T, use unregistered formats or
  always claim near-owner are not detected (S4 §5.3 "fast rotating
  trackers"). Documented as a limitation.
- **FNV-1a is not cryptographic.** Acceptable because keys never leave RAM,
  the salt is per-session and never exported, and the only use is equality
  for de-duplication; a collision merges two entries (the follow rule is
  reached no later than for either alone, but they share one hold-off).

## Synthetic examples

All fixtures use obvious synthetic patterns (0xAA/0xBB fills) built from the
documented layouts only, e.g. Find My full: `1E FF 4C 00 12 19 00 [AA×22] 00
00`; DULT separated: `0D 16 B2 FC 01 00 [AA×8]`; SmartTag offline:
`17 16 5A FD 12 00 00 01 [AA×8] 00 00 00 00 [BB×4]`; FMDN UTP:
`18 16 AA FE 41 [AA×20]`.

## Acceptance cases

Per-format positive fixtures; negative fixtures (iBeacon, Eddystone-UID,
random manufacturer data with company 0xFFFF); separated vs near-owner for
DULT and SmartTag; separated vs not indicated for FMDN; DULT payload 5/6
octets; Tile 0xFEED/0xFEEC; unknown-registered for wrong lengths/versions
(Apple short form other than `12 02 xx xx`); follow rule K−1/K buckets and
T−1/T minutes; not-indicated trackers under the default policy vs
`SEPARATED_ONLY`; span across an uncounted period; address rotation (Tile
per-address, Find My fragment, FMDN UTP address, FMDN 0x40 EID); expiry boundary; eviction order;
hold-off; time regression; N = 0; salt independence; Debug redaction;
proptest no-panic; fuzz target.

## Validation status

NOT_RUN.
