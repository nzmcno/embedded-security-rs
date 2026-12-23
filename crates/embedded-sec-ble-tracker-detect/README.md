# embedded-sec-ble-tracker-detect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

A privacy-protective, allocation-free detector of **unwanted Bluetooth LE
location trackers** for people who want to know whether an unknown tracker is
travelling with them. It recognises the documented advertisement formats of
IETF DULT accessories, Apple Find My, Samsung SmartTag, Tile and Google FMDN
in caller-supplied AD structures, reads the separated / near-owner state where
the format documents it, and applies a configurable "seen in ≥ K distinct
places over ≥ T minutes" rule to trackers that are separated from their owner
or whose format does not indicate a state. It is receive-only analysis of
data the caller supplies. It cannot locate, follow or identify a person or a
tracker owner, and it contains no ability to construct, impersonate, clone or
spoof a tracker advertisement.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_ble_tracker_detect::{
    classify, CorrelationKey, FindingKind, FollowDetector, FollowPolicy, LocationBucket,
    SessionSalt, Sighting,
};

let salt = SessionSalt::new([0x5A; 16]); // fresh random salt per session in real use
let mut det = FollowDetector::<32>::new(FollowPolicy::balanced()).unwrap();
// Synthetic DULT accessory, separated mode, 4-octet synthetic payload
// (< 6 octets, so the key is derived from the address).
let adv = [0x09, 0x16, 0xB2, 0xFC, 0x01, 0x00, 0xAA, 0xAA, 0xAA, 0xAA];
let addr = [0x02, 0, 0, 0, 0, 0x01];
let mut alert = None;
for (minute, bucket) in [(0u64, 1u32), (30, 2), (60, 3)] {
    let cand = classify(&adv).unwrap();
    let key = CorrelationKey::derive(&salt, &cand, &addr);
    let s = Sighting::from_candidate(minute * 60, LocationBucket(bucket), key, &cand);
    if let Some(f) = det.observe(&s).unwrap().following {
        alert = Some(f.kind);
    }
}
assert_eq!(alert, Some(FindingKind::CandidateFollowing));
```

See `examples/follow.rs`.

## Recognised formats (built-in, data-driven, caller-extensible)

| Format | Identifier | State | Correlation | Confidence |
|---|---|---|---|---|
| DULT accessory | Service Data 0xFCB2 | near-owner bit (body[1] bit 0) | proprietary payload if ≥ 6 octets (rotates with address), else address | High |
| Apple Find My (full key) | Mfr 0x004C, 0x12 0x19, 27-octet body | separated | public-key bytes | High |
| Apple Find My (short) | Mfr 0x004C, 0x12 0x02, 4-octet body | near owner | address | Low |
| Samsung SmartTag | Service Data 0xFD5A, version 1, 20-octet body | tag state (low 3 bits) | privacy ID | Medium |
| Tile | Service Data 0xFEED | not indicated | address | Medium |
| Tile (second UUID) | Service Data 0xFEEC | not indicated | address | Low |
| Google FMDN (UTP 0x41) | Service Data 0xFEAA, EID 20/32 (+flags) | separated | address (EID rotates in UTP) | High |
| Google FMDN (0x40) | Service Data 0xFEAA, EID 20/32 (+flags) | not indicated | EID | Low |

A registered marker with an undocumented layout (e.g. wrong length, new
SmartTag version) is reported as `UnknownRegistered` with state `NotIndicated`
and confidence `Low` — never guessed. Sources and confidence rationale:
`../../specifications/ble-tracker-detect.md`. Add rules with
`classify_with(adv, &[BUILTIN_RULES, &MY_RULES])`.

## Follow rule defaults

K = 3 distinct buckets, T = 60 min, counting separated and not-indicated
sightings (AirGuard "medium", Heinrich et al. PoPETs 2024 §2.4.1); presets
`conservative()` (5 / 120 min) and `sensitive()` (2 / 30 min). Re-alert
hold-off 7 h (AirGuard 2022). Idle expiry 2 h and 8 stored buckets per
identity are our own choices. Trackers without a documented state (Tile, FMDN
0x40, unknown registered layouts) can therefore raise `CandidateFollowing`;
`with_counted_states(StateFilter::SEPARATED_ONLY)` excludes them. The span is
measured between counted sightings and includes near-owner periods in between
(see `src/follow.rs`). Location buckets are caller-assigned coarse ids
(suggested ~150 m clusters), never coordinates.

## Privacy

- Correlation keys are 32-bit FNV-1a fingerprints salted with a caller-supplied
  per-session salt. FNV-1a is **not cryptographic**; this is acceptable only
  because keys live in RAM for one session and serve de-duplication (see
  `src/fingerprint.rs`). Do not export or persist them.
- No API returns addresses, payload bytes or fragments. `Debug` prints formats,
  states, lengths and the salted key only; `SessionSalt` is redacted.
- `clear()` the detector and discard the salt at the end of a session.

## Resource use (estimates, not measurements)

- `Option<Entry>` ≈ 112–128 octets; `FollowDetector<32>` ≈ 4 KiB,
  `FollowDetector<64>` ≈ 8 KiB.
- `classify`: no heap, stack-only, O(structures × rules); `observe`: O(N).

## Limitations and unsupported cases

- Trackers that rotate identities faster than T, use unregistered formats, or
  always claim to be near their owner are not detected (AirGuard 2022 §5.3).
- FMDN 0x40 frames carry no owner-proximity state. They are counted, but EID
  and address rotate about every 1024 s, below T in every preset, so a tag
  that follows the spec does not alert until it enters UTP (0x41).
- DULT payloads of ≥ 6 octets are assumed to differ between accessories;
  identical ones in the same rotation period merge into one identity.
- SmartTag bit order is an inference (Medium).
- The Apple short form is accepted only as `12 02 xx xx` and reported
  near-owner, Low; the two data octets are undocumented. Any other type-0x12
  body except the full frame, e.g. a truncated one, is `UnknownRegistered`.
- No source describes how Tile uses 0xFEEC (registration only, Low).
- No owner-accessory suppression, no RSSI distance, no GATT actions
  (sound/identifier retrieval are owner-protected DULT procedures, out of
  scope), no clock access; sightings must arrive in time order.

## Reused crates vs. new code

No runtime dependencies. `radiochron` 0.6.0 (generic BLE co-travel, needs
`alloc`, no tracker formats) and `bugsweep` (desktop app) were evaluated; see
`docs/design.md`. FNV-1a is 8 lines inline instead of the `fnv` crate.

## License

Licensed under either of MIT or Apache-2.0 at your option.
