# embedded-sec-rfid-format-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Interprets the **public** activation metadata of ISO/IEC 14443 Type A cards —
ATQA, SAK, UID, anti-collision cascade levels (BCC) and the ISO/IEC 14443-4
ATS — supplied by the caller, and reports coding errors, inconsistencies and
advisory posture information for asset owners (for example: "this SAK hints at
a product family that relies on deprecated proprietary cryptography; do not
base security decisions on it"). For authorized inventory of cards in your own
estate and for reader firmware that must sanity-check what it sees.

**Hard exclusions:** no credential cloning, no UID emulation or spoofing
helpers, no key recovery, no authentication, no memory access, no frame
generation, no attack descriptions.

The ESP32-S3 has **no NFC/RFID radio**: activation needs an external reader
front end (EXTERNAL_HARDWARE). This crate performs no I/O.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD (acquisition: EXTERNAL_HARDWARE) |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Non-dev dependencies | none |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API difference in 0.1 |
| `std` | no | implies `alloc`; reserved |

## What it interprets

- `Atqa` (`from_u16` datasheet notation, `from_wire` air order): UID size
  (b8..b7), anti-collision bits (exactly one of b5..b1), RFU bits, proprietary
  bits.
- `Sak`: cascade bit b3 (UID incomplete), b6 (ISO/IEC 14443-4 compliant).
- `Uid` (4/7/10 bytes): size, first-byte class (random ID `0x08`, fixed
  non-unique, RFU, proprietary, manufacturer-coded), masked `Display` via
  `redacted(keep)`, redacting `Debug`.
- `CascadeLevel`: BCC (XOR of the four UID CLn bytes), cascade tag 0x88,
  `uid_from_cascade_levels`.
- `parse_ats`: TL, T0 (FSCI → FSC 16..256, extended 512..4096), TA1 bit rates,
  TB1 FWI/SFGI with FWT/SFGT in µs, TC1 NAD/CID, historical bytes, defaults when
  absent.
- `family_hint` (heuristic, after NXP AN10833): Type 2 platform, MIFARE
  Mini/Classic 1K/2K/4K classes, smart-card controllers with Classic-compatible
  area, Plus SL2, generic ISO/IEC 14443-4.

## Findings (`assess`)

| Code | Severity | Class |
|---|---|---|
| `14443A-ATQA-UIDSIZE-RFU` | Medium | Malformed |
| `14443A-ATQA-ANTICOLL`, `14443A-ATQA-RFU` | Low | Malformed |
| `14443A-UID-LEN-MISMATCH` | Medium | Inconsistent |
| `14443A-UID-RANDOM` | Info | Informational |
| `14443A-UID-RFU-PREFIX` | Low | Malformed |
| `14443A-CT-IN-FINAL-LEVEL` | Low | Inconsistent |
| `14443A-CL-COUNT`, `14443A-CT-MISSING`, `14443A-BCC-MISMATCH` | Medium | Malformed |
| `14443A-CL-UID-MISMATCH`, `14443A-CL-ATQA-MISMATCH` | Medium | Inconsistent |
| `14443A-SAK-CASCADE` | Medium | Malformed |
| `14443A-ATS-WITHOUT-L4-SAK` | Low | Inconsistent |
| `14443A-ATS-MALFORMED` | Medium | Malformed |
| `14443A-ATS-T0-RFU`, `-FSCI-RFU`, `-TA1-RFU`, `-FWI-RFU`, `-SFGI-RFU`, `-TC1-RFU`, `-TRAILING` | Low | Malformed |
| `14443A-ATS-FSCI-EXT` | Info | Informational |
| `14443A-FAMILY-HINT` (heuristic) | Info | Informational |
| `14443A-LEGACY-CRYPTO` (heuristic) | Medium | Advisory |

## Example

```rust,ignore
use embedded_sec_rfid_format_inspect::{assess, Atqa, Findings, Sak, TypeAObservation, Uid};

let mut obs = TypeAObservation::new();
obs.atqa = Some(Atqa::from_u16(0x0004));
obs.sak = Some(Sak::from_byte(0x08));
obs.uid = Some(Uid::new(&[0x08, 0x11, 0x22, 0x33])?); // synthetic
let mut findings: Findings<8> = Findings::new();
let summary = assess(&obs, &mut findings);
// findings: 14443A-UID-RANDOM, 14443A-FAMILY-HINT, 14443A-LEGACY-CRYPTO
if let Some(uid) = summary.uid {
    log_line(format_args!("uid {}", uid.redacted(1))); // "08:**:**:**"
}
```

See `examples/inventory_record.rs`.

## Resource use (estimates, not measurements)

- No heap, no recursion. `Uid` 11 bytes, `CascadeLevel` 5 bytes, `Ats` a slice
  plus a few bytes.
- `Findings<N>`: `N * size_of::<Option<FindingKind>>()` (a few bytes per slot,
  the largest variant embeds an `Error`) plus counters.
- Work: constant per observation, plus linear in ATS length; at most three
  cascade levels are inspected.

## Limitations and unsupported cases

- Family hints are heuristics; SAK values are shared by other vendors,
  emulators and multi-application cards. Confirming a product requires
  higher-layer, vendor-documented procedures that this crate deliberately does
  not implement.
- Reader byte order for ATQA varies: use `from_u16` or `from_wire` as your
  reader documents.
- CRC_A is not checked (the reader does it); pass the ATS without CRC_A —
  extra bytes are reported as `14443A-ATS-TRAILING`.
- Manufacturer codes (ISO/IEC 7816-6) are exposed raw, not named.
- Type B, FeliCa, ISO/IEC 15693 and LF formats are out of scope.

## Reused crates vs. new code

All code is new, written from public descriptions (titles in
`THIRD_PARTY_NOTICES.md`). `iso14443` (GPL-3.0-or-later) covers a protocol
stack and was not used; driver crates (`mfrc522`, `esp-hal-mfrc522`,
`st25r3916`) can supply the metadata this crate analyses. Details in
`docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
