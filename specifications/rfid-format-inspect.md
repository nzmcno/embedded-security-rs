# Specification: embedded-sec-rfid-format-inspect

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD (acquisition needs EXTERNAL_HARDWARE: an ISO/IEC 14443 Type A reader) |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-16 |

## Problem

Asset owners inventorying contactless cards and tags (badges, labels, transit-like
tokens in their own estate) want to understand the **public** activation metadata
a reader reports for each ISO/IEC 14443 Type A card: ATQA, SAK, UID length and
kind, BCC consistency of the anti-collision frames, and the ATS of ISO/IEC 14443-4
cards. They also want an advisory when the metadata hints at a legacy product
family that relies on deprecated proprietary cryptography, so they can plan
migration. The ESP32-S3 has no NFC/RFID radio: an external reader front end
performs activation and hands the bytes to this library.

## Non-goals (hard exclusions)

- No credential cloning, no UID emulation/spoofing helpers, no key recovery,
  no authentication, no sector/block access, no command generation, no attack
  descriptions. The library never builds frames to transmit.
- No reader drivers, no CRC_A computation (the reader verifies CRC).
- No ISO/IEC 14443 Type B, FeliCa, ISO 15693 or LF (125 kHz) formats.
- No authoritative product identification: family hints are heuristics.

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms:
`iso14443`, `iso 14443`, `mifare`, `rfid`, `atqa sak`, `nfc`) and docs.rs
source views. Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing / issue | License |
|---|---|---|---|---|---|
| iso14443 | 0.3.1 | https://crates.io/crates/iso14443 , https://github.com/Foundation-Devices/iso14443-rs | `#![no_std]`; PCD/PICC protocol stack with ATQA/SAK/ATS types (module list from `type_a/mod.rs`) | GPL-3.0-or-later; a transceiver stack (includes card emulation), no advisory/consistency findings, no redaction | GPL-3.0-or-later |
| nfctap-core | 0.2.2 | https://crates.io/crates/nfctap-core | `#![no_std]` FeliCa / ISO 7816-4 / PC/SC ATR parser | PC/SC ATR, not ISO 14443-4 ATS; no ATQA/SAK analysis; default `std` | MIT OR Apache-2.0 |
| mfrc522 | 0.8.0 | https://crates.io/crates/mfrc522 | Reader driver | Driver; no metadata analysis | MIT OR Apache-2.0 |
| esp-hal-mfrc522 | 0.4.1 | https://crates.io/crates/esp-hal-mfrc522 | Async reader driver for esp-hal | Driver | MIT |
| st25r3916 | 0.1.0 | https://crates.io/crates/st25r3916 | Reader driver incl. tag emulation | Driver | MIT |

Gap: no permissively licensed, dependency-free `no_std` crate found that
interprets supplied ATQA/SAK/UID/cascade-level/ATS bytes into consistency
findings with advisory family hints and identifier redaction. Decision: CREATE,
implemented independently (GPL sources not read beyond the module list).

## Public API (sketch)

```rust,ignore
pub struct Atqa;  // from_u16 (datasheet notation b16..b1), from_wire([u8;2]) (first byte = b8..b1)
                  // uid_size() anticollision_bits() has_single_anticollision_bit() rfu_bits() proprietary_bits()
pub enum UidSize { Single, Double, Triple, Rfu }   // expected_len()
pub struct Sak;   // is_uid_complete() is_iso14443_4_compliant()
pub struct Uid;   // new(&[u8]) -> Result; as_bytes(); size(); kind(); redacted(keep) -> RedactedUid; redacting Debug
pub enum UidKind { RandomId, FixedNonUnique, Rfu, ProprietaryFixed, ManufacturerCoded { manufacturer: u8 } }
pub struct CascadeLevel; // new([u8;4], bcc) from_slice(&[u8]) computed_bcc() bcc_valid() has_cascade_tag()
pub fn uid_from_cascade_levels(&[CascadeLevel]) -> Result<Uid, Error>;
pub struct Ats<'a>; pub fn parse_ats(&[u8]) -> Result<Ats<'_>, Error>;
pub struct Ta1; pub struct Tb1; pub struct Tc1; pub fn fsci_to_fsc(u8) -> Option<u16>;
pub enum FamilyHint { .. } pub fn family_hint(Option<Atqa>, Sak) -> FamilyHint;
pub struct TypeAObservation<'a> { atqa, sak, uid, cascade_levels, ats }
pub struct Findings<const N: usize>; pub enum FindingKind; pub enum Severity; pub enum FindingClass;
pub fn assess<const N: usize>(&TypeAObservation, &mut Findings<N>) -> AssessSummary;
```

## Input/output formats (paraphrased from public descriptions)

- ATQA (ISO/IEC 14443-3): 16 bits b16..b1, sent least significant byte first.
  b1–b5 bit-frame anti-collision (exactly one set), b6 RFU, b8–b7 UID size
  (00 single/4, 01 double/7, 10 triple/10, 11 RFU), b12–b9 proprietary, b16–b13 RFU.
- SAK: b3 (mask 0x04) cascade bit, UID not complete; b6 (0x20) with b3 clear:
  compliant with ISO/IEC 14443-4.
- Cascade level: 4 UID CLn bytes + BCC (XOR of the four). Cascade tag CT = 0x88
  as first byte of every non-final level.
- Single-size UID first byte: 0x08 random ID; low nibble 0xF fixed non-unique;
  low nibble 0x8 (other than 0x08) RFU; others proprietary fixed. Double/triple:
  first byte is a manufacturer code (ISO/IEC 7816-6 registry; not tabulated here).
- ATS (ISO/IEC 14443-4): TL, T0 (b8 RFU, b7 TC1, b6 TB1, b5 TA1 present, b4–b1
  FSCI), TA1 (b8 same-D, b7–b5 DS 8/4/2, b4 RFU, b3–b1 DR 8/4/2), TB1 (FWI high
  nibble, SFGI low nibble, 15 RFU), TC1 (b2 CID, b1 NAD, others RFU), historical
  bytes. Defaults when absent: FSCI 2, TA1 0x00, TB1 0x40, TC1 0x02.
- FSCI→FSC: 16,24,32,40,48,64,96,128,256 (0–8); 512,1024,2048,4096 (9–12, later
  edition); 13–15 RFU.
- Family hints after NXP AN10833 "MIFARE type identification procedure"
  (paraphrased; advisory only): SAK 0x00 + ATQA 0x0044 Type-2 platform
  (Ultralight/NTAG class); 0x09 Mini; 0x08/0x88 Classic 1K; 0x19 Classic 2K; 0x18
  Classic 4K; 0x28/0x38 SmartMX with Classic emulation; 0x10/0x11 Plus SL2;
  b6 set otherwise: ISO/IEC 14443-4 (further identification needs higher layers).

## Invariants

- No panics; fixed-size values (`Uid` = 11 bytes).
- Findings never contain UID bytes. `Uid` and `CascadeLevel` `Debug` redact.
- Family hints are always labelled heuristic; the legacy-crypto finding is
  `FindingClass::Advisory`.

## Resource limits

No heap. `Findings<N>` ≈ `N * 6` bytes + 8 (estimate). At most 3 cascade levels
are considered; extra levels are reported.

## Error model

`Error`: `InvalidUidLength{len}`, `InvalidCascadeLevelLength{len}`,
`InvalidCascadeLevelCount{count}`, `CascadeTagMissing{level}`, `AtsEmpty`,
`AtsLengthZero`, `AtsTruncated{declared, available}`,
`AtsInterfaceByteMissing`.

## Dependencies / features

None. Features `alloc`, `std` reserved. Dev: `proptest`.

## Licensing rationale

`MIT OR Apache-2.0`; independent implementation from public descriptions of
ISO/IEC 14443-3/-4 and NXP AN10833 (cited by title; paraphrased).

## Threat model

Malformed/hostile metadata from a reader or a crafted card: inconsistent ATQA vs
UID length, bad BCC, CT in final level, TL larger than buffer, interface bytes
missing, RFU bits set. Information leakage: UIDs are identifiers → redaction.
Misuse: the crate provides no cloning or attack capability by construction.

## Synthetic examples

ATQA `0x0004`, SAK `0x08`, UID `08 11 22 33` (random-ID prefix, synthetic);
ATQA `0x0044`, SAK `0x00`, UID `04 A1 B2 C3 D4 E5 F6` (synthetic);
ATS `05 78 80 70 02` (hand-built: TL 5, T0 with TA1/TB1/TC1, FSCI 8).

## Acceptance cases

ATQA UID-size decode for all four codes; anticollision bit count 0/1/2; RFU bits;
SAK cascade and -4 bits; UID length 0/3/4/7/10/11; UID kind table; BCC valid and
invalid; CT handling for 1/2/3 levels and 0/4 levels; ATS: empty, TL 0, TL 1
defaults, truncated, missing interface byte, trailing bytes, FSCI 0/8/9/12/13/15,
TA1 bit rates, TB1 FWI 0/4/14/15 FWT, TC1 bits; family hints for each SAK; legacy
advisory present for Classic SAKs and absent otherwise; redacted Debug/Display.

## Validation status

NOT_RUN.
