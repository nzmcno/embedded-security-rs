# Design

## Problem

Interpret caller-supplied ISO/IEC 14443 Type A activation metadata on
`no_std` targets and report coding errors, inconsistencies and posture
advisories, with identifier redaction. See
`../../../specifications/rfid-format-inspect.md`.

## Non-goals

Cloning, UID emulation/spoofing, key recovery, authentication, memory access,
frame generation, attack descriptions, reader drivers, CRC_A, Type B /
FeliCa / ISO 15693 / LF.

## Evidence of gap (links, date checked)

Checked 2026-12-19 via crates.io API (`iso14443`, `iso 14443`, `mifare`,
`rfid`, `atqa sak`, `nfc`) and docs.rs source views. Negative results are not
proof of absence.

| Crate | Version | Finding |
|---|---|---|
| [iso14443](https://crates.io/crates/iso14443) | 0.3.1 | `#![no_std]` PCD/PICC stack with ATQA/SAK/ATS types; GPL-3.0-or-later; includes card emulation; no findings/redaction. Only the module list in `type_a/mod.rs` was viewed. |
| [nfctap-core](https://crates.io/crates/nfctap-core) | 0.2.2 | MIT OR Apache-2.0; PC/SC ATR (not ISO 14443-4 ATS), FeliCa, ISO 7816-4; default `std` |
| [mfrc522](https://crates.io/crates/mfrc522), [esp-hal-mfrc522](https://crates.io/crates/esp-hal-mfrc522), [st25r3916](https://crates.io/crates/st25r3916) | 0.8.0 / 0.4.1 / 0.1.0 | Reader drivers; produce the inputs, no analysis |

Decision: CREATE.

## Public API

`Atqa`, `UidSize`, `Sak`, `Uid`, `UidKind`, `RedactedUid`, `CascadeLevel`,
`CASCADE_TAG`, `uid_from_cascade_levels`, `Ats`, `Ta1`, `Tb1`, `Tc1`,
`parse_ats`, `fsci_to_fsc`, `DEFAULT_*`, `FSCI_BASE_MAX`, `FamilyHint`,
`family_hint`, `TypeAObservation`, `assess`, `AssessSummary`, `FindingKind`,
`FindingClass`, `Severity`, `Findings<N>`, `Error`.

Modules: `atqa_sak` (codings) → `uid` (values, BCC, redaction) → `ats` →
`family` (heuristics) → `assess` (findings). All private, re-exported flat.

## Input/output formats

See specification. ATQA: `from_u16` takes the datasheet value (b16..b1),
`from_wire` takes air order (LSB first). ATS without CRC_A.

## Invariants

- No panics: slice access via `get`/`split_first`/patterns; fixed arrays only.
- Findings carry no UID bytes; `Debug` of `Uid`, `CascadeLevel`,
  `TypeAObservation`, `Ats` (historical bytes) is redacting/length-only.
- Heuristic findings (`FamilyIdentified`, `LegacyProprietaryCrypto`) report
  `is_heuristic() == true`.

## Resource limits (estimates)

No heap, no recursion, constant work per observation except ATS length.

## Error model

Constructors/parsers return `Error`; `assess` never fails — parse problems of
optional inputs become findings (`AtsMalformed`, `CascadeTagMissing`, ...).

## Dependencies and features

None. `alloc`/`std` reserved.

## Threat model

Hostile or buggy reader output and crafted cards: inconsistent fields, bad
BCC, RFU values, truncated ATS. Information leakage of UIDs mitigated by
redaction. Misuse risk minimised by scope: no capability to transmit, emulate
or access card memory.

## Open questions

- The single-size UID first-byte table (0x08 random; xF fixed non-unique; x8
  RFU; others proprietary) is paraphrased from memory of ISO/IEC 14443-3;
  verify against a licensed copy.
- `CascadeTagInFinalLevel` for double/triple size is reported as an
  inconsistency (Low); confirm whether the standard forbids it outright.
- FSCI 9..=12 values follow the later edition of ISO/IEC 14443-4; confirm.
- SAK 0x19 (Classic 2K) and 0x10/0x11 (Plus SL2) hints follow AN10833 as
  recalled; verify against the current revision of the note.
