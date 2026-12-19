# Specification: embedded-sec-ble-ad-analysis

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-03 |

## Problem

Defensive BLE assessment tools (receive-only scanners, offline analysers of
supplied advertising reports) need to parse Bluetooth LE advertising data (AD)
from untrusted radio input, check it for structural and specification
violations, and recognise a small set of publicly documented beacon layouts.
This must run on `no_std`, no-heap targets (ESP32-S3 first) with bounded work
and must never panic on adversarial input.

## Non-goals

- No radio/HCI access, scanning control or transmission. Input is a byte slice
  supplied by the caller (for example the `Data` field of an HCI LE
  Advertising Report or LE Extended Advertising Report).
- No advertising data *encoding* / advertiser construction.
- No decryption of Encrypted Advertising Data, encrypted Eddystone-TLM, BTHome
  or any vendor-encrypted payload.
- No vendor format guessing: only the Apple iBeacon manufacturer-data layout
  and the Google Eddystone UID/URL/TLM/EID frames are classified, and only
  when the byte layout matches exactly.
- No Eddystone URL expansion into a string (the encoded bytes and the scheme
  code are reported).
- No company-identifier or appearance name tables.

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std | What it does | What is missing for this capability |
|---|---|---|---|---|---|---|
| `trouble-host` | 0.8.0 | https://docs.rs/trouble-host/latest/trouble_host/advertise/enum.AdStructure.html | Apache-2.0 OR MIT | yes (crate category `no-std`) | Async BLE host; `AdStructure` enum with 13 variants, `decode()` iterator and `encode_slice()` | No validation findings (duplicate Flags, UUID list remainder, legacy 31-octet limit, zero-length padding check), no 32/128-bit service data, appearance, LE role, URI variants, no beacon classification; pulling a full host stack for analysis is heavy |
| `bt-hci` | 0.11.0 | https://docs.rs/bt-hci/latest/bt_hci/ | MIT OR Apache-2.0 | yes (category `no-std`) | HCI command/event/param types | Root docs show no AD-structure analysis types; AD payload is carried as bytes |
| `bluetooth-adv` | 0.2.0 | https://docs.rs/bluetooth-adv/latest/bluetooth_adv/struct.Advertisement.html | MIT | not stated; `Advertisement` uses `alloc::vec::Vec` / `String` fields | Parses all AD types, decodes iBeacon/Eddystone/AltBeacon/BTHome/Ruuvi | Heap-allocating aggregate; single `malformed` field only ("length ran past the end"); no typed validation findings or legacy/extended length checks; default `serde` feature; deps `aes`, `ccm`, `md-5` |
| `bleps` | git only | https://github.com/bjoernQ/bleps | MIT OR Apache-2.0 | yes (README: "no-std / no-alloc") | Toy BLE peripheral stack | Peripheral advertising construction, not received-AD analysis; README recommends `trouble` |
| `btleplug` | 0.13.6 | https://crates.io/crates/btleplug | MIT/Apache-2.0/BSD-3-Clause | no (desktop OS backends) | Cross-platform host central library | Host-only; exposes OS-parsed advertisement fields, no raw AD validation |
| `ble-data-struct` | 0.2.1 | https://crates.io/crates/ble-data-struct | MIT | not verified | BLE data structs (categories include `os::windows-apis`) | Not evaluated in depth; not positioned as bounded analysis |

crates.io queries run 2026-12-19: "ble advertising", "bluetooth advertising data",
"ibeacon", "eddystone", "ble scanner", "bluetooth le", "advertising validation".

Decision: **CREATE** a small analysis layer (lazy bounded AD iterator, typed
decode, validation findings, exact-layout beacon classification). Existing
encoders/decoders either allocate, lack validation findings, or are full stacks.

## Public API (sketch)

```rust,ignore
pub const LEGACY_MAX_LEN: usize = 31;
pub const EXTENDED_MAX_LEN: usize = 1650;

pub enum PayloadKind { Legacy, Extended }
pub enum AdType { Flags, IncompleteUuids16, ..., ManufacturerSpecificData, Unknown(u8) }
pub struct AdStructure<'a> { /* offset, ad_type, data */ }
pub fn iter_ad(payload: &[u8]) -> AdIter<'_>;          // Iterator<Item = Result<AdStructure, ParseError>>
impl AdIter<'_> { pub fn end(&self) -> Option<AdEnd>; }
impl<'a> AdStructure<'a> { pub fn decode(&self) -> Result<AdData<'a>, DecodeError>; }
pub fn classify(s: &AdStructure<'a>) -> Option<Beacon<'a>>;
pub fn analyze<'a, const N: usize>(payload: &'a [u8], kind: PayloadKind,
                                   findings: &mut Findings<N>) -> Summary<'a>;
```

## Input/output formats

- AD format: Bluetooth Core Specification Vol 3 Part C §11 — a sequence of AD
  structures, each one Length octet followed by Length octets whose first
  octet is the AD type. A Length of zero ends the significant part; the rest
  of the payload is the non-significant part and is expected to be zero.
- Data type formats: Supplement to the Core Specification (CSS) Part A §1
  (Service UUIDs, Local Name, Flags, Manufacturer Specific Data, TX Power
  Level, Service Solicitation, Service Data, Appearance, target addresses,
  Advertising Interval, LE Bluetooth Device Address, LE Role, URI). AD type
  code points from Bluetooth SIG Assigned Numbers, "Common Data Types".
  Multi-octet values are little-endian.
- Legacy payload limit: 31 octets (Core Vol 6 Part B §2.3.1, AdvData 0..31).
  Extended limit: 1650 octets (HCI LE Read Maximum Advertising Data Length
  range, Core Vol 4 Part E).
- iBeacon layout (Apple Proximity Beacon Specification, publicly documented
  layout): Manufacturer Specific Data, company identifier 0x004C, then 0x02,
  0x15, 16-octet proximity UUID, major (u16 big-endian), minor (u16
  big-endian), measured power (i8). Exactly 23 octets after the company id.
- Eddystone (google/eddystone protocol specification, Apache-2.0): Service Data
  16-bit UUID 0xFEAA; frame type 0x00 UID (20 octets, or 18 without RFU),
  0x10 URL (3..=20 octets), 0x20 TLM version 0x00 (14 octets, big-endian
  fields) or 0x01 encrypted (18 octets, reported opaque), 0x30 EID (10 octets).

## Invariants

- No panics, no `unsafe`, no allocation.
- The iterator consumes at least 2 octets per yielded structure, so it yields
  at most `len/2` items, and stops after the first error.
- `analyze` caps work at `EXTENDED_MAX_LEN` octets regardless of input size.
- `AdType::from_u8(x).to_u8() == x` for every `x`; `Unknown(x)` is only
  produced for code points not modelled by a named variant.
- A beacon is reported only on an exact layout match; near-misses are reported
  as findings, never as a classification.

## Resource limits

- Stack: `Summary` is a few dozen octets; `Findings<N>` is `N *
  size_of::<Finding>()` (~24-32 octets each, estimate) plus a counter.
- Time: O(len) for the iterator, O(len) for analysis.

## Error model

- `ParseError` (iterator): `Truncated { offset }`, `LengthOverrun { offset,
  declared, available }`.
- `DecodeError` (typed decode): `WrongLength`, `TooShort`, `NotMultiple`,
  `InvalidUtf8`, all carrying the AD type and observed length.
- Findings (analysis): severity + kind + offset. A full findings buffer counts
  dropped findings rather than failing.

## Dependencies / features

None at runtime. Features: `alloc`, `std` (reserved, no API change).
Dev: `proptest`. Fuzz: `libfuzzer-sys`.

## Licensing rationale

Independently authored from public specifications (cited by section, paraphrased).
MIT OR Apache-2.0. No code copied from any implementation.

## Threat model

Attacker controls every advertising octet. Risks: out-of-bounds reads,
unbounded loops, integer overflow on offsets, panics on invalid UTF-8,
misclassification leading an analyst to trust a spoofed beacon. Mitigations:
checked slicing, bounded iteration, `core::str::from_utf8` with error
reporting, exact-layout classification only. Pairing OOB secrets appearing in
AD (Security Manager TK, Simple Pairing hash/randomizer, LE SC confirm/random,
Broadcast_Code) are flagged High and redacted from `Debug`.

## Synthetic examples

- `02 01 06 05 09 41 42 43 44` → Flags 0x06, Complete Local Name "ABCD".
- `1A FF 4C 00 02 15 <16 x 0x11> 00 01 00 02 C5` → iBeacon major 1 minor 2
  measured power -59.
- `03 03 AA FE 0A 16 AA FE 30 F4 01 02 03 04 05 06 07 08` → Eddystone-EID.

## Acceptance cases

Empty input; single zero octet; zero-length padding with non-zero tail; length
overrun; length octet at last position; 31/32-octet legacy boundary; 1650/1651
extended boundary; duplicate Flags; UUID list remainders for 16/32/128; invalid
UTF-8 name; unknown AD type; iBeacon exact and near-miss; Eddystone each frame
and wrong lengths; property test "never panics" for arbitrary input.

## Validation status

NOT_RUN.
