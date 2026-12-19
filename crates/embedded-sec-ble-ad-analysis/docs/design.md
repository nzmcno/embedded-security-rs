# Design

## Problem

Parse, validate and classify untrusted BLE advertising data on `no_std`
targets without allocation or panics, producing typed findings an assessor
can act on. See `../../../specifications/ble-ad-analysis.md`.

## Non-goals

No radio/HCI access, no AD encoding, no decryption, no vendor-format guessing,
no Eddystone URL expansion, no name tables.

## Evidence of gap (links, date checked)

Checked 2026-12-19:

- `trouble-host` 0.8.0 — https://docs.rs/trouble-host/latest/trouble_host/advertise/enum.AdStructure.html — no_std AD encode/decode (13 variants); no validation findings, no 32/128-bit service data, no beacon classification.
- `bt-hci` 0.11.0 — https://docs.rs/bt-hci/latest/bt_hci/ — HCI types; no AD analysis in root docs.
- `bluetooth-adv` 0.2.0 — https://docs.rs/bluetooth-adv/latest/bluetooth_adv/struct.Advertisement.html — full AD + beacon decoding into a `Vec`/`String`-based aggregate; single `malformed` marker; no typed validation findings or length-limit checks.
- `bleps` (git) — https://github.com/bjoernQ/bleps — no_std peripheral stack; advertising construction, not received-AD analysis.
- `btleplug` 0.13.6 — https://crates.io/crates/btleplug — desktop host library.

Negative results are not proof of absence.

## Public API

`iter_ad` / `AdIter` / `AdStructure` / `AdEnd`; `AdStructure::decode` →
`AdData`; `beacon::classify` → `Classification`; `analyze` → `Summary` +
`Findings<N>`; `AdType`, `Flags`, `Uuid`, `UuidList`, `AddressList`, `LeRole`;
errors `ParseError`, `DecodeError`.

## Input/output formats

AD structure = Length octet + (AD type octet + data). Length 0 ends the
significant part. Multi-octet AD fields little-endian; iBeacon major/minor and
Eddystone TLM fields big-endian (per their public layouts). UUIDs are exposed
as numbers (`u128` for 128-bit, converted from the little-endian wire form;
iBeacon proximity UUID is transmitted big-endian).

## Invariants

- Iterator yields ≤ `len/2 + 1` items, at most one `Err`, then is fused.
- `AdType::from_u8(x).to_u8() == x`.
- Classification only on exact layout; otherwise `NearMiss` or `NotApplicable`.
- `analyze` caps work at 1650 octets.

## Resource limits (estimates)

See README. No heap; stack use is a few hundred octets plus `Findings<N>`.

## Error model

`ParseError` (structural, from the iterator), `DecodeError` (per-structure
typed decode). `analyze` is infallible and reports both as findings; a full
findings buffer increments `dropped()`.

## Dependencies and features

None at runtime. `alloc`/`std` features reserved for future conveniences.

## Threat model

Attacker-controlled octets. Mitigations: checked slicing (`get`,
`split_first_chunk`, `split_at_checked`, `first_chunk`), constant indices only
into fixed-size arrays, saturating counters, UTF-8 validated with
`core::str::from_utf8`. OOB pairing data types are flagged High and their
octets are never printed by `Debug`. Names, addresses and payload octets are
printed as lengths only in `Debug`. Beacon identifiers are treated as
identifying data: `IBeacon` prints placeholders for the proximity UUID, major
and minor; `EddystoneFrame` prints placeholders for the UID namespace and
instance and the EID, and only the length of the encoded URL; `UuidList` and
`UuidIter` print width and count only. TX power / measured power, the URL
scheme code, the RFU flag and TLM telemetry are printed because they do not
identify a beacon on their own (follow-up followup-01).

## Open questions

- Should duplicate detection extend to Local Name / TX Power / Appearance? CSS
  wording per type needs checking before claiming a violation.
- Should a scan-response mode check Flags placement?
- Eddystone-UID without the two RFU octets is accepted (`rfu_present: false`);
  confirm whether strictness is preferred.
- `Uuid` (and therefore `AdData::ServiceData`'s `Debug`) still prints the
  service UUID value. Assigned 16/32-bit service UUIDs name a service type,
  not a device; a vendor-specific 128-bit UUID could be per-deployment.
  Decide whether 128-bit service UUIDs should be redacted too.
- TLM telemetry (advertising count, uptime) is printed by `Debug`; it is not
  an identifier but could help correlate frames over time.
