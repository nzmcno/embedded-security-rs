# embedded-sec-ble-ad-analysis

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free parsing and validation of Bluetooth LE advertising
data (AD) supplied by the caller, plus exact-layout classification of two
publicly documented beacon formats (iBeacon layout, Eddystone UID/URL/TLM/EID).
Intended for authorized, receive-only assessment and offline analysis of
advertising reports, for example on an ESP32-S3 observer. It never transmits
and never touches a radio.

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

## What it does

- `iter_ad(payload)`: lazy iterator over AD structures (Core Spec Vol 3 Part C
  §11). Yields `Result<AdStructure, ParseError>`, stops after the first error,
  and reports how it ended (`AdIter::end`: end of payload, zero-length early
  termination with/without non-zero padding, or error).
- `AdStructure::decode()`: typed `AdData` for Flags, 16/32/128-bit service and
  solicitation UUID lists, shortened/complete local name, TX power, service data
  16/32/128, manufacturer specific data, appearance, advertising interval,
  peripheral connection interval range, target addresses, LE device address,
  LE role, URI, Broadcast_Name; everything else (including `AdType::Unknown(u8)`)
  is returned as `AdData::Raw`.
- `classify(&structure)`: iBeacon / Eddystone on exact layout match only;
  near misses are reported, never classified.
- `analyze(payload, kind, &mut findings)`: findings for legacy (>31) / extended
  (>1650) length, truncated structure, length overrun, non-zero padding after a
  zero Length octet, duplicate Flags, reserved Flags bits, field decode errors
  (UUID list remainders, invalid UTF-8 names, wrong fixed lengths), out-of-band
  pairing data types in advertising data (High), beacon near misses, Eddystone
  without 0xFEAA in a UUID list.

## Example

```rust
use embedded_sec_ble_ad_analysis::{analyze, Findings, PayloadKind, Severity};

// Synthetic: Flags 0x06, then Flags again (duplicate).
let payload = [0x02, 0x01, 0x06, 0x02, 0x01, 0x06];
let mut findings = Findings::<8>::new();
let summary = analyze(&payload, PayloadKind::Legacy, &mut findings);
assert_eq!(summary.structures, 2);
assert_eq!(findings.max_severity(), Some(Severity::Low));
```

See `examples/analyze_payload.rs`.

## Resource use (estimates, not measurements)

- No heap, no recursion. `AdIter` is three words plus an `Option<AdEnd>`.
- `Finding` is roughly 32-40 octets (offset + severity + kind with a nested
  error); `Findings<N>` ≈ `N × size_of::<Finding>() + 16`.
- `Summary` holds borrowed slices; roughly 100-150 octets on 32-bit targets.
- Work: O(len) per call, `len` capped at 1650 in `analyze`.

## Limitations and unsupported cases

- No AD encoding, no radio/HCI integration, no decryption of Encrypted
  Advertising Data or encrypted Eddystone-TLM.
- Only iBeacon and Eddystone are classified; other vendor formats (AltBeacon,
  BTHome, other Apple types, ...) are not guessed.
- Eddystone-URL is reported encoded (scheme code + raw octets); expansion codes
  are not applied.
- Whether a payload is advertising data or scan response data is not known to
  the library, so scan-response-specific rules (e.g. Flags placement) are not
  checked.
- Duplicate checks exist for Flags only.
- No company identifier, appearance or URI scheme name tables.

## Reused crates vs. new code

No runtime dependencies. `trouble-host` and `bluetooth-adv` were evaluated
(see `docs/design.md`); neither offers bounded, allocation-free validation
findings, so this is new code written from the public specifications.

## License

Licensed under either of MIT or Apache-2.0 at your option.
