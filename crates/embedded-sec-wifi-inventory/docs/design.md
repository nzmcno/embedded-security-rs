# Design

## Problem

Keep a bounded, deterministic table of access points heard during an
authorized survey, keyed by BSSID, and export it without leaking identifiers
unnecessarily. Must run without heap or clock in ESP32-S3 firmware and on
hosts.

## Non-goals

Frame parsing, security-profile interpretation, vendor lookup, SSID
decloaking, radio control, persistence/serialization, key generation.

## Evidence of gap (links, date checked)

See `../../specifications/wifi-inventory.md` (checked 2026-12-19):
`radiochron` 0.6.0 is `alloc`/`serde_json` based with no bounded keyed table;
MAC crates (`macaddr`, `eui48`, `advmac`) provide types only; host scanners
are `std`-only.

## Public API

- `Bssid`, `Ssid`, `SSID_MAX_LEN`.
- `ApObservation` (`#[non_exhaustive]`, `new`, `with_security_flags`).
- `ApEntry` accessors and `export`.
- `Inventory<N>`: `new`, `default`, `observe`, `get`, `remove`, `expire`, `iter`,
  `export_iter`, `count_locally_administered`, `len`, `is_empty`, `capacity`,
  `eviction_policy`, `clear`.
- `EvictionPolicy`, `ObserveOutcome`.
- `BssidMask`, `SsidExport`, `ExportPolicy`, `MaskedBssid`, `ExportedAp`, `BSSID_BITS`.
- Feature `pseudonymize`: `PseudonymKey`, `Pseudonymizer`, `PseudonymToken`,
  `KEY_LEN`, `TOKEN_LEN`.

## Input/output formats

BSSID octet order, U/L and I/G bits (IEEE Std 802-2014 clause 8), SSID 0–32
octets (IEEE Std 802.11-2020 clause 9.4.2.2), masking arithmetic and token
construction are specified in the specification.

## Invariants

1. `entries[..len]` are `Some` and strictly ascending by `Bssid`;
   `entries[len..]` are `None`. Maintained by `insert_at` (rotate right within
   `index..=len`), `remove_at` (rotate left within `index..len`), `expire`
   (stable in-place compaction) and `clear`.
2. No duplicate BSSIDs (lookup precedes insertion).
3. `Ssid` bytes beyond `len` are zero, so derived `Eq`/`Hash`/`Ord` are
   consistent with content.
4. `first_seen_ms <= last_seen_ms`; `seen_count >= 1`.

## Resource limits (estimates)

See README. All loops bounded by `N`, 6 or 32 octets.

## Error model

`#[non_exhaustive] Error` (Copy, Eq, Hash, Display, `core::error::Error`):
`SsidTooLong`, `InvalidBssidLength`, `InventoryFull`, `InvalidMaskBits`,
`KeyRejected`. Failed operations leave the table unchanged.

## Dependencies and features

- `pseudonymize` → `hmac = "0.12"` (default features off; it has none enabled
  by default), `sha2 = "0.10"` (default `std` disabled), `zeroize = ">=1.6, <1.9"`
  (default `alloc` disabled).
- Version rationale: `hmac 0.13.0` (local source) is edition 2024 with
  `rust-version = "1.85"` and depends on `digest 0.11`; `sha2 0.11.x` declares
  1.85/1.88. This package's MSRV is 1.81, so the `digest 0.10` generation is
  used. `hmac 0.12.1` depends on `digest ^0.10.3` (feature `mac`) per the
  crates.io API; `sha2 0.10.9` depends on `digest ^0.10.7` (local source).
  The `Mac` trait API used (`new_from_slice`, `update`, `finalize`,
  `into_bytes`) was read in local `digest-0.10.7/src/mac.rs`.
  `zeroize 1.9.x` declares rust-version 1.85, hence the `<1.9` cap.
- When the MSRV is raised to ≥ 1.85, migrate to `hmac 0.13` + `sha2 0.11`
  (local `hmac-0.13.0/README.md`: `use hmac::{Hmac, KeyInit, Mac}` with
  `new_from_slice` provided by `KeyInit`; 0.13 also offers a `zeroize` feature
  forwarding to `digest/zeroize`, which would cover the HMAC state) and drop
  the zeroize cap.

## Threat model

- Untrusted SSID bytes/lengths, BSSIDs and timestamps: bounded copies, no
  panics, saturating counters, out-of-order timestamps handled.
- Identifier leakage: redacting `Debug` on `Bssid`, `Ssid`, `PseudonymKey`;
  privacy-preserving default export policy.
- Pseudonymisation: keyed, domain-separated, linkable per key; vulnerable to
  guessing by key holders; key zeroized on drop.
- Flooding: bounded by `N`, documented eviction trade-offs.

## Open questions

- Should export offer an "OUI only if universally administered" mode?
- Should SSID changes for one BSSID be counted (useful to spot evil-twin style
  inconsistencies, but out of scope for an inventory)?
- Should a variable-length key (16–64 bytes) be accepted?
