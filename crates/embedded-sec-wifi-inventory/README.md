# embedded-sec-wifi-inventory

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

A bounded, allocation-free inventory of Wi-Fi access points keyed by BSSID,
built from sightings the caller supplies (for example beacons or probe
responses parsed during an authorized survey), with privacy-aware export:
BSSID masking, SSID suppression and optional keyed HMAC-SHA256 pseudonyms.
For defensive diagnostics and authorized assessments on microcontrollers such
as the ESP32-S3 and for offline analysis on hosts.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (declared, not verified) |

## What it provides

- `Bssid` (6 octets, redacting `Debug`, locally-administered / group bit
  helpers) and `Ssid` (0–32 octets inline, hidden detection, redacting `Debug`).
- `Inventory<N>`: fixed capacity, sorted by BSSID, binary-search lookups,
  `observe` / `get` / `remove` / `expire` / `iter` / `clear`,
  `count_locally_administered`.
- `EvictionPolicy::RejectNew` (default) or `EvictLeastRecentlySeen` (oldest
  `last_seen`, ties → smallest BSSID; a stale observation never evicts fresher
  data).
- `ExportPolicy` (`BssidMask::{Full, OuiOnly, ZeroLowerBits(n), Omit}`,
  `SsidExport::{Full, LengthOnly, Omit}`), default `OuiOnly` + `LengthOnly`;
  `ExportedAp` views via `Inventory::export_iter`.
- Feature `pseudonymize`: `PseudonymKey` (32 bytes, redacted `Debug`, zeroized
  on drop), `Pseudonymizer::{bssid_token, ssid_token}` → `PseudonymToken`
  (HMAC-SHA256 with per-kind domain labels).

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | skeleton feature; no API depends on it |
| `std` | no | implies `alloc`; no API depends on it |
| `pseudonymize` | no | adds `hmac 0.12`, `sha2 0.10`, `zeroize >=1.6,<1.9` and the pseudonym API |

## Example

```rust,ignore
use embedded_sec_wifi_inventory::{
    ApObservation, Bssid, EvictionPolicy, ExportPolicy, Inventory, ObserveOutcome, Ssid,
};

let mut inv: Inventory<32> = Inventory::new(EvictionPolicy::EvictLeastRecentlySeen);
let bssid = Bssid::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
let obs = ApObservation::new(bssid, Ssid::new(b"lab-ap-1")?, 6, -52, 1_000)
    .with_security_flags(0x01);
assert_eq!(inv.observe(&obs)?, ObserveOutcome::Inserted);
inv.expire(120_000, 60_000);
for ap in inv.export_iter(ExportPolicy::minimal()) {
    // ap.bssid displays as "02:00:00:00:00:00"; ap.ssid is None; ap.ssid_len is Some(8)
}
```

With `pseudonymize`:

```rust,ignore
use embedded_sec_wifi_inventory::{PseudonymKey, Pseudonymizer};

let p = Pseudonymizer::new(PseudonymKey::new(key_bytes_from_your_csprng));
let token = p.bssid_token(&bssid)?;   // Display: 64 lower-case hex chars
```

See `examples/inventory_export.rs` (host-only, uses `println!`).

## Resource use (estimates, not measurements)

- `ApEntry` ≈ 64 bytes; `Option<ApEntry>` ≈ 72 bytes.
- `Inventory<32>` ≈ 2.3 KiB; `Inventory<64>` ≈ 4.6 KiB.
- `observe`: O(log N) search + O(N) shift; eviction adds an O(N) scan.
  `expire`: O(N). No heap, no recursion.
- `pseudonymize`: one HMAC-SHA256 per token on the stack (a few hundred bytes;
  not measured).

## Limitations and unsupported cases

- No frame parsing, no security-profile interpretation (the security byte is
  opaque), no OUI-to-vendor lookup.
- The stored SSID is always the most recent one received; hidden SSIDs are not
  "decloaked" from other frames.
- Channel is an opaque `u8`; it is not validated against a band.
- The locally-administered bit is a hint of MAC randomization, not proof.
- `OuiOnly` on a locally administered BSSID keeps three octets that may be
  random and therefore identifying; prefer `ZeroLowerBits(48)`/`Omit` or
  pseudonyms for such addresses.
- Pseudonym tokens are linkable for as long as the key is reused, and a key
  holder can confirm guessed BSSIDs/SSIDs. The HMAC state inside `hmac 0.12`
  is not zeroized. Key generation is the caller's job.
- Table flooding: with `EvictLeastRecentlySeen` many spoofed BSSIDs can push
  out real entries; with `RejectNew` they can fill the table.

## Reused crates vs. new code

- Reused (optional): RustCrypto `hmac` 0.12, `sha2` 0.10, `zeroize` 1.8 — no
  custom cryptography. The newer `hmac 0.13`/`sha2 0.11` pair needs Rust
  1.85+/1.88 and was not used (MSRV 1.81).
- New: the inventory table, eviction/expiry, export policies, BSSID/SSID types.
  A small MAC newtype is duplicated instead of depending on `macaddr`/`eui48`,
  per the repository architecture standard. See
  `../../specifications/wifi-inventory.md` for the candidate comparison.

## License

Licensed under either of MIT or Apache-2.0 at your option.
