# embedded-sec-ble-inventory

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

A fixed-capacity, allocation-free table of Bluetooth LE devices observed during
an authorized, receive-only assessment. The caller supplies each observation
(address, address type, time, optional RSSI and name, e.g. from an HCI LE
Advertising Report); the table deduplicates, tracks first/last seen, counts,
RSSI min/max/last and a bounded name, derives the random address sub-type,
expires old entries and evicts deterministically when full.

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
use embedded_sec_ble_inventory::{AddressType, BdAddr, EvictionPolicy, Inventory, Observation};

let mut inv = Inventory::<32>::new(EvictionPolicy::EvictPrivateFirst);
// HCI order (least significant octet first) for synthetic 02:00:00:00:00:01.
let addr = BdAddr::from_le_bytes([0x01, 0, 0, 0, 0, 0x02]);
inv.observe(&Observation::new(addr, AddressType::Public, 10).with_rssi(-60)).unwrap();
inv.observe(&Observation::new(addr, AddressType::Public, 20).with_name(b"Node", true)).unwrap();
assert_eq!(inv.len(), 1);
assert_eq!(inv.iter().next().unwrap().count(), 2);
```

See `examples/observe.rs`.

## Address sub-types

For `AddressType::Random`, the two most significant bits select the sub-type
(Core Spec Vol 6 Part B §1.3.2): `11` static, `01` resolvable private (RPA),
`00` non-resolvable private, `10` reserved. `BdAddr::is_well_formed` checks the
"random part is not all zeros / all ones" rule. `AddressType::from_hci` maps HCI
`Address_Type` 0x00..=0x03 (identity types collapse to public/random).

## Privacy

- RPAs and NRPAs rotate: one physical device may occupy several entries.
  Resolving RPAs needs the peer's IRK and is **out of scope**; no attempt is made.
- `EvictionPolicy::EvictPrivateFirst` evicts rotating entries before stable
  identities so RPA churn does not flush them.
- `Debug` redacts addresses and names. `Display` for `BdAddr` prints the full
  address and is an explicit opt-in; truncate or pseudonymise before export.

## Resource use (estimates, not measurements)

- `Entry` ≈ 72-80 octets (6-octet address, kind, two `u64` times, count, RSSI
  stats, 32-octet name + metadata). `Inventory<N>` ≈ `N × 80 + 48` octets;
  `Inventory<64>` ≈ 5 KiB.
- Every operation is O(N); no heap, no recursion.

## Limitations and unsupported cases

- No RPA resolution, no IRK handling, no AD parsing (pair with
  `embedded-sec-ble-ad-analysis` to extract names), no clock access.
- Names are stored as raw octets (≤ `MAX_NAME_LEN` = 32), not validated.
- RSSI value 127 (HCI "not available") is ignored; other values are stored as
  given without range validation.
- Linear lookup; intended for tens to low hundreds of entries.

## Reused crates vs. new code

No runtime dependencies. No existing no_std crate with a bounded observation
table and address sub-typing was found (see `docs/design.md`).

## License

Licensed under either of MIT or Apache-2.0 at your option.
