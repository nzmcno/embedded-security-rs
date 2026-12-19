# Design

## Problem

Bounded inventory of BLE devices seen by a receive-only observer, with
deduplication, caller-supplied time, RSSI statistics, names, expiry and
eviction. See `../../../specifications/ble-inventory.md`.

## Non-goals

RPA resolution (needs IRK), scanning, clock access, AD parsing, persistence.

## Evidence of gap (links, date checked)

Checked 2026-12-19:

- `radiochron` 0.6.0 — https://docs.rs/radiochron/latest/radiochron/ — BLE history engine behind a feature not in the default docs build; semantics unverifiable; not evaluated further.
- `bluetooth-host` 0.2.0 — https://crates.io/crates/bluetooth-host — full host stack; no bounded table identified.
- `trouble-host` 0.8.0, `btleplug` 0.13.6 — stacks/clients without an observation inventory.
- `ble-doctor` 0.3.3 — https://docs.rs/ble-doctor/latest/ble_doctor/ — CLI, not a library.

Negative results are not proof of absence.

## Public API

`BdAddr`, `AddressType`, `AddressKind`; `Inventory<N>` with `observe`,
`expire`, `get`, `remove`, `iter`, `kind_counts`, `stats`, `clear`;
`Observation` builder; `Entry`, `Name`, `RssiStats`, `DeviceKey`;
`EvictionPolicy`, `ObserveOutcome`, `InventoryError`.

## Input/output formats

`BdAddr` stores octets most significant first; `from_le_bytes` converts from
HCI order. Times are opaque caller milliseconds.

## Invariants

- `len() <= N`, `len() == iter().count()`.
- `first_seen_ms <= last_seen_ms` (out-of-order input widens the window and is
  counted in `Stats::clock_regressions`).
- Counters saturate.
- A complete name is never replaced by a shortened one.
- Eviction victim selection is deterministic: minimum `last_seen_ms`, lowest
  slot index on ties.

## Resource limits (estimates)

`Inventory<N>` ≈ `N × size_of::<Option<Entry>>()` + ~48 octets; ~5 KiB for
N = 64. O(N) per operation.

## Error model

`InventoryError::{Full, ZeroCapacity}`; expiry/removal are infallible.

## Dependencies and features

None. `alloc`/`std` reserved.

## Threat model

Address floods churn the table but memory is fixed and evictions are counted;
long names are truncated; extreme times saturate. Addresses/names are personal
data and are redacted from `Debug`.

## Open questions

- Should identity address types (HCI 0x02/0x03) be kept distinct to record
  controller-side resolution?
- Should expiry be age-from-first-seen as an option?
