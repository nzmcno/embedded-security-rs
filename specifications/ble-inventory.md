# Specification: embedded-sec-ble-inventory

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-03 |

## Problem

A receive-only BLE observer on a microcontroller needs a fixed-size table of
devices seen during an authorized assessment: deduplicated by address and
address type, with first/last-seen times supplied by the caller, observation
counts, RSSI statistics and an optional advertised name, plus age-based expiry
and a deterministic eviction policy when the table is full. Random address
sub-types must be derived correctly so analysts understand which entries are
stable identities and which rotate.

## Non-goals

- No resolution of Resolvable Private Addresses: that needs the peer's
  Identity Resolving Key (IRK) and the `ah` function (Core Vol 3 Part H
  §2.2.2). Explicitly out of scope; RPA rotation means one physical device may
  appear as several entries.
- No scanning, radio control or clock reading.
- No AD parsing (see `embedded-sec-ble-ad-analysis`); the caller passes the
  name bytes it extracted.
- No persistence or export format.

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std | Relevant content | Missing |
|---|---|---|---|---|---|---|
| `radiochron` | 0.6.0 | https://docs.rs/radiochron/latest/radiochron/ | MIT OR Apache-2.0 | BLE feature described as working "without std" | "BLE history/risk engine" behind an opt-in feature | BLE items are not in the default docs.rs build (all.html lists none), so table semantics, capacity and address sub-typing could not be verified; not evaluated further |
| `bluetooth-host` | 0.2.0 | https://crates.io/crates/bluetooth-host | MIT | not verified (async host stack) | Host stack with observer role and privacy | A full stack; no bounded observation table API identified |
| `trouble-host` | 0.8.0 | https://docs.rs/trouble-host | Apache-2.0 OR MIT | yes | BLE host, scanning | No observation inventory |
| `btleplug` | 0.13.6 | https://crates.io/crates/btleplug | MIT/Apache-2.0/BSD-3-Clause | no | Desktop central; OS keeps a peripheral list | Host-only, unbounded, OS-managed |
| `ble-doctor` | 0.3.3 | https://docs.rs/ble-doctor/latest/ble_doctor/ | MIT | n/a (CLI, "is not a library") | Host CLI with `mac_rotation` check | Not a library |

crates.io queries 2026-12-19: "ble inventory", "bluetooth address type",
"resolvable private address", "ble scanner".

Decision: **CREATE**.

## Public API (sketch)

```rust,ignore
pub struct BdAddr([u8; 6]);                 // most significant octet first
impl BdAddr { fn from_be_bytes(..); fn from_le_bytes(..); fn kind(self, AddressType) -> AddressKind; }
pub enum AddressType { Public, Random }
pub enum AddressKind { Public, RandomStatic, ResolvablePrivate, NonResolvablePrivate, RandomReserved }
pub struct Observation<'a> { .. }           // builder: new(addr, type, now_ms).with_rssi(..).with_name(..)
pub enum EvictionPolicy { RejectNew, EvictLeastRecentlySeen, EvictPrivateFirst }
pub struct Inventory<const N: usize> { .. }
impl<const N: usize> Inventory<N> {
    pub const fn new(policy: EvictionPolicy) -> Self;
    pub fn observe(&mut self, obs: &Observation<'_>) -> Result<ObserveOutcome, InventoryError>;
    pub fn expire(&mut self, now_ms: u64, max_age_ms: u64) -> usize;
    pub fn get(&self, key: &DeviceKey) -> Option<&Entry>;
    pub fn remove(&mut self, key: &DeviceKey) -> Option<Entry>;
    pub fn iter(&self) -> impl Iterator<Item = &Entry>;
}
```

## Input/output formats

- Address sub-type (Core Spec Vol 6 Part B §1.3.2): for random addresses the
  two most significant bits select static (0b11), resolvable private (0b01),
  non-resolvable private (0b00); 0b10 is reserved. The random part must not
  be all zeros or all ones (for RPAs, the random part of `prand`).
- HCI addresses arrive least-significant octet first; `from_le_bytes` converts.
- HCI RSSI value 127 means "not available" (Core Vol 4 Part E, LE Advertising
  Report event); it is ignored for statistics.

## Invariants

- At most `N` entries; no allocation; every operation is O(N).
- Counters saturate at `u32::MAX`.
- `first_seen_ms <= last_seen_ms` for every entry (time regressions are
  counted, not stored).
- Names are stored up to `MAX_NAME_LEN` octets with a truncation flag; a
  complete name is never replaced by a shortened one.

## Resource limits

`size_of::<Option<Entry>>()` is estimated at ~72-80 octets, so
`Inventory<64>` is ~5 KiB (estimate, not measured).

## Error model

`InventoryError::Full` when the policy is `RejectNew` (or `EvictPrivateFirst`
has no candidate under its rules — it falls back to least recently seen, so in
practice only `RejectNew`) and `InventoryError::ZeroCapacity` when `N == 0`.

## Dependencies / features

None. `alloc`/`std` reserved. Dev: `proptest`.

## Licensing rationale

Independently authored from the Core Specification (cited, paraphrased). MIT OR Apache-2.0.

## Threat model

An attacker can flood random addresses to churn the table (memory is bounded;
eviction is deterministic and counted), send extreme RSSI or names (bounded
copy), or rotate RPAs to inflate device counts (documented). Addresses and
names are personal data: `Debug` redacts them; `Display` on `BdAddr` is an
explicit opt-in.

## Synthetic examples

Addresses `02:00:00:00:00:01` (public type, synthetic), `C0:00:00:00:00:01`
(random static), `40:12:34:56:78:9A` (RPA), `00:12:34:56:78:9A` (NRPA).

## Acceptance cases

Insert/update/dedup by (address, type); same address different type is a new
entry; RSSI min/max/last with 127 ignored; name truncation and complete-vs-
shortened precedence; expiry at exact boundary; eviction per policy; `N = 0`;
`N = 1`; counter saturation; time regression; sub-type for all four prefixes
and degenerate random parts.

## Validation status

NOT_RUN.
