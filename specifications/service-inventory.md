# Specification: embedded-sec-service-inventory

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-21 |

## Problem

An authorized assessment produces service observations (address, transport,
port, reported state, protocol label, banner/product/version strings, TLS flag)
from the operator's own, separately authorized tooling. Embedded and host
tooling needs a small, deterministic, bounded place to record those
observations, merge repeated observations, compare two snapshots (what was
added, removed or changed) and export them safely. Every record must carry an
authorization (engagement/scope) reference so that unauthorized data cannot be
recorded silently.

## Non-goals

- No probing, scanning, connecting, banner grabbing or packet generation. The
  crate records what the caller's own authorized tooling *reported*.
- No fingerprint database or protocol guessing (protocol labels are caller supplied,
  e.g. from a protocol identifier package).
- No scope decision logic beyond "an authorization reference is present" and an
  optional pinned reference per inventory; full target/budget policy belongs in
  `embedded-sec-scope-policy` (not a dependency, to keep packages independent).
- No persistence format beyond JSON Lines export; no deserialization of
  untrusted inventories.
- No clock: all times are caller supplied (`u64`, caller-defined monotonic units).

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` with terms
`service inventory`, `port inventory`, `nmap xml`, `network asset inventory`,
`service fingerprint`, `open ports no_std`, `banner grab`.

| Crate | Version | URL | What it does | Missing | License |
|---|---|---|---|---|---|
| nmap_xml_parser | 0.3.0 | https://crates.io/crates/nmap_xml_parser | Parses Nmap XML into Rust structs | `std` + `roxmltree` (checked `Cargo.toml` on GitHub master); no bounded inventory, merge, diff, redaction or authorization tagging | MIT OR Apache-2.0 |
| gossan-core | 0.3.3 | https://crates.io/crates/gossan-core | Core types of an attack-surface scanner | Scanner-oriented, `std`/async networking; out of scope (active scanning) | MIT |
| rustnmap-fingerprint | 1.0.0 | https://crates.io/crates/rustnmap-fingerprint | Service/OS fingerprinting | GPL-3.0-or-later (incompatible with this repo's policy); active fingerprinting | GPL-3.0-or-later |
| tmf638-service-inventory | 0.3.2 | https://crates.io/crates/tmf638-service-inventory | TM Forum service inventory REST API | Telecom OSS API, unrelated to network service observations | Apache-2.0 |

No crate found that offers a `no_std`, fixed-capacity, authorization-tagged
service record store with merge, diff and redacted export. Negative search
results are not proof of absence.

Decision: **CREATE**. Reuse `core::net::IpAddr` (stable in `core` since Rust
1.77) for addresses and its RFC 5952 `Display` for IPv6 text.

## Public API (sketch)

```rust,ignore
pub struct ServiceKey { pub addr: IpAddr, pub transport: Transport, pub port: u16 } // ServiceKey::new rejects port 0
pub enum Transport { Tcp, Udp }
pub enum PortState { Open, Closed, Filtered, Unknown }
pub struct Label<const N: usize>;            // [A-Za-z0-9._:/+-]{1,N}
pub type ProtocolLabel = Label<16>;
pub struct AuthorizationRef;                 // Label<32>, empty => MissingAuthorization
pub struct BoundedText<const N: usize>;      // raw bytes, truncating, redacted Debug
pub struct SourceId(pub u16);
pub struct Observation { /* key, state, optional fields, observed_at, source, authorization */ }
pub struct ServiceRecord;                    // read-only getters
pub struct ChangeSet(u8);                    // STATE | PROTOCOL | BANNER | PRODUCT | VERSION | TLS | AUTHORIZATION
pub enum ObserveOutcome { Inserted, Updated(ChangeSet), Refreshed, Stale }
pub struct Inventory<const N: usize>;
impl<const N: usize> Inventory<N> {
    pub fn new() -> Self;
    pub fn with_scope(scope: AuthorizationRef) -> Self;
    pub fn observe(&mut self, obs: &Observation) -> Result<ObserveOutcome, Error>;
    pub fn get(&self, key: &ServiceKey) -> Option<&ServiceRecord>;
    pub fn remove(&mut self, key: &ServiceKey) -> Option<ServiceRecord>;
    pub fn remove_not_seen_since(&mut self, cutoff: u64) -> usize;
    pub fn iter(&self) -> impl Iterator<Item = &ServiceRecord>;
    pub fn query<'a>(&'a self, q: Query<'a>) -> impl Iterator<Item = &'a ServiceRecord> + 'a;
}
pub fn diff<const A: usize, const B: usize>(old: &Inventory<A>, new: &Inventory<B>, out: &mut [DiffEntry]) -> DiffSummary;
pub fn write_jsonl<W: core::fmt::Write, const N: usize>(out: &mut W, inv: &Inventory<N>, opts: &ExportOptions) -> Result<usize, core::fmt::Error>;
```

## Input/output formats

- Input: caller-built `Observation` values. Banner/product/version are raw bytes,
  truncated to their capacity (flag kept).
- Output: JSON Lines, one object per record, fixed key order:
  `addr, transport, port, state, protocol, tls, product, version, banner,
  banner_truncated, first_seen, last_seen, source, authorization, changes`.
  Absent optional values are `null`. Strings escape `"`, `\`, control
  characters and every byte outside 0x20..=0x7E as `\u00XX` (byte-preserving,
  not UTF-8 decoding).
- Redaction: `AddressRedaction::Prefix { v4_bits, v6_bits }` zeroes host bits
  and renders `a.b.c.0/len` / `2001:db8::/len`. Banner export can be disabled.

## Invariants

- Records are stored sorted by `ServiceKey` (IPv4 before IPv6, then octets,
  then TCP before UDP, then port); iteration, diff and export are deterministic.
- At most one record per key; `first_seen <= last_seen` always.
- Every record holds a non-empty, charset-valid authorization reference.
- An observation older than `last_seen` never overwrites fields (it may lower `first_seen`).
- `change_count` saturates at `u32::MAX`.

## Resource limits

- Capacity: const generic `N` records; insertion fails with `CapacityExhausted`.
- String bounds: protocol 16, authorization 32, banner 64, product 32, version 16 bytes.
- RAM estimate: roughly 220–240 bytes per record slot (estimate, not measured) +
  scope reference; `Inventory<64>` ≈ 14–15 KiB. Place large inventories in a `static`.
- `observe` O(log N) search + O(N) shift; `diff` O(A + B); export O(N · record size).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`):
`MissingAuthorization`, `AuthorizationMismatch`, `InvalidCharacter`, `FieldTooLong`,
`EmptyField`, `InvalidPort`, `CapacityExhausted`. Export returns `core::fmt::Error`.

## Dependencies / features

| Feature | Effect |
|---|---|
| `alloc` | reserved (no alloc API yet) |
| `std` | implies `alloc` |
| `serde` | `Serialize` for value types and records (manual impls, no derive macro); `serde` 1.0.230, `default-features = false` |

No mandatory dependencies.

## Licensing rationale

Independently authored; MIT OR Apache-2.0. No code from Nmap (GPL) or other
scanners was consulted. IPv6 text uses `core`'s formatter.

## Threat model

- Banner strings come from remote, possibly hostile services: bounded,
  truncated, escaped on export, redacted in `Debug` (they may contain tokens or
  host names).
- Host addresses are personal data: prefix redaction on export.
- Missing authorization is a typed error; an inventory pinned to a scope rejects
  observations from other engagements.
- Capacity exhaustion is reported, never silently evicts.

## Synthetic examples

Addresses from RFC 5737 (`192.0.2.0/24`) and RFC 3849 (`2001:db8::/32`);
authorization references like `ENG-2026-001`; banners like `SSH-2.0-Synthetic_1.0`.

## Acceptance cases

1. Empty authorization → `MissingAuthorization`; invalid char → `InvalidCharacter`.
2. Port 0 → `InvalidPort`.
3. Insert then same-time identical observation → `Refreshed`; changed state/banner → `Updated` with matching bits; `change_count` increments.
4. Older observation → `Stale`, fields unchanged, `first_seen` lowered.
5. Scoped inventory rejects other authorization → `AuthorizationMismatch`.
6. Capacity N: N inserts ok, N+1 → `CapacityExhausted`; updates still succeed.
7. Ordering deterministic regardless of insertion order.
8. Diff: added/removed/changed counts exact; truncated flag when `out` is small.
9. JSONL escaping of `"`, `\`, `\n`, 0x00, 0xFF; redaction `/24`, `/0`, `/32`, IPv6 `/32`.
10. Property: arbitrary observation sequences never panic; ordering invariant holds.

## Validation status

NOT_RUN.
