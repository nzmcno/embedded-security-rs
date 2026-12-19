# Specification: embedded-sec-network-flow-summary

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE (core) + WRAP (optional `etherparse` bridge) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-05 |

## Problem

Defensive monitoring on a small device (ESP32-S3 class, no PSRAM assumed) needs a
bounded summary of which IP conversations occurred, in which direction, with how
many packets and bytes, when they started and stopped, and how many TCP
SYN/FIN/RST flags were seen. The summary must never allocate, must never grow
without bound, and must never silently lose accounting when the table is full.

## Non-goals

- No packet capture, no socket/driver access, no traffic generation.
- No TCP state machine, stream reassembly, payload inspection or application-layer parsing.
- No NetFlow/IPFIX export encoding (a separate `report-export` concern).
- No hashing: lookup is a bounded linear scan (documented O(N)); N is expected to be small (8..512).
- No IP fragment reassembly. Non-first fragments carry no ports and are keyed with ports 0.

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std | What it does / what is missing |
|---|---|---|---|---|---|
| etherparse | 0.21.1 | https://docs.rs/etherparse/0.21.1/etherparse/ , https://crates.io/crates/etherparse | MIT OR Apache-2.0 | yes: `#![no_std]` unconditional in `src/lib.rs` at tag v0.21.1 (https://raw.githubusercontent.com/JulianSchmid/etherparse/v0.21.1/etherparse/src/lib.rs); `default = ["std"]`, so `default-features = false` is required | Allocation-free slicing of Ethernet/IP/TCP/UDP. No flow table, counters or summaries. `rust-version = 1.83.0`. Reused behind the optional `etherparse` feature. |
| flowscope | 0.26.0 | https://docs.rs/flowscope/0.26.0/flowscope/ , https://crates.io/crates/flowscope | MIT OR Apache-2.0 | not documented; depends on `ahash`, `lru`, `crossbeam-queue`, `smallvec`, uses `Vec<u8>` in `OwnedPacketView`; MSRV 1.97 | Full passive flow/session tracker for hosts. Heap-based, not a fixed-capacity no_std table; far beyond scope. |
| netflow_parser | 1.0.6 | https://crates.io/crates/netflow_parser | (not reviewed) | n/a | Parses NetFlow/IPFIX export records; does not build flow summaries from packets. |
| netflow_analyzer_core | 0.3.0 | https://crates.io/crates/netflow_analyzer_core | MPL-2.0 | no (depends on `dashmap`) | NetFlow/IPFIX aggregation; copyleft-weak license and std-only. |
| smoltcp | 0.14.0 | https://crates.io/crates/smoltcp | 0BSD | yes | IP stack; no passive flow accounting. |

crates.io searches used: `flow table`, `netflow`, `flow tracking`, `conntrack`
(https://crates.io/api/v1/crates?q=...). Gap: no no_std, fixed-capacity,
allocation-free bidirectional flow accounting table with overflow aggregation was found.

## Public API (sketch)

```rust,ignore
pub enum IpPair { V4 { src: Ipv4Addr, dst: Ipv4Addr }, V6 { src: Ipv6Addr, dst: Ipv6Addr } }
pub struct FlowKey { /* ip: IpPair, src_port, dst_port, protocol */ }
impl FlowKey {
    pub const fn new(ip: IpPair, src_port: u16, dst_port: u16, protocol: u8) -> Self;
    pub const fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, protocol: u8) -> Self;
    pub const fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16, protocol: u8) -> Self;
    pub fn reversed(&self) -> Self;
    pub fn matches(&self, other: &FlowKey) -> Option<Direction>;
}
pub struct TcpFlags(u8);              // raw TCP flags octet (RFC 9293 §3.1)
pub enum Direction { Forward, Reverse }
pub struct Counter { pub packets: u64, pub bytes: u64 }
pub struct FlowRecord { /* key, forward, reverse, first/last seen, tcp flag counters */ }
pub struct FlowTableConfig { pub idle_timeout_ms: u64, pub when_full: FullTablePolicy }
pub enum FullTablePolicy { EvictLeastRecentlySeen, AggregateNewFlows }
pub enum RecordOutcome { Updated(Direction), Created, CreatedAfterReclaim, CreatedAfterEviction, Untracked }
pub struct OverflowBucket { pub traffic: Counter, pub evicted_flows: u32, pub reclaimed_idle_flows: u32, pub untracked_packets: u64 }
pub struct ProtocolCounters { pub ipv4, pub ipv6, pub tcp, pub udp, pub icmpv4, pub icmpv6, pub other: Counter }
pub struct FlowTable<const N: usize>;
impl<const N: usize> FlowTable<N> {
    pub fn new(config: FlowTableConfig) -> Self;
    pub fn record(&mut self, key: FlowKey, length: u32, tcp_flags: Option<TcpFlags>, now_ms: u64) -> RecordOutcome;
    pub fn get(&self, key: &FlowKey) -> Option<&FlowRecord>;
    pub fn iter(&self) -> impl Iterator<Item = &FlowRecord>;
    pub fn poll_expired(&mut self, now_ms: u64) -> Option<FlowRecord>;
    pub fn remove(&mut self, key: &FlowKey) -> Option<FlowRecord>;
    pub fn pop(&mut self) -> Option<FlowRecord>;
    pub fn top_by_bytes<const K: usize>(&self) -> TopFlows<'_, K>;
    pub fn overflow(&self) -> &OverflowBucket;
    pub fn protocols(&self) -> &ProtocolCounters;
    pub fn totals(&self) -> Counter;
}
// feature "etherparse"
pub struct ExtractedPacket { pub key: FlowKey, pub wire_length: u32, pub tcp_flags: Option<TcpFlags> }
pub fn extract_from_ethernet(frame: &[u8]) -> Result<ExtractedPacket, Error>;
pub fn extract_from_ip(packet: &[u8]) -> Result<ExtractedPacket, Error>;
```

## Input/output formats

- Core input: already-extracted `FlowKey`, a caller-chosen length (frame or IP
  length, documented by the caller), optional raw TCP flags octet and a caller
  timestamp in milliseconds (any monotonic epoch).
- Bridge input: Ethernet II frame (optionally VLAN-tagged, as supported by
  etherparse) or a raw IPv4/IPv6 packet.
- Output: borrowed `FlowRecord`s, owned records handed off on expiry/removal,
  aggregate counters.

## Invariants

1. Accounting conservation: `totals() == sum(active records) + overflow().traffic + sum(records handed to the caller via poll_expired/remove/pop)` (saturating at `u64::MAX`).
2. At most N active flows; no allocation; every loop bounded by N or K.
3. A packet in either orientation of an active flow updates the same record;
   the record keeps the orientation of the first packet seen ("forward").
4. `first_seen_ms <= last_seen_ms`; out-of-order timestamps are folded with min/max.
5. Counters saturate; never wrap, never panic.
6. `idle_timeout_ms == 0` disables idle expiry.

## Resource limits

`size_of::<FlowRecord>()` estimate: key (IpPair up to 33 bytes + ports/proto 5,
padded ≈ 40) + 2×Counter (32) + 2×u64 timestamps (16) + 3×u32 flags (12) ≈ 104
bytes, `Option` adds ≤ 8. Table RAM ≈ `112 × N + ~150` bytes (estimate, not
measured). N = 64 → ≈ 7.3 KiB. `record` is O(N); `top_by_bytes::<K>` is O(N·K).

## Error model

Core table operations are infallible (outcomes are typed `RecordOutcome`). The
`etherparse` bridge returns `Error::{Malformed, NotIp}` (`#[non_exhaustive]`,
`Display`, `core::error::Error`).

## Dependencies / features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no API yet |
| `std` | no | implies `alloc`; `std::error::Error` comes via `core::error::Error` |
| `etherparse` | no | `etherparse = { version = "0.21", default-features = false, optional = true }`; raises effective MSRV to 1.83 |

## Licensing rationale

Independently authored, MIT OR Apache-2.0. etherparse is MIT OR Apache-2.0
(crates.io metadata for 0.21.1, checked 2026-12-19). TCP flag bit positions from
RFC 9293 §3.1; IP protocol numbers from IANA "Assigned Internet Protocol Numbers".

## Threat model

Adversary controls packet contents and rate. Mitigations: fixed capacity, no
allocation, O(N) bounded work per packet, saturating counters, eviction to an
aggregate bucket (an attacker spraying new flows can push real flows out, which
is visible via `evicted_flows`/`untracked_packets`), no panics on any input,
bridge relies on etherparse bounds-checked slicing. Identifiers (IPs) are
returned as-is; export redaction is the caller's/`capture-redaction`'s job.

## Synthetic examples

All addresses from RFC 5737 (192.0.2.0/24, 198.51.100.0/24) and RFC 3849
(2001:db8::/32); MACs locally administered (02:00:00:00:00:xx).

## Acceptance cases

- Forward and reverse packets of one conversation update one record (directions split).
- SYN/FIN/RST counters increment only for TCP flags supplied.
- Table full + idle flow present → idle flow reclaimed into overflow, new flow created.
- Table full, nothing idle, `EvictLeastRecentlySeen` → least recently seen evicted into overflow.
- Table full, `AggregateNewFlows` → packet counted as untracked in overflow.
- `poll_expired` returns flows idle ≥ timeout, never fresh ones; timeout 0 never expires.
- Conservation invariant holds under proptest random sequences.
- `top_by_bytes` ordering, K=0, K>N.
- Counter saturation at `u64::MAX`.
- Bridge: synthetic IPv4/TCP SYN, IPv6/UDP, ARP → `NotIp`, truncated → `Malformed`.

## Validation status

NOT_RUN.
