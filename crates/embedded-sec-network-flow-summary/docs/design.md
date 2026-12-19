# Design

## Problem

Bounded summaries of IP conversations (per-direction packets/bytes, first/last
seen, SYN/FIN/RST counts, per-protocol totals, top talkers) from packet metadata
supplied by the caller, on a no_std device without heap.

## Non-goals

Capture, transmission, TCP state tracking, reassembly, payload inspection,
NetFlow/IPFIX encoding, hashing-based lookup.

## Evidence of gap (links, date checked)

Checked 2026-12-19; full table in `../../specifications/network-flow-summary.md`.

- etherparse 0.21.1 — slicing only, no flow accounting (https://docs.rs/etherparse/0.21.1/etherparse/). Reused for the optional bridge.
- flowscope 0.26.0 — host flow tracker built on `lru`/`ahash`/`crossbeam-queue`, MSRV 1.97, no_std not documented (https://docs.rs/flowscope/0.26.0/flowscope/).
- netflow_parser / netflow_analyzer_core — export-record parsers/aggregators, std-based (https://crates.io/crates/netflow_parser, https://crates.io/crates/netflow_analyzer_core).

Negative search results are not proof of absence.

## Public API

`FlowKey`, `IpPair`, `Direction`, `TcpFlags`, `ip_protocol`, `Counter`,
`TcpFlagCounters`, `FlowRecord`, `ProtocolCounters`, `FlowTable<N>`,
`FlowTableConfig`, `FullTablePolicy`, `RecordOutcome`, `OverflowBucket`,
`TopFlows<'a, K>`, `Error`; feature `etherparse`: `extract_from_ethernet`,
`extract_from_ip`, `ExtractedPacket`.

Design choices:

- `IpPair` makes mixed-version keys unrepresentable.
- The record stores the first packet's orientation (conntrack-like "originator")
  rather than a sorted canonical key, so `forward` has a useful meaning.
- `record` is infallible and returns a typed `RecordOutcome`; nothing to unwrap.
- Retired records (evicted / reclaimed) are merged into `OverflowBucket`; records
  handed to the caller (`poll_expired`, `remove`, `pop`) leave accounting. This gives
  the conservation invariant tested by proptest.
- Top-K uses a fixed array of borrowed references with insertion into sorted
  order; no allocation and no copying of records.

## Input/output formats

Core: typed metadata. Bridge: Ethernet II frames or raw IPv4/IPv6 packets via
etherparse `SlicedPacket::{from_ethernet, from_ip}`. IP protocol is taken from
`IpPayloadSlice::ip_number` (after IPv6 extension headers / IPv4 AH, as sliced by etherparse).

## Invariants

See the specification; key ones: conservation of accounting, `len ≤ N`,
`first_seen ≤ last_seen`, saturating counters, idle timeout 0 disables expiry.

## Resource limits (estimates)

`FlowTable<N>` ≈ `112 × N + 150` bytes; O(N) per operation; O(N·K) top-K.

## Error model

Core infallible. Bridge: `Error::Malformed` (etherparse rejected the slice),
`Error::NotIp` (no IPv4/IPv6 layer). Errors are `Copy`, `#[non_exhaustive]`,
`Display`, `core::error::Error`.

## Dependencies and features

Zero non-optional dependencies. `etherparse = { version = "0.21", default-features = false, optional = true }`.
No dependency on other packages in this repository.

## Threat model

Adversarial packets: bounded work and memory, no panics (checked `get`/`get_mut`,
saturating arithmetic, no input-derived indexing). Flow-table exhaustion by
spoofed flows is possible by design of any bounded table; it is surfaced via
`OverflowBucket` counters. IPs/ports are personal data; no redaction is applied here.

## Open questions

- Should a hashed index be offered behind a feature for large N?
- Should `Counter` use `u32` on memory-constrained builds (feature flag)?
- etherparse MSRV (1.83) vs. crate MSRV (1.81): accepted as feature-specific.
