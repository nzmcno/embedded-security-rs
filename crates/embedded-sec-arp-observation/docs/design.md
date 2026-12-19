# Design

## Problem

Detect inconsistent observed IPv4-to-MAC mappings and related ARP anomalies from
supplied packets, on a no_std device with fixed memory, passively.

## Non-goals

Traffic generation of any kind, RARP/InARP, NDP, attribution, payload capture.

## Evidence of gap (links, date checked)

Checked 2026-12-19; see `../../specifications/arp-observation.md`.

- etherparse 0.21.1 `ArpPacketSlice` (https://docs.rs/etherparse/0.21.1/etherparse/struct.ArpPacketSlice.html): parser only, MSRV 1.83.
- smoltcp 0.14.0 (https://crates.io/crates/smoltcp): ARP wire format inside an IP stack, MSRV 1.91.
- packet-dissector-arp 0.6.3, net-wire 0.1.0: dissectors/wire views, MSRV ≥ 1.85, no analysis.
- flowscope 0.26.0 `arp` feature: heap-based host tool.
- arp-spoofer, arp-toolkit, async-arp, arp-scan: active/offensive or socket tools, out of scope.

Negative search results are not proof of absence.

## Public API

`parse_arp`, `parse_ethernet_arp`, `ArpPacket`, `EthernetArp`, `Operation`,
`MacAddr`, constants (`ARP_PACKET_LEN`, `ETHERTYPE_ARP`, ...), `ArpMonitor<N, R>`,
`ArpMonitorConfig`, `ArpStats`, `Binding`, `Finding`, `FindingKind`,
`Findings<M>`, `Error`.

Design choices:

- Parser validates the 8-byte fixed header before requiring 28 bytes, so header
  errors are precise even for short inputs.
- `core::net::Ipv4Addr` for addresses; own `MacAddr` newtype (no shared core crate, by standard).
- Processing order per packet: Ethernet mismatch → unknown op (stop) → invalid
  sender MAC (stop) → probe (stop) → gratuitous → request tracking → learn
  (inconsistent mapping, many IPs). Packets that stop early never create bindings.
- Stale bindings (TTL) are replaced silently and counted, reducing benign reports after re-addressing.
- Many-IPs is evaluated only when a binding is created or changes, so steady state does not re-report.
- Pending requests are not consumed by a reply, so retransmitted replies are not flagged.
- Output is a caller-owned bounded buffer; overflow is counted.

## Input/output formats

See the specification for the 28-byte layout and Ethernet/802.1Q framing.

## Invariants

No panics; reads only inside checked fixed-size chunks; ≤ N bindings with unique
IPs; ≤ R pending requests; counted evictions and drops; saturating counters.

## Resource limits (estimates)

`40 × N + 24 × R + 64` bytes; O(N + R) per packet.

## Error model

`Error::{Truncated, NotArp(u16), UnsupportedHardwareType(u16), UnsupportedProtocolType(u16),
InvalidHardwareLength(u8), InvalidProtocolLength(u8)}`; unknown opcodes are values, not errors.

## Dependencies and features

None. No dependency on other packages in this repository (`MacAddr` is duplicated
deliberately to keep the package splittable).

## Threat model

Adversary controls ARP content and rate: can churn tables (counted), forge
Ethernet sources (reported when the header is supplied), avoid detection by
waiting out the TTL (configurable), or create noise. Findings are indicators.
The crate cannot be used to send traffic.

## Open questions

- Optional per-IP suppression window for `InconsistentMapping` flapping.
- Allowlist of expected multi-IP MACs (routers with proxy ARP) — could come from `embedded-sec-network-baseline`.
- IPv6 NDP equivalent as a separate package.
