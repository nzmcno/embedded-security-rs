# Specification: embedded-sec-arp-observation

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE (analysis layer + minimal dependency-free Ethernet/IPv4 ARP parser) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-05 |

## Problem

Passive defensive monitoring needs to notice inconsistent IPv4-to-MAC mappings
on a LAN segment (a common indicator of misconfiguration, address conflicts or
ARP spoofing) from ARP packets the device is authorized to observe, with bounded
memory on a microcontroller.

## Non-goals

- Never generates, replies to or modifies ARP traffic (no probing, no poisoning, no "defence" injection).
- No RARP/InARP, no non-Ethernet hardware types, no non-IPv4 protocol types (parsed as errors).
- No IPv6 NDP (separate capability).
- No attribution: findings say "inconsistent mapping observed", not "attack".

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std | What is missing |
|---|---|---|---|---|---|
| etherparse `ArpPacketSlice` | 0.21.1 | https://docs.rs/etherparse/0.21.1/etherparse/struct.ArpPacketSlice.html | MIT OR Apache-2.0 | yes (`#![no_std]`) | Generic-length ARP slice, length check only per docs; MSRV 1.83 (> 1.81); no mapping analysis. |
| smoltcp `wire::arp` | 0.14.0 | https://crates.io/crates/smoltcp | 0BSD | yes | ARP wire repr inside an IP stack; MSRV 1.91; no observation analysis. |
| packet-dissector-arp | 0.6.3 | https://crates.io/crates/packet-dissector-arp | MIT OR Apache-2.0 | not verified | Dissector only; MSRV 1.85. |
| net-wire | 0.1.0 | https://crates.io/crates/net-wire | MIT | claims no_std | Wire views; MSRV 1.91; no analysis. |
| flowscope `arp` feature | 0.26.0 | https://docs.rs/flowscope/0.26.0/flowscope/ | MIT OR Apache-2.0 | not documented, heap-based | Host-oriented asset tracker. |
| arp-spoofer, arp-toolkit, async-arp, arp-scan | various | https://crates.io/search?q=arp | various | no | Active/offensive or socket tools; out of scope. |

Decision: the Ethernet/IPv4 ARP wire format is 28 fixed bytes (RFC 826); a
dependency-free validator is ~60 lines and keeps the crate at MSRV 1.81 with
zero dependencies, so the parser is authored in-crate. The gap is the bounded
mapping-consistency analysis, which no candidate provides.

## Public API (sketch)

```rust,ignore
pub struct MacAddr(pub [u8; 6]);
pub enum Operation { Request, Reply, Unknown(u16) }
pub struct ArpPacket { pub operation, pub sender_mac, pub sender_ip: Ipv4Addr, pub target_mac, pub target_ip: Ipv4Addr }
pub struct EthernetArp { pub eth_dst: MacAddr, pub eth_src: MacAddr, pub vlan_id: Option<u16>, pub packet: ArpPacket }
pub fn parse_arp(bytes: &[u8]) -> Result<ArpPacket, Error>;
pub fn parse_ethernet_arp(frame: &[u8]) -> Result<EthernetArp, Error>;

pub struct ArpMonitorConfig { pub many_ips_threshold: Option<NonZeroU16>, pub binding_ttl_ms: u64,
                              pub track_requests: bool, pub request_window_ms: u64 }
pub enum Finding { InconsistentMapping{..}, MacClaimsManyIps{..}, GratuitousArp{..}, Probe{..},
                   UnsolicitedReply{..}, EthernetSenderMismatch{..}, InvalidSenderMac{..}, UnknownOperation{..} }
pub struct Findings<const M: usize>;     // bounded output with dropped() counter
pub struct ArpMonitor<const N: usize, const R: usize>;
impl ArpMonitor {
    pub fn new(config: ArpMonitorConfig) -> Self;
    pub fn observe_packet<const M: usize>(&mut self, packet: &ArpPacket, now_ms: u64, out: &mut Findings<M>);
    pub fn observe_frame<const M: usize>(&mut self, frame: &EthernetArp, now_ms: u64, out: &mut Findings<M>);
    pub fn binding(&self, ip: Ipv4Addr) -> Option<&Binding>;
    pub fn bindings(&self) -> impl Iterator<Item = &Binding>;
    pub fn stats(&self) -> ArpStats;
}
```

## Input/output formats

RFC 826 packet for Ethernet (htype 1) / IPv4 (ptype 0x0800), hlen 6, plen 4:

```text
0  htype(2) | 2 ptype(2) | 4 hlen(1) | 5 plen(1) | 6 oper(2)
8  sha(6) | 14 spa(4) | 18 tha(6) | 24 tpa(4)       -> 28 bytes
```

Trailing bytes (Ethernet minimum-frame padding) are ignored. Ethernet II header
(14 bytes) with EtherType 0x0806; one IEEE 802.1Q tag (0x8100) is accepted.

## Invariants

1. Parsers never panic and never read beyond input; fixed offsets checked by one length test.
2. htype ≠ 1, ptype ≠ 0x0800, hlen ≠ 6, plen ≠ 4 → typed errors carrying the observed value.
3. Opcode not 1/2 → `Operation::Unknown(code)` (parse succeeds; analyzer reports `UnknownOperation` and learns nothing).
4. Probes (sender IP 0.0.0.0, RFC 5227 §2.1.1) and packets with invalid sender MAC never create bindings.
5. Binding table ≤ N entries; pending request table ≤ R entries; eviction is counted.
6. Bindings older than `binding_ttl_ms` are replaced without an InconsistentMapping finding (0 = never stale).

## Resource limits

`Binding` ≈ 32 bytes, `PendingRequest` ≈ 16 bytes. Monitor RAM ≈ `40 × N + 24 × R + ~64`
bytes (estimate). `Findings<M>` ≈ `40 × M` bytes. Each observation is O(N + R).

## Error model

`Error::{Truncated, NotArp(u16), UnsupportedHardwareType(u16), UnsupportedProtocolType(u16),
InvalidHardwareLength(u8), InvalidProtocolLength(u8)}` — `#[non_exhaustive]`, Copy,
`Display`, `core::error::Error`.

## Dependencies / features

None. Features: `alloc` (reserved), `std` (implies `alloc`).

## Licensing rationale

Independently authored from RFC 826 (packet format), RFC 5227 (probe/announcement
semantics), RFC 5944 §4.6 (gratuitous ARP definition), IEEE 802 address bit
conventions (I/G bit = multicast). No code from arpwatch, Wireshark, Zeek or other tools consulted.

## Threat model

Attacker controls ARP contents and rate: may churn bindings (evictions counted),
flood requests to evict pending entries (could cause spurious UnsolicitedReply —
documented), forge Ethernet source. Findings are indicators, not proof; proxy
ARP, VRRP/HSRP failover, DHCP reassignment and bridges cause benign
inconsistencies. Identifiers in findings are personal data.

## Synthetic examples

MACs `02:00:00:00:00:01..`, IPs from 192.0.2.0/24 (RFC 5737).

## Acceptance cases

- Valid request/reply parse with byte-level fixtures; 27-byte input → Truncated; 28 + padding → OK.
- Each invalid header field → matching error; opcode 3 → Unknown(3).
- Same IP, new MAC → InconsistentMapping with old/new MAC and old timestamps.
- Stale binding (TTL elapsed) replaced silently.
- One MAC claiming ≥ threshold IPs → MacClaimsManyIps.
- sender IP == target IP → GratuitousArp; sender IP 0.0.0.0 → Probe, no binding.
- Reply without prior request (tracking on) → UnsolicitedReply; with request → none.
- Ethernet src ≠ ARP sender → EthernetSenderMismatch.
- Broadcast/multicast/zero sender MAC → InvalidSenderMac, no binding.
- Table exhaustion → eviction counter; output full → dropped counter.

## Validation status

NOT_RUN.
