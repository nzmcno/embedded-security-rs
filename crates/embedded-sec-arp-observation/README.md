# embedded-sec-arp-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Passive, bounded analysis of ARP packets that the operator is authorized to
observe: a dependency-free RFC 826 parser for Ethernet/IPv4 ARP and a
fixed-capacity IPv4-to-MAC binding monitor that reports inconsistent observed
address mappings and related anomalies with typed evidence. The crate never
generates, answers or modifies ARP traffic.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API uses allocation |
| `std` | no | implies `alloc` |

## What it provides

- `parse_arp(&[u8])`: validates htype 1, ptype 0x0800, hlen 6, plen 4 (typed errors carry the observed value); opcode 1/2 else `Operation::Unknown(code)`; trailing padding ignored.
- `parse_ethernet_arp(&[u8])`: Ethernet II header, optional single 802.1Q tag, EtherType 0x0806.
- `ArpMonitor<N, R>` (`N` bindings, `R` pending requests), `observe_packet` / `observe_frame`, findings:

| Finding | Trigger |
|---|---|
| `InconsistentMapping` | IP bound to MAC X is claimed by MAC Y within the binding TTL (old/new MAC, old first/last seen) |
| `MacClaimsManyIps` | a new or changed binding makes one MAC hold ≥ threshold non-stale IPs |
| `GratuitousArp` | sender IP == target IP (announcement) |
| `Probe` | sender IP 0.0.0.0 (RFC 5227); never learned |
| `UnsolicitedReply` | non-gratuitous reply without matching request in window (`track_requests`) |
| `EthernetSenderMismatch` | Ethernet source ≠ ARP sender MAC (`observe_frame` only) |
| `InvalidSenderMac` | broadcast/multicast/zero sender MAC; never learned |
| `UnknownOperation` | opcode other than 1/2; never learned |

## Example

```rust,ignore
use embedded_sec_arp_observation::{parse_ethernet_arp, ArpMonitor, ArpMonitorConfig, Findings};

let mut monitor: ArpMonitor<64, 16> = ArpMonitor::new(ArpMonitorConfig::DEFAULT);
let mut findings: Findings<8> = Findings::new();
if let Ok(frame) = parse_ethernet_arp(received_frame) {
    monitor.observe_frame(&frame, now_ms, &mut findings);
}
for f in findings.iter() { /* f.kind(), f.at_ms(), evidence */ }
findings.clear();
```

See `examples/watch.rs`.

## Resource use (estimates, not measurements)

- `Binding` ≈ 32 bytes, `Option<Binding>` ≈ 40; pending request ≈ 16 (+8 for `Option`).
- `ArpMonitor<N, R>` ≈ `40 × N + 24 × R + 64` bytes (N = 64, R = 16 → ≈ 3 KiB).
- `Findings<M>` ≈ `48 × M + 16` bytes (largest variant `InconsistentMapping`: 40 bytes of fields + tag, 8-byte aligned).
- Per observation O(N + R); parsing O(1) (fixed 28/14/4-byte reads). No allocation, no recursion.

## Limitations and unsupported cases

- Only Ethernet (htype 1) / IPv4 (ptype 0x0800); no RARP/InARP semantics, no IPv6 NDP, no Q-in-Q (only one 802.1Q tag).
- Findings are indicators: proxy ARP, VRRP/HSRP failover, DHCP reassignment and bridges can cause them. Each mapping flip is reported (no suppression window); combine with a dedup layer if needed.
- Binding TTL `0` (default) means bindings never become stale, so legitimate re-addressing after a long time is reported.
- Request tracking keeps matching requests until the window expires; a full pending table evicts the oldest entry (counted) and may produce spurious `UnsolicitedReply`.
- The Ethernet/ARP mismatch check is only possible when the Ethernet header is supplied.
- Identifiers are reported as-is; redact before export.

## Reused crates vs. new code

- Not reused: etherparse 0.21 `ArpPacketSlice` (MSRV 1.83, generic lengths, length-only validation) and smoltcp 0.14 `wire::arp` (MSRV 1.91, inside a full stack). The 28-byte fixed-format parser is small enough to author from RFC 826 and keeps the crate dependency-free at MSRV 1.81.
- New: parser, binding monitor and findings. See `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
