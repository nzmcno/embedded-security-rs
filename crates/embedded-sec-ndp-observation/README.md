# embedded-sec-ndp-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Passive, bounded analysis of IPv6 Neighbor Discovery (ND) messages that the
operator is authorized to observe: a dependency-free RFC 4861 reader with typed
option decoding, the RFC 4861 / RFC 6980 validation rules that need IPv6 header
metadata, and a fixed-capacity monitor that reports rogue Router Advertisements,
router / prefix / DNS / MTU changes, NA-driven IPv6-to-MAC mapping changes and
flip-flops, Duplicate Address Detection conflicts and Redirects ("arpwatch for
IPv6", with a passive RA-Guard style allowlist). The crate never builds, sends,
answers or modifies ND traffic.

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

- `parse_ndp(&[u8])`: RS 133, RA 134 (cur hop limit, M/O/H/P flags, router preference incl. reserved `10`, router lifetime, reachable time, retrans timer), NS 135, NA 136 (R/S/O, target), Redirect 137 (target, destination). Checks type, minimum length and option framing (zero-length / overrun). Non-ND ICMPv6 types → `Error::NotNeighborDiscovery`.
- `RawOption::decode` → `NdOption`: SLLA 1 / TLLA 2 (Ethernet MAC; group/zero MAC rejected), Prefix Information 3 (L/A/R, lifetimes, `preferred_exceeds_valid`), Redirected Header 4 (length only), MTU 5, Route Information 24 (length/prefix-length consistency, reserved preference rejected), RDNSS 25, DNSSL 31 (bounded, uncompressed label decoding: labels ≤ 63, names ≤ 255, zero padding), Captive Portal 37 (URI view; `Debug` shows length only), PREF64 38 (PLC → /96../32), unknown options.
- `icmpv6_checksum` / `verify_icmpv6_checksum`: RFC 4443 §2.3 one's-complement checksum over the RFC 8200 §8.1 pseudo-header (in-house, not crypto).
- `validate(&msg, &Ipv6Meta, verify_checksum)`: fragmented (RFC 6980), hop limit 255, code 0, checksum, multicast source, RA/Redirect link-local source, unspecified-source rules (no SLLA, NS to solicited-node), multicast targets, solicited NA to multicast, Redirect destination/target rules.
- `NdpMonitor<N, R, P, D>` (`N` neighbours, `R` routers, `P` prefixes, `D` pending DAD probes) with `observe` / `observe_message`, `expire`, accessors and `NdpStats`.

| Finding | Severity | Trigger |
|---|---|---|
| `Malformed` | medium | parse error (truncation, zero-length option, overrun) |
| `Invalid` | high (hop limit) / medium | a `Violation` of the validation rules; state untouched |
| `InvalidOption` | low | option contents invalid; option ignored |
| `LinkLayerMismatch` | medium | link-layer source ≠ SLLA option (RS, RA, NS) |
| `RogueRouter` | high | RA source not allowlisted, or allowlisted with a different MAC |
| `NewRouter` | info | first RA from a router |
| `RouterDeprecated` | low | authorized router that was default now advertises lifetime 0 |
| `ZeroLifetimeFromUnauthorizedRouter` | medium | lifetime 0 from a non-authorized / unknown router |
| `RouterConfigChanged` | low/medium | M, O, preference, cur hop limit, MTU, RDNSS set, DNSSL, captive portal, PREF64 changed |
| `UnexpectedPrefix` / `UnexpectedRdnss` | high | outside caller allowlists |
| `PrefixAdded` / `PrefixDeprecated` / `PrefixWithdrawn` | low | new prefix from a known router / preferred → 0 / valid → 0 |
| `InvalidPrefix` | medium | preferred > valid, or link-local prefix (RFC 4862 §5.5.3) |
| `MtuBelowMinimum` | medium | MTU option < 1280 |
| `NeighborMappingChanged` | medium | IPv6 address claimed by another MAC (NA with O=1 applied; O=0 reported, not applied; NS/RS/RA SLLA applied) |
| `NeighborFlipFlop` | high | change back to the previous MAC within the flip-flop window |
| `DadConflict` | medium | DAD probe for a bound address, NA defending a probed address, two MACs probing the same address |
| `RedirectObserved` / `RedirectFromUnknownRouter` | low / high | Redirect from a known / unknown router |

## Example

```rust,ignore
use embedded_sec_ndp_observation::{
    AuthorizedRouter, Findings, Ipv6Meta, NdpMonitor, NdpMonitorConfig, NdpPolicy,
};

static ROUTERS: [AuthorizedRouter; 1] = [AuthorizedRouter::with_mac(ROUTER_LL, ROUTER_MAC)];
let policy = NdpPolicy { authorized_routers: Some(&ROUTERS), ..NdpPolicy::DEFAULT };
let mut monitor: NdpMonitor<64, 4, 16, 8> = NdpMonitor::new(NdpMonitorConfig::DEFAULT);
let mut findings: Findings<8> = Findings::new();
let meta = Ipv6Meta::new(ipv6_src, ipv6_dst, hop_limit).with_link_source(eth_src);
monitor.observe(&policy, icmpv6_message, &meta, now_ms, &mut findings);
for f in findings.iter() { /* f.kind(), f.severity(), evidence fields */ }
findings.clear();
```

See `examples/watch_segment.rs`.

## Resource use (estimates, not measurements)

- Neighbour slot ≈ 72 B, router slot ≈ 192 B (4 stored RDNSS addresses), prefix slot ≈ 88 B, DAD slot ≈ 40 B.
- `NdpMonitor<N, R, P, D>` ≈ `72 N + 192 R + 88 P + 40 D + 128` bytes; `<64, 4, 16, 8>` ≈ 7.2 KiB.
- `Findings<M>` ≈ `64 × M + 16` bytes.
- Per message: O(options × (N + R + P + D)); parsing O(len). No allocation, no recursion.

## Limitations and unsupported cases

- The caller supplies the ICMPv6 message and IPv6 metadata; IPv6 extension headers, fragmentation (set `fragmented`) and RFC 7113 RA-Guard evasion handling are the caller's job.
- No SEND (RFC 3971) validation; CGA/RSA/nonce options count as unknown.
- The Redirect rule "source is the current first-hop router" is approximated by "authorized router" (allowlist) or "router seen in an RA" (no allowlist).
- MAC allowlist checks need a link-layer source or SLLA option; without either an allowlisted address is accepted.
- DNSSL and captive-portal changes are detected with a 64-bit FNV-1a fingerprint (non-cryptographic; collisions can be crafted). RDNSS changes compare up to 4 stored addresses exactly plus a distinct-address count; use `expected_rdnss` for adversarial guarantees (it checks every address).
- Absent options are not treated as removals (RAs may split options); removal is visible only through lifetime 0.
- First RA from a router learns its prefixes silently (`NewRouter` is reported instead of `PrefixAdded`).
- Each mapping change is reported (no suppression window). DAD probes without a link-layer source are reported as conflicts when the address is bound (the prober cannot be compared).
- Identifiers (IPv6, MAC) are reported and `Debug`-printed as-is, consistent with `embedded-sec-arp-observation`; DNSSL names, captive-portal URIs and option payloads are shown as lengths only. Redact identifiers before export.

## Reused crates vs. new code

- Not reused: smoltcp 0.14 `NdiscRepr` (MSRV 1.91, no code/hop-limit checks, last-wins single prefix/MTU, no RDNSS/DNSSL/RIO/PREF64/captive), etherparse 0.21 `Icmpv6Type` (MSRV 1.83, options left to caller), ipv6-router-advertisement 0.2 (Linux/tokio, RA only), ipv6-headers 0.1 (NS/NA/echo only). See `docs/design.md`.
- New: reader, option decoders, checksum, validation, monitor and findings, implemented from the RFCs.

## License

Licensed under either of MIT or Apache-2.0 at your option.
