# Specification: embedded-sec-ndp-observation

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE (dependency-free RFC 4861 reader + bounded observation layer) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-29 |

## Problem

IPv6 hosts trust Neighbor Discovery (ND): Router Advertisements configure default
routers, prefixes (SLAAC), DNS servers and MTU; Neighbor Advertisements bind IPv6
addresses to link-layer addresses. Rogue or misconfigured RAs, NA-driven mapping
changes (the IPv6 analogue of ARP spoofing) and Duplicate Address Detection
conflicts are classic LAN problems. A microcontroller that the operator has
authorized to observe a segment (ESP32-S3 Wi-Fi STA or Ethernet PHY, receive path
only) needs a bounded, panic-free way to validate supplied ND messages and report
typed findings - "arpwatch for IPv6" with RA-Guard (RFC 6105) style policy, but
passive.

## Non-goals

- No packet generation, no responses, no RA/NA "counter" injection, no DAD
  interference. No API builds ND messages. `icmpv6_checksum` computes a checksum
  over supplied bytes; it exists for verification and synthetic fixtures.
- No IPv6 header or extension-header walking. The caller supplies the ICMPv6
  message and the IPv6 metadata (source, destination, hop limit, link-layer
  source MAC, fragmented flag).
- No SEND (RFC 3971) cryptographic validation; CGA/RSA options are counted as unknown.
- No host-side ND state machine (reachability, NUD timers), no routing table.
- No attribution: findings are indicators ("rogue router advertisement observed").

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence. Searches:
crates.io API queries `neighbor discovery`, `ndp`, `icmpv6`,
`ipv6 router advertisement`, `ndisc`, `rogue ra`, `slaac`
(https://crates.io/api/v1/crates?q=ndp etc.).

| Crate | Version | URL | License | no_std / MSRV | What it does | What is missing |
|---|---|---|---|---|---|---|
| smoltcp `wire::NdiscRepr` | 0.14.0 | https://docs.rs/smoltcp/0.14.0/smoltcp/wire/enum.NdiscRepr.html, source https://docs.rs/smoltcp/0.14.0/src/smoltcp/wire/ndisc.rs.html | 0BSD | no_std; MSRV 1.91, edition 2024 | ND repr inside a full IP stack (parse + emit) | Does not check code or hop limit in `parse`; keeps only the last Prefix Information / MTU / LLA option (last wins); no RDNSS, DNSSL, Route Information, PREF64 or captive-portal options; no observation state. MSRV far above 1.81. |
| etherparse `Icmpv6Type` | 0.21.1 | https://docs.rs/etherparse/0.21.1/etherparse/enum.Icmpv6Type.html | MIT OR Apache-2.0 | no_std; MSRV 1.83 | ICMPv6 header types incl. RS/RA/NS/NA/Redirect headers; checksum on `Icmpv6Slice` | Options left to the caller; no ND validation rules; MSRV 1.83 > 1.81; no analysis. Could be an optional bridge later. |
| ipv6-router-advertisement | 0.2.0 | https://crates.io/crates/ipv6-router-advertisement, https://docs.rs/ipv6-router-advertisement/0.2.0/ipv6_router_advertisement/ | MIT OR Apache-2.0 | Linux raw socket + tokio; MSRV 1.85 | RA-only event stream (PIO, RDNSS, DNSSL, lifetimes) | Host-only, std/async, RA only, relies on the kernel for validation. |
| ipv6-headers | 0.1.0 | https://crates.io/crates/ipv6-headers, https://docs.rs/ipv6-headers/0.1.0/ipv6_headers/ | MIT OR Apache-2.0 | no_std; MSRV 1.81 | IPv6/ICMPv6/UDP headers, NS/NA structs, echo, checksum | No RA/RS/Redirect, no ND option parsing per docs, no validation rules or observation. |
| packet-dissector-icmpv6 | 0.6.3 | https://crates.io/crates/packet-dissector-icmpv6 | MIT OR Apache-2.0 | edition 2024; MSRV 1.85 | Dissector framework plugin | Dissector only, MSRV > 1.81, no ND observation. |
| ndp | 0.1.0 | https://crates.io/crates/ndp | MIT/Apache-2.0 | socket implementation | encoder/decoder + sockets (2022) | Active, std, unmaintained; no analysis. |
| ndproxy | 0.4.2 | https://crates.io/crates/ndproxy | MIT | Linux daemon | ND proxying | Active network function, out of scope. |
| pnet_packet | 0.35.0 | https://crates.io/crates/pnet_packet | MIT OR Apache-2.0 | std by default | Generic packet views incl. ICMPv6 NDP | Packet building focus, no validation/observation. |
| arpwatch / ndpmon | - | (GPL/BSD C tools) | GPL / mixed | host | reference behaviour (flip-flop, new station) | Not consulted as code; behaviour implemented from RFCs only. |

Decision: **CREATE**. The ND wire formats are fixed and small; an in-house
reader (~600 lines) keeps zero runtime dependencies at MSRV 1.81. The real gap is
the validation + bounded observation layer (rogue RA, prefix/RDNSS/DNSSL/MTU
changes, NA override-driven mapping changes, flip-flop, DAD conflicts, Redirects)
which no candidate provides. No etherparse bridge in 0.1 (MSRV 1.83 would need a
feature-gated MSRV exception and adds nothing the reader does not do).

## Public API (sketch)

```rust,ignore
// reader
pub fn parse_ndp(icmp: &[u8]) -> Result<NdpMessage<'_>, Error>;
pub struct NdpMessage<'a> { pub code: u8, pub checksum: u16, pub body: NdpBody, .. }
impl NdpMessage<'_> { fn message_type(); fn options() -> Options<'a>; fn raw() -> &'a [u8]; }
pub enum NdpBody { RouterSolicitation, RouterAdvertisement(RouterAdvertisement),
                   NeighborSolicitation { target }, NeighborAdvertisement(NeighborAdvertisement),
                   Redirect { target, destination } }
pub enum MessageType { RouterSolicitation = 133, .., Redirect = 137 }
pub enum RouterPreference { High, Medium, Low, Reserved }    // Reserved (10b) -> effective Medium
pub struct RawOption<'a>;  impl RawOption { fn decode(&self) -> Result<NdOption<'a>, Error> }
pub enum NdOption<'a> { SourceLinkLayer(LinkLayerAddr), TargetLinkLayer(LinkLayerAddr),
    PrefixInformation(PrefixInformation), RedirectedHeader { len }, Mtu(u32),
    RouteInformation(RouteInformation), Rdnss(Rdnss<'a>), Dnssl(Dnssl<'a>),
    CaptivePortal(CaptivePortal<'a>), Pref64(Pref64), Unknown { option_type, len } }
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmp: &[u8]) -> Option<u16>;
pub fn verify_icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmp: &[u8]) -> bool;
// validation
pub struct Ipv6Meta { pub source, pub destination, pub hop_limit, pub link_source: Option<MacAddr>, pub fragmented }
pub fn validate(msg: &NdpMessage<'_>, meta: &Ipv6Meta, verify_checksum: bool) -> Result<(), Violation>;
// observation
pub struct NdpPolicy<'a> { authorized_routers: Option<&'a [AuthorizedRouter]>,
    expected_prefixes: Option<&'a [Ipv6Prefix]>, expected_rdnss: Option<&'a [Ipv6Addr]>, verify_checksum: bool }
pub struct NdpMonitor<const N: usize, const R: usize, const P: usize, const D: usize>;
impl NdpMonitor { fn new(NdpMonitorConfig); fn observe(&mut self, &NdpPolicy, icmp: &[u8], &Ipv6Meta, now_ms, &mut Findings<M>) -> Outcome; .. }
pub enum Finding { .. }  // typed evidence, Finding::severity()
```

## Input/output formats

RFC 4861 §4 (offsets within the ICMPv6 message):

```text
0 type(1) | 1 code(1) | 2 checksum(2)
RS  133: 4 reserved(4)                                      options @ 8
RA  134: 4 cur hop limit | 5 M O H Prf(2) P rsv | 6 router lifetime(2)
         8 reachable time(4) | 12 retrans timer(4)          options @ 16
NS  135: 4 reserved(4) | 8 target(16)                       options @ 24
NA  136: 4 R S O rsv(29) | 8 target(16)                     options @ 24
Redirect 137: 4 reserved | 8 target(16) | 24 destination(16) options @ 40
option: type(1) | length(1, units of 8 octets, 0 invalid) | data
```

Options: SLLA 1 / TLLA 2 (RFC 4861 §4.6.1), Prefix Information 3 (§4.6.2, length 4,
L/A/R flags), Redirected Header 4 (§4.6.3, length-only), MTU 5 (§4.6.4, length 1),
Route Information 24 (RFC 4191 §2.3), RDNSS 25 and DNSSL 31 (RFC 8106 §5.1/§5.2),
Captive Portal 37 (RFC 8910 §2.3, URI length only), PREF64 38 (RFC 8781 §4).
Checksum: RFC 4443 §2.3 with the RFC 8200 §8.1 pseudo-header, RFC 1071 one's-complement sum.

## Invariants

- No panics; every read is `get`/`first_chunk`/`split_at_checked`; option framing is
  validated once in `parse_ndp`; loops bounded by input length (options ≥ 8 bytes each,
  DNS labels ≥ 1 byte, names ≤ 255 bytes).
- Tables hold at most N neighbours (unique IPv6), R routers (unique address),
  P prefixes (unique router+prefix), D pending DAD probes. Evictions are counted.
- Messages that fail parsing or validation never change state.
- Counters saturate. Time is caller-supplied; going backwards never expires anything.

## Resource limits

Estimates, not measurements: neighbour ≈ 72 B, router ≈ 192 B, prefix ≈ 88 B,
DAD probe ≈ 40 B per slot; `NdpMonitor<64, 4, 16, 8>` ≈ 7.2 KiB. `Findings<M>` ≈ 64 B × M.
Per message O(options × (N + R + P + D)).

## Error model

`Error` (Copy, `#[non_exhaustive]`): `Truncated`, `NotNeighborDiscovery(u8)`,
`ZeroLengthOption`, `OptionOverrun`, `InvalidOptionLength`, `InvalidPrefixLength`,
`ReservedRoutePreference`, `InvalidPref64Code`, `InvalidLinkLayerAddress`,
`InvalidDomainName`, `NonZeroPadding`, `BufferTooSmall`. Validation rule failures are a
separate `Violation` enum (RFC 4861 §6.1.1, §6.1.2, §7.1.1, §7.1.2, §8.1; RFC 6980).

## Dependencies / features

None at runtime. Features: `alloc` (reserved), `std` (implies `alloc`). Dev: `proptest`.
Fuzz: `libfuzzer-sys` in the separate `fuzz/` package.

## Licensing rationale

MIT OR Apache-2.0. Implemented from IETF RFCs only (cited by section, paraphrased).
No code from arpwatch, ndpmon, Wireshark, Scapy or smoltcp was copied or consulted
as source for implementation.

## Threat model

Adversary on the link controls ND content, source addresses, link-layer source and
rate. They can: spoof authorized router addresses (MAC allowlist catches it only when
the MAC is configured and supplied), churn tables (LRU eviction, counted), wait out
TTLs, craft DNSSL / captive-portal collisions against the 64-bit non-cryptographic
change fingerprint (use `expected_rdnss` / allowlists for adversarial guarantees),
evade observation through extension headers / fragmentation (RFC 7113) unless the
caller reports `fragmented` and walks headers correctly. Findings are indicators.

## Synthetic examples

Addresses from 2001:db8::/32 (RFC 3849) and fe80::/10; MACs 02:00:00:00:00:xx
(locally administered). Hand-derived checksum: RS fe80::2 → ff02::2, 8 bytes,
checksum 0x7d35 (derivation in `src/checksum.rs` tests).

## Acceptance cases

Byte-commented fixtures for each message and option; truncation at every length;
every validation rule on/off; every finding on/off; eviction/expiry boundaries;
proptest no-panic; fuzz target `observe_ndp`.

## Validation status

NOT_RUN.
