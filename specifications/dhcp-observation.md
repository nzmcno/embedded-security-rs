# Specification: embedded-sec-dhcp-observation

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-06.md`) |
| Validation | NOT_RUN |
| Owner | agent-06 |

## Problem

An authorized defensive sensor on a constrained device needs to validate DHCPv4
messages it has been *given* (observed on a segment it is allowed to monitor,
or supplied as sanitized fixtures) and report:

- structural problems (truncated fixed header, bad magic cookie, truncated or
  wrongly-sized options, missing End option, option overload misuse);
- lease configuration problems (missing message type, T1 ≥ T2, T2 ≥ lease,
  very short or very long leases versus policy, non-contiguous subnet mask,
  router outside the offered subnet, offered address equal to the network or
  broadcast address);
- server-side anomalies (server identifier not in the caller's allowlist, DNS
  servers not in the allowlist, multiple distinct DHCP servers on the segment,
  distinct servers answering the same transaction id) — the classic defensive
  "rogue DHCP server" check.

## Non-goals

- Acting as a DHCP client, server or relay; sending any packet.
- DHCPv6, BOOTP vendor extensions beyond RFC 2132, relay agent sub-options
  (RFC 3046) decoding (kept as `Unknown`).
- RFC 3396 long-option concatenation (duplicates are reported, the first
  instance is used).
- Lease state tracking over time (only a bounded server table is kept).

## Evidence of gap

Checked 2026-12-19. Source downloaded from
`https://static.crates.io/crates/<name>/<name>-<version>.crate` and
`Cargo.toml` / `src/lib.rs` inspected (no build, no execution).

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `dhcproto` | 0.15.0 | https://crates.io/crates/dhcproto | MIT | `cfg_attr(not(test), no_std)` but `extern crate alloc` and `Vec`/`String`/`CString` in decoder; depends on `hickory-proto`, `rand`, `thiserror`, `ipnet` | Heap required; codec, no findings |
| `edge-dhcp` (edge-net) | 0.8.1 | https://crates.io/crates/edge-dhcp | MIT OR Apache-2.0 | `cfg_attr(not(feature="std"), no_std)`; no-alloc; `heapless` | Client/server state machines; no option-overload handling found in lib.rs; no validation findings |
| `smoltcp` (wire::dhcpv4) | 0.14.0 | https://crates.io/crates/smoltcp | 0BSD | `cfg_attr(not(any(test, feature="std")), no_std)` | Defines `OPT_OPTION_OVERLOAD` constant only; repr parser is for its own client; whole TCP/IP stack as dependency |
| `dhcparse` | 1.0.0 | https://crates.io/crates/dhcparse | Apache-2.0 | `cfg_attr(not(feature="std"), no_std)`, default feature `std` | Zero-copy parser with overload support; contains `unsafe`; no policy/findings; last release 2022 |
| `littlecore-dhcp` | 0.1.0 | https://crates.io/crates/littlecore-dhcp | MIT OR Apache-2.0 | `#![no_std]` | Client implementation released 2026-12-17; no analyzer |

Search queries on the crates.io API: `q=dhcp`, `q=dhcpv4`, `q=dhcp+no_std`.
Negative search results are not proof of absence.

Decision: **CREATE** a zero-dependency bounded reader (fixed header, cookie,
option TLV iterator with overload) plus the analysis layer and a bounded server
table. Parsing is small enough that a dependency would cost more than it saves.

## Public API (sketch)

```rust,ignore
pub struct Limits { pub max_message_len: usize, pub max_options: u16 }
pub struct Message<'a>;   // parse(bytes, Limits) -> Result<Message, Error>
impl<'a> Message<'a> {
    pub fn op(), htype(), hlen(), hops(), xid(), secs(), flags(), broadcast(),
           ciaddr(), yiaddr(), siaddr(), giaddr(), client_hw_addr(), sname(), file();
    pub fn options(&self) -> Options<'a>;            // Iterator<Item = Result<RawOption<'a>, Error>>
    pub fn summary(&self) -> Result<OptionSummary<'a>, Error>;
}
pub enum Op { BootRequest, BootReply, Unknown(u8) }
pub enum Field { Options, File, Sname }
pub struct RawOption<'a> { pub code: u8, pub data: &'a [u8], pub field: Field }  // view() -> Result<OptionView<'a>, Error>
pub enum OptionView<'a> { SubnetMask, Router(AddrList), DnsServers(AddrList), DomainName, RequestedIp,
    LeaseTime, Overload, MessageType, ServerId, ParameterRequestList, RenewalT1, RebindingT2, ClientId, Unknown{..} }
pub enum MessageType { Discover, Offer, Request, Decline, Ack, Nak, Release, Inform, Unknown(u8) }
pub struct OptionSummary<'a> { message_type, server_id, lease_time, t1, t2, subnet_mask, routers, dns_servers,
    domain_name, requested_ip, client_id, parameter_requests, overload, ... }

pub struct Policy<'p> { pub limits, pub allowed_servers: &'p [Ipv4Addr], pub allowed_dns: &'p [Ipv4Addr],
                        pub min_lease_secs: u32, pub max_lease_secs: u32, pub conflict_window_ms: u64 }
pub fn analyze<const N: usize>(bytes: &[u8], policy: &Policy<'_>) -> Report<N>;
pub struct ServerTable<const S: usize>;  // observe(server_id, msg_type, xid, now_ms, window_ms) -> ServerObservation
pub fn analyze_segment<const N: usize, const S: usize>(bytes, policy, table, now_ms) -> Report<N>;
```

## Input/output formats

Input: a complete BOOTP/DHCP message (UDP payload) per RFC 2131 §2 Figure 1.
Fixed part 236 octets (op, htype, hlen, hops, xid, secs, flags, ciaddr,
yiaddr, siaddr, giaddr, chaddr[16], sname[64], file[128]), then the magic cookie
99.130.83.99 (`63 82 53 63`, RFC 2131 §3), then options (RFC 2132 §2). Output:
borrowed views, typed findings in a fixed-capacity `Report<N>`.

## Invariants

- All multi-byte fields are big-endian.
- Option iteration order: `options` field, then `file` if overload bit 1 is set,
  then `sname` if bit 2 is set (RFC 2131 §4.1). Overload value must be 1, 2 or
  3 (RFC 2132 §9.3); option 52 is honoured only in the `options` field.
- Pad (0) and End (255) are single octets; End stops a field; later non-Pad
  octets in the same field are reported.
- Option length bytes never index past their field.
- Typed lengths: mask/requested IP/server id = 4; lease/T1/T2 = 4; message type
  = 1; overload = 1; router/DNS = non-zero multiple of 4; domain name ≥ 1;
  parameter request list ≥ 1; client identifier ≥ 2 (RFC 2132 §9.14).
- `hlen` > 16 is reported; the hardware address accessor clamps to 16.

## Resource limits

- No heap. `Message` ≈ 16 words of borrowed views + copied scalars.
- Options visited ≤ `max_options` (default 255) and ≤ input length.
- `OptionSummary` ≈ 20 words. `Report<N>` ≈ `N × 20` bytes (estimate).
- `ServerTable<S>` ≈ `S × 40` bytes (estimate).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`):
`TooLong`, `Truncated`, `BadMagicCookie`, `OptionTruncated`,
`TooManyOptions`, `InvalidOptionLength`, `InvalidOverload`.
Analysis never fails; errors become `Malformed` or `InvalidOption` findings.

## Dependencies / features

Zero runtime dependencies. Features `alloc` (reserved), `std` (implies `alloc`).
Dev: `proptest`.

## Licensing rationale

Independently authored from RFC 951, 1542, 2131, 2132, 3021, 3396. No code copied.
`MIT OR Apache-2.0`.

## Threat model

Adversarial input from any host on the segment. Threats: panics, out-of-bounds
reads through option lengths, unbounded option loops, server-table exhaustion
by spoofed server identifiers (bounded table, `TableFull` reported, existing
entries never evicted silently except by caller `expire`). Rogue-server findings
are only as reliable as the observation point; spoofed server identifiers can
evade or trigger them. Client hardware addresses and client identifiers are
identifiers: `Debug` redacts them.

## Synthetic examples

Locally administered MAC `02:00:00:00:00:01`, documentation addresses
192.0.2.0/24, 198.51.100.0/24, domain `example.test`. Messages are built in
tests from a 240-byte zeroed header plus commented option bytes.

## Acceptance cases

1. OFFER with mask /24, router in subnet, lease 3600, T1 1800, T2 3150, server
   in allowlist → no findings.
2. Missing option 53 → `MissingMessageType`.
3. T1 = T2 → `RenewalNotBeforeRebinding`; T2 = lease → `RebindingNotBeforeLease`.
4. Lease 60 with policy min 300 → `LeaseTooShort`; 0xFFFFFFFF → `LeaseTooLong`.
5. Mask 255.0.255.0 → `NonContiguousSubnetMask`.
6. Router 198.51.100.1 with yiaddr 192.0.2.10/24 → `RouterOutsideSubnet`.
7. yiaddr 192.0.2.0/24 → `OfferedNetworkAddress`; 192.0.2.255 → `OfferedBroadcastAddress`.
8. Server id not in allowlist → `UnexpectedServer`; DNS not in allowlist → `DnsServerNotAllowed`.
9. Two servers with offers for the same xid → `ConflictingServersForTransaction`
   and `MultipleServers`.
10. Overload = 3 with options in file and sname → both fields iterated in order.
11. Option length past the end → `Malformed(OptionTruncated)`.
12. Bad cookie → `Malformed(BadMagicCookie)`.
13. proptest/fuzz: arbitrary bytes never panic.

## Validation status

NOT_RUN.
