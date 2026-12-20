# Report agent-29 — ndp-observation

Date: 2026-12-19/20. Phase: authoring only. Nothing was compiled, run or tested. No git operations.

## Decision

| Capability | Decision | Output |
|---|---|---|
| ndp-observation (P2) | CREATE `embedded-sec-ndp-observation` | crate (30 files), `specifications/ndp-observation.md`, `tasks/ndp-observation.md` |

## Research evidence (2026-12-19; crates.io API search + docs.rs pages, no downloads)

- smoltcp 0.14.0 (0BSD, edition 2024, MSRV 1.91): `NdiscRepr::parse` does not read the code or hop limit; zero-length option aborts; unknown options ignored; PIO/MTU/LLA last-wins (one prefix kept); no RDNSS/DNSSL/RIO/PREF64/captive. https://docs.rs/smoltcp/0.14.0/src/smoltcp/wire/ndisc.rs.html
- etherparse 0.21.1 (MIT OR Apache-2.0, MSRV 1.83): `Icmpv6Type` RS/RA/NS/NA/Redirect headers, options via payload accessors, checksum on `Icmpv6Slice`; no ND validation rules. https://docs.rs/etherparse/0.21.1/etherparse/enum.Icmpv6Type.html
- ipv6-router-advertisement 0.2.0 (MSRV 1.85): Linux raw-socket/tokio RA event stream. ipv6-headers 0.1.0 (no_std, MSRV 1.81): NS/NA/echo + checksum, no RA/Redirect/options per docs. packet-dissector-icmpv6 0.6.3 (MSRV 1.85), ndp 0.1.0, ndproxy 0.4.2, pnet_packet 0.35.0: dissector / active / std.
- RFCs read for formats/rules: 4861, 4443, 8200, 4862, 4191 (fetched §2.2/§2.3), 8106, 8781 (fetched §4), 8910, 6105, 6980, 7113, 4291, 1071.
- Conclusion: no no_std, MSRV-1.81, receive-only ND validator + observation layer exists; in-house reader keeps zero runtime dependencies.

## What was built

- Reader `parse_ndp` (type, minimum length, option framing), typed option decoding for 10 option kinds + unknown, bounded DNSSL label decoding (≤ 63 / ≤ 255, no compression, zero padding), PREF64 PLC mapping, RIO length/prefix/preference rules.
- In-house ICMPv6 checksum with two hand-derived known answers (one's-complement arithmetic shown in comments).
- `validate` with RFC 4861 §6.1.1/§6.1.2/§7.1.1/§7.1.2/§8.1 + RFC 6980 rules in a documented order.
- `NdpMonitor<N, R, P, D>` with 21 finding kinds and severities, allowlists (routers with optional MAC, prefixes, RDNSS), config-change detection, prefix lifecycle with valid-lifetime expiry, NA override semantics, flip-flop, DAD conflicts, Redirect known/unknown, counted LRU eviction, deterministic `expire`.

## Static self-review findings (fixed)

1. Intra-doc links to `validate` were ambiguous with the private `validate` module → `fn@crate::validate` / `validate()`.
2. `Ipv6Meta::with_link_source` was a `const fn` assigning a field of `mut self`; made non-const to avoid relying on const-eval details.
3. Generic `choose_slot` closures accessed fields before `T` was certainly inferred → explicit closure parameter types.
4. Tests bound locals named `na` / `ra` while calling fixture builders `na(..)` / `ra(..)` in the same scope (call of a non-function) → renamed to `adv`.
5. Wrong expectation: an NS with SLLA binds its *source*, not the target; test rewritten to expect `NeighborMappingChanged` for the source.
6. Tests relying on an all-zero checksum field being invalid were probabilistic → replaced by sealing then flipping the checksum high octet (shown in a comment to never preserve a 0xffff sum); same for a combined corruption case (delta argument checked by hand).
7. DNSSL "only padding" fixture produced length 1 (invalid) → eight zero octets (length 2).
8. RA builder changed to `&[Vec<u8>]` (avoids `&Vec<u8>` → `&[u8]` element coercion doubts).
9. Removed redundant `be16_at`/`be32_at` wrappers.

Checked: `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`; no `unwrap`/`expect`/`panic!`/`as` casts in library code; constant indices only into fixed arrays; checked/saturating arithmetic; loops bounded by input length or table size; no recursion; MSRV-1.81 APIs only (`Ipv6Addr::is_unicast_link_local` 1.84 avoided; `split_at_checked` 1.80, `first_chunk` 1.77, `is_some_and` 1.70, `core::error::Error` 1.81).

## Unresolved issues / assumptions

- Nothing compiled. Highest-risk constructs: `Some(&array)` → `Option<&[T]>` coercions in struct literals; `Ipv6Addr`/`MacAddr` consts used as patterns in tests (structural match via derived `PartialEq`); const fn `Finding::severity` calling a const method through a reference.
- DNSSL / captive-portal change detection uses non-cryptographic FNV-1a fingerprints (collisions can be crafted); RDNSS compares ≤ 4 stored addresses exactly plus a distinct count; allowlists check every address.
- Redirect "current first-hop router" approximated by allowlist / seen-router.
- Route Information options are validated but not tracked as state.
- Two hand-derived checksum values (0x7d35, 0x7a2b) are the only arithmetic known answers; config-change tests rely on FNV outputs differing for different inputs (2^-64 collision chance).
- RAM figures are estimates.
