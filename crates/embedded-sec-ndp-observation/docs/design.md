# Design

## Problem

Validate supplied IPv6 Neighbor Discovery messages and detect rogue / changed
router configuration, IPv6-to-MAC mapping changes and DAD conflicts on a no_std
device with fixed memory, passively.

## Non-goals

Traffic generation of any kind, IPv6/extension-header parsing, SEND, host ND
state machines (NUD), routing tables, attribution, payload capture.

## Evidence of gap (links, date checked)

Checked 2026-12-19; see `../../specifications/ndp-observation.md`.

- smoltcp 0.14.0 `wire::NdiscRepr` (https://docs.rs/smoltcp/0.14.0/smoltcp/wire/enum.NdiscRepr.html, source ndisc.rs): no code/hop-limit check in `parse`, last-wins single PIO/MTU/LLA, no RDNSS/DNSSL/RIO/PREF64/captive; 0BSD; MSRV 1.91.
- etherparse 0.21.1 `Icmpv6Type` (https://docs.rs/etherparse/0.21.1/etherparse/enum.Icmpv6Type.html): headers only, options left to caller, MSRV 1.83.
- ipv6-router-advertisement 0.2.0 (https://crates.io/crates/ipv6-router-advertisement): Linux raw socket + tokio, RA only, MSRV 1.85.
- ipv6-headers 0.1.0 (https://crates.io/crates/ipv6-headers): no_std, NS/NA/echo only, no ND options per docs.
- packet-dissector-icmpv6 0.6.3, ndp 0.1.0, ndproxy 0.4.2, pnet_packet 0.35.0: dissector / active / std tools.

Negative search results are not proof of absence.

## Public API

Reader: `parse_ndp`, `NdpMessage`, `NdpBody`, `MessageType`, `RouterAdvertisement`,
`NeighborAdvertisement`, `RouterPreference`, `Options`, `RawOption`, `NdOption` and
option types (`LinkLayerAddr`, `PrefixInformation`, `RouteInformation`, `Rdnss`,
`AddrIter`, `Dnssl`, `DomainNames`, `DomainName`, `Labels`, `CaptivePortal`,
`Pref64`), constants. Checksum: `icmpv6_checksum`, `verify_icmpv6_checksum`.
Validation: `Ipv6Meta`, `validate`, `Violation`. Addresses: `Ipv6Prefix` and
classification helpers. Observation: `NdpMonitor<N, R, P, D>`, `NdpMonitorConfig`,
`NdpPolicy`, `AuthorizedRouter`, `NdpStats`, `Outcome`, `NeighborBinding`,
`RouterState`, `PrefixEntry`, `Finding`, `FindingKind`, `Severity`, `ConfigChange`,
`RogueReason`, `PrefixIssue`, `DadConflictKind`, `LearnSource`, `Findings<M>`, `Error`.

Design choices:

- Three layers: reader (no metadata), validation (needs `Ipv6Meta`), monitor.
  Option framing is validated once in `parse_ndp` (a zero-length option invalidates
  the whole message per RFC 4861); option contents are decoded lazily so one bad
  option is reported (`InvalidOption`) and skipped, matching "ignore what you do
  not understand" receiver behaviour.
- Policy (`NdpPolicy<'a>`, borrowed allowlists) is passed per call; timing
  (`NdpMonitorConfig`) is owned by the monitor. `None` disables a check,
  `Some(&[])` expects nothing.
- Processing order per message: parse → validate (first violation, documented
  order) → option scan (InvalidOption, unknown count, summary) → type handler.
  Invalid or malformed messages never change state.
- RA handler: link-layer mismatch → authorization (allowlist / known) → lifetime-0
  findings → NewRouter or config comparison → MTU minimum → second option pass
  (RDNSS allowlist over every address, Prefix Information) → router entry update.
- Absent options are not removals (RFC 4861 §6.2.3 allows splitting); only lifetime
  0 removes. Router preference is compared only when both lifetimes are non-zero
  (RFC 4191 §2.2), reserved `10` treated as medium.
- Neighbour learning: NA TLLA (target), NS/RS/RA SLLA (source). An NA without O
  that contradicts a binding is reported with `applied: false` and does not change
  the binding (RFC 4861 §7.2.5); others are applied (§7.2.3). Flip-flop = change back
  to `previous_mac` within the window.
- DAD (RFC 4862 §5.4): NS from `::` is a probe; it never binds. Conflicts: probe for a
  bound address by another MAC, NA for a pending target by another MAC, two probers.
- Tables are arrays of `Option<T>`; slot choice = free, else expired, else least
  recently seen (counted eviction). Keys stay unique (lookups include expired
  entries and reuse their slot). `expire(now)` purges deterministically.
- DNSSL / captive-portal changes use an order-independent sum of FNV-1a 64 hashes
  (non-cryptographic). RDNSS keeps up to 4 addresses for exact comparison.
- `MacAddr` duplicated from the ARP package to keep packages independent; `Debug`
  conventions follow it (identifiers printed, payloads redacted).

## Input/output formats

See the specification for the RFC 4861 offsets and option layouts.

## Invariants

No panics; reads only via `get`/`first_chunk`/`split_at_checked`; loops bounded by
input length (options ≥ 8 octets, labels ≥ 2 octets per step, names ≤ 255);
≤ N/R/P/D entries with unique keys; saturating counters; caller-supplied time,
backwards time never expires anything.

## Resource limits (estimates)

`72 N + 192 R + 88 P + 40 D + 128` bytes; `Findings<M>` ≈ `64 M + 16`;
O(options × (N + R + P + D)) per message.

## Error model

`Error` for parsing/decoding (Copy, non-exhaustive, `Display`, `core::error::Error`);
`Violation` for validation rules; unknown option types are values
(`NdOption::Unknown`), non-ND ICMPv6 types are `Error::NotNeighborDiscovery` and
ignored by the monitor without a finding.

## Dependencies and features

None. No dependency on other packages in this repository.

## Threat model

Adversary on the link controls ND content, IPv6 and link-layer sources, timing and
rate. Mitigations: hop-limit 255 check (off-link spoofing), allowlists with MAC,
link-layer/SLLA consistency, counted eviction, deterministic expiry. Residual: MAC
spoofing of allowlisted routers, table churn, TTL waiting, fingerprint collisions,
extension-header / fragment evasion if the caller does not report it (RFC 7113).

## Open questions

- Optional per-address suppression window for repeated mapping-change reports.
- Optional etherparse bridge (feature-gated) once the MSRV policy allows 1.83.
- Route Information state tracking (currently validated only).
- Shared baseline input from `embedded-sec-network-baseline` for allowlists.
