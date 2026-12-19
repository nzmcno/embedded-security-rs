# Design

## Problem

Validate supplied DHCPv4 messages and report lease, addressing and server
findings on devices without a heap. Full specification:
`../../specifications/dhcp-observation.md`.

## Non-goals

DHCP client/server/relay behaviour, packet construction, DHCPv6, RFC 3396
concatenation, long-term lease state.

## Evidence of gap (links, date checked)

Checked 2026-12-19 by reading each crate's published source
(`https://static.crates.io/crates/<name>/<name>-<version>.crate`):
`dhcproto` 0.15.0 (MIT; requires `alloc`; codec), `edge-dhcp` 0.8.1
(MIT OR Apache-2.0; no_std client/server; no overload handling found),
`smoltcp` 0.14.0 (0BSD; overload constant only; full stack), `dhcparse`
1.0.0 (Apache-2.0; no_std zero-copy parser; contains `unsafe`; no policy),
`littlecore-dhcp` 0.1.0 (client, released 2026-12-17). None provides
defensive findings or a rogue-server table; decision CREATE.

## Public API

- Reader: `Message::parse`, accessors, `Message::options` → `RawOption`,
  `RawOption::view` → `OptionView`, `Message::summary` → `OptionSummary`.
- Analysis: `analyze::<N>`, `analyze_segment::<N, S>`, `Policy`, `Report`,
  `Finding`, `FindingKind`, `Severity`, `ServerTable`, `is_contiguous_mask`.

## Input/output formats

UDP payload of one DHCPv4 message (RFC 2131 §2 Figure 1 + cookie + options).

## Invariants

- No panics on input; all reads are checked.
- Options visited ≤ `max_options`; iterator fused after its first error.
- Option order: `options`, `file` (overload & 1), `sname` (overload & 2);
  only a valid option 52 in `options` is honoured.
- `ServerTable` never exceeds `S` entries and never evicts implicitly.

## Resource limits (estimates)

See README.

## Error model

`Error` is `Copy`, `#[non_exhaustive]`, `Display`, `core::error::Error`.
Analysis converts errors into findings; structural option errors stop
option analysis, typed-length errors do not.

## Dependencies and features

Zero runtime dependencies; `alloc` reserved, `std` for host builds.

## Threat model

See the specification: adversarial senders, option-length overreads,
table exhaustion through spoofed server identifiers (bounded, reported),
identifier leakage (redacting `Debug`).

## Open questions

- Should `ServerTable` track several recent xids per server for more
  precise conflict detection (memory trade-off)?
- Should client REQUESTs selecting a non-allowlisted server identifier be
  reported (indicates a client accepted a rogue offer)?
- Should option 82 (relay agent information) be decoded for relay audits?
