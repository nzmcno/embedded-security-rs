# Design

## Problem

Validate supplied DNS messages and report malformations and suspicious
patterns on devices without a heap. Full specification:
`../../specifications/dns-observation.md`.

## Non-goals

Resolution, message building, DNSSEC validation, zone files, mDNS semantics,
claims of tunnelling detection.

## Evidence of gap (links, date checked)

Checked 2026-12-19 by reading each crate's published source
(`https://static.crates.io/crates/<name>/<name>-<version>.crate`):
`domain` 0.13.1 (BSD-3-Clause, no_std, general codec, coarse errors),
`simple-dns` 0.13.1 (MIT, needs `alloc` for no_std), `hickory-proto` 0.26.4
(needs `alloc`), `dns-parser` 0.8.0 (std, 2018), `dnsparse` 0.3.0 (no_std,
`pub unsafe fn`, single pointer error), `flex-dns` 1.0.1 (codec),
`edge-mdns` 0.9.0 (mDNS responder over `domain`). None produces typed
defensive findings; decision CREATE.

## Public API

- Reader: `Message::parse`, `Message::entries` → `Entry::{Question, Record}`,
  `Header`/`Flags`/`Opcode`/`Rcode`, `Name::parse_at`/`labels`/`write_text`/
  `Display`, `Record::data` → `RData`, `Record::edns` → `Edns`.
- Analysis: `analyze::<N>(bytes, &Policy) -> Report<N>`, `Finding`,
  `FindingKind`, `Severity`, `RcodeStats`, `label_entropy_centibits`.

## Input/output formats

One complete DNS message (no TCP length prefix). Text output uses RFC 1035
§5.1 escapes without a trailing dot; the root is `.`.

## Invariants

- No panics on input: all reads go through `get`/checked arithmetic.
- Compression pointer target < start of the current label run (terminates).
- Names ≤ 255 octets, labels ≤ 63; entries ≤ 4 × `max_records_per_section`.
- The section iterator is fused after its first error.

## Resource limits (estimates)

See README. `Report<16>` ≈ 0.5 KiB; `analyze` stack estimated < 1 KiB.

## Error model

`Error` is `Copy`, `#[non_exhaustive]`, implements `Display` and
`core::error::Error`. Analysis converts errors into findings; structural
errors stop analysis of later entries, rdata errors do not.

## Dependencies and features

Zero runtime dependencies; `alloc` reserved, `std` for host builds.

## Threat model

See the specification. Key points: adversarial input, pointer loops, work
bounds, redacting `Debug` for TXT/EDNS option contents and whole messages,
entropy heuristic is advisory only.

## Open questions

- Should SRV targets using compression (forbidden by RFC 2782) become a finding?
- Should an optional bridge to `domain` be offered for users who already use it?
- Should RFC 9619 (QDCOUNT ≤ 1) be cited once the analysis is reviewed?
