# Design

Authoritative specification: `../../specifications/mdns-inventory.md`.

## Problem

Turn supplied mDNS/DNS-SD datagrams into a bounded inventory of service
instances plus typed findings, on targets without a heap.

## Non-goals

Transmitting anything (queries, probes, announcements, answers); conflict
resolution; NSEC/EDNS/DNSSEC interpretation; guessing sensitive TXT keys;
per-address TTLs.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (crates.io API search `mdns`, `dns-sd`; docs.rs source view):
`mdns-sd` 0.23.1 (std daemon), `mdns-proto` 0.3.0 (no_std sans-I/O
querier/responder), `edge-mdns` 0.9.0 (embedded responder on `domain`),
`simple-dns` 0.13.1 (needs `alloc`), `domain` 0.13.1 (general codec). None
offers a passive bounded inventory with findings. Absence of evidence is not
proof of absence.

## Public API

- `Message::parse(&[u8]) -> Result<Message, Error>`; `Message::{header, questions, records, trailing_len}`.
- Views: `Name` (labels, `eq_dotted`, escaped `Display`), `Record`, `Question`,
  `RData::{A, Aaaa, Ptr, Srv, Txt, Other}`, `Txt::{entries, get, is_well_formed}`.
- `NameBuf<L>`: fixed-capacity owned name.
- `MdnsPolicy` (watchlist, `max_rdata_len`, `goodbye_grace_ms`, `require_local_names`).
- `Inventory<N>::{new, observe, expire, iter, get_dotted, service_types, stats}`.
- `Finding { kind: FindingKind, location: Location }` with `severity()`, `class()`, `code()`.

## Input/output formats

Input is one UDP payload. Names are stored in uncompressed wire form
(length-prefixed labels, no root octet) so comparisons are exact,
case-insensitive per label, and labels containing `.` are not ambiguous.

## Invariants

- Name reader: a pointer must target an offset strictly before the start of
  the label run containing it (run start strictly decreases, so loops are
  impossible; a pointer merely before itself could re-enter its own run), at most 16
  jumps, uncompressed length ≤ 255, labels ≤ 63, reserved label types rejected.
- PTR/SRV targets must end exactly at RDATA end; A = 4, AAAA = 16, SRV ≥ 7.
- After `Message::parse` succeeds, iterators cannot fail (they stop
  defensively if they ever would).
- Goodbye records never create entries. Inventory length ≤ `N`.
- `observe` with non-zero opcode or rcode changes no state (RFC 6762 §18.3, §18.11).
- `ObserveSummary::cache_flush_records` counts only records of responses
  (QR = 1) in the answer, authority and additional sections; RFC 6762 §10.2
  defines the cache-flush bit only for Multicast DNS responses (followup-03).

## Resource limits (estimates)

See README. Capacities: instance name 128 B, service type 64 B, host 96 B,
4 addresses per instance, 16 service types, 32 watchlist keys.

## Error model

Structural problems → `Error` (whole message rejected, no state change).
Semantic/policy problems → `Finding` via the caller closure. Capacity problems
→ `Finding` + `InventoryStats` counters (saturating).

## Dependencies and features

No runtime dependencies. `alloc`/`std` features reserved.

## Duplication

`src/name.rs` and parts of `src/message.rs` duplicate the bounded DNS name and
record reading of `embedded-sec-dns-observation` (agent-06). This is allowed by
`standards/architecture.md` to keep packages independently splittable. Future
option once both packages are validated and their APIs are stable: depend on
the dns-observation reader behind an optional feature, or extract a small
shared `dns-wire` package used by both.

## Threat model

Adversarial link-local senders. Mitigations: bounded reader; whole-message
validation before any state change; fixed table sizes; `InventoryFull` instead
of evicting live entries (expired entries are reclaimed first); escaped
`Display` for names (control bytes never printed raw); redacted `Debug`.
Residual risks: spoofed goodbyes and announcements are accepted as the
protocol defines; `ConflictingSrv` may fire on legitimate port changes.

## Open questions

- Should `observe` optionally ingest known answers from queries?
- Should addresses carry their own expiry (costs 8 B × 4 per instance)?
- Should `FindingKind` move to a shared `embedded-sec-audit-findings` type?
