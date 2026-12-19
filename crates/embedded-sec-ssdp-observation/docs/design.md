# Design

Authoritative specification: `../../specifications/ssdp-observation.md`.

## Problem

Validate supplied SSDP datagrams and keep a bounded inventory of advertised
USNs, without a heap and without any network activity.

## Non-goals

Sending or answering SSDP, GENA eventing, fetching or parsing device
description XML, resolving hostnames, deciding for the caller whether a public
`LOCATION` is acceptable.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (crates.io API `q=ssdp`, `q=upnp`; docs.rs source; local
registry source for `httparse` 1.10.1): `cotton-ssdp` 0.1.0 is a no_std SSDP
engine (CC0-1.0) without validation findings; `ssdp-client` 2.1.0 and `ssdp`
0.7.0 are async std clients; `httparse` is a generic HTTP/1.x parser. No crate
found that validates SSDP messages against UDA rules with typed findings.
Absence of evidence is not proof of absence.

## Public API

- `SsdpMessage::<H>::parse(&[u8], &ParseLimits) -> Result<_, Error>`;
  `kind`, `start_line`, `headers`, `get(KnownHeader)`, `get_raw`, `count`,
  `body_len`, `is_terminated`.
- `validate(&msg, &SsdpPolicy, FnMut(Finding)) -> Report`.
- `DeviceInventory<N>::{observe, expire, get, iter, len}` → `ObserveOutcome`.
- `fields::*` value helpers.

## Input/output formats

One UDP payload. Lines: LF with optional CR. Values trimmed of SP/HTAB.
Outputs are borrowed views, findings (no payload bytes), bounded copies.

## Invariants

- Message ≤ `max_message_len`, every line ≤ `max_line_len`, headers ≤
  `min(H, max_headers)`; violations are hard errors (`Error`).
- First header occurrence wins for lookups; duplicates of known headers are
  reported.
- Inventory length ≤ `N`; expired entries are reclaimed before `TableFull`.
- No `LOCATION` is ever dereferenced.

## Resource limits (estimates)

See README.

## Error model

Structural → `Error`; field syntax → `FieldError`; protocol/policy → `Finding`
(`FindingKind` with `severity()` and `code()`); inventory → `ObserveOutcome`.

## Dependencies and features

None at runtime. `alloc`/`std` reserved.

## Threat model

Adversarial LAN senders: oversized datagrams and lines (bounded), header
floods (bounded, error), duplicate headers (reported; first wins
deterministically), `LOCATION` pointing outside the LAN (reported; consumers
that fetch descriptions are the SSRF risk, this package never fetches),
userinfo in URLs (rejected), spoofed byebye/alive (accepted as the protocol
defines; documented), USN floods (bounded table). `Debug` never prints header
values, USNs or URLs.

## Open questions

- Confirm the exact UDA 2.0 sub-clause numbers and the `CONFIGID.UPNP.ORG`
  reserved range against the published text.
- Should `SECURELOCATION.UPNP.ORG` (https) get its own checks?
- Should the inventory key be case-insensitive on the `uuid:` prefix?
