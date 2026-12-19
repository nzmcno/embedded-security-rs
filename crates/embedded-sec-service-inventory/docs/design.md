# Design

Authoritative specification: `../../../specifications/service-inventory.md`.

## Problem

Record service metadata that the operator's own authorized tooling reported,
merge repeated observations, compare snapshots and export them safely, with a
mandatory authorization reference on every record, in bounded memory and
without `std`.

## Non-goals

No probing, connecting, scanning, banner grabbing, fingerprint databases,
protocol guessing, scope/budget policy (see `embedded-sec-scope-policy`),
persistence formats beyond JSON Lines output, deserialization, or clocks.

## Evidence of gap (links, date checked)

Checked 2026-12-19; details and candidate table in the specification.
- https://crates.io/crates/nmap_xml_parser (0.3.0, `std` + `roxmltree`, parser only)
- https://crates.io/crates/gossan-core (0.3.3, active scanner, `std`)
- https://crates.io/crates/rustnmap-fingerprint (1.0.0, GPL-3.0-or-later)
- https://crates.io/crates/tmf638-service-inventory (0.3.2, telecom OSS API)
Negative search results are not proof of absence.

## Public API

- Keys/values: `ServiceKey` (validated, port ≠ 0), `Transport`, `PortState`,
  `SourceId`, `Label<N>`/`ProtocolLabel`, `AuthorizationRef`,
  `BoundedText<N>` (`BannerText`, `ProductText`, `VersionText`).
- `Observation` (non-exhaustive, public fields, builder-style `with_*`).
- `Inventory<N>`: `new`, `with_scope`, `observe`, `get`, `contains`, `remove`,
  `remove_not_seen_since`, `clear`, `iter`, `query(Query)`, `count_state`.
- `ServiceRecord`: read-only getters, `compare`.
- `diff(old, new, &mut [DiffEntry]) -> DiffSummary`.
- Export: `write_jsonl`, `write_record`, `write_json_string`, `redact_addr`,
  `ExportOptions` (`new`, `redacted`, `with_address`, `with_banner`),
  `AddressRedaction`.
- `serde` feature: `Serialize` for value types, `ServiceKey`, `ServiceRecord` (raw: full
  address and banner bytes) and `RedactedRecord<'a>` (`new(&rec, ExportOptions)`, `preset`,
  `record`, `options`). The wrapper applies `redact_addr`, always emits `banner_len` /
  `banner_truncated`, and writes `banner: None` when `include_banner` is `false`.

Design choices:
- `core::net::IpAddr` instead of a custom address type: stable in `core`
  since 1.77, `Ord` gives deterministic ordering, `Display` is RFC 5952.
- Authorization enforced at construction (`AuthorizationRef::new("")` →
  `MissingAuthorization`) so an `Observation` cannot exist without one;
  `Inventory::with_scope` additionally pins one engagement.
- Storage is a sorted `[Option<ServiceRecord>; N]` (initialised with
  `[const { None }; N]`, Rust 1.79+), so lookup is a binary search and
  iteration/diff/export order is deterministic without sorting.
- String capacities are crate constants rather than extra const generics to
  keep `ServiceRecord` non-generic.

## Input/output formats

See README "JSON Lines format". Escaping is byte-oriented (`\u00XX` per byte
outside printable ASCII) so arbitrary banner bytes always produce valid,
single-line ASCII JSON; consumers that need the raw bytes can map each
`\u00XX` back to byte `XX`.

## Invariants

Sorted unique keys; `first_seen <= last_seen`; non-empty authorization; older
observations never overwrite fields; `change_count` saturates.

## Resource limits (estimates)

≈ 220–240 bytes per slot; `observe` O(log N + N); `diff` O(A + B); export
streams with no buffering. No heap, no recursion.

## Error model

`Error`: `MissingAuthorization`, `AuthorizationMismatch`, `InvalidCharacter`,
`FieldTooLong`, `EmptyField`, `InvalidPort`, `CapacityExhausted`. Export
returns `core::fmt::Error` from the sink. Diff never fails; truncation is
reported in `DiffSummary::truncated`.

## Dependencies and features

None by default. `serde` (optional, Serialize only, no derive). No dependency
on other packages of this repository.

## Threat model

- Hostile banners: bounded, truncated with flag, escaped on export, `Debug`
  shows only length and truncation flag.
- Personal data (addresses): CIDR prefix redaction; `ExportOptions::redacted()`
  preset omits banners too. With `serde`, `Serialize for ServiceRecord` is raw;
  `RedactedRecord` applies the same `ExportOptions` (followup-02).
  `Debug` of `ServiceKey` shows the full address
  (developer diagnostics) — do not log `Debug` output in production.
- Unauthorized data: mandatory reference + optional scope pinning.
- Resource exhaustion: fixed capacity, explicit error, no eviction.

## Open questions

- Should product/version truncation flags also be exported?
- Should `Deserialize` be offered with full re-validation?
- Keyed pseudonymisation of addresses (needs HMAC via RustCrypto) as an
  alternative to prefix truncation.
