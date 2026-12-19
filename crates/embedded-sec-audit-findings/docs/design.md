# Design

## Problem

Analysis packages need one bounded, allocation-free finding value with explicit identifier
sensitivity, and an export path that cannot forget redaction. See
`../../specifications/audit-findings.md`.

## Non-goals

SARIF/OCSF documents, JSON parsing, pseudonym computation, exploitation guidance.

## Evidence of gap (links, date checked)

2026-12-19: https://crates.io/crates/serde-sarif (0.8.0, std + serde_json, no redaction),
https://crates.io/crates/sarif_rust (0.3.0), https://crates.io/crates/emjson (0.1.1, MSRV 1.89).
Details in the specification. Negative search is not proof of absence.

## Public API

- `FindingCode` (const-constructible), `Severity`/`Confidence` (ordered), `Category` (`#[non_exhaustive]`, `Other`).
- `Subject` + `SubjectKind` + `Sensitivity`; `RedactionPolicy` → `RedactionMode`; `Subject::redacted` (`Display`).
- `EvidenceRef` + `Locator` (`#[non_exhaustive]` since followup-03).
- `Finding` builder (`with_*`, `push_evidence`), `same_key`, `report_order`.
- `FindingSet<N>`: `insert` (dedup/merge), `iter`, `get`, `counts`, `max_severity`, `sort`, `clear`.
- `json`: `write_json_string`, `JsonEscaper`, `write_subject`, `write_evidence`, `write_finding`,
  `write_finding_set`, `SliceWriter`, `SCHEMA`.

Design choices:

- Titles are `&'static str` to keep `Finding` fixed-size and avoid copying attacker-controlled
  text into titles; variable data goes into the subject, which is always redaction-aware.
- Redaction is applied at export, not at construction, so in-process logic (dedup, policy) can
  use exact identifiers while every export path is forced through `RedactionPolicy`.
- Merge raises sensitivity to the maximum: a duplicate can only make export stricter.
- `serde` is not derived for `Subject`/`Finding`: a serde serializer would bypass redaction.
- `sort` uses `sort_unstable_by` (core, no alloc); keys are unique after dedup so the order is total.

## Input/output formats

JSON per RFC 8259 §7 (see `src/json.rs` docs). Set schema id `embedded-sec-audit-findings/0.1`.

### Future option: SARIF / OCSF mapping

A host-side adapter (separate package, `std`) could map: `FindingCode` → SARIF `ruleId` /
OCSF `finding_info.uid`; `Severity` → SARIF `level` (`note`/`warning`/`error`) and OCSF
`severity_id`; `EvidenceRef` → SARIF `physicalLocation.region` (byteOffset/byteLength);
redacted subject → SARIF `properties`. Not implemented; documented only.

## Invariants

See specification: code charset/length, Secret never full/masked, fail-closed pseudonymisation,
unique keys in a set, deterministic sort, non-overflowing byte ranges.

## Resource limits (estimates)

`Finding` ~470 B; `FindingSet<N>` ~N×480+16 B; JSON writer O(1) stack.

## Error model

`Error` enum (Copy, `Display`, `core::error::Error`, `#[non_exhaustive]`); JSON functions return
`fmt::Result`.

## Dependencies and features

None by default. Optional `serde`. Dev: `proptest`, `serde_json`.

## Threat model

Subject text and titles may contain attacker-influenced bytes (SSIDs, host names): the escaper
handles every control character, quote and backslash. Identifiers are personal data: default
policy masks them; `Debug` never prints them. Capacity is fixed; overflow is counted, not
silently ignored.

## Open questions

- Should `MAX_EVIDENCE` become a const generic on `Finding`? Kept fixed for a simpler, non-generic
  value type shared across packages.
- Should masking be format-aware (e.g. keep exactly the OUI of a MAC)? Current rule is generic.
