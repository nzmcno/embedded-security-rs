# Specification: embedded-sec-audit-findings

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (spec written before code; updated after review) |
| Validation | NOT_RUN |
| Owner | agent-08 |

## Problem

Every analysis package in this repository (Wi-Fi security profile, BLE GATT audit,
TLS policy, ...) produces "findings": a stable code, a severity, a confidence, a
human title, optional subject identifier and references to the evidence that
supports the finding. Without a shared value type each package would invent its
own, and exports would leak identifiers (MAC addresses, BSSIDs, hostnames) because
nothing forces a redaction decision at export time. Embedded targets also need
this without a heap and without `serde_json`.

## Non-goals

- No SARIF or OCSF document generation in this version. A mapping is a documented
  future option (`docs/design.md`); SARIF crates exist for `std` hosts.
- No pseudonymisation algorithm: the caller supplies the pseudonym (e.g. computed
  with a keyed MAC in a separate package). This crate never implements crypto.
- No exploitation guidance inside findings; findings describe observed state.
- No JSON parsing.

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms: `sarif`,
`security findings`, `json writer no_std`) and the crates' manifests. Negative
search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| serde-sarif | 0.8.0 | https://crates.io/crates/serde-sarif , https://github.com/psastras/sarif-rs | Serde model of SARIF 2.1.0 | Depends on `serde_json`, `thiserror`, `typed-builder`, owned `String`/`Vec`; no `#![no_std]` in `serde-sarif/src/lib.rs` (checked on GitHub main); no redaction model | MIT |
| sarif_rust | 0.3.0 | https://crates.io/crates/sarif_rust | SARIF parse/generate | `regex` default feature; no_std not verified; no redaction | MIT OR Apache-2.0 |
| base-security | 0.2.1 | https://crates.io/crates/base-security | Advisory records | Not inspected in depth; advisory records rather than bounded findings | not checked |
| emjson | 0.1.1 | https://crates.io/crates/emjson | no_std streaming JSON reader/writer | crates.io reports `rust_version` 1.89 (> our 1.81 floor); generic JSON, no findings model | MIT |

Gap: no crate found that offers a bounded, allocation-free finding value type with
explicit identifier sensitivity and export-time redaction for `no_std`.

## Public API (sketch)

```rust,ignore
pub struct FindingCode;            // ASCII [A-Z0-9][A-Z0-9._-]{0,23}
impl FindingCode { pub const fn new(&str) -> Result<Self, Error>; pub fn as_str(&self) -> &str; }
pub enum Severity { Info, Low, Medium, High, Critical }   // Ord
pub enum Confidence { Low, Medium, High }                   // Ord
pub enum Category { Configuration, Cryptography, Authentication, Exposure,
                    Integrity, Privacy, Availability, Inventory, Protocol, Other }
pub struct BoundedText<const N: usize>;
pub enum SubjectKind { MacAddress, BleAddress, Bssid, Ssid, Ipv4, Ipv6, Hostname,
                       SerialNumber, Artifact, Other }
pub enum Sensitivity { Public, Internal, Personal, Secret }
pub enum RedactionMode { Full, Masked, Pseudonymized, Omitted }
pub struct RedactionPolicy { public, internal, personal, secret: RedactionMode, mask_keep: u8 }
pub struct Subject;               // kind, value (<=64 B), sensitivity, optional caller pseudonym (<=32 B)
pub enum Locator { ByteRange { offset, length }, Record { index } }
pub struct EvidenceRef;           // artifact id u32 + Locator + Option<[u8; 32]>
pub struct Finding;               // code, severity, confidence, category, &'static title/summary,
                                  // Option<Subject>, up to MAX_EVIDENCE = 4 evidence refs
pub struct FindingSet<const N: usize>;
impl<const N: usize> FindingSet<N> {
    pub fn insert(&mut self, Finding) -> Result<InsertOutcome, Error>; // dedup by (code, subject)
    pub fn counts(&self) -> SeverityCounts; pub fn max_severity(&self) -> Option<Severity>;
    pub fn sort(&mut self);  // severity desc, confidence desc, code asc, subject asc
}
pub mod json {
    pub fn write_json_string<W: fmt::Write>(&mut W, &str) -> fmt::Result;
    pub fn write_finding<W: fmt::Write>(&mut W, &Finding, &RedactionPolicy) -> fmt::Result;
    pub fn write_finding_set<W: fmt::Write, const N: usize>(&mut W, &FindingSet<N>, &RedactionPolicy) -> fmt::Result;
    pub struct SliceWriter<'a>;   // fmt::Write into &mut [u8]
}
```

## Input/output formats

JSON (RFC 8259). Strings are escaped per RFC 8259 section 7: `"` and `\` are
escaped, U+0000..U+001F are written with the short forms `\b \f \n \r \t` where
defined and `\u00XX` (lowercase hex) otherwise. Non-ASCII UTF-8 is passed through.
Finding object keys: `code, severity, confidence, category, title, summary,
subject{kind,sensitivity,redaction[,value]}, evidence[{artifact, offset,length | record, digest?}]`.
Set document: `{"schema":"embedded-sec-audit-findings/0.1","total":..,"max_severity":..,"counts":{..},"rejected":..,"findings":[..]}`.

## Invariants

- `FindingCode` always holds 1..=24 bytes of the documented charset.
- A `Secret` subject is never exported in `Full` or `Masked` form (downgraded to `Omitted`).
- `Pseudonymized` without a caller pseudonym is exported as `Omitted` (fail-closed).
- `FindingSet` never holds two findings with the same (code, subject identity).
- `sort` is deterministic for a given set content.
- Evidence byte ranges never overflow `u64` (`offset + length` checked at construction).

## Resource limits

`size_of::<Finding>()` estimated at ~470 bytes (dominated by 4 evidence refs of
~56 bytes and a 64-byte subject value). `FindingSet<N>` ≈ N × 480 + 16 bytes. JSON
writer uses O(1) stack, no heap. Estimates, not measurements.

## Error model

`Error` (`#[non_exhaustive]`, Copy): `EmptyCode`, `CodeTooLong`, `InvalidCodeChar`, `EmptySubject`,
`TextTooLong`, `EvidenceFull`, `RangeOverflow`, `SetFull`. JSON writers return
`core::fmt::Result`.

## Dependencies / features

| Feature | Effect |
|---|---|
| `alloc` | reserved; nothing yet |
| `std` | implies `alloc` |
| `serde` | `Serialize`/`Deserialize` for plain enums, `Serialize` for `FindingCode`. Deliberately not for `Subject`/`Finding` so serde cannot bypass redaction. |

Zero non-dev dependencies by default. Dev: `proptest`, `serde_json` (oracle for JSON validity).

## Licensing rationale

Independently authored from RFC 8259; MIT OR Apache-2.0.

## Threat model

Inputs are caller-built values whose text may originate from adversarial radio data
(SSIDs, hostnames). Risks: JSON injection via unescaped control characters/quotes
(mitigated by the escaper); identifier leakage (mitigated by sensitivity + policy,
redacting `Debug`); unbounded growth (fixed capacities). Masking leaks length and a
prefix; documented.

## Synthetic examples

Subject `02:00:00:00:00:01` (locally administered), SSID `example-ssid`, code `WIFI-SEC-001`.

## Acceptance cases

- Code validation: len 0, 1, 24, 25; lowercase/space/non-ASCII rejected.
- Escape vectors: `"`, `\`, `\u{0}`, `\u{1f}`, `\n`, `\t`, `\u{7f}` (not escaped), `é` passthrough.
- Redaction for every (sensitivity, mode) pair incl. Secret downgrade and missing pseudonym.
- Dedup merge raises severity/confidence and appends evidence.
- Capacity exhaustion increments `rejected` and returns `SetFull`.
- Sorting order; counts and max severity; property test: escaped output parses back via serde_json.

## Validation status

NOT_RUN.
