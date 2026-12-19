# embedded-sec-audit-findings

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Typed, bounded security findings for authorized, defensive assessment tooling on
embedded targets. A `Finding` carries a stable `FindingCode` (e.g. `WIFI-SEC-001`),
`Severity`, `Confidence`, `Category`, static title/summary, an optional `Subject`
identifier with an explicit `Sensitivity`, and up to four `EvidenceRef`s (artifact id +
byte range or record index + optional caller-computed SHA-256 digest). A
`FindingSet<N>` deduplicates by (code, subject), counts severities and sorts without
allocation. Export is a streaming JSON writer over `core::fmt::Write` that applies a
`RedactionPolicy` (Full / Masked / Pseudonymized-by-caller / Omitted) at export time.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no effect yet |
| `std` | no | implies `alloc`; no effect yet |
| `serde` | no | `Serialize`/`Deserialize` for the plain enums, `Serialize` for `FindingCode`. Deliberately **not** for `Subject`/`Finding`, so serde cannot bypass redaction. |

## Example

```rust,ignore
use embedded_sec_audit_findings::{json, Finding, FindingCode, FindingSet, RedactionPolicy,
    Sensitivity, Severity, Subject, SubjectKind};

const CODE: FindingCode = match FindingCode::new("WIFI-SEC-001") { Ok(c) => c, Err(_) => panic!() };

let subject = Subject::new(SubjectKind::Bssid, "02:00:00:00:00:01", Sensitivity::Personal)?;
let mut set: FindingSet<8> = FindingSet::new();
set.insert(Finding::new(CODE, Severity::High, "Open network").with_subject(subject))?;
set.sort();

let mut buf = [0u8; 1024];
let mut out = json::SliceWriter::new(&mut buf);
json::write_finding_set(&mut out, &set, &RedactionPolicy::PRIVACY_DEFAULT)?;
// subject value exported as "02:00:00:**:**:**"
```

See `examples/report.rs`.

## Redaction rules

- Policy maps each `Sensitivity` (Public, Internal, Personal, Secret) to a `RedactionMode`.
- `Masked` keeps at most `min(mask_keep, chars / 2)` leading characters, replaces the rest
  with `*` and keeps separators `: - . _ /`. Length and shape remain visible.
- `Pseudonymized` writes the caller-supplied pseudonym; without one the value is omitted.
- `Secret` is never exported in `Full` or `Masked` form, whatever the policy says.
- `Debug` for `Subject`/`Finding` never prints the subject value or pseudonym.
- `Subject::raw_value()` gives the unredacted value for in-process logic; do not log it.

## Resource use (estimates, not measurements)

- `FindingCode`: 25 bytes. `Subject`: ~110 bytes. `EvidenceRef`: ~56 bytes.
- `Finding`: ~470 bytes (4 evidence slots dominate).
- `FindingSet<N>`: ~`N * 480 + 16` bytes. `FindingSet<16>` ≈ 7.7 KiB.
- JSON writer: constant stack, no heap; output size ≈ 250–600 bytes per finding.

## Limitations and unsupported cases

- No SARIF/OCSF output yet (see `docs/design.md`, future option).
- Titles/summaries are `&'static str`; dynamic text belongs in the subject or evidence.
- Masking is not anonymisation: it reveals length, separators and a prefix.
- Pseudonyms are computed by the caller (e.g. keyed MAC in another package).
- JSON numbers are `u32`/`u64`; JavaScript consumers lose precision above 2^53.
- On a writer error partial output remains in the writer.

## Reused crates vs. new code

All code is new. Optional `serde` (derive only). Dev-only: `proptest`, `serde_json`
(used as a JSON validity oracle in tests). Existing SARIF crates (`serde-sarif` 0.8.0)
are `std`/`serde_json` based and have no redaction model.

## License

Licensed under either of MIT or Apache-2.0 at your option.
