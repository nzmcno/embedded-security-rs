# Design

## Problem

Validate NDEF messages and Type 2 Tag TLV areas supplied by the caller, and
report content that deserves review, on `no_std` targets without a heap. See
`../../../specifications/ndef-inspect.md`.

## Non-goals

Reader drivers, RF, tag writing, NDEF encoding, chunk reassembly, Handover /
Signature RTDs, Type 1/3/4/5 layouts, decoding of credential-bearing payloads.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (crates.io API search terms `ndef`, `nfc ndef`, `ndef no_std`,
`nfc`, `iso14443`; docs.rs source views). Negative results are not proof of absence.

| Crate | Version | Finding |
|---|---|---|
| [ndef](https://crates.io/crates/ndef) | 0.7.0 | `#![no_std]`, GPL-3.0-or-later; not usable as a dependency of an `MIT OR Apache-2.0` package without copyleft review; no policy layer |
| [ndef-rs](https://crates.io/crates/ndef-rs) | 0.2.3 | MIT; std-only (`std::result::Result` in `lib.rs`), `anyhow`/`thiserror`/`strum` |
| [nanondef](https://crates.io/crates/nanondef) | 0.0.1 | MIT; `cfg_attr(not(feature = "std"), no_std)`, default `std`; mandatory `tracing-test`, `derive-new`, `const_format`, `pastey`, `heapless`, `thiserror` 2; no structural-violation errors or findings |
| [nfc-forum-tags](https://crates.io/crates/nfc-forum-tags) | 0.3.1 | Type 2 tag operations incl. TLV; GPL-3.0-or-later |

Decision: CREATE. Only crate metadata, feature lists and `lib.rs` headers of
GPL crates were looked at; no implementation code was read or copied.

## Public API

- Crate root: `Error`, `ChunkViolation`, `Tnf`, `RecordHeader`, `Record`,
  `parse_record`, `Limits`, `Records`, `records`, `MessageSummary`,
  `validate_message`.
- `rtd`: `TextEncoding`, `TextRecord`, `parse_text`, `URI_PREFIXES`,
  `uri_prefix`, `UriRecord`, `parse_uri`, `SmartPosterAction`, `SmartPoster`,
  `parse_smart_poster`, `TYPE_TEXT`, `TYPE_URI`, `TYPE_SMART_POSTER`.
- `tlv`: `TlvTag`, `Tlv` (incl. `has_non_minimal_length`), `TlvIter`, `tlvs`,
  `find_ndef_message`, `ControlTlv` (incl. `size_units`, `lock_bytes`),
  `parse_control_tlv`.
- `policy`: `NdefPolicy`, `DEFAULT_MIME_WATCHLIST`, `MAX_NESTING_DEPTH`,
  `Severity`, `FindingClass`, `FindingKind`, `Location`, `Finding`,
  `Findings<N>`, `assess_message`.

Layering: `record` → `message` → `rtd` / `tlv` → `policy`. `uri` is a private
helper that analyses `prefix ++ remainder` through a two-slice view
(`Joined`) so no buffer is needed.

## Input/output formats

See the specification; all multi-octet lengths are big-endian.

## Invariants

- No indexing with input-derived offsets; `get`, `split_first`,
  `split_first_chunk`, `split_at_checked`, checked/saturating arithmetic.
- `Records` and `TlvIter` are fused and stop after the first error.
- Every record consumes at least 3 octets and every TLV at least 1, so loops
  terminate; record count is further bounded by `Limits::max_records`.
- Smart Poster assessment re-enters `assess_records` at most once
  (`nested = true` never calls `assess_smart_poster`).
- Findings contain no payload bytes; view types have redacting `Debug`.

## Resource limits (estimates)

`Records`: ~5 words. `Findings<N>`: `N * size_of::<Option<Finding>>()` +
counters; `Finding` is a small enum plus `Location` (u16 + Option<u16>), with
the largest `FindingKind` variant carrying an `Error` (≈ 2 words). Estimates,
not measurements.

## Error model

Structural violations → `Error` (first violation in record order). Content
concerns → findings. A structurally invalid Smart Poster payload is a finding
(`NestedMessageMalformed`), not an error, so the outer message is still
assessed.

## Dependencies and features

None. `alloc`/`std` reserved.

## Threat model

See specification. Notable: 4-octet payload lengths are checked against the
caller limit before slicing; `usize` conversion is checked for 16-bit targets.

## Open questions

- Should chunked payloads be reassembled into a caller-provided buffer?
- Should Handover Select carriers be walked to flag nested WSC records?
- Should the URI host check also detect integer/hex IPv4 forms?
- Empty Text language code is reported as malformed; confirm against the RTD
  text when a licensed copy is available.
- TLV-level observations (non-minimal 3-octet length) are exposed as
  `Tlv::has_non_minimal_length()` rather than as `policy::Finding`s, because
  `Finding::location` is record-based. Should a Type 2 data-area assessment
  with its own finding kinds be added?
- Lock/Memory Control `size = 0` is read as 256 (`ControlTlv::size_units`),
  following the Type 2 Tag specification as paraphrased by nfcpy
  (`src/nfc/tag/tt2.py`, `get_lock_byte_range` / `get_rsvd_byte_range`,
  https://github.com/nfcpy/nfcpy); confirm with a licensed copy.
