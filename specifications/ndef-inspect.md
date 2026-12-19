# Specification: embedded-sec-ndef-inspect

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD (acquisition needs EXTERNAL_HARDWARE: an NFC reader) |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-16 |

## Problem

Operators assessing NFC tags (asset labels, smart posters, Wi-Fi/Bluetooth
handover tags, access badges carrying NDEF) need to check, on a microcontroller
or host, whether an NDEF message read from a tag is well formed and whether its
content deserves review: non-HTTPS links, links to raw IP addresses, very long
URIs, credentials embedded in URIs, Wi-Fi credential tokens, unexpected
application (external) types. The ESP32-S3 has **no NFC radio**; the bytes are
obtained by an external reader (PN532, ST25R, MFRC522-class front end or a host
reader) and supplied to this library. This crate validates and interprets those
supplied bytes only.

## Non-goals

- No reader driver, no RF, no tag writing, no NDEF *encoding*.
- No parsing or exposure of Wi-Fi Simple Configuration (WSC) or Bluetooth OOB
  payloads. Their presence is flagged; their payload is never decoded and is
  redacted in `Debug`.
- No reassembly of chunked payloads (would require a caller buffer; documented
  as unsupported in 0.1). Chunk sequences are validated structurally.
- No Handover (Hr/Hs/Hc), Signature (Sig) or Device Information RTD interpretation.
- No Type 1/3/4/5 tag memory layouts; only the Type 2 Tag TLV area.
- No Type 2 Capability Container (block 3) interpretation in 0.1.
- No UTF-16 → string decoding (needs allocation); UTF-16 text is validated only.

## Evidence of gap

Checked 2026-12-19 with `https://crates.io/api/v1/crates?q=<terms>` (terms:
`ndef`, `nfc ndef`, `ndef no_std`, `nfc`, `iso14443`) and the crates' sources on
docs.rs. Negative search results are not proof of absence.

| Crate | Version | URL | no_std evidence | What is missing / issue | License |
|---|---|---|---|---|---|
| ndef | 0.7.0 | https://crates.io/crates/ndef , https://github.com/Foundation-Devices/ndef-rs | `#![no_std]` at top of `src/lib.rs` (docs.rs source view) | GPL-3.0-or-later: cannot be a dependency of an `MIT OR Apache-2.0` package without copyleft review; uses `heapless` fixed 256-byte buffer; no policy layer | GPL-3.0-or-later |
| ndef-rs | 0.2.3 | https://crates.io/crates/ndef-rs , https://github.com/cashtang/ndef-rs | No `#![no_std]`; `src/lib.rs` uses `std::result::Result`; depends on `anyhow`, `thiserror` 1, `strum`, `bitflags`, `byteorder` | std-only, owned model, no policy findings | MIT |
| nanondef | 0.0.1 | https://crates.io/crates/nanondef , https://github.com/johnlettman/nanondef | `#![cfg_attr(not(feature = "std"), no_std)]`; default features `std, serde, tracing` | Pre-release 0.0.1; non-optional deps `tracing-test`, `thiserror` 2, `derive-new`, `const_format`, `pastey`, `heapless`; no structural-violation reporting, no policy layer | MIT (license-file) |
| nfc-forum-tags | 0.3.1 | https://crates.io/crates/nfc-forum-tags | `#![no_std]` | Type 2 tag operations incl. TLV; GPL-3.0-or-later | GPL-3.0-or-later |
| ntag21x, st25r3916, nfc-nci, mfrc522 | various | crates.io | drivers | Reader/tag drivers, not analysis | GPL / MIT / MIT OR Apache-2.0 |

Gap: no permissively licensed, dependency-free `no_std` crate found that
validates NDEF structure (MB/ME/CF/TNF rules) with typed errors **and** produces
defensive policy findings over Text/URI/Smart Poster/MIME/External records and
the Type 2 TLV area. Decision: CREATE (independent implementation from public
descriptions; GPL sources not read beyond `lib.rs` headers/feature lists).

## Public API (sketch)

```rust,ignore
pub struct Limits { pub max_records: u16, pub max_payload_len: u32 }   // non_exhaustive, new()/Default
pub enum Tnf { Empty, WellKnown, MediaType, AbsoluteUri, External, Unknown, Unchanged, Reserved }
pub struct RecordHeader { /* raw */ }  // mb() me() cf() sr() il() tnf()
pub struct Record<'a>;                  // header(), type_field(), id(), payload(), offset(), encoded_len(); redacting Debug
pub fn parse_record(input: &[u8], offset: usize, max_payload_len: u32) -> Result<Record<'_>, Error>;
pub struct Records<'a>;                 // Iterator<Item = Result<Record<'a>, Error>>, bounded by Limits
pub fn records<'a>(input: &'a [u8], limits: &Limits) -> Records<'a>;
pub struct MessageSummary { record_count, chunk_sequences, total_len }
pub fn validate_message(input: &[u8], limits: &Limits) -> Result<MessageSummary, Error>;

pub mod rtd {
  pub enum TextEncoding { Utf8, Utf16 }
  pub struct TextRecord<'a>;  pub fn parse_text(payload) -> Result<TextRecord, Error>;
  pub const URI_PREFIXES: [&str; 36]; pub fn uri_prefix(code: u8) -> Option<&'static str>;
  pub struct UriRecord<'a>;   pub fn parse_uri(payload) -> Result<UriRecord, Error>;
  pub enum SmartPosterAction { DoAction, Save, Edit, Unknown(u8) }
  pub struct SmartPoster<'a>; pub fn parse_smart_poster(payload, &Limits) -> Result<SmartPoster, Error>;
}
pub mod tlv {
  pub enum TlvTag { Null, LockControl, MemoryControl, NdefMessage, Proprietary, Terminator, Unknown(u8) }
  pub struct Tlv<'a>; pub struct TlvIter<'a>; pub fn tlvs(data) -> TlvIter;
  pub struct ControlTlv; pub fn find_ndef_message(data) -> Result<Option<Tlv>, Error>;
}
pub mod policy {
  pub const DEFAULT_MIME_WATCHLIST: &[&str];
  pub struct NdefPolicy<'p> { max_uri_len, flag_non_https, mime_watchlist, allowed_external_types, flag_unlisted_external }
  pub enum Severity; pub enum FindingClass; pub enum FindingKind; pub struct Location; pub struct Finding;
  pub struct Findings<const N: usize>;
  pub fn assess_message<const N: usize>(input, &Limits, &NdefPolicy, &mut Findings<N>) -> Result<MessageSummary, Error>;
}
```

## Input/output formats

- NDEF record (NFC Forum "NFC Data Exchange Format (NDEF)" Technical
  Specification, paraphrased): header octet `MB(0x80) ME(0x40) CF(0x20) SR(0x10)
  IL(0x08) TNF(0x07)`; TYPE_LENGTH (1 octet); PAYLOAD_LENGTH (1 octet when SR,
  else 4 octets big-endian); ID_LENGTH (1 octet, only when IL); TYPE; ID; PAYLOAD.
- Text RTD: status octet (bit 7 encoding: 0 UTF-8 / 1 UTF-16; bit 6 reserved;
  bits 5..0 language-code length), IANA language code (ASCII), text.
- URI RTD: identifier code octet (0x00–0x23 abbreviate a prefix, others RFU), URI
  remainder in UTF-8.
- Smart Poster RTD: payload is a nested NDEF message: exactly one URI record,
  optional Title (`T`), action (`act`, 1 octet), size (`s`, 4 octets), type (`t`),
  icon (media records).
- Type 2 Tag data area TLVs: tag octet, length (1 octet, or `0xFF` + 2 octets
  big-endian), value. NULL (0x00) and Terminator (0xFE) have no length/value.
- Output: borrowed views, `MessageSummary`, `Findings<N>` (fixed capacity).

## Invariants

- No panics on any input; every slice access uses `get`/`split_*_checked`.
- Iteration is bounded by input length and `Limits::max_records`.
- Smart Poster nesting is interpreted to depth 1 only (`MAX_NESTING_DEPTH = 1`);
  a Smart Poster inside a Smart Poster is reported, not entered.
- Findings never contain payload bytes, URIs or identifiers; only codes, record
  indices and small integers.
- `Debug` for records, TLVs, text and URI views prints lengths, not content.

## Resource limits

- No heap. Stack: a few dozen bytes per frame; max 2 assessment frames deep.
- `Findings<N>`: about `N * 12` bytes (estimate) plus 8 bytes.
- Defaults: `max_records = 32`, `max_payload_len = 8192`, `max_uri_len = 256`.

## Error model

`Error` (`Copy`, `#[non_exhaustive]`, `Display`, `core::error::Error`):
`Empty`, `Truncated{offset}`, `PayloadTooLarge{offset}`, `LengthOverflow{offset}`,
`TooManyRecords{limit}`, `MissingMessageBegin`, `UnexpectedMessageBegin{record}`,
`MissingMessageEnd`, `TrailingBytes{offset}`, `ReservedTnf{record}`,
`InvalidEmptyRecord{record}`, `TypeLengthNotZero{record}`,
`UnchangedOutsideChunk{record}`, `InvalidChunk{record, violation}`,
`UnterminatedChunk{record}`, `InvalidTlvLength{offset}`.
Structural violations are errors; content concerns are findings.

## Dependencies / features

None (non-dev). Features: `alloc`, `std` (no API difference in 0.1; reserved).
Dev: `proptest`.

## Licensing rationale

`MIT OR Apache-2.0`, independently written from public descriptions of the NFC
Forum NDEF, RTD Text, RTD URI, Smart Poster RTD and Type 2 Tag specifications.
Those are member specifications: only titles are cited; the URI prefix table is
reproduced as a list of facts. No code read from GPL crates.

## Threat model

Adversarial tag content: lengths larger than input (truncation), 4-byte payload
lengths near `u32::MAX`, record floods, chunk sequences that never end, nested
Smart Posters, invalid UTF-8/UTF-16, control characters in URIs, IP-literal hosts,
userinfo in URIs, credential-bearing MIME types. Mitigations: checked arithmetic,
caller limits, depth constant, redacting `Debug`, no payload in findings.

## Synthetic examples

- `D1 01 0C 55 04 "example.com/"` — single short well-known `U` record with
  prefix `https://` (hand-built; see tests).
- `D1 01 08 54 02 "en" "hello"` — Text record, UTF-8, language `en`.
- Type 2 area `03 <len> <ndef> FE`.

## Acceptance cases

Valid single/multi-record messages; MB missing; MB repeated; ME missing;
trailing bytes; TNF 0x07; Empty with non-zero lengths; Unknown with type length;
Unchanged outside chunk; bad middle chunk; unterminated chunk; record limit at
max and max+1; payload limit; 4-byte length overflow; Text UTF-8/UTF-16
validity, reserved bit, language validity; URI prefix table boundaries 0x23/0x24;
http vs https; IPv4/IPv6 literal; userinfo; long URI; Smart Poster with 0/1/2 URI
records, action, nested Sp; watchlisted MIME (WSC); external allow-list; TLV
NULL/terminator/3-byte length/truncation; `find_ndef_message`; proptest never-panic.

## Validation status

NOT_RUN.
