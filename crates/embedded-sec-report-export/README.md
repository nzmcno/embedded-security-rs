# embedded-sec-report-export

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Allocation-free report output for `no_std` defensive-assessment firmware and tools:
a **validated** streaming JSON writer (RFC 8259) that refuses calls which would produce
invalid JSON, a minimal CBOR encoder (RFC 8949 subset) into a caller buffer, and an
aligned text table writer that neutralises terminal control characters. It is meant
for exporting findings, audit records, inventories and counters that the caller has
already redacted; it never decides what is sensitive.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Dependencies | none |
| MSRV | 1.81 (edition 2021) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | no API change (template parity) |
| `std` | no | implies `alloc`; no API change |

## Example

```rust,ignore
use embedded_sec_report_export::{CborEncoder, JsonWriter, Scalar, SliceWriter};

let mut buf = [0u8; 96];
let mut sink = SliceWriter::new(&mut buf);
let mut j = JsonWriter::<_, 4>::new(&mut sink);   // at most 4 nested containers
j.begin_object()?;
j.field("code", Scalar::Str("wifi.open-network"))?;
j.field("count", Scalar::U64(3))?;
j.field("subject", Scalar::Bytes(&[0x02, 0, 0, 0, 0, 1]))?; // lowercase hex string
j.end_object()?;
j.finish()?;                                        // Error::Incomplete if unbalanced
// sink.as_str() == r#"{"code":"wifi.open-network","count":3,"subject":"020000000001"}"#

let mut cbuf = [0u8; 16];
let mut c = CborEncoder::<4>::new(&mut cbuf);
c.array(3)?; c.u64(1)?; c.u64(2)?; c.u64(3)?;
assert_eq!(c.finish()?, &[0x83, 0x01, 0x02, 0x03]); // RFC 8949 Appendix A
```

See `examples/finding_report.rs` for JSON + CBOR + text output of one finding.

## API summary

- `JsonWriter<W: core::fmt::Write, const DEPTH: usize>`: `begin_object`, `end_object`,
  `begin_array`, `end_array`, `key`, `null`, `bool`, `u64`, `i64`, `str`, `hex`, `value`,
  `field`, `depth`, `is_complete`, `finish`, `into_inner`. Misuse → `Error::{KeyOutsideObject,
  ExpectedKey, KeyWithoutValue, UnbalancedEnd, AlreadyComplete, DepthExceeded}` with nothing
  written; sink failure → `Error::Write` and the writer is poisoned.
- `write_json_string`, `write_hex`: standalone helpers.
- `CborEncoder<'a, const DEPTH: usize>`: `u64`, `i64`, `bool`, `null`, `undefined`, `bytes`,
  `str`, `value`, `array(len)`, `map(pairs)`, `len`, `as_bytes`, `depth`, `is_complete`, `finish`.
  `cbor::encode_head` is public for callers needing raw heads.
- `TableWriter<'c, W, const COLS: usize>` with `Column::new(title, width, Align)`: `header`,
  `row(&[&str])`, `row_display(&[&dyn Display])`, `into_inner`.
- `Scalar<'a>`: `Null | Bool | U64 | I64 | Str | Bytes`, `Display`, `From` conversions.
- `SliceWriter<'a>`: all-or-nothing `core::fmt::Write` over `&mut [u8]`.

## Resource use (estimates, not measurements)

| Type | RAM |
|---|---|
| `JsonWriter<W, D>` | `size_of::<W>() + D` bytes + ~8 bytes state (+ padding) |
| `CborEncoder<'a, D>` | 2 words (slice) + 1 word (len) + `8 × D` bytes + 1 word |
| `TableWriter<'c, W, C>` | `size_of::<W>() + C × (2 words + 2 bytes)` + 1 byte |
| `SliceWriter` | 3 words |

No heap, no recursion. Stack use is dominated by `core::fmt` integer formatting.
Code size: integer formatting pulls in `core::fmt` machinery (not measured).

## Limitations and unsupported cases

- JSON: compact output only; no floats; integers above 2^53 may lose precision in some
  consumers; duplicate object keys are not detected; `\u` escapes are only used for
  U+0000–U+001F (other characters, incl. U+2028/2029, are emitted raw, as RFC 8259 permits).
- CBOR: no tags (major type 6), no floats, no indefinite lengths, no simple values other
  than false/true/null/undefined, no negative integers below `i64::MIN`; map keys are not
  checked or sorted (no "deterministic encoding" §4.2 key ordering).
- Text: widths count Unicode scalar values, not terminal columns (wide/combining characters
  misalign). Only C0/C1/DEL and bidi override/isolate characters are replaced.
- Writers are single-owner (`&mut`); no internal locking.

## Reused crates vs. new code

All code is new, written from RFC 8259 and RFC 8949. Candidates evaluated (see
`docs/design.md`): `serde-json-core` (serde-based, not streaming), `emjson` (streaming but
unchecked nesting, MSRV 1.89), `minicbor` (BlueOak-1.0.0 license needs review; subset suffices),
`ufmt`, `json-escape`, `ser-write-json`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
