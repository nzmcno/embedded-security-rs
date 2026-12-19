# Specification: embedded-sec-report-export

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE (validated streaming JSON writer, minimal CBOR encoder, bounded text table) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-23 |
| Date checked | 2026-12-19 |

## Problem

Findings, audit records, inventories and counters must leave the device as JSON (tooling),
CBOR (compact transport) or aligned text (serial console). Each analysis crate in this
repository currently hand-rolls JSON escaping (e.g. `audit-records` JSON Lines,
`audit-findings` text). A shared, allocation-free output layer that makes malformed
output impossible by construction removes that duplication for firmware composition.

## Non-goals

- No parsing/deserialisation of JSON or CBOR.
- No serde integration (crates that want serde can use `serde-json-core`).
- No floating point output (counters and identifiers are integers; avoids `ryu`-class code).
- No pretty-printing/indentation, no CBOR indefinite lengths, tags (major type 6), floats or simple values other than false/true/null/undefined.
- No Unicode display-width computation in the text table (widths count `char`s).

## Evidence of gap (checked 2026-12-19)

| Crate | Version | License | no_std | What it does | Missing for this use |
|---|---|---|---|---|---|
| [serde-json-core](https://crates.io/crates/serde-json-core) | 0.7.0 | MIT OR Apache-2.0 | yes | `to_slice<T: Serialize>(&T, &mut [u8]) -> Result<usize>` | Requires serde data model + derive; whole value must exist in memory; no streaming over `core::fmt::Write`; MSRV 1.87; pulls `ryu`. |
| [emjson](https://crates.io/crates/emjson) | 0.1.1 (2026-09-18) | MIT | yes | Streaming `JsonWriter<W>` with `begin_object/key/value/end_*` | Its docs state it "does not check that calls are well nested (a key outside an object, for instance, produces invalid JSON)"; MSRV 1.89; own `io::Write` trait; very new (≈750 downloads). |
| [ser-write-json](https://crates.io/crates/ser-write-json) | 0.4.0 | MIT OR Apache-2.0 | yes | serde serializer for `ser-write` | serde-based, MSRV 1.87. |
| [json-escape](https://crates.io/crates/json-escape) | 0.3.1 | MIT | yes | string escaping only | No writer/state machine; MSRV 1.87. |
| [minicbor](https://crates.io/crates/minicbor) | 2.3.1 | **BlueOak-1.0.0** | yes (`cfg_attr(not(feature = "std"), no_std)`) | Full CBOR encoder/decoder | License is permissive but **not** on this repository's pre-approved list (licensing standard → needs human review); edition 2024. Encoder does not track definite-length container completion. |
| [ufmt](https://crates.io/crates/ufmt) | 0.2.0 (2022) | MIT OR Apache-2.0 | yes | smaller `core::fmt` alternative (`uWrite`) | Formatting only; no JSON/CBOR structure. |

Decision on CBOR: **not** a WRAP of minicbor because of the license-review requirement
and because only a ~150-line subset (heads, ints, bytes, text, arrays, maps,
false/true/null) is needed. Implemented independently from RFC 8949 §3; documented as
"minimal subset". Revisit WRAP if minicbor's BlueOak-1.0.0 is approved and full CBOR is needed.

Negative search evidence: crates.io queries "json writer no_std", "json no_std streaming",
"json serializer embedded", "cbor no_std" (2026-12-19). Absence is not proof.

## Public API

```rust,ignore
pub enum Scalar<'a> { Null, Bool(bool), U64(u64), I64(i64), Str(&'a str), Bytes(&'a [u8]) }
// JSON renders Bytes as lowercase hex string; CBOR as major type 2; text as hex.
impl Display for Scalar<'_>;

pub struct SliceWriter<'a>;               // core::fmt::Write into &mut [u8], all-or-nothing writes
impl SliceWriter<'a> { new, as_str, as_bytes, len, is_empty, capacity, remaining, clear }

pub struct JsonWriter<W: fmt::Write, const DEPTH: usize>;
impl<W, const DEPTH: usize> JsonWriter<W, DEPTH> {
    pub fn new(out: W) -> Self;
    pub fn begin_object(&mut self) -> Result<(), Error>;
    pub fn end_object(&mut self) -> Result<(), Error>;
    pub fn begin_array(&mut self) -> Result<(), Error>;
    pub fn end_array(&mut self) -> Result<(), Error>;
    pub fn key(&mut self, key: &str) -> Result<(), Error>;
    pub fn null / bool / u64 / i64 / str / hex(&[u8]) / value(Scalar) -> Result<(), Error>;
    pub fn field(&mut self, key: &str, value: Scalar<'_>) -> Result<(), Error>;
    pub fn depth(&self) -> usize; pub fn is_complete(&self) -> bool;
    pub fn finish(self) -> Result<W, Error>;   // Error::Incomplete if unbalanced / empty
    pub fn into_inner(self) -> W;              // no check
}
pub fn write_json_string<W: fmt::Write>(out: &mut W, s: &str) -> fmt::Result; // escaping helper

pub struct CborEncoder<'a, const DEPTH: usize>;
impl CborEncoder<'a, DEPTH> {
    pub fn new(buf: &'a mut [u8]) -> Self;
    pub fn u64 / i64 / bool / null / undefined / bytes / str / value(Scalar)
    pub fn array(&mut self, len: u64) -> Result<(), Error>;  // definite length header
    pub fn map(&mut self, pairs: u64) -> Result<(), Error>;
    pub fn len(&self) -> usize; pub fn as_bytes(&self) -> &[u8]; pub fn depth(&self) -> usize;
    pub fn is_complete(&self) -> bool; pub fn finish(self) -> Result<&'a [u8], Error>;
}

pub enum Align { Left, Right }
pub struct Column<'a> { title: &'a str, width: u8, align: Align }   // Column::new(title, width, align)
pub struct TableWriter<'c, W: fmt::Write, const COLS: usize>;   // 'c: column titles
impl TableWriter<'c, W, COLS> {
    pub fn new(out: W, columns: [Column<'_>; COLS]) -> Result<Self, Error>; // widths 1..=255
    pub fn header(&mut self) -> Result<(), Error>;     // titles + dashed rule
    pub fn row(&mut self, cells: &[&str]) -> Result<(), Error>;
    pub fn row_display(&mut self, cells: &[&dyn fmt::Display]) -> Result<(), Error>;
    pub fn into_inner(self) -> W;
}

#[non_exhaustive]
pub enum Error { Write, DepthExceeded, KeyOutsideObject, ExpectedKey, KeyWithoutValue,
                 UnbalancedEnd, AlreadyComplete, Incomplete, BufferFull, LengthOverflow,
                 InvalidColumn, ColumnCountMismatch }
```

## Formats

- JSON: RFC 8259. Compact (no whitespace). Strings: `"` → `\"`, `\` → `\\`, U+0008 `\b`,
  U+000C `\f`, U+000A `\n`, U+000D `\r`, U+0009 `\t`, other U+0000–U+001F → `\u00XX`
  (lowercase hex). All other characters are emitted as UTF-8 unchanged (§7 permits this).
  Integers in decimal via `core::fmt`. JSON Lines = one `JsonWriter` per line + `'\n'` by caller.
- CBOR: RFC 8949 §3. Heads use the shortest argument encoding (preferred serialization,
  §4.1): value < 24 inline, ≤ 0xFF 1 byte (ai 24), ≤ 0xFFFF 2 bytes (25), ≤ 0xFFFF_FFFF 4 bytes (26), else 8 bytes (27), big-endian. Negative n → major 1 with argument −1−n. false `0xF4`, true `0xF5`, null `0xF6`, undefined `0xF7`.
- Text: cells padded with spaces to `width` chars, separated by two spaces, `'\n'` line
  ends; last left-aligned column is not padded (no trailing spaces). Cells longer than
  `width` are truncated to `width − 1` chars plus `~`. Control characters (`char::is_control`) are replaced by `?` (prevents terminal escape injection from attacker-supplied names).

## Invariants

- JSON writer: a misuse error never writes anything; output produced before a successful
  `finish` is always a prefix of valid JSON; after a successful `finish` it is exactly one
  valid JSON value. After an `Error::Write` the writer is *poisoned*: every later call returns `Error::Write`.
- CBOR encoder: each data item is written completely or not at all (`BufferFull` leaves
  the buffer unchanged). Container item counts are tracked; `finish` fails while any
  container is open. Top level may contain several items (CBOR sequence, RFC 8742).
- No panics, no allocation, no recursion. Work is linear in output size.

## Resource limits (estimates)

- `JsonWriter<W, D>`: `size_of::<W>() + D` bytes (1-byte container kinds) + ~16 bytes state.
- `CborEncoder<'a, D>`: slice ref + `8·D` bytes (remaining counts) + ~16 bytes.
- `TableWriter<'c, W, C>`: `size_of::<W>() + C × (2 words + 2 bytes)` (columns keep their titles).
- Stack: no buffers beyond a 9-byte CBOR head and `core::fmt` integer formatting.

## Error model

Single crate `Error` (`Copy`, `Display`, `core::error::Error`, `#[non_exhaustive]`).
`fmt::Error` from the sink maps to `Error::Write`.

## Dependencies / features

None. Features `alloc`/`std` exist for template parity (no API change).
`portable-atomic` not needed.

## Licensing

MIT OR Apache-2.0, independently written from RFC 8259 and RFC 8949 (cited, not copied).

## Threat model

Strings and byte payloads are attacker-influenced (SSIDs, device names). Escaping makes
JSON injection impossible; text sanitisation removes terminal control sequences; bounded
depth prevents stack/state exhaustion. Redaction is the caller's responsibility
(`capture-redaction`); this crate never decides what is sensitive.

## Acceptance cases

1. `{"a":1,"b":[true,null,-5],"c":"x\"y"}` produced by API calls equals the literal.
2. Escapes: `"\u{1}\n\t\\"` → `"\u0001\n\t\\"`; DEL (U+007F) and `é` unescaped.
3. Misuse: key at top level → `KeyOutsideObject`; value in object without key → `ExpectedKey`;
   key after key → `KeyWithoutValue`; `end_array` in object → `UnbalancedEnd`; second top-level value → `AlreadyComplete`; `finish` with open container → `Incomplete`; depth D+1 → `DepthExceeded`; nothing written on misuse.
4. Sink full → `Error::Write`; subsequent calls → `Error::Write`.
5. CBOR RFC 8949 Appendix A vectors: `0`→`00`, `1`→`01`, `10`→`0a`, `23`→`17`, `24`→`1818`,
   `25`→`1819`, `100`→`1864`, `1000`→`1903e8`, `1000000`→`1a000f4240`,
   `1000000000000`→`1b000000e8d4a51000`, `18446744073709551615`→`1bffffffffffffffff`,
   `-1`→`20`, `-10`→`29`, `-100`→`3863`, `-1000`→`3903e7`, `false`→`f4`, `true`→`f5`,
   `null`→`f6`, `undefined`→`f7`, `h''`→`40`, `h'01020304'`→`4401020304`, `""`→`60`,
   `"a"`→`6161`, `"IETF"`→`6449455446`, `[]`→`80`, `[1,2,3]`→`83010203`,
   `[1,[2,3],[4,5]]`→`8301820203820405`, `{}`→`a0`, `{1:2,3:4}`→`a201020304`,
   `{"a":1,"b":[2,3]}`→`a26161016162820203`, 25-element array `[1..25]` → `98190102…181818 19`.
6. CBOR `BufferFull` leaves `len()` unchanged; `finish` with an open array → `Incomplete`.
7. Table: widths, alignment, truncation marker, control-character replacement, column-count mismatch.
8. Properties: arbitrary strings → JSON output parses back with `serde_json` (dev-dependency) to the same string; CBOR u64/i64 head length is minimal and decodes (hand decoder in test) to the same value.

## Validation status

NOT_RUN.
