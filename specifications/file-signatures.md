# Specification: embedded-sec-file-signatures

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (code authored afterwards, see `tasks/file-signatures.md`) |
| Validation | NOT_RUN |
| Owner | agent-14 |

## Problem

Offline artifact triage (firmware bundles, files pulled from authorized
devices, captured transfers) needs a bounded, heap-free "what format do the
leading bytes claim to be?" answer with an explicit confidence level, support
for embedded-specific formats (ESP app images, UF2, Intel HEX, pcap/pcapng,
CBOR) and caller-supplied rules, returning **Unknown** instead of guessing.

## Non-goals

- Full libmagic compatibility; MIME databases; text/charset detection.
- Validating whole files (only leading bytes up to a limit are inspected).
- Container introspection (ZIP members, OOXML, JAR/APK distinction).
- Any use of libmagic's `magic` database or freedesktop shared-mime-info data:
  this table is written independently from the format specifications cited
  per entry.

## Evidence of gap

Checked 2026-12-19 via the crates.io API and docs.rs source views. Negative
search results are not proof of absence.

| Crate | Version | URL | License | no_std | What it does | Missing |
|---|---|---|---|---|---|---|
| `infer` | 0.22.0 | https://crates.io/crates/infer | MIT | yes (`cfg_attr(not(feature = "std"), no_std)`) | ~100 matchers as Rust functions, `Option<Type>` with MIME/extension | no confidence levels; custom matchers (`Infer::add`) need `alloc`; no pcap/pcapng/UF2/Intel HEX/ESP image/CBOR; `is_exe` checks only `MZ` (`buf[0] == 0x4D && buf[1] == 0x5A`), no PE signature at `e_lfanew`; no inspection limit; no "all matches" listing |
| `file-format` | 0.29.0 | https://crates.io/crates/file-format | MIT/Apache-2.0 | no (`use std::...` in `lib.rs`), MSRV 1.85 | large format database, readers | `no_std`, MSRV |
| `tree_magic_mini` | 3.2.2 | https://crates.io/crates/tree_magic_mini | MIT (code) + GPL data (`with-gpl-data`) | no (`std::fs`, `LazyLock`) | shared-mime-info based detection | `no_std`; data licensing |

Queries/inspection: crates named in the brief; `infer` `src/map.rs` and
`src/matchers/app.rs` inspected on docs.rs.

Decision: **CREATE**. Wrapping `infer` would still require re-implementing
confidence, rule tables without `alloc`, the inspection bound and all the
embedded formats; the overlap (≈20 fixed signatures) is small and better
expressed as a cited data table.

## Public API (sketch)

```rust,ignore
pub enum Confidence { Low, Medium, High }            // Ord
pub enum Format { Png, Gif, Jpeg, Pdf, Zip, Gzip, SevenZip, Xz, Zstd, Elf, MachO,
                  Pe, MzExecutable, Pcap, PcapNg, Sqlite3, Uf2, EspAppImage,
                  IntelHex, CborSelfDescribed, Custom(u16) } // non_exhaustive
pub struct Pattern<'a>;  // offset, bytes, optional mask (const fn constructors)
pub struct Rule<'a>;     // format, confidence, &[Pattern] (all must match), optional fn(&[u8]) -> bool
pub static BUILTIN_RULES: &[Rule<'static>];
pub const DEFAULT_MAX_INSPECT: usize = 1024;
pub enum Identification { Identified(Match), Unknown }
pub struct Match { format, confidence, source: RuleSource, index }
pub struct Identifier<'r>;   // builder: with_rules, without_builtin, with_max_inspect
impl Identifier<'_> { fn identify(&self, data) -> Identification; fn matches(&self, data) -> Matches; } // lazy iterator, no buffer
pub fn identify(data: &[u8]) -> Identification;
pub fn validate_rules(rules: &[Rule], max_inspect: usize) -> Result<(), Error>;
```

## Matching semantics

- Only `data[..min(len, max_inspect)]` is visible to patterns and validators.
- A rule matches when it has at least one pattern, every pattern matches
  (`(byte & mask) == (expected & mask)` at `offset + i`, mask = all ones when
  absent) and its validator (if any) returns true.
- Best match = highest confidence; ties go to the first rule evaluated
  (caller rules before built-ins, then table order). No match → `Unknown`.

## Built-in table and sources (cited, not copied)

| Format | Bytes / check | Confidence | Source |
|---|---|---|---|
| PNG | `89 50 4E 47 0D 0A 1A 0A` @0 | High | W3C PNG Specification (3rd ed.) §5.2 "PNG signature" |
| GIF | `GIF87a` / `GIF89a` @0 | High | GIF89a specification §17 "Header" |
| JPEG | `FF D8 FF` @0 (SOI + next marker prefix) | Medium | ITU-T T.81 Annex B (B.1.1.3 markers, SOI = X'FFD8') |
| PDF | `%PDF-` @0 | Medium | ISO 32000-1:2008 §7.5.2 "File header" (via Adobe's public PDF 1.7 reference) |
| ZIP | `50 4B 03 04` @0 | Medium | PKWARE APPNOTE.TXT §4.3.7 local file header signature 0x04034b50 |
| ZIP (empty) | `50 4B 05 06` @0 | Low | APPNOTE.TXT §4.3.16 end of central directory signature 0x06054b50 |
| GZIP | `1F 8B 08` @0, FLG & 0xE0 == 0 @3 | Medium | RFC 1952 §2.3.1 (ID1, ID2, CM = 8, reserved FLG bits zero) |
| 7z | `37 7A BC AF 27 1C` @0 | High | 7-Zip `7zFormat.txt` (LZMA SDK, public domain) "SignatureHeader" |
| xz | `FD 37 7A 58 5A 00` @0 | High | The .xz File Format 1.x §2.1.1.1 "Header Magic Bytes" |
| Zstandard | `28 B5 2F FD` @0 | Medium | RFC 8878 §3.1.1 Magic_Number 0xFD2FB528 (little-endian) |
| ELF | `7F 45 4C 46` @0 + EI_CLASS∈{1,2}, EI_DATA∈{1,2}, EI_VERSION=1 | High | System V ABI gABI, "ELF Identification" (e_ident) |
| Mach-O | `FE ED FA CE`, `FE ED FA CF`, `CE FA ED FE`, `CF FA ED FE` @0 | Medium | Apple Mach-O File Format Reference: MH_MAGIC 0xfeedface, MH_MAGIC_64 0xfeedfacf (either byte order). Fat `CA FE BA BE` deliberately omitted (collides with Java class files). |
| PE | `MZ` @0 + `PE\0\0` at u32-LE `e_lfanew` (@0x3C), bounds-checked | High | Microsoft "PE Format" docs: "MS-DOS Stub (Image Only)", "Signature (Image Only)" |
| MZ executable | `MZ` @0 | Low | same; DOS header magic only |
| pcap | `A1 B2 C3 D4`, `D4 C3 B2 A1`, `A1 B2 3C 4D`, `4D 3C B2 A1` @0 | Medium | IETF draft-ietf-opsawg-pcap, "File Header" magic (µs / ns, both byte orders) |
| pcapng | `0A 0D 0D 0A` @0 + byte-order magic `4D 3C 2B 1A` or `1A 2B 3C 4D` @8 | High | IETF draft-ietf-opsawg-pcapng §4.1 "Section Header Block" |
| SQLite 3 | `SQLite format 3\0` @0 | High | https://www.sqlite.org/fileformat.html §1.3.1 "Magic Header String" |
| UF2 | `55 46 32 0A` @0, `57 51 5D 9E` @4, `30 6F B1 0A` @508 | High | https://github.com/microsoft/uf2 README (magicStart0/1, magicEnd; LE u32) |
| ESP app image | `E9` @0 + segment_count 1..=16 @1, spi_mode ≤ 5 @2, hash_appended ≤ 1 @23 | Low | ESP-IDF "App Image Format"; `esp_app_format.h` (`ESP_IMAGE_HEADER_MAGIC` 0xE9, `ESP_IMAGE_MAX_SEGMENTS` 16, 24-byte packed header) |
| Intel HEX | `:` @0 + 8 hex digits, record type `00`..`05` | Low | Intel "Hexadecimal Object File Format Specification" Rev. A (1988) |
| CBOR | `D9 D9 F7` @0 | Medium | RFC 8949 §3.4.6 "Self-Described CBOR" (tag 55799) |

Confidence policy: High = ≥ 6 distinctive bytes or a structural cross-check;
Medium = 3–5 distinctive bytes; Low = 1–2 bytes or a textual heuristic. The
levels are qualitative and not probabilities.

## Invariants

- No panics; no reads beyond `min(data.len(), max_inspect)`; all offset
  arithmetic checked (`checked_add`, `get`).
- Result for `data` equals the result for `data[..max_inspect]` (bounded
  inspection property, proptest).
- Work ≤ Σ over rules of pattern lengths + validator cost (each built-in
  validator reads ≤ 24 bytes, PE reads 4 + 4).

## Resource limits

No allocation. `Identifier` is three words; `Match` ~24 bytes. Built-in table
lives in flash/rodata (~20 rules, a few hundred bytes estimated).

## Error model

`identify` never fails (returns `Unknown`). `validate_rules` returns `Error`:
`NoPatterns { rule }`, `EmptyPattern { rule }`, `MaskLengthMismatch { rule }`,
`PatternBeyondLimit { rule }`.

## Dependencies / features

None at runtime. Dev: `proptest`. Fuzz: `libfuzzer-sys` (fuzz crate only).

## Licensing rationale

Magic numbers are facts taken from public specifications; table and code are
independently written. No libmagic / shared-mime-info data used. MIT OR Apache-2.0.

## Threat model

Adversaries control the bytes and can make any file claim any format (polyglots).
The result is a *claim*, not a verified format; downstream parsers must still
validate. Caller validators run inside the bounded window and are trusted code.

## Synthetic examples / acceptance cases

Each built-in rule gets a synthetic minimal header test; truncated signatures
→ Unknown; PE with `e_lfanew` out of bounds/out of limit → MzExecutable (Low);
ESP byte with invalid segment count → Unknown; caller rule overrides on tie;
`max_inspect` cuts UF2 end magic → Unknown; `matches` lists PE and MZ;
`validate_rules` errors.

## Validation status

NOT_RUN.
