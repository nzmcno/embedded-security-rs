# Specification: embedded-sec-partition-inspect

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-09 |

## Problem

Assessors and on-device self-checks need to validate a supplied ESP-IDF binary
partition table (the 0xC00-byte region normally at flash offset 0x8000) and report
configuration problems as typed findings: overlapping or misaligned partitions,
partitions beyond the flash size, duplicate or malformed labels, OTA layouts without
`otadata`, multiple factory apps, MD5 checksum problems, partitions overlapping the
bootloader / partition-table region. Unknown and custom type/subtype codes must be
preserved, not rejected.

## Non-goals

- No CSV parsing or table generation/writing; no flash access (caller supplies bytes).
- No reading of partition contents (NVS, otadata, file systems).
- No signature verification of signed partition tables.
- MD5 is used only because the format defines it; it is an integrity check, not a
  security control, and is computed with RustCrypto `md-5` (optional), never hand-written.

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms:
`esp-idf-part`, `esp partition`, `partition table esp32`) and by reading downloaded
published sources (not built). Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License (Cargo.toml) |
|---|---|---|---|---|---|
| esp-idf-part | 0.7.0 | https://crates.io/crates/esp-idf-part | CSV/binary parse + generate, mirrors `gen_esp32part.py` | Not `no_std` (uses `Vec`/`String`, `thiserror`, `strum`, `serde` unconditionally), edition 2024, `rust-version` 1.85 | MIT OR Apache-2.0 |
| esp-partition-table | 0.1.3 | https://crates.io/crates/esp-partition-table | `no_std` reader/writer with `embedded-storage` | Rejects types 0x02/0x03 (bootloader, partition_table) and unknown subtypes with errors; label via `unsafe` `from_utf8_unchecked`; no table-level analysis (overlap, flash size, duplicate labels, otadata); last release 2025-02-04; uses non-RustCrypto `md5` 0.7 | MIT OR Apache-2.0 |
| esp-bootloader-esp-idf | 0.7.0 | https://crates.io/crates/esp-bootloader-esp-idf | Device-side partition table reader with MD5 validation | Requires esp-hal chip feature; coarse `Error::Invalid`; no policy findings; uses `<[T]>::as_chunks` (Rust 1.88) | MIT OR Apache-2.0 |
| esp-nvs-partition-tool | 0.2.3 | https://crates.io/crates/esp-nvs-partition-tool | NVS partition *content* tool | Different scope | not checked |

Decision CREATE: the analysis/policy layer is missing everywhere; the only `no_std`
parser rejects valid modern types, so wrapping it would lose data. A ~150-line
independent entry decoder from the public format keeps the package dependency-free.

## Public API (sketch)

```rust,ignore
pub fn parse_table(bytes: &[u8]) -> Result<PartitionTable<'_>, Error>;
impl<'a> PartitionTable<'a> {
    fn entries(&self) -> Entries<'a>;           // lazy, yields PartitionEntry
    fn len(&self) -> usize; fn is_empty(&self) -> bool;
    fn md5_stored(&self) -> Option<&[u8; 16]>;
    fn md5_covered_bytes(&self) -> Option<&'a [u8]>;
    fn check_md5_with(&self, computed: &[u8; 16]) -> Md5Status;
    fn unchecked_md5_status(&self) -> Md5Status;
    #[cfg(feature = "md5")] fn verify_md5(&self) -> Md5Status;
}
pub struct PartitionEntry { slot, ptype: PartitionType, subtype: Subtype, offset, size, label: Label, flags }
pub struct InspectPolicy { flash_size: Option<u32>, table_offset: u32, require_md5: bool }
pub fn inspect<F: FnMut(Finding)>(t: &PartitionTable<'_>, p: &InspectPolicy, md5: Md5Status, sink: F) -> usize;
pub struct FindingList<const N: usize>;
```

## Input/output formats

Sources: ESP-IDF Partition Tables guide
(https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-guides/partition-tables.html),
Apache-2.0 `gen_esp32part.py` and `flash_partitions.c` at release/v5.3
(https://github.com/espressif/esp-idf/blob/release/v5.3/components/partition_table/gen_esp32part.py,
https://github.com/espressif/esp-idf/blob/release/v5.3/components/bootloader_support/src/flash_partitions.c).
Facts paraphrased; no code copied.

- Table region: at most 0xC00 bytes (96 slots of 32 bytes, at most 95 entries plus MD5),
  inside a 0x1000 sector at default offset 0x8000.
- Entry (32 bytes, LE): magic u16 `0x50AA` (bytes `AA 50`), type u8, subtype u8,
  offset u32, size u32, label 16 bytes (NUL padded; 16 chars without NUL is legal),
  flags u32 (bit 0 encrypted, bit 1 readonly).
- MD5 slot: magic `0xEBEB`, bytes 2..16 `0xFF`, bytes 16..32 = MD5 over all preceding
  slots. At most one; a second is an error in the IDF bootloader.
- End marker: first four bytes `FF FF FF FF` (magic, type, subtype all 0xFF).
- Types: 0x00 app, 0x01 data, 0x02 bootloader, 0x03 partition_table, 0x40..0xFE custom.
  App subtypes: factory 0x00, ota_0..ota_15 0x10..0x1F, test 0x20. Data: ota 0x00,
  phy 0x01, nvs 0x02, coredump 0x03, nvs_keys 0x04, efuse 0x05, undefined 0x06,
  esphttpd 0x80, fat 0x81, spiffs 0x82, littlefs 0x83. Bootloader: primary 0, ota 1,
  recovery 2. Partition table: primary 0, ota 1.
- Rules: app offsets 64 KiB aligned, other offsets 4 KiB; app sizes 4 KiB aligned
  (no-secure-boot case); otadata unique and 0x2000 bytes; readonly not allowed on
  data/ota and data/coredump; partitions must start at or after `table_offset + 0x1000`;
  nvs_keys (and app, otadata, bootloader, partition_table) are encrypted whenever flash
  encryption is enabled regardless of the flag.

## Invariants

- No panics; every slot read uses `chunks_exact` + `first_chunk`; range math in u64.
- At most 96 slots examined; pairwise checks are at most 95*94/2 comparisons.
- Unknown codes round-trip: `PartitionType::from_raw(x).to_raw() == x`,
  `Subtype::from_raw(t, s).to_raw() == s`.

## Resource limits

No heap. `PartitionTable` is a borrowed view (~48 bytes, estimate). `PartitionEntry` is
~36 bytes. `FindingList<N>` ~ `N * 16` bytes (estimate). Inspection is O(n²), n <= 95.

## Error model

`Error`: `InvalidMagic{slot, magic}`, `DuplicateMd5{slot}`, `MissingTerminator`,
`Truncated`. Everything else is a `Finding` with `Severity`.

## Dependencies / features

| Feature | Default | Effect |
|---|---|---|
| `md5` | no | `PartitionTable::verify_md5` using RustCrypto `md-5 = "0.10.6"` (`default-features = false`) |

`md-5` 0.10.6 (digest 0.10.7) chosen over 0.11.x because 0.11 needs Rust 1.85
(edition 2024), above MSRV 1.81. API (`md5::{Md5, Digest}`, `Md5::new`, `update`,
`finalize`) verified on https://docs.rs/md-5/0.10.6/md5/ and against the `digest`
0.10.7 `Digest` trait in local source.

## Licensing rationale

Independent implementation from public docs and Apache-2.0 sources (facts only);
MIT OR Apache-2.0. `md-5` is MIT OR Apache-2.0.

## Threat model

Supplied table may be corrupted or crafted. Addressed: OOB reads, u32 overflow of
`offset + size` (u64 math), unbounded loops (96-slot cap), label text injection (labels
only exposed as `&str` when printable ASCII). MD5 match proves accidental-corruption
consistency only, not authenticity.

## Synthetic examples

ESP-IDF documented "single factory app" layout: nvs (data/nvs) 0x9000+0x6000,
phy_init (data/phy) 0xF000+0x1000, factory (app/factory) 0x10000+0x100000. Tests build
it byte by byte; MD5 for fixtures is computed at test time with `md-5`, never hard-coded.

## Acceptance cases

1. Default table parses with 3 entries, no findings with a 4 MiB flash size and MD5 OK.
2. Invalid magic, duplicate MD5, missing terminator, short input return errors.
3. Overlap, misaligned app (0x11000), app size not 4K aligned, exceeds flash, duplicate
   label, invalid/16-char labels, ota_0 without otadata, two otadata, otadata size,
   two factory, duplicate ota slot, no app, nvs_keys unflagged (Info), readonly on
   otadata, unknown flags/type/subtype, below 0x9000, MD5 mismatch/missing/unchecked,
   entries after MD5 produce the matching findings.
4. Custom type 0x40 accepted without UnknownType finding.
5. Property test: arbitrary bytes never panic.

## Validation status

NOT_RUN.
