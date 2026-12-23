# Specification: embedded-sec-nvs-inspect

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-24 |

## Problem

Assessors need to look at a **supplied** dump of an ESP-IDF NVS (Non-Volatile Storage)
partition and answer: is it structurally sound, which namespaces and keys exist (with
types and sizes), are there integrity problems (CRC, span, orphan blob chunks,
duplicates), and is the partition stored in plaintext? A plaintext NVS commonly holds
Wi-Fi passphrases (`nvs.net80211` namespace) and application secrets. The analysis must
never disclose item values: only type, size and chunk counts. Key names are metadata
and may be shown, but can themselves be sensitive, so a redaction option is offered.

## Non-goals

- No value extraction, no decoding of strings/blobs/integers, no export of payload bytes.
- No decryption of NVS encryption (XTS-AES) or flash encryption, no key handling beyond
  a "does the `nvs_keys` partition hold plaintext key material" posture check that
  never copies or returns the keys.
- No writing, repair, compaction or CSV generation; no flash access (caller supplies bytes).
- No support for non-4096-byte sectors.

## Evidence of gap

Checked 2026-12-19. Queries on `https://crates.io/api/v1/crates?q=<terms>`: `nvs`,
`esp nvs`, `nvs partition`, `esp-idf nvs`, `nvs parser`, `esp32 nvs`. Sources read on
GitHub (raw files, not built). Negative search results are not proof of absence.

| Crate / tool | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| esp-nvs | 0.6.3 | https://crates.io/crates/esp-nvs, https://github.com/lhemala/esp-nvs | Bare-metal read/write NVS driver over `embedded-storage` | edition 2024 (MSRV >= 1.85, above our 1.81 floor); `extern crate alloc`; README states `unsafe` transmutes to packed structs; opening a partition mutates it (blob migration); value-returning API; no audit findings, no posture or sensitive-key reporting | MIT OR Apache-2.0 (Cargo.toml) |
| esp-nvs-partition-tool | 0.2.3 | https://crates.io/crates/esp-nvs-partition-tool | CSV <-> binary NVS generator/parser | std only (csv, serde, clap), `rust-version = "1.87"`, dumps values | MIT OR Apache-2.0 (crates.io) |
| ESP-IDF `nvs_partition_tool` (`nvs_tool.py`, `nvs_check.py`, `nvs_parser.py`) | v6.1.1 | https://github.com/espressif/esp-idf/tree/v6.1.1/components/nvs_flash/nvs_partition_tool | Host Python integrity checker / dumper | Host-only Python; prints values; not embeddable | Apache-2.0 (SPDX header) |
| esp-idf-svc NVS wrappers | — | https://crates.io/crates/esp-idf-svc | Bindings to the C NVS library | Needs ESP-IDF; operates on live flash, not supplied bytes | MIT OR Apache-2.0 |
| hisi-nvs | 0.1.0-alpha.3 | https://crates.io/crates/hisi-nvs | HiSilicon KV store | Different format | not checked |

Decision **CREATE**: no `no_std`, MSRV-1.81, `unsafe`-free, read-only auditor over
supplied bytes that withholds values exists. The format is small and fully documented.

## Format facts (cited, paraphrased; no code copied)

Sources: ESP-IDF Programming Guide "Non-Volatile Storage Library", section Internals
(ESP32-S3, stable = v6.1.1):
https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/storage/nvs_flash.html ;
"NVS Encryption":
https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/storage/nvs_encryption.html ;
Apache-2.0 sources at tag v6.1.1: `components/nvs_flash/private_include/nvs_constants.h`,
`src/nvs_page.hpp`, `src/nvs_page.cpp`, `src/nvs_types.hpp`, `src/nvs_types.cpp`,
`src/compressed_enum_table.hpp`, `include/nvs.h`, `include/nvs_handle.hpp`,
`src/nvs_api.cpp`, `components/esp_rom/include/esp_rom_crc.h`,
`nvs_partition_tool/nvs_parser.py`, `nvs_partition_tool/nvs_check.py`;
`components/esp_wifi/test_apps/wifi_nvs_config/nvs_data.csv` (key names only).

- Page = 4096 bytes: header (32) + entry state bitmap (32) + 126 entries x 32.
- Header: state u32 LE @0, sequence u32 LE @4, version u8 @8, 19 reserved bytes (0xFF)
  @9, CRC32 u32 LE @28 over bytes 4..28.
- Page states: 0xFFFFFFFF uninitialized, 0xFFFFFFFE active, 0xFFFFFFFC full,
  0xFFFFFFF8 freeing, 0xFFFFFFF0 corrupt, 0 invalid.
- Version: 0xFF = format 1, 0xFE = format 2 (current); ESP-IDF refuses to mount when a page
  with a valid header CRC has a version below 0xFE (`ESP_ERR_NVS_NEW_VERSION_FOUND`). The
  check comes before the page state is examined (v6.1.1 `nvs_page.cpp` lines 70-77, then
  79-92; `nvs_pagemanager.cpp` lines 26-30), so it also applies to corrupt and undefined
  states, but not to uninitialized pages.
- Uninitialized page: ESP-IDF checks that the whole sector is 0xFF; otherwise it is
  treated as corrupt.
- Bitmap: 2 bits per entry, entry i at byte 32 + i/4, bit shift (i % 4) * 2
  (32-bit little-endian words of 16 entries). 0b11 empty, 0b10 written, 0b00 erased,
  0b01 illegal.
- Entry: ns u8 @0, type u8 @1, span u8 @2, chunkIndex u8 @3, CRC32 u32 LE @4, key[16]
  @8 (NUL-terminated, at most 15 chars), data[8] @24. Entry CRC covers bytes 0..4 and
  8..32.
- Data: primitives inline (padded with 0xFF); variable length (string, blob data, legacy
  blob): size u16 @24, reserved u16, data CRC32 u32 @28 over `size` payload bytes in the
  following span-1 entries; blob index: total size u32 @24, chunk count u8 @28,
  chunk start u8 @29 (0x00 or 0x80 version offset).
- Types: u8 0x01, i8 0x11, u16 0x02, i16 0x12, u32 0x04, i32 0x14, u64 0x08, i64 0x18,
  float 0x24, double 0x28 (both first released in v6.1; absent up to v6.0.3 and v5.5.7),
  str 0x21, legacy blob 0x41, blob data 0x42, blob index 0x48.
- Header consistency (`Item::checkHeaderConsistency`): CRC; primitives and blob index
  span == 1; blob index chunkIndex == 0xFF and size <= 127*125*32; blob data chunkIndex
  != 0xFF; variable size <= (126 - index - 1) * 32; span <= 126 - index;
  span == ceil(size/32) + 1. ESP-IDF erases an inconsistent entry alone (span ignored) and
  reads the next entry as a header (`nvs_page.cpp` lines 480-493, 767-774, 847-854).
- Half-written entries: on active pages only, from the first empty entry on, ESP-IDF reads
  the first word of each entry, marks the entry erased if that word is not 0xFFFFFFFF, and
  stops at the first one that is (`nvs_page.cpp` lines 674-728). The crate's
  `EmptyEntryNotErased` is stricter: all bytes of every empty entry on every page it reads.
- Namespaces: entries in namespace 0 of type u8 map a namespace name (key) to its index
  (value).
- **CRC variant**: `esp_rom_crc32_le(crc, buf, len)` inverts the seed on entry and the
  result on exit (`esp_rom_crc.h`); NVS calls it with seed 0xFFFFFFFF, so the register
  starts at 0 and the output is inverted (reflected polynomial 0xEDB88320). The host
  tool agrees: `zlib.crc32(data, 0xFFFFFFFF)`. This is **not** plain CRC-32/ISO-HDLC
  (which is `esp_rom_crc32_le(0, ...)`). The crate exposes `crc32_le(seed, data)` with
  the ROM semantics: `crc32_le(0, b"123456789") == 0xCBF43926` (published ISO-HDLC check
  value) and `nvs_crc32(x) == crc32_le(0xFFFFFFFF, x)`.
- Encryption: NVS encryption encrypts each 32-byte entry with XTS-AES (entry = sector,
  relative address = tweak); page header and bitmap stay plaintext. So on an encrypted
  NVS the headers verify but entry CRCs do not. Flash encryption of a raw dump also
  encrypts headers, so no page verifies. The `nvs_keys` partition holds XTS key (32),
  tweak key (32), CRC32 (4) = `esp_rom_crc32_le(0xFFFFFFFF, keys, 64)`; all-0xFF means
  uninitialized.
- Wi-Fi driver keys in namespace `nvs.net80211` (from the ESP-IDF v6.1.1 test CSV):
  `sta.ssid`, `sta.pswd`, `ap.ssid`, `ap.passwd`, `ap.authmode`.

## Public API (sketch)

```rust,ignore
pub fn crc32_le(seed: u32, data: &[u8]) -> u32;          // ROM semantics
pub fn nvs_crc32(data: &[u8]) -> u32;                     // seed 0xFFFFFFFF
pub fn parse_partition(bytes: &[u8]) -> Result<Partition<'_>, Error>;
impl<'a> Partition<'a> { fn page_count(&self) -> usize; fn page(&self, i: usize) -> Option<Page<'a>>; fn pages(&self) -> Pages<'a>; }
impl<'a> Page<'a> { fn new(bytes: &'a [u8], index: u32) -> Result<Self, Error>; fn header(&self) -> PageHeader;
                    fn holds_items(&self) -> bool; fn is_erased(&self) -> bool;
                    fn entry_state(&self, i: usize) -> Option<EntryState>; fn entries(&self) -> Entries<'a>; }
pub enum EntryRecord { Empty{location}, Erased{location}, Illegal{location}, Unverified{location}, Withheld{location}, Item(Item) }
impl Item { location, namespace, item_type, span, chunk_index, key: KeyName, key_issue, shape: ValueShape,
            issue: Option<HeaderIssue>, is_consistent, namespace_definition }
pub enum ValueShape { Primitive{width}, Variable{size, data_crc_ok}, BlobIndex{total_size, chunk_count, chunk_start}, Unknown }
pub fn assess<F: FnMut(Finding)>(p: &Partition<'_>, policy: &AuditPolicy<'_>, scratch: &mut [ItemRef], sink: F) -> AuditReport;
pub fn summarize<const N: usize>(p: &Partition<'_>, max_pages: usize) -> Summary<N>;
pub fn assess_key_partition(bytes: &[u8]) -> Result<KeyPartitionState, Error>;
pub struct FindingList<const N: usize>; pub enum KeyRedaction { Full, LengthOnly, Hidden }
```

## Input/output formats

Input: borrowed `&[u8]`, length a non-zero multiple of 4096. Output: borrowed page
views, `Copy` metadata structs, typed findings delivered to a caller closure,
fixed-capacity `Summary<N>` and `FindingList<N>`.

## Invariants

- No item value is stored in any public type. The only value ever decoded is the u8
  namespace index of a namespace-table entry (metadata). Data CRCs are verified
  internally and only a boolean is exposed (a CRC of a short secret would allow
  offline guessing).
- Nothing derived from a written entry whose header CRC fails is exposed (`Unverified`
  carries only the location).
- Written entries claimed by a CRC-valid but inconsistent header are not decoded. They are
  yielded as `Withheld` (location only) and counted in `EntriesWithheld { location,
  withheld }`, `AuditReport::withheld_entries` and `Summary::withheld_entries`. The claim
  is the larger of the span field and the span implied by the size field, clamped to the
  page; a withheld entry that itself verifies extends the run by its own claim.
- Known limit: a value whose header is lost (CRC failure or marked erased) cannot be
  recognised. Its entries are examined as headers, and one that passes the 32-bit item CRC
  is reported as an item.
- Iteration over entries is bounded by 126 per page; stepping uses the span only for
  consistent headers. After a withheld run it resumes at an entry ESP-IDF's walk also
  visits.
- `UnknownVersion` is reported independently of the page state.
- No panics, no recursion, no allocation; checked/saturating arithmetic.

## Resource limits

- `assess`: `AuditPolicy::max_pages` (default 64 = 256 KiB) bounds the pages examined;
  caller scratch `&mut [ItemRef]` (8 bytes each, estimate) bounds cross-item checks;
  cross checks are O(n^2) over recorded items. Findings beyond the scratch are reported
  as `AnalysisIncomplete`.
- `Summary<N>`: ~`48 * N` bytes (estimate). Stack use of `assess` < 1 KiB (estimate).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`): `Empty`, `NotPageAligned { len }`,
`PageLength { len }`, `TooManyPages`, `Truncated { needed, available }`.
Structural problems inside pages are findings, not errors.

## Dependencies / features

None at runtime. Dev: `proptest` 1. Fuzz: `libfuzzer-sys` 0.4. No features.

## Licensing rationale

MIT OR Apache-2.0, written independently from Espressif's public documentation and
Apache-2.0 headers/sources (facts only, cited). No GPL material consulted.

## Threat model

Input is adversarial (dumps from untrusted devices): every offset is bounds-checked,
spans are validated before use, work is bounded. Output may reach reports: values are
never included, key names can be redacted (`KeyRedaction`), sizes may reveal value
lengths (documented). Findings describe posture, not exploitation.

## Synthetic examples

Test builders construct pages with documented layouts: a namespace `app` with a u32,
a string and a one-chunk blob; a Wi-Fi namespace `nvs.net80211` with a zero-filled
synthetic `sta.pswd` blob; ciphertext-like entries with deliberately wrong CRCs.

## Acceptance cases

- `crc32_le(0, "123456789") == 0xCBF43926`; `nvs_crc32(&[]) == 0xFFFFFFFF`;
  `nvs_crc32(&[0; n]) == 0xFFFFFFFF`.
- Bitmap byte for entries 0,1 written and 2,3 empty is 0xFA.
- Clean fixture yields exactly one finding: `PlaintextEntries { verified: 5 }`.
- Encrypted-like fixture yields `EntriesUnverifiable`, no per-entry CRC findings.
- Each finding variant is produced by a dedicated fixture.
- Debug/Display never contain synthetic secret markers.
- An inconsistent header with span 3 followed by a data entry that passes the item CRC
  yields `EntriesWithheld { withheld: 2 }` (both written entries of the claim), and no
  byte of the data entry appears in any output under any redaction.
- A page with version 0xFD yields `UnknownVersion` in every state except uninitialized.
- Lengths 0..=8193 parse without panic; only non-zero multiples of 4096 succeed.

## Validation status

NOT_RUN.
