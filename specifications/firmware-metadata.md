# Specification: embedded-sec-firmware-metadata

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-09 |

## Problem

An authorized assessor (or an on-device integrity self-check) holds the bytes of an
ESP-IDF style application image (`.bin` as written to an app partition) and needs a
read-only, bounded, panic-free answer to: which chip is it built for, which flash
settings does it declare, which memory segments does it load and where, what does its
application descriptor (`esp_app_desc_t`) say (version, project, IDF version,
anti-rollback `secure_version`), is the one-byte checksum consistent and, when present,
does the appended SHA-256 "simple hash" match. Results must be typed findings that a
policy layer can act on, not log lines.

## Non-goals

- No signature verification (secure boot v1/v2 signature blocks are not parsed or
  verified). Belongs to P2 `firmware-verification-adapter`, which must use established
  verification crates.
- No image generation, ELF conversion, flashing, OTA writing or segment loading.
- No second-stage bootloader descriptor (`esp_bootloader_desc_t`) parsing.
- No decryption of flash-encrypted images: input must be plaintext image bytes.
- No custom cryptography: SHA-256 comes from RustCrypto `sha2` (optional feature);
  a hardware SHA engine can be used instead via `check_appended_hash_with`.

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms: `espflash`,
`esp-image`, `esp app image`, `esp32 bin image header`, `esp32 firmware`,
`hash verify firmware no_std`) and by downloading and reading the published crate
sources listed below (read only, not built). Negative search results are not proof of
absence.

| Crate | Version | URL | What it does | What is missing | License (checked in Cargo.toml) |
|---|---|---|---|---|---|
| espflash | 4.7.0 | https://crates.io/crates/espflash | Host flasher; `image_format` builds IDF images from ELF, checksum seed `0xEF` | `std` only (no `#![no_std]`), edition 2024, `rust-version` 1.95; generator, not a parser of supplied `.bin`; no findings | MIT OR Apache-2.0 |
| esp-bootloader-esp-idf | 0.7.0 | https://crates.io/crates/esp-bootloader-esp-idf | Device-side: emits `EspAppDesc`, private image-length walker for partition SHA-256 over flash | Requires esp-hal chip feature and flash access; app-desc is for *embedding* not parsing; no public header/segment parser; coarse `Error::InvalidImage`; `rust-version` 1.100.0 in crates.io metadata | MIT OR Apache-2.0 |
| esptool (Python) | n/a | https://github.com/espressif/esptool | `image_info` command | GPL-2.0 (GitHub API), Python; not used, not copied | GPL-2.0 |
| esp-ota | 0.2.2 | https://crates.io/crates/esp-ota | OTA writes via ESP-IDF; checks only magic byte | std/ESP-IDF; no metadata | MIT OR Apache-2.0 |
| esp-hal-ota | 0.7.2 | https://crates.io/crates/esp-hal-ota | no_std OTA writer for esp-hal | No image metadata parsing found by source grep | MIT |

Gap: no `no_std`, target-neutral, read-only parser of supplied ESP app image bytes with
typed policy findings was found.

## Public API (sketch)

```rust,ignore
pub fn parse_image(bytes: &[u8]) -> Result<ImageInfo<'_>, Error>;
impl<'a> ImageInfo<'a> {
    fn header(&self) -> &ImageHeader;
    fn segments(&self) -> &[SegmentInfo];
    fn segment_data(&self, s: &SegmentInfo) -> Option<&'a [u8]>;
    fn checksum(&self) -> ChecksumCheck;            // stored vs computed
    fn app_descriptor(&self) -> Result<&AppDescriptor<'a>, AppDescError>;
    fn appended_hash(&self) -> Option<&[u8; 32]>;
    fn hashed_region(&self) -> &'a [u8];
    fn image_len(&self) -> usize; fn trailing_len(&self) -> usize;
    fn check_appended_hash_with(&self, computed: &[u8; 32]) -> HashStatus;
    fn unchecked_hash_status(&self) -> HashStatus;
    #[cfg(feature = "sha2")] fn verify_appended_hash(&self) -> HashStatus;
}
pub struct ImagePolicy<'r> { expected_chip, min_secure_version, require_app_desc,
                             require_appended_hash, load_regions: &'r [LoadRegion] }
pub fn assess<F: FnMut(Finding)>(img: &ImageInfo<'_>, p: &ImagePolicy<'_>,
                                 hash: HashStatus, sink: F) -> usize;
pub struct FindingList<const N: usize>;   // optional bounded collector
pub const ESP32S3_LOAD_REGIONS: &[LoadRegion];
```

## Input/output formats

Source: ESP-IDF "App Image Format" guide
(https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/app_image_format.html)
and the Apache-2.0 headers `esp_app_format.h` / `esp_app_desc.h`
(https://github.com/espressif/esp-idf/blob/master/components/bootloader_support/include/esp_app_format.h,
https://github.com/espressif/esp-idf/blob/master/components/esp_app_format/include/esp_app_desc.h).
Checksum/hash procedure: `esp_image_format.c` at
https://github.com/espressif/esp-idf/blob/release/v5.3/components/bootloader_support/src/esp_image_format.c.
Layouts are described in our own words; no code was copied.

- Image header, 24 bytes, little-endian, packed: byte 0 magic `0xE9`; 1 segment count
  (max 16); 2 SPI mode (0 QIO, 1 QOUT, 2 DIO, 3 DOUT, 4 FAST_READ, 5 SLOW_READ);
  3 low nibble SPI speed (0 DIV_2, 1 DIV_3, 2 DIV_4, 0xF DIV_1), high nibble flash size
  (0..7 = 1..128 MB); 4..8 entry address; 8 WP pin (`0xEE` = disabled); 9..12 SPI pin
  drive; 12..14 chip id (ESP32-S3 = 9; full table in `ChipId`); 14 legacy min chip rev;
  15..17 min chip rev full (major*100+minor); 17..19 max chip rev full; 19..23 reserved;
  23 `hash_appended`.
- Segment header, 8 bytes: load address u32, data length u32, then data.
- App descriptor, 256 bytes at the start of the first segment's data (image offset 32):
  magic `0xABCD5432` (u32 LE at 0), secure_version (4), reserved (8..16),
  version[32] (16), project_name[32] (48), time[16] (80), date[16] (96),
  idf_ver[32] (112), app_elf_sha256[32] (144), min/max eFuse block rev full u16
  (176/178), MMU page size log2 (180), SPI flash mode (181), reserved to 256.
- Checksum: after the last segment, zero padding so that the checksum byte is the last
  byte of a 16-byte aligned block. Value = `0xEF` XOR every segment data byte (IDF XORs
  32-bit words seeded with `0xEF` and folds the four bytes; XOR associativity makes this
  identical to the byte-wise fold).
- Appended hash (when `hash_appended != 0`): 32-byte SHA-256 of bytes
  `[0, end_of_checksum_block)` immediately after the checksum block.
- Load regions for ESP32-S3 from `soc.h` (release/v5.3): DROM `0x3C000000..0x3E000000`,
  IROM `0x42000000..0x44000000` (flash mapped, 64 KiB MMU pages), IRAM
  `0x40370000..0x403E0000`, DRAM `0x3FC88000..0x3FD00000`, RTC fast
  `0x600FE000..0x60100000`, RTC slow `0x50000000..0x50002000`. Load addresses below
  `0x10000000` are IDF "not loaded" (padding) segments and are excluded from region and
  overlap checks.

## Invariants

- Parsing never panics; every offset is computed with checked arithmetic and every read
  uses `get`/`first_chunk`.
- Work is O(input length) for parsing plus O(16²) for overlap checks.
- `segments().len() == header().segment_count <= 16`.
- `hashed_region().len() + 32 == image_len()` when a hash is appended, otherwise
  `hashed_region().len() == image_len()`; `image_len() <= bytes.len()`.

## Resource limits

No heap. `ImageInfo` holds 16 `SegmentInfo` (12-16 bytes each) plus a ~120 byte app
descriptor view: roughly 400-450 bytes on 32-bit targets (estimate). `FindingList<N>`:
about `N * 16` bytes (estimate). Stack usage of `verify_appended_hash` is dominated by the
`sha2` state (~110 bytes, estimate).

## Error model

`Error` (structural, stops parsing): `TruncatedHeader`, `InvalidMagic(u8)`,
`TooManySegments(u8)`, `TruncatedSegmentHeader{index}`, `TruncatedSegmentData{index}`,
`TruncatedChecksum`, `TruncatedAppendedHash`, `LengthOverflow`.
`AppDescError`: `NotPresent`, `Truncated`. `TextError`: `NotTerminated`, `NonPrintable`.
Semantic issues are `Finding`s with a `Severity`.

## Dependencies / features

| Feature | Default | Effect |
|---|---|---|
| `sha2` | no | `ImageInfo::verify_appended_hash` via RustCrypto `sha2 = "0.10.9"` (`default-features = false`) |

`sha2` 0.10.x is chosen because 0.11.x requires edition 2024 / Rust 1.85+ (checked in
local source), above this repository's MSRV 1.81.

## Licensing rationale

Independently authored from public Espressif documentation and Apache-2.0 headers
(layout facts only). Package license MIT OR Apache-2.0. `sha2` is MIT OR Apache-2.0.
esptool (GPL-2.0) was not consulted for code.

## Threat model

Input is adversarial (possibly a tampered image). Risks addressed: out-of-bounds reads
(checked slicing), integer overflow (`checked_add`, u64 range math), unbounded loops
(segment count capped at 16), resource exhaustion (no allocation), misleading output
(text fields only exposed when NUL-terminated printable ASCII). `Debug` of `ImageInfo`
does not dump image bytes. A matching checksum or simple hash proves only consistency,
not authenticity: anyone can recompute both. This is stated in docs and findings.

## Synthetic examples

Hand-derived minimal image (one segment, data `01 02 03 04`): 24-byte header, segment
header at 24, data at 32..36, zero padding 36..47, checksum at 47 =
`0xEF ^ 0x01 ^ 0x02 ^ 0x03 ^ 0x04 = 0xEB`; total length 48.

## Acceptance cases

1. Minimal image parses; checksum computed `0xEB` equals stored.
2. Bad magic, 0/23-byte inputs, 17 segments, truncated segment header/data, truncated
   checksum, truncated appended hash return the specific `Error`.
3. 16 segments accepted; `data_len = 0xFFFF_FFFF` returns `TruncatedSegmentData` (no panic).
4. App descriptor fields decode; missing magic yields `AppDescMissing` when required.
5. Chip mismatch, unknown chip id, segment overlap, segment outside regions, mapped
   misalignment, secure_version below policy, checksum mismatch, hash mismatch produce
   the matching findings; a padding segment at address 0 produces none.
6. `FindingList` capacity exhaustion counts dropped findings.
7. Property test: arbitrary bytes never panic in parse + assess.

## Validation status

NOT_RUN.
