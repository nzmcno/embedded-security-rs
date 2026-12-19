# Design

## Problem

Decode, read-only and without allocation, the metadata of an ESP-IDF application image
supplied as bytes, and evaluate it against a caller policy. Full specification:
`../../specifications/firmware-metadata.md`.

## Non-goals

Signature verification (P2 `firmware-verification-adapter`), image generation, ELF
conversion, flashing, OTA, segment loading, decryption, bootloader descriptor parsing.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (published sources downloaded and read, not built):

- `espflash` 4.7.0 (https://crates.io/crates/espflash): std-only, edition 2024,
  `rust-version` 1.95; builds images from ELF, does not parse supplied `.bin` files
  into findings. MIT OR Apache-2.0.
- `esp-bootloader-esp-idf` 0.7.0 (https://crates.io/crates/esp-bootloader-esp-idf):
  `no_std` but tied to esp-hal chip features and flash access; its image walker is
  private and returns a coarse error; its `EspAppDesc` is for embedding a descriptor,
  not parsing one. MIT OR Apache-2.0.
- esptool (https://github.com/espressif/esptool): Python, GPL-2.0; not used.
- `esp-ota` 0.2.2, `esp-hal-ota` 0.7.2: OTA writers, no metadata parsing found.

Negative search results are not proof of absence.

## Public API

- `parse_image(&[u8]) -> Result<ImageInfo<'_>, Error>`
- `ImageInfo`: `header`, `segments`, `segment_data`, `checksum`, `app_descriptor`,
  `appended_hash`, `hashed_region`, `image_len`, `trailing_len`,
  `unchecked_hash_status`, `check_appended_hash_with`, `verify_appended_hash` (`sha2`).
- `ImageHeader::parse`, `AppDescriptor::parse`, `TextField::value` for piecewise use.
- `ImagePolicy` (`new`, `esp32s3`, `with_*` builders), `assess(img, policy, hash, sink)`.
- `Finding` + `Severity`, `FindingList<N>`.
- Code-point enums with `Unknown(_)`: `ChipId`, `SpiMode`, `SpiSpeed`, `FlashSize`.

Design choices:

- **Sink closure** instead of an owned findings vector: the caller chooses storage
  (`FindingList<N>`, a counter, a logger) without allocation.
- **Hash status passed into `assess`**: keeps `assess` independent of the `sha2`
  feature and lets devices use a hardware SHA engine on `hashed_region()`.
- Checksum is always recomputed during parsing (one XOR per data byte, cheap).
- Structural problems are `Error`s; semantic ones are findings so one bad field does not
  hide the rest.

## Input/output formats

See the specification. Summary: 24-byte header (magic 0xE9), up to 16 x (8-byte
segment header + data), zero padding to the end of a 16-byte block whose last byte is the
checksum (0xEF XOR all segment data bytes), optional 32-byte SHA-256 over everything
before it. Descriptor: 256 bytes at offset 32 with magic 0xABCD5432.

## Invariants

- No panics on any input; all reads via `get`/`first_chunk`; checked arithmetic.
- `segments().len() <= 16`; `image_len() <= input.len()`.
- `hashed_region().len() == image_len() - 32` when a hash is appended, else equal.

## Resource limits (estimates)

`ImageInfo` ~400-450 bytes; `FindingList<N>` ~`16 * N` bytes; no heap; bounded loops.

## Error model

`Error` (structural), `AppDescError`, `TextError`, and non-error `Finding`s with
`Severity` (Info < Low < Medium < High). All error enums are `#[non_exhaustive]`, `Copy`,
implement `Display` and `core::error::Error`.

## Dependencies and features

Optional `sha2 = "0.10.9"` (`default-features = false`). The 0.11 line needs Rust
1.88/edition 2024 and is therefore not used with MSRV 1.81. No dependency on other
packages in this repository.

## Threat model

Adversarial images: OOB reads, integer overflow, unbounded loops and misleading text are
addressed (see specification). `Debug` for `ImageInfo` omits image bytes. Checksums and
the simple hash are not authenticity checks.

## Open questions

- ESP-IDF may add chip ids; unknown ids map to `ChipId::Unknown` and produce a Medium
  finding until the table is updated.
- Exact bootloader acceptance of RTC segments on deep-sleep wake is not modelled.
- `max_chip_rev_full` semantics for images from IDF < 5.0 (field reserved/zero) are
  only handled by the generic "min > max" check.
