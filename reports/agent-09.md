# Report agent-09

Capabilities: firmware-metadata (CREATE), partition-inspect (CREATE), artifact-digest (WRAP).
All PORTABLE_NO_STD, status STATIC_REVIEWED, validation NOT_RUN. Nothing was compiled,
run or committed.

## Research (2026-12-19)

- ESP-IDF docs (App Image Format, Partition Tables; ESP32-S3 stable) plus Apache-2.0
  sources read for layout facts: `esp_app_format.h`, `esp_app_desc.h` (master),
  `esp_image_format.c`, `soc/esp32s3/soc.h`, `gen_esp32part.py`, `flash_partitions.c`
  (release/v5.3). Paraphrased; no code copied. esptool (GPL-2.0) not consulted.
- Published crate sources downloaded and read (not built): espflash 4.7.0 (std, MSRV
  1.95), esp-bootloader-esp-idf 0.7.0 (no_std, esp-hal bound, private image walker),
  esp-idf-part 0.7.0 (std, MSRV 1.85), esp-partition-table 0.1.3 (no_std, rejects
  types 0x02/0x03 and unknown subtypes, unsafe label decode, no table analysis),
  esp-ota 0.2.2, esp-hal-ota 0.7.2.
- RustCrypto: sha2 0.11/digest 0.11/md-5 0.11/sha1 0.11 need Rust 1.85-1.88 (local
  Cargo.toml) -> 0.10 line used (sha2 0.10.9, md-5 0.10.6, sha1 0.10.6, digest 0.10.7),
  consistent with the coordinator MSRV rule. subtle "2.5" (API checked in 2.6.1).

## Static self-review findings (all files re-read)

Fixed:
1. Intra-doc links `[`assess`]`/`[`crate::assess`]` were ambiguous (module and fn share
   the name) -> `assess()`; same for `inspect()`.
2. Doc link to feature-gated `verify_appended_hash`/`verify_md5` from always-compiled
   docs -> plain code spans.
3. `ImagePolicy::esp32s3` moved to an `impl ImagePolicy<'static>` block (unused generic
   lifetime on the original).
4. Unit test assumed a 64-bit host for `u32::MAX` segment length -> accepts
   `LengthOverflow` too.
5. Example built `[(u32, &[u8]); 2]` from `&Vec`/temporary array -> explicit slices.
6. partition table match used a path pattern; now imports `ENTRY_MAGIC` (avoids the
   accidental-binding pitfall).
7. A malformed `alignment` integration test (placeholder chain) was rewritten.
8. KAT test array literal mixing `&[u8]` and `&[u8; N]` -> explicitly typed.
9. subtle BSD-3-Clause copyright lines corrected from the local LICENSE file.

Checked and believed correct (not compiler-verified): MSRV-sensitive APIs (`first_chunk`
1.77, let-else, `core::error::Error` 1.81, no `is_none_or`, no `as_chunks`,
no `is_multiple_of`); const fns only use const-stable operations; `[None; N]` on Copy
`Option<Finding>`; no `Default` derives on large arrays; all public items documented;
no `unwrap`/`expect`/unchecked indexing on input-derived offsets in library code
(constant indices on fixed-size arrays only).

## Unresolved issues / assumptions

- `md-5 0.10.6` and `sha1 0.10.6` sources were not available locally; API verified on
  docs.rs and crates.io metadata plus the shared `digest 0.10.7` trait.
- `ESP32S3_LOAD_REGIONS` is advisory (SoC map, not full bootloader logic).
- Mapped-segment alignment assumes a 64 KiB aligned partition offset.
- Checksum equivalence (byte XOR vs IDF word XOR) relies on IDF's 4-byte segment length
  rule; unaligned lengths are reported as a High finding.
- Overlap with P1 `evidence-manifest` (exists in crates/): `ArtifactId`/`Manifest` here are
  small and may move there.
- proptest MSRV (1.88) only affects host dev builds.
