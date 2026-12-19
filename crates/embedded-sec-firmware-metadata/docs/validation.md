# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps --all-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features sha2 --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_image
cd fuzz && cargo +nightly fuzz run parse_image -- -max_total_time=600
```

Also check MSRV with `cargo +1.81 check --all-features`.

## Hardware validation plan

1. Build a real ESP32-S3 IDF application, read the app partition back with
   `esptool read_flash`, and compare `parse_image` output with `esptool image_info`
   (field by field; checksum and hash status).
2. On-device: read the running partition through esp-hal flash APIs into a buffer
   (or stream `hashed_region` into the SHA peripheral) and call
   `check_appended_hash_with`; measure stack and time.
3. Confirm `ESP32S3_LOAD_REGIONS` does not flag segments of real IDF and esp-hal images.

## Authored tests

- Unit (`src/*.rs`): header field decoding and code-point round trips, segment count
  boundary 16/17, descriptor decoding/truncation/text validation, region containment
  boundaries, hand-derived minimal image checksum KAT (0xEB), checksum block boundaries,
  zero segments, `u32::MAX` segment length, overlap rules, finding list capacity 0/1.
- Integration (`tests/parse.rs`): typical synthetic S3 image, every-prefix truncation,
  specific truncation errors, magic/segment limits, appended hash via external SHA-256
  and (feature `sha2`) built-in verification, trailing bytes, descriptor absent/
  truncated/unterminated text.
- Integration (`tests/assess.rs`): every finding variant, clean image yields none,
  padding segments ignored, custom regions, bounded `FindingList`.
- Property (`tests/robustness.rs`): arbitrary bytes and mutated valid images never
  panic; length invariants hold.
- Fuzz (`fuzz/fuzz_targets/parse_image.rs`).

## Static review (independent)

- Reviewer: reviewer-09. Date: 2026-12-19. Static reading only; nothing compiled or run. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/` (incl. `common/mod.rs`), `examples/`, `fuzz/`, `Cargo.toml`, README, `docs/`, THIRD_PARTY_NOTICES.
  - Layout against the ESP-IDF "App Image Format" page (stable, ESP32-S3) and master `esp_app_format.h` / `esp_app_desc.h`: 24-byte header (magic 0xE9 @0, segment_count @1, spi_mode @2, spi_speed low nibble / spi_size high nibble @3, entry_addr @4, wp_pin @8, spi_pin_drv @9..12, chip_id u16 @12, min_chip_rev @14, min/max_chip_rev_full @15/@17, reserved @19..23, hash_appended @23); 8-byte segment header; `ESP_IMAGE_MAX_SEGMENTS` 16; all `esp_chip_id_t` values (incl. C61 0x14, C5 0x17, H21 0x19, H4 0x1C, S31 0x20, INVALID 0xFFFF); SPI mode/speed/size code points; `esp_app_desc_t` 256-byte layout with magic 0xABCD5432 and `spi_flash_mode` at 181 (master). All match.
  - Checksum placement: `hashed_len = (offset + 16) & !15`, checksum at `hashed_len - 1` gives the smallest position >= end of segment data that is 15 mod 16 (16-byte padded block, checksum last byte); seed 0xEF XOR all segment data bytes; the appended SHA-256 covers bytes `[0, hashed_len)`. Hand-checked offsets 36→47, 47→47, 48→63, 24→31 and the minimal-image KAT (0xEF^1^2^3^4 = 0xEB).
  - sha2 0.10 / digest 0.10.7 API against local registry sources: `Digest::digest(impl AsRef<[u8]>) -> Output`, `GenericArray::as_slice`, and `Into<[u8; 32]>` for `GenericArray<u8, U32>` (generic-array 0.14.7) used by tests.
  - MSRV 1.81 APIs (`first_chunk` 1.77, `core::error::Error` 1.81, let-else), `[None; N]` requires `Finding: Copy` (derived), const fns that assign to `mut self` fields (no `&mut`), partial borrows/closure captures in `assess` tests, every expected finding list in `tests/assess.rs` and every truncation offset in `tests/parse.rs` (typical image: data ends at 400, checksum at 415, hash 416..448).
- Fixes: none needed (no definite errors found).
- Open:
  - `spi_flash_mode` (byte 181) exists only in newer ESP-IDF; older images store 0 there (reserved), which is indistinguishable from QIO (0). Documented as a caveat here; no code change.
  - THIRD_PARTY_NOTICES lists direct dependencies and `digest`; other transitive RustCrypto crates (`block-buffer`, `crypto-common`, `generic-array`, `typenum`, `cpufeatures`, `cfg-if`) are not listed.
  - RAM estimates in README are unmeasured.

## Follow-up (followup-02)

Date: 2026-12-19. Validation: **NOT_RUN**. Nothing was compiled or run.

- `src/app_desc.rs` (`AppDescriptor::spi_flash_mode`): the field's API docs now state that the byte
  is the raw `CONFIG_ESPTOOLPY_FLASHMODE_VAL` (per master `esp_app_desc.h`, fetched 2026-12-19) and
  is not decoded into `SpiMode`. They also state that a 0 is ambiguous on older ESP-IDF images,
  which leave the byte reserved, and suggest cross-checking `idf_ver` or `ImageHeader::spi_mode`.
  New unit test `spi_flash_mode_is_raw_byte_181`. `decodes_fields` also asserts that the zero
  default passes through. Neither test has been run.
- `THIRD_PARTY_NOTICES.md`: added the expected transitive set for `sha2` 0.10.9
  (`default-features = false`): digest, block-buffer, crypto-common, generic-array (MIT only),
  typenum, cfg-if, version_check (build-only), and cpufeatures/libc (host arches only). Licenses
  and `rust_version` come from the crates.io API. This set is unresolved until
  `cargo tree -e normal,build --features sha2` is run.
