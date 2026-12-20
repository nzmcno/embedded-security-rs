# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-targets --all-features -- -D warnings
cargo +1.81 check --no-default-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example posture_report
cd fuzz && cargo +nightly fuzz run decode_block0 -- -max_total_time=600
```

## Hardware / real-data validation plan

- On an authorised ESP32-S3 development board: read the six BLOCK0 registers
  (`EFUSE_RD_WR_DIS_REG`, `EFUSE_RD_REPEAT_DATA0..4_REG`) from firmware (e.g. via an
  esp-hal adapter) and compare every decoded field with ESP-IDF's eFuse summary
  (`idf.py efuse-summary`) for the same board. Do not program eFuses for this purpose
  beyond what the board owner already intends.
- Compare the flash-encryption and secure-boot verdicts with
  `esp_flash_encryption_cfg_verify_release_mode()` / `esp_secure_boot_cfg_verify_release_mode()`
  on a device configured by its owner in development and in release mode.
- Confirm the two open questions in `design.md` (USB JTAG vs. `DIS_USB_SERIAL_JTAG`; soft
  disable scope) against TRM errata or hardware behaviour.

## Authored tests

- Unit (`src/*`): chip support and names; error display; table — one row per `Field`
  (exhaustive match), no overlap, in range, CSV `bit_start`/width restated independently,
  `WR_DIS` bit numbers vs. CSV, index helpers 0..=255; block0 — byte lengths 0/1/4/23/25/32/48,
  LE word order, extraction at bit 0/31, across word boundaries, past the end, width clamp,
  insert round trip/masking, every table field round trip; purpose — all 16 values, 12..=255
  unknown, classification, display; posture — unsupported chips, all 8 `SPI_BOOT_CRYPT_CNT`
  values, release/development rules, JTAG truth table, soft-disable completeness, download
  precedence, key protection bits, digest slots (duplicates, revocation), secure version,
  `WR_DIS` bit 31; findings — codes sequential, severities, capacity overflow, display;
  assess — XTS consistency table, worst case (33 findings); report — factory-fresh text.
- `tests/fixtures.rs`: hand-derived factory-fresh (5 findings), hardened release (0
  findings), development-mode (5 findings) fixtures; byte vs. word form; length
  boundaries; unsupported chips; report text.
- `tests/findings.rs`: every code `EFP-001`..`EFP-021` switched on from the clean
  baseline (exact code lists) and switched off by its precondition; reachability of all
  21 codes.
- `tests/extraction.rs`: single-bit sweep over all 192 bits against the table;
  bit-31/word-boundary cases; `SPI_BOOT_CRYPT_CNT` 0/1/3/7 written into raw words;
  `SOFT_DIS_JTAG` counts; unknown purposes 12..15.
- `tests/properties.rs` (proptest): any words decode, assess (≤ 33, nothing dropped) and
  render; derived states agree with findings; byte round trip; arbitrary byte lengths;
  `with_field` isolation.
- `fuzz/fuzz_targets/decode_block0.rs`: byte and word paths, invariants, `Display` into a
  sink.

## Static review (independent)

- Reviewer: reviewer-25. Date: 2026-12-19. Method: reading only (nothing compiled or run);
  Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, `README.md`,
  `docs/`. All 29 `ESP32S3_BLOCK0_FIELDS` rows (word, bit, width) and all 23 `WrDisBit`
  values re-verified against ESP-IDF v6.1.1 `components/efuse/esp32s3/esp_efuse_table.csv`
  (fetched file SHA-256 `cdbede45…c248a6`, identical to the hash recorded in `table.rs`);
  word mapping `word = bit_start / 32`, `bit = bit_start % 32`, word 0 = `WR_DIS`, words
  1..=5 = `REPEAT_DATA0..4` confirmed. `RD_DIS` bits 0..=5 → `BLOCK_KEY0..5`, bit 6 →
  `BLOCK_SYS_DATA2` confirmed (CSV 32..38). `KeyPurpose` 0..=11 names/numbers match
  `esp_efuse_purpose_t` (`esp32s3/include/esp_efuse_chip.h`). Secret purposes match the
  read-protect list in `esp_efuse_write_key`; BLOCK9 XTS quirk matches
  `SOC_EFUSE_BLOCK9_KEY_PURPOSE_QUIRK`. Secure Boot rules (download mode, `WR_DIS_RD_DIS`,
  revoked slots skipped, digest blocks not read-protected, soft-JTAG completeness) match
  `esp_secure_boot_cfg_verify_release_mode` (non-ESP32 branch). Compile risks: `const`
  slice of `FieldDef::new(..)` rows (const fn, `Copy` fields, promoted in a `const`
  initializer) OK; slice/array literal coercions in tests OK; `any::<[u32; 6]>()` OK
  (proptest 1.x implements `Arbitrary` for arrays up to 32); derives on `[Finding; 40]` OK
  (const-generic array impls). Findings capacity: at most 11 device + 3 slot + 19 key =
  33 ≤ 40. No library indexing, no unchecked overflowing arithmetic, no unwrap/expect in
  library paths. Docs state "posture only" and contain no bypass guidance.
- Fix (definite, semantic): `Posture::flash_encryption` reported `Release` without
  `DIS_DOWNLOAD_ICACHE`/`DIS_DOWNLOAD_DCACHE`. ESP-IDF v6.1.1 `esp_get_flash_encryption_mode`
  requires both on ESP32-S3 (`SOC_EFUSE_DIS_DOWNLOAD_ICACHE/DCACHE` = 1 in `soc_caps.h`).
  Rule, `FlashEncryption` / `EFP-002` / `EFP-014` docs, `posture.rs` unit test and
  `tests/findings.rs::efp014_download_cache_not_disabled` (now expects EFP-002 + EFP-014)
  updated; CHANGELOG and design.md noted.
- Open: `specifications/efuse-posture.md` §"Release mode" (line ~195, outside this
  package) still states the old rule and should be updated by its owner.
