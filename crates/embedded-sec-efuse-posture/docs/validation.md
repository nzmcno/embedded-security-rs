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
