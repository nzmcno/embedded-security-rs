# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Sources consulted (facts — field names, bit offsets, widths, enum values, documented
behaviour — are cited; no code or prose was copied). Checked 2026-12-19:

- ESP-IDF v6.1.1 (tag object `28569fea03f8059256af6cf37d2651b030382c06`, commit
  `051e4c4eb20346e043cdd47bc388fde75ff8af63`), Apache-2.0, https://github.com/espressif/esp-idf :
  - `components/efuse/esp32s3/esp_efuse_table.csv` (SHA-256
    `cdbede45a9fa5f21d0948723e27b07f493e437bae3e35ff40148f00b46c248a6`)
  - `components/efuse/esp32s3/include/esp_efuse_chip.h`
  - `components/efuse/esp32s3/esp_efuse_utility.c`
  - `components/soc/esp32s3/register/soc/efuse_reg.h`
  - `components/soc/esp32s3/include/soc/soc_caps.h`
  - `components/bootloader_support/src/flash_encrypt.c`
  - `components/bootloader_support/src/secure_boot.c`
  - `components/efuse/src/efuse_controller/keys/with_key_purposes/esp_efuse_api_key.c`
  - `components/efuse/src/esp_efuse_fields.c`
- ESP-IDF v6.1.1 ESP32-S3 Programming Guide: Flash Encryption, Secure Boot v2, Security
  Overview, eFuse Manager — https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/
- ESP32-S3 Technical Reference Manual v1.8 (Chapters 5, 8, 21) —
  https://www.espressif.com/sites/default/files/documentation/esp32-s3_technical_reference_manual_en.pdf
- esp-hal 1.3.0 (MIT OR Apache-2.0) and espflash 4.7.0 (MIT OR Apache-2.0): read only to
  assess the gap and to corroborate the word mapping; no code used.
- GPL-licensed esptool / espefuse / espsecure were **not** consulted.
