# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications and sources consulted 2026-12-19 (cited, not copied; facts paraphrased):

- Espressif, ESP-IDF Programming Guide (ESP32-S3, stable = v6.1.1), "Non-Volatile Storage
  Library", section Internals:
  https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/storage/nvs_flash.html
- Espressif, "NVS Encryption":
  https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/storage/nvs_encryption.html
- ESP-IDF v6.1.1 sources, Apache-2.0 (SPDX headers checked), Copyright Espressif Systems
  (Shanghai) CO LTD, https://github.com/espressif/esp-idf/tree/v6.1.1/components :
  `nvs_flash/private_include/nvs_constants.h`, `nvs_flash/src/nvs_page.hpp`,
  `nvs_flash/src/nvs_page.cpp`, `nvs_flash/src/nvs_types.hpp`, `nvs_flash/src/nvs_types.cpp`,
  `nvs_flash/src/compressed_enum_table.hpp`, `nvs_flash/src/nvs_api.cpp`,
  `nvs_flash/include/nvs.h`, `nvs_flash/include/nvs_handle.hpp`,
  `nvs_flash/nvs_partition_tool/nvs_parser.py`, `nvs_flash/nvs_partition_tool/nvs_check.py`,
  `esp_rom/include/esp_rom_crc.h` (Apache-2.0 license header).
- Consulted 2026-12-23, same repository and license: v6.1.1 `nvs_flash/src/nvs_page.cpp`,
  `nvs_flash/src/nvs_types.cpp`, `nvs_flash/src/nvs_pagemanager.cpp`; and
  `nvs_flash/include/nvs.h` at the v5.0 to v6.2-beta1 tags listed in
  `../../reports/followup-05.md`, only to find when types 0x24/0x28 appeared.
- ESP-IDF v6.1.1 `components/esp_wifi/test_apps/wifi_nvs_config/nvs_data.csv`: Wi-Fi
  driver key names only (namespace and key identifiers are facts, no content copied).
- CRC-32/ISO-HDLC check value 0xCBF43926 (widely published CRC catalogue parameter).

No GPL material was consulted.
