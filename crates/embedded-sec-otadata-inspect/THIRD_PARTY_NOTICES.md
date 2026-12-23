# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Sources consulted 2026-12-20 and 2026-12-23 (cited, not copied; facts paraphrased):

- ESP-IDF v6.1.1, Apache-2.0, Copyright Espressif Systems (Shanghai) CO LTD,
  https://github.com/espressif/esp-idf/tree/v6.1.1/components :
  `bootloader_support/include/esp_flash_partitions.h`,
  `bootloader_support/private_include/bootloader_config.h`,
  `bootloader_support/src/bootloader_common_loader.c`,
  `bootloader_support/src/bootloader_utility.c`,
  `bootloader/subproject/main/bootloader_start.c`,
  `app_update/esp_ota_ops.c`, `app_update/otatool.py`,
  `esp_rom/include/esp_rom_crc.h`, `esp_partition/partition.c`.
- ESP-IDF Programming Guide source, "Over The Air Updates (OTA)", v6.1.1:
  https://github.com/espressif/esp-idf/blob/v6.1.1/docs/en/api-reference/system/ota.rst
- CRC-32/ISO-HDLC check value 0xCBF43926 (widely published CRC catalogue parameter).

Crates read only to assess the gap (no code used): `esp-bootloader-esp-idf` 0.7.0,
`esp-ota-nostd` 0.1.0, `rustyfarian-esp-hal-network` 0.10.0, `hephaestus-esp-idf` 0.27.1,
`esp-p4-mini-bootloader` 0.1.0.

No GPL material was consulted.
