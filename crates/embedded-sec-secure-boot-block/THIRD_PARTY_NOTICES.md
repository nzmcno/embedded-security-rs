# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| sha2 | optional (`sha2` feature) | 0.10 (`default-features = false`) | MIT OR Apache-2.0 | https://crates.io/crates/sha2 | 2026-12-19 (local registry source sha2-0.10.9 Cargo.toml) |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19 (crates.io metadata; host-only) |
| libfuzzer-sys | fuzz only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | UNVERIFIED at exact version (fuzz harness only, not shipped) |

Specifications and sources consulted (facts cited, nothing copied):
- Espressif ESP-IDF Programming Guide, ESP32-S3, Secure Boot v2, "Signature Block Format": https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/security/secure-boot-v2.html
- ESP-IDF (Apache-2.0) headers/sources: `components/esp_rom/esp32s3/include/esp32s3/rom/secure_boot.h`, `components/esp_rom/esp32s3/include/esp32s3/rom/rsa_pss.h`, `components/esp_rom/include/esp_rom_crc.h`, `components/esp_image_verify/src/secure_boot_v2/secure_boot_signatures_bootloader.c` (ESP-IDF master; at tag v6.1.1 the same file is `components/bootloader_support/src/secure_boot_v2/secure_boot_signatures_bootloader.c`)`, `components/bootloader_support/include/esp_secure_boot.h` — https://github.com/espressif/esp-idf
- CRC RevEng catalogue, CRC-32/ISO-HDLC parameters and check value: https://reveng.sourceforge.io/crc-catalogue/17plus.htm#crc.cat.crc-32-iso-hdlc
- GPL-licensed esptool/espsecure was **not** consulted.
