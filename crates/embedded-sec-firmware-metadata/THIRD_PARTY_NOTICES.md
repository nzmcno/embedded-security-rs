# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| sha2 | optional (`sha2` feature) and dev | 0.10.9, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-19, local `~/.cargo/registry/src/*/sha2-0.10.9/Cargo.toml` |
| digest (transitive via sha2) | transitive | 0.10.7 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | 2026-12-19, local `digest-0.10.7/Cargo.toml` |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | UNVERIFIED at exact resolved version |
| libfuzzer-sys | fuzz only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | UNVERIFIED |

Specifications consulted (cited, not copied; layout facts paraphrased):

- Espressif, ESP-IDF Programming Guide, "App Image Format" (ESP32-S3, stable):
  https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/app_image_format.html
- ESP-IDF `components/bootloader_support/include/esp_app_format.h` (Apache-2.0,
  Copyright Espressif Systems (Shanghai) CO LTD), master, read 2026-12-19.
- ESP-IDF `components/esp_app_format/include/esp_app_desc.h` (Apache-2.0), master.
- ESP-IDF `components/bootloader_support/src/esp_image_format.c` (Apache-2.0),
  release/v5.3: checksum seed, 16-byte checksum block, hash coverage, "not loaded"
  addresses below 0x10000000, segment length multiple of 4.
- ESP-IDF `components/soc/esp32s3/include/soc/soc.h` (Apache-2.0), release/v5.3:
  ESP32-S3 memory region bounds.

No code from esptool (GPL-2.0) was consulted or copied.
