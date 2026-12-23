# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Sources consulted 2026-12-23. No code was copied. `src/rules.rs` quotes short log format
strings, because recognising a message requires its literal text; each has its file and line.

- ESP-IDF v6.1.1, Apache-2.0 (SPDX headers), Copyright Espressif Systems (Shanghai) CO LTD,
  https://github.com/espressif/esp-idf/tree/v6.1.1 : files under
  `components/bootloader_support`, `components/bootloader/subproject/main`,
  `components/esp_system`, `components/esp_app_format`, `components/efuse`,
  `components/app_update`, `components/freertos/app_startup.c`, `components/log`,
  `components/esp_rom/esp32s3/include/esp32s3/rom/rtc.h`.
- ESP-IDF v6.1.1 documentation: `docs/en/security/esp32s3_log.inc` (ROM and older line forms;
  the log itself is not reproduced), `docs/en/api-guides/fatal-errors.rst`.
- esptool documentation, "Boot Mode Selection" (boot-mode names):
  https://docs.espressif.com/projects/esptool/en/latest/esp32s3/advanced-topics/boot-mode-selection.html
- Crates inspected for the gap analysis only: `bootintel-detectors` 0.13.0 (Apache-2.0),
  `distill-strip-ansi` 0.7.1 (MIT OR Apache-2.0).
