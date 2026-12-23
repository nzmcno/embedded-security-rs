# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| sha2 | optional (`sha2` feature) and dev | 0.10.9, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.9 read on docs.rs |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

`sha2` 0.10 pulls in further RustCrypto crates and `generic-array`, which is MIT only. The transitive
set was not resolved here; run `cargo tree -e normal --features sha2` during validation.

Sources consulted on 2026-12-23 (cited, not copied; facts paraphrased):

- ESP-IDF v6.1.1, Apache-2.0, Copyright Espressif Systems (Shanghai) CO LTD,
  https://github.com/espressif/esp-idf/tree/v6.1.1 :
  `components/espcoredump` (sources, `Kconfig`, `linker.lf`),
  `components/bootloader_support/include/esp_app_format.h`,
  `components/esp_app_format` (`Kconfig.projbuild`, `esp_app_desc.c`),
  `components/soc/esp32s3/include/soc/soc.h`,
  `docs/en/api-guides/core_dump.rst`, `core_dump_internals.rst` and `memory-types.rst`,
  `docs/en/security/flash-encryption.rst`, root `Kconfig`.
- `components/espcoredump` at the ESP-IDF tags v4.0, v4.1, v4.3, v4.4, v5.0, v5.1, v5.1.6, v5.2,
  v5.3, v5.4, v5.5, v6.0 and v6.1 (Apache-2.0).
- Read in the independent review, ESP-IDF v6.1.1 (Apache-2.0): `soc.h` of the RISC-V chips,
  `components/riscv/vectors.S` (also at v4.4, v5.1 and v5.5) and `rvruntime-frames.h`,
  `components/xtensa/include/xtensa_context.h`, and the Xtensa and RISC-V ports in
  `components/freertos/FreeRTOS-Kernel/portable`. The FreeRTOS kernel is MIT.
- esp-coredump v1.19.0, Apache-2.0, https://github.com/espressif/esp-coredump : `corefile/loader.py`,
  `corefile/elf.py`.
- ELF: System V gABI and `elf(5)`. CRC-32/ISO-HDLC check value 0xCBF43926 (published parameter).

Crates read only to assess the gap (no code used): `elf` 0.8.0, `object` 0.41.1, `goblin` 0.10.7,
`espflash` 4.7.0, `hephaestus-esp-idf` 0.27.1, `coretriage-core` 0.0.11.

No GPL material was consulted.
