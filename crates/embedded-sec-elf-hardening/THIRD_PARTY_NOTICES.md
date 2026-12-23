# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications and sources consulted 2026-12-23 (cited, not copied; facts paraphrased):

- System V gABI, ELF chapters: https://gabi.xinuos.com/elf/02-eheader.html (ELF header, extended
  `e_shnum`/`e_shstrndx`), https://gabi.xinuos.com/elf/03-sheader.html (sections),
  https://gabi.xinuos.com/elf/07-pheader.html (program header),
  https://gabi.xinuos.com/elf/a-emachine.html (`e_machine` values),
  https://gabi.xinuos.com/elf/b-osabi.html (`EI_OSABI` values).
- Linux manual page `elf(5)`, https://man7.org/linux/man-pages/man5/elf.5.html: `PN_XNUM`,
  `PT_GNU_STACK`, structure member order.
- API documentation of the `elf` crate 0.8.0 (MIT/Apache-2.0), module `abi`, to check the numeric
  `PT_GNU_*` values: https://docs.rs/elf/0.8.0/src/elf/abi.rs.html
- ESP-IDF ROM linker scripts, `components/esp_rom/{esp32,esp32s3,esp32c3,esp32c6}/ld/`, searched
  for the stack-protector symbol names (none found).
- ESP-IDF `components/esp_system/stack_check.c` (Apache-2.0, SPDX header checked), read only to
  confirm the symbol names `__stack_chk_guard` and `__stack_chk_fail`:
  https://github.com/espressif/esp-idf/blob/master/components/esp_system/stack_check.c

The published source of `rune-elf` 0.4.2 (MIT) was read on docs.rs to assess whether it could be
reused. No code was taken from it. No GPL material (checksec, binutils, pax-utils) was consulted.
