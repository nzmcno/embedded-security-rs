# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
cargo +1.81 check
cargo build --target thumbv7em-none-eabihf
cargo build --target riscv32imc-unknown-none-elf
cargo +esp build --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_elf -- path/to/app.elf
cd fuzz && cargo +nightly fuzz run analyze_elf -- -max_total_time=600
```

## Cross-checks (host, own builds only)

1. Build an ESP-IDF hello-world for ESP32-S3 (Xtensa) and ESP32-C3 (RISC-V). Compare
   `ElfFile::segments`/`sections` with `readelf -lSW` output.
2. Build it with `CONFIG_COMPILER_STACK_CHECK_MODE_NONE` and with a stack-check mode enabled;
   expect `ELFH-008` and `ELFH-007`. This also tests the assumption that no other component
   contributes the symbols.
3. Strip the ELF; expect `ELFH-005`/`ELFH-006` to disappear and `ELFH-009` to appear.
4. On Linux, link C programs with `-z execstack`, `-z noexecstack` and `-fstack-protector-all`,
   static and dynamic, and check `ELFH-003`, `ELFH-007` and `ELFH-009`.

## Hardware validation plan

Optional. The crate has no hardware dependency. On an ESP32-S3, analyse a small stripped ELF
embedded with `include_bytes!`, and measure stack use and run time of `parse` and `analyze`.

## Authored tests

- Unit (`src/`): byte-order reads, overflow and bounds, NUL-terminated names, non-disclosing
  `Debug`; ident, header, segment and section decoding and code round trips; table location
  boundaries and hostile values; address-range containment and overlap; severities; rendering;
  environment resolution.
- `tests/parse.rs`: byte-commented ELF32-LE Xtensa and ELF64-LE x86-64 fixtures; truncation at
  every length; all four class/byte-order combinations agree; `e_shnum == 0`, `SHN_XINDEX` and
  `PN_XNUM`, including unusable section 0; `e_shstrndx` out of range, reserved, wrong type,
  compressed and beyond the file.
- `tests/findings.rs`: every code `ELFH-001`..`ELFH-021` triggered and not triggered, with boundary
  values (`ELFH-017` and `ELFH-019` in `tests/parse.rs`); severities per environment; budgets,
  including many section headers sharing one symbol table.
- `tests/robustness.rs`: property tests over arbitrary bytes, mutated and truncated files, extreme
  header fields and extreme segments.
- `fuzz/fuzz_targets/analyze_elf.rs`.
