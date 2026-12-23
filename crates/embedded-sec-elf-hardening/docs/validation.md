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
- `tests/findings.rs`: every code `ELFH-001`..`ELFH-022` triggered and not triggered, with boundary
  values (`ELFH-017` and `ELFH-019` in `tests/parse.rs`); severities per environment; budgets,
  including many section headers sharing one symbol table.
- `tests/robustness.rs`: property tests over arbitrary bytes, mutated and truncated files, extreme
  header fields and extreme segments.
- `fuzz/fuzz_targets/analyze_elf.rs`.

## Static review (independent)

Reviewer: reviewer-35. Date: 2026-12-23. Reading only; nothing was compiled or executed.
Validation remains **NOT_RUN**.

Checked: every source, test, example, fuzz and documentation file. Field offsets and member order
against the gABI and the `libc` 0.2.191 structures; `EI_OSABI`, section type, section flag and
special index values against the gABI; `e_machine` values against the gABI or `libc`; `PN_XNUM`
against `elf(5)`. Both hand-written fixtures were recounted (124 and 592 bytes) and the expected
findings of the tests re-derived. Emission sites were counted against `MAX_FINDINGS`.

Fixes (no compile error was found; all are wrong or missing results):

- A section name outside the name table, or a file without a name table, left debug sections
  unnoticed without any finding; in the first case `debug_sections` was `Some(0)`. New `ELFH-022`,
  and `debug_sections` is `None`. `MAX_FINDINGS` is now 20.
- `e_shnum` and section 0 `sh_size` both zero with a non-zero `e_shoff` was treated as "no section
  header table", with `debug_sections` `Some(0)`. Now `ELFH-017`.
- `ELFH-011` was skipped silently for an executable without a program header table.
- `ELFH-008` ("every symbol examined") was reported although symbol names lay outside the string
  table. Now `ELFH-009` with `Unreadable`.
- `contains_vaddr` and `overlaps_vaddr` ignored the address `u64::MAX`.

Open:

- No finding for a segment that runs past the end of the address space, or for a zero table offset
  with a non-zero entry count.
- `Environment::Auto` downgrades RISC-V Linux binaries unless the caller selects `Hosted`.

## Change after the review (coordinator, 2026-12-23)

The reviewer listed as open that a symbol entry size above the structure size was used as the stride and that
trailing bytes were ignored, so a crafted table could cause a false `ELFH-008`. Such a symbol table is now
unreadable (`ELFH-009`). Three cases added to `elfh_009_reasons`. Independently reviewed afterwards, see
below; nothing was compiled or executed.

## Review of the change after the review (reviewer-38, 2026-12-23)

Reading only; nothing was compiled or executed. Validation remains **NOT_RUN**. No error found, no code changed.

- Toolchains: GNU BFD writes `sh_entsize = sizeof_sym` and a multiple of it as `sh_size` (`bfd/elf.c:8766-8767`,
  `bfd/elflink.c:12993`, Espressif fork, branch `esp-gdb-17.1`); LLD sets the entry size to `sizeof(Sym)`
  (`lld/ELF/SyntheticSections.cpp`, main). BFD and LLVM (`llvm/Object/ELF.h`) also refuse to read symbol tables
  with another entry size, so the strict check rejects nothing that the usual tools accept.
- New cases, ELF32 with two 16-byte symbols (32 bytes): entry sizes 17 and 32 differ from 16; size 31 leaves a
  remainder of 15. All three give `Unreadable`.
- `Builder::symbols` and the `X86_64` fixture (entry size 24, size 48) satisfy the check, and so do the patched
  headers in the shared-budget test.
- Open: a table shortened by whole entries, or a section whose type was changed, still hides symbols. This is
  covered by the threat model ("a malicious file can still hide facts").
