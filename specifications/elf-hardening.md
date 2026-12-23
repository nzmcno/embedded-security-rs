# Specification: embedded-sec-elf-hardening

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (self-review) |
| Validation | NOT_RUN |
| Owner | agent-33 |

## Problem

Firmware build pipelines and incident responders hold ELF files (ESP-IDF application and
bootloader ELFs, other bare-metal images, host tools shipped alongside devices). They need a
quick, offline, read-only answer to "how is this binary laid out, and does it carry obvious
hardening or disclosure problems?": writable and executable segments, an executable or missing
`PT_GNU_STACK`, shipped debug information and symbol tables, stack-protector markers, malformed or
overlapping segments, an entry point outside executable code, tables pointing beyond the file.

The repository's `file-signatures` and `firmware-metadata` packages only identify the ELF magic.
The answer must come from a `no_std`, zero-allocation, panic-free parser that treats the file as
hostile, usable on a host and (designed, not verified) on an ESP32-S3.

## Non-goals

- No loading, relocation, disassembly, DWARF decoding, RELRO/`BIND_NOW`/`FORTIFY_SOURCE`
  analysis, PIE scoring beyond reporting `e_type`, or note parsing.
- No modification, stripping or rewriting of ELF files.
- No ESP-IDF `.bin` app-image parsing (see `embedded-sec-firmware-metadata`).
- No claim that the absence of a finding means a binary is hardened.
- No code from checksec, binutils or pax-utils. Checks are derived from the System V gABI and
  `elf(5)`.

## Evidence of gap

Checked 2026-12-23 via the crates.io API (queries `elf hardening`, `elf security no_std`,
`checksec`, `elf analysis`) and docs.rs. Negative search results are not proof that no other crate
exists. "MSRV" is the declared `rust-version`.

| Crate | URL | License | MSRV | Why it does not cover the capability |
|---|---|---|---|---|
| `rune-elf` 0.4.2 (2026-11-13) | https://crates.io/crates/rune-elf, https://docs.rs/crate/rune-elf/latest/source/src/lib.rs | MIT | 1.88 | Closest match: library with security flags, `no_std` without its default `std` feature. Needs `alloc` (owned `Vec`/`String`). Looks for stack-protector symbols in `.dynsym` only, which static firmware lacks. `PT_GNU_STACK` missing and executable are the same flag. No overlap, entry-point or bounds findings; truncated tables are cut short without notice; no Xtensa name. |
| `elf` 0.8.0 (2025-05-14) | https://crates.io/crates/elf, https://docs.rs/elf/0.8.0/src/elf/elf_bytes.rs.html | MIT/Apache-2.0 | 1.81.0 | `no_std` reader without analysis. `minimal_parse` fails as a whole if either header table is out of range or has a wrong entry size, and `EI_VERSION != 1` is an error. Those are conditions to report. |
| `object` 0.41.1 (2026-12-08) | https://crates.io/crates/object | Apache-2.0 OR MIT | 1.85 | Reader, no analysis; MSRV above the repository floor. |
| `goblin` 0.10.7 (2026-05-28) | https://crates.io/crates/goblin | MIT | 1.85.0 | Reader, no analysis; MSRV above the repository floor. |
| `xmas-elf` 0.10.0 (2025-03-26) | https://crates.io/crates/xmas-elf | Apache-2.0 OR MIT | none | `no_std` reader, no analysis. Malformed-input behaviour not assessed. |
| `elfmint` 0.2.0 (2026-10-18) | https://crates.io/crates/elfmint | MIT | none | Similar fail-soft idea, but a binary without a library, on goblin and serde. |
| `checksec` 0.0.9, `execheck` 0.2.0, `bincheck` 0.3.1, `binsleuth` 0.4.0, `elfshield` 0.1.0, `binhards` 0.1.1, `binlens` 0.1.1, `binfence` 0.1.3 | https://crates.io/crates/checksec, https://crates.io/crates/execheck, https://crates.io/crates/bincheck, https://crates.io/crates/binlens | MIT and/or Apache-2.0 | various | Desktop command-line tools. Judged by their published metadata; sources not read. |

Decision: **CREATE** a small bounded reader plus a findings layer. Wrapping `elf` 0.8.0 fits by
license and MSRV, but the lenient table handling, which is the core of the problem, would have to
be reimplemented next to it. Zero dependencies also keep the crate auditable.

## Public API

```rust
pub fn parse(data: &[u8], limits: Limits) -> Result<ElfFile<'_>, Error>;
pub fn parse_header(data: &[u8]) -> Result<FileHeader, Error>;
pub fn parse_ident(data: &[u8]) -> Result<Ident, Error>;

impl<'a> ElfFile<'a> {
    pub const fn header(&self) -> &FileHeader;
    pub fn file_len(&self) -> u64;
    pub const fn program_headers(&self) -> &TableInfo;
    pub const fn section_headers(&self) -> &TableInfo;
    pub const fn section_names(&self) -> NameTableStatus;
    pub fn segments(&self) -> Segments<'a>;   // Iterator<Item = ProgramHeader>
    pub fn sections(&self) -> Sections<'a>;   // Iterator<Item = SectionHeader>
    pub fn section(&self, index: u32) -> Option<SectionHeader>;
    pub fn section_name(&self, section: &SectionHeader) -> Option<&'a [u8]>;
    pub fn section_data(&self, section: &SectionHeader) -> Option<&'a [u8]>;
    pub fn find_symbols<const N: usize>(&self, names: &[&[u8]; N], max_symbols: u32) -> SymbolSearch<N>;
}

pub fn analyze(elf: &ElfFile<'_>, policy: &Policy) -> Analysis;

impl Analysis {
    pub const fn summary(&self) -> &Summary;
    pub fn findings(&self) -> impl Iterator<Item = &Finding> + '_;
    pub fn finding(&self, code: &str) -> Option<&Finding>;
    pub fn highest_severity(&self) -> Option<Severity>;
}
```

Code points decode to enums with an `Unknown(x)` variant: `OsAbi`, `ElfType`, `Machine`,
`SegmentType`, `SectionType`.

## Input/output formats

Input: the bytes of a complete ELF file. ELF32 and ELF64, little- and big-endian. ESP-IDF ELF files
are ELF32 little-endian with `e_machine` 94 (`EM_XTENSA`) or 243 (`EM_RISCV`).

- Sizes (ELF32/ELF64): header 52/64, program header 32/56, section header 40/64, symbol 16/24
  bytes. A larger `e_phentsize`/`e_shentsize` is used as the stride; a smaller one makes the
  table unusable. A symbol table needs exactly the symbol size and no partial entry.
- Extended numbering through section header 0, which must be `SHT_NULL`: `e_shnum == 0` with
  `e_shoff != 0` takes the count from `sh_size`; `e_shstrndx == SHN_XINDEX` takes the index from
  `sh_link` (both gABI); `e_phnum == PN_XNUM` takes the count from `sh_info` (`elf(5)` only). A
  value of zero there supplies nothing (`ELFH-017`, or `ELFH-019` for the index).
- `PT_GNU_STACK` (0x6474E551) is a GNU extension described in `elf(5)`, not in the gABI.

Output: `Summary`, lazy segment and section iterators, and up to `MAX_FINDINGS` (20) findings with
stable codes. A check raises one finding with a count and the first index.

| Code | Finding | Hosted | Bare metal |
|---|---|---|---|
| ELFH-001 | Segments with `PF_W` and `PF_X`, except `PT_GNU_STACK` and `PT_NULL` | High | Low |
| ELFH-002 | Sections with `SHF_WRITE` and `SHF_EXECINSTR`, only without a program header table | Medium | Low |
| ELFH-003 | `PT_GNU_STACK` with `PF_X` | High | Info |
| ELFH-004 | `PT_GNU_STACK` missing in `ET_EXEC`/`ET_DYN` with segments | Medium | Info |
| ELFH-005 | `.debug_*` / `.zdebug_*` sections present | Low | Low |
| ELFH-006 | `SHT_SYMTAB` present | Low | Low |
| ELFH-007 | `__stack_chk_guard` and/or `__stack_chk_fail` present | Info | Info |
| ELFH-008 | Neither present, and a full `SHT_SYMTAB` was read to the end | Low | Low |
| ELFH-009 | Undetermined: no symbol table, only `.dynsym`, unreadable, or over budget | Info | Info |
| ELFH-010 | `PT_LOAD` segments share virtual addresses | Medium | Medium |
| ELFH-011 | Non-zero entry point outside every executable `PT_LOAD` (`ET_EXEC`/`ET_DYN`) | Medium | Medium |
| ELFH-012 | Segment file range beyond the end of the file or overflowing | High | High |
| ELFH-013 | Section file range beyond the end of the file or overflowing | High | High |
| ELFH-014 | `PT_LOAD` with `p_filesz > p_memsz` | Medium | Medium |
| ELFH-015 | Header table beyond the end of the file or overflowing | High | High |
| ELFH-016 | Header table entry size too small for the class | High | High |
| ELFH-017 | Extended count needed but section header 0 supplies none | High | High |
| ELFH-018 | Header table larger than the configured limit | Low | Low |
| ELFH-019 | Section-name string table unusable | Medium | Medium |
| ELFH-020 | `EI_VERSION` or `e_version` is not 1 | Low | Low |
| ELFH-021 | Overlap check stopped at its budget | Info | Info |
| ELFH-022 | Section names unreadable: no name table, or name outside it (not with ELFH-019) | Low | Low |

`Environment::Auto` resolves to bare metal for `EM_XTENSA` and `EM_RISCV` and to hosted otherwise.
Callers analysing RISC-V Linux binaries set `Environment::Hosted`. The lower bare-metal severities
reflect that no operating system loader interprets segment permissions or `PT_GNU_STACK` there.

## Invariants

- No panic, `unsafe`, recursion or allocation on any input.
- Offsets and sizes are `u64`, combined with checked arithmetic, converted with
  `usize::try_from` and read with `get`.
- Iterators visit only entries inside the file, and at most the configured number.
- Absence is claimed only when it was established (`ELFH-004`, `ELFH-008`, `ELFH-011`).
- `parse` fails only when the ELF header cannot be decoded.
- `Debug` and `Display` print no file contents.

## Resource limits (estimates)

- `Limits::DEFAULT`: 4096 program headers, 4096 section headers.
- `Policy::DEFAULT`: 262 144 symbols over all tables, 65 536 overlap steps. A step is one program
  header visited by the inner loop, whatever its type.
- Names: section names are scanned for at most 4096 bytes, and only on request. Checks compare a
  fixed prefix or an exact name.
- RAM: `ElfFile` about 200 bytes, `Analysis` about 1 KiB.

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`):
`Truncated { needed, available }`, `BadMagic`, `InvalidClass(u8)`, `InvalidEncoding(u8)`.

## Dependencies / features

None. Dev-dependency `proptest = "1"`; the fuzz crate uses `libfuzzer-sys = "0.4"`.

## Licensing rationale

Independently written from the System V gABI (https://gabi.xinuos.com/elf/) and `elf(5)`
(https://man7.org/linux/man-pages/man5/elf.5.html). The numeric `PT_GNU_*` values were checked
against the API documentation of the `elf` crate (MIT/Apache-2.0). ESP-IDF `stack_check.c`
(Apache-2.0) was read only to confirm the two symbol names. The ESP-IDF ROM linker scripts of
ESP32, ESP32-S3, ESP32-C3 and ESP32-C6 (master, 2026-12-23) define neither symbol, so they do not
cause false `ELFH-007` findings. License of the package: MIT OR Apache-2.0.

## Threat model

The input is attacker-controlled. Threats: out-of-bounds reads, overflow in `offset + size` and
`count * entry size`, huge counts, many headers sharing one large table, self-referencing indices,
unterminated names, unusable section 0, misleading partial tables, and output flooding.
Mitigations: checked arithmetic, tables clamped to the file, shared budgets, no recursion,
aggregated findings, and explicit "undetermined" results.

Findings are heuristics. A binary can define `__stack_chk_fail` without protecting every function,
debug sections can be renamed, and stripped binaries can be protected.

## Synthetic examples

1. ELF32-LE Xtensa `ET_EXEC`, two `PT_LOAD` (RX at 0x4008_0000, RW at 0x3FFB_0000), entry
   0x4008_0004, no sections → `ELFH-004` (Info), `ELFH-009` (Info).
2. ELF64-LE x86-64 `ET_DYN` with an RWX `PT_LOAD`, an RWX `PT_GNU_STACK`, `.debug_info` and a
   `.symtab` naming only `main` → `ELFH-001` High, `ELFH-003` High, `ELFH-005`, `ELFH-006`,
   `ELFH-008`.

## Acceptance cases

- Both fixtures above decode field by field and give exactly the listed findings.
- Truncation at every length: `Error::Truncated` inside the ELF header, findings after it.
- Overflowing `e_phoff`, `e_shoff`, `p_offset`, `sh_offset` and `sh_size`.
- Extended section count, name index and program header count; unusable section 0 → `ELFH-017`.
- `e_shstrndx` out of range, reserved, wrong type, compressed, beyond the file → `ELFH-019`.
- `e_shstrndx == SHN_UNDEF`, or `sh_name` outside the name table → `ELFH-022`.
- Limits and budgets at, below and above their boundary.
- All four class and byte-order combinations give the same findings.
- Every finding triggered and not triggered.
- Property tests and a fuzz target: no panic, bounds respected.

## Validation status

NOT_RUN.
