# Design

## Problem

Answer, offline and without trusting the file, how an ELF binary is laid out and whether it shows
obvious hardening or disclosure problems.

## Non-goals

No loading, relocation, disassembly, DWARF decoding, RELRO/`BIND_NOW`/`FORTIFY_SOURCE` analysis,
or modification of files. No ESP-IDF `.bin` parsing.

## Evidence of gap (links, date checked)

Checked 2026-12-23 through the crates.io API and docs.rs. Negative search results are not proof of
absence. The full table is in `../../specifications/elf-hardening.md`.

- `rune-elf` 0.4.2 (https://crates.io/crates/rune-elf): `no_std` with `alloc`, MSRV 1.88, no
  structural findings, stack canary looked up in `.dynsym` only, no Xtensa name.
- `elf` 0.8.0 (https://crates.io/crates/elf): fits licence and MSRV, but `minimal_parse` fails as a
  whole when a table cannot be located.
- `object`, `goblin`: MSRV 1.85. `elfmint`, `bincheck`, `execheck` and similar tools need `std`.

## Public API

- `parse(&[u8], Limits) -> Result<ElfFile, Error>`; `parse_header`, `parse_ident`.
- `ElfFile::{header, file_len, program_headers, section_headers, section_names, segments, sections,
  section, section_name, section_data, find_symbols}`.
- `analyze(&ElfFile, &Policy) -> Analysis`; `Analysis::{summary, findings, finding,
  highest_severity}`.

## Input/output formats

Input is a complete ELF32 or ELF64 file in either byte order. Fields are widened to `u64`.
Extended numbering is supported through section header 0, which must be `SHT_NULL`:

| Header field | Condition | Real value |
|---|---|---|
| `e_shnum` | 0 with `e_shoff != 0` | `sh_size` |
| `e_shstrndx` | `SHN_XINDEX` | `sh_link` |
| `e_phnum` | `PN_XNUM` (documented in `elf(5)`) | `sh_info` |

## Invariants

- No panics, `unsafe`, recursion or allocation. Offsets are `u64` with checked arithmetic and are
  converted with `usize::try_from` before `get`.
- Iterators visit only entries that lie inside the file and at most `Limits` many.
- Absence is only claimed when it was established. `ELFH-004` needs a fully visited program header
  table, `ELFH-011` the same or no table at all; `ELFH-008` needs a full `SHT_SYMTAB` read to the
  end with every symbol name inside its string table. Otherwise `ELFH-009` or a finding about the
  unreadable table says that the check was incomplete.
- `Summary::debug_sections` is `None` when a section name cannot be read, and `ELFH-019` or
  `ELFH-022` (or a finding about the section header table) says why.
- Every check raises its finding at most once, with a count and the first index.
- `Debug` never prints file contents.

## Resource limits (estimates)

Work is O(program headers + section headers + `max_symbols` + `max_overlap_steps`). The symbol
budget is shared by all symbol tables, and the overlap budget counts every header the inner loop
visits, so neither duplicated headers nor filler entries add unaccounted work. Debug sections are
recognised by comparing a fixed-length prefix, never by scanning names. `Analysis` is about 1 KiB.

## Error model

`Error`: `Truncated { needed, available }`, `BadMagic`, `InvalidClass`, `InvalidEncoding`. All later
defects are findings.

## Dependencies and features

None. Dev: `proptest` 1. Fuzz: `libfuzzer-sys` 0.4 in a separate crate.

## Decisions

- **Findings are aggregated.** The first specification draft passed one finding per segment to a
  callback. A file with thousands of bad headers could then push important findings out of a
  fixed-capacity list. Aggregation bounds the output, and callers can iterate for details.
- **The environment changes severities, not checks.** Results stay comparable between targets.
- **Entry size larger than the structure is accepted** as a stride for header tables, smaller is `ELFH-016`.
  Symbol tables must have exactly the size the gABI defines and no partial entry; otherwise symbols could
  be stepped over and then be reported as absent.
- **A zero table offset means "no table"** even if a count is given, as the gABI defines it.
- **A section count of zero does not** if `e_shoff` is set: the table then has at least section 0, so
  a count missing from both `e_shnum` and `sh_size` is `ELFH-017`. Clearing `e_shnum` would otherwise
  hide every section without a finding.
- **`PT_NULL` entries are ignored**, because their other members are undefined.

## Threat model

The file is attacker-controlled. Considered: out-of-range and overflowing offsets, huge counts,
many headers sharing one table, unterminated names, self-referencing indices, unusable section 0,
and output flooding. A malicious file can still hide facts (for example by renaming debug sections
or adding a decoy `__stack_chk_fail` symbol); findings are evidence, not proof.

## Open questions

- Should `ELFH-008` weigh more for bare metal, where the stack protector is one of few mitigations?
- Would overlapping sections, which the gABI forbids, be a useful additional finding?
- Should a segment that runs past the end of the 32-bit or 64-bit address space, or a zero table
  offset with a non-zero count, get a finding of its own?
- `Environment::Auto` treats every RISC-V file as bare metal. `PT_INTERP` or `PT_DYNAMIC` could
  select *hosted* instead, so that Linux binaries are not downgraded by default.
- RELRO and `BIND_NOW` matter for hosted binaries only; they could be added with new codes.
