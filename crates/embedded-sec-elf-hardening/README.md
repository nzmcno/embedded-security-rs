# embedded-sec-elf-hardening

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

`no_std`, read-only hardening analysis of a **supplied** ELF file, such as the application or
bootloader ELF of an ESP-IDF build. It reads the ELF header, program headers, section headers and
symbol names, and reports typed findings with stable codes: writable and executable segments, an
executable or missing `PT_GNU_STACK`, leftover debug sections and symbol tables, stack-protector
symbols, overlapping segments, an entry point outside executable code, and headers that point
beyond the file. For authorized, defensive review of files you are permitted to examine.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (unverified) |

## Features

No Cargo features, no runtime dependencies, no allocation.

## Example

```rust,ignore
use embedded_sec_elf_hardening::{analyze, parse, Limits, Policy};

let elf = parse(bytes, Limits::DEFAULT)?;
let analysis = analyze(&elf, &Policy::DEFAULT);

println!("{} {}", analysis.summary().class, analysis.summary().machine);
for finding in analysis.findings() {
    println!("{finding}"); // ELFH-004 [info] no PT_GNU_STACK segment
}
for segment in elf.segments() {
    // segment.kind, segment.flags, segment.vaddr, segment.memsz, ...
}
```

`examples/inspect_elf.rs` does the same for a file on a host.

## Findings

`parse` fails only if the ELF header itself cannot be decoded. Everything else is a finding.

| Code | Meaning | Hosted | Bare metal |
|---|---|---|---|
| ELFH-001 | Segment both writable and executable | High | Low |
| ELFH-002 | Section both writable and executable (only without program headers) | Medium | Low |
| ELFH-003 | `PT_GNU_STACK` requests an executable stack | High | Info |
| ELFH-004 | `PT_GNU_STACK` missing | Medium | Info |
| ELFH-005 | `.debug_*` / `.zdebug_*` sections present | Low | Low |
| ELFH-006 | Full symbol table present | Low | Low |
| ELFH-007 | Stack-protector symbols present | Info | Info |
| ELFH-008 | No stack-protector symbol, every symbol examined | Low | Low |
| ELFH-009 | Stack protector undetermined (stripped, unreadable, over budget) | Info | Info |
| ELFH-010 | Loadable segments overlap in memory | Medium | Medium |
| ELFH-011 | Entry point outside every executable segment | Medium | Medium |
| ELFH-012 | Segment beyond the end of the file | High | High |
| ELFH-013 | Section beyond the end of the file | High | High |
| ELFH-014 | Loadable segment larger in the file than in memory | Medium | Medium |
| ELFH-015 | Header table beyond the end of the file | High | High |
| ELFH-016 | Header entry size too small | High | High |
| ELFH-017 | Extended header count unavailable | High | High |
| ELFH-018 | Header table larger than `Limits` | Low | Low |
| ELFH-019 | Section-name string table unusable | Medium | Medium |
| ELFH-020 | ELF version is not 1 | Low | Low |
| ELFH-021 | Overlap check stopped at its budget | Info | Info |
| ELFH-022 | Section names unreadable, so debug sections may go unnoticed | Low | Low |

`Environment::Auto` selects *bare metal* for `EM_XTENSA` and `EM_RISCV`, because firmware usually
has no `PT_GNU_STACK` and no loader that enforces segment permissions. Set
`Environment::Hosted` for RISC-V Linux binaries.

Each check yields one finding with a count and the first index, so a hostile file cannot flood
the output: an analysis has at most `MAX_FINDINGS` (20) findings.

## Resource use (estimates, not measurements)

- No heap, no recursion. `Analysis` takes roughly 1 KiB; `ElfFile` roughly 200 bytes.
- Header entries: at most 4096 per table by default (`Limits`), and never more than fit in the file.
- Symbols: at most 262 144 entries in total (`Policy::max_symbols`), even if many section headers
  point at the same table.
- Overlap check: at most 65 536 inner steps (`Policy::max_overlap_steps`), enough for every pair
  of 362 program headers.
- The complete file must be available as one `&[u8]`. ESP-IDF ELF files with debug information are
  often several megabytes, so analysis will usually happen on a host.

## Limitations and unsupported cases

- Findings are heuristics. No finding does not mean "hardened", and stack-protector symbols do
  not mean that every function is protected.
- If only `.dynsym` is available, a missing name is reported as undetermined, not absent: a static
  or hidden stack protector does not appear there.
- Not analysed: RELRO, `BIND_NOW`, `FORTIFY_SOURCE`, PIE scoring, dynamic section, notes,
  relocations, DWARF contents, disassembly.
- Overlap means shared virtual addresses. Shared file ranges are not reported, because linkers
  legitimately map one file page into two segments. Overlapping sections are not checked.
- A segment that runs past the end of the address space has no finding of its own, and the overlap
  check does not follow it around to address 0.
- A table offset of zero means "no table", even if the header gives a non-zero entry count. There is
  no finding for that contradiction.
- Aliased ESP32 memory (the same SRAM at an instruction and a data address) is not recognised.
- Compressed sections (`SHF_COMPRESSED`) are not decompressed.
- ESP-IDF `.bin` images are a different format; see `embedded-sec-firmware-metadata`.

## Reused crates vs. new code

- Reused: none at runtime.
- New: a small lenient ELF reader and the findings layer, written from the System V gABI and
  `elf(5)`. `elf` 0.8.0 rejects files whose tables cannot be located, which is what this crate
  must report. `rune-elf` 0.4.2, the closest match, needs `alloc` and Rust 1.88 and looks for
  stack-protector symbols in `.dynsym` only, which statically linked firmware does not have. See
  `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
