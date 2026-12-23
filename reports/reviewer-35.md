# reviewer-35: independent static review

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts
were run; no state-changing git commands. Files were changed with the edit tools. Compile
judgements are estimates.

Assigned crate: `embedded-sec-elf-hardening`. Every file in `src/`, `tests/`, `examples/`,
`fuzz/` and `docs/`, the manifests, README and notices were read (the licence texts were not).

## Definite errors fixed

No compile error and no reachable panic was found. All fixes concern results that were wrong or
silently incomplete. Line numbers refer to the version before the review.

| File:line | Issue | Fix |
|---|---|---|
| `src/file.rs:397`, `src/analysis.rs:457` | A section name outside a valid name table counted as "not a debug section". An empty `.shstrtab` gave `debug_sections == Some(0)` and no finding. With `e_shstrndx == SHN_UNDEF` the summary said `None`, but there was no finding either. | New finding `ELFH-022` (Low) with count and first index; `debug_sections` is `None`. `MAX_FINDINGS` 19 to 20. |
| `src/file.rs:229` | `e_shoff != 0` with a count of zero in both `e_shnum` and section 0 was "no table": `debug_sections == Some(0)`, no finding about the table. Clearing `e_shnum` hid every section. It also contradicted the documentation of `CountUnavailable` ("or holds no count"). | `CountUnavailable`, `ELFH-017`. A test that asserted the old result was changed. |
| `src/analysis.rs:374` | An `ET_EXEC`/`ET_DYN` file with an entry point but no program header table skipped `ELFH-011` silently, although the specification asks for it. | Also raised when the table is absent. |
| `src/symbols.rs:137` | Symbol names outside or cut off by the string table were skipped, and `ELFH-008` still claimed that every symbol was examined. | Outcome `Unreadable`, `ELFH-009`. The search still continues and finds readable names. |
| `src/segment.rs:152,159` | Saturating range ends excluded the address `u64::MAX`: two segments there did not overlap. | Exact comparison without computing an end. |

Tests were added or adapted for each fix. README, design, changelog, package AGENTS.md and the
specification were updated.

## Checked without findings

- Layouts: header, program header, section header and symbol offsets for both classes, including
  the position of `p_flags`, against the gABI and the structures in `libc` 0.2.191.
- Constants: machines, `EI_OSABI`, `ET_*`, `PT_*`, `SHT_*`, `SHF_*`, `SHN_*`, `PN_XNUM` against the
  gABI, `libc` or `elf(5)`. Only `PT_GNU_PROPERTY` (0x6474E553) was not in those sources; it
  matches what I know and what agent-33 found in the `elf` crate.
- `FindingList`: emission sites counted: version 1, table status 2, limits 2, name table 1,
  segments and overlap 8, sections 4 (now 5), stack protector 1. The old 19 was right. On overflow
  a debug build would hit a `debug_assert!` and a release build would drop the finding; neither is
  reachable.
- Limited, truncated or unlocatable tables always raise `ELFH-015` to `ELFH-018`.
- Severities: only `ELFH-001` to `ELFH-004` are lower on bare metal, and the reason is documented.
- Work bounds: section, symbol and overlap loops are bounded as documented; 65 536 steps do cover
  362 headers (65 341 pairs).
- Fixtures: `XTENSA32` is 124 and `X86_64` 592 bytes; all commented offsets, sizes and name
  offsets are right. The expected findings of all tests were re-derived.
- The two spots named by the author: byte-string literals in arrays with a declared `[&[u8]; N]` or
  `(&[&str], bool, bool)` type are coerced element by element, and `impl Iterator<Item = &Finding>
  + '_` names the only captured lifetime. Both are expected to compile.
- proptest 1.12.0: `select` and `Index` signatures match their use.

## Open

- A segment that runs past the end of the 32-bit or 64-bit address space has no finding, and its
  wrapped part is not compared. Documented as a limitation.
- `e_phoff == 0` with `e_phnum != 0` is "no table", as in the gABI, without a finding for the
  contradiction. A loader that ignores the zero offset could still read headers there. `ELFH-011`
  now covers the case with an entry point.
- `Environment::Auto` treats every RISC-V file as bare metal, so an executable stack in a RISC-V
  Linux binary is only Info by default. Documented; `PT_INTERP` could select *hosted*.
- A symbol entry size above the structure size is used as the stride, and trailing bytes that do
  not fill an entry are ignored. A crafted table can thus cause a false `ELFH-008`.
- `Summary::symbol_tables` is 0 when the section table is unreadable. Findings report the table.

Compile confidence (estimate, not a compilation result): **high**.
