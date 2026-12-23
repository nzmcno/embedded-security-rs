# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- ELF32/ELF64 header, program header and section header decoding in both byte orders, with
  extended numbering (`e_shnum == 0`, `SHN_XINDEX`, `PN_XNUM`).
- `analyze`: typed summary and findings `ELFH-001` to `ELFH-022`.
- `ElfFile::find_symbols`: budgeted exact-name symbol lookup.
- Independent review:
  - New `ELFH-022` for sections whose name cannot be read; `Summary::debug_sections` is then `None`.
    `MAX_FINDINGS` is 20.
  - A section count of zero in both `e_shnum` and section header 0, with a non-zero `e_shoff`, is
    `ELFH-017` instead of "no table".
  - `ELFH-011` is also raised when an executable or shared object has no program header table.
  - Symbol names outside the string table make a search `Unreadable` instead of `Complete`.
  - `contains_vaddr` and `overlaps_vaddr` are exact at the last address.
- A symbol table whose entry size is not the one the gABI defines, or that ends in a partial entry, is
  unreadable: it can no longer cause a false `ELFH-008`.
