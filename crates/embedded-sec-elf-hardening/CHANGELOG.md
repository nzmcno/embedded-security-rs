# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- ELF32/ELF64 header, program header and section header decoding in both byte orders, with
  extended numbering (`e_shnum == 0`, `SHN_XINDEX`, `PN_XNUM`).
- `analyze`: typed summary and findings `ELFH-001` to `ELFH-021`.
- `ElfFile::find_symbols`: budgeted exact-name symbol lookup.
