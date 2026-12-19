# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19 (crates.io metadata for 1.12.0; license file not inspected: UNVERIFIED at file level) |
| libfuzzer-sys | fuzz crate only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-19 (crates.io metadata for 0.4.13; NCSA covers bundled LLVM libFuzzer; not in the permissive allow-list of `standards/licensing.md` → needs human review; never linked into the library) |

No runtime dependencies.

Specifications consulted (magic numbers are facts; cited and paraphrased, not copied):

- W3C, *Portable Network Graphics (PNG) Specification (Third Edition)*, §5.2 PNG signature.
- CompuServe, *Graphics Interchange Format Version 89a*, §17 Header.
- ITU-T Rec. T.81 (JPEG), Annex B (marker codes; SOI X'FFD8').
- ISO 32000-1:2008 §7.5.2 File header (as described in Adobe's public *PDF Reference 1.7*).
- PKWARE, *APPNOTE.TXT – .ZIP File Format Specification*, §4.3.7 and §4.3.16.
- IETF RFC 1952 (GZIP), §2.3.1.
- Igor Pavlov, `7zFormat.txt` (LZMA SDK documentation, public domain), SignatureHeader.
- Tukaani, *The .xz File Format* 1.x, §2.1.1.1 Header Magic Bytes.
- IETF RFC 8878 (Zstandard), §3.1.1 Zstandard frames.
- System V ABI, generic ELF specification (gABI), "ELF Identification".
- Apple, *OS X ABI Mach-O File Format Reference* (MH_MAGIC / MH_MAGIC_64).
- Microsoft, *PE Format* documentation (learn.microsoft.com): MS-DOS stub, `e_lfanew` at 0x3C, signature `PE\0\0`.
- IETF draft-ietf-opsawg-pcap, File Header magic numbers.
- IETF draft-ietf-opsawg-pcapng, §4.1 Section Header Block.
- SQLite, *Database File Format* (https://www.sqlite.org/fileformat.html), §1.3.1.
- Microsoft, *USB Flashing Format (UF2)* README (https://github.com/microsoft/uf2), magic numbers.
- Espressif, ESP-IDF *App Image Format* and `components/bootloader_support/include/esp_app_format.h` (Apache-2.0; only numeric facts used: magic 0xE9, `ESP_IMAGE_MAX_SEGMENTS` = 16, 24-byte header layout, six SPI modes), checked 2026-12-19.
- Intel, *Hexadecimal Object File Format Specification*, Rev. A (1988).
- IETF RFC 8949 (CBOR), §3.4.6 Self-Described CBOR.

Not used: libmagic `magic` database (own license), freedesktop shared-mime-info (GPL), source code of `infer`, `file-format` or `tree_magic_mini`.
