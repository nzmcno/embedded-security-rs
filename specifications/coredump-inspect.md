# Specification: embedded-sec-coredump-inspect

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-43 |

## Problem

After a crash, an ESP-IDF application can write a core dump to a flash partition or print it over
UART. The dump holds RAM: the control block, registers and stack of every task, and depending on
the configuration also `.bss`, `.data` and heap. Keys, passwords and session tokens live there.

The owner of a device holds such a **supplied** image and asks:

1. Is there a dump at all, or remains of one?
2. Is it intact?
3. What does it contain: tasks, memory ranges, application hash, panic text?
4. What would it disclose to someone who can read the flash chip or the serial log?

The answers must not require looking at, printing or copying the memory contents.

## Non-goals

- No extraction: no function returns captured memory or register dumps. Of the registers, only the
  exception cause is reported; the threat model says what addresses reveal.
- No backtraces, symbol lookup or debugging. `esp-coredump` with GDB does that.
- No flash or UART access, no erasing, no decryption, no Base64 decoding.
- No proof of authenticity. CRC-32 and an unkeyed SHA-256 detect damage, not tampering.
- No walk through the older "binary" (non-ELF) dump body.

## Evidence of gap

Checked 2026-12-23 with the crates.io API (`https://crates.io/api/v1/crates?q=<terms>`), terms:
`coredump`, `core dump`, `esp32 coredump`, `esp core dump`, `esp-coredump`, `elf core`,
`espcoredump`. Negative search results are not proof of absence.

| Crate / tool | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| espflash | 4.7.0 | https://crates.io/crates/espflash | Flashing and monitoring tool | No occurrence of "core dump" in the published sources; host tool, Rust 1.95 | MIT OR Apache-2.0 |
| esp-idf-svc / esp-idf-sys | 0.54.2 / 0.39.0 | https://crates.io/crates/esp-idf-svc | Safe wrappers / raw bindings for ESP-IDF | On-device only; bindings call the C component, no offline analysis | MIT OR Apache-2.0 |
| hephaestus-esp-idf | 0.27.1 | https://crates.io/crates/hephaestus-esp-idf | Device SDK; adds a `coredump` partition to an old partition table | Does not parse dump images | Apache-2.0 |
| elf | 0.8.0 | https://crates.io/crates/elf | `no_std`, zero-alloc ELF parser, MSRV 1.81 | Generic. The program header table must lie completely inside the data, so a truncated dump yields nothing; `e_phnum == 0xFFFF` is resolved through sections, which core dumps lack; no container, checksum, ESP notes or findings | MIT/Apache-2.0 |
| object / goblin | 0.41.1 / 0.10.7 | https://crates.io/crates/object, https://crates.io/crates/goblin | ELF parsers | MSRV 1.85, edition 2024; same missing parts | Apache-2.0 OR MIT / MIT |
| elfcore, corus-core | 2.0.2, 1.2.8 | https://crates.io/crates/elfcore, https://crates.io/crates/corus-core | Write Linux core files | Writers, Linux only | MIT, BSD-3-Clause |
| coretriage-core | 0.0.11 | https://crates.io/crates/coretriage-core | Triage of Linux ELF cores | No Xtensa or ESP32 support found, edition 2024 | Apache-2.0 |
| minidump | 0.28.1 | https://crates.io/crates/minidump | Microsoft minidump format | Different format | MIT |
| esp-coredump (Python) | 1.19.0 | https://github.com/espressif/esp-coredump | Reference decoder, shows memory and backtraces | Python, needs GDB, prints contents; no disclosure assessment | Apache-2.0 |

**Decision: CREATE.** The reusable part (reading 32-byte program headers and 12-byte note headers)
is small, and the strict failure behaviour of the only MSRV-compatible crate is wrong for damaged
dumps. `sha2` is reused for the hash.

## Format facts

Source: ESP-IDF v6.1.1, `components/espcoredump` (Apache-2.0), base URL
`https://github.com/espressif/esp-idf/blob/v6.1.1/components/espcoredump/`. Older releases were
read at their tags. Facts only, no code copied. All integers are little-endian.

### Container

```text
0            header                       12, 16, 20 or 24 bytes, by version
header_len   ELF32 core file              (or the older "binary" body)
             zero padding                 flash writer only
data_len-n   checksum                     n = 4 (CRC-32) or 32 (SHA-256)
data_len     rest of the partition
```

The header starts with `data_len` (u32) and the version word (u32). Bits 16 to 31 of the version word
are the chip id, bits 0 to 15 the format (`include_core_dump/esp_core_dump_types.h`:64-71, 125-129).

| Format | Name here | Written by (tags read) | Header | Further header fields | Checksum | Support |
|---|---|---|---|---|---|---|
| 0x0001 | `Binary1` | v4.0 | 16 | tasks, TCB size | CRC-32 in flash, none over UART | recognised, checksum only |
| 0x0002 | `Binary2` | v4.1 to v5.1.x | 20 | tasks, TCB size, segments | CRC-32 | recognised, checksum only |
| 0x0003 | `Binary3` | v5.2 to v5.5 | 24 | as above, chip revision | CRC-32 | recognised, checksum only |
| 0x0100 | `ElfCrc32V1` | v4.1 to v5.1.x | 20 | tasks, TCB size, segments | CRC-32 | full |
| 0x0101 | `ElfSha256V1` | v4.1 to v5.1.x | 20 | same | SHA-256 | full |
| 0x0102 | `ElfCrc32V2` | v5.2 to v5.5 | 24 | same, chip revision | CRC-32 | full |
| 0x0103 | `ElfSha256V2` | v5.2 to v5.5 | 24 | same | SHA-256 | full |
| 0x0104 | `ElfSha256V3` | v6.0, v6.1, v6.1.1 | 12 | chip revision | SHA-256 | full |

**v6.1.1 writes only 0x0104.** In ELF formats from v4.4 on, the three counts are written as 0; v4.1
fills two of them. Releases before v4.0 have a header without a version word and are not
recognised. The table agrees with `corefile/loader.py`:129-157 and 273-290 of esp-coredump 1.19.0.

Chip ids (`components/bootloader_support/include/esp_app_format.h`:19-34 and the root
`Kconfig`:161-176): ESP32 0x0000, S2 0x0002, C3 0x0005, S3 0x0009, C2 0x000C, C6 0x000D, H2 0x0010,
P4 0x0012, C61 0x0014, C5 0x0017, H21 0x0019, H4 0x001C, S31 0x0020. ESP32, S2 and S3 are Xtensa,
the others RISC-V. `esp_chip_info.h` numbers chips differently (ESP32 is 1 there).

### Checksum

- Covers bytes `0 .. data_len - n`, header included; `data_len` counts everything up to the end of
  the checksum (`src/core_dump_flash.c`:327-399).
- CRC-32 is `esp_rom_crc32_le(0, ...)`, that is CRC-32/ISO-HDLC with check value 0xCBF43926,
  stored little-endian (v5.5 `src/core_dump_crc.c`:47-70). v4.0 also covers the header (v4.0
  `src/core_dump_common.c`, `core_dump_flash.c`: each write including the header updates it).
- The v4.0 UART writer adds no checksum, and `data_len` then ends with the body (v4.0
  `src/core_dump_uart.c`:101-106). A CRC-32 that does not match in format 0x0001 is therefore
  `NotChecked(ChecksumMaybeAbsent)`.
- The flash writer pads with zeros to 32 bytes first (`core_dump_flash.c`:196-224), the UART writer
  does not (`core_dump_uart.c`:78-83). v4.4 to v5.5 write the CRC-32 inside a zero-filled 32-byte
  block, so 28 zero bytes follow `data_len`.

### Flash partition

- First word 0xFFFFFFFF: no dump (`core_dump_flash.c`:19, 475). `esp_core_dump_image_erase` erases
  the partition and then writes 16 bytes: 0xFFFFFFFF and three zero words (:401-431).
- **The writer erases only the sectors the new dump needs (:228-239).** Parts of an older, longer dump
  survive behind a newer one.
- With flash encryption enabled, a core dump partition without the `encrypted` flag is written in
  plain text (:75-79, 146-148; `docs/en/api-guides/core_dump.rst`).

### UART

Lines between `CORE DUMP START` and `CORE DUMP END`. Each chunk of up to 48 bytes is encoded as its own
Base64 line with its own padding (`core_dump_uart.c`:68-132), so callers decode line by line.

### ELF core file

- ELFCLASS32, little-endian, `ET_CORE`, program headers of 32 bytes directly after the 52-byte
  header, no sections, machine 0x5E (Xtensa) or 0xF3 (RISC-V) (`src/core_dump_elf.c`:98-136).
- Order: a `PT_NOTE` with one status note per task; per task its control block (TCB) and its stack
  as `PT_LOAD`; user-defined and captured regions; a last `PT_NOTE` with general information. File
  size equals memory size, sizes are multiples of 4 (:154-191).
- With `CONFIG_ESP_COREDUMP_CAPTURE_DRAM`, whole `.bss` and `.data` sections and every used heap
  block are added (:571-644) and DRAM stacks are not saved separately (:348-356). Overlapping
  address ranges are then normal.
- At most 64 tasks by default (`CONFIG_ESP_COREDUMP_MAX_TASKS_NUM`).

| Note name | Type | Contents used |
|---|---|---|
| `CORE` | 1 | Task status. TCB address at offset 24. Stack pointer at 332 (Xtensa) or 80 (RISC-V) |
| `ESP_CORE_DUMP_INFO` | 8266 | u32 version word, then NUL-terminated hex text of the application ELF SHA-256 in a 66-byte field |
| `ESP_EXTRA_INFO`, older `EXTRA_INFO` | 677 | TCB address of the crashed task at 0. Xtensa: register number and value of EXCCAUSE at 4 and 8; interrupt flag at 148. RISC-V: interrupt flag at 4 |
| `ESP_PANIC_DETAILS` | 679 | Text of the task watchdog and/or `abort()`; possibly two notes |

- Names are padded to 4 bytes. v4.1 to v5.4 count the padding in `namesz`, and it need not be zero, because
  it is copied from behind the string (v5.1 `src/core_dump_elf.c`:203-219). A name ends at its first NUL.
- The TCB address in the crashed-task field is 0xDEADBEEF if the current task was damaged. EXCCAUSE is
  0xFFFF if invalid; 64 is added for ESP-IDF's own panic causes.
- The hash text has 9 digits by default and 8 to 64 by configuration
  (`components/esp_app_format/Kconfig.projbuild`:40-50).
- Placeholder stacks for damaged tasks hold a constant frame, not RAM. Their addresses start at
  0x20000000 (Xtensa; RISC-V in v4.4 to v6.0) or 0x70000000 (RISC-V from v6.1). For RISC-V the crate
  accepts only the first 1 MiB from 0x20000000, because the ESP32-S31 has RAM at 0x2E000000 and
  0x2F000000. The stack pointer in the note of such a task is 0 (Xtensa) or lies in that range (RISC-V).
- A stack is saved from the register frame upwards. After a crash in an interrupt, the note of the
  crashed task describes the interrupt stack, and the stack of the task follows as a segment of its own
  (`src/core_dump_common.c`). RISC-V tasks that never ran have the stack pointer 0.
- There is **no bootloader note** in v6.1.1. esp-coredump 1.19.0 knows further types (678, 680, 681 and
  `ESP_CHIP_REV`) that v6.1.1 does not write; they count as unknown.

### ESP32-S3 memory map

`components/soc/esp32s3/include/soc/soc.h`:156-174, end exclusive.

| Kind | Range |
|---|---|
| DRAM | 0x3FC88000 to 0x3FD00000 |
| IRAM | 0x40370000 to 0x403E0000 |
| RTC fast | 0x600FE000 to 0x60100000 |
| RTC slow | 0x50000000 to 0x50002000 |
| External RAM window | 0x3C000000 to 0x3E000000 (shared with memory-mapped flash) |

**An address cannot separate `.bss`, `.data`, heap and interrupt stack**: the linker places them one
after the other in DRAM. That needs the application ELF, so the crate reports "DRAM".

## Public API

```rust,ignore
pub fn inspect(image: &[u8], context: &Context) -> Result<Report, Error>;
pub fn segments<'a>(image: &'a [u8], context: &Context) -> Option<Segments<'a>>;
pub fn panic_reason<'a>(image: &'a [u8], context: &Context) -> Option<PanicReason<'a>>;
pub const fn crc32_le(seed: u32, data: &[u8]) -> u32;

pub struct Context { /* partition size, flash protection, device stage */ }
pub enum FlashProtection { Unknown, EncryptionDisabled, PartitionNotEncrypted, PartitionEncrypted }
pub enum DeviceStage { Unknown, Development, Production }
pub struct Report {
    posture, header, integrity, core_file, notes, crashed_task, exception_cause, in_interrupt,
    app_hash, panic_reason_len, memory, findings,
}
pub enum Posture { NoDump, Undetermined, ResidualData, Dump, Unreadable }
pub enum Integrity { Valid(ChecksumKind), Mismatch(ChecksumKind), NotChecked(NotCheckedReason) }
```

`Report::may_disclose()` is `false` only for `Posture::NoDump`.

## Input and output

**Input:** the partition, or the decoded UART bytes, or a bare ELF core file. Without a partition size
the input is taken to be the whole partition. An erased partition is `Undetermined` if it is not a whole
number of 4 KiB sectors or if the input has data behind the stated size.

**Output:** counts, sizes, addresses, the application hash and findings.

| Code | Severity | Meaning |
|---|---|---|
| `NO_DUMP` | Info | The partition is erased |
| `INPUT_INCOMPLETE` | Low | Part of the partition was not supplied, or an erased one is not whole sectors |
| `INPUT_BEYOND_PARTITION` | Low | Input longer than the stated partition; the rest was not analysed |
| `RESIDUAL_DATA` | Medium | Data outside the current image, for example an older dump |
| `DUMP_IN_PRODUCTION` | High | Dump data on a device meant for production |
| `READABLE_WITHOUT_ENCRYPTION` | High | Dump data and the caller says the partition is not encrypted |
| `ENCRYPTION_UNKNOWN` | Info | Dump data and the caller did not say |
| `CONTENT_UNREADABLE` | High | Data present that could not be analysed; assume it discloses RAM |
| `TASK_STACKS_CAPTURED` | Medium | A dump always holds task control blocks and stacks |
| `EXTRA_RAM_CAPTURED` | Medium | Further memory, one finding per kind |
| `BARE_ELF` | Info | ELF core file without container, so no checksum |
| `UNSUPPORTED_VERSION` | Medium | Older binary format |
| `UNKNOWN_VERSION` | Medium | Unknown format; also foreign or encrypted data |
| `UNKNOWN_CHIP` | Low | Chip id not in the table |
| `LENGTH_INVALID` | Medium | `data_len` cannot hold header and checksum |
| `LENGTH_EXCEEDS_PARTITION` | Medium | `data_len` larger than the partition |
| `TRUNCATED` | Medium | Input ends before the image |
| `INTEGRITY_FAILED` | High | Checksum mismatch |
| `INTEGRITY_NOT_CHECKED` | Medium | With the reason |
| `ELF_HEADER_INVALID` | Medium | No usable ELF32 little-endian header |
| `ELF_TYPE_UNEXPECTED` | Low | Not `ET_CORE` |
| `MACHINE_MISMATCH` | Medium | ELF machine does not fit the chip, or is neither Xtensa nor RISC-V |
| `PROGRAM_HEADERS_TRUNCATED` | Medium | Table runs past the data |
| `SEGMENT_BEYOND_DATA` | Medium | Segment data runs past the data |
| `SEGMENT_FILE_OVERLAP` | Medium | Segments share file bytes or are out of order |
| `SEGMENT_ADDRESS_OVERFLOW` | Medium | Range runs past the 32-bit address space |
| `SEGMENT_SIZE_MISMATCH` | Low | File size differs from memory size |
| `SEGMENT_ADDRESS_OVERLAP` | Info | Address ranges overlap (normal with full DRAM capture) |
| `UNKNOWN_SEGMENTS` | Low | Program headers other than load and note |
| `NOTE_MALFORMED` | Medium | Note does not fit its segment or its structure |
| `NOTE_MISSING` | Medium | No task status, info or extra info note found |
| `NOTE_DUPLICATE` | Low | More than one info or extra info note |
| `UNKNOWN_NOTES` | Info | Notes with other names or types |
| `NOTE_VERSION_MISMATCH` | Low | Version word in the info note differs from the header |
| `APP_HASH_MISSING` | Low | No application hash |
| `APP_HASH_MALFORMED` | Low | Not 8 to 64 hex digits with NUL |
| `CRASHED_TASK_UNKNOWN` | Low | ESP-IDF could not identify the task |
| `CRASHED_TASK_NOT_LISTED` | Low | Crashed task has no status note |
| `TASK_STACK_CORRUPTED` | Low | Placeholder stacks present |
| `TASK_MEMORY_MISSING` | Low | Listed tasks whose control block or stack is not in the dump |
| `PANIC_REASON_PRESENT` | Low | Free text that may quote data |
| `LIMIT_REACHED` | Medium | Program header, note or task limit; the report is incomplete |

## Invariants

- No panic for any input; no `unsafe`, allocation or recursion.
- `Posture::NoDump` only if every byte of a complete partition is erased (or the 16-byte erase
  marker) and the input has no data behind it. Everything else keeps `may_disclose()` true. A stated
  size that is too small remains unnoticed if the input ends there too.
- `Integrity::Valid` only if the whole covered range was read and compared.
- `Debug` and `Display` of all types contain no captured memory. The one text from the dump,
  the panic reason, needs a separate call and is only printed through its sanitising `Display`.
- Findings are aggregated, so their number has a fixed bound below `MAX_FINDINGS`.

## Resource limits

| Limit | Value | Reason |
|---|---|---|
| `MAX_PROGRAM_HEADERS` | 16384 | Full DRAM capture writes one per heap block |
| `MAX_NOTES` | 1024 in total | Many headers can point at the same notes |
| `MAX_TASKS` | 96 | ESP-IDF default is 64 |
| `MAX_OVERLAP_SEGMENTS` | 256 | The address overlap check is quadratic |

## Error model

`Error::Truncated { needed, actual }` for input below 8 bytes. All other defects are findings.

## Dependencies and features

- Runtime: none by default. Optional feature `sha2`: `sha2` 0.10.9, `default-features = false`.
  Without it, SHA-256 images report `NotChecked(FeatureDisabled)`.
- Dev: `proptest` 1. Fuzz crate: `libfuzzer-sys` 0.4.
- `sha2` 0.11 needs a newer Rust than the MSRV of 1.81.

## Licensing rationale

Original code under MIT OR Apache-2.0. Constants and layouts are facts from Apache-2.0 sources,
cited above. esptool (GPL) was not used.

## Threat model

- The image is untrusted: it may be damaged or crafted.
- An attacker who can write the partition can compute a matching checksum. `Valid` therefore
  means "not damaged".
- A crafted image can hide memory behind odd headers. Findings about malformed parts
  and `may_disclose()` keep such an image from looking harmless.
- The report itself holds addresses, task handles and the application hash. These are less
  sensitive than RAM, but they are still internal data. The address of a stack segment lies close to
  the stack pointer. In a damaged or crafted file, handle, exception cause, version words and hash
  text can be bytes from any place in the image.
- The panic text can contain anything the application passed to `abort()` or an assertion.
  `PanicReason` prints at most 128 characters, replaces everything except printable ASCII, and is
  never part of `Report`.

## Synthetic examples

All images are built in `tests/common/mod.rs` with invented addresses and a marker pattern as memory.

## Acceptance cases

1. Each ELF version, intact: `Dump`, correct counts and the correct checksum result.
2. Each binary version: unsupported, checksum checked, `may_disclose()`.
3. Erased partition, erase marker, erased part of a partition, erased header with remains.
4. Wrong CRC; SHA-256 with and without the feature.
5. Cut at every byte: no panic, never `NoDump`, never `Valid`.
6. Overlapping, huge, overflowing and unknown segments; more headers than the limit.
7. Notes: missing, duplicate, malformed, unknown, old names, padded names, hash variants.
8. `Debug` and `Display` output never contains the marker pattern or the panic text.
9. Arbitrary bytes never panic (property test and fuzz target).

## Validation status

NOT_RUN. No code was compiled and no test was executed.
