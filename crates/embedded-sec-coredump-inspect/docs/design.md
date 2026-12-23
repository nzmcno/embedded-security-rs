# Design

## Problem

Tell the owner of a device what a core dump would disclose, without disclosing it.

## Non-goals

No memory extraction, backtraces, decryption, Base64 decoding or flash access. No walk through
the older binary formats.

## Evidence of gap (links, date checked)

Checked 2026-12-23 through the crates.io API and crate sources. Negative search results are not proof
of absence. The full table is in `../../specifications/coredump-inspect.md`.

- `espflash` 4.7.0 (https://crates.io/crates/espflash): no core dump support in its sources.
- `elf` 0.8.0 (https://crates.io/crates/elf): fits `no_std`, licence and MSRV, but returns no program
  headers at all if the table is cut, which is the case that matters here.
- `object` 0.41.1 and `goblin` 0.10.7: MSRV 1.85.
- `esp-coredump` 1.19.0 (Python, https://github.com/espressif/esp-coredump): the reference decoder;
  shows memory and needs GDB.

## Sources

ESP-IDF v6.1.1, `components/espcoredump/`, unless another path is given.

| Fact | Place |
|---|---|
| Version word, header fields, markers | `include_core_dump/esp_core_dump_types.h`:58-129 |
| Older headers and versions | same file at tags v4.0, v4.1, v4.3, v4.4, v5.0 to v5.5 |
| Erase marker, partial erase, padding, checksum range | `src/core_dump_flash.c`:19, 196-239, 327-431, 475-480 |
| CRC-32 variant and byte order | v5.5 `src/core_dump_crc.c`:47-70 |
| UART encoding | `src/core_dump_uart.c`:68-132 |
| ELF header, program headers, notes | `src/core_dump_elf.c`:98-191, 373-400, 571-644, 704-760 |
| Last panic text wins | `src/core_dump_elf.c`:982-1005 |
| Task status and extra info, Xtensa | `src/port/xtensa/core_dump_port.c`:32-34, 73-124 |
| Task status and extra info, RISC-V | `src/port/riscv/core_dump_port.c`:32-33, 104-124, 143-146 |
| Placeholder stacks at 0x20000000, RISC-V | the same file at v4.4 (:37-38), v5.0 to v6.0 |
| Constant frame, and stack pointer 0 from it | v5.5 `src/port/riscv/core_dump_port.c`:148-151; `src/port/xtensa/core_dump_port.c`:54, 190-250 and `s_fake_stack_frame` |
| No checksum over UART in format 0x0001 | v4.0 `src/core_dump_uart.c`:101-106, `src/core_dump_common.c` |
| Padding of note names | v5.1 `src/core_dump_elf.c`:203-219 |
| Initial RISC-V frame is cleared | `components/freertos/FreeRTOS-Kernel/portable/riscv/port.c`:347-375 |
| Interrupted RISC-V task: stack pointer saved | `components/riscv/vectors.S`:429-446; missing in v4.4 |
| RAM of the ESP32-S31 | `components/soc/esp32s31/include/soc/soc.h` |
| Chip ids | `components/bootloader_support/include/esp_app_format.h`:19-34 |
| ESP32-S3 memory map | `components/soc/esp32s3/include/soc/soc.h`:156-174 |

## Structure

| Module | Task |
|---|---|
| `bytes`, `crc`, `error` | Checked reads, CRC-32, error type |
| `chip`, `header`, `memory` | Constants and small decoded types |
| `context` | Facts from the caller |
| `image` | Erased, bare ELF or container; place of the ELF part |
| `integrity` | Checksum check |
| `elf`, `note`, `segment` | Bounded walk over the core file |
| `finding`, `inspect` | Findings and the report |
| `panic_reason` | Opt-in panic text |

## Invariants

- No panics, `unsafe`, recursion or allocation. Offsets from the image go through `bytes`.
- `NoDump` needs a complete partition of whole sectors in which every byte is erased or belongs to the
  erase marker, and no data behind it in the input.
- `Valid` needs a checksum over the complete range.
- Types that refer to captured memory (`Image`, `CoreFile`, `Note`) have no `Debug`. `Segments` and
  `PanicReason` print a position or a length.
- Stack pointers from the notes stay inside the crate. The start address of a stack segment is public
  and lies close to one. EXCVADDR is not decoded, because it can be a data value.

## Resource limits (estimates)

Work is O(image length + headers x tasks + headers up to 256 squared). `MAX_NOTES` is global, because
many program headers can point at the same notes. Names over 32 bytes are not scanned, so long
names do not add work.

## Bound for the finding list

There are 42 kinds of findings. Each is raised at most once, except `EXTRA_RAM_CAPTURED` (6 kinds of
memory), `NOTE_MISSING` (3), `NOTE_DUPLICATE` (2) and `LIMIT_REACHED` (3). Even if all of them
could occur together, that is 42 + 5 + 2 + 1 + 2 = 52. The capacity is 56.

## Error model

Only an input below 8 bytes is an error. Everything else is a finding, so a caller who handles
errors with "nothing to see" cannot miss a damaged dump.

## Dependencies and features

`sha2` 0.10.9, optional. Dev: `sha2`, `proptest` 1. Fuzz: `libfuzzer-sys` 0.4 in a separate crate.

## Decisions

- **Damaged images are still analysed.** With a wrong checksum, a cut end or an impossible length, the
  readable part of the ELF file still shows what is disclosed. Findings state the damage.
- **`may_disclose` is true unless the partition is erased.** Unknown data may be an encrypted dump
  or one of a newer format.
- **An erased input** must be a whole number of 4 KiB sectors to count as a partition, also with a
  stated size. Otherwise a caller who reads only the header would get "no dump" despite remains.
- **Data behind the stated partition prevents "no dump".** The stated size may be too small. A caller
  who supplies more of the flash on purpose gets `Undetermined` and can cut the input.
- **A wrong CRC-32 in format 0x0001 is "not checked".** ESP-IDF v4.0 sends no checksum over UART, and the
  header does not show where a dump comes from.
- **A stack pointer of 0 or in the placeholder range is no stack pointer.** ESP-IDF writes such values for
  constant frames and for RISC-V tasks that never ran. They do not count as missing memory.
- **Residual data is searched** behind the image and behind an erased header, because the writer erases
  only as many sectors as it needs. The zero bytes of the CRC block and of the erase marker are
  known writer output and not reported.
- **Name and type must match for a note.** ESP-IDF compares only the type, but type 8266 is also
  used by the newer `ESP_CHIP_REV` note.
- **The role of a segment comes from the task notes**, not from the order of segments. A segment that
  begins far below the stack pointer is not called a stack. Whole `.bss` sections with a
  static task stack would otherwise be hidden behind the word "stack".
- **The panic text is separate.** It is useful for diagnosis but can quote passwords or received data.
  Sanitising protects terminals and logs, not secrets, so the caller has to ask for it.
- **The application hash is shown in full as stored.** It identifies the build and is not secret, and
  without it a dump cannot be matched to its ELF file.
- **CRC-32 is implemented here** with `esp_rom_crc32_le` semantics: 15 lines, no dependency.

## Threat model

The image is untrusted. Considered: overflowing offsets and sizes, huge counts, many headers for one
range, notes that end outside their segment, escape sequences in text, a forged checksum, and
data hidden behind an erased header. A crafted image can still lie about addresses, tasks and
the hash, because nothing in it is authenticated.

## Open questions

- Format 0x0001: the CRC range was read in the v4.0 flash writer. esp-coredump 1.19.0 parses the 16-byte
  header but rebuilds it with the 20-byte layout for the check (`corefile/loader.py`:411-431), so its
  result cannot confirm the range. No real dump was available to compare.
- The 1 KiB distance between segment start and stack pointer is not a constant from ESP-IDF. Interrupt
  and exception frames are well below it. An Xtensa task that yielded in a function with a frame of
  about 1 KiB or more would not be recognised.
- Memory maps for the other chips would make `EXTRA_RAM_CAPTURED` more precise there.
