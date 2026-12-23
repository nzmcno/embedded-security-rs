# Report reviewer-45 — independent static review of coredump-inspect

Date: 2026-12-23. Package: `crates/embedded-sec-coredump-inspect`, `specifications/coredump-inspect.md`. Author: agent-43.

**Nothing was compiled, run or tested.** No script, no state-changing git command. Files were changed only in the package,
its specification and this report.

## Result

- Compile errors found: **0**.
- Behaviour errors fixed: **5**, plus one test with a value that ESP-IDF does not write.
- Confidence that it compiles: **high** (estimate, not a compilation result).

## Fixed

Names of functions are given because the line numbers moved.

| Place | Issue | Fix |
|---|---|---|
| `src/chip.rs`, `placeholder_stacks` (now `is_placeholder`) | RISC-V: only 0x70000000 was known. ESP-IDF v4.4 to v6.0 use 0x20000000 for the constant frame; only v6.1 moved it. Such a frame was reported as captured memory and `TASK_STACK_CORRUPTED` was missing | Both ranges. From 0x20000000 only 1 MiB, because the ESP32-S31 has RAM at 0x2E000000 and 0x2F000000. Tests |
| `src/note.rs`, `add_task` | A placeholder stack also gave `TASK_MEMORY_MISSING`. The note of such a task has the stack pointer 0 (Xtensa: the frame has `exit` 0 and is read as a solicited one) or the end of the first frame (RISC-V). RISC-V tasks that never ran have 0 too | These values count as "no stack pointer". Tests |
| `tests/structure.rs`, `placeholder_stack_is_not_counted_as_ram` | Used 0x20000000 as stack pointer, so it hid the error above | Uses 0 |
| `src/integrity.rs`, `check` | The v4.0 UART writer adds no checksum (`prepare = NULL`, v4.0 `core_dump_uart.c`:102). An intact dump gave `INTEGRITY_FAILED` | New `NotCheckedReason::ChecksumMaybeAbsent` for format 0x0001 only. Test |
| `src/note.rs`, `trim_name` | v4.1 to v5.4 count the padding of a name in `namesz` and copy it from behind the string literal. It need not be zero; then the note was unknown and tasks or hash were missing | A name ends at its first NUL. Test |
| `src/inspect.rs`, `inspect`, `is_incomplete` | `NoDump` with a stated size that is too small, although the input had data behind it; also with a size such as 8 bytes | `Undetermined` in both cases. Tests |
| README, specification, `src/segment.rs` | "No stack pointers" was incomplete: the address of a stack segment is the saved position, close to the stack pointer. Not said: fields of a damaged or crafted file can hold bytes from any place | Documented |
| `THIRD_PARTY_NOTICES.md` | libfuzzer-sys "UNVERIFIED" | Checked by the coordinator in 0.4.13 |

The change to `NoDump` reverses a decision of the author, whose test expected `NoDump` with other data behind the partition.
A caller who supplies more flash than the partition now gets `Undetermined` and has to cut the input.

## Compared with ESP-IDF, found correct

Read at v4.0, v4.1, v4.4, v5.1, v5.2, v5.5, v6.0 and v6.1.1; single points also at v5.0, v5.1.6, v5.3, v5.4 and v6.1.

- Version words, header sizes 16, 20, 24 and 12, chip revision at 20 and 8. `data_len` includes the checksum. The checksum
  covers everything before it, header and padding included.
- The flash writer pads to 32 bytes from v4.4 on. 28 zero bytes after the CRC from v4.4 on, not in v4.0 and v4.1. The header
  is written first and the checksum last, so an interrupted write shows as a mismatch.
- Erase marker and partial erase. ESP-IDF also rejects `data_len` above the partition size.
- Xtensa: handle at 24, stack pointer at 332, note 588 bytes, extra info 148 bytes, later 152 with the interrupt flag at 148.
  RISC-V: 24, 80, 204 bytes, flag at 4, absent before v5.2. Hash field 66 bytes. Types 8266, 677 and 679. The last panic
  note wins.
- ESP32-S3 ranges equal `soc.h`. The external RAM window has the same bounds as the window for mapped flash; the statement
  is right.
- All 13 chip ids.

## Stack selection

- 64 KiB is the limit of ESP-IDF; it treats a larger stack as damaged.
- After an interrupt or exception the stack pointer lies one register frame above the segment start. For an Xtensa task
  that yielded it is 32 bytes plus the frame of the calling function. Typical dumps fit into 1 KiB.
- Not recognised, and reported as extra memory: the stack of a task whose interrupt crashed; RISC-V tasks that never ran;
  interrupted RISC-V tasks in v4.4, where `vectors.S` does not save the stack pointer. No memory is left out of the totals.

## Disclosure

I followed all public values, `Debug`, `Display`, findings and errors. Captured memory is reachable only through
`panic_reason`. Handles, exception cause, version words and the hash (hex digits only) are read at places that a crafted file
chooses. That is inherent in reading a file and now documented.

`may_disclose()` is `false` only if every byte of the partition as stated is erased or part of the erase marker. A partial
erase shows as residual data. Not detectable: a stated size that is too small and an input that ends at the same place.

After `esp_core_dump_image_erase` on an encrypted partition, a raw read shows 16 bytes of cipher text and appears as an unknown
format. That errs on the safe side and is documented.

## Bounds

- Findings: 42 kinds, at most 52 per report, capacity 56. Counted independently, equal to the author's number.
- Time: at most 16384 headers times 96 tasks, 1024 notes in total, address pairs only up to 256 headers. No crafted file
  exceeds this.
- Tasks: ESP-IDF can write one more than its limit, 65 by default. 96 is enough for the default.

## Tests

- The image builder agrees with the format, including padding, note sizes and offsets. The second CRC is written
  independently and is correct.
- `panic_reason(&image, &quiet_context())` and `segments(...)` with a temporary context are harmless: the result borrows only
  the image.

## Open

1. No real dump was available. Format 0x0001 cannot be confirmed with esp-coredump 1.19.0 either: it rebuilds the 16-byte
   header with the 20-byte layout for the check.
2. The 1 KiB distance is an assumption. An Xtensa task that yielded in a function with a frame of about 1 KiB or more is
   reported as extra memory.
3. `READABLE_WITHOUT_ENCRYPTION` is High on a development device too, where it is normal. Medium would fit better there. Not
   changed, because the severity does not depend on the context today. The other severities are sensible.
4. Limits above 95 tasks in `CONFIG_ESP_COREDUMP_MAX_TASKS_NUM` lead to `LIMIT_REACHED`.
5. The searches for existing crates were not repeated.
