# embedded-sec-coredump-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

`no_std` inspector for **supplied** ESP-IDF core dump images. A core dump holds RAM: task
stacks, registers, sometimes all of `.bss`, `.data` and the heap, and with them keys and
passwords. This crate answers four questions without showing any of that memory: is there a
dump, is it intact, what does it contain, and what would it disclose. For authorized,
defensive review of devices and images you are permitted to examine.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (unverified) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `sha2` | off | Checks the SHA-256 of a dump with RustCrypto `sha2`. Without it, such dumps report `NotChecked(FeatureDisabled)`, never `Valid`. |

**ESP-IDF v6 writes only SHA-256 dumps, so enable `sha2` for them.** CRC-32 dumps of older
releases need no feature. No allocation.

## Example

```rust,ignore
use embedded_sec_coredump_inspect::{inspect, Context, DeviceStage, FlashProtection};

let context = Context::new()
    .with_partition_size(0x1_0000)
    .with_flash_protection(FlashProtection::EncryptionDisabled)
    .with_device_stage(DeviceStage::Production);
let report = inspect(partition_bytes, &context)?;

report.posture;                 // NoDump | Undetermined | ResidualData | Dump | Unreadable
report.may_disclose();          // false only for a completely erased partition
report.integrity;               // Valid | Mismatch | NotChecked, with kind or reason
report.memory.captured_bytes;
for finding in &report.findings {
    println!("[{:?}] {finding}", finding.severity());
}
```

`segments` lists address, size, kind of memory and role of every segment. See
`examples/inspect_coredump.rs`.

## Supported formats

| Format | ESP-IDF releases | Support |
|---|---|---|
| ELF 0x0104 (SHA-256) | v6.0, v6.1 | full |
| ELF 0x0102 (CRC-32), 0x0103 (SHA-256) | v5.2 to v5.5 | full |
| ELF 0x0100 (CRC-32), 0x0101 (SHA-256) | v4.1 to v5.1 | full |
| Binary 0x0001, 0x0002, 0x0003 | v4.0 to v5.5 | header and checksum only (0x0001 may have none) |
| Bare ELF core file | any | full, no checksum |

A dump from the serial port must be decoded first. ESP-IDF encodes each chunk as its own Base64
line, so decode line by line and join the results.

## Findings

Codes are stable. `../../specifications/coredump-inspect.md` explains each one.

| Severity | Codes |
|---|---|
| High | `DUMP_IN_PRODUCTION`, `READABLE_WITHOUT_ENCRYPTION`, `CONTENT_UNREADABLE`, `INTEGRITY_FAILED` |
| Medium | `TASK_STACKS_CAPTURED`, `EXTRA_RAM_CAPTURED`, `RESIDUAL_DATA`, `UNSUPPORTED_VERSION`, `UNKNOWN_VERSION`, `LENGTH_INVALID`, `LENGTH_EXCEEDS_PARTITION`, `TRUNCATED`, `INTEGRITY_NOT_CHECKED`, `ELF_HEADER_INVALID`, `MACHINE_MISMATCH`, `PROGRAM_HEADERS_TRUNCATED`, `SEGMENT_BEYOND_DATA`, `SEGMENT_FILE_OVERLAP`, `SEGMENT_ADDRESS_OVERFLOW`, `NOTE_MALFORMED`, `NOTE_MISSING`, `LIMIT_REACHED` |
| Low | `INPUT_INCOMPLETE`, `INPUT_BEYOND_PARTITION`, `UNKNOWN_CHIP`, `ELF_TYPE_UNEXPECTED`, `SEGMENT_SIZE_MISMATCH`, `UNKNOWN_SEGMENTS`, `NOTE_DUPLICATE`, `NOTE_VERSION_MISMATCH`, `APP_HASH_MISSING`, `APP_HASH_MALFORMED`, `CRASHED_TASK_UNKNOWN`, `CRASHED_TASK_NOT_LISTED`, `TASK_STACK_CORRUPTED`, `TASK_MEMORY_MISSING`, `PANIC_REASON_PRESENT` |
| Info | `NO_DUMP`, `ENCRYPTION_UNKNOWN`, `BARE_ELF`, `SEGMENT_ADDRESS_OVERLAP`, `UNKNOWN_NOTES` |

`RESIDUAL_DATA` deserves attention: ESP-IDF erases only the sectors a new dump needs, so parts of
an older, longer dump can remain behind it.

## What is exposed

- The report holds counts, sizes, addresses, task handles, the exception cause and the start
  of the application hash. Treat it as internal information.
- No function returns captured memory or register dumps, and no `Debug` output contains them. There
  is no field for stack pointers, but the address of a task stack in `segments` lies close to one:
  ESP-IDF saves a stack from the current position upwards.
- In a damaged or crafted file these fields can hold bytes from any place in the image: 4 bytes
  each for a handle, the exception cause and the version words, and up to 64 characters for the hash
  if they are hex digits.
- **The panic text is the one exception, and it is opt-in.** An application can put anything
  into it. The report only says that it exists. `panic_reason` prints at most 128
  characters and replaces everything except printable ASCII.

## Resource use (estimates, not measurements)

- `Report` about 1.7 KiB, mostly the list of 56 findings. Task table about 1.2 KiB on the stack.
- One pass over the image for the checksum, one over the bytes behind it, and up to 96 task
  comparisons per segment.
- Limits: 16384 program headers, 1024 notes, 96 tasks. Reaching one raises `LIMIT_REACHED`.
- No heap, no recursion.

## Limitations and unsupported cases

- The checksum detects damage, not tampering. Anyone who can write the partition can compute it.
- Memory kinds are known for the ESP32-S3 only. Segments of other chips are "unclassified".
- An address does not tell `.bss`, `.data`, heap and interrupt stack apart.
- A segment counts as a task stack if it starts at most 1 KiB below the stack pointer and has at
  most 64 KiB. The second value is the limit of ESP-IDF, the first an assumption. Other segments are
  reported as extra memory. That includes some real task stacks: the one of a task whose
  interrupt crashed; on RISC-V those of tasks that never ran, and in ESP-IDF v4.4 of any task that
  was interrupted, because that release does not save the stack pointer
  (`TASK_MEMORY_MISSING` is then possible too).
- A dump in format 0x0001 without a matching CRC-32 is reported as not checked, not as damaged:
  ESP-IDF v4.0 sends no checksum over UART.
- RISC-V dumps have no exception cause in the report, because ESP-IDF keeps it only among the
  task registers.
- An encrypted dump looks like an unknown format. In a decrypted partition, erased flash does not
  read as `0xFF`, so expect `RESIDUAL_DATA` or `UNKNOWN_VERSION` (inference, not tested).
  The same holds after `esp_core_dump_image_erase` on an encrypted partition: read raw, its 16 bytes
  are cipher text and look like a dump of unknown format.
- Without a partition size, an erased input of whole 4 KiB sectors is taken to be the complete
  partition. A stated size that is too small is noticed only if it is not a whole number of
  sectors or if the input goes on with data; the posture is then `Undetermined`.
- Dumps from before ESP-IDF v4.0 have no version word and appear as unknown.

## Reused crates vs. new code

- Reused: `sha2` (optional).
- New: container, note and segment analysis, CRC-32, findings. Written from Espressif's public
  Apache-2.0 sources (facts only). `espflash`, `elf`, `object`, `goblin` and others were
  examined; see `../../specifications/coredump-inspect.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
