# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Core dump header for formats 0x0001 to 0x0003 and 0x0100 to 0x0104, CRC-32 check, SHA-256 check
  behind the `sha2` feature.
- Bounded walk over the ELF core file: tasks, crashed task, application hash, segment list,
  memory totals. Memory map for the ESP32-S3.
- Findings with stable codes, opt-in panic text, fuzz target.
- Independent review:
  - RISC-V placeholder stacks at 0x20000000 (ESP-IDF v4.4 to v6.0) are recognised.
  - Placeholder stacks and RISC-V tasks that never ran no longer raise `TASK_MEMORY_MISSING`.
  - Format 0x0001 without a matching CRC-32 gives the new `NotCheckedReason::ChecksumMaybeAbsent`
    instead of `INTEGRITY_FAILED`.
  - Note names end at the first NUL, so padding that is not zero (v4.1 to v5.4) does no harm.
  - `Undetermined` instead of `NoDump` if data follows the stated partition or its size is not a whole
    number of sectors.
