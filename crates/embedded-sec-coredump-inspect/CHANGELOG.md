# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Core dump header for formats 0x0001 to 0x0003 and 0x0100 to 0x0104, CRC-32 check, SHA-256 check
  behind the `sha2` feature.
- Bounded walk over the ELF core file: tasks, crashed task, application hash, segment list,
  memory totals. Memory map for the ESP32-S3.
- Findings with stable codes, opt-in panic text, fuzz target.
