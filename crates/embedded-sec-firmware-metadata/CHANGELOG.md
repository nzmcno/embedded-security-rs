# Changelog

## Unreleased

- Docs (followup-02): `AppDescriptor::spi_flash_mode` API docs now spell out that the byte is raw (`CONFIG_ESPTOOLPY_FLASHMODE_VAL`) and is ambiguous on images from older ESP-IDF releases. Added test `spi_flash_mode_is_raw_byte_181`. `THIRD_PARTY_NOTICES.md` lists the expected transitive RustCrypto/utility set for `sha2` 0.10 (unresolved until `cargo tree` runs).

## 0.1.0 — unreleased

- Initial experimental source (agent-09). Not compiled, tests not run, hardware compatibility unverified.
