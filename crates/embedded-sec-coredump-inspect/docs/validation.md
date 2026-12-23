# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --features sha2
cargo clippy --all-targets --features sha2 -- -D warnings
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
cargo +1.81 check --features sha2
cargo tree -e normal --features sha2
cargo build --target thumbv7em-none-eabihf --features sha2
cargo build --target riscv32imc-unknown-none-elf --features sha2
cargo +esp build --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_coredump
cd fuzz && cargo +nightly fuzz run inspect_coredump -- -max_total_time=600
```

## Cross-checks against ESP-IDF tooling

Use a test application without real secrets.

1. Cause a crash in an ESP-IDF v6.1.1 application and read the partition with `esptool`. Compare tasks,
   crashed task and segments with `esp-coredump info_corefile`.
2. Repeat with v5.5 and CRC-32, with v5.5 in binary format, and with v4.4.
3. Repeat with `CONFIG_ESP_COREDUMP_CAPTURE_DRAM`. Expect `EXTRA_RAM_CAPTURED` for DRAM.
4. Decode a UART dump line by line and compare it with the flash image of the same crash.
5. Write a long dump, then a short one. Expect `RESIDUAL_DATA`.
6. Call `esp_core_dump_image_erase`. Expect `NO_DUMP`.

## Hardware validation plan

ESP32-S3 with flash encryption off, on, and on without the `encrypted` partition flag. Read the raw
partition and confirm that only the encrypted one appears as `UNKNOWN_VERSION`.

## Authored tests

- Unit (`src/`): bounds of reads; CRC check value, three hand-derived values, chaining; chip and format
  round trips; header layouts; ELF header rules and header limit; memory map borders; note
  padding, sizes and hash field; panic text output; list capacity.
- `tests/versions.rs`: each ELF and binary format, UART layout, bare ELF, RISC-V, flipped bits, damaged
  SHA-256, chip mismatch.
- `tests/presence.rs`: erased, erase marker, remains, incomplete input, lengths, context.
- `tests/structure.rs`: roles, full DRAM capture, huge, overlapping, unknown and too many headers.
- `tests/notes.rs`: missing, duplicate, old, malformed, unknown and too many notes, hash, panic text.
- `tests/robustness.rs`: cut at every byte, no memory contents in any output, property tests.
- `fuzz/fuzz_targets/inspect_coredump.rs`.

Checksums of test images cannot be derived by hand. CRC-32 values come from a second
implementation in `tests/common/mod.rs` (most significant bit first), which a test compares with the
published check value. SHA-256 values come from RustCrypto `sha2`, the same crate the feature
uses, so those tests check the covered range and the comparison, not the hash function.

## Static review (independent)

None yet.
