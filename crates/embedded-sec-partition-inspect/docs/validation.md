# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps --all-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features md5 --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_table
cd fuzz && cargo +nightly fuzz run parse_table -- -max_total_time=600
```

Also check MSRV with `cargo +1.81 check --all-features`.

## Hardware validation plan

1. Generate tables with `gen_esp32part.py` from IDF's built-in CSVs (single factory,
   two OTA, custom) and compare `parse_table` + `inspect` with the tool's own checks.
2. On an ESP32-S3, read 0xC00 bytes at 0x8000 via esp-hal flash APIs, run `inspect`,
   and measure stack use; compare the MD5 result with the ROM MD5 helper.

## Authored tests

- Unit: type/subtype round trips for all 65536 pairs, OTA slot mapping, entry decoding,
  label rules (empty, 16 chars, non-printable, padding), u64 end, overlap rules,
  empty table, MD5 record handling, structural errors, 95-entry boundary, finding list.
- Integration `tests/parse.rs`: documented layouts, external MD5 match/mismatch,
  `md5` feature verification, sector-sized input, short terminated input, truncation,
  missing terminator, invalid magic, duplicate MD5, 95 entries + MD5 without terminator,
  custom/unknown code points.
- Integration `tests/inspect.rs`: every finding variant and documented layouts clean.
- Property `tests/robustness.rs`: arbitrary bytes and arbitrary valid-magic entries never
  panic; code-point round trip.
- Fuzz `fuzz/fuzz_targets/parse_table.rs`.
